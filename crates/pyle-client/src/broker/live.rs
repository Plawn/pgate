//! In-memory credentials and tunnel construction shared by agents and workloads.
use super::*;
use crate::{
    session,
    store::PgEndpoint,
    tunnel::{ApplicationName, Source, Tunnel},
    unix_secs,
};
use pyle_common::api::ProxyResponse;
use rustls::{
    ClientConfig,
    pki_types::{CertificateDer, pem::PemObject},
};
use std::sync::{Arc, RwLock};

pub(super) struct Snapshot {
    pub(super) credentials: session::Credentials,
    pub(super) databases: Vec<DatabaseAccess>,
}

impl Snapshot {
    pub(super) fn shared(self) -> Current {
        Arc::new(RwLock::new(self))
    }

    pub(super) fn expires(&self) -> u64 {
        unix_secs(self.credentials.certificate.not_after)
    }
    pub(super) fn permitted(&self, db: &DatabaseName, role: &RoleName, protocol: Protocol) -> bool {
        let now = unix_secs(SystemTime::now());
        self.expires() > now
            && self
                .credentials
                .certificate
                .identity
                .delegation
                .as_ref()
                .is_none_or(|scope| protocol == Protocol::Postgres && scope.matches(db, role))
            && self.databases.iter().any(|d| {
                d.name == *db
                    && d.roles.contains(role)
                    && d.protocols.contains(&protocol)
                    && d.temporary
                        .iter()
                        .all(|t| t.role != *role || t.expires_at > now)
                    && d.step_up.as_ref().is_none_or(|step| {
                        step.check(&self.credentials.certificate.identity.authentication, now)
                            .is_ok()
                    })
            })
    }
}

pub(super) type Current = Arc<RwLock<Snapshot>>;

/// A scoped in-memory identity. Agent leases also follow certificate rotation.
pub struct LiveIdentity {
    current: Current,
    ca: Option<String>,
    database: DatabaseName,
    role: RoleName,
    protocol: Protocol,
}

impl LiveIdentity {
    pub(crate) fn config(&self) -> Result<ClientConfig> {
        let current = self.current.read().map_err(|_| fail("agent stopped"))?;
        if !current.permitted(&self.database, &self.role, self.protocol) {
            return Err(fail("agent access expired"));
        }
        let anchors = self
            .ca
            .as_ref()
            .map(|ca| {
                CertificateDer::pem_slice_iter(ca.as_bytes())
                    .collect::<std::result::Result<Vec<_>, _>>()
            })
            .transpose()
            .map_err(|_| fail("invalid gateway CA"))?;
        crate::tls::tunnel_config(current.credentials.tls.clone(), anchors)
            .map_err(|_| fail("cannot configure agent TLS"))
    }
}

pub(super) struct Open {
    pub(super) database: DatabaseName,
    pub(super) role: RoleName,
    pub(super) engine: Engine,
    pub(super) protocol: Protocol,
    pub(super) application: ApplicationName,
}

impl Open {
    pub(super) fn tunnel(
        self,
        server: &str,
        current: Current,
        endpoint: PgEndpoint,
        ca: Option<String>,
    ) -> Result<Tunnel> {
        let Open {
            database,
            role,
            engine,
            protocol,
            application,
        } = self;
        let subject = current
            .read()
            .map_err(|_| fail("agent stopped"))?
            .credentials
            .certificate
            .identity
            .sub
            .clone();
        Ok(Tunnel {
            database: database.to_string(),
            user: role.to_string(),
            engine,
            protocol,
            host: endpoint.host,
            port: endpoint.port,
            profile_server: server.to_owned(),
            subject,
            source: Source::Agent(LiveIdentity {
                current,
                ca,
                database,
                role,
                protocol,
            }),
            local_password: None,
            application,
        })
    }
}

/// Older gateways advertise just the PostgreSQL listener in the top-level fields.
pub(super) fn endpoint(
    server: &str,
    proxy: &ProxyResponse,
    protocol: Protocol,
) -> Result<(PgEndpoint, Option<String>)> {
    let (host, port, ca) = match proxy.endpoints.get(&protocol) {
        Some(e) => (e.host.clone(), e.port, e.ca.clone()),
        None if protocol == Protocol::Postgres => {
            (proxy.host.clone(), proxy.port, proxy.ca.clone())
        }
        None => return Err(fail("protocol unavailable")),
    };
    Ok((session::resolve(server, host, port)?, ca))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyle_common::api::EndpointInfo;

    #[test]
    fn only_postgres_can_fall_back_to_the_legacy_listener() {
        let server = "https://gateway.test";
        let mut proxy = ProxyResponse {
            endpoints: Default::default(),
            ssh: None,
            host: None,
            port: 5432,
            ca: Some("legacy".into()),
        };
        let (pg, ca) = endpoint(server, &proxy, Protocol::Postgres).unwrap();
        assert_eq!(
            (pg.host.as_str(), pg.port, ca.as_deref()),
            ("gateway.test", 5432, Some("legacy"))
        );
        assert!(endpoint(server, &proxy, Protocol::Mysql).is_err());

        proxy.endpoints.insert(
            Protocol::Postgres,
            EndpointInfo {
                host: Some("database.test".into()),
                port: 6432,
                ca: None,
            },
        );
        let (pg, ca) = endpoint(server, &proxy, Protocol::Postgres).unwrap();
        assert_eq!(
            (pg.host.as_str(), pg.port, ca),
            ("database.test", 6432, None)
        );
        proxy.endpoints.get_mut(&Protocol::Postgres).unwrap().port = 0;
        assert!(endpoint(server, &proxy, Protocol::Postgres).is_err());
    }
}
