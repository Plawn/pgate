//! The catalog: the databases of `pgate.databases`, each ready to be
//! connected to, with the credentials of the roles `pgated` may take there.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use pgate_common::{DatabaseName, RoleName};
use r2e::prelude::*;
use r2e::rt::TcpStream;
use r2e::rt::io::{AsyncReadExt, AsyncWriteExt};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use super::{DatabaseCa, Io, UpstreamError};
use crate::config::{DatabaseSettings, PgateSettings, UpstreamAuthMethod, UpstreamTls};
use crate::pg::tls::ALPN_POSTGRESQL;

const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

/// How `pgated` proves to a target that it may log in as a role.
///
/// One variant per method; the session code only ever sees this type, so a
/// new method (client certificates) starts here.
#[derive(Clone)]
pub enum UpstreamAuth {
    /// The target must let the role in without asking (`trust`, peer…).
    None,
    /// A password, used for SCRAM-SHA-256 only: it never crosses the wire.
    Password(Arc<str>),
    /// A certificate named after the role, signed for the session by the
    /// database CA it comes with and presented in the TLS handshake: the
    /// target answers `AuthenticationOk` without asking anything.
    Certificate(Arc<DatabaseCa>),
}

// Hand-written: a derived `Debug` would print the password.
impl fmt::Debug for UpstreamAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Password(_) => "Password(<redacted>)",
            Self::Certificate(_) => "Certificate",
        })
    }
}

struct TargetTls {
    connector: TlsConnector,
    /// Kept to build the connector of a handshake with a client certificate.
    roots: Arc<RootCertStore>,
    server_name: ServerName<'static>,
}

/// One target database, ready to be connected to.
pub struct Target {
    /// The key of `pgate.databases`, what users type.
    pub name: DatabaseName,
    host: String,
    port: u16,
    pub(super) dbname: String,
    tls: Option<TargetTls>,
    roles: BTreeMap<RoleName, UpstreamAuth>,
    connect_timeout: Duration,
    /// `Some(max)`: statements are written to the audit trail, cut at `max` bytes.
    query_log: Option<usize>,
}

impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("dbname", &self.dbname)
            .field("tls", &self.tls.is_some())
            .field("roles", &self.roles.keys())
            .finish()
    }
}

impl Target {
    /// `tls_ca_pem`: the content of `settings.tls_ca`, read by the caller.
    pub fn new(
        name: &DatabaseName,
        settings: &DatabaseSettings,
        tls_ca_pem: Option<&str>,
    ) -> Result<Self, String> {
        Self::with_database_ca(name, settings, tls_ca_pem, None)
    }

    /// [`new`](Self::new) for a target that may use `auth: cert`.
    pub fn with_database_ca(
        name: &DatabaseName,
        settings: &DatabaseSettings,
        tls_ca_pem: Option<&str>,
        database_ca: Option<Arc<DatabaseCa>>,
    ) -> Result<Self, String> {
        // `Some`: every role logs in with a certificate of this CA.
        let by_certificate = match (settings.auth, database_ca) {
            (UpstreamAuthMethod::Scram, _) => None,
            (UpstreamAuthMethod::Cert, _) if settings.tls != UpstreamTls::VerifyFull => {
                return Err(
                    "`auth: cert` needs `tls: verify-full`: the certificate is presented \
                     in the TLS handshake"
                        .into(),
                );
            }
            (UpstreamAuthMethod::Cert, None) => {
                return Err("`auth: cert` needs pgate.database_ca (cert and key)".into());
            }
            (UpstreamAuthMethod::Cert, Some(ca)) => Some(ca),
        };
        let tls = match settings.tls {
            UpstreamTls::Disable => None,
            UpstreamTls::VerifyFull => {
                let pem = tls_ca_pem.ok_or(
                    "tls_ca is not set: with `tls: verify-full` the target's certificate must \
                     chain to a CA you name",
                )?;
                let mut roots = RootCertStore::empty();
                for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                    let cert = cert.map_err(|e| format!("tls_ca: {e}"))?;
                    roots.add(cert).map_err(|e| format!("tls_ca: {e}"))?;
                }
                if roots.is_empty() {
                    return Err("tls_ca: no certificate found".into());
                }
                let roots = Arc::new(roots);
                let config = client_config(roots.clone(), None).map_err(|e| e.to_string())?;
                let server_name = ServerName::try_from(settings.host.clone())
                    .map_err(|e| format!("host `{}`: {e}", settings.host))?;
                Some(TargetTls {
                    connector: TlsConnector::from(Arc::new(config)),
                    roots,
                    server_name,
                })
            }
        };
        let roles = settings
            .roles
            .iter()
            .map(|(role, settings)| {
                let auth = match (&by_certificate, settings.password.as_deref()) {
                    (Some(_), Some(_)) => {
                        return Err(format!(
                            "roles.{role}: a password is set, and `auth: cert` uses none"
                        ));
                    }
                    (Some(ca), None) => UpstreamAuth::Certificate(ca.clone()),
                    (None, Some(password)) => UpstreamAuth::Password(password.into()),
                    (None, None) => UpstreamAuth::None,
                };
                Ok((role.clone(), auth))
            })
            .collect::<Result<_, String>>()?;
        Ok(Self {
            name: name.clone(),
            host: settings.host.clone(),
            port: settings.port,
            dbname: settings
                .dbname
                .clone()
                .unwrap_or_else(|| name.to_string()),
            tls,
            roles,
            connect_timeout: Duration::from_secs(settings.connect_timeout_secs),
            query_log: settings
                .log_queries
                .then_some(settings.log_queries_max_bytes),
        })
    }

    /// The credentials of a role `pgated` may log in as, `None` for any other.
    pub fn role(&self, role: &str) -> Option<&UpstreamAuth> {
        self.roles.get(role)
    }

    pub fn roles(&self) -> impl Iterator<Item = &RoleName> {
        self.roles.keys()
    }

    /// The longest statement text kept in the audit trail; `None`: this
    /// database's statements are not logged.
    pub fn query_log(&self) -> Option<usize> {
        self.query_log
    }

    /// Budget for [`connect`], authentication included.
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// TCP, then TLS when the target is configured for it.
    /// `certificate`: the role to present a certificate for and the CA that
    /// signs it, when the role logs in by certificate.
    pub(super) async fn open(
        &self,
        certificate: Option<(&RoleName, &DatabaseCa)>,
    ) -> Result<Box<dyn Io>, UpstreamError> {
        let mut tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(UpstreamError::Connect)?;
        // Queries are small writes waiting for an answer.
        let _ = tcp.set_nodelay(true);
        let Some(tls) = &self.tls else {
            return Ok(Box::new(tcp));
        };
        tcp.write_all(&SSL_REQUEST).await?;
        match tcp.read_u8().await? {
            b'S' => {}
            b'N' => return Err(UpstreamError::Tls("the target does not accept TLS".into())),
            _ => return Err(UpstreamError::Protocol("unexpected answer to SSLRequest")),
        }
        let connector = match certificate {
            Some((role, ca)) => {
                let config = client_config(tls.roots.clone(), Some(ca.credentials(role)?))
                    .map_err(|e| UpstreamError::Tls(e.to_string()))?;
                TlsConnector::from(Arc::new(config))
            }
            None => tls.connector.clone(),
        };
        let stream = connector
            .connect(tls.server_name.clone(), tcp)
            .await
            .map_err(|e| UpstreamError::Tls(e.to_string()))?;
        Ok(Box::new(stream))
    }
}

type ClientCertificate = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

fn client_config(
    roots: Arc<RootCertStore>,
    certificate: Option<ClientCertificate>,
) -> Result<ClientConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots);
    let mut config = match certificate {
        Some((chain, key)) => builder.with_client_auth_cert(chain, key)?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![ALPN_POSTGRESQL.to_vec()];
    Ok(config)
}

/// The targets of `pgate.databases`.
#[derive(Clone, Default)]
pub struct Targets(Arc<BTreeMap<DatabaseName, Arc<Target>>>);

impl Targets {
    pub fn new(targets: impl IntoIterator<Item = Target>) -> Self {
        Self(Arc::new(
            targets
                .into_iter()
                .map(|target| (target.name.clone(), Arc::new(target)))
                .collect(),
        ))
    }

    pub fn get(&self, name: &str) -> Option<&Arc<Target>> {
        self.0.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Target>> {
        self.0.values()
    }
}

#[producer]
pub async fn load_targets(settings: PgateSettings) -> Result<Targets, BootError> {
    let database_ca = DatabaseCa::from_settings(&settings)?;
    let mut targets = Vec::new();
    for (name, database) in &settings.databases {
        let ca = match (&database.tls, &database.tls_ca) {
            (UpstreamTls::VerifyFull, Some(path)) => Some(
                std::fs::read_to_string(path)
                    .map_err(|e| format!("pgate.databases.{name}.tls_ca {path}: {e}"))?,
            ),
            _ => None,
        };
        let target =
            Target::with_database_ca(name, database, ca.as_deref(), database_ca.clone())
                .map_err(|e| format!("pgate.databases.{name}: {e}"))?;
        targets.push(target);
    }
    Ok(Targets::new(targets))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_stay_out_of_debug_output() {
        let auth = UpstreamAuth::Password("hunter2".into());
        assert!(!format!("{auth:?}").contains("hunter2"));
    }
}
