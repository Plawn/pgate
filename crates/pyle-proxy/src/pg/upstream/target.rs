//! One database of `pyle.databases`, ready to be connected to, with the
//! credentials of the roles `pyled` may take there.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use pyle_common::{DatabaseName, RoleName, StepUp};
use r2e::rt::TcpStream;
use r2e::rt::io::{AsyncReadExt, AsyncWriteExt};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use super::{DatabaseCa, Io, Issuers, PasswordSource, UpstreamAuth, UpstreamError};
use crate::config::{DatabaseSettings, KeyExchange, UpstreamTls};
use crate::pg::kx;
use crate::pg::tls::ALPN_POSTGRESQL;

pub(super) const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

struct TargetTls {
    connector: TlsConnector,
    /// Kept to build the connector of a handshake with a client certificate.
    roots: Arc<RootCertStore>,
    key_exchange: KeyExchange,
    server_name: ServerName<'static>,
}

/// One target database, ready to be connected to.
pub struct Target {
    /// The key of `pyle.databases`, what users type.
    pub name: DatabaseName,
    pub engine: pyle_common::Engine,
    pub native_port: Option<u16>,
    pub read_only_roles: Vec<RoleName>,
    host: String,
    port: u16,
    pub(crate) dbname: String,
    tls: Option<TargetTls>,
    worker: Option<super::worker::Gateway>,
    roles: BTreeMap<RoleName, UpstreamAuth>,
    connect_timeout: Duration,
    /// `Some(max)`: statements are written to the audit trail, cut at `max` bytes.
    query_log: Option<usize>,
    recorded: bool,
    pub(crate) operations: BTreeMap<RoleName, crate::pg::operation::Operation>,
    pub(crate) strict_audit: Option<pyle_audit::Destination>,
    step_up: Option<StepUp>,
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
        let issuers = Issuers {
            database_ca,
            aws: None,
        };
        Self::with_issuers(name, settings, tls_ca_pem, &issuers)
    }

    /// [`new`](Self::new) for a target that may log in without a password:
    /// `issuers` is what `pyled` holds to sign with.
    pub fn with_issuers(
        name: &DatabaseName,
        settings: &DatabaseSettings,
        tls_ca_pem: Option<&str>,
        issuers: &Issuers,
    ) -> Result<Self, String> {
        Self::with_live_issuers(name, settings, tls_ca_pem, issuers, None, None)
    }

    /// [`with_issuers`](Self::with_issuers) backed by `r2e`'s
    /// [`LiveConfigRegistry`](r2e::config::LiveConfigRegistry) for live password rotation.
    pub fn with_live_issuers(
        name: &DatabaseName,
        settings: &DatabaseSettings,
        tls_ca_pem: Option<&str>,
        issuers: &Issuers,
        live: Option<&r2e::config::LiveConfigRegistry>,
        password_keys: Option<&BTreeMap<RoleName, String>>,
    ) -> Result<Self, String> {
        if settings.engine == pyle_common::Engine::Mysql && settings.tls != UpstreamTls::VerifyFull
        {
            return Err("mysql requires tls: verify-full".into());
        }
        if settings.worker.is_some()
            && (settings.engine != pyle_common::Engine::Postgres
                || settings.tls != UpstreamTls::VerifyFull)
        {
            return Err("worker requires PostgreSQL with tls: verify-full".into());
        }
        let passwordless = issuers.passwordless(settings)?;
        if settings.strict_audit.is_some() && settings.engine != pyle_common::Engine::Postgres {
            return Err("strict_audit requires PostgreSQL frontend frames".into());
        }
        for (role, operation) in &settings.operations {
            operation.validate(role, settings)?;
        }
        let strict_audit = settings
            .strict_audit
            .as_ref()
            .map(crate::pg::strict::Settings::load)
            .transpose()?;
        if let Some(port) = settings.native_port {
            if port == 0
                || settings.engine != pyle_common::Engine::Clickhouse
                || passwordless.is_some()
            {
                return Err(
                    "native_port requires a nonzero ClickHouse port and password authentication"
                        .into(),
                );
            }
            if settings.log_queries || settings.record_sessions {
                return Err(
                    "native_port cannot provide SQL logging or recording, use ClickHouse HTTP"
                        .into(),
                );
            }
        }
        let key_exchange = settings.tls_key_exchange;
        let tls = match settings.tls {
            UpstreamTls::Disable if key_exchange == KeyExchange::RequirePq => {
                return Err(
                    "tls_key_exchange is `require-pq` and tls is `disable`: a key exchange \
                     needs TLS, set `tls: verify-full`"
                        .into(),
                );
            }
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
                let config = client_config(roots.clone(), key_exchange, None, settings.engine)
                    .map_err(|e| e.to_string())?;
                let (name_field, raw_name) = match settings.tls_server_name.as_deref() {
                    Some(name) => ("tls_server_name", name),
                    None => ("host", settings.host.as_str()),
                };
                let server_name = ServerName::try_from(raw_name.to_owned())
                    .map_err(|e| format!("{name_field} `{raw_name}`: {e}"))?;
                Some(TargetTls {
                    connector: TlsConnector::from(Arc::new(config)),
                    roots,
                    key_exchange,
                    server_name,
                })
            }
        };
        let method = settings.auth.as_str();
        let engine = settings.engine;
        let port = if settings.port == 0 {
            engine
                .default_port(engine.default_protocol(), tls.is_some())
                .ok_or("unsupported engine")?
        } else {
            settings.port
        };
        let read_only_roles = settings
            .roles
            .iter()
            .filter(|(_, r)| r.read_only)
            .map(|(n, _)| n.clone())
            .collect();
        let roles = settings
            .roles
            .iter()
            .map(|(role, settings)| {
                let auth = match (&passwordless, settings.password.as_ref()) {
                    (Some(_), Some(_)) => {
                        return Err(format!(
                            "roles.{role}: a password is set, and `auth: {method}` uses none"
                        ));
                    }
                    (Some(auth), None) => auth.clone(),
                    (None, Some(password)) => {
                        let key = password_keys
                            .and_then(|keys| keys.get(role).cloned())
                            .unwrap_or_else(|| {
                                format!("pyle.databases.{name}.roles.{role}.password")
                            });
                        let source = live
                            .map(|registry| registry.live_config::<r2e::config::SecretString>(key))
                            .filter(|handle| handle.get().is_ok())
                            .map_or_else(
                                || PasswordSource::Static(password.clone()),
                                PasswordSource::Live,
                            );
                        UpstreamAuth::Password(source)
                    }
                    (None, None) if engine != pyle_common::Engine::Postgres => {
                        return Err(format!("roles.{role}: password required"));
                    }
                    (None, None) => UpstreamAuth::None,
                };
                Ok((role.clone(), auth))
            })
            .collect::<Result<_, String>>()?;
        Ok(Self {
            worker: settings
                .worker
                .as_ref()
                .map(|route| super::worker::Gateway::bind(route, name))
                .transpose()
                .map_err(|e| format!("worker: {e}"))?,
            name: name.clone(),
            host: settings.host.clone(),
            port,
            engine,
            read_only_roles,
            native_port: settings.native_port,
            dbname: settings.dbname.clone().unwrap_or_else(|| name.to_string()),
            tls,
            roles,
            connect_timeout: Duration::from_secs(settings.connect_timeout_secs),
            query_log: settings
                .log_queries
                .then_some(settings.log_queries_max_bytes),
            recorded: settings.record_sessions,
            strict_audit,
            operations: settings.operations.clone(),
            step_up: StepUp::new(settings.require_acr.clone(), settings.max_auth_age_secs),
        })
    }

    /// Target-side requirement, checked at issuance and again at SQL startup.
    pub(crate) fn delegatable(&self, role: &RoleName) -> bool {
        self.engine == pyle_common::Engine::Postgres && self.read_only_roles.contains(role)
    }

    /// The credentials of a role `pyled` may log in as, `None` for any other.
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

    /// Whether the sessions of this database are recorded.
    pub fn recorded(&self) -> bool {
        self.recorded
    }

    /// What this database asks of the authentication behind a session;
    /// `None`: a valid certificate is enough.
    pub fn step_up(&self) -> Option<&StepUp> {
        self.step_up.as_ref()
    }

    /// What a token is signed for: the address `pyled` reaches the target at.
    pub(crate) fn endpoint(&self) -> (&str, u16) {
        (&self.host, self.port)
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
        if let Some(worker) = &self.worker {
            let link = worker.open().await.map_err(UpstreamError::Connect)?;
            return self.negotiate(link, certificate).await;
        }
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(UpstreamError::Connect)?;
        let _ = tcp.set_nodelay(true);
        if self.tls.is_none() {
            return Ok(Box::new(tcp));
        }
        self.negotiate(tcp, certificate).await
    }

    pub fn worker_address(&self) -> Option<std::net::SocketAddr> {
        self.worker.as_ref().map(|worker| worker.address)
    }

    async fn negotiate(
        &self,
        mut tcp: impl Io + 'static,
        certificate: Option<(&RoleName, &DatabaseCa)>,
    ) -> Result<Box<dyn Io>, UpstreamError> {
        tcp.write_all(&SSL_REQUEST).await?;
        match tcp.read_u8().await? {
            b'S' => {}
            b'N' => return Err(UpstreamError::Tls("the target does not accept TLS".into())),
            _ => return Err(UpstreamError::Protocol("unexpected answer to SSLRequest")),
        }
        self.upgrade(tcp, certificate).await
    }
    pub(crate) fn secure(&self) -> bool {
        self.tls.is_some()
    }
    pub(crate) async fn upgrade(
        &self,
        tcp: impl Io + 'static,
        certificate: Option<(&RoleName, &DatabaseCa)>,
    ) -> Result<Box<dyn Io>, UpstreamError> {
        let Some(tls) = &self.tls else {
            return Ok(Box::new(tcp));
        };
        let connector = match certificate {
            Some((role, ca)) => {
                let credentials = Some(ca.credentials(role)?);
                let config = client_config(
                    tls.roots.clone(),
                    tls.key_exchange,
                    credentials,
                    self.engine,
                )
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
    key_exchange: KeyExchange,
    certificate: Option<ClientCertificate>,
    engine: pyle_common::Engine,
) -> Result<ClientConfig, rustls::Error> {
    let builder = ClientConfig::builder_with_provider(kx::provider(key_exchange))
        .with_protocol_versions(kx::versions(key_exchange))?
        .with_root_certificates(roots);
    let mut config = match certificate {
        Some((chain, key)) => builder.with_client_auth_cert(chain, key)?,
        None => builder.with_no_client_auth(),
    };
    if engine == pyle_common::Engine::Postgres {
        config.alpn_protocols = vec![ALPN_POSTGRESQL.to_vec()];
    }
    Ok(config)
}
