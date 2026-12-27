//! The local tunnel of `pyle db proxy`.
//!
//! A client that knows nothing of pyle (DBeaver, DataGrip, an application)
//! connects here on a local socket using its usual protocol. For each connection the tunnel opens
//! its own TLS connection to pyled, presents the certificate of the login,
//! and relays. The client speaks to the target database as if it were local.
//!
//! The database and the role are those of the command line: the startup
//! message of the client is rewritten, so the tunnel is no wider than what
//! `pyle db proxy` was asked for.
//!
//! The certificate is read again for each connection. A `pyle login` in
//! another terminal renews it without restarting the tunnel, and a `pyle
//! logout` closes the door for new connections.

mod adapters;
mod application;
pub use adapters::Connection;
use pyle_common::Engine;
mod listen;
mod startup;

pub use self::application::ApplicationName;
pub use self::listen::{Listening, run, runtime};
use self::startup::*;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::store::ProfileDir;
use crate::unix_secs;

use db_protocol::postgres::*;
/// Same bound as pyled.
const MAX_STARTUP_LEN: usize = 10_000;

/// A local client that says nothing is not kept.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const INVALID_AUTHORIZATION: &str = "28000";
const CONNECTION_FAILURE: &str = "08006";
const PROTOCOL_VIOLATION: &str = "08P01";
/// Not sent to anyone: the client is no longer there.
const GONE: &str = "08003";

/// A standalone login reads its current generation from disk. The daemon
/// supplies a live signing identity and trust roots without any profile files.
pub enum Source {
    Saved(ProfileDir),
    Agent(crate::broker::LiveIdentity),
}
impl From<ProfileDir> for Source {
    fn from(dir: ProfileDir) -> Self {
        Self::Saved(dir)
    }
}

pub struct Tunnel {
    pub protocol: pyle_common::Protocol,
    pub profile_server: String,
    pub subject: pyle_common::Sub,
    pub engine: Engine,
    pub local_password: Option<secrecy::SecretString>,
    pub source: Source,
    /// The data listener of pyled.
    pub host: String,
    pub port: u16,
    pub database: String,
    pub user: String,
    /// Put before the `application_name` of each client.
    pub application: ApplicationName,
}

impl Tunnel {
    /// Relays one local client, over TCP or in memory (`pyle db query`).
    /// A refusal is said to the client, then returned.
    pub async fn serve<S>(&self, mut local: S) -> Result<(), Refusal>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if !self.engine.protocols().contains(&self.protocol) {
            return Err(Refusal::new(CONNECTION_FAILURE, "protocol/engine mismatch"));
        }
        if self.protocol == pyle_common::Protocol::ClickhouseNative {
            return self.native(local).await.map_err(|_| {
                Refusal::new(CONNECTION_FAILURE, "ClickHouse Native connection failed")
            });
        }
        match self.engine {
            Engine::Clickhouse => return self.http(local).await,
            Engine::Doris | Engine::Mysql => {
                return self
                    .mysql(local)
                    .await
                    .map_err(|_| Refusal::new(CONNECTION_FAILURE, "MySQL connection failed"));
            }
            Engine::Postgres => {}
            _ => return Err(Refusal::new(CONNECTION_FAILURE, "unsupported pyle engine")),
        }
        let first = match timeout(STARTUP_TIMEOUT, read_first(&mut local)).await {
            Ok(Ok(first)) => first,
            // A driver that wanted TLS and left, a port probe: nobody to tell.
            Ok(Err(refusal)) if refusal.code == GONE => return Ok(()),
            Ok(Err(refusal)) => {
                let _ = local.write_all(&refusal.encode()).await;
                return Err(refusal);
            }
            // A client that connected and stays silent.
            Err(_) => return Ok(()),
        };
        match first {
            First::Startup(startup) => {
                if let Some(password) = &self.local_password {
                    let ok = timeout(
                        STARTUP_TIMEOUT,
                        adapters::postgres_auth(
                            &mut local,
                            secrecy::ExposeSecret::expose_secret(password),
                        ),
                    )
                    .await;
                    if !matches!(ok, Ok(Ok(()))) {
                        return Err(Refusal::new(
                            INVALID_AUTHORIZATION,
                            "invalid local credential",
                        ));
                    }
                }
                let mut upstream = match self.connect().await {
                    Ok(upstream) => upstream,
                    Err(refusal) => {
                        let _ = local.write_all(&refusal.encode()).await;
                        let _ = local.shutdown().await;
                        return Err(refusal);
                    }
                };
                let message = startup.encode_as(&self.user, &self.database, &self.application);
                if upstream.write_all(&message).await.is_ok() {
                    // Either side hanging up ends the session; that is not an
                    // error worth a line.
                    let _ = tokio::io::copy_bidirectional(&mut local, &mut upstream).await;
                }
                Ok(())
            }
            // A cancel request gets no answer, whatever happens to it.
            First::Cancel(message) => {
                let mut upstream = self.connect().await?;
                let sent = async {
                    upstream.write_all(&message).await?;
                    upstream.flush().await?;
                    // pyled closes once it has dealt with it.
                    upstream.read(&mut [0u8; 1]).await
                };
                let _ = timeout(CONNECT_TIMEOUT, sent).await;
                Ok(())
            }
        }
    }

    /// A TLS connection to pyled carrying the current certificate.
    async fn connect(&self) -> Result<TlsStream<TcpStream>, Refusal> {
        let config = self.client_config().await?;
        let (host, port) = (self.host.as_str(), self.port);
        let unreachable =
            |why: String| Refusal::new(CONNECTION_FAILURE, format!("cannot reach pyled: {why}"));

        let attempt = async {
            let mut tcp = TcpStream::connect((host, port))
                .await
                .map_err(|e| unreachable(format!("{host}:{port}: {e}")))?;
            let _ = tcp.set_nodelay(true);

            let mut request = 8u32.to_be_bytes().to_vec();
            request.extend(SSL_REQUEST.to_be_bytes());
            let mut answer = [0u8; 1];
            let negotiated = async {
                tcp.write_all(&request).await?;
                tcp.read_exact(&mut answer).await
            };
            negotiated
                .await
                .map_err(|e| unreachable(format!("{host}:{port}: {e}")))?;
            if answer != *b"S" {
                return Err(unreachable(format!(
                    "{host}:{port} does not offer TLS; is it the PostgreSQL port of pyled?"
                )));
            }

            let name = ServerName::try_from(host.to_owned())
                .map_err(|_| unreachable(format!("`{host}` is not a host name")))?;
            TlsConnector::from(Arc::new(config))
                .connect(name, tcp)
                .await
                .map_err(|e| {
                    unreachable(format!(
                        "TLS with {host}:{port} failed ({e}). If the certificate of the \
                         server changed, `pyle login` fetches the new one"
                    ))
                })
        };
        match timeout(CONNECT_TIMEOUT, attempt).await {
            Ok(connected) => connected,
            Err(_) => Err(unreachable(format!("{host}:{port} did not answer in time"))),
        }
    }

    /// The TLS setup of one connection, from what the profile holds now.
    async fn client_config(&self) -> Result<ClientConfig, Refusal> {
        let login = |what: String| Refusal::new(INVALID_AUTHORIZATION, what);
        let dir = match &self.source {
            Source::Saved(dir) => dir,
            Source::Agent(identity) => return identity.config().map_err(|e| login(e.to_string())),
        };
        let profile = dir
            .load()
            .map_err(|e| login(e.to_string()))?
            .ok_or_else(|| login("not logged in to pyle any more: run `pyle login`".into()))?;
        if profile.server != self.profile_server || profile.identity.sub != self.subject {
            return Err(login("profile changed identity or server".into()));
        }
        if profile.not_after <= unix_secs(SystemTime::now()) {
            return Err(login(
                "your pyle certificate has expired: run `pyle login` (the tunnel can stay open)"
                    .into(),
            ));
        }
        let unreadable = |path: std::path::PathBuf, e: rustls::pki_types::pem::Error| {
            login(format!(
                "cannot read {}: {e}; run `pyle login`",
                path.display()
            ))
        };
        let tls =
            |e: rustls::Error| Refusal::new(CONNECTION_FAILURE, format!("cannot set up TLS: {e}"));
        crate::enterprise::policy()
            .and_then(|p| {
                p.check(
                    profile.key_store,
                    profile.token_store == crate::store::TokenStore::File,
                )
            })
            .map_err(|e| login(e.to_string()))?;
        let private = if profile.key_store != crate::store::KeyStore::File {
            crate::agent::identity(dir, &profile)
                .await
                .map_err(|e| login(e.to_string()))?
        } else {
            let cert_path = dir.cert_path(&profile);
            let key_path = dir.key_path(&profile);
            let certificates = CertificateDer::pem_file_iter(&cert_path)
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                .map_err(|e| unreadable(cert_path, e))?;
            let key =
                PrivateKeyDer::from_pem_file(&key_path).map_err(|e| unreadable(key_path, e))?;

            Arc::new(
                rustls::sign::CertifiedKey::from_der(certificates, key, &crate::tls::provider())
                    .map_err(tls)?,
            )
        };
        let builder = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(tls)?;
        let builder = match dir.endpoint_ca(&profile, self.protocol) {
            Some(path) => {
                let mut roots = RootCertStore::empty();
                let anchors = CertificateDer::pem_file_iter(&path)
                    .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                    .map_err(|e| unreadable(path.clone(), e))?;
                for anchor in anchors {
                    roots.add(anchor).map_err(tls)?;
                }
                builder.with_root_certificates(roots)
            }
            None => builder.with_platform_verifier().map_err(tls)?,
        };
        Ok(builder
            .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(private))))
    }
}

#[cfg(test)]
mod tests;
