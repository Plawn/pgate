//! A scripted stand-in for a target database, speaking just enough
//! PostgreSQL for the proxy to open a session on it, and reporting what it
//! saw.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pyle_proxy::config::{DatabaseSettings, KeyExchange, RoleSettings, UpstreamTls};
use pyle_proxy::pg::kx;
use pyle_proxy::pg::upstream::Target;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio_rustls::TlsAcceptor;

const SSL_REQUEST_CODE: u32 = 80_877_103;
pub const CANCEL_REQUEST_CODE: u32 = 80_877_102;
pub const BACKEND_PID: u32 = 4242;
pub const BACKEND_SECRET: [u8; 4] = [1, 2, 3, 4];

/// What the stand-in target does once it has read a startup message.
#[derive(Clone, Copy)]
pub enum Script {
    /// Lets the role in, then echoes every byte until the client closes.
    Echo,
    /// Refuses before authentication, the way a bad password is refused.
    RefusePassword,
    /// Lets the role in, then refuses the session.
    RefuseSession,
    /// Asks for the password in clear.
    AskCleartext,
    /// Asks for the password in clear, reports what it gets, lets the role in
    /// and echoes: a managed database taking a token.
    TakeToken,
    /// Asks for the password in clear, then refuses what it gets.
    RefuseToken,
    /// Lets the role in, then closes after the first byte it receives.
    HangUp,
    /// Lets the role in, then closes its side cleanly and reads no more.
    CloseIdle,
    /// Lets the role in, then answers its statements (`answering.rs`).
    Answer,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Startup(Vec<(String, String)>),
    Cancel(u32, Vec<u8>),
    /// What the proxy answered when asked for a password in clear.
    Password(String),
    /// The proxy closed a session that had been let in.
    Closed,
}

pub struct FakePostgres {
    pub addr: SocketAddr,
    events: UnboundedReceiver<Event>,
    /// Set when the stand-in speaks TLS.
    pub cert_pem: Option<String>,
}

impl FakePostgres {
    pub async fn start(script: Script) -> Self {
        Self::start_with(script, false).await
    }

    /// `tls`: speaks TLS, the way a target that does not know the hybrid
    /// key exchange does.
    pub async fn start_with(script: Script, tls: bool) -> Self {
        Self::start_on(script, tls.then_some(KeyExchange::Classical)).await
    }

    /// Speaks TLS, with `key_exchange` as its key exchange.
    pub async fn start_tls(script: Script, key_exchange: KeyExchange) -> Self {
        Self::start_on(script, Some(key_exchange)).await
    }

    async fn start_on(script: Script, tls: Option<KeyExchange>) -> Self {
        let (cert_pem, acceptor) = if let Some(key_exchange) = tls {
            let (cert, key) = super::server_cert();
            let config = rustls::ServerConfig::builder_with_provider(kx::provider(key_exchange))
                .with_protocol_versions(kx::versions(key_exchange))
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                    PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
                )
                .unwrap();
            (Some(cert), Some(TlsAcceptor::from(Arc::new(config))))
        } else {
            (None, None)
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (sender, events) = unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (sender, acceptor) = (sender.clone(), acceptor.clone());
                tokio::spawn(async move {
                    let Some(first) = read_first(&mut stream).await else {
                        return;
                    };
                    match acceptor {
                        Some(acceptor) => {
                            assert_eq!(first, SSL_REQUEST_CODE.to_be_bytes());
                            stream.write_all(b"S").await.unwrap();
                            let Ok(mut stream) = acceptor.accept(stream).await else {
                                return;
                            };
                            let Some(first) = read_first(&mut stream).await else {
                                return;
                            };
                            super::fake_backend::backend(stream, first, script, sender).await;
                        }
                        None => super::fake_backend::backend(stream, first, script, sender).await,
                    }
                });
            }
        });
        Self {
            addr,
            events,
            cert_pem,
        }
    }

    /// The `pyle.databases` entry pointing at this stand-in, with the roles
    /// `demo_ro` and `demo_rw`.
    pub fn target(&self, name: &str) -> Target {
        self.target_with(name, |_| {})
    }

    /// The same, with something more asked in its settings.
    pub fn target_with(&self, name: &str, change: impl FnOnce(&mut DatabaseSettings)) -> Target {
        let mut settings = DatabaseSettings::plaintext("localhost", self.addr.port());
        settings.dbname = Some("demo_on_target".into());
        settings.connect_timeout_secs = 2;
        for role in ["demo_ro", "demo_rw"] {
            let password = Some(format!("secret-of-{role}"));
            settings.roles.insert(
                pyle_common::RoleName::of(role),
                RoleSettings {
                    password: password.map(Into::into),
                    read_only: false,
                },
            );
        }
        if self.cert_pem.is_some() {
            settings.tls = UpstreamTls::VerifyFull;
        }
        change(&mut settings);
        Target::new(
            &pyle_common::DatabaseName::of(name),
            &settings,
            self.cert_pem.as_deref(),
        )
        .unwrap()
    }

    pub async fn next_event(&mut self) -> Event {
        tokio::time::timeout(Duration::from_secs(5), self.events.recv())
            .await
            .expect("the target saw nothing")
            .unwrap()
    }

    /// Nothing reached the target (after leaving it time to).
    pub async fn assert_untouched(&mut self) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(self.events.try_recv().is_err(), "the target was contacted");
    }
}

/// The body of a first message (no type byte), `None` if the peer left.
async fn read_first<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let len = stream.read_u32().await.ok()? as usize;
    let mut body = vec![0u8; len - 4];
    stream.read_exact(&mut body).await.ok()?;
    Some(body)
}

pub fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut message = vec![tag];
    message.extend(((body.len() + 4) as u32).to_be_bytes());
    message.extend(body);
    message
}
