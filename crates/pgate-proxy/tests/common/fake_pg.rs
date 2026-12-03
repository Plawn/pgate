//! A scripted stand-in for a target database, speaking just enough
//! PostgreSQL for the proxy to open a session on it, and reporting what it
//! saw.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pgate_proxy::config::{DatabaseSettings, RoleSettings, UpstreamTls};
use pgate_proxy::pg::upstream::Target;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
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

    pub async fn start_with(script: Script, tls: bool) -> Self {
        let (cert_pem, acceptor) = if tls {
            let (cert, key) = super::server_cert();
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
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
                            backend(stream, first, script, sender).await;
                        }
                        None => backend(stream, first, script, sender).await,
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

    /// The `pgate.databases` entry pointing at this stand-in, with the roles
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
            settings
                .roles
                .insert(pgate_common::RoleName::of(role), RoleSettings { password });
        }
        if self.cert_pem.is_some() {
            settings.tls = UpstreamTls::VerifyFull;
        }
        change(&mut settings);
        Target::new(
            &pgate_common::DatabaseName::of(name),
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

fn error(code: &str, text: &str) -> Vec<u8> {
    message(
        b'E',
        format!("SFATAL\0VFATAL\0C{code}\0M{text}\0\0").as_bytes(),
    )
}

async fn backend<S>(mut stream: S, first: Vec<u8>, script: Script, events: UnboundedSender<Event>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let code = u32::from_be_bytes([first[0], first[1], first[2], first[3]]);
    if code == CANCEL_REQUEST_CODE {
        let pid = u32::from_be_bytes([first[4], first[5], first[6], first[7]]);
        let _ = events.send(Event::Cancel(pid, first[8..].to_vec()));
        return;
    }
    let mut fields = first[4..]
        .split(|&b| b == 0)
        .map(|field| String::from_utf8(field.to_vec()).unwrap());
    let mut params = Vec::new();
    while let (Some(name), Some(value)) = (fields.next(), fields.next()) {
        if name.is_empty() {
            break;
        }
        params.push((name, value));
    }
    let _ = events.send(Event::Startup(params));

    let ok = message(b'R', &0u32.to_be_bytes());
    let mut key = BACKEND_PID.to_be_bytes().to_vec();
    key.extend(BACKEND_SECRET);
    let mut greeting = ok.clone();
    greeting.extend(message(b'S', b"server_version\x0017.0\0"));
    greeting.extend(message(b'K', &key));
    greeting.extend(message(b'S', b"client_encoding\0UTF8\0"));
    greeting.extend(message(b'Z', b"I"));

    match script {
        Script::RefusePassword => {
            let refusal = error(
                "28P01",
                "password authentication failed for user \"demo_ro\" from host 10.9.8.7",
            );
            let _ = stream.write_all(&refusal).await;
        }
        Script::RefuseSession => {
            let mut answer = ok;
            answer.extend(error("53300", "too many connections for role \"demo_ro\""));
            let _ = stream.write_all(&answer).await;
        }
        Script::AskCleartext => {
            let _ = stream.write_all(&message(b'R', &3u32.to_be_bytes())).await;
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
            assert!(rest.is_empty(), "the proxy sent something: {rest:?}");
        }
        Script::TakeToken | Script::RefuseToken => {
            let _ = stream.write_all(&message(b'R', &3u32.to_be_bytes())).await;
            assert_eq!(stream.read_u8().await.unwrap(), b'p');
            let len = stream.read_u32().await.unwrap() as usize;
            let mut password = vec![0u8; len - 4];
            stream.read_exact(&mut password).await.unwrap();
            assert_eq!(password.pop(), Some(0), "the password is not terminated");
            let _ = events.send(Event::Password(String::from_utf8(password).unwrap()));
            if matches!(script, Script::RefuseToken) {
                let refusal = error("28000", "PAM authentication failed for user \"demo_ro\"");
                let _ = stream.write_all(&refusal).await;
            } else {
                stream.write_all(&greeting).await.unwrap();
                echo(&mut stream).await;
                let _ = events.send(Event::Closed);
            }
        }
        Script::CloseIdle => {
            stream.write_all(&greeting).await.unwrap();
            stream.shutdown().await.unwrap();
            // Kept open: only the proxy closing ends this.
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
        }
        Script::HangUp => {
            stream.write_all(&greeting).await.unwrap();
            let _ = stream.read_u8().await;
        }
        Script::Answer => {
            stream.write_all(&greeting).await.unwrap();
            super::answering::answer(&mut stream).await;
            let _ = events.send(Event::Closed);
        }
        Script::Echo => {
            stream.write_all(&greeting).await.unwrap();
            echo(&mut stream).await;
            let _ = events.send(Event::Closed);
        }
    }
    let _ = stream.shutdown().await;
}

/// Sends back every byte until the peer closes.
async fn echo<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stream.write_all(&buffer[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
}
