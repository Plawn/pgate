//! A scripted stand-in for a target database, speaking just enough
//! PostgreSQL for the proxy to open a session on it, and reporting what it
//! saw.

mod answering;
mod fake_backend;
use std::net::SocketAddr;
use std::time::Duration;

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
    pub async fn start(script: Script, tls: Option<(String, TlsAcceptor)>) -> Self {
        let (cert_pem, acceptor) = tls.unzip();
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
                            fake_backend::backend(stream, first, script, sender).await;
                        }
                        None => fake_backend::backend(stream, first, script, sender).await,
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
