//! A `pg::session::run` server on loopback and the client side of the
//! PostgreSQL startup, for the tests of the PostgreSQL port.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use pgate_common::Identity;
use pgate_proxy::ca::UserCa;
use pgate_proxy::config::ListenerSettings;
use pgate_proxy::locks::Locks;
use pgate_proxy::pg::session::{self, SessionContext};
use pgate_proxy::pg::tls::PgTls;
use pgate_proxy::pg::upstream::Targets;
use pgate_proxy::policy::Policy;
use pgate_proxy::recording::Recordings;
use pgate_proxy::sessions::Sessions;
use r2e::rt::CancelToken;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

pub const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
pub const GSSENC_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30];

pub struct Server {
    pub addr: SocketAddr,
    pub server_cert: String,
    pub ca: UserCa,
    pub locks: Locks,
    pub sessions: Sessions,
    pub context: Arc<SessionContext>,
    pub shutdown: CancelToken,
}

impl Server {
    pub async fn start() -> Self {
        Self::start_with(ListenerSettings::default()).await
    }

    pub async fn start_with(settings: ListenerSettings) -> Self {
        Self::start_full(settings, Targets::default(), Policy::default()).await
    }

    /// With databases behind it, and a policy saying who may use them.
    pub async fn start_full(settings: ListenerSettings, targets: Targets, policy: Policy) -> Self {
        let (locks, sessions) = (Locks::default(), Sessions::default());
        Self::start_on(settings, targets, policy, locks, sessions).await
    }

    /// With the locks and the sessions of the caller: the ones of a state
    /// store, to be one instance among several.
    pub async fn start_on(
        settings: ListenerSettings,
        targets: Targets,
        policy: Policy,
        locks: Locks,
        sessions: Sessions,
    ) -> Self {
        let recordings = Recordings::none();
        Self::start_recording(settings, targets, policy, locks, sessions, recordings).await
    }

    /// With an archive for the sessions of the databases that are recorded.
    pub async fn start_recording(
        settings: ListenerSettings,
        targets: Targets,
        policy: Policy,
        locks: Locks,
        sessions: Sessions,
        recordings: Recordings,
    ) -> Self {
        let (server_cert, server_key) = super::server_cert();
        let tls = PgTls::from_pem(&server_cert, &server_key).unwrap();
        let ca = super::user_ca();
        let context = Arc::new(
            SessionContext::new(
                tls,
                ca.clone(),
                locks.clone(),
                targets,
                policy,
                sessions.clone(),
                &settings,
            )
            .with_recordings(recordings),
        );
        let shutdown = CancelToken::new();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accept_context, accept_shutdown) = (context.clone(), shutdown.clone());
        tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                tokio::spawn(session::run(
                    accept_context.clone(),
                    stream,
                    peer,
                    accept_shutdown.clone(),
                ));
            }
        });
        Self {
            addr,
            server_cert,
            ca,
            locks,
            sessions,
            context,
            shutdown,
        }
    }

    /// A user certificate of this server's CA, and its key.
    pub fn login(&self, identity: &Identity) -> ClientCert {
        ClientCert::issue(&self.ca, identity, SystemTime::now())
    }

    pub async fn tcp(&self) -> TcpStream {
        TcpStream::connect(self.addr).await.unwrap()
    }

    /// The path every libpq takes: `SSLRequest`, `S`, TLS.
    pub async fn tls(&self, cert: Option<&ClientCert>) -> TlsStream<TcpStream> {
        let mut tcp = self.tcp().await;
        tcp.write_all(&SSL_REQUEST).await.unwrap();
        assert_eq!(tcp.read_u8().await.unwrap(), b'S');
        self.tls_over(tcp, cert, true).await.unwrap()
    }

    pub async fn tls_over(
        &self,
        tcp: TcpStream,
        cert: Option<&ClientCert>,
        alpn: bool,
    ) -> std::io::Result<TlsStream<TcpStream>> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(self.server_cert.as_bytes()).unwrap())
            .unwrap();
        let builder =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots);
        let mut config = match cert {
            Some(cert) => builder
                .with_client_auth_cert(
                    vec![CertificateDer::from_pem_slice(cert.cert_pem.as_bytes()).unwrap()],
                    PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes()).unwrap(),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        if alpn {
            config.alpn_protocols = vec![b"postgresql".to_vec()];
        }
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
    }
}

pub struct ClientCert {
    pub cert_pem: String,
    pub key_pem: String,
}

impl ClientCert {
    /// Valid for one hour from `issued_at`.
    pub fn issue(ca: &UserCa, identity: &Identity, issued_at: SystemTime) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let csr = rcgen::CertificateParams::default()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap();
        let issued = ca
            .authority()
            .sign_csr_at(&csr, identity, Duration::from_secs(3600), issued_at)
            .unwrap();
        Self {
            cert_pem: issued.pem,
            key_pem: key.serialize_pem(),
        }
    }
}

pub fn alice() -> Identity {
    Identity::of("sub-alice", "alice", vec!["db-app-read".to_owned()])
}

pub fn startup_message(params: &[(&str, &str)]) -> Vec<u8> {
    let mut body = 196_608u32.to_be_bytes().to_vec();
    for (name, value) in params {
        body.extend(name.bytes());
        body.push(0);
        body.extend(value.bytes());
        body.push(0);
    }
    body.push(0);
    let mut message = ((body.len() + 4) as u32).to_be_bytes().to_vec();
    message.extend(body);
    message
}

/// What the server answered before closing.
#[derive(Debug)]
pub struct Refusal {
    pub code: String,
    pub message: String,
    pub detail: Option<String>,
    pub hint: Option<String>,
}

/// Reads one `ErrorResponse`, then expects the server to close.
pub async fn read_refusal<S: AsyncRead + Unpin>(stream: &mut S) -> Refusal {
    assert_eq!(
        stream.read_u8().await.unwrap(),
        b'E',
        "not an ErrorResponse"
    );
    let len = stream.read_u32().await.unwrap() as usize;
    let mut body = vec![0u8; len - 4];
    stream.read_exact(&mut body).await.unwrap();
    let field = |tag: u8| {
        body.split(|&b| b == 0)
            .find(|field| field.first() == Some(&tag))
            .map(|field| String::from_utf8(field[1..].to_vec()).unwrap())
    };
    assert_eq!(field(b'S').as_deref(), Some("FATAL"));
    assert_eq!(field(b'V').as_deref(), Some("FATAL"));
    let refusal = Refusal {
        code: field(b'C').unwrap(),
        message: field(b'M').unwrap(),
        detail: field(b'D'),
        hint: field(b'H'),
    };
    assert_closed(stream).await;
    refusal
}

/// The server closed the connection (cleanly or not) without sending more.
pub async fn assert_closed<S: AsyncRead + Unpin>(stream: &mut S) {
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    let _ = read.expect("the server did not close the connection");
    assert!(rest.is_empty(), "unexpected bytes: {rest:?}");
}

pub async fn connect_as<S>(stream: &mut S, user: &str, database: &str) -> Refusal
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(&startup_message(&[("user", user), ("database", database)]))
        .await
        .unwrap();
    read_refusal(stream).await
}

impl Refusal {
    /// The client was authenticated and then told the policy says no: with no
    /// database behind the server, that is as far as a session can go.
    pub fn is_denial(&self) -> bool {
        self.code == "28000" && self.message.contains("is not allowed to connect")
    }
}

/// One backend message: its type byte and its body.
pub async fn read_message<S: AsyncRead + Unpin>(stream: &mut S) -> (u8, Vec<u8>) {
    let tag = stream.read_u8().await.unwrap();
    let len = stream.read_u32().await.unwrap() as usize;
    let mut body = vec![0u8; len - 4];
    stream.read_exact(&mut body).await.unwrap();
    (tag, body)
}
