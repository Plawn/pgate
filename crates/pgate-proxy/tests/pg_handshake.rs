//! The PostgreSQL port up to the authorization step: real TLS clients over
//! loopback against `pg::session::run`, the function the listener runs for
//! every connection. (`#[r2e::test]` boots do not bind the port; the real
//! binary is covered by `smoke.rs`.)

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use pgate_common::Identity;
use pgate_proxy::ca::UserCa;
use pgate_proxy::config::ListenerSettings;
use pgate_proxy::locks::Locks;
use pgate_proxy::pg::session::{self, SessionContext};
use pgate_proxy::pg::tls::PgTls;
use r2e::rt::CancelToken;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
const GSSENC_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30];

struct Server {
    addr: SocketAddr,
    server_cert: String,
    ca: UserCa,
    locks: Locks,
    context: Arc<SessionContext>,
    shutdown: CancelToken,
}

impl Server {
    async fn start() -> Self {
        Self::start_with(ListenerSettings::default()).await
    }

    async fn start_with(settings: ListenerSettings) -> Self {
        let (server_cert, server_key) = common::server_cert();
        let tls = PgTls::from_pem(&server_cert, &server_key).unwrap();
        let (ca, locks) = (common::user_ca(), Locks::default());
        let context = Arc::new(SessionContext::new(
            tls,
            ca.clone(),
            locks.clone(),
            &settings,
        ));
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
            context,
            shutdown,
        }
    }

    /// A user certificate of this server's CA, and its key.
    fn login(&self, identity: &Identity) -> ClientCert {
        ClientCert::issue(&self.ca, identity, SystemTime::now())
    }

    async fn tcp(&self) -> TcpStream {
        TcpStream::connect(self.addr).await.unwrap()
    }

    /// The path every libpq takes: `SSLRequest`, `S`, TLS.
    async fn tls(&self, cert: Option<&ClientCert>) -> TlsStream<TcpStream> {
        let mut tcp = self.tcp().await;
        tcp.write_all(&SSL_REQUEST).await.unwrap();
        assert_eq!(tcp.read_u8().await.unwrap(), b'S');
        self.tls_over(tcp, cert, true).await.unwrap()
    }

    async fn tls_over(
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

struct ClientCert {
    cert_pem: String,
    key_pem: String,
}

impl ClientCert {
    /// Valid for one hour from `issued_at`.
    fn issue(ca: &UserCa, identity: &Identity, issued_at: SystemTime) -> Self {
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

fn alice() -> Identity {
    Identity::new("sub-alice", "alice", vec!["db-app-read".to_owned()])
}

fn startup_message(params: &[(&str, &str)]) -> Vec<u8> {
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
struct Refusal {
    code: String,
    message: String,
    hint: Option<String>,
}

/// Reads one `ErrorResponse`, then expects the server to close.
async fn read_refusal<S: AsyncRead + Unpin>(stream: &mut S) -> Refusal {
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
        hint: field(b'H'),
    };
    assert_closed(stream).await;
    refusal
}

/// The server closed the connection (cleanly or not) without sending more.
async fn assert_closed<S: AsyncRead + Unpin>(stream: &mut S) {
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    let _ = read.expect("the server did not close the connection");
    assert!(rest.is_empty(), "unexpected bytes: {rest:?}");
}

async fn connect_as<S>(stream: &mut S, user: &str, database: &str) -> Refusal
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(&startup_message(&[("user", user), ("database", database)]))
        .await
        .unwrap();
    read_refusal(stream).await
}

#[tokio::test]
async fn a_valid_certificate_reaches_the_authorization_step() {
    let server = Server::start().await;
    let mut stream = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;

    // Past authentication: the answer names the identity of the certificate,
    // not the role of the startup message.
    assert_eq!(refusal.code, "0A000", "{refusal:?}");
    assert!(
        refusal.message.contains("authenticated as alice"),
        "{refusal:?}"
    );
    assert!(refusal.message.contains("\"app\""), "{refusal:?}");
    assert!(refusal.message.contains("\"app_ro\""), "{refusal:?}");
    // The slot is given back once the server is done with the connection.
    for _ in 0..100 {
        if server.context.active_sessions() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the session slot was not released");
}

#[tokio::test]
async fn no_client_certificate_is_refused_with_a_readable_error() {
    let server = Server::start().await;
    let mut stream = server.tls(None).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(
        refusal.message.contains("client certificate is required"),
        "{refusal:?}"
    );
    assert!(refusal.hint.unwrap().contains("pgate login"));
}

#[tokio::test]
async fn an_expired_certificate_is_refused_and_says_to_log_in_again() {
    let server = Server::start().await;
    let two_hours_ago = SystemTime::now() - Duration::from_secs(7200);
    let expired = ClientCert::issue(&server.ca, &alice(), two_hours_ago);
    let mut stream = server.tls(Some(&expired)).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(refusal.message.contains("expired"), "{refusal:?}");
    assert!(refusal.hint.unwrap().contains("pgate login"));
}

#[tokio::test]
async fn a_certificate_from_the_future_is_refused() {
    let server = Server::start().await;
    let tomorrow = SystemTime::now() + Duration::from_secs(24 * 3600);
    let early = ClientCert::issue(&server.ca, &alice(), tomorrow);
    let mut stream = server.tls(Some(&early)).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(refusal.message.contains("not valid yet"), "{refusal:?}");
}

#[tokio::test]
async fn a_certificate_of_another_ca_is_refused() {
    let server = Server::start().await;
    let forged = ClientCert::issue(&common::user_ca(), &alice(), SystemTime::now());
    let mut stream = server.tls(Some(&forged)).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(
        refusal.message.contains("not issued by this pgate"),
        "{refusal:?}"
    );

    // Neither is a certificate that is no user certificate at all.
    let (cert_pem, key_pem) = common::server_cert();
    let mut stream = server.tls(Some(&ClientCert { cert_pem, key_pem })).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
}

#[tokio::test]
async fn a_locked_identity_is_refused() {
    let server = Server::start().await;
    let cert = server.login(&alice());
    server.locks.lock("sub-alice");
    let mut stream = server.tls(Some(&cert)).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(refusal.message.contains("locked"), "{refusal:?}");

    server.locks.unlock("sub-alice");
    let mut stream = server.tls(Some(&cert)).await;
    assert_eq!(connect_as(&mut stream, "app_ro", "app").await.code, "0A000");
}

#[tokio::test]
async fn plaintext_is_refused_with_a_readable_error() {
    let server = Server::start().await;
    let mut tcp = server.tcp().await;
    let refusal = connect_as(&mut tcp, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(refusal.message.contains("TLS"), "{refusal:?}");
}

#[tokio::test]
async fn gss_encryption_is_declined_then_tls_goes_on() {
    let server = Server::start().await;
    let mut tcp = server.tcp().await;
    tcp.write_all(&GSSENC_REQUEST).await.unwrap();
    assert_eq!(tcp.read_u8().await.unwrap(), b'N');
    tcp.write_all(&SSL_REQUEST).await.unwrap();
    assert_eq!(tcp.read_u8().await.unwrap(), b'S');
    let cert = server.login(&alice());
    let mut stream = server.tls_over(tcp, Some(&cert), true).await.unwrap();
    assert_eq!(connect_as(&mut stream, "app_ro", "app").await.code, "0A000");

    // Asking twice is a protocol violation, not a loop.
    let mut tcp = server.tcp().await;
    tcp.write_all(&GSSENC_REQUEST).await.unwrap();
    assert_eq!(tcp.read_u8().await.unwrap(), b'N');
    tcp.write_all(&GSSENC_REQUEST).await.unwrap();
    assert_eq!(read_refusal(&mut tcp).await.code, "08P01");
}

#[tokio::test]
async fn direct_tls_needs_the_postgresql_alpn() {
    let server = Server::start().await;
    let cert = server.login(&alice());

    // PostgreSQL 17 `sslnegotiation=direct`: TLS from the first byte.
    let mut stream = server
        .tls_over(server.tcp().await, Some(&cert), true)
        .await
        .unwrap();
    assert_eq!(connect_as(&mut stream, "app_ro", "app").await.code, "0A000");

    // Without ALPN the connection is closed before any PostgreSQL message.
    if let Ok(mut stream) = server
        .tls_over(server.tcp().await, Some(&cert), false)
        .await
    {
        let _ = stream
            .write_all(&startup_message(&[("user", "app_ro")]))
            .await;
        assert_closed(&mut stream).await;
    }
}

#[tokio::test]
async fn malformed_startups_are_refused() {
    let server = Server::start().await;
    let cert = server.login(&alice());

    // A length no startup packet can have, in clear.
    let mut tcp = server.tcp().await;
    tcp.write_all(&[0, 0, 0, 4]).await.unwrap();
    assert_eq!(read_refusal(&mut tcp).await.code, "08P01");

    // No user, inside TLS.
    let mut stream = server.tls(Some(&cert)).await;
    stream
        .write_all(&startup_message(&[("database", "app")]))
        .await
        .unwrap();
    assert_eq!(read_refusal(&mut stream).await.code, "08P01");

    // A second SSLRequest inside TLS.
    let mut stream = server.tls(Some(&cert)).await;
    stream.write_all(&SSL_REQUEST).await.unwrap();
    assert_eq!(read_refusal(&mut stream).await.code, "08P01");

    // Protocol 2.
    let mut stream = server.tls(Some(&cert)).await;
    stream.write_all(&[0, 0, 0, 8, 0, 2, 0, 0]).await.unwrap();
    assert_eq!(read_refusal(&mut stream).await.code, "0A000");
}

#[tokio::test]
async fn a_cancel_request_gets_no_answer() {
    let server = Server::start().await;
    let mut tcp = server.tcp().await;
    let mut cancel = vec![0, 0, 0, 16, 0x04, 0xd2, 0x16, 0x2e];
    cancel.extend(42u32.to_be_bytes());
    cancel.extend(7u32.to_be_bytes());
    tcp.write_all(&cancel).await.unwrap();
    assert_closed(&mut tcp).await;
}

#[tokio::test]
async fn sessions_over_the_limit_are_told_so() {
    let server = Server::start_with(ListenerSettings {
        max_sessions: 0,
        ..ListenerSettings::default()
    })
    .await;
    let mut stream = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "53300", "{refusal:?}");

    // The limit is no way around authentication.
    let mut stream = server.tls(None).await;
    assert_eq!(connect_as(&mut stream, "app_ro", "app").await.code, "28000");
}

#[tokio::test]
async fn a_silent_client_is_dropped_after_the_handshake_timeout() {
    let server = Server::start_with(ListenerSettings {
        handshake_timeout_secs: 1,
        ..ListenerSettings::default()
    })
    .await;
    let started = std::time::Instant::now();

    // Silent from the start, and silent once TLS is up.
    let mut idle = server.tcp().await;
    let mut idle_tls = server.tls(Some(&server.login(&alice()))).await;
    assert_closed(&mut idle).await;
    assert_closed(&mut idle_tls).await;
    assert!(started.elapsed() >= Duration::from_millis(900));
}

#[tokio::test]
async fn shutdown_drops_connections_still_in_their_handshake() {
    let server = Server::start().await;
    let mut idle = server.tcp().await;
    // Let the server accept it before the shutdown fires.
    tokio::time::sleep(Duration::from_millis(100)).await;
    server.shutdown.cancel();
    assert_closed(&mut idle).await;
}
