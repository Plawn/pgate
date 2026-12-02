//! The local tunnel of `pgate db proxy`.
//!
//! A client that knows nothing of pgate (DBeaver, DataGrip, an application)
//! connects here in plain PostgreSQL. For each connection the tunnel opens
//! its own TLS connection to pgated, presents the certificate of the login,
//! and relays. The client speaks to the target database as if it were local.
//!
//! The database and the role are those of the command line: the startup
//! message of the client is rewritten, so the tunnel is no wider than what
//! `pgate db proxy` was asked for.
//!
//! The certificate is read again for each connection. A `pgate login` in
//! another terminal renews it without restarting the tunnel, and a `pgate
//! logout` closes the door for new connections.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::commands::unix_secs;
use crate::error::{Result, fail};
use crate::store::ProfileDir;

const SSL_REQUEST: u32 = 80_877_103;
const GSSENC_REQUEST: u32 = 80_877_104;
const CANCEL_REQUEST: u32 = 80_877_102;
/// Same bound as pgated.
const MAX_STARTUP_LEN: usize = 10_000;

/// A local client that says nothing is not kept.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const INVALID_AUTHORIZATION: &str = "28000";
const CONNECTION_FAILURE: &str = "08006";
const PROTOCOL_VIOLATION: &str = "08P01";
/// Not sent to anyone: the client is no longer there.
const GONE: &str = "08003";

pub struct Tunnel {
    pub dir: ProfileDir,
    /// The PostgreSQL port of pgated.
    pub host: String,
    pub port: u16,
    pub database: String,
    pub user: String,
}

/// Listens on `bind` and relays until the process is interrupted.
/// `announce` is called once the port is open, with its address.
pub fn run(tunnel: Tunnel, bind: SocketAddr, announce: impl FnOnce(SocketAddr)) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| fail(format!("cannot start the tunnel: {e}")))?;
    runtime.block_on(async {
        let listener = TcpListener::bind(bind).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::AddrInUse {
                fail(format!(
                    "{bind} is already in use: pick another port with --port"
                ))
            } else {
                fail(format!("cannot listen on {bind}: {e}"))
            }
        })?;
        let local = listener
            .local_addr()
            .map_err(|e| fail(format!("cannot listen on {bind}: {e}")))?;
        announce(local);

        let tunnel = Arc::new(tunnel);
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    // Out of file descriptors, typically: let some close.
                    eprintln!("pgate: cannot accept a connection: {error}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            let tunnel = tunnel.clone();
            tokio::spawn(async move {
                if let Err(refusal) = tunnel.serve(stream).await {
                    eprintln!("pgate: connection from {peer}: {}", refusal.message);
                }
            });
        }
    })
}

/// Why a local connection got nowhere: said to the client as a PostgreSQL
/// error, and to the terminal of the tunnel.
#[derive(Debug)]
struct Refusal {
    code: &'static str,
    message: String,
}

impl Refusal {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// An `ErrorResponse`, as a server refusing the connection sends it.
    fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        for (field, value) in [
            (b'S', "FATAL"),
            (b'V', "FATAL"),
            (b'C', self.code),
            (b'M', self.message.as_str()),
        ] {
            body.push(field);
            body.extend(value.bytes().filter(|byte| *byte != 0));
            body.push(0);
        }
        body.push(0);
        let mut message = vec![b'E'];
        message.extend(((body.len() + 4) as u32).to_be_bytes());
        message.extend(body);
        message
    }
}

enum First {
    Startup(Startup),
    /// A `CancelRequest`, whole.
    Cancel(Vec<u8>),
}

#[derive(Debug, PartialEq, Eq)]
struct Startup {
    protocol: u32,
    parameters: Vec<(String, String)>,
}

impl Startup {
    /// The message, with `user` and `database` replaced. Everything else the
    /// client asked for (`application_name`, `options`, …) is kept.
    fn encode_as(&self, user: &str, database: &str) -> Vec<u8> {
        let mut body = self.protocol.to_be_bytes().to_vec();
        let forced = [("user", user), ("database", database)];
        let kept = self
            .parameters
            .iter()
            .filter(|(name, _)| name != "user" && name != "database")
            .map(|(name, value)| (name.as_str(), value.as_str()));
        for (name, value) in forced.into_iter().chain(kept) {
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
}

fn parse_startup(body: &[u8]) -> Option<Startup> {
    let protocol = u32::from_be_bytes(body.get(..4)?.try_into().ok()?);
    if protocol >> 16 != 3 {
        return None;
    }
    // `name\0value\0` pairs, then one more `\0`.
    let pairs = body[4..].strip_suffix(&[0])?;
    let mut parameters = Vec::new();
    if !pairs.is_empty() {
        let words: Vec<&[u8]> = pairs.strip_suffix(&[0])?.split(|byte| *byte == 0).collect();
        for pair in words.chunks(2) {
            let [name, value] = pair else { return None };
            if name.is_empty() {
                return None;
            }
            parameters.push((
                String::from_utf8(name.to_vec()).ok()?,
                String::from_utf8(value.to_vec()).ok()?,
            ));
        }
    }
    Some(Startup {
        protocol,
        parameters,
    })
}

/// Reads up to the startup message, answering "no" to the offers of
/// encryption: on the loopback there is nobody to hide from, and the
/// tunnel has no certificate a client would trust.
async fn read_first<S>(stream: &mut S) -> std::result::Result<First, Refusal>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let gone = |_| Refusal::new(GONE, "the client closed before its startup");
    loop {
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).await.map_err(gone)?;
        let length = u32::from_be_bytes(header) as usize;
        if !(8..=MAX_STARTUP_LEN).contains(&length) {
            return Err(Refusal::new(
                PROTOCOL_VIOLATION,
                "this is not a PostgreSQL client",
            ));
        }
        let mut body = vec![0u8; length - 4];
        stream.read_exact(&mut body).await.map_err(gone)?;
        match u32::from_be_bytes([body[0], body[1], body[2], body[3]]) {
            SSL_REQUEST | GSSENC_REQUEST => stream.write_all(b"N").await.map_err(gone)?,
            CANCEL_REQUEST => {
                let mut message = header.to_vec();
                message.extend(body);
                return Ok(First::Cancel(message));
            }
            _ => {
                return parse_startup(&body).map(First::Startup).ok_or_else(|| {
                    Refusal::new(PROTOCOL_VIOLATION, "unsupported PostgreSQL startup message")
                });
            }
        }
    }
}

impl Tunnel {
    async fn serve(&self, mut local: TcpStream) -> std::result::Result<(), Refusal> {
        let _ = local.set_nodelay(true);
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
                let mut upstream = match self.connect().await {
                    Ok(upstream) => upstream,
                    Err(refusal) => {
                        let _ = local.write_all(&refusal.encode()).await;
                        let _ = local.shutdown().await;
                        return Err(refusal);
                    }
                };
                let message = startup.encode_as(&self.user, &self.database);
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
                    // pgated closes once it has dealt with it.
                    upstream.read(&mut [0u8; 1]).await
                };
                let _ = timeout(CONNECT_TIMEOUT, sent).await;
                Ok(())
            }
        }
    }

    /// A TLS connection to pgated carrying the current certificate.
    async fn connect(&self) -> std::result::Result<TlsStream<TcpStream>, Refusal> {
        let config = self.client_config()?;
        let (host, port) = (self.host.as_str(), self.port);
        let unreachable =
            |why: String| Refusal::new(CONNECTION_FAILURE, format!("cannot reach pgated: {why}"));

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
                    "{host}:{port} does not offer TLS; is it the PostgreSQL port of pgated?"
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
                         server changed, `pgate login` fetches the new one"
                    ))
                })
        };
        match timeout(CONNECT_TIMEOUT, attempt).await {
            Ok(connected) => connected,
            Err(_) => Err(unreachable(format!("{host}:{port} did not answer in time"))),
        }
    }

    /// The TLS setup of one connection, from what the profile holds now.
    fn client_config(&self) -> std::result::Result<ClientConfig, Refusal> {
        let login = |what: String| Refusal::new(INVALID_AUTHORIZATION, what);
        let profile = self
            .dir
            .load()
            .map_err(|e| login(e.to_string()))?
            .ok_or_else(|| login("not logged in to pgate any more: run `pgate login`".into()))?;
        if profile.not_after <= unix_secs(SystemTime::now()) {
            return Err(login(
                "your pgate certificate has expired: run `pgate login` (the tunnel can stay open)"
                    .into(),
            ));
        }
        let unreadable = |path: std::path::PathBuf, e: rustls::pki_types::pem::Error| {
            login(format!(
                "cannot read {}: {e}; run `pgate login`",
                path.display()
            ))
        };
        let certificates = CertificateDer::pem_file_iter(self.dir.cert_path())
            .and_then(Iterator::collect::<std::result::Result<Vec<_>, _>>)
            .map_err(|e| unreadable(self.dir.cert_path(), e))?;
        let key = PrivateKeyDer::from_pem_file(self.dir.key_path())
            .map_err(|e| unreadable(self.dir.key_path(), e))?;

        let tls =
            |e: rustls::Error| Refusal::new(CONNECTION_FAILURE, format!("cannot set up TLS: {e}"));
        let builder =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(tls)?;
        let builder = match self.dir.server_ca_path() {
            Some(path) => {
                let mut roots = RootCertStore::empty();
                let anchors = CertificateDer::pem_file_iter(&path)
                    .and_then(Iterator::collect::<std::result::Result<Vec<_>, _>>)
                    .map_err(|e| unreadable(path.clone(), e))?;
                for anchor in anchors {
                    roots.add(anchor).map_err(tls)?;
                }
                builder.with_root_certificates(roots)
            }
            None => builder.with_platform_verifier().map_err(tls)?,
        };
        builder
            .with_client_auth_cert(certificates, key)
            .map_err(tls)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn startup(protocol: u32, pairs: &[(&str, &str)]) -> Vec<u8> {
        let mut body = protocol.to_be_bytes().to_vec();
        for (name, value) in pairs {
            body.extend(name.bytes());
            body.push(0);
            body.extend(value.bytes());
            body.push(0);
        }
        body.push(0);
        body
    }

    #[test]
    fn user_and_database_are_forced_and_the_rest_is_kept() {
        let body = startup(
            196_608,
            &[
                ("user", "postgres"),
                ("database", "secrets"),
                ("application_name", "DBeaver"),
                ("options", "-c search_path=app"),
            ],
        );
        let rewritten = parse_startup(&body).unwrap().encode_as("demo_ro", "demo");

        assert_eq!(
            rewritten[..4],
            (rewritten.len() as u32).to_be_bytes(),
            "length covers the whole message"
        );
        assert_eq!(
            parse_startup(&rewritten[4..]).unwrap(),
            Startup {
                protocol: 196_608,
                parameters: [
                    ("user", "demo_ro"),
                    ("database", "demo"),
                    ("application_name", "DBeaver"),
                    ("options", "-c search_path=app"),
                ]
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .to_vec(),
            }
        );
    }

    #[test]
    fn a_client_that_names_no_database_still_gets_ours() {
        let body = startup(196_610, &[("user", "anyone")]);
        let rewritten = parse_startup(&body).unwrap().encode_as("alice", "demo");
        let parsed = parse_startup(&rewritten[4..]).unwrap();
        assert_eq!(parsed.protocol, 196_610, "protocol 3.2 is passed along");
        assert_eq!(
            parsed.parameters,
            [
                ("user".to_owned(), "alice".to_owned()),
                ("database".to_owned(), "demo".to_owned())
            ]
        );
    }

    #[test]
    fn what_is_not_a_startup_is_refused() {
        // Protocol 2, a truncated pair, a missing terminator.
        assert!(parse_startup(&startup(131_072, &[("user", "a")])).is_none());
        assert!(parse_startup(&[0, 3, 0, 0, b'u', b's', b'e', b'r', 0]).is_none());
        assert!(parse_startup(&[0, 3, 0, 0, b'u', 0, b'a', 0]).is_none());
        assert!(parse_startup(&[0, 3]).is_none());
    }

    #[test]
    fn a_refusal_is_a_fatal_error_response() {
        let message = Refusal::new(INVALID_AUTHORIZATION, "expired").encode();
        assert_eq!(message[0], b'E');
        assert_eq!(message[1..5], ((message.len() - 1) as u32).to_be_bytes());
        assert_eq!(&message[5..], b"SFATAL\0VFATAL\0C28000\0Mexpired\0\0");
    }
}
