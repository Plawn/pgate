//! The proxy's own connection to a target database.
//!
//! `pgated` opens it once the client is authenticated and authorized: TLS
//! with the target's certificate verified, a `StartupMessage` naming the role
//! the policy granted, and an authentication the client takes no part in. The
//! credentials come from the configuration ([`UpstreamAuth`]); nothing the
//! client sent is used to log in.
//!
//! The exchange stops at the first `ReadyForQuery`. From there the bytes are
//! relayed untouched (`pg::session`).

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use postgres_protocol::authentication::sasl::{ChannelBinding, SCRAM_SHA_256, ScramSha256};
use r2e::prelude::*;
use r2e::rt::TcpStream;
use r2e::rt::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use crate::config::{DatabaseSettings, PgateSettings, UpstreamTls};
use crate::pg::protocol::{CancelKey, Startup};
use crate::pg::tls::ALPN_POSTGRESQL;

const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
const CANCEL_REQUEST: u32 = 80_877_102;

/// Nothing a server sends before `ReadyForQuery` comes close to this.
const MAX_HANDSHAKE_MESSAGE: usize = 64 * 1024;

/// Both directions of a connection to a target, TLS or not.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// How `pgated` proves to a target that it may log in as a role.
///
/// One variant per method; the session code only ever sees this type, so a
/// new method (client certificates, #1591) is added here and nowhere else.
#[derive(Clone)]
pub enum UpstreamAuth {
    /// The target must let the role in without asking (`trust`, peer…).
    None,
    /// A password, used for SCRAM-SHA-256 only: it never crosses the wire.
    Password(Arc<str>),
}

// Hand-written: a derived `Debug` would print the password.
impl fmt::Debug for UpstreamAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Password(_) => "Password(<redacted>)",
        })
    }
}

struct TargetTls {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

/// One target database, ready to be connected to.
pub struct Target {
    /// The key of `pgate.databases`, what users type.
    pub name: String,
    host: String,
    port: u16,
    dbname: String,
    tls: Option<TargetTls>,
    roles: BTreeMap<String, UpstreamAuth>,
    connect_timeout: Duration,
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
        name: &str,
        settings: &DatabaseSettings,
        tls_ca_pem: Option<&str>,
    ) -> Result<Self, String> {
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
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                let mut config = ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                config.alpn_protocols = vec![ALPN_POSTGRESQL.to_vec()];
                let server_name = ServerName::try_from(settings.host.clone())
                    .map_err(|e| format!("host `{}`: {e}", settings.host))?;
                Some(TargetTls {
                    connector: TlsConnector::from(Arc::new(config)),
                    server_name,
                })
            }
        };
        let roles = settings
            .roles
            .iter()
            .map(|(role, settings)| {
                let auth = match settings.password.as_deref() {
                    Some(password) if !password.is_empty() => {
                        UpstreamAuth::Password(password.into())
                    }
                    _ => UpstreamAuth::None,
                };
                (role.clone(), auth)
            })
            .collect();
        Ok(Self {
            name: name.to_owned(),
            host: settings.host.clone(),
            port: settings.port,
            dbname: settings.dbname.clone().unwrap_or_else(|| name.to_owned()),
            tls,
            roles,
            connect_timeout: Duration::from_secs(settings.connect_timeout_secs),
        })
    }

    /// The credentials of a role `pgated` may log in as, `None` for any other.
    pub fn role(&self, role: &str) -> Option<&UpstreamAuth> {
        self.roles.get(role)
    }

    pub fn roles(&self) -> impl Iterator<Item = &str> {
        self.roles.keys().map(String::as_str)
    }

    /// Budget for [`connect`], authentication included.
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// TCP, then TLS when the target is configured for it.
    async fn open(&self) -> Result<Box<dyn Io>, UpstreamError> {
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
        let stream = tls
            .connector
            .connect(tls.server_name.clone(), tcp)
            .await
            .map_err(|e| UpstreamError::Tls(e.to_string()))?;
        Ok(Box::new(stream))
    }
}

/// The targets of `pgate.databases`.
#[derive(Clone, Default)]
pub struct Targets(Arc<BTreeMap<String, Arc<Target>>>);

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
    let mut targets = Vec::new();
    for (name, database) in &settings.databases {
        let ca = match (&database.tls, &database.tls_ca) {
            (UpstreamTls::VerifyFull, Some(path)) => Some(
                std::fs::read_to_string(path)
                    .map_err(|e| format!("pgate.databases.{name}.tls_ca {path}: {e}"))?,
            ),
            _ => None,
        };
        let target = Target::new(name, database, ca.as_deref())
            .map_err(|e| format!("pgate.databases.{name}: {e}"))?;
        targets.push(target);
    }
    Ok(Targets::new(targets))
}

/// Why a target could not be reached or would not let us in. The `Display`
/// text is for the logs of `pgated`: it names hosts and may quote the target.
/// What the client is told is decided by the session.
#[derive(Debug)]
pub enum UpstreamError {
    Connect(io::Error),
    Io(io::Error),
    Tls(String),
    Protocol(&'static str),
    /// The target wants something we cannot or will not give.
    Auth(String),
    /// The target answered with an `ErrorResponse`.
    Refused {
        /// `true` once the target had accepted our credentials: the error is
        /// then about the session (unknown database, connection limit…), and
        /// is what the target would tell this role anyway.
        authenticated: bool,
        code: String,
        message: String,
        /// The message as received.
        raw: Vec<u8>,
    },
}

impl From<io::Error> for UpstreamError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "cannot connect: {e}"),
            Self::Io(e) => write!(f, "connection lost during startup: {e}"),
            Self::Tls(e) => write!(f, "TLS: {e}"),
            Self::Protocol(what) => write!(f, "protocol: {what}"),
            Self::Auth(what) => write!(f, "authentication: {what}"),
            Self::Refused { code, message, .. } => write!(f, "refused by the target: {code} {message}"),
        }
    }
}

/// A target connection that reached `ReadyForQuery`.
pub struct Upstream {
    pub stream: Box<dyn Io>,
    /// `NegotiateProtocolVersion`, when the target speaks an older minor
    /// version than the client asked for. Goes to the client as is.
    pub negotiation: Vec<u8>,
    /// The `ParameterStatus` (and notices) of the session, as received.
    pub parameters: Vec<u8>,
    /// What cancels a query on this backend. Never shown to the client.
    pub backend_key: Option<CancelKey>,
    /// The `ReadyForQuery` that ends the startup, as received.
    pub ready: Vec<u8>,
}

struct Message(Vec<u8>);

impl Message {
    fn tag(&self) -> u8 {
        self.0[0]
    }

    fn body(&self) -> &[u8] {
        &self.0[5..]
    }
}

async fn read_message<S>(stream: &mut S) -> Result<Message, UpstreamError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if !(4..=MAX_HANDSHAKE_MESSAGE).contains(&len) {
        return Err(UpstreamError::Protocol("invalid message length"));
    }
    let mut raw = vec![0u8; len + 1];
    raw[..5].copy_from_slice(&header);
    stream.read_exact(&mut raw[5..]).await?;
    Ok(Message(raw))
}

fn frontend_message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(body.len() + 5);
    message.push(tag);
    message.extend(((body.len() + 4) as u32).to_be_bytes());
    message.extend(body);
    message
}

fn startup_message(startup: &Startup, role: &str, dbname: &str) -> Vec<u8> {
    let mut body = startup.protocol.to_be_bytes().to_vec();
    let fixed = [("user", role), ("database", dbname)];
    let forwarded = startup.params.iter().map(|(k, v)| (k.as_str(), v.as_str()));
    for (name, value) in fixed.into_iter().chain(forwarded) {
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

/// `code` and `message` of an `ErrorResponse` body.
fn error_fields(body: &[u8]) -> (String, String) {
    let (mut code, mut message) = (String::new(), String::new());
    for field in body.split(|&b| b == 0) {
        match field.split_first() {
            Some((b'C', value)) => code = String::from_utf8_lossy(value).into_owned(),
            Some((b'M', value)) => message = String::from_utf8_lossy(value).into_owned(),
            _ => {}
        }
    }
    (code, message)
}

/// Opens a session on `target` as `role`. `startup` is the client's: its
/// protocol version and its parameters (`application_name`, `options`…) are
/// passed on, its `user` and `database` are not.
pub async fn connect(
    target: &Target,
    role: &str,
    auth: &UpstreamAuth,
    startup: &Startup,
) -> Result<Upstream, UpstreamError> {
    let mut stream = target.open().await?;
    stream
        .write_all(&startup_message(startup, role, &target.dbname))
        .await?;

    let mut upstream = Upstream {
        stream,
        negotiation: Vec::new(),
        parameters: Vec::new(),
        backend_key: None,
        ready: Vec::new(),
    };
    let mut scram: Option<ScramSha256> = None;
    // SCRAM also authenticates the server: its last message must be checked
    // before an `AuthenticationOk` means anything.
    let mut scram_pending = false;
    let mut authenticated = false;
    loop {
        let message = read_message(&mut upstream.stream).await?;
        match message.tag() {
            b'E' => {
                let (code, text) = error_fields(message.body());
                return Err(UpstreamError::Refused {
                    authenticated,
                    code,
                    message: text,
                    raw: message.0,
                });
            }
            b'R' if !authenticated => {
                let body = message.body();
                if body.len() < 4 {
                    return Err(UpstreamError::Protocol("short authentication message"));
                }
                let (code, data) = body.split_at(4);
                match u32::from_be_bytes([code[0], code[1], code[2], code[3]]) {
                    0 if scram_pending => {
                        return Err(UpstreamError::Auth(
                            "the target skipped the end of SCRAM".into(),
                        ));
                    }
                    0 => authenticated = true,
                    10 => {
                        let offered = data
                            .split(|&b| b == 0)
                            .any(|mechanism| mechanism == SCRAM_SHA_256.as_bytes());
                        if !offered {
                            return Err(UpstreamError::Auth(
                                "the target offers no SCRAM-SHA-256".into(),
                            ));
                        }
                        let UpstreamAuth::Password(password) = auth else {
                            return Err(UpstreamError::Auth(format!(
                                "the target asks for a password and role `{role}` has none configured"
                            )));
                        };
                        // No channel binding: the target's certificate has
                        // just been verified, which is what binding protects.
                        let client =
                            ScramSha256::new(password.as_bytes(), ChannelBinding::unsupported());
                        let mut initial = SCRAM_SHA_256.as_bytes().to_vec();
                        initial.push(0);
                        initial.extend((client.message().len() as u32).to_be_bytes());
                        initial.extend(client.message());
                        upstream
                            .stream
                            .write_all(&frontend_message(b'p', &initial))
                            .await?;
                        scram = Some(client);
                        scram_pending = true;
                    }
                    11 => {
                        let client = scram
                            .as_mut()
                            .ok_or(UpstreamError::Protocol("SASL continuation out of order"))?;
                        client
                            .update(data)
                            .map_err(|e| UpstreamError::Auth(format!("SCRAM: {e}")))?;
                        upstream
                            .stream
                            .write_all(&frontend_message(b'p', client.message()))
                            .await?;
                    }
                    12 => {
                        let client = scram
                            .as_mut()
                            .ok_or(UpstreamError::Protocol("SASL final out of order"))?;
                        client
                            .finish(data)
                            .map_err(|e| UpstreamError::Auth(format!("SCRAM: {e}")))?;
                        scram_pending = false;
                    }
                    // Would put the password itself, or an MD5 of it, on the
                    // wire. SCRAM or nothing.
                    3 => {
                        return Err(UpstreamError::Auth(
                            "the target asks for a cleartext password".into(),
                        ));
                    }
                    5 => {
                        return Err(UpstreamError::Auth(
                            "the target asks for an MD5 password".into(),
                        ));
                    }
                    other => {
                        return Err(UpstreamError::Auth(format!(
                            "the target asks for authentication method {other}, which pgate does not speak"
                        )));
                    }
                }
            }
            b'v' if !authenticated => upstream.negotiation = message.0,
            // A notice before authentication is not for the client.
            b'N' if !authenticated => {}
            b'S' | b'N' if authenticated => upstream.parameters.extend(message.0),
            b'K' if authenticated => {
                let body = message.body();
                if body.len() < 8 {
                    return Err(UpstreamError::Protocol("short BackendKeyData"));
                }
                upstream.backend_key = Some(CancelKey {
                    process_id: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                    secret: body[4..].to_vec(),
                });
            }
            b'Z' if authenticated => {
                upstream.ready = message.0;
                return Ok(upstream);
            }
            _ => return Err(UpstreamError::Protocol("unexpected message during startup")),
        }
    }
}

/// Asks `target` to cancel the query running on the backend `key` names.
/// Like any `CancelRequest`, it gets no answer: the target just closes.
pub async fn cancel(target: &Target, key: &CancelKey) -> Result<(), UpstreamError> {
    let mut stream = target.open().await?;
    let mut request = ((12 + key.secret.len()) as u32).to_be_bytes().to_vec();
    request.extend(CANCEL_REQUEST.to_be_bytes());
    request.extend(key.process_id.to_be_bytes());
    request.extend(&key.secret);
    stream.write_all(&request).await?;
    stream.flush().await?;
    // The target acts on the request, then closes: wait for that, so the
    // request is not lost in a reset.
    let mut sink = [0u8; 64];
    while stream.read(&mut sink).await.is_ok_and(|n| n > 0) {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_carries_the_granted_role_not_the_clients() {
        let startup = Startup {
            protocol: 196_608,
            user: "whatever".into(),
            database: "alias".into(),
            params: vec![("application_name".into(), "psql".into())],
        };
        let message = startup_message(&startup, "demo_ro", "demo");
        assert_eq!(
            u32::from_be_bytes([message[0], message[1], message[2], message[3]]) as usize,
            message.len()
        );
        assert_eq!(
            &message[8..],
            b"user\0demo_ro\0database\0demo\0application_name\0psql\0\0"
        );
    }

    #[test]
    fn error_fields_are_extracted() {
        let (code, message) = error_fields(b"SFATAL\0C28P01\0Mpassword authentication failed\0\0");
        assert_eq!(code, "28P01");
        assert_eq!(message, "password authentication failed");
    }

    #[test]
    fn passwords_stay_out_of_debug_output() {
        let auth = UpstreamAuth::Password("hunter2".into());
        assert!(!format!("{auth:?}").contains("hunter2"));
    }
}
