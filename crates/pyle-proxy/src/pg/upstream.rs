//! The proxy's own connection to a target database.
//!
//! `pyled` opens it once the client is authenticated and authorized: TLS
//! with the target's certificate verified, a `StartupMessage` naming the role
//! the policy granted, and an authentication the client takes no part in. The
//! credentials come from the configuration, or are signed for the session by
//! `pyled` itself ([`UpstreamAuth`]); nothing the client sent is used to log
//! in.
//!
//! The exchange stops at the first `ReadyForQuery`. From there the bytes are
//! relayed untouched (`pg::session`).

mod auth;
mod catalog;
mod client_cert;
mod credentials;
mod error;
mod issuers;
mod rds_iam;
mod target;
mod token;
pub mod worker;

use pyle_common::RoleName;
use r2e::rt::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use self::auth::{Authentication, Step};
pub use self::catalog::{LoadTargets, Targets, load_targets};
pub use self::client_cert::DatabaseCa;
pub use self::credentials::{PasswordSource, UpstreamAuth};
pub use self::error::UpstreamError;
pub use self::issuers::Issuers;
pub use self::rds_iam::RdsIam;
pub use self::target::Target;
pub use self::token::TokenSource;
pub use crate::aws::AwsIdentity;
use crate::pg::protocol::{CancelKey, Startup};

const CANCEL_REQUEST: u32 = 80_877_102;

/// Nothing a server sends before `ReadyForQuery` comes close to this.
const MAX_HANDSHAKE_MESSAGE: usize = 64 * 1024;

/// Both directions of a connection to a target, TLS or not.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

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

/// Startup parameters safe to forward from the client to upstream PostgreSQL.
/// Explicitly excludes `options`, `replication`, `role`, `session_authorization`,
/// `search_path`, and `default_transaction_read_only`.
const ALLOWED_STARTUP_PARAMS: &[&str] = &[
    "application_name",
    "client_encoding",
    "DateStyle",
    "TimeZone",
    "IntervalStyle",
    "extra_float_digits",
    "standard_conforming_strings",
    "client_min_messages",
    "lc_monetary",
    "lc_numeric",
    "lc_time",
    "default_transaction_isolation",
];

fn startup_message(startup: &Startup, role: &str, dbname: &str) -> Vec<u8> {
    let mut body = startup.protocol.to_be_bytes().to_vec();
    let fixed = [("user", role), ("database", dbname)];
    let forwarded = startup
        .params
        .iter()
        .filter(|(k, _)| {
            ALLOWED_STARTUP_PARAMS
                .iter()
                .any(|allowed| k.eq_ignore_ascii_case(allowed))
        })
        .map(|(k, v)| (k.as_str(), v.as_str()));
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
    role: &RoleName,
    auth: &UpstreamAuth,
    startup: &Startup,
) -> Result<Upstream, UpstreamError> {
    let password = match auth {
        UpstreamAuth::Password(source) => Some(source.current().map_err(UpstreamError::Auth)?),
        _ => None,
    };
    match connect_once(target, role, auth, password.clone(), startup).await {
        Ok(upstream) => Ok(upstream),
        Err(UpstreamError::Refused {
            authenticated: false,
            code,
            message,
            raw,
        }) if matches!(code.as_str(), "28P01" | "28000") => {
            if let (UpstreamAuth::Password(source), Some(previous)) = (auth, password.as_ref())
                && let Some(refreshed) = source.refresh_if_changed(previous).await
            {
                return connect_once(target, role, auth, Some(refreshed), startup).await;
            }
            Err(UpstreamError::Refused {
                authenticated: false,
                code,
                message,
                raw,
            })
        }
        Err(err) => Err(err),
    }
}

async fn connect_once(
    target: &Target,
    role: &RoleName,
    auth: &UpstreamAuth,
    password: Option<secrecy::SecretString>,
    startup: &Startup,
) -> Result<Upstream, UpstreamError> {
    let certificate = match auth {
        UpstreamAuth::Certificate(ca) => Some((role, ca.as_ref())),
        UpstreamAuth::Password(_) | UpstreamAuth::Token(_) | UpstreamAuth::None => None,
    };
    // Signed before the target is reached: a session that cannot be signed
    // for does not open a connection.
    let token = match auth {
        UpstreamAuth::Token(source) => {
            let (host, port) = target.endpoint();
            Some(source.token(host, port, role).await?)
        }
        _ => None,
    };
    let mut stream = target.open(certificate).await?;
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
    let mut authentication = Authentication::new(role, auth, password, token);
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
            b'R' if !authenticated => match authentication.step(message.body())? {
                Step::Reply(reply) => upstream.stream.write_all(&reply).await?,
                Step::Wait => {}
                Step::Done => authenticated = true,
            },
            b'v' if !authenticated => upstream.negotiation = message.0,
            // A notice before authentication is not for the client.
            b'N' if !authenticated => {}
            b'S' | b'N' if authenticated => upstream.parameters.extend(message.0),
            b'K' if authenticated => {
                let raw = zeroize::Zeroizing::new(message.0);
                let body = &raw[5..];
                if body.len() < 8 {
                    return Err(UpstreamError::Protocol("short BackendKeyData"));
                }
                upstream.backend_key = Some(CancelKey {
                    process_id: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                    secret: body[4..].to_vec().into(),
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
    // A cancel request is not authenticated: no certificate to present.
    let mut stream = target.open(None).await?;
    let secret = secrecy::ExposeSecret::expose_secret(&key.secret);
    let mut request = zeroize::Zeroizing::new(Vec::with_capacity(12 + secret.len()));
    request.extend(((12 + secret.len()) as u32).to_be_bytes());
    request.extend(CANCEL_REQUEST.to_be_bytes());
    request.extend(key.process_id.to_be_bytes());
    request.extend_from_slice(secret);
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
}
