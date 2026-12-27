//! The few PostgreSQL messages `pyled` reads and writes itself: what a
//! client sends before authentication, and `ErrorResponse`. Everything after
//! that is relayed without being parsed.

use std::io;

use r2e::rt::io::{AsyncRead, AsyncReadExt};

const SSL_REQUEST: u32 = 80_877_103;
const GSSENC_REQUEST: u32 = 80_877_104;
const CANCEL_REQUEST: u32 = 80_877_102;

/// Same bound as PostgreSQL (`MAX_STARTUP_PACKET_LENGTH`).
const MAX_STARTUP_LEN: usize = 10_000;

pub mod sqlstate {
    pub const INVALID_AUTHORIZATION: &str = "28000";
    /// The session is terminated from the outside (what `pg_terminate_backend` gives).
    pub const ADMIN_SHUTDOWN: &str = "57P01";
    /// The server cannot take the connection now; trying later may work.
    pub const CANNOT_CONNECT_NOW: &str = "57P03";
    pub const TOO_MANY_CONNECTIONS: &str = "53300";
    pub const PROTOCOL_VIOLATION: &str = "08P01";
    pub const FEATURE_NOT_SUPPORTED: &str = "0A000";
    /// The proxy could not reach the target.
    pub const CONNECTION_FAILURE: &str = "08006";
    /// The target would not let the proxy in.
    pub const CONNECTION_REJECTED: &str = "08004";
}

/// The first message of a connection (there is no type byte yet).
#[derive(Debug, PartialEq, Eq)]
pub enum FirstMessage {
    SslRequest,
    GssEncRequest,
    Cancel(CancelKey),
    Startup(Startup),
}

/// Identifies the backend a `CancelRequest` targets.
#[derive(Debug, Clone)]
pub struct CancelKey {
    pub process_id: u32,
    /// 4 bytes up to protocol 3.0, up to 256 from 3.2.
    pub secret: secrecy::SecretSlice<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Startup {
    /// As sent: major in the high 16 bits, minor in the low ones.
    pub protocol: u32,
    /// The PostgreSQL role the client asks for.
    pub user: String,
    /// Defaults to `user`, as PostgreSQL does.
    pub database: String,
    /// Every other parameter, in order (`application_name`, `options`…).
    pub params: Vec<(String, String)>,
}

#[derive(Debug)]
pub enum ProtocolError {
    Io(io::Error),
    Malformed(&'static str),
    UnsupportedProtocol(u32),
}

impl From<io::Error> for ProtocolError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Reads exactly one first message and not a byte more: after an
/// `SSLRequest` the next byte belongs to the TLS handshake, and anything read
/// ahead here would be plaintext smuggled into the encrypted session.
pub async fn read_first_message<S>(stream: &mut S) -> Result<FirstMessage, ProtocolError>
where
    S: AsyncRead + Unpin,
{
    let len = stream.read_u32().await? as usize;
    if !(8..=MAX_STARTUP_LEN).contains(&len) {
        return Err(ProtocolError::Malformed("invalid startup packet length"));
    }
    let mut body = zeroize::Zeroizing::new(vec![0u8; len - 4]);
    stream.read_exact(&mut body).await?;
    parse_first_message(&body)
}

/// `body`: the message without its length word.
fn parse_first_message(body: &[u8]) -> Result<FirstMessage, ProtocolError> {
    let (code, rest) = body.split_at(4);
    let code = u32::from_be_bytes([code[0], code[1], code[2], code[3]]);
    match code {
        SSL_REQUEST if rest.is_empty() => Ok(FirstMessage::SslRequest),
        GSSENC_REQUEST if rest.is_empty() => Ok(FirstMessage::GssEncRequest),
        SSL_REQUEST | GSSENC_REQUEST => Err(ProtocolError::Malformed("invalid request length")),
        CANCEL_REQUEST => {
            if !(8..=4 + 256).contains(&rest.len()) {
                return Err(ProtocolError::Malformed("invalid cancel request length"));
            }
            Ok(FirstMessage::Cancel(CancelKey {
                process_id: u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]),
                secret: rest[4..].to_vec().into(),
            }))
        }
        protocol if protocol >> 16 == 3 => parse_startup(protocol, rest).map(FirstMessage::Startup),
        other => Err(ProtocolError::UnsupportedProtocol(other)),
    }
}

fn parse_startup(protocol: u32, mut rest: &[u8]) -> Result<Startup, ProtocolError> {
    let mut take = |what: &'static str| -> Result<String, ProtocolError> {
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(ProtocolError::Malformed(what))?;
        let text = std::str::from_utf8(&rest[..end]).map_err(|_| ProtocolError::Malformed(what))?;
        rest = &rest[end + 1..];
        Ok(text.to_owned())
    };

    let (mut user, mut database, mut params) = (None, None, Vec::new());
    loop {
        let name = take("unterminated startup packet")?;
        if name.is_empty() {
            break;
        }
        let value = take("startup parameter without a value")?;
        match name.as_str() {
            "user" => user = Some(value),
            "database" => database = Some(value),
            _ => params.push((name, value)),
        }
    }
    if !rest.is_empty() {
        return Err(ProtocolError::Malformed("data after the startup packet"));
    }
    let user = user
        .filter(|user| !user.is_empty())
        .ok_or(ProtocolError::Malformed(
            "no user name in the startup packet",
        ))?;
    let database = database
        .filter(|db| !db.is_empty())
        .unwrap_or_else(|| user.clone());
    Ok(Startup {
        protocol,
        user,
        database,
        params,
    })
}

/// A fatal `ErrorResponse`: the client shows it and the connection ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorResponse {
    pub code: &'static str,
    pub message: String,
    pub detail: Option<String>,
    pub hint: Option<String>,
}

impl ErrorResponse {
    pub fn fatal(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
            hint: None,
        }
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut fields = Vec::new();
        let mut field = |tag: u8, value: &str| {
            fields.push(tag);
            // A NUL would end the field early.
            fields.extend(value.bytes().filter(|&b| b != 0));
            fields.push(0);
        };
        field(b'S', "FATAL");
        field(b'V', "FATAL");
        field(b'C', self.code);
        field(b'M', &self.message);
        if let Some(detail) = &self.detail {
            field(b'D', detail);
        }
        if let Some(hint) = &self.hint {
            field(b'H', hint);
        }
        fields.push(0);

        let mut message = vec![b'E'];
        message.extend(((fields.len() + 4) as u32).to_be_bytes());
        message.extend(fields);
        message
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn startup(pairs: &[(&str, &str)]) -> Vec<u8> {
        let mut body = 196_608u32.to_be_bytes().to_vec();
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
    fn startup_parameters_are_read() {
        let body = startup(&[
            ("user", "demo_ro"),
            ("application_name", "psql"),
            ("database", "demo"),
        ]);
        let Ok(FirstMessage::Startup(startup)) = parse_first_message(&body) else {
            panic!("not a startup message");
        };
        assert_eq!(startup.protocol, 196_608);
        assert_eq!(startup.user, "demo_ro");
        assert_eq!(startup.database, "demo");
        assert_eq!(startup.params, [("application_name".into(), "psql".into())]);
    }

    #[test]
    fn database_defaults_to_the_user() {
        let Ok(FirstMessage::Startup(startup)) = parse_first_message(&startup(&[("user", "bob")]))
        else {
            panic!("not a startup message");
        };
        assert_eq!(startup.database, "bob");
    }

    #[test]
    fn malformed_startups_are_refused() {
        let malformed =
            |body: &[u8]| matches!(parse_first_message(body), Err(ProtocolError::Malformed(_)));
        assert!(malformed(&startup(&[("database", "demo")])), "no user");
        let mut unterminated = startup(&[("user", "bob")]);
        unterminated.pop();
        assert!(malformed(&unterminated));
        let mut trailing = startup(&[("user", "bob")]);
        trailing.push(b'x');
        assert!(malformed(&trailing));
        let mut no_value = 196_608u32.to_be_bytes().to_vec();
        no_value.extend(b"user\0");
        assert!(malformed(&no_value));
        // Protocol 2 and garbage.
        assert!(matches!(
            parse_first_message(&[0, 2, 0, 0]),
            Err(ProtocolError::UnsupportedProtocol(131_072))
        ));
    }

    #[test]
    fn requests_before_the_startup_are_recognized() {
        assert_eq!(
            parse_first_message(&SSL_REQUEST.to_be_bytes()).unwrap(),
            FirstMessage::SslRequest
        );
        assert_eq!(
            parse_first_message(&GSSENC_REQUEST.to_be_bytes()).unwrap(),
            FirstMessage::GssEncRequest
        );
        let mut cancel = CANCEL_REQUEST.to_be_bytes().to_vec();
        cancel.extend(42u32.to_be_bytes());
        cancel.extend([1, 2, 3, 4]);
        assert_eq!(
            parse_first_message(&cancel).unwrap(),
            FirstMessage::Cancel(CancelKey {
                process_id: 42,
                secret: vec![1, 2, 3, 4].into(),
            })
        );
        assert!(parse_first_message(&cancel[..8]).is_err());
    }

    #[test]
    fn error_response_layout() {
        let bytes = ErrorResponse::fatal(sqlstate::INVALID_AUTHORIZATION, "no\0pe")
            .hint("try again")
            .encode();
        assert_eq!(bytes[0], b'E');
        let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        assert_eq!(len, bytes.len() - 1);
        assert_eq!(
            &bytes[5..],
            b"SFATAL\0VFATAL\0C28000\0Mnope\0Htry again\0\0"
        );
    }
}
