use std::fmt;
use std::io;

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
