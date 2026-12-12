//! One error type: a message meant for the person at the terminal, and the
//! kind of failure a script tells by the exit code (`exit.rs`).

use std::fmt;

/// Why a command failed, as far as a script needs to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// Anything else: exit code 1.
    Generic,
    /// The command line itself: 2.
    Usage,
    /// No login, or a session the identity provider ended: 3.
    NotLoggedIn,
    /// The certificate of the login is past its end: 3.
    CertificateExpired,
    /// The policy refuses the database, the role or the action: 4.
    Denied,
    /// The identity is locked: 5.
    Locked,
    /// The database asks for a stronger or more recent login: 6.
    StepUp,
    /// pgated, or the database behind it, cannot be reached: 7.
    Unreachable,
    /// The statement of `pgate db query` failed in PostgreSQL: 1.
    Query,
}

impl ErrorKind {
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Generic | Self::Query => 1,
            Self::Usage => 2,
            Self::NotLoggedIn | Self::CertificateExpired => 3,
            Self::Denied => 4,
            Self::Locked => 5,
            Self::StepUp => 6,
            Self::Unreachable => 7,
        }
    }

    /// The `error.code` of the JSON output.
    pub fn code(self) -> &'static str {
        match self {
            Self::Generic => "error",
            Self::Usage => "usage",
            Self::NotLoggedIn => "not_logged_in",
            Self::CertificateExpired => "certificate_expired",
            Self::Denied => "denied",
            Self::Locked => "locked",
            Self::StepUp => "step_up_required",
            Self::Unreachable => "unreachable",
            Self::Query => "query_failed",
        }
    }

    /// An answer of the control API that is not a success. pgated says
    /// "this identity is locked" when it is the lock that refuses.
    pub fn of_http(status: u16, reason: &str) -> Self {
        match status {
            401 => Self::NotLoggedIn,
            403 if reason.starts_with("this identity is locked") => Self::Locked,
            403 => Self::Denied,
            502..=504 => Self::Unreachable,
            _ => Self::Generic,
        }
    }

    /// An `ErrorResponse` received while connecting, from pgated or from the
    /// local tunnel. pgated refuses with SQLSTATE 28000 for every reason; the
    /// words tell them apart (crates/pgate-proxy/src/pg/session/).
    pub fn of_connection(sqlstate: &str, message: &str, hint: Option<&str>) -> Self {
        let hint = hint.unwrap_or_default();
        match sqlstate {
            "28000" if hint.contains("pgate login --step-up") => Self::StepUp,
            "28000" if message.starts_with("this identity is locked") => Self::Locked,
            "28000" if message.contains("certificate has expired") => Self::CertificateExpired,
            "28000"
                if message.contains("client certificate is required")
                    || message.contains("not logged in") =>
            {
                Self::NotLoggedIn
            }
            "28000" | "28P01" | "42501" => Self::Denied,
            // Connection failures, the target refusing or not ready.
            "08006" | "08001" | "08004" | "57P03" | "53300" => Self::Unreachable,
            _ => Self::Query,
        }
    }
}

impl std::error::Error for CliError {}

#[derive(Debug)]
pub struct CliError {
    pub kind: ErrorKind,
    pub message: String,
    /// What PostgreSQL or pgated adds to the message (`DETAIL`).
    pub detail: Option<String>,
    /// What to do about it (`HINT`).
    pub hint: Option<String>,
    /// The SQLSTATE of an error PostgreSQL or pgated answered.
    pub sqlstate: Option<String>,
}

pub type Result<T> = std::result::Result<T, CliError>;

impl CliError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            detail: None,
            hint: None,
            sqlstate: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// A failure with no particular kind: exit code 1.
pub fn fail(message: impl Into<String>) -> CliError {
    CliError::new(ErrorKind::Generic, message)
}

/// A failure of a given kind.
pub fn fail_as(kind: ErrorKind, message: impl Into<String>) -> CliError {
    CliError::new(kind, message)
}

/// A refusal of the control API, sorted by its status and its words.
pub fn refused(reply: &crate::http::Reply, message: impl Into<String>) -> CliError {
    CliError::new(ErrorKind::of_http(reply.status, &reply.reason()), message)
}
