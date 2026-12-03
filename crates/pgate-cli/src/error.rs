//! One error type: a message meant for the person at the terminal, and the
//! kind of failure a script tells by the exit code (`exit.rs`).

use std::fmt;

pub use crate::exit::ErrorKind;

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
