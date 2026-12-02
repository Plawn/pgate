//! One error type: a message meant for the person at the terminal.

use std::fmt;

#[derive(Debug)]
pub struct CliError(pub String);

pub type Result<T> = std::result::Result<T, CliError>;

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub fn fail(message: impl Into<String>) -> CliError {
    CliError(message.into())
}
