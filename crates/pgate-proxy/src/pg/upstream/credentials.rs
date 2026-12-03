//! What `pgated` holds to log in to a target as a role.

use std::fmt;
use std::sync::Arc;

use super::DatabaseCa;

/// How `pgated` proves to a target that it may log in as a role.
///
/// One variant per method; the session code only ever sees this type, so a
/// new method (client certificates) starts here.
#[derive(Clone)]
pub enum UpstreamAuth {
    /// The target must let the role in without asking (`trust`, peer…).
    None,
    /// A password, used for SCRAM-SHA-256 only: it never crosses the wire.
    Password(Arc<str>),
    /// A certificate named after the role, signed for the session by the
    /// database CA it comes with and presented in the TLS handshake: the
    /// target answers `AuthenticationOk` without asking anything.
    Certificate(Arc<DatabaseCa>),
}

// Hand-written: a derived `Debug` would print the password.
impl fmt::Debug for UpstreamAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Password(_) => "Password(<redacted>)",
            Self::Certificate(_) => "Certificate",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_stay_out_of_debug_output() {
        let auth = UpstreamAuth::Password("hunter2".into());
        assert!(!format!("{auth:?}").contains("hunter2"));
    }
}
