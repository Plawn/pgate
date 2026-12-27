//! What `pyled` holds to log in to a target as a role.

use std::sync::Arc;

use super::{DatabaseCa, TokenSource};

/// How `pyled` proves to a target that it may log in as a role.
///
/// One variant per method; the session code only ever sees this type, so a
/// new method starts here.
#[derive(Clone, Debug)]
pub enum UpstreamAuth {
    /// The target must let the role in without asking (`trust`, peer…).
    None,
    /// A password, used for SCRAM-SHA-256 only: it never crosses the wire.
    Password(secrecy::SecretString),
    /// A certificate named after the role, signed for the session by the
    /// database CA it comes with and presented in the TLS handshake: the
    /// target answers `AuthenticationOk` without asking anything.
    Certificate(Arc<DatabaseCa>),
    /// A token signed for the session by the source it comes with, sent
    /// where a password is asked for: IAM authentication of managed
    /// databases. Only ever built for a target reached over verified TLS.
    Token(Arc<TokenSource>),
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
