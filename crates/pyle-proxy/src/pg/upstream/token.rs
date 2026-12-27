//! Logging in with a token signed for the session instead of a password: what
//! managed databases offer where `pg_hba.conf` is out of reach.
//!
//! The target asks for a cleartext password and gets the token, which is why
//! this only exists over a TLS connection whose certificate was verified.

use std::fmt;
use std::time::SystemTime;

use super::{RdsIam, UpstreamError};

/// Who signs the tokens of a database. One variant per provider: the next
/// one (Cloud SQL, Azure) is a variant here and a value of `auth`.
#[derive(Debug)]
pub enum TokenSource {
    /// IAM database authentication of Amazon RDS and Aurora.
    RdsIam(RdsIam),
}

impl TokenSource {
    /// A token that logs `role` in on `host:port`, signed now.
    pub(super) async fn token(
        &self,
        host: &str,
        port: u16,
        role: &str,
    ) -> Result<SessionToken, UpstreamError> {
        match self {
            Self::RdsIam(signer) => signer
                .token(host, port, role, SystemTime::now())
                .await
                .map(SessionToken)
                .map_err(|error| UpstreamError::Auth(format!("rds-iam: {error}"))),
        }
    }
}

/// The token of one session. It lives as long as the handshake.
pub(super) struct SessionToken(String);

impl SessionToken {
    pub(super) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

// Hand-written: whoever holds the token is the role for fifteen minutes.
impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken(<redacted>)")
    }
}
