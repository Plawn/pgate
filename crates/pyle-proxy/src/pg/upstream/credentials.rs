//! What `pyled` holds to log in to a target as a role.

use std::fmt;
use std::sync::Arc;

use secrecy::{ExposeSecret, SecretString};

use super::{DatabaseCa, TokenSource};

/// A role password, either fixed at construction time or backed by `r2e`'s
/// [`LiveConfig`](r2e::config::LiveConfig) so secret rotation takes effect
/// without restarting `pyled`.
#[derive(Clone)]
pub enum PasswordSource {
    Static(SecretString),
    Live(r2e::config::LiveConfig<r2e::config::SecretString>),
}

impl PasswordSource {
    /// Current password value.
    pub fn current(&self) -> Result<SecretString, String> {
        match self {
            Self::Static(secret) => Ok(secret.clone()),
            Self::Live(live) => live
                .get()
                .map(|secret| SecretString::from(secret.expose_secret().to_owned()))
                .map_err(|error| format!("secret unavailable: {error}")),
        }
    }

    /// Triggers an on-demand refresh from the backing secret provider
    /// (bounded by `r2e`'s refresh cooldown) and returns `Some(next)` when the
    /// password changed from `previous`.
    pub async fn refresh_if_changed(&self, previous: &SecretString) -> Option<SecretString> {
        let Self::Live(live) = self else {
            return None;
        };
        let refreshed = live.refresh().await.ok()?;
        let next = refreshed.expose_secret();
        if next == previous.expose_secret() {
            return None;
        }
        Some(SecretString::from(next.to_owned()))
    }
}

impl From<SecretString> for PasswordSource {
    fn from(secret: SecretString) -> Self {
        Self::Static(secret)
    }
}

impl From<&str> for PasswordSource {
    fn from(secret: &str) -> Self {
        Self::Static(SecretString::from(secret))
    }
}

impl fmt::Debug for PasswordSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Static(_) => "Static(<redacted>)",
            Self::Live(_) => "Live(<redacted>)",
        })
    }
}

/// How `pyled` proves to a target that it may log in as a role.
///
/// One variant per method; the session code only ever sees this type, so a
/// new method starts here.
#[derive(Clone)]
pub enum UpstreamAuth {
    /// The target must let the role in without asking (`trust`, peer…).
    None,
    /// A password, used for SCRAM-SHA-256 only: it never crosses the wire.
    Password(PasswordSource),
    /// A certificate named after the role, signed for the session by the
    /// database CA it comes with and presented in the TLS handshake: the
    /// target answers `AuthenticationOk` without asking anything.
    Certificate(Arc<DatabaseCa>),
    /// A token signed for the session by the source it comes with, sent
    /// where a password is asked for: IAM authentication of managed
    /// databases. Only ever built for a target reached over verified TLS.
    Token(Arc<TokenSource>),
}

// Hand-written: a derived `Debug` would print the password.
impl fmt::Debug for UpstreamAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Password(_) => "Password(<redacted>)",
            Self::Certificate(_) => "Certificate",
            Self::Token(_) => "Token",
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
