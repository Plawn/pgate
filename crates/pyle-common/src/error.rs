/// Errors that cross crate boundaries.
///
/// Each crate keeps its own detailed error type; this one only names the
/// outcomes every component has to agree on (what a refused user is told, what
/// the audit log records as the close reason).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The caller is not who they claim to be (bad token, bad certificate).
    #[error("authentication failed: {0}")]
    Unauthenticated(String),
    /// The caller is known but may not do this.
    #[error("access denied: {0}")]
    Denied(String),
    /// The identity is under a revocation lock.
    #[error("identity is locked: {0}")]
    Locked(String),
    /// The credential (certificate, token) is past its validity.
    #[error("credential expired")]
    Expired,
}
