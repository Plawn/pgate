//! What a client is told when it is turned away, and what the audit keeps.
//!
//! Every refusal after the TLS handshake is a PostgreSQL `ErrorResponse`
//! followed by a clean close, so the user reads why in their client.

use std::net::SocketAddr;

use pgate_common::{GroupName, Identity};
use r2e::rt::io::{AsyncWrite, AsyncWriteExt};

use crate::locks::{LockState, Locks};
use crate::pg::protocol::{ErrorResponse, Startup, sqlstate};

pub(super) const LOGIN_HINT: &str = "Run `pgate login`, then connect again.";

/// Why `identity` may not open a session, if it may not.
pub(super) fn lock_refusal(locks: &Locks, identity: &Identity) -> Option<(&'static str, ErrorResponse)> {
    match locks.check(&identity.sub) {
        LockState::Free => None,
        LockState::Locked(lock) => Some((
            "locked",
            auth_refusal("this identity is locked")
                .detail(format!("Reason: {}", lock.reason))
                .hint("Contact your administrator."),
        )),
        // Failing closed: an identity locked a minute ago must not get in
        // because the store that says so is down.
        LockState::Unknown => Some((
            "locks_unavailable",
            ErrorResponse::fatal(
                sqlstate::CANNOT_CONNECT_NOW,
                "pgate cannot check revocations right now, try again later",
            ),
        )),
    }
}

/// What a client is told when the groups that allowed a session are gone.
pub(super) fn membership_refusal(groups: &[GroupName]) -> ErrorResponse {
    auth_refusal("your access to this database was withdrawn")
        .detail(membership_detail(groups))
        .hint(LOGIN_HINT)
}

pub(super) fn membership_detail(groups: &[GroupName]) -> String {
    format!("You are no longer a member of: {}.", groups.join(", "))
}

/// What a client is told when its session is closed under it.
pub(super) fn termination(message: impl Into<String>) -> ErrorResponse {
    ErrorResponse::fatal(sqlstate::ADMIN_SHUTDOWN, message)
}

pub(super) fn auth_refusal(message: &str) -> ErrorResponse {
    ErrorResponse::fatal(sqlstate::INVALID_AUTHORIZATION, message)
}

pub(super) fn audit_refusal(
    peer: SocketAddr,
    reason: &'static str,
    identity: Option<&Identity>,
    startup: Option<&Startup>,
) {
    crate::metrics::connection_refused(reason);
    tracing::warn!(
        target: "pgate::audit",
        event = "pg_auth_failed",
        reason,
        %peer,
        sub = identity.map(|identity| identity.sub.as_str()),
        username = identity.map(|identity| identity.username.as_str()),
        database = startup.map(|startup| startup.database.as_str()),
        role = startup.map(|startup| startup.user.as_str()),
        "pg connection refused"
    );
}

/// Sends the error and closes our side cleanly, so the client reads the
/// message instead of a reset.
pub(super) async fn refuse<S>(stream: &mut S, refusal: &ErrorResponse)
where
    S: AsyncWrite + Unpin,
{
    if stream.write_all(&refusal.encode()).await.is_ok() {
        let _ = stream.shutdown().await;
    }
}
