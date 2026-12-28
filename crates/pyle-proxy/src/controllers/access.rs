//! HTTP access checks shared by the control API.
use crate::{
    locks::{LockState, Locks},
    security::PyleIdentity,
};
use pyle_common::Identity;
use r2e::prelude::*;

/// Refuses a locked identity, and everybody while the locks cannot be read.
pub(super) fn ensure_unlocked(locks: &Locks, sub: &str) -> Result<(), (&'static str, HttpError)> {
    match locks.check(sub) {
        LockState::Free => Ok(()),
        LockState::Locked(lock) => Err((
            "locked",
            HttpError::forbidden(format!("this identity is locked: {}", lock.reason)),
        )),
        LockState::Unknown => Err((
            "locks_unavailable",
            HttpError::from_status(
                StatusCode::SERVICE_UNAVAILABLE,
                "pyle cannot check revocations right now, try again later",
            ),
        )),
    }
}

/// The caller, unless it is locked: a lock holds here as everywhere, and
/// groups withdrawn since the token was issued are stripped.
pub(super) fn caller(user: &PyleIdentity, locks: &Locks) -> Result<Identity, HttpError> {
    let (identity, _) = locks
        .memberships()
        .current(user.identity(), user.issued_at());
    ensure_unlocked(locks, &identity.sub).map_err(|(_, refusal)| refusal)?;
    Ok(identity)
}

/// All bearer-authenticated callbacks use the same exact header syntax.
pub(super) fn require_bearer(
    headers: &HeaderMap,
    secret: &str,
    message: &'static str,
) -> Result<(), HttpError> {
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if token.is_some_and(|token| same(token.as_bytes(), secret.as_bytes())) {
        Ok(())
    } else {
        Err(HttpError::unauthorized(message))
    }
}

/// Constant-time comparison without leaking the secret's byte length.
fn same(a: &[u8], b: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff = 0u8;
    for (x, y) in da.iter().zip(db.iter()) {
        diff |= std::hint::black_box(*x ^ *y);
    }
    std::hint::black_box(diff) == 0
}
