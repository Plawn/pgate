use super::*;

/// Resolve the one target of an already parsed request before writing the lock.
pub(super) async fn resolve(
    locks: &Locks,
    request: LockRequest,
    author: Username,
) -> Result<LockInfo, HttpError> {
    let (sub, username) = match request.target {
        LockTarget::Sub(sub) => {
            let username = locks.username_of(&sub);
            (sub, username)
        }
        LockTarget::User(user) => match locks.find_sub(&user).await.map_err(store_error)? {
            SubLookup::Found(sub) => (sub, Some(user)),
            SubLookup::NotFound => {
                return Err(HttpError::not_found(format!(
                    "pyle has never seen a user named \"{user}\": \
                         lock the identity by its Keycloak id (sub) instead"
                )));
            }
            SubLookup::Ambiguous(subs) => {
                return Err(HttpError::from_status(
                    StatusCode::CONFLICT,
                    format!(
                        "multiple identities were seen under \"{user}\" ({}): \
                             lock the intended identity by its Keycloak id (sub) instead",
                        subs.join(", ")
                    ),
                ));
            }
        },
    };
    let now = unix_now();
    Ok(LockInfo {
        sub,
        username,
        reason: request.reason.into_string(),
        author,
        created_at: now,
        expires_at: request.ttl_secs.map(|ttl| now.saturating_add(ttl.get())),
    })
}
