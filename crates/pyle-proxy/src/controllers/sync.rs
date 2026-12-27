//! The directory tells: `POST /api/v1/sync/users`.
//!
//! Whatever knows that a user changed — an event listener of the identity
//! provider, a SCIM bridge, an offboarding script — says what the user is
//! now, and it is applied at once, the way a synchronization cycle would
//! ([`crate::directory_sync`]). The caller holds a secret of its own
//! (`pyle.sync_webhook.secret`), not a user token: it can lock and unlock
//! through the directory's locks only, never read anything.

use std::time::Duration;

use pyle_common::{GroupName, Sub};
use r2e::prelude::*;
use serde::{Deserialize, Serialize};

use crate::config::PyleSettings;
use crate::directory_sync::{Enforcer, Report, UserState};
use crate::locks::Locks;
use crate::sessions::Sessions;

/// How the source is called in lock reasons and in the audit trail.
const DIRECTORY: &str = "the directory";

/// What the directory says of one user. `groups` only goes with `enabled`,
/// which is why the state is not a boolean next to a list.
#[derive(Debug, Deserialize)]
pub struct UserNotification {
    pub sub: Sub,
    #[serde(flatten)]
    pub state: NotifiedState,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum NotifiedState {
    Enabled {
        /// Every group the user is in, under the names certificates carry.
        /// Left out: groups are not this caller's business, none is
        /// withdrawn.
        groups: Option<Vec<GroupName>>,
    },
    Disabled,
    Deleted,
}

impl From<NotifiedState> for UserState {
    fn from(state: NotifiedState) -> Self {
        match state {
            NotifiedState::Enabled { groups } => UserState::Enabled { groups },
            NotifiedState::Disabled => UserState::Disabled,
            NotifiedState::Deleted => UserState::Deleted,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct NotificationOutcome {
    /// `false`: the identity holds no certificate, no session and no lock of
    /// the directory; there was nothing to apply.
    pub known: bool,
    pub locked: bool,
    pub unlocked: bool,
    pub groups_withdrawn: bool,
    /// Sessions closed on this instance; the others close theirs within
    /// seconds.
    pub sessions_closed: usize,
}

#[controller(path = "/api/v1/sync")]
pub struct SyncController {
    #[inject]
    settings: PyleSettings,
    #[inject]
    locks: Locks,
    #[inject]
    sessions: Sessions,
}

#[routes]
impl SyncController {
    // No per-identity budget: the caller has none. Wrong secrets fall under
    // the limit on authentication failures, like any 401.
    #[post("/users")]
    async fn user(
        &self,
        headers: HeaderMap,
        body: bytes::Bytes,
    ) -> Result<Json<NotificationOutcome>, HttpError> {
        authorize(
            self.settings
                .sync_webhook
                .secret
                .as_ref()
                .map(secrecy::ExposeSecret::expose_secret),
            &headers,
        )?;
        let notification: UserNotification = serde_json::from_slice(&body)
            .map_err(|error| HttpError::bad_request(format!("invalid notification: {error}")))?;
        let enforcer = Enforcer::new(
            self.locks.clone(),
            self.sessions.clone(),
            Duration::from_secs(self.settings.ca.cert_ttl_secs.get()),
        );
        let UserNotification { sub, state } = notification;
        let user_state: UserState = state.into();
        let mut report = Report::default();
        let existing = enforcer.subjects().await.map_err(store_error)?.remove(&sub);
        let known = existing.is_some();
        match existing {
            Some(subject) => {
                enforcer
                    .apply(DIRECTORY, &sub, &subject, &user_state, &mut report)
                    .await
                    .map_err(store_error)?;
                enforcer.close_sessions(&mut report);
            }
            None if matches!(user_state, UserState::Disabled | UserState::Deleted) => {
                // Lock even when no certificate is known yet so a still-valid
                // JWT obtained before offboarding cannot mint a fresh cert.
                enforcer
                    .apply(
                        DIRECTORY,
                        &sub,
                        &Default::default(),
                        &user_state,
                        &mut report,
                    )
                    .await
                    .map_err(store_error)?;
            }
            None => {}
        }
        tracing::info!(%sub, known, ?report, "directory notification");
        Ok(Json(NotificationOutcome {
            known,
            locked: report.locked > 0,
            unlocked: report.unlocked > 0,
            groups_withdrawn: report.withdrawn > 0,
            sessions_closed: report.sessions_closed,
        }))
    }
}

/// `Authorization: Bearer <pyle.sync_webhook.secret>`. Without a configured
/// secret the route does not exist.
fn authorize(secret: Option<&str>, headers: &HeaderMap) -> Result<(), HttpError> {
    let Some(secret) = secret else {
        return Err(HttpError::not_found("not found"));
    };
    let presented = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    match presented {
        Some(presented) if same(presented.as_bytes(), secret.as_bytes()) => Ok(()),
        _ => Err(HttpError::unauthorized(
            "the directory webhook needs its secret as a bearer token",
        )),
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

fn store_error(error: crate::store::StoreError) -> HttpError {
    tracing::error!(%error, "state store request failed");
    HttpError::from_status(
        StatusCode::SERVICE_UNAVAILABLE,
        "the state store is unreachable, try again later",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bearer(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", value.parse().unwrap());
        headers
    }

    #[test]
    fn the_secret_is_the_only_way_in() {
        assert!(authorize(Some("s3cret"), &bearer("Bearer s3cret")).is_ok());
        assert!(authorize(Some("s3cret"), &bearer("Bearer s3cre")).is_err());
        assert!(authorize(Some("s3cret"), &bearer("Bearer s3creT")).is_err());
        assert!(authorize(Some("s3cret"), &bearer("s3cret")).is_err());
        assert!(authorize(Some("s3cret"), &HeaderMap::new()).is_err());
        // Not configured: nothing gets in, whatever is presented.
        assert!(authorize(None, &bearer("Bearer ")).is_err());
    }

    #[test]
    fn a_notification_names_one_state() {
        let read = |body: &str| serde_json::from_str::<UserNotification>(body);
        let enabled = read(r#"{"sub":"u1","state":"enabled","groups":["a","/a"]}"#).unwrap();
        assert!(matches!(
            enabled.state,
            NotifiedState::Enabled { groups: Some(groups) } if groups.len() == 2
        ));
        assert!(matches!(
            read(r#"{"sub":"u1","state":"enabled"}"#).unwrap().state,
            NotifiedState::Enabled { groups: None }
        ));
        assert!(matches!(
            read(r#"{"sub":"u1","state":"disabled"}"#).unwrap().state,
            NotifiedState::Disabled
        ));
        assert!(read(r#"{"sub":"","state":"deleted"}"#).is_err());
        assert!(read(r#"{"sub":"u1"}"#).is_err());
        assert!(read(r#"{"sub":"u1","state":"enabled","groups":[""]}"#).is_err());
    }
}
