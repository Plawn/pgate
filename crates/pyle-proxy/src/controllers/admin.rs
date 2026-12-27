use pyle_common::Username;
use pyle_common::api::{
    AuditQuery, AuditResponse, LockBody, LockInfo, LockRequest, LockResponse, LockTarget,
    LocksResponse, SessionInfo, SessionsResponse,
};
use r2e::prelude::*;

use crate::rate_limit::ApiRateLimit;

use crate::audit::Audit;
use crate::controllers::certs::ensure_unlocked;
use crate::locks::{Locks, SubLookup, unix_now};
use crate::security::PyleIdentity;
use crate::sessions::{CloseReason, KillOutcome, Sessions};
use crate::store::StoreError;

/// The filter of the audit trail that the console has and `AuditQuery`, which
/// `pyle admin audit` builds, does not: read from the same query string.
#[derive(serde::Deserialize)]
struct ApplicationFilter {
    #[serde(default)]
    application: Option<String>,
}

/// Longest reason kept with a lock.
const MAX_REASON: usize = 500;

/// Revocation. Every route needs a token carrying the administrator role
/// (`pyle.auth.admin_role`, on the `pyle.auth.audience` client).
#[controller(path = "/api/v1/admin")]
pub struct AdminController {
    #[inject(identity)]
    user: PyleIdentity,
    #[inject]
    locks: Locks,
    #[inject]
    sessions: Sessions,
    #[inject]
    audit: Audit,
}

#[routes]
impl AdminController {
    #[get("/delegations")]
    #[guard(ApiRateLimit::spec())]
    async fn delegations(&self) -> Result<Json<serde_json::Value>, HttpError> {
        admin(&self.user, &self.locks)?;
        let store = self.locks.store();
        let leases = store.delegations().await.map_err(store_error)?;
        Ok(Json(
            serde_json::json!({"shared":store.is_shared(),"delegations":leases}),
        ))
    }

    #[post("/delegations/revoke")]
    #[guard(ApiRateLimit::spec())]
    async fn revoke_delegation(
        &self,
        Json(body): Json<pyle_common::api::RevokeDelegation>,
    ) -> Result<Json<serde_json::Value>, HttpError> {
        let author = admin(&self.user, &self.locks)?;
        let reason = body.reason.trim();
        if reason.is_empty()
            || reason.len() > MAX_REASON
            || reason.chars().any(char::is_control)
            || body.id.is_empty()
            || body.id.len() > 128
            || !body.id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(HttpError::bad_request(
                "expected a certificate serial and a reason",
            ));
        }
        if !self
            .locks
            .store()
            .revoke_delegation(&body.id)
            .await
            .map_err(store_error)?
        {
            return Err(HttpError::from_status(
                StatusCode::NOT_FOUND,
                "no active delegation",
            ));
        }
        tracing::warn!(target:"pyle::audit",event="delegation_revoked",serial=%body.id,%author,reason,"delegation revoked");
        Ok(Json(serde_json::json!({"id":body.id,"status":"revoked"})))
    }

    #[get("/devices")]
    #[guard(ApiRateLimit::spec())]
    async fn devices(&self) -> Result<Json<pyle_common::devices::Inventory>, HttpError> {
        admin(&self.user, &self.locks)?;
        crate::devices::inventory(self.locks.store(), None)
            .await
            .map(Json)
    }

    #[post("/devices/approve")]
    #[guard(ApiRateLimit::spec())]
    async fn approve_device(
        &self,
        Json(body): Json<pyle_common::devices::DeviceDecision>,
    ) -> Result<Json<serde_json::Value>, HttpError> {
        let author = admin(&self.user, &self.locks)?;
        crate::devices::decide(self.locks.store(), &self.sessions, author, body, false)
            .await
            .map(Json)
    }

    #[post("/devices/revoke")]
    #[guard(ApiRateLimit::spec())]
    async fn revoke_device(
        &self,
        Json(body): Json<pyle_common::devices::DeviceDecision>,
    ) -> Result<Json<serde_json::Value>, HttpError> {
        let author = admin(&self.user, &self.locks)?;
        crate::devices::decide(self.locks.store(), &self.sessions, author, body, true)
            .await
            .map(Json)
    }

    /// The audit trail, newest first. Every filter is an exact match but
    /// `application`, a part of the `application_name`, case aside.
    #[get("/audit")]
    #[guard(ApiRateLimit::spec())]
    async fn audit(
        &self,
        Query(query): Query<AuditQuery>,
        Query(by): Query<ApplicationFilter>,
    ) -> Result<Json<AuditResponse>, HttpError> {
        admin(&self.user, &self.locks)?;
        let events = self
            .audit
            .search_by(&query, by.application.as_deref())
            .await
            .map_err(store_error)?;
        Ok(Json(AuditResponse {
            events,
            persisted: self.audit.is_persisted(),
        }))
    }

    #[get("/locks")]
    #[guard(ApiRateLimit::spec())]
    async fn locks(&self) -> Result<Json<LocksResponse>, HttpError> {
        admin(&self.user, &self.locks)?;
        Ok(Json(LocksResponse {
            locks: self.locks.list(),
        }))
    }

    /// Locks an identity: no certificate, no new session, and the sessions it
    /// has open are closed.
    #[post("/locks")]
    #[guard(ApiRateLimit::spec())]
    async fn lock(&self, Json(body): Json<LockBody>) -> Result<Json<LockResponse>, HttpError> {
        let author = admin(&self.user, &self.locks)?;
        let request = LockRequest::try_from(body)
            .map_err(|error| HttpError::bad_request(error.to_string()))?;
        let reason = request.reason.trim();
        if reason.is_empty() {
            return Err(HttpError::bad_request("a reason is required"));
        }
        if reason.chars().count() > MAX_REASON {
            return Err(HttpError::bad_request(format!(
                "the reason is limited to {MAX_REASON} characters"
            )));
        }
        let (sub, username) = match request.target {
            LockTarget::Sub(sub) => {
                let username = self.locks.username_of(&sub);
                (sub, username)
            }
            LockTarget::User(user) => {
                match self.locks.find_sub(&user).await.map_err(store_error)? {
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
                }
            }
        };
        let now = unix_now();
        let lock = LockInfo {
            sub,
            username,
            reason: reason.to_owned(),
            author: author.clone(),
            created_at: now,
            expires_at: request.ttl_secs.map(|ttl| now.saturating_add(ttl.get())),
        };
        self.locks.lock(lock.clone()).await.map_err(store_error)?;
        // The sessions held here; the other instances are told by the store.
        let sessions_closed = self.sessions.close_identity(
            &lock.sub,
            &CloseReason::Locked {
                reason: lock.reason.clone(),
            },
        );
        tracing::warn!(
            target: "pyle::audit",
            event = "identity_locked",
            sub = %lock.sub,
            username = lock.username.as_deref(),
            reason = %lock.reason,
            %author,
            expires_at = lock.expires_at,
            sessions_closed,
            "identity locked"
        );
        Ok(Json(LockResponse {
            lock,
            sessions_closed,
        }))
    }

    /// Removes a lock, named by the `sub` or the user name it holds.
    #[delete("/locks/{user}")]
    #[guard(ApiRateLimit::spec())]
    async fn unlock(&self, Path(user): Path<String>) -> Result<Json<LockInfo>, HttpError> {
        let author = admin(&self.user, &self.locks)?;
        let locks = self.locks.list();
        let lock = match locks.iter().find(|lock| lock.sub == user.as_str()).cloned() {
            Some(by_sub) => by_sub,
            None => {
                let mut by_name: Vec<LockInfo> = locks
                    .into_iter()
                    .filter(|lock| lock.username.as_deref() == Some(user.as_str()))
                    .collect();
                match by_name.len() {
                    0 => return Err(HttpError::not_found(format!("\"{user}\" is not locked"))),
                    1 => by_name.pop().expect("len is 1"),
                    _ => {
                        let subs: Vec<&str> =
                            by_name.iter().map(|lock| lock.sub.as_str()).collect();
                        return Err(HttpError::from_status(
                            StatusCode::CONFLICT,
                            format!(
                                "multiple locked identities share the name \"{user}\" ({}): \
                                 unlock by Keycloak id (sub) instead",
                                subs.join(", ")
                            ),
                        ));
                    }
                }
            }
        };
        self.locks.unlock(&lock.sub).await.map_err(store_error)?;
        tracing::warn!(
            target: "pyle::audit",
            event = "identity_unlocked",
            sub = %lock.sub,
            username = lock.username.as_deref(),
            %author,
            "identity unlocked"
        );
        Ok(Json(lock))
    }

    /// The sessions open on every instance.
    #[get("/sessions")]
    #[guard(ApiRateLimit::spec())]
    async fn sessions(&self) -> Result<Json<SessionsResponse>, HttpError> {
        admin(&self.user, &self.locks)?;
        let sessions = self.sessions.all().await.map_err(store_error)?;
        Ok(Json(SessionsResponse { sessions }))
    }

    /// Closes one session, whichever instance holds it.
    #[delete("/sessions/{id}")]
    #[guard(ApiRateLimit::spec())]
    async fn kill(&self, Path(id): Path<String>) -> Result<Json<SessionInfo>, HttpError> {
        self.user
            .check_action(&self.locks, crate::console::Action::CloseSession)?;
        let author = admin(&self.user, &self.locks)?;
        let all = self.sessions.all().await.map_err(store_error)?;
        let session = all
            .into_iter()
            .find(|session| session.id == id.as_str())
            .ok_or_else(|| HttpError::not_found(format!("no open session \"{id}\"")))?;
        let outcome = self
            .sessions
            .kill(&id, &author)
            .await
            .map_err(store_error)?;
        if outcome == KillOutcome::NotFound {
            return Err(HttpError::not_found(format!("no open session \"{id}\"")));
        }
        tracing::warn!(
            target: "pyle::audit",
            event = "session_kill_requested",
            session = %id,
            sub = %session.sub,
            username = %session.username,
            database = %session.database,
            role = %session.role,
            target_instance = %session.instance,
            local = (outcome == KillOutcome::Closed),
            %author,
            "session close requested by an administrator"
        );
        Ok(Json(session))
    }

    /// Lists all immutable external identity bindings (Slack/Teams -> canonical sub).
    #[get("/external-identities")]
    #[guard(ApiRateLimit::spec())]
    async fn external_identities(
        &self,
    ) -> Result<Json<Vec<crate::store::scim::ExternalIdentityRecord>>, HttpError> {
        admin(&self.user, &self.locks)?;
        self.locks
            .store()
            .list_external_identities()
            .await
            .map(Json)
            .map_err(store_error)
    }

    /// Creates or updates an immutable external identity binding for interactive JIT approvals.
    #[post("/external-identities")]
    #[guard(ApiRateLimit::spec())]
    async fn bind_external_identity(
        &self,
        Json(body): Json<crate::store::scim::ExternalIdentityRecord>,
    ) -> Result<Json<crate::store::scim::ExternalIdentityRecord>, HttpError> {
        let author = admin(&self.user, &self.locks)?;
        if !matches!(body.provider.as_str(), "slack" | "teams") {
            return Err(HttpError::bad_request(
                "provider must be `slack` or `teams`",
            ));
        }
        for (name, val) in [
            ("tenant_id", body.tenant_id.as_str()),
            ("external_user_id", body.external_user_id.as_str()),
            ("sub", body.sub.as_str()),
        ] {
            if val.trim().is_empty() || val.len() > 256 || val.chars().any(char::is_control) {
                return Err(HttpError::bad_request(format!("invalid {name}")));
            }
        }
        self.locks
            .store()
            .bind_external_identity(&body)
            .await
            .map_err(store_error)?;
        tracing::info!(
            target: "pyle::audit",
            event = "external_identity_bound",
            provider = %body.provider,
            tenant_id = %body.tenant_id,
            external_user_id = %body.external_user_id,
            sub = %body.sub,
            %author,
            "external identity bound"
        );
        Ok(Json(body))
    }

    /// Removes an external identity binding.
    #[delete("/external-identities/{provider}/{tenant_id}/{external_user_id}")]
    #[guard(ApiRateLimit::spec())]
    async fn delete_external_identity(
        &self,
        Path((provider, tenant_id, external_user_id)): Path<(String, String, String)>,
    ) -> Result<StatusCode, HttpError> {
        let author = admin(&self.user, &self.locks)?;
        let removed = self
            .locks
            .store()
            .delete_external_identity(&provider, &tenant_id, &external_user_id)
            .await
            .map_err(store_error)?;
        if !removed {
            return Err(HttpError::not_found("external identity binding not found"));
        }
        tracing::warn!(
            target: "pyle::audit",
            event = "external_identity_unbound",
            %provider,
            %tenant_id,
            %external_user_id,
            %author,
            "external identity unbound"
        );
        Ok(StatusCode::NO_CONTENT)
    }
}

/// The administrator's user name, or the refusal for anybody else: a lock
/// or a withdrawn `admin_groups` membership holds here as on every other route.
pub(super) fn admin(user: &PyleIdentity, locks: &Locks) -> Result<Username, HttpError> {
    let identity = user.identity();
    if !user.is_admin_effective(locks) {
        return Err(HttpError::forbidden(
            "this needs the pyle administrator role",
        ));
    }
    ensure_unlocked(locks, &identity.sub).map_err(|(_, refusal)| refusal)?;
    Ok(identity.username.clone())
}

fn store_error(error: StoreError) -> HttpError {
    tracing::error!(%error, "state store request failed");
    HttpError::from_status(
        StatusCode::SERVICE_UNAVAILABLE,
        "the state store is unreachable, try again later",
    )
}
