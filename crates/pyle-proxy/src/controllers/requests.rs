use pyle_common::Identity;
use pyle_common::access::reason;
use pyle_common::api::{
    AccessRequest, AccessRequestBody, AccessRequestsResponse, DenyBody, NewAccessRequest,
};
use r2e::prelude::*;
use serde::Deserialize;

use crate::access_requests::{AccessRequests, RequestError, Verdict};
use crate::controllers::certs::ensure_unlocked;
use crate::locks::Locks;
use crate::rate_limit::ApiRateLimit;
use crate::security::PyleIdentity;

/// Access for a time, on request. Asking needs a valid Keycloak access
/// token; answering needs, on top, to belong to an approver group of the
/// policy. See docs/access/access-requests.md.
#[controller(path = "/api/v1")]
pub struct RequestsController {
    #[inject(identity)]
    user: PyleIdentity,
    #[inject]
    requests: AccessRequests,
    #[inject]
    locks: Locks,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct ListQuery {
    /// The answered and expired requests too.
    all: bool,
}

#[routes]
impl RequestsController {
    /// Asks for a role the policy lets the caller's groups request.
    #[post("/requests")]
    #[guard(ApiRateLimit::spec())]
    async fn create(
        &self,
        Json(body): Json<AccessRequestBody>,
    ) -> Result<Json<AccessRequest>, HttpError> {
        self.user
            .check_console(&self.locks, crate::console::Action::Request)?;
        let requester = caller(&self.user, &self.locks)?;
        let new = NewAccessRequest::try_from(body)
            .map_err(|error| HttpError::bad_request(error.to_string()))?;
        let request = self
            .requests
            .create(&requester, new)
            .await
            .map_err(refusal)?;
        Ok(Json(request))
    }

    /// The caller's own requests, newest first.
    #[get("/requests")]
    #[guard(ApiRateLimit::spec())]
    async fn mine(&self) -> Result<Json<AccessRequestsResponse>, HttpError> {
        let who = caller(&self.user, &self.locks)?;
        let requests = self.requests.mine(&who).await.map_err(refusal)?;
        Ok(Json(AccessRequestsResponse { requests }))
    }

    /// The requests waiting for an answer (`?all=true`: every one): all of
    /// them for an administrator, the ones they may answer for an approver.
    #[get("/admin/requests")]
    #[guard(ApiRateLimit::spec())]
    async fn list(
        &self,
        Query(query): Query<ListQuery>,
    ) -> Result<Json<AccessRequestsResponse>, HttpError> {
        let who = caller(&self.user, &self.locks)?;
        let requests = self.requests.list(&who, query.all).await.map_err(refusal)?;
        Ok(Json(AccessRequestsResponse { requests }))
    }

    /// Approves a pending request: the access starts now.
    #[post("/admin/requests/{id}/approve")]
    #[guard(ApiRateLimit::spec())]
    async fn approve(&self, Path(id): Path<String>) -> Result<Json<AccessRequest>, HttpError> {
        self.user
            .check_console(&self.locks, crate::console::Action::Decide)?;
        let approver = caller(&self.user, &self.locks)?;
        let decided = self
            .requests
            .decide(&approver, &id, Verdict::Approve)
            .await
            .map_err(refusal)?;
        Ok(Json(decided))
    }

    /// Refuses a pending request; the body may say why.
    #[post("/admin/requests/{id}/deny")]
    #[guard(ApiRateLimit::spec())]
    async fn deny(
        &self,
        Path(id): Path<String>,
        Json(body): Json<DenyBody>,
    ) -> Result<Json<AccessRequest>, HttpError> {
        self.user
            .check_console(&self.locks, crate::console::Action::Decide)?;
        let approver = caller(&self.user, &self.locks)?;
        // A blank reason is a reason left out.
        let note = match body.reason.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(text) => Some(reason(text).map_err(|e| HttpError::bad_request(e.to_string()))?),
        };
        let decided = self
            .requests
            .decide(&approver, &id, Verdict::Deny { note })
            .await
            .map_err(refusal)?;
        Ok(Json(decided))
    }
}

/// The caller, unless it is locked: a lock holds here as everywhere, and
/// groups withdrawn since the token was issued are stripped.
fn caller(user: &PyleIdentity, locks: &Locks) -> Result<Identity, HttpError> {
    let (identity, _) = locks
        .memberships()
        .current(user.identity(), user.issued_at());
    ensure_unlocked(locks, &identity.sub).map_err(|(_, refusal)| refusal)?;
    Ok(identity)
}

fn refusal(error: RequestError) -> HttpError {
    let message = error.to_string();
    match error {
        RequestError::Disabled => HttpError::from_status(StatusCode::NOT_IMPLEMENTED, message),
        RequestError::TooLong { .. } => HttpError::bad_request(message),
        RequestError::NotRequestable { .. }
        | RequestError::OwnRequest
        | RequestError::NotApprover
        | RequestError::NoRequestsToAnswer => HttpError::forbidden(message),
        RequestError::NotFound(_) => HttpError::not_found(message),
        RequestError::AlreadyHeld { .. }
        | RequestError::AlreadyPending { .. }
        | RequestError::NotPending { .. } => HttpError::from_status(StatusCode::CONFLICT, message),
        RequestError::Store(error) => {
            tracing::error!(%error, "state store request failed");
            HttpError::from_status(StatusCode::SERVICE_UNAVAILABLE, message)
        }
    }
}
