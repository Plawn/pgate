//! Asking, listing and answering: the rules of an access request, on top of
//! the state store that holds them.

use pyle_common::api::{AccessRequest, NewAccessRequest, RequestState};
use pyle_common::{DatabaseName, Identity, Reason, RequestId, RoleName};
use r2e::prelude::*;

use super::webhook::{Webhook, lifetime};
use crate::config::PyleSettings;
use crate::policy::Policy;
use crate::sessions::random_id;
use crate::store::{Store, StoreError};

/// Why a request, or its answer, is refused.
#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    #[error("access requests are disabled: pyled runs without a state store (pyle.store.url)")]
    Disabled,
    /// One answer for "no such database", "no such role" and "not for
    /// you", as on the PostgreSQL port.
    #[error(
        "you may not ask for role \"{role}\" on database \"{database}\": \
         `pyle db ls` shows what you may ask for"
    )]
    NotRequestable {
        database: DatabaseName,
        role: RoleName,
    },
    #[error("an access to role \"{role}\" on database \"{database}\" lasts {max} at most")]
    TooLong {
        database: DatabaseName,
        role: RoleName,
        max: String,
    },
    #[error("you already hold role \"{role}\" on database \"{database}\"")]
    AlreadyHeld {
        database: DatabaseName,
        role: RoleName,
    },
    #[error("you already have a request waiting for role \"{role}\" on database \"{database}\"")]
    AlreadyPending {
        database: DatabaseName,
        role: RoleName,
    },
    #[error("no access request \"{0}\"")]
    NotFound(RequestId),
    #[error("request \"{id}\" is not waiting for an answer: it is {status}")]
    NotPending { id: RequestId, status: &'static str },
    #[error("nobody answers their own request")]
    OwnRequest,
    #[error("you are not an approver of this request")]
    NotApprover,
    #[error("this needs the pyle administrator role, or to be an approver")]
    NoRequestsToAnswer,
    #[error("the state store is unreachable, try again later")]
    Store(#[from] StoreError),
}

/// The answer to a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Approve,
    Deny { note: Option<Reason> },
}

#[derive(Clone)]
pub struct AccessRequests {
    store: Store,
    policy: Policy,
    webhook: Option<Webhook>,
}

impl AccessRequests {
    pub fn new(store: Store, policy: Policy, webhook: Option<Webhook>) -> Self {
        Self {
            store,
            policy,
            webhook,
        }
    }

    fn enabled(&self) -> Result<(), RequestError> {
        if self.store.is_shared() {
            Ok(())
        } else {
            Err(RequestError::Disabled)
        }
    }

    /// Records what `requester` asks for, and tells the approvers.
    pub async fn create(
        &self,
        requester: &Identity,
        new: NewAccessRequest,
    ) -> Result<AccessRequest, RequestError> {
        self.enabled()?;
        let (database, role) = (new.database.clone(), new.role.clone());
        // A reload cannot split the standing grant and request checks.
        let rules = self.policy.rules();
        if rules.holds(requester, &new.database, &new.role) {
            return Err(RequestError::AlreadyHeld { database, role });
        }
        let Some(askable) = rules.askable(requester, &new.database, &new.role) else {
            return Err(RequestError::NotRequestable { database, role });
        };
        if new.ttl_secs > askable.max_ttl_secs {
            return Err(RequestError::TooLong {
                database,
                role,
                max: lifetime(askable.max_ttl_secs.get()),
            });
        }
        let id = RequestId::new(random_id(4)).expect("a hexadecimal id is a valid name");
        let created = self
            .store
            .create_request(&id, requester, &new, &askable.groups)
            .await?;
        let Some(request) = created else {
            return Err(RequestError::AlreadyPending { database, role });
        };
        tracing::info!(
            target: "pyle::audit",
            event = "access_requested",
            request = %request.id,
            sub = %request.sub,
            username = %request.username,
            database = %request.database,
            role = %request.role,
            reason = %request.reason,
            ttl_secs = request.ttl_secs.get(),
            "temporary access requested"
        );
        if let Some(webhook) = &self.webhook {
            webhook.announce(&request);
        }
        Ok(request)
    }

    /// The requests of `requester`, newest first.
    pub async fn mine(&self, requester: &Identity) -> Result<Vec<AccessRequest>, RequestError> {
        self.enabled()?;
        Ok(self.store.requests_of(&requester.sub).await?)
    }

    /// What `reader` may see of everybody's requests: all of them for an
    /// administrator, the ones they may answer for an approver. Without
    /// `all`, only the ones waiting for an answer.
    pub async fn list(
        &self,
        reader: &Identity,
        all: bool,
    ) -> Result<Vec<AccessRequest>, RequestError> {
        if !reader.is_admin && !self.policy.is_approver(reader) {
            return Err(RequestError::NoRequestsToAnswer);
        }
        self.enabled()?;
        let mut requests = self.store.requests(!all).await?;
        if !reader.is_admin {
            let rules = self.policy.rules();
            requests.retain(|request| rules.may_decide(reader, request));
        }
        Ok(requests)
    }

    /// Answers a pending request. An approval takes effect at once here, and
    /// on the other instances as soon as the store tells them.
    pub async fn decide(
        &self,
        approver: &Identity,
        id: &RequestId,
        verdict: Verdict,
    ) -> Result<AccessRequest, RequestError> {
        self.enabled()?;
        if !self.policy.is_approver(approver) {
            return Err(RequestError::NotApprover);
        }
        let not_found = || RequestError::NotFound(id.clone());
        let request = self.store.request(id).await?.ok_or_else(not_found)?;
        if request.sub == approver.sub {
            return Err(RequestError::OwnRequest);
        }
        if !self.policy.may_decide(approver, &request) {
            return Err(RequestError::NotApprover);
        }
        let not_pending = |state: &RequestState| RequestError::NotPending {
            id: id.clone(),
            status: state.status(),
        };
        if request.state != RequestState::Pending {
            return Err(not_pending(&request.state));
        }
        let decided = match &verdict {
            Verdict::Approve => self.store.approve_request(id, approver).await?,
            Verdict::Deny { note } => self.store.deny_request(id, approver, note.as_ref()).await?,
        };
        let Some(decided) = decided else {
            // Somebody else answered in between.
            let now = self.store.request(id).await?.ok_or_else(not_found)?;
            return Err(not_pending(&now.state));
        };
        let event = match verdict {
            Verdict::Approve => "access_approved",
            Verdict::Deny { .. } => "access_denied",
        };
        tracing::info!(
            target: "pyle::audit",
            event,
            request = %decided.id,
            sub = %decided.sub,
            username = %decided.username,
            database = %decided.database,
            role = %decided.role,
            author = %approver.username,
            expires_at = decided.state.expires_at(),
            "access request answered"
        );
        if verdict == Verdict::Approve
            && let Err(error) = self.policy.grants().resync().await
        {
            // The periodic pass reads it within seconds.
            tracing::warn!(%error, "cannot read the granted accesses from the state store");
        }
        Ok(decided)
    }
}

#[producer]
pub fn create_access_requests(
    store: Store,
    policy: Policy,
    settings: PyleSettings,
) -> Result<AccessRequests, BootError> {
    let config = &settings.access_requests;
    let webhook = match &config.webhook_url {
        Some(raw) => {
            let parsed = url::Url::parse(secrecy::ExposeSecret::expose_secret(raw))
                .map_err(|e| format!("pyle.access_requests.webhook_url: invalid URL: {e}"))?;
            let is_loopback = parsed
                .host_str()
                .is_some_and(|h| matches!(h, "localhost" | "127.0.0.1" | "::1" | "[::1]"));
            if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
                return Err(
                    "pyle.access_requests.webhook_url must use https:// (http:// is allowed for loopback only)"
                        .into(),
                );
            }
            Some(Webhook::with_format(
                secrecy::ExposeSecret::expose_secret(raw).to_owned(),
                config.webhook_timeout(),
                config.webhook_format,
            ))
        }
        None => None,
    };
    Ok(AccessRequests::new(store, policy, webhook))
}
