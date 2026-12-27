//! Extra restrictions for writes made with the console OIDC client.
//! The existing request and session controllers still perform all business checks.
use crate::config::ConsoleSettings;
use crate::locks::Locks;
use crate::security::PyleIdentity;
use r2e::http::Method;
use r2e::prelude::*;
use serde::Deserialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Request,
    Decide,
    CloseSession,
    FollowSsh,
    Simulate,
}

impl Action {
    pub fn name(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Decide => "decide",
            Self::CloseSession => "close_session",
            Self::Simulate => "simulate",
            Self::FollowSsh => "follow_ssh",
        }
    }

    fn role(self) -> &'static str {
        match self {
            Self::Request => "pyle-console-request",
            Self::Decide => "pyle-console-decide",
            Self::CloseSession => "pyle-console-close-session",
            Self::Simulate => "pyle-console-simulate",
            Self::FollowSsh => "pyle-console-follow-ssh",
        }
    }

    /// This only selects the controller that must authenticate and authorize
    /// the request. Do not trust any token claims in the pre-auth middleware.
    pub(super) fn route(method: &Method, path: &str) -> Option<Self> {
        let parts: Vec<_> = path.strip_prefix("/api/v1/")?.split('/').collect();
        match (method, parts.as_slice()) {
            (&Method::POST, ["admin", "policy", "simulate"]) => Some(Self::Simulate),
            (&Method::POST, ["admin", "sessions", id, "live"]) if !id.is_empty() => {
                Some(Self::FollowSsh)
            }
            (&Method::POST, ["requests"]) => Some(Self::Request),
            (&Method::POST, ["admin", "requests", id, "approve" | "deny"]) if !id.is_empty() => {
                Some(Self::Decide)
            }
            (&Method::DELETE, ["admin", "sessions", id]) if !id.is_empty() => {
                Some(Self::CloseSession)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Permissions(Vec<Action>);

impl Permissions {
    pub(crate) fn for_client(
        settings: &ConsoleSettings,
        client: Option<&str>,
        roles: &[String],
    ) -> Option<Self> {
        if client != Some(settings.client_id.as_str()) {
            return None;
        }
        let mut allowed = Vec::new();
        if settings.enabled {
            for action in &settings.actions {
                if roles.iter().any(|role| role == action.role()) && !allowed.contains(action) {
                    allowed.push(*action);
                }
            }
        }
        Some(Self(allowed))
    }
    pub(crate) fn list(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|action| action.name().to_owned())
            .collect()
    }
    pub(crate) fn require(
        &self,
        user: &PyleIdentity,
        locks: &Locks,
        action: Action,
    ) -> Result<(), HttpError> {
        if !self.0.contains(&action) || !user.is_admin_effective(locks) {
            tracing::warn!(target:"pyle::audit",event="console_permission_denied",sub=%user.identity().sub,action=action.name(),"console permission denied");
            return Err(HttpError::forbidden("missing console permission"));
        }
        tracing::info!(target:"pyle::audit",event="console_action_requested",sub=%user.identity().sub,action=action.name(),"console operation submitted");
        Ok(())
    }
}
