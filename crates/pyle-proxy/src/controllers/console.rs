use pyle_common::api::{ConsoleConfigResponse, ConsoleSessionResponse};
use r2e::prelude::*;

use crate::console::ConsoleAccess;
use crate::controllers::admin::admin;
use crate::locks::Locks;
use crate::rate_limit::ApiRateLimit;
use crate::security::PyleIdentity;

/// What the web console asks before it shows anything. Every page it has
/// reads the routes of `pyle admin`.
#[controller(path = "/api/v1")]
pub struct ConsoleController {
    #[inject(identity)]
    user: PyleIdentity,
    #[inject]
    console: ConsoleAccess,
    #[inject]
    locks: Locks,
}

#[routes]
impl ConsoleController {
    /// Where the console logs in. Public, like `GET /api/v1/auth`; 404 when
    /// the console is turned off.
    #[get("/console")]
    #[anonymous]
    async fn config(&self) -> Result<Json<ConsoleConfigResponse>, HttpError> {
        match self.console.0.login() {
            Some(login) => Ok(Json(login.clone())),
            None => Err(HttpError::not_found("the web console is turned off")),
        }
    }

    /// Opens the console for an administrator, and says so in the audit
    /// trail: from here on, somebody is reading it.
    #[get("/admin/console")]
    #[guard(ApiRateLimit::spec())]
    async fn open(&self) -> Result<Json<ConsoleSessionResponse>, HttpError> {
        if self.console.0.login().is_none() {
            return Err(HttpError::not_found("the web console is turned off"));
        }
        let identity = self.user.identity();
        let username = admin(&self.user, &self.locks).inspect_err(|_| {
            tracing::warn!(
                target: "pyle::audit",
                event = "console_refused",
                sub = %identity.sub,
                username = %identity.username,
                "web console refused"
            );
        })?;
        tracing::info!(
            target: "pyle::audit",
            event = "console_opened",
            sub = %identity.sub,
            %username,
            "web console opened"
        );
        Ok(Json(ConsoleSessionResponse {
            permissions: self
                .user
                .console
                .as_ref()
                .map(|p| p.list())
                .unwrap_or_default(),
            username,
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }))
    }
}
