use pyle_common::api::{ConsoleConfigResponse, ConsoleSessionResponse};
use r2e::prelude::*;

use crate::console::ConsoleAccess;
use crate::controllers::admin::admin;
use crate::locks::Locks;
use crate::rate_limit::ApiRateLimit;
use crate::security::PyleIdentity;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Simulation {
    sub: pyle_common::Sub,
    username: pyle_common::Username,
    groups: Vec<pyle_common::GroupName>,
}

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
    #[inject]
    policy: crate::policy::Policy,
    #[inject]
    targets: crate::pg::upstream::Targets,
    #[inject]
    ssh: crate::ssh::SshPolicy,
    #[inject]
    catalog: crate::ssh::SshCatalog,
}

#[routes]
impl ConsoleController {
    #[post("/admin/policy/simulate")]
    #[guard(ApiRateLimit::spec())]
    async fn simulate(
        &self,
        Json(body): Json<Simulation>,
    ) -> Result<Json<serde_json::Value>, HttpError> {
        let author = admin(&self.user, &self.locks)?;
        self.user
            .check_action(&self.locks, crate::console::Action::Simulate)?;
        if body.groups.len() > 128 {
            return Err(HttpError::bad_request("too many groups"));
        }
        // This is a hypothetical policy input only. Never mint a session or change membership.
        let subject = pyle_common::Identity::new(body.sub, body.username, body.groups);
        let lock = match self.locks.check(&subject.sub) {
            crate::locks::LockState::Free => "free",
            crate::locks::LockState::Locked(_) => "locked",
            crate::locks::LockState::Unknown => "unknown",
        };
        let databases = self
            .policy
            .accesses(&subject)
            .into_iter()
            .filter_map(|a| {
                let target = self.targets.get(&a.database)?;
                Some(serde_json::json!({"name":a.database,"engine":target.engine,
                "roles":a.roles,"requestable":a.requestable,"temporary":a.temporary}))
            })
            .collect::<Vec<_>>();
        let hosts = self.ssh.hosts_for(&subject, &self.catalog);
        let inventory = self
            .targets
            .iter()
            .map(|t| serde_json::json!({"name":t.name,"engine":t.engine}))
            .chain(
                self.catalog
                    .iter()
                    .map(|h| serde_json::json!({"name":h.name,"engine":"ssh"})),
            )
            .collect::<Vec<_>>();
        tracing::info!(target:"pyle::audit",event="policy_simulated",%author,subject=%subject.sub,"simulated policy grants");
        Ok(Json(
            serde_json::json!({"lock":lock,"databases":databases,"hosts":hosts,"inventory":inventory}),
        ))
    }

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
