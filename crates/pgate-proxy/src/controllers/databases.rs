use pgate_common::api::{DatabaseAccess, DatabasesResponse};
use r2e::prelude::*;

use crate::rate_limit::ApiRateLimit;

use crate::controllers::certs::ensure_unlocked;
use crate::locks::Locks;
use crate::pg::upstream::Targets;
use crate::policy::Policy;
use crate::security::PgateIdentity;

/// What the caller may connect to. Needs a valid Keycloak access token.
#[controller(path = "/api/v1/databases")]
pub struct DatabasesController {
    #[inject(identity)]
    user: PgateIdentity,
    #[inject]
    policy: Policy,
    #[inject]
    locks: Locks,
    #[inject]
    targets: Targets,
}

#[routes]
impl DatabasesController {
    /// The databases and roles the policy grants to the caller's groups, and
    /// nothing about the others: not even that they exist.
    #[get("/")]
    #[guard(ApiRateLimit::spec())]
    async fn list(&self) -> Result<Json<DatabasesResponse>, HttpError> {
        let (identity, _) = self
            .locks
            .memberships()
            .current(self.user.identity(), self.user.issued_at());
        ensure_unlocked(&self.locks, &identity.sub).map_err(|(_, refusal)| refusal)?;
        let databases = self
            .policy
            .accesses(&identity)
            .into_iter()
            .filter_map(|access| {
                let target = self.targets.get(&access.database)?;
                Some(DatabaseAccess {
                    engine: target.engine,
                    protocols: std::iter::once(target.engine.default_protocol())
                        .chain(
                            target
                                .native_port
                                .map(|_| pgate_common::Protocol::ClickhouseNative),
                        )
                        .collect(),
                    read_only_roles: access
                        .roles
                        .iter()
                        .filter(|r| target.read_only_roles.contains(r))
                        .cloned()
                        .collect(),
                    step_up: self
                        .targets
                        .get(&access.database)
                        .and_then(|target| target.step_up().cloned()),
                    name: access.database,
                    roles: access.roles,
                    temporary: access.temporary,
                    requestable: access.requestable,
                })
            })
            .collect();
        Ok(Json(DatabasesResponse { databases }))
    }
}
