//! SSH bastion access policy: Keycloak groups → (host, OS logins, port forwarding).
//!
//! Deny by default. Validates every rule against [`SshCatalog`] at load time.

use std::sync::Arc;

use pyle_common::Identity;
use pyle_common::ssh::SshHostAccess;
use r2e::prelude::*;

use super::catalog::SshCatalog;
use crate::config::{PyleSettings, SshPolicyRule, SshRequestableRule};
use crate::policy::PolicyError;
use pyle_policy::ssh::Rules;

pub use pyle_policy::ssh::{SshDecision, SshGrant};

#[derive(Clone, Default)]
pub struct SshPolicy {
    inner: Arc<Rules>,
}

impl SshPolicy {
    pub fn load(
        rules: Vec<SshPolicyRule>,
        requestable: Vec<SshRequestableRule>,
        catalog: &SshCatalog,
    ) -> Result<Self, PolicyError> {
        let rules = Rules {
            ssh_rules: rules,
            ssh_requestable: requestable,
        };
        validate(&rules, catalog)?;
        Ok(Self {
            inner: Arc::new(rules),
        })
    }

    pub fn authorize(&self, identity: &Identity, host: &str, requested_login: &str) -> SshDecision {
        pyle_policy::ssh::authorize(&self.inner.ssh_rules, identity, host, requested_login)
    }

    /// Lists all SSH hosts and logins accessible to `identity`.
    pub fn hosts_for(&self, identity: &Identity, catalog: &SshCatalog) -> Vec<SshHostAccess> {
        pyle_policy::ssh::accesses(&self.inner.ssh_rules, &self.inner.ssh_requestable, identity)
            .into_iter()
            .filter_map(|access| {
                let target = catalog.get(access.host.as_str())?;
                let port_forwarding = if access.forwarding.is_empty() {
                    Vec::new()
                } else {
                    target.port_forwarding_specs()
                };
                Some(SshHostAccess {
                    name: access.host,
                    logins: access.logins,
                    temporary: Vec::new(),
                    requestable: access.requestable,
                    forwarding_logins: access.forwarding,
                    port_forwarding,
                    step_up: target.step_up.clone(),
                })
            })
            .collect()
    }
}

fn validate(rules: &Rules, catalog: &SshCatalog) -> Result<(), PolicyError> {
    let mut problems = rules.problems();
    let granted = rules
        .ssh_rules
        .iter()
        .map(|r| (&r.group, &r.host, &r.logins, "is granted"));
    let requested = rules
        .ssh_requestable
        .iter()
        .map(|r| (&r.group, &r.host, &r.logins, "may request"));
    for (group, host, logins, action) in granted.chain(requested) {
        let Some(known) = catalog.get(host.as_str()) else {
            problems.push(format!(
                "group \"{group}\" {action} SSH host \"{host}\", which is not in pyle.ssh.hosts"
            ));
            continue;
        };
        for login in logins.iter().filter(|login| !known.logins.contains(*login)) {
            problems.push(format!(
                "group \"{group}\" {action} login \"{login}\", which host \"{host}\" does not declare"
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(PolicyError::Invalid(problems))
    }
}

#[producer]
pub async fn load_ssh_policy(
    settings: PyleSettings,
    catalog: SshCatalog,
) -> Result<SshPolicy, BootError> {
    if !settings.ssh.enabled {
        return Ok(SshPolicy::default());
    }
    SshPolicy::load(
        settings.policy.ssh_rules,
        settings.policy.ssh_requestable,
        &catalog,
    )
    .map_err(BootError::from)
}
