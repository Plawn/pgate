//! SSH bastion access policy: Keycloak groups → (host, OS logins, port forwarding).
//!
//! Deny by default. Validates every rule against [`SshCatalog`] at load time.

use std::collections::HashSet;
use std::sync::Arc;

use pyle_common::Identity;
use pyle_common::ssh::SshHostAccess;
use r2e::prelude::*;

use super::catalog::SshCatalog;
use crate::config::{PyleSettings, SshPolicyRule, SshRequestableRule};
use crate::policy::PolicyError;

pub use pyle_policy::ssh::{SshDecision, SshGrant};

#[derive(Clone, Default)]
pub struct SshPolicy {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    rules: Vec<SshPolicyRule>,
    requestable: Vec<SshRequestableRule>,
}

impl SshPolicy {
    pub fn load(
        rules: Vec<SshPolicyRule>,
        requestable: Vec<SshRequestableRule>,
        catalog: &SshCatalog,
    ) -> Result<Self, PolicyError> {
        validate(&rules, &requestable, catalog)?;
        Ok(Self {
            inner: Arc::new(Inner { rules, requestable }),
        })
    }

    pub fn authorize(&self, identity: &Identity, host: &str, requested_login: &str) -> SshDecision {
        pyle_policy::ssh::authorize(&self.inner.rules, identity, host, requested_login)
    }

    /// Lists all SSH hosts and logins accessible to `identity`.
    pub fn hosts_for(&self, identity: &Identity, catalog: &SshCatalog) -> Vec<SshHostAccess> {
        pyle_policy::ssh::accesses(&self.inner.rules, &self.inner.requestable, identity)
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

fn validate(
    rules: &[SshPolicyRule],
    requestable: &[SshRequestableRule],
    catalog: &SshCatalog,
) -> Result<(), PolicyError> {
    let mut problems = Vec::new();
    let mut seen = HashSet::new();
    for rule in rules {
        let (group, host) = (&rule.group, &rule.host);
        if !seen.insert((group, host)) {
            problems.push(format!(
                "group \"{group}\" has two SSH rules on host \"{host}\""
            ));
        }
        if rule.logins.is_empty() {
            problems.push(format!(
                "the SSH rule of group \"{group}\" on host \"{host}\" grants no login"
            ));
        }
        let Some(target) = catalog.get(host.as_str()) else {
            problems.push(format!(
                "group \"{group}\" is granted SSH host \"{host}\", which is not in pyle.ssh.hosts"
            ));
            continue;
        };
        for login in &rule.logins {
            if !target.logins.contains(login) {
                problems.push(format!(
                    "group \"{group}\" is granted login \"{login}\", which host \"{host}\" does not declare"
                ));
            }
        }
    }
    let mut seen_req = HashSet::new();
    for rule in requestable {
        let (group, host) = (&rule.group, &rule.host);
        if !seen_req.insert((group, host)) {
            problems.push(format!(
                "group \"{group}\" has two SSH requestable rules on host \"{host}\""
            ));
        }
        if rule.logins.is_empty() {
            problems.push(format!(
                "the SSH requestable rule of group \"{group}\" on host \"{host}\" names no login"
            ));
        }
        if rule.approvers.is_empty() {
            problems.push(format!(
                "the SSH requestable rule of group \"{group}\" on host \"{host}\" has no approvers"
            ));
        }
        let Some(target) = catalog.get(host.as_str()) else {
            problems.push(format!(
                "group \"{group}\" may request SSH host \"{host}\", which is not in pyle.ssh.hosts"
            ));
            continue;
        };
        for login in &rule.logins {
            if !target.logins.contains(login) {
                problems.push(format!(
                    "group \"{group}\" may request login \"{login}\", which host \"{host}\" does not declare"
                ));
            }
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
