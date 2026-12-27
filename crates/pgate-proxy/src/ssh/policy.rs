//! SSH bastion access policy: Keycloak groups → (host, OS logins, port forwarding).
//!
//! Deny by default. Validates every rule against [`SshCatalog`] at load time.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use pgate_common::ssh::{RequestableLogin, SshHostAccess, TemporaryLogin};
use pgate_common::{GroupName, HostName, Identity, OsUser};
use r2e::prelude::*;

use super::catalog::SshCatalog;
use crate::config::{PgateSettings, SshPolicyRule, SshRequestableRule};
use crate::policy::PolicyError;

/// The answer to "may this identity open an SSH session as `login` on `host`?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshDecision {
    Allow(SshGrant),
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshGrant {
    pub host: HostName,
    pub login: OsUser,
    pub group: GroupName,
    pub granted_by: Vec<GroupName>,
    pub allow_port_forwarding: bool,
    pub defaulted: bool,
}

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

    /// Authorizes `identity` to connect to `host` as `requested_login`.
    /// When `requested_login` is empty, succeeds if the identity holds exactly
    /// one login on `host`.
    pub fn authorize(
        &self,
        identity: &Identity,
        host: &str,
        requested_login: &str,
    ) -> SshDecision {
        let mut allowed: BTreeMap<OsUser, (Vec<GroupName>, bool)> = BTreeMap::new();
        for rule in &self.inner.rules {
            if rule.host != host || !identity.in_group(&rule.group) {
                continue;
            }
            for login in &rule.logins {
                let entry = allowed.entry(login.clone()).or_default();
                if !entry.0.contains(&rule.group) {
                    entry.0.push(rule.group.clone());
                }
                entry.1 |= rule.allow_port_forwarding;
            }
        }
        if allowed.is_empty() {
            return SshDecision::Deny;
        }
        let (login, defaulted) = if requested_login.is_empty() {
            if allowed.len() == 1 {
                (allowed.keys().next().unwrap().clone(), true)
            } else {
                return SshDecision::Deny;
            }
        } else {
            let Some((login, _)) = allowed.get_key_value(requested_login) else {
                return SshDecision::Deny;
            };
            (login.clone(), false)
        };
        let (granted_by, allow_port_forwarding) = allowed.remove(&login).unwrap();
        let group = granted_by[0].clone();
        SshDecision::Allow(SshGrant {
            host: HostName::new(host).expect("matched a validated HostName"),
            login,
            group,
            granted_by,
            allow_port_forwarding,
            defaulted,
        })
    }

    /// Lists all SSH hosts and logins accessible to `identity`.
    pub fn hosts_for(&self, identity: &Identity, catalog: &SshCatalog) -> Vec<SshHostAccess> {
        let mut held: BTreeMap<HostName, (BTreeSet<OsUser>, bool)> = BTreeMap::new();
        for rule in &self.inner.rules {
            if !identity.in_group(&rule.group) {
                continue;
            }
            let entry = held.entry(rule.host.clone()).or_default();
            entry.0.extend(rule.logins.iter().cloned());
            entry.1 |= rule.allow_port_forwarding;
        }

        let mut requestable_map: BTreeMap<HostName, BTreeMap<OsUser, std::num::NonZeroU64>> =
            BTreeMap::new();
        for rule in &self.inner.requestable {
            if !identity.in_group(&rule.group) {
                continue;
            }
            let entry = requestable_map.entry(rule.host.clone()).or_default();
            for login in &rule.logins {
                entry
                    .entry(login.clone())
                    .and_modify(|max| *max = (*max).max(rule.max_ttl_secs))
                    .or_insert(rule.max_ttl_secs);
            }
        }

        let mut all_hosts: BTreeSet<HostName> = held.keys().cloned().collect();
        all_hosts.extend(requestable_map.keys().cloned());

        all_hosts
            .into_iter()
            .filter_map(|name| {
                let target = catalog.get(name.as_str())?;
                let (logins_set, allow_pf) = held.remove(&name).unwrap_or_default();
                let reqs: Vec<RequestableLogin> = requestable_map
                    .remove(&name)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(login, _)| !logins_set.contains(login))
                    .map(|(login, max_ttl_secs)| RequestableLogin {
                        login,
                        max_ttl_secs,
                    })
                    .collect();
                let port_forwarding = if allow_pf {
                    target.port_forwarding_specs()
                } else {
                    Vec::new()
                };
                Some(SshHostAccess {
                    name,
                    logins: logins_set.into_iter().collect(),
                    temporary: Vec::<TemporaryLogin>::new(),
                    requestable: reqs,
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
                "group \"{group}\" is granted SSH host \"{host}\", which is not in pgate.ssh.hosts"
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
                "group \"{group}\" may request SSH host \"{host}\", which is not in pgate.ssh.hosts"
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
    settings: PgateSettings,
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
