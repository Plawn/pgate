//! SSH login and port forwarding permissions.
use pyle_common::{GroupName, HostName, Identity, OsUser};
use serde::Deserialize;
use std::{collections::BTreeMap, num::NonZeroU64};

/// The standalone SSH policy accepted by the CLI and the bastion.
#[derive(Clone, Default, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    pub ssh_rules: Vec<SshPolicyRule>,
    pub ssh_requestable: Vec<SshRequestableRule>,
}

/// Policy rule granting Keycloak group members SSH access to a host.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SshPolicyRule {
    pub group: GroupName,
    pub host: HostName,
    pub logins: Vec<OsUser>,
    #[serde(default)]
    pub allow_port_forwarding: bool,
}

/// Policy rule allowing Keycloak group members to request temporary SSH logins.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SshRequestableRule {
    pub group: GroupName,
    pub host: HostName,
    pub logins: Vec<OsUser>,
    pub approvers: Vec<GroupName>,
    pub max_ttl_secs: NonZeroU64,
}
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

/// Authorizes `identity` to connect to `host` as `requested_login`.
/// When `requested_login` is empty, succeeds if the identity holds exactly
/// one login on `host`.
pub fn authorize(
    rules: &[SshPolicyRule],
    identity: &Identity,
    host: &str,
    requested_login: &str,
) -> SshDecision {
    if identity.delegation.is_some() {
        return SshDecision::Deny;
    }
    let mut allowed = held(rules, identity, host);
    if allowed.is_empty() {
        return SshDecision::Deny;
    }
    let (login, defaulted) = if requested_login.is_empty() {
        if let Some((only, _)) = allowed.first_key_value().filter(|_| allowed.len() == 1) {
            (only.clone(), true)
        } else {
            return SshDecision::Deny;
        }
    } else {
        let Some((login, _)) = allowed.get_key_value(requested_login) else {
            return SshDecision::Deny;
        };
        (login.clone(), false)
    };
    let Some((granted_by, allow_port_forwarding)) = allowed.remove(&login) else {
        return SshDecision::Deny;
    };
    let Some(group) = granted_by.first().cloned() else {
        return SshDecision::Deny;
    };
    SshDecision::Allow(SshGrant {
        host: HostName::new(host).expect("matched a validated HostName"),
        login,
        group,
        granted_by,
        allow_port_forwarding,
        defaulted,
    })
}

fn held(
    rules: &[SshPolicyRule],
    identity: &Identity,
    host: &str,
) -> BTreeMap<OsUser, (Vec<GroupName>, bool)> {
    let mut allowed: BTreeMap<OsUser, (Vec<GroupName>, bool)> = BTreeMap::new();
    for rule in rules {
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
    allowed
}

/// A host's visible logins. Forwarding is specific to the login, even when
/// different group rules contribute access to the same host.
#[derive(Debug)]
pub struct Access {
    pub host: HostName,
    pub logins: Vec<OsUser>,
    pub forwarding: Vec<OsUser>,
    pub requestable: Vec<pyle_common::ssh::RequestableLogin>,
}

pub fn accesses(
    rules: &[SshPolicyRule],
    requestable: &[SshRequestableRule],
    identity: &Identity,
) -> Vec<Access> {
    if identity.delegation.is_some() {
        return Vec::new();
    }
    let hosts: std::collections::BTreeSet<_> = rules
        .iter()
        .filter(|rule| identity.in_group(&rule.group))
        .map(|r| &r.host)
        .chain(
            requestable
                .iter()
                .filter(|rule| identity.in_group(&rule.group))
                .map(|r| &r.host),
        )
        .collect();
    hosts
        .into_iter()
        .map(|host| {
            let logins = held(rules, identity, host.as_str());
            let mut available = BTreeMap::<OsUser, NonZeroU64>::new();
            for rule in requestable
                .iter()
                .filter(|rule| rule.host == *host && identity.in_group(&rule.group))
            {
                for login in rule
                    .logins
                    .iter()
                    .filter(|login| !logins.contains_key(*login))
                {
                    available
                        .entry(login.clone())
                        .and_modify(|ttl| *ttl = (*ttl).max(rule.max_ttl_secs))
                        .or_insert(rule.max_ttl_secs);
                }
            }
            let forwarding = logins
                .iter()
                .filter(|(_, (_, enabled))| *enabled)
                .map(|(login, _)| login.clone())
                .collect();
            Access {
                host: host.clone(),
                forwarding,
                logins: logins.into_keys().collect(),
                requestable: available
                    .into_iter()
                    .map(|(login, max_ttl_secs)| pyle_common::ssh::RequestableLogin {
                        login,
                        max_ttl_secs,
                    })
                    .collect(),
            }
        })
        .collect()
}

/// Explain policy membership. A forwarding grant is still subject to the
/// destination allowlist of the SSH host.
pub fn explain(
    rules: &[SshPolicyRule],
    requestable: &[SshRequestableRule],
    identity: &Identity,
    host: &str,
    login: &str,
) -> super::Guidance<SshGrant> {
    if identity.delegation.is_some() {
        return super::Guidance::Deny;
    }
    if let SshDecision::Allow(grant) = authorize(rules, identity, host, login) {
        return super::Guidance::Allow(grant);
    }
    super::Guidance::unavailable(
        requestable
            .iter()
            .filter(|r| {
                r.host == host && identity.in_group(&r.group) && r.logins.iter().any(|l| l == login)
            })
            .map(|r| r.max_ttl_secs),
    )
}
