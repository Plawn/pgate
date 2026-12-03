//! Who may connect where: Keycloak groups → (database, PostgreSQL role).
//!
//! Deny by default. A connection is allowed when one rule names a group the
//! user belongs to, the database asked for, and the role asked for. The same
//! [`Policy::authorize`] answers on both ports: the PostgreSQL port asks it
//! with the identity of the certificate, the control API with the identity
//! of the token.
//!
//! Rules come from `pgate.policy.rules` and, when `pgate.policy.file` is
//! set, from that file too. The file is read again on `SIGHUP`
//! ([`Policy::reload`]); a file that does not validate changes nothing.
//! Sessions already open are not looked at again.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};

use pgate_common::{DatabaseName, GroupName, Identity, RoleName};
use r2e::prelude::*;
use r2e::rt::CancelToken;
use serde::Deserialize;

use crate::config::{PgateSettings, PolicyRule, PolicySettings};
use crate::pg::upstream::{Targets, UpstreamAuth};

/// Database name → the roles `pgated` can log in as there. What rules are
/// validated against.
type Catalog = BTreeMap<String, BTreeSet<String>>;

#[derive(Clone, Default)]
pub struct Policy {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    catalog: Catalog,
    /// `pgate.policy.rules`: fixed for the life of the process.
    inline: Vec<PolicyRule>,
    /// `pgate.policy.file`: read again on reload.
    file: Option<PathBuf>,
    rules: RwLock<Arc<[PolicyRule]>>,
}

/// The content of `pgate.policy.file`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    rules: Vec<PolicyRule>,
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("cannot read the policy file {path}: {error}")]
    Read { path: String, error: String },
    #[error("invalid policy: {}", .0.join("; "))]
    Invalid(Vec<String>),
}

/// The answer to "may this identity use this role on this database?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow(Grant),
    Deny(Denial),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The database the rule is about, as `pgate.databases` names it.
    pub database: DatabaseName,
    /// The PostgreSQL role to log in as on the target.
    pub role: RoleName,
    /// The group whose rule allowed it: the "why" of the audit trail.
    pub group: GroupName,
    /// No role was asked for: this is the only one the identity may use.
    pub defaulted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    /// The roles the identity may use on that database, if any. Safe to show
    /// to that identity, and to nobody else.
    pub usable_roles: Vec<RoleName>,
}

/// One database an identity may reach, with the roles it may use there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub database: DatabaseName,
    pub roles: Vec<RoleName>,
}

impl Policy {
    /// The policy of the configuration: inline rules plus the policy file,
    /// which is read here.
    pub fn load(settings: &PolicySettings, targets: &Targets) -> Result<Self, PolicyError> {
        let policy = Self {
            inner: Arc::new(Inner {
                catalog: catalog(targets),
                inline: settings.rules.clone(),
                // An empty path is an unset `${PGATE_POLICY_FILE:}`.
                file: settings
                    .file
                    .as_deref()
                    .filter(|path| !path.is_empty())
                    .map(PathBuf::from),
                rules: RwLock::default(),
            }),
        };
        policy.reload()?;
        Ok(policy)
    }

    /// A policy made of `rules` alone, with no file behind it.
    pub fn new(rules: Vec<PolicyRule>, targets: &Targets) -> Result<Self, PolicyError> {
        let settings = PolicySettings { rules, file: None };
        Self::load(&settings, targets)
    }

    /// Reads the policy file again and swaps the rules in, all or nothing.
    /// Returns how many rules are now in force.
    pub fn reload(&self) -> Result<usize, PolicyError> {
        let mut rules = self.inner.inline.clone();
        if let Some(path) = &self.inner.file {
            let read = |error: String| PolicyError::Read {
                path: path.display().to_string(),
                error,
            };
            let text = std::fs::read_to_string(path).map_err(|e| read(e.to_string()))?;
            let file: PolicyFile = serde_yaml::from_str(&text).map_err(|e| read(e.to_string()))?;
            rules.extend(file.rules);
        }
        validate(&rules, &self.inner.catalog)?;
        let count = rules.len();
        *self
            .inner
            .rules
            .write()
            .unwrap_or_else(PoisonError::into_inner) = rules.into();
        Ok(count)
    }

    fn rules(&self) -> Arc<[PolicyRule]> {
        self.inner
            .rules
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// May `identity` open a session on `database` as `requested`?
    ///
    /// A client that has no role in mind sends its own username: it then gets
    /// the role it may use on that database, provided there is exactly one.
    pub fn authorize(&self, identity: &Identity, database: &str, requested: &str) -> Decision {
        let rules = self.rules();
        let usable = usable(&rules, identity, database);
        let grant = |&(role, rule): &(&RoleName, &PolicyRule), defaulted| {
            Decision::Allow(Grant {
                database: rule.database.clone(),
                role: role.clone(),
                group: rule.group.clone(),
                defaulted,
            })
        };
        if let Some(found) = usable.iter().find(|(role, _)| role.as_str() == requested) {
            return grant(found, false);
        }
        if identity.username == requested && usable.len() == 1 {
            return grant(&usable[0], true);
        }
        Decision::Deny(Denial {
            usable_roles: usable.iter().map(|(role, _)| (*role).clone()).collect(),
        })
    }

    /// Every group of `identity` that grants `role` on `database`: what a
    /// session opened as that role stands on.
    pub fn granting_groups(&self, identity: &Identity, database: &str, role: &str) -> Vec<GroupName> {
        self.rules()
            .iter()
            .filter(|rule| rule.database == database && identity.in_group(&rule.group))
            .filter(|rule| rule.roles.iter().any(|granted| granted == role))
            .map(|rule| rule.group.clone())
            .collect()
    }

    /// Everything `identity` may reach, sorted by database name.
    pub fn accesses(&self, identity: &Identity) -> Vec<Access> {
        let rules = self.rules();
        let databases: BTreeSet<&DatabaseName> = rules.iter().map(|rule| &rule.database).collect();
        databases
            .into_iter()
            .filter_map(|database| {
                let roles: Vec<RoleName> = usable(&rules, identity, database)
                    .into_iter()
                    .map(|(role, _)| role.clone())
                    .collect();
                (!roles.is_empty()).then(|| Access {
                    database: database.clone(),
                    roles,
                })
            })
            .collect()
    }
}

/// The one place the rules are matched, for the PostgreSQL port and for the
/// API alike: the roles `identity` may take on `database`, each with the
/// rule that grants it, in rule order and once each.
fn usable<'a>(rules: &'a [PolicyRule], identity: &Identity, database: &str) -> Vec<(&'a RoleName, &'a PolicyRule)> {
    let mut usable: Vec<(&RoleName, &PolicyRule)> = Vec::new();
    for rule in rules {
        if rule.database != database || !identity.in_group(&rule.group) {
            continue;
        }
        for role in &rule.roles {
            if !usable.iter().any(|(known, _)| *known == role) {
                usable.push((role, rule));
            }
        }
    }
    usable
}

fn catalog(targets: &Targets) -> Catalog {
    targets
        .iter()
        .map(|target| {
            let roles = target.roles().map(str::to_owned).collect();
            (target.name.clone(), roles)
        })
        .collect()
}

/// Every problem at once: an operator fixes a policy in one pass.
fn validate(rules: &[PolicyRule], catalog: &Catalog) -> Result<(), PolicyError> {
    let mut problems = Vec::new();
    let mut seen = HashSet::new();
    for rule in rules {
        let (group, database) = (&rule.group, &rule.database);
        if !seen.insert((group, database)) {
            problems.push(format!(
                "group \"{group}\" has two rules on database \"{database}\""
            ));
        }
        if rule.roles.is_empty() {
            problems.push(format!(
                "the rule of group \"{group}\" on database \"{database}\" grants no role"
            ));
        }
        let Some(known) = catalog.get(database.as_str()) else {
            problems.push(format!(
                "group \"{group}\" is granted database \"{database}\", which is not in pgate.databases"
            ));
            continue;
        };
        for role in rule.roles.iter().filter(|role| !known.contains(role.as_str())) {
            problems.push(format!(
                "group \"{group}\" is granted role \"{role}\", which database \"{database}\" does not declare"
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(PolicyError::Invalid(problems))
    }
}

/// The policy of the configuration. `pgated` does not start on a policy that
/// does not validate.
#[producer]
pub async fn load_policy(settings: PgateSettings, targets: Targets) -> Result<Policy, BootError> {
    let policy = Policy::load(&settings.policy, &targets)
        .map_err(|error| BootError::from(error.to_string()))?;
    // A granted role `pgated` holds no secret for only works on a target that
    // trusts the proxy's address: worth a line, not a refusal to start.
    for rule in policy.rules().iter() {
        let Some(target) = targets.get(&rule.database) else {
            continue;
        };
        for role in &rule.roles {
            if matches!(target.role(role), Some(UpstreamAuth::None)) {
                tracing::warn!(
                    database = %rule.database,
                    %role,
                    "a granted role has no password configured"
                );
            }
        }
    }
    tracing::info!(
        rules = policy.rules().len(),
        file = settings.policy.file.as_deref().filter(|path| !path.is_empty()).unwrap_or("none"),
        "policy loaded"
    );
    Ok(policy)
}

/// Reloads `policy` each time the process receives `SIGHUP`, until `shutdown`.
#[cfg(unix)]
pub async fn reload_on_sighup(policy: Policy, shutdown: CancelToken) {
    use tokio::signal::unix::{SignalKind, signal};

    let mut hangups = match signal(SignalKind::hangup()) {
        Ok(hangups) => hangups,
        Err(error) => {
            tracing::error!(%error, "cannot listen for SIGHUP: the policy will not be reloaded");
            return;
        }
    };
    loop {
        r2e::rt::select! {
            _ = shutdown.cancelled() => return,
            received = hangups.recv() => if received.is_none() { return },
        }
        match policy.reload() {
            Ok(rules) => tracing::info!(
                target: "pgate::audit",
                event = "policy_reloaded",
                rules,
                "policy reloaded"
            ),
            Err(error) => tracing::error!(
                target: "pgate::audit",
                event = "policy_reload_failed",
                %error,
                "policy not reloaded: the previous one stays in force"
            ),
        }
    }
}

#[cfg(not(unix))]
pub async fn reload_on_sighup(_policy: Policy, shutdown: CancelToken) {
    shutdown.cancelled().await;
}

#[cfg(test)]
mod tests;
