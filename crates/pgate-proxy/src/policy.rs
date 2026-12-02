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

use pgate_common::Identity;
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
    /// The PostgreSQL role to log in as on the target.
    pub role: String,
    /// The group whose rule allowed it: the "why" of the audit trail.
    pub group: String,
    /// No role was asked for: this is the only one the identity may use.
    pub defaulted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    /// The roles the identity may use on that database, if any. Safe to show
    /// to that identity, and to nobody else.
    pub usable_roles: Vec<String>,
}

/// One database an identity may reach, with the roles it may use there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub database: String,
    pub roles: Vec<String>,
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
        let grant = |&(role, group): &(&str, &str), defaulted| {
            Decision::Allow(Grant {
                role: role.to_owned(),
                group: group.to_owned(),
                defaulted,
            })
        };
        if let Some(found) = usable.iter().find(|(role, _)| *role == requested) {
            return grant(found, false);
        }
        if requested == identity.username && usable.len() == 1 {
            return grant(&usable[0], true);
        }
        Decision::Deny(Denial {
            usable_roles: usable.iter().map(|(role, _)| (*role).to_owned()).collect(),
        })
    }

    /// Everything `identity` may reach, sorted by database name.
    pub fn accesses(&self, identity: &Identity) -> Vec<Access> {
        let rules = self.rules();
        let databases: BTreeSet<&str> = rules.iter().map(|rule| rule.database.as_str()).collect();
        databases
            .into_iter()
            .filter_map(|database| {
                let roles: Vec<String> = usable(&rules, identity, database)
                    .into_iter()
                    .map(|(role, _)| role.to_owned())
                    .collect();
                (!roles.is_empty()).then(|| Access {
                    database: database.to_owned(),
                    roles,
                })
            })
            .collect()
    }
}

/// The one place the rules are matched, for the PostgreSQL port and for the
/// API alike: the roles `identity` may take on `database`, each with the
/// group that grants it, in rule order and once each.
fn usable<'a>(rules: &'a [PolicyRule], identity: &Identity, database: &str) -> Vec<(&'a str, &'a str)> {
    let mut usable: Vec<(&str, &str)> = Vec::new();
    for rule in rules {
        if rule.database != database || !identity.in_group(&rule.group) {
            continue;
        }
        for role in &rule.roles {
            if !usable.iter().any(|(known, _)| known == role) {
                usable.push((role, &rule.group));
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
        if group.is_empty() {
            problems.push(format!("a rule on database \"{database}\" has no group"));
        }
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
        let Some(known) = catalog.get(database) else {
            problems.push(format!(
                "group \"{group}\" is granted database \"{database}\", which is not in pgate.databases"
            ));
            continue;
        };
        for role in rule.roles.iter().filter(|role| !known.contains(*role)) {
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
mod tests {
    use super::*;
    use crate::config::{DatabaseSettings, RoleSettings};
    use crate::pg::upstream::Target;

    fn targets() -> Targets {
        let target = |name: &str, roles: &[&str]| {
            let mut settings = DatabaseSettings::plaintext("127.0.0.1", 5432);
            for role in roles {
                settings
                    .roles
                    .insert((*role).to_owned(), RoleSettings::default());
            }
            Target::new(name, &settings, None).unwrap()
        };
        Targets::new([
            target("demo", &["demo_ro", "demo_rw"]),
            target("billing", &["billing_ro"]),
        ])
    }

    fn rule(group: &str, database: &str, roles: &[&str]) -> PolicyRule {
        PolicyRule {
            group: group.into(),
            database: database.into(),
            roles: roles.iter().map(|&role| role.to_owned()).collect(),
        }
    }

    fn policy() -> Policy {
        Policy::new(
            vec![
                rule("db-app-read", "demo", &["demo_ro"]),
                rule("db-app-write", "demo", &["demo_ro", "demo_rw"]),
                rule("finance", "billing", &["billing_ro"]),
            ],
            &targets(),
        )
        .unwrap()
    }

    fn allowed(decision: &Decision) -> Option<(&str, &str)> {
        match decision {
            Decision::Allow(grant) => Some((&grant.role, &grant.group)),
            Decision::Deny(_) => None,
        }
    }

    fn denied(decision: Decision) -> Vec<String> {
        match decision {
            Decision::Deny(denial) => denial.usable_roles,
            Decision::Allow(grant) => panic!("allowed as {grant:?}"),
        }
    }

    #[test]
    fn a_group_grants_its_roles_on_its_database_only() {
        let alice = Identity::new("sub-alice", "alice", ["db-app-read"]);
        let policy = policy();
        let decision = policy.authorize(&alice, "demo", "demo_ro");
        assert_eq!(allowed(&decision), Some(("demo_ro", "db-app-read")));
        // Another role, another database, a role that does not exist: no,
        // and the answer only names what alice may use there.
        assert_eq!(denied(policy.authorize(&alice, "demo", "demo_rw")), ["demo_ro"]);
        assert_eq!(denied(policy.authorize(&alice, "demo", "postgres")), ["demo_ro"]);
        assert!(denied(policy.authorize(&alice, "billing", "billing_ro")).is_empty());
        assert!(denied(policy.authorize(&alice, "nowhere", "demo_ro")).is_empty());
    }

    #[test]
    fn the_rule_that_allowed_is_reported() {
        let bob = Identity::new("sub-bob", "bob", ["db-app-write", "db-app-read"]);
        let policy = policy();
        // Rule order decides which group is named when several grant a role.
        let decision = policy.authorize(&bob, "demo", "demo_ro");
        assert_eq!(allowed(&decision), Some(("demo_ro", "db-app-read")));
        let decision = policy.authorize(&bob, "demo", "demo_rw");
        assert_eq!(allowed(&decision), Some(("demo_rw", "db-app-write")));
    }

    #[test]
    fn nothing_is_allowed_without_a_rule() {
        let nobody = Identity::new("sub-n", "nobody", ["unrelated"]);
        assert!(denied(policy().authorize(&nobody, "demo", "demo_ro")).is_empty());
        // Not even to an admin: admin is about pgate, not about the databases.
        let admin = Identity::new("sub-c", "carol", ["unrelated"]).with_admin(true);
        assert!(denied(policy().authorize(&admin, "demo", "demo_ro")).is_empty());
        assert!(denied(Policy::default().authorize(&admin, "demo", "demo_ro")).is_empty());
        assert!(policy().accesses(&admin).is_empty());
    }

    #[test]
    fn group_names_are_matched_exactly() {
        let policy = policy();
        for group in ["db-app", "db-app-read-eu", "DB-APP-READ", "/db-app-read"] {
            let lookalike = Identity::new("sub-l", "lookalike", [group]);
            assert!(
                denied(policy.authorize(&lookalike, "demo", "demo_ro")).is_empty(),
                "{group}"
            );
        }
    }

    #[test]
    fn the_only_usable_role_is_the_default() {
        let policy = policy();
        // psql with no `-U`, or `pgate db connect` with no `--role`.
        let alice = Identity::new("sub-alice", "alice", ["db-app-read"]);
        let decision = policy.authorize(&alice, "demo", "alice");
        assert_eq!(
            decision,
            Decision::Allow(Grant {
                role: "demo_ro".into(),
                group: "db-app-read".into(),
                defaulted: true,
            })
        );
        // Two usable roles: pgate does not pick one.
        let bob = Identity::new("sub-bob", "bob", ["db-app-write"]);
        assert_eq!(
            denied(policy.authorize(&bob, "demo", "bob")),
            ["demo_ro", "demo_rw"]
        );
        // The default is for one's own name, not for any unknown role.
        assert_eq!(denied(policy.authorize(&alice, "demo", "bob")), ["demo_ro"]);
        // A user named like a role gets no more than their own rights.
        let sneaky = Identity::new("sub-s", "demo_rw", ["db-app-read"]);
        let decision = policy.authorize(&sneaky, "demo", "demo_rw");
        assert_eq!(allowed(&decision), Some(("demo_ro", "db-app-read")));
    }

    #[test]
    fn accesses_list_only_what_the_identity_may_use() {
        let policy = policy();
        let alice = Identity::new("sub-alice", "alice", ["db-app-read"]);
        assert_eq!(
            policy.accesses(&alice),
            [Access {
                database: "demo".into(),
                roles: vec!["demo_ro".into()],
            }]
        );
        let dana = Identity::new("sub-d", "dana", ["finance", "db-app-write", "db-app-read"]);
        assert_eq!(
            policy.accesses(&dana),
            [
                Access {
                    database: "billing".into(),
                    roles: vec!["billing_ro".into()],
                },
                Access {
                    database: "demo".into(),
                    roles: vec!["demo_ro".into(), "demo_rw".into()],
                },
            ]
        );
    }

    #[test]
    fn a_policy_that_does_not_match_the_catalog_is_refused() {
        let error = Policy::new(
            vec![
                rule("a", "nowhere", &["demo_ro"]),
                rule("b", "demo", &["postgres"]),
                rule("c", "demo", &["demo_ro"]),
                rule("c", "demo", &["demo_rw"]),
                rule("d", "demo", &[]),
                rule("", "demo", &["demo_ro"]),
            ],
            &targets(),
        )
        .err()
        .expect("accepted")
        .to_string();
        for problem in [
            "database \"nowhere\", which is not in pgate.databases",
            "role \"postgres\", which database \"demo\" does not declare",
            "group \"c\" has two rules on database \"demo\"",
            "group \"d\" on database \"demo\" grants no role",
            "a rule on database \"demo\" has no group",
        ] {
            assert!(error.contains(problem), "{problem} not in: {error}");
        }
    }

    #[test]
    fn the_file_is_reloaded_all_or_nothing() {
        let path = std::env::temp_dir().join(format!("pgate-policy-{}.yaml", std::process::id()));
        let write = |text: &str| std::fs::write(&path, text).unwrap();
        write("rules:\n  - group: finance\n    database: billing\n    roles: [billing_ro]\n");
        let settings = PolicySettings {
            rules: vec![rule("db-app-read", "demo", &["demo_ro"])],
            file: Some(path.display().to_string()),
        };
        let policy = Policy::load(&settings, &targets()).unwrap();
        let dana = Identity::new("sub-d", "dana", ["finance", "db-app-read", "db-app-write"]);
        let reach = |policy: &Policy| {
            let mut reach = Vec::new();
            for access in policy.accesses(&dana) {
                for role in access.roles {
                    reach.push(format!("{}/{role}", access.database));
                }
            }
            reach
        };
        assert_eq!(reach(&policy), ["billing/billing_ro", "demo/demo_ro"]);

        // The file changes: its rules are replaced, the inline ones stay.
        write("rules:\n  - group: db-app-write\n    database: demo\n    roles: [demo_rw]\n");
        assert_eq!(policy.reload().unwrap(), 2);
        assert_eq!(reach(&policy), ["demo/demo_ro", "demo/demo_rw"]);

        // A broken file changes nothing, whatever is wrong with it.
        for broken in [
            "rules:\n  - group: finance\n    database: nowhere\n    roles: [x]\n",
            "rules: [not, a, rule]\n",
            "rules:\n  - group: finance\n    database: billing\n    roles: [billing_ro]\n    typo: 1\n",
            // The same pair as an inline rule.
            "rules:\n  - group: db-app-read\n    database: demo\n    roles: [demo_rw]\n",
        ] {
            write(broken);
            assert!(policy.reload().is_err(), "{broken}");
            assert_eq!(reach(&policy), ["demo/demo_ro", "demo/demo_rw"]);
        }
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(policy.reload(), Err(PolicyError::Read { .. })));
        assert_eq!(reach(&policy), ["demo/demo_ro", "demo/demo_rw"]);

        // An empty file is a valid policy: nothing from the file.
        write("rules: []\n");
        assert_eq!(policy.reload().unwrap(), 1);
        assert_eq!(reach(&policy), ["demo/demo_ro"]);
        std::fs::remove_file(&path).unwrap();
    }

    /// The API lists a role if and only if the PostgreSQL port lets it in.
    #[test]
    fn what_is_listed_is_what_is_authorized() {
        let policy = policy();
        let groups = ["db-app-read", "db-app-write", "finance", "nobody"];
        let roles = [("demo", "demo_ro"), ("demo", "demo_rw"), ("billing", "billing_ro")];
        for mask in 0..1u32 << groups.len() {
            let held = groups
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, group)| *group);
            let identity = Identity::new("sub", "someone", held);
            let listed = policy.accesses(&identity);
            for (database, role) in roles {
                let is_listed = listed
                    .iter()
                    .any(|access| access.database == database && access.roles.iter().any(|r| r == role));
                let is_allowed = allowed(&policy.authorize(&identity, database, role)).is_some();
                assert_eq!(is_listed, is_allowed, "{database}/{role} with groups {mask:#b}");
            }
            assert!(listed.iter().all(|access| !access.roles.is_empty()));
        }
    }
}
