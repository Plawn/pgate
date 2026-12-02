//! Who may connect where: Keycloak groups → (database, PostgreSQL role).
//!
//! Deny by default. A connection is allowed when one rule names a group the
//! user belongs to, the database asked for, and the role asked for.

use std::sync::Arc;

use pgate_common::Identity;

use crate::config::{PolicyRule, PolicySettings};

#[derive(Clone, Default)]
pub struct Policy {
    rules: Arc<[PolicyRule]>,
}

impl Policy {
    pub fn new(settings: &PolicySettings) -> Self {
        Self {
            rules: settings.rules.clone().into(),
        }
    }

    /// May `identity` open a session on `database` as `role`?
    pub fn allows(&self, identity: &Identity, database: &str, role: &str) -> bool {
        self.rules.iter().any(|rule| {
            rule.database == database
                && rule.roles.iter().any(|allowed| allowed == role)
                && identity.in_group(&rule.group)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        let rule = |group: &str, roles: &[&str]| PolicyRule {
            group: group.into(),
            database: "demo".into(),
            roles: roles.iter().map(|&role| role.to_owned()).collect(),
        };
        Policy::new(&PolicySettings {
            rules: vec![
                rule("db-app-read", &["demo_ro"]),
                rule("db-app-write", &["demo_ro", "demo_rw"]),
            ],
        })
    }

    #[test]
    fn a_group_grants_its_roles_on_its_database_only() {
        let alice = Identity::new("sub-alice", "alice", ["db-app-read"]);
        let policy = policy();
        assert!(policy.allows(&alice, "demo", "demo_ro"));
        assert!(!policy.allows(&alice, "demo", "demo_rw"));
        assert!(!policy.allows(&alice, "other", "demo_ro"));
        assert!(!policy.allows(&alice, "demo", "postgres"));

        let bob = Identity::new("sub-bob", "bob", ["db-app-read", "db-app-write"]);
        assert!(policy.allows(&bob, "demo", "demo_rw"));
    }

    #[test]
    fn nothing_is_allowed_without_a_rule() {
        let nobody = Identity::new("sub-n", "nobody", ["unrelated"]);
        assert!(!policy().allows(&nobody, "demo", "demo_ro"));
        // Not even to an admin: admin is about pgate, not about the databases.
        let admin = Identity::new("sub-c", "carol", ["unrelated"]).with_admin(true);
        assert!(!policy().allows(&admin, "demo", "demo_ro"));
        assert!(!Policy::default().allows(&admin, "demo", "demo_ro"));
    }
}
