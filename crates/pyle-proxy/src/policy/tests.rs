use super::*;
use crate::config::{DatabaseSettings, RoleSettings};
use crate::pg::upstream::Target;

pub(super) fn targets() -> Targets {
    let target = |name: &str, roles: &[&str]| {
        let mut settings = DatabaseSettings::plaintext("127.0.0.1", 5432);
        for role in roles {
            settings
                .roles
                .insert(RoleName::of(role), RoleSettings::default());
        }
        Target::new(&DatabaseName::of(name), &settings, None).unwrap()
    };
    Targets::new([
        target("demo", &["demo_ro", "demo_rw"]),
        target("billing", &["billing_ro"]),
    ])
}

pub(super) fn rule(group: &str, database: &str, roles: &[&str]) -> PolicyRule {
    PolicyRule {
        group: GroupName::of(group),
        database: DatabaseName::of(database),
        roles: roles.iter().map(|&role| RoleName::of(role)).collect(),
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

pub(super) fn allowed(decision: &Decision) -> Option<(&str, &str)> {
    match decision {
        Decision::Allow(grant) => Some((&grant.role, &grant.group)),
        Decision::Deny(_) => None,
    }
}

pub(super) fn denied(decision: Decision) -> Vec<RoleName> {
    match decision {
        Decision::Deny(denial) => denial.usable_roles,
        Decision::Allow(grant) => panic!("allowed as {grant:?}"),
    }
}

#[test]
fn a_group_grants_its_roles_on_its_database_only() {
    let alice = Identity::of("sub-alice", "alice", ["db-app-read"]);
    let policy = policy();
    let decision = policy.authorize(&alice, "demo", "demo_ro");
    assert_eq!(allowed(&decision), Some(("demo_ro", "db-app-read")));
    // Another role, another database, a role that does not exist: no,
    // and the answer only names what alice may use there.
    assert_eq!(
        denied(policy.authorize(&alice, "demo", "demo_rw")),
        ["demo_ro"]
    );
    assert_eq!(
        denied(policy.authorize(&alice, "demo", "postgres")),
        ["demo_ro"]
    );
    assert!(denied(policy.authorize(&alice, "billing", "billing_ro")).is_empty());
    assert!(denied(policy.authorize(&alice, "nowhere", "demo_ro")).is_empty());
}

#[test]
fn the_rule_that_allowed_is_reported() {
    let bob = Identity::of("sub-bob", "bob", ["db-app-write", "db-app-read"]);
    let policy = policy();
    // Rule order decides which group is named when several grant a role.
    let decision = policy.authorize(&bob, "demo", "demo_ro");
    assert_eq!(allowed(&decision), Some(("demo_ro", "db-app-read")));
    let decision = policy.authorize(&bob, "demo", "demo_rw");
    assert_eq!(allowed(&decision), Some(("demo_rw", "db-app-write")));
}

#[test]
fn nothing_is_allowed_without_a_rule() {
    let nobody = Identity::of("sub-n", "nobody", ["unrelated"]);
    assert!(denied(policy().authorize(&nobody, "demo", "demo_ro")).is_empty());
    // Not even to an admin: admin is about pyle, not about the databases.
    let admin = Identity::of("sub-c", "carol", ["unrelated"]).with_admin(true);
    assert!(denied(policy().authorize(&admin, "demo", "demo_ro")).is_empty());
    assert!(denied(Policy::default().authorize(&admin, "demo", "demo_ro")).is_empty());
    assert!(policy().accesses(&admin).is_empty());
}

#[test]
fn group_names_are_matched_exactly() {
    let policy = policy();
    for group in ["db-app", "db-app-read-eu", "DB-APP-READ", "/db-app-read"] {
        let lookalike = Identity::of("sub-l", "lookalike", [group]);
        assert!(
            denied(policy.authorize(&lookalike, "demo", "demo_ro")).is_empty(),
            "{group}"
        );
    }
}

#[test]
fn the_only_usable_role_is_the_default() {
    let policy = policy();
    // psql with no `-U`, or `pyle db connect` with no `--role`.
    let alice = Identity::of("sub-alice", "alice", ["db-app-read"]);
    let decision = policy.authorize(&alice, "demo", "alice");
    assert_eq!(
        decision,
        Decision::Allow(Grant {
            database: DatabaseName::of("demo"),
            role: RoleName::of("demo_ro"),
            group: GroupName::of("db-app-read"),
            granted_by: vec![GroupName::of("db-app-read")],
            request: None,
            defaulted: true,
        })
    );
    // Two usable roles: pyle does not pick one.
    let bob = Identity::of("sub-bob", "bob", ["db-app-write"]);
    assert_eq!(
        denied(policy.authorize(&bob, "demo", "bob")),
        ["demo_ro", "demo_rw"]
    );
    // The default is for one's own name, not for any unknown role.
    assert_eq!(denied(policy.authorize(&alice, "demo", "bob")), ["demo_ro"]);
    // A user named like a role gets no more than their own rights.
    let sneaky = Identity::of("sub-s", "demo_rw", ["db-app-read"]);
    let decision = policy.authorize(&sneaky, "demo", "demo_rw");
    assert_eq!(allowed(&decision), Some(("demo_ro", "db-app-read")));
}

#[test]
fn accesses_list_only_what_the_identity_may_use() {
    let policy = policy();
    let alice = Identity::of("sub-alice", "alice", ["db-app-read"]);
    assert_eq!(
        policy.accesses(&alice),
        [Access::held(DatabaseName::of("demo"), vec![RoleName::of("demo_ro")])]
    );
    let dana = Identity::of("sub-d", "dana", ["finance", "db-app-write", "db-app-read"]);
    assert_eq!(
        policy.accesses(&dana),
        [
            Access::held(DatabaseName::of("billing"), vec![RoleName::of("billing_ro")]),
            Access::held(DatabaseName::of("demo"), vec![RoleName::of("demo_ro"), RoleName::of("demo_rw")]),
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
        ],
        &targets(),
    )
    .err()
    .expect("accepted")
    .to_string();
    for problem in [
        "database \"nowhere\", which is not in pyle.databases",
        "role \"postgres\", which database \"demo\" does not declare",
        "group \"c\" has two rules on database \"demo\"",
        "group \"d\" on database \"demo\" grants no role",
    ] {
        assert!(error.contains(problem), "{problem} not in: {error}");
    }
}

#[test]
fn the_file_is_reloaded_all_or_nothing() {
    let path = std::env::temp_dir().join(format!("pyle-policy-{}.yaml", std::process::id()));
    let write = |text: &str| std::fs::write(&path, text).unwrap();
    write("rules:\n  - group: finance\n    database: billing\n    roles: [billing_ro]\n");
    let settings = PolicySettings {
        rules: vec![rule("db-app-read", "demo", &["demo_ro"])],
        file: Some(path.display().to_string()),
        ..PolicySettings::default()
    };
    let policy = Policy::load(&settings, &targets()).unwrap();
    let dana = Identity::of("sub-d", "dana", ["finance", "db-app-read", "db-app-write"]);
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
    let roles = [
        ("demo", "demo_ro"),
        ("demo", "demo_rw"),
        ("billing", "billing_ro"),
    ];
    for mask in 0..1u32 << groups.len() {
        let held = groups
            .iter()
            .enumerate()
            .filter(|(bit, _)| mask & (1 << bit) != 0)
            .map(|(_, group)| *group);
        let identity = Identity::of("sub", "someone", held);
        let listed = policy.accesses(&identity);
        for (database, role) in roles {
            let is_listed = listed.iter().any(|access| {
                access.database == database && access.roles.iter().any(|r| r == role)
            });
            let is_allowed = allowed(&policy.authorize(&identity, database, role)).is_some();
            assert_eq!(
                is_listed, is_allowed,
                "{database}/{role} with groups {mask:#b}"
            );
        }
        assert!(listed.iter().all(|access| !access.roles.is_empty()));
    }
}

#[test]
fn granting_groups_are_captured_at_authorization_before_reload() {
    let path = std::env::temp_dir().join(format!("pyle-policy-grant-{}.yaml", std::process::id()));
    std::fs::write(
        &path,
        "rules:\n  - group: db-app-read\n    database: demo\n    roles: [demo_ro]\n\
         \x20 - group: db-app-write\n    database: demo\n    roles: [demo_ro, demo_rw]\n",
    )
    .unwrap();
    let settings = PolicySettings {
        file: Some(path.display().to_string()),
        ..PolicySettings::default()
    };
    let policy = Policy::load(&settings, &targets()).unwrap();
    let bob = Identity::of("sub-bob", "bob", ["db-app-read", "db-app-write"]);
    let Decision::Allow(grant) = policy.authorize(&bob, "demo", "demo_ro") else {
        panic!("denied")
    };
    // Removing the rules afterwards cannot empty the groups that justified the grant.
    std::fs::write(&path, "rules: []\n").unwrap();
    assert_eq!(policy.reload().unwrap(), 0);
    assert_eq!(grant.granted_by, ["db-app-read", "db-app-write"]);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn observing_a_candidate_cannot_add_or_remove_real_access() {
    let candidate = |role: &str| Rules {
        rules: vec![rule("team", "demo", &[role])],
        ..Rules::default()
    };
    let mut settings = PolicySettings {
        rules: vec![rule("team","demo",&["demo_ro"])],
        observe: Some(candidate("demo_rw")),
        ..PolicySettings::default()
    };
    let identity=Identity::of("s","alice",["team"]);
    let active=Policy::load(&settings,&targets()).unwrap();
    assert!(matches!(active.authorize(&identity,"demo","demo_ro"),Decision::Allow(_)));
    assert!(matches!(active.authorize(&identity,"demo","demo_rw"),Decision::Deny(_)));
    assert_eq!(active.accesses(&identity)[0].roles,["demo_ro"]);
    settings.observe=Some(candidate("not_in_catalog"));
    assert!(Policy::load(&settings,&targets()).is_err());
}
