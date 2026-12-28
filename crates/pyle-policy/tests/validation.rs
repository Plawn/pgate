use pyle_common::{
    DatabaseName, GroupName, HostName, Identity, OsUser, RoleName, identity::Delegation,
};
use pyle_policy::{PolicyRule, RequestableRule, Rules, ssh};

#[test]
fn ssh_reports_every_defect_and_keeps_rule_kinds_separate() {
    let group = GroupName::of("ops");
    let host = HostName::of("web");
    let mut rules = ssh::Rules {
        ssh_rules: vec![ssh::SshPolicyRule {
            group: group.clone(),
            host: host.clone(),
            logins: vec![OsUser::of("reader")],
            allow_port_forwarding: false,
        }],
        ssh_requestable: vec![ssh::SshRequestableRule {
            group,
            host,
            logins: vec![OsUser::of("writer")],
            approvers: vec![GroupName::of("leads")],
            max_ttl_secs: 60.try_into().unwrap(),
        }],
    };
    assert!(rules.problems().is_empty());
    let mut bad = rules.ssh_requestable[0].clone();
    bad.logins.clear();
    bad.approvers.clear();
    rules.ssh_requestable.push(bad);
    let problems = rules.problems();
    assert_eq!(problems.len(), 3);
    assert!(problems[0].contains("two SSH requestable rules"));
    assert!(problems[1].contains("names no login"));
    assert!(problems[2].contains("has no approvers"));
}

#[test]
fn standing_and_requestable_rights_respect_the_delegated_scope() {
    let group = GroupName::of("ops");
    let database = DatabaseName::of("reports");
    let role = RoleName::of("reader");
    let rules = Rules {
        rules: vec![PolicyRule {
            group: group.clone(),
            database: database.clone(),
            roles: vec![role.clone(), RoleName::of("writer")],
        }],
        requestable: vec![RequestableRule {
            group,
            database: database.clone(),
            roles: vec![RoleName::of("owner")],
            approvers: vec![GroupName::of("leads")],
            max_ttl_secs: 60.try_into().unwrap(),
        }],
    };
    assert!(rules.problems().is_empty());
    let mut alice = Identity::of("s", "alice", ["ops"]);
    assert!(rules.holds(&alice, "reports", "writer"));
    assert!(rules.askable(&alice, "reports", "owner").is_some());
    alice.delegation = Some(Delegation { database, role });
    assert!(rules.holds(&alice, "reports", "reader"));
    assert!(!rules.holds(&alice, "reports", "writer"));
    assert!(!rules.holds(&alice, "other", "reader"));
    assert!(rules.askable(&alice, "reports", "owner").is_none());
}
