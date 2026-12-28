//! Roles held on request: groups × requests.

use std::num::NonZeroU64;

use pyle_common::api::{AccessRequest, RequestState};
use pyle_common::{Sub, Username};
use pyle_policy::RequestableRule;

use super::tests::{allowed, denied, rule, targets};
use super::*;
use crate::locks::unix_now;
use crate::store::ActiveGrant;

fn requestable(group: &str, roles: &[&str], approvers: &[&str], max: u64) -> RequestableRule {
    RequestableRule {
        group: GroupName::of(group),
        database: DatabaseName::of("demo"),
        roles: roles.iter().map(|&role| RoleName::of(role)).collect(),
        approvers: approvers
            .iter()
            .map(|&group| GroupName::of(group))
            .collect(),
        max_ttl_secs: NonZeroU64::new(max).unwrap(),
    }
}

fn settings() -> PolicySettings {
    PolicySettings {
        rules: vec![rule("db-app-read", "demo", &["demo_ro"])],
        requestable: vec![
            requestable("db-app-read", &["demo_rw"], &["leads"], 3600),
            requestable("oncall", &["demo_ro", "demo_rw"], &["leads", "sre"], 7200),
        ],
        ..PolicySettings::default()
    }
}

fn grant(id: &str, sub: &str, role: &str, expires_in: i64) -> ActiveGrant {
    ActiveGrant {
        id: RequestId::of(id),
        sub: Sub::of(sub),
        database: DatabaseName::of("demo"),
        role: RoleName::of(role),
        expires_at: unix_now().saturating_add_signed(expires_in),
    }
}

fn policy(grants: Vec<ActiveGrant>) -> Policy {
    let known = Grants::default();
    known.set(grants);
    Policy::load_with(&settings(), &targets(), known).unwrap()
}

fn request(sub: &str, groups: &[&str], role: &str, ttl: u64) -> AccessRequest {
    AccessRequest {
        id: RequestId::of("r1"),
        sub: Sub::of(sub),
        username: Username::of("somebody"),
        database: DatabaseName::of("demo"),
        role: RoleName::of(role),
        groups: groups.iter().map(|&group| GroupName::of(group)).collect(),
        reason: "incident".parse().unwrap(),
        ttl_secs: NonZeroU64::new(ttl).unwrap(),
        requested_at: 0,
        state: RequestState::Pending,
    }
}

#[test]
fn an_approved_request_gives_its_role_to_its_requester_only() {
    let policy = policy(vec![grant("r1", "sub-alice", "demo_rw", 600)]);
    let alice = Identity::of("sub-alice", "alice", ["db-app-read"]);
    let decision = policy.authorize(&alice, "demo", "demo_rw");
    assert_eq!(allowed(&decision), Some(("demo_rw", "db-app-read")));
    let Decision::Allow(granted) = decision else {
        unreachable!()
    };
    assert_eq!(
        granted.request.map(|request| request.id),
        Some(RequestId::of("r1"))
    );
    assert_eq!(granted.granted_by, ["db-app-read"]);
    // The role held by rule is still held by rule.
    let Decision::Allow(by_rule) = policy.authorize(&alice, "demo", "demo_ro") else {
        panic!("denied")
    };
    assert_eq!(by_rule.request, None);
    assert_eq!(by_rule.granted_by, ["db-app-read"]);
    // Two roles now: none is the default.
    assert_eq!(
        denied(policy.authorize(&alice, "demo", "alice")),
        ["demo_ro", "demo_rw"]
    );
    // Same group, no request.
    let bob = Identity::of("sub-bob", "bob", ["db-app-read"]);
    assert_eq!(
        denied(policy.authorize(&bob, "demo", "demo_rw")),
        ["demo_ro"]
    );
    // Multiple requestable rules covering the same role are all captured.
    let both = Identity::of("sub-alice", "alice", ["db-app-read", "oncall"]);
    let Decision::Allow(granted_both) = policy.authorize(&both, "demo", "demo_rw") else {
        panic!("denied")
    };
    assert_eq!(granted_both.granted_by, ["db-app-read", "oncall"]);
}

#[test]
fn a_request_counts_while_it_lasts_and_while_its_rule_covers_it() {
    // Past its end: the copy of the grants may be late, the clock is not.
    let expired = policy(vec![grant("r1", "sub-alice", "demo_rw", -1)]);
    let alice = Identity::of("sub-alice", "alice", ["db-app-read"]);
    assert_eq!(
        denied(expired.authorize(&alice, "demo", "demo_rw")),
        ["demo_ro"]
    );

    // The requester left the group that let them ask.
    let policy = policy(vec![
        grant("r1", "sub-alice", "demo_rw", 600),
        grant("r2", "sub-dan", "demo_rw", 600),
    ]);
    let gone = Identity::of("sub-alice", "alice", ["elsewhere"]);
    assert!(denied(policy.authorize(&gone, "demo", "demo_rw")).is_empty());
    // A request on a role no rule lets this group ask for.
    let dan = Identity::of("sub-dan", "dan", ["finance"]);
    assert!(denied(policy.authorize(&dan, "demo", "demo_rw")).is_empty());
    // The only role of somebody who holds nothing by rule is their default.
    let dan = Identity::of("sub-dan", "dan", ["oncall"]);
    let decision = policy.authorize(&dan, "demo", "dan");
    assert_eq!(allowed(&decision), Some(("demo_rw", "oncall")));
}

#[test]
fn accesses_tell_what_is_held_for_a_time_and_what_can_be_asked_for() {
    let policy = policy(vec![grant("r1", "sub-alice", "demo_rw", 600)]);
    let alice = Identity::of("sub-alice", "alice", ["db-app-read"]);
    let [access] = &policy.accesses(&alice)[..] else {
        panic!("one database")
    };
    assert_eq!(access.roles, ["demo_ro", "demo_rw"]);
    assert_eq!(access.temporary.len(), 1);
    assert_eq!(access.temporary[0].role, "demo_rw");
    assert!(access.requestable.is_empty());

    let bob = Identity::of("sub-bob", "bob", ["db-app-read", "oncall"]);
    let [access] = &policy.accesses(&bob)[..] else {
        panic!("one database")
    };
    assert_eq!(access.roles, ["demo_ro"]);
    assert!(access.temporary.is_empty());
    // Once, with the longest lifetime its groups allow.
    assert_eq!(access.requestable.len(), 1);
    assert_eq!(access.requestable[0].role, "demo_rw");
    assert_eq!(access.requestable[0].max_ttl_secs.get(), 7200);

    // Nothing held, something to ask for: the database is listed.
    let eve = Identity::of("sub-eve", "eve", ["oncall"]);
    let [access] = &policy.accesses(&eve)[..] else {
        panic!("one database")
    };
    assert!(access.roles.is_empty());
    assert_eq!(access.requestable.len(), 2);
    assert!(
        policy
            .accesses(&Identity::of("sub-x", "x", ["leads"]))
            .is_empty()
    );
}

#[test]
fn who_may_ask_and_who_may_answer() {
    let policy = policy(Vec::new());
    let alice = Identity::of("sub-alice", "alice", ["db-app-read"]);
    let asked = policy.askable(&alice, "demo", "demo_rw").unwrap();
    assert_eq!(asked.groups, ["db-app-read"]);
    assert_eq!(asked.max_ttl_secs.get(), 3600);
    assert!(policy.holds(&alice, "demo", "demo_ro"));
    assert!(!policy.holds(&alice, "demo", "demo_rw"));
    assert_eq!(policy.askable(&alice, "billing", "billing_ro"), None);
    let both = Identity::of("sub-bob", "bob", ["db-app-read", "oncall"]);
    let asked = policy.askable(&both, "demo", "demo_rw").unwrap();
    assert_eq!(asked.groups, ["db-app-read", "oncall"]);
    assert_eq!(asked.max_ttl_secs.get(), 7200);

    let lead = Identity::of("sub-lea", "lea", ["leads"]);
    let sre = Identity::of("sub-sam", "sam", ["sre"]);
    let asked = request("sub-alice", &["db-app-read"], "demo_rw", 3600);
    assert!(policy.may_decide(&lead, &asked));
    // An approver of another group's requests, not of this one.
    assert!(!policy.may_decide(&sre, &asked));
    assert!(!policy.may_decide(&alice, &asked));
    assert!(policy.may_decide(&sre, &request("sub-dan", &["oncall"], "demo_rw", 7200)));
    // Longer than the rule now allows: nobody answers it.
    assert!(!policy.may_decide(
        &lead,
        &request("sub-alice", &["db-app-read"], "demo_rw", 3601)
    ));
    assert!(policy.is_approver(&sre));
    assert!(!policy.is_approver(&alice));
}

#[test]
fn a_requestable_rule_is_validated_like_a_rule() {
    let mut settings = settings();
    settings.requestable = vec![
        requestable("db-app-read", &["nope"], &["leads"], 60),
        requestable("db-app-read", &[], &[], 60),
    ];
    settings.requestable[1].database = DatabaseName::of("ghost");
    settings
        .requestable
        .push(requestable("db-app-read", &["demo_rw"], &["leads"], 60));
    let error = Policy::load(&settings, &targets())
        .err()
        .unwrap()
        .to_string();
    for problem in [
        "may request role \"nope\"",
        "names no role",
        "has no approvers",
        "may request database \"ghost\"",
        "has two requestable rules on database \"demo\"",
    ] {
        assert!(error.contains(problem), "{problem}: {error}");
    }
}
