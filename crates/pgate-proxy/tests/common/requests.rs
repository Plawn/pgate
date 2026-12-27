//! One `pgated` as far as access requests go, on the state store of the
//! docker-compose stack.

use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use pgate_common::api::NewAccessRequest;
use pgate_common::{DatabaseName, GroupName, Identity, RoleName};
use pgate_proxy::access_requests::{AccessRequests, Grants};
use pgate_proxy::config::{PolicyRule, PolicySettings, RequestableRule};
use pgate_proxy::locks::unix_now;
use pgate_proxy::policy::{Decision, Policy};
use pgate_proxy::store::Store;

const URL: &str = "postgres://pgate:pgate@localhost:5442/pgate";

/// `db-app-read` holds `demo_ro` and may ask `leads` for `demo_rw`.
pub struct Instance {
    pub store: Store,
    pub policy: Policy,
    pub requests: AccessRequests,
}

pub async fn instance() -> Instance {
    let store = Store::connect(URL, Duration::from_secs(5))
        .await
        .expect("run `docker compose up -d` first");
    let demo = DatabaseName::of("demo");
    let settings = PolicySettings {
        rules: vec![PolicyRule {
            group: GroupName::of("db-app-read"),
            database: demo.clone(),
            roles: vec![RoleName::of("demo_ro")],
        }],
        requestable: vec![RequestableRule {
            group: GroupName::of("db-app-read"),
            database: demo,
            roles: vec![RoleName::of("demo_rw")],
            approvers: vec![GroupName::of("leads")],
            max_ttl_secs: NonZeroU64::new(3600).unwrap(),
        }],
        ..PolicySettings::default()
    };
    let grants = Grants::new(store.clone());
    let policy = Policy::load_with(&settings, &super::targets(), grants).unwrap();
    let requests = AccessRequests::new(store.clone(), policy.clone(), None);
    Instance {
        store,
        policy,
        requests,
    }
}

/// Somebody no other test, and no other run, knows.
pub fn somebody(name: &str, groups: &[&str]) -> Identity {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let nth = NEXT.fetch_add(1, Ordering::Relaxed);
    let sub = format!("test-{name}-{}-{}-{nth}", std::process::id(), unix_now());
    Identity::of(&sub, name, groups.iter().copied())
}

pub fn asking(ttl_secs: u64) -> NewAccessRequest {
    NewAccessRequest {
        database: DatabaseName::of("demo"),
        role: RoleName::of("demo_rw"),
        reason: "incident 42".into(),
        ttl_secs: NonZeroU64::new(ttl_secs).unwrap(),
    }
}

pub fn writes(policy: &Policy, identity: &Identity) -> bool {
    matches!(
        policy.authorize(identity, "demo", "demo_rw"),
        Decision::Allow(_)
    )
}
