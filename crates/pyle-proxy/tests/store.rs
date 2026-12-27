//! The state store, against the `postgres-state` container of the
//! docker-compose stack: what survives a restart and what crosses from one
//! instance to another.
//!
//! `cargo test -p pyle-proxy --test store -- --ignored`

use std::time::Duration;

use pyle_common::api::LockInfo;
use pyle_common::{DatabaseName, GroupName, Identity, RoleName, Sub, Username};
use pyle_proxy::locks::{LockState, Locks, SubLookup, unix_now};
use pyle_proxy::sessions::{CloseReason, KillOutcome, NewSession, Sessions};
use pyle_proxy::store::{Holder, Store};
use r2e::rt::CancelToken;

const URL: &str = "postgres://pyle:pyle@localhost:5442/pyle";

/// One `pyled` as far as revocation goes.
struct Instance {
    store: Store,
    locks: Locks,
    sessions: Sessions,
    shutdown: CancelToken,
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn instance() -> Instance {
    let store = Store::connect(URL, Duration::from_secs(5))
        .await
        .expect("run `docker compose up -d` first");
    let locks = Locks::new(store.clone(), Duration::from_secs(15));
    locks.resync().await.unwrap();
    let sessions = Sessions::new(store.clone());
    let shutdown = CancelToken::new();
    tokio::spawn(pyle_proxy::revocation::run(
        locks.clone(),
        sessions.clone(),
        pyle_proxy::access_requests::Grants::new(store.clone()),
        std::sync::Arc::default(),
        Duration::from_secs(1),
        shutdown.clone(),
    ));
    Instance {
        store,
        locks,
        sessions,
        shutdown,
    }
}

/// Names that no other test, and no other run, uses.
fn unique(what: &str) -> String {
    format!("test-{what}-{}-{}", std::process::id(), unix_now())
}

fn lock(sub: &str, expires_at: Option<u64>) -> LockInfo {
    LockInfo {
        sub: Sub::of(sub),
        username: Some(Username::of(&format!("user-of-{sub}"))),
        reason: "stolen laptop".into(),
        author: Username::of("carol"),
        created_at: unix_now(),
        expires_at,
    }
}

fn session(sub: &str) -> NewSession {
    NewSession {
        client_addr: "127.0.0.1:50000".into(),
        started_at: unix_now(),
        expires_at: unix_now() + 3600,
        ..NewSession::new(
            Sub::of(sub),
            Username::of(&format!("user-of-{sub}")),
            DatabaseName::of("demo"),
            RoleName::of("demo_ro"),
        )
    }
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .unwrap_or_else(|_| panic!("{what}: not within 5 s"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack"]
async fn a_lock_reaches_the_other_instances_and_survives_a_restart() {
    let (a, b) = (instance().await, instance().await);
    let sub = unique("lock");
    let mut open = b.sessions.open(session(&sub)).await;
    assert_eq!(b.locks.check(&sub), LockState::Free);

    let written = lock(&sub, None);
    a.locks.lock(written.clone()).await.unwrap();
    let reason = within("the session on the other instance", open.closed()).await;
    assert_eq!(
        reason,
        CloseReason::Locked {
            reason: "stolen laptop".into()
        }
    );
    assert_eq!(b.locks.check(&sub), LockState::Locked(written.clone()));

    // A process that starts now reads it before it serves anything.
    let restarted = instance().await;
    assert_eq!(restarted.locks.check(&sub), LockState::Locked(written));

    assert!(b.locks.unlock(&sub).await.unwrap());
    within("the unlock on the other instance", async {
        while a.locks.check(&sub) != LockState::Free {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    open.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack"]
async fn expired_locks_are_ignored_then_purged() {
    let a = instance().await;
    let sub = unique("expired");
    a.store
        .put_lock(&lock(&sub, Some(unix_now() - 10)))
        .await
        .unwrap();
    a.locks.resync().await.unwrap();
    assert_eq!(a.locks.check(&sub), LockState::Free);

    a.store.purge().await.unwrap();
    let left = a.store.locks().await.unwrap();
    assert!(!left.iter().any(|lock| lock.sub == sub.as_str()));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack"]
async fn sessions_are_seen_and_closed_from_any_instance() {
    let (a, b) = (instance().await, instance().await);
    let sub = unique("session");
    let mut open = b.sessions.open(session(&sub)).await;

    let seen = a.sessions.all().await.unwrap();
    let row = seen
        .iter()
        .find(|session| session.id == *open.id())
        .expect("the session of the other instance is not listed");
    assert_eq!(row.instance, b.sessions.instance());
    assert_eq!(row.sub, sub.as_str());

    let admin = Username::of("carol");
    assert_eq!(
        a.sessions.kill(open.id(), &admin).await.unwrap(),
        KillOutcome::Requested
    );
    assert_eq!(
        within("the kill on the other instance", open.closed()).await,
        CloseReason::Killed {
            author: Some(admin.clone()),
        }
    );
    let id = open.id().to_owned();
    open.finish().await;
    let seen = a.sessions.all().await.unwrap();
    assert!(!seen.iter().any(|session| session.id == id.as_str()));
    assert_eq!(
        a.sessions.kill(&id, &admin).await.unwrap(),
        KillOutcome::NotFound
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack"]
async fn persisted_kill_survives_missed_notification_and_stale_sync_preserves_new_sessions() {
    let store = Store::connect(URL, Duration::from_secs(5))
        .await
        .expect("run `docker compose up -d` first");
    // No revocation listener running on `owner`: NOTIFY is missed on purpose.
    let owner = Sessions::new(store.clone());
    let caller = Sessions::new(store.clone());

    let sub1 = unique("sync-1");
    let sub2 = unique("sync-2");
    let first = owner.open(session(&sub1)).await;
    // Simulate a snapshot taken right before `second` opens.
    let snapshot_open = owner.local();
    let stale_pairs: Vec<_> = snapshot_open.into_iter().map(|s| (s, 1u64)).collect();
    let mut second = owner.open(session(&sub2)).await;

    // A stale sync with watermark=1 must not drop `second` (instance_seq=2).
    store
        .sync_sessions(owner.instance(), &stale_pairs, 1)
        .await
        .unwrap();
    let listed = caller.all().await.unwrap();
    assert!(listed.iter().any(|s| s.id == *second.id()));

    // Request a remote kill while `owner` is not listening; resync must apply it.
    let admin = Username::of("carol");
    assert_eq!(
        caller.kill(second.id(), &admin).await.unwrap(),
        KillOutcome::Requested
    );
    assert_eq!(owner.apply_pending_kills().await.unwrap(), 1);
    assert_eq!(
        within("persisted kill applied on resync", second.closed()).await,
        CloseReason::Killed {
            author: Some(admin),
        }
    );

    second.finish().await;
    first.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack"]
async fn identities_are_found_by_name_from_any_instance() {
    let (a, b) = (instance().await, instance().await);
    let (sub_1, sub_2, name) = (unique("identity-1"), unique("identity-2"), unique("name"));
    a.locks
        .remember(&pyle_common::Identity::of(&sub_1, &name, ["g"]))
        .await;
    assert_eq!(
        b.locks.find_sub(&name).await.unwrap(),
        SubLookup::Found(Sub::of(&sub_1))
    );
    assert_eq!(
        b.locks.find_sub("nobody-by-that-name").await.unwrap(),
        SubLookup::NotFound
    );

    // Another account claims the same user name on instance B: instance A must
    // consult the shared store instead of returning its stale local cache.
    b.locks
        .remember(&pyle_common::Identity::of(&sub_2, &name, ["g"]))
        .await;
    match a.locks.find_sub(&name).await.unwrap() {
        SubLookup::Ambiguous(subs) => {
            assert!(subs.contains(&Sub::of(&sub_1)));
            assert!(subs.contains(&Sub::of(&sub_2)));
        }
        other => panic!("expected ambiguous lookup, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack"]
async fn a_copy_too_old_to_trust_answers_unknown() {
    let store = Store::connect(URL, Duration::from_secs(5)).await.unwrap();
    // Never read: nobody can tell.
    let locks = Locks::new(store.clone(), Duration::from_secs(15));
    assert_eq!(locks.check("anybody"), LockState::Unknown);
    locks.resync().await.unwrap();
    assert_eq!(locks.check("anybody"), LockState::Free);

    // Read, but longer ago than the configured tolerance.
    let strict = Locks::new(store, Duration::from_millis(50));
    strict.resync().await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(strict.check("anybody"), LockState::Unknown);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack"]
async fn a_withdrawn_group_ends_the_sessions_of_the_other_instances() {
    let (a, b) = (instance().await, instance().await);
    let sub = unique("withdrawn");
    let now = unix_now();
    let identity = Identity::of(sub.as_str(), "dana", ["read", "write"]);
    // The certificate was issued by one instance and is presented to another.
    a.locks.memberships().record(&identity, now + 3600).await;
    let more = Identity::of(sub.as_str(), "dana", ["read", "ops"]);
    b.locks.memberships().record(&more, now + 1800).await;
    let held = |holders: Vec<Holder>| {
        holders
            .into_iter()
            .find(|holder| holder.sub == sub.as_str())
    };
    let holder = held(a.locks.memberships().holders().await.unwrap()).unwrap();
    // The store keeps them sorted.
    assert_eq!(holder.groups, ["ops", "read", "write"]);
    assert_eq!(holder.expires_at, now + 3600);

    let on = |groups: &[&str]| NewSession {
        granted_by: groups.iter().map(|group| GroupName::of(group)).collect(),
        cert_issued_at: now - 60,
        ..session(&sub)
    };
    let mut writing = b.sessions.open(on(&["write"])).await;
    let reading = b.sessions.open(on(&["read", "write"])).await;

    a.locks
        .memberships()
        .withdraw(&Sub::of(&sub), vec![GroupName::of("write")], now + 3600)
        .await
        .unwrap();
    let reason = within("the session on the other instance", writing.closed()).await;
    assert_eq!(
        reason,
        CloseReason::MembershipChanged {
            groups: vec![GroupName::of("write")]
        }
    );
    let memberships = b.locks.memberships();
    assert_eq!(memberships.withdrawn(&sub, now - 60), ["write"]);
    // A certificate issued from now on is believed again.
    assert!(memberships.withdrawn(&sub, unix_now() + 5).is_empty());
    // Asked once: the holder is no longer expected to have the group.
    let holder = held(memberships.holders().await.unwrap()).unwrap();
    assert_eq!(holder.groups, ["ops", "read"]);

    // A process that starts now knows.
    let restarted = instance().await;
    let known = restarted.locks.memberships().withdrawn(&sub, now - 60);
    assert_eq!(known, ["write"]);
    reading.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack"]
async fn one_instance_at_a_time_holds_a_lease() {
    let a = instance().await;
    let name = unique("lease");
    let short = Duration::from_secs(1);
    assert!(a.store.hold_lease(&name, "one", short).await.unwrap());
    // Its holder keeps it; nobody else takes it meanwhile.
    assert!(a.store.hold_lease(&name, "one", short).await.unwrap());
    assert!(!a.store.hold_lease(&name, "two", short).await.unwrap());
    // Until it stops asking.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(a.store.hold_lease(&name, "two", short).await.unwrap());
    assert!(!a.store.hold_lease(&name, "one", short).await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack"]
async fn the_audit_trail_is_kept_searched_and_purged() {
    use pyle_common::api::{AuditEvent, AuditQuery};
    use pyle_proxy::audit::Audit;

    let store = Store::connect(URL, Duration::from_secs(5))
        .await
        .expect("run `docker compose up -d` first");
    store.ping().await.unwrap();
    let (sub, session) = (unique("sub"), unique("session"));
    let now_ms = unix_now() * 1000;
    let event = |name: &str, at_ms: u64, statement: &str| AuditEvent {
        at_ms,
        instance: "pyled-test".into(),
        event: name.into(),
        sub: Some(sub.clone()),
        username: Some("dave".into()),
        session: Some(session.clone()),
        database: Some("app".into()),
        detail: serde_json::json!({ "statement": statement, "truncated": false })
            .as_object()
            .cloned()
            .unwrap(),
    };
    // One of them older than any retention used below.
    let old = now_ms - 40 * 24 * 3600 * 1000;
    store
        .audit_append(&[
            event("pg_session_start", old, ""),
            event("pg_query", now_ms - 2000, "select 'it''s' -- \"quoted\""),
            event("pg_query", now_ms - 1000, "select 2"),
        ])
        .await
        .unwrap();

    let by = |query: AuditQuery| {
        let store = store.clone();
        async move { store.audit_search(&query, None, 100).await.unwrap() }
    };
    let of_sub = || AuditQuery {
        sub: Some(sub.clone()),
        ..AuditQuery::default()
    };
    let all = by(of_sub()).await;
    assert_eq!(all.len(), 3);
    // Newest first, as written.
    assert_eq!(all[0], event("pg_query", now_ms - 1000, "select 2"));
    assert_eq!(all[1].detail["statement"], "select 'it''s' -- \"quoted\"");
    assert_eq!(all[2].event, "pg_session_start");

    let queries = by(AuditQuery {
        event: Some("pg_query".into()),
        session: Some(session.clone()),
        ..of_sub()
    })
    .await;
    assert_eq!(queries.len(), 2);
    let recent = by(AuditQuery {
        since: Some(now_ms / 1000 - 3600),
        user: Some("dave".into()),
        database: Some("app".into()),
        ..of_sub()
    })
    .await;
    assert_eq!(recent.len(), 2);
    assert_eq!(
        store.audit_search(&of_sub(), None, 1).await.unwrap().len(),
        1
    );

    // An instance writes what it saw before answering a search.
    let audit = Audit::new(store.clone(), true, None, "pyled-test");
    assert!(audit.is_persisted());
    assert_eq!(audit.search(&of_sub()).await.unwrap().len(), 3);

    assert!(
        store
            .audit_purge(Duration::from_secs(30 * 24 * 3600))
            .await
            .unwrap()
            >= 1
    );
    assert_eq!(by(of_sub()).await.len(), 2);
}

#[tokio::test]
#[ignore = "needs the docker-compose state store"]
async fn delegation_registry_is_shared_and_checks_scope() {
    let a = instance().await;
    let b = instance().await;
    let mut id = Identity::of("parent", "alice", ["read"]);
    id.delegation = Some(pyle_common::identity::Delegation {
        database: DatabaseName::of("demo"),
        role: RoleName::of("ro"),
    });
    let serial = unique("delegation");
    let expires = unix_now() + 120;
    a.store
        .issue_delegation(&serial, &id, expires)
        .await
        .unwrap();
    assert!(b.store.delegation_allowed(&serial, &id, expires).await);
    assert!(!b.store.delegation_allowed(&serial, &id, expires + 1).await);
    assert!(
        b.store
            .issue_delegation(&serial, &id, expires)
            .await
            .is_err()
    );
    let mut altered = id.clone();
    altered.delegation.as_mut().unwrap().role = RoleName::of("rw");
    assert!(!b.store.delegation_allowed(&serial, &altered, expires).await);
    assert!(b.store.revoke_delegation(&serial).await.unwrap());
    assert!(!a.store.delegation_allowed(&serial, &id, expires).await);
}
