//! Locks and group changes against the docker-compose target: the open
//! session is dropped, the next one refused.
//!
//! ```sh
//! cargo test -p pgate-proxy --test postgres_revocation -- --ignored
//! ```
#![cfg(unix)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use pgate_proxy::locks::{LockState, Locks, unix_now};
use pgate_proxy::sessions::Sessions;
use pgate_proxy::store::Store;
use r2e::rt::CancelToken;

use common::real_pg::*;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack and psql"]
async fn a_lock_drops_the_open_session_and_refuses_the_next() {
    let setup = Setup::new("lock", DEV_PASSWORDS).await;
    let mut command = setup.psql("demo_ro");
    command.args(["-c", "select pg_sleep(60)"]);
    let started = Instant::now();
    let running = tokio::task::spawn_blocking(move || command.output().unwrap());

    // The query is running on the target when the lock falls.
    for _ in 0..500 {
        if setup.server.context.relayed_sessions() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(setup.server.sessions.local().len(), 1);
    tokio::time::sleep(Duration::from_secs(1)).await;
    setup.server.locks.insert(common::lock("sub-bob"));
    pgate_proxy::revocation::sync(&setup.server.locks, &setup.server.sessions).await;

    let output = running.await.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("your access was revoked by an administrator"),
        "{stderr}"
    );
    assert!(stderr.contains("left the company"), "{stderr}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the session outlived the lock"
    );

    let refused = setup.output("demo_ro", "select 1").await;
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(stderr.contains("this identity is locked"), "{stderr}");

    setup.server.locks.remove("sub-bob");
    assert_eq!(setup.run("demo_ro", "select 1").await.trim(), "1");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack and psql"]
async fn leaving_the_group_drops_the_open_session_and_refuses_the_next() {
    let setup = Setup::new("withdrawn", DEV_PASSWORDS).await;
    let mut command = setup.psql("demo_ro");
    command.args(["-c", "select pg_sleep(60)"]);
    let started = Instant::now();
    let running = tokio::task::spawn_blocking(move || command.output().unwrap());
    for _ in 0..500 {
        if setup.server.context.relayed_sessions() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(setup.server.sessions.local().len(), 1);
    tokio::time::sleep(Duration::from_secs(1)).await;

    // What the Keycloak synchronization does when bob leaves the group.
    let memberships = setup.server.locks.memberships();
    memberships
        .withdraw(
            &pgate_common::Sub::of("sub-bob"),
            vec![pgate_common::GroupName::of("db-app-write")],
            unix_now() + 3600,
        )
        .await
        .unwrap();
    pgate_proxy::revocation::sync(&setup.server.locks, &setup.server.sessions).await;

    let output = running.await.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("your access to this database was withdrawn"),
        "{stderr}"
    );
    assert!(
        stderr.contains("You are no longer a member of: db-app-write."),
        "{stderr}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the session outlived the group"
    );

    // The certificate still names the group, and is no longer believed.
    let refused = setup.output("demo_ro", "select 1").await;
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(stderr.contains("bob is not allowed to connect"), "{stderr}");
    assert!(
        stderr.contains("You are no longer a member of: db-app-write."),
        "{stderr}"
    );
    assert_eq!(setup.server.locks.check("sub-bob"), LockState::Free);
}

/// The whole chain of a revocation: the lock is written to the state store
/// by another instance, this one hears of it, the open `psql` is dropped and
/// the next one refused.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack and psql"]
async fn a_lock_taken_on_another_instance_drops_the_session_here() {
    const STORE: &str = "postgres://pgate:pgate@localhost:5442/pgate";
    let connect = async || {
        let store = Store::connect(STORE, Duration::from_secs(5))
            .await
            .expect("run `docker compose up -d` first");
        let locks = Locks::new(store.clone(), Duration::from_secs(15));
        locks.resync().await.unwrap();
        (store, locks)
    };
    let sub = format!(
        "test-e2e-{}-{}",
        std::process::id(),
        pgate_proxy::locks::unix_now()
    );

    // This instance: the proxy `psql` goes through. The timer is slower than
    // what is asserted below, so only a notification can be in time.
    let (store, locks) = connect().await;
    let sessions = Sessions::new(store);
    let shutdown = CancelToken::new();
    tokio::spawn(pgate_proxy::revocation::run(
        locks.clone(),
        sessions.clone(),
        pgate_proxy::access_requests::Grants::default(),
        Arc::default(),
        Duration::from_secs(10),
        shutdown.clone(),
    ));
    let setup = Setup::on("store-lock", DEV_PASSWORDS, &sub, locks, sessions).await;
    // The other one: where the administrator's request lands.
    let (_, elsewhere) = connect().await;

    let mut command = setup.psql("demo_ro");
    command.args(["-c", "select pg_sleep(60)"]);
    let running = tokio::task::spawn_blocking(move || command.output().unwrap());
    for _ in 0..500 {
        if setup.server.context.relayed_sessions() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(setup.server.sessions.local().len(), 1);
    tokio::time::sleep(Duration::from_secs(1)).await;

    let locked_at = Instant::now();
    elsewhere.lock(common::lock(&sub)).await.unwrap();
    let output = running.await.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("your access was revoked by an administrator"),
        "{stderr}"
    );
    assert!(
        locked_at.elapsed() < Duration::from_secs(5),
        "the session outlived the lock by {:?}",
        locked_at.elapsed()
    );

    let refused = setup.output("demo_ro", "select 1").await;
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(stderr.contains("this identity is locked"), "{stderr}");

    // And back: the unlock travels the same way.
    assert!(elsewhere.unlock(&sub).await.unwrap());
    for _ in 0..500 {
        if setup.server.locks.check(&sub) == LockState::Free {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(setup.run("demo_ro", "select 1").await.trim(), "1");
    shutdown.cancel();
}
