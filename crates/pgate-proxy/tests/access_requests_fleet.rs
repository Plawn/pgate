//! Access requests in time and among several instances, against the
//! `postgres-state` container of the docker-compose stack.
//!
//! `cargo test -p pgate-proxy --test access_requests_fleet -- --ignored`

mod common;

use std::time::Duration;

use common::requests::*;
use pgate_proxy::access_requests::Verdict;
use pgate_proxy::locks::Locks;
use pgate_proxy::sessions::Sessions;
use r2e::rt::CancelToken;

#[tokio::test]
#[ignore = "needs the docker-compose stack"]
async fn an_access_ends_on_time_and_is_marked_expired_once() {
    let pgated = instance().await;
    let alice = somebody("alice", &["db-app-read"]);
    let lead = somebody("lea", &["leads"]);
    let asked = pgated.requests.create(&alice, asking(1)).await.unwrap();
    pgated
        .requests
        .decide(&lead, &asked.id, Verdict::Approve)
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(2100)).await;
    // The clock is enough: the copy of the grants has not been refreshed.
    assert!(!writes(&pgated.policy, &alice));
    // Read as expired before any instance has marked it.
    let [mine] = &pgated.requests.mine(&alice).await.unwrap()[..] else {
        panic!("one request")
    };
    assert_eq!(mine.state.status(), "expired");

    let expired = pgated.store.expire_requests().await.unwrap();
    assert!(
        expired.iter().any(|request| request.id == asked.id),
        "{expired:?}"
    );
    let again = pgated.store.expire_requests().await.unwrap();
    assert!(
        !again.iter().any(|request| request.id == asked.id),
        "{again:?}"
    );
    let active = pgated.store.active_grants().await.unwrap();
    assert!(!active.iter().any(|grant| grant.id == asked.id));
    // And it can be asked again.
    pgated.requests.create(&alice, asking(60)).await.unwrap();
}

#[tokio::test]
#[ignore = "needs the docker-compose stack"]
async fn an_approval_reaches_the_other_instances() {
    let (here, there) = (instance().await, instance().await);
    let shutdown = CancelToken::new();
    // Ticks far apart: only the notification can bring the news in time.
    tokio::spawn(pgate_proxy::revocation::run(
        Locks::new(there.store.clone(), Duration::from_secs(15)),
        Sessions::new(there.store.clone()),
        there.policy.grants().clone(),
        std::sync::Arc::default(),
        Duration::from_secs(600),
        shutdown.clone(),
    ));
    let alice = somebody("alice", &["db-app-read"]);
    let lead = somebody("lea", &["leads"]);
    let asked = here.requests.create(&alice, asking(600)).await.unwrap();
    // The other instance listens before the answer is given.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!writes(&there.policy, &alice));

    here.requests
        .decide(&lead, &asked.id, Verdict::Approve)
        .await
        .unwrap();
    for _ in 0..200 {
        if writes(&there.policy, &alice) {
            shutdown.cancel();
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the approval never reached the other instance");
}
