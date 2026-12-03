//! The relay when `pgated` stops: open sessions and the drain delay.

mod common;

use std::time::Duration;

use common::fake_pg::*;
use common::pg::*;
use pgate_proxy::config::ListenerSettings;
use pgate_proxy::pg::upstream::Targets;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use common::relay::alice;
use common::relay::*;

/// A proxy that gives its open sessions `drain_timeout_secs` when it stops.
async fn proxy_draining_for(target: &FakePostgres, drain_timeout_secs: u64) -> Server {
    let targets = Targets::new([target.target("demo")]);
    let policy = policy(&targets);
    let settings = ListenerSettings {
        drain_timeout_secs,
        ..ListenerSettings::default()
    };
    Server::start_full(settings, targets, policy).await
}

#[tokio::test]
async fn shutdown_closes_open_sessions_on_both_sides() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_draining_for(&target, 0).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));

    server.shutdown.cancel();
    // Told why, and where to go, instead of a connection that just drops.
    let farewell = read_refusal(&mut client).await;
    assert_eq!(farewell.code, "57P01", "{farewell:?}");
    assert!(farewell.message.contains("shutting down"), "{farewell:?}");
    assert!(farewell.hint.is_some(), "{farewell:?}");
    assert_closed(&mut client).await;
    assert_eq!(target.next_event().await, Event::Closed);
    wait_until("the session was not released", || {
        server.context.active_sessions() == 0 && server.context.relayed_sessions() == 0
    })
    .await;
}

#[tokio::test]
async fn an_open_session_gets_the_drain_delay_to_finish() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_draining_for(&target, 1).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));

    let stopping = std::time::Instant::now();
    server.shutdown.cancel();
    // Still a session: what the client was doing goes on.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let query = message(b'Q', b"select 1\0");
    client.write_all(&query).await.unwrap();
    let mut echoed = vec![0u8; query.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, query);
    // A connection that had not finished its handshake gets nothing more.
    let mut late = server.tcp().await;
    assert_closed(&mut late).await;

    let farewell = read_refusal(&mut client).await;
    assert!(stopping.elapsed() >= Duration::from_secs(1), "cut short");
    assert!(farewell.message.contains("shutting down"), "{farewell:?}");
    assert_eq!(target.next_event().await, Event::Closed);
}

#[tokio::test]
async fn a_session_that_ends_by_itself_does_not_wait_for_the_drain_delay() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_draining_for(&target, 3600).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));

    server.shutdown.cancel();
    client.shutdown().await.unwrap();
    assert_closed(&mut client).await;
    assert_eq!(target.next_event().await, Event::Closed);
    wait_until("the session was not released", || {
        server.context.active_sessions() == 0
    })
    .await;
}
