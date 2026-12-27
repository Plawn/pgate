//! The relay: an authenticated client, the policy, the connection `pyled`
//! opens to the target, then bytes both ways. The target is a scripted
//! stand-in speaking just enough PostgreSQL; the real thing (SCRAM, `psql`)
//! is exercised by `postgres.rs` against the docker-compose database.

mod common;

use std::time::Duration;

use common::fake_pg::*;
use common::pg::*;
use pyle_common::Identity;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use common::relay::alice;
use common::relay::*;

#[tokio::test]
async fn an_allowed_client_gets_a_session_on_the_target() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let session = open(&mut client, "demo_ro", "demo").await;

    // The target was asked for the granted role on its own database name,
    // with the client's other parameters; nothing else of the client's.
    assert_eq!(
        target.next_event().await,
        Event::Startup(vec![
            ("user".into(), "demo_ro".into()),
            ("database".into(), "demo_on_target".into()),
            ("application_name".into(), "relay-test".into()),
        ])
    );
    assert_eq!(
        session.parameters,
        [
            ("server_version".to_owned(), "17.0".to_owned()),
            ("client_encoding".to_owned(), "UTF8".to_owned()),
        ]
    );
    // The client holds a key of the proxy, not the backend's.
    assert_ne!(session.key.0, BACKEND_PID);
    assert_ne!(session.key.1, BACKEND_SECRET);
    assert_eq!(session.key.1.len(), 4);

    // Bytes go through untouched, both ways.
    let query = message(b'Q', b"select 1\0");
    client.write_all(&query).await.unwrap();
    let mut echoed = vec![0u8; query.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, query);
    assert_eq!(server.context.relayed_sessions(), 1);

    // The client leaves: the target sees it, and nothing is kept.
    client.shutdown().await.unwrap();
    assert_closed(&mut client).await;
    assert_eq!(target.next_event().await, Event::Closed);
    wait_until("the session was not released", || {
        server.context.active_sessions() == 0 && server.context.relayed_sessions() == 0
    })
    .await;
}

#[tokio::test]
async fn large_transfers_stream_both_ways_at_once() {
    let target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let client = server.tls(Some(&server.login(&alice()))).await;
    let (mut reader, mut writer) = tokio::io::split(client);
    // The startup, by hand: the stream is split.
    let startup = startup_message(&[("user", "demo_ro"), ("database", "demo")]);
    writer.write_all(&startup).await.unwrap();
    loop {
        let (tag, _) = read_message(&mut reader).await;
        if tag == b'Z' {
            break;
        }
    }

    // Far more than any buffer on the way: it only works if the proxy reads
    // and writes in both directions concurrently.
    let payload: Vec<u8> = (0..8 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let sent = payload.clone();
    let writing = tokio::spawn(async move {
        writer.write_all(&sent).await.unwrap();
        writer.flush().await.unwrap();
        writer
    });
    let mut received = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(30), reader.read_exact(&mut received))
        .await
        .expect("the transfer stalled")
        .unwrap();
    assert!(received == payload, "the bytes were altered");
    writing.await.unwrap();
}

#[tokio::test]
async fn a_cancel_request_is_translated_to_the_backend_key() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let session = open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));

    // In clear on a fresh connection, as libpq does before PostgreSQL 17…
    let mut tcp = server.tcp().await;
    tcp.write_all(&cancel_request(session.key.0, &session.key.1))
        .await
        .unwrap();
    assert_eq!(
        target.next_event().await,
        Event::Cancel(BACKEND_PID, BACKEND_SECRET.to_vec())
    );
    assert_closed(&mut tcp).await;

    // …or inside TLS, with no certificate, as it does since.
    let mut tls = server.tls(None).await;
    tls.write_all(&cancel_request(session.key.0, &session.key.1))
        .await
        .unwrap();
    assert_eq!(
        target.next_event().await,
        Event::Cancel(BACKEND_PID, BACKEND_SECRET.to_vec())
    );

    // A wrong secret, or the backend's real key, cancels nothing.
    let mut wrong = session.key.1.clone();
    wrong[0] ^= 0xff;
    for request in [
        cancel_request(session.key.0, &wrong),
        cancel_request(BACKEND_PID, &BACKEND_SECRET),
    ] {
        let mut tcp = server.tcp().await;
        tcp.write_all(&request).await.unwrap();
        assert_closed(&mut tcp).await;
    }
    target.assert_untouched().await;

    // Once the session is over its key is dead.
    client.shutdown().await.unwrap();
    assert_eq!(target.next_event().await, Event::Closed);
    wait_until("the key outlived the session", || {
        server.context.relayed_sessions() == 0
    })
    .await;
    let mut tcp = server.tcp().await;
    tcp.write_all(&cancel_request(session.key.0, &session.key.1))
        .await
        .unwrap();
    assert_closed(&mut tcp).await;
    target.assert_untouched().await;
}

#[tokio::test]
async fn the_policy_decides_and_the_target_is_not_contacted() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let cert = server.login(&alice());

    // A role of another group, a database that does not exist, a role that
    // does not exist: one answer.
    for (role, database) in [
        ("demo_rw", "demo"),
        ("demo_ro", "nowhere"),
        ("postgres", "demo"),
    ] {
        let mut client = server.tls(Some(&cert)).await;
        let refusal = connect_as(&mut client, role, database).await;
        assert!(refusal.is_denial(), "{role}@{database}: {refusal:?}");
        assert_eq!(
            refusal.message,
            format!(
                "alice is not allowed to connect to database \"{database}\" as role \"{role}\""
            )
        );
        // The hint names what this identity may use instead, and nothing of
        // a database it has no access to.
        let hint = refusal.hint.unwrap();
        if database == "demo" {
            assert_eq!(hint, "Roles you may use on \"demo\": demo_ro.");
        } else {
            assert!(hint.contains("pyle db ls"), "{hint}");
        }
    }
    target.assert_untouched().await;

    // The group that grants it gets through.
    let bob = Identity::of("sub-bob", "bob", ["db-app-read", "db-app-write"]);
    let mut client = server.tls(Some(&server.login(&bob))).await;
    open(&mut client, "demo_rw", "demo").await;
    assert_eq!(
        target.next_event().await,
        Event::Startup(vec![
            ("user".into(), "demo_rw".into()),
            ("database".into(), "demo_on_target".into()),
            ("application_name".into(), "relay-test".into()),
        ])
    );
}

#[tokio::test]
async fn a_client_that_names_no_role_gets_its_only_one() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;

    // psql sends the local user name when no role is given, and `pyle` sends
    // the username of the certificate: alice has one role on `demo`.
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "alice", "demo").await;
    assert_eq!(
        target.next_event().await,
        Event::Startup(vec![
            ("user".into(), "demo_ro".into()),
            ("database".into(), "demo_on_target".into()),
            ("application_name".into(), "relay-test".into()),
        ])
    );

    // With two roles there is nothing to guess: bob is told to choose.
    let bob = Identity::of("sub-bob", "bob", ["db-app-write"]);
    let mut client = server.tls(Some(&server.login(&bob))).await;
    let refusal = connect_as(&mut client, "bob", "demo").await;
    assert!(refusal.is_denial(), "{refusal:?}");
    assert_eq!(
        refusal.hint.as_deref(),
        Some("Roles you may use on \"demo\": demo_ro, demo_rw.")
    );

    // Somebody else's name is not a way to ask for the default.
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut client, "bob", "demo").await;
    assert!(refusal.is_denial(), "{refusal:?}");
}

#[tokio::test]
async fn delegated_certificate_cannot_take_parent_write_role_and_follows_parent_lock() {
    let mut pg = FakePostgres::start(Script::Echo).await;
    let mut target = pg.target("demo");
    target
        .read_only_roles
        .push(pyle_common::RoleName::of("demo_ro"));
    let server = proxy_to(target).await;
    let mut identity = Identity::of("sub-parent", "parent", ["db-app-write"]);
    identity.delegation = Some(pyle_common::identity::Delegation {
        database: pyle_common::DatabaseName::of("demo"),
        role: pyle_common::RoleName::of("demo_ro"),
    });
    let cert = server.login(&identity);
    let store = server.locks.store();
    let register = |cert: &ClientCert| {
        let verified = server
            .ca
            .trust()
            .verify_pem(&cert.cert_pem, std::time::SystemTime::now())
            .unwrap();
        let expires = verified
            .not_after
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        (verified.serial, expires)
    };
    let (serial, expires) = register(&cert);
    let mut unknown = server.tls(Some(&cert)).await;
    let refusal = connect_as(&mut unknown, "demo_ro", "demo").await;
    assert_eq!(refusal.code, "28000");
    assert_eq!(refusal.message, "delegation unavailable");
    store
        .issue_delegation(&serial, &identity, expires)
        .await
        .unwrap();
    for (db, role) in [
        ("demo", "demo_rw"),
        ("other", "demo_ro"),
        ("demo", "parent"),
    ] {
        let mut client = server.tls(Some(&cert)).await;
        assert!(connect_as(&mut client, role, db).await.is_denial());
    }
    let mut client = server.tls(Some(&cert)).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(pg.next_event().await, Event::Startup(_)));
    assert!(store.revoke_delegation(&serial).await.unwrap());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), read_refusal(&mut client))
            .await
            .unwrap()
            .code,
        "57P01"
    );
    assert_eq!(pg.next_event().await, Event::Closed);
    let mut denied = server.tls(Some(&cert)).await;
    assert_eq!(
        connect_as(&mut denied, "demo_ro", "demo").await.code,
        "28000"
    );
    let other = server.login(&identity);
    let (serial, expires) = register(&other);
    store
        .issue_delegation(&serial, &identity, expires)
        .await
        .unwrap();
    let mut client = server.tls(Some(&other)).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(pg.next_event().await, Event::Startup(_)));
    server.locks.insert(common::lock("sub-parent"));
    pyle_proxy::revocation::sync(&server.locks, &server.sessions).await;
    assert_eq!(read_refusal(&mut client).await.code, "57P01");
    assert_eq!(pg.next_event().await, Event::Closed);
    server.shutdown.cancel();
}
