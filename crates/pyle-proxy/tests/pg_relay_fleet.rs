//! The relay among several instances and under revocation: load balancer
//! header, cancel requests, locks, closed sessions, expired certificates.

mod common;

use std::time::{Duration, SystemTime};

use common::fake_pg::*;
use common::pg::*;
use pyle_common::Identity;
use pyle_proxy::config::ListenerSettings;
use pyle_proxy::pg::upstream::Targets;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use common::relay::alice;
use common::relay::*;

#[tokio::test]
async fn behind_a_load_balancer_the_client_is_the_one_its_header_names() {
    let target = FakePostgres::start(Script::Echo).await;
    let targets = Targets::new([target.target("demo")]);
    let policy = policy(&targets);
    let settings = ListenerSettings {
        proxy_protocol: true,
        ..ListenerSettings::default()
    };
    let server = Server::start_full(settings, targets, policy).await;

    let mut tcp = server.tcp().await;
    tcp.write_all(b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 6432\r\n")
        .await
        .unwrap();
    tcp.write_all(&SSL_REQUEST).await.unwrap();
    assert_eq!(tcp.read_u8().await.unwrap(), b'S');
    let cert = server.login(&alice());
    let mut client = server.tls_over(tcp, Some(&cert), true).await.unwrap();
    open(&mut client, "demo_ro", "demo").await;
    let sessions = server.sessions.local();
    assert_eq!(sessions[0].client_addr, "203.0.113.7:51234");

    // Without the header there is no PostgreSQL to speak: someone reached
    // the port around the balancer.
    let mut direct = server.tcp().await;
    direct.write_all(&SSL_REQUEST).await.unwrap();
    direct.write_all(&[0; 8]).await.unwrap();
    assert_closed(&mut direct).await;
}

/// Two instances behind a load balancer: the cancel request of a client goes
/// wherever the balancer sends it, which is not where its session is.
///
/// `cargo test -p pyle-proxy --test pg_relay -- --ignored`
#[tokio::test]
#[ignore = "needs the docker-compose state store"]
async fn a_cancel_request_reaches_the_instance_that_holds_the_session() {
    use pyle_proxy::locks::Locks;
    use pyle_proxy::sessions::Sessions;
    use pyle_proxy::store::Store;

    const URL: &str = "postgres://pyle:pyle@localhost:5442/pyle";
    let mut target = FakePostgres::start(Script::Echo).await;
    let mut instances = Vec::new();
    for _ in 0..2 {
        let store = Store::connect(URL, Duration::from_secs(5))
            .await
            .expect("run `docker compose up -d` first");
        let locks = Locks::new(store.clone(), Duration::from_secs(15));
        locks.resync().await.unwrap();
        let sessions = Sessions::new(store);
        let targets = Targets::new([target.target("demo")]);
        let policy = policy(&targets);
        let settings = ListenerSettings::default();
        let server = Server::start_on(settings, targets, policy, locks, sessions).await;
        tokio::spawn(pyle_proxy::revocation::run(
            server.locks.clone(),
            server.sessions.clone(),
            pyle_proxy::access_requests::Grants::default(),
            server.context.cancels(),
            Duration::from_secs(10),
            server.shutdown.clone(),
        ));
        instances.push(server);
    }
    let (holder, other) = (&instances[0], &instances[1]);

    // An earlier directory sync may lock any synthetic subject that has
    // appeared in this store but does not exist in the development realm.
    let subject = format!(
        "fleet-cancel-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let person = Identity::of(&subject, "fleet-cancel", ["db-app-read"]);
    let mut client = holder.tls(Some(&holder.login(&person))).await;
    let session = open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));
    // Both instances are listening before the request is announced.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut elsewhere = other.tcp().await;
    elsewhere
        .write_all(&cancel_request(session.key.0, &session.key.1))
        .await
        .unwrap();
    assert_closed(&mut elsewhere).await;
    assert_eq!(
        target.next_event().await,
        Event::Cancel(BACKEND_PID, BACKEND_SECRET.to_vec())
    );

    // A key nobody holds is announced too, and cancels nothing.
    let mut wrong = session.key.1.clone();
    wrong[0] ^= 0xff;
    let mut elsewhere = other.tcp().await;
    elsewhere
        .write_all(&cancel_request(session.key.0, &wrong))
        .await
        .unwrap();
    assert_closed(&mut elsewhere).await;
    target.assert_untouched().await;
    for server in &instances {
        server.shutdown.cancel();
    }
}

#[tokio::test]
async fn locking_an_identity_closes_its_sessions() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let cert = server.login(&alice());
    let mut client = server.tls(Some(&cert)).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));
    assert_eq!(server.sessions.local().len(), 1);

    server.locks.insert(common::lock("sub-alice"));
    // What the revocation task does on a notification or a tick.
    pyle_proxy::revocation::sync(&server.locks, &server.sessions).await;

    let farewell = read_refusal(&mut client).await;
    assert_eq!(farewell.code, "57P01", "{farewell:?}");
    assert!(farewell.message.contains("revoked"), "{farewell:?}");
    assert!(
        farewell
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("left the company"),
        "{farewell:?}"
    );
    assert_eq!(target.next_event().await, Event::Closed);
    wait_until("the session was not released", || {
        server.context.active_sessions() == 0 && server.sessions.local().is_empty()
    })
    .await;

    // The certificate is still valid, and worth nothing.
    let mut again = server.tls(Some(&cert)).await;
    let refusal = connect_as(&mut again, "demo_ro", "demo").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(refusal.message.contains("locked"), "{refusal:?}");
}

#[tokio::test]
async fn one_session_can_be_closed_without_the_others() {
    let target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let bob = Identity::of("sub-bob", "bob", ["db-app-read"]);
    let mut alice_client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut alice_client, "demo_ro", "demo").await;
    let mut bob_client = server.tls(Some(&server.login(&bob))).await;
    open(&mut bob_client, "demo_ro", "demo").await;

    let sessions = server.sessions.local();
    assert_eq!(sessions.len(), 2);
    let doomed = sessions.iter().find(|s| s.username == "alice").unwrap();
    assert_eq!(
        (doomed.database.as_str(), doomed.role.as_str()),
        ("demo", "demo_ro")
    );
    assert_eq!(
        server
            .sessions
            .kill(&doomed.id, &pyle_common::Username::of("carol"))
            .await
            .unwrap(),
        pyle_proxy::sessions::KillOutcome::Closed
    );

    let farewell = read_refusal(&mut alice_client).await;
    assert_eq!(farewell.code, "57P01", "{farewell:?}");
    assert!(farewell.message.contains("administrator"), "{farewell:?}");

    // Bob's session is untouched: the target still echoes him.
    let query = message(b'Q', b"select 1\0");
    bob_client.write_all(&query).await.unwrap();
    let mut echoed = vec![0u8; query.len()];
    bob_client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, query);
    assert_eq!(server.sessions.local().len(), 1);
}

#[tokio::test]
async fn a_session_ends_when_its_certificate_expires() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    // Issued 3598 s ago for an hour: two seconds left.
    let issued_at = std::time::SystemTime::now() - Duration::from_secs(3598);
    let cert = ClientCert::issue(&server.ca, &alice(), issued_at);
    let mut client = server.tls(Some(&cert)).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));

    let farewell = read_refusal(&mut client).await;
    assert_eq!(farewell.code, "57P01", "{farewell:?}");
    assert!(farewell.message.contains("expired"), "{farewell:?}");
    assert!(farewell.hint.is_some(), "{farewell:?}");
    assert_eq!(target.next_event().await, Event::Closed);
}
