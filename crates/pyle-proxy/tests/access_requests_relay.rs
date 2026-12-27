//! A session opened thanks to an approved request: let in as by a rule, and
//! closed by the proxy when the access ends.

mod common;

use std::num::NonZeroU64;

use common::fake_pg::*;
use common::pg::*;
use common::relay::alice;
use common::relay::*;
use pyle_common::{DatabaseName, GroupName, RequestId, RoleName, Sub};
use pyle_proxy::access_requests::Grants;
use pyle_proxy::config::{ListenerSettings, PolicyRule, PolicySettings, RequestableRule};
use pyle_proxy::locks::unix_now;
use pyle_proxy::pg::upstream::Targets;
use pyle_proxy::policy::Policy;
use pyle_proxy::store::ActiveGrant;

/// `db-app-read` holds `demo_ro` and may ask for `demo_rw`.
async fn proxy_with(target: &FakePostgres, grants: Grants) -> Server {
    configured(target.target("demo"), grants).await
}

async fn configured(target: pyle_proxy::pg::upstream::Target, grants: Grants) -> Server {
    let targets = Targets::new([target]);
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
    let policy = Policy::load_with(&settings, &targets, grants).unwrap();
    Server::start_full(ListenerSettings::default(), targets, policy).await
}

fn approved(sub: &str, expires_at: u64) -> ActiveGrant {
    ActiveGrant {
        id: RequestId::of("0a1b2c3d"),
        sub: Sub::of(sub),
        database: DatabaseName::of("demo"),
        role: RoleName::of("demo_rw"),
        expires_at,
    }
}

#[tokio::test]
async fn a_requested_role_is_refused_until_the_request_is_approved() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let grants = Grants::default();
    let server = proxy_with(&target, grants.clone()).await;
    let cert = server.login(&alice());

    let mut client = server.tls(Some(&cert)).await;
    let refusal = connect_as(&mut client, "demo_rw", "demo").await;
    assert!(refusal.is_denial(), "{refusal:?}");

    // Somebody else's access is nobody else's.
    grants.set(vec![approved("sub-bob", unix_now() + 600)]);
    let mut client = server.tls(Some(&cert)).await;
    assert!(connect_as(&mut client, "demo_rw", "demo").await.is_denial());

    // Approved: the same certificate now opens the role, without a new login.
    let expires_at = unix_now() + 600;
    grants.set(vec![approved("sub-alice", expires_at)]);
    let mut client = server.tls(Some(&cert)).await;
    open(&mut client, "demo_rw", "demo").await;
    let Event::Startup(startup) = target.next_event().await else {
        panic!("no startup")
    };
    assert!(
        startup.contains(&("user".into(), "demo_rw".into())),
        "{startup:?}"
    );
    // The session ends with the access, sooner than the certificate.
    let [session] = &server.sessions.local()[..] else {
        panic!("one session")
    };
    assert_eq!(
        (session.role.as_str(), session.expires_at),
        ("demo_rw", expires_at)
    );
}

#[tokio::test]
async fn a_session_ends_when_its_temporary_access_expires() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let grants = Grants::default();
    let server = proxy_with(&target, grants.clone()).await;
    grants.set(vec![approved("sub-alice", unix_now() + 2)]);
    let cert = server.login(&alice());

    // A session on the role held by rule is not concerned.
    let mut held = server.tls(Some(&cert)).await;
    open(&mut held, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));

    let mut client = server.tls(Some(&cert)).await;
    open(&mut client, "demo_rw", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));

    let farewell = read_refusal(&mut client).await;
    assert_eq!(farewell.code, "57P01", "{farewell:?}");
    assert!(
        farewell.message.contains("temporary access"),
        "{farewell:?}"
    );
    assert!(farewell.hint.unwrap().contains("pyle request create"));
    assert_eq!(target.next_event().await, Event::Closed);
    wait_until("the expired session is still listed", || {
        server.sessions.local().len() == 1
    })
    .await;
    assert_eq!(server.sessions.local()[0].role, "demo_ro");

    // And the role is closed again.
    let mut client = server.tls(Some(&cert)).await;
    assert!(connect_as(&mut client, "demo_rw", "demo").await.is_denial());
}

#[tokio::test]
async fn operation_roles_check_subject_exact_call_and_current_approval_before_forwarding() {
    use pyle_proxy::pg::{
        operation::{Mode, Operation},
        strict::Settings,
    };
    use ring::{rand::SystemRandom, signature::Ed25519KeyPair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let path = dir.path().join("key");
    std::fs::write(&path, key.as_ref()).unwrap();
    let pg = FakePostgres::start(Script::Echo).await;
    let build = |mode, subject: &str| {
        pg.target_with("demo", |db| {
            db.strict_audit = Some(Settings {
                directory: dir.path().into(),
                signing_key_file: path.clone(),
                max_session_bytes: 16384.try_into().unwrap(),
            });
            db.operations.insert(
                RoleName::of("demo_rw"),
                Operation {
                    mode,
                    subjects: vec![Sub::of(subject)],
                },
            );
        })
    };
    let grants = Grants::default();
    let approved = approved("sub-alice", unix_now() + 120);
    grants.set(vec![approved.clone()]);
    let restricted = configured(build(Mode::RequireApproval, "sub-other"), grants.clone()).await;
    let mut client = restricted.tls(Some(&restricted.login(&alice()))).await;
    assert!(connect_as(&mut client, "demo_rw", "demo").await.is_denial());
    let server = configured(build(Mode::RequireApproval, "sub-alice"), grants.clone()).await;
    let cert = server.login(&alice());
    let action = message(b'Q', b"CALL pyle_actions.demo_rw();\0");
    for attempt in [
        message(b'Q', b"CALL pyle_actions.demo_rw(); SELECT 1\0"),
        message(b'P', b"\0CALL pyle_actions.demo_rw()\0\0\0"),
        message(b'E', b"\0\0\0\0\0"),
        action.clone(),
    ] {
        let mut client = server.tls(Some(&cert)).await;
        open(&mut client, "demo_rw", "demo").await;
        client.write_all(&action).await.unwrap();
        let mut echoed = vec![0; action.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(action, echoed);
        if attempt == action {
            grants.set(vec![]);
        }
        client.write_all(&attempt).await.unwrap();
        assert_eq!(read_refusal(&mut client).await.code, "42501");
    }
    grants.set(vec![approved]);
    let server = configured(build(Mode::Observe, "sub-other"), grants).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "demo_rw", "demo").await;
    let sent = message(b'Q', b"select 1\0");
    client.write_all(&sent).await.unwrap();
    let mut echoed = vec![0; sent.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(sent, echoed);
}
