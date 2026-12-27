use std::time::Duration;

use pgate_common::api::LockInfo;

use super::*;
use crate::locks::{Locks, unix_now};
use crate::memberships::Memberships;

fn new(sub: &str) -> NewSession {
    NewSession {
        resource_kind: pgate_common::ResourceKind::Database,
        engine: pgate_common::Engine::Postgres,
        protocol: pgate_common::Protocol::Postgres,
        sub: Sub::of(sub),
        username: Username::of(sub.trim_start_matches("sub-")),
        database: DatabaseName::of("demo"),
        role: RoleName::of("demo_ro"),
        client_addr: "127.0.0.1:1".into(),
        started_at: 1,
        expires_at: 2,
        granted_by: vec![GroupName::of("readers")],
        cert_issued_at: unix_now() - 60,
        application_name: None,
        device_id: None,
    }
}

#[tokio::test]
async fn a_session_is_listed_until_it_is_dropped() {
    let sessions = Sessions::default();
    let first = sessions.open(new("sub-alice")).await;
    let second = sessions.open(new("sub-bob")).await;
    assert_eq!(sessions.local().len(), 2);
    assert_ne!(first.id(), second.id());
    assert_eq!(sessions.all().await.unwrap().len(), 2);
    drop(first);
    let left = sessions.local();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].sub, "sub-bob");
    second.finish().await;
    assert!(sessions.local().is_empty());
}

#[tokio::test]
async fn closing_reaches_the_right_sessions() {
    let sessions = Sessions::default();
    let mut alice_1 = sessions.open(new("sub-alice")).await;
    let mut alice_2 = sessions.open(new("sub-alice")).await;
    let mut bob = sessions.open(new("sub-bob")).await;

    let admin = Username::of("carol");
    assert_eq!(
        sessions.kill("nope", &admin).await.unwrap(),
        KillOutcome::NotFound
    );
    assert_eq!(
        sessions.kill(bob.id(), &admin).await.unwrap(),
        KillOutcome::Closed
    );
    assert_eq!(
        bob.closed().await,
        CloseReason::Killed {
            author: Some(admin),
        }
    );

    let reason = CloseReason::Locked {
        reason: "left".into(),
    };
    assert_eq!(sessions.close_identity("sub-alice", &reason), 2);
    assert_eq!(alice_1.closed().await, reason);
    assert_eq!(alice_2.closed().await, reason);
}

#[tokio::test]
async fn locked_identities_lose_their_sessions() {
    let (sessions, locks) = (Sessions::default(), Locks::default());
    let mut alice = sessions.open(new("sub-alice")).await;
    let mut bob = sessions.open(new("sub-bob")).await;
    assert_eq!(sessions.close_locked(&locks), 0);

    locks.insert(LockInfo {
        sub: Sub::of("sub-alice"),
        username: None,
        reason: "stolen laptop".into(),
        author: Username::of("root"),
        created_at: 0,
        expires_at: None,
    });
    assert_eq!(sessions.close_locked(&locks), 1);
    // Already told: not counted twice.
    assert_eq!(sessions.close_locked(&locks), 0);
    assert_eq!(
        alice.closed().await,
        CloseReason::Locked {
            reason: "stolen laptop".into()
        }
    );
    let still_open = tokio::time::timeout(Duration::from_millis(50), bob.closed()).await;
    assert!(still_open.is_err());
}

#[tokio::test]
async fn sessions_end_with_the_last_group_that_allowed_them() {
    let (sessions, memberships) = (Sessions::default(), Memberships::default());
    let later = unix_now() + 3600;
    let mut one_group = sessions.open(new("sub-alice")).await;
    let mut two_groups = sessions
        .open(NewSession {
            granted_by: vec![GroupName::of("readers"), GroupName::of("analysts")],
            ..new("sub-alice")
        })
        .await;
    let mut renewed = sessions
        .open(NewSession {
            cert_issued_at: unix_now() + 60,
            ..new("sub-alice")
        })
        .await;
    let mut bob = sessions.open(new("sub-bob")).await;
    assert_eq!(sessions.close_withdrawn(&memberships), 0);

    memberships
        .withdraw(&Sub::of("sub-alice"), vec![GroupName::of("readers")], later)
        .await
        .unwrap();
    assert_eq!(sessions.close_withdrawn(&memberships), 1);
    assert_eq!(sessions.close_withdrawn(&memberships), 0);
    assert_eq!(
        one_group.closed().await,
        CloseReason::MembershipChanged {
            groups: vec![GroupName::of("readers")]
        }
    );
    for open in [&mut two_groups, &mut renewed, &mut bob] {
        let still_open = tokio::time::timeout(Duration::from_millis(20), open.closed()).await;
        assert!(still_open.is_err());
    }
}

#[tokio::test]
async fn snapshot_watermark_advances_monotonically_with_opens() {
    let sessions = Sessions::default();
    let (empty, w0) = sessions.local_snapshot();
    assert!(empty.is_empty());
    assert_eq!(w0, 0);

    let first = sessions.open(new("sub-alice")).await;
    let (snap1, w1) = sessions.local_snapshot();
    assert_eq!(snap1.len(), 1);
    assert_eq!(snap1[0].1, 1);
    assert_eq!(w1, 1);

    // A session opened after snap1 gets a strictly higher sequence than w1.
    let second = sessions.open(new("sub-bob")).await;
    let (snap2, w2) = sessions.local_snapshot();
    assert_eq!(snap2.len(), 2);
    assert_eq!(w2, 2);
    let seq_second = snap2
        .iter()
        .find(|(info, _)| info.id == *second.id())
        .unwrap()
        .1;
    assert!(seq_second > w1);

    drop(first);
    drop(second);
}
