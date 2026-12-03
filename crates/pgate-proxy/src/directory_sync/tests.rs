use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use std::time::Duration;

use pgate_common::api::LockInfo;
use pgate_common::{DatabaseName, Identity, RoleName, Username};

use super::*;
use crate::locks::{LockState, Locks, unix_now};
use crate::sessions::Sessions;
use crate::sessions::{CloseReason, NewSession};

const HOUR: u64 = 3600;

/// A Keycloak made of a map; `None` as a whole: it is down.
#[derive(Clone, Default)]
struct FakeDirectory {
    users: Arc<Mutex<Option<HashMap<String, UserState>>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl FakeDirectory {
    fn new() -> Self {
        let directory = Self::default();
        *directory.users.lock().unwrap() = Some(HashMap::new());
        directory
    }

    fn set(&self, sub: &str, enabled: bool, groups: &[&str]) {
        let state = match enabled {
            true => UserState::Enabled {
                groups: Some(groups.iter().map(|group| GroupName::of(group)).collect()),
            },
            false => UserState::Disabled,
        };
        if let Some(users) = self.users.lock().unwrap().as_mut() {
            users.insert(sub.to_owned(), state);
        }
    }

    fn delete(&self, sub: &str) {
        if let Some(users) = self.users.lock().unwrap().as_mut() {
            users.remove(sub);
        }
    }

    fn down(&self) {
        *self.users.lock().unwrap() = None;
    }

    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

impl Directory for FakeDirectory {
    fn name(&self) -> &str {
        "Keycloak"
    }

    async fn user(&self, sub: &Sub) -> Result<UserState, DirectoryError> {
        self.asked.lock().unwrap().push(sub.to_string());
        match self.users.lock().unwrap().as_ref() {
            Some(users) => Ok(users
                .get(sub.as_str())
                .cloned()
                .unwrap_or(UserState::Deleted)),
            None => Err(DirectoryError("connection refused".into())),
        }
    }
}

struct Fixture {
    directory: FakeDirectory,
    locks: Locks,
    sessions: Sessions,
    sync: DirectorySync<FakeDirectory>,
}

fn fixture() -> Fixture {
    let directory = FakeDirectory::new();
    let (locks, sessions) = (Locks::default(), Sessions::default());
    let sync = DirectorySync::new(
        directory.clone(),
        locks.clone(),
        sessions.clone(),
        Duration::from_secs(8 * HOUR),
    );
    Fixture {
        directory,
        locks,
        sessions,
        sync,
    }
}

impl Fixture {
    /// A certificate issued a minute ago, as Keycloak described the user.
    async fn certificate(&self, sub: &str, groups: &[&str]) {
        self.directory.set(sub, true, groups);
        let identity = Identity::of(sub, sub.trim_start_matches("sub-"), groups.iter().copied());
        self.locks
            .memberships()
            .record(&identity, unix_now() + HOUR)
            .await;
    }

    fn session(&self, sub: &str, granted_by: &[&str]) -> NewSession {
        NewSession {
            started_at: unix_now(),
            expires_at: unix_now() + HOUR,
            granted_by: granted_by
                .iter()
                .map(|group| GroupName::of(group))
                .collect(),
            cert_issued_at: unix_now() - 60,
            ..NewSession::new(
                Sub::of(sub),
                Username::of(sub.trim_start_matches("sub-")),
                DatabaseName::of("demo"),
                RoleName::of("demo_ro"),
            )
        }
    }
}

#[tokio::test]
async fn only_the_identities_with_a_certificate_or_a_session_are_asked_about() {
    let f = fixture();
    f.certificate("sub-alice", &["readers"]).await;
    f.directory.set("sub-bob", true, &["readers"]);
    f.directory.set("sub-never-seen", false, &[]);
    let _bob = f.sessions.open(f.session("sub-bob", &["readers"])).await;

    let report = f.sync.cycle().await.unwrap();
    assert_eq!(
        report,
        Report {
            checked: 2,
            ..Report::default()
        }
    );
    assert_eq!(f.directory.asked(), ["sub-alice", "sub-bob"]);
    assert!(f.locks.list().is_empty());
}

#[tokio::test]
async fn a_disabled_or_deleted_user_is_locked_and_loses_its_sessions() {
    let f = fixture();
    f.certificate("sub-alice", &["readers"]).await;
    f.certificate("sub-bob", &["readers"]).await;
    f.certificate("sub-carol", &["readers"]).await;
    let mut alice = f.sessions.open(f.session("sub-alice", &["readers"])).await;
    let mut bob = f.sessions.open(f.session("sub-bob", &["readers"])).await;
    let _carol = f.sessions.open(f.session("sub-carol", &["readers"])).await;

    f.directory.set("sub-alice", false, &["readers"]);
    f.directory.delete("sub-bob");
    let report = f.sync.cycle().await.unwrap();
    assert_eq!((report.locked, report.sessions_closed), (2, 2));
    assert_eq!(
        alice.closed().await,
        CloseReason::Locked {
            reason: "disabled in Keycloak".into()
        }
    );
    assert_eq!(
        bob.closed().await,
        CloseReason::Locked {
            reason: "deleted from Keycloak".into()
        }
    );
    let LockState::Locked(lock) = f.locks.check("sub-alice") else {
        panic!("alice is not locked");
    };
    assert_eq!(lock.author, AUTHOR);
    assert_eq!(lock.username.as_deref(), Some("alice"));
    // For as long as a certificate issued before could live.
    let ends_in = lock.expires_at.unwrap() - unix_now();
    assert!((8 * HOUR - 5..=8 * HOUR).contains(&ends_in), "{ends_in}");
    assert_eq!(f.locks.check("sub-carol"), LockState::Free);

    // The next cycle has nothing to add.
    let again = f.sync.cycle().await.unwrap();
    assert_eq!((again.locked, again.unlocked), (0, 0));
}

#[tokio::test]
async fn a_user_enabled_again_is_unlocked_unless_an_administrator_locked_it() {
    let f = fixture();
    f.certificate("sub-alice", &["readers"]).await;
    f.certificate("sub-bob", &["readers"]).await;
    f.directory.set("sub-alice", false, &["readers"]);
    f.sync.cycle().await.unwrap();
    f.locks
        .lock(LockInfo {
            sub: Sub::of("sub-bob"),
            username: Some(Username::of("bob")),
            reason: "stolen laptop".into(),
            author: Username::of("root"),
            created_at: unix_now(),
            expires_at: None,
        })
        .await
        .unwrap();

    f.directory.set("sub-alice", true, &["readers"]);
    let report = f.sync.cycle().await.unwrap();
    assert_eq!(report.unlocked, 1);
    assert_eq!(f.locks.check("sub-alice"), LockState::Free);
    assert!(matches!(f.locks.check("sub-bob"), LockState::Locked(lock) if lock.author == "root"));
}

#[tokio::test]
async fn a_user_locked_here_is_still_asked_about_once_its_certificate_is_gone() {
    let f = fixture();
    f.directory.set("sub-alice", true, &[]);
    f.locks
        .lock(LockInfo {
            sub: Sub::of("sub-alice"),
            username: Some(Username::of("alice")),
            reason: "disabled in Keycloak".into(),
            author: Username::of(AUTHOR),
            created_at: unix_now(),
            expires_at: Some(unix_now() + HOUR),
        })
        .await
        .unwrap();
    let report = f.sync.cycle().await.unwrap();
    assert_eq!((report.checked, report.unlocked), (1, 1));
}

#[tokio::test]
async fn leaving_a_group_ends_the_sessions_that_stood_on_it_alone() {
    let f = fixture();
    f.certificate("sub-alice", &["readers", "writers"]).await;
    let mut writing = f.sessions.open(f.session("sub-alice", &["writers"])).await;
    let _reading = f.sessions.open(f.session("sub-alice", &["readers"])).await;
    let _either = f
        .sessions
        .open(f.session("sub-alice", &["readers", "writers"]))
        .await;

    // Keycloak answers with names and paths alike.
    f.directory.set("sub-alice", true, &["readers", "/readers"]);
    let report = f.sync.cycle().await.unwrap();
    assert_eq!(
        (report.withdrawn, report.sessions_closed, report.locked),
        (1, 1, 0)
    );
    assert_eq!(
        writing.closed().await,
        CloseReason::MembershipChanged {
            groups: vec![GroupName::of("writers")]
        }
    );
    let memberships = f.locks.memberships();
    assert_eq!(
        memberships.withdrawn("sub-alice", unix_now() - 60),
        ["writers"]
    );
    assert_eq!(f.sessions.local().len(), 3, "closing is up to the sessions");

    // Said once: the holder is no longer expected to have the group.
    let again = f.sync.cycle().await.unwrap();
    assert_eq!((again.withdrawn, again.sessions_closed), (0, 0));
}

#[tokio::test]
async fn keycloak_down_decides_nothing() {
    let f = fixture();
    f.certificate("sub-alice", &["readers"]).await;
    let mut alice = f.sessions.open(f.session("sub-alice", &["readers"])).await;

    f.directory.down();
    let failed = f.sync.cycle().await;
    assert!(matches!(failed, Err(SyncError::Directory(_))), "{failed:?}");
    assert!(f.locks.list().is_empty());
    assert!(
        f.locks
            .memberships()
            .withdrawn("sub-alice", unix_now() - 60)
            .is_empty()
    );
    let still_open = tokio::time::timeout(Duration::from_millis(20), alice.closed()).await;
    assert!(still_open.is_err());
}
