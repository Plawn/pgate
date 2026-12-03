//! The sessions open on this instance, so that one of them, or all those of
//! an identity, can be closed on the spot.
//!
//! Each session also has a row in the state store, which is what
//! `pgate admin sessions` shows for a deployment of several instances.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use pgate_common::api::SessionInfo;
use r2e::prelude::*;
use tokio::sync::watch;

use crate::locks::{LockState, Locks};
use crate::memberships::Memberships;
use crate::store::{KILL_CHANNEL, Store, StoreError};

/// Why a session is closed from the outside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// The identity was locked.
    Locked { reason: String },
    /// An administrator closed this session.
    Killed,
    /// The identity left every group that allowed this session.
    MembershipChanged { groups: Vec<String> },
}

#[derive(Clone, Default)]
pub struct Sessions {
    inner: Arc<Inner>,
}

struct Inner {
    store: Store,
    /// Names this process in the store; new at every boot.
    instance: String,
    open: Mutex<HashMap<String, Entry>>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            store: Store::memory(),
            instance: random_id(4),
            open: Mutex::default(),
        }
    }
}

struct Entry {
    info: SessionInfo,
    granted_by: Vec<String>,
    cert_issued_at: u64,
    close: watch::Sender<Option<CloseReason>>,
}

fn random_id(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    // Not a secret, only a name: a failed draw costs uniqueness, not safety.
    let _ = getrandom::fill(&mut raw);
    raw.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What a session needs to say about itself when it opens.
#[derive(Debug, Clone, Default)]
pub struct NewSession {
    pub sub: String,
    pub username: String,
    pub database: String,
    pub role: String,
    pub client_addr: String,
    pub started_at: u64,
    pub expires_at: u64,
    /// The groups of the identity that grant this role on this database:
    /// the session holds as long as one of them is left.
    pub granted_by: Vec<String>,
    /// When the certificate that opened it was issued.
    pub cert_issued_at: u64,
}

/// A registered session. Dropping it takes it out of the registry.
pub struct OpenSession {
    id: String,
    sessions: Sessions,
    closed: watch::Receiver<Option<CloseReason>>,
}

impl OpenSession {
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Resolves when the session must end, with the reason.
    pub async fn closed(&mut self) -> CloseReason {
        // The borrow of the channel must not live across the next await.
        let waited = self
            .closed
            .wait_for(Option::is_some)
            .await
            .map(|reason| reason.clone());
        match waited {
            Ok(reason) => reason.unwrap_or(CloseReason::Killed),
            // The registry is gone: nobody is left to close this session.
            Err(_) => std::future::pending().await,
        }
    }

    /// Takes the session out of the registry and of the store.
    pub async fn finish(self) {
        let store = &self.sessions.inner.store;
        if store.is_shared()
            && let Err(error) = store.session_closed(&self.id).await
        {
            // The next synchronization of this instance drops the row.
            tracing::debug!(%error, session = %self.id, "cannot remove the session from the store");
        }
    }
}

impl Drop for OpenSession {
    fn drop(&mut self) {
        self.sessions.lock().remove(&self.id);
    }
}

impl Sessions {
    pub fn new(store: Store) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                instance: random_id(4),
                open: Mutex::default(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.inner.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn instance(&self) -> &str {
        &self.inner.instance
    }

    /// Registers a session. From now on it can be closed from the outside.
    pub async fn open(&self, new: NewSession) -> OpenSession {
        let info = SessionInfo {
            id: random_id(6),
            sub: new.sub,
            username: new.username,
            database: new.database,
            role: new.role,
            client_addr: new.client_addr,
            started_at: new.started_at,
            expires_at: new.expires_at,
            instance: self.inner.instance.clone(),
        };
        let (close, closed) = watch::channel(None);
        let id = info.id.clone();
        self.lock().insert(
            id.clone(),
            Entry {
                info: info.clone(),
                granted_by: new.granted_by,
                cert_issued_at: new.cert_issued_at,
                close,
            },
        );
        let session = OpenSession {
            id,
            sessions: self.clone(),
            closed,
        };
        if self.inner.store.is_shared()
            && let Err(error) = self.inner.store.session_opened(&info).await
        {
            // The session is real whether or not the store heard of it; the
            // next synchronization writes the row.
            tracing::warn!(%error, session = %info.id, "cannot record the session in the store");
        }
        session
    }

    /// The sessions of this instance, oldest first.
    pub fn local(&self) -> Vec<SessionInfo> {
        let mut sessions: Vec<SessionInfo> = self
            .lock()
            .values()
            .map(|entry| entry.info.clone())
            .collect();
        sessions.sort_by(|a, b| (a.started_at, &a.id).cmp(&(b.started_at, &b.id)));
        sessions
    }

    /// The sessions of every instance.
    pub async fn all(&self) -> Result<Vec<SessionInfo>, StoreError> {
        if self.inner.store.is_shared() {
            self.inner.store.sessions().await
        } else {
            Ok(self.local())
        }
    }

    /// Closes one session of this instance. `false`: it is not here.
    pub fn close(&self, id: &str, reason: CloseReason) -> bool {
        match self.lock().get(id) {
            Some(entry) => {
                entry.close.send_replace(Some(reason));
                true
            }
            None => false,
        }
    }

    /// Closes one session wherever it is. `false`: no instance holds it.
    pub async fn kill(&self, id: &str) -> Result<bool, StoreError> {
        if self.close(id, CloseReason::Killed) {
            return Ok(true);
        }
        if !self.inner.store.is_shared() {
            return Ok(false);
        }
        let known = self.inner.store.sessions().await?;
        if !known.iter().any(|session| session.id == id) {
            return Ok(false);
        }
        self.inner.store.notify(KILL_CHANNEL, id).await?;
        Ok(true)
    }

    /// Closes the sessions of `sub` on this instance; says how many.
    pub fn close_identity(&self, sub: &str, reason: &CloseReason) -> usize {
        let open = self.lock();
        let mut closed = 0;
        for entry in open.values().filter(|entry| entry.info.sub == sub) {
            entry.close.send_replace(Some(reason.clone()));
            closed += 1;
        }
        closed
    }

    /// Closes every session whose identity is locked; says how many.
    pub fn close_locked(&self, locks: &Locks) -> usize {
        let open = self.lock();
        let mut closed = 0;
        for entry in open.values() {
            if entry.close.borrow().is_some() {
                continue;
            }
            if let LockState::Locked(lock) = locks.check(&entry.info.sub) {
                entry.close.send_replace(Some(CloseReason::Locked {
                    reason: lock.reason,
                }));
                closed += 1;
            }
        }
        closed
    }

    /// Closes every session whose identity left all the groups that allowed
    /// it; says how many.
    pub fn close_withdrawn(&self, memberships: &Memberships) -> usize {
        let open = self.lock();
        let mut closed = 0;
        for entry in open.values() {
            if entry.close.borrow().is_some() {
                continue;
            }
            let info = &entry.info;
            if let Some(groups) =
                memberships.revokes(&info.sub, entry.cert_issued_at, &entry.granted_by)
            {
                tracing::warn!(
                    target: "pgate::audit",
                    event = "session_withdrawn",
                    session = %info.id,
                    sub = %info.sub,
                    username = %info.username,
                    database = %info.database,
                    role = %info.role,
                    groups = %groups.join(","),
                    "session closed: its identity left the groups that allowed it"
                );
                entry
                    .close
                    .send_replace(Some(CloseReason::MembershipChanged { groups }));
                closed += 1;
            }
        }
        closed
    }

    /// Brings the rows of this instance in the store in line with what it
    /// really holds.
    pub async fn sync_store(&self) -> Result<(), StoreError> {
        if !self.inner.store.is_shared() {
            return Ok(());
        }
        let open = self.local();
        self.inner
            .store
            .sync_sessions(&self.inner.instance, &open)
            .await
    }
}

#[producer]
pub fn create_sessions(store: Store) -> Sessions {
    Sessions::new(store)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use pgate_common::api::LockInfo;

    use super::*;
    use crate::locks::unix_now;

    fn new(sub: &str) -> NewSession {
        NewSession {
            sub: sub.into(),
            username: sub.trim_start_matches("sub-").into(),
            database: "demo".into(),
            role: "demo_ro".into(),
            client_addr: "127.0.0.1:1".into(),
            started_at: 1,
            expires_at: 2,
            granted_by: vec!["readers".into()],
            cert_issued_at: unix_now() - 60,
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

        assert!(!sessions.kill("nope").await.unwrap());
        assert!(sessions.kill(bob.id()).await.unwrap());
        assert_eq!(bob.closed().await, CloseReason::Killed);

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
            sub: "sub-alice".into(),
            username: None,
            reason: "stolen laptop".into(),
            author: "root".into(),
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
                granted_by: vec!["readers".into(), "analysts".into()],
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
            .withdraw("sub-alice", vec!["readers".into()], later)
            .await
            .unwrap();
        assert_eq!(sessions.close_withdrawn(&memberships), 1);
        assert_eq!(sessions.close_withdrawn(&memberships), 0);
        assert_eq!(
            one_group.closed().await,
            CloseReason::MembershipChanged {
                groups: vec!["readers".into()]
            }
        );
        for open in [&mut two_groups, &mut renewed, &mut bob] {
            let still_open = tokio::time::timeout(Duration::from_millis(20), open.closed()).await;
            assert!(still_open.is_err());
        }
    }
}
