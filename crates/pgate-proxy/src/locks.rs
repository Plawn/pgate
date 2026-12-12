//! Locked identities: no certificate, no new session, open sessions closed.
//!
//! The truth is in the state store; every instance keeps a copy in memory,
//! refreshed on notification and on a timer (see [`crate::revocation`]), so
//! the question "is this identity locked?" never waits on the network. When
//! the copy is too old to be trusted the answer is [`LockState::Unknown`],
//! and the callers refuse.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pgate_common::api::LockInfo;
use pgate_common::{Identity, Sub, Username};
use r2e::prelude::*;

use crate::config::PgateSettings;
use crate::memberships::Memberships;
use crate::store::{Store, StoreError};

/// What is known about one identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockState {
    Free,
    Locked(LockInfo),
    /// The store has not answered for too long: nobody can tell.
    Unknown,
}

/// Resolution of a user name to a Keycloak `sub`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubLookup {
    Found(Sub),
    NotFound,
    /// More than one identity is known under this user name: the caller must
    /// pick the `sub` explicitly.
    Ambiguous(Vec<Sub>),
}

#[derive(Clone, Default)]
pub struct Locks {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    store: Store,
    max_staleness: Duration,
    state: RwLock<State>,
    /// Refreshed with the locks, and as old as they are.
    memberships: Memberships,
}

#[derive(Default)]
struct State {
    /// By `sub`.
    locks: HashMap<Sub, LockInfo>,
    /// `sub` → user name, for the identities this instance has seen.
    known: HashMap<Sub, Username>,
    /// Last time `locks` was read from the store.
    synced_at: Option<Instant>,
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

fn in_force(lock: &LockInfo, now: u64) -> bool {
    lock.expires_at.is_none_or(|at| at > now)
}

impl Locks {
    pub fn new(store: Store, max_staleness: Duration) -> Self {
        Self {
            inner: Arc::new(Inner {
                memberships: Memberships::new(store.clone()),
                store,
                max_staleness,
                state: RwLock::default(),
            }),
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.inner.state.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.inner.state.write().unwrap_or_else(|e| e.into_inner())
    }

    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// What the certificates say about groups, and what of it is withdrawn.
    pub fn memberships(&self) -> &Memberships {
        &self.inner.memberships
    }

    fn fresh(&self, state: &State) -> bool {
        !self.inner.store.is_shared()
            || state
                .synced_at
                .is_some_and(|at| at.elapsed() <= self.inner.max_staleness)
    }

    /// The readiness probe must not advertise a recovered database before
    /// the revocation watcher has caught up.
    pub(crate) fn is_fresh(&self) -> bool {
        self.fresh(&self.read())
    }

    pub fn check(&self, sub: &str) -> LockState {
        let state = self.read();
        if !self.fresh(&state) {
            return LockState::Unknown;
        }
        match state.locks.get(sub) {
            Some(lock) if in_force(lock, unix_now()) => LockState::Locked(lock.clone()),
            _ => LockState::Free,
        }
    }

    /// The locks in force, oldest first.
    pub fn list(&self) -> Vec<LockInfo> {
        let now = unix_now();
        let mut locks: Vec<LockInfo> = self
            .read()
            .locks
            .values()
            .filter(|lock| in_force(lock, now))
            .cloned()
            .collect();
        locks.sort_by(|a, b| (a.created_at, &a.sub).cmp(&(b.created_at, &b.sub)));
        locks
    }

    /// Locks an identity, here and (through the store) everywhere.
    pub async fn lock(&self, lock: LockInfo) -> Result<(), StoreError> {
        if self.inner.store.is_shared() {
            self.inner.store.put_lock(&lock).await?;
        }
        self.insert(lock);
        Ok(())
    }

    /// Removes the lock of `sub`. `false`: there was none.
    pub async fn unlock(&self, sub: &str) -> Result<bool, StoreError> {
        let stored = if self.inner.store.is_shared() {
            self.inner.store.delete_lock(sub).await?
        } else {
            false
        };
        Ok(self.remove(sub) || stored)
    }

    /// Reads the locks and the withdrawals again from the store. Without a
    /// store, nothing to read.
    pub async fn resync(&self) -> Result<(), StoreError> {
        self.inner.memberships.resync().await?;
        if !self.inner.store.is_shared() {
            return Ok(());
        }
        let locks = self.inner.store.locks().await?;
        let mut state = self.write();
        state.locks = locks
            .into_iter()
            .map(|lock| (lock.sub.clone(), lock))
            .collect();
        state.synced_at = Some(Instant::now());
        Ok(())
    }

    /// Notes that `identity` exists, so it can later be locked by user name.
    pub async fn remember(&self, identity: &Identity) {
        let previous = self
            .write()
            .known
            .insert(identity.sub.clone(), identity.username.clone());
        let changed = previous.as_ref() != Some(&identity.username);
        if changed && self.inner.store.is_shared() {
            let stored = self.inner.store.remember(&identity.sub, &identity.username);
            if let Err(error) = stored.await {
                tracing::warn!(%error, username = %identity.username, "cannot record the identity in the store");
            }
        }
    }

    /// Resolves `username` to its `sub`. In shared mode, always consults the
    /// shared store so a stale local cache cannot hide a reassigned user name.
    pub async fn find_sub(&self, username: &str) -> Result<SubLookup, StoreError> {
        let mut subs = if self.inner.store.is_shared() {
            self.inner.store.find_subs(username).await?
        } else {
            let mut local: Vec<Sub> = self
                .read()
                .known
                .iter()
                .filter(|(_, known)| known.as_str() == username)
                .map(|(sub, _)| sub.clone())
                .collect();
            local.sort();
            local
        };
        Ok(match subs.len() {
            0 => SubLookup::NotFound,
            1 => SubLookup::Found(subs.pop().expect("len is 1")),
            _ => SubLookup::Ambiguous(subs),
        })
    }

    /// The user name `sub` was seen under by this instance.
    pub fn username_of(&self, sub: &str) -> Option<Username> {
        self.read().known.get(sub).cloned()
    }

    /// Puts a lock in the local copy only.
    pub fn insert(&self, lock: LockInfo) {
        self.write().locks.insert(lock.sub.clone(), lock);
    }

    /// Drops a lock from the local copy only.
    pub fn remove(&self, sub: &str) -> bool {
        self.write().locks.remove(sub).is_some()
    }
}

/// The locks, already read once: the first connection is not refused for
/// want of an answer from the store.
#[producer]
pub async fn create_locks(store: Store, settings: PgateSettings) -> Result<Locks, BootError> {
    let locks = Locks::new(store, settings.store.max_staleness());
    locks
        .resync()
        .await
        .map_err(|error| format!("cannot read the locks from the state store: {error}"))?;
    Ok(locks)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock(sub: &str, expires_at: Option<u64>) -> LockInfo {
        LockInfo {
            sub: Sub::of(sub),
            username: None,
            reason: "test".into(),
            author: Username::of("admin"),
            created_at: unix_now(),
            expires_at,
        }
    }

    #[tokio::test]
    async fn a_lock_holds_until_removed_or_expired() {
        let locks = Locks::default();
        assert_eq!(locks.check("a"), LockState::Free);

        locks.lock(lock("a", None)).await.unwrap();
        locks
            .lock(lock("gone", Some(unix_now() - 1)))
            .await
            .unwrap();
        locks
            .lock(lock("later", Some(unix_now() + 60)))
            .await
            .unwrap();
        assert!(matches!(locks.check("a"), LockState::Locked(_)));
        assert_eq!(locks.check("gone"), LockState::Free);
        assert!(matches!(locks.check("later"), LockState::Locked(_)));
        let listed: Vec<Sub> = locks.list().into_iter().map(|lock| lock.sub).collect();
        assert_eq!(listed.len(), 2);
        assert!(!listed.contains(&Sub::of("gone")));

        assert!(locks.unlock("a").await.unwrap());
        assert!(!locks.unlock("a").await.unwrap());
        assert_eq!(locks.check("a"), LockState::Free);
    }

    #[tokio::test]
    async fn identities_are_found_by_user_name_once_seen() {
        let locks = Locks::default();
        assert_eq!(locks.find_sub("alice").await.unwrap(), SubLookup::NotFound);
        locks
            .remember(&Identity::of("sub-alice-1", "alice", ["g"]))
            .await;
        assert_eq!(
            locks.find_sub("alice").await.unwrap(),
            SubLookup::Found(Sub::of("sub-alice-1"))
        );
        assert_eq!(locks.username_of("sub-alice-1").as_deref(), Some("alice"));

        // A second identity under the same user name makes resolution ambiguous.
        locks
            .remember(&Identity::of("sub-alice-2", "alice", ["g"]))
            .await;
        assert_eq!(
            locks.find_sub("alice").await.unwrap(),
            SubLookup::Ambiguous(vec![Sub::of("sub-alice-1"), Sub::of("sub-alice-2")])
        );

        // Once the older identity moves to a new name, the ambiguity clears.
        locks
            .remember(&Identity::of("sub-alice-1", "alice-old", ["g"]))
            .await;
        assert_eq!(
            locks.find_sub("alice").await.unwrap(),
            SubLookup::Found(Sub::of("sub-alice-2"))
        );
    }
}
