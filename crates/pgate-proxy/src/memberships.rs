//! What the certificates in circulation say about group membership, and
//! which of it stopped being true.
//!
//! A certificate carries the groups its holder had when it was issued, and
//! nothing can take them out of it. So two things are kept here:
//!
//! - the *holders*: every identity with an unexpired certificate, and the
//!   groups those certificates may name. This is what
//!   [`crate::directory_sync`] compares with Keycloak;
//! - the *withdrawals*: the groups an identity was taken out of. A
//!   certificate issued before a withdrawal is not believed when it names one
//!   of its groups; one issued after is, since Keycloak said so again.
//!
//! Like the locks, the truth is in the state store and every instance holds a
//! copy of the withdrawals, refreshed with the locks ([`crate::locks`]).

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, RwLock};

use pgate_common::{GroupName, Identity, Sub};

use crate::locks::unix_now;
use crate::store::{Holder, Store, StoreError, Withdrawal};

#[derive(Clone, Default)]
pub struct Memberships {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    store: Store,
    state: RwLock<State>,
}

#[derive(Default)]
struct State {
    /// By `sub`. Only without a store: with one, the holders live there.
    holders: HashMap<Sub, Holder>,
    /// By `sub`.
    withdrawals: HashMap<Sub, Withdrawal>,
}

/// `more` added to `groups`, each once.
fn add(groups: &mut Vec<GroupName>, more: &[GroupName]) {
    for group in more {
        if !groups.contains(group) {
            groups.push(group.clone());
        }
    }
}

impl Memberships {
    pub fn new(store: Store) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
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

    /// Notes that a certificate of `identity`, valid until `expires_at`, is
    /// in circulation: it was just issued, or just presented.
    pub async fn record(&self, identity: &Identity, expires_at: u64) {
        let holder = Holder {
            sub: identity.sub.clone(),
            username: identity.username.clone(),
            groups: identity.groups.clone(),
            expires_at,
        };
        if self.inner.store.is_shared() {
            if let Err(error) = self.inner.store.certificate_issued(&holder).await {
                // The certificate exists whether or not the store heard of
                // it; it is recorded again when it is presented.
                tracing::warn!(%error, username = %holder.username, "cannot record the certificate in the store");
            }
            return;
        }
        let now = unix_now();
        match self.write().holders.entry(holder.sub.clone()) {
            Entry::Occupied(mut known) if known.get().expires_at > now => {
                let known = known.get_mut();
                add(&mut known.groups, &holder.groups);
                known.expires_at = known.expires_at.max(holder.expires_at);
                known.username = holder.username;
            }
            Entry::Occupied(mut known) => {
                known.insert(holder);
            }
            Entry::Vacant(free) => {
                free.insert(holder);
            }
        }
    }

    /// The identities holding an unexpired certificate, by `sub`.
    pub async fn holders(&self) -> Result<Vec<Holder>, StoreError> {
        if self.inner.store.is_shared() {
            return self.inner.store.holders().await;
        }
        let now = unix_now();
        let mut state = self.write();
        state.holders.retain(|_, holder| holder.expires_at > now);
        let mut holders: Vec<Holder> = state.holders.values().cloned().collect();
        holders.sort_by(|a, b| a.sub.cmp(&b.sub));
        Ok(holders)
    }

    /// `sub` is no longer in `groups`: its certificates issued so far, the
    /// last of which ends at `expires_at`, are not believed on those.
    ///
    /// An identity has one withdrawal: a second one adds its groups to the
    /// first and moves its date forward. A certificate issued between the
    /// two then loses the groups of the first as well, until the next
    /// `pgate login`: too strict for a while, never too lax.
    pub async fn withdraw(
        &self,
        sub: &Sub,
        groups: Vec<GroupName>,
        expires_at: u64,
    ) -> Result<(), StoreError> {
        let now = unix_now();
        let withdrawal = Withdrawal {
            sub: sub.clone(),
            groups,
            at: now,
            expires_at,
        };
        if self.inner.store.is_shared() {
            self.inner.store.put_withdrawal(&withdrawal).await?;
        }
        let mut state = self.write();
        if let Some(holder) = state.holders.get_mut(sub.as_str()) {
            holder
                .groups
                .retain(|group| !withdrawal.groups.contains(group));
        }
        match state.withdrawals.entry(withdrawal.sub.clone()) {
            Entry::Occupied(mut known) if known.get().expires_at > now => {
                let known = known.get_mut();
                add(&mut known.groups, &withdrawal.groups);
                known.at = withdrawal.at;
                known.expires_at = known.expires_at.max(withdrawal.expires_at);
            }
            Entry::Occupied(mut known) => {
                known.insert(withdrawal);
            }
            Entry::Vacant(free) => {
                free.insert(withdrawal);
            }
        }
        Ok(())
    }

    /// Reads the withdrawals again from the store. Without a store, drops
    /// the ones that no longer concern any certificate.
    pub async fn resync(&self) -> Result<(), StoreError> {
        if !self.inner.store.is_shared() {
            let now = unix_now();
            self.write()
                .withdrawals
                .retain(|_, withdrawal| withdrawal.expires_at > now);
            return Ok(());
        }
        let withdrawals = self.inner.store.withdrawals().await?;
        self.write().withdrawals = withdrawals
            .into_iter()
            .map(|withdrawal| (withdrawal.sub.clone(), withdrawal))
            .collect();
        Ok(())
    }

    /// The groups a certificate of `sub` issued at `issued_at` must not be
    /// believed on. Empty for most.
    pub fn withdrawn(&self, sub: &str, issued_at: u64) -> Vec<GroupName> {
        match self.read().withdrawals.get(sub) {
            Some(withdrawal)
                if withdrawal.expires_at > unix_now() && issued_at <= withdrawal.at =>
            {
                withdrawal.groups.clone()
            }
            _ => Vec::new(),
        }
    }

    /// `identity` as its certificate of `issued_at` may still be believed:
    /// without the groups withdrawn since, which are returned on the side.
    pub fn current(&self, identity: &Identity, issued_at: u64) -> (Identity, Vec<GroupName>) {
        let withdrawn = self.withdrawn(&identity.sub, issued_at);
        let mut current = identity.clone();
        current.groups.retain(|group| !withdrawn.contains(group));
        let lost = identity
            .groups
            .iter()
            .filter(|group| withdrawn.contains(group))
            .cloned()
            .collect();
        (current, lost)
    }

    /// Whether a session that `granted_by` allowed (any one of these groups
    /// was enough) has lost all of them. Returns the groups it lost.
    pub fn revokes(
        &self,
        sub: &str,
        issued_at: u64,
        granted_by: &[GroupName],
    ) -> Option<Vec<GroupName>> {
        if granted_by.is_empty() {
            return None;
        }
        let withdrawn = self.withdrawn(sub, issued_at);
        granted_by
            .iter()
            .all(|group| withdrawn.contains(group))
            .then(|| granted_by.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 3600;

    #[tokio::test]
    async fn holders_add_up_the_groups_of_their_valid_certificates() {
        let memberships = Memberships::default();
        let now = unix_now();
        let alice = Identity::of("sub-alice", "alice", ["read", "write"]);
        memberships.record(&alice, now + HOUR).await;
        // A newer certificate with fewer groups: the older one still has both.
        let fewer = Identity::of("sub-alice", "alice", ["read", "ops"]);
        memberships.record(&fewer, now + 2 * HOUR).await;
        // Expired: forgotten.
        let gone = Identity::of("sub-gone", "gone", ["read"]);
        memberships.record(&gone, now - 1).await;

        let holders = memberships.holders().await.unwrap();
        assert_eq!(holders.len(), 1);
        assert_eq!(holders[0].groups, ["read", "write", "ops"]);
        assert_eq!(holders[0].expires_at, now + 2 * HOUR);
    }

    #[tokio::test]
    async fn a_withdrawal_concerns_the_certificates_issued_before_it() {
        let memberships = Memberships::default();
        let now = unix_now();
        let alice = Identity::of("sub-alice", "alice", ["read", "write"]);
        memberships.record(&alice, now + HOUR).await;
        assert!(memberships.withdrawn("sub-alice", now - 10).is_empty());

        memberships
            .withdraw(
                &Sub::of("sub-alice"),
                vec![GroupName::of("write")],
                now + HOUR,
            )
            .await
            .unwrap();
        assert_eq!(memberships.withdrawn("sub-alice", now - 10), ["write"]);
        // Issued after: Keycloak vouched for it again.
        assert!(memberships.withdrawn("sub-alice", now + 10).is_empty());
        assert!(memberships.withdrawn("sub-bob", now - 10).is_empty());
        // The holder is no longer expected to have the group.
        assert_eq!(memberships.holders().await.unwrap()[0].groups, ["read"]);

        let (current, lost) = memberships.current(&alice, now - 10);
        assert_eq!(current.groups, ["read"]);
        assert_eq!(lost, ["write"]);

        let granted = |groups: &[&str]| -> Vec<GroupName> {
            groups.iter().map(|group| GroupName::of(group)).collect()
        };
        // One granting group left is enough to keep a session.
        assert_eq!(
            memberships.revokes("sub-alice", now - 10, &granted(&["read", "write"])),
            None
        );
        assert_eq!(
            memberships.revokes("sub-alice", now - 10, &granted(&["write"])),
            Some(granted(&["write"]))
        );
        assert_eq!(memberships.revokes("sub-alice", now - 10, &[]), None);
    }

    #[tokio::test]
    async fn withdrawals_end_with_the_certificates_they_concern() {
        let memberships = Memberships::default();
        let now = unix_now();
        memberships
            .withdraw(&Sub::of("sub-alice"), vec![GroupName::of("write")], now - 1)
            .await
            .unwrap();
        assert!(memberships.withdrawn("sub-alice", now - 10).is_empty());
        memberships.resync().await.unwrap();
        assert!(memberships.read().withdrawals.is_empty());
    }
}
