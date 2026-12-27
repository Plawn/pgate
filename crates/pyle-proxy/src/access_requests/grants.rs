//! The accesses in force, as this instance knows them: a copy of the state
//! store, which is where they are approved.
//!
//! The policy reads this copy at every connection. An end is compared with
//! the clock each time, so a copy that could not be refreshed opens nothing
//! that has expired: it can only miss an access approved since.

use std::sync::{Arc, PoisonError, RwLock};

use r2e::prelude::*;

use crate::locks::unix_now;
use crate::store::{ActiveGrant, Store, StoreError};

#[derive(Clone, Default)]
pub struct Grants {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    store: Store,
    active: RwLock<Arc<[ActiveGrant]>>,
}

impl Grants {
    pub fn new(store: Store) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                active: RwLock::default(),
            }),
        }
    }

    /// Without a store there is nowhere to ask and nothing to grant.
    pub fn is_enabled(&self) -> bool {
        self.inner.store.is_shared()
    }

    /// Replaces what this instance knows. What `resync` does with the store.
    pub fn set(&self, grants: Vec<ActiveGrant>) {
        *self
            .inner
            .active
            .write()
            .unwrap_or_else(PoisonError::into_inner) = grants.into();
    }

    /// The accesses of `sub` on `database` that have not expired.
    pub fn active(&self, sub: &str, database: &str) -> Vec<ActiveGrant> {
        let now = unix_now();
        let known = self.snapshot();
        known
            .iter()
            .filter(|g| g.sub == sub && g.database == database && g.expires_at > now)
            .cloned()
            .collect()
    }

    pub(crate) fn snapshot(&self) -> Arc<[ActiveGrant]> {
        self.inner
            .active
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Reads the accesses in force again.
    pub async fn resync(&self) -> Result<(), StoreError> {
        if self.is_enabled() {
            self.set(self.inner.store.active_grants().await?);
        }
        Ok(())
    }

    /// The periodic pass: marks what has expired, says so once for the whole
    /// deployment, and reads the rest again.
    pub async fn sync(&self) {
        if !self.is_enabled() {
            return;
        }
        match self.inner.store.expire_requests().await {
            Ok(expired) => {
                for request in expired {
                    tracing::info!(
                        target: "pyle::audit",
                        event = "access_expired",
                        request = %request.id,
                        sub = %request.sub,
                        username = %request.username,
                        database = %request.database,
                        role = %request.role,
                        expires_at = request.state.expires_at(),
                        "temporary access expired"
                    );
                }
            }
            Err(error) => tracing::warn!(%error, "cannot expire the access requests"),
        }
        if let Err(error) = self.resync().await {
            tracing::warn!(%error, "cannot read the granted accesses from the state store");
        }
    }
}

#[producer]
pub fn create_grants(store: Store) -> Grants {
    Grants::new(store)
}
