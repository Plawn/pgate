//! Locked identities: a locked user gets no new certificate.
//!
//! In-memory placeholder so the issuance path already asks the question;
//! task #1586 backs it with the state store and adds the admin API.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};

#[derive(Clone, Default)]
pub struct Locks {
    subs: Arc<RwLock<HashSet<String>>>,
}

impl Locks {
    pub fn is_locked(&self, sub: &str) -> bool {
        self.subs.read().unwrap_or_else(|e| e.into_inner()).contains(sub)
    }

    pub fn lock(&self, sub: &str) {
        self.subs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sub.to_owned());
    }

    pub fn unlock(&self, sub: &str) {
        self.subs.write().unwrap_or_else(|e| e.into_inner()).remove(sub);
    }
}
