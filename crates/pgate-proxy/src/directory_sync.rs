//! Follows Keycloak between two logins.
//!
//! A certificate is a photograph: who the user was, and in which groups,
//! when it was issued. Without this module a user disabled in Keycloak, or
//! taken out of a group, keeps what the photograph shows until it expires.
//!
//! Every `pgate.keycloak_sync.interval_secs` the identities that hold an
//! unexpired certificate or an open session — and only those: the realm is
//! never swept — are looked up in Keycloak:
//!
//! - disabled or deleted: the identity is locked for the lifetime of a
//!   certificate, which closes its sessions everywhere. Enabled again: the
//!   lock is removed, if it is one of ours;
//! - no longer in a group its certificates name: the group is *withdrawn*
//!   ([`crate::memberships`]), and the sessions that stood on it are closed.
//!
//! When Keycloak does not answer, nothing is decided: a cycle that cannot be
//! completed locks nobody and closes nothing, open sessions continue, and
//! the failure shows in the logs and in the `pgate_keycloak_sync_*` metrics.
//!
//! With a shared state store one instance at a time does the asking (a lease
//! in the store); the others hear of the outcome like of any lock.

mod engine;
mod keycloak;
mod metrics;
mod plugin;
mod run;

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use pgate_common::api::LockInfo;
use pgate_common::{GroupName, Sub, Username};
use r2e::prelude::*;
use r2e::rt::CancelToken;

pub use self::engine::KeycloakSync;
pub use self::keycloak::KeycloakDirectory;
pub use self::plugin::KeycloakSyncPlugin;
use crate::locks::{LockState, Locks, unix_now};
use crate::sessions::Sessions;
use crate::store::StoreError;

/// Author of the locks written here. The only ones removed here.
pub const AUTHOR: &str = "keycloak-sync";

/// Name of the lease that designates the instance doing the asking.
const LEASE: &str = "keycloak-sync";

/// What Keycloak says of one user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserState {
    pub enabled: bool,
    /// The groups it is in, by name and by path: a certificate may carry
    /// either, depending on the realm's group mapper.
    pub groups: Vec<String>,
}

/// Keycloak did not answer the question. Never a reason to lock.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct DirectoryError(pub String);

/// Where users are looked up: Keycloak, or a stand-in for tests.
pub trait Directory: Send + Sync + 'static {
    /// The state of the user whose id is `sub`; `None`: there is no such
    /// user (any more).
    fn user(
        &self,
        sub: &str,
    ) -> impl Future<Output = Result<Option<UserState>, DirectoryError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("Keycloak: {0}")]
    Directory(#[from] DirectoryError),
    #[error("state store: {0}")]
    Store(#[from] StoreError),
}

/// What one cycle did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub checked: usize,
    pub locked: usize,
    pub unlocked: usize,
    /// Identities that had groups withdrawn.
    pub withdrawn: usize,
    /// Sessions closed on this instance.
    pub sessions_closed: usize,
}

impl Report {
    fn changed(&self) -> bool {
        self.locked + self.unlocked + self.withdrawn + self.sessions_closed > 0
    }
}

#[cfg(test)]
mod tests;
