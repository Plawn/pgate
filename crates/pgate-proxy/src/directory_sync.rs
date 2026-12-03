//! Follows the directory of users between two logins.
//!
//! A certificate is a photograph: who the user was, and in which groups,
//! when it was issued. Without this module a user disabled in the directory,
//! or taken out of a group, keeps what the photograph shows until it
//! expires.
//!
//! What a directory says of one identity is a [`UserState`]; what is done
//! with it does not depend on where it comes from ([`Enforcer`]):
//!
//! - disabled or deleted: the identity is locked for the lifetime of a
//!   certificate, which closes its sessions everywhere. Enabled again: the
//!   lock is removed, if it is one of ours;
//! - no longer in a group its certificates name: the group is *withdrawn*
//!   ([`crate::memberships`]), and the sessions that stood on it are closed.
//!
//! Two ways in:
//!
//! - a [`Directory`] that is *asked* ([`DirectorySync`]): every interval the
//!   identities that hold an unexpired certificate or an open session — and
//!   only those: the directory is never swept — are looked up. Keycloak is
//!   the one implementation ([`KeycloakDirectory`]);
//! - a directory that *tells* (`POST /api/v1/sync/users`,
//!   [`crate::controllers::sync`]): whatever knows of a change says so, and
//!   it is applied at once.
//!
//! When the directory does not answer, nothing is decided: a cycle that
//! cannot be completed locks nobody and closes nothing, open sessions
//! continue, and the failure shows in the logs and in the
//! `pgate_directory_sync_*` metrics.
//!
//! With a shared state store one instance at a time does the asking (a lease
//! in the store); the others hear of the outcome like of any lock.

mod enforce;
mod engine;
mod keycloak;
mod metrics;
mod plugin;
mod run;

use std::future::Future;

use pgate_common::{GroupName, Sub};

pub use self::enforce::Enforcer;
pub use self::engine::DirectorySync;
pub use self::keycloak::KeycloakDirectory;
pub use self::plugin::DirectorySyncPlugin;
use crate::store::StoreError;

/// Author of the locks written here. The only ones removed here.
pub const AUTHOR: &str = "directory-sync";

/// Name of the lease that designates the instance doing the asking.
const LEASE: &str = "directory-sync";

/// What a directory says of one user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserState {
    Enabled {
        /// The groups it is in, under every name a certificate may carry
        /// (Keycloak: name and path). `None`: the directory did not say,
        /// and no group is withdrawn.
        groups: Option<Vec<GroupName>>,
    },
    Disabled,
    /// There is no such user (any more).
    Deleted,
}

/// The directory did not answer the question. Never a reason to lock.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct DirectoryError(pub String);

/// Where users are looked up: Keycloak, or a stand-in for tests.
pub trait Directory: Send + Sync + 'static {
    /// How it is called in lock reasons, logs and the audit trail.
    fn name(&self) -> &str;

    /// The state of the user whose id is `sub`.
    fn user(&self, sub: &Sub) -> impl Future<Output = Result<UserState, DirectoryError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("directory: {0}")]
    Directory(#[from] DirectoryError),
    #[error("state store: {0}")]
    Store(#[from] StoreError),
}

/// What one cycle, or one notification, did.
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
