//! The sessions open on this instance, so that one of them, or all those of
//! an identity, can be closed on the spot.
//!
//! Each session also has a row in the state store, which is what
//! `pyle admin sessions` shows for a deployment of several instances.

mod handle;
mod registry;
mod revoke;

#[cfg(test)]
mod tests;

use pyle_common::{DatabaseName, GroupName, RoleName, Sub, Username};
use r2e::prelude::*;

use crate::store::Store;

pub use self::handle::OpenSession;
pub use self::registry::Sessions;

/// Why a session is closed from the outside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// The identity was locked.
    Locked { reason: String },
    /// An administrator closed this session.
    Killed { author: Option<Username> },
    /// The identity left every group that allowed this session.
    MembershipChanged { groups: Vec<GroupName> },
}

/// Outcome of an administrator request to close one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillOutcome {
    /// Held on this instance and signaled to close immediately.
    Closed,
    /// Held on another instance: persisted in the store and announced via NOTIFY.
    Requested,
    /// No live instance holds this session.
    NotFound,
}

/// What a session needs to say about itself when it opens.
#[derive(Debug, Clone)]
pub struct NewSession {
    pub resource_kind: pyle_common::ResourceKind,
    pub device_id: Option<pyle_common::DeviceId>,
    pub engine: pyle_common::Engine,
    pub protocol: pyle_common::Protocol,
    pub sub: Sub,
    pub username: Username,
    pub database: DatabaseName,
    pub role: RoleName,
    pub client_addr: String,
    pub started_at: u64,
    pub expires_at: u64,
    /// The groups of the identity that grant this role on this database:
    /// the session holds as long as one of them is left.
    pub granted_by: Vec<GroupName>,
    /// When the certificate that opened it was issued.
    pub cert_issued_at: u64,
    /// What the client said it is, already sanitized
    /// (`pg::application_name`): a declaration, not a proof.
    pub application_name: Option<String>,
}

impl NewSession {
    /// Who, where and as what; the rest is zero until it is filled in.
    pub fn new(sub: Sub, username: Username, database: DatabaseName, role: RoleName) -> Self {
        Self {
            resource_kind: pyle_common::ResourceKind::Database,
            device_id: None,
            engine: pyle_common::Engine::Postgres,
            protocol: pyle_common::Protocol::Postgres,
            sub,
            username,
            database,
            role,
            client_addr: String::new(),
            started_at: 0,
            expires_at: 0,
            granted_by: Vec::new(),
            cert_issued_at: 0,
            application_name: None,
        }
    }
}

pub(crate) fn random_id(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    // Not a secret, only a name: a failed draw costs uniqueness, not safety.
    let _ = getrandom::fill(&mut raw);
    raw.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[producer]
pub fn create_sessions(store: Store) -> Sessions {
    Sessions::new(store)
}
