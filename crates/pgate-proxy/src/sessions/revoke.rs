//! Closing the sessions a lock or a withdrawal condemns.

use super::*;
use crate::locks::{LockState, Locks};
use crate::memberships::Memberships;

impl Sessions {
    /// Closes every session whose identity is locked; says how many.
    pub fn close_locked(&self, locks: &Locks) -> usize {
        let registry = self.lock();
        let mut closed = 0;
        for entry in registry.sessions.values() {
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
        let registry = self.lock();
        let mut closed = 0;
        for entry in registry.sessions.values() {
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
}
