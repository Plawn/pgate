//! One cycle of a directory that is asked.

use std::time::Duration;

use super::{Directory, Enforcer, Report, SyncError};
use crate::locks::Locks;
use crate::sessions::Sessions;

pub struct DirectorySync<D> {
    pub(super) directory: D,
    pub(super) enforcer: Enforcer,
}

impl<D: Directory> DirectorySync<D> {
    pub fn new(directory: D, locks: Locks, sessions: Sessions, cert_ttl: Duration) -> Self {
        Self {
            directory,
            enforcer: Enforcer::new(locks, sessions, cert_ttl),
        }
    }

    /// Looks up every identity concerned and applies what the directory
    /// says. `Err`: the cycle stopped there; what it had already applied
    /// holds.
    pub async fn cycle(&self) -> Result<Report, SyncError> {
        let mut report = Report::default();
        let outcome = self.check(&mut report).await;
        // Also after a cycle cut short: what was written is acted upon.
        self.enforcer.close_sessions(&mut report);
        outcome.map(|()| report)
    }

    async fn check(&self, report: &mut Report) -> Result<(), SyncError> {
        let name = self.directory.name();
        for (sub, subject) in self.enforcer.subjects().await? {
            let state = self.directory.user(&sub).await?;
            self.enforcer
                .apply(name, &sub, &subject, &state, report)
                .await?;
        }
        Ok(())
    }
}
