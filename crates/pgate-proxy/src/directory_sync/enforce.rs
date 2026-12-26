//! What is done with the state of one identity, wherever it comes from.

use std::collections::BTreeMap;
use std::time::Duration;

use pgate_common::api::LockInfo;
use pgate_common::{GroupName, Sub, Username};

use super::{AUTHOR, Report, UserState};
use crate::locks::{LockState, Locks, unix_now};
use crate::sessions::Sessions;
use crate::store::StoreError;

/// One identity a directory has something to say about.
#[derive(Default)]
pub struct Subject {
    username: Option<Username>,
    /// What its certificates may name.
    groups: Vec<GroupName>,
    /// End of its last certificate, as far as known.
    expires_at: u64,
}

/// Applies what a directory says: locks, unlocks, withdraws groups.
#[derive(Clone)]
pub struct Enforcer {
    locks: Locks,
    sessions: Sessions,
    /// Lifetime of a certificate: how long a lock written here must hold
    /// (unless `durable` is true, in which case locks have no expiration).
    cert_ttl: Duration,
    /// Lock author namespace so independent sources (e.g. Keycloak vs SCIM)
    /// never unlock each other's revocations.
    author: &'static str,
    /// When true (e.g. SCIM), locks persist without TTL until explicitly re-enabled.
    durable: bool,
}

impl Enforcer {
    pub fn new(locks: Locks, sessions: Sessions, cert_ttl: Duration) -> Self {
        Self {
            locks,
            sessions,
            cert_ttl,
            author: AUTHOR,
            durable: false,
        }
    }

    pub fn with_author(
        locks: Locks,
        sessions: Sessions,
        cert_ttl: Duration,
        author: &'static str,
        durable: bool,
    ) -> Self {
        Self {
            locks,
            sessions,
            cert_ttl,
            author,
            durable,
        }
    }

    pub(super) fn locks(&self) -> &Locks {
        &self.locks
    }

    pub(super) fn sessions(&self) -> &Sessions {
        &self.sessions
    }

    /// Who there is something to know about: the holders of a certificate,
    /// the identities with a session, and the ones locked here, to see them
    /// come back.
    pub async fn subjects(&self) -> Result<BTreeMap<Sub, Subject>, StoreError> {
        let mut subjects: BTreeMap<Sub, Subject> = BTreeMap::new();
        for holder in self.locks.memberships().holders().await? {
            let subject = subjects.entry(holder.sub).or_default();
            subject.username = Some(holder.username);
            subject.groups = holder.groups;
            subject.expires_at = holder.expires_at;
        }
        for session in self.sessions.all().await? {
            let subject = subjects.entry(session.sub).or_default();
            subject.username.get_or_insert(session.username);
            subject.expires_at = subject.expires_at.max(session.expires_at);
        }
        for lock in self.locks.list() {
            if lock.author == self.author {
                let subject = subjects.entry(lock.sub).or_default();
                subject.username = subject.username.take().or(lock.username);
            }
        }
        Ok(subjects)
    }

    /// Applies what `directory` says of `sub`, and counts it in `report`.
    pub async fn apply(
        &self,
        directory: &str,
        sub: &Sub,
        subject: &Subject,
        state: &UserState,
        report: &mut Report,
    ) -> Result<(), StoreError> {
        report.checked += 1;
        let lock = self.locks.check(sub);
        match state {
            UserState::Enabled { groups } => {
                if matches!(&lock, LockState::Locked(lock) if lock.author == self.author) {
                    self.unlock(directory, sub, subject).await?;
                    report.unlocked += 1;
                }
                let gone: Vec<GroupName> = match groups {
                    Some(kept) => subject
                        .groups
                        .iter()
                        .filter(|group| !kept.contains(group))
                        .cloned()
                        .collect(),
                    None => Vec::new(),
                };
                if !gone.is_empty() {
                    self.withdraw(directory, sub, subject, gone).await?;
                    report.withdrawn += 1;
                }
            }
            // Locked already, by us or by an administrator: nothing to
            // add. Unknown: the store is not answering, and the port
            // refuses everybody in the meantime.
            _ if lock != LockState::Free => {}
            UserState::Disabled => {
                let reason = format!("disabled in {directory}");
                self.lock(sub, subject, &reason).await?;
                report.locked += 1;
            }
            UserState::Deleted => {
                let reason = format!("deleted from {directory}");
                self.lock(sub, subject, &reason).await?;
                report.locked += 1;
            }
        }
        Ok(())
    }

    /// Closes, on this instance, the sessions of what was just written;
    /// the other instances hear of it like of any lock.
    pub fn close_sessions(&self, report: &mut Report) {
        report.sessions_closed = self.sessions.close_locked(&self.locks)
            + self.sessions.close_withdrawn(self.locks.memberships());
    }

    async fn lock(&self, sub: &Sub, subject: &Subject, reason: &str) -> Result<(), StoreError> {
        let now = unix_now();
        let expires_at = (!self.durable).then_some(now + self.cert_ttl.as_secs());
        let lock = LockInfo {
            sub: sub.clone(),
            username: subject.username.clone(),
            reason: reason.to_owned(),
            author: Username::of(self.author),
            created_at: now,
            expires_at,
        };
        self.locks.lock(lock.clone()).await?;
        tracing::warn!(
            target: "pgate::audit",
            event = "identity_locked",
            %sub,
            username = lock.username.as_deref(),
            reason,
            author = self.author,
            expires_at = lock.expires_at,
            "identity locked"
        );
        Ok(())
    }

    async fn unlock(
        &self,
        directory: &str,
        sub: &Sub,
        subject: &Subject,
    ) -> Result<(), StoreError> {
        self.locks.unlock(sub).await?;
        tracing::warn!(
            target: "pgate::audit",
            event = "identity_unlocked",
            %sub,
            username = subject.username.as_deref(),
            author = self.author,
            "identity unlocked: enabled again in {directory}"
        );
        Ok(())
    }

    async fn withdraw(
        &self,
        directory: &str,
        sub: &Sub,
        subject: &Subject,
        groups: Vec<GroupName>,
    ) -> Result<(), StoreError> {
        let listed = groups.join(",");
        self.locks
            .memberships()
            .withdraw(sub, groups, subject.expires_at)
            .await?;
        tracing::warn!(
            target: "pgate::audit",
            event = "groups_withdrawn",
            %sub,
            username = subject.username.as_deref(),
            groups = %listed,
            author = self.author,
            "groups withdrawn: no longer a member in {directory}"
        );
        Ok(())
    }
}
