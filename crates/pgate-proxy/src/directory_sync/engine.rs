//! One cycle: who to ask about, and what is done with the answer.

use super::*;

/// One identity to look up.
#[derive(Default)]
struct Subject {
    username: Option<Username>,
    /// What its certificates may name.
    groups: Vec<GroupName>,
    /// End of its last certificate, as far as known.
    expires_at: u64,
}

pub struct KeycloakSync<D> {
    pub(super) directory: D,
    pub(super) locks: Locks,
    pub(super) sessions: Sessions,
    /// Lifetime of a certificate: how long a lock written here must hold.
    pub(super) cert_ttl: Duration,
}

impl<D: Directory> KeycloakSync<D> {
    pub fn new(directory: D, locks: Locks, sessions: Sessions, cert_ttl: Duration) -> Self {
        Self {
            directory,
            locks,
            sessions,
            cert_ttl,
        }
    }

    /// Looks up every identity concerned and applies what Keycloak says.
    /// `Err`: the cycle stopped there; what it had already applied holds.
    pub async fn cycle(&self) -> Result<Report, SyncError> {
        let mut report = Report::default();
        let outcome = self.check(&mut report).await;
        // Also after a cycle cut short: what was written is acted upon.
        report.sessions_closed = self.sessions.close_locked(&self.locks)
            + self.sessions.close_withdrawn(self.locks.memberships());
        outcome.map(|()| report)
    }

    /// Who to ask about: the holders of a certificate, the identities with a
    /// session, and the ones locked here, to see them come back.
    async fn subjects(&self) -> Result<BTreeMap<Sub, Subject>, StoreError> {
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
            if lock.author == AUTHOR {
                let subject = subjects.entry(lock.sub).or_default();
                subject.username = subject.username.take().or(lock.username);
            }
        }
        Ok(subjects)
    }

    async fn check(&self, report: &mut Report) -> Result<(), SyncError> {
        for (sub, subject) in self.subjects().await? {
            let state = self.directory.user(&sub).await?;
            report.checked += 1;
            let lock = self.locks.check(&sub);
            match state {
                Some(state) if state.enabled => {
                    if matches!(&lock, LockState::Locked(lock) if lock.author == AUTHOR) {
                        self.unlock(&sub, &subject).await?;
                        report.unlocked += 1;
                    }
                    let gone: Vec<GroupName> = subject
                        .groups
                        .iter()
                        .filter(|group| !state.groups.iter().any(|kept| kept == group.as_str()))
                        .cloned()
                        .collect();
                    if !gone.is_empty() {
                        self.withdraw(&sub, &subject, gone).await?;
                        report.withdrawn += 1;
                    }
                }
                // Locked already, by us or by an administrator: nothing to
                // add. Unknown: the store is not answering, and the port
                // refuses everybody in the meantime.
                _ if lock != LockState::Free => {}
                Some(_) => {
                    self.lock(&sub, &subject, "disabled in Keycloak").await?;
                    report.locked += 1;
                }
                None => {
                    self.lock(&sub, &subject, "deleted from Keycloak").await?;
                    report.locked += 1;
                }
            }
        }
        Ok(())
    }

    async fn lock(&self, sub: &Sub, subject: &Subject, reason: &str) -> Result<(), StoreError> {
        let now = unix_now();
        let lock = LockInfo {
            sub: sub.clone(),
            username: subject.username.clone(),
            reason: reason.to_owned(),
            author: Username::of(AUTHOR),
            created_at: now,
            // No certificate issued before the lock outlives it, and no new
            // one is issued to a user Keycloak does not let in.
            expires_at: Some(now + self.cert_ttl.as_secs()),
        };
        self.locks.lock(lock.clone()).await?;
        tracing::warn!(
            target: "pgate::audit",
            event = "identity_locked",
            %sub,
            username = lock.username.as_deref(),
            reason,
            author = AUTHOR,
            expires_at = lock.expires_at,
            "identity locked"
        );
        Ok(())
    }

    async fn unlock(&self, sub: &Sub, subject: &Subject) -> Result<(), StoreError> {
        self.locks.unlock(sub).await?;
        tracing::warn!(
            target: "pgate::audit",
            event = "identity_unlocked",
            %sub,
            username = subject.username.as_deref(),
            author = AUTHOR,
            "identity unlocked: enabled again in Keycloak"
        );
        Ok(())
    }

    async fn withdraw(
        &self,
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
            author = AUTHOR,
            "groups withdrawn: no longer a member in Keycloak"
        );
        Ok(())
    }
}
