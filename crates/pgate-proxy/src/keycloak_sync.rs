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

mod directory;

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::LazyLock;
use std::time::Duration;

use pgate_common::api::LockInfo;
use r2e::prelude::*;
use r2e::r2e_prometheus::prometheus::core::Collector;
use r2e::r2e_prometheus::prometheus::{Error as PrometheusError, IntCounter, IntGauge, Opts};
use r2e::rt::CancelToken;

pub use self::directory::KeycloakDirectory;
use crate::config::PgateSettings;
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

/// One identity to look up.
#[derive(Default)]
struct Subject {
    username: Option<String>,
    /// What its certificates may name.
    groups: Vec<String>,
    /// End of its last certificate, as far as known.
    expires_at: u64,
}

pub struct KeycloakSync<D> {
    directory: D,
    locks: Locks,
    sessions: Sessions,
    /// Lifetime of a certificate: how long a lock written here must hold.
    cert_ttl: Duration,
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
    async fn subjects(&self) -> Result<BTreeMap<String, Subject>, StoreError> {
        let mut subjects: BTreeMap<String, Subject> = BTreeMap::new();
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
                    let gone: Vec<String> = subject
                        .groups
                        .iter()
                        .filter(|group| !state.groups.contains(group))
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

    async fn lock(&self, sub: &str, subject: &Subject, reason: &str) -> Result<(), StoreError> {
        let now = unix_now();
        let lock = LockInfo {
            sub: sub.to_owned(),
            username: subject.username.clone(),
            reason: reason.to_owned(),
            author: AUTHOR.to_owned(),
            created_at: now,
            // No certificate issued before the lock outlives it, and no new
            // one is issued to a user Keycloak does not let in.
            expires_at: Some(now + self.cert_ttl.as_secs()),
        };
        self.locks.lock(lock.clone()).await?;
        tracing::warn!(
            target: "pgate::audit",
            event = "identity_locked",
            sub,
            username = lock.username.as_deref(),
            reason,
            author = AUTHOR,
            expires_at = lock.expires_at,
            "identity locked"
        );
        Ok(())
    }

    async fn unlock(&self, sub: &str, subject: &Subject) -> Result<(), StoreError> {
        self.locks.unlock(sub).await?;
        tracing::warn!(
            target: "pgate::audit",
            event = "identity_unlocked",
            sub,
            username = subject.username.as_deref(),
            author = AUTHOR,
            "identity unlocked: enabled again in Keycloak"
        );
        Ok(())
    }

    async fn withdraw(
        &self,
        sub: &str,
        subject: &Subject,
        groups: Vec<String>,
    ) -> Result<(), StoreError> {
        let listed = groups.join(",");
        self.locks
            .memberships()
            .withdraw(sub, groups, subject.expires_at)
            .await?;
        tracing::warn!(
            target: "pgate::audit",
            event = "groups_withdrawn",
            sub,
            username = subject.username.as_deref(),
            groups = %listed,
            author = AUTHOR,
            "groups withdrawn: no longer a member in Keycloak"
        );
        Ok(())
    }

    /// Runs a cycle every `interval`, until `shutdown`.
    pub async fn run(self, interval: Duration, shutdown: CancelToken) {
        let store = self.locks.store().clone();
        let metrics = &*METRICS;
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut healthy = true;

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = ticker.tick() => {}
            }
            if store.is_shared() {
                // Kept for two cycles: the instance that asks goes on
                // asking, and is replaced within three intervals of its
                // last cycle when it stops.
                let lease = store.hold_lease(LEASE, self.sessions.instance(), interval * 2);
                match lease.await {
                    Ok(true) => {}
                    Ok(false) => {
                        // Another instance asks; nothing here to be down.
                        metrics.up.set(1);
                        healthy = true;
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "cannot take the Keycloak synchronization lease");
                        continue;
                    }
                }
            }
            match self.cycle().await {
                Ok(report) => {
                    metrics.up.set(1);
                    metrics.last_success.set(unix_now() as i64);
                    if !healthy {
                        tracing::info!("Keycloak is followed again");
                    }
                    healthy = true;
                    if report.changed() {
                        tracing::info!(?report, "Keycloak synchronization applied changes");
                    } else {
                        tracing::debug!(?report, "Keycloak synchronization: nothing to do");
                    }
                }
                Err(error) => {
                    metrics.up.set(0);
                    metrics.failures.inc();
                    if healthy {
                        tracing::error!(
                            %error,
                            "cannot follow Keycloak: users disabled or taken out of a group \
                             there keep their access until it answers again, or until their \
                             certificate expires"
                        );
                    } else {
                        tracing::debug!(%error, "Keycloak synchronization still failing");
                    }
                    healthy = false;
                }
            }
        }
    }
}

struct Metrics {
    up: IntGauge,
    failures: IntCounter,
    last_success: IntGauge,
}

static METRICS: LazyLock<Metrics> = LazyLock::new(|| {
    // The plugin's namespace only covers its own HTTP metrics.
    let opts = |name: &str, help: &str| Opts::new(name, help).namespace("pgate");
    let metrics = Metrics {
        up: IntGauge::with_opts(opts(
            "keycloak_sync_up",
            "0 when the last Keycloak synchronization cycle of this instance failed, 1 otherwise.",
        ))
        .expect("valid metric"),
        failures: IntCounter::with_opts(opts(
            "keycloak_sync_failures_total",
            "Keycloak synchronization cycles that could not be completed.",
        ))
        .expect("valid metric"),
        last_success: IntGauge::with_opts(opts(
            "keycloak_sync_last_success_timestamp_seconds",
            "End of the last complete Keycloak synchronization cycle of this instance; 0: none yet.",
        ))
        .expect("valid metric"),
    };
    metrics.up.set(1);
    metrics
});

/// Puts the `pgate_keycloak_sync_*` metrics on the `/metrics` endpoint. Only
/// done when Keycloak is followed: a gauge saying "up" would lie otherwise.
fn expose_metrics() {
    let collectors: [Box<dyn Collector>; 3] = [
        Box::new(METRICS.up.clone()),
        Box::new(METRICS.failures.clone()),
        Box::new(METRICS.last_success.clone()),
    ];
    for collector in collectors {
        match r2e::r2e_prometheus::registry().register(collector) {
            // The registry belongs to the process: a second serve cycle
            // finds them there.
            Ok(()) | Err(PrometheusError::AlreadyReg) => {}
            Err(error) => tracing::warn!(%error, "cannot expose a Keycloak synchronization metric"),
        }
    }
}

/// Runs the synchronization next to the two ports, when it is configured.
pub struct KeycloakSyncPlugin;

impl Plugin for KeycloakSyncPlugin {
    type Provided = ();
    type Deps = (PgateSettings, Locks, Sessions);
    type Config = ();
    type Controllers = ();

    async fn build(
        self,
        (settings, locks, sessions): Self::Deps,
        _config: Option<()>,
        ctx: &mut PluginBuildContext,
    ) -> Result<Self::Provided, PluginBuildError> {
        let Some(directory) = KeycloakDirectory::from_settings(&settings)? else {
            tracing::warn!(
                "pgate.keycloak_sync.client_secret is not set: Keycloak is not followed, a user \
                 disabled or taken out of a group there keeps their access until their \
                 certificate expires"
            );
            return Ok(());
        };
        let interval = settings.keycloak_sync.interval();
        let cert_ttl = Duration::from_secs(settings.ca.cert_ttl_secs);
        tracing::info!(
            client_id = %settings.keycloak_sync.client_id,
            ?interval,
            "following Keycloak"
        );
        ctx.on_serve_each_cycle(move |serve| {
            expose_metrics();
            let sync = KeycloakSync::new(directory, locks, sessions, cert_ttl);
            serve.track_named("keycloak sync", sync.run(interval, serve.shutdown_token()));
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests;
