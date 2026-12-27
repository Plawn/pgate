//! The audit trail: who got a certificate, who opened which session, what was
//! refused, who was locked.
//!
//! An audit event is a `tracing` event of target [`TARGET`], written where
//! the thing happens. It goes two ways: to the standard output with the rest
//! of the logs (JSON in production), and, through [`AuditLayer`], to the
//! state store, where `pyle admin audit` reads it back from any instance.
//!
//! The store is written behind the event, in batches: a session never waits
//! for it. Events wait in memory while the store is down, up to
//! [`PENDING_MAX`]; past that the oldest are dropped from the store's copy
//! (never from the logs) and counted in `pyle_audit_dropped_total`.
//!
//! Without a store, or with `pyle.audit.store: false`, the last
//! [`RECENT_MAX`] events are kept in memory so that the API still answers.

mod layer;
pub mod siem;
pub mod spool;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use pyle_common::api::{AuditEvent, AuditQuery};
use r2e::prelude::*;
use r2e::rt::CancelToken;

pub use self::layer::AuditLayer;
use crate::config::PyleSettings;
use crate::metrics::METRICS;
use crate::sessions::Sessions;
use crate::store::{Store, StoreError};

/// The `tracing` target of every audit event.
pub const TARGET: &str = "pyle::audit";

/// Events waiting for the store. A statement of the query log is at most a
/// few kilobytes: tens of megabytes at worst.
const PENDING_MAX: usize = 20_000;
/// Events kept in memory when there is no store to write them to.
const RECENT_MAX: usize = 1_000;
/// Rows of one `INSERT`.
const BATCH: usize = 500;
const FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const PURGE_INTERVAL: Duration = Duration::from_secs(3600);
/// What a search returns when it does not say, and at most.
const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 1_000;

/// The audit trail of this instance.
#[derive(Clone)]
pub struct Audit {
    inner: Arc<Inner>,
}

struct Inner {
    store: Store,
    /// Whether events go to the store.
    persisted: bool,
    instance: String,
    /// `None`: kept forever.
    retention: Option<Duration>,
    pending: Mutex<VecDeque<AuditEvent>>,
    recent: Mutex<VecDeque<AuditEvent>>,
    redact_content: bool,
    spool: Option<Mutex<spool::Spool>>,
    /// One writer at a time: batches reach the store in order.
    flushing: tokio::sync::Mutex<()>,
    siem: siem::SiemFanout,
}

/// The trail the events of this process go to. A process runs one `pyled`;
/// tests run several, and share the last one built.
static CURRENT: RwLock<Option<Audit>> = RwLock::new(None);

/// The same process-wide setting as the installed tracing layer. Redact
/// at the source so stdout, SIEM, disk and the database agree.
pub(crate) fn redacting() -> bool {
    CURRENT
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|a| a.inner.redact_content)
}

pub(crate) fn content(text: &str) -> &str {
    if redacting() { "[redacted]" } else { text }
}

impl Audit {
    pub fn new(store: Store, persist: bool, retention: Option<Duration>, instance: &str) -> Self {
        Self::with_siem(
            store,
            persist,
            retention,
            instance,
            siem::SiemFanout::default(),
        )
    }

    pub fn with_siem(
        store: Store,
        persist: bool,
        retention: Option<Duration>,
        instance: &str,
        siem: siem::SiemFanout,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                persisted: persist && store.is_shared(),
                store,
                instance: instance.to_owned(),
                retention,
                pending: Mutex::default(),
                recent: Mutex::default(),
                redact_content: false,
                spool: None,
                flushing: tokio::sync::Mutex::default(),
                siem,
            }),
        }
    }

    /// Whether the events are written to the state store.
    pub fn is_persisted(&self) -> bool {
        self.inner.persisted
    }

    /// Makes this trail the one [`AuditLayer`] feeds.
    pub fn install(&self) {
        *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = Some(self.clone());
    }

    fn record(&self, event: AuditEvent) {
        self.inner.siem.send(&event);
        if self.inner.persisted {
            let mut pending = self.inner.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pending.len() >= PENDING_MAX {
                METRICS.audit_dropped.inc();
                pending.pop_front();
            }
            pending.push_back(event);
        } else {
            let mut recent = self.inner.recent.lock().unwrap_or_else(|e| e.into_inner());
            if recent.len() >= RECENT_MAX {
                recent.pop_front();
            }
            recent.push_back(event);
        }
    }

    /// Writes what is waiting to the store. On failure the events wait for
    /// the next call.
    pub async fn flush(&self) -> Result<(), StoreError> {
        if !self.inner.persisted {
            return Ok(());
        }
        let _writer = self.inner.flushing.lock().await;
        if self.inner.spool.is_some() {
            return self.deliver().await;
        }
        let batch = self.take_pending();
        let mut written = 0;
        let mut failed = None;
        for rows in batch.chunks(BATCH) {
            if let Err(error) = self.inner.store.audit_append(rows).await {
                failed = Some(error);
                break;
            }
            written += rows.len();
        }
        let Some(error) = failed else { return Ok(()) };
        self.requeue_failed(batch.into_iter().skip(written));
        Err(error)
    }

    fn take_pending(&self) -> Vec<AuditEvent> {
        self.inner
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect()
    }

    /// Puts failed events back ahead of anything recorded in the meantime,
    /// under one lock acquisition so concurrent `record` calls are never lost.
    fn requeue_failed(&self, unwritten: impl DoubleEndedIterator<Item = AuditEvent>) {
        let mut pending = self.inner.pending.lock().unwrap_or_else(|e| e.into_inner());
        for event in unwritten.rev() {
            pending.push_front(event);
        }
        let excess = pending.len().saturating_sub(PENDING_MAX);
        if excess > 0 {
            METRICS.audit_dropped.inc_by(excess as u64);
            pending.drain(..excess);
        }
    }

    /// The events `query` asks for, most recent first.
    pub async fn search(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>, StoreError> {
        self.search_by(query, None).await
    }

    /// The same, and with an `application`, only the events whose
    /// `application_name` (`pg_session_start`) holds it, case aside.
    pub async fn search_by(
        &self,
        query: &AuditQuery,
        application: Option<&str>,
    ) -> Result<Vec<AuditEvent>, StoreError> {
        let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
        let application = application.map(str::trim).filter(|text| !text.is_empty());
        if self.inner.persisted {
            // What this instance has just seen is part of the answer.
            self.flush().await?;
            return self
                .inner
                .store
                .audit_search(query, application, limit)
                .await;
        }
        let application = application.map(str::to_lowercase);
        let recent = self.inner.recent.lock().unwrap_or_else(|e| e.into_inner());
        Ok(recent
            .iter()
            .rev()
            .filter(|event| matches(event, query))
            .filter(|event| {
                application
                    .as_deref()
                    .is_none_or(|wanted| declares(event, wanted))
            })
            .take(limit as usize)
            .cloned()
            .collect())
    }

    /// Writes the events to the store as they come and drops the ones past
    /// their retention, until `shutdown`; what is waiting then is written.
    pub async fn run(self, shutdown: CancelToken) {
        if !self.inner.persisted {
            if !self.inner.siem.is_empty() {
                shutdown.cancelled().await;
                self.inner.siem.shutdown().await;
            }
            return;
        }
        let mut flush = tokio::time::interval(FLUSH_INTERVAL);
        flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut purge = tokio::time::interval(PURGE_INTERVAL);
        let mut healthy = true;
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = flush.tick() => {
                    let flushed = self.flush().await;
                    if flushed.is_ok() != healthy {
                        healthy = flushed.is_ok();
                        match flushed {
                            Ok(()) => tracing::info!("audit trail written to the state store again"),
                            Err(error) => tracing::error!(
                                %error,
                                "cannot flush the audit trail: check the disk queue, \
                                 PostgreSQL and the dropped event counter"
                            ),
                        }
                    }
                }
                _ = purge.tick() => {
                    let Some(retention) = self.inner.retention else { continue };
                    match self.inner.store.audit_purge(retention).await {
                        Ok(0) => {}
                        Ok(purged) => tracing::info!(purged, ?retention, "audit events past their retention dropped"),
                        Err(error) => tracing::warn!(%error, "cannot purge the audit trail"),
                    }
                }
            }
        }
        if let Err(error) = self.flush().await {
            tracing::error!(%error, "the last audit events were not written to the state store");
        }
        self.inner.siem.shutdown().await;
    }
}

fn matches(event: &AuditEvent, query: &AuditQuery) -> bool {
    let is = |wanted: &Option<String>, value: &Option<String>| {
        wanted.is_none() || wanted.as_deref() == value.as_deref()
    };
    is(&query.user, &event.username)
        && is(&query.sub, &event.sub)
        && is(&query.database, &event.database)
        && is(&query.session, &event.session)
        && query
            .event
            .as_deref()
            .is_none_or(|name| name == event.event)
        && query
            .since
            .is_none_or(|since| event.at_ms >= since.saturating_mul(1000))
}

/// Whether the `application_name` of `event` holds `wanted`, in lower case.
fn declares(event: &AuditEvent, wanted: &str) -> bool {
    event
        .detail
        .get("application_name")
        .and_then(|name| name.as_str())
        .is_some_and(|name| name.to_lowercase().contains(wanted))
}

#[producer]
pub async fn create_audit(
    store: Store,
    sessions: Sessions,
    settings: PyleSettings,
) -> Result<Audit, BootError> {
    let siem = siem::SiemFanout::start(&settings.audit.siem)?;
    let mut audit = Audit::with_siem(
        store,
        settings.audit.store,
        settings.audit.retention(),
        sessions.instance(),
        siem,
    );
    if let Some(spool) = &settings.audit.spool {
        audit.enable_spool(spool)?;
    }
    Arc::get_mut(&mut audit.inner)
        .ok_or("audit already shared")?
        .redact_content = settings.audit.redact_content;
    audit.install();
    Ok(audit)
}

#[cfg(test)]
mod tests;
