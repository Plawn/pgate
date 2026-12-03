//! The audit trail: who got a certificate, who opened which session, what was
//! refused, who was locked.
//!
//! An audit event is a `tracing` event of target [`TARGET`], written where
//! the thing happens. It goes two ways: to the standard output with the rest
//! of the logs (JSON in production), and, through [`AuditLayer`], to the
//! state store, where `pgate admin audit` reads it back from any instance.
//!
//! The store is written behind the event, in batches: a session never waits
//! for it. Events wait in memory while the store is down, up to
//! [`PENDING_MAX`]; past that the oldest are dropped from the store's copy
//! (never from the logs) and counted in `pgate_audit_dropped_total`.
//!
//! Without a store, or with `pgate.audit.store: false`, the last
//! [`RECENT_MAX`] events are kept in memory so that the API still answers.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use pgate_common::api::{AuditEvent, AuditQuery};
use r2e::prelude::*;
use r2e::r2e_tracing::tracing_subscriber::Layer;
use r2e::r2e_tracing::tracing_subscriber::layer::Context;
use r2e::rt::CancelToken;
use serde_json::{Map, Value};
use tracing::field::{Field, Visit};

use crate::config::PgateSettings;
use crate::metrics::METRICS;
use crate::sessions::Sessions;
use crate::store::{Store, StoreError};

/// The `tracing` target of every audit event.
pub const TARGET: &str = "pgate::audit";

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
    pending: Mutex<Vec<AuditEvent>>,
    recent: Mutex<VecDeque<AuditEvent>>,
    /// One writer at a time: batches reach the store in order.
    flushing: tokio::sync::Mutex<()>,
}

/// The trail the events of this process go to. A process runs one `pgated`;
/// tests run several, and share the last one built.
static CURRENT: RwLock<Option<Audit>> = RwLock::new(None);

impl Audit {
    pub fn new(store: Store, persist: bool, retention: Option<Duration>, instance: &str) -> Self {
        Self {
            inner: Arc::new(Inner {
                persisted: persist && store.is_shared(),
                store,
                instance: instance.to_owned(),
                retention,
                pending: Mutex::default(),
                recent: Mutex::default(),
                flushing: tokio::sync::Mutex::default(),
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
        if self.inner.persisted {
            let mut pending = self.inner.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pending.len() >= PENDING_MAX {
                METRICS.audit_dropped.inc();
                pending.remove(0);
            }
            pending.push(event);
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
        let take = || std::mem::take(&mut *self.inner.pending.lock().unwrap_or_else(|e| e.into_inner()));
        let batch = take();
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
        // Back in front of what arrived meanwhile, oldest dropped if the
        // store has been away for too long.
        let mut kept: Vec<AuditEvent> = batch.into_iter().skip(written).collect();
        kept.extend(take());
        let excess = kept.len().saturating_sub(PENDING_MAX);
        if excess > 0 {
            METRICS.audit_dropped.inc_by(excess as u64);
            kept.drain(..excess);
        }
        *self.inner.pending.lock().unwrap_or_else(|e| e.into_inner()) = kept;
        Err(error)
    }

    /// The events `query` asks for, most recent first.
    pub async fn search(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>, StoreError> {
        let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
        if self.inner.persisted {
            // What this instance has just seen is part of the answer.
            self.flush().await?;
            return self.inner.store.audit_search(query, limit).await;
        }
        let recent = self.inner.recent.lock().unwrap_or_else(|e| e.into_inner());
        Ok(recent
            .iter()
            .rev()
            .filter(|event| matches(event, query))
            .take(limit as usize)
            .cloned()
            .collect())
    }

    /// Writes the events to the store as they come and drops the ones past
    /// their retention, until `shutdown`; what is waiting then is written.
    pub async fn run(self, shutdown: CancelToken) {
        if !self.inner.persisted {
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
                                "cannot write the audit trail to the state store: events wait in \
                                 memory and are still on the standard output"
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
        && query.event.as_deref().is_none_or(|name| name == event.event)
        && query
            .since
            .is_none_or(|since| event.at_ms >= since.saturating_mul(1000))
}

/// Feeds the audit events to the trail. Installed once in the process, with
/// the rest of the `tracing` stack.
#[derive(Default)]
pub struct AuditLayer {
    /// A trail of its own instead of the process's: for tests.
    target: Option<Audit>,
}

impl AuditLayer {
    pub fn into(audit: Audit) -> Self {
        Self {
            target: Some(audit),
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for AuditLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() != TARGET {
            return;
        }
        let current;
        let audit = match &self.target {
            Some(audit) => audit,
            None => {
                current = CURRENT.read().unwrap_or_else(|e| e.into_inner()).clone();
                match &current {
                    Some(audit) => audit,
                    None => return,
                }
            }
        };
        let mut fields = Fields::default();
        event.record(&mut fields);
        let mut detail = fields.0;
        let mut take = |name: &str| match detail.remove(name) {
            Some(Value::String(value)) => Some(value),
            Some(other) => Some(other.to_string()),
            None => None,
        };
        let Some(name) = take("event") else { return };
        let at_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|at| at.as_millis() as u64)
            .unwrap_or_default();
        let (sub, username, session, database) = (
            take("sub"),
            take("username"),
            take("session"),
            take("database"),
        );
        audit.record(AuditEvent {
            at_ms,
            instance: audit.inner.instance.clone(),
            event: name,
            sub,
            username,
            session,
            database,
            detail,
        });
    }
}

/// The fields of one event, as JSON values.
#[derive(Default)]
struct Fields(Map<String, Value>);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        // `%value` fields come here too: their `Debug` is their `Display`.
        self.0
            .insert(field.name().to_owned(), format!("{value:?}").into());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.0.insert(field.name().to_owned(), value.into());
    }
}

#[producer]
pub async fn create_audit(
    store: Store,
    sessions: Sessions,
    settings: PgateSettings,
) -> Result<Audit, BootError> {
    let audit = Audit::new(
        store,
        settings.audit.store,
        settings.audit.retention(),
        sessions.instance(),
    );
    audit.install();
    Ok(audit)
}

#[cfg(test)]
mod tests {
    use r2e::r2e_tracing::tracing_subscriber::Registry;
    use r2e::r2e_tracing::tracing_subscriber::layer::SubscriberExt;

    use super::*;

    fn trail() -> (Audit, impl tracing::Subscriber) {
        let audit = Audit::new(Store::memory(), true, None, "i-1");
        let subscriber = Registry::default().with(AuditLayer::into(audit.clone()));
        (audit, subscriber)
    }

    #[tokio::test]
    async fn audit_events_are_kept_with_their_fields() {
        let (audit, subscriber) = trail();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                target: TARGET,
                event = "pg_session_end",
                sub = "s-1",
                username = %"alice",
                session = "abcd",
                database = "app",
                role = "app_ro",
                bytes_from_client = 12u64,
                truncated = false,
                missing = None::<&str>,
                "pg session closed"
            );
            // Not an audit event: another target.
            tracing::info!(event = "noise", "something else");
            // Not one either: it does not say what happened.
            tracing::info!(target: TARGET, sub = "s-1", "no event name");
        });

        let events = audit.search(&AuditQuery::default()).await.unwrap();
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.event, "pg_session_end");
        assert_eq!(event.instance, "i-1");
        assert_eq!(event.sub.as_deref(), Some("s-1"));
        assert_eq!(event.username.as_deref(), Some("alice"));
        assert_eq!(event.session.as_deref(), Some("abcd"));
        assert_eq!(event.database.as_deref(), Some("app"));
        assert!(event.at_ms > 0);
        assert_eq!(event.detail["role"], "app_ro");
        assert_eq!(event.detail["bytes_from_client"], 12);
        assert_eq!(event.detail["truncated"], false);
        assert_eq!(event.detail["message"], "pg session closed");
        assert!(!event.detail.contains_key("missing"));
        assert!(!event.detail.contains_key("sub"));
    }

    #[tokio::test]
    async fn a_search_narrows_and_returns_the_most_recent_first() {
        let (audit, subscriber) = trail();
        tracing::subscriber::with_default(subscriber, || {
            for (event, user, database) in [
                ("cert_issued", "alice", None),
                ("pg_session_start", "alice", Some("app")),
                ("pg_session_start", "bob", Some("app")),
                ("pg_session_end", "alice", Some("app")),
            ] {
                tracing::info!(target: TARGET, event, username = user, database, "x");
            }
        });
        let search = |query: AuditQuery| {
            let audit = audit.clone();
            async move {
                let events = audit.search(&query).await.unwrap();
                events
                    .into_iter()
                    .map(|e| format!("{} {}", e.event, e.username.unwrap()))
                    .collect::<Vec<_>>()
            }
        };

        let user = Some("alice".to_owned());
        let alice = search(AuditQuery {
            user: user.clone(),
            ..AuditQuery::default()
        })
        .await;
        assert_eq!(
            alice,
            ["pg_session_end alice", "pg_session_start alice", "cert_issued alice"]
        );
        let started = search(AuditQuery {
            event: Some("pg_session_start".to_owned()),
            database: Some("app".to_owned()),
            ..AuditQuery::default()
        })
        .await;
        assert_eq!(started, ["pg_session_start bob", "pg_session_start alice"]);
        let last = search(AuditQuery {
            user,
            limit: Some(1),
            ..AuditQuery::default()
        })
        .await;
        assert_eq!(last, ["pg_session_end alice"]);
        let later = search(AuditQuery {
            since: Some(u64::MAX / 1000),
            ..AuditQuery::default()
        })
        .await;
        assert!(later.is_empty());
    }

    #[tokio::test]
    async fn memory_keeps_the_last_events_only() {
        let (audit, subscriber) = trail();
        tracing::subscriber::with_default(subscriber, || {
            for n in 0..RECENT_MAX + 5 {
                tracing::info!(target: TARGET, event = "cert_issued", n, "x");
            }
        });
        let events = audit
            .search(&AuditQuery {
                limit: Some(MAX_LIMIT),
                ..AuditQuery::default()
            })
            .await
            .unwrap();
        assert_eq!(events.len(), RECENT_MAX);
        assert_eq!(events[0].detail["n"], RECENT_MAX + 4);
        assert_eq!(events.last().unwrap().detail["n"], 5);
    }
}
