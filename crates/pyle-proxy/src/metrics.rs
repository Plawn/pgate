//! What `pyled` says about itself on `/metrics`, next to the HTTP metrics
//! of the control API.
//!
//! Labels only take values the configuration bounds (a database of
//! `pyle.databases`, a refusal reason of the code): never what a client
//! typed.

use std::sync::{LazyLock, RwLock};

use r2e::r2e_prometheus::prometheus::core::{Collector, Desc};
use r2e::r2e_prometheus::prometheus::proto::MetricFamily;
use r2e::r2e_prometheus::prometheus::{
    Error as PrometheusError, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec,
    IntGauge, IntGaugeVec, Opts,
};

use crate::locks::Locks;

pub struct Metrics {
    pub readiness_checks: IntCounterVec,
    pub db_active: IntGaugeVec,
    pub db_opened: IntCounterVec,
    /// Sessions being relayed, by database.
    pub sessions_active: IntGaugeVec,
    /// Sessions opened, by database.
    pub connections_accepted: IntCounterVec,
    /// Connections refused on the PostgreSQL port, by reason.
    pub connections_refused: IntCounterVec,
    /// From the TCP accept to the verified client certificate.
    pub handshake: Histogram,
    /// Reaching the target and logging in, by database and outcome.
    pub upstream_connect: HistogramVec,
    pub certs_issued: IntCounter,
    pub certs_refused: IntCounterVec,
    /// Audit events that never reached the state store.
    pub audit_spool_bytes: IntGauge,
    pub audit_spool_batches: IntGauge,
    pub audit_spool_lag: IntGauge,
    pub audit_spool_errors: IntCounter,
    pub audit_spool_full: IntCounter,
    pub audit_dropped: IntCounter,
    /// Statements missing from session recordings, by reason.
    pub recording_dropped: IntCounterVec,
    /// Recorded sessions that stopped being followed before their end.
    pub recording_unfollowed: IntCounter,
    /// Segments of recordings written to the archive, and their size.
    pub recording_segments: IntCounter,
    pub recording_bytes: IntCounter,
    locks_active: IntGauge,
}

/// The plugin's namespace only covers its own HTTP metrics.
fn opts(name: &str, help: &str) -> Opts {
    Opts::new(name, help).namespace("pyle")
}

fn histogram(name: &str, help: &str) -> HistogramOpts {
    // A TLS handshake on a LAN to a target that takes its connect timeout.
    HistogramOpts::new(name, help)
        .namespace("pyle")
        .buckets(vec![
            0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
        ])
}

pub static METRICS: LazyLock<Metrics> = LazyLock::new(|| Metrics {
    readiness_checks: IntCounterVec::new(
        opts(
            "readiness_checks_total",
            "Uncached readiness checks by dependency and outcome.",
        ),
        &["dependency", "outcome"],
    )
    .expect("valid metric"),
    db_active: IntGaugeVec::new(
        opts("db_sessions_active", "Active sessions or HTTP requests"),
        &["database", "engine", "protocol"],
    )
    .expect("valid metric"),
    db_opened: IntCounterVec::new(
        opts(
            "db_sessions_opened_total",
            "Authenticated sessions or HTTP requests",
        ),
        &["database", "engine", "protocol"],
    )
    .expect("valid metric"),
    sessions_active: IntGaugeVec::new(
        opts(
            "pg_sessions_active",
            "PostgreSQL sessions this instance is relaying.",
        ),
        &["database"],
    )
    .expect("valid metric"),
    connections_accepted: IntCounterVec::new(
        opts(
            "pg_connections_accepted_total",
            "PostgreSQL sessions opened on a target database.",
        ),
        &["database"],
    )
    .expect("valid metric"),
    connections_refused: IntCounterVec::new(
        opts(
            "pg_connections_refused_total",
            "Connections refused on the PostgreSQL port, by reason.",
        ),
        &["reason"],
    )
    .expect("valid metric"),
    handshake: Histogram::with_opts(histogram(
        "pg_handshake_duration_seconds",
        "From the TCP accept to an authenticated client: TLS, startup message, certificate.",
    ))
    .expect("valid metric"),
    upstream_connect: HistogramVec::new(
        histogram(
            "pg_upstream_connect_duration_seconds",
            "Reaching the target database and logging in to it.",
        ),
        &["database", "outcome"],
    )
    .expect("valid metric"),
    certs_issued: IntCounter::with_opts(opts("certs_issued_total", "Client certificates issued."))
        .expect("valid metric"),
    certs_refused: IntCounterVec::new(
        opts(
            "certs_refused_total",
            "Certificate requests refused, by reason.",
        ),
        &["reason"],
    )
    .expect("valid metric"),
    audit_spool_bytes: IntGauge::with_opts(opts(
        "audit_spool_bytes",
        "Bytes of queued audit batches.",
    ))
    .expect("valid metric"),
    audit_spool_batches: IntGauge::with_opts(opts(
        "audit_spool_batches",
        "Queued audit batches awaiting the state store.",
    ))
    .expect("valid metric"),
    audit_spool_lag: IntGauge::with_opts(opts(
        "audit_spool_lag_seconds",
        "Seconds since the first queued event during delivery.",
    ))
    .expect("valid metric"),
    audit_spool_errors: IntCounter::with_opts(opts(
        "audit_spool_errors_total",
        "Failed or interrupted spool operations.",
    ))
    .expect("valid metric"),
    audit_spool_full: IntCounter::with_opts(opts(
        "audit_spool_full_total",
        "Audit batch writes exceeding the disk or batch limit.",
    ))
    .expect("valid metric"),
    audit_dropped: IntCounter::with_opts(opts(
        "audit_dropped_total",
        "Audit events dropped before reaching the state store (they are in the logs).",
    ))
    .expect("valid metric"),
    recording_dropped: IntCounterVec::new(
        opts(
            "recording_dropped_total",
            "Statements missing from session recordings, by reason.",
        ),
        &["reason"],
    )
    .expect("valid metric"),
    recording_unfollowed: IntCounter::with_opts(opts(
        "recording_unfollowed_total",
        "Recorded sessions that stopped being followed before their end.",
    ))
    .expect("valid metric"),
    recording_segments: IntCounter::with_opts(opts(
        "recording_segments_total",
        "Segments of session recordings written to the archive.",
    ))
    .expect("valid metric"),
    recording_bytes: IntCounter::with_opts(opts(
        "recording_bytes_total",
        "Bytes of session recordings written to the archive, compressed.",
    ))
    .expect("valid metric"),
    locks_active: IntGauge::with_opts(opts("locks_active", "Identity locks in force."))
        .expect("valid metric"),
});

/// The locks counted by `pyle_locks_active`: the ones of the last `pyled`
/// started in this process.
static WATCHED: RwLock<Option<Locks>> = RwLock::new(None);

/// Counted when scraped: a lock ends by itself, at its expiry.
struct LocksActive;

impl Collector for LocksActive {
    fn desc(&self) -> Vec<&Desc> {
        METRICS.locks_active.desc()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let watched = WATCHED.read().unwrap_or_else(|e| e.into_inner());
        if let Some(locks) = watched.as_ref() {
            METRICS.locks_active.set(locks.list().len() as i64);
        }
        METRICS.locks_active.collect()
    }
}

/// Puts the `pyle_*` metrics on the `/metrics` endpoint.
pub fn expose(locks: &Locks) {
    *WATCHED.write().unwrap_or_else(|e| e.into_inner()) = Some(locks.clone());
    let metrics = &*METRICS;
    let collectors: [Box<dyn Collector>; 21] = [
        Box::new(metrics.readiness_checks.clone()),
        Box::new(metrics.db_active.clone()),
        Box::new(metrics.db_opened.clone()),
        Box::new(metrics.sessions_active.clone()),
        Box::new(metrics.connections_accepted.clone()),
        Box::new(metrics.connections_refused.clone()),
        Box::new(metrics.handshake.clone()),
        Box::new(metrics.upstream_connect.clone()),
        Box::new(metrics.certs_issued.clone()),
        Box::new(metrics.certs_refused.clone()),
        Box::new(metrics.audit_spool_bytes.clone()),
        Box::new(metrics.audit_spool_batches.clone()),
        Box::new(metrics.audit_spool_lag.clone()),
        Box::new(metrics.audit_spool_errors.clone()),
        Box::new(metrics.audit_spool_full.clone()),
        Box::new(metrics.audit_dropped.clone()),
        Box::new(metrics.recording_dropped.clone()),
        Box::new(metrics.recording_unfollowed.clone()),
        Box::new(metrics.recording_segments.clone()),
        Box::new(metrics.recording_bytes.clone()),
        Box::new(LocksActive),
    ];
    for collector in collectors {
        match r2e::r2e_prometheus::registry().register(collector) {
            // The registry belongs to the process: a second serve cycle
            // finds them there.
            Ok(()) | Err(PrometheusError::AlreadyReg) => {}
            Err(error) => tracing::warn!(%error, "cannot expose a metric"),
        }
    }
}

/// One relayed session in `pyle_pg_sessions_active`, for as long as it lives.
pub struct ActiveSession(IntGauge);

impl ActiveSession {
    pub fn open(database: &str) -> Self {
        METRICS
            .connections_accepted
            .with_label_values(&[database])
            .inc();
        let gauge = METRICS.sessions_active.with_label_values(&[database]);
        gauge.inc();
        Self(gauge)
    }
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.0.dec();
    }
}

pub fn connection_refused(reason: &str) {
    METRICS
        .connections_refused
        .with_label_values(&[reason])
        .inc();
}

pub fn opened(db: &str, engine: &str, protocol: &str) -> ActiveSession {
    let labels = &[db, engine, protocol];
    METRICS.db_opened.with_label_values(labels).inc();
    let g = METRICS.db_active.with_label_values(labels);
    g.inc();
    ActiveSession(g)
}
