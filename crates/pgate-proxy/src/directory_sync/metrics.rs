//! What the follow-up of a directory exposes on `/metrics`.

use std::sync::LazyLock;

use r2e::r2e_prometheus::prometheus::core::Collector;
use r2e::r2e_prometheus::prometheus::{Error as PrometheusError, IntCounter, IntGauge, Opts};


pub(super) struct Metrics {
    pub(super) up: IntGauge,
    pub(super) failures: IntCounter,
    pub(super) last_success: IntGauge,
}

pub(super) static METRICS: LazyLock<Metrics> = LazyLock::new(|| {
    // The plugin's namespace only covers its own HTTP metrics.
    let opts = |name: &str, help: &str| Opts::new(name, help).namespace("pgate");
    let metrics = Metrics {
        up: IntGauge::with_opts(opts(
            "directory_sync_up",
            "0 when the last directory synchronization cycle of this instance failed, 1 otherwise.",
        ))
        .expect("valid metric"),
        failures: IntCounter::with_opts(opts(
            "directory_sync_failures_total",
            "Directory synchronization cycles that could not be completed.",
        ))
        .expect("valid metric"),
        last_success: IntGauge::with_opts(opts(
            "directory_sync_last_success_timestamp_seconds",
            "End of the last complete directory synchronization cycle of this instance; 0: none yet.",
        ))
        .expect("valid metric"),
    };
    metrics.up.set(1);
    metrics
});

/// Puts the `pgate_directory_sync_*` metrics on the `/metrics` endpoint. Only
/// done when a directory is asked: a gauge saying "up" would lie otherwise.
pub(super) fn expose_metrics() {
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
            Err(error) => tracing::warn!(%error, "cannot expose a directory synchronization metric"),
        }
    }
}
