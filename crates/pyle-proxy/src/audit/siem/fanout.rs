use super::SiemSinkConfig;
use super::http::{HttpMode, HttpSink};
use super::syslog::{build_syslog_tls, run_syslog_tls};
use secrecy::ExposeSecret;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pyle_common::api::AuditEvent;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::metrics::METRICS;

const CHANNEL_CAPACITY: usize = 4096;

struct Worker {
    sender: mpsc::Sender<AuditEvent>,
    task: JoinHandle<()>,
}

/// Non-blocking fanout to all configured SIEM sinks, with graceful drain on shutdown.
#[derive(Clone, Default)]
pub struct SiemFanout {
    workers: Arc<Mutex<Vec<Worker>>>,
}

impl SiemFanout {
    /// Validates and spawns background exporter tasks for each configured sink.
    pub fn start(configs: &[SiemSinkConfig]) -> Result<Self, String> {
        let workers = configs
            .iter()
            .cloned()
            .map(Worker::start)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            workers: Arc::new(Mutex::new(workers)),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    /// Best-effort non-blocking dispatch to every configured sink.
    pub fn send(&self, event: &AuditEvent) {
        let workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        for worker in workers.iter() {
            if worker.sender.try_send(event.clone()).is_err() {
                METRICS.audit_dropped.inc();
            }
        }
    }

    /// Closes all sink channels and waits (up to 5 seconds) for in-flight
    /// batches to finish flushing during graceful shutdown.
    pub async fn shutdown(&self) {
        // Drop all senders before awaiting any worker so batches drain concurrently.
        let handles: Vec<_> = self
            .workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .map(|worker| worker.task)
            .collect();
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            for h in handles {
                let _ = h.await;
            }
        })
        .await;
    }
}

impl Worker {
    fn start(cfg: SiemSinkConfig) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let handle = match cfg {
            SiemSinkConfig::HttpBatch {
                url,
                auth_header,
                auth_token,
                batch_size,
                flush_interval_secs,
                timeout_secs,
            } => {
                let sink = HttpSink::new(
                    url,
                    auth_header,
                    auth_token,
                    HttpMode::JsonArray,
                    timeout_secs,
                )?;
                tokio::spawn(sink.run(rx, batch_size, flush_interval_secs))
            }
            SiemSinkConfig::SplunkHec {
                url,
                token,
                source,
                sourcetype,
                batch_size,
                flush_interval_secs,
                timeout_secs,
            } => {
                let sink = HttpSink::new(
                    url,
                    "Authorization".into(),
                    Some(format!("Splunk {}", token.expose_secret()).into()),
                    HttpMode::SplunkHec { source, sourcetype },
                    timeout_secs,
                )?;
                tokio::spawn(sink.run(rx, batch_size, flush_interval_secs))
            }
            SiemSinkConfig::Otlp {
                url,
                auth_header,
                auth_token,
                service_name,
                batch_size,
                flush_interval_secs,
                timeout_secs,
            } => {
                let sink = HttpSink::new(
                    url,
                    auth_header,
                    auth_token,
                    HttpMode::Otlp { service_name },
                    timeout_secs,
                )?;
                tokio::spawn(sink.run(rx, batch_size, flush_interval_secs))
            }
            SiemSinkConfig::SyslogTls {
                host,
                port,
                server_name,
                ca_cert,
                app_name,
                timeout_secs,
            } => {
                let tls = build_syslog_tls(&ca_cert)?;
                tokio::spawn(run_syslog_tls(
                    rx,
                    tls,
                    host,
                    port,
                    server_name,
                    app_name,
                    Duration::from_secs(timeout_secs.max(1)),
                ))
            }
        };
        Ok(Self {
            sender: tx,
            task: handle,
        })
    }
}
