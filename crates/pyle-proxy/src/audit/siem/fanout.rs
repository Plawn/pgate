use super::SiemSinkConfig;
use super::http::{HttpMode, build_http, run_http_batch};
use super::syslog::{build_syslog_tls, run_syslog_tls};
use secrecy::ExposeSecret;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pyle_common::api::AuditEvent;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::config::validate_https_url;
use crate::metrics::METRICS;

const CHANNEL_CAPACITY: usize = 4096;

/// Non-blocking fanout to all configured SIEM sinks, with graceful drain on shutdown.
#[derive(Clone, Default)]
pub struct SiemFanout {
    senders: Arc<Mutex<Vec<mpsc::Sender<AuditEvent>>>>,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl SiemFanout {
    /// Validates and spawns background exporter tasks for each configured sink.
    pub fn start(configs: &[SiemSinkConfig]) -> Result<Self, String> {
        let mut senders = Vec::with_capacity(configs.len());
        let mut tasks = Vec::with_capacity(configs.len());
        for cfg in configs {
            let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
            let handle = match cfg.clone() {
                SiemSinkConfig::HttpBatch {
                    url,
                    auth_header,
                    auth_token,
                    batch_size,
                    flush_interval_secs,
                    timeout_secs,
                } => {
                    validate_https_url("pyle.audit.siem.url", url.expose_secret())?;
                    let http = build_http(timeout_secs)?;
                    tokio::spawn(run_http_batch(
                        rx,
                        http,
                        url,
                        auth_header,
                        auth_token,
                        batch_size.clamp(1, 1000),
                        Duration::from_secs(flush_interval_secs.max(1)),
                        HttpMode::JsonArray,
                    ))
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
                    validate_https_url("pyle.audit.siem.url", url.expose_secret())?;
                    let http = build_http(timeout_secs)?;
                    tokio::spawn(run_http_batch(
                        rx,
                        http,
                        url,
                        "Authorization".into(),
                        Some(format!("Splunk {}", token.expose_secret()).into()),
                        batch_size.clamp(1, 1000),
                        Duration::from_secs(flush_interval_secs.max(1)),
                        HttpMode::SplunkHec { source, sourcetype },
                    ))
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
                    validate_https_url("pyle.audit.siem.url", url.expose_secret())?;
                    let http = build_http(timeout_secs)?;
                    tokio::spawn(run_http_batch(
                        rx,
                        http,
                        url,
                        auth_header,
                        auth_token,
                        batch_size.clamp(1, 1000),
                        Duration::from_secs(flush_interval_secs.max(1)),
                        HttpMode::Otlp { service_name },
                    ))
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
            senders.push(tx);
            tasks.push(handle);
        }
        Ok(Self {
            senders: Arc::new(Mutex::new(senders)),
            tasks: Arc::new(Mutex::new(tasks)),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.senders
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    /// Best-effort non-blocking dispatch to every configured sink.
    pub fn send(&self, event: &AuditEvent) {
        let senders = self.senders.lock().unwrap_or_else(|e| e.into_inner());
        for tx in senders.iter() {
            if tx.try_send(event.clone()).is_err() {
                METRICS.audit_dropped.inc();
            }
        }
    }

    /// Closes all sink channels and waits (up to 5 seconds) for in-flight
    /// batches to finish flushing during graceful shutdown.
    pub async fn shutdown(&self) {
        self.senders
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let handles: Vec<JoinHandle<()>> = self
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            for h in handles {
                let _ = h.await;
            }
        })
        .await;
    }
}
