use super::{format_otlp_logs, format_splunk_hec};
use serde_json::Value;
use std::time::Duration;

use crate::metrics::METRICS;
use pyle_common::api::AuditEvent;
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::mpsc;

const MAX_HTTP_ATTEMPTS: usize = 3;

pub(super) enum HttpMode {
    JsonArray,
    SplunkHec { source: String, sourcetype: String },
    Otlp { service_name: String },
}

pub(super) struct HttpSink {
    http: reqwest::Client,
    url: SecretString,
    auth_header: String,
    auth_token: Option<SecretString>,
    mode: HttpMode,
}

impl HttpSink {
    pub(super) fn new(
        url: SecretString,
        auth_header: String,
        auth_token: Option<SecretString>,
        mode: HttpMode,
        timeout_secs: u64,
    ) -> Result<Self, String> {
        crate::config::validate_https_url("pyle.audit.siem.url", url.expose_secret())?;
        let http = crate::outbound::client(Duration::from_secs(timeout_secs.max(1)))
            .map_err(|e| format!("SIEM HTTP client: {e}"))?;
        Ok(Self {
            http,
            url,
            auth_header,
            auth_token,
            mode,
        })
    }

    pub(super) async fn run(
        self,
        mut rx: mpsc::Receiver<AuditEvent>,
        batch_size: usize,
        flush_interval_secs: u64,
    ) {
        let batch_size = batch_size.clamp(1, 1000);
        let mut buf = Vec::with_capacity(batch_size);
        let mut ticker = tokio::time::interval(Duration::from_secs(flush_interval_secs.max(1)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                item = rx.recv() => {
                    let Some(event) = item else { break };
                    buf.push(event);
                    if buf.len() < batch_size {
                        continue;
                    }
                }
                _ = ticker.tick() => {}
            }
            self.flush(&buf).await;
            buf.clear();
        }
        self.flush(&buf).await;
    }

    async fn flush(&self, buf: &[AuditEvent]) {
        if buf.is_empty() {
            return;
        }
        let body = bytes::Bytes::from(match &self.mode {
            HttpMode::JsonArray => serde_json::to_vec(buf).unwrap_or_default(),
            HttpMode::SplunkHec { source, sourcetype } => {
                format_splunk_hec(source, sourcetype, buf).into_bytes()
            }
            HttpMode::Otlp { service_name } => {
                serde_json::to_vec(&format_otlp_logs(service_name, buf)).unwrap_or_default()
            }
        });

        for attempt in 0..MAX_HTTP_ATTEMPTS {
            let mut req = self
                .http
                .post(self.url.expose_secret())
                .header("content-type", "application/json")
                .body(body.clone());
            if let Some(token) = &self.auth_token {
                req = req.header(self.auth_header.as_str(), token.expose_secret());
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    if matches!(self.mode, HttpMode::Otlp { .. })
                        && let Ok(payload) = resp.json::<Value>().await
                        && let Some(rejected) = payload
                            .pointer("/partialSuccess/rejectedLogRecords")
                            .and_then(|v| {
                                v.as_u64()
                                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                            })
                        && rejected > 0
                    {
                        tracing::warn!(
                            rejected,
                            "OTLP collector reported partialSuccess rejections"
                        );
                        METRICS.audit_dropped.inc_by(rejected);
                    }
                    return;
                }
                Ok(resp) if resp.status().is_client_error() && resp.status().as_u16() != 429 => {
                    tracing::warn!(
                        status = resp.status().as_u16(),
                        count = buf.len(),
                        "SIEM HTTP export rejected"
                    );
                    break;
                }
                _ if attempt + 1 < MAX_HTTP_ATTEMPTS => {
                    tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                }
                Ok(resp) => {
                    tracing::warn!(
                        status = resp.status().as_u16(),
                        count = buf.len(),
                        "SIEM HTTP export failed after retries"
                    );
                }
                Err(err) => {
                    tracing::warn!(error = %err.without_url(), count = buf.len(), "SIEM HTTP export failed after retries");
                }
            }
        }
        METRICS.audit_dropped.inc_by(buf.len() as u64);
    }
}
