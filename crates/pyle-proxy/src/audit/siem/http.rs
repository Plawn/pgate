use super::{format_otlp_logs, format_splunk_hec};
use serde_json::Value;
use std::time::Duration;

use crate::metrics::METRICS;
use pyle_common::api::AuditEvent;
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::mpsc;

const MAX_HTTP_ATTEMPTS: usize = 3;

pub(super) fn build_http(timeout_secs: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("SIEM HTTP client: {e}"))
}

pub(super) enum HttpMode {
    JsonArray,
    SplunkHec { source: String, sourcetype: String },
    Otlp { service_name: String },
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_http_batch(
    mut rx: mpsc::Receiver<AuditEvent>,
    http: reqwest::Client,
    url: SecretString,
    auth_header: String,
    auth_token: Option<SecretString>,
    batch_size: usize,
    flush_interval: Duration,
    mode: HttpMode,
) {
    let mut buf = Vec::with_capacity(batch_size);
    let mut ticker = tokio::time::interval(flush_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            item = rx.recv() => {
                match item {
                    Some(ev) => {
                        buf.push(ev);
                        if buf.len() >= batch_size {
                            flush_http(&http, url.expose_secret(), &auth_header, auth_token.as_ref().map(ExposeSecret::expose_secret), &mode, &mut buf).await;
                        }
                    }
                    None => {
                        if !buf.is_empty() {
                            flush_http(&http, url.expose_secret(), &auth_header, auth_token.as_ref().map(ExposeSecret::expose_secret), &mode, &mut buf).await;
                        }
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                if !buf.is_empty() {
                    flush_http(&http, url.expose_secret(), &auth_header, auth_token.as_ref().map(ExposeSecret::expose_secret), &mode, &mut buf).await;
                }
            }
        }
    }
}

async fn flush_http(
    http: &reqwest::Client,
    url: &str,
    auth_header: &str,
    auth_token: Option<&str>,
    mode: &HttpMode,
    buf: &mut Vec<AuditEvent>,
) {
    let (content_type, body_bytes) = match mode {
        HttpMode::JsonArray => (
            "application/json",
            serde_json::to_vec(buf).unwrap_or_default(),
        ),
        HttpMode::SplunkHec { source, sourcetype } => (
            "application/json",
            format_splunk_hec(source, sourcetype, buf).into_bytes(),
        ),
        HttpMode::Otlp { service_name } => (
            "application/json",
            serde_json::to_vec(&format_otlp_logs(service_name, buf)).unwrap_or_default(),
        ),
    };

    for attempt in 0..MAX_HTTP_ATTEMPTS {
        let mut req = http
            .post(url)
            .header("content-type", content_type)
            .body(body_bytes.clone());
        if let Some(token) = auth_token {
            req = req.header(auth_header, token);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                if matches!(mode, HttpMode::Otlp { .. })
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
                buf.clear();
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
            Ok(resp) => {
                if attempt + 1 < MAX_HTTP_ATTEMPTS {
                    tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                    continue;
                }
                tracing::warn!(
                    status = resp.status().as_u16(),
                    count = buf.len(),
                    "SIEM HTTP export failed after retries"
                );
            }
            Err(err) => {
                if attempt + 1 < MAX_HTTP_ATTEMPTS {
                    tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                    continue;
                }
                tracing::warn!(error = %err.without_url(), count = buf.len(), "SIEM HTTP export failed after retries");
            }
        }
    }
    METRICS.audit_dropped.inc_by(buf.len() as u64);
    buf.clear();
}
