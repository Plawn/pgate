//! Pluggable SIEM audit exporters:
//! - `http_batch`: batched JSON array (Datadog Logs API, Elastic, generic SIEM webhook)
//! - `splunk_hec`: native Splunk HTTP Event Collector NDJSON payload
//! - `otlp`: OpenTelemetry Logs HTTP/JSON (`/v1/logs`) with `partialSuccess` checking
//! - `syslog_tls`: RFC 5424 structured Syslog over TLS (RFC 6587 octet-counting framing)
//!
//! Each sink runs on its own bounded `mpsc` channel with bounded retries and clean
//! shutdown draining so SIEM outages never block SQL sessions.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pyle_common::api::AuditEvent;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::config::validate_https_url;
use crate::metrics::METRICS;

const CHANNEL_CAPACITY: usize = 4096;
const MAX_HTTP_ATTEMPTS: usize = 3;

/// Configuration of one SIEM sink under `pyle.audit.siem`.
#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SiemSinkConfig {
    /// Batched JSON array HTTP exporter (Datadog Logs API, Elastic, custom webhook).
    HttpBatch {
        url: SecretString,
        #[serde(default = "default_auth_header")]
        auth_header: String,
        #[serde(default)]
        auth_token: Option<SecretString>,
        #[serde(default = "default_batch_size")]
        batch_size: usize,
        #[serde(default = "default_flush_secs")]
        flush_interval_secs: u64,
        #[serde(default = "default_timeout_secs")]
        timeout_secs: u64,
    },
    /// Native Splunk HTTP Event Collector exporter (`Authorization: Splunk <token>`).
    SplunkHec {
        url: SecretString,
        token: SecretString,
        #[serde(default = "default_service_name")]
        source: String,
        #[serde(default = "default_splunk_sourcetype")]
        sourcetype: String,
        #[serde(default = "default_batch_size")]
        batch_size: usize,
        #[serde(default = "default_flush_secs")]
        flush_interval_secs: u64,
        #[serde(default = "default_timeout_secs")]
        timeout_secs: u64,
    },
    /// OpenTelemetry Logs HTTP/JSON exporter (`/v1/logs`).
    Otlp {
        url: SecretString,
        #[serde(default = "default_auth_header")]
        auth_header: String,
        #[serde(default)]
        auth_token: Option<SecretString>,
        #[serde(default = "default_service_name")]
        service_name: String,
        #[serde(default = "default_batch_size")]
        batch_size: usize,
        #[serde(default = "default_flush_secs")]
        flush_interval_secs: u64,
        #[serde(default = "default_timeout_secs")]
        timeout_secs: u64,
    },
    /// RFC 5424 structured Syslog over TLS (octet-counting framing, RFC 6587).
    SyslogTls {
        host: String,
        #[serde(default = "default_syslog_port")]
        port: u16,
        /// Optional TLS SNI hostname (defaults to `host`).
        #[serde(default)]
        server_name: Option<String>,
        /// Required CA PEM (path or inline) for verifying the syslog TLS server.
        ca_cert: String,
        #[serde(default = "default_service_name")]
        app_name: String,
        #[serde(default = "default_timeout_secs")]
        timeout_secs: u64,
    },
}

fn default_auth_header() -> String {
    "Authorization".into()
}
fn default_batch_size() -> usize {
    100
}
fn default_flush_secs() -> u64 {
    2
}
fn default_timeout_secs() -> u64 {
    5
}
fn default_service_name() -> String {
    "pyled".into()
}
fn default_splunk_sourcetype() -> String {
    "_json".into()
}
fn default_syslog_port() -> u16 {
    6514
}

impl std::fmt::Debug for SiemSinkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HttpBatch { url, .. } => f
                .debug_struct("HttpBatch")
                .field("url", url)
                .finish_non_exhaustive(),
            Self::SplunkHec { url, .. } => f
                .debug_struct("SplunkHec")
                .field("url", url)
                .finish_non_exhaustive(),
            Self::Otlp { url, .. } => f
                .debug_struct("Otlp")
                .field("url", url)
                .finish_non_exhaustive(),
            Self::SyslogTls { host, port, .. } => f
                .debug_struct("SyslogTls")
                .field("host", host)
                .field("port", port)
                .finish_non_exhaustive(),
        }
    }
}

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

fn build_http(timeout_secs: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("SIEM HTTP client: {e}"))
}

fn build_syslog_tls(ca_cert: &str) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls::RootCertStore;
    use rustls::pki_types::{CertificateDer, pem::PemObject};

    let pem = crate::pem_source::read(ca_cert, "SIEM syslog CA certificate")?;
    let mut roots = RootCertStore::empty();
    let mut added = 0usize;
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = cert.map_err(|e| format!("SIEM syslog CA: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| format!("SIEM syslog CA root: {e}"))?;
        added += 1;
    }
    if added == 0 {
        return Err("SIEM syslog ca_cert contains no certificates".into());
    }
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

enum HttpMode {
    JsonArray,
    SplunkHec { source: String, sourcetype: String },
    Otlp { service_name: String },
}

#[allow(clippy::too_many_arguments)]
async fn run_http_batch(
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

/// Returns true for security refusal / lockout / quarantine events.
fn is_warning_event(name: &str) -> bool {
    name.ends_with("_refused")
        || name.ends_with("_locked")
        || name.ends_with("_quarantined")
        || name.ends_with("_revoked")
        || name.ends_with("_killed")
}

/// Formats events as newline-delimited Splunk HEC JSON objects.
pub fn format_splunk_hec(source: &str, sourcetype: &str, events: &[AuditEvent]) -> String {
    let mut out = String::new();
    for ev in events {
        let time_secs = (ev.at_ms as f64) / 1000.0;
        let line = json!({
            "time": time_secs,
            "host": ev.instance,
            "source": source,
            "sourcetype": sourcetype,
            "event": ev,
        });
        if let Ok(s) = serde_json::to_string(&line) {
            out.push_str(&s);
            out.push('\n');
        }
    }
    out
}

/// Formats a batch of [`AuditEvent`]s as an OpenTelemetry Logs JSON payload (`/v1/logs`).
pub fn format_otlp_logs(service_name: &str, events: &[AuditEvent]) -> Value {
    let records: Vec<Value> = events
        .iter()
        .map(|ev| {
            let mut attrs = vec![
                json!({"key": "pyle.event", "value": {"stringValue": ev.event}}),
                json!({"key": "pyle.instance", "value": {"stringValue": ev.instance}}),
            ];
            if let Some(sub) = &ev.sub {
                attrs.push(json!({"key": "enduser.id", "value": {"stringValue": sub}}));
            }
            if let Some(user) = &ev.username {
                attrs.push(json!({"key": "enduser.name", "value": {"stringValue": user}}));
            }
            if let Some(db) = &ev.database {
                attrs.push(json!({"key": "db.name", "value": {"stringValue": db}}));
            }
            if let Some(sess) = &ev.session {
                attrs.push(json!({"key": "pyle.session", "value": {"stringValue": sess}}));
            }
            let time_ns = (u128::from(ev.at_ms) * 1_000_000).to_string();
            let (sev_num, sev_text) = if is_warning_event(&ev.event) {
                (13, "WARN")
            } else {
                (9, "INFO")
            };
            json!({
                "timeUnixNano": time_ns,
                "severityNumber": sev_num,
                "severityText": sev_text,
                "body": {"stringValue": serde_json::to_string(ev).unwrap_or_default()},
                "attributes": attrs,
            })
        })
        .collect();
    json!({
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": service_name}}
                ]
            },
            "scopeLogs": [{
                "scope": {"name": "pyle.audit"},
                "logRecords": records
            }]
        }]
    })
}

/// Formats one [`AuditEvent`] as an RFC 5424 Syslog message (facility local0 = 16;
/// severity 4 WARN => PRI 132, severity 6 INFO => PRI 134), framed with RFC 6587.
pub fn format_rfc5424(app_name: &str, event: &AuditEvent) -> String {
    let pri = if is_warning_event(&event.event) {
        132
    } else {
        134
    };
    let secs = (event.at_ms / 1000) as i64;
    let millis = (event.at_ms % 1000) as u32;
    let ts = time::OffsetDateTime::from_unix_timestamp(secs)
        .ok()
        .map(|dt| {
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
                dt.year(),
                u8::from(dt.month()),
                dt.day(),
                dt.hour(),
                dt.minute(),
                dt.second(),
                millis
            )
        })
        .unwrap_or_else(|| "-".into());
    // RFC 5424 field length caps: HOSTNAME <= 255, APP-NAME <= 48, MSGID <= 32.
    let host = sanitize_sd(&event.instance, 255);
    let app = sanitize_sd(app_name, 48);
    let msg_id = sanitize_sd(&event.event, 32);
    let body = serde_json::to_string(event).unwrap_or_default();
    let line = format!("<{pri}>1 {ts} {host} {app} - {msg_id} - {body}");
    format!("{} {line}", line.len())
}

fn sanitize_sd(s: &str, max_len: usize) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        "-".into()
    } else {
        cleaned
    }
}

async fn run_syslog_tls(
    mut rx: mpsc::Receiver<AuditEvent>,
    tls: Arc<rustls::ClientConfig>,
    host: String,
    port: u16,
    server_name: Option<String>,
    app_name: String,
    timeout: Duration,
) {
    let connector = tokio_rustls::TlsConnector::from(tls);
    let sni_str = server_name.unwrap_or_else(|| host.clone());
    let Ok(sni) = rustls::pki_types::ServerName::try_from(sni_str) else {
        tracing::error!(host, "invalid SIEM syslog server_name");
        return;
    };

    let mut stream: Option<tokio_rustls::client::TlsStream<TcpStream>> = None;
    while let Some(ev) = rx.recv().await {
        let frame = format_rfc5424(&app_name, &ev);
        if stream.is_none() {
            match tokio::time::timeout(timeout, async {
                let tcp = TcpStream::connect((host.as_str(), port)).await?;
                connector.connect(sni.clone(), tcp).await
            })
            .await
            {
                Ok(Ok(s)) => stream = Some(s),
                _ => {
                    METRICS.audit_dropped.inc();
                    continue;
                }
            }
        }
        if let Some(s) = stream.as_mut() {
            match tokio::time::timeout(timeout, s.write_all(frame.as_bytes())).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "SIEM syslog TLS write failed; reconnecting");
                    METRICS.audit_dropped.inc();
                    stream = None;
                }
                Err(_) => {
                    tracing::warn!("SIEM syslog TLS write timed out; reconnecting");
                    METRICS.audit_dropped.inc();
                    stream = None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Map;

    fn sample_event(name: &str) -> AuditEvent {
        AuditEvent {
            at_ms: 1_700_000_000_123,
            instance: "pyled-1".into(),
            event: name.into(),
            sub: Some("sub-alice".into()),
            username: Some("alice".into()),
            session: Some("sess-1".into()),
            database: Some("prod".into()),
            detail: Map::new(),
        }
    }

    #[test]
    fn formats_rfc5424_splunk_hec_and_otlp_with_severity() {
        let info = sample_event("session_opened");
        let warn = sample_event("device_quarantined");

        assert!(format_rfc5424("pyled", &info).contains("<134>1 "));
        assert!(format_rfc5424("pyled", &warn).contains("<132>1 "));

        let hec = format_splunk_hec("pyled", "_json", std::slice::from_ref(&info));
        let parsed: Value = serde_json::from_str(hec.trim()).unwrap();
        assert_eq!(parsed["source"], "pyled");
        assert_eq!(parsed["event"]["sub"], "sub-alice");

        let otlp = format_otlp_logs("pyled", &[info, warn]);
        assert_eq!(
            otlp.pointer("/resourceLogs/0/scopeLogs/0/logRecords/0/severityText")
                .and_then(Value::as_str),
            Some("INFO")
        );
        assert_eq!(
            otlp.pointer("/resourceLogs/0/scopeLogs/0/logRecords/1/severityText")
                .and_then(Value::as_str),
            Some("WARN")
        );
    }
}
