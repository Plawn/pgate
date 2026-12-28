use secrecy::SecretString;
use serde::Deserialize;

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
