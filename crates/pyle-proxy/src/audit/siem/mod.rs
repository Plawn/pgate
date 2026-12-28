//! Pluggable SIEM audit exporters:
//! - `http_batch`: batched JSON array (Datadog Logs API, Elastic, generic SIEM webhook)
//! - `splunk_hec`: native Splunk HTTP Event Collector NDJSON payload
//! - `otlp`: OpenTelemetry Logs HTTP/JSON (`/v1/logs`) with `partialSuccess` checking
//! - `syslog_tls`: RFC 5424 structured Syslog over TLS (RFC 6587 octet-counting framing)
//!
//! Each sink runs on its own bounded `mpsc` channel with bounded retries and clean
//! shutdown draining so SIEM outages never block SQL sessions.

mod config;
mod fanout;
mod format;
mod http;
mod syslog;

pub use config::SiemSinkConfig;
pub use fanout::SiemFanout;
pub use format::{format_otlp_logs, format_rfc5424, format_splunk_hec};

#[cfg(test)]
mod tests;
