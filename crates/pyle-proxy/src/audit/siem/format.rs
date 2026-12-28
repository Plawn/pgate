use pyle_common::api::AuditEvent;
use serde::Serialize;

/// Returns true for security refusal / lockout / quarantine events.
fn is_warning_event(name: &str) -> bool {
    name.ends_with("_refused")
        || name.ends_with("_locked")
        || name.ends_with("_quarantined")
        || name.ends_with("_revoked")
        || name.ends_with("_killed")
}

#[derive(Serialize)]
struct Splunk<'a> {
    time: f64,
    host: &'a str,
    source: &'a str,
    sourcetype: &'a str,
    event: &'a AuditEvent,
}

/// Formats events as newline-delimited Splunk HEC JSON objects.
pub fn format_splunk_hec(source: &str, sourcetype: &str, events: &[AuditEvent]) -> String {
    let mut out = String::new();
    for event in events {
        let line = Splunk {
            time: event.at_ms as f64 / 1000.0,
            host: &event.instance,
            source,
            sourcetype,
            event,
        };
        out.push_str(&serde_json::to_string(&line).expect("serializable audit event"));
        out.push('\n');
    }
    out
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StringValue<T> {
    string_value: T,
}

#[derive(Serialize)]
struct Attribute<'a> {
    key: &'static str,
    value: StringValue<&'a str>,
}

fn attribute<'a>(key: &'static str, value: &'a str) -> Attribute<'a> {
    Attribute {
        key,
        value: StringValue {
            string_value: value,
        },
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Record<'a> {
    time_unix_nano: String,
    severity_number: u8,
    severity_text: &'static str,
    body: StringValue<String>,
    attributes: Vec<Attribute<'a>>,
}

fn record(event: &AuditEvent) -> Record<'_> {
    let attributes = [
        ("pyle.event", Some(event.event.as_str())),
        ("pyle.instance", Some(event.instance.as_str())),
        ("enduser.id", event.sub.as_deref()),
        ("enduser.name", event.username.as_deref()),
        ("db.name", event.database.as_deref()),
        ("pyle.session", event.session.as_deref()),
    ]
    .into_iter()
    .filter_map(|(key, value)| value.map(|v| attribute(key, v)))
    .collect();
    let (severity_number, severity_text) = if is_warning_event(&event.event) {
        (13, "WARN")
    } else {
        (9, "INFO")
    };
    Record {
        time_unix_nano: (u128::from(event.at_ms) * 1_000_000).to_string(),
        severity_number,
        severity_text,
        attributes,
        body: StringValue {
            string_value: serde_json::to_string(event).expect("serializable audit event"),
        },
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Logs<'a> {
    resource_logs: [ResourceLogs<'a>; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceLogs<'a> {
    resource: Resource<'a>,
    scope_logs: [ScopeLogs<'a>; 1],
}

#[derive(Serialize)]
struct Resource<'a> {
    attributes: [Attribute<'a>; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScopeLogs<'a> {
    scope: Scope,
    log_records: Vec<Record<'a>>,
}

#[derive(Serialize)]
struct Scope {
    name: &'static str,
}

/// Formats a batch of audit events as an OpenTelemetry Logs JSON payload.
pub fn format_otlp_logs<'a>(
    service_name: &'a str,
    events: &'a [AuditEvent],
) -> impl Serialize + 'a {
    Logs {
        resource_logs: [ResourceLogs {
            resource: Resource {
                attributes: [attribute("service.name", service_name)],
            },
            scope_logs: [ScopeLogs {
                scope: Scope { name: "pyle.audit" },
                log_records: events.iter().map(record).collect(),
            }],
        }],
    }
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
    let body = serde_json::to_string(event).expect("serializable audit event");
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
