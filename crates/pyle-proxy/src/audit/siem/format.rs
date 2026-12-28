use pyle_common::api::AuditEvent;
use serde_json::{Value, json};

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
