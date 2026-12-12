//! How locks, sessions and audit events are printed.

use pgate_common::api::AuditEvent;

use super::*;

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

pub(super) fn display_name(lock: &LockInfo) -> &str {
    lock.username.as_deref().unwrap_or(&lock.sub)
}

pub(super) fn ago(at: u64, now: u64) -> String {
    format!("{} ago", human_duration(now.saturating_sub(at)))
}

/// `2026-12-03 14:02:11Z`.
pub(super) fn utc(at_ms: u64) -> String {
    let secs = (at_ms / 1000) as i64;
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(at) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z",
            at.year(),
            u8::from(at.month()),
            at.day(),
            at.hour(),
            at.minute(),
            at.second()
        ),
        Err(_) => secs.to_string(),
    }
}

/// Newest first, as pgated answers.
pub(super) fn audit_table(events: &[AuditEvent]) -> String {
    if events.is_empty() {
        return "No audit event matches.\n".to_owned();
    }
    let or_dash = |value: &Option<String>| value.clone().unwrap_or_else(|| "-".to_owned());
    let rows = events
        .iter()
        .map(|event| {
            let detail = event
                .detail
                .iter()
                // The sentence of the log line: the event says it already.
                .filter(|(name, _)| name.as_str() != "message")
                .map(|(name, value)| match value {
                    serde_json::Value::String(text) => format!("{name}={text}"),
                    other => format!("{name}={other}"),
                })
                .collect::<Vec<_>>()
                .join(" ");
            vec![
                utc(event.at_ms),
                event.event.clone(),
                event
                    .username
                    .clone()
                    .or_else(|| event.sub.clone())
                    .unwrap_or_else(|| "-".to_owned()),
                or_dash(&event.database),
                or_dash(&event.session),
                detail,
            ]
        })
        .collect();
    table(
        &["WHEN", "EVENT", "USER", "DATABASE", "SESSION", "DETAIL"],
        rows,
    )
}

pub(super) fn locks_table(locks: &[LockInfo], now: u64) -> String {
    if locks.is_empty() {
        return "Nobody is locked.\n".to_owned();
    }
    let rows = locks
        .iter()
        .map(|lock| {
            vec![
                lock.username.as_deref().unwrap_or("-").to_owned(),
                lock.sub.to_string(),
                ago(lock.created_at, now),
                match lock.expires_at {
                    Some(at) => format!("in {}", human_duration(at.saturating_sub(now))),
                    None => "never".to_owned(),
                },
                lock.author.to_string(),
                lock.reason.clone(),
            ]
        })
        .collect();
    table(&["USER", "ID", "LOCKED", "EXPIRES", "BY", "REASON"], rows)
}

pub(super) fn sessions_table(sessions: &[SessionInfo], now: u64) -> String {
    if sessions.is_empty() {
        return "No session is open.\n".to_owned();
    }
    let rows = sessions
        .iter()
        .map(|session| {
            vec![
                session.id.to_string(),
                session.username.to_string(),
                session.database.to_string(),
                session.role.to_string(),
                session.client_addr.clone(),
                session
                    .application_name
                    .clone()
                    .unwrap_or_else(|| "-".to_owned()),
                ago(session.started_at, now),
                format!(
                    "in {}",
                    human_duration(session.expires_at.saturating_sub(now))
                ),
                session.engine.display_name().to_owned(),
                session.instance.clone(),
            ]
        })
        .collect();
    table(
        &[
            "SESSION",
            "USER",
            "DATABASE",
            "ROLE",
            "CLIENT",
            "APPLICATION",
            "OPENED",
            "CERT EXPIRES",
            "ENGINE",
            "INSTANCE",
        ],
        rows,
    )
}

/// Columns padded to their widest cell; the last one is left as it is.
pub(super) fn table(header: &[&str], rows: Vec<Vec<String>>) -> String {
    let mut widths: Vec<usize> = header.iter().map(|title| title.len()).collect();
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: &mut dyn Iterator<Item = &str>| {
        let mut line = String::new();
        for (index, cell) in cells.enumerate() {
            if index + 1 == widths.len() {
                line.push_str(cell);
            } else {
                let width = widths[index];
                line.push_str(&format!("{cell:width$}  "));
            }
        }
        line.push('\n');
        line
    };
    let mut table = line(&mut header.iter().copied());
    for row in &rows {
        table.push_str(&line(&mut row.iter().map(String::as_str)));
    }
    table
}
