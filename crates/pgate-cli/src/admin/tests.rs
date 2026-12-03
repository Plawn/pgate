use super::*;
use pgate_common::api::AuditEvent;
use pgate_common::{Sub, Username};

#[test]
fn ttls_are_read_with_their_unit() {
    assert_eq!(parse_ttl("90"), Ok(90));
    assert_eq!(parse_ttl("90s"), Ok(90));
    assert_eq!(parse_ttl("30m"), Ok(1800));
    assert_eq!(parse_ttl("8h"), Ok(28_800));
    assert_eq!(parse_ttl("7d"), Ok(604_800));
    for wrong in [
        "",
        "h",
        "0",
        "0h",
        "1w",
        "1.5h",
        "-1h",
        "99999999999999999999d",
    ] {
        assert!(parse_ttl(wrong).is_err(), "{wrong:?}");
    }
}

#[test]
fn audit_events_are_listed_with_what_they_say() {
    assert_eq!(audit_table(&[]), "No audit event matches.\n");
    let detail = |value: serde_json::Value| value.as_object().cloned().unwrap();
    let events = [
        AuditEvent {
            at_ms: 1_796_306_531_250,
            instance: "pgated-1".into(),
            event: "pg_session_end".into(),
            sub: Some("sub-bob".into()),
            username: Some("bob".into()),
            session: Some("s1".into()),
            database: Some("app".into()),
            detail: detail(serde_json::json!({
                "message": "pg session closed",
                "reason": "closed",
                "bytes_to_client": 42,
            })),
        },
        AuditEvent {
            at_ms: 0,
            instance: "pgated-1".into(),
            event: "pg_auth_failed".into(),
            sub: None,
            username: None,
            session: None,
            database: None,
            detail: detail(serde_json::json!({ "reason": "no_certificate" })),
        },
    ];
    let table = audit_table(&events);
    let lines: Vec<&str> = table.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].starts_with("WHEN"));
    assert!(lines[1].starts_with("2026-12-03 "), "{}", lines[1]);
    assert!(lines[1].contains("bob"));
    assert!(
        lines[1].ends_with("bytes_to_client=42 reason=closed"),
        "{}",
        lines[1]
    );
    assert!(lines[2].starts_with("1970-01-01 00:00:00Z"));
    assert!(lines[2].ends_with("reason=no_certificate"));
}

#[test]
fn tables_line_up() {
    let locks = [
        LockInfo {
            sub: Sub::of("sub-bob"),
            username: Some(Username::of("bob")),
            reason: "stolen laptop".into(),
            author: Username::of("carol"),
            created_at: 1_000,
            expires_at: None,
        },
        LockInfo {
            sub: Sub::of("0b5c"),
            username: None,
            reason: "contract ended".into(),
            author: Username::of("carol"),
            created_at: 1_000,
            expires_at: Some(1_000 + 3 * 3600),
        },
    ];
    assert_eq!(
        locks_table(&locks, 1_000 + 3600),
        "USER  ID       LOCKED      EXPIRES    BY     REASON\n\
         bob   sub-bob  1h 00m ago  never      carol  stolen laptop\n\
         -     0b5c     1h 00m ago  in 2h 00m  carol  contract ended\n"
    );
    assert_eq!(locks_table(&[], 0), "Nobody is locked.\n");
    assert_eq!(sessions_table(&[], 0), "No session is open.\n");
}
