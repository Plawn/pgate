use super::login::*;
use super::*;
use pgate_common::{DatabaseName, RoleName};

#[test]
fn durations_read_like_a_person_would_say_them() {
    assert_eq!(human_duration(45), "45s");
    assert_eq!(human_duration(12 * 60 + 5), "12m");
    assert_eq!(human_duration(8 * 3600 - 60), "7h 59m");
    assert_eq!(human_duration(3600 + 5 * 60), "1h 05m");
    assert_eq!(human_duration(2 * 86_400 + 3 * 3600), "2d 3h");
    assert_eq!(utc(1_796_246_060), "2026-12-02 21:14 UTC");
}

#[test]
fn server_urls_are_normalized_or_refused() {
    let base = |s: &str| normalize_server(s).map(|(_, base)| base).map_err(|e| e.0);
    assert_eq!(
        base("https://pgate.example.com/").unwrap(),
        "https://pgate.example.com"
    );
    assert_eq!(
        base("http://localhost:8080").unwrap(),
        "http://localhost:8080"
    );
    assert_eq!(
        base("https://example.com/pgate/").unwrap(),
        "https://example.com/pgate"
    );
    for bad in [
        "pgate.example.com",
        "ftp://example.com",
        "https://user:pw@example.com",
        "https://example.com/?x=1",
    ] {
        assert!(base(bad).is_err(), "{bad}");
    }
}

#[test]
fn databases_are_listed_in_aligned_columns() {
    let access = |name: &str, roles: &[&str]| DatabaseAccess {
        name: DatabaseName::of(name),
        roles: roles.iter().map(|&role| RoleName::of(role)).collect(),
        temporary: Vec::new(),
        requestable: Vec::new(),
    };
    assert_eq!(
        databases_table(&[
            access("demo", &["demo_ro", "demo_rw"]),
            access("analytics-prod", &["reader"]),
        ]),
        "DATABASE        ROLES\n\
         demo            demo_ro, demo_rw\n\
         analytics-prod  reader\n"
    );
    assert_eq!(databases_table(&[]), "No database is open to you.\n");
}
