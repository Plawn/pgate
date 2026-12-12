//! The documents of `--json` for the administrators and the access
//! requests (docs/usage/cli-json.md), against the stub.

mod common;

use serde_json::{Value, json};

use common::json::document;
use common::*;

fn signed_in(name: &str) -> (Stub, Home) {
    let stub = Stub::start();
    let home = Home::new(name);
    assert_success(&home.login(&stub, &[]));
    stub.state().admin = true;
    stub.state().store = true;
    (stub, home)
}

#[test]
fn locks_and_sessions_have_every_key() {
    let (stub, home) = signed_in("json-admin");
    let empty = document(&home.run(&["admin", "locks", "--json"]));
    assert_eq!(empty, json!({ "version": 1, "locks": [] }));

    stub.state().locks = vec![json!({
        "sub": "sub-bob",
        "reason": "left",
        "author": "alice",
        "created_at": 1_000,
    })];
    assert_eq!(
        document(&home.run(&["admin", "locks", "--json"])),
        json!({
            "version": 1,
            "locks": [{
                "sub": "sub-bob",
                "username": null,
                "reason": "left",
                "author": "alice",
                "created_at": 1_000,
                "expires_at": null,
            }],
        })
    );

    let session = |application: Value| {
        let mut session = json!({
            "id": "a1b2c3d4e5f6",
            "sub": "sub-bob",
            "username": "bob",
            "database": "demo",
            "role": "demo_rw",
            "client_addr": "10.0.0.7:51234",
            "started_at": 1_000,
            "expires_at": 9_000,
            "instance": "9f8e7d6c",
        });
        if !application.is_null() {
            session["application_name"] = application;
        }
        session
    };
    stub.state().sessions = vec![session(Value::Null), session(json!("pgate-cli/query"))];
    let listed = document(&home.run(&["admin", "sessions", "--json"]));
    let mut expected = session(Value::Null);
    expected["application_name"] = Value::Null;
    // Legacy control planes omit the engine and protocol.
    expected["engine"] = json!("postgres");
    expected["protocol"] = json!("postgres");
    assert_eq!(listed["sessions"][0], expected);
    assert_eq!(
        listed["sessions"][1]["application_name"],
        json!("pgate-cli/query")
    );

    // The table has the column, `-` where the client said nothing.
    let table = text(&home.run(&["admin", "sessions"]).stdout);
    let lines: Vec<&str> = table.lines().collect();
    assert!(lines[0].contains("CLIENT          APPLICATION"), "{table}");
    assert!(lines[1].contains("10.0.0.7:51234  -  "), "{table}");
    assert!(
        lines[2].contains("10.0.0.7:51234  pgate-cli/query  "),
        "{table}"
    );
}

#[test]
fn the_audit_trail_is_one_document_oldest_first() {
    let (stub, home) = signed_in("json-audit");
    let event = |at_ms: u64, event: &str| {
        json!({
            "at_ms": at_ms,
            "instance": "9f8e7d6c",
            "event": event,
            "sub": "sub-bob",
            "username": "bob",
            "session": null,
            "database": "demo",
            "detail": { "role": "demo_rw" },
        })
    };
    // pgated answers newest first.
    stub.state().audit = vec![
        event(2_000, "pg_session_end"),
        event(1_000, "pg_session_start"),
    ];
    assert_eq!(
        document(&home.run(&["admin", "audit", "--json"])),
        json!({
            "version": 1,
            "persisted": true,
            "events": [event(1_000, "pg_session_start"), event(2_000, "pg_session_end")],
        })
    );
}

#[test]
fn requests_are_documents_with_their_answer() {
    let (stub, home) = signed_in("json-requests");
    assert_eq!(
        document(&home.run(&["request", "ls", "--json"])),
        json!({ "version": 1, "requests": [] })
    );
    let asked = [
        "request",
        "create",
        "--database",
        "demo",
        "--role",
        "demo_rw",
        "--reason",
        "incident",
        "--ttl",
        "30m",
        "--json",
    ];
    let created = document(&home.run(&asked));
    let request = &created["request"];
    assert_eq!(created["version"], json!(1));
    assert_eq!(
        (&request["id"], &request["status"], &request["ttl_secs"]),
        (&json!("req1"), &json!("pending"), &json!(1800))
    );
    for key in ["decided_by", "decided_at", "expires_at", "note"] {
        assert_eq!(request[key], Value::Null, "{key}");
    }

    stub.state().approver = true;
    assert_success(&home.run(&["admin", "approve", "req1"]));
    let listed = document(&home.run(&["admin", "requests", "--all", "--json"]));
    let request = &listed["requests"][0];
    assert_eq!(request["status"], json!("approved"));
    assert!(request["expires_at"].is_u64() && request["decided_by"].is_string());
    assert_eq!(
        document(&home.run(&["request", "ls", "--json"]))["requests"][0]["id"],
        json!("req1")
    );
}
