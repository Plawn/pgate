//! `pgate request …` and `pgate admin requests|approve|deny` against a
//! stand-in for pgated and Keycloak.

mod common;

use common::*;
use serde_json::json;

fn signed_in(name: &str) -> (Stub, Home) {
    let stub = Stub::start();
    let home = Home::new(name);
    assert_success(&home.login(&stub, &[]));
    stub.state().store = true;
    (stub, home)
}

const ASK: [&str; 10] = [
    "request",
    "create",
    "--database",
    "demo",
    "--role",
    "demo_rw",
    "--reason",
    "incident 42",
    "--ttl",
    "30m",
];

#[test]
fn a_request_is_created_listed_and_approved() {
    let (stub, home) = signed_in("request-flow");
    let output = home.run(&["request", "ls"]);
    assert_success(&output);
    assert_eq!(text(&output.stdout), "You have asked for nothing.\n");

    let output = home.run(&ASK);
    assert_success(&output);
    let stdout = text(&output.stdout);
    assert!(
        stdout.starts_with("Request req1 sent: role demo_rw on database demo for 30m.\n"),
        "{stdout}"
    );
    assert!(stdout.contains("pgate request ls"), "{stdout}");
    let sent = stub.state().requests[0].clone();
    assert_eq!(
        (
            &sent["database"],
            &sent["role"],
            &sent["reason"],
            &sent["ttl_secs"]
        ),
        (
            &json!("demo"),
            &json!("demo_rw"),
            &json!("incident 42"),
            &json!(1800)
        )
    );

    let output = home.run(&["request", "ls"]);
    assert_success(&output);
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    assert!(lines[0].starts_with("ID "), "{stdout}");
    assert!(!lines[0].contains("USER"), "{stdout}");
    assert!(lines[1].starts_with("req1  demo "), "{stdout}");
    assert!(lines[1].contains("  30m  pending  "), "{stdout}");
    assert!(lines[1].ends_with("-       incident 42"), "{stdout}");

    // The refusals of pgated are told as they are.
    let again = home.run(&ASK);
    assert_fails_with(
        &again,
        "cannot ask for role demo_rw on database demo: you already have",
    );

    // Carol answers.
    stub.state().approver = true;
    let output = home.run(&["admin", "requests"]);
    assert_success(&output);
    let stdout = text(&output.stdout);
    assert!(
        stdout.lines().next().unwrap().starts_with("ID    USER "),
        "{stdout}"
    );
    assert!(stdout.contains("req1  alice  demo "), "{stdout}");

    let output = home.run(&["admin", "approve", "req1"]);
    assert_success(&output);
    let stdout = text(&output.stdout);
    assert!(
        stdout.starts_with("Request req1 approved: alice holds role demo_rw on database demo for "),
        "{stdout}"
    );
    assert_fails_with(
        &home.run(&["admin", "approve", "req1"]),
        "cannot approve request req1: this request is not waiting",
    );
    assert_fails_with(
        &home.run(&["admin", "approve", "nope"]),
        "cannot approve request nope: no access request \"nope\"",
    );

    let output = home.run(&["admin", "requests"]);
    assert_eq!(
        text(&output.stdout),
        "No request is waiting for an answer.\n"
    );
    let output = home.run(&["admin", "requests", "--all"]);
    let stdout = text(&output.stdout);
    assert!(stdout.contains("  approved, "), "{stdout}");
    assert!(stdout.contains(" left  "), "{stdout}");
    assert!(stdout.contains("by carol  incident 42"), "{stdout}");
}

#[test]
fn a_request_is_denied_with_a_reason() {
    let (stub, home) = signed_in("request-deny");
    assert_success(&home.run(&ASK));
    // Not an approver: neither the list nor the answer.
    assert_fails_as(
        &home.run(&["admin", "requests"]),
        4,
        "cannot list the requests: this needs the pgate administrator role, or to be an approver",
    );
    assert_fails_as(
        &home.run(&["admin", "deny", "req1"]),
        4,
        "cannot deny request req1: you are not an approver",
    );

    stub.state().approver = true;
    let output = home.run(&["admin", "deny", "req1", "--reason", "not during the freeze"]);
    assert_success(&output);
    assert_eq!(
        text(&output.stdout),
        "Request req1 denied: alice does not get role demo_rw on database demo.\n"
    );
    assert_eq!(stub.state().requests[0]["note"], "not during the freeze");

    let output = home.run(&["request", "ls"]);
    let stdout = text(&output.stdout);
    assert!(stdout.contains("  denied  "), "{stdout}");
    assert!(
        stdout.contains("by carol: not during the freeze  incident 42"),
        "{stdout}"
    );
    // Denied is not forever, and a reason is not required to refuse.
    assert_success(&home.run(&ASK));
    assert_success(&home.run(&["admin", "deny", "req2"]));
    assert!(stub.state().requests[0]["note"].is_null());
}

#[test]
fn without_a_state_store_pgated_says_the_feature_is_disabled() {
    let (stub, home) = signed_in("request-disabled");
    stub.state().store = false;
    stub.state().approver = true;
    let disabled = "access requests are disabled: pgated runs without a state store";
    assert_fails_with(&home.run(&ASK), disabled);
    for command in [
        &["request", "ls"][..],
        &["admin", "requests"],
        &["admin", "approve", "req1"],
        &["admin", "deny", "req1"],
    ] {
        let output = home.run(command);
        assert_fails_with(&output, disabled);
        assert!(!text(&output.stderr).contains("HTTP"), "{output:?}");
    }
}

#[test]
fn what_is_asked_is_checked_before_pgated_is() {
    let home = Home::new("request-arguments");
    for (arguments, problem) in [
        (
            &[
                "request",
                "create",
                "--database",
                "demo",
                "--role",
                "demo_rw",
                "--ttl",
                "1h",
            ][..],
            "--reason",
        ),
        (
            &[
                "request",
                "create",
                "--database",
                "demo",
                "--role",
                "demo_rw",
                "--reason",
                "x",
            ],
            "--ttl",
        ),
        (
            &[
                "request",
                "create",
                "--database",
                "demo",
                "--role",
                "demo_rw",
                "--reason",
                "x",
                "--ttl",
                "0",
            ],
            "greater than zero",
        ),
        (
            &[
                "request",
                "create",
                "--database",
                "",
                "--role",
                "demo_rw",
                "--reason",
                "x",
                "--ttl",
                "1h",
            ],
            "empty",
        ),
        (&["admin", "approve"], "<ID>"),
    ] {
        // Refused by the command line itself.
        let output = home.run(arguments);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(text(&output.stderr).contains(problem), "{output:?}");
    }
    // Nobody is signed in: said before anything is sent.
    assert_fails_as(&home.run(&ASK), 3, "not logged in");
}
