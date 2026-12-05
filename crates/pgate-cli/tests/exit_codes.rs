//! The exit codes of docs/usage/cli.md, reached by `pgate db query` and `pgate db
//! schema` on the stub and on a stand-in for pgated that refuses as pgated
//! does; and what the session they open says of itself.

mod common;

use serde_json::json;

use common::json::error;
use common::tunnel::*;
use common::*;

/// A logged in home, against a pgated stand-in the profile knows of.
fn logged_in(name: &str) -> (Stub, FakePgated, Home) {
    let stub = Stub::start();
    let pgated = FakePgated::start(&stub.ca_pem);
    stub.state().proxy = pgated.advertised();
    stub.state().databases = json!([{ "name": "demo", "roles": ["demo_ro", "demo_rw"] }]);
    let home = Home::new(name);
    assert_success(&home.login(&stub, &[]));
    (stub, pgated, home)
}

const QUERY: &[&str] = &["db", "query", "demo", "select 1", "--role", "demo_ro"];

#[test]
fn a_command_line_refused_is_2() {
    let home = Home::new("exit-usage");
    let missing = home.run(&["db", "query"]);
    assert_fails_as(&missing, 2, "SQL");
    let (code, document) = error(&home.run(&["--json", "db", "query"]));
    assert_eq!(code, 2);
    assert_eq!(document["error"]["code"], json!("usage"));
    let limit = home.run(&["db", "query", "select 1", "--limit", "0"]);
    assert_eq!(limit.status.code(), Some(2), "{}", text(&limit.stderr));
    let timeout = home.run(&["db", "query", "select 1", "--timeout", "0s"]);
    assert_eq!(timeout.status.code(), Some(2), "{}", text(&timeout.stderr));
}

#[test]
fn no_login_and_an_expired_certificate_are_3() {
    let home = Home::new("exit-no-login");
    assert_fails_as(&home.run(QUERY), 3, "pgate login");
    assert_fails_as(&home.run(&["db", "schema", "demo"]), 3, "pgate login");

    let (stub, _pgated, home) = logged_in("exit-expired");
    expire_certificate(&home, &stub);
    assert_fails_as(&home.run(QUERY), 3, "expired");
}

#[test]
fn the_refusals_of_pgated_have_their_codes() {
    let (_stub, pgated, home) = logged_in("exit-refused");
    let cases = [
        (
            "no rule of the policy lets alice in as demo_rw on demo",
            None,
            4,
        ),
        ("this identity is locked: ask an administrator", None, 5),
        (
            "demo asks for a stronger login",
            Some("run `pgate login --step-up` and try again"),
            6,
        ),
    ];
    for (message, hint, code) in cases {
        pgated.refuse("28000", message, hint);
        assert_fails_as(&home.run(QUERY), code, message);
        let schema = home.run(&["db", "schema", "demo", "--role", "demo_ro"]);
        assert_fails_as(&schema, code, message);
    }

    pgated.refuse("XX000", "something broke", None);
    assert_fails_as(&home.run(QUERY), 1, "something broke");

    // In a document: the code, the words, the hint and the SQLSTATE.
    let hint = "run `pgate login --step-up` and try again";
    pgated.refuse("28000", "demo asks for a stronger login", Some(hint));
    let mut json = vec!["--json"];
    json.extend(QUERY);
    let (code, document) = error(&home.run(&json));
    assert_eq!(code, 6);
    assert_eq!(document["error"]["code"], json!("step_up_required"));
    assert_eq!(
        document["error"]["message"],
        json!("demo asks for a stronger login")
    );
    assert_eq!(document["error"]["hint"], json!(hint));
    assert_eq!(document["error"]["sqlstate"], json!("28000"));
}

#[test]
fn a_pgated_out_of_reach_is_7() {
    let stub = Stub::start();
    stub.state().databases = json!([{ "name": "demo", "roles": ["demo_ro"] }]);
    let home = Home::new("exit-unreachable");
    // The stub says pgated listens on port 1, where nothing does.
    assert_success(&home.login(&stub, &[]));
    assert_eq!(home.run(QUERY).status.code(), Some(7));
}

#[test]
fn the_session_says_it_is_pgate_query_with_the_reading_role() {
    let (_stub, pgated, home) = logged_in("exit-startup");
    pgated.refuse("28000", "not today", None);
    // No role given: of demo_ro and demo_rw, the one that reads.
    assert_fails_as(
        &home.run(&["db", "query", "demo", "select 1"]),
        4,
        "not today",
    );
    let expected = [
        ("user", "demo_ro"),
        ("database", "demo"),
        ("application_name", "pgate-cli/query"),
    ];
    let Seen::Startup(parameters) = &pgated.seen(1)[0] else {
        panic!("a startup");
    };
    for (name, value) in expected {
        assert!(
            parameters.contains(&(name.to_owned(), value.to_owned())),
            "{parameters:?}"
        );
    }

    let schema = home.run(&["db", "schema", "demo", "--role", "demo_rw"]);
    assert_fails_as(&schema, 4, "not today");
    let Seen::Startup(parameters) = &pgated.seen(1)[0] else {
        panic!("a startup");
    };
    let application = ("application_name".to_owned(), "pgate-cli/schema".to_owned());
    assert!(parameters.contains(&application), "{parameters:?}");
    assert!(parameters.contains(&("user".to_owned(), "demo_rw".to_owned())));
}
