//! The exit codes of docs/usage/cli.md, reached by `pyle db query` and `pyle db
//! schema` on the stub and on a stand-in for pyled that refuses as pyled
//! does; and what the session they open says of itself.

mod common;

use serde_json::json;

use common::json::error;
use common::tunnel::*;
use common::*;

/// A logged in home, against a pyled stand-in the profile knows of.
fn logged_in(name: &str) -> (Stub, FakePyled, Home) {
    let stub = Stub::start();
    let pyled = FakePyled::start(&stub.ca_pem);
    stub.state().proxy = pyled.advertised();
    stub.state().databases = json!([{ "name": "demo", "roles": ["demo_ro", "demo_rw"] }]);
    let home = Home::new(name);
    assert_success(&home.login(&stub, &[]));
    (stub, pyled, home)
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
    assert_fails_as(&home.run(QUERY), 3, "pyle login");
    assert_fails_as(&home.run(&["db", "schema", "demo"]), 3, "pyle login");

    let (stub, _pyled, home) = logged_in("exit-expired");
    expire_certificate(&home, &stub);
    assert_fails_as(&home.run(QUERY), 3, "expired");
}

#[test]
fn the_refusals_of_pyled_have_their_codes() {
    let (_stub, pyled, home) = logged_in("exit-refused");
    let cases = [
        (
            "no rule of the policy lets alice in as demo_rw on demo",
            None,
            4,
        ),
        ("this identity is locked: ask an administrator", None, 5),
        (
            "demo asks for a stronger login",
            Some("run `pyle login --step-up` and try again"),
            6,
        ),
    ];
    for (message, hint, code) in cases {
        pyled.refuse("28000", message, hint);
        assert_fails_as(&home.run(QUERY), code, message);
        let schema = home.run(&["db", "schema", "demo", "--role", "demo_ro"]);
        assert_fails_as(&schema, code, message);
    }

    pyled.refuse("XX000", "something broke", None);
    assert_fails_as(&home.run(QUERY), 1, "something broke");

    // In a document: the code, the words, the hint and the SQLSTATE.
    let hint = "run `pyle login --step-up` and try again";
    pyled.refuse("28000", "demo asks for a stronger login", Some(hint));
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
fn a_pyled_out_of_reach_is_7() {
    let stub = Stub::start();
    stub.state().databases = json!([{ "name": "demo", "roles": ["demo_ro"] }]);
    let home = Home::new("exit-unreachable");
    // The stub says pyled listens on port 1, where nothing does.
    assert_success(&home.login(&stub, &[]));
    assert_eq!(home.run(QUERY).status.code(), Some(7));
}

#[test]
fn the_session_says_it_is_pyle_query_with_the_reading_role() {
    let (_stub, pyled, home) = logged_in("exit-startup");
    pyled.refuse("28000", "not today", None);
    // No role given: of demo_ro and demo_rw, the one that reads.
    assert_fails_as(
        &home.run(&["db", "query", "demo", "select 1"]),
        4,
        "not today",
    );
    let expected = [
        ("user", "demo_ro"),
        ("database", "demo"),
        ("application_name", "pyle-cli/query"),
    ];
    let Seen::Startup(parameters) = &pyled.seen(1)[0] else {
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
    let Seen::Startup(parameters) = &pyled.seen(1)[0] else {
        panic!("a startup");
    };
    let application = ("application_name".to_owned(), "pyle-cli/schema".to_owned());
    assert!(parameters.contains(&application), "{parameters:?}");
    assert!(parameters.contains(&("user".to_owned(), "demo_rw".to_owned())));
}

#[test]
fn redirected_no_color_keeps_help_and_recovery_hints_on_their_own_streams() {
    let home = Home::new("exit-no-color");
    let run = |args: &[&str]| {
        let output = home.pyle(args).env("NO_COLOR", "1").output().unwrap();
        assert!(!output.stdout.contains(&0x1b));
        assert!(!output.stderr.contains(&0x1b));
        output
    };
    let help = run(&["--help"]);
    assert_success(&help);
    assert!(!help.stdout.is_empty());
    assert!(help.stderr.is_empty());
    let refused = run(&["db", "ls"]);
    assert_eq!(refused.status.code(), Some(3));
    assert!(refused.stdout.is_empty());
    assert!(text(&refused.stderr).contains("pyle login"));
    let (code, json) = error(&run(&["--json", "db", "ls"]));
    assert_eq!(code, 3);
    assert!(
        json["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("pyle login")
    );
}
