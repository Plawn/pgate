//! The documents of `--json` (docs/cli-json.md), against the stub: their
//! keys are a contract with the scripts that read them.

mod common;

use serde_json::{Value, json};

use common::*;

/// The one document a command printed on stdout.
fn document(output: &std::process::Output) -> Value {
    assert_success(output);
    serde_json::from_slice(&output.stdout).expect("one JSON document on stdout")
}

/// The error a command printed on stderr, and its exit code.
fn error(output: &std::process::Output) -> (i32, Value) {
    assert!(output.stdout.is_empty(), "{}", text(&output.stdout));
    let error = serde_json::from_slice(&output.stderr).expect("a JSON error on stderr");
    (output.status.code().unwrap(), error)
}

#[test]
fn status_says_who_and_where_from() {
    let stub = Stub::start();
    let home = Home::new("json-status");
    assert_success(&home.login(&stub, &[]));

    let mut status = document(&home.run(&["status", "--json"]));
    let certificate = status["certificate"].take();
    assert!(certificate["expires_in_secs"].as_u64().unwrap() > 7 * 3600);
    assert_eq!(certificate["expired"], json!(false));
    assert!(certificate["serial"].is_string() && certificate["not_after"].is_u64());
    let profile = format!("127.0.0.1-{}", stub.addr.port());
    assert_eq!(
        status,
        json!({
            "version": 1,
            "profile": { "name": profile, "source": { "type": "profile" } },
            "server": stub.url(),
            "user": "alice",
            "sub": status["sub"],
            "groups": status["groups"],
            "admin": false,
            "certificate": null,
            "other_profiles": [],
            "database": null,
            "role": null,
            "project": null,
        })
    );
    assert!(status["sub"].is_string() && status["groups"].is_array());

    // From the variables: the source names the variable.
    let mut pgate = home.pgate(&["status", "--json"]);
    pgate
        .env("PGATE_DATABASE", "demo")
        .env("PGATE_ROLE", "demo_ro");
    let status = document(&pgate.output().unwrap());
    assert_eq!(
        status["database"],
        json!({ "name": "demo", "source": { "type": "variable", "name": "PGATE_DATABASE" } })
    );
    assert_eq!(
        status["role"],
        json!({ "name": "demo_ro", "source": { "type": "variable", "name": "PGATE_ROLE" } })
    );
}

#[test]
fn db_ls_has_every_key_of_every_database() {
    let stub = Stub::start();
    let home = Home::new("json-db-ls");
    assert_success(&home.login(&stub, &[]));
    stub.state().databases = json!([
        { "name": "analytics", "roles": ["reader"] },
        {
            "name": "demo",
            "roles": ["demo_ro", "demo_rw"],
            "temporary": [{ "role": "demo_rw", "expires_at": 4102444800u64 }],
            "requestable": [{ "role": "demo_admin", "max_ttl_secs": 3600 }],
            "step_up": { "acr": ["2"], "max_auth_age_secs": 300 },
        },
    ]);
    assert_eq!(
        document(&home.run(&["db", "ls", "--json"])),
        json!({
            "version": 1,
            "databases": [
                {
                    "name": "analytics",
                    "roles": ["reader"],
                    "temporary": [],
                    "requestable": [],
                    "step_up": null,
                },
                {
                    "name": "demo",
                    "roles": ["demo_ro", "demo_rw"],
                    "temporary": [{ "role": "demo_rw", "expires_at": 4102444800u64 }],
                    "requestable": [{ "role": "demo_admin", "max_ttl_secs": 3600 }],
                    "step_up": { "acr": ["2"], "max_auth_age_secs": 300 },
                },
            ],
        })
    );
    // The flag goes anywhere on the line.
    assert_success(&home.run(&["--json", "db", "ls"]));
}

#[test]
fn errors_are_documents_on_stderr() {
    let stub = Stub::start();
    let home = Home::new("json-errors");

    let (code, refused) = error(&home.run(&["db", "ls", "--json"]));
    assert_eq!(code, 3);
    assert_eq!(refused["version"], json!(1));
    assert_eq!(refused["error"]["code"], json!("not_logged_in"));
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not logged in")
    );
    assert!(refused["error"].get("hint").is_some());

    // What clap refuses is a usage error, as JSON too.
    let (code, usage) = error(&home.run(&["db", "frobnicate", "--json"]));
    assert_eq!(code, 2);
    assert_eq!(usage["error"]["code"], json!("usage"));
    assert_eq!(
        usage["error"]["hint"],
        json!("`pgate --help` lists the commands")
    );

    assert_success(&home.login(&stub, &[]));
    stub.state().locked = true;
    let (code, locked) = error(&home.run(&["db", "ls", "--json"]));
    assert_eq!(
        (code, locked["error"]["code"].clone()),
        (5, json!("locked"))
    );
}
