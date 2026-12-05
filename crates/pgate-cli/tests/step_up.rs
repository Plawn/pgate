//! `pgate login --step-up <database>` against the stub: what the identity
//! provider is asked, and what the new certificate must then carry.

mod common;

use std::time::SystemTime;

use pgate_ca::TrustStore;
use pgate_common::Authentication;
use serde_json::json;

use common::*;

/// A stub whose database `vault` asks `step_up` of an authentication.
fn stub_asking(step_up: serde_json::Value, levels: bool) -> Stub {
    let stub = Stub::start();
    {
        let mut state = stub.state();
        state.levels = levels;
        state.databases = json!([
            { "name": "demo", "roles": ["demo_ro"] },
            { "name": "vault", "roles": ["vault_ro"], "step_up": step_up },
        ]);
    }
    stub
}

/// How the certificate of the profile says its holder authenticated.
fn authentication(home: &Home, stub: &Stub) -> Authentication {
    let gen_dir = home.generation(&format!("127.0.0.1-{}", stub.addr.port()));
    let cert = std::fs::read_to_string(gen_dir.join("cert.pem")).unwrap();
    let trust = TrustStore::from_pems([stub.ca_pem.as_str()]).unwrap();
    let verified = trust.verify_pem(&cert, SystemTime::now()).unwrap();
    verified.identity.authentication
}

fn level(home: &Home, stub: &Stub) -> Option<String> {
    let acr = authentication(home, stub).acr;
    acr.map(|acr| acr.as_str().to_owned())
}

#[test]
fn a_level_is_asked_of_the_identity_provider_and_found_in_the_certificate() {
    let stub = stub_asking(json!({ "acr": ["2", "gold"] }), true);
    let home = Home::new("step-up-level");
    assert_success(&home.login(&stub, &[]));
    assert_eq!(level(&home, &stub).as_deref(), Some("1"));

    let output = home.login(&stub, &["--step-up", "vault"]);
    assert_success(&output);
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("now has what database vault asks"),
        "{stderr}"
    );
    assert!(text(&output.stdout).contains("as alice"));
    {
        let state = stub.state();
        let asked = state.authorizations.last().unwrap();
        assert_eq!(asked["acr_values"], "2 gold");
        // A level is not a matter of time: the session of the browser stays.
        assert!(!asked.contains_key("max_age"));
        assert_eq!(state.authorizations.len(), 2);
    }
    assert_eq!(level(&home, &stub).as_deref(), Some("2"));

    // Held already: nothing to do at the provider.
    let output = home.run(&["login", "--no-browser", "--step-up", "vault"]);
    assert_success(&output);
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("already has what database vault asks"),
        "{stderr}"
    );
    assert_eq!(stub.state().authorizations.len(), 2);
}

#[test]
fn a_realm_without_a_flow_for_the_level_is_said_so() {
    let stub = stub_asking(json!({ "acr": ["2"] }), false);
    let home = Home::new("step-up-no-flow");
    assert_success(&home.login(&stub, &[]));

    let output = home.login(&stub, &["--step-up", "vault"]);
    assert_fails_as(&output, 6, "you are logged in, but database `vault` asks");
    assert_fails_as(&output, 6, "(acr) 2; yours is 1");
    assert_fails_as(&output, 6, "did not authenticate you as asked");
    // The login itself was made: the other databases stay open.
    assert_eq!(stub.state().certificates, 2);
    assert_success(&home.run(&["status"]));
}

#[test]
fn a_recent_login_is_a_login_made_now() {
    let stub = stub_asking(json!({ "max_auth_age_secs": 600 }), true);
    let home = Home::new("step-up-age");
    assert_success(&home.login(&stub, &[]));
    // The session of the browser is an hour old.
    let hour_ago = authentication(&home, &stub).at.unwrap() - 3600;
    stub.state().authenticated = Some(("1".into(), hour_ago));

    let output = home.login(&stub, &["--step-up", "vault"]);
    assert_success(&output);
    assert_eq!(stub.state().authorizations.last().unwrap()["max_age"], "0");
    assert!(!stub.state().authorizations[1].contains_key("acr_values"));
    assert!(authentication(&home, &stub).at.unwrap() > hour_ago + 3000);
}

#[test]
fn a_database_that_asks_nothing_or_is_not_open_needs_no_provider() {
    let stub = stub_asking(json!({ "acr": ["2"] }), true);
    let home = Home::new("step-up-nothing");
    assert_success(&home.login(&stub, &[]));

    let output = home.run(&["login", "--no-browser", "--step-up", "demo"]);
    assert_success(&output);
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("demo asks for nothing more than a login"),
        "{stderr}"
    );

    let output = home.run(&["login", "--no-browser", "--step-up", "payroll"]);
    assert_fails_as(&output, 4, "`payroll` is not a database open to you");
    assert_eq!(stub.state().authorizations.len(), 1);

    let output = home.run(&["login", "--force", "--step-up", "vault"]);
    assert_eq!(output.status.code(), Some(2), "{}", text(&output.stderr));
}

#[test]
fn without_a_session_the_login_comes_first() {
    let stub = stub_asking(json!({ "acr": ["2"] }), true);
    let home = Home::new("step-up-first-login");
    let server = stub.url();
    let args = [
        "login",
        "--no-browser",
        "--server",
        &server,
        "--step-up",
        "vault",
    ];
    let mut child = home.pgate(&args).spawn().unwrap();
    // Once to know who asks, once for what the database asks of them.
    let (first, mut stderr) = login_url(&mut child);
    browse(&stub.approve(&first));
    let second = next_login_url(&mut stderr);
    browse(&stub.approve(&second));
    assert_success(&finish(child, stderr));

    let state = stub.state();
    assert!(!state.authorizations[0].contains_key("acr_values"));
    assert_eq!(state.authorizations[1]["acr_values"], "2");
    drop(state);
    assert_eq!(level(&home, &stub).as_deref(), Some("2"));
}
