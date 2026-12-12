//! What a token of the web console may do: open it for an administrator,
//! read what `pgate admin` reads, and nothing else.
//!
//! One test: the trail of a process is the one of the last application built
//! in it.

mod common;

use pgate_common::api::{AuditEvent, AuditResponse, ConsoleSessionResponse, LocksResponse};
use pgate_proxy::PgatedApp;
use r2e_test::{TestApp, TestJwt};
use serde_json::json;

/// A token as Keycloak issues it to `client`.
fn token(jwt: &TestJwt, name: &str, client: &str, roles: &[&str]) -> String {
    jwt.token_builder(&format!("sub-{name}"))
        .claim("preferred_username", name)
        .claim("azp", client)
        .client_roles("pgate-api", roles)
        .build()
}

/// The `event`s of the trail, as an administrator reads them.
async fn events(app: &TestApp, admin: &str, event: &str) -> Vec<AuditEvent> {
    let trail: AuditResponse = app
        .get(&format!("/api/v1/admin/audit?event={event}"))
        .bearer(admin)
        .send()
        .await
        .json();
    trail.events
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn the_console_opens_for_an_administrator_and_its_token_only_reads(
    app: TestApp,
    jwt: TestJwt,
) {
    let from_cli = token(&jwt, "carol", "pgate-cli", &["pgate-admin"]);
    app.get("/api/v1/admin/console")
        .send()
        .await
        .assert_unauthorized();

    let alice = token(&jwt, "alice", "pgate-console", &[]);
    let refused = app.get("/api/v1/admin/console").bearer(&alice).send().await;
    refused.assert_forbidden();
    let [event] = &events(&app, &from_cli, "console_refused").await[..] else {
        panic!("one refusal")
    };
    assert_eq!(event.username.as_deref(), Some("alice"));

    let carol = token(&jwt, "carol", "pgate-console", &["pgate-admin"]);
    let opened = app.get("/api/v1/admin/console").bearer(&carol).send().await;
    opened.assert_ok();
    let session: ConsoleSessionResponse = opened.json();
    assert_eq!(session.username.as_str(), "carol");
    assert_eq!(session.version, env!("CARGO_PKG_VERSION"));
    let [event] = &events(&app, &from_cli, "console_opened").await[..] else {
        panic!("one opening")
    };
    assert_eq!(event.sub.as_deref(), Some("sub-carol"));

    // Every page of the console is a read of `pgate admin`.
    for path in [
        "/api/v1/admin/sessions",
        "/api/v1/admin/devices",
        "/api/v1/admin/locks",
        "/api/v1/admin/audit?limit=5",
    ] {
        app.get(path).bearer(&carol).send().await.assert_ok();
    }
    // The requests are read too; this pgated has no store to keep them in,
    // which the page says.
    let requests = app.get("/api/v1/admin/requests").bearer(&carol);
    let requests = requests.send().await;
    requests.assert_status(r2e::prelude::StatusCode::NOT_IMPLEMENTED);

    // Nothing else: not a lock, not a session closed, not a certificate.
    for action in ["approve", "revoke"] {
        let reply = app
            .post(&format!("/api/v1/admin/devices/{action}"))
            .bearer(&carol)
            .json(&json!({"id":"dev_example","reason":"test"}))
            .send()
            .await;
        reply.assert_forbidden();
        reply.assert_json_path("error", "the web console is read-only: use the pgate CLI");
    }
    let lock = json!({ "sub": "sub-alice", "reason": "from the console" });
    let locked = app
        .post("/api/v1/admin/locks")
        .bearer(&carol)
        .json(&lock)
        .send()
        .await;
    locked.assert_forbidden();
    locked.assert_json_path("error", "the web console is read-only: use the pgate CLI");
    app.delete("/api/v1/admin/sessions/s-1")
        .bearer(&carol)
        .send()
        .await
        .assert_forbidden();
    app.post("/api/v1/certs")
        .bearer(&carol)
        .json(&json!({ "csr": common::csr() }))
        .send()
        .await
        .assert_forbidden();
    let refusals = events(&app, &from_cli, "console_write_refused").await;
    assert_eq!(refusals.len(), 5);
    let asked: Vec<_> = refusals
        .iter()
        .map(|event| {
            (
                event.detail["method"].as_str(),
                event.detail["path"].as_str(),
            )
        })
        .collect();
    assert!(
        asked.contains(&(Some("POST"), Some("/api/v1/admin/locks"))),
        "{asked:?}"
    );
    for path in [
        "/api/v1/admin/devices/approve",
        "/api/v1/admin/devices/revoke",
    ] {
        assert!(asked.contains(&(Some("POST"), Some(path))), "{asked:?}");
    }
    // Nothing of the token is believed before its signature is.
    assert!(refusals.iter().all(|event| event.username.is_none()));
    let locks: LocksResponse = app
        .get("/api/v1/admin/locks")
        .bearer(&carol)
        .send()
        .await
        .json();
    assert!(locks.locks.is_empty());

    // The same administrator, logged in with the CLI, writes.
    app.post("/api/v1/admin/locks")
        .bearer(&from_cli)
        .json(&lock)
        .send()
        .await
        .assert_ok();
}
