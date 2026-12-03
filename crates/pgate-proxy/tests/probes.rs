//! `/healthz`, `/readyz` and the `pgate_*` metrics, in-process.

mod common;

use std::io::{Read, Write};
use std::net::TcpListener;

use pgate_proxy::PgatedApp;
use pgate_proxy::controllers::health::Readiness;
use r2e_test::{TestApp, TestJwt};
use serde_json::{Value, json};

/// A Keycloak that answers every request with `status_line`.
fn keycloak(status_line: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                if stream.read_exact(&mut byte).is_err() {
                    break;
                }
                request.push(byte[0]);
            }
            let _ = write!(
                stream,
                "{status_line}\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}"
            );
        }
    });
    format!("http://127.0.0.1:{port}/certs")
}

fn ready_with(jwks_url: String) -> Readiness {
    Readiness::new(common::store(), jwks_url)
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()).override_bean(ready_with(keycloak("HTTP/1.1 200 OK"))))]
async fn an_instance_whose_dependencies_answer_is_ready(app: TestApp) {
    let alive: Value = app.get("/healthz").send().await.assert_ok().json();
    assert_eq!(alive, json!({ "status": "ok" }));

    let ready: Value = app.get("/readyz").send().await.assert_ok().json();
    assert_eq!(
        ready,
        json!({ "status": "ok", "checks": { "keycloak": "ok", "store": "disabled" } })
    );
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()).override_bean(ready_with(keycloak("HTTP/1.1 503 Service Unavailable"))))]
async fn without_keycloak_an_instance_is_alive_but_not_ready(app: TestApp) {
    app.get("/healthz").send().await.assert_ok();
    // What the container's health check asks: not tied to the dependencies.
    app.get("/health").send().await.assert_ok();

    let response = app.get("/readyz").send().await;
    response.assert_status(r2e::prelude::StatusCode::SERVICE_UNAVAILABLE);
    let ready: Value = response.json();
    assert_eq!(
        ready,
        json!({ "status": "unavailable", "checks": { "keycloak": "failed", "store": "disabled" } })
    );
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn the_proxy_counts_what_it_does(app: TestApp, jwt: TestJwt) {
    let bob = jwt
        .token_builder("sub-bob")
        .claim("preferred_username", "bob")
        .build();
    app.post("/api/v1/certs")
        .bearer(&bob)
        .json(&json!({ "csr": common::csr() }))
        .send()
        .await
        .assert_ok();

    let metrics = app.get("/metrics").send().await.assert_ok().text();
    let issued = metrics
        .lines()
        .find_map(|line| line.strip_prefix("pgate_certs_issued_total "))
        .expect("pgate_certs_issued_total is exposed");
    assert!(issued.trim().parse::<f64>().unwrap() >= 1.0, "{issued}");
    for name in [
        "pgate_locks_active 0",
        "# TYPE pgate_pg_handshake_duration_seconds histogram",
        "# TYPE pgate_audit_dropped_total counter",
    ] {
        assert!(metrics.contains(name), "{name} is missing from:\n{metrics}");
    }
}
