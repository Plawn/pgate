//! The web console: its files under `/console`, where it logs in, and what
//! is left of it once turned off. What its token may do: console_read_only.rs.

mod common;

use pgate_common::api::ConsoleConfigResponse;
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

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn the_page_is_served_under_console_with_the_headers_of_a_page_that_holds_a_token(
    app: TestApp,
) {
    let page = app.get("/console").send().await;
    page.assert_ok();
    page.assert_content_type("text/html");
    assert!(page.text().contains("<title>pgate console</title>"));
    page.assert_header("x-frame-options", "DENY");
    page.assert_header("x-content-type-options", "nosniff");
    page.assert_header("referrer-policy", "no-referrer");
    let policy = page.header("content-security-policy").expect("a policy");
    assert!(policy.starts_with("default-src 'self';"), "{policy}");
    // The identity provider of the settings, for the token.
    assert!(policy.contains("connect-src 'self' http"), "{policy}");
    assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
    // The page may change at every release.
    assert_eq!(page.header("cache-control"), Some("no-cache"));

    // The router of the page reads the address: a page of the console, or
    // the end of a login, is the page itself.
    // `/console/` is what a browser and the identity provider ask for.
    for inside in [
        "/console/",
        "/console/audit",
        "/console/devices",
        "/console/auth/callback?code=c&state=s",
    ] {
        let same = app.get(inside).send().await;
        same.assert_ok();
        assert_eq!(same.text(), page.text(), "{inside}");
        same.assert_header_exists("content-security-policy");
    }
    // The API is not behind it.
    app.get("/api/v1/unknown").send().await.assert_not_found();
    assert!(
        !app.get("/api/v1/unknown")
            .send()
            .await
            .text()
            .contains("<title>")
    );

    let login: ConsoleConfigResponse = app.get("/api/v1/console").send().await.json();
    assert_eq!(login.client_id, "pgate-console");
    assert!(login.issuer.contains("/realms/"), "{}", login.issuer);
}

#[r2e::test(
    app = PgatedApp,
    with = |b| b
        .override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store())
        .override_config_value("pgate.console.enabled", false)
)]
async fn a_console_turned_off_is_not_there(app: TestApp, jwt: TestJwt) {
    for path in ["/console", "/console/audit", "/console/assets/index.js"] {
        app.get(path).send().await.assert_not_found();
    }
    app.get("/api/v1/console").send().await.assert_not_found();
    let carol = token(&jwt, "carol", "pgate-console", &["pgate-admin"]);
    app.get("/api/v1/admin/console")
        .bearer(&carol)
        .send()
        .await
        .assert_not_found();
    // Its client still only reads: the realm may still have it.
    app.post("/api/v1/admin/locks")
        .bearer(&carol)
        .json(&json!({ "user": "alice", "reason": "x" }))
        .send()
        .await
        .assert_forbidden();
    // The CLI is as before.
    let from_cli = token(&jwt, "carol", "pgate-cli", &["pgate-admin"]);
    app.get("/api/v1/admin/locks")
        .bearer(&from_cli)
        .send()
        .await
        .assert_ok();
}
