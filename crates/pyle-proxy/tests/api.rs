//! Boots the real `PyledApp` in-process (no port bound) and checks the
//! control API skeleton and the typed configuration schema.

mod common;

use std::num::NonZeroU64;

use pyle_common::api::{DatabaseAccess, DatabasesResponse, ProxyResponse, RequestableRole};
use pyle_common::{DatabaseName, RoleName};
use pyle_proxy::PyledApp;
use pyle_proxy::config::{PyleSettings, UpstreamTls};
use pyle_proxy::locks::Locks;
use r2e_test::{TestApp, TestJwt};
use serde_json::json;

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn health_is_up(app: TestApp) {
    app.get("/health").send().await.assert_ok();
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn info_describes_the_proxy(app: TestApp) {
    let response = app.get("/api/v1/info").send().await;
    response
        .assert_ok()
        .assert_json_path("name", "pyled")
        .assert_json_path("version", env!("CARGO_PKG_VERSION"));
    // A test boot skips the serve hooks: the PostgreSQL port is not bound.
    assert!(response.json::<serde_json::Value>()["pg_listen"].is_null());
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn metrics_are_exposed(app: TestApp) {
    app.get("/metrics").send().await.assert_ok();
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn dev_configuration_matches_the_schema(app: TestApp, #[inject] settings: PyleSettings) {
    let _ = app;
    assert_eq!(settings.listener.max_sessions, 512);
    assert_eq!(settings.ca.cert_ttl_secs.get(), 8 * 3600);

    let demo = &settings.databases["demo"];
    assert_eq!(demo.dbname.as_deref(), Some("demo"));
    assert_eq!(demo.tls, UpstreamTls::VerifyFull);
    assert!(demo.roles.contains_key("demo_ro") && demo.roles.contains_key("demo_rw"));

    let writers = settings
        .policy
        .rules
        .iter()
        .find(|rule| rule.group == "db-app-write")
        .expect("db-app-write rule");
    assert_eq!(writers.database, "demo");
    assert_eq!(writers.roles, ["demo_ro", "demo_rw"]);
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn secrets_are_redacted_in_debug_output(app: TestApp, #[inject] settings: PyleSettings) {
    let _ = app;
    let dump = format!("{settings:?}");
    assert!(!dump.contains("pyle:pyle@"), "store URL leaked: {dump}");
    assert!(
        !dump.contains("\"demo_rw\")"),
        "unexpected dump shape: {dump}"
    );
    for role in settings.databases["demo"].roles.values() {
        let password = role
            .password
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret)
            .expect("dev roles carry a password");
        assert!(!format!("{role:?}").contains(password));
    }
}

fn token(jwt: &TestJwt, sub: &str, groups: &[&str]) -> String {
    jwt.token_builder(sub)
        .claim("preferred_username", sub)
        .claim("groups", json!(groups))
        .build()
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn databases_lists_only_what_the_groups_grant(app: TestApp, jwt: TestJwt) {
    let list = async |groups: &[&str]| {
        let response = app
            .get("/api/v1/databases")
            .bearer(&token(&jwt, "sub-someone", groups))
            .send()
            .await;
        response.assert_ok();
        response.json::<DatabasesResponse>().databases
    };
    let demo = |roles: &[&str], requestable: &[&str]| {
        vec![DatabaseAccess {
            engine: pyle_common::Engine::Postgres,
            protocols: vec![pyle_common::Protocol::Postgres],
            read_only_roles: vec![],
            name: DatabaseName::of("demo"),
            roles: roles.iter().map(|&role| RoleName::of(role)).collect(),
            temporary: Vec::new(),
            requestable: requestable
                .iter()
                .map(|&role| RequestableRole {
                    role: RoleName::of(role),
                    max_ttl_secs: NonZeroU64::new(3600).unwrap(),
                })
                .collect(),
            step_up: None,
        }]
    };

    // What the group holds, and what it may ask for (docs/access/access-requests.md).
    assert_eq!(
        list(&["db-app-read"]).await,
        demo(&["demo_ro"], &["demo_rw"])
    );
    assert_eq!(
        list(&["db-app-write"]).await,
        demo(&["demo_ro", "demo_rw"], &[])
    );
    // Both groups: each role once, and nothing left to ask for.
    assert_eq!(
        list(&["db-app-read", "db-app-write"]).await,
        demo(&["demo_ro", "demo_rw"], &[])
    );
    // No group of the policy: nothing, not even that `demo` exists.
    assert!(list(&[]).await.is_empty());
    assert!(list(&["db-app", "db-app-reader"]).await.is_empty());
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn databases_needs_a_token_and_an_unlocked_identity(
    app: TestApp,
    jwt: TestJwt,
    #[inject] locks: Locks,
) {
    app.get("/api/v1/databases")
        .send()
        .await
        .assert_unauthorized();

    locks.insert(common::lock("sub-bob"));
    app.get("/api/v1/databases")
        .bearer(&token(&jwt, "sub-bob", &["db-app-write"]))
        .send()
        .await
        .assert_forbidden();
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn proxy_endpoint_is_public(app: TestApp, #[inject] settings: PyleSettings) {
    let response = app.get("/api/v1/proxy").send().await;
    response.assert_ok();
    let body: ProxyResponse = response.json();
    // No public host configured: the client uses the host of the API. No port
    // is bound in a test boot: the one of `listen`.
    assert_eq!(body.host, None);
    assert!(
        settings
            .listener
            .listen
            .ends_with(&format!(":{}", body.port))
    );
    let ca = body.ca.unwrap();
    assert!(ca.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(!ca.contains("PRIVATE KEY"));
}

#[r2e::test(
    app = PyledApp,
    with = |b| b
        .override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store())
        .override_config_value("pyle.listener.public_host", "db.example.com")
        .override_config_value("pyle.listener.public_port", 5432)
)]
async fn proxy_endpoint_advertises_the_public_address(app: TestApp) {
    let body: ProxyResponse = app.get("/api/v1/proxy").send().await.json();
    assert_eq!(body.host.as_deref(), Some("db.example.com"));
    assert_eq!(body.port, 5432);
}
