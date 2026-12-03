//! `/api/v1/requests` and `/api/v1/admin/requests`, in-process and without a
//! state database: who is let in, what a body may say, and the feature saying
//! that it is disabled. With a store: `access_requests_store.rs`.

mod common;

use pgate_proxy::PgatedApp;
use pgate_proxy::locks::Locks;
use r2e::http::StatusCode;
use r2e_test::{TestApp, TestJwt};
use serde_json::json;

fn user(jwt: &TestJwt, name: &str, groups: &[&str]) -> String {
    jwt.token_builder(&format!("sub-{name}"))
        .claim("preferred_username", name)
        .claim("groups", json!(groups))
        .build()
}

fn admin(jwt: &TestJwt) -> String {
    jwt.token_builder("sub-carol")
        .claim("preferred_username", "carol")
        .client_roles("pgate-api", &["pgate-admin"])
        .build()
}

fn asking(role: &str) -> serde_json::Value {
    json!({ "database": "demo", "role": role, "reason": "incident 42", "ttl_secs": 600 })
}

const ROUTES: [(&str, &str); 5] = [
    ("POST", "/api/v1/requests"),
    ("GET", "/api/v1/requests"),
    ("GET", "/api/v1/admin/requests"),
    ("POST", "/api/v1/admin/requests/abcd/approve"),
    ("POST", "/api/v1/admin/requests/abcd/deny"),
];

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn every_route_needs_a_token_and_an_unlocked_identity(
    app: TestApp,
    jwt: TestJwt,
    #[inject] locks: Locks,
) {
    locks.insert(common::lock("sub-bob"));
    let bob = user(&jwt, "bob", &["db-app-read", "db-app-write"]);
    for (method, path) in ROUTES {
        let request = |token: Option<&str>| {
            let request = match method {
                "GET" => app.get(path),
                _ => app.post(path).json(&asking("demo_rw")),
            };
            match token {
                Some(token) => request.bearer(token),
                None => request,
            }
        };
        request(None).send().await.assert_unauthorized();
        request(Some(&bob)).send().await.assert_forbidden();
    }
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn without_a_state_store_the_feature_says_it_is_disabled(app: TestApp, jwt: TestJwt) {
    let disabled = |response: r2e_test::TestResponse| {
        response.assert_status(StatusCode::NOT_IMPLEMENTED);
        let text = response.text();
        assert!(text.contains("access requests are disabled"), "{text}");
        assert!(text.contains("pgate.store.url"), "{text}");
    };
    let alice = user(&jwt, "alice", &["db-app-read"]);
    let approver = user(&jwt, "wendy", &["db-app-write"]);

    let asked = app.post("/api/v1/requests").bearer(&alice);
    disabled(asked.json(&asking("demo_rw")).send().await);
    disabled(app.get("/api/v1/requests").bearer(&alice).send().await);
    for reader in [&approver, &admin(&jwt)] {
        disabled(
            app.get("/api/v1/admin/requests")
                .bearer(reader)
                .send()
                .await,
        );
    }
    let approve = app.post("/api/v1/admin/requests/abcd/approve");
    disabled(approve.bearer(&approver).send().await);
    let deny = app.post("/api/v1/admin/requests/abcd/deny");
    disabled(deny.bearer(&approver).json(&json!({})).send().await);
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn the_requests_to_answer_are_for_approvers_and_administrators(app: TestApp, jwt: TestJwt) {
    let alice = user(&jwt, "alice", &["db-app-read"]);
    let response = app
        .get("/api/v1/admin/requests")
        .bearer(&alice)
        .send()
        .await;
    response.assert_forbidden();
    assert!(response.text().contains("approver"), "{}", response.text());
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn a_request_says_what_it_asks_for_why_and_for_how_long(app: TestApp, jwt: TestJwt) {
    let alice = user(&jwt, "alice", &["db-app-read"]);
    let long = "x".repeat(501);
    for (body, problem) in [
        (
            json!({ "database": "demo", "role": "demo_rw", "ttl_secs": 600 }),
            "a reason is required",
        ),
        (
            json!({ "database": "demo", "role": "demo_rw", "reason": "  ", "ttl_secs": 600 }),
            "a reason is required",
        ),
        (
            json!({ "database": "demo", "role": "demo_rw", "reason": long, "ttl_secs": 600 }),
            "limited to 500",
        ),
        (
            json!({ "database": "demo", "role": "demo_rw", "reason": "why" }),
            "ttl_secs must be greater than 0",
        ),
        (
            json!({ "database": "", "role": "demo_rw", "reason": "why", "ttl_secs": 600 }),
            "empty",
        ),
        (
            json!({ "database": "demo", "reason": "why", "ttl_secs": 600 }),
            "empty",
        ),
    ] {
        let response = app
            .post("/api/v1/requests")
            .bearer(&alice)
            .json(&body)
            .send()
            .await;
        response.assert_bad_request();
        assert!(
            response.text().contains(problem),
            "{problem}: {}",
            response.text()
        );
    }
}
