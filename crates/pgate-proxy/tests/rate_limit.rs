//! The budgets of the control API other than certificates (see `certs.rs`):
//! per identity on the admin routes and the list of databases, per address
//! on refused tokens.
//!
//! The last test runs against the `postgres-state` container of the
//! docker-compose stack:
//! `cargo test -p pgate-proxy --test rate_limit -- --ignored`

mod common;

use std::time::Duration;

use pgate_proxy::PgatedApp;
use pgate_proxy::rate_limit::RateLimiter;
use pgate_proxy::store::Store;
use r2e_test::{TestApp, TestJwt};

const URL: &str = "postgres://pgate:pgate@localhost:5442/pgate";

fn token(jwt: &TestJwt, sub: &str, roles: &[&str]) -> String {
    jwt.token_builder(sub)
        .claim("preferred_username", sub)
        .claim("groups", Vec::<String>::new())
        .client_roles("pgate-api", roles)
        .build()
}

#[r2e::test(
    app = PgatedApp,
    with = |b| b
        .override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store())
        .override_config_value("pgate.api.rate_limit.max", 3)
        .override_config_value("pgate.api.rate_limit.window_secs", 3600)
)]
async fn admin_routes_and_databases_share_a_budget_per_identity(app: TestApp, jwt: TestJwt) {
    let carol = token(&jwt, "sub-carol", &["pgate-admin"]);
    let dave = token(&jwt, "sub-dave", &["pgate-admin"]);
    app.get("/api/v1/admin/locks")
        .bearer(&carol)
        .send()
        .await
        .assert_ok();
    app.get("/api/v1/admin/sessions")
        .bearer(&carol)
        .send()
        .await
        .assert_ok();
    app.get("/api/v1/databases")
        .bearer(&carol)
        .send()
        .await
        .assert_ok();

    for path in ["/api/v1/admin/locks", "/api/v1/databases"] {
        let refused = app.get(path).bearer(&carol).send().await;
        refused.assert_too_many_requests();
        refused.assert_header_exists("retry-after");
    }

    // Another administrator has their own budget, and certificates theirs.
    app.get("/api/v1/admin/locks")
        .bearer(&dave)
        .send()
        .await
        .assert_ok();
    app.get("/api/v1/info").send().await.assert_ok();
}

#[r2e::test(
    app = PgatedApp,
    with = |b| b
        .override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store())
        .override_config_value("pgate.api.trust_forwarded_for", true)
        .override_config_value("pgate.api.auth_failure_rate_limit.max", 3)
        .override_config_value("pgate.api.auth_failure_rate_limit.window_secs", 3600)
)]
async fn refused_tokens_are_counted_per_address(app: TestApp, jwt: TestJwt) {
    let good = token(&jwt, "sub-alice", &[]);
    let from = async |address: &str, bearer: &str| {
        app.get("/api/v1/databases")
            .header("x-forwarded-for", address)
            .bearer(bearer)
            .send()
            .await
    };
    for _ in 0..3 {
        from("192.0.2.7", "not-a-token").await.assert_unauthorized();
    }
    // The fourth refusal spends the budget: the address is shut out, even
    // with a good token, and its tokens are no longer looked at.
    let refused = from("192.0.2.7", "not-a-token").await;
    refused.assert_too_many_requests();
    refused.assert_header_exists("retry-after");
    from("192.0.2.7", &good).await.assert_too_many_requests();

    // Another address is not concerned, nor are the probes.
    from("192.0.2.8", &good).await.assert_ok();
    from("192.0.2.8", "not-a-token").await.assert_unauthorized();
    app.get("/healthz")
        .header("x-forwarded-for", "192.0.2.7")
        .send()
        .await
        .assert_ok();
}

#[tokio::test]
#[ignore = "needs the docker-compose stack"]
async fn two_instances_count_in_the_same_window() {
    let connect = async || {
        Store::connect(URL, Duration::from_secs(5))
            .await
            .expect("run `docker compose up -d` first")
    };
    let window = Duration::from_secs(3600);
    let one = RateLimiter::new("test", 3, window, connect().await);
    let two = RateLimiter::new("test", 3, window, connect().await);
    let key = format!("key-{}", std::process::id());

    assert!(one.try_acquire(&key).await.is_ok());
    assert!(two.try_acquire(&key).await.is_ok());
    assert!(one.try_acquire(&key).await.is_ok());
    let wait = two.try_acquire(&key).await.unwrap_err();
    assert!(
        wait > Duration::from_secs(3500) && wait <= window,
        "{wait:?}"
    );
    assert!(one.try_acquire(&key).await.is_err());

    // Another key, and the same key in another scope, have their own window.
    assert!(two.try_acquire(&format!("{key}-other")).await.is_ok());
    let other_scope = RateLimiter::new("test-other", 3, window, connect().await);
    assert!(other_scope.try_acquire(&key).await.is_ok());

    // A window that is over starts again.
    let short = RateLimiter::new("test-short", 1, Duration::from_millis(300), connect().await);
    assert!(short.try_acquire(&key).await.is_ok());
    assert!(short.try_acquire(&key).await.is_err());
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(short.try_acquire(&key).await.is_ok());
}
