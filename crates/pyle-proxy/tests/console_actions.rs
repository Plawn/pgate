mod common;
use pyle_common::{DatabaseName, RoleName, Sub, Username, api::ConsoleSessionResponse};
use pyle_proxy::{
    PyledApp,
    sessions::{NewSession, Sessions},
};
use r2e_test::{TestApp, TestJwt};
use serde_json::json;

#[r2e::test(app=PyledApp,with=|b| b.override_bean(common::user_ca())
    .override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store())
    .override_config_value("pyle.console.actions", r2e::config::ConfigValue::List(["request","decide","close_session"].map(Into::into).to_vec())))]
async fn console_permissions_are_checked_on_the_server(
    app: TestApp,
    jwt: TestJwt,
    #[inject] sessions: Sessions,
) {
    let token = |roles: &[&str]| {
        jwt.token_builder("s-carol")
            .claim("preferred_username", "carol")
            .claim("azp", "pyle-console")
            .client_roles("pyle-api", roles)
            .build()
    };
    let reader = token(&["pyle-admin"]);
    let operator = token(&["pyle-admin", "pyle-console-close-session"]);
    let non_admin = token(&["pyle-console-close-session"]);
    let session = sessions
        .open(NewSession::new(
            Sub::of("s-alice"),
            Username::of("alice"),
            DatabaseName::of("demo"),
            RoleName::of("demo_ro"),
        ))
        .await;
    let url = format!("/api/v1/admin/sessions/{}", session.id());
    for who in [&reader, &non_admin] {
        app.delete(&url).bearer(who).send().await.assert_forbidden();
    }
    let opened: ConsoleSessionResponse = app
        .get("/api/v1/admin/console")
        .bearer(&operator)
        .send()
        .await
        .json();
    assert_eq!(opened.permissions, ["close_session"]);
    app.post("/api/v1/requests")
        .bearer(&operator)
        .json(&json!({"database":"demo","role":"demo_rw","reason":"incident","ttl_secs":60}))
        .send()
        .await
        .assert_forbidden();
    app.post("/api/v1/admin/requests/abcd/approve")
        .bearer(&operator)
        .send()
        .await
        .assert_forbidden();
    app.post("/api/v1/certs")
        .bearer(&operator)
        .json(&json!({"csr":common::csr()}))
        .send()
        .await
        .assert_forbidden();
    app.delete(&url).bearer(&operator).send().await.assert_ok();
    session.finish().await;
}
