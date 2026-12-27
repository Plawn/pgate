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

fn live_archive() -> pyle_proxy::recording::Recordings {
    common::fake_s3::FakeS3::start().recordings(|c| c.live_ssh = true)
}

#[r2e::test(app=PyledApp,with=|b| b.override_bean(common::user_ca())
    .override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()).override_bean(live_archive())
    .override_config_value("pyle.console.actions", r2e::config::ConfigValue::List(["simulate","follow_ssh"].map(Into::into).to_vec())))]
async fn live_output_and_hypothetical_access_are_separately_authorized(
    app: TestApp,
    jwt: TestJwt,
    #[inject] recordings: pyle_proxy::recording::Recordings,
) {
    use pyle_common::recording::{RecordingStart, TerminalEvent};
    let token = |roles: &[&str]| {
        jwt.token_builder("s-carol")
            .claim("preferred_username", "carol")
            .claim("azp", "pyle-console")
            .client_roles("pyle-api", roles)
            .build()
    };
    let analyst = token(&["pyle-admin", "pyle-console-simulate"]);
    let watcher = token(&["pyle-admin", "pyle-console-follow-ssh"]);
    let simulate = "/api/v1/admin/policy/simulate";
    let query = json!({"sub":"s-alice","username":"alice","groups":["db-app-read"]});
    app.post(simulate)
        .bearer(&watcher)
        .json(&query)
        .send()
        .await
        .assert_forbidden();
    let result: serde_json::Value = app
        .post(simulate)
        .bearer(&analyst)
        .json(&query)
        .send()
        .await
        .json();
    assert_eq!(result["lock"], "free");
    assert_eq!(result["databases"][0]["roles"][0], "demo_ro");
    assert!(
        result["inventory"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "demo")
    );
    let rec = recordings
        .start_with(
            RecordingStart {
                resource_kind: pyle_common::ResourceKind::Ssh,
                engine: pyle_common::Engine::Postgres,
                protocol: pyle_common::Protocol::Postgres,
                session: pyle_common::SessionId::of("abcdef01"),
                sub: Sub::of("s-alice"),
                username: Username::of("alice"),
                database: DatabaseName::of("host"),
                role: RoleName::of("ubuntu"),
                client_addr: "127.0.0.1:50000".into(),
                started_at_ms: 1000,
                instance: "gateway".into(),
            },
            None,
        )
        .unwrap();
    rec.record_terminal(TerminalEvent::Input {
        at_ms: 1001,
        data: "private-input".into(),
    });
    rec.record_terminal(TerminalEvent::Output {
        at_ms: 1002,
        data: "hello".into(),
    });
    let path = "/api/v1/admin/sessions/abcdef01/live";
    app.post(path)
        .bearer(&analyst)
        .send()
        .await
        .assert_forbidden();
    let result: serde_json::Value = app.post(path).bearer(&watcher).send().await.json();
    assert_eq!(result, json!({"output":"hello"}));
    rec.finish("closed").await;
    app.post(path)
        .bearer(&watcher)
        .send()
        .await
        .assert_not_found();
}
