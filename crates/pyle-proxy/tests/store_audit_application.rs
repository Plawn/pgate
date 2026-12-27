//! The audit trail of the state store searched by `application_name`,
//! against the `postgres-state` container of the docker-compose stack.
//!
//! `cargo test -p pyle-proxy --test store_audit_application -- --ignored`

use std::time::Duration;

use pyle_common::api::{AuditEvent, AuditQuery};
use pyle_proxy::locks::unix_now;
use pyle_proxy::store::Store;

const URL: &str = "postgres://pyle:pyle@localhost:5442/pyle";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack"]
async fn the_stored_trail_is_searched_by_a_part_of_the_application() {
    let store = Store::connect(URL, Duration::from_secs(5))
        .await
        .expect("run `docker compose up -d` first");
    let sub = format!("test-sub-{}-{}", std::process::id(), unix_now());
    let now_ms = unix_now() * 1000;
    let event = |n: u64, application_name: Option<&str>| AuditEvent {
        at_ms: now_ms - 1000 + n,
        instance: "pyled-test".into(),
        event: "pg_session_start".into(),
        sub: Some(sub.clone()),
        username: Some("erin".into()),
        session: None,
        database: Some("app".into()),
        detail: match application_name {
            Some(name) => serde_json::json!({ "application_name": name }),
            None => serde_json::json!({}),
        }
        .as_object()
        .cloned()
        .unwrap(),
    };
    store
        .audit_append(&[
            event(1, Some("pyle-mcp/claude-code")),
            event(2, Some("pyle-cli/run")),
            event(3, Some("100%_psql")),
            event(4, None),
        ])
        .await
        .unwrap();

    let query = AuditQuery {
        sub: Some(sub.clone()),
        ..AuditQuery::default()
    };
    let by = async |application: Option<&str>| -> Vec<String> {
        let found = store.audit_search(&query, application, 100).await.unwrap();
        found
            .into_iter()
            .map(|event| match event.detail.get("application_name") {
                Some(name) => name.as_str().unwrap().to_owned(),
                None => "-".to_owned(),
            })
            .collect()
    };
    assert_eq!(by(Some("pyle-mcp/")).await, ["pyle-mcp/claude-code"]);
    assert_eq!(by(Some("CLI/Run")).await, ["pyle-cli/run"]);
    assert_eq!(
        by(Some("pyle-")).await,
        ["pyle-cli/run", "pyle-mcp/claude-code"]
    );
    // Read as text, not as a pattern of LIKE.
    assert_eq!(by(Some("%_")).await, ["100%_psql"]);
    assert!(by(Some("_psq%")).await.is_empty());
    assert_eq!(by(None).await.len(), 4);
}
