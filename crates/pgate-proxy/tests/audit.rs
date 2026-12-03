//! `GET /api/v1/admin/audit`, in-process, without a state database: the
//! events are the ones this instance remembers.
//!
//! One test: the trail of a process is the one of the last application built
//! in it.

mod common;

use pgate_common::api::AuditResponse;
use pgate_proxy::PgatedApp;
use r2e_test::{TestApp, TestJwt};
use serde_json::json;

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn the_audit_trail_is_read_by_administrators(app: TestApp, jwt: TestJwt) {
    let bob = jwt
        .token_builder("sub-bob")
        .claim("preferred_username", "bob")
        .claim("groups", json!(["db-app-read"]))
        .build();
    let admin = jwt
        .token_builder("sub-carol")
        .claim("preferred_username", "carol")
        .client_roles("pgate-api", &["pgate-admin"])
        .build();

    app.get("/api/v1/admin/audit")
        .send()
        .await
        .assert_unauthorized();
    app.get("/api/v1/admin/audit")
        .bearer(&bob)
        .send()
        .await
        .assert_forbidden();

    for _ in 0..2 {
        app.post("/api/v1/certs")
            .bearer(&bob)
            .json(&json!({ "csr": common::csr() }))
            .send()
            .await
            .assert_ok();
    }

    let read = async |query: &str| -> AuditResponse {
        app.get(&format!("/api/v1/admin/audit{query}"))
            .bearer(&admin)
            .send()
            .await
            .json()
    };
    let found = read("?user=bob&event=cert_issued").await;
    assert!(!found.persisted);
    assert_eq!(found.events.len(), 2);
    for event in &found.events {
        assert_eq!(event.event, "cert_issued");
        assert_eq!(event.sub.as_deref(), Some("sub-bob"));
        assert_eq!(event.username.as_deref(), Some("bob"));
        assert!(event.detail["serial"].is_string(), "{event:?}");
        assert!(event.detail["not_after"].is_u64(), "{event:?}");
        assert!(!event.instance.is_empty());
    }
    // Newest first.
    assert!(found.events[0].at_ms >= found.events[1].at_ms);

    assert_eq!(read("?sub=sub-bob&limit=1").await.events.len(), 1);
    assert!(read("?user=nobody").await.events.is_empty());
    assert!(
        read("?user=bob&event=pg_session_start")
            .await
            .events
            .is_empty()
    );
    assert!(read("?user=bob&since=4102444800").await.events.is_empty());
    assert_eq!(read("?user=bob&since=1").await.events.len(), 2);
}
