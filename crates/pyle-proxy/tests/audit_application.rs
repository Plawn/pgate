//! `GET /api/v1/admin/audit?application=`, in-process, without a state
//! database: the sessions an application said it opened, as the console
//! looks for those of `pyle-mcp/` or `pyle-cli/run`.
//!
//! One test: the trail of a process is the one of the last application built
//! in it.

mod common;

use pyle_common::api::AuditResponse;
use pyle_proxy::PyledApp;
use pyle_proxy::audit::TARGET;
use r2e_test::{TestApp, TestJwt};

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn the_audit_trail_is_searched_by_application(app: TestApp, jwt: TestJwt) {
    let admin = jwt
        .token_builder("sub-carol")
        .claim("preferred_username", "carol")
        .client_roles("pyle-api", &["pyle-admin"])
        .build();
    for (user, application_name) in [
        ("alice", "pyle-mcp/claude-code"),
        ("bob", "pyle-cli/run"),
        ("dave", "psql"),
    ] {
        tracing::info!(
            target: TARGET,
            event = "pg_session_start",
            username = user,
            application_name,
            "pg session opened"
        );
    }

    let read = async |query: &str| -> Vec<String> {
        let found: AuditResponse = app
            .get(&format!("/api/v1/admin/audit{query}"))
            .bearer(&admin)
            .send()
            .await
            .json();
        found
            .events
            .into_iter()
            .map(|event| event.username.unwrap_or_default())
            .collect()
    };
    assert_eq!(read("?application=pyle-mcp%2F").await, ["alice"]);
    assert_eq!(read("?application=PYLE-CLI/run").await, ["bob"]);
    assert_eq!(
        read("?application=pyle-&event=pg_session_start").await,
        ["bob", "alice"]
    );
    assert_eq!(read("?application=pyle-&user=alice").await, ["alice"]);
    assert!(read("?application=pgadmin").await.is_empty());
    assert_eq!(read("?application=&event=pg_session_start").await.len(), 3);
}
