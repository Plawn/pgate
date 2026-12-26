//! `POST /api/v1/sync/users`: the directory tells of a change. In-process,
//! without a state database; the secret is the one of the development
//! configuration.

mod common;

use pgate_common::{DatabaseName, GroupName, RoleName, Sub, Username};
use pgate_proxy::PgatedApp;
use pgate_proxy::directory_sync::AUTHOR;
use pgate_proxy::locks::{LockState, Locks, unix_now};
use pgate_proxy::sessions::{CloseReason, NewSession, Sessions};
use r2e_test::{TestApp, TestJwt};
use serde_json::{Value, json};

const SECRET: &str = "pgate-webhook-dev-secret";

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn only_the_secret_gets_in(app: TestApp, jwt: TestJwt) {
    let body = json!({ "sub": "sub-bob", "state": "disabled" });
    app.post("/api/v1/sync/users")
        .json(&body)
        .send()
        .await
        .assert_unauthorized();
    app.post("/api/v1/sync/users")
        .bearer("not-the-secret")
        .json(&body)
        .send()
        .await
        .assert_unauthorized();
    // A user token, even an administrator's, is not the secret.
    let admin = jwt
        .token_builder("sub-carol")
        .claim("preferred_username", "carol")
        .client_roles("pgate-api", &["pgate-admin"])
        .build();
    app.post("/api/v1/sync/users")
        .bearer(&admin)
        .json(&body)
        .send()
        .await
        .assert_unauthorized();
    // Malformed JSON without valid secret still fails with 401 (auth before parsing).
    app.post("/api/v1/sync/users")
        .bearer("not-the-secret")
        .header("content-type", "application/json")
        .body("not-json")
        .send()
        .await
        .assert_unauthorized();
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn what_the_directory_tells_is_applied_at_once(
    app: TestApp,
    jwt: TestJwt,
    #[inject] locks: Locks,
    #[inject] sessions: Sessions,
) {
    let tell = async |body: Value| -> Value {
        let response = app
            .post("/api/v1/sync/users")
            .bearer(SECRET)
            .json(&body)
            .send()
            .await;
        response.assert_ok();
        response.json()
    };

    // Even before a certificate exists, disabling locks the identity so a
    // pre-existing JWT cannot mint a fresh certificate.
    let outcome = tell(json!({ "sub": "sub-bob", "state": "disabled" })).await;
    assert_eq!(outcome["known"], false);
    assert_eq!(outcome["locked"], true);
    assert!(matches!(locks.check("sub-bob"), LockState::Locked(_)));

    // Re-enabling lifts the directory lock.
    let outcome = tell(json!({ "sub": "sub-bob", "state": "enabled" })).await;
    assert_eq!(outcome["known"], true);
    assert_eq!(outcome["unlocked"], true);
    assert_eq!(locks.check("sub-bob"), LockState::Free);

    // bob logs in, as a member of db-app-read, and opens a session.
    let bob = jwt
        .token_builder("sub-bob")
        .claim("preferred_username", "bob")
        .claim("groups", json!(["db-app-read"]))
        .build();
    app.post("/api/v1/certs")
        .bearer(&bob)
        .json(&json!({ "csr": common::csr() }))
        .send()
        .await
        .assert_ok();
    let session = || NewSession {
        client_addr: "127.0.0.1:50000".into(),
        started_at: unix_now(),
        expires_at: unix_now() + 3600,
        granted_by: vec![GroupName::of("db-app-read")],
        ..NewSession::new(
            Sub::of("sub-bob"),
            Username::of("bob"),
            DatabaseName::of("demo"),
            RoleName::of("demo_ro"),
        )
    };
    let mut open = sessions.open(session()).await;

    // Still a member: nothing happens.
    let outcome = tell(json!({
        "sub": "sub-bob", "state": "enabled", "groups": ["db-app-read", "other"]
    }))
    .await;
    assert_eq!(outcome["known"], true);
    assert_eq!(outcome["groups_withdrawn"], false);
    assert_eq!(outcome["sessions_closed"], 0);
    // Groups left out: none is withdrawn.
    let outcome = tell(json!({ "sub": "sub-bob", "state": "enabled" })).await;
    assert_eq!(outcome["groups_withdrawn"], false);

    // Out of the group: the session that stood on it ends.
    let outcome = tell(json!({ "sub": "sub-bob", "state": "enabled", "groups": [] })).await;
    assert_eq!(outcome["groups_withdrawn"], true);
    assert_eq!(outcome["sessions_closed"], 1);
    assert!(matches!(
        open.closed().await,
        CloseReason::MembershipChanged { groups } if groups == ["db-app-read"]
    ));

    // Disabled: locked, in the name of the directory.
    let mut open = sessions.open(session()).await;
    let outcome = tell(json!({ "sub": "sub-bob", "state": "disabled" })).await;
    assert_eq!(outcome["locked"], true);
    assert_eq!(outcome["sessions_closed"], 1);
    assert!(matches!(open.closed().await, CloseReason::Locked { .. }));
    let LockState::Locked(lock) = locks.check("sub-bob") else {
        panic!("a disabled user is locked");
    };
    assert_eq!(lock.author, AUTHOR);
    assert_eq!(lock.reason, "disabled in the directory");
    assert_eq!(lock.username.as_deref(), Some("bob"));
    assert!(lock.expires_at.is_some());

    // Enabled again: the lock goes, since it is the directory's.
    let outcome = tell(json!({ "sub": "sub-bob", "state": "enabled" })).await;
    assert_eq!(outcome["unlocked"], true);
    assert_eq!(locks.check("sub-bob"), LockState::Free);
}
