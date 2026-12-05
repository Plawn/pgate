//! `/api/v1/admin`: locks and sessions, in-process, without a state database.

mod common;

use pgate_common::api::{LockInfo, LockResponse, LocksResponse, SessionsResponse};
use pgate_common::{DatabaseName, RoleName, Sub, Username};
use pgate_proxy::PgatedApp;
use pgate_proxy::locks::Locks;
use pgate_proxy::sessions::{CloseReason, NewSession, Sessions};
use r2e_test::{TestApp, TestJwt};
use serde_json::json;

fn user(jwt: &TestJwt, name: &str) -> String {
    jwt.token_builder(&format!("sub-{name}"))
        .claim("preferred_username", name)
        .claim("groups", json!(["db-app-read"]))
        .build()
}

fn admin(jwt: &TestJwt) -> String {
    jwt.token_builder("sub-carol")
        .claim("preferred_username", "carol")
        .client_roles("pgate-api", &["pgate-admin"])
        .build()
}

fn session_of(name: &str) -> NewSession {
    NewSession {
        client_addr: "127.0.0.1:50000".into(),
        started_at: 1,
        expires_at: 2,
        ..NewSession::new(
            Sub::of(&format!("sub-{name}")),
            Username::of(name),
            DatabaseName::of("demo"),
            RoleName::of("demo_ro"),
        )
    }
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn every_admin_route_needs_the_admin_role(app: TestApp, jwt: TestJwt) {
    app.get("/api/v1/admin/locks")
        .send()
        .await
        .assert_unauthorized();

    let alice = user(&jwt, "alice");
    for path in ["/api/v1/admin/locks", "/api/v1/admin/sessions"] {
        app.get(path).bearer(&alice).send().await.assert_forbidden();
    }
    app.post("/api/v1/admin/locks")
        .bearer(&alice)
        .json(&json!({ "sub": "sub-bob", "reason": "because" }))
        .send()
        .await
        .assert_forbidden();
    for path in ["/api/v1/admin/locks/sub-bob", "/api/v1/admin/sessions/abc"] {
        app.delete(path)
            .bearer(&alice)
            .send()
            .await
            .assert_forbidden();
    }
    let locks: LocksResponse = app
        .get("/api/v1/admin/locks")
        .bearer(&admin(&jwt))
        .send()
        .await
        .json();
    assert!(locks.locks.is_empty());
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn a_lock_stops_certificates_and_closes_sessions(
    app: TestApp,
    jwt: TestJwt,
    #[inject] sessions: Sessions,
) {
    let (admin, bob) = (admin(&jwt), user(&jwt, "bob"));
    let issue = async || {
        app.post("/api/v1/certs")
            .bearer(&bob)
            .json(&json!({ "csr": common::csr() }))
            .send()
            .await
    };
    let lock = async |body: serde_json::Value| {
        app.post("/api/v1/admin/locks")
            .bearer(&admin)
            .json(&body)
            .send()
            .await
    };

    // Nobody has seen bob yet: his name means nothing.
    lock(json!({ "user": "bob", "reason": "stolen laptop" }))
        .await
        .assert_not_found();
    issue().await.assert_ok();

    lock(json!({ "user": "bob", "reason": "  " }))
        .await
        .assert_bad_request();
    lock(json!({ "reason": "stolen laptop" }))
        .await
        .assert_bad_request();
    lock(json!({ "user": "bob", "sub": "sub-bob", "reason": "stolen laptop" }))
        .await
        .assert_bad_request();
    lock(json!({ "user": "bob", "reason": "stolen laptop", "ttl_secs": 0 }))
        .await
        .assert_bad_request();

    let mut bob_session = sessions.open(session_of("bob")).await;
    let _alice_session = sessions.open(session_of("alice")).await;

    let locked: LockResponse = lock(json!({ "user": "bob", "reason": "stolen laptop" }))
        .await
        .json();
    assert_eq!(locked.sessions_closed, 1);
    assert_eq!(locked.lock.sub, "sub-bob");
    assert_eq!(locked.lock.username.as_deref(), Some("bob"));
    assert_eq!(locked.lock.author, "carol");
    assert_eq!(locked.lock.expires_at, None);
    assert_eq!(
        bob_session.closed().await,
        CloseReason::Locked {
            reason: "stolen laptop".into()
        }
    );

    let refused = issue().await;
    refused.assert_forbidden();
    assert!(
        refused.text().contains("stolen laptop"),
        "{}",
        refused.text()
    );
    app.get("/api/v1/databases")
        .bearer(&bob)
        .send()
        .await
        .assert_forbidden();

    let listed: LocksResponse = app
        .get("/api/v1/admin/locks")
        .bearer(&admin)
        .send()
        .await
        .json();
    assert_eq!(listed.locks, std::slice::from_ref(&locked.lock));

    // Unlocked by name; a second time there is nothing left to remove.
    let removed: LockInfo = app
        .delete("/api/v1/admin/locks/bob")
        .bearer(&admin)
        .send()
        .await
        .json();
    assert_eq!(removed, locked.lock);
    app.delete("/api/v1/admin/locks/bob")
        .bearer(&admin)
        .send()
        .await
        .assert_not_found();
    issue().await.assert_ok();
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn a_lock_can_name_a_sub_and_an_end(app: TestApp, jwt: TestJwt) {
    let admin = admin(&jwt);
    let locked: LockResponse = app
        .post("/api/v1/admin/locks")
        .bearer(&admin)
        .json(&json!({ "sub": "sub-never-seen", "reason": "contract ended", "ttl_secs": 3600 }))
        .send()
        .await
        .json();
    assert_eq!(locked.lock.username, None);
    assert_eq!(locked.sessions_closed, 0);
    assert_eq!(locked.lock.expires_at, Some(locked.lock.created_at + 3600));
    app.delete("/api/v1/admin/locks/sub-never-seen")
        .bearer(&admin)
        .send()
        .await
        .assert_ok();
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn sessions_are_listed_and_closed_one_by_one(
    app: TestApp,
    jwt: TestJwt,
    #[inject] sessions: Sessions,
) {
    let admin = admin(&jwt);
    let agent = NewSession {
        application_name: Some("pgate-mcp/claude-code".into()),
        ..session_of("alice")
    };
    let mut alice = sessions.open(agent).await;
    let _bob = sessions.open(session_of("bob")).await;

    let raw: serde_json::Value = app
        .get("/api/v1/admin/sessions")
        .bearer(&admin)
        .send()
        .await
        .json();
    let listed: SessionsResponse = serde_json::from_value(raw.clone()).unwrap();
    assert_eq!(listed.sessions.len(), 2);
    let target = listed
        .sessions
        .iter()
        .find(|session| session.username == "alice")
        .unwrap();
    assert_eq!(target.id, *alice.id());
    assert_eq!(target.database, "demo");
    assert_eq!(target.instance, sessions.instance());
    assert_eq!(
        target.application_name.as_deref(),
        Some("pgate-mcp/claude-code")
    );
    // A client that stated no name: no field at all.
    let bob = &raw["sessions"][usize::from(listed.sessions[0].username == "alice")];
    assert_eq!(bob["username"], "bob");
    assert!(bob.get("application_name").is_none(), "{bob}");

    app.delete(&format!("/api/v1/admin/sessions/{}", target.id))
        .bearer(&admin)
        .send()
        .await
        .assert_ok();
    assert_eq!(
        alice.closed().await,
        CloseReason::Killed {
            author: Some(Username::of("carol")),
        }
    );
    app.delete("/api/v1/admin/sessions/nope")
        .bearer(&admin)
        .send()
        .await
        .assert_not_found();
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn a_locked_administrator_administers_nothing(
    app: TestApp,
    jwt: TestJwt,
    #[inject] locks: Locks,
) {
    let carol = admin(&jwt);
    locks.insert(common::lock("sub-carol"));

    for path in ["/api/v1/admin/locks", "/api/v1/admin/sessions"] {
        let refused = app.get(path).bearer(&carol).send().await;
        refused.assert_forbidden();
        assert!(refused.text().contains("this identity is locked"));
    }
    app.post("/api/v1/admin/locks")
        .bearer(&carol)
        .json(&json!({ "sub": "sub-bob", "reason": "revenge" }))
        .send()
        .await
        .assert_forbidden();
    // Not even their own lock.
    for path in [
        "/api/v1/admin/locks/sub-carol",
        "/api/v1/admin/sessions/abc",
    ] {
        app.delete(path)
            .bearer(&carol)
            .send()
            .await
            .assert_forbidden();
    }
    assert_eq!(locks.list().len(), 1);

    locks.remove("sub-carol");
    app.get("/api/v1/admin/locks")
        .bearer(&carol)
        .send()
        .await
        .assert_ok();
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn an_ambiguous_user_name_requires_an_explicit_sub(
    app: TestApp,
    jwt: TestJwt,
    #[inject] locks: Locks,
) {
    let admin = admin(&jwt);
    locks
        .remember(&pgate_common::Identity::of("sub-alice-1", "alice", ["g"]))
        .await;
    locks
        .remember(&pgate_common::Identity::of("sub-alice-2", "alice", ["g"]))
        .await;

    let conflict = app
        .post("/api/v1/admin/locks")
        .bearer(&admin)
        .json(&json!({ "user": "alice", "reason": "reassigned" }))
        .send()
        .await;
    assert_eq!(conflict.status, 409);
    let body = conflict.text();
    assert!(
        body.contains("sub-alice-1") && body.contains("sub-alice-2"),
        "{body}"
    );

    // Locking each explicitly by sub succeeds; unlocking by ambiguous name conflicts.
    for sub in ["sub-alice-1", "sub-alice-2"] {
        app.post("/api/v1/admin/locks")
            .bearer(&admin)
            .json(&json!({ "sub": sub, "reason": "reassigned" }))
            .send()
            .await
            .assert_ok();
    }
    let unlock_conflict = app
        .delete("/api/v1/admin/locks/alice")
        .bearer(&admin)
        .send()
        .await;
    assert_eq!(unlock_conflict.status, 409);

    app.delete("/api/v1/admin/locks/sub-alice-1")
        .bearer(&admin)
        .send()
        .await
        .assert_ok();
}
