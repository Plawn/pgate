//! `POST /api/v1/certs` and `GET /api/v1/ca`, in-process. Tokens are minted by
//! r2e's `TestJwt`, shaped like Keycloak's (`groups`, `resource_access`).

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use pyle_common::api::{CaResponse, CertResponse};
use pyle_proxy::PyledApp;
use pyle_proxy::ca::UserCa;
use pyle_proxy::locks::Locks;
use r2e_test::{TestApp, TestJwt};
use serde_json::json;

fn token(jwt: &TestJwt, sub: &str, username: &str, groups: &[&str]) -> String {
    jwt.token_builder(sub)
        .claim("preferred_username", username)
        .claim("groups", json!(groups))
        .build()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn issues_a_certificate_carrying_the_token_identity(
    app: TestApp,
    jwt: TestJwt,
    #[inject] ca: UserCa,
) {
    let response = app
        .post("/api/v1/certs")
        .bearer(&token(&jwt, "sub-alice", "alice", &["db-app-read"]))
        .json(&json!({ "csr": common::csr() }))
        .send()
        .await;
    response.assert_ok();
    let body: CertResponse = response.json();

    let verified = ca
        .trust()
        .verify_pem(&body.certificate, SystemTime::now())
        .unwrap();
    assert_eq!(verified.identity.sub, "sub-alice");
    assert_eq!(verified.identity.username, "alice");
    assert_eq!(verified.identity.groups, ["db-app-read"]);
    assert!(!verified.identity.is_admin);
    assert_eq!(verified.serial, body.serial);
    assert_eq!(body.ca_chain, ca.chain_pem());

    let expected = now_secs() + common::CERT_TTL.as_secs();
    assert!(body.not_after.abs_diff(expected) <= 5, "{}", body.not_after);
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn admin_comes_from_the_role_of_our_client_only(
    app: TestApp,
    jwt: TestJwt,
    #[inject] ca: UserCa,
) {
    let issue = async |token: String| {
        let response = app
            .post("/api/v1/certs")
            .bearer(&token)
            .json(&json!({ "csr": common::csr() }))
            .send()
            .await;
        response.assert_ok();
        let body: CertResponse = response.json();
        ca.trust()
            .verify_pem(&body.certificate, SystemTime::now())
            .unwrap()
            .identity
    };

    let admin = jwt
        .token_builder("sub-carol")
        .client_roles("pyle-api", &["pyle-admin"])
        .build();
    assert!(issue(admin).await.is_admin);

    // Same role name, but on the realm, on another client or as a plain
    // `roles` claim: not an admin.
    let lookalike = jwt
        .token_builder("sub-mallory")
        .roles(&["pyle-admin"])
        .realm_roles(&["pyle-admin"])
        .client_roles("other-client", &["pyle-admin"])
        .build();
    assert!(!issue(lookalike).await.is_admin);
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn identity_in_the_request_is_ignored(app: TestApp, jwt: TestJwt, #[inject] ca: UserCa) {
    // Extra body fields and a CSR subject must not leak into the certificate.
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "sub-admin");
    let csr = params.serialize_request(&key).unwrap().pem().unwrap();

    let response = app
        .post("/api/v1/certs")
        .bearer(&token(&jwt, "sub-alice", "alice", &[]))
        .json(&json!({
            "csr": csr,
            "sub": "sub-admin",
            "username": "root",
            "groups": ["db-app-write"],
            "admin": true,
        }))
        .send()
        .await;
    response.assert_ok();
    let body: CertResponse = response.json();
    let identity = ca
        .trust()
        .verify_pem(&body.certificate, SystemTime::now())
        .unwrap()
        .identity;
    assert_eq!(identity.sub, "sub-alice");
    assert_eq!(identity.username, "alice");
    assert!(identity.groups.is_empty());
    assert!(!identity.is_admin);
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn rejects_missing_and_invalid_tokens(app: TestApp, jwt: TestJwt) {
    let body = json!({ "csr": common::csr() });
    let post = |token: Option<String>| {
        let request = app.post("/api/v1/certs").json(&body);
        match token {
            Some(token) => request.bearer(&token),
            None => request,
        }
    };

    post(None).send().await.assert_unauthorized();
    post(Some(TestJwt::malformed_token()))
        .send()
        .await
        .assert_unauthorized();
    post(Some(jwt.token_builder("sub-alice").expired().build()))
        .send()
        .await
        .assert_unauthorized();
    post(Some(jwt.wrong_issuer_token("sub-alice")))
        .send()
        .await
        .assert_unauthorized();
    post(Some(jwt.wrong_audience_token("sub-alice")))
        .send()
        .await
        .assert_unauthorized();
    post(Some(jwt.wrong_algorithm_token("sub-alice")))
        .send()
        .await
        .assert_unauthorized();
    // Signed by somebody else's key.
    let forger = TestJwt::with_config(
        b"not-the-key-pyled-trusts-0123456789abcdef",
        jwt.issuer(),
        jwt.audience(),
    );
    post(Some(forger.token("sub-alice", &[])))
        .send()
        .await
        .assert_unauthorized();
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn ttl_is_capped_by_the_server(app: TestApp, jwt: TestJwt) {
    let issue = async |ttl: serde_json::Value| {
        app.post("/api/v1/certs")
            .bearer(&token(&jwt, "sub-alice", "alice", &[]))
            .json(&json!({ "csr": common::csr(), "ttl_secs": ttl }))
            .send()
            .await
    };

    // Shorter than the server's lifetime: granted.
    let short: CertResponse = issue(json!(600)).await.json();
    assert!(short.not_after.abs_diff(now_secs() + 600) <= 5);

    // Longer: capped.
    let long: CertResponse = issue(json!(30 * 24 * 3600)).await.json();
    let cap = now_secs() + common::CERT_TTL.as_secs();
    assert!(long.not_after.abs_diff(cap) <= 5, "{}", long.not_after);

    issue(json!(0)).await.assert_bad_request();
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn rejects_a_bad_csr(app: TestApp, jwt: TestJwt) {
    let bearer = token(&jwt, "sub-alice", "alice", &[]);
    app.post("/api/v1/certs")
        .bearer(&bearer)
        .json(&json!({ "csr": "not a csr" }))
        .send()
        .await
        .assert_bad_request();

    // A token that cannot be carried by a certificate is refused, not truncated.
    let groups: Vec<String> = (0..200).map(|i| format!("group-{i}")).collect();
    let crowded = jwt
        .token_builder("sub-alice")
        .claim("groups", json!(groups))
        .build();
    app.post("/api/v1/certs")
        .bearer(&crowded)
        .json(&json!({ "csr": common::csr() }))
        .send()
        .await
        .assert_forbidden();
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn a_locked_identity_gets_no_certificate(app: TestApp, jwt: TestJwt, #[inject] locks: Locks) {
    locks.insert(common::lock("sub-bob"));
    let issue = async |sub: &str| {
        app.post("/api/v1/certs")
            .bearer(&token(&jwt, sub, sub, &[]))
            .json(&json!({ "csr": common::csr() }))
            .send()
            .await
    };
    issue("sub-bob").await.assert_forbidden();
    issue("sub-alice").await.assert_ok();

    locks.remove("sub-bob");
    issue("sub-bob").await.assert_ok();
}

#[r2e::test(
    app = PyledApp,
    with = |b| b
        .override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store())
        .override_config_value("pyle.api.cert_rate_limit.max", 3)
        .override_config_value("pyle.api.cert_rate_limit.window_secs", 3600)
)]
async fn issuance_is_rate_limited_per_identity(app: TestApp, jwt: TestJwt) {
    let issue = async |sub: &str| {
        app.post("/api/v1/certs")
            .bearer(&token(&jwt, sub, sub, &[]))
            .json(&json!({ "csr": common::csr() }))
            .send()
            .await
    };
    for _ in 0..3 {
        issue("sub-alice").await.assert_ok();
    }
    let refused = issue("sub-alice").await;
    refused.assert_too_many_requests();
    refused.assert_header_exists("retry-after");

    // Another identity has its own budget.
    issue("sub-bob").await.assert_ok();
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn ca_is_public(app: TestApp, #[inject] ca: UserCa) {
    let response = app.get("/api/v1/ca").send().await;
    response.assert_ok();
    let body: CaResponse = response.json();
    assert_eq!(body.ca_chain, ca.chain_pem());
    assert!(body.ca_chain.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(!body.ca_chain.contains("PRIVATE KEY"));
}

#[r2e::test(app = PyledApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn login_parameters_are_public(app: TestApp) {
    let response = app.get("/api/v1/auth").send().await;
    response.assert_ok();
    let body: pyle_common::api::AuthConfigResponse = response.json();
    assert_eq!(body.client_id, "pyle-cli");
    assert!(body.issuer.ends_with("/realms/pyle"), "{}", body.issuer);
}

#[r2e::test(app = PyledApp, with = |b| b
    .override_config_value("pyle.api.tpm_enrollment",concat!(env!("CARGO_MANIFEST_DIR"),"/tests/fixtures/tpm.json"))
    .override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn enrolled_subject_must_prove_key_creation(app: TestApp, jwt: TestJwt) {
    let alice = token(&jwt, "sub-alice", "alice", &[]);
    let bob = token(&jwt, "sub-bob", "bob", &[]);
    let url = "/api/v1/certs/challenge";
    app.post(url).send().await.assert_unauthorized();
    app.post(url).bearer(&bob).send().await.assert_forbidden();
    let response = app.post(url).bearer(&alice).send().await;
    response.assert_ok();
    let challenge: pyle_common::api::TpmChallenge = response.json();
    assert_eq!(challenge.challenge.len(), 44);
    for body in [
        json!({"csr":common::csr()}),
        json!({"csr":common::csr(),"attestation":{"attestation":challenge.challenge,"signature":""}}),
    ] {
        app.post("/api/v1/certs")
            .bearer(&alice)
            .json(&body)
            .send()
            .await
            .assert_forbidden();
    }
}

#[r2e::test(app=PyledApp,with=|b| b.override_bean(common::user_ca())
    .override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store())
    .override_config_value("pyle.console.enabled",false)
    .override_config_value("pyle.auth.workload.provider","github")
    .override_config_value("pyle.auth.workload.repository","org/app")
    .override_config_value("pyle.auth.workload.repository_id","11")
    .override_config_value("pyle.auth.workload.environment","prod")
    .override_config_value("pyle.auth.workload.workflow_ref","release@main")
    .override_config_value("pyle.auth.workload.branch","main")
    .override_config_value("pyle.auth.workload.group","db-app-read"))]
async fn workload_certificate_is_limited_to_the_run(
    app: TestApp,
    jwt: TestJwt,
    #[inject] ca: UserCa,
) {
    let build = |branch: &str| {
        jwt.token_builder("repo:org/app:environment:prod")
            .claim("iat", now_secs())
            .claim("repository", "org/app")
            .claim("repository_id", "11")
            .claim("environment", "prod")
            .claim("workflow_ref", "release@main")
            .claim("ref", branch)
            .claim("event_name", "push")
            .claim("sha", "a".repeat(40))
            .claim("run_id", "20")
            .claim("run_attempt", "1")
            .claim("groups", json!(["db-app-write"]))
            .client_roles("pyle-api", &["pyle-admin"])
            .build()
    };
    let body = json!({"csr":common::csr()});
    app.post("/api/v1/certs")
        .bearer(&build("refs/heads/other"))
        .json(&body)
        .send()
        .await
        .assert_forbidden();
    let bearer = build("refs/heads/main");
    app.get("/api/v1/admin/locks")
        .bearer(&bearer)
        .send()
        .await
        .assert_forbidden();
    let result = app
        .post("/api/v1/certs")
        .bearer(&bearer)
        .json(&body)
        .send()
        .await;
    result.assert_ok();
    let issued: CertResponse = result.json();
    let cert = ca
        .trust()
        .verify_pem(&issued.certificate, SystemTime::now())
        .unwrap();
    assert_eq!(cert.identity.sub, "gh:11:20:1");
    assert_eq!(cert.identity.groups, ["db-app-read"]);
    assert!(!cert.identity.is_admin);
    assert!(cert.not_after.duration_since(UNIX_EPOCH).unwrap().as_secs() <= now_secs() + 300);
}

fn scoped_targets() -> pyle_proxy::pg::upstream::Targets {
    use pyle_proxy::{
        config::{DatabaseSettings, RoleSettings},
        pg::upstream::{Target, Targets},
    };
    let mut demo = DatabaseSettings::plaintext("127.0.0.1", 1);
    for name in ["demo_ro", "demo_rw"] {
        demo.roles.insert(
            pyle_common::RoleName::of(name),
            RoleSettings {
                read_only: name == "demo_ro",
                ..Default::default()
            },
        );
    }
    Targets::new([Target::new(&pyle_common::DatabaseName::of("demo"), &demo, None).unwrap()])
}

#[r2e::test(app=PyledApp,with=|b| b.override_bean(common::user_ca())
    .override_bean(common::pg_tls()).override_bean(scoped_targets()).override_bean(common::store()))]
async fn delegated_identity_loses_admin_and_is_bounded_by_parent(
    app: TestApp,
    jwt: TestJwt,
    #[inject] ca: UserCa,
) {
    let parent = jwt
        .token_builder("parent")
        .claim("preferred_username", "alice")
        .claim("groups", json!(["db-app-write"]))
        .client_roles("pyle-api", &["pyle-admin"])
        .build();
    let body =
        |role: &str| json!({"csr":common::csr(),"delegation":{"database":"demo","role":role}});
    app.post("/api/v1/certs")
        .bearer(&parent)
        .json(&body("demo_rw"))
        .send()
        .await
        .assert_forbidden();
    app.post("/api/v1/certs")
        .bearer(&token(&jwt, "bob", "bob", &[]))
        .json(&body("demo_ro"))
        .send()
        .await
        .assert_forbidden();
    let response = app
        .post("/api/v1/certs")
        .bearer(&parent)
        .json(&body("demo_ro"))
        .send()
        .await;
    response.assert_ok();
    let issued: CertResponse = response.json();
    let cert = ca
        .trust()
        .verify_pem(&issued.certificate, SystemTime::now())
        .unwrap();
    let list = "/api/v1/admin/delegations";
    let revoke = "/api/v1/admin/delegations/revoke";
    let reason = json!({"id":issued.serial,"reason":"job cancelled"});
    let bob = token(&jwt, "bob", "bob", &[]);
    app.get(list).bearer(&bob).send().await.assert_forbidden();
    app.post(revoke)
        .bearer(&bob)
        .json(&reason)
        .send()
        .await
        .assert_forbidden();
    let snapshot: serde_json::Value = app.get(list).bearer(&parent).send().await.json();
    assert_eq!(snapshot["delegations"][0]["serial"], issued.serial);
    app.post(revoke)
        .bearer(&parent)
        .json(&reason)
        .send()
        .await
        .assert_ok();
    app.post(revoke)
        .bearer(&parent)
        .json(&reason)
        .send()
        .await
        .assert_not_found();
    assert_eq!(cert.identity.sub, "parent");
    assert_eq!(cert.identity.delegation.unwrap().role, "demo_ro");
    assert!(!cert.identity.is_admin);
    assert!(cert.not_after.duration_since(UNIX_EPOCH).unwrap().as_secs() <= now_secs() + 300);
}
