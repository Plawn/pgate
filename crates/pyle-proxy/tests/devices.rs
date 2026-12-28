//! A real TLS relay and an independent enrollment API sharing PostgreSQL.
#[path = "common/audit_rotation.rs"]
mod audit_rotation;
mod common;
#[path = "common/managed_lease.rs"]
mod managed_lease;

use base64::{Engine, engine::general_purpose::STANDARD};
use common::fake_pg::{FakePostgres, Script};
use common::pg::{ClientCert, Server, connect_as, read_refusal};
use common::relay::{open, policy};
use pyle_common::api::CertResponse;
use pyle_common::devices::{DeviceChallenge, DeviceProof, Inventory};
use pyle_proxy::{
    PyledApp, ca::UserCa, locks::Locks, pg::upstream::Targets, recording::Recordings,
    sessions::Sessions, store::Store,
};
use r2e::prelude::StatusCode;
use r2e_test::{TestApp, TestJwt};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use std::time::{Duration, SystemTime};

async fn request(
    app: &TestApp,
    token: &str,
    key: &Ed25519KeyPair,
    csr: &str,
    label: &str,
) -> Value {
    let reply = app
        .post("/api/v1/certs")
        .bearer(token)
        .json(&json!({"csr":csr,"device_capable":true}))
        .send()
        .await;
    reply.assert_status(StatusCode::ACCEPTED);
    let challenge: DeviceChallenge = reply.json();
    let mut device = DeviceProof {
        public_key: STANDARD.encode(key.public_key().as_ref()),
        nonce: challenge.nonce,
        signature: String::new(),
        label: label.into(),
        os: "test".into(),
        version: "0.1".into(),
        key_store: "tpm".into(),
        mdm: None,
    };
    device.signature = STANDARD.encode(key.sign(&device.message(&challenge.sub, csr)).as_ref());
    json!({"csr":csr,"device_capable":true,"device":device})
}

#[r2e::test(app=PyledApp, with=|b| b
    .override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::scoped_targets())
    .override_bean(managed_lease::verifier())
    .override_config_value("pyle.devices.mdm.max_posture_age_secs",3600)
    .override_config_value("pyle.store.url",std::env::var("PYLE_TEST_STORE_URL").unwrap())
    .override_config_value("pyle.devices.mode","manual")
    .override_config_value("pyle.devices.max_per_user",2)
)]
#[ignore = "requires an isolated PYLE_TEST_STORE_URL"]
async fn enrollment_and_selective_revocation(
    app: TestApp,
    jwt: TestJwt,
    #[inject] ca: UserCa,
    #[inject] store: Store,
    #[inject] audit: pyle_proxy::audit::Audit,
) {
    let tag = format!("{}-{}", std::process::id(), pyle_proxy::locks::unix_now());
    let token = |name: &str, roles: &[&str]| {
        jwt.token_builder(&format!("{name}-{tag}"))
            .claim("preferred_username", name)
            .claim("groups", json!(["db-app-read"]))
            .client_roles("pyle-api", roles)
            .build()
    };
    let user = token("alice", &[]);
    let admin = token("carol", &["pyle-admin"]);
    let target = FakePostgres::start(Script::Echo).await;
    let mut demo = target.target("demo");
    demo.read_only_roles
        .push(pyle_common::RoleName::of("demo_ro"));
    let targets = Targets::new([demo]);
    let policy = policy(&targets);
    let locks = Locks::new(store.clone(), Duration::from_secs(30));
    locks.resync().await.unwrap();
    let server = Server::start_with_ca(
        Default::default(),
        targets,
        policy,
        locks,
        Sessions::new(store.clone()),
        Recordings::none(),
        ca.clone(),
    )
    .await;
    let mut clients = Vec::new();
    let mut devices = Vec::new();
    app.post("/api/v1/certs")
        .bearer(&user)
        .json(&json!({"csr":common::csr()}))
        .send()
        .await
        .assert_forbidden();
    app.get("/api/v1/admin/devices")
        .bearer(&user)
        .send()
        .await
        .assert_forbidden();
    for label in ["first", "second"] {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let tls = rcgen::KeyPair::generate().unwrap();
        let csr = rcgen::CertificateParams::default()
            .serialize_request(&tls)
            .unwrap()
            .pem()
            .unwrap();
        let body = request(&app, &user, &key, &csr, label).await;
        let mut changed = body.clone();
        changed["device"]["label"] = json!("edited");
        app.post("/api/v1/certs/device")
            .bearer(&user)
            .json(&changed)
            .send()
            .await
            .assert_forbidden();
        app.post("/api/v1/certs/device")
            .bearer(&user)
            .json(&body)
            .send()
            .await
            .assert_forbidden();
        let mine: Inventory = app.get("/api/v1/devices").bearer(&user).send().await.json();
        let d = mine.devices.iter().find(|d| d.label == label).unwrap();
        assert_eq!(d.status, pyle_common::devices::DeviceStatus::Pending);
        let decision = json!({"id":d.id,"reason":"verified with owner"});
        app.post("/api/v1/admin/devices/approve")
            .bearer(&user)
            .json(&decision)
            .send()
            .await
            .assert_forbidden();
        app.post("/api/v1/admin/devices/approve")
            .bearer(&admin)
            .json(&decision)
            .send()
            .await
            .assert_ok();
        // An approval never makes the already consumed challenge usable again.
        app.post("/api/v1/certs/device")
            .bearer(&user)
            .json(&body)
            .send()
            .await
            .assert_forbidden();
        let body = request(&app, &user, &key, &csr, label).await;
        let reply = app
            .post("/api/v1/certs/device")
            .bearer(&user)
            .json(&body)
            .send()
            .await;
        reply.assert_ok();
        let cert: CertResponse = reply.json();
        let binding = ca
            .trust()
            .verify_pem(&cert.certificate, SystemTime::now())
            .unwrap()
            .identity
            .device
            .unwrap();
        assert_eq!(binding.id, d.id);
        assert!(!binding.tpm_attested);
        let cert = ClientCert {
            cert_pem: cert.certificate,
            key_pem: tls.serialize_pem(),
        };
        let mut client = server.tls(Some(&cert)).await;
        open(&mut client, "demo_ro", "demo").await;
        assert!(
            store
                .sessions()
                .await
                .unwrap()
                .iter()
                .any(|s| s.device_id.as_deref() == Some(&d.id))
        );
        clients.push(client);
        devices.push((decision, cert, key, csr));
    }
    let others: Inventory = app
        .get("/api/v1/devices")
        .bearer(&admin)
        .send()
        .await
        .json();
    assert!(others.devices.is_empty());
    let (decision, cert, key, csr) = &devices[0];
    audit_rotation::exercise(&store, &ca, cert).await;
    audit.install();
    app.post("/api/v1/admin/devices/revoke")
        .bearer(&admin)
        .json(decision)
        .send()
        .await
        .assert_ok();
    // Missed notification on the other instance. Its next resync must suffice.
    assert!(pyle_proxy::revocation::sync(&server.locks, &server.sessions).await);
    let closed = tokio::time::timeout(Duration::from_secs(4), read_refusal(&mut clients[0]))
        .await
        .unwrap();
    assert_eq!(closed.code, "57P01");
    let mut again = server.tls(Some(cert)).await;
    assert_eq!(
        connect_as(&mut again, "demo_ro", "demo").await.code,
        "28000"
    );
    app.post("/api/v1/admin/devices/approve")
        .bearer(&admin)
        .json(decision)
        .send()
        .await
        .assert_status(StatusCode::CONFLICT);
    let renewed = request(&app, &user, key, csr, "first").await;
    app.post("/api/v1/certs/device")
        .bearer(&user)
        .json(&renewed)
        .send()
        .await
        .assert_forbidden();
    // The client receives the refusal before the relay finishes TLS shutdown
    // and removes the revoked session from the local registry.
    common::relay::wait_until("the revoked device session was not released", || {
        server.sessions.local().len() == 1
    })
    .await;
    let open = server.sessions.local();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].device_id.as_deref(), devices[1].0["id"].as_str());
    drop(clients);
    common::relay::wait_until("the second device session was not released", || {
        server.sessions.local().is_empty()
    })
    .await;
    managed_lease::exercise(&app, &server, &user, &devices[1].2, &format!("alice-{tag}")).await;
    server.shutdown.cancel();
}
