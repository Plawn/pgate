//! Full PostgreSQL SSLRequest and login through a separate mutually
//! authenticated private worker connection to a scripted TLS database.
mod common;
use common::{
    fake_pg::{Event, FakePostgres, Script},
    pg::connect_as,
    relay::{alice, open, proxy_to},
};
use pyle_proxy::pg::upstream::worker;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use serde_json::json;
use std::{fs, path::Path, time::Duration};

fn certificates(dir: &Path) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "test-worker-ca");
    fs::write(dir.join("ca.pem"), params.self_signed(&key).unwrap().pem()).unwrap();
    let issuer = Issuer::new(params, key);
    for name in ["gateway", "worker", "unregistered"] {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec![format!("{name}.example")]).unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        fs::write(dir.join(format!("{name}.pem")), cert.pem()).unwrap();
        fs::write(dir.join(format!("{name}.key")), key.serialize_pem()).unwrap();
    }
}

#[tokio::test]
async fn private_database_has_no_direct_fallback_and_recovers_after_worker_loss() {
    tokio::time::timeout(Duration::from_secs(20), scenario())
        .await
        .unwrap();
}

async fn scenario() {
    let dir = tempfile::tempdir().unwrap();
    certificates(dir.path());
    let files = |me: &str, peer: &str| {
        json!({
            "certificate":dir.path().join(format!("{me}.pem")),
            "private_key":dir.path().join(format!("{me}.key")),
            "peer_certificate":dir.path().join(format!("{peer}.pem")),
            "peer_ca":dir.path().join("ca.pem")
        })
    };
    let mut db = FakePostgres::start_with(Script::Echo, true).await;
    let target = db.target_with("demo", |s| {
        s.worker = Some(
            serde_json::from_value(json!({"listen":"127.0.0.1:0","tls":files("gateway","worker")}))
                .unwrap(),
        );
        s.connect_timeout_secs = 1;
    });
    let addr = target.worker_address().unwrap();
    let server = proxy_to(target).await;
    let cert = server.login(&alice());
    let postgres = db.addr;
    let start = |name: &str| {
        let config = dir.path().join(format!("{name}.yaml"));
        fs::write(
            &config,
            json!({
                "gateway":addr,"gateway_name":"gateway.example","postgres":postgres,
                "tls":files(name,"gateway")
            })
            .to_string(),
        )
        .unwrap();
        tokio::spawn(async move { worker::run(&config).await })
    };
    // Valid chain, wrong leaf. This must not reach the directly accessible target.
    let other = start("unregistered");
    let mut denied = server.tls(Some(&cert)).await;
    let error = connect_as(&mut denied, "demo_ro", "demo").await;
    assert!(error.code.starts_with("08"), "{error:?}");
    other.abort();
    for _ in 0..2 {
        let worker = start("worker");
        let mut client = server.tls(Some(&cert)).await;
        open(&mut client, "demo_ro", "demo").await;
        assert!(matches!(db.next_event().await, Event::Startup(_)));
        worker.abort();
        let _ = worker.await;
        assert_eq!(db.next_event().await, Event::Closed);
    }
    server.shutdown.cancel();
}
