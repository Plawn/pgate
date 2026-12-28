//! Two generations of a gateway serving one approved device and temporary role.
use crate::common::{
    fake_pg::{FakePostgres, Script, message},
    pg::{ClientCert, Server},
    relay::{open_with, wait_until},
    requests,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Empty};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use pyle_common::api::AuditEvent;
use pyle_proxy::{
    access_requests::Verdict,
    audit::{
        Audit,
        siem::{SiemFanout, SiemSinkConfig},
    },
    ca::UserCa,
    locks::Locks,
    pg::{strict::Settings, upstream::Targets},
    recording::Recordings,
    sessions::Sessions,
    store::Store,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
};

// Exercise the real HTTP exporter, including the final batch on shutdown.
async fn collector() -> (SiemFanout, mpsc::UnboundedReceiver<AuditEvent>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config: SiemSinkConfig = serde_json::from_value(json!({
        "type":"http_batch", "url":format!("http://{}/events",listener.local_addr().unwrap()),
        "auth_token":"sentinel-siem", "batch_size":8, "flush_interval_secs":60
    }))
    .unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tx = tx.clone();
            let service = service_fn(move |request: Request<Incoming>| {
                let tx = tx.clone();
                async move {
                    assert_eq!(request.uri().path(), "/events");
                    assert_eq!(request.headers()["authorization"], "sentinel-siem");
                    let bytes = request.into_body().collect().await.unwrap().to_bytes();
                    assert!(!String::from_utf8_lossy(&bytes).contains("sentinel-"));
                    for event in serde_json::from_slice::<Vec<AuditEvent>>(&bytes).unwrap() {
                        tx.send(event).unwrap();
                    }
                    Ok::<_, Infallible>(Response::new(Empty::<Bytes>::new()))
                }
            });
            tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
        }
    });
    (SiemFanout::start(&[config]).unwrap(), rx)
}

pub async fn exercise(store: &Store, ca: &UserCa, cert: &ClientCert) {
    let alice = ca
        .trust()
        .verify_pem(&cert.cert_pem, SystemTime::now())
        .unwrap()
        .identity;
    let device = &alice.device.as_ref().unwrap().id;
    let lead = requests::somebody("lea", &["leads"]);
    let instance = requests::with_store(store.clone());
    let request = instance
        .requests
        .create(&alice, requests::asking(600))
        .await
        .unwrap();
    instance
        .requests
        .decide(&lead, &request.id, Verdict::Approve)
        .await
        .unwrap();

    let (siem, mut received) = collector().await;
    let audit = Audit::with_siem(Store::memory(), false, None, "rotation", siem.clone());
    audit.install();
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("signing.der");
    let target = FakePostgres::start(Script::Echo).await;
    let mut keys = Vec::new();
    let mut sessions = Vec::new();
    // Keep the first session open across replacement, then write on both.
    for _ in 0..2 {
        let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        keys.push(
            STANDARD.encode(
                Ed25519KeyPair::from_pkcs8(der.as_ref())
                    .unwrap()
                    .public_key(),
            ),
        );
        std::fs::write(&key_file, der.as_ref()).unwrap();
        let db = target.target_with("demo", |s| {
            s.strict_audit = Some(Settings {
                directory: dir.path().into(),
                signing_key_file: key_file.clone(),
                max_session_bytes: 8192.try_into().unwrap(),
            })
        });
        let locks = Locks::new(store.clone(), Duration::from_secs(30));
        locks.resync().await.unwrap();
        let server = Server::start_with_ca(
            Default::default(),
            Targets::new([db]),
            instance.policy.clone(),
            locks,
            Sessions::new(store.clone()),
            Recordings::none(),
            ca.clone(),
        )
        .await;
        let mut client = server.tls(Some(cert)).await;
        open_with(
            &mut client,
            &[
                ("user", "demo_rw"),
                ("database", "demo"),
                ("application_name", "pyle-cli/run"),
            ],
        )
        .await;
        let id = server.sessions.local()[0].id.clone();
        sessions.push((server, id, client));
    }
    let mut checked = Vec::new();
    for (index, (server, id, mut client)) in sessions.into_iter().enumerate() {
        let frame = message(b'Q', b"select 'sentinel-sql'\0");
        client.write_all(&frame).await.unwrap();
        let mut echo = vec![0; frame.len()];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(frame, echo);
        drop(client);
        let path = dir.path().join(format!("{id}.audit"));
        wait_until("signed final receipt", || {
            pyle_audit::verify(&path, &keys[index])
                .is_ok_and(|s| s.session == id.as_str() && s.frames == 1)
        })
        .await;
        assert!(pyle_audit::verify(&path, &keys[1 - index]).is_err());
        let signed = std::fs::read_to_string(path).unwrap();
        assert!(!signed.contains("sentinel-"));
        let payload = signed.lines().next().unwrap().split_once(' ').unwrap().1;
        let receipt: Value = serde_json::from_str(payload).unwrap();
        checked.push((id, receipt));
        server.shutdown.cancel();
    }
    crate::common::trail::events(&audit, "pg_session_end", 2).await;
    siem.shutdown().await;
    let mut events = Vec::new();
    while let Ok(ev) = received.try_recv() {
        events.push(ev);
    }
    for (id, receipt) in checked {
        let matching = |name: &str| {
            let found = events
                .iter()
                .filter(|e| e.session.as_deref() == Some(id.as_str()) && e.event == name)
                .collect::<Vec<_>>();
            assert_eq!(found.len(), 1, "{name} for {id}");
            found[0]
        };
        let open = matching("pg_session_start");
        let close = matching("pg_session_end");
        assert_eq!(open.sub.as_deref(), Some(alice.sub.as_str()));
        assert_eq!(open.detail["device_id"], device.as_str());
        assert_eq!(open.detail["request"], request.id.as_str());
        assert_eq!(open.detail["application_name"], "pyle-cli/run");
        assert!(
            open.detail["serial"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert_eq!(open.detail["serial"], close.detail["serial"]);
        assert_eq!(open.sub, close.sub);
        assert_eq!(open.detail["device_id"], close.detail["device_id"]);
        assert_eq!(receipt["session"], id.as_str());
        assert_eq!(receipt["event"]["subject"], alice.sub.as_str());
        assert_eq!(receipt["event"]["device"], open.detail["device_id"]);
        assert_eq!(receipt["event"]["request"], open.detail["request"]);
        assert_eq!(receipt["event"]["role"], "demo_rw");
    }
}
