mod common;
use base64::{Engine, engine::general_purpose::STANDARD};
use common::{
    fake_pg::{FakePostgres, Script, message},
    relay::{alice, open, proxy_to, wait_until},
};
use pyle_proxy::pg::strict::Settings;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn journals_survive_target_disconnect_and_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let public = STANDARD.encode(
        Ed25519KeyPair::from_pkcs8(key.as_ref())
            .unwrap()
            .public_key(),
    );
    let path = dir.path().join("key");
    std::fs::write(&path, key.as_ref()).unwrap();
    let db = FakePostgres::start(Script::Echo).await;
    let switch = pyle_testkit::Switch::start(db.addr).await.unwrap();
    let target = db.target_with("demo", |s| {
        s.port = switch.address.port();
        s.strict_audit = Some(Settings {
            directory: dir.path().into(),
            signing_key_file: path,
            max_session_bytes: 8192.try_into().unwrap(),
        });
    });
    let server = proxy_to(target).await;
    for n in 1..=2 {
        let mut client = server.tls(Some(&server.login(&alice()))).await;
        open(&mut client, "demo_ro", "demo").await;
        let msg = message(b'Q', b"select 1\0");
        client.write_all(&msg).await.unwrap();
        let mut echoed = vec![0; msg.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(msg, echoed);
        switch.set_up(false).await.unwrap();
        wait_until("signed final receipt", || {
            dir.path()
                .read_dir()
                .unwrap()
                .flatten()
                .filter(|f| f.path().extension().is_some_and(|ext| ext == "audit"))
                .filter(|f| pyle_audit::verify(&f.path(), &public).is_ok_and(|s| s.frames == 1))
                .count()
                == n
        })
        .await;
        switch.set_up(true).await.unwrap();
    }
}
