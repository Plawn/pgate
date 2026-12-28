//! External secret providers (`${infisical:...}` and `${http:...}`) and live
//! password rotation on upstream database targets.

mod common;

use std::time::Duration;

use pyle_proxy::PyledApp;
use pyle_proxy::config::PyleSettings;
use pyle_proxy::pg::upstream::{Targets, UpstreamAuth};
use r2e::config::InMemorySecretSource;
use r2e_test::TestApp;
use secrecy::ExposeSecret;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn write_temp_yaml(contents: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::Builder::new()
        .prefix("pyle-secrets-test-")
        .suffix(".yaml")
        .tempfile()
        .unwrap();
    std::io::Write::write_all(&mut file, contents.as_bytes()).unwrap();
    file
}

#[tokio::test]
async fn boot_resolves_infisical_placeholders_and_rotates_db_passwords_live() {
    let infisical = InMemorySecretSource::from([
        ("STORE_PASS", "store-secret-v1"),
        ("DEMO_RO_PASS", "ro-pass-v1"),
    ]);
    let yaml = write_temp_yaml(
        r#"
pyle:
  store:
    url: "postgres://pyle:${infisical:STORE_PASS}@localhost:5442/pyle"
  databases:
    demo:
      host: 127.0.0.1
      port: 5432
      tls: disable
      roles:
        demo_ro:
          password: "${infisical:DEMO_RO_PASS}"
"#,
    );
    let path = yaml.path().to_path_buf();
    let handle = infisical.clone();

    let app = TestApp::boot_with::<PyledApp>(move |b| {
        b.with_config_file(&path)
            .override_secret_source("infisical", handle)
            .with_secret_refresh_cooldown(Duration::ZERO)
            .override_bean(common::user_ca())
            .override_bean(common::pg_tls())
            .override_bean(common::store())
    })
    .await;
    let settings = app.bean::<PyleSettings>();
    let targets = app.bean::<Targets>();

    assert_eq!(
        settings.store.url(),
        Some("postgres://pyle:store-secret-v1@localhost:5442/pyle")
    );

    let target = targets.get("demo").expect("demo target");
    let UpstreamAuth::Password(source) = target.role("demo_ro").expect("demo_ro role") else {
        panic!("expected password auth");
    };
    let initial = source.current().expect("initial password");
    assert_eq!(initial.expose_secret(), "ro-pass-v1");

    // Rotate the password in the backing secret store: on-demand refresh picks
    // up the new value without restarting pyled.
    infisical.set("DEMO_RO_PASS", "ro-pass-v2");
    let rotated = source
        .refresh_if_changed(&initial)
        .await
        .expect("rotated password");
    assert_eq!(rotated.expose_secret(), "ro-pass-v2");
    assert_eq!(
        source.current().expect("current password").expose_secret(),
        "ro-pass-v2"
    );

    // Refreshing again without a change returns None.
    assert!(source.refresh_if_changed(&rotated).await.is_none());
}

#[tokio::test]
async fn generic_http_secret_provider_fetches_bulk_json_over_http() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let n = stream.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(
            req.contains("x-vault-token: test-token") || req.contains("X-Vault-Token: test-token"),
            "missing auth header in request:\n{req}"
        );
        let body = r#"{"data":{"data":{"DB_RO":"from-http-vault"}}}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });

    let yaml = write_temp_yaml(&format!(
        r#"
http:
  url: "http://{addr}/v1/secret/data/pyle"
  mode: "bulk"
  data-path: "data.data"
  auth-header-name: "X-Vault-Token"
  auth-header-value: "test-token"
pyle:
  databases:
    demo:
      host: 127.0.0.1
      port: 5432
      tls: disable
      roles:
        demo_ro:
          password: "${{http:DB_RO}}"
"#
    ));
    let path = yaml.path().to_path_buf();

    let app = TestApp::boot_with::<PyledApp>(move |b| {
        b.with_config_file(&path)
            .override_bean(common::user_ca())
            .override_bean(common::pg_tls())
            .override_bean(common::store())
    })
    .await;
    let targets = app.bean::<Targets>();

    server.await.unwrap();

    let target = targets.get("demo").expect("demo target");
    let UpstreamAuth::Password(source) = target.role("demo_ro").expect("demo_ro role") else {
        panic!("expected password auth");
    };
    assert_eq!(
        source.current().expect("password").expose_secret(),
        "from-http-vault"
    );
}

#[tokio::test]
async fn instance_and_database_role_passwords_rotate_live() {
    let infisical =
        InMemorySecretSource::from([("SHARED_RO", "shared-v1"), ("BILLING_RW", "billing-v1")]);
    let yaml = write_temp_yaml(
        r#"
pyle:
  instances:
    pg_prod:
      host: 127.0.0.1
      port: 5432
      tls: disable
      roles:
        dba_ro:
          read_only: true
          password: "${infisical:SHARED_RO}"
      databases:
        billing:
          roles:
            billing_rw:
              password: "${infisical:BILLING_RW}"
        users: {}
"#,
    );
    let path = yaml.path().to_path_buf();
    let handle = infisical.clone();

    let app = TestApp::boot_with::<PyledApp>(move |b| {
        b.with_config_file(&path)
            .override_secret_source("infisical", handle)
            .with_secret_refresh_cooldown(Duration::ZERO)
            .override_bean(common::user_ca())
            .override_bean(common::pg_tls())
            .override_bean(common::store())
    })
    .await;
    let targets = app.bean::<Targets>();

    let billing = targets.get("billing").expect("billing target");
    let users = targets.get("users").expect("users target");

    let UpstreamAuth::Password(shared_src) = billing.role("dba_ro").expect("dba_ro") else {
        panic!("expected password auth");
    };
    let UpstreamAuth::Password(users_src) = users.role("dba_ro").expect("dba_ro") else {
        panic!("expected password auth");
    };
    let UpstreamAuth::Password(billing_src) = billing.role("billing_rw").expect("billing_rw")
    else {
        panic!("expected password auth");
    };

    let shared_v1 = shared_src.current().unwrap();
    let billing_v1 = billing_src.current().unwrap();
    assert_eq!(shared_v1.expose_secret(), "shared-v1");
    assert_eq!(users_src.current().unwrap().expose_secret(), "shared-v1");
    assert_eq!(billing_v1.expose_secret(), "billing-v1");

    infisical.set("SHARED_RO", "shared-v2");
    infisical.set("BILLING_RW", "billing-v2");

    assert_eq!(
        shared_src
            .refresh_if_changed(&shared_v1)
            .await
            .unwrap()
            .expose_secret(),
        "shared-v2"
    );
    assert_eq!(
        billing_src
            .refresh_if_changed(&billing_v1)
            .await
            .unwrap()
            .expose_secret(),
        "billing-v2"
    );
}
