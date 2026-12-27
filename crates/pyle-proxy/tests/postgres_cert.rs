//! `auth: cert` against the real PostgreSQL of docker-compose: `pyled`
//! signs itself a certificate named after the role, and the target lets it in
//! without a password.
//!
//! Ignored by default: needs `dev/gen-certs.sh` and `docker compose up -d
//! postgres-target`. Run with `cargo test --test postgres_cert -- --ignored`.

use secrecy::ExposeSecret;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use pyle_ca::CertificateAuthority;
use pyle_proxy::config::{DatabaseSettings, RoleSettings, UpstreamAuthMethod, UpstreamTls};
use pyle_proxy::pg::protocol::Startup;
use pyle_proxy::pg::upstream::{DatabaseCa, Target, Upstream, UpstreamError, connect};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn dev_cert(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../dev/certs")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn dev_database_ca() -> Arc<DatabaseCa> {
    let ttl = Duration::from_secs(60);
    Arc::new(DatabaseCa::from_pem(&dev_cert("db-ca.crt"), &dev_cert("db-ca.key"), ttl).unwrap())
}

fn target(ca: Arc<DatabaseCa>, roles: &[&str]) -> Target {
    let mut settings = DatabaseSettings::plaintext("localhost", 5441);
    settings.dbname = Some("demo".into());
    settings.tls = UpstreamTls::VerifyFull;
    settings.auth = UpstreamAuthMethod::Cert;
    for role in roles {
        settings
            .roles
            .insert(pyle_common::RoleName::of(role), RoleSettings::default());
    }
    Target::with_database_ca(
        &pyle_common::DatabaseName::of("demo"),
        &settings,
        Some(&dev_cert("target-ca.crt")),
        Some(ca),
    )
    .unwrap()
}

async fn login(target: &Target, role: &str) -> Result<Upstream, UpstreamError> {
    let startup = Startup {
        protocol: 3 << 16,
        user: "someone".into(),
        database: "demo".into(),
        params: vec![("application_name".into(), "postgres_cert".into())],
    };
    connect(
        target,
        &pyle_common::RoleName::of(role),
        target.role(role).unwrap(),
        &startup,
    )
    .await
}

/// The answer to a simple query, up to its `ReadyForQuery`, as text.
async fn query(upstream: &mut Upstream, sql: &str) -> String {
    let mut message = vec![b'Q'];
    message.extend_from_slice(&(sql.len() as u32 + 5).to_be_bytes());
    message.extend_from_slice(sql.as_bytes());
    message.push(0);
    upstream.stream.write_all(&message).await.unwrap();
    let mut answer = Vec::new();
    let mut buffer = [0u8; 4096];
    while !answer.ends_with(&[b'Z', 0, 0, 0, 5, b'I']) {
        let n = upstream.stream.read(&mut buffer).await.unwrap();
        assert!(n > 0, "the target closed the session");
        answer.extend_from_slice(&buffer[..n]);
    }
    String::from_utf8_lossy(&answer).into_owned()
}

#[tokio::test]
#[ignore = "needs the docker-compose postgres-target"]
async fn the_role_logs_in_with_a_certificate_and_no_password() {
    let target = target(dev_database_ca(), &["demo_cert"]);
    let mut upstream = login(&target, "demo_cert").await.unwrap();

    let who = query(&mut upstream, "select 'i am ' || current_user").await;
    assert!(who.contains("i am demo_cert"), "{who}");
    // PostgreSQL saw the certificate, and nothing else of the proxy.
    let seen = query(
        &mut upstream,
        "select 'cn=' || client_dn from pg_stat_ssl where pid = pg_backend_pid()",
    )
    .await;
    assert!(seen.contains("cn=/CN=demo_cert"), "{seen}");
    // And it has the grants of the role.
    let widgets = query(
        &mut upstream,
        "select 'some=' || (count(*) > 0) from widgets",
    )
    .await;
    assert!(widgets.contains("some=true"), "{widgets}");
}

#[tokio::test]
#[ignore = "needs the docker-compose postgres-target"]
async fn each_session_has_its_own_certificate() {
    let target = target(dev_database_ca(), &["demo_cert"]);
    let mut serials = Vec::new();
    for _ in 0..2 {
        let mut upstream = login(&target, "demo_cert").await.unwrap();
        let sql = "select 'serial=' || client_serial || ';' from pg_stat_ssl \
                   where pid = pg_backend_pid()";
        let answer = query(&mut upstream, sql).await;
        let serial = answer.split("serial=").nth(1).unwrap();
        serials.push(serial.split(';').next().unwrap().to_owned());
    }
    assert_ne!(serials[0], serials[1]);
}

#[tokio::test]
#[ignore = "needs the docker-compose postgres-target"]
async fn a_certificate_of_another_ca_is_refused() {
    // The user CA, say: PostgreSQL must not take it for a role.
    let other =
        CertificateAuthority::generate("not the database CA", Duration::from_secs(3600)).unwrap();
    let other = DatabaseCa::from_pem(
        &other.cert_pem,
        other.key_pem.expose_secret(),
        Duration::from_secs(60),
    )
    .unwrap();
    let target = target(Arc::new(other), &["demo_cert"]);

    let error = login(&target, "demo_cert").await.err().expect("refused");
    assert!(
        matches!(
            error,
            UpstreamError::Tls(_) | UpstreamError::Io(_) | UpstreamError::Refused { .. }
        ),
        "{error:?}"
    );
}

#[tokio::test]
#[ignore = "needs the docker-compose postgres-target"]
async fn a_role_the_target_asks_a_password_for_is_not_let_in() {
    // demo_ro has no `cert` line in pg_hba.conf: a certificate named demo_ro
    // is valid, and PostgreSQL still wants the password.
    let target = target(dev_database_ca(), &["demo_ro"]);
    let error = login(&target, "demo_ro").await.err().expect("refused");
    let UpstreamError::Auth(message) = &error else {
        panic!("{error:?}");
    };
    assert!(message.contains("pg_hba.conf"), "{message}");
}
