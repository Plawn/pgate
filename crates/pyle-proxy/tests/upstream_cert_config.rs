//! `auth: cert` and `pyle.database_ca`: what the configuration must say
//! before `pyled` starts.

use secrecy::ExposeSecret;
use std::sync::Arc;
use std::time::Duration;

use pyle_ca::CertificateAuthority;
use pyle_proxy::config::{
    DatabaseSettings, PyleSettings, RoleSettings, UpstreamAuthMethod, UpstreamTls,
};
use pyle_proxy::pg::upstream::{DatabaseCa, Target, UpstreamAuth};

const HOUR: Duration = Duration::from_secs(3600);

fn database_ca() -> Arc<DatabaseCa> {
    let ca = CertificateAuthority::generate("db CA", HOUR).unwrap();
    Arc::new(
        DatabaseCa::from_pem(
            &ca.cert_pem,
            ca.key_pem.expose_secret(),
            Duration::from_secs(60),
        )
        .unwrap(),
    )
}

fn by_certificate() -> DatabaseSettings {
    let mut settings = DatabaseSettings::plaintext("db.internal", 5432);
    settings.tls = UpstreamTls::VerifyFull;
    settings.auth = UpstreamAuthMethod::Cert;
    settings
        .roles
        .insert(pyle_common::RoleName::of("app_ro"), RoleSettings::default());
    settings
}

fn refusal(settings: &DatabaseSettings, ca: Option<Arc<DatabaseCa>>) -> String {
    let server_ca = CertificateAuthority::generate("server CA", HOUR).unwrap();
    match Target::with_database_ca(
        &pyle_common::DatabaseName::of("app"),
        settings,
        Some(&server_ca.cert_pem),
        ca,
    ) {
        Ok(_) => panic!("accepted"),
        Err(error) => error,
    }
}

#[test]
fn the_setting_reads_as_cert_or_scram() {
    let cert: UpstreamAuthMethod = serde_json::from_str("\"cert\"").unwrap();
    assert_eq!(cert, UpstreamAuthMethod::Cert);
    assert_eq!(UpstreamAuthMethod::default(), UpstreamAuthMethod::Scram);
    assert_eq!(PyleSettings::default().database_ca.cert_ttl_secs.get(), 300);
}

#[test]
fn every_role_of_a_cert_database_logs_in_by_certificate() {
    let server_ca = CertificateAuthority::generate("server CA", HOUR).unwrap();
    let target = Target::with_database_ca(
        &pyle_common::DatabaseName::of("app"),
        &by_certificate(),
        Some(&server_ca.cert_pem),
        Some(database_ca()),
    )
    .unwrap();
    assert!(matches!(
        target.role("app_ro"),
        Some(UpstreamAuth::Certificate(_))
    ));
}

#[test]
fn cert_needs_the_database_ca() {
    assert!(refusal(&by_certificate(), None).contains("pyle.database_ca"));
}

#[test]
fn cert_needs_tls() {
    let mut settings = by_certificate();
    settings.tls = UpstreamTls::Disable;
    assert!(refusal(&settings, Some(database_ca())).contains("verify-full"));
}

#[test]
fn cert_takes_no_password() {
    let mut settings = by_certificate();
    settings.roles.get_mut("app_ro").unwrap().password = Some("secret".into());
    let error = refusal(&settings, Some(database_ca()));
    assert!(error.contains("roles.app_ro"), "{error}");
    assert!(!error.contains("secret"));
}

#[test]
fn the_user_ca_is_refused_as_database_ca() {
    let dir = std::env::temp_dir().join(format!("pyle-db-ca-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, content: &str| {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let user = CertificateAuthority::generate("user CA", HOUR).unwrap();
    let db = CertificateAuthority::generate("db CA", HOUR).unwrap();

    let mut settings = PyleSettings::default();
    assert!(DatabaseCa::from_settings(&settings).unwrap().is_none());

    settings.ca.cert = Some(write("user.crt", &user.cert_pem));
    settings.database_ca.cert = Some(write("db.crt", &db.cert_pem));
    let error = DatabaseCa::from_settings(&settings).expect_err("no key");
    assert!(error.contains("go together"), "{error}");

    settings.database_ca.key = Some(write("db.key", db.key_pem.expose_secret()).into());
    assert!(DatabaseCa::from_settings(&settings).unwrap().is_some());

    // A copy of the user CA under another path is still the user CA.
    settings.database_ca.cert = Some(write("copy.crt", &user.cert_pem));
    settings.database_ca.key = Some(write("copy.key", user.key_pem.expose_secret()).into());
    let error = DatabaseCa::from_settings(&settings).expect_err("same CA");
    assert!(error.contains("user CA"), "{error}");

    // Inline PEM works the same way, including the user CA comparison.
    settings.ca.cert = Some(user.cert_pem.clone());
    settings.database_ca.cert = Some(db.cert_pem.clone());
    settings.database_ca.key = Some(db.key_pem.clone());
    assert!(DatabaseCa::from_settings(&settings).unwrap().is_some());

    settings.database_ca.cert = Some(user.cert_pem.clone());
    settings.database_ca.key = Some(user.key_pem.clone());
    let error = DatabaseCa::from_settings(&settings).expect_err("inline same CA");
    assert!(error.contains("user CA"), "{error}");

    std::fs::remove_dir_all(&dir).ok();
}
