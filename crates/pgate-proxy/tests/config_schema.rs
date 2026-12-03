//! What the configuration cannot say: the values `pgated` used to refuse by
//! hand at startup are refused when the settings are read, by their types.

use pgate_proxy::config::PgateSettings;

fn read(yaml: &str) -> Result<PgateSettings, String> {
    serde_yaml::from_str(yaml).map_err(|error| error.to_string())
}

fn refusal(yaml: &str) -> String {
    read(yaml).expect_err("refused")
}

#[test]
fn a_certificate_lifetime_is_never_zero() {
    for section in ["ca", "database_ca"] {
        let error = refusal(&format!("{section}:\n  cert_ttl_secs: 0\n"));
        assert!(error.contains("cert_ttl_secs"), "{error}");
        assert!(error.contains("nonzero"), "{error}");
        let settings = read(&format!("{section}:\n  cert_ttl_secs: 60\n")).unwrap();
        let read = match section {
            "ca" => settings.ca.cert_ttl_secs,
            _ => settings.database_ca.cert_ttl_secs,
        };
        assert_eq!(read.get(), 60);
    }
}

#[test]
fn an_empty_value_is_an_unset_key() {
    let settings = read(concat!(
        "listener: { tls_ca: '', public_host: '' }\n",
        "auth: { jwks_url: '' }\n",
        "ca: { cert: '', key: '' }\n",
        "database_ca: { cert: '', key: ' ' }\n",
        "policy: { file: '' }\n",
        "databases:\n",
        "  app:\n",
        "    host: db.internal\n",
        "    tls_ca: ''\n",
        "    roles:\n",
        "      app_ro: { password: '' }\n",
    ))
    .unwrap();
    assert_eq!(settings.listener.tls_ca, None);
    assert_eq!(settings.listener.public_host, None);
    assert_eq!(settings.auth.jwks_url, None);
    assert_eq!((settings.ca.cert, settings.ca.key), (None, None));
    assert_eq!(settings.database_ca.cert, None);
    assert_eq!(settings.database_ca.key, None);
    assert_eq!(settings.policy.file, None);
    let app = &settings.databases["app"];
    assert_eq!(app.tls_ca, None);
    assert!(app.roles["app_ro"].password.is_none());

    let settings = read("policy: { file: /etc/pgate/policy.yaml }\n").unwrap();
    assert_eq!(
        settings.policy.file.as_deref(),
        Some("/etc/pgate/policy.yaml")
    );
}

#[test]
fn databases_and_roles_have_a_name() {
    let error = refusal("databases:\n  '':\n    host: db.internal\n");
    assert!(error.contains("empty"), "{error}");
    let error = refusal("databases:\n  app:\n    host: db.internal\n    roles:\n      '': {}\n");
    assert!(error.contains("empty"), "{error}");
}
