//! What the configuration cannot say: the values `pyled` used to refuse by
//! hand at startup are refused when the settings are read, by their types.

use pyle_proxy::config::{ObjectLock, PyleSettings};

fn read(yaml: &str) -> Result<PyleSettings, String> {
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
        "    tls_server_name: ''\n",
        "    roles:\n",
        "      app_ro: { password: '' }\n",
    ))
    .unwrap();
    assert_eq!(settings.listener.tls_ca, None);
    assert_eq!(settings.listener.public_host, None);
    assert!(settings.auth.jwks_url.is_none());
    assert!(settings.ca.cert.is_none() && settings.ca.key.is_none());
    assert_eq!(settings.database_ca.cert, None);
    assert!(settings.database_ca.key.is_none());
    assert_eq!(settings.policy.file, None);
    let app = &settings.databases["app"];
    assert_eq!(app.tls_ca, None);
    assert_eq!(app.tls_server_name, None);
    assert!(app.roles["app_ro"].password.is_none());

    let settings = read("policy: { file: /etc/pyle/policy.yaml }\n").unwrap();
    assert_eq!(
        settings.policy.file.as_deref(),
        Some("/etc/pyle/policy.yaml")
    );
}

#[test]
fn databases_and_roles_have_a_name() {
    let error = refusal("databases:\n  '':\n    host: db.internal\n");
    assert!(error.contains("empty"), "{error}");
    let error = refusal("databases:\n  app:\n    host: db.internal\n    roles:\n      '': {}\n");
    assert!(error.contains("empty"), "{error}");
}

#[test]
fn a_requestable_role_has_approvers_and_a_lifetime() {
    let rule = |more: &str| {
        format!(
            "policy:\n  requestable:\n    - group: devs\n      database: app\n      \
             roles: [app_rw]\n{more}"
        )
    };
    let settings = read(&rule(
        "      approvers: [leads]\n      max_ttl_secs: 3600\n",
    ))
    .unwrap();
    let [requestable] = &settings.policy.requestable[..] else {
        panic!("one rule")
    };
    assert_eq!(requestable.approvers, ["leads"]);
    assert_eq!(requestable.max_ttl_secs.get(), 3600);

    let error = refusal(&rule("      approvers: [leads]\n      max_ttl_secs: 0\n"));
    assert!(error.contains("nonzero"), "{error}");
    let error = refusal(&rule("      approvers: [leads]\n"));
    assert!(error.contains("max_ttl_secs"), "{error}");
    let error = refusal(&rule("      max_ttl_secs: 60\n"));
    assert!(error.contains("approvers"), "{error}");
    let error = refusal(&rule("      approvers: ['']\n      max_ttl_secs: 60\n"));
    assert!(error.contains("empty"), "{error}");
}

#[test]
fn the_webhook_of_access_requests_is_optional() {
    let settings = read("access_requests: { webhook_url: '' }\n").unwrap();
    assert!(settings.access_requests.webhook_url.is_none());
    let settings =
        read("access_requests: { webhook_url: 'https://hooks.example/T0/B0/private-path' }\n");
    let settings = settings.unwrap();
    assert!(settings.access_requests.webhook_url.is_some());
    // The URL of a webhook is its secret.
    assert!(!format!("{:?}", settings.access_requests).contains("private-path"));
    let error = refusal("access_requests: { webhook_timeout_secs: 0 }\n");
    assert!(error.contains("nonzero"), "{error}");
}

#[test]
fn the_archive_of_recordings_is_optional_and_never_kept_for_no_time() {
    let settings = read("recording: { bucket: '', region: '', endpoint: '' }\n").unwrap();
    let recording = &settings.recording;
    assert_eq!(recording.bucket, None);
    assert!(recording.region.is_none() && recording.endpoint.is_none());
    assert_eq!(recording.object_lock, ObjectLock::Compliance);
    assert_eq!(recording.retention_days.get(), 365);

    let settings = read(concat!(
        "recording: { bucket: audit, object_lock: bucket-default }\n",
        "databases:\n  app: { host: db.internal, record_sessions: true }\n",
    ))
    .unwrap();
    assert_eq!(settings.recording.bucket.as_deref(), Some("audit"));
    assert_eq!(settings.recording.object_lock, ObjectLock::BucketDefault);
    assert!(settings.databases["app"].record_sessions);

    for key in [
        "retention_days",
        "queue_statements",
        "segment_bytes",
        "flush_secs",
    ] {
        let error = refusal(&format!("recording: {{ {key}: 0 }}\n"));
        assert!(error.contains("nonzero"), "{error}");
    }
    let error = refusal("recording: { object_lock: none }\n");
    assert!(error.contains("object_lock"), "{error}");
    let error = refusal("recording: { buckets: audit }\n");
    assert!(error.contains("buckets"), "{error}");
}

#[test]
fn what_a_database_asks_of_the_authentication_is_a_level_or_several_and_an_age() {
    let asked = |yaml: &str| {
        let settings = read(&format!(
            "databases:\n  app: {{ host: db.internal, {yaml} }}\n"
        ));
        let app = &settings.unwrap().databases["app"];
        (app.require_acr.clone(), app.max_auth_age_secs)
    };
    assert_eq!(asked("port: 5432"), (vec![], None));
    // Keycloak numbers its levels; a number in the file is that level.
    assert_eq!(asked("require_acr: 2").0, ["2"]);
    assert_eq!(asked("require_acr: gold").0, ["gold"]);
    assert_eq!(asked("require_acr: [gold, '2']").0, ["gold", "2"]);
    let (levels, age) = asked("max_auth_age_secs: 900");
    assert!(levels.is_empty());
    assert_eq!(age.map(|age| age.get()), Some(900));

    let refused = |yaml: &str| refusal(&format!("databases:\n  app: {{ host: h, {yaml} }}\n"));
    let error = refused("require_acr: []");
    assert!(error.contains("require_acr"), "{error}");
    let error = refused("require_acr: ''");
    assert!(error.contains("empty"), "{error}");
    let error = refused("max_auth_age_secs: 0");
    assert!(error.contains("nonzero"), "{error}");
}

#[test]
fn the_console_is_on_unless_said_and_its_client_has_a_name() {
    let settings = read("listener: {}\n").unwrap();
    assert!(settings.console.enabled);
    assert_eq!(settings.console.client_id, "pyle-console");
    let settings = read("console: { enabled: false, client_id: pyle-web }\n").unwrap();
    assert!(!settings.console.enabled);
    assert_eq!(settings.console.client_id, "pyle-web");

    let error = refusal("console: { client_id: '' }\n");
    assert!(error.contains("client_id is empty"), "{error}");
    let error = refusal("console: { path: /ui }\n");
    assert!(error.contains("path"), "{error}");
}

#[test]
fn a_key_exchange_is_one_of_three_policies() {
    use pyle_proxy::config::KeyExchange;

    let settings = read("databases:\n  app: { host: db.internal }\n").unwrap();
    assert_eq!(settings.listener.tls_key_exchange, KeyExchange::PreferPq);
    assert_eq!(
        settings.databases["app"].tls_key_exchange,
        KeyExchange::PreferPq
    );

    for (written, policy) in [
        ("prefer-pq", KeyExchange::PreferPq),
        ("require-pq", KeyExchange::RequirePq),
        ("classical", KeyExchange::Classical),
    ] {
        let settings = read(&format!(
            "listener: {{ tls_key_exchange: {written} }}\n\
             databases:\n  app: {{ host: db.internal, tls_key_exchange: {written} }}\n"
        ))
        .unwrap();
        assert_eq!(settings.listener.tls_key_exchange, policy);
        assert_eq!(settings.databases["app"].tls_key_exchange, policy);
        assert_eq!(policy.as_str(), written);
    }

    let error = refusal("listener: { tls_key_exchange: X25519 }\n");
    assert!(error.contains("prefer-pq"), "{error}");
}

#[test]
fn inline_pem_keys_are_redacted_in_debug_output() {
    let settings = read(concat!(
        "listener:\n",
        "  tls_cert: |\n",
        "    -----BEGIN CERTIFICATE-----\n",
        "    PUBLICCERT\n",
        "    -----END CERTIFICATE-----\n",
        "  tls_key: |\n",
        "    -----BEGIN PRIVATE KEY-----\n",
        "    TOPSECRETKEY1\n",
        "    -----END PRIVATE KEY-----\n",
        "ca:\n",
        "  key: |\n",
        "    -----BEGIN PRIVATE KEY-----\n",
        "    TOPSECRETKEY2\n",
        "    -----END PRIVATE KEY-----\n",
        "database_ca:\n",
        "  key: |\n",
        "    -----BEGIN PRIVATE KEY-----\n",
        "    TOPSECRETKEY3\n",
        "    -----END PRIVATE KEY-----\n",
    ))
    .unwrap();
    let rendered = format!("{settings:?}");
    assert!(!rendered.contains("TOPSECRETKEY1"), "{rendered}");
    assert!(!rendered.contains("TOPSECRETKEY2"), "{rendered}");
    assert!(!rendered.contains("TOPSECRETKEY3"), "{rendered}");
    assert!(rendered.contains("inline PEM"), "{rendered}");
}

#[test]
fn nested_secrets_are_redacted_even_in_pretty_debug() {
    let settings = read(
        r#"
auth: {jwks_url: 'https://localhost/sentinel-jwks'}
recording: {endpoint: 'https://localhost/sentinel-bucket'}
store: {url: 'postgres://sentinel-store@localhost/state'}
ca: {signer: {type: vault, addr: https://localhost/sentinel-addr, key_name: ca, token: sentinel-vault}}
audit:
  siem:
    - {type: http_batch, url: https://localhost/sentinel-siem, auth_token: sentinel-http}
    - {type: splunk_hec, url: https://localhost/sentinel-hec, token: sentinel-splunk}
keycloak_sync: {admin_url: https://localhost/sentinel-admin, client_secret: sentinel-oidc}
sync_webhook: {secret: sentinel-sync}
scim: {bearer_token: sentinel-scim}
devices:
  mdm:
    webhook_secret: sentinel-mdm
    provider: {url: 'https://localhost/{serial}?key=sentinel-mdm-url', auth_token: sentinel-mdm-token}
access_requests:
  webhook_url: https://localhost/sentinel-url
  slack_signing_secret: sentinel-slack
  teams_webhook_secret: sentinel-teams
ssh:
  listener: {host_key: sentinel-host}
  user_ca: {key: sentinel-user}
  upstream_ca: {key: sentinel-upstream}
databases:
  demo: {host: localhost, roles: {reader: {password: sentinel-db}}}
"#,
    )
    .unwrap();
    assert_eq!(
        settings.keycloak_sync.client_secret(),
        Some("sentinel-oidc")
    );
    assert!(!format!("{settings:#?}").contains("sentinel-"));
    assert!(!format!("{settings:?}").contains("sentinel-"));
}

#[test]
fn published_schema_corpus_matches_the_real_parser() {
    let cases: Vec<(bool, serde_json::Value)> =
        serde_json::from_str(include_str!("../../../tests/contracts/configuration.json")).unwrap();
    for (i, (expected, settings)) in cases.iter().enumerate() {
        let json = serde_json::from_value::<PyleSettings>(settings.clone());
        assert_eq!(
            json.is_ok(),
            *expected,
            "JSON configuration case {}: {:?}",
            i + 1,
            json.err()
        );
        // serde_yaml represents externally tagged newtypes as YAML tags.
        let parsed = if settings.pointer("/devices/mdm/serial_source/oid").is_some() {
            read("devices: {mode: managed, mdm: {serial_source: !oid '1.2.3'}}")
        } else {
            read(&serde_yaml::to_string(settings).unwrap())
        };
        assert_eq!(
            parsed.is_ok(),
            *expected,
            "configuration case {}: {:?}",
            i + 1,
            parsed.err()
        );
    }
}

#[test]
fn schema_defaults_match_the_server() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../../../docs/reference/pyle.schema.json")).unwrap();
    let props = |name: &str| &doc["$defs"][name]["properties"];
    let config = read(
        "databases: { demo: { host: db } }\n\
         instances: { pg: { host: db, databases: { app: {} } } }\n\
         ssh: { hosts: { demo: { address: ssh } } }",
    )
    .unwrap();
    let db = &config.databases["demo"];
    let inst = &config.instances["pg"];
    let inst_db = &inst.databases.0["app"];
    let mut checked = 0;
    macro_rules! defaults {
        ($name:literal,$item:expr,$($field:ident),+) => {{
            let fields=props($name);
            $(assert_eq!(fields[stringify!($field)]["default"],serde_json::json!($item.$field));checked+=1;)+
        }}
    }
    defaults!(
        "DatabaseSettings",
        db,
        port,
        engine,
        connect_timeout_secs,
        log_queries_max_bytes
    );
    assert_eq!(
        props("DatabaseSettings")["tls_key_exchange"]["default"],
        db.tls_key_exchange.as_str()
    );
    assert_eq!(props("DatabaseSettings")["tls"]["default"], "verify-full");
    assert_eq!(db.tls, pyle_proxy::config::UpstreamTls::VerifyFull);
    defaults!(
        "InstanceSettings",
        inst,
        port,
        engine,
        connect_timeout_secs,
        log_queries_max_bytes
    );
    assert_eq!(
        props("InstanceSettings")["tls_key_exchange"]["default"],
        inst.tls_key_exchange.as_str()
    );
    assert_eq!(props("InstanceSettings")["tls"]["default"], "verify-full");
    assert_eq!(inst.tls, pyle_proxy::config::UpstreamTls::VerifyFull);
    defaults!("InstanceDatabaseSettings", inst_db, inherit_roles);
    defaults!("ListenerSettings", config.listener, listen, max_sessions);
    defaults!("CaSettings", config.ca, cert_ttl_secs);
    defaults!("SshHostSettings", config.ssh.hosts["demo"], port);
    defaults!(
        "AuditSettings",
        config.audit,
        retention_days,
        redact_content
    );
    defaults!("ConsoleSettings", config.console, enabled, client_id);
    defaults!(
        "RecordingSettings",
        config.recording,
        live_ssh,
        retention_days
    );
    assert_eq!(
        props("RecordingSettings")["object_lock"]["default"],
        "compliance"
    );
    assert_eq!(config.recording.object_lock, ObjectLock::Compliance);
    assert_eq!(props("Operation")["mode"]["default"], "observe");
    assert_eq!(
        pyle_proxy::pg::operation::Mode::default(),
        pyle_proxy::pg::operation::Mode::Observe
    );
    assert_eq!(
        checked + 6,
        doc["$defs"]
            .as_object()
            .unwrap()
            .values()
            .filter_map(|s| s["properties"].as_object())
            .flat_map(|p| p.values())
            .filter(|p| p.get("default").is_some())
            .count()
    );
}
