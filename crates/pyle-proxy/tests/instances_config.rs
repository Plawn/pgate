//! Compact multi-database configuration (`pyle.instances`, `roles: [...]`,
//! and multi-database policy rules).

use pyle_common::{Engine, Protocol};
use pyle_proxy::config::PyleSettings;
use pyle_proxy::pg::upstream::{Target, Targets};
use pyle_proxy::policy::Policy;

fn read(yaml: &str) -> Result<PyleSettings, String> {
    serde_yaml::from_str(yaml).map_err(|error| error.to_string())
}

#[test]
fn instance_list_and_map_inheritance_with_explicit_overrides() {
    let settings = read(
        r#"
instances:
  pg_prod:
    host: pg-prod.internal
    port: 5432
    tls: disable
    log_queries: true
    record_sessions: true
    require_acr: 2
    max_auth_age_secs: 600
    roles:
      dba_ro:
        read_only: true
      app_rw: {}
    databases:
      billing:
      users: {}
      orders:
        dbname: orders_v2
        log_queries: false
        record_sessions: false
        require_acr: [gold, platinum]
        max_auth_age_secs: 120
        connect_timeout_secs: 25
        roles:
          orders_admin: {}
      isolated:
        inherit_roles: false
        roles: [isolated_ro]
"#,
    )
    .unwrap();

    let resolved = settings.resolved_databases().unwrap();
    assert_eq!(resolved.len(), 4);

    let billing = &resolved["billing"];
    assert_eq!(billing.source, "pyle.instances.pg_prod.databases.billing");
    assert_eq!(billing.tls_ca_source, "pyle.instances.pg_prod.tls_ca");
    assert_eq!(billing.settings.host, "pg-prod.internal");
    assert_eq!(billing.settings.dbname, None);
    assert!(billing.settings.log_queries);
    assert!(billing.settings.record_sessions);
    assert_eq!(billing.settings.require_acr, ["2"]);
    assert_eq!(
        billing.settings.max_auth_age_secs.map(|v| v.get()),
        Some(600)
    );
    assert!(billing.settings.roles["dba_ro"].read_only);
    assert!(billing.settings.roles.contains_key("app_rw"));
    assert_eq!(
        billing.role_password_keys["dba_ro"],
        "pyle.instances.pg_prod.roles.dba_ro.password"
    );

    let orders = &resolved["orders"];
    assert_eq!(orders.settings.dbname.as_deref(), Some("orders_v2"));
    assert!(!orders.settings.log_queries);
    assert!(!orders.settings.record_sessions);
    assert_eq!(orders.settings.require_acr, ["gold", "platinum"]);
    assert_eq!(
        orders.settings.max_auth_age_secs.map(|v| v.get()),
        Some(120)
    );
    assert_eq!(orders.settings.connect_timeout_secs, 25);
    assert_eq!(orders.settings.roles.len(), 3);
    assert_eq!(
        orders.role_password_keys["orders_admin"],
        "pyle.instances.pg_prod.databases.orders.roles.orders_admin.password"
    );

    let isolated = &resolved["isolated"];
    assert_eq!(isolated.settings.roles.len(), 1);
    assert!(isolated.settings.roles.contains_key("isolated_ro"));
}

#[test]
fn instance_list_shorthand_and_roles_shorthand() {
    let settings = read(
        r#"
instances:
  pg_prod:
    host: pg-prod.internal
    tls: disable
    roles: [dba_ro, app_rw]
    databases: [billing, users, orders]
policy:
  rules:
    - group: devs
      databases: [billing, users, orders]
      roles: [dba_ro]
"#,
    )
    .unwrap();

    let resolved = settings.resolved_databases().unwrap();
    assert_eq!(resolved.len(), 3);
    let targets: Vec<Target> = resolved
        .iter()
        .map(|(name, r)| Target::new(name, &r.settings, None).unwrap())
        .collect();
    let targets = Targets::new(targets);
    let _policy = Policy::new(settings.policy.rules.clone(), &targets).unwrap();
}

#[test]
fn duplicate_logical_database_names_are_rejected() {
    let between_sections = read(
        r#"
databases:
  billing: { host: a.internal }
instances:
  pg_prod:
    host: b.internal
    databases: [billing]
"#,
    )
    .unwrap();
    let err = between_sections.resolved_databases().unwrap_err();
    assert!(err.contains("billing"), "{err}");
    assert!(err.contains("pyle.databases.billing"), "{err}");
    assert!(
        err.contains("pyle.instances.pg_prod.databases.billing"),
        "{err}"
    );

    let between_instances = read(
        r#"
instances:
  pg_a:
    host: a.internal
    databases: [billing]
  pg_b:
    host: b.internal
    databases: [billing]
"#,
    )
    .unwrap();
    let err = between_instances.resolved_databases().unwrap_err();
    assert!(err.contains("billing"), "{err}");
    assert!(err.contains("pg_a"), "{err}");
    assert!(err.contains("pg_b"), "{err}");
}

#[test]
fn ports_and_device_policy_see_instance_databases() {
    let settings = read(
        r#"
store:
  url: postgres://pyle:pyle@localhost/pyle
listeners:
  mysql: { listen: "0.0.0.0:6306" }
instances:
  mysql_prod:
    engine: mysql
    host: mysql.internal
    roles: [ro]
    databases: [billing, users]
devices:
  mode: manual
  databases:
    billing:
      require: approved
      roles:
        ro: approved
"#,
    )
    .unwrap();

    let ports = settings.ports().unwrap();
    assert!(ports.contains_key(&Protocol::Mysql));
    assert_eq!(
        settings.resolved_databases().unwrap()["billing"]
            .settings
            .engine,
        Engine::Mysql
    );
    settings.devices.validate(&settings).unwrap();

    let bad_device = read(
        r#"
store:
  url: postgres://pyle:pyle@localhost/pyle
instances:
  pg_prod:
    host: pg.internal
    roles: [ro]
    databases: [billing]
devices:
  mode: manual
  databases:
    billing:
      roles:
        missing_role: approved
"#,
    )
    .unwrap();
    let err = bad_device.devices.validate(&bad_device).unwrap_err();
    assert!(err.contains("missing_role"), "{err}");
}

#[test]
fn multi_database_policy_rules_expand_and_validate() {
    let rules: pyle_policy::Rules = serde_yaml::from_str(
        r#"
rules:
  - group: devs
    databases: [billing, users]
    roles: [ro]
  - group: finance
    database: billing
    roles: [rw]
requestable:
  - group: devs
    databases: [billing, users]
    roles: [rw]
    approvers: [leads]
    max_ttl_secs: 3600
"#,
    )
    .unwrap();
    assert_eq!(rules.rules.len(), 3);
    assert_eq!(rules.rules[0].database, "billing");
    assert_eq!(rules.rules[1].database, "users");
    assert_eq!(rules.rules[2].database, "billing");
    assert_eq!(rules.requestable.len(), 2);
    assert!(rules.problems().is_empty());

    // Overlapping (group, database) between `database:` and `databases:` is caught by problems().
    let overlap: pyle_policy::Rules = serde_yaml::from_str(
        r#"
rules:
  - group: devs
    databases: [billing, users]
    roles: [ro]
  - group: devs
    database: billing
    roles: [rw]
"#,
    )
    .unwrap();
    assert_eq!(overlap.problems().len(), 1);
    assert!(overlap.problems()[0].contains("two rules"));

    for bad in [
        "rules: [{ group: devs, databases: [], roles: [ro] }]",
        "rules: [{ group: devs, database: a, databases: [b], roles: [ro] }]",
        "rules: [{ group: devs, roles: [ro] }]",
        "rules: [{ group: devs, databases: [a, a], roles: [ro] }]",
    ] {
        assert!(
            serde_yaml::from_str::<pyle_policy::Rules>(bad).is_err(),
            "{bad}"
        );
    }
}
