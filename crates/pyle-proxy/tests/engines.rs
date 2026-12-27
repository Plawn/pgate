//! Driver -> private SDK listener -> mTLS gateway -> upstream.
mod common;
use common::pg::{Server, alice};
use pyle_client::{
    store::*,
    tunnel::{ApplicationName, Connection, Tunnel},
};
use pyle_common::{DatabaseName, Engine, GroupName, RoleName, api::EndpointInfo};
use pyle_proxy::{
    config::{DatabaseSettings, ListenerSettings, PolicyRule, RoleSettings, UpstreamAuthMethod},
    pg::upstream::{Target, Targets},
    policy::Policy,
};
use tokio::net::TcpListener;

const USER: &str = "demo_ro";
async fn setup(
    engine: Engine,
    port: u16,
    role: &str,
) -> (
    tempfile::TempDir,
    Connection,
    pyle_proxy::sessions::Sessions,
) {
    setup_wire(engine, port, role, engine.default_protocol()).await
}
async fn setup_wire(
    engine: Engine,
    port: u16,
    role: &str,
    protocol: pyle_common::Protocol,
) -> (
    tempfile::TempDir,
    Connection,
    pyle_proxy::sessions::Sessions,
) {
    let db = DatabaseName::of("analytics");
    let mut config = DatabaseSettings::plaintext("127.0.0.1", port);
    config.engine = engine;
    if protocol == pyle_common::Protocol::ClickhouseNative {
        config.native_port = Some(port)
    }
    config.auth = UpstreamAuthMethod::Password;
    config.dbname = Some(
        if engine == Engine::Clickhouse {
            "default"
        } else {
            "demo"
        }
        .into(),
    );
    config.roles.insert(
        RoleName::of(USER),
        RoleSettings {
            password: Some("test-only".into()),
            read_only: false,
        },
    );
    let ca = if engine == Engine::Mysql {
        config.tls = pyle_proxy::config::UpstreamTls::VerifyFull;
        Some(std::fs::read_to_string("../../dev/certs/target-ca.crt").unwrap())
    } else {
        None
    };
    let targets = Targets::new([Target::new(&db, &config, ca.as_deref()).unwrap()]);
    let policy = Policy::new(
        vec![PolicyRule {
            group: GroupName::of("db-app-read"),
            database: db,
            roles: vec![RoleName::of(USER)],
        }],
        &targets,
    )
    .unwrap();
    let s = Server::start_full(ListenerSettings::default(), targets, policy).await;
    let sessions = s.sessions.clone();
    let cert = s.login(&alice());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        while let Ok((tcp, addr)) = listener.accept().await {
            tokio::spawn(pyle_proxy::proxy::serve(
                protocol,
                s.context.clone(),
                tcp,
                addr,
                s.shutdown.clone(),
            ));
        }
    });
    let root = tempfile::tempdir().unwrap();
    let dir = Home::from_root(root.path().to_owned()).profile("test");
    let mut profile = Profile {
        server: "https://localhost".into(),
        issuer: String::new(),
        client_id: String::new(),
        token_endpoint: String::new(),
        revocation_endpoint: None,
        identity: alice(),
        serial: "test".into(),
        not_after: u64::MAX,
        token_store: TokenStore::File,
        pg: None,
        endpoints: [(
            protocol,
            EndpointInfo {
                host: Some("localhost".into()),
                port,
                ca: Some(s.server_cert),
            },
        )]
        .into(),
        databases: vec![pyle_common::api::DatabaseAccess {
            name: DatabaseName::of("analytics"),
            engine,
            protocols: vec![protocol],
            read_only_roles: vec![RoleName::of(USER)],
            roles: vec![RoleName::of(USER)],
            requestable: vec![],
            temporary: vec![],
            step_up: None,
        }],
        generation: None,
        key_store: Default::default(),
        token_key: None,
    };
    dir.commit_generation(
        &mut profile,
        None,
        NewGeneration {
            key_pem: &cert.key_pem,
            cert_pem: &cert.cert_pem,
            ca_pem: "",
            server_ca_pem: None,
            refresh_token: None,
            token_preference: TokenStorePreference::File,
        },
    )
    .unwrap();
    let tunnel = Tunnel {
        protocol,
        profile_server: profile.server,
        subject: alice().sub,
        engine,
        local_password: None,
        source: dir.into(),
        host: "localhost".into(),
        port,
        database: "analytics".into(),
        user: role.into(),
        application: ApplicationName::cli("test"),
    };
    (root, tunnel.open_private().await.unwrap(), sessions)
}

#[tokio::test]
async fn clickhouse_private_password_and_rbac() {
    let (_root, c, _) = setup(Engine::Clickhouse, 1, "other").await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let url = format!("http://{}/", c.endpoint());
    assert_eq!(http.get(&url).send().await.unwrap().status(), 401);
    assert_eq!(
        http.get(url)
            .basic_auth("other", Some(c.password()))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
}

#[tokio::test]
#[ignore = "set PYLE_CLICKHOUSE_PORT to the test server's HTTP port"]
async fn clickhouse_live() {
    let (_root, c, _) = setup(
        Engine::Clickhouse,
        std::env::var("PYLE_CLICKHOUSE_PORT")
            .unwrap()
            .parse()
            .unwrap(),
        USER,
    )
    .await;
    cli_checks(&_root).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let response = http
        .post(format!(
            "http://{}/?user=other&database=other",
            c.endpoint()
        ))
        .basic_auth(USER, Some(c.password()))
        .body("SELECT currentDatabase(), currentUser(), 42")
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "default\tdemo_ro\t42\n");
}

#[tokio::test]
#[ignore = "set PYLE_DORIS_PORT to the test server's MySQL port"]
async fn mysql_live() {
    check_mysql(Engine::Doris, "PYLE_DORIS_PORT").await;
}

#[tokio::test]
#[ignore = "requires MySQL 8 with verified TLS"]
async fn mysql8_live() {
    check_mysql(Engine::Mysql, "PYLE_MYSQL_PORT").await;
}

#[test]
fn mysql_requires_verified_tls() {
    let mut config = DatabaseSettings::plaintext("localhost", 3306);
    config.engine = Engine::Mysql;
    config.auth = UpstreamAuthMethod::Password;
    assert!(
        matches!(Target::new(&DatabaseName::of("demo"), &config, None), Err(e) if e.contains("verify-full"))
    );
}

async fn check_mysql(engine: Engine, port: &str) {
    use sqlx::{
        Connection as _, Row,
        mysql::{MySqlConnectOptions, MySqlConnection, MySqlSslMode},
    };
    let (_root, c, sessions) =
        setup(engine, std::env::var(port).unwrap().parse().unwrap(), USER).await;
    cli_checks(&_root).await;
    let options = MySqlConnectOptions::new()
        .host("127.0.0.1")
        .port(c.endpoint().port())
        .username("other")
        .database("other")
        .ssl_mode(MySqlSslMode::Disabled);
    assert!(MySqlConnection::connect_with(&options).await.is_err());
    let mut conn = MySqlConnection::connect_with(&options.password(c.password()))
        .await
        .unwrap();
    let row = sqlx::raw_sql("SELECT DATABASE(), 42")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(row.get::<&str, _>(0), "demo");
    assert_eq!(row.try_get_unchecked::<String, _>(1).unwrap(), "42");
    let actual = sqlx::query_scalar::<_, String>("SELECT DATABASE()")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(actual, "demo");
    let active = sessions.local().pop().unwrap();
    assert_eq!(active.engine, engine);
    if engine == Engine::Mysql {
        assert!(
            sqlx::raw_sql("INSERT INTO sample VALUES (1)")
                .execute(&mut conn)
                .await
                .is_err()
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sample")
                .fetch_one(&mut conn)
                .await
                .unwrap(),
            0
        );
    }
    assert_eq!(active.protocol, pyle_common::Protocol::Mysql);
    assert!(sessions.close(
        &active.id,
        pyle_proxy::sessions::CloseReason::Killed { author: None }
    ));
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while conn.ping().await.is_ok() {
            tokio::task::yield_now().await
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "set PYLE_NATIVE_PORT to the ClickHouse Native port"]
async fn native_live() {
    use db_protocol::native::Hello;
    use tokio::io::AsyncReadExt;
    let (_root, c, _) = setup_wire(
        Engine::Clickhouse,
        std::env::var("PYLE_NATIVE_PORT").unwrap().parse().unwrap(),
        USER,
        pyle_common::Protocol::ClickhouseNative,
    )
    .await;
    let mut client = tokio::net::TcpStream::connect(c.endpoint()).await.unwrap();
    let hello = Hello {
        client: "pyle tests".into(),
        version: [23, 1, 54450],
        user: String::new(),
        database: String::new(),
        password: String::new(),
    };
    hello
        .send(&mut client, "other", "another", c.password())
        .await
        .unwrap();
    assert_eq!(client.read_u8().await.unwrap(), 0, "expected server Hello");
    let len = client.read_u8().await.unwrap();
    let mut name = vec![0; len.into()];
    client.read_exact(&mut name).await.unwrap();
    assert_eq!(name, b"ClickHouse");
}

#[test]
fn native_requires_explicit_opt_in_without_sql_inspection() {
    let mut cfg = DatabaseSettings::plaintext("localhost", 8123);
    cfg.native_port = Some(9000);
    cfg.engine = Engine::Clickhouse;
    cfg.auth = UpstreamAuthMethod::Password;
    let db = DatabaseName::of("analytics");
    cfg.record_sessions = true;
    assert!(Target::new(&db, &cfg, None).is_err());
    cfg.record_sessions = false;
    cfg.log_queries = true;
    assert!(Target::new(&db, &cfg, None).is_err());
}

#[tokio::test]
async fn revoke_clickhouse_while_awaiting_headers() {
    use tokio::io::AsyncReadExt;
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_root, c, sessions) = setup(
        Engine::Clickhouse,
        upstream.local_addr().unwrap().port(),
        USER,
    )
    .await;
    let query = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("http://{}/?session_id=private-name", c.endpoint()))
        .basic_auth(USER, Some(c.password()))
        .body("SELECT 1");
    let request = tokio::spawn(query.send());
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (mut client, _) = upstream.accept().await.unwrap();
        let mut bytes = vec![];
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(client.read_u8().await.unwrap())
        }
        let headers = String::from_utf8(bytes).unwrap();
        assert!(headers.contains("session_id=") && !headers.contains("private-name"));
        assert!(headers.contains("database=default"));
        assert!(!headers.contains(c.password()));
        let active = sessions.local().pop().unwrap();
        assert_eq!(active.engine, Engine::Clickhouse);
        assert!(sessions.close(
            &active.id,
            pyle_proxy::sessions::CloseReason::Locked {
                reason: "test".into()
            }
        ));
        assert_eq!(request.await.unwrap().unwrap().status(), 403);
        assert!(sessions.local().is_empty());
    })
    .await
    .unwrap();
}

#[test]
fn engines_require_dedicated_non_conflicting_listeners() {
    use pyle_proxy::config::PyleSettings;
    let mut cfg:PyleSettings=serde_json::from_value(serde_json::json!({
       "listener":{"tls_cert":"cert","tls_key":"key"},
       "listeners":{"mysql":{},"clickhouse_http":{}},
       "databases":{"warehouse":{"engine":"doris","host":"doris"},"events":{"engine":"clickhouse","host":"clickhouse"}}
    })).unwrap();
    use pyle_common::Protocol::*;
    let ports = cfg.ports().unwrap();
    assert_eq!(ports[&Mysql].listen, "0.0.0.0:6306");
    assert_eq!(ports[&ClickhouseHttp].listen, "0.0.0.0:8443");
    assert_eq!(ports[&Mysql].tls_cert.as_deref(), Some("cert"));
    cfg.listeners.get_mut(&Mysql).unwrap().listen = "0.0.0.0:8443".into();
    assert!(cfg.ports().is_err());
    cfg.listeners.remove(&Mysql);
    assert!(cfg.ports().is_err());
}

async fn cli_checks(root: &tempfile::TempDir) {
    if let Some(bin) = std::env::var_os("PYLE_TEST_CLI") {
        let path = root.path().to_owned();
        tokio::task::spawn_blocking(move || {
            for args in [
                vec!["query", "analytics", "SELECT 42"],
                vec!["schema", "analytics"],
            ] {
                let out = std::process::Command::new(&bin)
                    .env("PYLE_HOME", &path)
                    .env("PYLE_KEY_STORE", "file")
                    .args(["--profile", "test", "db"])
                    .args(&args)
                    .args(["--role", USER])
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "{args:?} {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                if args[0] == "query" {
                    assert!(String::from_utf8_lossy(&out.stdout).contains("42"))
                }
            }
        })
        .await
        .unwrap()
    }
}
