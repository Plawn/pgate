//! What a relayed session leaves in the audit trail, statements included
//! for the databases that ask for them.
//!
//! One test: the trail is fed by the subscriber of the process.

mod common;

use std::time::Duration;

use common::fake_pg::*;
use common::pg::*;
use pgate_common::api::{AuditEvent, AuditQuery};
use pgate_proxy::audit::{Audit, AuditLayer};
use pgate_proxy::config::{DatabaseSettings, ListenerSettings, PolicyRule, RoleSettings};
use pgate_proxy::pg::upstream::{Target, Targets};
use pgate_proxy::policy::Policy;
use pgate_proxy::store::Store;
use r2e::r2e_tracing::tracing_subscriber::Registry;
use r2e::r2e_tracing::tracing_subscriber::layer::SubscriberExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SECRET: &str = "hunter2-bound-value";

async fn proxy(target: &FakePostgres, log_queries: bool) -> Server {
    let mut settings = DatabaseSettings::plaintext("localhost", target.addr.port());
    settings.log_queries = log_queries;
    settings.log_queries_max_bytes = 24;
    let password = Some("secret".to_owned());
    settings.roles.insert(
        pgate_common::RoleName::of("demo_ro"),
        RoleSettings { password },
    );
    let targets =
        Targets::new([
            Target::new(&pgate_common::DatabaseName::of("demo"), &settings, None).unwrap(),
        ]);
    let rules = vec![PolicyRule {
        group: pgate_common::GroupName::of("db-app-read"),
        database: pgate_common::DatabaseName::of("demo"),
        roles: vec![pgate_common::RoleName::of("demo_ro")],
    }];
    let policy = Policy::new(rules, &targets).unwrap();
    Server::start_full(ListenerSettings::default(), targets, policy).await
}

/// Opens a session, sends `sent` and reads it back from the echoing target,
/// then leaves.
async fn converse(server: &Server, sent: &[u8]) {
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    client
        .write_all(&startup_message(&[
            ("user", "demo_ro"),
            ("database", "demo"),
        ]))
        .await
        .unwrap();
    loop {
        let (tag, _) = read_message(&mut client).await;
        if tag == b'Z' {
            break;
        }
    }
    client.write_all(sent).await.unwrap();
    let mut echoed = vec![0u8; sent.len()];
    client.read_exact(&mut echoed).await.unwrap();
    client.shutdown().await.unwrap();
    assert_closed(&mut client).await;
}

async fn events(audit: &Audit, event: &str, count: usize) -> Vec<AuditEvent> {
    let query = AuditQuery {
        event: Some(event.into()),
        ..AuditQuery::default()
    };
    for _ in 0..200 {
        let found = audit.search(&query).await.unwrap();
        if found.len() >= count {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{count} {event} events were expected");
}

#[tokio::test]
async fn a_session_leaves_its_trail_and_its_statements_when_asked() {
    let audit = Audit::new(Store::memory(), true, None, "test-instance");
    let subscriber = Registry::default().with(AuditLayer::into(audit.clone()));
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let mut bind = b"\0stmt\0\0\0\0\x01".to_vec();
    bind.extend((SECRET.len() as u32).to_be_bytes());
    bind.extend(SECRET.as_bytes());
    bind.extend([0, 0]);
    let mut sent = message(b'Q', b"select 1\0");
    sent.extend(message(
        b'P',
        b"stmt\0select * from accounts where id = $1\0\0\0",
    ));
    sent.extend(message(b'B', &bind));

    // A database that asks for its statements.
    let logged = FakePostgres::start(Script::Echo).await;
    let server = proxy(&logged, true).await;
    converse(&server, &sent).await;

    let ended = events(&audit, "pg_session_end", 1).await.remove(0);
    let started = events(&audit, "pg_session_start", 1).await.remove(0);
    assert_eq!(ended.session, started.session);
    assert!(ended.session.is_some());
    assert_eq!(ended.username.as_deref(), Some("alice"));
    assert_eq!(ended.database.as_deref(), Some("demo"));
    assert_eq!(ended.instance, "test-instance");
    assert_eq!(ended.detail["reason"], "closed");
    assert_eq!(ended.detail["role"], "demo_ro");
    assert_eq!(ended.detail["group"], "db-app-read");
    assert_eq!(ended.detail["serial"], started.detail["serial"]);
    assert_eq!(ended.detail["bytes_from_client"], sent.len() as u64);
    assert_eq!(ended.detail["bytes_to_client"], sent.len() as u64);
    assert!(ended.detail["started_at"].as_u64().unwrap() > 0);
    assert!(ended.detail["duration_ms"].is_u64());

    // Newest first.
    let queries = events(&audit, "pg_query", 2).await;
    assert_eq!(queries.len(), 2);
    let (parse, query) = (&queries[0], &queries[1]);
    assert_eq!(query.session, started.session);
    assert_eq!(query.username.as_deref(), Some("alice"));
    assert_eq!(query.detail["kind"], "query");
    assert_eq!(query.detail["statement"], "select 1");
    assert_eq!(query.detail["truncated"], false);
    assert_eq!(parse.detail["kind"], "parse");
    assert_eq!(parse.detail["statement"], "select * from accounts w");
    assert_eq!(parse.detail["truncated"], true);

    // Bound values are never read.
    let everything = audit.search(&AuditQuery::default()).await.unwrap();
    let written = serde_json::to_string(&everything).unwrap();
    assert!(!written.contains(SECRET));

    // A database that does not: the same session, without its statements.
    let quiet = FakePostgres::start(Script::Echo).await;
    let server = proxy(&quiet, false).await;
    converse(&server, &sent).await;
    events(&audit, "pg_session_end", 2).await;
    assert_eq!(events(&audit, "pg_query", 2).await.len(), 2);
}
