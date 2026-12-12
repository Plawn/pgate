//! The rows of the open sessions in the state store, against the
//! `postgres-state` container of the docker-compose stack: what another
//! instance reads of a session.
//!
//! `cargo test -p pgate-proxy --test store_sessions -- --ignored`

use std::time::Duration;

use pgate_common::{DatabaseName, Engine, Protocol, RoleName, Sub, Username};
use pgate_proxy::locks::unix_now;
use pgate_proxy::sessions::{NewSession, Sessions};
use pgate_proxy::store::Store;

const URL: &str = "postgres://pgate:pgate@localhost:5442/pgate";

fn session(sub: &str, application_name: Option<&str>) -> NewSession {
    NewSession {
        client_addr: "127.0.0.1:50000".into(),
        started_at: unix_now(),
        expires_at: unix_now() + 3600,
        application_name: application_name.map(str::to_owned),
        ..NewSession::new(
            Sub::of(sub),
            Username::of(&format!("user-of-{sub}")),
            DatabaseName::of("demo"),
            RoleName::of("demo_ro"),
        )
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack"]
async fn the_application_name_of_a_session_is_read_by_every_instance() {
    let url = std::env::var("PGATE_TEST_STORE_URL").unwrap_or_else(|_| URL.into());
    let store = Store::connect(&url, Duration::from_secs(5))
        .await
        .expect("run `docker compose up -d` first");
    let (here, there) = (Sessions::new(store.clone()), Sessions::new(store));
    let tag = format!("{}-{}", std::process::id(), unix_now());
    let (named, silent) = (format!("test-named-{tag}"), format!("test-silent-{tag}"));
    let agent = here
        .open(session(&named, Some("pgate-mcp/claude-code")))
        .await;
    let human = here
        .open(NewSession {
            engine: Engine::Doris,
            protocol: Protocol::Mysql,
            ..session(&silent, None)
        })
        .await;

    let seen = there.all().await.unwrap();
    let row = |id: &str| seen.iter().find(|session| session.id == id).unwrap();
    assert_eq!(
        row(agent.id().as_str()).application_name.as_deref(),
        Some("pgate-mcp/claude-code")
    );
    assert_eq!(row(human.id().as_str()).application_name, None);

    assert_eq!(row(agent.id().as_str()).engine, Engine::Postgres);
    assert_eq!(row(agent.id().as_str()).protocol, Protocol::Postgres);
    assert_eq!(row(human.id().as_str()).engine, Engine::Doris);
    assert_eq!(row(human.id().as_str()).protocol, Protocol::Mysql);

    agent.finish().await;
    human.finish().await;
}
