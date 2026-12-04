//! The `application_name` of the startup message: passed to the target as
//! the client sent it, and kept, made safe to show, in `pg_session_start` and
//! in the list of open sessions.
//!
//! One test: the trail is fed by the subscriber of the process.

mod common;

use common::fake_pg::*;
use common::relay::*;
use common::trail::*;
use pgate_proxy::pg::application_name::MAX_LEN;

#[tokio::test]
async fn the_name_a_client_states_is_audited_and_listed() {
    let audit = capture();
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let login = server.login(&alice());
    let base = [("user", "demo_ro"), ("database", "demo")];

    // A client that names itself.
    let mut agent = server.tls(Some(&login)).await;
    let named = [&base[..], &[("application_name", "pgate-mcp/claude-code")]].concat();
    open_with(&mut agent, &named).await;
    let Event::Startup(params) = target.next_event().await else {
        panic!("no startup")
    };
    assert!(params.contains(&("application_name".into(), "pgate-mcp/claude-code".into())));
    let started = events(&audit, "pg_session_start", 1).await.remove(0);
    assert_eq!(started.detail["application_name"], "pgate-mcp/claude-code");
    let listed = server.sessions.all().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id.as_str(), started.session.as_deref().unwrap());
    assert_eq!(
        listed[0].application_name.as_deref(),
        Some("pgate-mcp/claude-code")
    );

    // One that does not.
    let mut silent = server.tls(Some(&login)).await;
    open_with(&mut silent, &base).await;
    target.next_event().await;
    let started = events(&audit, "pg_session_start", 2).await.remove(0);
    assert!(
        started.detail.get("application_name").is_none(),
        "{started:?}"
    );
    let listed = server.sessions.all().await.unwrap();
    let silent_row = listed
        .iter()
        .find(|session| Some(session.id.as_str()) == started.session.as_deref())
        .unwrap();
    assert_eq!(silent_row.application_name, None);

    // One that sends lines and a novel: the target gets them as they are,
    // the trail and the list a short line.
    let novel = format!("evil\n{}", "x".repeat(500));
    let mut noisy = server.tls(Some(&login)).await;
    let loud = [&base[..], &[("application_name", novel.as_str())]].concat();
    open_with(&mut noisy, &loud).await;
    let Event::Startup(params) = target.next_event().await else {
        panic!("no startup")
    };
    assert!(params.contains(&("application_name".into(), novel.clone())));
    let started = events(&audit, "pg_session_start", 3).await.remove(0);
    let kept = format!("evil?{}", "x".repeat(MAX_LEN - 5));
    assert_eq!(started.detail["application_name"], kept.as_str());
    let listed = server.sessions.all().await.unwrap();
    assert!(
        listed
            .iter()
            .any(|session| session.application_name.as_deref() == Some(kept.as_str()))
    );
}
