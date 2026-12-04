//! `require_acr` and `max_auth_age_secs`: a database that asks more of the
//! authentication than a valid certificate, and says how to give it.

mod common;

use std::num::NonZeroU64;

use common::fake_pg::*;
use common::pg::*;
use common::relay::alice;
use common::relay::*;
use common::trail;
use pgate_common::{Acr, Authentication, Identity};
use pgate_proxy::locks::unix_now;

const HINT: &str = "Run `pgate login --step-up demo`, then connect again.";

/// Alice, having logged in at `acr`, `ago` seconds ago.
fn alice_at(acr: &str, ago: u64) -> Identity {
    alice().with_authentication(Authentication {
        acr: Some(Acr::of(acr)),
        at: Some(unix_now() - ago),
    })
}

/// A proxy whose `demo` asks for the level 2, not older than ten minutes.
async fn demanding(target: &FakePostgres) -> Server {
    proxy_to(target.target_with("demo", |settings| {
        settings.require_acr = vec![Acr::of("2")];
        settings.max_auth_age_secs = NonZeroU64::new(600);
    }))
    .await
}

async fn refused(server: &Server, identity: &Identity) -> Refusal {
    let cert = server.login(identity);
    let mut client = server.tls(Some(&cert)).await;
    connect_as(&mut client, "demo_ro", "demo").await
}

#[tokio::test]
async fn a_weaker_or_older_authentication_is_refused_and_told_what_to_run() {
    let audit = trail::capture();
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = demanding(&target).await;

    let refusal = refused(&server, &alice_at("1", 30)).await;
    assert_eq!(refusal.code, "28000");
    assert_eq!(
        refusal.message,
        "database \"demo\" asks for a stronger authentication than yours"
    );
    assert_eq!(
        refusal.detail.as_deref(),
        Some("Level (acr) asked: 2. Yours: 1.")
    );
    assert_eq!(refusal.hint.as_deref(), Some(HINT));

    let refusal = refused(&server, &alice_at("2", 3600)).await;
    assert_eq!(
        refusal.message,
        "database \"demo\" asks for a more recent authentication than yours"
    );
    // The age is read at the connection: a second or two may have gone by
    // since the login was dated.
    let detail = refusal.detail.unwrap_or_default();
    assert!(
        ["1h", "1h1s", "1h2s"]
            .map(|yours| format!("Asked: at most 10m ago. Yours: {yours} ago."))
            .contains(&detail),
        "{detail}"
    );
    assert_eq!(refusal.hint.as_deref(), Some(HINT));

    // A certificate that does not say: issued before the levels were copied.
    let refusal = refused(&server, &alice()).await;
    assert_eq!(
        refusal.detail.as_deref(),
        Some("Level (acr) asked: 2. Yours: not stated.")
    );
    target.assert_untouched().await;

    let events = trail::events(&audit, "pg_step_up_required", 3).await;
    let [unstated, old, weak] = &events[..] else {
        panic!("three refusals")
    };
    assert_eq!(weak.username.as_deref(), Some("alice"));
    assert_eq!(weak.database.as_deref(), Some("demo"));
    assert_eq!(weak.detail["reason"], "acr");
    assert_eq!(weak.detail["required_acr"], "2");
    assert_eq!(weak.detail["acr"], "1");
    assert_eq!(weak.detail["role"], "demo_ro");
    assert_eq!(old.detail["reason"], "auth_age");
    assert_eq!(old.detail["max_auth_age_secs"], 600);
    assert!(old.detail["auth_age_secs"].as_u64().unwrap() >= 3600);
    assert_eq!(unstated.detail["reason"], "acr");
    assert!(unstated.detail.get("acr").is_none());
}

#[tokio::test]
async fn an_authentication_at_the_level_asked_or_above_opens_the_session() {
    let target = FakePostgres::start(Script::Echo).await;
    let server = demanding(&target).await;
    for level in ["2", "3"] {
        let cert = server.login(&alice_at(level, 30));
        let mut client = server.tls(Some(&cert)).await;
        open(&mut client, "demo_ro", "demo").await;
    }
}

#[tokio::test]
async fn somebody_the_policy_refuses_is_not_told_what_the_database_asks() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = demanding(&target).await;
    // `db-app-read` does not hold `demo_rw`.
    let cert = server.login(&alice_at("1", 30));
    let mut client = server.tls(Some(&cert)).await;
    let refusal = connect_as(&mut client, "demo_rw", "demo").await;
    assert!(refusal.is_denial());
    assert_ne!(refusal.hint.as_deref(), Some(HINT));
    target.assert_untouched().await;
}

#[tokio::test]
async fn a_database_that_asks_nothing_takes_any_certificate() {
    let target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let cert = server.login(&alice());
    let mut client = server.tls(Some(&cert)).await;
    open(&mut client, "demo_ro", "demo").await;
}
