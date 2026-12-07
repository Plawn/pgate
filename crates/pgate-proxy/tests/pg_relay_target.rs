//! The relay when the target refuses, is silent, is not the one expected, or
//! goes away.

mod common;

use std::time::Duration;

use common::fake_pg::*;
use common::pg::*;
use pgate_proxy::config::{DatabaseSettings, RoleSettings, UpstreamTls};
use pgate_proxy::pg::upstream::Target;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use common::relay::alice;
use common::relay::*;

#[tokio::test]
async fn a_refusal_of_our_credentials_does_not_leak_to_the_client() {
    for script in [Script::RefusePassword, Script::AskCleartext] {
        let target = FakePostgres::start(script).await;
        let server = proxy_in_front_of(&target).await;
        let mut client = server.tls(Some(&server.login(&alice()))).await;
        let refusal = connect_as(&mut client, "demo_ro", "demo").await;
        assert_eq!(refusal.code, "08004", "{refusal:?}");
        assert_eq!(
            refusal.message,
            "pgate could not log in to database \"demo\" as role \"demo_ro\""
        );
        let told = format!("{refusal:?}");
        for secret in [
            "10.9.8.7",
            "password",
            "secret-of",
            "demo_on_target",
            "localhost",
        ] {
            assert!(!told.contains(secret), "{secret} leaked: {told}");
        }
    }
}

#[tokio::test]
async fn a_refusal_of_the_session_is_passed_on() {
    let target = FakePostgres::start(Script::RefuseSession).await;
    let server = proxy_in_front_of(&target).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut client, "demo_ro", "demo").await;
    assert_eq!(refusal.code, "53300", "{refusal:?}");
    assert_eq!(refusal.message, "too many connections for role \"demo_ro\"");
}

#[tokio::test]
async fn an_unreachable_target_is_reported_without_its_address() {
    // A port nothing listens on.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let mut settings = DatabaseSettings::plaintext("127.0.0.1", port);
    for role in ["demo_ro", "demo_rw"] {
        settings
            .roles
            .insert(pgate_common::RoleName::of(role), RoleSettings::default());
    }
    let server =
        proxy_to(Target::new(&pgate_common::DatabaseName::of("demo"), &settings, None).unwrap())
            .await;

    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut client, "demo_ro", "demo").await;
    assert_eq!(refusal.code, "08006", "{refusal:?}");
    assert_eq!(refusal.message, "pgate could not reach database \"demo\"");
    let told = format!("{refusal:?}");
    assert!(!told.contains("127.0.0.1"), "{told}");
    assert!(!told.contains(&port.to_string()), "{told}");
    wait_until("the session slot was not released", || {
        server.context.active_sessions() == 0
    })
    .await;
}

#[tokio::test]
async fn a_silent_target_times_out() {
    // Accepts, then says nothing.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut settings =
        DatabaseSettings::plaintext("127.0.0.1", silent.local_addr().unwrap().port());
    settings.connect_timeout_secs = 1;
    for role in ["demo_ro", "demo_rw"] {
        settings
            .roles
            .insert(pgate_common::RoleName::of(role), RoleSettings::default());
    }
    let server =
        proxy_to(Target::new(&pgate_common::DatabaseName::of("demo"), &settings, None).unwrap())
            .await;

    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut client, "demo_ro", "demo").await;
    assert_eq!(refusal.code, "08006", "{refusal:?}");
}

#[tokio::test]
async fn the_target_certificate_is_verified() {
    // A target whose certificate chains to the configured CA.
    let mut target = FakePostgres::start_with(Script::Echo, true).await;
    let server = proxy_in_front_of(&target).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));

    // The same target, but another CA is configured: the proxy stops at the
    // TLS handshake and the target never sees a role name.
    let mut impostor = FakePostgres::start_with(Script::Echo, true).await;
    let mut settings = DatabaseSettings::plaintext("localhost", impostor.addr.port());
    settings.tls = UpstreamTls::VerifyFull;
    for role in ["demo_ro", "demo_rw"] {
        settings
            .roles
            .insert(pgate_common::RoleName::of(role), RoleSettings::default());
    }
    let (other_ca, _) = common::server_cert();
    let server = proxy_to(
        Target::new(
            &pgate_common::DatabaseName::of("demo"),
            &settings,
            Some(&other_ca),
        )
        .unwrap(),
    )
    .await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut client, "demo_ro", "demo").await;
    assert_eq!(refusal.code, "08006", "{refusal:?}");
    impostor.assert_untouched().await;

    // A target that does not speak TLS when TLS is required.
    let mut plain = FakePostgres::start(Script::Echo).await;
    let mut settings = DatabaseSettings::plaintext("localhost", plain.addr.port());
    settings.tls = UpstreamTls::VerifyFull;
    for role in ["demo_ro", "demo_rw"] {
        settings
            .roles
            .insert(pgate_common::RoleName::of(role), RoleSettings::default());
    }
    assert!(
        Target::new(&pgate_common::DatabaseName::of("demo"), &settings, None).is_err(),
        "no CA, no TLS"
    );
    plain.assert_untouched().await;
}

#[tokio::test]
async fn tls_server_name_verifies_the_certificate_against_another_name_than_host() {
    // The fake target's certificate only names `localhost`, not `127.0.0.1`.
    let mut target = FakePostgres::start_with(Script::Echo, true).await;
    let ca = target.cert_pem.clone();

    let mut settings = DatabaseSettings::plaintext("127.0.0.1", target.addr.port());
    settings.tls = UpstreamTls::VerifyFull;
    for role in ["demo_ro", "demo_rw"] {
        settings
            .roles
            .insert(pgate_common::RoleName::of(role), RoleSettings::default());
    }

    // Without tls_server_name, verifying against `127.0.0.1` fails.
    let server = proxy_to(
        Target::new(
            &pgate_common::DatabaseName::of("demo"),
            &settings,
            ca.as_deref(),
        )
        .unwrap(),
    )
    .await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut client, "demo_ro", "demo").await;
    assert_eq!(refusal.code, "08006", "{refusal:?}");
    target.assert_untouched().await;

    // With tls_server_name = "localhost", verification succeeds against the same IP endpoint.
    settings.tls_server_name = Some("localhost".into());
    let server = proxy_to(
        Target::new(
            &pgate_common::DatabaseName::of("demo"),
            &settings,
            ca.as_deref(),
        )
        .unwrap(),
    )
    .await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));
}

#[tokio::test]
async fn the_session_ends_when_the_target_hangs_up() {
    let target = FakePostgres::start(Script::HangUp).await;
    let server = proxy_in_front_of(&target).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "demo_ro", "demo").await;
    client
        .write_all(&message(b'Q', b"select 1\0"))
        .await
        .unwrap();
    // Whatever was in flight is dropped; what matters is that the client is
    // not left waiting.
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut rest))
        .await
        .expect("the client was left hanging")
        .ok();
    wait_until("the session was not released", || {
        server.context.active_sessions() == 0 && server.context.relayed_sessions() == 0
    })
    .await;
}

#[tokio::test]
async fn an_idle_client_does_not_keep_a_session_the_target_closed() {
    let target = FakePostgres::start(Script::CloseIdle).await;
    let server = proxy_in_front_of(&target).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "demo_ro", "demo").await;
    // The client sends nothing and closes nothing: the end of the target is
    // enough to end the session and to free its slot.
    assert_closed(&mut client).await;
    wait_until("the session was not released", || {
        server.context.active_sessions() == 0 && server.context.relayed_sessions() == 0
    })
    .await;
}
