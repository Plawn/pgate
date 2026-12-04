//! The key exchange of the TLS links of `pgated`: hybrid post-quantum when
//! both sides know it, and what `tls_key_exchange` changes to that.

mod common;

use common::fake_pg::*;
use common::pg::*;
use common::relay::alice;
use common::relay::*;
use pgate_proxy::config::{DatabaseSettings, KeyExchange, ListenerSettings, UpstreamTls};
use pgate_proxy::pg::upstream::Target;
use rustls::NamedGroup;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

async fn port(tls_key_exchange: KeyExchange) -> Server {
    Server::start_with(ListenerSettings {
        tls_key_exchange,
        ..ListenerSettings::default()
    })
    .await
}

fn negotiated(stream: &TlsStream<TcpStream>) -> NamedGroup {
    let group = stream.get_ref().1.negotiated_key_exchange_group();
    group.expect("a key exchange group").name()
}

#[tokio::test]
async fn the_port_prefers_the_hybrid_exchange() {
    let server = port(KeyExchange::PreferPq).await;
    let cert = server.login(&alice());

    let client = server.tls_with(Some(&cert), KeyExchange::PreferPq).await;
    assert_eq!(negotiated(&client.unwrap()), NamedGroup::X25519MLKEM768);

    // A client that does not know it is served as before.
    let client = server.tls_with(Some(&cert), KeyExchange::Classical).await;
    let mut client = client.unwrap();
    assert_eq!(negotiated(&client), NamedGroup::X25519);
    let refusal = connect_as(&mut client, "demo_ro", "demo").await;
    assert!(refusal.is_denial(), "{refusal:?}");
}

#[tokio::test]
async fn a_port_that_requires_it_refuses_a_classical_client() {
    let server = port(KeyExchange::RequirePq).await;
    let cert = server.login(&alice());

    let client = server.tls_with(Some(&cert), KeyExchange::Classical).await;
    assert!(client.is_err(), "the handshake went through");

    for key_exchange in [KeyExchange::PreferPq, KeyExchange::RequirePq] {
        let client = server.tls_with(Some(&cert), key_exchange).await;
        assert_eq!(negotiated(&client.unwrap()), NamedGroup::X25519MLKEM768);
    }
}

#[tokio::test]
async fn a_classical_port_never_uses_it() {
    let server = port(KeyExchange::Classical).await;
    let cert = server.login(&alice());

    let client = server.tls_with(Some(&cert), KeyExchange::PreferPq).await;
    assert_eq!(negotiated(&client.unwrap()), NamedGroup::X25519);

    let client = server.tls_with(Some(&cert), KeyExchange::RequirePq).await;
    assert!(client.is_err(), "the handshake went through");
}

#[tokio::test]
async fn a_target_is_reached_with_the_hybrid_exchange_when_it_is_required() {
    let require = |settings: &mut DatabaseSettings| {
        settings.tls_key_exchange = KeyExchange::RequirePq;
    };

    // The only group offered is the hybrid one: a session means it was used.
    let mut target = FakePostgres::start_tls(Script::Echo, KeyExchange::PreferPq).await;
    let server = proxy_to(target.target_with("demo", require)).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));

    // A target without it never sees a role name.
    let mut target = FakePostgres::start_tls(Script::Echo, KeyExchange::Classical).await;
    let server = proxy_to(target.target_with("demo", require)).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut client, "demo_ro", "demo").await;
    assert_eq!(refusal.code, "08006", "{refusal:?}");
    target.assert_untouched().await;
}

#[tokio::test]
async fn a_target_without_the_hybrid_exchange_is_reached_by_default() {
    for key_exchange in [KeyExchange::Classical, KeyExchange::PreferPq] {
        let mut target = FakePostgres::start_tls(Script::Echo, key_exchange).await;
        let server = proxy_in_front_of(&target).await;
        let mut client = server.tls(Some(&server.login(&alice()))).await;
        open(&mut client, "demo_ro", "demo").await;
        assert!(matches!(target.next_event().await, Event::Startup(_)));
    }
}

#[test]
fn requiring_it_without_tls_is_refused() {
    let mut settings = DatabaseSettings::plaintext("localhost", 5432);
    settings.tls_key_exchange = KeyExchange::RequirePq;
    assert_eq!(settings.tls, UpstreamTls::Disable);
    let error =
        Target::new(&pgate_common::DatabaseName::of("demo"), &settings, None).expect_err("refused");
    assert!(error.contains("tls_key_exchange"), "{error}");
    assert!(error.contains("verify-full"), "{error}");
}
