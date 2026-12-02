//! The PostgreSQL port up to the authorization step: real TLS clients over
//! loopback against `pg::session::run`, the function the listener runs for
//! every connection. (`#[r2e::test]` boots do not bind the port; the real
//! binary is covered by `smoke.rs`, the relay by `pg_relay.rs`.)

mod common;

use std::time::{Duration, SystemTime};

use common::pg::*;
use pgate_proxy::config::ListenerSettings;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn a_valid_certificate_reaches_the_authorization_step() {
    let server = Server::start().await;
    let mut stream = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;

    // Past authentication: the answer names the identity of the certificate,
    // and with no database behind this server the policy says no.
    assert!(refusal.is_denial(), "{refusal:?}");
    assert!(refusal.message.starts_with("alice "), "{refusal:?}");
    assert!(refusal.message.contains("\"app\""), "{refusal:?}");
    assert!(refusal.message.contains("\"app_ro\""), "{refusal:?}");
    // The slot is given back once the server is done with the connection.
    for _ in 0..100 {
        if server.context.active_sessions() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the session slot was not released");
}

#[tokio::test]
async fn no_client_certificate_is_refused_with_a_readable_error() {
    let server = Server::start().await;
    let mut stream = server.tls(None).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(
        refusal.message.contains("client certificate is required"),
        "{refusal:?}"
    );
    assert!(refusal.hint.unwrap().contains("pgate login"));
}

#[tokio::test]
async fn an_expired_certificate_is_refused_and_says_to_log_in_again() {
    let server = Server::start().await;
    let two_hours_ago = SystemTime::now() - Duration::from_secs(7200);
    let expired = ClientCert::issue(&server.ca, &alice(), two_hours_ago);
    let mut stream = server.tls(Some(&expired)).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(refusal.message.contains("expired"), "{refusal:?}");
    assert!(refusal.hint.unwrap().contains("pgate login"));
}

#[tokio::test]
async fn a_certificate_from_the_future_is_refused() {
    let server = Server::start().await;
    let tomorrow = SystemTime::now() + Duration::from_secs(24 * 3600);
    let early = ClientCert::issue(&server.ca, &alice(), tomorrow);
    let mut stream = server.tls(Some(&early)).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(refusal.message.contains("not valid yet"), "{refusal:?}");
}

#[tokio::test]
async fn a_certificate_of_another_ca_is_refused() {
    let server = Server::start().await;
    let forged = ClientCert::issue(&common::user_ca(), &alice(), SystemTime::now());
    let mut stream = server.tls(Some(&forged)).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(
        refusal.message.contains("not issued by this pgate"),
        "{refusal:?}"
    );

    // Neither is a certificate that is no user certificate at all.
    let (cert_pem, key_pem) = common::server_cert();
    let mut stream = server.tls(Some(&ClientCert { cert_pem, key_pem })).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
}

#[tokio::test]
async fn a_locked_identity_is_refused() {
    let server = Server::start().await;
    let cert = server.login(&alice());
    server.locks.insert(common::lock("sub-alice"));
    let mut stream = server.tls(Some(&cert)).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(refusal.message.contains("locked"), "{refusal:?}");

    server.locks.remove("sub-alice");
    let mut stream = server.tls(Some(&cert)).await;
    assert!(connect_as(&mut stream, "app_ro", "app").await.is_denial());
}

#[tokio::test]
async fn plaintext_is_refused_with_a_readable_error() {
    let server = Server::start().await;
    let mut tcp = server.tcp().await;
    let refusal = connect_as(&mut tcp, "app_ro", "app").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(refusal.message.contains("TLS"), "{refusal:?}");
}

#[tokio::test]
async fn gss_encryption_is_declined_then_tls_goes_on() {
    let server = Server::start().await;
    let mut tcp = server.tcp().await;
    tcp.write_all(&GSSENC_REQUEST).await.unwrap();
    assert_eq!(tcp.read_u8().await.unwrap(), b'N');
    tcp.write_all(&SSL_REQUEST).await.unwrap();
    assert_eq!(tcp.read_u8().await.unwrap(), b'S');
    let cert = server.login(&alice());
    let mut stream = server.tls_over(tcp, Some(&cert), true).await.unwrap();
    assert!(connect_as(&mut stream, "app_ro", "app").await.is_denial());

    // Asking twice is a protocol violation, not a loop.
    let mut tcp = server.tcp().await;
    tcp.write_all(&GSSENC_REQUEST).await.unwrap();
    assert_eq!(tcp.read_u8().await.unwrap(), b'N');
    tcp.write_all(&GSSENC_REQUEST).await.unwrap();
    assert_eq!(read_refusal(&mut tcp).await.code, "08P01");
}

#[tokio::test]
async fn direct_tls_needs_the_postgresql_alpn() {
    let server = Server::start().await;
    let cert = server.login(&alice());

    // PostgreSQL 17 `sslnegotiation=direct`: TLS from the first byte.
    let mut stream = server
        .tls_over(server.tcp().await, Some(&cert), true)
        .await
        .unwrap();
    assert!(connect_as(&mut stream, "app_ro", "app").await.is_denial());

    // Without ALPN the connection is closed before any PostgreSQL message.
    if let Ok(mut stream) = server
        .tls_over(server.tcp().await, Some(&cert), false)
        .await
    {
        let _ = stream
            .write_all(&startup_message(&[("user", "app_ro")]))
            .await;
        assert_closed(&mut stream).await;
    }
}

#[tokio::test]
async fn malformed_startups_are_refused() {
    let server = Server::start().await;
    let cert = server.login(&alice());

    // A length no startup packet can have, in clear.
    let mut tcp = server.tcp().await;
    tcp.write_all(&[0, 0, 0, 4]).await.unwrap();
    assert_eq!(read_refusal(&mut tcp).await.code, "08P01");

    // No user, inside TLS.
    let mut stream = server.tls(Some(&cert)).await;
    stream
        .write_all(&startup_message(&[("database", "app")]))
        .await
        .unwrap();
    assert_eq!(read_refusal(&mut stream).await.code, "08P01");

    // A second SSLRequest inside TLS.
    let mut stream = server.tls(Some(&cert)).await;
    stream.write_all(&SSL_REQUEST).await.unwrap();
    assert_eq!(read_refusal(&mut stream).await.code, "08P01");

    // Protocol 2.
    let mut stream = server.tls(Some(&cert)).await;
    stream.write_all(&[0, 0, 0, 8, 0, 2, 0, 0]).await.unwrap();
    assert_eq!(read_refusal(&mut stream).await.code, "0A000");
}

#[tokio::test]
async fn a_cancel_request_gets_no_answer() {
    let server = Server::start().await;
    let mut tcp = server.tcp().await;
    let mut cancel = vec![0, 0, 0, 16, 0x04, 0xd2, 0x16, 0x2e];
    cancel.extend(42u32.to_be_bytes());
    cancel.extend(7u32.to_be_bytes());
    tcp.write_all(&cancel).await.unwrap();
    assert_closed(&mut tcp).await;
}

#[tokio::test]
async fn sessions_over_the_limit_are_told_so() {
    let server = Server::start_with(ListenerSettings {
        max_sessions: 0,
        ..ListenerSettings::default()
    })
    .await;
    let mut stream = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut stream, "app_ro", "app").await;
    assert_eq!(refusal.code, "53300", "{refusal:?}");

    // The limit is no way around authentication.
    let mut stream = server.tls(None).await;
    assert_eq!(connect_as(&mut stream, "app_ro", "app").await.code, "28000");
}

#[tokio::test]
async fn a_silent_client_is_dropped_after_the_handshake_timeout() {
    let server = Server::start_with(ListenerSettings {
        handshake_timeout_secs: 1,
        ..ListenerSettings::default()
    })
    .await;
    let started = std::time::Instant::now();

    // Silent from the start, and silent once TLS is up.
    let mut idle = server.tcp().await;
    let mut idle_tls = server.tls(Some(&server.login(&alice()))).await;
    assert_closed(&mut idle).await;
    assert_closed(&mut idle_tls).await;
    assert!(started.elapsed() >= Duration::from_millis(900));
}

#[tokio::test]
async fn shutdown_drops_connections_still_in_their_handshake() {
    let server = Server::start().await;
    let mut idle = server.tcp().await;
    // Let the server accept it before the shutdown fires.
    tokio::time::sleep(Duration::from_millis(100)).await;
    server.shutdown.cancel();
    assert_closed(&mut idle).await;
}
