//! The relay: an authenticated client, the policy, the connection `pgated`
//! opens to the target, then bytes both ways. The target is a scripted
//! stand-in speaking just enough PostgreSQL; the real thing (SCRAM, `psql`)
//! is exercised by `postgres.rs` against the docker-compose database.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::pg::*;
use pgate_common::Identity;
use pgate_proxy::config::{
    DatabaseSettings, ListenerSettings, PolicyRule, RoleSettings, UpstreamTls,
};
use pgate_proxy::pg::upstream::{Target, Targets};
use pgate_proxy::policy::Policy;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio_rustls::TlsAcceptor;

const SSL_REQUEST_CODE: u32 = 80_877_103;
const CANCEL_REQUEST_CODE: u32 = 80_877_102;
const BACKEND_PID: u32 = 4242;
const BACKEND_SECRET: [u8; 4] = [1, 2, 3, 4];

/// What the stand-in target does once it has read a startup message.
#[derive(Clone, Copy)]
enum Script {
    /// Lets the role in, then echoes every byte until the client closes.
    Echo,
    /// Refuses before authentication, the way a bad password is refused.
    RefusePassword,
    /// Lets the role in, then refuses the session.
    RefuseSession,
    /// Asks for the password in clear.
    AskCleartext,
    /// Lets the role in, then closes after the first byte it receives.
    HangUp,
    /// Lets the role in, then closes its side cleanly and reads no more.
    CloseIdle,
}

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Startup(Vec<(String, String)>),
    Cancel(u32, Vec<u8>),
    /// The proxy closed a session that had been let in.
    Closed,
}

struct FakePostgres {
    addr: SocketAddr,
    events: UnboundedReceiver<Event>,
    /// Set when the stand-in speaks TLS.
    cert_pem: Option<String>,
}

impl FakePostgres {
    async fn start(script: Script) -> Self {
        Self::start_with(script, false).await
    }

    async fn start_with(script: Script, tls: bool) -> Self {
        let (cert_pem, acceptor) = if tls {
            let (cert, key) = common::server_cert();
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
            )
            .unwrap();
            (Some(cert), Some(TlsAcceptor::from(Arc::new(config))))
        } else {
            (None, None)
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (sender, events) = unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (sender, acceptor) = (sender.clone(), acceptor.clone());
                tokio::spawn(async move {
                    let Some(first) = read_first(&mut stream).await else {
                        return;
                    };
                    match acceptor {
                        Some(acceptor) => {
                            assert_eq!(first, SSL_REQUEST_CODE.to_be_bytes());
                            stream.write_all(b"S").await.unwrap();
                            let Ok(mut stream) = acceptor.accept(stream).await else {
                                return;
                            };
                            let Some(first) = read_first(&mut stream).await else {
                                return;
                            };
                            backend(stream, first, script, sender).await;
                        }
                        None => backend(stream, first, script, sender).await,
                    }
                });
            }
        });
        Self {
            addr,
            events,
            cert_pem,
        }
    }

    /// The `pgate.databases` entry pointing at this stand-in, with the roles
    /// `demo_ro` and `demo_rw`.
    fn target(&self, name: &str) -> Target {
        let mut settings = DatabaseSettings::plaintext("localhost", self.addr.port());
        settings.dbname = Some("demo_on_target".into());
        settings.connect_timeout_secs = 2;
        for role in ["demo_ro", "demo_rw"] {
            let password = Some(format!("secret-of-{role}"));
            settings
                .roles
                .insert(role.into(), RoleSettings { password });
        }
        if self.cert_pem.is_some() {
            settings.tls = UpstreamTls::VerifyFull;
        }
        Target::new(name, &settings, self.cert_pem.as_deref()).unwrap()
    }

    async fn next_event(&mut self) -> Event {
        tokio::time::timeout(Duration::from_secs(5), self.events.recv())
            .await
            .expect("the target saw nothing")
            .unwrap()
    }

    /// Nothing reached the target (after leaving it time to).
    async fn assert_untouched(&mut self) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(self.events.try_recv().is_err(), "the target was contacted");
    }
}

/// The body of a first message (no type byte), `None` if the peer left.
async fn read_first<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let len = stream.read_u32().await.ok()? as usize;
    let mut body = vec![0u8; len - 4];
    stream.read_exact(&mut body).await.ok()?;
    Some(body)
}

fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut message = vec![tag];
    message.extend(((body.len() + 4) as u32).to_be_bytes());
    message.extend(body);
    message
}

fn error(code: &str, text: &str) -> Vec<u8> {
    message(
        b'E',
        format!("SFATAL\0VFATAL\0C{code}\0M{text}\0\0").as_bytes(),
    )
}

async fn backend<S>(mut stream: S, first: Vec<u8>, script: Script, events: UnboundedSender<Event>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let code = u32::from_be_bytes([first[0], first[1], first[2], first[3]]);
    if code == CANCEL_REQUEST_CODE {
        let pid = u32::from_be_bytes([first[4], first[5], first[6], first[7]]);
        let _ = events.send(Event::Cancel(pid, first[8..].to_vec()));
        return;
    }
    let mut fields = first[4..]
        .split(|&b| b == 0)
        .map(|field| String::from_utf8(field.to_vec()).unwrap());
    let mut params = Vec::new();
    while let (Some(name), Some(value)) = (fields.next(), fields.next()) {
        if name.is_empty() {
            break;
        }
        params.push((name, value));
    }
    let _ = events.send(Event::Startup(params));

    let ok = message(b'R', &0u32.to_be_bytes());
    let mut key = BACKEND_PID.to_be_bytes().to_vec();
    key.extend(BACKEND_SECRET);
    let mut greeting = ok.clone();
    greeting.extend(message(b'S', b"server_version\x0017.0\0"));
    greeting.extend(message(b'K', &key));
    greeting.extend(message(b'S', b"client_encoding\0UTF8\0"));
    greeting.extend(message(b'Z', b"I"));

    match script {
        Script::RefusePassword => {
            let refusal = error(
                "28P01",
                "password authentication failed for user \"demo_ro\" from host 10.9.8.7",
            );
            let _ = stream.write_all(&refusal).await;
        }
        Script::RefuseSession => {
            let mut answer = ok;
            answer.extend(error("53300", "too many connections for role \"demo_ro\""));
            let _ = stream.write_all(&answer).await;
        }
        Script::AskCleartext => {
            let _ = stream.write_all(&message(b'R', &3u32.to_be_bytes())).await;
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
            assert!(rest.is_empty(), "the proxy sent something: {rest:?}");
        }
        Script::CloseIdle => {
            stream.write_all(&greeting).await.unwrap();
            stream.shutdown().await.unwrap();
            // Kept open: only the proxy closing ends this.
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
        }
        Script::HangUp => {
            stream.write_all(&greeting).await.unwrap();
            let _ = stream.read_u8().await;
        }
        Script::Echo => {
            stream.write_all(&greeting).await.unwrap();
            let mut buffer = vec![0u8; 16 * 1024];
            loop {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buffer[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = events.send(Event::Closed);
        }
    }
    let _ = stream.shutdown().await;
}

fn policy(targets: &Targets) -> Policy {
    let rule = |group: &str, roles: &[&str]| PolicyRule {
        group: group.into(),
        database: "demo".into(),
        roles: roles.iter().map(|&role| role.to_owned()).collect(),
    };
    let rules = vec![
        rule("db-app-read", &["demo_ro"]),
        rule("db-app-write", &["demo_ro", "demo_rw"]),
    ];
    Policy::new(rules, targets).unwrap()
}

/// A proxy whose only database, `demo`, is `target`.
async fn proxy_to(target: Target) -> Server {
    let targets = Targets::new([target]);
    let policy = policy(&targets);
    Server::start_full(ListenerSettings::default(), targets, policy).await
}

async fn proxy_in_front_of(target: &FakePostgres) -> Server {
    proxy_to(target.target("demo")).await
}

fn alice() -> Identity {
    Identity::new("sub-alice", "alice", ["db-app-read"])
}

/// What a client holds once its session is open.
struct Session {
    parameters: Vec<(String, String)>,
    key: (u32, Vec<u8>),
}

/// Sends the startup message and reads up to `ReadyForQuery`.
async fn open<S>(stream: &mut S, role: &str, database: &str) -> Session
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let startup = startup_message(&[
        ("user", role),
        ("database", database),
        ("application_name", "relay-test"),
    ]);
    stream.write_all(&startup).await.unwrap();

    let (tag, body) = read_message(stream).await;
    assert_eq!((tag, &body[..]), (b'R', &[0u8, 0, 0, 0][..]), "not let in");
    let mut session = Session {
        parameters: Vec::new(),
        key: (0, Vec::new()),
    };
    loop {
        let (tag, body) = read_message(stream).await;
        match tag {
            b'S' => {
                let mut fields = body.split(|&b| b == 0);
                let mut text = || String::from_utf8(fields.next().unwrap().to_vec()).unwrap();
                session.parameters.push((text(), text()));
            }
            b'K' => {
                let pid = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                session.key = (pid, body[4..].to_vec());
            }
            b'Z' => {
                assert_eq!(body, b"I");
                return session;
            }
            other => panic!("unexpected message {:?}", other as char),
        }
    }
}

fn cancel_request(pid: u32, secret: &[u8]) -> Vec<u8> {
    let mut request = ((12 + secret.len()) as u32).to_be_bytes().to_vec();
    request.extend(CANCEL_REQUEST_CODE.to_be_bytes());
    request.extend(pid.to_be_bytes());
    request.extend(secret);
    request
}

async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..200 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what}");
}

#[tokio::test]
async fn an_allowed_client_gets_a_session_on_the_target() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let session = open(&mut client, "demo_ro", "demo").await;

    // The target was asked for the granted role on its own database name,
    // with the client's other parameters; nothing else of the client's.
    assert_eq!(
        target.next_event().await,
        Event::Startup(vec![
            ("user".into(), "demo_ro".into()),
            ("database".into(), "demo_on_target".into()),
            ("application_name".into(), "relay-test".into()),
        ])
    );
    assert_eq!(
        session.parameters,
        [
            ("server_version".to_owned(), "17.0".to_owned()),
            ("client_encoding".to_owned(), "UTF8".to_owned()),
        ]
    );
    // The client holds a key of the proxy, not the backend's.
    assert_ne!(session.key.0, BACKEND_PID);
    assert_ne!(session.key.1, BACKEND_SECRET);
    assert_eq!(session.key.1.len(), 4);

    // Bytes go through untouched, both ways.
    let query = message(b'Q', b"select 1\0");
    client.write_all(&query).await.unwrap();
    let mut echoed = vec![0u8; query.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, query);
    assert_eq!(server.context.relayed_sessions(), 1);

    // The client leaves: the target sees it, and nothing is kept.
    client.shutdown().await.unwrap();
    assert_closed(&mut client).await;
    assert_eq!(target.next_event().await, Event::Closed);
    wait_until("the session was not released", || {
        server.context.active_sessions() == 0 && server.context.relayed_sessions() == 0
    })
    .await;
}

#[tokio::test]
async fn large_transfers_stream_both_ways_at_once() {
    let target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let client = server.tls(Some(&server.login(&alice()))).await;
    let (mut reader, mut writer) = tokio::io::split(client);
    // The startup, by hand: the stream is split.
    let startup = startup_message(&[("user", "demo_ro"), ("database", "demo")]);
    writer.write_all(&startup).await.unwrap();
    loop {
        let (tag, _) = read_message(&mut reader).await;
        if tag == b'Z' {
            break;
        }
    }

    // Far more than any buffer on the way: it only works if the proxy reads
    // and writes in both directions concurrently.
    let payload: Vec<u8> = (0..8 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let sent = payload.clone();
    let writing = tokio::spawn(async move {
        writer.write_all(&sent).await.unwrap();
        writer.flush().await.unwrap();
        writer
    });
    let mut received = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(30), reader.read_exact(&mut received))
        .await
        .expect("the transfer stalled")
        .unwrap();
    assert!(received == payload, "the bytes were altered");
    writing.await.unwrap();
}

#[tokio::test]
async fn a_cancel_request_is_translated_to_the_backend_key() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let session = open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));

    // In clear on a fresh connection, as libpq does before PostgreSQL 17…
    let mut tcp = server.tcp().await;
    tcp.write_all(&cancel_request(session.key.0, &session.key.1))
        .await
        .unwrap();
    assert_eq!(
        target.next_event().await,
        Event::Cancel(BACKEND_PID, BACKEND_SECRET.to_vec())
    );
    assert_closed(&mut tcp).await;

    // …or inside TLS, with no certificate, as it does since.
    let mut tls = server.tls(None).await;
    tls.write_all(&cancel_request(session.key.0, &session.key.1))
        .await
        .unwrap();
    assert_eq!(
        target.next_event().await,
        Event::Cancel(BACKEND_PID, BACKEND_SECRET.to_vec())
    );

    // A wrong secret, or the backend's real key, cancels nothing.
    let mut wrong = session.key.1.clone();
    wrong[0] ^= 0xff;
    for request in [
        cancel_request(session.key.0, &wrong),
        cancel_request(BACKEND_PID, &BACKEND_SECRET),
    ] {
        let mut tcp = server.tcp().await;
        tcp.write_all(&request).await.unwrap();
        assert_closed(&mut tcp).await;
    }
    target.assert_untouched().await;

    // Once the session is over its key is dead.
    client.shutdown().await.unwrap();
    assert_eq!(target.next_event().await, Event::Closed);
    wait_until("the key outlived the session", || {
        server.context.relayed_sessions() == 0
    })
    .await;
    let mut tcp = server.tcp().await;
    tcp.write_all(&cancel_request(session.key.0, &session.key.1))
        .await
        .unwrap();
    assert_closed(&mut tcp).await;
    target.assert_untouched().await;
}

#[tokio::test]
async fn the_policy_decides_and_the_target_is_not_contacted() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let cert = server.login(&alice());

    // A role of another group, a database that does not exist, a role that
    // does not exist: one answer.
    for (role, database) in [
        ("demo_rw", "demo"),
        ("demo_ro", "nowhere"),
        ("postgres", "demo"),
    ] {
        let mut client = server.tls(Some(&cert)).await;
        let refusal = connect_as(&mut client, role, database).await;
        assert!(refusal.is_denial(), "{role}@{database}: {refusal:?}");
        assert_eq!(
            refusal.message,
            format!(
                "alice is not allowed to connect to database \"{database}\" as role \"{role}\""
            )
        );
        // The hint names what this identity may use instead, and nothing of
        // a database it has no access to.
        let hint = refusal.hint.unwrap();
        if database == "demo" {
            assert_eq!(hint, "Roles you may use on \"demo\": demo_ro.");
        } else {
            assert!(hint.contains("pgate db ls"), "{hint}");
        }
    }
    target.assert_untouched().await;

    // The group that grants it gets through.
    let bob = Identity::new("sub-bob", "bob", ["db-app-read", "db-app-write"]);
    let mut client = server.tls(Some(&server.login(&bob))).await;
    open(&mut client, "demo_rw", "demo").await;
    assert_eq!(
        target.next_event().await,
        Event::Startup(vec![
            ("user".into(), "demo_rw".into()),
            ("database".into(), "demo_on_target".into()),
            ("application_name".into(), "relay-test".into()),
        ])
    );
}

#[tokio::test]
async fn a_client_that_names_no_role_gets_its_only_one() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;

    // psql sends the local user name when no role is given, and `pgate` sends
    // the username of the certificate: alice has one role on `demo`.
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "alice", "demo").await;
    assert_eq!(
        target.next_event().await,
        Event::Startup(vec![
            ("user".into(), "demo_ro".into()),
            ("database".into(), "demo_on_target".into()),
            ("application_name".into(), "relay-test".into()),
        ])
    );

    // With two roles there is nothing to guess: bob is told to choose.
    let bob = Identity::new("sub-bob", "bob", ["db-app-write"]);
    let mut client = server.tls(Some(&server.login(&bob))).await;
    let refusal = connect_as(&mut client, "bob", "demo").await;
    assert!(refusal.is_denial(), "{refusal:?}");
    assert_eq!(
        refusal.hint.as_deref(),
        Some("Roles you may use on \"demo\": demo_ro, demo_rw.")
    );

    // Somebody else's name is not a way to ask for the default.
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut client, "bob", "demo").await;
    assert!(refusal.is_denial(), "{refusal:?}");
}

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
        settings.roles.insert(role.into(), RoleSettings::default());
    }
    let server = proxy_to(Target::new("demo", &settings, None).unwrap()).await;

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
        settings.roles.insert(role.into(), RoleSettings::default());
    }
    let server = proxy_to(Target::new("demo", &settings, None).unwrap()).await;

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
        settings.roles.insert(role.into(), RoleSettings::default());
    }
    let (other_ca, _) = common::server_cert();
    let server = proxy_to(Target::new("demo", &settings, Some(&other_ca)).unwrap()).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut client, "demo_ro", "demo").await;
    assert_eq!(refusal.code, "08006", "{refusal:?}");
    impostor.assert_untouched().await;

    // A target that does not speak TLS when TLS is required.
    let mut plain = FakePostgres::start(Script::Echo).await;
    let mut settings = DatabaseSettings::plaintext("localhost", plain.addr.port());
    settings.tls = UpstreamTls::VerifyFull;
    for role in ["demo_ro", "demo_rw"] {
        settings.roles.insert(role.into(), RoleSettings::default());
    }
    assert!(
        Target::new("demo", &settings, None).is_err(),
        "no CA, no TLS"
    );
    let _ = plain.events.try_recv();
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

#[tokio::test]
async fn shutdown_closes_open_sessions_on_both_sides() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));

    server.shutdown.cancel();
    assert_closed(&mut client).await;
    assert_eq!(target.next_event().await, Event::Closed);
    wait_until("the session was not released", || {
        server.context.active_sessions() == 0 && server.context.relayed_sessions() == 0
    })
    .await;
}

#[tokio::test]
async fn locking_an_identity_closes_its_sessions() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let cert = server.login(&alice());
    let mut client = server.tls(Some(&cert)).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));
    assert_eq!(server.sessions.local().len(), 1);

    server.locks.insert(common::lock("sub-alice"));
    // What the revocation task does on a notification or a tick.
    pgate_proxy::revocation::sync(&server.locks, &server.sessions).await;

    let farewell = read_refusal(&mut client).await;
    assert_eq!(farewell.code, "57P01", "{farewell:?}");
    assert!(farewell.message.contains("revoked"), "{farewell:?}");
    assert!(
        farewell
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("left the company"),
        "{farewell:?}"
    );
    assert_eq!(target.next_event().await, Event::Closed);
    wait_until("the session was not released", || {
        server.context.active_sessions() == 0 && server.sessions.local().is_empty()
    })
    .await;

    // The certificate is still valid, and worth nothing.
    let mut again = server.tls(Some(&cert)).await;
    let refusal = connect_as(&mut again, "demo_ro", "demo").await;
    assert_eq!(refusal.code, "28000", "{refusal:?}");
    assert!(refusal.message.contains("locked"), "{refusal:?}");
}

#[tokio::test]
async fn one_session_can_be_closed_without_the_others() {
    let target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    let bob = Identity::new("sub-bob", "bob", ["db-app-read"]);
    let mut alice_client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut alice_client, "demo_ro", "demo").await;
    let mut bob_client = server.tls(Some(&server.login(&bob))).await;
    open(&mut bob_client, "demo_ro", "demo").await;

    let sessions = server.sessions.local();
    assert_eq!(sessions.len(), 2);
    let doomed = sessions.iter().find(|s| s.username == "alice").unwrap();
    assert_eq!(
        (doomed.database.as_str(), doomed.role.as_str()),
        ("demo", "demo_ro")
    );
    assert!(server.sessions.kill(&doomed.id).await.unwrap());

    let farewell = read_refusal(&mut alice_client).await;
    assert_eq!(farewell.code, "57P01", "{farewell:?}");
    assert!(farewell.message.contains("administrator"), "{farewell:?}");

    // Bob's session is untouched: the target still echoes him.
    let query = message(b'Q', b"select 1\0");
    bob_client.write_all(&query).await.unwrap();
    let mut echoed = vec![0u8; query.len()];
    bob_client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, query);
    assert_eq!(server.sessions.local().len(), 1);
}

#[tokio::test]
async fn a_session_ends_when_its_certificate_expires() {
    let mut target = FakePostgres::start(Script::Echo).await;
    let server = proxy_in_front_of(&target).await;
    // Issued 3598 s ago for an hour: two seconds left.
    let issued_at = std::time::SystemTime::now() - Duration::from_secs(3598);
    let cert = ClientCert::issue(&server.ca, &alice(), issued_at);
    let mut client = server.tls(Some(&cert)).await;
    open(&mut client, "demo_ro", "demo").await;
    assert!(matches!(target.next_event().await, Event::Startup(_)));

    let farewell = read_refusal(&mut client).await;
    assert_eq!(farewell.code, "57P01", "{farewell:?}");
    assert!(farewell.message.contains("expired"), "{farewell:?}");
    assert!(farewell.hint.is_some(), "{farewell:?}");
    assert_eq!(target.next_event().await, Event::Closed);
}
