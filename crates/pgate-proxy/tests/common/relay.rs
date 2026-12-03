//! Shared by the relay tests: a proxy in front of a scripted target, and a
//! client session through it.

use std::time::Duration;

use super::fake_pg::*;
use super::pg::*;
use pgate_common::{DatabaseName, GroupName, Identity, RoleName};
use pgate_proxy::config::{ListenerSettings, PolicyRule};
use pgate_proxy::pg::upstream::{Target, Targets};
use pgate_proxy::policy::Policy;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub fn policy(targets: &Targets) -> Policy {
    let rule = |group: &str, roles: &[&str]| PolicyRule {
        group: GroupName::of(group),
        database: DatabaseName::of("demo"),
        roles: roles.iter().map(|&role| RoleName::of(role)).collect(),
    };
    let rules = vec![
        rule("db-app-read", &["demo_ro"]),
        rule("db-app-write", &["demo_ro", "demo_rw"]),
    ];
    Policy::new(rules, targets).unwrap()
}

/// A proxy whose only database, `demo`, is `target`.
pub async fn proxy_to(target: Target) -> Server {
    let targets = Targets::new([target]);
    let policy = policy(&targets);
    Server::start_full(ListenerSettings::default(), targets, policy).await
}

pub async fn proxy_in_front_of(target: &FakePostgres) -> Server {
    proxy_to(target.target("demo")).await
}

pub fn alice() -> Identity {
    Identity::of("sub-alice", "alice", ["db-app-read"])
}

/// What a client holds once its session is open.
pub struct Session {
    pub parameters: Vec<(String, String)>,
    pub key: (u32, Vec<u8>),
}

/// Sends the startup message and reads up to `ReadyForQuery`.
pub async fn open<S>(stream: &mut S, role: &str, database: &str) -> Session
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let params = [
        ("user", role),
        ("database", database),
        ("application_name", "relay-test"),
    ];
    open_with(stream, &params).await
}

/// The same, with the startup parameters given as they are.
pub async fn open_with<S>(stream: &mut S, params: &[(&str, &str)]) -> Session
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(&startup_message(params)).await.unwrap();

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

pub fn cancel_request(pid: u32, secret: &[u8]) -> Vec<u8> {
    let mut request = ((12 + secret.len()) as u32).to_be_bytes().to_vec();
    request.extend(CANCEL_REQUEST_CODE.to_be_bytes());
    request.extend(pid.to_be_bytes());
    request.extend(secret);
    request
}

pub async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..200 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what}");
}
