//! Shared by the recording tests: a proxy with a recorded database, and a
//! session that runs a few statements on it.

use super::fake_pg::*;
use super::pg::*;
use pyle_common::{DatabaseName, GroupName, RoleName};
use pyle_proxy::config::{DatabaseSettings, ListenerSettings, PolicyRule, RoleSettings};
use pyle_proxy::locks::Locks;
use pyle_proxy::pg::upstream::{Target, Targets};
use pyle_proxy::policy::Policy;
use pyle_proxy::recording::Recordings;
use pyle_proxy::sessions::Sessions;
use tokio::io::AsyncWriteExt;

pub const SECRET: &str = "hunter2-bound-value";

/// A proxy whose database `demo` is recorded, and `quiet` is not.
pub async fn proxy(target: &FakePostgres, recordings: Recordings) -> Server {
    let database = |recorded| {
        let mut settings = DatabaseSettings::plaintext("localhost", target.addr.port());
        settings.record_sessions = recorded;
        let password = Some("secret".to_owned());
        settings.roles.insert(
            RoleName::of("demo_ro"),
            RoleSettings {
                password: password.map(Into::into),
                read_only: false,
            },
        );
        settings
    };
    let targets = Targets::new([
        Target::new(&DatabaseName::of("demo"), &database(true), None).unwrap(),
        Target::new(&DatabaseName::of("quiet"), &database(false), None).unwrap(),
    ]);
    let rule = |database| PolicyRule {
        group: GroupName::of("db-app-read"),
        database: DatabaseName::of(database),
        roles: vec![RoleName::of("demo_ro")],
    };
    let policy = Policy::new(vec![rule("demo"), rule("quiet")], &targets).unwrap();
    let (settings, locks, sessions) = (
        ListenerSettings::default(),
        Locks::default(),
        Sessions::default(),
    );
    Server::start_recording(settings, targets, policy, locks, sessions, recordings).await
}

/// Opens a session on `database`, runs two queries and a prepared statement
/// with a bound value, reads every answer, then leaves.
pub async fn converse(server: &Server, database: &str) {
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let startup = startup_message(&[("user", "demo_ro"), ("database", database)]);
    let mut bind = b"\0\0\0\0\0\x01".to_vec();
    bind.extend((SECRET.len() as u32).to_be_bytes());
    bind.extend(SECRET.as_bytes());
    bind.extend([0, 0]);
    let mut prepared = message(b'P', b"\0update accounts set owner = $1\0\0\0");
    prepared.extend(message(b'B', &bind));
    prepared.extend(message(b'E', b"\0\0\0\0\0"));
    prepared.extend(message(b'S', b""));
    let exchanges = [
        startup,
        message(b'Q', b"select 1\0"),
        message(b'Q', b"select * from missing\0"),
        prepared,
    ];
    for sent in exchanges {
        client.write_all(&sent).await.unwrap();
        while read_message(&mut client).await.0 != b'Z' {}
    }
    client.write_all(&message(b'X', b"")).await.unwrap();
    assert_closed(&mut client).await;
}
