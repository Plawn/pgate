//! `GET /api/v1/admin/sessions/{id}/recording`, in-process, in front of a
//! stand-in archive.

mod common;

use std::sync::OnceLock;

use common::fake_s3::FakeS3;
use pgate_common::recording::{
    RecordedStatement, RecordingEnd, RecordingLine, RecordingPage, RecordingStart, StatementKind,
    StatementOutcome,
};
use pgate_common::{DatabaseName, RoleName, SessionId, Sub, Username};
use pgate_proxy::PgatedApp;
use pgate_proxy::recording::Recordings;
use r2e_test::{TestApp, TestJwt};
use serde_json::json;

fn token(jwt: &TestJwt, name: &str, roles: &[&str]) -> String {
    jwt.token_builder(&format!("sub-{name}"))
        .claim("preferred_username", name)
        .claim("groups", json!(["db-app-read"]))
        .client_roles("pgate-api", roles)
        .build()
}

/// The archive of the test that asks for one.
fn archive() -> &'static FakeS3 {
    static ARCHIVE: OnceLock<FakeS3> = OnceLock::new();
    ARCHIVE.get_or_init(FakeS3::start)
}

fn recordings() -> Recordings {
    archive().recordings(|_| {})
}

fn start(session: &str) -> RecordingLine {
    RecordingLine::Start(RecordingStart {
        resource_kind: pgate_common::ResourceKind::Database,
        engine: pgate_common::Engine::Postgres,
        protocol: pgate_common::Protocol::Postgres,
        session: SessionId::of(session),
        sub: Sub::of("sub-alice"),
        username: Username::of("alice"),
        database: DatabaseName::of("demo"),
        role: RoleName::of("demo_ro"),
        client_addr: "127.0.0.1:50000".into(),
        started_at_ms: 1_000,
        instance: "pgated-1".into(),
    })
}

fn statement(seq: u64) -> RecordingLine {
    RecordingLine::Statement(RecordedStatement {
        seq,
        at_ms: 1_000 + seq,
        duration_ms: 2,
        kind: StatementKind::Query,
        statement: format!("select {seq}"),
        truncated: false,
        outcome: StatementOutcome::Ok {
            tag: Some("SELECT 1".into()),
            rows: Some(1),
        },
    })
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn without_an_archive_there_is_nothing_to_read(app: TestApp, jwt: TestJwt) {
    let path = "/api/v1/admin/sessions/0123456789ab/recording";
    app.get(path).send().await.assert_unauthorized();
    let alice = token(&jwt, "alice", &[]);
    app.get(path).bearer(&alice).send().await.assert_forbidden();

    let carol = token(&jwt, "carol", &["pgate-admin"]);
    let answer = app.get(path).bearer(&carol).send().await;
    assert_eq!(answer.status.as_u16(), 501);
    assert!(answer.text().contains("pgate.recording.bucket"));
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()).override_bean(recordings()))]
async fn an_administrator_reads_a_recording_segment_by_segment(app: TestApp, jwt: TestJwt) {
    let end = RecordingLine::End(RecordingEnd {
        ended_at_ms: 2_000,
        reason: "closed".into(),
        statements: 2,
        lost: 0,
    });
    let first = [start("aaaa00000001"), statement(1)];
    let second = [statement(2), end];
    let folder = "pgate/sessions/aaaa00000001";
    archive().store(&format!("{folder}/000000.jsonl.gz"), &first);
    archive().store(&format!("{folder}/000001.jsonl.gz"), &second);
    archive().store_raw(
        "pgate/sessions/bbbb00000002/000000.jsonl.gz",
        b"not gzip".to_vec(),
    );

    let alice = token(&jwt, "alice", &[]);
    let carol = token(&jwt, "carol", &["pgate-admin"]);
    let path = "/api/v1/admin/sessions/aaaa00000001/recording";
    app.get(path).bearer(&alice).send().await.assert_forbidden();

    let page: RecordingPage = app.get(path).bearer(&carol).send().await.assert_ok().json();
    assert_eq!((page.segment, page.segments), (0, 2));
    assert_eq!(page.session, SessionId::of("aaaa00000001"));
    assert_eq!(page.lines, first);
    let next = format!("{path}?segment=1");
    let page: RecordingPage = app
        .get(&next)
        .bearer(&carol)
        .send()
        .await
        .assert_ok()
        .json();
    assert_eq!((page.segment, page.segments), (1, 2));
    assert_eq!(page.lines, second);

    // No such segment, no such session, and a name that is no session.
    for missing in [
        format!("{path}?segment=2"),
        "/api/v1/admin/sessions/cccc00000003/recording".to_owned(),
        "/api/v1/admin/sessions/..%2Fsecrets/recording".to_owned(),
    ] {
        let answer = app.get(&missing).bearer(&carol).send().await;
        assert_eq!(answer.status.as_u16(), 404, "{missing}");
    }
    let answer = app
        .get(&format!("{path}?segment=two"))
        .bearer(&carol)
        .send()
        .await;
    assert_eq!(answer.status.as_u16(), 400);

    // What is in the bucket but is not a recording is said to be damaged.
    let damaged = "/api/v1/admin/sessions/bbbb00000002/recording";
    let answer = app.get(damaged).bearer(&carol).send().await;
    assert_eq!(answer.status.as_u16(), 500);

    // An archive that does not answer is not a missing recording.
    archive().refuse(true);
    let answer = app.get(path).bearer(&carol).send().await;
    assert_eq!(answer.status.as_u16(), 503);
    archive().refuse(false);
}
