//! What a recorded session leaves in the archive, and what happens when the
//! archive does not take it.
//!
//! One test: the trail is fed by the subscriber of the process.

mod common;

use common::fake_pg::*;
use common::fake_s3::FakeS3;
use common::recorded::*;
use common::trail::*;
use pgate_common::SessionId;
use pgate_common::api::AuditQuery;
use pgate_common::recording::{RecordingLine, StatementKind, StatementOutcome};
use pgate_proxy::metrics::METRICS;

#[tokio::test]
async fn a_recorded_session_is_kept_and_a_lost_one_is_said() {
    let audit = capture();
    let archive = FakeS3::start();
    let target = FakePostgres::start(Script::Answer).await;
    let server = proxy(&target, archive.recordings(|_| {})).await;

    // A database that is not recorded leaves nothing.
    converse(&server, "quiet").await;
    let quiet = events(&audit, "pg_session_end", 1).await.remove(0);
    assert!(archive.objects().is_empty());

    converse(&server, "demo").await;
    let stored = events(&audit, "recording_stored", 1).await.remove(0);
    let started = events(&audit, "pg_session_start", 2).await.remove(0);
    assert_eq!(started.detail["recorded"], true);
    assert_eq!(stored.session, started.session);
    assert_ne!(stored.session, quiet.session);
    assert_eq!(stored.username.as_deref(), Some("alice"));
    assert_eq!(stored.database.as_deref(), Some("demo"));
    assert_eq!(stored.detail["segments"], 1);
    assert_eq!(stored.detail["statements"], 3);
    assert_eq!(stored.detail["lost"], 0);

    // One object, under the session of the audit trail, locked.
    let session = stored.session.clone().unwrap();
    let objects = archive.objects();
    let key = format!("pgate/sessions/{session}/000000.jsonl.gz");
    assert_eq!(objects.keys().collect::<Vec<_>>(), [&key]);
    let object = &objects[&key];
    assert_eq!(object.header("x-amz-object-lock-mode"), Some("COMPLIANCE"));
    let until = object
        .header("x-amz-object-lock-retain-until-date")
        .unwrap();
    assert!(until.ends_with('Z') && until.len() == 20, "{until}");
    assert!(object.header("content-md5").is_some());

    let lines = object.lines();
    let [
        RecordingLine::Start(start),
        RecordingLine::Statement(first),
        RecordingLine::Statement(second),
        RecordingLine::Statement(third),
        RecordingLine::End(end),
    ] = &lines[..]
    else {
        panic!("unexpected recording: {lines:#?}");
    };
    assert_eq!(start.session.as_str(), session);
    assert_eq!(start.username.as_str(), "alice");
    assert_eq!(start.role.as_str(), "demo_ro");
    assert_eq!(start.instance, server.sessions.instance());
    assert_eq!((first.seq, second.seq, third.seq), (1, 2, 3));
    assert_eq!(
        (first.kind, &*first.statement),
        (StatementKind::Query, "select 1")
    );
    let rows = |tag: &str, rows| StatementOutcome::Ok {
        tag: Some(tag.into()),
        rows: Some(rows),
    };
    assert_eq!(first.outcome, rows("SELECT 2", 2));
    assert!(first.at_ms >= start.started_at_ms);
    assert_eq!(second.statement, "select * from missing");
    assert_eq!(
        second.outcome,
        StatementOutcome::Error {
            code: "42P01".into(),
            message: "relation \"missing\" does not exist".into(),
        }
    );
    assert_eq!(third.kind, StatementKind::Execute);
    assert_eq!(third.statement, "update accounts set owner = $1");
    assert_eq!(third.outcome, rows("UPDATE 1", 1));
    assert_eq!((end.statements, end.lost), (3, 0));
    let ended = events(&audit, "pg_session_end", 2).await.remove(0);
    assert_eq!(ended.detail["reason"], end.reason.as_str());

    // Neither a bound value nor a row is in it.
    let written = serde_json::to_string(&lines).unwrap();
    assert!(!written.contains(SECRET));

    // The same recording, read back the way the API does.
    let session = SessionId::of(&session);
    let recordings = archive.recordings(|_| {});
    let page = recordings.read(&session, 0).await.unwrap().unwrap();
    assert_eq!((page.segment, page.segments), (0, 1));
    assert_eq!(page.lines, lines);
    assert!(recordings.read(&session, 1).await.unwrap().is_none());
    let unknown = SessionId::of("0123456789ab");
    assert!(recordings.read(&unknown, 0).await.unwrap().is_none());

    // An archive that refuses holds no session back: the client is served
    // the same, and what is missing is counted and said.
    let lost_before = METRICS
        .recording_dropped
        .with_label_values(&["archive"])
        .get();
    archive.refuse(true);
    converse(&server, "demo").await;
    let lost = events(&audit, "recording_lost", 1).await.remove(0);
    assert_eq!(lost.username.as_deref(), Some("alice"));
    assert_eq!(lost.detail["reason"], "archive");
    assert_eq!(lost.detail["statements"], 3);
    assert!(
        lost.detail["detail"]
            .as_str()
            .unwrap()
            .contains("AccessDenied")
    );
    let stored = events(&audit, "recording_stored", 2).await.remove(0);
    assert_eq!(stored.session, lost.session);
    assert_eq!(stored.detail["segments"], 0);
    assert_eq!(stored.detail["lost"], 3);
    let lost_after = METRICS
        .recording_dropped
        .with_label_values(&["archive"])
        .get();
    assert_eq!(lost_after - lost_before, 3);
    assert_eq!(archive.objects().len(), 1);

    // Nothing of what is audited holds the bound value either.
    let everything = audit.search(&AuditQuery::default()).await.unwrap();
    assert!(!serde_json::to_string(&everything).unwrap().contains(SECRET));
}
