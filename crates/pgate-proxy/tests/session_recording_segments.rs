//! A recording longer than one segment.

mod common;

use common::fake_pg::*;
use common::fake_s3::FakeS3;
use common::recorded::*;
use pgate_common::SessionId;
use pgate_common::recording::RecordingLine;

#[tokio::test]
async fn a_long_recording_is_cut_in_segments_read_one_by_one() {
    let archive = FakeS3::start();
    // Every line fills a segment.
    let recordings = archive.recordings(|settings| {
        settings.segment_bytes = 1.try_into().unwrap();
        settings.object_lock = pgate_proxy::config::ObjectLock::BucketDefault;
    });
    let target = FakePostgres::start(Script::Answer).await;
    let server = proxy(&target, recordings.clone()).await;
    converse(&server, "demo").await;

    let mut objects = archive.objects();
    for _ in 0..300 {
        if objects.len() == 5 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        objects = archive.objects();
    }
    assert_eq!(objects.len(), 5, "start, three statements and the end");
    let (key, object) = objects.first_key_value().unwrap();
    // The retention is left to the bucket.
    assert!(object.header("x-amz-object-lock-mode").is_none());
    let session = SessionId::of(key.split('/').nth(2).unwrap());

    let mut seen = Vec::new();
    for segment in 0..5 {
        let page = recordings.read(&session, segment).await.unwrap().unwrap();
        assert_eq!((page.segment, page.segments), (segment, 5));
        seen.extend(page.lines);
    }
    assert!(matches!(seen[0], RecordingLine::Start(_)));
    assert!(matches!(seen[4], RecordingLine::End(_)));
    assert!(recordings.read(&session, 5).await.unwrap().is_none());
}
