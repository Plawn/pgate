//! The archive of recordings against a real S3 implementation: the MinIO of
//! docker-compose, its bucket created with Object Lock by
//! `dev/minio-bucket.sh`.

use std::num::NonZeroU32;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_credential_types::Credentials;
use pgate_proxy::aws::AwsIdentity;
use pgate_proxy::config::{ObjectLock, RecordingSettings};
use pgate_proxy::recording::{Archive, ArchiveError};

fn archive_of(bucket: &str, change: impl FnOnce(&mut RecordingSettings)) -> Archive {
    let mut settings = RecordingSettings {
        endpoint: Some("http://localhost:9002".into()),
        prefix: "tests/".into(),
        retention_days: NonZeroU32::new(1).unwrap(),
        ..RecordingSettings::default()
    };
    change(&mut settings);
    let credentials = Credentials::new("minioadmin", "minioadmin", None, None, "test");
    Archive::new(bucket, &settings, &AwsIdentity::new(credentials, None)).unwrap()
}

#[tokio::test]
#[ignore = "needs the docker-compose stack"]
async fn segments_are_written_locked_listed_and_read_back() {
    let archive = archive_of("pgate-recordings", |_| {});
    assert!(archive.locked().await.unwrap());

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let session = format!("{:012x}", now.as_nanos() & 0xffff_ffff_ffff);
    assert!(archive.segments(&session).await.unwrap().is_empty());
    let keys = [archive.key(&session, 0), archive.key(&session, 1)];
    archive.put(&keys[0], b"first".to_vec()).await.unwrap();
    archive.put(&keys[1], b"second".to_vec()).await.unwrap();
    assert_eq!(archive.segments(&session).await.unwrap(), keys);
    assert_eq!(archive.get(&keys[1]).await.unwrap(), b"second");

    // Governance, and the default of the bucket, are taken as well.
    for object_lock in [ObjectLock::Governance, ObjectLock::BucketDefault] {
        let archive = archive_of("pgate-recordings", |settings| {
            settings.object_lock = object_lock;
        });
        let key = archive.key(&session, 2);
        archive.put(&key, b"third".to_vec()).await.unwrap();
    }

    let missing = archive.get(&archive.key(&session, 9)).await.unwrap_err();
    assert!(
        matches!(&missing, ArchiveError::Refused { status: 404, detail } if detail.contains("NoSuchKey")),
        "{missing}"
    );
}

#[tokio::test]
#[ignore = "needs the docker-compose stack"]
async fn a_bucket_that_is_not_there_and_a_wrong_key_are_refusals() {
    let nowhere = archive_of("pgate-no-such-bucket", |settings| {
        settings.object_lock = ObjectLock::BucketDefault;
    });
    let refused = nowhere.put("tests/x", b"x".to_vec()).await.unwrap_err();
    assert!(
        matches!(&refused, ArchiveError::Refused { status: 404, detail } if detail.contains("NoSuchBucket")),
        "{refused}"
    );
    assert!(!nowhere.locked().await.unwrap());

    let settings = RecordingSettings {
        endpoint: Some("http://localhost:9002".into()),
        ..RecordingSettings::default()
    };
    let stranger = Credentials::new("minioadmin", "not-the-secret", None, None, "test");
    let stranger = AwsIdentity::new(stranger, None);
    let stranger = Archive::new("pgate-recordings", &settings, &stranger).unwrap();
    let refused = stranger.segments("abc").await.unwrap_err();
    assert!(
        matches!(&refused, ArchiveError::Refused { status: 403, detail } if detail.contains("SignatureDoesNotMatch")),
        "{refused}"
    );
}
