//! `pyle.recording`: where the recordings of sessions are kept.

use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::time::Duration;

use serde::Deserialize;

use super::unset;

/// The archive of session recordings: an S3 bucket.
#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct RecordingSettings {
    /// Keep a short output-only window for administrators during recorded SSH sessions.
    pub live_ssh: bool,
    /// The bucket. Empty (an unset `${PYLE_RECORDING_BUCKET:}`): no
    /// archive, and no database may set `record_sessions`.
    #[serde(deserialize_with = "unset::when_empty")]
    pub bucket: Option<String>,
    /// Put before every key, e.g. `pyle/prod/`.
    pub prefix: String,
    /// AWS region of the bucket. Left out: the region of the environment
    /// `pyled` runs in (`AWS_REGION`…).
    #[serde(deserialize_with = "unset::when_empty")]
    pub region: Option<String>,
    /// Address of an S3-compatible service (MinIO…), reached with the
    /// bucket in the path. Left out: Amazon S3.
    #[serde(deserialize_with = "unset::secret")]
    pub endpoint: Option<secrecy::SecretString>,
    /// What keeps a segment from being changed or deleted once written.
    pub object_lock: ObjectLock,
    /// How long a segment is locked, from the moment it is written. Never
    /// zero. Not used with `object_lock: bucket-default`.
    pub retention_days: NonZeroU32,
    /// A statement longer than this many bytes is cut in the recording.
    pub max_statement_bytes: usize,
    /// Statements of one session that may wait to be written; past it they
    /// are lost, and counted.
    pub queue_statements: NonZeroUsize,
    /// A segment is written once it holds this many bytes…
    pub segment_bytes: NonZeroUsize,
    /// …or after this long, whichever comes first.
    pub flush_secs: NonZeroU64,
}

impl Default for RecordingSettings {
    fn default() -> Self {
        Self {
            live_ssh: false,
            bucket: None,
            prefix: String::new(),
            region: None,
            endpoint: None,
            object_lock: ObjectLock::default(),
            retention_days: NonZeroU32::new(365).expect("not zero"),
            max_statement_bytes: 16 * 1024,
            queue_statements: NonZeroUsize::new(4096).expect("not zero"),
            segment_bytes: NonZeroUsize::new(1024 * 1024).expect("not zero"),
            flush_secs: NonZeroU64::new(10).expect("not zero"),
        }
    }
}

impl RecordingSettings {
    pub fn flush_interval(&self) -> Duration {
        Duration::from_secs(self.flush_secs.get())
    }
}

/// S3 Object Lock, as asked for each segment.
#[derive(Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ObjectLock {
    /// Nobody shortens the retention or deletes the segment, not even the
    /// account's root user.
    #[default]
    Compliance,
    /// The same, except for who holds `s3:BypassGovernanceRetention`.
    Governance,
    /// Nothing is asked: the default retention of the bucket applies, when
    /// it has one.
    BucketDefault,
}
