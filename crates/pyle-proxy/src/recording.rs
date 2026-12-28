//! Session recordings: for the databases that ask for it
//! (`record_sessions: true`), what each session ran and how the target
//! answered, kept in an S3 bucket under Object Lock.
//!
//! `pg/exchange` reads the statements off the relay, a [`Recorder`] hands
//! them to the task of its session, which writes segments of gzipped JSON
//! lines (`pyle_common::recording`). Recording is fail-open: it never holds
//! a session back, and what it could not keep is counted and audited.

mod archive;
mod listing;
mod live;
mod recorder;
mod redact;
mod writer;

use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::MultiGzDecoder;
use pyle_common::SessionId;
use pyle_common::recording::{RecordingLine, RecordingPage, RecordingStart};
use r2e::prelude::*;
use r2e::rt;
use r2e::rt::sync::{mpsc, oneshot};

pub use self::archive::{Archive, ArchiveError};
pub use self::recorder::{ProtocolExchange, Recorder};
use self::writer::{Shared, Writer};
use crate::aws::AwsIdentity;
use crate::config::{PyleSettings, RecordingSettings};

/// A segment read back is not inflated past this.
const SEGMENT_MAX: u64 = 256 * 1024 * 1024;

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or_default()
}

pub(crate) struct Inner {
    live: Option<live::Live>,
    archive: Archive,
    max_statement: usize,
    queue: usize,
    segment_bytes: usize,
    flush: Duration,
}

/// The archive of recordings, when `pyle.recording.bucket` names one.
#[derive(Clone)]
pub struct Recordings(Option<Arc<Inner>>);

#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// `pyle.recording.bucket` is not set.
    #[error("no recording archive is configured")]
    NoArchive,
    #[error(transparent)]
    Archive(#[from] ArchiveError),
    /// A segment that is not what `pyled` writes.
    #[error("segment {segment} of the recording cannot be read: {detail}")]
    Damaged { segment: u32, detail: String },
}

impl Recordings {
    /// No archive: nothing is recorded, nothing can be read.
    pub fn none() -> Self {
        Self(None)
    }

    pub fn new(archive: Archive, settings: &RecordingSettings) -> Self {
        Self(Some(Arc::new(Inner {
            live: settings.live_ssh.then(live::Live::default),
            archive,
            max_statement: settings.max_statement_bytes,
            queue: settings.queue_statements.get(),
            segment_bytes: settings.segment_bytes.get(),
            flush: settings.flush_interval(),
        })))
    }

    pub fn is_configured(&self) -> bool {
        self.0.is_some()
    }

    /// Starts the recording of a session; `None` without an archive.
    pub fn start(&self, start: RecordingStart) -> Option<Recorder> {
        let exchange = if start.protocol == pyle_common::Protocol::Postgres {
            Some(
                Box::new(crate::pg::exchange::Exchange::new(self.max_statement()))
                    as Box<dyn ProtocolExchange>,
            )
        } else {
            None
        };
        self.start_with(start, exchange)
    }
    pub fn max_statement(&self) -> usize {
        self.0.as_ref().map_or(0, |i| i.max_statement)
    }
    pub fn start_with(
        &self,
        start: RecordingStart,
        exchange: Option<Box<dyn ProtocolExchange>>,
    ) -> Option<Recorder> {
        let inner = self.0.clone()?;
        let (lines, queued) = mpsc::channel(inner.queue);
        let (done, written) = oneshot::channel();
        let shared = Arc::new(Shared::default());
        let session = start.session.to_string();
        // The first line: the queue is empty.
        let _ = lines.try_send(RecordingLine::Start(start.clone()));
        let window = if start.resource_kind == pyle_common::ResourceKind::Ssh {
            inner.live.as_ref().and_then(|live| live.open(&session))
        } else {
            None
        };
        let writer = Writer::new(inner, start, queued, shared.clone());
        drop(rt::spawn(async move {
            writer.run().await;
            let _ = done.send(());
        }));
        Some(Recorder::new(
            session, exchange, lines, shared, written, window,
        ))
    }

    pub(crate) fn live_output(&self, id: &SessionId) -> Option<String> {
        self.0.as_ref()?.live.as_ref()?.read(id)
    }

    /// One segment of the recording of a session; `None` when the archive
    /// has no such session, or no such segment.
    pub async fn read(
        &self,
        session: &SessionId,
        segment: u32,
    ) -> Result<Option<RecordingPage>, ReadError> {
        let inner = self.0.as_ref().ok_or(ReadError::NoArchive)?;
        // What `pyled` gives its sessions; anything else names no folder.
        if !session.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Ok(None);
        }
        let keys = inner.archive.segments(session).await?;
        let Some(key) = keys.get(segment as usize) else {
            return Ok(None);
        };
        let damaged = |detail: String| ReadError::Damaged { segment, detail };
        let body = inner.archive.get(key).await?;
        let mut text = String::new();
        MultiGzDecoder::new(body.as_slice())
            .take(SEGMENT_MAX)
            .read_to_string(&mut text)
            .map_err(|error| damaged(error.to_string()))?;
        let lines = text
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<RecordingLine>, _>>()
            .map_err(|error| damaged(error.to_string()))?;
        Ok(Some(RecordingPage {
            session: session.clone(),
            segment,
            segments: keys.len() as u32,
            lines,
        }))
    }
}

/// Refuses to start when a database asks for recordings that have nowhere to
/// go. Credentials and the bucket itself are looked at, not waited for: what
/// is wrong with them is said at boot and again with each segment lost.
#[producer]
pub async fn load_recordings(settings: PyleSettings) -> Result<Recordings, BootError> {
    let databases = settings.resolved_databases()?;
    let recorded: Vec<String> = databases
        .iter()
        .filter(|(_, database)| database.settings.record_sessions)
        .map(|(name, _)| name.to_string())
        .collect();
    let Some(bucket) = &settings.recording.bucket else {
        if let Some(database) = recorded.first() {
            let source = &databases[database.as_str()].source;
            Err(format!(
                "{source}: record_sessions needs pyle.recording.bucket"
            ))?;
        }
        return Ok(Recordings::none());
    };
    let identity = AwsIdentity::from_environment()
        .await
        .map_err(|error| format!("pyle.recording: {error}"))?;
    let archive = Archive::new(bucket, &settings.recording, &identity)?;
    match archive.locked().await {
        Ok(true) => {}
        Ok(false) => tracing::warn!(
            %bucket,
            "pyle.recording: the bucket has no Object Lock, recordings can be changed or deleted"
        ),
        Err(error) => tracing::warn!(
            %bucket,
            %error,
            "pyle.recording: cannot check the Object Lock of the bucket"
        ),
    }
    tracing::info!(%bucket, databases = ?recorded, "session recordings on");
    Ok(Recordings::new(archive, &settings.recording))
}
