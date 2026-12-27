//! The task that writes one recording: lines come in from the session,
//! segments of gzipped JSON lines go out to the archive.
//!
//! The session never waits for it. What the archive refuses, or what the
//! session had no room to hand over, is lost: counted, said in the audit
//! trail, and marked in the recording where it is missing.

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use pgate_common::recording::{RecordingEnd, RecordingGap, RecordingLine, RecordingStart};
use r2e::rt::sync::mpsc;
use r2e::rt::{self, Instant};

use super::{Inner, now_ms};
use crate::metrics::METRICS;

/// Waits between the attempts to write one segment.
const RETRIES: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(4)];

/// What the session and its writer share.
#[derive(Default)]
pub(super) struct Shared {
    /// Statements the session could not hand over: the queue was full.
    pub dropped: AtomicU64,
    /// How the session ended, left here when it does.
    pub end: Mutex<Option<RecordingEnd>>,
}

/// A segment being filled.
struct Segment {
    gzip: GzEncoder<Vec<u8>>,
    /// Bytes of JSON in it, before compression.
    bytes: usize,
    statements: u64,
    /// When it is written even if it is not full.
    due: Instant,
}

pub(super) struct Writer {
    pub inner: Arc<Inner>,
    pub who: RecordingStart,
    pub lines: mpsc::Receiver<RecordingLine>,
    pub shared: Arc<Shared>,
    segment: Option<Segment>,
    /// Segments in the archive: the number of the next one.
    stored: u32,
    stored_bytes: u64,
    stored_statements: u64,
    lost: u64,
    /// Queue drops already marked in the recording.
    marked: u64,
}

impl Writer {
    pub(super) fn new(
        inner: Arc<Inner>,
        who: RecordingStart,
        lines: mpsc::Receiver<RecordingLine>,
        shared: Arc<Shared>,
    ) -> Self {
        Self {
            inner,
            who,
            lines,
            shared,
            segment: None,
            stored: 0,
            stored_bytes: 0,
            stored_statements: 0,
            lost: 0,
            marked: 0,
        }
    }

    /// Until the session is over and its last segment written.
    pub(super) async fn run(mut self) {
        loop {
            let due = self.segment.as_ref().map(|segment| segment.due);
            let line = rt::select! {
                line = self.lines.recv() => line,
                () = flush_time(due) => {
                    self.store().await;
                    continue;
                }
            };
            let Some(line) = line else { break };
            self.mark_dropped();
            self.write(&line);
            if self
                .segment
                .as_ref()
                .is_some_and(|segment| segment.bytes >= self.inner.segment_bytes)
            {
                self.store().await;
            }
        }
        self.mark_dropped();
        let end = self.shared.end.lock().unwrap_or_else(|e| e.into_inner()).take();
        // No end: the session was dropped where it stood, `pgated` stopping.
        let mut end = end.unwrap_or_else(|| RecordingEnd {
            ended_at_ms: now_ms(),
            reason: "abandoned".into(),
            statements: self.stored_statements + self.lost,
            lost: 0,
        });
        end.lost = self.lost;
        self.write(&RecordingLine::End(end));
        self.store().await;
        tracing::info!(
            target: "pgate::audit",
            event = "recording_stored",
            session = %self.who.session,
            sub = %self.who.sub,
            username = %self.who.username,
            database = %self.who.database,
            role = %self.who.role,
            segments = self.stored,
            statements = self.stored_statements,
            bytes = self.stored_bytes,
            lost = self.lost,
            "session recording stored"
        );
    }

    /// Marks in the recording the statements the queue had no room for.
    fn mark_dropped(&mut self) {
        let dropped = self.shared.dropped.load(Ordering::Relaxed);
        let statements = dropped - self.marked;
        if statements == 0 {
            return;
        }
        self.marked = dropped;
        self.lose(statements, "queue_full", "the queue of the session was full");
    }

    /// `statements` are missing from here on in the recording.
    fn lose(&mut self, statements: u64, reason: &str, detail: &str) {
        self.lost += statements;
        METRICS
            .recording_dropped
            .with_label_values(&[reason])
            .inc_by(statements);
        tracing::warn!(
            target: "pgate::audit",
            event = "recording_lost",
            session = %self.who.session,
            sub = %self.who.sub,
            username = %self.who.username,
            database = %self.who.database,
            role = %self.who.role,
            statements,
            reason,
            detail,
            "statements missing from a session recording"
        );
        self.write(&RecordingLine::Lost(RecordingGap {
            at_ms: now_ms(),
            statements,
            reason: reason.into(),
        }));
    }

    fn write(&mut self, line: &RecordingLine) {
        let segment = self.segment.get_or_insert_with(|| Segment {
            gzip: GzEncoder::new(Vec::new(), Compression::default()),
            bytes: 0,
            statements: 0,
            due: Instant::now() + self.inner.flush,
        });
        let Ok(mut json) = serde_json::to_vec(line) else {
            return;
        };
        json.push(b'\n');
        // Writing to memory does not fail.
        let _ = segment.gzip.write_all(&json);
        segment.bytes += json.len();
        segment.statements += u64::from(matches!(
            line,
            RecordingLine::Statement(_) | RecordingLine::Terminal(_)
        ));
    }

    /// Sends the segment to the archive. Refused, or failed three times, it
    /// is lost and the next one says so.
    async fn store(&mut self) {
        let Some(segment) = self.segment.take() else {
            return;
        };
        let Ok(body) = segment.gzip.finish() else {
            return;
        };
        let key = self.inner.archive.key(&self.who.session, self.stored);
        let mut waits = RETRIES.iter();
        let refused = loop {
            match self.inner.archive.put(&key, body.clone()).await {
                Ok(()) => break None,
                // A refusal is not worth asking again; a failure may pass.
                Err(error) => match waits.next().filter(|_| error.may_pass()) {
                    Some(wait) => rt::sleep(*wait).await,
                    None => break Some(error),
                },
            }
        };
        match refused {
            None => {
                self.stored += 1;
                self.stored_bytes += body.len() as u64;
                self.stored_statements += segment.statements;
                METRICS.recording_segments.inc();
                METRICS.recording_bytes.inc_by(body.len() as u64);
            }
            Some(error) => {
                tracing::error!(session = %self.who.session, %key, %error, "session recording segment not stored");
                self.lose(segment.statements, "archive", &error.to_string());
            }
        }
    }
}

/// Ends when a segment that is not full is to be written anyway.
async fn flush_time(due: Option<Instant>) {
    match due {
        Some(due) => rt::sleep_until(due).await,
        None => std::future::pending().await,
    }
}
