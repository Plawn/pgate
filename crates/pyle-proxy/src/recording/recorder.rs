//! The recording of one session, as the relay sees it: shown the bytes of
//! both directions, it hands what they say to the writer and never waits.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pyle_common::recording::{
    RecordedStatement, RecordingEnd, RecordingGap, RecordingLine, TerminalEvent,
};
use r2e::rt;
use r2e::rt::sync::{mpsc, oneshot};

use super::now_ms;
use super::writer::Shared;
use crate::metrics::METRICS;
pub trait ProtocolExchange: Send {
    fn client(&mut self, bytes: &[u8], now: u64);
    fn server(&mut self, bytes: &[u8], now: u64, emit: &mut dyn FnMut(RecordedStatement));
    fn finish(&mut self, now: u64, emit: &mut dyn FnMut(RecordedStatement));
    fn lost(&self) -> bool;
    fn statements(&self) -> u64;
}

/// What the end of a session waits for its last segment to be written.
const LAST_SEGMENT: Duration = Duration::from_secs(15);

struct Followed {
    exchange: Option<Box<dyn ProtocolExchange>>,
    direct: u64,
    /// The session stopped being followed, and it was said.
    lost: bool,
}

pub struct Recorder {
    window: Option<super::live::Window>,
    followed: Mutex<Followed>,
    lines: mpsc::Sender<RecordingLine>,
    shared: Arc<Shared>,
    written: oneshot::Receiver<()>,
    session: String,
}

impl Recorder {
    pub(super) fn new(
        session: String,
        exchange: Option<Box<dyn ProtocolExchange>>,
        lines: mpsc::Sender<RecordingLine>,
        shared: Arc<Shared>,
        written: oneshot::Receiver<()>,
        window: Option<super::live::Window>,
    ) -> Self {
        Self {
            window,
            followed: Mutex::new(Followed {
                exchange,
                direct: 0,
                lost: false,
            }),
            lines,
            shared,
            written,
            session,
        }
    }

    /// Bytes the client sent, on their way to the target.
    pub fn client(&self, bytes: &[u8]) {
        let mut followed = self.followed.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ex) = &mut followed.exchange {
            ex.client(bytes, now_ms());
        }
        self.check(&mut followed);
    }

    /// Bytes the target sent, on their way to the client.
    pub fn server(&self, bytes: &[u8]) {
        let mut followed = self.followed.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ex) = &mut followed.exchange {
            ex.server(bytes, now_ms(), &mut |statement| self.hand(statement));
        }
        self.check(&mut followed);
    }

    /// No room in the queue: the statement is lost, never the relay held.
    pub fn record(&self, statement: RecordedStatement) {
        self.followed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .direct += 1;
        self.hand(statement);
    }

    /// Records an SSH terminal event without blocking the relay.
    pub fn record_terminal(&self, event: TerminalEvent) {
        self.followed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .direct += 1;
        let event = super::redact::terminal(event, crate::audit::redacting());
        if let (Some(window), TerminalEvent::Output { data, .. }) = (&self.window, &event) {
            window.output(data);
        }
        if self.lines.try_send(RecordingLine::Terminal(event)).is_err() {
            self.shared.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn hand(&self, statement: RecordedStatement) {
        if self
            .lines
            .try_send(RecordingLine::Statement(super::redact::statement(
                statement,
                crate::audit::redacting(),
            )))
            .is_err()
        {
            self.shared.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Says once that the session is no longer followed: a stream that
    /// stopped making sense, or a client pipelining without end.
    fn check(&self, followed: &mut Followed) {
        if followed.lost || !followed.exchange.as_ref().is_some_and(|e| e.lost()) {
            return;
        }
        followed.lost = true;
        METRICS.recording_unfollowed.inc();
        tracing::warn!(
            target: "pyle::audit",
            event = "recording_lost",
            session = %self.session,
            reason = "not_followed",
            "session no longer followed: what it runs from here on is not recorded"
        );
        let _ = self.lines.try_send(RecordingLine::Lost(RecordingGap {
            at_ms: now_ms(),
            statements: 0,
            reason: "not_followed".into(),
        }));
    }

    /// The session is over for `reason`, its client gone: what was still
    /// running is reported, and the last segment given a moment to be
    /// written. Past it the writer goes on alone.
    pub async fn finish(self, reason: &str) {
        let Self {
            window: _,
            followed,
            lines,
            shared,
            written,
            session,
        } = self;
        let mut followed = followed.into_inner().unwrap_or_else(|e| e.into_inner());
        let ended_at_ms = now_ms();
        if let Some(ex) = &mut followed.exchange {
            ex.finish(ended_at_ms, &mut |statement| {
                if lines
                    .try_send(RecordingLine::Statement(super::redact::statement(
                        statement,
                        crate::audit::redacting(),
                    )))
                    .is_err()
                {
                    shared.dropped.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        *shared.end.lock().unwrap_or_else(|e| e.into_inner()) = Some(RecordingEnd {
            ended_at_ms,
            reason: reason.into(),
            statements: followed
                .exchange
                .as_ref()
                .map_or(followed.direct, |e| e.statements()),
            lost: 0,
        });
        // The writer ends once the queue is closed and empty.
        drop(lines);
        if rt::timeout(LAST_SEGMENT, written).await.is_err() {
            tracing::warn!(%session, "session recording still being written after the session ended");
        }
    }
}
