//! The target's side of an exchange: which answer ends which message.

use pgate_common::recording::{RecordedStatement, StatementOutcome};

use super::frames::{Frame, Frames, cstr};
use super::{Exchange, Pending, Step};

/// Bytes of a command tag (`INSERT 0 1`) that are read.
const TAG_MAX: usize = 96;
/// Bytes of an `ErrorResponse` that are read: severity, SQLSTATE and message
/// come first.
const ERROR_MAX: usize = 2048;
/// Characters of an error message that are kept.
const MESSAGE_MAX: usize = 500;

pub(super) fn wanted_of_server(tag: u8, _max: usize) -> Option<usize> {
    match tag {
        b'C' => Some(TAG_MAX),
        b'E' => Some(ERROR_MAX),
        b'D' | b'Z' | b'1' | b'2' | b'3' | b'T' | b'n' | b's' | b'I' => Some(0),
        _ => None,
    }
}

impl Exchange {
    /// Reads the next bytes the target sent, at `now_ms`; `found` gets each
    /// statement that ends in them.
    pub fn server(&mut self, bytes: &[u8], now_ms: u64, found: &mut impl FnMut(RecordedStatement)) {
        if self.lost() {
            return;
        }
        let mut frames = std::mem::replace(&mut self.server, Frames::new(wanted_of_server, 0));
        frames.feed(bytes, &mut |frame| self.answered(&frame, now_ms, found));
        self.server = frames;
    }

    fn answered(
        &mut self,
        frame: &Frame<'_>,
        now_ms: u64,
        found: &mut impl FnMut(RecordedStatement),
    ) {
        let Some(front) = self.pending.front_mut() else {
            // Nothing was asked: a notice, or the target closing the session.
            return;
        };
        match (frame.tag, front.step) {
            (b'D', _) => front.data_rows += 1,
            (b'C', Step::Query) => {
                let (tag, rows) = command_tag(frame.body);
                front.tagged_rows = match (front.tagged_rows, rows) {
                    (Some(before), Some(rows)) => Some(before + rows),
                    (before, rows) => before.or(rows),
                };
                front.tag = Some(tag);
            }
            (b'C', Step::Execute) => {
                let (tag, rows) = command_tag(frame.body);
                let outcome = StatementOutcome::Ok {
                    tag: Some(tag),
                    rows,
                };
                self.ended(now_ms, outcome, found);
            }
            (b's', Step::Execute) => {
                let outcome = StatementOutcome::Ok {
                    tag: None,
                    rows: Some(front.data_rows),
                };
                self.ended(now_ms, outcome, found);
            }
            (b'I', Step::Execute) => {
                let outcome = StatementOutcome::Ok {
                    tag: None,
                    rows: None,
                };
                self.ended(now_ms, outcome, found);
            }
            (b'1', Step::Parse)
            | (b'2', Step::Bind)
            | (b'3', Step::Close)
            | (b'T' | b'n', Step::Describe) => drop(self.pending.pop_front()),
            (b'E', Step::Query | Step::FunctionCall) => front.failed = Some(error(frame.body)),
            (b'E', step) => {
                let (code, message) = error(frame.body);
                let outcome = StatementOutcome::Error { code, message };
                match step {
                    Step::Describe | Step::Close => drop(self.pending.pop_front()),
                    // A commit that fails: reported, and the `Sync` stays to
                    // meet its `ReadyForQuery`.
                    Step::Sync => {
                        let failed = Pending::new(Step::Sync, front.at_ms, None);
                        found(self.report(failed, now_ms, outcome));
                        return;
                    }
                    _ => self.ended(now_ms, outcome, found),
                }
                // The target ignores what follows, up to the `Sync`.
                while self
                    .pending
                    .front()
                    .is_some_and(|next| next.step != Step::Sync)
                {
                    self.pending.pop_front();
                }
            }
            (b'Z', Step::Query | Step::FunctionCall) => {
                let outcome = match front.failed.take() {
                    Some((code, message)) => StatementOutcome::Error { code, message },
                    None => StatementOutcome::Ok {
                        tag: front.tag.take(),
                        rows: front.tagged_rows,
                    },
                };
                self.ended(now_ms, outcome, found);
            }
            (b'Z', _) => {
                // The end of an extended exchange: whatever was not answered
                // before its `Sync` never will be.
                while let Some(skipped) = self.pending.pop_front() {
                    if skipped.step == Step::Sync {
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    /// The message at the front got its answer.
    fn ended(
        &mut self,
        now_ms: u64,
        outcome: StatementOutcome,
        found: &mut impl FnMut(RecordedStatement),
    ) {
        if let Some(pending) = self.pending.pop_front() {
            found(self.report(pending, now_ms, outcome));
        }
    }
}

/// A command tag, and the count that ends it when there is one.
fn command_tag(body: &[u8]) -> (String, Option<u64>) {
    let tag = cstr(body).map_or(body, |(tag, _)| tag);
    let tag = String::from_utf8_lossy(tag).into_owned();
    let rows = tag.rsplit(' ').next().and_then(|last| last.parse().ok());
    (tag, rows)
}

/// The SQLSTATE and the message of an `ErrorResponse`.
fn error(mut body: &[u8]) -> (String, String) {
    let (mut code, mut message) = (String::new(), String::new());
    while let Some((&field, rest)) = body.split_first() {
        if field == 0 {
            break;
        }
        // A value cut by the limit of what is read is kept as far as it goes.
        let (value, rest) = cstr(rest).unwrap_or((rest, &[]));
        let value = String::from_utf8_lossy(value);
        match field {
            b'C' => code = value.into_owned(),
            b'M' => message = value.chars().take(MESSAGE_MAX).collect(),
            _ => {}
        }
        body = rest;
    }
    (code, message)
}
