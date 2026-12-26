//! What a session ran and how the target answered, read off the two streams
//! of the relay: each statement the client sends is matched with the
//! `CommandComplete`, `ErrorResponse` or `ReadyForQuery` that ends it.
//!
//! Of the client: the text of `Query` and `Parse`, the names in `Bind`,
//! `Execute` and `Close`. Of the target: the command tag, the SQLSTATE and
//! message of an error, and how many `DataRow` went by. Never the value of a
//! bound parameter, never a row: those bytes are counted, not copied.
//!
//! The relay does not wait for this and is not changed by it.

mod answers;
mod frames;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use pgate_common::recording::{RecordedStatement, StatementKind, StatementOutcome};

use self::frames::{Frame, Frames, cstr};

/// A statement or portal name longer than this is not followed.
const NAME_MAX: usize = 256;
/// Text of prepared statements kept for one session; past it, a new
/// statement is recorded without its text.
const PREPARED_BUDGET: usize = 8 * 1024 * 1024;
/// Portals open at once whose statement is remembered.
const PORTALS_MAX: usize = 1024;
/// Messages waiting for their answer; a client that pipelines more than
/// this is no longer followed.
const PENDING_MAX: usize = 16 * 1024;

/// The text of a statement, as far as it was kept.
#[derive(Clone)]
struct Text {
    text: Arc<str>,
    truncated: bool,
}

impl Text {
    /// A statement that was not seen, or not kept.
    fn unknown() -> Self {
        Self {
            text: Arc::from(""),
            truncated: true,
        }
    }

    /// `bytes`: the text and what follows it, as far as it was copied.
    fn read(bytes: &[u8], max: usize) -> Self {
        let (text, whole) = match cstr(bytes) {
            Some((text, _)) => (text, true),
            None => (bytes, false),
        };
        Self {
            text: Arc::from(String::from_utf8_lossy(&text[..text.len().min(max)])),
            truncated: !whole || text.len() > max,
        }
    }
}

/// What the client is waiting an answer for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    Query,
    FunctionCall,
    Parse,
    Bind,
    Describe,
    Close,
    Execute,
    Sync,
}

struct Pending {
    step: Step,
    at_ms: u64,
    text: Option<Text>,
    /// Simple protocol: what the commands answered so far.
    tag: Option<String>,
    tagged_rows: Option<u64>,
    data_rows: u64,
    failed: Option<(String, String)>,
}

impl Pending {
    fn new(step: Step, at_ms: u64, text: Option<Text>) -> Self {
        Self {
            step,
            at_ms,
            text,
            tag: None,
            tagged_rows: None,
            data_rows: 0,
            failed: None,
        }
    }
}

/// Follows both sides of one session.
pub struct Exchange {
    max: usize,
    client: Frames,
    server: Frames,
    prepared: HashMap<String, Text>,
    prepared_bytes: usize,
    portals: HashMap<String, Text>,
    pending: VecDeque<Pending>,
    seq: u64,
    lost: bool,
}

fn wanted_of_client(tag: u8, max: usize) -> Option<usize> {
    match tag {
        b'Q' => Some(max + 1),
        b'P' => Some(NAME_MAX + max + 2),
        b'B' => Some(2 * (NAME_MAX + 1)),
        b'E' => Some(NAME_MAX + 1),
        b'C' => Some(NAME_MAX + 2),
        b'D' | b'S' | b'F' => Some(0),
        _ => None,
    }
}

impl Exchange {
    /// `max`: bytes of text kept per statement.
    pub fn new(max: usize) -> Self {
        Self {
            max,
            client: Frames::new(wanted_of_client, max),
            server: Frames::new(answers::wanted_of_server, max),
            prepared: HashMap::new(),
            prepared_bytes: 0,
            portals: HashMap::new(),
            pending: VecDeque::new(),
            seq: 0,
            lost: false,
        }
    }

    /// The session could not be followed to its end: what it ran from there
    /// on is not known.
    pub fn lost(&self) -> bool {
        self.lost || self.client.lost() || self.server.lost()
    }

    /// Statements reported so far.
    pub fn statements(&self) -> u64 {
        self.seq
    }

    /// Reads the next bytes the client sent, at `now_ms`.
    pub fn client(&mut self, bytes: &[u8], now_ms: u64) {
        if self.lost() {
            return;
        }
        // Taken out for the time of the call: the frames borrow `self`.
        let mut frames = std::mem::replace(&mut self.client, Frames::new(wanted_of_client, 0));
        frames.feed(bytes, &mut |frame| self.sent(&frame, now_ms));
        self.client = frames;
    }

    fn sent(&mut self, frame: &Frame<'_>, at_ms: u64) {
        let (step, text) = match frame.tag {
            b'Q' => (Step::Query, Some(Text::read(frame.body, self.max))),
            b'P' => (Step::Parse, Some(self.prepare(frame.body))),
            b'B' => (Step::Bind, Some(self.bind(frame.body))),
            b'E' => {
                let text = cstr(frame.body)
                    .and_then(|(portal, _)| self.portals.get(&name(portal)).cloned());
                (Step::Execute, Some(text.unwrap_or_else(Text::unknown)))
            }
            b'C' => {
                self.close(frame.body);
                (Step::Close, None)
            }
            b'D' => (Step::Describe, None),
            b'S' => (Step::Sync, None),
            b'F' => {
                let text = frame.body.get(..4).map(|b| {
                    let oid = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                    Text {
                        text: Arc::from(format!("oid={oid}")),
                        truncated: false,
                    }
                });
                (Step::FunctionCall, text)
            }
            _ => return,
        };
        if self.pending.len() >= PENDING_MAX {
            self.lost = true;
            return;
        }
        self.pending.push_back(Pending::new(step, at_ms, text));
    }

    /// `Parse`: the name of the statement, then its text.
    fn prepare(&mut self, body: &[u8]) -> Text {
        let Some((statement, rest)) = cstr(&body[..body.len().min(NAME_MAX + 1)])
            .map(|(statement, _)| (statement, &body[statement.len() + 1..]))
        else {
            return Text::unknown();
        };
        let text = Text::read(rest, self.max);
        let statement = name(statement);
        if let Some(replaced) = self.prepared.remove(&statement) {
            self.prepared_bytes -= replaced.text.len();
        }
        // Past the budget the statement is still reported when it is parsed;
        // its executions are, without their text.
        if self.prepared_bytes + text.text.len() <= PREPARED_BUDGET {
            self.prepared_bytes += text.text.len();
            self.prepared.insert(statement, text.clone());
        }
        text
    }

    /// `Bind`: the portal, then the statement it runs. What follows (the
    /// values) was not copied.
    fn bind(&mut self, body: &[u8]) -> Text {
        let names = cstr(body).and_then(|(portal, rest)| Some((portal, cstr(rest)?.0)));
        let Some((portal, statement)) = names else {
            return Text::unknown();
        };
        let text = self
            .prepared
            .get(&name(statement))
            .cloned()
            .unwrap_or_else(Text::unknown);
        if self.portals.len() >= PORTALS_MAX {
            self.portals.clear();
        }
        self.portals.insert(name(portal), text.clone());
        text
    }

    /// `Close`: `S` or `P`, then the name of what is closed.
    fn close(&mut self, body: &[u8]) {
        let Some((&kind, rest)) = body.split_first() else {
            return;
        };
        let Some((closed, _)) = cstr(rest) else {
            return;
        };
        match kind {
            b'S' => {
                if let Some(text) = self.prepared.remove(&name(closed)) {
                    self.prepared_bytes -= text.text.len();
                }
            }
            b'P' => drop(self.portals.remove(&name(closed))),
            _ => {}
        }
    }

    /// The session is over at `now_ms`: what was still running is reported
    /// as such.
    pub fn finish(&mut self, now_ms: u64, found: &mut impl FnMut(RecordedStatement)) {
        while let Some(mut pending) = self.pending.pop_front() {
            if matches!(
                pending.step,
                Step::Query | Step::Execute | Step::FunctionCall
            ) {
                // An error that closed the session has no `ReadyForQuery`.
                let outcome = match pending.failed.take() {
                    Some((code, message)) => StatementOutcome::Error { code, message },
                    None => StatementOutcome::Unfinished,
                };
                found(self.report(pending, now_ms, outcome));
            }
        }
    }

    fn report(
        &mut self,
        pending: Pending,
        now_ms: u64,
        outcome: StatementOutcome,
    ) -> RecordedStatement {
        self.seq += 1;
        let text = pending.text.unwrap_or_else(|| Text {
            text: Arc::from(""),
            truncated: false,
        });
        RecordedStatement {
            seq: self.seq,
            at_ms: pending.at_ms,
            duration_ms: now_ms.saturating_sub(pending.at_ms),
            kind: match pending.step {
                Step::Query => StatementKind::Query,
                Step::Parse => StatementKind::Parse,
                Step::Bind => StatementKind::Bind,
                Step::FunctionCall => StatementKind::FunctionCall,
                Step::Sync => StatementKind::Sync,
                Step::Execute | Step::Describe | Step::Close => StatementKind::Execute,
            },
            statement: text.text.to_string(),
            truncated: text.truncated,
            outcome,
        }
    }
}

fn name(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

impl crate::recording::ProtocolExchange for Exchange {
    fn client(&mut self, b: &[u8], n: u64) {
        self.client(b, n)
    }
    fn server(&mut self, b: &[u8], n: u64, mut emit: &mut dyn FnMut(RecordedStatement)) {
        self.server(b, n, &mut emit)
    }
    fn finish(&mut self, n: u64, mut emit: &mut dyn FnMut(RecordedStatement)) {
        self.finish(n, &mut emit)
    }
    fn lost(&self) -> bool {
        self.lost()
    }
    fn statements(&self) -> u64 {
        self.statements()
    }
}
