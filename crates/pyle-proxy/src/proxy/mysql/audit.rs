//! Bounded observation. Capture SQL or a statement id only. Replies
//! retain at most the first bytes of each packet, never rows or values.
use crate::{
    proxy::access::log,
    recording::{Recorder, now_ms},
};
use pyle_common::recording::{RecordedStatement, RecordingStart, StatementKind, StatementOutcome};
use std::collections::{HashMap, VecDeque};

pub struct Audit<'a> {
    start: RecordingStart,
    limit: Option<usize>,
    max: usize,
    rec: Option<&'a Recorder>,
    prepared: HashMap<u32, (String, bool)>,
    prepared_order: VecDeque<u32>,
    op: u8,
    input: Vec<u8>,
    cut: bool,
    seq: u64,
    at: u64,
    header: Vec<u8>,
    left: usize,
    first: bool,
    columns: bool,
    rows: u64,
}
impl<'a> Audit<'a> {
    pub fn new(
        start: &RecordingStart,
        limit: Option<usize>,
        max: usize,
        rec: Option<&'a Recorder>,
    ) -> Self {
        Self {
            start: start.clone(),
            limit,
            max,
            rec,
            prepared: HashMap::new(),
            prepared_order: VecDeque::new(),
            op: 0,
            input: vec![],
            cut: false,
            seq: 0,
            at: 0,
            header: vec![],
            left: 0,
            first: true,
            columns: false,
            rows: 0,
        }
    }
    pub fn begin(&mut self, op: u8) {
        self.finish();
        self.op = op;
        self.at = now_ms();
        self.first = true;
        self.columns = false;
        self.rows = 0;
        self.input.clear();
        self.cut = false;
        if op == 31 {
            self.prepared.clear();
            self.prepared_order.clear();
        }
    }
    pub fn input(&mut self, b: &[u8]) {
        let max = match self.op {
            2 | 3 | 4 | 22 => self.max.max(self.limit.unwrap_or(0)),
            23 | 25 => 4,
            _ => 0,
        };
        let n = b.len().min(max.saturating_sub(self.input.len()));
        self.input.extend(&b[..n]);
        self.cut |= n < b.len();
        if self.op == 25 && self.input.len() == 4 {
            let stmt_id = id(&self.input);
            self.prepared.remove(&stmt_id);
        }
    }
    pub fn answer(&mut self, mut b: &[u8]) {
        while !b.is_empty() {
            if self.header.len() < 4 {
                let n = b.len().min(4 - self.header.len());
                self.header.extend(&b[..n]);
                b = &b[n..];
                if self.header.len() < 4 {
                    return;
                }
                self.left = (id(&self.header) & 0xffffff) as usize;
            }
            let n = self.left.min(b.len());
            self.header.extend(&b[..n.min(16 - self.header.len())]);
            b = &b[n..];
            self.left -= n;
            if self.left == 0 {
                self.packet();
                self.header.clear()
            }
        }
    }
    fn packet(&mut self) {
        if !matches!(self.op, 2 | 3 | 4 | 22 | 23) || self.header.len() < 5 {
            return;
        }
        let head = self.header[4];
        if head == 255 {
            let code = self
                .header
                .get(5..7)
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .unwrap_or_default();
            return self.emit(StatementOutcome::Error {
                code: code.to_string(),
                message: "MySQL protocol query failed".into(),
            });
        }
        if self.first {
            self.first = false;
            if head == 0 {
                if self.op == 22 && self.header.len() >= 9 {
                    let stmt_id = id(&self.header[5..]);
                    if !self.prepared.contains_key(&stmt_id) {
                        while self.prepared.len() >= 1024 {
                            if let Some(oldest) = self.prepared_order.pop_front() {
                                self.prepared.remove(&oldest);
                            } else {
                                break;
                            }
                        }
                        self.prepared_order.push_back(stmt_id);
                    }
                    self.prepared.insert(stmt_id, self.text());
                }
                self.emit(StatementOutcome::Ok {
                    rows: None,
                    tag: None,
                })
            }
        } else if head == 254 && (id(&self.header) & 0xffffff) < 9 {
            if self.columns {
                self.emit(StatementOutcome::Ok {
                    rows: Some(self.rows),
                    tag: None,
                })
            } else {
                self.columns = true
            }
        } else if self.columns {
            self.rows += 1
        }
    }
    fn text(&self) -> (String, bool) {
        if self.op == 23 {
            return self
                .prepared
                .get(&id(&self.input))
                .cloned()
                .unwrap_or((String::new(), true));
        }
        let raw = String::from_utf8_lossy(&self.input);
        match self.op {
            2 => (format!("USE {raw}"), self.cut),
            4 => {
                let table = raw.split('\0').next().unwrap_or_default();
                (format!("SHOW FIELDS FROM {table}"), self.cut)
            }
            _ => (raw.into_owned(), self.cut),
        }
    }
    fn emit(&mut self, outcome: StatementOutcome) {
        let (statement, truncated) = self.text();
        let kind = match self.op {
            22 => StatementKind::Parse,
            23 => StatementKind::Execute,
            _ => StatementKind::Query,
        };
        self.seq += 1;
        self.op = 0;
        let mut item = RecordedStatement {
            seq: self.seq,
            at_ms: self.at,
            duration_ms: now_ms().saturating_sub(self.at),
            kind,
            statement,
            truncated,
            outcome,
        };
        if let Some(n) = self.limit {
            log(&self.start, &item, n)
        }
        if let Some(rec) = self.rec {
            item.truncated |= item.statement.len() > self.max;
            item.statement
                .truncate(item.statement.floor_char_boundary(self.max));
            rec.record(item)
        }
    }
    pub fn finish(&mut self) {
        if matches!(self.op, 2 | 3 | 4 | 22 | 23) {
            self.emit(StatementOutcome::Unfinished)
        }
    }
}
fn id(b: &[u8]) -> u32 {
    b.get(..4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or_default()
}
