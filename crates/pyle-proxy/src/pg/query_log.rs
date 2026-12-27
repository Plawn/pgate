//! The statements a client sends, read off the bytes the relay passes on.
//!
//! Only the frames are followed (a type byte and a length): the text of
//! `Query` and `Parse` messages is copied, up to a maximum, and everything
//! else is skipped without being looked at. `Bind` is among what is skipped:
//! the values of bound parameters are never read. Values written in the SQL
//! text itself are part of the statement and do end up in the audit trail.
//!
//! The relay does not wait for this and is not changed by it: the bytes are
//! on their way to the target whatever is found in them.

/// How a statement reached the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Simple protocol: executed as sent.
    Query,
    /// Extended protocol: prepared, its parameters bound later.
    Parse,
    /// Fast-path protocol: function invocation by OID.
    FunctionCall,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Parse => "parse",
            Self::FunctionCall => "function_call",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub kind: Kind,
    pub text: String,
    /// The statement was longer than what is kept.
    pub truncated: bool,
}

/// What the bytes read so far amount to.
enum State {
    /// In the 5 bytes that open a message: its type, its length.
    Header { header: [u8; 5], have: usize },
    /// In the name of the prepared statement, which precedes the text of a
    /// `Parse`.
    Name { remaining: usize },
    /// In the text of a statement.
    Text { remaining: usize },
    /// In the 4-byte OID of a `FunctionCall` (`'F'`) message.
    FunctionOid {
        oid: [u8; 4],
        have: usize,
        remaining: usize,
    },
    /// In a part of a message that is of no interest.
    Skip { remaining: usize },
    /// The stream stopped making sense; nothing more is read from it.
    Lost,
}

/// Follows the client's side of one session.
pub struct QueryTap {
    max: usize,
    state: State,
    kind: Kind,
    text: Vec<u8>,
    truncated: bool,
}

impl QueryTap {
    /// `max`: bytes of text kept per statement.
    pub fn new(max: usize) -> Self {
        Self {
            max,
            state: State::Header {
                header: [0; 5],
                have: 0,
            },
            kind: Kind::Query,
            text: Vec::new(),
            truncated: false,
        }
    }

    /// Reads the next bytes the client sent; `found` gets each statement
    /// that ends in them.
    pub fn feed(&mut self, mut bytes: &[u8], found: &mut impl FnMut(Statement)) {
        while !bytes.is_empty() {
            match &mut self.state {
                State::Lost => return,
                State::Header { header, have } => {
                    let take = (5 - *have).min(bytes.len());
                    header[*have..*have + take].copy_from_slice(&bytes[..take]);
                    *have += take;
                    bytes = &bytes[take..];
                    if *have < 5 {
                        continue;
                    }
                    let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
                    // The length counts itself.
                    let Some(remaining) = (length as usize).checked_sub(4) else {
                        self.state = State::Lost;
                        return;
                    };
                    self.state = match header[0] {
                        b'Q' => {
                            self.kind = Kind::Query;
                            State::Text { remaining }
                        }
                        b'P' => {
                            self.kind = Kind::Parse;
                            State::Name { remaining }
                        }
                        b'F' if remaining >= 4 => {
                            self.kind = Kind::FunctionCall;
                            State::FunctionOid {
                                oid: [0; 4],
                                have: 0,
                                remaining,
                            }
                        }
                        _ => State::Skip { remaining },
                    };
                }
                State::Name { remaining } => {
                    let within = &bytes[..(*remaining).min(bytes.len())];
                    let end = within.iter().position(|&byte| byte == 0);
                    let taken = end.map_or(within.len(), |end| end + 1);
                    let remaining = *remaining - taken;
                    bytes = &bytes[taken..];
                    if end.is_some() {
                        self.state = State::Text { remaining };
                    } else {
                        self.state = State::Name { remaining };
                    }
                }
                State::Text { remaining } => {
                    let within = &bytes[..(*remaining).min(bytes.len())];
                    let end = within.iter().position(|&byte| byte == 0);
                    let text = &within[..end.unwrap_or(within.len())];
                    let room = self.max.saturating_sub(self.text.len());
                    self.text.extend(&text[..text.len().min(room)]);
                    self.truncated |= text.len() > room;
                    let taken = end.map_or(within.len(), |end| end + 1);
                    let remaining = *remaining - taken;
                    bytes = &bytes[taken..];
                    if end.is_some() {
                        found(self.take());
                        self.state = State::Skip { remaining };
                    } else {
                        self.state = State::Text { remaining };
                    }
                }
                State::FunctionOid {
                    oid,
                    have,
                    remaining,
                } => {
                    let take = (4 - *have).min(bytes.len()).min(*remaining);
                    oid[*have..*have + take].copy_from_slice(&bytes[..take]);
                    *have += take;
                    *remaining -= take;
                    bytes = &bytes[take..];
                    if *have == 4 {
                        let id = u32::from_be_bytes(*oid);
                        found(Statement {
                            kind: Kind::FunctionCall,
                            text: format!("oid={id}"),
                            truncated: false,
                        });
                        self.state = State::Skip {
                            remaining: *remaining,
                        };
                    }
                }
                State::Skip { remaining } => {
                    let taken = (*remaining).min(bytes.len());
                    *remaining -= taken;
                    bytes = &bytes[taken..];
                }
            }
            // A message that is over, whatever it was: the next one begins.
            // A text that never met its end is dropped with it.
            if let State::Name { remaining: 0 }
            | State::Text { remaining: 0 }
            | State::Skip { remaining: 0 } = self.state
            {
                self.text.clear();
                self.truncated = false;
                self.state = State::Header {
                    header: [0; 5],
                    have: 0,
                };
            }
        }
    }

    fn take(&mut self) -> Statement {
        let statement = Statement {
            kind: self.kind,
            text: String::from_utf8_lossy(&self.text).into_owned(),
            truncated: self.truncated,
        };
        self.text.clear();
        self.truncated = false;
        statement
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut message = vec![kind];
        message.extend((body.len() as u32 + 4).to_be_bytes());
        message.extend(body);
        message
    }

    fn query(sql: &str) -> Vec<u8> {
        message(b'Q', format!("{sql}\0").as_bytes())
    }

    fn parse(name: &str, sql: &str) -> Vec<u8> {
        let mut body = format!("{name}\0{sql}\0").into_bytes();
        // One parameter, of type int4.
        body.extend([0, 1, 0, 0, 0, 23]);
        message(b'P', &body)
    }

    /// A `Bind` carrying a secret as its one parameter.
    fn bind(value: &[u8]) -> Vec<u8> {
        let mut body = b"\0stmt\0".to_vec();
        body.extend([0, 0, 0, 1]);
        body.extend((value.len() as u32).to_be_bytes());
        body.extend(value);
        body.extend([0, 0]);
        message(b'B', &body)
    }

    fn statements(max: usize, chunks: &[&[u8]]) -> Vec<(Kind, String, bool)> {
        let mut tap = QueryTap::new(max);
        let mut seen = Vec::new();
        for chunk in chunks {
            tap.feed(chunk, &mut |s| seen.push((s.kind, s.text, s.truncated)));
        }
        seen
    }

    fn conversation() -> Vec<u8> {
        let mut bytes = query("SELECT 1");
        bytes.extend(parse("stmt", "SELECT * FROM t WHERE id = $1"));
        bytes.extend(bind(b"hunter2 SELECT secret"));
        bytes.extend(message(b'E', b"\0\0\0\0\0"));
        bytes.extend(message(b'S', b""));
        bytes.extend(parse("", "UPDATE t SET a = $1"));
        // COPY data that looks like a message.
        bytes.extend(message(b'd', &query("DROP TABLE t")));
        bytes.extend(query(""));
        bytes.extend(message(b'X', b""));
        bytes
    }

    const EXPECTED: [(Kind, &str); 4] = [
        (Kind::Query, "SELECT 1"),
        (Kind::Parse, "SELECT * FROM t WHERE id = $1"),
        (Kind::Parse, "UPDATE t SET a = $1"),
        (Kind::Query, ""),
    ];

    fn expected() -> Vec<(Kind, String, bool)> {
        EXPECTED
            .iter()
            .map(|(kind, text)| (*kind, (*text).to_owned(), false))
            .collect()
    }

    #[test]
    fn statements_are_found_and_nothing_else() {
        assert_eq!(statements(4096, &[&conversation()]), expected());
    }

    #[test]
    fn statements_are_found_however_the_bytes_are_cut() {
        let bytes = conversation();
        for size in [1, 2, 3, 5, 7, 13, 64] {
            let chunks: Vec<&[u8]> = bytes.chunks(size).collect();
            assert_eq!(statements(4096, &chunks), expected(), "chunks of {size}");
        }
    }

    #[test]
    fn a_long_statement_is_cut() {
        let mut bytes = query("SELECT 'a long literal'");
        bytes.extend(query("SELECT 2"));
        assert_eq!(
            statements(8, &[&bytes]),
            [
                (Kind::Query, "SELECT '".to_owned(), true),
                (Kind::Query, "SELECT 2".to_owned(), false),
            ]
        );
    }

    #[test]
    fn a_stream_that_makes_no_sense_is_given_up() {
        let mut bytes = query("SELECT 1");
        // A length that does not count itself.
        bytes.extend([b'Q', 0, 0, 0, 2]);
        bytes.extend(query("SELECT 2"));
        assert_eq!(
            statements(4096, &[&bytes]),
            [(Kind::Query, "SELECT 1".to_owned(), false)]
        );
    }

    #[test]
    fn a_text_without_its_end_is_dropped() {
        let mut bytes = message(b'Q', b"SELECT 1");
        bytes.extend(query("SELECT 2"));
        assert_eq!(
            statements(4096, &[&bytes]),
            [(Kind::Query, "SELECT 2".to_owned(), false)]
        );
    }
}
