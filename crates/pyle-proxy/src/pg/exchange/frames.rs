//! The messages of one direction of a session, read off the bytes the relay
//! passes on: a type byte, a length, and as much of the body as the reader
//! asked to see. The rest goes by without being copied.

/// One message. `body` is its beginning, at most what was asked for.
pub(super) struct Frame<'a> {
    pub tag: u8,
    pub body: &'a [u8],
}

/// How many bytes of the body of a message of this type are wanted, given
/// the size of a statement; `None` when the message is of no interest.
pub(super) type Wanted = fn(tag: u8, max: usize) -> Option<usize>;

enum State {
    /// In the 5 bytes that open a message: its type, its length.
    Header { header: [u8; 5], have: usize },
    /// In a body: `keep` more bytes to copy, `remaining` to see pass.
    Body {
        tag: Option<u8>,
        keep: usize,
        remaining: usize,
    },
    /// The stream stopped making sense; nothing more is read from it.
    Lost,
}

const START: State = State::Header {
    header: [0; 5],
    have: 0,
};

pub(super) struct Frames {
    wanted: Wanted,
    max: usize,
    state: State,
    kept: Vec<u8>,
}

impl Frames {
    pub(super) fn new(wanted: Wanted, max: usize) -> Self {
        Self {
            wanted,
            max,
            state: START,
            kept: Vec::new(),
        }
    }

    /// The stream could not be followed to its end.
    pub(super) fn lost(&self) -> bool {
        matches!(self.state, State::Lost)
    }

    /// Reads the next bytes; `found` gets each wanted message that ends in
    /// them.
    pub(super) fn feed(&mut self, mut bytes: &[u8], found: &mut impl FnMut(Frame<'_>)) {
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
                    let tag = header[0];
                    let keep = (self.wanted)(tag, self.max);
                    self.kept.clear();
                    self.state = State::Body {
                        tag: keep.map(|_| tag),
                        keep: keep.unwrap_or(0).min(remaining),
                        remaining,
                    };
                }
                State::Body {
                    keep, remaining, ..
                } => {
                    let seen = (*remaining).min(bytes.len());
                    let copied = (*keep).min(seen);
                    self.kept.extend(&bytes[..copied]);
                    *keep -= copied;
                    *remaining -= seen;
                    bytes = &bytes[seen..];
                }
            }
            if let State::Body {
                tag, remaining: 0, ..
            } = self.state
            {
                if let Some(tag) = tag {
                    found(Frame {
                        tag,
                        body: &self.kept,
                    });
                }
                self.state = START;
            }
        }
    }
}

/// The text that ends at the first zero byte of `bytes`, and what follows
/// it; `None` when no zero byte is there (the text was cut).
pub(super) fn cstr(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = bytes.iter().position(|&byte| byte == 0)?;
    Some((&bytes[..end], &bytes[end + 1..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut message = vec![tag];
        message.extend((body.len() as u32 + 4).to_be_bytes());
        message.extend(body);
        message
    }

    fn wanted(tag: u8, max: usize) -> Option<usize> {
        match tag {
            b'Q' => Some(max),
            b'Z' => Some(0),
            _ => None,
        }
    }

    fn read(chunks: &[&[u8]]) -> Vec<(u8, Vec<u8>)> {
        let mut frames = Frames::new(wanted, 4);
        let mut found = Vec::new();
        for chunk in chunks {
            frames.feed(chunk, &mut |frame| {
                found.push((frame.tag, frame.body.to_vec()));
            });
        }
        found
    }

    #[test]
    fn wanted_messages_are_reported_with_the_beginning_of_their_body() {
        let mut stream = message(b'Q', b"select 1\0");
        stream.extend(message(b'X', b"ignored"));
        stream.extend(message(b'Z', b"I"));
        let expected = vec![(b'Q', b"sele".to_vec()), (b'Z', Vec::new())];
        assert_eq!(read(&[&stream]), expected);
        // The same stream, one byte at a time.
        let bytes: Vec<&[u8]> = stream.chunks(1).collect();
        assert_eq!(read(&bytes), expected);
    }

    #[test]
    fn an_empty_body_is_a_message_too() {
        let mut stream = message(b'Z', b"");
        stream.extend(message(b'Q', b"a\0"));
        assert_eq!(
            read(&[&stream]),
            vec![(b'Z', Vec::new()), (b'Q', b"a\0".to_vec())]
        );
    }

    #[test]
    fn a_length_that_cannot_be_is_the_end_of_the_reading() {
        let mut frames = Frames::new(wanted, 4);
        let mut found = 0;
        frames.feed(&[b'Q', 0, 0, 0, 3, 1, 2, 3], &mut |_| found += 1);
        frames.feed(&message(b'Q', b"a\0"), &mut |_| found += 1);
        assert_eq!(found, 0);
        assert!(frames.lost());
    }
}
