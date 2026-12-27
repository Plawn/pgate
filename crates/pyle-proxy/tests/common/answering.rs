//! What the stand-in target answers once a session is open: enough of the
//! simple and of the extended protocol for a statement to have an outcome.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::fake_pg::message;

fn refusal(code: &str, text: &str) -> Vec<u8> {
    let fields = format!("SERROR\0VERROR\0C{code}\0M{text}\0\0");
    message(b'E', fields.as_bytes())
}

/// Two rows for a `select`, a refusal for anything that names `missing`, a
/// bare tag for the rest.
fn outcome(statement: &str) -> Vec<u8> {
    if statement.contains("missing") {
        return refusal("42P01", "relation \"missing\" does not exist");
    }
    if statement.starts_with("select") {
        let row = message(b'D', b"\0\x01\0\0\0\x011");
        let mut answer = message(b'T', b"\0\0");
        answer.extend([row.clone(), row, message(b'C', b"SELECT 2\0")].concat());
        return answer;
    }
    message(b'C', b"UPDATE 1\0")
}

fn text(body: &[u8]) -> String {
    let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
    String::from_utf8_lossy(&body[..end]).into_owned()
}

/// Answers until the client says `Terminate` or leaves.
pub async fn answer<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    // The statement parsed last: the one a `Bind` and an `Execute` run.
    let mut prepared = String::new();
    // After a refusal the target ignores what follows, up to the `Sync`.
    let mut failed = false;
    loop {
        let Ok(tag) = stream.read_u8().await else {
            return;
        };
        let Ok(length) = stream.read_u32().await else {
            return;
        };
        let mut body = vec![0u8; length as usize - 4];
        if stream.read_exact(&mut body).await.is_err() {
            return;
        }
        let answer = match tag {
            b'X' => return,
            b'Q' => [outcome(&text(&body)), message(b'Z', b"I")].concat(),
            b'S' => {
                failed = false;
                message(b'Z', b"I")
            }
            _ if failed => Vec::new(),
            b'P' => {
                // Name, then the statement.
                let name = text(&body);
                prepared = text(&body[name.len() + 1..]);
                message(b'1', b"")
            }
            b'B' => message(b'2', b""),
            b'E' => {
                let answer = outcome(&prepared);
                failed = answer[0] == b'E';
                // No row description for an `Execute`.
                match answer.strip_prefix(message(b'T', b"\0\0").as_slice()) {
                    Some(rows) => rows.to_vec(),
                    None => answer,
                }
            }
            _ => Vec::new(),
        };
        if stream.write_all(&answer).await.is_err() {
            return;
        }
    }
}
