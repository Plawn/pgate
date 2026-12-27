//! The loopback redirect of the Authorization Code flow (RFC 8252): a
//! one-shot HTTP listener on `127.0.0.1` and an ephemeral port.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use crate::error::{Result, fail};

const PATH: &str = "/callback";

pub struct Callback {
    listener: TcpListener,
    port: u16,
}

impl Callback {
    pub fn bind() -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| {
            fail(format!(
                "cannot open a local port for the login callback: {e}"
            ))
        })?;
        let port = listener
            .local_addr()
            .map_err(|e| fail(e.to_string()))?
            .port();
        Ok(Self { listener, port })
    }

    pub fn redirect_uri(&self) -> String {
        format!("http://127.0.0.1:{}{PATH}", self.port)
    }

    /// Waits for the browser to come back and returns the authorization code.
    /// Requests that do not carry `state` are answered and ignored: only the
    /// browser we sent to the identity provider knows it.
    pub fn wait_for_code(self, state: &str, timeout: Duration) -> Result<String> {
        self.wait_while(state, timeout, || true)
    }

    pub(crate) fn wait_while(
        self,
        state: &str,
        timeout: Duration,
        active: impl Fn() -> bool,
    ) -> Result<String> {
        let io = |e: std::io::Error| fail(format!("login callback failed: {e}"));
        self.listener.set_nonblocking(true).map_err(io)?;
        let deadline = Instant::now() + timeout;
        loop {
            if !active() {
                return Err(fail("login cancelled"));
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if let Some(outcome) = handle(stream, state) {
                        return outcome;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(fail("login timed out: nothing came back from the browser"));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(io(e)),
            }
        }
    }
}

/// Serves one connection. `None`: not the answer we are waiting for.
fn handle(stream: TcpStream, state: &str) -> Option<Result<String>> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut reader = BufReader::new(stream.take(16 * 1024));
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 || request_line.len() > 8192 {
        return None;
    }
    // Drain the headers (bounded) so the browser gets its answer cleanly.
    let mut line = String::new();
    for _ in 0..64 {
        line.clear();
        if reader.read_line(&mut line).ok()? <= 2 {
            break;
        }
    }
    let mut stream = reader.into_inner().into_inner();

    let mut parts = request_line.split_whitespace();
    let (method, target) = (parts.next()?, parts.next()?);
    let url = url::Url::parse(&format!("http://127.0.0.1{target}")).ok()?;
    if method != "GET" || url.path() != PATH {
        respond(&mut stream, "404 Not Found", "Not found.");
        return None;
    }
    let param = |name: &str| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    let state_ok = param("state")
        .is_some_and(|presented| crate::ct_eq(presented.as_bytes(), state.as_bytes()));
    if !state_ok {
        respond(
            &mut stream,
            "400 Bad Request",
            "This login link does not belong to the running pyle login.",
        );
        return None;
    }
    if let Some(error) = param("error") {
        respond(
            &mut stream,
            "200 OK",
            "Login was not completed. You can close this tab.",
        );
        let detail = crate::oidc::public_error(&error).unwrap_or("provider refused login");
        return Some(Err(fail(if error == "access_denied" {
            format!("login cancelled ({detail})")
        } else {
            format!("login failed: {detail}")
        })));
    }
    match param("code") {
        Some(code) => {
            respond(
                &mut stream,
                "200 OK",
                "You are logged in. You can close this tab and return to the terminal.",
            );
            Some(Ok(code))
        }
        None => {
            respond(
                &mut stream,
                "400 Bad Request",
                "Missing authorization code.",
            );
            None
        }
    }
}

fn respond(stream: &mut TcpStream, status: &str, message: &str) {
    let body = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>pyle</title>\
         <body style=\"font-family:sans-serif;margin:3em\"><h3>pyle</h3><p>{message}</p></body>"
    );
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.flush();
}
