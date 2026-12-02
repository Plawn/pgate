//! Shared by the CLI tests: a stub of pgated and of the identity provider,
//! and a `~/.pgate` of their own.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pgate_ca::CertificateAuthority;
use pgate_common::Identity;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Default)]
pub struct State {
    pub counter: u32,
    /// Authorization code -> PKCE challenge it was issued for.
    pub codes: HashMap<String, String>,
    pub refresh_tokens: HashSet<String>,
    pub access_tokens: HashSet<String>,
    pub revoked: Vec<String>,
    /// Device code -> (PKCE challenge, polls answered `authorization_pending`).
    pub device: HashMap<String, (String, u32)>,
    pub device_denied: bool,
    pub locked: bool,
    pub certificates: u32,
    /// What `GET /api/v1/databases` answers.
    pub databases: Value,
    /// What `GET /api/v1/proxy` answers; null for a port nothing listens on.
    pub proxy: Value,
    /// Whether the signed-in user holds the administrator role.
    pub admin: bool,
    /// What `GET /api/v1/admin/locks` answers.
    pub locks: Vec<Value>,
    /// What `GET /api/v1/admin/sessions` answers.
    pub sessions: Vec<Value>,
    /// Bodies received by `POST /api/v1/admin/locks`.
    pub lock_requests: Vec<Value>,
}

impl State {
    pub fn issue_tokens(&mut self) -> Value {
        self.counter += 1;
        let (access, refresh) = (
            format!("access-{}", self.counter),
            format!("refresh-{}", self.counter),
        );
        self.access_tokens.insert(access.clone());
        self.refresh_tokens.insert(refresh.clone());
        json!({ "access_token": access, "refresh_token": refresh, "token_type": "Bearer" })
    }
}

pub struct Stub {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<State>>,
    pub ca_pem: String,
}

impl Stub {
    pub fn start() -> Self {
        let ca = CertificateAuthority::generate("stub user CA", Duration::from_secs(3600)).unwrap();
        let ca_pem = ca.cert_pem.clone();
        let authority = CertificateAuthority::from_pem(&ca.cert_pem, &ca.key_pem).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                serve(stream, addr, &shared, &authority);
            }
        });
        Self {
            addr,
            state,
            ca_pem,
        }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// What the identity provider does once the user has logged in: checks
    /// the authorization request and redirects the browser with a code.
    pub fn approve(&self, authorize_url: &str) -> String {
        let url = url::Url::parse(authorize_url).unwrap();
        assert_eq!(url.path(), "/realms/pgate/auth");
        let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(params["client_id"], "pgate-cli");
        assert_eq!(params["response_type"], "code");
        assert_eq!(params["code_challenge_method"], "S256");
        assert!(params["scope"].split(' ').any(|s| s == "openid"));
        let redirect = &params["redirect_uri"];
        assert!(redirect.starts_with("http://127.0.0.1:"), "{redirect}");
        assert!(params["state"].len() >= 16);

        let mut state = self.state();
        state.counter += 1;
        let code = format!("code-{}", state.counter);
        state
            .codes
            .insert(code.clone(), params["code_challenge"].clone());
        format!("{redirect}?state={}&code={code}", params["state"])
    }
}

const ADMIN: &str = "/api/v1/admin/";

pub fn serve(stream: TcpStream, addr: SocketAddr, state: &Mutex<State>, ca: &CertificateAuthority) {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let (mut length, mut bearer) = (0usize, None);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) <= 2 {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.trim().parse().unwrap(),
            "authorization" => bearer = value.trim().strip_prefix("Bearer ").map(str::to_owned),
            _ => {}
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).unwrap();
    let form: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let mut parts = request_line.split_whitespace();
    let route = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let base = format!("http://{addr}");
    let realm = format!("{base}/realms/pgate");
    let mut state = state.lock().unwrap();
    let oauth_error = |code: &str| (400, json!({ "error": code }));

    let (status, answer) = match route {
        ("GET", "/api/v1/auth") => (200, json!({ "issuer": realm, "client_id": "pgate-cli" })),
        ("GET", "/realms/pgate/.well-known/openid-configuration") => (
            200,
            json!({
                "issuer": realm,
                "authorization_endpoint": format!("{realm}/auth"),
                "token_endpoint": format!("{realm}/token"),
                "device_authorization_endpoint": format!("{realm}/device"),
                "revocation_endpoint": format!("{realm}/revoke"),
            }),
        ),
        ("POST", "/realms/pgate/token") => {
            assert_eq!(form["client_id"], "pgate-cli");
            let pkce_ok = |challenge: &str| {
                form.get("code_verifier").is_some_and(|verifier| {
                    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) == challenge
                })
            };
            match form["grant_type"].as_str() {
                "authorization_code" => match state.codes.remove(&form["code"]) {
                    Some(challenge)
                        if pkce_ok(&challenge)
                            && form["redirect_uri"].starts_with("http://127.0.0.1:") =>
                    {
                        (200, state.issue_tokens())
                    }
                    _ => oauth_error("invalid_grant"),
                },
                "refresh_token" => {
                    // Rotation: a refresh token works once.
                    if state.refresh_tokens.remove(&form["refresh_token"]) {
                        (200, state.issue_tokens())
                    } else {
                        oauth_error("invalid_grant")
                    }
                }
                "urn:ietf:params:oauth:grant-type:device_code" => {
                    if state.device_denied {
                        oauth_error("access_denied")
                    } else {
                        match state.device.get_mut(&form["device_code"]) {
                            Some((_, pending)) if *pending > 0 => {
                                *pending -= 1;
                                oauth_error("authorization_pending")
                            }
                            Some((challenge, _)) if pkce_ok(challenge) => {
                                state.device.clear();
                                (200, state.issue_tokens())
                            }
                            _ => oauth_error("invalid_grant"),
                        }
                    }
                }
                _ => oauth_error("unsupported_grant_type"),
            }
        }
        ("POST", "/realms/pgate/device") => {
            assert_eq!(form["client_id"], "pgate-cli");
            assert_eq!(form["code_challenge_method"], "S256");
            state
                .device
                .insert("device-1".into(), (form["code_challenge"].clone(), 1));
            (
                200,
                json!({
                    "device_code": "device-1",
                    "user_code": "WDJB-MJHT",
                    "verification_uri": format!("{realm}/device"),
                    "verification_uri_complete": format!("{realm}/device?user_code=WDJB-MJHT"),
                    "expires_in": 60,
                    "interval": 0,
                }),
            )
        }
        ("POST", "/realms/pgate/revoke") => {
            let token = form["token"].clone();
            state.refresh_tokens.remove(&token);
            state.revoked.push(token);
            (200, json!({}))
        }
        ("GET", "/api/v1/proxy") if state.proxy.is_null() => {
            (200, json!({ "host": null, "port": 1, "ca": null }))
        }
        ("GET", "/api/v1/proxy") => (200, state.proxy.clone()),
        ("GET", "/api/v1/databases") => {
            if !bearer.is_some_and(|token| state.access_tokens.contains(&token)) {
                (401, json!({ "error": "Unauthorized" }))
            } else if state.locked {
                (403, json!({ "error": "this identity is locked" }))
            } else {
                (200, json!({ "databases": state.databases }))
            }
        }
        ("POST", "/api/v1/certs") => {
            if !bearer.is_some_and(|token| state.access_tokens.contains(&token)) {
                (401, json!({ "error": "Unauthorized" }))
            } else if state.locked {
                (403, json!({ "error": "this identity is locked" }))
            } else {
                let request: Value = serde_json::from_slice(&body).unwrap();
                let identity = Identity::new("sub-alice", "alice", ["db-app-read", "db-app-write"]);
                let issued = ca
                    .sign_csr(
                        request["csr"].as_str().unwrap(),
                        &identity,
                        Duration::from_secs(8 * 3600),
                    )
                    .unwrap();
                state.certificates += 1;
                let not_after = issued
                    .not_after
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                (
                    200,
                    json!({
                        "certificate": issued.pem,
                        "ca_chain": ca.cert_pem(),
                        "serial": issued.serial,
                        "not_after": not_after,
                    }),
                )
            }
        }
        (method, path) if path.starts_with(ADMIN) => {
            let named = |segment: &str| {
                url::form_urlencoded::parse(segment.as_bytes())
                    .next()
                    .map(|(name, _)| name.into_owned())
                    .unwrap_or_default()
            };
            if !bearer.is_some_and(|token| state.access_tokens.contains(&token)) {
                (401, json!({ "error": "Unauthorized" }))
            } else if !state.admin {
                (
                    403,
                    json!({ "error": "this needs the pgate administrator role" }),
                )
            } else {
                match (method, &path[ADMIN.len()..]) {
                    ("GET", "locks") => (200, json!({ "locks": state.locks })),
                    ("POST", "locks") => {
                        let request: Value = serde_json::from_slice(&body).unwrap();
                        state.lock_requests.push(request.clone());
                        if request["user"] == "ghost" {
                            (
                                404,
                                json!({ "error": "pgate has never seen a user named \"ghost\"" }),
                            )
                        } else {
                            let lock = json!({
                                "sub": request["sub"].as_str().unwrap_or("sub-of-user"),
                                "username": request["user"],
                                "reason": request["reason"],
                                "author": "carol",
                                "created_at": 1_000,
                                "expires_at": request["ttl_secs"].as_u64().map(|ttl| u64::MAX / 2 + ttl),
                            });
                            state.locks.push(lock.clone());
                            (200, json!({ "lock": lock, "sessions_closed": 2 }))
                        }
                    }
                    ("DELETE", rest) if rest.starts_with("locks/") => {
                        let user = named(&rest["locks/".len()..]);
                        let found = state
                            .locks
                            .iter()
                            .position(|lock| lock["username"] == user || lock["sub"] == user);
                        match found {
                            Some(at) => (200, state.locks.remove(at)),
                            None => (404, json!({ "error": format!("\"{user}\" is not locked") })),
                        }
                    }
                    ("GET", "sessions") => (200, json!({ "sessions": state.sessions })),
                    ("DELETE", rest) if rest.starts_with("sessions/") => {
                        let id = named(&rest["sessions/".len()..]);
                        match state
                            .sessions
                            .iter()
                            .position(|session| session["id"] == id)
                        {
                            Some(at) => (200, state.sessions.remove(at)),
                            None => (404, json!({ "error": format!("no open session \"{id}\"") })),
                        }
                    }
                    _ => (404, json!({ "error": "not found" })),
                }
            }
        }
        _ => (404, json!({ "error": "not found" })),
    };
    let text = answer.to_string();
    let mut stream = reader.into_inner();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
}

/// A `~/.pgate` of its own, removed at the end of the test.
pub struct Home(pub PathBuf);

impl Home {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pgate-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    pub fn pgate(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pgate"));
        command
            .args(args)
            .env("PGATE_HOME", &self.0)
            // Tests must never touch the keyring of whoever runs them.
            .env("PGATE_TOKEN_STORE", "file")
            .env_remove("PGATE_PROFILE")
            .env_remove("PGATE_SERVER")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.pgate(args).output().unwrap()
    }

    pub fn profile(&self, name: &str) -> PathBuf {
        self.0.join("profiles").join(name)
    }

    /// Runs a browser login to its end, playing the browser and the user.
    pub fn login(&self, stub: &Stub, extra: &[&str]) -> Output {
        let server = stub.url();
        let mut args = vec!["login", "--no-browser", "--server", &server];
        args.extend(extra);
        let mut child = self.pgate(&args).spawn().unwrap();
        let (authorize_url, stderr) = login_url(&mut child);
        browse(&stub.approve(&authorize_url));
        finish(child, stderr)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub type Stderr = BufReader<std::process::ChildStderr>;

/// Reads the login URL `pgate login --no-browser` prints.
pub fn login_url(child: &mut Child) -> (String, Stderr) {
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        if stderr.read_line(&mut line).unwrap() == 0 {
            panic!("pgate ended without a login URL: {seen}");
        }
        if line.starts_with("http") {
            return (line.trim().to_owned(), stderr);
        }
        seen.push_str(&line);
    }
}

pub fn finish(child: Child, mut stderr: Stderr) -> Output {
    let mut rest = Vec::new();
    stderr.read_to_end(&mut rest).unwrap();
    let mut output = child.wait_with_output().unwrap();
    output.stderr = rest;
    output
}

/// A browser following a redirect to the loopback callback.
pub fn browse(url: &str) -> String {
    let url = url::Url::parse(url).unwrap();
    let mut stream = TcpStream::connect(url.socket_addrs(|| None).unwrap()[0]).unwrap();
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    write!(stream, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[track_caller]
pub fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        text(&output.stdout),
        text(&output.stderr)
    );
}

#[track_caller]
pub fn assert_fails_with(output: &Output, needle: &str) {
    let stderr = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains(needle), "expected `{needle}` in: {stderr}");
}

pub fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        if entry.path().is_dir() {
            found.extend(files_under(&entry.path()));
        } else {
            found.push(entry.path());
        }
    }
    found
}
