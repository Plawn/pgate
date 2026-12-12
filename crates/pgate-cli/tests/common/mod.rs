//! Shared by the CLI tests: a stub of pgated and of the identity provider,
//! and a `~/.pgate` of their own.
#![allow(dead_code)]

pub mod closed;
pub mod json;
pub mod mcp;
pub mod project;
mod requests;
mod serve;
pub mod tunnel;

pub use self::serve::serve;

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
use pgate_common::{Acr, Authentication, Identity};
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
    /// What `GET /api/v1/admin/audit` answers, newest first; whatever the
    /// filters, which the stub does not apply.
    pub audit: Vec<Value>,
    /// Bodies received by `POST /api/v1/admin/locks`.
    pub lock_requests: Vec<Value>,
    /// The access requests pgated knows; empty when it has no state store.
    pub requests: Vec<Value>,
    /// Whether pgated has a state store to keep access requests in.
    pub store: bool,
    /// Whether the signed-in user belongs to an approvers group.
    pub approver: bool,
    /// Whether the realm has a flow for the levels a login asks for; without
    /// one it authenticates at the level 1 whatever is asked.
    pub levels: bool,
    /// How the user last authenticated: `acr`, and when (Unix seconds).
    pub authenticated: Option<(String, u64)>,
    /// The parameters of the authorization requests approved so far.
    pub authorizations: Vec<HashMap<String, String>>,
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
        // The session of the browser is kept, unless the request wants a
        // more recent login or a level the realm can give.
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let now = now.unwrap().as_secs();
        let max_age = params.get("max_age").map(|age| age.parse::<u64>().unwrap());
        let (mut acr, mut at) = state.authenticated.clone().unwrap_or(("1".into(), now));
        if max_age.is_some_and(|max| now - at >= max) {
            at = now;
        }
        if let Some(asked) = params.get("acr_values").filter(|_| state.levels) {
            acr = asked.split(' ').next().unwrap().to_owned();
        }
        state.authenticated = Some((acr, at));
        state.authorizations.push(params.clone());
        state.counter += 1;
        let code = format!("code-{}", state.counter);
        state
            .codes
            .insert(code.clone(), params["code_challenge"].clone());
        format!("{redirect}?state={}&code={code}", params["state"])
    }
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
            .env("PGATE_KEY_STORE", "file")
            .env_remove("PGATE_PROFILE")
            .env_remove("PGATE_SERVER")
            .env_remove("PGATE_DATABASE")
            .env_remove("PGATE_ROLE")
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

    /// Directory holding the active generation's credentials for `profile_dir`.
    pub fn generation(&self, name: &str) -> PathBuf {
        active_generation(&self.profile(name))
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

pub fn active_generation(profile_dir: &std::path::Path) -> PathBuf {
    let text = std::fs::read_to_string(profile_dir.join("profile.json")).unwrap();
    let json: Value = serde_json::from_str(&text).unwrap();
    match json["generation"].as_str() {
        Some(gen_id) => profile_dir.join("generations").join(gen_id),
        None => profile_dir.to_path_buf(),
    }
}

pub type Stderr = BufReader<std::process::ChildStderr>;

/// Reads the login URL `pgate login --no-browser` prints.
pub fn login_url(child: &mut Child) -> (String, Stderr) {
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let url = next_login_url(&mut stderr);
    (url, stderr)
}

/// The next login URL of a command that goes to the provider more than once.
pub fn next_login_url(stderr: &mut Stderr) -> String {
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        if stderr.read_line(&mut line).unwrap() == 0 {
            panic!("pgate ended without a login URL: {seen}");
        }
        if line.starts_with("http") {
            return line.trim().to_owned();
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
    assert_fails_as(output, 1, needle);
}

/// A failure with exit code `code` (docs/usage/cli.md) that says `needle`.
#[track_caller]
pub fn assert_fails_as(output: &Output, code: i32, needle: &str) {
    let stderr = text(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "{stderr}");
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
