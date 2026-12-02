//! The real `pgate` binary against a stub identity provider and a stub
//! pgated that signs with a real CA. The stub checks what a real provider
//! checks: PKCE, one-time codes, refresh-token rotation and revocation.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pgate_ca::{CertificateAuthority, TrustStore};
use pgate_common::Identity;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Default)]
struct State {
    counter: u32,
    /// Authorization code -> PKCE challenge it was issued for.
    codes: HashMap<String, String>,
    refresh_tokens: HashSet<String>,
    access_tokens: HashSet<String>,
    revoked: Vec<String>,
    /// Device code -> (PKCE challenge, polls answered `authorization_pending`).
    device: HashMap<String, (String, u32)>,
    device_denied: bool,
    locked: bool,
    certificates: u32,
    /// What `GET /api/v1/databases` answers.
    databases: Value,
}

impl State {
    fn issue_tokens(&mut self) -> Value {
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

struct Stub {
    addr: SocketAddr,
    state: Arc<Mutex<State>>,
    ca_pem: String,
}

impl Stub {
    fn start() -> Self {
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

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// What the identity provider does once the user has logged in: checks
    /// the authorization request and redirects the browser with a code.
    fn approve(&self, authorize_url: &str) -> String {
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

fn serve(stream: TcpStream, addr: SocketAddr, state: &Mutex<State>, ca: &CertificateAuthority) {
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
struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pgate-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    fn pgate(&self, args: &[&str]) -> Command {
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

    fn run(&self, args: &[&str]) -> Output {
        self.pgate(args).output().unwrap()
    }

    fn profile(&self, name: &str) -> PathBuf {
        self.0.join("profiles").join(name)
    }

    /// Runs a browser login to its end, playing the browser and the user.
    fn login(&self, stub: &Stub, extra: &[&str]) -> Output {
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

type Stderr = BufReader<std::process::ChildStderr>;

/// Reads the login URL `pgate login --no-browser` prints.
fn login_url(child: &mut Child) -> (String, Stderr) {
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

fn finish(child: Child, mut stderr: Stderr) -> Output {
    let mut rest = Vec::new();
    stderr.read_to_end(&mut rest).unwrap();
    let mut output = child.wait_with_output().unwrap();
    output.stderr = rest;
    output
}

/// A browser following a redirect to the loopback callback.
fn browse(url: &str) -> String {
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

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[track_caller]
fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        text(&output.stdout),
        text(&output.stderr)
    );
}

#[track_caller]
fn assert_fails_with(output: &Output, needle: &str) {
    let stderr = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains(needle), "expected `{needle}` in: {stderr}");
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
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

#[test]
fn browser_login_stores_a_certificate_for_a_local_key() {
    let stub = Stub::start();
    let home = Home::new("login");

    let output = home.login(&stub, &[]);
    assert_success(&output);
    let stdout = text(&output.stdout);
    assert!(stdout.contains("as alice"), "{stdout}");
    assert!(
        stdout.contains("valid for 7h 59m") || stdout.contains("valid for 8h 00m"),
        "{stdout}"
    );

    // The profile is named after the server.
    let profile = home.profile(&format!("127.0.0.1-{}", stub.addr.port()));
    let cert = std::fs::read_to_string(profile.join("cert.pem")).unwrap();
    let key = std::fs::read_to_string(profile.join("key.pem")).unwrap();
    assert_eq!(
        std::fs::read_to_string(profile.join("ca.pem")).unwrap(),
        stub.ca_pem
    );

    // The certificate is signed by the CA, for the key generated locally.
    let verified = TrustStore::from_pems([stub.ca_pem.as_str()])
        .unwrap()
        .verify_pem(&cert, SystemTime::now())
        .unwrap();
    assert_eq!(verified.identity.username, "alice");
    let key = rcgen::KeyPair::from_pem(&key).unwrap();
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert.as_bytes()).unwrap();
    let parsed = pem.parse_x509().unwrap();
    assert_eq!(
        parsed.public_key().subject_public_key.data.as_ref(),
        key.public_key_raw()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(profile.join("key.pem")), 0o600);
        assert_eq!(mode(profile.join("refresh_token")), 0o600);
        assert_eq!(mode(profile.clone()), 0o700);
    }

    // The refresh token is kept, the access token is not.
    assert_eq!(
        std::fs::read_to_string(profile.join("refresh_token")).unwrap(),
        "refresh-2"
    );
    for file in files_under(&home.0) {
        let content = std::fs::read_to_string(&file).unwrap();
        assert!(!content.contains("access-"), "{}", file.display());
    }

    let status = home.run(&["status"]);
    assert_success(&status);
    let stdout = text(&status.stdout);
    assert!(stdout.contains("User:         alice"), "{stdout}");
    assert!(
        stdout.contains("Groups:       db-app-read, db-app-write"),
        "{stdout}"
    );
    assert!(stdout.contains("Certificate:  valid for "), "{stdout}");
}

#[test]
fn a_live_session_renews_the_certificate_without_a_new_login() {
    let stub = Stub::start();
    let home = Home::new("renew");
    assert_success(&home.login(&stub, &[]));
    let profile = home.profile(&format!("127.0.0.1-{}", stub.addr.port()));
    let first_key = std::fs::read_to_string(profile.join("key.pem")).unwrap();

    // No --server, no browser: the refresh token is enough.
    let renewed = home.run(&["login", "--no-browser"]);
    assert_success(&renewed);
    assert!(text(&renewed.stderr).contains("certificate renewed"));
    assert_eq!(stub.state().certificates, 2);
    assert_ne!(
        std::fs::read_to_string(profile.join("key.pem")).unwrap(),
        first_key
    );
    // The provider rotated the refresh token; the new one was stored.
    let stored = std::fs::read_to_string(profile.join("refresh_token")).unwrap();
    assert!(stub.state().refresh_tokens.contains(&stored), "{stored}");

    // Session ended at the provider: the login goes through the browser again.
    stub.state().refresh_tokens.clear();
    let mut child = home.pgate(&["login", "--no-browser"]).spawn().unwrap();
    let (authorize_url, stderr) = login_url(&mut child);
    browse(&stub.approve(&authorize_url));
    assert_success(&finish(child, stderr));
    assert_eq!(stub.state().certificates, 3);
}

#[test]
fn only_the_callback_carrying_our_state_is_accepted() {
    let stub = Stub::start();
    let home = Home::new("state");
    let server = stub.url();
    let mut child = home
        .pgate(&["login", "--no-browser", "--server", &server])
        .spawn()
        .unwrap();
    let (authorize_url, stderr) = login_url(&mut child);
    let redirect = stub.approve(&authorize_url);
    let callback = redirect.split('?').next().unwrap();

    // Another page on the machine guessing the port gets nowhere.
    assert!(browse(&format!("{callback}?state=forged&code=stolen")).starts_with("HTTP/1.1 400"));
    assert!(browse(&callback.replace("/callback", "/other")).starts_with("HTTP/1.1 404"));
    // The genuine redirect still completes the login.
    assert!(browse(&redirect).starts_with("HTTP/1.1 200"));
    assert_success(&finish(child, stderr));
}

#[test]
fn a_cancelled_or_abandoned_login_says_so_and_stores_nothing() {
    let stub = Stub::start();
    let home = Home::new("cancel");
    let server = stub.url();

    let mut child = home
        .pgate(&["login", "--no-browser", "--server", &server])
        .spawn()
        .unwrap();
    let (authorize_url, stderr) = login_url(&mut child);
    let redirect = stub.approve(&authorize_url);
    let (callback, query) = redirect.split_once('?').unwrap();
    let state = query.split('&').next().unwrap();
    browse(&format!("{callback}?{state}&error=access_denied"));
    assert_fails_with(&finish(child, stderr), "login cancelled");

    let abandoned = home.run(&[
        "login",
        "--no-browser",
        "--server",
        &server,
        "--timeout",
        "1",
    ]);
    assert_fails_with(&abandoned, "login timed out");

    assert!(!home.0.join("profiles").exists());
    assert_fails_with(&home.run(&["status"]), "not logged in");
}

#[test]
fn device_login_shows_the_code_and_waits_for_approval() {
    let stub = Stub::start();
    let home = Home::new("device");
    let server = stub.url();

    let output = home.run(&["login", "--device", "--server", &server]);
    assert_success(&output);
    let stderr = text(&output.stderr);
    assert!(stderr.contains("WDJB-MJHT"), "{stderr}");
    assert!(stderr.contains("/realms/pgate/device"), "{stderr}");
    assert!(text(&output.stdout).contains("as alice"));

    stub.state().device_denied = true;
    let denied = home.run(&["login", "--device", "--force", "--server", &server]);
    assert_fails_with(&denied, "login cancelled");
}

#[test]
fn logout_revokes_the_session_and_removes_everything() {
    let stub = Stub::start();
    let home = Home::new("logout");
    assert_success(&home.login(&stub, &[]));
    let profile = home.profile(&format!("127.0.0.1-{}", stub.addr.port()));
    let token = std::fs::read_to_string(profile.join("refresh_token")).unwrap();

    let output = home.run(&["logout"]);
    assert_success(&output);
    assert_eq!(stub.state().revoked, [token]);
    assert!(!profile.exists());
    assert_fails_with(&home.run(&["status"]), "not logged in");
    assert_fails_with(&home.run(&["logout"]), "not logged in");
}

#[test]
fn profiles_keep_servers_apart() {
    let (first, second) = (Stub::start(), Stub::start());
    let home = Home::new("profiles");
    assert_success(&home.login(&first, &["--profile", "prod"]));
    assert_success(&home.login(&second, &["--profile", "staging"]));

    // The last login is the default; the other one is still there.
    let status = text(&home.run(&["status"]).stdout);
    assert!(status.contains("Profile:      staging"), "{status}");
    assert!(status.contains(&second.url()), "{status}");
    assert!(status.contains("Other profiles: prod"), "{status}");
    let status = text(&home.run(&["status", "--profile", "prod"]).stdout);
    assert!(status.contains(&first.url()), "{status}");

    assert_success(&home.run(&["logout", "--profile", "prod"]));
    assert_eq!(first.state().revoked.len(), 1);
    assert!(second.state().revoked.is_empty());
    assert_success(&home.run(&["status"]));
    assert_fails_with(
        &home.run(&["status", "--profile", "../x"]),
        "invalid profile name",
    );
}

#[test]
fn errors_tell_the_user_what_happened() {
    let stub = Stub::start();
    let home = Home::new("errors");

    // Nothing listens there.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let unreachable = home.run(&["login", "--server", &format!("http://{closed}")]);
    assert_fails_with(&unreachable, &format!("cannot reach http://{closed}"));
    assert_fails_with(&home.run(&["login"]), "which server?");
    assert_fails_with(
        &home.run(&["login", "--server", "pgate.example.com"]),
        "invalid server URL",
    );

    // A locked identity: the provider says yes, pgated says no.
    stub.state().locked = true;
    let locked = home.login(&stub, &[]);
    assert_fails_with(
        &locked,
        "refused to issue a certificate: this identity is locked",
    );
    assert!(!home.0.join("profiles").exists(), "nothing must be stored");

    // An expired certificate.
    stub.state().locked = false;
    assert_success(&home.login(&stub, &[]));
    let path = home
        .profile(&format!("127.0.0.1-{}", stub.addr.port()))
        .join("profile.json");
    let mut profile: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    profile["not_after"] = json!(1_700_000_000u64);
    std::fs::write(&path, profile.to_string()).unwrap();
    let status = home.run(&["status"]);
    assert_fails_with(&status, "your certificate has expired: run `pgate login`");
    assert!(text(&status.stdout).contains("EXPIRED"));
}

#[test]
fn db_ls_lists_what_the_server_grants() {
    let stub = Stub::start();
    let home = Home::new("db-ls");

    // Before any login there is nobody to list for.
    assert_fails_with(&home.run(&["db", "ls"]), "not logged in");

    assert_success(&home.login(&stub, &[]));
    stub.state().databases = json!([
        { "name": "analytics", "roles": ["reader"] },
        { "name": "demo", "roles": ["demo_ro", "demo_rw"] },
    ]);
    let listed = home.run(&["db", "ls"]);
    assert_success(&listed);
    assert_eq!(
        text(&listed.stdout),
        "DATABASE   ROLES\nanalytics  reader\ndemo       demo_ro, demo_rw\n"
    );
    // Asked with a fresh access token: no new certificate, no browser.
    assert_eq!(stub.state().certificates, 1);

    stub.state().databases = json!([]);
    let listed = home.run(&["db", "ls"]);
    assert_success(&listed);
    assert_eq!(text(&listed.stdout), "No database is open to you.\n");

    stub.state().locked = true;
    assert_fails_with(&home.run(&["db", "ls"]), "this identity is locked");

    // Session ended at the provider: say how to get a new one.
    stub.state().refresh_tokens.clear();
    assert_fails_with(&home.run(&["db", "ls"]), "run `pgate login`");
}
