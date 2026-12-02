//! The real `pgated` binary against the development Keycloak
//! (`docker compose up -d`): tokens signed by the realm, validated through
//! its JWKS.
//!
//! Ignored by default, since it needs the docker-compose stack and `curl`:
//!
//! ```sh
//! cargo test -p pgate-proxy --test keycloak -- --ignored
//! ```
#![cfg(unix)]

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use pgate_ca::TrustStore;
use pgate_common::api::CertResponse;
use serde_json::{Value, json};

struct Pgated {
    child: Child,
    http: SocketAddr,
    dir: PathBuf,
    ca_pem: String,
}

impl Drop for Pgated {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_pgated(name: &str) -> Pgated {
    let dir = std::env::temp_dir().join(format!("pgated-kc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("ca.crt"), dir.join("ca.key"));
    let init = Command::new(env!("CARGO_BIN_EXE_pgated"))
        .args(["ca", "init", "--cert"])
        .arg(&cert)
        .arg("--key")
        .arg(&key)
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");

    let http: SocketAddr = ([127, 0, 0, 1], free_port()).into();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pgated"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("R2E_SERVER_HOST", "127.0.0.1")
        .env("R2E_SERVER_PORT", http.port().to_string())
        .env("PGATE_PG_LISTEN", format!("127.0.0.1:{}", free_port()))
        .env("PGATE_CA_CERT", &cert)
        .env("PGATE_CA_KEY", &key)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn pgated");

    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(http).is_err() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("pgated exited early with {status} (is `docker compose up -d` running?)");
        }
        assert!(Instant::now() < deadline, "{http} never opened");
        std::thread::sleep(Duration::from_millis(50));
    }
    let ca_pem = std::fs::read_to_string(&cert).unwrap();
    Pgated {
        child,
        http,
        dir,
        ca_pem,
    }
}

/// An access token for a development user, through `dev/keycloak/token.sh`.
fn access_token(user: &str) -> String {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dev/keycloak/token.sh");
    let out = Command::new(script).arg(user).output().unwrap();
    assert!(out.status.success(), "token.sh {user}: {out:?}");
    let tokens: Value = serde_json::from_slice(&out.stdout).unwrap();
    tokens["access_token"].as_str().unwrap().to_owned()
}

/// `POST /api/v1/certs`; returns the HTTP status and the body.
fn request_cert(pgated: &Pgated, token: Option<&str>, body: &Value) -> (u16, String) {
    let mut curl = Command::new("curl");
    curl.args(["-sS", "-o", "-", "-w", "\n%{http_code}", "-X", "POST"])
        .args(["-H", "Content-Type: application/json"])
        .args(["--data", &body.to_string()]);
    if let Some(token) = token {
        curl.args(["-H", &format!("Authorization: Bearer {token}")]);
    }
    let out = curl
        .arg(format!("http://{}/api/v1/certs", pgated.http))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    let (body, status) = text.rsplit_once('\n').unwrap();
    (status.parse().unwrap(), body.to_owned())
}

fn csr() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    rcgen::CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap()
}

#[test]
#[ignore = "needs the docker-compose Keycloak"]
fn keycloak_tokens_become_certificates() {
    let pgated = start_pgated("issue");
    let trust = TrustStore::from_pems([pgated.ca_pem.as_str()]).unwrap();
    let issue = |user: &str| {
        let (status, body) =
            request_cert(&pgated, Some(&access_token(user)), &json!({ "csr": csr() }));
        assert_eq!(status, 200, "{user}: {body}");
        let response: CertResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(response.ca_chain, pgated.ca_pem);
        trust
            .verify_pem(&response.certificate, SystemTime::now())
            .unwrap()
            .identity
    };

    let alice = issue("alice");
    assert_eq!(alice.username, "alice");
    assert_eq!(alice.groups, ["db-app-read"]);
    assert!(!alice.is_admin);

    let mut bob = issue("bob");
    bob.groups.sort();
    assert_eq!(bob.groups, ["db-app-read", "db-app-write"]);
    assert!(!bob.is_admin);

    let carol = issue("carol");
    assert_eq!(carol.groups, ["db-app-write"]);
    assert!(carol.is_admin);
    assert_ne!(alice.sub, carol.sub);
}

#[test]
#[ignore = "needs the docker-compose Keycloak"]
fn tokens_keycloak_did_not_sign_for_us_are_refused() {
    let pgated = start_pgated("refuse");
    let body = json!({ "csr": csr() });

    assert_eq!(request_cert(&pgated, None, &body).0, 401);
    assert_eq!(request_cert(&pgated, Some("not.a.token"), &body).0, 401);

    // A genuine token whose signature no longer matches its payload.
    let token = access_token("alice");
    let (head, signature) = token.rsplit_once('.').unwrap();
    let flipped = if signature.starts_with('A') { "B" } else { "A" };
    let tampered = format!("{head}.{flipped}{}", &signature[1..]);
    assert_eq!(request_cert(&pgated, Some(&tampered), &body).0, 401);

    // The untouched token still works: the refusals above are about the token.
    assert_eq!(request_cert(&pgated, Some(&token), &body).0, 200);
}
