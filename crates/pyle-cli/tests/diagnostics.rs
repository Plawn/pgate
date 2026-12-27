//! Only synthetic profiles and loopback HTTP. No keyring or real agent.
mod common;
use common::{Home, Stub, assert_success};
use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
};

fn endpoint() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for socket in listener.incoming().take(3) {
            let mut socket = socket.unwrap();
            let mut request = vec![];
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            let request = String::from_utf8_lossy(&request);
            assert!(!request.to_ascii_lowercase().contains("authorization:"));
            let (code, body) = if request.starts_with("GET /healthz ") {
                ("200 OK", r#"{"status":"ok","hostname":"PRIVATE_HOST"}"#)
            } else if request.starts_with("GET /readyz ") {
                (
                    "503 Service Unavailable",
                    r#"{"status":"unavailable","checks":{"store":"failed","keycloak":"ok","PRIVATE_HOST":"failed"},"detail":"PRIVATE_ERROR"}"#,
                )
            } else {
                (
                    "200 OK",
                    r#"{"client_id":"PRIVATE_CLIENT","issuer":"https://private.example"}"#,
                )
            };
            write!(
                socket,
                "HTTP/1.1 {code}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    format!("http://{addr}")
}

#[test]
fn doctor_reports_an_unavailable_store_without_reflecting_server_data() {
    let home = Home::new("doctor");
    let result = home.run(&["doctor", "--server", &endpoint(), "--json"]);
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stderr.is_empty());
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["version"], 1);
    assert_eq!(report["ok"], false);
    let status = |name: &str| {
        report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap()["status"]
            .as_str()
            .unwrap()
    };
    assert_eq!(status("healthz"), "ok");
    assert_eq!(status("keycloak"), "ok");
    assert_eq!(status("state_store"), "failed");
    assert_eq!(status("sso_configuration"), "ok");
    let text = report.to_string().to_lowercase();
    assert!(!text.contains("private") && !text.contains("127.0.0.1"));
}

#[test]
fn bundle_is_a_new_private_file_with_no_user_data() {
    let home = Home::new("bundle");
    let stub = Stub::start();
    assert_success(&home.login(&stub, &["--profile", "private-profile"]));
    let path = home.0.join("report.json");
    let args = [
        "support-bundle",
        "--output",
        path.to_str().unwrap(),
        "--server",
        &endpoint(),
    ];
    assert_success(&home.run(&args));
    let report = fs::read_to_string(&path).unwrap();
    let doc: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(doc["ok"], false);
    assert!(
        doc["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "certificate" && c["status"] == "ok")
    );
    for secret in [
        "private",
        "alice",
        "127.0.0.1",
        "localhost",
        "BEGIN CERTIFICATE",
        "refresh_token",
    ] {
        assert!(!report.to_lowercase().contains(&secret.to_lowercase()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
    }
    let retry = home.run(&[
        "support-bundle",
        "--offline",
        "--output",
        path.to_str().unwrap(),
    ]);
    assert!(!retry.status.success());
    assert_eq!(fs::read_to_string(&path).unwrap(), report);
    fs::write(
        home.generation("private-profile").join("cert.pem"),
        "damaged",
    )
    .unwrap();
    let broken = home.run(&["doctor", "--offline", "--json"]);
    assert_eq!(broken.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&broken.stdout).unwrap();
    assert!(
        report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "certificate" && c["status"] == "failed")
    );
}

#[test]
fn offline_does_not_contact_explicit_server() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let result = Home::new("offline").run(&["doctor", "--offline", "--server", &addr]);
    assert_success(&result);
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
