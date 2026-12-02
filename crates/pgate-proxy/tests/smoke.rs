//! End-to-end smoke test of the real `pgated` binary: both listeners come up,
//! and a SIGTERM closes both and exits cleanly.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for_port(addr: SocketAddr, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(addr).is_err() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("pgated exited early with {status}");
        }
        assert!(Instant::now() < deadline, "{addr} never opened");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

/// Stands in for Keycloak's JWKS endpoint, which `pgated` reads at boot.
fn serve_jwks() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut request = [0u8; 2048];
            let _ = stream.read(&mut request);
            let body = r#"{"keys":[]}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    addr
}

/// Kills the child if the test panics before the clean stop.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
#[test]
fn serves_both_ports_and_stops_on_sigterm() {
    let http: SocketAddr = ([127, 0, 0, 1], free_port()).into();
    let pg: SocketAddr = ([127, 0, 0, 1], free_port()).into();

    let dir = std::env::temp_dir().join(format!("pgated-smoke-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (ca_cert, ca_key) = (dir.join("ca.crt"), dir.join("ca.key"));
    let init = Command::new(env!("CARGO_BIN_EXE_pgated"))
        .args(["ca", "init", "--cert"])
        .arg(&ca_cert)
        .arg("--key")
        .arg(&ca_key)
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");
    let jwks = serve_jwks();

    let child = Command::new(env!("CARGO_BIN_EXE_pgated"))
        // `application.yaml` is read from the working directory.
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("R2E_SERVER_HOST", "127.0.0.1")
        .env("R2E_SERVER_PORT", http.port().to_string())
        .env("PGATE_PG_LISTEN", pg.to_string())
        .env("PGATE_CA_CERT", &ca_cert)
        .env("PGATE_CA_KEY", &ca_key)
        .env("PGATE_AUTH_JWKS_URL", format!("http://{jwks}/jwks"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn pgated");
    let mut child = KillOnDrop(child);

    wait_for_port(http, &mut child.0);
    wait_for_port(pg, &mut child.0);

    let info = http_get(http, "/api/v1/info");
    assert!(info.starts_with("HTTP/1.1 200"), "{info}");
    assert!(info.contains(&format!("\"pg_listen\":\"{pg}\"")), "{info}");
    assert!(http_get(http, "/health").starts_with("HTTP/1.1 200"));
    // The CA is public; issuing a certificate needs a token.
    let ca = http_get(http, "/api/v1/ca");
    assert!(ca.starts_with("HTTP/1.1 200"), "{ca}");
    assert!(ca.contains("BEGIN CERTIFICATE"), "{ca}");

    let term = Command::new("kill")
        .args(["-TERM", &child.0.id().to_string()])
        .status()
        .unwrap();
    assert!(term.success());

    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "pgated did not stop after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "pgated exited with {status}");
    assert!(
        TcpStream::connect(pg).is_err(),
        "PostgreSQL port still open"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
