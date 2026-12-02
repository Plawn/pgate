//! End-to-end smoke test of the real `pgated` binary: both listeners come up,
//! `psql` gets through mTLS on the PostgreSQL port, and a SIGTERM closes both
//! ports and exits cleanly.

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

/// Runs `psql` against the PostgreSQL port and returns what it printed.
/// `None` when `psql` is not installed.
fn psql(pg: SocketAddr, conninfo: &str) -> Option<String> {
    let output = Command::new("psql")
        .arg(format!(
            "host=127.0.0.1 port={} dbname=app user=app_ro connect_timeout=10 {conninfo}",
            pg.port()
        ))
        .args(["-X", "-c", "select 1"])
        .env_remove("PGPASSWORD")
        .env_remove("PGSSLMODE")
        .output()
        .ok()?;
    assert!(!output.status.success(), "psql got through: {output:?}");
    Some(String::from_utf8_lossy(&output.stderr).into_owned())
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

    // The server certificate of the PostgreSQL port: any PKI, here self-signed.
    let server =
        rcgen::generate_simple_self_signed(["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let (tls_cert, tls_key) = (dir.join("pgated.crt"), dir.join("pgated.key"));
    std::fs::write(&tls_cert, server.cert.pem()).unwrap();
    std::fs::write(&tls_key, server.signing_key.serialize_pem()).unwrap();

    let child = Command::new(env!("CARGO_BIN_EXE_pgated"))
        // `application.yaml` is read from the working directory.
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("R2E_SERVER_HOST", "127.0.0.1")
        .env("R2E_SERVER_PORT", http.port().to_string())
        .env("PGATE_PG_LISTEN", pg.to_string())
        .env("PGATE_CA_CERT", &ca_cert)
        .env("PGATE_CA_KEY", &ca_key)
        .env("PGATE_PG_TLS_CERT", &tls_cert)
        .env("PGATE_PG_TLS_KEY", &tls_key)
        .env("PGATE_PG_TLS_CA", &tls_cert)
        // Any CA: nothing connects to the demo target here.
        .env("PGATE_DEMO_TLS_CA", &tls_cert)
        .env("PGATE_AUTH_JWKS_URL", format!("http://{jwks}/jwks"))
        // No state database: locks and sessions stay in the process.
        .env("PGATE_STORE_URL", "")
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

    psql_goes_through_mtls(pg, &dir);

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

/// What a user has after `pgate login` (a key and a certificate of the user
/// CA), handed to a stock `psql`.
#[cfg(unix)]
fn psql_goes_through_mtls(pg: SocketAddr, dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;

    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
    let ca = pgate_ca::CertificateAuthority::from_pem(&read("ca.crt"), &read("ca.key")).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let csr = rcgen::CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let identity = pgate_common::Identity::new("sub-alice", "alice", ["db-app-read"]);
    let issued = ca
        .sign_csr(&csr, &identity, Duration::from_secs(600))
        .unwrap();
    let (user_cert, user_key) = (dir.join("user.crt"), dir.join("user.key"));
    std::fs::write(&user_cert, issued.pem).unwrap();
    std::fs::write(&user_key, key.serialize_pem()).unwrap();
    // libpq refuses a private key others can read.
    std::fs::set_permissions(&user_key, std::fs::Permissions::from_mode(0o600)).unwrap();

    let verify = format!(
        "sslmode=verify-full sslrootcert={}",
        dir.join("pgated.crt").display()
    );
    let Some(with_cert) = psql(
        pg,
        &format!(
            "{verify} sslcert={} sslkey={}",
            user_cert.display(),
            user_key.display()
        ),
    ) else {
        eprintln!("psql not found: skipping the psql part of the smoke test");
        return;
    };
    // The server certificate was verified, the client certificate accepted,
    // and the policy has no rule for a database called `app`.
    assert!(
        with_cert.contains("alice is not allowed to connect"),
        "{with_cert}"
    );

    // Explicitly none: libpq would otherwise pick ~/.postgresql/postgresql.crt.
    let missing = dir.join("missing");
    let without = psql(
        pg,
        &format!("{verify} sslcert={0} sslkey={0}", missing.display()),
    )
    .unwrap();
    assert!(
        without.contains("client certificate is required"),
        "{without}"
    );
    assert!(without.contains("pgate login"), "{without}");

    let plain = psql(pg, "sslmode=disable").unwrap();
    assert!(plain.contains("only accepts TLS"), "{plain}");
}
