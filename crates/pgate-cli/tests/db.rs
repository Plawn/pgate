//! `pgate db connect`, `db env` and `db proxy`: the real binary, the stub
//! control API of the login tests, and a stand-in for the PostgreSQL port of
//! pgated that demands a certificate of the user CA.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};

use common::*;

const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];
const CANCEL_REQUEST: [u8; 16] = [0, 0, 0, 16, 4, 210, 22, 46, 0, 0, 0, 7, 1, 2, 3, 4];
/// `AuthenticationOk`, then `ReadyForQuery`.
const WELCOME: &[u8] = b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I";

#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Startup(Vec<(String, String)>),
    Cancel(Vec<u8>),
}

/// What the tunnel must reach: TLS after an `SSLRequest`, a client
/// certificate signed by the user CA, then PostgreSQL. Greets every startup
/// and echoes what follows.
struct FakePgated {
    port: u16,
    cert_pem: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl FakePgated {
    fn start(user_ca_pem: &str) -> Self {
        let cert =
            rcgen::generate_simple_self_signed(["127.0.0.1".to_owned(), "localhost".to_owned()])
                .unwrap();
        let cert_pem = cert.cert.pem();
        let mut roots = RootCertStore::empty();
        for ca in CertificateDer::pem_slice_iter(user_ca_pem.as_bytes()) {
            roots.add(ca.unwrap()).unwrap();
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiClientVerifier::builder_with_provider(roots.into(), provider.clone())
            .build()
            .unwrap();
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap(),
            )
            .unwrap();
        let config = Arc::new(config);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (config, record) = (config.clone(), record.clone());
                std::thread::spawn(move || {
                    let _ = Self::serve(stream, config, &record);
                });
            }
        });
        Self {
            port,
            cert_pem,
            seen,
        }
    }

    fn serve(
        mut tcp: TcpStream,
        config: Arc<ServerConfig>,
        seen: &Mutex<Vec<Seen>>,
    ) -> std::io::Result<()> {
        let mut request = [0u8; 8];
        tcp.read_exact(&mut request)?;
        assert_eq!(request, SSL_REQUEST, "the tunnel must ask for TLS first");
        tcp.write_all(b"S")?;
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), tcp);

        let mut length = [0u8; 4];
        tls.read_exact(&mut length)?;
        let mut body = vec![0u8; u32::from_be_bytes(length) as usize - 4];
        tls.read_exact(&mut body)?;
        if body[..4] == CANCEL_REQUEST[4..8] {
            let mut message = length.to_vec();
            message.extend(body);
            seen.lock().unwrap().push(Seen::Cancel(message));
            return Ok(());
        }
        let words: Vec<String> = body[4..]
            .split(|byte| *byte == 0)
            .map(|word| String::from_utf8(word.to_vec()).unwrap())
            .collect();
        let parameters = words
            .chunks(2)
            .filter(|pair| !pair[0].is_empty())
            .map(|pair| (pair[0].clone(), pair[1].clone()))
            .collect();
        seen.lock().unwrap().push(Seen::Startup(parameters));

        tls.write_all(WELCOME)?;
        let mut buffer = [0u8; 256];
        loop {
            let read = tls.read(&mut buffer)?;
            if read == 0 {
                return Ok(());
            }
            tls.write_all(&buffer[..read])?;
        }
    }

    /// What the stub control API says of this port.
    fn advertised(&self) -> Value {
        json!({ "host": null, "port": self.port, "ca": self.cert_pem })
    }

    /// Waits for the `count`-th thing the port saw.
    fn seen(&self, count: usize) -> Vec<Seen> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut seen = self.seen.lock().unwrap();
            if seen.len() >= count {
                return std::mem::take(&mut *seen);
            }
            drop(seen);
            assert!(Instant::now() < deadline, "pgated saw nothing");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// A running `pgate db proxy`, stopped at the end of the test.
struct Tunnel {
    child: Child,
    port: u16,
    banner: String,
}

impl Tunnel {
    fn open(home: &Home, args: &[&str]) -> Self {
        let mut command = vec!["db", "proxy"];
        command.extend(args);
        command.extend(["--port", "0"]);
        let mut child = home
            .pgate(&command)
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut banner = String::new();
        for line in &mut lines {
            let line = line.unwrap();
            banner.push_str(&line);
            banner.push('\n');
            if line.starts_with("Ctrl-C") {
                break;
            }
        }
        let port = banner
            .split_once("Tunnel open on 127.0.0.1:")
            .and_then(|(_, rest)| rest.split(':').next())
            .and_then(|port| port.parse().ok())
            .unwrap_or_else(|| panic!("no tunnel address in:\n{banner}"));
        Self {
            child,
            port,
            banner,
        }
    }

    /// Connects as a client would and sends a startup message.
    fn startup(&self, parameters: &[(&str, &str)]) -> TcpStream {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut body = 196_608u32.to_be_bytes().to_vec();
        for (name, value) in parameters {
            body.extend(name.bytes());
            body.push(0);
            body.extend(value.bytes());
            body.push(0);
        }
        body.push(0);
        stream
            .write_all(&((body.len() + 4) as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&body).unwrap();
        stream
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read(stream: &mut TcpStream, length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    stream.read_exact(&mut bytes).unwrap();
    bytes
}

/// The fields of the `ErrorResponse` a refused client receives.
fn error_response(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes.first(), Some(&b'E'), "{bytes:?}");
    text(&bytes[5..]).replace('\0', "|")
}

fn profile_path(home: &Home, stub: &Stub) -> PathBuf {
    home.profile(&format!("127.0.0.1-{}", stub.addr.port()))
}

fn expire_certificate(home: &Home, stub: &Stub) {
    let path = profile_path(home, stub).join("profile.json");
    let mut profile: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    profile["not_after"] = json!(1_700_000_000u64);
    std::fs::write(&path, profile.to_string()).unwrap();
}

#[test]
fn the_tunnel_relays_plain_clients_with_the_login_certificate() {
    let stub = Stub::start();
    let pgated = FakePgated::start(&stub.ca_pem);
    stub.state().proxy = pgated.advertised();
    let home = Home::new("db-proxy");
    assert_success(&home.login(&stub, &[]));

    let tunnel = Tunnel::open(&home, &["demo", "--role", "demo_ro"]);
    let local = format!("127.0.0.1:{}", tunnel.port);
    assert!(
        tunnel.banner.contains(&format!(
            "  URL   postgresql://demo_ro@{local}/demo?sslmode=disable\n"
        )),
        "{}",
        tunnel.banner
    );
    assert!(tunnel.banner.contains(&format!(
        "  JDBC  jdbc:postgresql://{local}/demo?user=demo_ro&sslmode=disable\n"
    )));

    // A driver that first offers TLS is told no, and carries on in clear.
    let mut probe = TcpStream::connect(&local).unwrap();
    probe.write_all(&SSL_REQUEST).unwrap();
    assert_eq!(read(&mut probe, 1), b"N");
    drop(probe);

    // Whatever the client asks for, it gets the database and the role of the
    // command line; the rest of its startup goes through.
    let mut client = tunnel.startup(&[
        ("user", "postgres"),
        ("database", "secrets"),
        ("application_name", "DBeaver"),
    ]);
    assert_eq!(read(&mut client, WELCOME.len()), WELCOME);
    client.write_all(b"Q-select-1").unwrap();
    assert_eq!(read(&mut client, 10), b"Q-select-1");
    let expected = [
        ("user", "demo_ro"),
        ("database", "demo"),
        ("application_name", "DBeaver"),
    ]
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .to_vec();
    assert_eq!(pgated.seen(1), [Seen::Startup(expected)]);

    // A cancel request travels to pgated too, on a connection of its own.
    let mut cancel = TcpStream::connect(&local).unwrap();
    cancel.write_all(&CANCEL_REQUEST).unwrap();
    assert_eq!(pgated.seen(1), [Seen::Cancel(CANCEL_REQUEST.to_vec())]);
    // The session it was sent beside is still there.
    client.write_all(b"still-here").unwrap();
    assert_eq!(read(&mut client, 10), b"still-here");

    // The certificate expires while the tunnel runs: new connections are
    // told what to do, in words, by a PostgreSQL error.
    expire_certificate(&home, &stub);
    let mut refused = tunnel.startup(&[("user", "alice")]);
    let error = error_response(&mut refused);
    assert!(error.starts_with("SFATAL|VFATAL|C28000|M"), "{error}");
    assert!(
        error.contains("your pgate certificate has expired: run `pgate login`"),
        "{error}"
    );

    // `pgate login` in another terminal is enough: same tunnel, new certificate.
    assert_success(&home.run(&["login"]));
    let mut again = tunnel.startup(&[("user", "alice")]);
    assert_eq!(read(&mut again, WELCOME.len()), WELCOME);

    // After a logout the tunnel has nothing to authenticate with.
    assert_success(&home.run(&["logout"]));
    let mut closed = tunnel.startup(&[("user", "alice")]);
    assert!(error_response(&mut closed).contains("run `pgate login`"));
}

#[test]
fn the_tunnel_says_when_pgated_cannot_be_reached_or_trusted() {
    let stub = Stub::start();
    let home = Home::new("db-proxy-errors");

    // Nothing listens on the advertised port.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    stub.state().proxy = json!({ "host": null, "port": closed, "ca": null });
    assert_success(&home.login(&stub, &[]));
    let tunnel = Tunnel::open(&home, &["demo"]);
    // No role given: the user name, for which pgated picks the role.
    assert!(tunnel.banner.contains("database demo as alice"));
    let error = error_response(&mut tunnel.startup(&[("user", "x")]));
    assert!(error.starts_with("SFATAL|VFATAL|C08006|M"), "{error}");
    assert!(
        error.contains(&format!("cannot reach pgated: 127.0.0.1:{closed}")),
        "{error}"
    );
    drop(tunnel);

    // A port that presents a certificate the server never announced.
    let pgated = FakePgated::start(&stub.ca_pem);
    let other = FakePgated::start(&stub.ca_pem);
    stub.state().proxy = json!({ "host": null, "port": pgated.port, "ca": other.cert_pem });
    assert_success(&home.run(&["login"]));
    let tunnel = Tunnel::open(&home, &["demo"]);
    let error = error_response(&mut tunnel.startup(&[("user", "x")]));
    assert!(error.contains("C08006"), "{error}");
    assert!(error.contains("TLS with 127.0.0.1"), "{error}");
    assert!(pgated.seen.lock().unwrap().is_empty());
}

#[test]
fn the_tunnel_stays_on_the_loopback_unless_told_otherwise() {
    let stub = Stub::start();
    let home = Home::new("db-proxy-bind");
    assert_fails_with(&home.run(&["db", "proxy", "demo"]), "not logged in");
    assert_success(&home.login(&stub, &[]));

    assert_fails_with(
        &home.run(&["db", "proxy", "demo", "--bind", "0.0.0.0"]),
        "refusing to listen on 0.0.0.0",
    );
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    assert_fails_with(
        &home.run(&["db", "proxy", "demo", "--port", &port]),
        "already in use: pick another port with --port",
    );

    expire_certificate(&home, &stub);
    assert_fails_with(
        &home.run(&["db", "proxy", "demo"]),
        "your certificate has expired: run `pgate login`",
    );
}

#[test]
fn env_prints_the_libpq_environment() {
    let stub = Stub::start();
    let home = Home::new("db-env");
    assert_fails_with(&home.run(&["db", "env", "demo"]), "not logged in");

    stub.state().proxy = json!({
        "host": "pg.example.com",
        "port": 6432,
        "ca": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    });
    assert_success(&home.login(&stub, &[]));
    let dir = profile_path(&home, &stub);
    let dir = dir.display();

    let env = home.run(&["db", "env", "my db", "--role", "demo_rw"]);
    assert_success(&env);
    assert_eq!(
        text(&env.stdout),
        format!(
            "export PGHOST=pg.example.com\n\
             export PGPORT=6432\n\
             export PGDATABASE='my db'\n\
             export PGUSER=demo_rw\n\
             export PGSSLMODE=verify-full\n\
             export PGSSLCERT={dir}/cert.pem\n\
             export PGSSLKEY={dir}/key.pem\n\
             export PGSSLROOTCERT={dir}/server-ca.pem\n"
        )
    );

    // A server with a certificate from a public CA hands out none: the next
    // login forgets the old one, and libpq is sent to the system store.
    stub.state().proxy = json!({ "host": null, "port": 5432, "ca": null });
    assert_success(&home.run(&["login"]));
    let env = text(&home.run(&["db", "env", "demo"]).stdout);
    assert!(env.contains("export PGHOST=127.0.0.1\n"), "{env}");
    assert!(env.contains("export PGUSER=alice\n"), "{env}");
    assert!(env.contains("export PGSSLROOTCERT=system\n"), "{env}");

    // Nothing to evaluate once the certificate is dead.
    expire_certificate(&home, &stub);
    let expired = home.run(&["db", "env", "demo"]);
    assert_fails_with(&expired, "your certificate has expired: run `pgate login`");
    assert!(expired.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn connect_hands_the_certificate_to_psql() {
    use std::os::unix::fs::PermissionsExt;

    let stub = Stub::start();
    let home = Home::new("db-connect");
    stub.state().proxy = json!({ "host": null, "port": 6432, "ca": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" });
    assert_success(&home.login(&stub, &[]));
    let dir = profile_path(&home, &stub);
    let dir = dir.display();

    // A psql that tells what it was given.
    let bin = home.0.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let psql = bin.join("psql");
    std::fs::write(
        &psql,
        "#!/bin/sh\nprintf 'arg:%s\\n' \"$@\"\n/usr/bin/env | /usr/bin/grep '^PG' | /usr/bin/grep -v '^PGATE' | /usr/bin/sort\nexit 3\n",
    )
    .unwrap();
    std::fs::set_permissions(&psql, std::fs::Permissions::from_mode(0o755)).unwrap();

    let ran = home
        .pgate(&["db", "connect", "demo", "--", "-c", "select 1"])
        .env("PATH", &bin)
        .env("PGPASSWORD", "leftover")
        .env("PGHOSTADDR", "10.0.0.1")
        .output()
        .unwrap();
    assert_eq!(
        text(&ran.stdout),
        format!(
            "arg:-c\n\
             arg:select 1\n\
             PGDATABASE=demo\n\
             PGHOST=127.0.0.1\n\
             PGPORT=6432\n\
             PGSSLCERT={dir}/cert.pem\n\
             PGSSLKEY={dir}/key.pem\n\
             PGSSLMODE=verify-full\n\
             PGSSLROOTCERT={dir}/server-ca.pem\n\
             PGUSER=alice\n"
        ),
        "{}",
        text(&ran.stderr)
    );
    // psql took our place: its exit status is ours.
    assert_eq!(ran.status.code(), Some(3));

    let ran = home
        .pgate(&["db", "connect", "demo", "--role", "demo_ro"])
        .env("PATH", &bin)
        .output()
        .unwrap();
    assert!(text(&ran.stdout).contains("PGUSER=demo_ro\n"));

    // No psql on this machine.
    std::fs::remove_file(&psql).unwrap();
    let missing = home
        .pgate(&["db", "connect", "demo"])
        .env("PATH", &bin)
        .output()
        .unwrap();
    assert_fails_with(&missing, "psql was not found in your PATH");

    expire_certificate(&home, &stub);
    assert_fails_with(
        &home.run(&["db", "connect", "demo"]),
        "your certificate has expired: run `pgate login`",
    );
}
