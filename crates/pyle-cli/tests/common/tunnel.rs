//! A stand-in for the PostgreSQL port of pyled that demands a certificate
//! of the user CA, and a running `pyle db proxy`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{NamedGroup, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};

use super::*;

pub const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];
pub const CANCEL_REQUEST: [u8; 16] = [0, 0, 0, 16, 4, 210, 22, 46, 0, 0, 0, 7, 1, 2, 3, 4];
/// `AuthenticationOk`, then `ReadyForQuery`.
pub const WELCOME: &[u8] = b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I";

#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    Startup(Vec<(String, String)>),
    Cancel(Vec<u8>),
}

/// What the tunnel must reach: TLS after an `SSLRequest`, a client
/// certificate signed by the user CA, then PostgreSQL. Greets every startup
/// and echoes what follows, or refuses it ([`FakePyled::refuse`]).
pub struct FakePyled {
    pub port: u16,
    pub client_certs: Arc<Mutex<Vec<Vec<u8>>>>,
    pub cert_pem: String,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    /// The key exchange of each TLS connection, in the order they came.
    pub key_exchanges: Arc<Mutex<Vec<NamedGroup>>>,
    /// What a startup is answered: [`WELCOME`], or an `ErrorResponse`.
    pub greeting: Arc<Mutex<Vec<u8>>>,
}

impl FakePyled {
    pub fn start(user_ca_pem: &str) -> Self {
        let cert =
            rcgen::generate_simple_self_signed(["127.0.0.1".to_owned(), "localhost".to_owned()])
                .unwrap();
        let cert_pem = cert.cert.pem();
        let mut roots = RootCertStore::empty();
        for ca in CertificateDer::pem_slice_iter(user_ca_pem.as_bytes()) {
            roots.add(ca.unwrap()).unwrap();
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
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
        let greeting = Arc::new(Mutex::new(WELCOME.to_vec()));
        let key_exchanges = Arc::new(Mutex::new(Vec::new()));
        let client_certs = Arc::new(Mutex::new(Vec::new()));
        let certs = client_certs.clone();
        let (record, greet, groups) = (seen.clone(), greeting.clone(), key_exchanges.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (config, record, groups) = (config.clone(), record.clone(), groups.clone());
                let certs = certs.clone();
                let greeting = greet.lock().unwrap().clone();
                std::thread::spawn(move || {
                    let _ = Self::serve(stream, config, &record, &groups, &greeting, &certs);
                });
            }
        });
        Self {
            port,
            cert_pem,
            seen,
            key_exchanges,
            client_certs,
            greeting,
        }
    }

    /// From now on, startups are refused as pyled refuses them: FATAL,
    /// with a SQLSTATE, a message and maybe a hint.
    pub fn refuse(&self, code: &str, message: &str, hint: Option<&str>) {
        let mut fields = Vec::new();
        let hint = hint.map(|hint| ('H', hint));
        let all = [('S', "FATAL"), ('V', "FATAL"), ('C', code), ('M', message)];
        for (tag, value) in all.into_iter().chain(hint) {
            fields.push(tag as u8);
            fields.extend(value.bytes());
            fields.push(0);
        }
        fields.push(0);
        let mut message = vec![b'E'];
        message.extend(((fields.len() + 4) as u32).to_be_bytes());
        message.extend(fields);
        *self.greeting.lock().unwrap() = message;
    }

    pub fn serve(
        mut tcp: TcpStream,
        config: Arc<ServerConfig>,
        seen: &Mutex<Vec<Seen>>,
        key_exchanges: &Mutex<Vec<NamedGroup>>,
        greeting: &[u8],
        certs: &Mutex<Vec<Vec<u8>>>,
    ) -> std::io::Result<()> {
        let mut request = [0u8; 8];
        tcp.read_exact(&mut request)?;
        assert_eq!(request, SSL_REQUEST, "the tunnel must ask for TLS first");
        tcp.write_all(b"S")?;
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), tcp);

        let mut length = [0u8; 4];
        tls.read_exact(&mut length)?;
        certs
            .lock()
            .unwrap()
            .push(tls.conn.peer_certificates().unwrap()[0].to_vec());
        if let Some(group) = tls.conn.negotiated_key_exchange_group() {
            key_exchanges.lock().unwrap().push(group.name());
        }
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

        tls.write_all(greeting)?;
        if greeting.first() == Some(&b'E') {
            tls.flush()?;
            return Ok(());
        }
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
    pub fn advertised(&self) -> Value {
        json!({ "host": null, "port": self.port, "ca": self.cert_pem })
    }

    /// Waits for the `count`-th thing the port saw.
    pub fn seen(&self, count: usize) -> Vec<Seen> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut seen = self.seen.lock().unwrap();
            if seen.len() >= count {
                return std::mem::take(&mut *seen);
            }
            drop(seen);
            assert!(Instant::now() < deadline, "pyled saw nothing");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// A running `pyle db proxy`, stopped at the end of the test.
pub struct Tunnel {
    pub child: Child,
    pub port: u16,
    pub banner: String,
}

impl Tunnel {
    pub fn open(home: &Home, args: &[&str]) -> Self {
        let mut command = vec!["db", "proxy", "--password-stdout"];
        command.extend(args);
        command.extend(["--port", "0"]);
        let mut child = home
            .pyle(&command)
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
    pub fn startup(&self, parameters: &[(&str, &str)]) -> TcpStream {
        let password = self
            .banner
            .lines()
            .find_map(|s| s.strip_prefix("Local password: "))
            .unwrap();
        self.authenticate(parameters, password)
    }

    pub fn authenticate(&self, parameters: &[(&str, &str)], password: &str) -> TcpStream {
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
        assert_eq!(read(&mut stream, 9), b"R\0\0\0\x08\0\0\0\x03");
        stream.write_all(b"p").unwrap();
        stream
            .write_all(&((password.len() + 5) as u32).to_be_bytes())
            .unwrap();
        stream.write_all(password.as_bytes()).unwrap();
        stream.write_all(&[0]).unwrap();
        stream
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn read(stream: &mut TcpStream, length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    stream.read_exact(&mut bytes).unwrap();
    bytes
}

/// The fields of the `ErrorResponse` a refused client receives.
pub fn error_response(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes.first(), Some(&b'E'), "{bytes:?}");
    text(&bytes[5..]).replace('\0', "|")
}

pub fn profile_path(home: &Home, stub: &Stub) -> PathBuf {
    home.profile(&format!("127.0.0.1-{}", stub.addr.port()))
}

pub fn expire_certificate(home: &Home, stub: &Stub) {
    let path = profile_path(home, stub).join("profile.json");
    let mut profile: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    profile["not_after"] = json!(1_700_000_000u64);
    std::fs::write(&path, profile.to_string()).unwrap();
}
