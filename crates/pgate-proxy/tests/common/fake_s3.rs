//! A stand-in for the archive of recordings: the three calls of the S3 API
//! `pgated` makes, over plain HTTP, keeping what it is given in memory.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use aws_credential_types::Credentials;
use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use pgate_common::recording::RecordingLine;
use pgate_proxy::aws::AwsIdentity;
use pgate_proxy::config::RecordingSettings;
use pgate_proxy::recording::{Archive, Recordings};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

pub const BUCKET: &str = "recordings";
/// Keys a listing answers at once: a recording of three segments is read in
/// two pages.
const PAGE: usize = 2;

/// One object, with the headers it was written with.
#[derive(Clone)]
pub struct Object {
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

impl Object {
    pub fn header(&self, name: &str) -> Option<&str> {
        let found = self.headers.iter().find(|(header, _)| header == name);
        found.map(|(_, value)| value.as_str())
    }

    /// The lines of a segment.
    pub fn lines(&self) -> Vec<RecordingLine> {
        let mut text = String::new();
        MultiGzDecoder::new(self.body.as_slice())
            .read_to_string(&mut text)
            .unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

#[derive(Default)]
struct State {
    objects: Mutex<BTreeMap<String, Object>>,
    refusing: AtomicBool,
}

#[derive(Clone)]
pub struct FakeS3 {
    pub addr: SocketAddr,
    state: Arc<State>,
}

impl FakeS3 {
    /// Needs the runtime of the test, not to be awaited: a bean override is
    /// not `async`.
    pub fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(State::default());
        let served = state.clone();
        tokio::spawn(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, served.clone()));
            }
        });
        Self { addr, state }
    }

    /// The archive `pgated` holds when its settings point here.
    pub fn recordings(&self, change: impl FnOnce(&mut RecordingSettings)) -> Recordings {
        let mut settings = RecordingSettings {
            endpoint: Some(format!("http://{}", self.addr)),
            prefix: "pgate/".into(),
            ..RecordingSettings::default()
        };
        change(&mut settings);
        let credentials = Credentials::new("AKIDEXAMPLE", "secret", None, None, "test");
        let identity = AwsIdentity::new(credentials, None);
        let archive = Archive::new(BUCKET, &settings, &identity).unwrap();
        Recordings::new(archive, &settings)
    }

    /// From now on every call is refused (or served again).
    pub fn refuse(&self, refusing: bool) {
        self.state.refusing.store(refusing, Ordering::Relaxed);
    }

    /// What the bucket holds, by key.
    pub fn objects(&self) -> BTreeMap<String, Object> {
        self.state.objects.lock().unwrap().clone()
    }

    /// Puts a segment in the bucket, the way `pgated` writes one.
    pub fn store(&self, key: &str, lines: &[RecordingLine]) {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        for line in lines {
            gzip.write_all(&serde_json::to_vec(line).unwrap()).unwrap();
            gzip.write_all(b"\n").unwrap();
        }
        self.store_raw(key, gzip.finish().unwrap());
    }

    pub fn store_raw(&self, key: &str, body: Vec<u8>) {
        let object = Object {
            body,
            headers: Vec::new(),
        };
        let mut objects = self.state.objects.lock().unwrap();
        objects.insert(key.to_owned(), object);
    }
}

/// One connection: requests one after the other, until the peer leaves.
async fn serve(stream: TcpStream, state: Arc<State>) {
    let mut stream = BufReader::new(stream);
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let mut parts = line.split_whitespace();
        let (method, target) = (parts.next().unwrap(), parts.next().unwrap());
        let mut headers = Vec::new();
        loop {
            let mut header = String::new();
            stream.read_line(&mut header).await.unwrap();
            let Some((name, value)) = header.trim_end().split_once(':') else {
                break;
            };
            headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
        let length = headers
            .iter()
            .find(|(name, _)| name == "content-length")
            .map_or(0, |(_, value)| value.parse().unwrap());
        let mut body = vec![0u8; length];
        stream.read_exact(&mut body).await.unwrap();

        let (status, answer) = answer(&state, method, target, headers, body);
        let head = format!(
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\n\r\n",
            answer.len()
        );
        let stream = stream.get_mut();
        if stream.write_all(head.as_bytes()).await.is_err()
            || stream.write_all(&answer).await.is_err()
        {
            return;
        }
    }
}

fn answer(
    state: &State,
    method: &str,
    target: &str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> (&'static str, Vec<u8>) {
    let refusal = |status, code: &str| {
        let xml = format!("<Error><Code>{code}</Code><Message>not here</Message></Error>");
        (status, xml.into_bytes())
    };
    // Every request is signed, and names the bucket in its path.
    let signed = headers
        .iter()
        .any(|(name, value)| name == "authorization" && value.starts_with("AWS4-HMAC-SHA256 "));
    let Some(target) = target.strip_prefix(&format!("/{BUCKET}")) else {
        return refusal("404 Not Found", "NoSuchBucket");
    };
    if !signed || state.refusing.load(Ordering::Relaxed) {
        return refusal("403 Forbidden", "AccessDenied");
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut objects = state.objects.lock().unwrap();
    match (method, path.strip_prefix('/')) {
        ("PUT", Some(key)) => {
            objects.insert(key.to_owned(), Object { body, headers });
            ("200 OK", Vec::new())
        }
        ("GET", Some(key)) if !key.is_empty() => match objects.get(key) {
            Some(object) => ("200 OK", object.body.clone()),
            None => refusal("404 Not Found", "NoSuchKey"),
        },
        ("GET", _) if query.starts_with("object-lock") => (
            "200 OK",
            b"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>\
              </ObjectLockConfiguration>"
                .to_vec(),
        ),
        ("GET", _) => {
            let value = |name: &str| {
                let mut found = query.split('&').filter_map(|pair| pair.split_once('='));
                let found = found.find(|(key, _)| *key == name);
                found.map(|(_, value)| value.replace("%2F", "/"))
            };
            let prefix = value("prefix").unwrap_or_default();
            let after = value("continuation-token").unwrap_or_default();
            let mut keys = objects
                .keys()
                .filter(|key| key.starts_with(&prefix) && **key > after);
            let page: Vec<&String> = keys.by_ref().take(PAGE).collect();
            let mut xml = "<ListBucketResult>".to_owned();
            for key in &page {
                xml.push_str(&format!("<Contents><Key>{key}</Key></Contents>"));
            }
            match (keys.next(), page.last()) {
                (Some(_), Some(last)) => xml.push_str(&format!(
                    "<IsTruncated>true</IsTruncated>\
                     <NextContinuationToken>{last}</NextContinuationToken>"
                )),
                _ => xml.push_str("<IsTruncated>false</IsTruncated>"),
            }
            xml.push_str("</ListBucketResult>");
            ("200 OK", xml.into_bytes())
        }
        _ => refusal("405 Method Not Allowed", "MethodNotAllowed"),
    }
}
