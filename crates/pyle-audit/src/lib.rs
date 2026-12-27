#![deny(missing_debug_implementations)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::print_stdout, clippy::print_stderr)
)]
//! Append-only signed receipts for one session. Each signed JSON payload binds
//! the previous signature, session id, sequence number and event. A complete
//! file must have both an opening and a closing receipt.
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
mod report;
pub use report::{attest, check_report};

const MAX_LINE: u64 = 128 * 1024;
const SCHEMA: &str = "pyle.audit.pg.v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: String,
    session: String,
    sequence: u64,
    previous: String,
    time_ms: u64,
    event: Event,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    Open {
        subject: String,
        database: String,
        role: String,
        device: Option<String>,
        request: Option<String>,
    },
    Frame {
        tag: u8,
        bytes: u32,
        sql_digest: Option<String>,
    },
    Close {
        reason: String,
    },
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Clone)]
pub struct Destination {
    directory: PathBuf,
    key: Arc<Ed25519KeyPair>,
    limit: u64,
}

// Omit the signing material, including the underlying provider's Debug output.
impl std::fmt::Debug for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Destination")
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl Destination {
    /// Use a directory reserved for a single instance. Never append to an old session.
    pub fn load(directory: &Path, key_file: &Path, limit: u64) -> io::Result<Self> {
        if !fs::symlink_metadata(directory)?.is_dir() || limit < 4096 {
            return Err(invalid(
                "expected a journal directory and a limit of at least 4096 bytes",
            ));
        }
        let raw = Zeroizing::new(fs::read(key_file)?);
        let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&raw)
            .map_err(|_| invalid("expected an Ed25519 PKCS#8 DER signing key"))?;
        Ok(Self {
            directory: directory.into(),
            key: Arc::new(key),
            limit,
        })
    }

    pub fn start(&self, session: &str, event: Event) -> io::Result<Journal> {
        if session.is_empty()
            || !session
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            || !matches!(event, Event::Open { .. })
        {
            return Err(invalid("invalid session or opening event"));
        }
        let path = self.directory.join(format!("{session}.audit"));
        let mut options = File::options();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut log = Journal {
            file: options.open(&path)?,
            key: self.key.clone(),
            session: session.into(),
            sequence: 0,
            previous: String::new(),
            remaining: self.limit,
        };
        log.append(event)?;
        #[cfg(unix)]
        File::open(&self.directory)?.sync_all()?;
        Ok(log)
    }
}

pub struct Journal {
    file: File,
    key: Arc<Ed25519KeyPair>,
    session: String,
    sequence: u64,
    previous: String,
    remaining: u64,
}
// Omit the signing material, including the underlying provider's Debug output.
impl std::fmt::Debug for Journal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Journal")
            .field("session", &self.session)
            .field("sequence", &self.sequence)
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}

impl Journal {
    /// The caller must abandon the session on any I/O failure.
    pub fn append(&mut self, event: Event) -> io::Result<()> {
        let receipt = Receipt {
            schema: SCHEMA.to_owned(),
            session: self.session.clone(),
            sequence: self.sequence,
            previous: self.previous.clone(),
            time_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_millis() as u64,
            event,
        };
        let payload = serde_json::to_string(&receipt)?;
        let signature = STANDARD.encode(self.key.sign(payload.as_bytes()).as_ref());
        let line = format!("{signature} {payload}\n");
        let length = line.len() as u64;
        if length > MAX_LINE || length > self.remaining {
            return Err(io::Error::other("audit journal byte limit exceeded"));
        }
        self.file.write_all(line.as_bytes())?;
        self.file.sync_all()?;
        self.previous = signature;
        self.sequence += 1;
        self.remaining -= length;
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub session: String,
    pub frames: u64,
    pub sha256: String,
}

/// Verify the original bytes with a separately provisioned raw Ed25519 public key.
pub fn verify(path: &Path, public_key: &str) -> io::Result<Summary> {
    let key = STANDARD
        .decode(public_key)
        .map_err(|_| invalid("expected a base64 public key"))?;
    let verifier = UnparsedPublicKey::new(&ED25519, key);
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut input = BufReader::new(File::open(path)?);
    let mut previous = String::new();
    let mut session = String::new();
    let mut sequence = 0;
    let mut closed = false;
    let mut line = String::new();
    loop {
        line.clear();
        if input.by_ref().take(MAX_LINE + 1).read_line(&mut line)? == 0 {
            break;
        }
        if closed || line.len() as u64 > MAX_LINE || !line.ends_with('\n') {
            return Err(invalid("unexpected trailing data or incomplete receipt"));
        }
        digest.update(line.as_bytes());
        let (signature, payload) = line
            .trim_end_matches('\n')
            .split_once(' ')
            .ok_or_else(|| invalid("missing signature"))?;
        let bytes = STANDARD
            .decode(signature)
            .map_err(|_| invalid("invalid signature encoding"))?;
        verifier
            .verify(payload.as_bytes(), &bytes)
            .map_err(|_| invalid("audit signature failed"))?;
        let record: Receipt = serde_json::from_str(payload)?;
        if record.schema != SCHEMA || record.sequence != sequence || record.previous != previous {
            return Err(invalid("invalid schema, sequence or chain"));
        }
        if sequence == 0 {
            if !matches!(record.event, Event::Open { .. }) {
                return Err(invalid("missing opening receipt"));
            }
            session = record.session;
        } else {
            if record.session != session || matches!(record.event, Event::Open { .. }) {
                return Err(invalid("session mismatch"));
            }
            closed = matches!(record.event, Event::Close { .. });
        }
        previous = signature.to_owned();
        sequence += 1;
    }
    if !closed {
        return Err(invalid("incomplete audit journal: no closing receipt"));
    }
    Ok(Summary {
        session,
        frames: sequence - 2,
        sha256: STANDARD.encode(digest.finish().as_ref()),
    })
}

#[cfg(test)]
mod tests;
