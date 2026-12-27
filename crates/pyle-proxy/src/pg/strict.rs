//! Optional, synchronous-before-forwarding PostgreSQL audit. Only the strict
//! path buffers frontend frames. No result rows, Bind values or COPY data in receipts.
use base64::{Engine, engine::general_purpose::STANDARD};
use pyle_audit::{Destination, Event, Journal};
use serde::Deserialize;
use std::{io, num::NonZeroU64, path::PathBuf};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub directory: PathBuf,
    pub signing_key_file: PathBuf,
    pub max_session_bytes: NonZeroU64,
}

impl Settings {
    pub fn load(&self) -> Result<Destination, String> {
        Destination::load(
            &self.directory,
            &self.signing_key_file,
            self.max_session_bytes.get(),
        )
        .map_err(|e| format!("strict_audit: {e}"))
    }
}

pub async fn start(dest: Destination, id: String, open: Event) -> io::Result<Journal> {
    tokio::task::spawn_blocking(move || dest.start(&id, open)).await?
}

pub async fn close(mut journal: Journal, reason: &'static str) -> io::Result<()> {
    tokio::task::spawn_blocking(move || {
        journal.append(Event::Close {
            reason: reason.into(),
        })
    })
    .await?
}

// A cancelled/failed write leaves the journal incomplete. Never sign a clean
// end marker over an uncertain prefix, or retry a partial write in-place.
async fn persist(slot: &mut Option<Journal>, event: Event) -> io::Result<()> {
    let mut journal = slot
        .take()
        .ok_or_else(|| io::Error::other("missing audit writer"))?;
    let result = tokio::task::spawn_blocking(move || {
        journal.append(event)?;
        Ok::<_, io::Error>(journal)
    })
    .await?;
    match result {
        Ok(journal) => {
            *slot = Some(journal);
            Ok(())
        }
        Err(error) => {
            tracing::error!(target:"pyle::audit",event="strict_audit_failed",%error,"frontend frame refused");
            Err(error)
        }
    }
}

pub(crate) async fn forward(
    input: &mut (impl AsyncRead + Unpin),
    output: &mut (impl AsyncWrite + Unpin),
    journal: &mut Option<Journal>,
    guard: Option<&super::operation::Guard<'_>>,
    mut sent: impl FnMut(&[u8]),
) -> io::Result<()> {
    const MAX_BODY: usize = 1024 * 1024;
    let mut frame = vec![0; 5];
    loop {
        frame.truncate(5);
        if input.read(&mut frame[..1]).await? == 0 {
            return Ok(());
        }
        input.read_exact(&mut frame[1..]).await?;
        let length = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
        if !(4..=MAX_BODY + 4).contains(&(length as usize)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "strict audit frame limit",
            ));
        }
        frame.resize(length as usize + 1, 0);
        input.read_exact(&mut frame[5..]).await?;
        let sql_digest = matches!(frame[0], b'Q' | b'P').then(|| {
            let digest = ring::digest::digest(&ring::digest::SHA256, &frame[5..]);
            STANDARD.encode(digest.as_ref())
        });
        persist(
            journal,
            Event::Frame {
                tag: frame[0],
                bytes: length + 1,
                sql_digest,
            },
        )
        .await?;
        if guard.is_some_and(|g| !g.permits(&frame)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "operation denied",
            ));
        }
        output.write_all(&frame).await?;
        output.flush().await?;
        sent(&frame);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{rand::SystemRandom, signature::Ed25519KeyPair};

    #[tokio::test]
    async fn journal_full_stops_forwarding_before_the_unlogged_message() {
        let dir = tempfile::tempdir().unwrap();
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let path = dir.path().join("signing");
        std::fs::write(&path, key.as_ref()).unwrap();
        let dest = Destination::load(dir.path(), &path, 4096).unwrap();
        let mut slot = Some(
            dest.start(
                "one",
                Event::Open {
                    subject: "s".into(),
                    database: "db".into(),
                    role: "ro".into(),
                    device: None,
                    request: None,
                },
            )
            .unwrap(),
        );
        let sql = b"Q\0\0\0\x0dselect 1\0";
        let data = sql.repeat(32);
        let mut out = Vec::new();
        let err = forward(&mut data.as_slice(), &mut out, &mut slot, None, |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("byte limit"));
        assert!(slot.is_none());
        let text = std::fs::read_to_string(dir.path().join("one.audit")).unwrap();
        assert!(!text.contains("select 1"));
        assert!(!out.is_empty() && out.len() < data.len());
        assert_eq!(out, sql.repeat(text.lines().count() - 1));
    }
}
