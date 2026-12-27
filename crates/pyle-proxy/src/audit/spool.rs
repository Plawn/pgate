//! Single-owner local outbox. Only complete, synced batches are eligible for
//! delivery. The filename survives retries, including a lost INSERT reply.
use super::{Audit, AuditEvent, BATCH, METRICS, StoreError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_BATCH: u64 = 16 * 1024 * 1024;

// Do not treat ENOSPC from the filesystem as an oversized message.
// Physical exhaustion is transient even with an empty outbox.
#[derive(Debug, thiserror::Error)]
#[error("audit spool quota exceeded")]
struct QuotaExceeded;

fn exceeded_quota(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<QuotaExceeded>())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub directory: PathBuf,
    pub max_bytes: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch<'a> {
    version: u8,
    events: std::borrow::Cow<'a, [AuditEvent]>,
}

pub(super) struct Spool {
    _lock: File,
    dir: PathBuf,
    limit: u64,
    files: BTreeMap<String, u64>,
    used: u64,
    sequence: u64,
}

fn private_file(path: &Path, unique: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .write(true)
        .create(true)
        .create_new(unique)
        .open(path)
}

fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    Ok(())
}

impl Spool {
    pub(super) fn open(settings: &Settings) -> io::Result<Self> {
        let dir = &settings.directory;
        let meta = dir.symlink_metadata()?;
        if !meta.is_dir() || !(4096..=i64::MAX as u64).contains(&settings.max_bytes) {
            return Err(io::Error::other(
                "expected an audit spool directory and at least 4096 bytes",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(io::Error::other("audit spool must be private (chmod 700)"));
            }
        }
        let lock = private_file(&dir.join(".pyle-lock"), false)?;
        lock.try_lock()
            .map_err(|_| io::Error::other("cannot lock audit spool"))?;
        let mut spool = Self {
            _lock: lock,
            dir: dir.clone(),
            limit: settings.max_bytes,
            files: BTreeMap::new(),
            used: 0,
            sequence: 0,
        };
        for file in fs::read_dir(dir)? {
            let path = file?.path();
            if path.extension().is_none_or(|ext| ext != "batch") {
                continue;
            }
            let key = path
                .file_stem()
                .and_then(|v| v.to_str())
                .unwrap_or_default();
            let (index, nonce) = key
                .split_once('-')
                .ok_or_else(|| io::Error::other("invalid audit filename"))?;
            let meta = path.symlink_metadata()?;
            if !meta.is_file()
                || meta.len() > MAX_BATCH
                || index.len() != 20
                || nonce.len() != 32
                || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(io::Error::other("invalid audit batch"));
            }
            let seq: u64 = index.parse().map_err(io::Error::other)?;
            spool.sequence = spool.sequence.max(seq);
            spool.used = spool
                .used
                .checked_add(meta.len())
                .ok_or_else(|| io::Error::other("spool too large"))?;
            spool.files.insert(key.to_owned(), meta.len());
        }
        // The staging file was never committed. Do not treat it as a valid batch.
        match fs::remove_file(dir.join(".pyle-staging")) {
            Ok(()) => {
                METRICS.audit_spool_errors.inc();
                tracing::warn!("discarding an interrupted audit staging write");
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        spool.measure();
        Ok(spool)
    }

    fn measure(&self) {
        METRICS
            .audit_spool_bytes
            .set(self.used.min(i64::MAX as u64) as i64);
        METRICS.audit_spool_batches.set(self.files.len() as i64);
        if self.files.is_empty() {
            METRICS.audit_spool_lag.set(0);
        }
    }

    pub(super) fn append(&mut self, events: &[AuditEvent]) -> io::Result<()> {
        let data = serde_json::to_vec(&Batch {
            version: 1,
            events: events.into(),
        })?;
        let size = data.len() as u64;
        if size > MAX_BATCH || size > self.limit.saturating_sub(self.used) {
            METRICS.audit_spool_full.inc();
            return Err(io::Error::new(io::ErrorKind::StorageFull, QuotaExceeded));
        }
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| io::Error::other("no entropy for audit id"))?;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("audit sequence exhausted"))?;
        let key = format!("{:020}-{:032x}", self.sequence, u128::from_be_bytes(nonce));
        let tmp = self.dir.join(".pyle-staging");
        let mut file = private_file(&tmp, true)?;
        let result = (|| {
            file.write_all(&data)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, self.dir.join(format!("{key}.batch")))
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(tmp);
            return Err(e);
        }
        self.files.insert(key, size);
        self.used += size;
        self.measure();
        Ok(())
    }

    pub(super) fn front(&self) -> io::Result<Option<(String, Vec<AuditEvent>)>> {
        let Some((id, size)) = self.files.first_key_value() else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        File::open(self.dir.join(format!("{id}.batch")))?
            .take(MAX_BATCH + 1)
            .read_to_end(&mut bytes)?;
        let batch: Batch<'_> = serde_json::from_slice(&bytes)?;
        if *size != bytes.len() as u64
            || batch.version != 1
            || batch.events.is_empty()
            || batch.events.len() > BATCH
        {
            return Err(io::Error::other("invalid audit envelope"));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        METRICS
            .audit_spool_lag
            .set((now.saturating_sub(batch.events[0].at_ms) / 1000) as i64);
        Ok(Some((id.clone(), batch.events.into_owned())))
    }

    pub(super) fn ack(&mut self, key: &str) -> io::Result<()> {
        fs::remove_file(self.dir.join(format!("{key}.batch")))?;
        if let Some(size) = self.files.remove(key) {
            self.used -= size;
        }
        self.measure();
        sync_directory(&self.dir)
    }
}

impl Audit {
    async fn disk<T: Send + 'static>(
        &self,
        action: impl FnOnce(&Self, &mut Spool) -> io::Result<T> + Send + 'static,
    ) -> Result<T, StoreError> {
        let audit = self.clone();
        let result = tokio::task::spawn_blocking(move || {
            let spool = audit
                .inner
                .spool
                .as_ref()
                .ok_or_else(|| io::Error::other("missing spool"))?;
            let mut queue = spool.lock().unwrap_or_else(|e| e.into_inner());
            action(&audit, &mut queue)
        })
        .await
        .map_err(io::Error::other)?;
        if result.is_err() {
            METRICS.audit_spool_errors.inc();
        }
        Ok(result?)
    }

    pub(super) async fn deliver(&self) -> Result<(), StoreError> {
        // Stage before polling the database, including during an outage. Only
        // take a finite snapshot so a continuous producer cannot starve delivery.
        let staged = self
            .disk(|audit, queue| {
                let pending = audit.take_pending();
                let mut offset = 0;
                while offset < pending.len() {
                    let mut n = BATCH.min(pending.len() - offset);
                    loop {
                        match queue.append(&pending[offset..offset + n]) {
                            Ok(()) => {
                                offset += n;
                                break;
                            }
                            Err(e) if exceeded_quota(&e) && n > 1 => n /= 2,
                            Err(e) if exceeded_quota(&e) && queue.used == 0 && n == 1 => {
                                // A single event larger than the entire quota cannot
                                // ever be staged. Report it and let later rows through.
                                METRICS.audit_dropped.inc();
                                tracing::error!(
                                    "one audit event exceeded the entire spool capacity"
                                );
                                offset += 1;
                                break;
                            }
                            Err(e) => {
                                audit.requeue_failed(pending.into_iter().skip(offset));
                                if offset != 0 {
                                    sync_directory(&queue.dir)?;
                                }
                                return Err(e);
                            }
                        }
                    }
                }
                if !pending.is_empty() {
                    sync_directory(&queue.dir)?;
                }
                Ok(())
            })
            .await;
        // A full volume must not prevent draining the existing files.
        while let Some((id, batch)) = self.disk(|_, queue| queue.front()).await? {
            self.inner.store.audit_deliver(&batch, Some(&id)).await?;
            self.disk(move |_, queue| queue.ack(&id)).await?;
        }
        staged
    }

    pub(super) fn enable_spool(&mut self, config: &Settings) -> Result<(), String> {
        let inner = std::sync::Arc::get_mut(&mut self.inner).ok_or("audit already shared")?;
        if !inner.persisted {
            return Err("audit.spool requires audit.store and PostgreSQL state storage".into());
        }
        inner.spool = Some(Mutex::new(
            Spool::open(config).map_err(|e| format!("audit.spool: {e}"))?,
        ));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn full_disk_does_not_make_an_event_undeliverable() {
        assert!(!exceeded_quota(&io::ErrorKind::StorageFull.into()));
        assert!(exceeded_quota(&io::Error::new(
            io::ErrorKind::StorageFull,
            QuotaExceeded
        )));
    }
}
