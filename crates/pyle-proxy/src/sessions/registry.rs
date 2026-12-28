//! In-memory registry of sessions on this instance, synchronized with the state store.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use pyle_common::api::SessionInfo;
use pyle_common::{GroupName, SessionId, Username};
use tokio::sync::watch;

use super::{CloseReason, KillOutcome, NewSession, OpenSession, random_id};
use crate::store::{Store, StoreError};

#[derive(Clone, Default)]
pub struct Sessions {
    inner: Arc<Inner>,
}

struct Inner {
    store: Store,
    /// Names this process in the store; new at every boot.
    instance: String,
    open: Mutex<Registry>,
    /// Serializes `sync_store` calls on this instance.
    syncing: tokio::sync::Mutex<()>,
}

#[derive(Default)]
pub(super) struct Registry {
    pub(super) sessions: HashMap<SessionId, Entry>,
    /// Monotonic counter for sessions opened on this instance.
    next_seq: u64,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            store: Store::memory(),
            instance: random_id(4),
            open: Mutex::default(),
            syncing: tokio::sync::Mutex::default(),
        }
    }
}

pub(super) struct Entry {
    pub(super) info: SessionInfo,
    pub(super) seq: u64,
    pub(super) granted_by: Vec<GroupName>,
    pub(super) cert_issued_at: u64,
    pub(super) close: watch::Sender<Option<CloseReason>>,
}

impl Sessions {
    pub fn new(store: Store) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                instance: random_id(4),
                open: Mutex::default(),
                syncing: tokio::sync::Mutex::default(),
            }),
        }
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, Registry> {
        self.inner.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn store(&self) -> &Store {
        &self.inner.store
    }

    pub(super) fn remove_local(&self, id: &SessionId) {
        self.lock().sessions.remove(id);
    }

    pub(crate) fn close_device(&self, device: &str, author: Option<Username>) -> usize {
        self.local()
            .into_iter()
            .filter(|s| {
                s.device_id.as_deref() == Some(device)
                    && self.close(
                        s.id.as_str(),
                        CloseReason::Killed {
                            author: author.clone(),
                        },
                    )
            })
            .count()
    }

    pub(crate) async fn close_revoked_devices(&self) -> Result<(), StoreError> {
        if !self.store().devices.enabled() {
            return Ok(());
        }
        let active = self.local();
        let ids: std::collections::BTreeSet<_> = active
            .iter()
            .filter_map(|s| s.device_id.as_deref())
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        let approved = self
            .store()
            .approved_devices(&ids.into_iter().collect::<Vec<_>>())
            .await?
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        for s in active {
            if s.device_id
                .as_ref()
                .is_some_and(|id| !approved.contains(id.as_str()))
            {
                self.close(s.id.as_str(), CloseReason::Killed { author: None });
            }
        }
        Ok(())
    }

    pub fn instance(&self) -> &str {
        &self.inner.instance
    }

    /// Registers a session. From now on it can be closed from the outside.
    pub async fn open(&self, new: NewSession) -> OpenSession {
        let info = SessionInfo {
            resource_kind: new.resource_kind,
            device_id: new.device_id,
            engine: new.engine,
            protocol: new.protocol,
            id: SessionId::new(random_id(6)).expect("a hexadecimal id is a valid name"),
            sub: new.sub,
            username: new.username,
            database: new.database,
            role: new.role,
            client_addr: new.client_addr,
            started_at: new.started_at,
            expires_at: new.expires_at,
            instance: self.inner.instance.clone(),
            application_name: new.application_name,
        };
        let (close, closed) = watch::channel(None);
        let id = info.id.clone();
        let seq = {
            let mut registry = self.lock();
            registry.next_seq = registry.next_seq.saturating_add(1);
            let seq = registry.next_seq;
            registry.sessions.insert(
                id.clone(),
                Entry {
                    info: info.clone(),
                    seq,
                    granted_by: new.granted_by,
                    cert_issued_at: new.cert_issued_at,
                    close,
                },
            );
            seq
        };
        let session = OpenSession {
            id,
            sessions: self.clone(),
            closed,
        };
        if self.inner.store.is_shared()
            && let Err(error) = self.inner.store.session_opened(&info, seq).await
        {
            // The session is real whether or not the store heard of it; the
            // next synchronization writes the row.
            tracing::warn!(%error, session = %info.id, "cannot record the session in the store");
        }
        session
    }

    /// The sessions of this instance, oldest first.
    pub fn local(&self) -> Vec<SessionInfo> {
        let mut sessions: Vec<SessionInfo> = self
            .lock()
            .sessions
            .values()
            .map(|entry| entry.info.clone())
            .collect();
        sessions.sort_by(|a, b| (a.started_at, &a.id).cmp(&(b.started_at, &b.id)));
        sessions
    }

    /// Whether `id` is currently held on this instance.
    pub fn contains_local(&self, id: &str) -> bool {
        self.lock().sessions.contains_key(id)
    }

    /// Snapshot of local sessions with their sequence numbers and the watermark
    /// taken under the same lock acquisition.
    pub(crate) fn local_snapshot(&self) -> (Vec<(SessionInfo, u64)>, u64) {
        let registry = self.lock();
        let mut sessions: Vec<(SessionInfo, u64)> = registry
            .sessions
            .values()
            .map(|entry| (entry.info.clone(), entry.seq))
            .collect();
        sessions.sort_by(|(a, _), (b, _)| (a.started_at, &a.id).cmp(&(b.started_at, &b.id)));
        (sessions, registry.next_seq)
    }

    /// The sessions of every instance.
    pub async fn all(&self) -> Result<Vec<SessionInfo>, StoreError> {
        if self.inner.store.is_shared() {
            self.inner.store.sessions().await
        } else {
            Ok(self.local())
        }
    }

    /// Closes one session of this instance. `false`: it is not here.
    pub fn close(&self, id: &str, reason: CloseReason) -> bool {
        let registry = self.lock();
        match registry.sessions.get(id) {
            Some(entry) => {
                if entry.close.borrow().is_none() {
                    entry.close.send_replace(Some(reason));
                }
                true
            }
            None => false,
        }
    }

    /// Closes one session wherever it is.
    pub async fn kill(&self, id: &str, author: &Username) -> Result<KillOutcome, StoreError> {
        if self.close(
            id,
            CloseReason::Killed {
                author: Some(author.clone()),
            },
        ) {
            return Ok(KillOutcome::Closed);
        }
        if !self.inner.store.is_shared() {
            return Ok(KillOutcome::NotFound);
        }
        if self
            .inner
            .store
            .request_session_kill(id, author.as_str())
            .await?
        {
            Ok(KillOutcome::Requested)
        } else {
            Ok(KillOutcome::NotFound)
        }
    }

    /// Closes the sessions of `sub` on this instance; says how many.
    pub fn close_identity(&self, sub: &str, reason: &CloseReason) -> usize {
        let registry = self.lock();
        let mut closed = 0;
        for entry in registry
            .sessions
            .values()
            .filter(|entry| entry.info.sub == sub)
        {
            if entry.close.borrow().is_none() {
                entry.close.send_replace(Some(reason.clone()));
                closed += 1;
            }
        }
        closed
    }

    /// Reads persisted kill requests for sessions held on this instance and
    /// closes them. Returns how many sessions were signaled.
    pub async fn apply_pending_kills(&self) -> Result<usize, StoreError> {
        if !self.inner.store.is_shared() {
            return Ok(0);
        }
        let ids: Vec<SessionId> = self.lock().sessions.keys().cloned().collect();
        if ids.is_empty() {
            return Ok(0);
        }
        let kills = self.inner.store.pending_kills(&ids).await?;
        let mut closed = 0;
        let registry = self.lock();
        for (id, author) in kills {
            if let Some(entry) = registry.sessions.get(&id)
                && entry.close.borrow().is_none()
            {
                entry.close.send_replace(Some(CloseReason::Killed {
                    author: Some(author),
                }));
                closed += 1;
            }
        }
        Ok(closed)
    }

    /// Brings the rows of this instance in the store in line with what it
    /// really holds, without removing sessions opened after the snapshot.
    pub async fn sync_store(&self) -> Result<(), StoreError> {
        if !self.inner.store.is_shared() {
            return Ok(());
        }
        let _sync = self.inner.syncing.lock().await;
        let (open, watermark) = self.local_snapshot();
        self.inner
            .store
            .sync_sessions(&self.inner.instance, &open, watermark)
            .await
    }
}
