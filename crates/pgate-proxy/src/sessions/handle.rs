//! Handle of one registered session.

use pgate_common::SessionId;
use tokio::sync::watch;

use super::{CloseReason, Sessions};

/// A registered session. Dropping it takes it out of the registry.
pub struct OpenSession {
    pub(super) id: SessionId,
    pub(super) sessions: Sessions,
    pub(super) closed: watch::Receiver<Option<CloseReason>>,
}

impl OpenSession {
    pub fn id(&self) -> &SessionId {
        &self.id
    }

    /// Resolves when the session must end, with the reason.
    pub async fn closed(&mut self) -> CloseReason {
        // The borrow of the channel must not live across the next await.
        let waited = self
            .closed
            .wait_for(Option::is_some)
            .await
            .map(|reason| reason.clone());
        match waited {
            Ok(reason) => reason.unwrap_or(CloseReason::Killed { author: None }),
            // The registry is gone: nobody is left to close this session.
            Err(_) => std::future::pending().await,
        }
    }

    /// Takes the session out of the registry and of the store.
    pub async fn finish(self) {
        let store = self.sessions.store();
        if store.is_shared()
            && let Err(error) = store.session_closed(&self.id).await
        {
            // The next synchronization of this instance drops the row.
            tracing::debug!(%error, session = %self.id, "cannot remove the session from the store");
        }
    }
}

impl Drop for OpenSession {
    fn drop(&mut self) {
        self.sessions.remove_local(&self.id);
    }
}
