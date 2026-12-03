//! One client connection on the PostgreSQL port: TLS, the startup message,
//! and who is connecting.
//!
//! ```text
//! TCP accept
//!   ├─ first byte 0x16 ──────────────► TLS (direct, ALPN `postgresql`)
//!   ├─ SSLRequest ── answer `S` ─────► TLS
//!   ├─ GSSENCRequest ── answer `N` ──► (once) back to the top
//!   ├─ CancelRequest ────────────────► handled without authentication
//!   └─ StartupMessage in clear ──────► refused: TLS is mandatory
//! TLS ─► StartupMessage ─► client certificate ─► identity ─► authorization
//!     ─► connection to the target ─► relay
//! ```
//!
//! A refusal after the TLS handshake is a PostgreSQL `ErrorResponse`, so the
//! user reads why in their client. Nothing is sent to a target database
//! before the client is authenticated and the policy has said yes.
//!
//! Once the target answers `ReadyForQuery` the session is a pipe: bytes go
//! both ways unparsed, so everything PostgreSQL speaks works (extended
//! protocol, `COPY`, `LISTEN`, replication…). The one thing rewritten is the
//! `BackendKeyData`: the client gets a key of ours (`pg::cancel`).

mod handshake;
mod refusal;
mod relay;
mod serve;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use pgate_common::Identity;
use r2e::rt::{self, CancelToken, TcpStream};

use self::handshake::{Handshake, handshake};
use self::serve::serve;
use crate::ca::UserCa;
use crate::config::ListenerSettings;
use crate::locks::Locks;
use crate::pg::cancel::CancelRegistry;
use crate::pg::protocol::{CancelKey, Startup};
use crate::pg::tls::PgTls;
use crate::pg::upstream::{self, Targets};
use crate::policy::Policy;
use crate::sessions::Sessions;

/// Budget for passing a cancel request on to a target.
const CANCEL_TIMEOUT: Duration = Duration::from_secs(10);

/// What every connection needs, built once by the listener.
pub struct SessionContext {
    tls: PgTls,
    ca: UserCa,
    locks: Locks,
    targets: Targets,
    policy: Policy,
    cancels: Arc<CancelRegistry>,
    handshake_timeout: Duration,
    sessions: SessionCounter,
    registry: Sessions,
}

impl SessionContext {
    pub fn new(
        tls: PgTls,
        ca: UserCa,
        locks: Locks,
        targets: Targets,
        policy: Policy,
        registry: Sessions,
        settings: &ListenerSettings,
    ) -> Self {
        Self {
            tls,
            ca,
            locks,
            targets,
            policy,
            cancels: Arc::default(),
            handshake_timeout: settings.handshake_timeout(),
            sessions: SessionCounter::new(settings.max_sessions),
            registry,
        }
    }

    /// Sessions whose queries can be cancelled right now: the ones relaying.
    pub fn relayed_sessions(&self) -> usize {
        self.cancels.len()
    }

    /// Authenticated sessions open right now.
    pub fn active_sessions(&self) -> u64 {
        self.sessions.active.load(Ordering::Relaxed)
    }
}

/// Counts authenticated sessions against `max_sessions`.
///
/// Separate from the pool the connections run on: a connection over the limit
/// still gets its handshake, so it can be told "too many connections" instead
/// of seeing the socket close.
struct SessionCounter {
    active: Arc<AtomicU64>,
    max: u64,
}

impl SessionCounter {
    fn new(max: u64) -> Self {
        Self {
            active: Arc::default(),
            max,
        }
    }

    fn try_acquire(&self) -> Option<SessionSlot> {
        let mut active = self.active.load(Ordering::Acquire);
        loop {
            if active >= self.max {
                return None;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(SessionSlot(self.active.clone())),
                Err(current) => active = current,
            }
        }
    }
}

/// One of the `max_sessions` places, given back when dropped.
pub struct SessionSlot(Arc<AtomicU64>);

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// An authenticated client: who they are and what they ask for. This is the
/// input of the authorization step.
#[derive(Debug, Clone)]
pub struct ClientSession {
    /// From the client certificate, never from the startup message.
    pub identity: Identity,
    /// Serial of the certificate, the key for revocation and audit.
    pub cert_serial: String,
    pub cert_not_after: SystemTime,
    /// When the certificate was issued: what a withdrawal is compared to.
    pub cert_issued_at: SystemTime,
    /// The PostgreSQL role and database asked for, and the other parameters.
    pub startup: Startup,
    pub peer: SocketAddr,
}

/// Handles one accepted connection, until it ends or `shutdown` fires.
pub async fn run(
    ctx: Arc<SessionContext>,
    stream: TcpStream,
    peer: SocketAddr,
    shutdown: CancelToken,
) {
    let outcome = rt::select! {
        // Nothing is owed to a client that is not authenticated yet.
        _ = shutdown.cancelled() => return,
        outcome = rt::timeout(ctx.handshake_timeout, handshake(&ctx, stream, peer)) => outcome,
    };
    match outcome {
        Err(_) => {
            tracing::debug!(%peer, timeout = ?ctx.handshake_timeout, "pg handshake timed out");
        }
        Ok(Handshake::Closed) => {}
        Ok(Handshake::Cancel(key)) => cancel(&ctx, &key, peer).await,
        Ok(Handshake::Session(stream, session, _slot)) => {
            serve(&ctx, *stream, &session, shutdown).await;
        }
    }
}

/// Passes a cancel request on to the backend its key stands for. Whatever
/// happens the requester learns nothing: it is not authenticated.
async fn cancel(ctx: &SessionContext, key: &CancelKey, peer: SocketAddr) {
    let Some((target, backend)) = ctx.cancels.resolve(key) else {
        tracing::debug!(%peer, "cancel request with an unknown key");
        return;
    };
    match rt::timeout(CANCEL_TIMEOUT, upstream::cancel(&target, &backend)).await {
        Ok(Ok(())) => tracing::debug!(%peer, database = %target.name, "cancel request relayed"),
        Ok(Err(error)) => {
            tracing::warn!(%peer, database = %target.name, %error, "cancel request not relayed");
        }
        Err(_) => {
            tracing::warn!(%peer, database = %target.name, "cancel request timed out");
        }
    }
}
