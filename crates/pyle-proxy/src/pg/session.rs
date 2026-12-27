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
use crate::proxy::relay;
mod serve;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use pyle_common::Identity;
use r2e::rt::{self, CancelToken, TcpStream};

use self::handshake::{Handshake, handshake};
use self::serve::serve;
use crate::ca::UserCa;
use crate::config::ListenerSettings;
use crate::locks::Locks;
use crate::pg::cancel::{self, CANCEL_TIMEOUT, CancelRegistry};
use crate::pg::protocol::{CancelKey, Startup};
use crate::pg::proxy_protocol;
use crate::pg::tls::PgTls;
use crate::pg::upstream::Targets;
use crate::policy::Policy;
use crate::recording::Recordings;
use crate::sessions::Sessions;
use crate::store::CANCEL_CHANNEL;

/// Cancel requests announced to the other instances at the same time. They
/// come from unauthenticated connections: past this, they are dropped rather
/// than turned into load on the state store.
const CANCEL_FORWARDS: usize = 16;

/// What every connection needs, built once by the listener.
pub struct SessionContext {
    pub(crate) tls: PgTls,
    pub(crate) ca: UserCa,
    pub(crate) locks: Locks,
    pub(crate) targets: Targets,
    pub(crate) policy: Policy,
    cancels: Arc<CancelRegistry>,
    cancel_forwards: tokio::sync::Semaphore,
    pub(crate) handshake_timeout: Duration,
    pub(crate) drain_timeout: Duration,
    pub(crate) proxy_protocol: bool,
    pub(crate) sessions: SessionCounter,
    pub(crate) registry: Sessions,
    pub(crate) recordings: Recordings,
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
            cancel_forwards: tokio::sync::Semaphore::new(CANCEL_FORWARDS),
            handshake_timeout: settings.handshake_timeout(),
            drain_timeout: settings.drain_timeout(),
            proxy_protocol: settings.proxy_protocol,
            sessions: SessionCounter::new(settings.max_sessions),
            registry,
            recordings: Recordings::none(),
        }
    }

    /// Where the sessions of the databases that ask for it are recorded.
    pub fn with_recordings(mut self, recordings: Recordings) -> Self {
        self.recordings = recordings;
        self
    }

    /// The cancel keys of the sessions held here, for the cancel requests
    /// that reached another instance.
    pub fn cancels(&self) -> Arc<CancelRegistry> {
        self.cancels.clone()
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
pub(crate) struct SessionCounter {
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

    pub(crate) fn try_acquire(&self) -> Option<SessionSlot> {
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

/// The handshake, after the PROXY protocol header when a load balancer is
/// expected to send one: the client is then who the header says.
async fn greet(ctx: &SessionContext, mut stream: TcpStream, peer: SocketAddr) -> Handshake {
    if !ctx.proxy_protocol {
        return handshake(ctx, stream, peer).await;
    }
    match proxy_protocol::read_header(&mut stream).await {
        Ok(client) => handshake(ctx, stream, client.unwrap_or(peer)).await,
        // A balancer probing the port closes without a word.
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Handshake::Closed,
        Err(error) => {
            tracing::warn!(%peer, %error, "pg connection dropped");
            Handshake::Closed
        }
    }
}

/// Handles one accepted connection, until it ends. Once `shutdown` fires, a
/// connection still in its handshake is dropped and an open session gets
/// `listener.drain_timeout_secs` to finish.
pub async fn run(
    ctx: Arc<SessionContext>,
    stream: TcpStream,
    peer: SocketAddr,
    shutdown: CancelToken,
) {
    let accepted = std::time::Instant::now();
    let outcome = rt::select! {
        // Nothing is owed to a client that is not authenticated yet.
        _ = shutdown.cancelled() => return,
        outcome = rt::timeout(ctx.handshake_timeout, greet(&ctx, stream, peer)) => outcome,
    };
    match outcome {
        Err(_) => {
            crate::metrics::connection_refused("handshake_timeout");
            tracing::debug!(%peer, timeout = ?ctx.handshake_timeout, "pg handshake timed out");
        }
        Ok(Handshake::Closed) => {}
        Ok(Handshake::Cancel(key)) => cancel(&ctx, &key, peer).await,
        Ok(Handshake::Session(stream, session, _slot)) => {
            crate::metrics::METRICS
                .handshake
                .observe(accepted.elapsed().as_secs_f64());
            serve(&ctx, *stream, &session, shutdown).await;
        }
    }
}

/// Passes a cancel request on to the backend its key stands for; a key this
/// instance does not know is announced to the others, one of which may hold
/// the session. Whatever happens the requester learns nothing: it is not
/// authenticated.
async fn cancel(ctx: &SessionContext, key: &CancelKey, peer: SocketAddr) {
    if let Some((target, backend)) = ctx.cancels.resolve(key) {
        return cancel::pass_on(&target, &backend, peer).await;
    }
    let store = ctx.locks.store();
    if !store.is_shared() {
        tracing::debug!(%peer, "cancel request with an unknown key");
        return;
    }
    let Ok(_permit) = ctx.cancel_forwards.try_acquire() else {
        tracing::warn!(%peer, "cancel request dropped: too many are being forwarded");
        return;
    };
    let payload = zeroize::Zeroizing::new(key.to_payload());
    let announced = store.notify(CANCEL_CHANNEL, &payload);
    match rt::timeout(CANCEL_TIMEOUT, announced).await {
        Ok(Ok(())) => {
            tracing::debug!(%peer, "cancel request with a key unknown here: announced to the other instances");
        }
        Ok(Err(error)) => {
            tracing::warn!(%peer, %error, "cancel request not forwarded: the state store refused");
        }
        Err(_) => tracing::warn!(%peer, "cancel request not forwarded: the state store timed out"),
    }
}
