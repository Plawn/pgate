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
//! ```
//!
//! A refusal after the TLS handshake is a PostgreSQL `ErrorResponse`, so the
//! user reads why in their client. Nothing is sent to a target database from
//! here.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use pgate_ca::CaError;
use pgate_common::Identity;
use r2e::rt::io::{AsyncWrite, AsyncWriteExt};
use r2e::rt::{self, CancelToken, TcpStream};
use tokio_rustls::server::TlsStream;

use crate::ca::UserCa;
use crate::config::ListenerSettings;
use crate::locks::Locks;
use crate::pg::protocol::{
    self, CancelKey, ErrorResponse, FirstMessage, ProtocolError, Startup, sqlstate,
};
use crate::pg::tls::{ALPN_POSTGRESQL, PgTls};

/// First byte of a TLS record carrying a handshake message.
const TLS_HANDSHAKE: u8 = 0x16;

const LOGIN_HINT: &str = "Run `pgate login`, then connect again.";

/// What every connection needs, built once by the listener.
pub struct SessionContext {
    tls: PgTls,
    ca: UserCa,
    locks: Locks,
    handshake_timeout: Duration,
    sessions: SessionCounter,
}

impl SessionContext {
    pub fn new(tls: PgTls, ca: UserCa, locks: Locks, settings: &ListenerSettings) -> Self {
        Self {
            tls,
            ca,
            locks,
            handshake_timeout: settings.handshake_timeout(),
            sessions: SessionCounter::new(settings.max_sessions),
        }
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
    /// The PostgreSQL role and database asked for, and the other parameters.
    pub startup: Startup,
    pub peer: SocketAddr,
}

enum Handshake {
    Session(Box<TlsStream<TcpStream>>, Box<ClientSession>, SessionSlot),
    Cancel(CancelKey),
    /// Refused (the client has been told) or gone.
    Closed,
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
        Ok(Handshake::Cancel(key)) => {
            // Routed to the session it targets by #1583.
            tracing::debug!(%peer, process_id = key.process_id, "cancel request ignored: no session to cancel");
        }
        Ok(Handshake::Session(mut stream, session, _slot)) => {
            authorize(&mut *stream, &session).await;
        }
    }
}

/// The authorization step: which target, as which role. Until the relay
/// exists (#1583) and the policy is enforced (#1584) nobody gets through.
async fn authorize<S>(stream: &mut S, session: &ClientSession)
where
    S: AsyncWrite + Unpin,
{
    let refusal = ErrorResponse::fatal(
        sqlstate::FEATURE_NOT_SUPPORTED,
        format!(
            "authenticated as {}, but pgate does not relay to databases yet (database \"{}\", role \"{}\")",
            session.identity.username, session.startup.database, session.startup.user
        ),
    );
    refuse(stream, &refusal).await;
}

async fn handshake(ctx: &SessionContext, mut stream: TcpStream, peer: SocketAddr) -> Handshake {
    let mut gss_refused = false;
    let direct_tls = loop {
        let mut first = [0u8; 1];
        match stream.peek(&mut first).await {
            Ok(1) => {}
            _ => return Handshake::Closed,
        }
        if first[0] == TLS_HANDSHAKE {
            break true;
        }
        match protocol::read_first_message(&mut stream).await {
            Ok(FirstMessage::SslRequest) => {
                if stream.write_all(b"S").await.is_err() {
                    return Handshake::Closed;
                }
                break false;
            }
            Ok(FirstMessage::GssEncRequest) if !gss_refused => {
                gss_refused = true;
                if stream.write_all(b"N").await.is_err() {
                    return Handshake::Closed;
                }
            }
            Ok(FirstMessage::GssEncRequest) => {
                return protocol_violation(&mut stream, peer, "repeated GSSENCRequest").await;
            }
            // libpq sends cancel requests on a fresh connection, in clear
            // before PostgreSQL 17. The secret key is what protects them.
            Ok(FirstMessage::Cancel(key)) => return Handshake::Cancel(key),
            Ok(FirstMessage::Startup(startup)) => {
                audit_refusal(peer, "no_tls", None, Some(&startup));
                let refusal = ErrorResponse::fatal(
                    sqlstate::INVALID_AUTHORIZATION,
                    "pgate only accepts TLS connections with a client certificate",
                )
                .hint("Connect with `pgate db connect`, or with sslmode=verify-full and the certificate from `pgate login`.");
                refuse(&mut stream, &refusal).await;
                return Handshake::Closed;
            }
            Err(error) => return protocol_error(&mut stream, peer, error).await,
        }
    };

    let mut stream = match ctx.tls.acceptor().accept(stream).await {
        Ok(stream) => Box::new(stream),
        Err(error) => {
            tracing::debug!(%peer, %error, "TLS handshake failed on the PostgreSQL port");
            return Handshake::Closed;
        }
    };
    // Without the ALPN check a direct-TLS port answers any TLS client, which
    // is what cross-protocol attacks need.
    if direct_tls && stream.get_ref().1.alpn_protocol() != Some(ALPN_POSTGRESQL) {
        tracing::debug!(%peer, "direct TLS without the postgresql ALPN protocol");
        let _ = stream.shutdown().await;
        return Handshake::Closed;
    }

    let startup = match protocol::read_first_message(&mut stream).await {
        Ok(FirstMessage::Startup(startup)) => startup,
        Ok(FirstMessage::Cancel(key)) => return Handshake::Cancel(key),
        Ok(FirstMessage::SslRequest | FirstMessage::GssEncRequest) => {
            return protocol_violation(&mut *stream, peer, "encryption request inside TLS").await;
        }
        Err(error) => return protocol_error(&mut *stream, peer, error).await,
    };

    let certificate = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|cert| ctx.ca.trust().verify(cert.as_ref(), SystemTime::now()));
    let verified = match certificate {
        Some(Ok(verified)) => verified,
        other => {
            let (reason, refusal) = match other {
                None => (
                    "no_certificate",
                    auth_refusal("a client certificate is required").hint(LOGIN_HINT),
                ),
                Some(Err(CaError::Expired)) => (
                    "certificate_expired",
                    auth_refusal("your pgate certificate has expired").hint(LOGIN_HINT),
                ),
                Some(Err(CaError::NotYetValid)) => (
                    "certificate_not_yet_valid",
                    auth_refusal("your pgate certificate is not valid yet")
                        .hint("Check the clock of this machine."),
                ),
                Some(Err(CaError::UntrustedIssuer)) => (
                    "certificate_untrusted",
                    auth_refusal("the client certificate was not issued by this pgate")
                        .hint(LOGIN_HINT),
                ),
                Some(_) => (
                    "certificate_invalid",
                    auth_refusal("the client certificate is not a valid pgate certificate")
                        .hint(LOGIN_HINT),
                ),
            };
            audit_refusal(peer, reason, None, Some(&startup));
            refuse(&mut *stream, &refusal).await;
            return Handshake::Closed;
        }
    };

    if ctx.locks.is_locked(&verified.identity.sub) {
        audit_refusal(peer, "locked", Some(&verified.identity), Some(&startup));
        refuse(&mut *stream, &auth_refusal("this identity is locked")).await;
        return Handshake::Closed;
    }

    let Some(slot) = ctx.sessions.try_acquire() else {
        audit_refusal(peer, "too_many_sessions", Some(&verified.identity), Some(&startup));
        let refusal = ErrorResponse::fatal(
            sqlstate::TOO_MANY_CONNECTIONS,
            "pgate has reached its session limit, try again later",
        );
        refuse(&mut *stream, &refusal).await;
        return Handshake::Closed;
    };

    tracing::info!(
        target: "pgate::audit",
        event = "pg_authenticated",
        %peer,
        sub = %verified.identity.sub,
        username = %verified.identity.username,
        serial = %verified.serial,
        database = %startup.database,
        role = %startup.user,
        "pg client authenticated"
    );
    let session = ClientSession {
        identity: verified.identity,
        cert_serial: verified.serial,
        cert_not_after: verified.not_after,
        startup,
        peer,
    };
    Handshake::Session(stream, Box::new(session), slot)
}

fn auth_refusal(message: &str) -> ErrorResponse {
    ErrorResponse::fatal(sqlstate::INVALID_AUTHORIZATION, message)
}

fn audit_refusal(
    peer: SocketAddr,
    reason: &'static str,
    identity: Option<&Identity>,
    startup: Option<&Startup>,
) {
    tracing::warn!(
        target: "pgate::audit",
        event = "pg_auth_failed",
        reason,
        %peer,
        sub = identity.map(|identity| identity.sub.as_str()),
        username = identity.map(|identity| identity.username.as_str()),
        database = startup.map(|startup| startup.database.as_str()),
        role = startup.map(|startup| startup.user.as_str()),
        "pg connection refused"
    );
}

async fn protocol_error<S>(stream: &mut S, peer: SocketAddr, error: ProtocolError) -> Handshake
where
    S: AsyncWrite + Unpin,
{
    match error {
        // The client went away mid-message: nobody to answer.
        ProtocolError::Io(_) => Handshake::Closed,
        ProtocolError::Malformed(what) => protocol_violation(stream, peer, what).await,
        ProtocolError::UnsupportedProtocol(version) => {
            tracing::debug!(%peer, version, "unsupported frontend protocol");
            let refusal = ErrorResponse::fatal(
                sqlstate::FEATURE_NOT_SUPPORTED,
                format!(
                    "unsupported frontend protocol {}.{}: pgate speaks protocol 3",
                    version >> 16,
                    version & 0xffff
                ),
            );
            refuse(stream, &refusal).await;
            Handshake::Closed
        }
    }
}

async fn protocol_violation<S>(stream: &mut S, peer: SocketAddr, what: &'static str) -> Handshake
where
    S: AsyncWrite + Unpin,
{
    tracing::debug!(%peer, what, "malformed pg startup");
    refuse(stream, &ErrorResponse::fatal(sqlstate::PROTOCOL_VIOLATION, what)).await;
    Handshake::Closed
}

/// Sends the error and closes our side cleanly, so the client reads the
/// message instead of a reset.
async fn refuse<S>(stream: &mut S, refusal: &ErrorResponse)
where
    S: AsyncWrite + Unpin,
{
    if stream.write_all(&refusal.encode()).await.is_ok() {
        let _ = stream.shutdown().await;
    }
}
