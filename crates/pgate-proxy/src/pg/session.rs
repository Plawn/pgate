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

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use pgate_ca::CaError;
use pgate_common::Identity;
use r2e::rt::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use r2e::rt::{self, CancelToken, TcpStream};
use tokio_rustls::server::TlsStream;

use crate::ca::UserCa;
use crate::config::ListenerSettings;
use crate::locks::{LockState, Locks, unix_now};
use crate::pg::cancel::CancelRegistry;
use crate::pg::protocol::{
    self, CancelKey, ErrorResponse, FirstMessage, ProtocolError, Startup, sqlstate,
};
use crate::pg::tls::{ALPN_POSTGRESQL, PgTls};
use crate::pg::upstream::{self, Targets, UpstreamError};
use crate::policy::{Decision, Policy};
use crate::sessions::{CloseReason, NewSession, Sessions};

/// First byte of a TLS record carrying a handshake message.
const TLS_HANDSHAKE: u8 = 0x16;

const LOGIN_HINT: &str = "Run `pgate login`, then connect again.";

/// `AuthenticationOk`: the client is in. Sent only once the target is too.
const AUTHENTICATION_OK: [u8; 9] = [b'R', 0, 0, 0, 8, 0, 0, 0, 0];

/// Budget to tell a client why its session is closed: it may not be reading.
const FAREWELL_TIMEOUT: Duration = Duration::from_secs(2);

/// How a relayed session came to its end.
enum End {
    Relayed(std::io::Result<(u64, u64)>),
    Shutdown,
    Closed(CloseReason),
    Expired,
}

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

/// From an authenticated client to the end of its session: authorization,
/// the connection to the target, then the relay.
async fn serve(
    ctx: &SessionContext,
    mut client: TlsStream<TcpStream>,
    session: &ClientSession,
    shutdown: CancelToken,
) {
    let (database, requested) = (&session.startup.database, &session.startup.user);
    let identity = &session.identity;

    // One answer for "no such database", "no such role" and "not for you":
    // the port does not say what exists to somebody who may not use it.
    // The roles named in a refusal are the ones this identity may use.
    let decision = ctx.policy.authorize(identity, database, requested);
    let granted = match &decision {
        Decision::Allow(grant) => ctx
            .targets
            .get(database)
            .and_then(|target| Some((target, target.role(&grant.role)?, grant))),
        Decision::Deny(_) => None,
    };
    let Some((target, auth, grant)) = granted else {
        tracing::warn!(
            target: "pgate::audit",
            event = "pg_access_denied",
            peer = %session.peer,
            sub = %identity.sub,
            username = %identity.username,
            %database,
            role = %requested,
            "pg access denied"
        );
        let hint = match &decision {
            Decision::Deny(denial) if !denial.usable_roles.is_empty() => format!(
                "Roles you may use on \"{database}\": {}.",
                denial.usable_roles.join(", ")
            ),
            _ => "`pgate db ls` lists the databases and roles you may use.".to_owned(),
        };
        let refusal = ErrorResponse::fatal(
            sqlstate::INVALID_AUTHORIZATION,
            format!(
                "{} is not allowed to connect to database \"{database}\" as role \"{requested}\"",
                identity.username
            ),
        )
        .hint(hint);
        refuse(&mut client, &refusal).await;
        return;
    };
    // From here on, the role is the one the policy granted (which is not the
    // one asked for when it was defaulted), and the audit says why.
    let role = &grant.role;
    let group = &grant.group;

    let connecting = rt::timeout(
        target.connect_timeout(),
        upstream::connect(target, role, auth, &session.startup),
    );
    let connected = rt::select! {
        _ = shutdown.cancelled() => return,
        connected = connecting => connected,
    };
    let upstream = match connected {
        Ok(Ok(upstream)) => upstream,
        failed => {
            let refusal = match &failed {
                // Past authentication the target speaks to the role, about
                // the session (connection limit, database gone): pass it on.
                Ok(Err(UpstreamError::Refused {
                    authenticated: true,
                    raw,
                    ..
                })) => raw.clone(),
                // Anything else is about how pgate reaches or logs in to the
                // target: hosts, credentials, pg_hba. That stays in our logs.
                Ok(Err(UpstreamError::Auth(_) | UpstreamError::Refused { .. })) => {
                    ErrorResponse::fatal(
                        sqlstate::CONNECTION_REJECTED,
                        format!(
                            "pgate could not log in to database \"{database}\" as role \"{role}\""
                        ),
                    )
                    .hint("This is a pgate configuration problem: contact your administrator.")
                    .encode()
                }
                _ => ErrorResponse::fatal(
                    sqlstate::CONNECTION_FAILURE,
                    format!("pgate could not reach database \"{database}\""),
                )
                .hint("Try again later; if it lasts, contact your administrator.")
                .encode(),
            };
            let error = match failed {
                Ok(Err(error)) => error.to_string(),
                _ => format!("no answer within {:?}", target.connect_timeout()),
            };
            tracing::warn!(
                target: "pgate::audit",
                event = "pg_upstream_failed",
                peer = %session.peer,
                sub = %identity.sub,
                username = %identity.username,
                %database,
                %role,
                %error,
                "could not open the session on the target"
            );
            if client.write_all(&refusal).await.is_ok() {
                let _ = client.shutdown().await;
            }
            return;
        }
    };

    let upstream::Upstream {
        stream: mut server,
        negotiation,
        parameters,
        backend_key,
        ready,
    } = upstream;
    // Registered before the last look at the locks: a lock written from now
    // on finds the session, one written before is seen below.
    let mut open = ctx
        .registry
        .open(NewSession {
            sub: identity.sub.clone(),
            username: identity.username.clone(),
            database: database.clone(),
            role: role.clone(),
            client_addr: session.peer.to_string(),
            started_at: unix_now(),
            expires_at: session
                .cert_not_after
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|at| at.as_secs())
                .unwrap_or_default(),
        })
        .await;
    if let Some((reason, refusal)) = lock_refusal(&ctx.locks, identity) {
        audit_refusal(session.peer, reason, Some(identity), Some(&session.startup));
        open.finish().await;
        refuse(&mut client, &refusal).await;
        return;
    }

    // Lives as long as the relay: the client's key dies with the session.
    let registration = backend_key.map(|key| ctx.cancels.register(target.clone(), key));

    let mut greeting = negotiation;
    greeting.extend(AUTHENTICATION_OK);
    greeting.extend(parameters);
    if let Some(registration) = &registration {
        greeting.extend(registration.backend_key_data());
    }
    greeting.extend(ready);
    if client.write_all(&greeting).await.is_err() || client.flush().await.is_err() {
        return;
    }
    let _ = client.get_ref().0.set_nodelay(true);

    tracing::info!(
        target: "pgate::audit",
        event = "pg_session_start",
        peer = %session.peer,
        sub = %identity.sub,
        username = %identity.username,
        serial = %session.cert_serial,
        session = %open.id(),
        %database,
        %role,
            %group,
        "pg session opened"
    );
    let started = Instant::now();
    // The session never outlives the certificate that opened it.
    let validity = session
        .cert_not_after
        .duration_since(SystemTime::now())
        .unwrap_or_default();
    let end = rt::select! {
        relayed = relay(&mut client, &mut server) => End::Relayed(relayed),
        _ = shutdown.cancelled() => End::Shutdown,
        reason = open.closed() => End::Closed(reason),
        _ = tokio::time::sleep(validity) => End::Expired,
    };
    let (reason, sent, received) = match &end {
        // One side closed; what it had sent before was passed on.
        End::Relayed(Ok((sent, received))) => ("closed", Some(*sent), Some(*received)),
        End::Relayed(Err(_)) => ("connection_lost", None, None),
        End::Shutdown => ("shutdown", None, None),
        End::Closed(CloseReason::Locked { .. }) => ("revoked", None, None),
        End::Closed(CloseReason::Killed) => ("killed", None, None),
        End::Expired => ("certificate_expired", None, None),
    };
    // Say why before closing, as PostgreSQL does for a terminated backend.
    // Best effort: a message the relay was in the middle of is cut short, and
    // the client then sees a lost connection instead.
    let farewell = match &end {
        End::Relayed(_) | End::Shutdown => None,
        End::Closed(CloseReason::Locked { reason }) => Some(
            termination("your access was revoked by an administrator")
                .detail(format!("Reason: {reason}")),
        ),
        End::Closed(CloseReason::Killed) => {
            Some(termination("this session was closed by an administrator"))
        }
        End::Expired => {
            Some(termination("your pgate certificate has expired").hint(LOGIN_HINT))
        }
    };
    if let Some(farewell) = &farewell {
        let _ = rt::timeout(FAREWELL_TIMEOUT, async {
            client.write_all(&farewell.encode()).await?;
            client.flush().await
        })
        .await;
    }
    // Tell both sides instead of resetting them; the target rolls back
    // whatever was open. After a relay too: only one side has closed.
    let _ = rt::timeout(FAREWELL_TIMEOUT, async {
        let _ = server.shutdown().await;
        let _ = client.shutdown().await;
    })
    .await;
    open.finish().await;
    tracing::info!(
        target: "pgate::audit",
        event = "pg_session_end",
        peer = %session.peer,
        sub = %identity.sub,
        username = %identity.username,
        %database,
        %role,
        reason,
        bytes_from_client = sent,
        bytes_to_client = received,
        duration_ms = started.elapsed().as_millis() as u64,
        "pg session closed"
    );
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

    if let Some((reason, refusal)) = lock_refusal(&ctx.locks, &verified.identity) {
        audit_refusal(peer, reason, Some(&verified.identity), Some(&startup));
        refuse(&mut *stream, &refusal).await;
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

/// Why `identity` may not open a session, if it may not.
fn lock_refusal(locks: &Locks, identity: &Identity) -> Option<(&'static str, ErrorResponse)> {
    match locks.check(&identity.sub) {
        LockState::Free => None,
        LockState::Locked(lock) => Some((
            "locked",
            auth_refusal("this identity is locked")
                .detail(format!("Reason: {}", lock.reason))
                .hint("Contact your administrator."),
        )),
        // Failing closed: an identity locked a minute ago must not get in
        // because the store that says so is down.
        LockState::Unknown => Some((
            "locks_unavailable",
            ErrorResponse::fatal(
                sqlstate::CANNOT_CONNECT_NOW,
                "pgate cannot check revocations right now, try again later",
            ),
        )),
    }
}

/// What a client is told when its session is closed under it.
fn termination(message: impl Into<String>) -> ErrorResponse {
    ErrorResponse::fatal(sqlstate::ADMIN_SHUTDOWN, message)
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

/// Passes bytes both ways until either side closes or fails, and returns what
/// went from the client to the target and back. A PostgreSQL connection has
/// no use for a half-open state: when one side is gone the session is over,
/// and waiting for the other to notice would keep its slot for nothing.
async fn relay<C, S>(client: &mut C, server: &mut S) -> std::io::Result<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut from_client, mut to_client) = tokio::io::split(client);
    let (mut from_server, mut to_server) = tokio::io::split(server);
    let (sent, received) = (AtomicU64::new(0), AtomicU64::new(0));
    let ended = rt::select! {
        ended = pump(&mut from_client, &mut to_server, &sent) => ended,
        ended = pump(&mut from_server, &mut to_client, &received) => ended,
    };
    ended.map(|()| (sent.into_inner(), received.into_inner()))
}

/// One direction of [`relay`], until the reader reports its end.
async fn pump<R, W>(reader: &mut R, writer: &mut W, count: &AtomicU64) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        writer.write_all(&buffer[..read]).await?;
        writer.flush().await?;
        count.fetch_add(read as u64, Ordering::Relaxed);
    }
}
