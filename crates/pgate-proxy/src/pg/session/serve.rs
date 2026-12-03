//! From an authenticated client to the end of its session: authorization,
//! the connection to the target, then the relay.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use pgate_common::Identity;
use r2e::rt::io::AsyncWriteExt;
use r2e::rt::{self, CancelToken, TcpStream};
use tokio_rustls::server::TlsStream;

use super::refusal::{
    LOGIN_HINT, audit_refusal, lock_refusal, membership_detail, membership_refusal, refuse,
    termination,
};
use super::relay::{Traffic, relay};
use super::{ClientSession, SessionContext};
use crate::locks::unix_now;
use crate::metrics::{self, ActiveSession, METRICS};
use crate::pg::protocol::{ErrorResponse, sqlstate};
use crate::pg::query_log::QueryTap;
use crate::pg::upstream::{self, Target, Upstream, UpstreamAuth, UpstreamError};
use crate::policy::{Decision, Grant};
use crate::sessions::{CloseReason, NewSession};

/// `AuthenticationOk`: the client is in. Sent only once the target is too.
const AUTHENTICATION_OK: [u8; 9] = [b'R', 0, 0, 0, 8, 0, 0, 0, 0];

/// Budget to tell a client why its session is closed: it may not be reading.
const FAREWELL_TIMEOUT: Duration = Duration::from_secs(2);

/// What the policy opened to a client: a target, and the role to take there.
struct Access<'a> {
    target: &'a Arc<Target>,
    auth: &'a UpstreamAuth,
    /// The role is the one the policy granted, which is not the one asked
    /// for when it was defaulted; the group is why, for the audit.
    grant: Grant,
}

/// How a relayed session came to its end.
enum End {
    Relayed(std::io::Result<()>),
    Shutdown,
    Closed(CloseReason),
    Expired,
}

impl End {
    /// The `reason` of the `pg_session_end` audit event.
    fn reason(&self) -> &'static str {
        match self {
            // One side closed; what it had sent before was passed on.
            Self::Relayed(Ok(_)) => "closed",
            Self::Relayed(Err(_)) => "connection_lost",
            Self::Shutdown => "shutdown",
            Self::Closed(CloseReason::Locked { .. }) => "revoked",
            Self::Closed(CloseReason::Killed) => "killed",
            Self::Closed(CloseReason::MembershipChanged { .. }) => "membership_changed",
            Self::Expired => "certificate_expired",
        }
    }

    /// What the client is told before the close, as PostgreSQL does for a
    /// terminated backend. Nothing when the session ended by itself.
    fn farewell(&self) -> Option<ErrorResponse> {
        match self {
            Self::Relayed(_) => None,
            Self::Shutdown => Some(
                termination("this pgate instance is shutting down")
                    .hint("Connect again: another instance, or this one once restarted, will answer."),
            ),
            Self::Closed(CloseReason::Locked { reason }) => Some(
                termination("your access was revoked by an administrator")
                    .detail(format!("Reason: {reason}")),
            ),
            Self::Closed(CloseReason::Killed) => {
                Some(termination("this session was closed by an administrator"))
            }
            Self::Closed(CloseReason::MembershipChanged { groups }) => Some(
                termination("your access to this database was withdrawn")
                    .detail(membership_detail(groups))
                    .hint(LOGIN_HINT),
            ),
            Self::Expired => {
                Some(termination("your pgate certificate has expired").hint(LOGIN_HINT))
            }
        }
    }
}

/// Ends `drain` after `pgated` was asked to stop: what an open session gets
/// to finish what it is doing, and its client to go elsewhere.
async fn drained(shutdown: &CancelToken, drain: Duration) {
    shutdown.cancelled().await;
    tokio::time::sleep(drain).await;
}

pub(super) async fn serve(
    ctx: &SessionContext,
    mut client: TlsStream<TcpStream>,
    session: &ClientSession,
    shutdown: CancelToken,
) {
    // The certificate says what was true when it was issued; the groups
    // withdrawn since are not in the identity the policy sees.
    let memberships = ctx.locks.memberships();
    let cert_issued_at = unix_secs(session.cert_issued_at);
    let cert_expires_at = unix_secs(session.cert_not_after);
    let (current, lost) = memberships.current(&session.identity, cert_issued_at);
    memberships.record(&current, cert_expires_at).await;
    let access = match authorize(ctx, session, &current, &lost) {
        Ok(access) => access,
        Err(refusal) => return refuse(&mut client, &refusal).await,
    };
    let connected = rt::select! {
        _ = shutdown.cancelled() => return,
        connected = open_upstream(&access, session) => connected,
    };
    let upstream = match connected {
        Ok(upstream) => upstream,
        Err(refusal) => {
            if client.write_all(&refusal).await.is_ok() {
                let _ = client.shutdown().await;
            }
            return;
        }
    };

    let Access { target, grant, .. } = access;
    let Upstream {
        stream: mut server,
        negotiation,
        parameters,
        backend_key,
        ready,
    } = upstream;
    let identity = &session.identity;
    let database = &session.startup.database;
    let (role, group) = (&grant.role, &grant.group);
    let granted_by = ctx.policy.granting_groups(&current, database, role);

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
            expires_at: cert_expires_at,
            granted_by: granted_by.clone(),
            cert_issued_at,
        })
        .await;
    if let Some((reason, refusal)) = lock_refusal(&ctx.locks, identity) {
        audit_refusal(session.peer, reason, Some(identity), Some(&session.startup));
        open.finish().await;
        refuse(&mut client, &refusal).await;
        return;
    }
    // Same for a withdrawal written since the policy answered.
    if let Some(groups) = memberships.revokes(&identity.sub, cert_issued_at, &granted_by) {
        audit_refusal(
            session.peer,
            "membership_changed",
            Some(identity),
            Some(&session.startup),
        );
        open.finish().await;
        refuse(&mut client, &membership_refusal(&groups)).await;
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
    let started_at = unix_now();
    let _active = ActiveSession::open(&target.name);
    let traffic = Traffic::default();
    // Statements, for the databases that ask for them.
    let mut tap = target.query_log().map(QueryTap::new);
    let session_id = open.id().to_string();
    let seen = |bytes: &[u8]| {
        let Some(tap) = &mut tap else { return };
        tap.feed(bytes, &mut |statement| {
            tracing::info!(
                target: "pgate::audit",
                event = "pg_query",
                sub = %identity.sub,
                username = %identity.username,
                session = %session_id,
                %database,
                %role,
                kind = statement.kind.as_str(),
                statement = %statement.text,
                truncated = statement.truncated,
                "pg statement"
            );
        });
    };
    // The session never outlives the certificate that opened it.
    let validity = session
        .cert_not_after
        .duration_since(SystemTime::now())
        .unwrap_or_default();
    let end = rt::select! {
        relayed = relay(&mut client, &mut server, &traffic, seen) => End::Relayed(relayed),
        _ = drained(&shutdown, ctx.drain_timeout) => End::Shutdown,
        reason = open.closed() => End::Closed(reason),
        _ = tokio::time::sleep(validity) => End::Expired,
    };

    // Best effort: a message the relay was in the middle of is cut short, and
    // the client then sees a lost connection instead.
    if let Some(farewell) = end.farewell() {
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
        serial = %session.cert_serial,
        session = %session_id,
        %database,
        %role,
        %group,
        reason = end.reason(),
        started_at,
        bytes_from_client = traffic.sent(),
        bytes_to_client = traffic.received(),
        duration_ms = started.elapsed().as_millis() as u64,
        "pg session closed"
    );
}

/// Asks the policy, then the catalog. `Err` is what the client is told.
///
/// One answer for "no such database", "no such role" and "not for you": the
/// port does not say what exists to somebody who may not use it. The roles
/// named in a refusal are the ones this identity may use.
///
/// `identity` is the one of the certificate without the groups in `lost`,
/// which Keycloak no longer gives it.
fn authorize<'a>(
    ctx: &'a SessionContext,
    session: &ClientSession,
    identity: &Identity,
    lost: &[String],
) -> Result<Access<'a>, ErrorResponse> {
    let (database, requested) = (&session.startup.database, &session.startup.user);

    let usable_roles = match ctx.policy.authorize(identity, database, requested) {
        Decision::Allow(grant) => {
            let known = ctx
                .targets
                .get(database)
                .and_then(|target| Some((target, target.role(&grant.role)?)));
            if let Some((target, auth)) = known {
                return Ok(Access {
                    target,
                    auth,
                    grant,
                });
            }
            Vec::new()
        }
        Decision::Deny(denial) => denial.usable_roles,
    };
    metrics::connection_refused("access_denied");
    tracing::warn!(
        target: "pgate::audit",
        event = "pg_access_denied",
        peer = %session.peer,
        sub = %identity.sub,
        username = %identity.username,
        %database,
        role = %requested,
        withdrawn = %lost.join(","),
        "pg access denied"
    );
    let hint = if !lost.is_empty() {
        // Maybe why; a fresh certificate tells for sure.
        format!("{} {LOGIN_HINT}", membership_detail(lost))
    } else if usable_roles.is_empty() {
        "`pgate db ls` lists the databases and roles you may use.".to_owned()
    } else {
        format!(
            "Roles you may use on \"{database}\": {}.",
            usable_roles.join(", ")
        )
    };
    Err(ErrorResponse::fatal(
        sqlstate::INVALID_AUTHORIZATION,
        format!(
            "{} is not allowed to connect to database \"{database}\" as role \"{requested}\"",
            identity.username
        ),
    )
    .hint(hint))
}

fn unix_secs(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map(|at| at.as_secs())
        .unwrap_or_default()
}

/// Opens the session on the target, within its connect timeout. `Err` is the
/// encoded `ErrorResponse` for the client; the details go to the audit.
async fn open_upstream(access: &Access<'_>, session: &ClientSession) -> Result<Upstream, Vec<u8>> {
    let (target, role) = (access.target, &access.grant.role);
    let database = &session.startup.database;
    let timeout = target.connect_timeout();

    let connecting = upstream::connect(target, role, access.auth, &session.startup);
    let began = Instant::now();
    let connected = rt::timeout(timeout, connecting).await;
    let outcome = if matches!(connected, Ok(Ok(_))) {
        "ok"
    } else {
        "failed"
    };
    METRICS
        .upstream_connect
        .with_label_values(&[target.name.as_str(), outcome])
        .observe(began.elapsed().as_secs_f64());
    let failed = match connected {
        Ok(Ok(upstream)) => return Ok(upstream),
        Ok(Err(error)) => Some(error),
        Err(_) => None,
    };
    metrics::connection_refused("upstream_failed");
    let refusal = match &failed {
        // Past authentication the target speaks to the role, about the
        // session (connection limit, database gone): pass it on.
        Some(UpstreamError::Refused {
            authenticated: true,
            raw,
            ..
        }) => raw.clone(),
        // Anything else is about how pgate reaches or logs in to the target:
        // hosts, credentials, pg_hba. That stays in our logs.
        Some(UpstreamError::Auth(_) | UpstreamError::Refused { .. }) => ErrorResponse::fatal(
            sqlstate::CONNECTION_REJECTED,
            format!("pgate could not log in to database \"{database}\" as role \"{role}\""),
        )
        .hint("This is a pgate configuration problem: contact your administrator.")
        .encode(),
        _ => ErrorResponse::fatal(
            sqlstate::CONNECTION_FAILURE,
            format!("pgate could not reach database \"{database}\""),
        )
        .hint("Try again later; if it lasts, contact your administrator.")
        .encode(),
    };
    let error = match failed {
        Some(error) => error.to_string(),
        None => format!("no answer within {timeout:?}"),
    };
    tracing::warn!(
        target: "pgate::audit",
        event = "pg_upstream_failed",
        peer = %session.peer,
        sub = %session.identity.sub,
        username = %session.identity.username,
        %database,
        %role,
        %error,
        "could not open the session on the target"
    );
    Err(refusal)
}
