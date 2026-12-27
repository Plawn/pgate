//! From an authenticated client to the end of its session: authorization,
//! the connection to the target, then the relay.

mod access;
mod end;
mod step_up;

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use pyle_common::Identity;
use pyle_common::recording::RecordingStart;
use r2e::rt::io::AsyncWriteExt;
use r2e::rt::{self, CancelToken, TcpStream};
use tokio_rustls::server::TlsStream;

use self::access::{Access, authorize, open_upstream, unix_secs};
use self::end::{End, lease_over};
use super::refusal::{
    LOGIN_HINT, audit_refusal, lock_refusal, membership_detail, membership_refusal, refuse,
    termination,
};
use super::relay::{Traffic, relay};
use super::{ClientSession, SessionContext};
use crate::locks::unix_now;
use crate::metrics::{self, ActiveSession, METRICS};
use crate::pg::application_name;
use crate::pg::protocol::{ErrorResponse, sqlstate};
use crate::pg::query_log::QueryTap;
use crate::pg::upstream::{self, Target, Upstream, UpstreamAuth, UpstreamError};
use crate::policy::{Decision, Grant, Temporary};
use crate::recording;
use crate::sessions::{CloseReason, NewSession};

/// `AuthenticationOk`: the client is in. Sent only once the target is too.
const AUTHENTICATION_OK: [u8; 9] = [b'R', 0, 0, 0, 8, 0, 0, 0, 0];

/// Budget to tell a client why its session is closed: it may not be reading.
const FAREWELL_TIMEOUT: Duration = Duration::from_secs(2);

/// Ends `drain` after `pyled` was asked to stop: what an open session gets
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
    if !ctx
        .locks
        .store()
        .delegation_allowed(&session.cert_serial, &current, cert_expires_at)
        .await
    {
        audit_refusal(
            session.peer,
            "delegation",
            Some(&session.identity),
            Some(&session.startup),
        );
        return refuse(
            &mut client,
            &ErrorResponse::fatal(sqlstate::INVALID_AUTHORIZATION, "delegation unavailable"),
        )
        .await;
    }
    let device_allowed = || {
        ctx.locks.store().device_allowed(
            &session.identity,
            access.grant.database.as_str(),
            access.grant.role.as_str(),
        )
    };
    if !device_allowed().await {
        audit_refusal(
            session.peer,
            "device",
            Some(&session.identity),
            Some(&session.startup),
        );
        return refuse(
            &mut client,
            &ErrorResponse::fatal(
                sqlstate::INVALID_AUTHORIZATION,
                "device not authorized for this role",
            ),
        )
        .await;
    }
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
    let (role, group, granted_by) = (&grant.role, &grant.group, &grant.granted_by);
    // Chosen by the client: shown, never trusted.
    let application_name = application_name::declared(&session.startup);

    let expires_at = grant.request.as_ref().map_or(cert_expires_at, |request| {
        request.expires_at.min(cert_expires_at)
    });
    // Registered before the last look at the locks: a lock written from now
    // on finds the session, one written before is seen below.
    let mut open = ctx
        .registry
        .open(NewSession {
            resource_kind: pyle_common::ResourceKind::Database,
            device_id: identity.device.as_ref().map(|d| d.id.clone()),
            engine: pyle_common::Engine::Postgres,
            protocol: pyle_common::Protocol::Postgres,
            sub: identity.sub.clone(),
            username: identity.username.clone(),
            database: grant.database.clone(),
            role: role.clone(),
            client_addr: session.peer.to_string(),
            started_at: unix_now(),
            // A role held on request ends with the request.
            expires_at,
            granted_by: granted_by.clone(),
            cert_issued_at,
            application_name: application_name.clone(),
        })
        .await;
    let mut journal = None;
    if let Some(destination) = &target.strict_audit {
        let start = pyle_audit::Event::Open {
            subject: identity.sub.to_string(),
            database: database.to_owned(),
            role: role.to_string(),
            device: identity.device.as_ref().map(|d| d.id.clone()),
            request: grant.request.as_ref().map(|r| r.id.to_string()),
        };
        match crate::pg::strict::start(destination.clone(), open.id().to_string(), start).await {
            Ok(writer) => journal = Some(writer),
            Err(error) => {
                tracing::error!(target:"pyle::audit",event="strict_audit_unavailable",session=%open.id(),%error,"refused session");
                open.finish().await;
                return refuse(
                    &mut client,
                    &ErrorResponse::fatal(
                        sqlstate::CONNECTION_REJECTED,
                        "required audit journal unavailable",
                    ),
                )
                .await;
            }
        }
    }
    if expires_at <= unix_now() {
        open.finish().await;
        refuse(
            &mut client,
            &ErrorResponse::fatal(
                sqlstate::INVALID_AUTHORIZATION,
                "access expired before session could start",
            ),
        )
        .await;
        return;
    }
    if !ctx
        .locks
        .store()
        .device_allowed(identity, database, role.as_str())
        .await
    {
        open.finish().await;
        return refuse(
            &mut client,
            &ErrorResponse::fatal(
                sqlstate::INVALID_AUTHORIZATION,
                "device authorization expired",
            ),
        )
        .await;
    }
    if let Some((reason, refusal)) = lock_refusal(&ctx.locks, identity) {
        audit_refusal(session.peer, reason, Some(identity), Some(&session.startup));
        open.finish().await;
        refuse(&mut client, &refusal).await;
        return;
    }
    // Same for a withdrawal written since the policy answered.
    if let Some(groups) = memberships.revokes(&identity.sub, cert_issued_at, granted_by) {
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

    let mut greeting = zeroize::Zeroizing::new(negotiation);
    greeting.extend(AUTHENTICATION_OK);
    greeting.extend(parameters);
    if let Some(registration) = &registration {
        let key = zeroize::Zeroizing::new(registration.backend_key_data());
        greeting.reserve(key.len() + ready.len());
        greeting.extend_from_slice(&key);
    }
    greeting.extend(ready);
    if client.write_all(&greeting).await.is_err() || client.flush().await.is_err() {
        open.finish().await;
        return;
    }
    drop(greeting);
    let _ = client.get_ref().0.set_nodelay(true);

    tracing::info!(
        target: "pyle::audit",
        engine="postgres",protocol="postgres",event = "pg_session_start",
        peer = %session.peer,
        sub = %identity.sub,
        username = %identity.username,
        serial = %session.cert_serial,
        delegation_id = identity.delegation.as_ref().map(|_|session.cert_serial.as_str()),
        device_id = identity.device.as_ref().map(|d| d.id.as_str()),
        session = %open.id(),
        %database,
        %role,
        %group,
        request = grant.request.as_ref().map(|request| request.id.as_str()),
        recorded = target.recorded(),
        application_name = application_name.as_deref(),
        "pg session opened"
    );
    let started = Instant::now();
    let started_at = unix_now();
    let _db_active = metrics::opened(database, "postgres", "postgres");
    let _active = ActiveSession::open(&target.name);
    let traffic = Traffic::default();
    // Statements, for the databases that ask for them.
    let mut tap = target.query_log().map(QueryTap::new);
    let session_id = open.id().to_string();
    // What the session runs and how the target answers, for the same.
    let recorder = target.recorded().then(|| RecordingStart {
        resource_kind: pyle_common::ResourceKind::Database,
        engine: pyle_common::Engine::Postgres,
        protocol: pyle_common::Protocol::Postgres,
        session: open.id().clone(),
        sub: identity.sub.clone(),
        username: identity.username.clone(),
        database: grant.database.clone(),
        role: role.clone(),
        client_addr: session.peer.to_string(),
        started_at_ms: recording::now_ms(),
        instance: ctx.registry.instance().to_owned(),
    });
    let recorder = recorder.and_then(|start| ctx.recordings.start(start));
    let seen = |bytes: &[u8]| {
        if let Some(recorder) = &recorder {
            recorder.client(bytes);
        }
        let Some(tap) = &mut tap else { return };
        tap.feed(bytes, &mut |statement| {
            tracing::info!(
                target: "pyle::audit",
                event = "pg_query",engine="postgres",protocol="postgres",
                sub = %identity.sub,
                username = %identity.username,
                session = %session_id,
                %database,
                %role,
                kind = statement.kind.as_str(),
                statement = crate::audit::content(&statement.text),
                truncated = statement.truncated,
                "pg statement"
            );
        });
    };
    let answered = |bytes: &[u8]| {
        if let Some(recorder) = &recorder {
            recorder.server(bytes);
        }
    };
    // The session never outlives the certificate that opened it.
    let validity = session
        .cert_not_after
        .duration_since(SystemTime::now())
        .unwrap_or_default();
    let guard = target
        .operations
        .get(role)
        .map(|operation| crate::pg::operation::Guard {
            operation,
            grant: &grant,
            client: session,
            session: &session_id,
            ctx,
            issued_at: cert_issued_at,
            expires_at,
        });
    let end = rt::select! {
        biased;
        _ = drained(&shutdown, ctx.drain_timeout) => End::Shutdown,
        reason = open.closed() => End::Closed(reason),
        _ = tokio::time::sleep(validity) => End::Expired,
        _ = ctx.locks.store().delegation_ended(&session.cert_serial,identity,cert_expires_at) => End::DelegationEnded,
        _ = lease_over(grant.request.as_ref()) => End::AccessExpired,
        relayed = relay(&mut client, &mut server, &traffic, &mut journal, guard.as_ref(), seen, answered) => match relayed {
            Err(e) if guard.is_some() && e.kind()==std::io::ErrorKind::PermissionDenied => End::OperationDenied,
            result=>End::Relayed(result),
        },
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

    if let Some(writer) = journal
        && let Err(error) = crate::pg::strict::close(writer, end.reason()).await
    {
        tracing::error!(target:"pyle::audit",event="strict_audit_incomplete",session=%session_id,%error,"missing final receipt");
    }
    if let End::Closed(CloseReason::Killed { ref author }) = end {
        tracing::warn!(
            target: "pyle::audit",
            event = "session_killed",
            session = %session_id,
            sub = %identity.sub,
            username = %identity.username,
            %database,
            %role,
            author = author.as_deref(),
            "session closed by an administrator"
        );
    }

    tracing::info!(
        target: "pyle::audit",
        engine="postgres",protocol="postgres",event = "pg_session_end",
        peer = %session.peer,
        sub = %identity.sub,
        username = %identity.username,
        serial = %session.cert_serial,
        device_id = identity.device.as_ref().map(|d| d.id.as_str()),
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
    // The client is gone: the last segment holds nobody back.
    if let Some(recorder) = recorder {
        recorder.finish(end.reason()).await;
    }
}
