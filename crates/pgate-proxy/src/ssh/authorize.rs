//! Authorization, session registration, and live revocation for SSH bastion
//! connections.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pgate_ca::VerifiedSshCertificate;
use pgate_common::recording::RecordingStart;
use pgate_common::{DatabaseName, Engine, Identity, OsUser, Protocol, ResourceKind, RoleName};
use r2e::rt::CancelToken;

use super::ca::SshCa;
use super::catalog::{SshCatalog, SshHost};
use super::policy::{SshDecision, SshPolicy};
use crate::locks::{LockState, Locks, unix_now};
use crate::recording::{self, Recorder, Recordings};
use crate::sessions::{CloseReason, NewSession, OpenSession, Sessions};

/// Shared runtime context for all SSH bastion connections.
pub struct SshContext {
    pub ca: SshCa,
    pub catalog: SshCatalog,
    pub policy: SshPolicy,
    pub locks: Locks,
    pub sessions: Sessions,
    pub recordings: Recordings,
    pub proxy_protocol: bool,
    pub handshake_timeout: Duration,
    pub drain_timeout: Duration,
}

/// An authorized SSH session, registered in [`Sessions`] and optionally recorded.
pub struct SshAccess {
    pub info: Arc<SshSessionInfo>,
    pub open: OpenSession,
    pub start: RecordingStart,
    pub expires: SystemTime,
}

/// Shared read-only metadata held by [`super::server::BastionHandler`] while
/// the supervisor task owns [`OpenSession`].
pub struct SshSessionInfo {
    pub session_id: pgate_common::SessionId,
    pub host: Arc<SshHost>,
    pub login: OsUser,
    pub allow_port_forwarding: bool,
    pub identity: Identity,
    pub recorder: Option<Arc<Recorder>>,
}

/// Parses the SSH `user` field into `(os_login, host_name)`.
///
/// Accepts `<os_login>@<host>` (e.g. `ubuntu@prod-web-01`) or `<host>` alone
/// (empty login, resolved when the identity holds a single allowed login on
/// that host).
pub fn parse_target(user: &str) -> (&str, &str) {
    match user.split_once('@') {
        Some((login, host)) => (login, host),
        None => ("", user),
    }
}

impl SshContext {
    pub async fn authorize(
        &self,
        cert: &VerifiedSshCertificate,
        ssh_user: &str,
        peer: SocketAddr,
    ) -> Result<SshAccess, &'static str> {
        let (requested_login, host_name) = parse_target(ssh_user);
        let result = self
            .open_session(cert, host_name, requested_login, peer)
            .await;
        if let Err(reason) = &result {
            tracing::warn!(
                target: "pgate::audit",
                event = "ssh_access_denied",
                host = host_name,
                login = requested_login,
                sub = %cert.identity.sub,
                username = %cert.identity.username,
                client_addr = %peer,
                %reason,
                "SSH access refused"
            );
        }
        result
    }

    async fn open_session(
        &self,
        cert: &VerifiedSshCertificate,
        host_name: &str,
        requested_login: &str,
        peer: SocketAddr,
    ) -> Result<SshAccess, &'static str> {
        if host_name.is_empty() {
            return Err("missing target host");
        }
        let cert_issued_at = cert
            .issued_at
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let until = cert
            .not_after
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let id = &cert.identity;
        let is_free = || matches!(self.locks.check(&id.sub), LockState::Free);
        if !is_free() || until <= unix_now() {
            return Err("identity unavailable or expired");
        }

        let memberships = self.locks.memberships();
        let (current, _) = memberships.current(id, cert_issued_at);
        memberships.record(&current, until).await;

        let SshDecision::Allow(grant) = self.policy.authorize(&current, host_name, requested_login)
        else {
            return Err("access denied");
        };
        let host = self
            .catalog
            .get(host_name)
            .ok_or("unknown host")?
            .clone();
        if host
            .step_up
            .as_ref()
            .is_some_and(|s| s.check(&current.authentication, unix_now()).is_err())
        {
            return Err("step-up required");
        }

        let db_name = DatabaseName::new(host.name.as_str()).map_err(|_| "invalid host name")?;
        let role_name = RoleName::new(grant.login.as_str()).map_err(|_| "invalid login name")?;
        let open = self
            .sessions
            .open(NewSession {
                resource_kind: ResourceKind::Ssh,
                device_id: current.device.as_ref().map(|d| d.id.clone()),
                engine: Engine::Postgres,
                protocol: Protocol::Postgres,
                sub: current.sub.clone(),
                username: current.username.clone(),
                database: db_name.clone(),
                role: role_name.clone(),
                client_addr: peer.to_string(),
                started_at: unix_now(),
                expires_at: until,
                granted_by: grant.granted_by.clone(),
                cert_issued_at,
                application_name: Some("ssh".into()),
            })
            .await;

        if !is_free()
            || memberships
                .revokes(&current.sub, cert_issued_at, &grant.granted_by)
                .is_some()
            || until <= unix_now()
        {
            open.finish().await;
            return Err("access expired or revoked");
        }

        let start = RecordingStart {
            resource_kind: ResourceKind::Ssh,
            engine: Engine::Postgres,
            protocol: Protocol::Postgres,
            session: open.id().clone(),
            sub: current.sub.clone(),
            username: current.username.clone(),
            database: db_name,
            role: role_name,
            client_addr: peer.to_string(),
            started_at_ms: recording::now_ms(),
            instance: self.sessions.instance().to_owned(),
        };
        let recorder = host
            .record_sessions
            .then(|| self.recordings.start_with(start.clone(), None))
            .flatten()
            .map(Arc::new);

        tracing::info!(
            target: "pgate::audit",
            event = "ssh_session_start",
            session = %open.id(),
            sub = %current.sub,
            username = %current.username,
            host = %host.name,
            login = %grant.login,
            group = %grant.group,
            client_addr = %peer,
            "SSH session opened"
        );

        let session_id = open.id().clone();
        Ok(SshAccess {
            info: Arc::new(SshSessionInfo {
                session_id,
                host,
                login: grant.login,
                allow_port_forwarding: grant.allow_port_forwarding,
                identity: current,
                recorder,
            }),
            open,
            start,
            expires: UNIX_EPOCH + Duration::from_secs(until),
        })
    }
}

/// Waits until an active SSH session must be terminated (revocation, kill,
/// membership change, expiry, or graceful shutdown).
pub async fn wait_stop(
    open: &mut OpenSession,
    expires: SystemTime,
    shutdown: &CancelToken,
    drain_timeout: Duration,
) -> &'static str {
    let remaining = expires
        .duration_since(SystemTime::now())
        .unwrap_or_default();
    tokio::select! {
        reason = open.closed() => match reason {
            CloseReason::Killed { .. } => "killed",
            CloseReason::Locked { .. } => "revoked",
            CloseReason::MembershipChanged { .. } => "membership_changed",
        },
        _ = tokio::time::sleep(remaining) => "expired",
        _ = async {
            shutdown.cancelled().await;
            tokio::time::sleep(drain_timeout).await;
        } => "shutdown",
    }
}

/// Logs `ssh_session_end`, flushes any active recorder, and removes the session
/// from the registry.
pub async fn finish_session(
    start: &RecordingStart,
    open: OpenSession,
    recorder: Option<Arc<Recorder>>,
    reason: &str,
) {
    tracing::info!(
        target: "pgate::audit",
        event = "ssh_session_end",
        session = %start.session,
        sub = %start.sub,
        username = %start.username,
        host = %start.database,
        login = %start.role,
        %reason,
        "SSH session closed"
    );
    if let Some(rec) = recorder
        && let Ok(rec) = Arc::try_unwrap(rec)
    {
        rec.finish(reason).await;
    }
    open.finish().await;
}
