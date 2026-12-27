use super::*;
use crate::{
    locks::{LockState, unix_now},
    metrics,
    pg::{
        session::SessionSlot,
        upstream::{Target, UpstreamAuth},
    },
    policy::Decision,
    recording,
    sessions::{CloseReason, NewSession, OpenSession},
};
use pyle_common::{
    Engine, RoleName,
    recording::{RecordedStatement, RecordingStart},
};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) struct Access {
    pub target: Arc<Target>,
    pub role: RoleName,
    pub auth: UpstreamAuth,
    pub start: RecordingStart,
    pub open: OpenSession,
    expires: SystemTime,
    _slot: SessionSlot,
    _metric: metrics::ActiveSession,
    peer: Arc<Peer>,
}
impl Peer {
    pub async fn authorize(
        self: &Arc<Self>,
        engine: Engine,
        database: &str,
        user: &str,
        app: Option<String>,
    ) -> Result<Access, &'static str> {
        let result = self.open(engine, database, user, app).await;
        if let Err(reason) = &result {
            tracing::warn!(
                target: "pyle::audit",
                event = "db_access_denied",
                engine = engine.as_str(),
                protocol = self.protocol.as_str(),
                %database,
                role = user,
                sub = %self.certificate.identity.sub,
                %reason,
                "access refused"
            )
        }
        result
    }
    async fn open(
        self: &Arc<Self>,
        engine: Engine,
        database: &str,
        user: &str,
        app: Option<String>,
    ) -> Result<Access, &'static str> {
        let c = &self.certificate;
        let ctx = &self.context;
        let cert_issued_at = c
            .issued_at
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let until = c
            .not_after
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let id = &c.identity;
        let free = || matches!(ctx.locks.check(&id.sub), LockState::Free);
        if !free() || until <= unix_now() {
            return Err("identity unavailable or expired");
        }
        let slot = ctx.sessions.try_acquire().ok_or("too many sessions")?;
        let memberships = ctx.locks.memberships();
        let (current, _) = memberships.current(id, cert_issued_at);
        memberships.record(&current, until).await;
        let requested = if user.is_empty() {
            id.username.as_str()
        } else {
            user
        };
        if current.delegation.is_some() {
            return Err("access denied");
        }
        let Decision::Allow(grant) = ctx.policy.authorize(&current, database, requested) else {
            return Err("access denied");
        };
        let target = ctx
            .targets
            .get(database)
            .filter(|t| t.engine == engine)
            .ok_or("access denied")?
            .clone();
        let role = grant.role;
        if !ctx
            .locks
            .store()
            .device_allowed(id, database, role.as_str())
            .await
        {
            return Err("device not authorized for this role");
        }
        let auth = target.role(&role).ok_or("access denied")?.clone();
        if target
            .step_up()
            .is_some_and(|a| a.check(&id.authentication, unix_now()).is_err())
        {
            return Err("step-up required");
        }
        let expires_at = grant
            .request
            .as_ref()
            .map_or(until, |req| req.expires_at.min(until));
        let protocol = self.protocol;
        if protocol == Protocol::ClickhouseNative && target.native_port.is_none() {
            return Err("native protocol unavailable");
        }
        let app = app.map(|a| {
            a.chars()
                .filter(char::is_ascii_graphic)
                .take(63)
                .collect::<String>()
        });
        let open = ctx
            .registry
            .open(NewSession {
                resource_kind: pyle_common::ResourceKind::Database,
                device_id: id.device.as_ref().map(|d| d.id.clone()),
                engine,
                protocol,
                sub: id.sub.clone(),
                username: id.username.clone(),
                database: target.name.clone(),
                role: role.clone(),
                client_addr: self.addr.to_string(),
                started_at: unix_now(),
                expires_at,
                granted_by: grant.granted_by.clone(),
                cert_issued_at,
                application_name: app.clone(),
            })
            .await;
        if !ctx
            .locks
            .store()
            .device_allowed(id, database, role.as_str())
            .await
            || !free()
            || memberships
                .revokes(&id.sub, cert_issued_at, &grant.granted_by)
                .is_some()
            || expires_at <= unix_now()
        {
            open.finish().await;
            return Err("access expired or revoked");
        }
        let start = RecordingStart {
            resource_kind: pyle_common::ResourceKind::Database,
            engine,
            protocol,
            session: open.id().clone(),
            sub: id.sub.clone(),
            username: id.username.clone(),
            database: target.name.clone(),
            role: role.clone(),
            client_addr: self.addr.to_string(),
            started_at_ms: recording::now_ms(),
            instance: ctx.registry.instance().into(),
        };
        let (name, wire) = (engine.as_str(), protocol.as_str());
        tracing::info!(
            target: "pyle::audit",
            event = "db_session_start",
            device_id = id.device.as_ref().map(|d|d.id.as_str()),
            engine = name,
            protocol = wire,
            sub = %id.sub,
            username = %id.username,
            %role,
            %database,
            session = %open.id(),
            application_name = app.as_deref(),
            "session opened"
        );
        Ok(Access {
            target,
            role,
            auth,
            start,
            open,
            expires: UNIX_EPOCH + std::time::Duration::from_secs(expires_at),
            _slot: slot,
            _metric: metrics::opened(database, name, wire),
            peer: self.clone(),
        })
    }
}

impl Access {
    pub async fn stop(&mut self) -> &'static str {
        let remaining = self
            .expires
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        tokio::select! {
            reason = self.open.closed() => match reason {
                CloseReason::Killed { .. } => "killed",
                CloseReason::Locked { .. } => "revoked",
                CloseReason::MembershipChanged { .. } => "membership_changed",
            },
            _ = tokio::time::sleep(remaining) => "expired",
            _ = async {
                self.peer.shutdown.cancelled().await;
                tokio::time::sleep(self.peer.context.drain_timeout).await
            } => "shutdown",
        }
    }

    pub async fn end(self, reason: &str) {
        let s = &self.start;
        tracing::info!(
            target: "pyle::audit",
            event = "db_session_end",
            device_id = self.peer.certificate.identity.device.as_ref().map(|d|d.id.as_str()),
            engine = s.engine.as_str(),
            protocol = s.protocol.as_str(),
            session = %s.session,
            sub = %s.sub,
            username = %s.username,
            database = %s.database,
            role = %s.role,
            %reason,
            "session closed"
        );
        self.open.finish().await
    }
}
pub fn log(start: &RecordingStart, statement: &RecordedStatement, max: usize) {
    let text = &statement.statement;
    let sql = &text[..text.floor_char_boundary(max.min(text.len()))];
    tracing::info!(
        target: "pyle::audit",
        event = "db_query",
        engine = start.engine.as_str(),
        protocol = start.protocol.as_str(),
        sub = %start.sub,
        username = %start.username,
        database = %start.database,
        role = %start.role,
        session = %start.session,
        statement = crate::audit::content(sql),
        truncated = statement.truncated || sql.len() != text.len(),
        kind = statement.kind.as_str(),
        "database query"
    )
}
