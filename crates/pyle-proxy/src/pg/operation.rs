//! Narrow PostgreSQL action roles. Compare complete frontend messages, never
//! try to infer the effects of arbitrary SQL from a prefix or keyword.
use super::session::{ClientSession, SessionContext};
use crate::{
    config::DatabaseSettings,
    locks::{LockState, unix_now},
    policy::{Decision, Grant},
};
use pyle_common::{RoleName, Sub};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Observe,
    RequireApproval,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    #[serde(default)]
    pub mode: Mode,
    pub subjects: Vec<Sub>,
}

impl Operation {
    pub(crate) fn validate(&self, role: &RoleName, db: &DatabaseSettings) -> Result<(), String> {
        if db.strict_audit.is_none() || db.engine != pyle_common::Engine::Postgres {
            return Err("operations require PostgreSQL with strict_audit".into());
        }
        let name = role.as_str();
        if self.subjects.is_empty()
            || !db.roles.contains_key(role)
            || name.len() > 63
            || !name.starts_with(|c: char| c.is_ascii_lowercase())
            || !name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        {
            return Err("operations require explicit subjects and a configured lowercase SQL identifier as role".into());
        }
        Ok(())
    }

    pub(crate) fn allows_session(&self, grant: &Grant, subject: &Sub) -> bool {
        self.mode == Mode::Observe || (grant.request.is_some() && self.subjects.contains(subject))
    }
}

pub(crate) struct Guard<'a> {
    pub operation: &'a Operation,
    pub grant: &'a Grant,
    pub client: &'a ClientSession,
    pub session: &'a str,
    pub ctx: &'a SessionContext,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl Guard<'_> {
    fn approved(&self) -> bool {
        let Some(request) = &self.grant.request else {
            return false;
        };
        let now = unix_now();
        let id = &self.client.identity;
        if now >= self.expires_at
            || now >= request.expires_at
            || !self.operation.subjects.contains(&id.sub)
            || !matches!(self.ctx.locks.check(&id.sub), LockState::Free)
        {
            return false;
        }
        let (current, _) = self.ctx.locks.memberships().current(id, self.issued_at);
        matches!(self.ctx.policy.authorize(&current,self.grant.database.as_str(),self.grant.role.as_str()),
            Decision::Allow(latest) if latest.role==self.grant.role && latest.request.as_ref()==Some(request))
    }

    /// Called after the receipt is durable, immediately before forwarding.
    pub(crate) fn permits(&self, frame: &[u8]) -> bool {
        if frame == b"X\0\0\0\x04" {
            return true;
        }
        let role = &self.grant.role;
        let allowed = frame[0] == b'Q' && exact_call(role.as_str(), &frame[5..]) && self.approved();
        let observe = self.operation.mode == Mode::Observe;
        let kind = match frame[0] {
            b'Q' => "query",
            b'P' => "parse",
            b'B' => "bind",
            b'E' => "execute",
            _ => "other",
        };
        tracing::info!(target:"pyle::audit",event="pg_operation",sub=%self.client.identity.sub,
            database=%self.grant.database,%role,session=self.session,kind,observe,allowed,
            request=self.grant.request.as_ref().map(|r|r.id.as_str()),"operation approval check");
        observe || allowed
    }
}

fn exact_call(role: &str, body: &[u8]) -> bool {
    let Some(sql) = body.strip_suffix(&[0]) else {
        return false;
    };
    let sql = sql.strip_suffix(b";").unwrap_or(sql);
    sql == format!("CALL pyle_actions.{role}()").as_bytes()
}

#[test]
fn action_matches_one_complete_call_only() {
    assert!(exact_call("refresh", b"CALL pyle_actions.refresh();\0"));
    for body in [
        b"CALL pyle_actions.refresh(); SELECT 1\0".as_slice(),
        b"CALL pyle_actions.refresh()\0x\0",
        b"CALL pyle_actions.refresh(1)\0",
        b"CALL pyle_actions.other()\0",
        b"CALL pyle_actions.refresh()",
    ] {
        assert!(!exact_call("refresh", body));
    }
}
