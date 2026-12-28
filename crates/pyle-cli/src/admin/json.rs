//! The JSON documents of `pyle admin locks|sessions|requests|audit` and
//! `pyle request ls|create` (docs/usage/cli-json.md). The names are those of the
//! control API; every key is always there, `null` when there is nothing.

use pyle_common::api::{AccessRequest, AuditEvent, RequestState, SessionInfo};
use pyle_common::{
    DatabaseName, DeviceId, Engine, GroupName, Protocol, RequestId, RoleName, SessionId, Sub,
    Username,
};
use serde::Serialize;

#[derive(Serialize)]
struct Session<'a> {
    id: &'a SessionId,
    sub: &'a Sub,
    username: &'a Username,
    database: &'a DatabaseName,
    engine: Engine,
    protocol: Protocol,
    role: &'a RoleName,
    client_addr: &'a str,
    application_name: Option<&'a str>,
    started_at: u64,
    expires_at: u64,
    instance: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<&'a DeviceId>,
}

pub(super) fn sessions(sessions: &[SessionInfo]) -> impl Serialize {
    #[derive(Serialize)]
    struct Sessions<'a> {
        sessions: Vec<Session<'a>>,
    }
    Sessions {
        sessions: sessions
            .iter()
            .map(|s| Session {
                id: &s.id,
                sub: &s.sub,
                username: &s.username,
                database: &s.database,
                engine: s.engine,
                protocol: s.protocol,
                role: &s.role,
                client_addr: &s.client_addr,
                application_name: s.application_name.as_deref(),
                started_at: s.started_at,
                expires_at: s.expires_at,
                instance: &s.instance,
                device_id: s.device_id.as_ref(),
            })
            .collect(),
    }
}

pub(crate) fn requests(requests: &[AccessRequest]) -> impl Serialize {
    #[derive(Serialize)]
    struct Requests<'a> {
        requests: Vec<Request<'a>>,
    }
    Requests {
        requests: requests.iter().map(request).collect(),
    }
}

#[derive(Serialize)]
pub(crate) struct Created<'a> {
    pub request: Request<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<&'static str>,
}

/// The CLI includes nulls for fields omitted by the control API.
#[derive(Serialize)]
pub(crate) struct Request<'a> {
    id: &'a RequestId,
    sub: &'a Sub,
    username: &'a Username,
    database: &'a DatabaseName,
    role: &'a RoleName,
    groups: &'a [GroupName],
    reason: &'a str,
    ttl_secs: std::num::NonZeroU64,
    requested_at: u64,
    status: &'static str,
    decided_by: Option<&'a Username>,
    decided_at: Option<u64>,
    expires_at: Option<u64>,
    note: Option<&'a str>,
}

pub(crate) fn request(r: &AccessRequest) -> Request<'_> {
    let (decided_by, decided_at, note) = match &r.state {
        RequestState::Pending => (None, None, None),
        RequestState::Approved {
            decided_by,
            decided_at,
            ..
        }
        | RequestState::Expired {
            decided_by,
            decided_at,
            ..
        } => (Some(decided_by), Some(*decided_at), None),
        RequestState::Denied {
            decided_by,
            decided_at,
            note,
        } => (
            Some(decided_by),
            Some(*decided_at),
            note.as_ref().map(pyle_common::Reason::as_str),
        ),
    };
    Request {
        id: &r.id,
        sub: &r.sub,
        username: &r.username,
        database: &r.database,
        role: &r.role,
        groups: &r.groups,
        reason: r.reason.as_str(),
        ttl_secs: r.ttl_secs,
        requested_at: r.requested_at,
        status: r.state.status(),
        decided_by,
        decided_at,
        expires_at: r.state.expires_at(),
        note,
    }
}

/// The API returns newest first. An exported trail reads oldest first.
pub(super) fn audit(events: &[AuditEvent], persisted: bool) -> impl Serialize {
    #[derive(Serialize)]
    struct Audit<'a> {
        persisted: bool,
        events: Vec<&'a AuditEvent>,
    }
    Audit {
        persisted,
        events: events.iter().rev().collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use pyle_common::{DatabaseName, RequestId, RoleName, Sub, Username};

    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn a_denied_request_has_every_key() {
        let asked = AccessRequest {
            id: RequestId::of("req1"),
            sub: Sub::of("s-1"),
            username: Username::of("bob"),
            database: DatabaseName::of("demo"),
            role: RoleName::of("demo_rw"),
            groups: vec![],
            reason: "incident".parse().unwrap(),
            ttl_secs: NonZeroU64::new(3600).unwrap(),
            requested_at: 10,
            state: RequestState::Denied {
                decided_by: Username::of("alice"),
                decided_at: 20,
                note: None,
            },
        };
        let document = serde_json::to_value(request(&asked)).unwrap();
        assert_eq!(document["status"], json!("denied"));
        assert_eq!(document["decided_by"], json!("alice"));
        assert_eq!(document["expires_at"], Value::Null);
        assert_eq!(document["note"], Value::Null);
        assert_eq!(document.as_object().unwrap().len(), 14);
    }
}
