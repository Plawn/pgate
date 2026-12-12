//! The JSON documents of `pgate admin locks|sessions|requests|audit` and
//! `pgate request ls|create` (docs/usage/cli-json.md). The names are those of the
//! control API; every key is always there, `null` when there is nothing.

use pgate_common::api::{AccessRequest, AuditEvent, LockInfo, RequestState, SessionInfo};
use serde_json::{Value, json};

pub(super) fn locks(locks: &[LockInfo]) -> Value {
    let locks: Vec<Value> = locks
        .iter()
        .map(|lock| {
            json!({
                "sub": lock.sub,
                "username": lock.username,
                "reason": lock.reason,
                "author": lock.author,
                "created_at": lock.created_at,
                "expires_at": lock.expires_at,
            })
        })
        .collect();
    json!({ "locks": locks })
}

pub(super) fn sessions(sessions: &[SessionInfo]) -> Value {
    let sessions: Vec<Value> = sessions
        .iter()
        .map(|session| {
            let mut item = json!({
                "id": session.id,
                "sub": session.sub,
                "username": session.username,
                "database": session.database,
                "engine": session.engine,
                "protocol": session.protocol,
                "role": session.role,
                "client_addr": session.client_addr,
                "application_name": session.application_name,
                "started_at": session.started_at,
                "expires_at": session.expires_at,
                "instance": session.instance,
            });
            if let Some(id) = &session.device_id {
                item["device_id"] = json!(id);
            }
            item
        })
        .collect();
    json!({ "sessions": sessions })
}

pub(crate) fn requests(requests: &[AccessRequest]) -> Value {
    json!({ "requests": requests.iter().map(request).collect::<Vec<_>>() })
}

/// One access request; `status` is `pending`, `approved`, `denied` or
/// `expired`, the answer's keys `null` while there is none.
pub(crate) fn request(request: &AccessRequest) -> Value {
    let (decided_by, decided_at, expires_at, note) = match &request.state {
        RequestState::Pending => (None, None, None, None),
        RequestState::Approved {
            decided_by,
            decided_at,
            expires_at,
        }
        | RequestState::Expired {
            decided_by,
            decided_at,
            expires_at,
        } => (Some(decided_by), Some(decided_at), Some(expires_at), None),
        RequestState::Denied {
            decided_by,
            decided_at,
            note,
        } => (Some(decided_by), Some(decided_at), None, note.as_ref()),
    };
    json!({
        "id": request.id,
        "sub": request.sub,
        "username": request.username,
        "database": request.database,
        "role": request.role,
        "groups": request.groups,
        "reason": request.reason,
        "ttl_secs": request.ttl_secs,
        "requested_at": request.requested_at,
        "status": request.state.status(),
        "decided_by": decided_by,
        "decided_at": decided_at,
        "expires_at": expires_at,
        "note": note,
    })
}

/// Oldest first, as a reader of a trail expects; `persisted` false when
/// pgated keeps no trail in its store and these are the last events of one
/// instance.
pub(super) fn audit(events: &[AuditEvent], persisted: bool) -> Value {
    let events: Vec<Value> = events
        .iter()
        .rev()
        .map(|event| {
            json!({
                "at_ms": event.at_ms,
                "instance": event.instance,
                "event": event.event,
                "sub": event.sub,
                "username": event.username,
                "session": event.session,
                "database": event.database,
                "detail": event.detail,
            })
        })
        .collect();
    json!({ "persisted": persisted, "events": events })
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use pgate_common::{DatabaseName, RequestId, RoleName, Sub, Username};

    use super::*;

    #[test]
    fn a_denied_request_has_every_key() {
        let asked = AccessRequest {
            id: RequestId::of("req1"),
            sub: Sub::of("s-1"),
            username: Username::of("bob"),
            database: DatabaseName::of("demo"),
            role: RoleName::of("demo_rw"),
            groups: vec![],
            reason: "incident".into(),
            ttl_secs: NonZeroU64::new(3600).unwrap(),
            requested_at: 10,
            state: RequestState::Denied {
                decided_by: Username::of("alice"),
                decided_at: 20,
                note: None,
            },
        };
        let document = request(&asked);
        assert_eq!(document["status"], json!("denied"));
        assert_eq!(document["decided_by"], json!("alice"));
        assert_eq!(document["expires_at"], Value::Null);
        assert_eq!(document["note"], Value::Null);
        assert_eq!(document.as_object().unwrap().len(), 14);
    }
}
