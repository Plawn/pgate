//! The access requests of the stub: `/api/v1/requests` for alice who asks,
//! `/api/v1/admin/requests` for carol who answers.

use super::*;

const TO_ANSWER: &str = "/api/v1/admin/requests";

/// The answer to a route of the access requests; `None` for any other.
pub fn route(method: &str, path: &str, body: &[u8], state: &mut State) -> Option<(u16, Value)> {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    if path != "/api/v1/requests" && !path.starts_with(TO_ANSWER) {
        return None;
    }
    let refusal = |status: u16, error: &str| Some((status, json!({ "error": error })));
    if !state.store {
        return refusal(
            501,
            "access requests are disabled: pgated runs without a state store (pgate.store.url)",
        );
    }
    let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    match (method, path) {
        ("POST", "/api/v1/requests") => {
            if body["role"] != "demo_rw" {
                return refusal(403, "you may not ask for this role");
            }
            if state
                .requests
                .iter()
                .any(|known| known["status"] == "pending")
            {
                return refusal(409, "you already have a request waiting for this role");
            }
            let mut asked = body.clone();
            asked["id"] = json!(format!("req{}", state.requests.len() + 1));
            asked["sub"] = json!("sub-alice");
            asked["username"] = json!("alice");
            asked["groups"] = json!(["db-app-read"]);
            asked["requested_at"] = json!(1_000);
            asked["status"] = json!("pending");
            state.requests.insert(0, asked.clone());
            Some((200, asked))
        }
        ("GET", "/api/v1/requests") => Some((200, json!({ "requests": state.requests }))),
        ("GET", TO_ANSWER) if !state.admin && !state.approver => refusal(
            403,
            "this needs the pgate administrator role, or to be an approver",
        ),
        ("GET", TO_ANSWER) => {
            let all = query == "all=true";
            let listed: Vec<&Value> = state
                .requests
                .iter()
                .filter(|known| all || known["status"] == "pending")
                .collect();
            Some((200, json!({ "requests": listed })))
        }
        ("POST", answer) => {
            let mut parts = answer[TO_ANSWER.len()..].trim_matches('/').split('/');
            let (id, verdict) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            if !state.approver {
                return refusal(403, "you are not an approver of this request");
            }
            let Some(known) = state.requests.iter_mut().find(|known| known["id"] == id) else {
                return refusal(404, &format!("no access request \"{id}\""));
            };
            if known["status"] != "pending" {
                return refusal(409, "this request is not waiting for an answer");
            }
            known["decided_by"] = json!("carol");
            known["decided_at"] = json!(2_000);
            match verdict {
                "approve" => {
                    known["status"] = json!("approved");
                    let ttl = known["ttl_secs"].as_u64().unwrap();
                    known["expires_at"] = json!(u64::MAX / 2 + ttl);
                }
                _ => {
                    known["status"] = json!("denied");
                    known["note"] = body["reason"].clone();
                }
            }
            Some((200, known.clone()))
        }
        _ => refusal(404, "not found"),
    }
}
