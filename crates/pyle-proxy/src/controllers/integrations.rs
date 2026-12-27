//! Interactive JIT access-request approval callbacks for Slack and Microsoft Teams.
//!
//! Security model:
//! - Every Slack callback is verified with `X-Slack-Signature` (`v0=<HMAC-SHA256>`)
//!   and `X-Slack-Request-Timestamp` (anti-replay window: 5 minutes).
//! - Every Teams callback is verified with `X-Pyle-Signature` (`sha256=<HMAC-SHA256>`)
//!   or `Authorization: Bearer <teams_webhook_secret>`.
//! - Approvers are resolved strictly from immutable external identity bindings
//!   (`pgate_external_identities`: Slack `(team.id, user.id)`, Teams `(tenant_id, aad_object_id)`),
//!   never by mutable username/email.
//! - Before deciding, locks (`ensure_unlocked`) and group withdrawals
//!   (`memberships.current`) are enforced identically to the REST API.

use std::time::{SystemTime, UNIX_EPOCH};

use r2e::prelude::*;
use ring::hmac;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::access_requests::{AccessRequests, RequestError, Verdict};
use crate::config::PyleSettings;
use crate::controllers::certs::ensure_unlocked;
use crate::locks::Locks;
use crate::store::Store;

const SLACK_REPLAY_WINDOW_SECS: i64 = 300;

#[derive(Debug, Deserialize)]
struct SlackPayload {
    team: SlackTeam,
    user: SlackUser,
    #[serde(default)]
    actions: Vec<SlackAction>,
}

#[derive(Debug, Deserialize)]
struct SlackTeam {
    id: String,
}

#[derive(Debug, Deserialize)]
struct SlackUser {
    id: String,
}

#[derive(Debug, Deserialize)]
struct SlackAction {
    action_id: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct TeamsAction {
    action: String,
    request_id: String,
    /// Immutable Entra ID tenant ID (GUID).
    tenant_id: String,
    /// Immutable Entra ID user Object ID (`oid`).
    aad_object_id: String,
    #[serde(default)]
    note: Option<String>,
}

#[controller(path = "/api/v1/integrations")]
pub struct IntegrationsController {
    #[inject]
    settings: PyleSettings,
    #[inject]
    store: Store,
    #[inject]
    locks: Locks,
    #[inject]
    requests: AccessRequests,
}

#[routes]
impl IntegrationsController {
    #[post("/slack/actions")]
    async fn slack_action(
        &self,
        headers: HeaderMap,
        body: bytes::Bytes,
    ) -> Result<Json<Value>, HttpError> {
        let secret = self
            .settings
            .access_requests
            .slack_signing_secret
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret)
            .ok_or_else(|| HttpError::not_found("not found"))?;
        verify_slack_signature(secret, &headers, &body, now_unix())?;

        let raw_json = extract_slack_payload(&body)?;
        let payload: SlackPayload = serde_json::from_str(&raw_json)
            .map_err(|e| HttpError::bad_request(format!("invalid Slack payload: {e}")))?;
        let action = payload
            .actions
            .first()
            .ok_or_else(|| HttpError::bad_request("missing Slack action"))?;
        let verdict = match action.action_id.as_str() {
            "pyle_approve" => Verdict::Approve,
            "pyle_deny" => Verdict::Deny {
                note: Some("denied via Slack".into()),
            },
            _ => return Err(HttpError::bad_request("unknown Slack action_id")),
        };

        let (decided, approver_name) = self
            .apply_decision(
                "slack",
                &payload.team.id,
                &payload.user.id,
                &action.value,
                verdict,
            )
            .await?;
        Ok(Json(json!({
            "response_type": "in_channel",
            "replace_original": true,
            "text": format!(
                "pyle request `{}` ({}/{}) is now *{}* (by {}).",
                decided.id, decided.database, decided.role, decided.state.status(), approver_name
            )
        })))
    }

    #[post("/teams/actions")]
    async fn teams_action(
        &self,
        headers: HeaderMap,
        body: bytes::Bytes,
    ) -> Result<Json<Value>, HttpError> {
        let secret = self
            .settings
            .access_requests
            .teams_webhook_secret
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret)
            .ok_or_else(|| HttpError::not_found("not found"))?;
        verify_teams_secret(secret, &headers, &body)?;

        let action: TeamsAction = serde_json::from_slice(&body)
            .map_err(|e| HttpError::bad_request(format!("invalid Teams action: {e}")))?;
        let verdict = match action.action.as_str() {
            "approve" => Verdict::Approve,
            "deny" => Verdict::Deny {
                note: action.note.or_else(|| Some("denied via Teams".into())),
            },
            _ => return Err(HttpError::bad_request("action must be approve or deny")),
        };
        let (decided, _) = self
            .apply_decision(
                "teams",
                &action.tenant_id,
                &action.aad_object_id,
                &action.request_id,
                verdict,
            )
            .await?;
        Ok(Json(json!({
            "id": decided.id,
            "status": decided.state.status(),
            "database": decided.database,
            "role": decided.role,
        })))
    }
}

impl IntegrationsController {
    async fn apply_decision(
        &self,
        provider: &str,
        tenant_id: &str,
        external_user_id: &str,
        request_id: &str,
        verdict: Verdict,
    ) -> Result<(pyle_common::api::AccessRequest, String), HttpError> {
        let approver = self
            .store
            .scim_resolve_external_identity(provider, tenant_id, external_user_id)
            .await
            .map_err(|_| {
                HttpError::from_status(StatusCode::SERVICE_UNAVAILABLE, "store unavailable")
            })?
            .ok_or_else(|| {
                HttpError::forbidden(
                    "unmapped or inactive external approver identity (bind in pgate_external_identities)",
                )
            })?;

        // Enforce locks (fail-closed when lock store is unavailable) and active group withdrawals.
        ensure_unlocked(&self.locks, &approver.sub).map_err(|(_, err)| err)?;
        let (effective, _) = self
            .locks
            .memberships()
            .current(&approver, now_unix().max(0) as u64);

        let decided = self
            .requests
            .decide(&effective, request_id, verdict)
            .await
            .map_err(map_request_error)?;
        tracing::info!(
            target: "pyle::audit",
            event = "access_request_interactive_decision",
            source = provider,
            request = %decided.id,
            approver = %effective.username,
            status = decided.state.status(),
            "access request answered interactively"
        );
        Ok((decided, effective.username.to_string()))
    }
}

fn map_request_error(err: RequestError) -> HttpError {
    match err {
        RequestError::NotFound(m) => HttpError::not_found(m),
        RequestError::OwnRequest | RequestError::NotApprover | RequestError::NoRequestsToAnswer => {
            HttpError::forbidden(err.to_string())
        }
        RequestError::NotPending { .. } => {
            HttpError::from_status(StatusCode::CONFLICT, err.to_string())
        }
        RequestError::Disabled | RequestError::Store(_) => {
            HttpError::from_status(StatusCode::SERVICE_UNAVAILABLE, err.to_string())
        }
        other => HttpError::bad_request(other.to_string()),
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Verifies Slack's `v0=<hex>` HMAC-SHA256 signature and 5-minute replay window.
fn verify_slack_signature(
    secret: &str,
    headers: &HeaderMap,
    body: &[u8],
    now: i64,
) -> Result<(), HttpError> {
    let ts_str = headers
        .get("x-slack-request-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| HttpError::unauthorized("missing X-Slack-Request-Timestamp"))?;
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| HttpError::unauthorized("invalid X-Slack-Request-Timestamp"))?;
    if (now - ts).abs() > SLACK_REPLAY_WINDOW_SECS {
        return Err(HttpError::unauthorized("stale Slack request timestamp"));
    }
    let sig_hex = headers
        .get("x-slack-signature")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("v0="))
        .ok_or_else(|| HttpError::unauthorized("missing or malformed X-Slack-Signature"))?;
    let provided = decode_hex(sig_hex)
        .ok_or_else(|| HttpError::unauthorized("invalid hex in X-Slack-Signature"))?;

    let mut basestring = format!("v0:{ts_str}:").into_bytes();
    basestring.extend_from_slice(body);
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, &basestring, &provided)
        .map_err(|_| HttpError::unauthorized("invalid Slack signature"))
}

fn verify_teams_secret(secret: &str, headers: &HeaderMap, body: &[u8]) -> Result<(), HttpError> {
    if let Some(sig_hex) = headers
        .get("x-pyle-signature")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("sha256="))
    {
        let provided = decode_hex(sig_hex)
            .ok_or_else(|| HttpError::unauthorized("invalid X-Pyle-Signature"))?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        return hmac::verify(&key, body, &provided)
            .map_err(|_| HttpError::unauthorized("invalid Teams HMAC signature"));
    }
    let presented = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    match presented {
        Some(token) if constant_time_eq(token.as_bytes(), secret.as_bytes()) => Ok(()),
        _ => Err(HttpError::unauthorized("invalid Teams authorization")),
    }
}

/// Slack sends interactive payloads as `application/x-www-form-urlencoded`
/// (`payload=<url-encoded JSON>`), or raw JSON in tests.
fn extract_slack_payload(body: &[u8]) -> Result<String, HttpError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| HttpError::bad_request("Slack payload must be UTF-8"))?;
    if text.trim_start().starts_with('{') {
        return Ok(text.to_owned());
    }
    url::form_urlencoded::parse(body)
        .find(|(k, _)| k == "payload")
        .map(|(_, v)| v.into_owned())
        .ok_or_else(|| HttpError::bad_request("missing `payload` form parameter"))
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff = 0u8;
    for (x, y) in da.iter().zip(db.iter()) {
        diff |= std::hint::black_box(*x ^ *y);
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_slack_v0_hmac_and_rejects_replay() {
        let secret = "slack-signing-secret";
        let body = br#"payload=%7B%22team%22%3A%7B%22id%22%3A%22T123%22%7D%2C%22user%22%3A%7B%22id%22%3A%22U456%22%7D%7D"#;
        let ts = 1_700_000_000i64;
        let mut base = format!("v0:{ts}:").into_bytes();
        base.extend_from_slice(body);
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let tag = hmac::sign(&key, &base);
        let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();

        let mut headers = HeaderMap::new();
        headers.insert("x-slack-request-timestamp", ts.to_string().parse().unwrap());
        headers.insert("x-slack-signature", format!("v0={hex}").parse().unwrap());

        assert!(verify_slack_signature(secret, &headers, body, ts + 10).is_ok());
        assert!(verify_slack_signature(secret, &headers, body, ts + 600).is_err());
        assert!(verify_slack_signature(secret, &headers, b"tampered", ts + 10).is_err());
    }
}
