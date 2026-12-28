//! Generic MDM posture webhook: `POST /api/v1/mdm/events`.
//!
//! Authorized by `pyle.devices.mdm.webhook_secret`, either as an HMAC-SHA256
//! signature (`X-Pyle-Signature: sha256=<hex>` with optional anti-replay
//! `X-Pyle-Timestamp`) or as `Authorization: Bearer <secret>`.
//! Rejects duplicate `event_id`s and out-of-order `observed_at` / `version`
//! observations so stale compliant events can never clear a newer quarantine.

use super::webhook::{decode_hex, signature};
use crate::locks::unix_now;

use pyle_common::devices::{MdmEvent, MdmEventStatus};
use r2e::prelude::*;
use ring::hmac;
use serde::Serialize;

use crate::config::PyleSettings;
use crate::mdm::provider::DevicePosture;
use crate::mdm::sync::{PostureObservation, apply_posture};
use crate::sessions::Sessions;
use crate::store::Store;

const REPLAY_WINDOW_SECS: u64 = 300;

#[derive(Debug, Serialize)]
pub struct MdmEventOutcome {
    pub serial: String,
    pub posture: String,
    pub applied: bool,
    pub devices_updated: usize,
    pub sessions_closed: usize,
}

#[controller(path = "/api/v1/mdm")]
pub struct MdmController {
    #[inject]
    settings: PyleSettings,
    #[inject]
    store: Store,
    #[inject]
    sessions: Sessions,
}

#[routes]
impl MdmController {
    #[post("/events")]
    async fn event(
        &self,
        headers: HeaderMap,
        body: bytes::Bytes,
    ) -> Result<Json<MdmEventOutcome>, HttpError> {
        authorize(
            self.settings
                .devices
                .mdm
                .webhook_secret
                .as_ref()
                .map(secrecy::ExposeSecret::expose_secret),
            &headers,
            &body,
            unix_now() as i64,
        )?;
        if !self.settings.devices.enabled() {
            return Err(HttpError::forbidden("device registry disabled"));
        }
        let event: MdmEvent = serde_json::from_slice(&body)
            .map_err(|e| HttpError::bad_request(format!("invalid MDM event: {e}")))?;
        let serial = event.serial.trim();
        if serial.is_empty() || serial.len() > 128 || serial.chars().any(char::is_control) {
            return Err(HttpError::bad_request("invalid device serial"));
        }
        let posture = match event.status {
            MdmEventStatus::Compliant => DevicePosture::Compliant {
                os_version: event.os_version,
                disk_encrypted: event.disk_encrypted,
            },
            MdmEventStatus::NonCompliant => DevicePosture::NonCompliant {
                reason: event
                    .reason
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or_else(|| "device reported non-compliant by MDM webhook".into()),
            },
            MdmEventStatus::Unenrolled => DevicePosture::Unenrolled,
        };

        let obs = PostureObservation {
            event_id: event.event_id.as_deref(),
            observed_at: event.observed_at,
            version: event.version,
        };
        let outcome = apply_posture(
            &self.store,
            &self.sessions,
            "mdm-webhook",
            serial,
            &posture,
            obs,
        )
        .await
        .map_err(crate::devices::unavailable)?;

        let (applied, devices_updated, sessions_closed) = match outcome {
            Some((u, c)) => (true, u, c),
            None => (false, 0, 0),
        };
        Ok(Json(MdmEventOutcome {
            serial: serial.to_owned(),
            posture: posture.status().into(),
            applied,
            devices_updated,
            sessions_closed,
        }))
    }
}

fn authorize(
    secret: Option<&str>,
    headers: &HeaderMap,
    body: &[u8],
    now: i64,
) -> Result<(), HttpError> {
    let Some(secret) = secret else {
        return Err(HttpError::not_found("not found"));
    };

    if let Some(sig_header) = signature(headers) {
        let provided = decode_hex(sig_header)
            .ok_or_else(|| HttpError::unauthorized("invalid X-Pyle-Signature format"))?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        if let Some(ts_str) = headers
            .get("x-pyle-timestamp")
            .and_then(|v| v.to_str().ok())
        {
            let ts: i64 = ts_str
                .parse()
                .map_err(|_| HttpError::unauthorized("invalid X-Pyle-Timestamp"))?;
            if now.abs_diff(ts) > REPLAY_WINDOW_SECS {
                return Err(HttpError::unauthorized("stale X-Pyle-Timestamp"));
            }
            let mut msg = format!("{ts_str}.").into_bytes();
            msg.extend_from_slice(body);
            return hmac::verify(&key, &msg, &provided)
                .map_err(|_| HttpError::unauthorized("invalid X-Pyle-Signature"));
        }
        return hmac::verify(&key, body, &provided)
            .map_err(|_| HttpError::unauthorized("invalid X-Pyle-Signature"));
    }

    super::access::require_bearer(
        headers,
        secret,
        "MDM webhook requires X-Pyle-Signature or Bearer token",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_status_uses_the_mdm_wire_names() {
        for status in ["compliant", "non_compliant", "unenrolled"] {
            let input = serde_json::json!({"serial":"test", "status":status});
            let event: MdmEvent = serde_json::from_value(input).unwrap();
            assert_eq!(serde_json::to_value(event.status).unwrap(), status);
        }
        let invalid = serde_json::json!({"serial":"test", "status":"unknown"});
        assert!(serde_json::from_value::<MdmEvent>(invalid).is_err());
    }

    #[test]
    fn authorizes_timestamped_hmac_and_rejects_replay() {
        let secret = "mdm-s3cret";
        let body = br#"{"serial":"C02XYZ","status":"non_compliant"}"#;
        let ts = 1_700_000_000i64;
        let mut msg = format!("{ts}.").into_bytes();
        msg.extend_from_slice(body);
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let tag = hmac::sign(&key, &msg);
        let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();

        let mut headers = HeaderMap::new();
        headers.insert("x-pyle-timestamp", ts.to_string().parse().unwrap());
        headers.insert("x-pyle-signature", format!("sha256={hex}").parse().unwrap());

        assert!(authorize(Some(secret), &headers, body, ts + 5).is_ok());
        assert!(authorize(Some(secret), &headers, body, ts + 600).is_err());
        assert!(authorize(Some(secret), &headers, b"tampered", ts + 5).is_err());

        let mut bearer = HeaderMap::new();
        bearer.insert("authorization", "Bearer mdm-s3cret".parse().unwrap());
        assert!(authorize(Some(secret), &bearer, body, ts).is_ok());
        assert!(authorize(None, &bearer, body, ts).is_err());
    }
}
