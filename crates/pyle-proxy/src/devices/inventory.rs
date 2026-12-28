use super::valid_id;
use crate::store::Store;
use r2e::prelude::*;

pub fn unavailable(e: impl std::fmt::Display) -> HttpError {
    tracing::error!(error=%e,"device store unavailable");
    HttpError::from_status(
        StatusCode::SERVICE_UNAVAILABLE,
        "device registry unavailable",
    )
}

pub async fn inventory(
    store: &Store,
    sub: Option<&str>,
) -> Result<pyle_common::devices::Inventory, HttpError> {
    let enabled = store.devices.enabled();
    let devices = if enabled {
        store.list_devices(sub).await.map_err(unavailable)?
    } else {
        Vec::new()
    };
    Ok(pyle_common::devices::Inventory { enabled, devices })
}

pub async fn decide(
    store: &Store,
    sessions: &crate::sessions::Sessions,
    author: pyle_common::Username,
    body: pyle_common::devices::DeviceDecision,
    revoke: bool,
) -> Result<serde_json::Value, HttpError> {
    if !store.devices.enabled() {
        return Err(HttpError::forbidden("device registry disabled"));
    }
    let id = body.id;
    let reason = body.reason.trim();
    if !valid_id(&id)
        || reason.is_empty()
        || reason.len() > 500
        || reason.chars().any(char::is_control)
    {
        return Err(HttpError::bad_request(
            "expected a full device ID and a reason of 1-500 bytes",
        ));
    }
    let sub = store
        .decide_device(&id, author.as_str(), reason, revoke)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| {
            HttpError::from_status(
                StatusCode::CONFLICT,
                "unknown device or invalid state transition",
            )
        })?;
    let status = if revoke { "revoked" } else { "approved" };
    let event = if revoke {
        "device_revoked"
    } else {
        "device_approved"
    };
    if revoke {
        sessions.close_device(&id, Some(author.clone()));
    }
    tracing::info!(target:"pyle::audit",event,sub=%sub,device_id=%id,%author,reason,"device decision");
    Ok(serde_json::json!({"id":id,"status":status}))
}
