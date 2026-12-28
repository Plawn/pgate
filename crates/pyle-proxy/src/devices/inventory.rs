use crate::store::Store;
use pyle_common::{
    Sub,
    decision::DecisionBody,
    devices::{Decision, DeviceDecision, DeviceDecisionResponse},
};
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
    sub: Option<&Sub>,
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
    body: DecisionBody,
    status: Decision,
) -> Result<DeviceDecisionResponse, HttpError> {
    if !store.devices.enabled() {
        return Err(HttpError::forbidden("device registry disabled"));
    }
    let DeviceDecision { id, reason } = DeviceDecision::try_from(body).map_err(|_| {
        HttpError::bad_request("expected a full device ID and a reason of 1-500 bytes")
    })?;
    let sub = store
        .decide_device(&id, &author, &reason, status)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| {
            HttpError::from_status(
                StatusCode::CONFLICT,
                "unknown device or invalid state transition",
            )
        })?;
    let event = match status {
        Decision::Approved => "device_approved",
        Decision::Revoked => {
            sessions.close_device(&id, Some(author.clone()));
            "device_revoked"
        }
    };
    tracing::info!(target:"pyle::audit",event,sub=%sub,device_id=%id,%author,reason=reason.as_str(),"device decision");
    Ok(DeviceDecisionResponse { id, status })
}
