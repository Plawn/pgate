//! OpenSSH certificate extension that carries the SSO identity.
//!
//! Stored in the non-critical extension map under [`SSH_IDENTITY_EXTENSION`],
//! using the same JSON schema version and size limits as the X.509 extension.

use pyle_common::{Acr, Authentication, Identity};
use serde::{Deserialize, Serialize};

use crate::CaError;
use crate::extension::{
    IDENTITY_VERSION, MAX_GROUPS, MAX_PAYLOAD_BYTES, MAX_SUB_CHARS, OLDEST_IDENTITY_VERSION,
};

/// OpenSSH certificate extension name carrying the pyle SSO identity.
pub const SSH_IDENTITY_EXTENSION: &str = "pyle-identity@pyle.dev";

#[derive(Serialize, Deserialize)]
struct Payload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<pyle_common::devices::DeviceBinding>,
    v: u8,
    username: String,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    admin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_time: Option<u64>,
}

/// Encodes `identity` as a JSON string for the OpenSSH certificate extension.
pub(crate) fn encode(identity: &Identity) -> Result<String, CaError> {
    if identity.delegation.is_some() {
        return Err(CaError::InvalidRequest(
            "database delegations cannot mint SSH credentials".into(),
        ));
    }
    if identity.sub.is_empty() {
        return Err(CaError::InvalidRequest("empty subject".into()));
    }
    if identity.sub.chars().count() > MAX_SUB_CHARS {
        return Err(CaError::IdentityTooLarge(format!(
            "subject is longer than {MAX_SUB_CHARS} characters"
        )));
    }
    if identity.groups.len() > MAX_GROUPS {
        return Err(CaError::IdentityTooLarge(format!(
            "{} groups, at most {MAX_GROUPS} fit in a certificate",
            identity.groups.len()
        )));
    }
    let json = serde_json::to_string(&Payload {
        v: IDENTITY_VERSION,
        device: identity.device.clone(),
        username: identity.username.to_string(),
        groups: identity.groups.iter().map(ToString::to_string).collect(),
        admin: identity.is_admin,
        acr: identity
            .authentication
            .acr
            .as_ref()
            .map(ToString::to_string),
        auth_time: identity.authentication.at,
    })
    .map_err(|e| CaError::Signing(e.to_string()))?;
    if json.len() > MAX_PAYLOAD_BYTES {
        return Err(CaError::IdentityTooLarge(format!(
            "identity encodes to {} bytes, at most {MAX_PAYLOAD_BYTES} fit in a certificate",
            json.len()
        )));
    }
    Ok(json)
}

/// Rebuilds the identity from the certificate's principal (`sub`) and
/// extension JSON value.
pub(crate) fn decode(sub: &str, value: &str) -> Result<Identity, CaError> {
    let bad = |what: &str| CaError::InvalidCertificate(format!("ssh identity extension: {what}"));
    if value.len() > MAX_PAYLOAD_BYTES {
        return Err(bad("too large"));
    }
    let payload: Payload = serde_json::from_str(value).map_err(|_| bad("malformed JSON"))?;
    if !(OLDEST_IDENTITY_VERSION..=IDENTITY_VERSION).contains(&payload.v) {
        return Err(bad(&format!("unsupported version {}", payload.v)));
    }
    if payload.groups.len() > MAX_GROUPS {
        return Err(bad("too many groups"));
    }
    let invalid = |e: pyle_common::InvalidName| CaError::InvalidCertificate(e.to_string());
    let authentication = Authentication {
        acr: payload.acr.map(Acr::new).transpose().map_err(invalid)?,
        at: payload.auth_time,
    };
    Identity::parse(sub, payload.username, payload.groups)
        .map(|identity| {
            identity
                .with_device(payload.device)
                .with_admin(payload.admin)
                .with_authentication(authentication)
        })
        .map_err(invalid)
}
