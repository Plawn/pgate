//! Vendor-neutral MDM posture provider trait and generic HTTP implementation.

use std::future::Future;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::Value;

/// Posture reported by an MDM for a hardware serial / UDID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePosture {
    Compliant {
        os_version: Option<String>,
        disk_encrypted: Option<bool>,
    },
    NonCompliant {
        reason: String,
    },
    Unenrolled,
}

impl DevicePosture {
    pub(crate) fn quarantine_reason(&self) -> Option<&str> {
        match self {
            Self::Compliant { .. } => None,
            Self::NonCompliant { reason } => Some(reason),
            Self::Unenrolled => Some("device unenrolled from MDM"),
        }
    }

    pub(crate) fn status(&self) -> &'static str {
        if self.quarantine_reason().is_some() {
            "quarantined"
        } else {
            "compliant"
        }
    }
}

/// The MDM did not answer or returned an unreadable payload.
/// Never a reason to quarantine on its own.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct MdmError(pub String);

/// Generic interface implemented by any MDM integration (HTTP pull, Jamf,
/// Kandji, Fleet, Intune, or a test double).
pub trait MdmProvider: Send + Sync + 'static {
    fn name(&self) -> &str;
    fn check_device(
        &self,
        serial: &str,
    ) -> impl Future<Output = Result<DevicePosture, MdmError>> + Send;
}

/// Configuration for the vendor-neutral HTTP pull provider.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpMdmSettings {
    /// Human-readable name recorded in audit events (e.g. `"kandji"`, `"jamf"`, `"fleet"`).
    pub name: String,
    /// URL template containing `{serial}`, e.g. `https://mdm.example.com/api/devices/{serial}`.
    pub url: SecretString,
    /// Header carrying the API credential (default: `"Authorization"`).
    pub auth_header: String,
    /// Value of `auth_header`, e.g. `"Bearer <token>"`.
    pub auth_token: Option<secrecy::SecretString>,
    /// Dotted JSON path to a boolean indicating compliance (default: `"compliant"`).
    pub compliant_path: String,
    /// Optional dotted JSON path to a boolean indicating active MDM enrollment.
    pub managed_path: Option<String>,
    /// Optional dotted JSON path to a human-readable non-compliance reason.
    pub reason_path: Option<String>,
    /// Optional dotted JSON path to the OS version string.
    pub os_version_path: Option<String>,
    /// Optional dotted JSON path to a disk encryption boolean.
    pub disk_encrypted_path: Option<String>,
    /// HTTP timeout in seconds (default: 10).
    pub timeout_secs: u64,
    /// Polling interval in seconds (default: 300).
    pub interval_secs: u64,
}

impl Default for HttpMdmSettings {
    fn default() -> Self {
        Self {
            name: "mdm-http".into(),
            url: SecretString::default(),
            auth_header: "Authorization".into(),
            auth_token: None,
            compliant_path: "compliant".into(),
            managed_path: None,
            reason_path: None,
            os_version_path: None,
            disk_encrypted_path: None,
            timeout_secs: 10,
            interval_secs: 300,
        }
    }
}

impl HttpMdmSettings {
    pub fn validate(&self) -> Result<(), String> {
        if !self.url.expose_secret().contains("{serial}") {
            return Err("pyle.devices.mdm.provider.url must contain `{serial}`".into());
        }
        let sample =
            zeroize::Zeroizing::new(self.url.expose_secret().replace("{serial}", "SAMPLE"));
        crate::config::validate_https_url("pyle.devices.mdm.provider.url", &sample)?;
        if self.timeout_secs == 0 || self.interval_secs == 0 {
            return Err("pyle.devices.mdm.provider timeouts and intervals must be > 0".into());
        }
        if self.compliant_path.trim().is_empty() {
            return Err("pyle.devices.mdm.provider.compliant_path must not be empty".into());
        }
        Ok(())
    }
}

/// Generic HTTP/JSON MDM provider configurable for Jamf, Kandji, Fleet, Intune,
/// or any internal inventory service.
#[derive(Clone)]
pub struct HttpMdmProvider {
    settings: HttpMdmSettings,
    http: reqwest::Client,
}

impl HttpMdmProvider {
    pub fn new(settings: HttpMdmSettings) -> Result<Self, MdmError> {
        let http = crate::outbound::client(Duration::from_secs(settings.timeout_secs))
            .map_err(|e| MdmError(format!("http client: {e}")))?;
        Ok(Self { settings, http })
    }

    fn interpret(&self, body: &Value) -> Result<DevicePosture, MdmError> {
        if let Some(path) = &self.settings.managed_path {
            let managed = json_path(body, path)
                .and_then(Value::as_bool)
                .ok_or_else(|| MdmError(format!("missing boolean at `{path}` in MDM response")))?;
            if !managed {
                return Ok(DevicePosture::Unenrolled);
            }
        }
        let compliant = json_path(body, &self.settings.compliant_path)
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                MdmError(format!(
                    "missing boolean at `{}` in MDM response",
                    self.settings.compliant_path
                ))
            })?;
        if compliant {
            let os_version = self
                .settings
                .os_version_path
                .as_deref()
                .and_then(|p| json_path(body, p))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let disk_encrypted = self
                .settings
                .disk_encrypted_path
                .as_deref()
                .and_then(|p| json_path(body, p))
                .and_then(Value::as_bool);
            Ok(DevicePosture::Compliant {
                os_version,
                disk_encrypted,
            })
        } else {
            let reason = self
                .settings
                .reason_path
                .as_deref()
                .and_then(|p| json_path(body, p))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("device reported non-compliant by MDM")
                .to_owned();
            Ok(DevicePosture::NonCompliant { reason })
        }
    }
}

impl MdmProvider for HttpMdmProvider {
    fn name(&self) -> &str {
        &self.settings.name
    }

    async fn check_device(&self, serial: &str) -> Result<DevicePosture, MdmError> {
        let encoded: String = url::form_urlencoded::byte_serialize(serial.as_bytes()).collect();
        let target = zeroize::Zeroizing::new(
            self.settings
                .url
                .expose_secret()
                .replace("{serial}", &encoded),
        );
        let mut req = self.http.get(target.as_str());
        if let Some(token) = &self.settings.auth_token {
            req = req.header(
                &self.settings.auth_header,
                secrecy::ExposeSecret::expose_secret(token),
            );
        }
        let resp = req
            .send()
            .await
            .map_err(|e| MdmError(format!("request failed: {}", e.without_url())))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(DevicePosture::Unenrolled);
        }
        if !resp.status().is_success() {
            return Err(MdmError(format!("MDM HTTP {}", resp.status().as_u16())));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| MdmError(format!("invalid JSON: {e}")))?;
        self.interpret(&body)
    }
}

/// Traverses a dotted path like `"device.compliance.ok"` in a JSON value.
fn json_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = value;
    for segment in path.split('.') {
        cur = cur.get(segment)?;
    }
    Some(cur)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn generic_http_provider_interprets_nested_json_paths() {
        let provider = HttpMdmProvider::new(HttpMdmSettings {
            url: "https://mdm.example.com/devices/{serial}".into(),
            compliant_path: "status.compliant".into(),
            managed_path: Some("status.managed".into()),
            reason_path: Some("status.reason".into()),
            os_version_path: Some("os.version".into()),
            disk_encrypted_path: Some("security.filevault".into()),
            ..HttpMdmSettings::default()
        })
        .unwrap();

        assert_eq!(
            provider
                .interpret(&json!({
                    "status": { "managed": true, "compliant": true },
                    "os": { "version": "15.2" },
                    "security": { "filevault": true }
                }))
                .unwrap(),
            DevicePosture::Compliant {
                os_version: Some("15.2".into()),
                disk_encrypted: Some(true),
            }
        );

        assert_eq!(
            provider
                .interpret(&json!({
                    "status": { "managed": true, "compliant": false, "reason": "FileVault disabled" }
                }))
                .unwrap(),
            DevicePosture::NonCompliant {
                reason: "FileVault disabled".into()
            }
        );

        assert_eq!(
            provider
                .interpret(&json!({
                    "status": { "managed": false, "compliant": true }
                }))
                .unwrap(),
            DevicePosture::Unenrolled
        );
    }
}
