//! Device enrollment wire types. Only the issuer sets a certificate binding.
use crate::{DeviceId, Sub, Username};
use serde::{Deserialize, Serialize};

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceStatus {
    Pending,
    Approved,
    Revoked,
}

impl DeviceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PostureStatus {
    #[default]
    Unknown,
    Compliant,
    Quarantined,
}

impl PostureStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Compliant => "compliant",
            Self::Quarantined => "quarantined",
        }
    }
}

/// A decision can never leave a device pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Approved,
    Revoked,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceDecisionResponse {
    pub id: DeviceId,
    pub status: Decision,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceBinding {
    pub id: DeviceId,
    #[serde(default)]
    pub tpm_attested: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub mdm_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdm_serial: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceChallenge {
    pub nonce: String,
    pub sub: Sub,
}

/// Cryptographic proof that the client holds an MDM-deployed machine certificate
/// (for example in the macOS Secure Enclave / System Keychain).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MdmProof {
    /// PEM-encoded leaf machine certificate, optionally followed by intermediate CA certs.
    pub cert_chain_pem: String,
    /// Signature algorithm: `"ecdsa-p256-sha256"`, `"ecdsa-p384-sha384"`,
    /// `"rsa-pss-sha256"`, or `"rsa-pkcs1-sha256"`.
    pub algorithm: String,
    /// Base64-encoded signature over [`MdmProof::message`].
    pub signature: String,
}

impl MdmProof {
    /// Domain-separated message binding the MDM machine certificate to this
    /// subject, single-use challenge nonce, and exact PKCS#10 CSR.
    pub fn message(sub: &str, nonce: &str, csr: &str) -> Vec<u8> {
        let mut bytes = b"pyle-mdm-v1\0".to_vec();
        for field in [sub, nonce, csr] {
            bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
            bytes.extend_from_slice(field.as_bytes());
        }
        bytes
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceProof {
    pub public_key: String,
    pub nonce: String,
    pub signature: String,
    pub label: String,
    pub os: String,
    pub version: String,
    pub key_store: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdm: Option<MdmProof>,
}

impl DeviceProof {
    /// Domain-separated, unambiguous fields. Covers the exact PKCS#10 request.
    pub fn message(&self, sub: &str, csr: &str) -> Vec<u8> {
        let mut bytes = b"pyle-device-v1\0".to_vec();
        for field in [
            sub,
            &self.nonce,
            &self.public_key,
            &self.label,
            &self.os,
            &self.version,
            &self.key_store,
            csr,
        ] {
            bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
            bytes.extend_from_slice(field.as_bytes());
        }
        bytes
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub sub: Sub,
    pub username: Username,
    pub label: String,
    pub os: String,
    pub version: String,
    pub key_store: String,
    pub status: DeviceStatus,
    pub enrolled_at: i64,
    pub last_seen: i64,
    pub tpm_attested: bool,
    #[serde(default)]
    pub mdm_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdm_serial: Option<String>,
    #[serde(default)]
    pub posture_status: PostureStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture_checked_at: Option<i64>,
    pub decided_by: Option<Username>,
    pub decided_at: Option<i64>,
    pub reason: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MdmEventStatus {
    Compliant,
    NonCompliant,
    Unenrolled,
}

/// Generic push payload accepted by `POST /api/v1/mdm/events`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MdmEvent {
    pub serial: String,
    pub status: MdmEventStatus,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub disk_encrypted: Option<bool>,
    /// Optional unique event ID for replay deduplication.
    #[serde(default)]
    pub event_id: Option<String>,
    /// Optional observation timestamp (Unix seconds) to reject out-of-order events.
    #[serde(default)]
    pub observed_at: Option<i64>,
    /// Optional monotonically increasing posture version per serial.
    #[serde(default)]
    pub version: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Inventory {
    pub enabled: bool,
    pub devices: Vec<Device>,
}

pub type DeviceDecision = crate::decision::DecisionRequest<DeviceId>;
