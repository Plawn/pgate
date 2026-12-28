//! Device enrollment wire types. Only the issuer sets a certificate binding.
use serde::{Deserialize, Serialize};

fn is_false(b: &bool) -> bool {
    !*b
}

fn default_posture() -> String {
    "unknown".into()
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceBinding {
    pub id: String,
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
    pub sub: String,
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
    pub id: String,
    pub sub: String,
    pub username: String,
    pub label: String,
    pub os: String,
    pub version: String,
    pub key_store: String,
    pub status: String,
    pub enrolled_at: i64,
    pub last_seen: i64,
    pub tpm_attested: bool,
    #[serde(default)]
    pub mdm_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdm_serial: Option<String>,
    #[serde(default = "default_posture")]
    pub posture_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture_checked_at: Option<i64>,
    pub decided_by: Option<String>,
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceDecision {
    pub id: String,
    pub reason: String,
}

/// Stable ID for the SHA-256 digest of the Ed25519 public key.
pub fn device_fingerprint(digest: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut id = String::from("dev_");
    for byte in digest {
        write!(id, "{byte:02x}").expect("writing to a string")
    }
    id
}
