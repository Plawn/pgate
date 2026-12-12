//! Device enrollment wire types. Only the issuer sets a certificate binding.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceBinding {
    pub id: String,
    #[serde(default)]
    pub tpm_attested: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceChallenge {
    pub nonce: String,
    pub sub: String,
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
}

impl DeviceProof {
    /// Domain-separated, unambiguous fields. Covers the exact PKCS#10 request.
    pub fn message(&self, sub: &str, csr: &str) -> Vec<u8> {
        let mut bytes = b"pgate-device-v1\0".to_vec();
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
    pub decided_by: Option<String>,
    pub decided_at: Option<i64>,
    pub reason: Option<String>,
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
