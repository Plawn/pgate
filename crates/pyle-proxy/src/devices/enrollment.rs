use super::{Mode, unavailable};
use crate::store::Store;
use base64::{Engine, engine::general_purpose::STANDARD};
use pyle_common::{
    DeviceId, Identity, Sub,
    devices::{DeviceBinding, DeviceChallenge, DeviceProof},
};
use r2e::prelude::*;
use ring::signature::{ED25519, UnparsedPublicKey};
use sha2::{Digest, Sha256};

pub(crate) enum Enrollment {
    Approved { created: bool },
    Pending { created: bool },
    Quarantined,
    SerialMismatch,
    LimitReached,
    Unlisted,
    Revoked,
}

impl Enrollment {
    fn created_status(&self) -> Option<&'static str> {
        match self {
            Self::Approved { created: true } => Some("approved"),
            Self::Pending { created: true } => Some("pending"),
            _ => None,
        }
    }
}

pub async fn challenge(store: &Store, sub: &Sub) -> Result<DeviceChallenge, HttpError> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(unavailable)?;
    store
        .device_challenge(sub, &nonce)
        .await
        .map_err(unavailable)?;
    Ok(DeviceChallenge {
        nonce: STANDARD.encode(nonce),
        sub: sub.clone(),
    })
}

fn verified(proof: &DeviceProof, sub: &str, csr: &str) -> Option<(DeviceId, [u8; 32])> {
    for field in [&proof.os, &proof.label, &proof.version, &proof.key_store] {
        if field.trim().is_empty() || field.len() > 96 || field.chars().any(char::is_control) {
            return None;
        }
    }
    if proof.nonce.len() != 44 || proof.public_key.len() != 44 || proof.signature.len() != 88 {
        return None;
    }
    let nonce = STANDARD.decode(&proof.nonce).ok()?.try_into().ok()?;
    let key: [u8; 32] = STANDARD.decode(&proof.public_key).ok()?.try_into().ok()?;
    let signature = STANDARD.decode(&proof.signature).ok()?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&proof.message(sub, csr), &signature)
        .ok()?;
    let id = DeviceId::from_digest(Sha256::digest(key).into());
    Some((id, nonce))
}

pub async fn bind(
    store: &Store,
    user: &Identity,
    request: &pyle_common::api::CertRequest,
    mdm: &crate::mdm::MdmVerifier,
) -> Result<Option<DeviceBinding>, HttpError> {
    let settings = &store.devices;
    let Some(proof) = request.device.as_ref() else {
        return if settings.accepts_legacy() {
            Ok(None)
        } else {
            Err(HttpError::forbidden(
                "a device-aware pyle client is required",
            ))
        };
    };
    if !settings.enabled() {
        return Err(HttpError::forbidden("device registry disabled"));
    }
    let sub = user.sub.as_str();
    let (id, nonce) = verified(proof, sub, &request.csr)
        .ok_or_else(|| HttpError::forbidden("invalid device proof"))?;
    if pyle_ca::p256_csr_key(&request.csr).is_none() {
        return Err(HttpError::bad_request("expected a signed P-256 CSR"));
    }
    // Called only after attestation::check verified any supplied TPM claim.
    let tpm_attested = request.attestation.is_some();
    if settings.mode == Mode::Attested && !tpm_attested {
        return Err(HttpError::forbidden("attested TPM required"));
    }
    let verified_mdm = match &proof.mdm {
        Some(mdm_proof) => Some(mdm.verify(sub, &proof.nonce, &request.csr, mdm_proof)?),
        None => None,
    };
    if settings.mode == Mode::Managed && verified_mdm.is_none() {
        return Err(HttpError::forbidden(
            "MDM machine certificate proof required",
        ));
    }
    if !store
        .consume_device_challenge(sub, &nonce)
        .await
        .map_err(unavailable)?
    {
        return Err(HttpError::forbidden(
            "device challenge expired or already used",
        ));
    }
    let binding = DeviceBinding {
        id,
        tpm_attested,
        mdm_verified: verified_mdm.is_some(),
        mdm_serial: verified_mdm.as_ref().map(|m| m.serial.clone()),
    };
    let enrollment = store
        .enroll(user, &binding, proof, verified_mdm.as_ref())
        .await
        .map_err(unavailable)?;
    if let Some(status) = enrollment.created_status() {
        tracing::info!(
            target: "pyle::audit",
            event = "device_enrolled",
            sub,
            username = %user.username,
            device_id = %binding.id,
            status = %status,
            tpm_attested,
            mdm_verified = binding.mdm_verified,
            mdm_serial = binding.mdm_serial.as_deref().unwrap_or(""),
            "device enrolled"
        );
    }
    match enrollment {
        Enrollment::Approved { .. } => Ok(Some(binding)),
        Enrollment::Pending { .. } => Err(HttpError::forbidden(format!(
            "device {} awaits administrator approval",
            binding.id
        ))),
        Enrollment::Quarantined => Err(HttpError::forbidden(format!(
            "device {} is quarantined by MDM posture policy",
            binding.id
        ))),
        Enrollment::SerialMismatch => Err(HttpError::forbidden(format!(
            "device {} presented a different MDM hardware serial than enrolled",
            binding.id
        ))),
        Enrollment::LimitReached => Err(HttpError::forbidden("active device limit reached")),
        Enrollment::Unlisted => Err(HttpError::forbidden(format!(
            "device {} is not preapproved",
            binding.id
        ))),
        Enrollment::Revoked => Err(HttpError::forbidden("device revoked or unavailable")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn proofs_bind_subject_csr_nonce_and_reported_metadata() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[3; 32]).unwrap();
        let mut proof = DeviceProof {
            public_key: STANDARD.encode(key.public_key().as_ref()),
            nonce: STANDARD.encode([1; 32]),
            signature: String::new(),
            os: "macos".into(),
            label: "office".into(),
            version: "test".into(),
            key_store: "memory".into(),
            mdm: None,
        };
        proof.signature = STANDARD.encode(key.sign(&proof.message("alice", "csr")).as_ref());
        assert_eq!(
            verified(&proof, "alice", "csr").unwrap().0,
            DeviceId::from_digest(Sha256::digest(key.public_key().as_ref()).into())
        );
        assert!(verified(&proof, "bob", "csr").is_none());
        assert!(verified(&proof, "alice", "other").is_none());
        let mut changed = proof.clone();
        changed.nonce = STANDARD.encode([2; 32]);
        assert!(verified(&changed, "alice", "csr").is_none());
        proof.key_store = "tpm".into();
        assert!(verified(&proof, "alice", "csr").is_none());
    }
}
