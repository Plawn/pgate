//! Device enrollment and per-resource minimum trust. The database, never
//! client metadata, is authoritative for device ownership and approval.
use crate::{config::PgateSettings, store::Store};
use base64::{Engine, engine::general_purpose::STANDARD};
use pgate_common::{
    DatabaseName, Identity, RoleName,
    devices::{DeviceBinding, DeviceChallenge, DeviceProof},
};
use r2e::prelude::*;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Disabled,
    Manual,
    Automatic,
    Preapproved,
    Managed,
    Attested,
}

#[derive(Clone, Copy, Debug, Deserialize, Default, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Requirement {
    Optional,
    #[default]
    Approved,
    Managed,
    Attested,
}

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Rule {
    pub require: Option<Requirement>,
    pub roles: BTreeMap<RoleName, Requirement>,
}

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct DeviceSettings {
    pub mode: Mode,
    pub default: Requirement,
    pub databases: BTreeMap<DatabaseName, Rule>,
    pub preapproved: BTreeMap<String, Vec<String>>,
    pub max_per_user: Option<std::num::NonZeroU32>,
    /// Optional AK registry for deployments with mixed device trust.
    pub tpm_enrollment: Option<String>,
    /// Generic MDM machine-certificate trust and posture synchronization.
    pub mdm: crate::mdm::MdmSettings,
}

pub fn valid_id(id: &str) -> bool {
    id.strip_prefix("dev_").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    })
}

/// Cumulative device trust requirements for a `(database, role)` pair.
/// MDM (`managed`) and TPM (`attested`) are independent properties combined by union.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EffectiveRequirements {
    pub approved: bool,
    pub mdm: bool,
    pub tpm: bool,
}

impl DeviceSettings {
    pub fn effective_requirements(&self, db: &str, role: &str) -> EffectiveRequirements {
        if !self.enabled() {
            return EffectiveRequirements::default();
        }
        let mut req = EffectiveRequirements::default();
        let mut add = |level: Requirement| match level {
            Requirement::Optional => {}
            Requirement::Approved => req.approved = true,
            Requirement::Managed => {
                req.approved = true;
                req.mdm = true;
            }
            Requirement::Attested => {
                req.approved = true;
                req.tpm = true;
            }
        };
        if self.mode == Mode::Managed {
            add(Requirement::Managed);
        }
        if self.mode == Mode::Attested {
            add(Requirement::Attested);
        }
        if let Some(rule) = self.databases.get(db) {
            let base = rule.require.unwrap_or(self.default);
            add(base);
            if let Some(&role_req) = rule.roles.get(role) {
                add(role_req);
            }
        } else {
            add(self.default);
        }
        req
    }

    pub fn enabled(&self) -> bool {
        self.mode != Mode::Disabled
    }

    pub fn validate(&self, s: &PgateSettings) -> Result<(), String> {
        if !self.enabled() {
            if !self.databases.is_empty()
                || !self.preapproved.is_empty()
                || self.tpm_enrollment.is_some()
                || self.max_per_user.is_some()
                || self.default != Requirement::Approved
                || self.mdm.has_ca()
                || self.mdm.webhook_secret.is_some()
                || self.mdm.provider.is_some()
                || self.mdm.max_posture_age_secs.is_some()
            {
                return Err("configure pgate.devices.mode before setting device rules".into());
            }
            return Ok(());
        }
        self.mdm.validate()?;
        if s.store.url().is_none() {
            return Err("device enrollment requires pgate.store.url".into());
        }
        if self.tpm_enrollment.is_some() && s.api.tpm_enrollment.is_some() {
            return Err("choose global or per-resource TPM enrollment".into());
        }
        if self.mode == Mode::Preapproved && self.preapproved.is_empty() {
            return Err("preapproved mode requires device fingerprints".into());
        }
        for (sub, ids) in &self.preapproved {
            if sub.trim().is_empty() || ids.is_empty() || !ids.iter().all(|id| valid_id(id)) {
                return Err("invalid device preapproval".into());
            }
        }
        let mut attested = self.default == Requirement::Attested || self.mode == Mode::Attested;
        let mut managed = self.default == Requirement::Managed || self.mode == Mode::Managed;
        for (db, rule) in &self.databases {
            let target = s
                .databases
                .get(db)
                .ok_or_else(|| format!("unknown device policy database {db}"))?;
            let base = rule.require.unwrap_or(self.default);
            attested |= base == Requirement::Attested;
            managed |= base == Requirement::Managed;
            for (role, level) in &rule.roles {
                if !target.roles.contains_key(role) {
                    return Err(format!("unknown role {role} on {db}"));
                }
                if *level < base
                    && !matches!(
                        (base, *level),
                        (Requirement::Attested, Requirement::Managed)
                            | (Requirement::Managed, Requirement::Attested)
                    )
                {
                    return Err(format!(
                        "role {db}/{role} weakens the database device requirement"
                    ));
                }
                attested |= *level == Requirement::Attested;
                managed |= *level == Requirement::Managed;
            }
        }
        if attested && self.tpm_enrollment.is_none() && s.api.tpm_enrollment.is_none() {
            return Err("attested device rules require a TPM enrollment registry".into());
        }
        if managed && !self.mdm.has_ca() {
            return Err("managed device rules require pgate.devices.mdm.ca_certs".into());
        }
        Ok(())
    }

    pub fn requirement(&self, db: &str, role: &str) -> Requirement {
        if !self.enabled() {
            return Requirement::Optional;
        }
        if self.mode == Mode::Attested {
            return Requirement::Attested;
        }
        let specific = self
            .databases
            .get(db)
            .and_then(|r| r.roles.get(role).copied().or(r.require))
            .unwrap_or(self.default);
        if self.mode == Mode::Managed {
            specific.max(Requirement::Managed)
        } else {
            specific
        }
    }
    pub fn accepts_legacy(&self) -> bool {
        !self.enabled()
            || (!matches!(self.mode, Mode::Attested | Mode::Managed)
                && (self.default == Requirement::Optional
                    || self
                        .databases
                        .values()
                        .any(|r| r.require == Some(Requirement::Optional))))
    }
}

pub fn unavailable(e: impl std::fmt::Display) -> HttpError {
    tracing::error!(error=%e,"device store unavailable");
    HttpError::from_status(
        StatusCode::SERVICE_UNAVAILABLE,
        "device registry unavailable",
    )
}

pub async fn challenge(store: &Store, sub: &str) -> Result<DeviceChallenge, HttpError> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(unavailable)?;
    store
        .device_challenge(sub, &nonce)
        .await
        .map_err(unavailable)?;
    Ok(DeviceChallenge {
        nonce: STANDARD.encode(nonce),
        sub: sub.into(),
    })
}

fn verified(proof: &DeviceProof, sub: &str, csr: &str) -> Option<(String, [u8; 32])> {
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
    let id = pgate_common::devices::device_fingerprint(Sha256::digest(key).into());
    Some((id, nonce))
}

pub async fn bind(
    store: &Store,
    user: &Identity,
    request: &pgate_common::api::CertRequest,
    mdm: &crate::mdm::MdmVerifier,
) -> Result<Option<DeviceBinding>, HttpError> {
    let settings = &store.devices;
    let Some(proof) = request.device.as_ref() else {
        return if settings.accepts_legacy() {
            Ok(None)
        } else {
            Err(HttpError::forbidden(
                "a device-aware pgate client is required",
            ))
        };
    };
    if !settings.enabled() {
        return Err(HttpError::forbidden("device registry disabled"));
    }
    let sub = user.sub.as_str();
    let (id, nonce) = verified(proof, sub, &request.csr)
        .ok_or_else(|| HttpError::forbidden("invalid device proof"))?;
    if pgate_ca::p256_csr_key(&request.csr).is_none() {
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
    let (status, created) = store
        .enroll(user, &binding, proof, verified_mdm.as_ref())
        .await
        .map_err(unavailable)?;
    if created {
        tracing::info!(
            target: "pgate::audit",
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
    match status.as_str() {
        "approved" => Ok(Some(binding)),
        "pending" => Err(HttpError::forbidden(format!(
            "device {} awaits administrator approval",
            binding.id
        ))),
        "quarantined" => Err(HttpError::forbidden(format!(
            "device {} is quarantined by MDM posture policy",
            binding.id
        ))),
        "serial_mismatch" => Err(HttpError::forbidden(format!(
            "device {} presented a different MDM hardware serial than enrolled",
            binding.id
        ))),
        "limit" => Err(HttpError::forbidden("active device limit reached")),
        "unlisted" => Err(HttpError::forbidden(format!(
            "device {} is not preapproved",
            binding.id
        ))),
        _ => Err(HttpError::forbidden("device revoked or unavailable")),
    }
}

pub async fn inventory(
    store: &Store,
    sub: Option<&str>,
) -> Result<pgate_common::devices::Inventory, HttpError> {
    let enabled = store.devices.enabled();
    let devices = if enabled {
        store.list_devices(sub).await.map_err(unavailable)?
    } else {
        Vec::new()
    };
    Ok(pgate_common::devices::Inventory { enabled, devices })
}

pub async fn decide(
    store: &Store,
    sessions: &crate::sessions::Sessions,
    author: pgate_common::Username,
    body: pgate_common::devices::DeviceDecision,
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
    tracing::info!(target:"pgate::audit",event,sub=%sub,device_id=%id,%author,reason,"device decision");
    Ok(serde_json::json!({"id":id,"status":status}))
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
        assert!(valid_id(&verified(&proof, "alice", "csr").unwrap().0));
        assert!(verified(&proof, "bob", "csr").is_none());
        assert!(verified(&proof, "alice", "other").is_none());
        let mut changed = proof.clone();
        changed.nonce = STANDARD.encode([2; 32]);
        assert!(verified(&changed, "alice", "csr").is_none());
        proof.key_store = "tpm".into();
        assert!(verified(&proof, "alice", "csr").is_none());
    }

    fn settings() -> PgateSettings {
        serde_yaml::from_str(
            r#"
store:
  url: postgres://localhost/test
devices:
  mode: manual
  default: optional
  tpm_enrollment: /etc/pgated/aks.json
  databases:
    demo:
      require: approved
      roles:
        writer: attested
databases:
  demo:
    host: localhost
    roles:
      reader: {}
      writer: {}
"#,
        )
        .unwrap()
    }

    #[test]
    fn policies_use_the_granted_role_and_reject_misconfiguration() {
        let mut s = settings();
        s.devices.validate(&s).unwrap();
        assert!(s.devices.accepts_legacy());
        assert_eq!(
            s.devices.requirement("demo", "writer"),
            Requirement::Attested
        );
        assert_eq!(
            s.devices.requirement("demo", "reader"),
            Requirement::Approved
        );
        assert_eq!(
            s.devices.requirement("other", "writer"),
            Requirement::Optional
        );
        s.devices.default = Requirement::Approved;
        assert!(!s.devices.accepts_legacy());
        s.devices.tpm_enrollment = None;
        assert!(s.devices.validate(&s).is_err());
        let mut s = settings();
        s.devices
            .databases
            .get_mut("demo")
            .unwrap()
            .roles
            .insert(RoleName::of("writer"), Requirement::Optional);
        assert!(s.devices.validate(&s).is_err());
        let mut s = settings();
        s.store.url = None;
        assert!(s.devices.validate(&s).is_err());
        let mut s = settings();
        s.devices.mode = Mode::Preapproved;
        assert!(s.devices.validate(&s).is_err());
        s.devices
            .preapproved
            .insert("alice".into(), vec!["dev_short".into()]);
        assert!(s.devices.validate(&s).is_err());
        s.devices
            .preapproved
            .insert("alice".into(), vec![format!("dev_{}", "a".repeat(64))]);
        s.devices.validate(&s).unwrap();
    }

    #[tokio::test]
    async fn legacy_certificates_and_store_outages() {
        let mut store = Store::memory();
        let mut user = Identity::of("alice", "alice", ["readers"]);
        assert!(store.device_allowed(&user, "demo", "reader").await);
        store.devices = settings().devices.into();
        assert!(!store.device_allowed(&user, "demo", "reader").await);
        assert!(store.device_allowed(&user, "other", "reader").await);
        user.device = Some(DeviceBinding {
            id: format!("dev_{}", "b".repeat(64)),
            tpm_attested: true,
            mdm_verified: false,
            mdm_serial: None,
        });
        assert!(!store.device_allowed(&user, "demo", "writer").await);
        assert!(!store.device_allowed(&user, "other", "reader").await);
    }
}
