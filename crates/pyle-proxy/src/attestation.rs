//! TPM2_CertifyCreation with restricted AKs enrolled out-of-band by IT.
use crate::{config::PyleSettings, store::Store};
use base64::{Engine, engine::general_purpose::STANDARD};
use pyle_common::api::{CertRequest, TpmChallenge, TpmProof};
use r2e::prelude::*;
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

type Nonce = [u8; 32];
type Point = [u8; 65];
type Enrollment = HashMap<String, Vec<Point>>;

#[derive(Clone)]
pub struct Attestation {
    keys: Option<Arc<Enrollment>>,
    local: Arc<Mutex<HashMap<Nonce, (String, Instant)>>>,
    store: Store,
}

fn parse_keys(data: &[u8]) -> Result<Enrollment, String> {
    let entries: HashMap<String, Vec<String>> =
        serde_json::from_slice(data).map_err(|e| format!("invalid TPM enrollment: {e}"))?;
    if entries.is_empty() {
        return Err("empty TPM enrollment".into());
    }
    let mut keys = HashMap::new();
    for (sub, list) in entries {
        if sub.trim().is_empty() || !(1..=16).contains(&list.len()) {
            return Err("expected 1-16 TPM keys per subject".into());
        }
        let mut points = Vec::new();
        for encoded in list {
            let der = STANDARD
                .decode(encoded)
                .map_err(|_| "invalid TPM key encoding")?;
            const SPKI: &[u8] = &[
                48, 89, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1,
                7, 3, 66, 0,
            ];
            if der.len() != 91 || !der.starts_with(SPKI) || der[26] != 4 {
                return Err("expected P-256 SPKI for TPM key".into());
            }
            points.push(der[26..].try_into().map_err(|_| "invalid TPM point")?);
        }
        keys.insert(sub, points);
    }
    Ok(keys)
}

#[producer]
pub async fn load_attestation(
    settings: PyleSettings,
    store: Store,
) -> Result<Attestation, BootError> {
    let keys = if let Some(path) = settings
        .api
        .tpm_enrollment
        .or(settings.devices.tpm_enrollment)
    {
        let data = std::fs::read(path).map_err(|e| format!("cannot load TPM enrollment: {e}"))?;
        Some(Arc::new(parse_keys(&data)?))
    } else {
        None
    };
    Ok(Attestation {
        keys,
        local: Default::default(),
        store,
    })
}

fn denied() -> HttpError {
    HttpError::forbidden("a fresh TPM attestation from an enrolled device is required")
}
fn unavailable(e: impl std::fmt::Display) -> HttpError {
    tracing::error!(error=%e,"TPM challenge store unavailable");
    HttpError::internal("cannot verify TPM challenge")
}

impl Attestation {
    pub async fn challenge(&self, sub: &str) -> Result<TpmChallenge, HttpError> {
        if !self
            .keys
            .as_ref()
            .is_some_and(|keys| keys.contains_key(sub))
        {
            return Err(denied());
        }
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(unavailable)?;
        if self.store.is_shared() {
            self.store
                .save_challenge(sub, &nonce)
                .await
                .map_err(unavailable)?;
        } else {
            let mut active = self.local.lock().map_err(unavailable)?;
            let now = Instant::now();
            active.retain(|_, (_, expiry)| *expiry > now);
            let for_sub = active.values().filter(|(owner, _)| owner == sub).count();
            if for_sub >= 16 {
                return Err(HttpError::from_status(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many pending TPM challenges for this user",
                ));
            }
            if active.len() >= 4096 {
                return Err(HttpError::internal("too many pending TPM challenges"));
            }
            active.insert(nonce, (sub.to_owned(), now + Duration::from_secs(90)));
        }
        Ok(TpmChallenge {
            challenge: STANDARD.encode(nonce),
        })
    }

    pub async fn check(&self, sub: &str, request: &CertRequest) -> Result<(), HttpError> {
        if self.store.devices.tpm_enrollment.is_some() && request.attestation.is_none() {
            return Ok(());
        }
        let Some(keys) = &self.keys else {
            return if request.attestation.is_none() {
                Ok(())
            } else {
                Err(denied())
            };
        };
        let aks = keys.get(sub).ok_or_else(denied)?;
        let proof = request.attestation.as_ref().ok_or_else(denied)?;
        let point = pyle_ca::p256_csr_key(&request.csr).ok_or_else(denied)?;
        let nonce = verify(aks, proof, &point).ok_or_else(denied)?;
        let used = if self.store.is_shared() {
            self.store
                .consume_challenge(sub, &nonce)
                .await
                .map_err(unavailable)?
        } else {
            let mut active = self.local.lock().map_err(unavailable)?;
            if active.get(&nonce).is_some_and(|(owner, _)| owner == sub) {
                active
                    .remove(&nonce)
                    .is_some_and(|(_, expiry)| expiry > Instant::now())
            } else {
                false
            }
        };
        if !used {
            return Err(denied());
        }
        Ok(())
    }
}

// SHA-256 Name digest of the *exact* TPMT_PUBLIC template created by pyle.
// ECC, fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, sign,
// empty policy, null symmetric algorithm, ECDSA/SHA-256, NIST P-256, null KDF.
fn object_name(point: &Point) -> [u8; 32] {
    Sha256::new()
        .chain_update([
            0, 35, 0, 11, 0, 4, 4, 114, 0, 0, 0, 16, 0, 24, 0, 11, 0, 3, 0, 16, 0, 32,
        ])
        .chain_update(&point[1..33])
        .chain_update([0, 32])
        .chain_update(&point[33..])
        .finalize()
        .into()
}

// Accept only the fixed TPMS_ATTEST layout for the SHA-256 AK profile.
// The nonce comes from signed extraData, never a separate request field.
fn verify(aks: &[Point], proof: &TpmProof, point: &Point) -> Option<Nonce> {
    if proof.attestation.len() != 228 || proof.signature.len() > 96 {
        return None;
    }
    let blob = STANDARD.decode(&proof.attestation).ok()?;
    let signature = STANDARD.decode(&proof.signature).ok()?;
    if blob.len() != 171
        || !blob.starts_with(&[0xff, 0x54, 0x43, 0x47, 0x80, 0x1a, 0, 34, 0, 11])
        || blob[42..44] != [0, 32]
        || blob[101..105] != [0, 34, 0, 11]
        || blob[105..137] != object_name(point)
        || blob[137..139] != [0, 32]
        || !aks.iter().any(|ak| {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, ak)
                .verify(&blob, &signature)
                .is_ok()
        })
    {
        return None;
    }
    blob[44..76].try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    // Public test vector from swtpm and tpm2-tools, no private key material.
    const AK: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4u8uXfsevex5Nl5nSqcGhTYVQ4olABL7Tb43OeTMfC9lEvEWtibssf9w3Lzk6/WkdwgTpOAUp3fLSNd12jb+GQ==";
    const CLAIM: &str = "/1RDR4AaACIACxrcAUoRBR8xF6c/wQaINC5hZZ1WH4K6e+WWPWm0MV0NACA4Ej7Jh9zMCGJods6kUiRubEa3Z0zfJkd9nXl0u9qUrgAAAAAAAEQyxviwAwv4G7wBdY4tFg/wXTYAIgALQkQKtCsM4vn/RS6vUEDzA2aVfEOZ9I/eXDfhSZb6mNsAIF2gQbrA7jE1rrsMrfukl8ahh3+ugy3T0fj3qHG4JehU";
    #[test]
    fn swtpm_creation_bound_to_csr_and_ak() {
        let keys = parse_keys(serde_json::json!({"alice":[AK]}).to_string().as_bytes()).unwrap();
        let data=STANDARD.decode("AFgAIwALAAQEcgAAABAAGAALAAMAEAAg1eq4DzOh27wUZvnGTxnTDuetnGBPBwF37PSZV7lSEioAIKd5b7+bNLhHiLP3OXm+Eb3XF0sAoF3DSJMCI+MLGPb8").unwrap();
        let mut point = [4; 65];
        point[1..33].copy_from_slice(&data[24..56]);
        point[33..].copy_from_slice(&data[58..]);
        let mut proof=TpmProof{attestation:CLAIM.into(), signature:"MEQCIH+Cy3VkcmfEGc/0O7ue0t0nTknp7PxqNzmNPNQKKFSmAiAYrZLlGwqoteyHLSoNXVNB4kKfACd1jKiDoaKmJo/1Sg==".into()};
        assert!(verify(&keys["alice"], &proof, &point).is_some());
        assert!(verify(&[point], &proof, &point).is_none());
        point[3] ^= 1;
        assert!(verify(&keys["alice"], &proof, &point).is_none());
        point[3] ^= 1;
        proof.signature.clear();
        assert!(verify(&keys["alice"], &proof, &point).is_none());
        for invalid in ["{}", r#"{"a":[]}"#, r#"{"a":["AAAA"]}"#] {
            assert!(parse_keys(invalid.as_bytes()).is_err())
        }
    }

    #[tokio::test]
    async fn challenge_bound_to_subject_single_use_and_expiring() {
        use rcgen::{PublicKeyData, SigningKey};
        let ak = rcgen::KeyPair::generate().unwrap();
        let client = rcgen::KeyPair::generate().unwrap();
        let point = ak.der_bytes().try_into().unwrap();
        let policy = Attestation {
            keys: Some(Arc::new(HashMap::from([
                ("alice".into(), vec![point]),
                ("bob".into(), vec![point]),
            ]))),
            local: Default::default(),
            store: Store::memory(),
        };
        assert!(policy.challenge("unknown").await.is_err());
        let mut request = CertRequest {
            delegation: None,
            device: None,
            device_capable: false,
            csr: rcgen::CertificateParams::default()
                .serialize_request(&client)
                .unwrap()
                .pem()
                .unwrap(),
            ttl_secs: None,
            attestation: None,
        };
        assert!(policy.check("alice", &request).await.is_err());
        for expire in [false, true] {
            let nonce: Nonce = STANDARD
                .decode(policy.challenge("alice").await.unwrap().challenge)
                .unwrap()
                .try_into()
                .unwrap();
            let mut claim = STANDARD.decode(CLAIM).unwrap();
            claim[44..76].copy_from_slice(&nonce);
            claim[105..137]
                .copy_from_slice(&object_name(&pyle_ca::p256_csr_key(&request.csr).unwrap()));
            request.attestation = Some(TpmProof {
                attestation: STANDARD.encode(&claim),
                signature: STANDARD.encode(ak.sign(&claim).unwrap()),
            });
            if expire {
                policy.local.lock().unwrap().get_mut(&nonce).unwrap().1 = Instant::now();
            }
            assert!(policy.check("bob", &request).await.is_err());
            assert_eq!(policy.check("alice", &request).await.is_ok(), !expire);
            assert!(policy.check("alice", &request).await.is_err());
        }
    }

    #[tokio::test]
    #[ignore = "requires an isolated PYLE_TEST_STORE_URL"]
    async fn concurrent_nodes_cannot_reuse_challenge() {
        let url = std::env::var("PYLE_TEST_STORE_URL").unwrap();
        let a = Store::connect(&url, Duration::from_secs(5)).await.unwrap();
        let b = Store::connect(&url, Duration::from_secs(5)).await.unwrap();
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).unwrap();
        a.save_challenge("alice", &nonce).await.unwrap();
        assert!(!b.consume_challenge("bob", &nonce).await.unwrap());
        let (first, second) = tokio::join!(
            a.consume_challenge("alice", &nonce),
            b.consume_challenge("alice", &nonce)
        );
        assert_ne!(first.unwrap(), second.unwrap());
        assert!(!a.consume_challenge("alice", &nonce).await.unwrap());
    }
}
