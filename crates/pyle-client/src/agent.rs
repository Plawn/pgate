//! In-process client identity agent. No signing RPC or network control port.
//! A TLS identity is scoped to one profile generation. Other processes obtain
//! their own short-lived identity using OIDC, never another process's key.
use crate::{
    Http, Profile, ProfileDir, Result, fail,
    session::{self, Credentials},
    store::KeyStore,
    unix_secs,
};
use rcgen::PublicKeyData;
use rustls::{
    SignatureScheme,
    pki_types::{CertificateDer, SubjectPublicKeyInfoDer, pem::PemObject},
    sign::{CertifiedKey, Signer, SigningKey},
};
use std::{
    collections::HashMap,
    fmt,
    path::PathBuf,
    sync::{Arc, LazyLock, Mutex},
    time::SystemTime,
};

#[cfg(target_os = "linux")]
#[path = "agent/linux.rs"]
mod tpm;
#[cfg(windows)]
#[path = "agent/windows.rs"]
mod tpm;

const SCHEME: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;

#[derive(Clone)]
pub(crate) struct Key {
    pub(crate) store: KeyStore,
    handle: Arc<Handle>,
}

enum Handle {
    Software(Box<rcgen::KeyPair>),
    #[cfg(any(target_os = "linux", windows))]
    Tpm(Box<tpm::Key>),
    #[cfg(target_os = "macos")]
    Enclave(security_framework::key::SecKey, Vec<u8>),
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SigningKey").field(&self.store).finish()
    }
}

impl Key {
    pub(crate) fn new(store: KeyStore) -> Result<Self> {
        crate::enterprise::policy()?.check(store, false)?;
        let handle = match store {
            #[cfg(any(target_os = "linux", windows))]
            KeyStore::Tpm => Handle::Tpm(Box::new(
                tpm::Key::create().map_err(|e| fail(format!("TPM signing unavailable: {e}")))?,
            )),
            #[cfg(not(any(target_os = "linux", windows)))]
            KeyStore::Tpm => return Err(fail("TPM profiles require Linux or Windows")),
            KeyStore::Memory | KeyStore::File => Handle::Software(Box::new(
                rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
                    .map_err(|_| fail("could not generate client key"))?,
            )),
            #[cfg(target_os = "macos")]
            KeyStore::SecureEnclave => {
                use security_framework::key::{GenerateKeyOptions, KeyType, SecKey, Token};
                // No keychain location: this is a transient Secure Enclave key.
                let key = SecKey::new(GenerateKeyOptions::default()
                    .set_key_type(KeyType::ec_sec_prime_random())
                    .set_size_in_bits(256)
                    .set_token(Token::SecureEnclave))
                    .map_err(|_| fail("Secure Enclave unavailable. To explicitly use an in-memory key set PYLE_KEY_STORE=memory and sign in again"))?;
                let public = key
                    .public_key()
                    .and_then(|k| k.external_representation())
                    .ok_or_else(|| fail("cannot get Secure Enclave public key"))?;
                Handle::Enclave(key, public.bytes().to_vec())
            }
            #[cfg(not(target_os = "macos"))]
            KeyStore::SecureEnclave => {
                return Err(fail("this profile requires the macOS Secure Enclave"));
            }
        };
        Ok(Self {
            store,
            handle: Arc::new(handle),
        })
    }
    pub(crate) fn attest(
        &self,
        http: &Http,
        server: &str,
        token: &str,
    ) -> Result<Option<pyle_common::api::TpmProof>> {
        let Some(ak) = std::env::var_os("PYLE_TPM_AK") else {
            return Ok(None);
        };
        #[cfg(target_os = "linux")]
        if let Handle::Tpm(key) = self.handle.as_ref() {
            use base64::{Engine, engine::general_purpose::STANDARD};
            let handle = ak
                .to_str()
                .and_then(|s| s.strip_prefix("0x"))
                .filter(|s| s.len() == 8)
                .and_then(|s| u32::from_str_radix(s, 16).ok())
                .filter(|h| (0x81000000..=0x81ffffff).contains(h))
                .ok_or_else(|| fail("PYLE_TPM_AK must be a persistent TPM handle (0x81xxxxxx)"))?;
            #[derive(serde::Serialize)]
            struct ChallengeRequest {}
            let reply = http.post_json(
                &format!("{server}/api/v1/certs/challenge"),
                token,
                &ChallengeRequest {},
            )?;
            if reply.status != 200 {
                return Err(fail(format!("TPM challenge refused ({})", reply.status)));
            }
            let challenge: pyle_common::api::TpmChallenge = reply.json("TPM challenge")?;
            let nonce: [u8; 32] = STANDARD
                .decode(challenge.challenge)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| fail("invalid TPM challenge"))?;
            return key
                .attest(&format!("0x{handle:08x}"), &nonce)
                .map(Some)
                .map_err(|e| fail(format!("TPM attestation failed: {e}")));
        }
        let _ = (ak, http, server, token);
        Err(fail("PYLE_TPM_AK requires PYLE_KEY_STORE=tpm on Linux"))
    }

    pub(crate) fn file_pem(&self) -> Option<String> {
        match self.handle.as_ref() {
            Handle::Software(pair) if self.store == KeyStore::File => Some(pair.serialize_pem()),
            _ => None,
        }
    }

    pub(crate) fn certified(&self, pem: &str) -> Result<Arc<CertifiedKey>> {
        let cert = CertificateDer::from_pem_slice(pem.as_bytes())
            .map_err(|_| fail("invalid client certificate"))?;
        let key = CertifiedKey::new(vec![cert], Arc::new(self.clone()));
        key.keys_match()
            .map_err(|_| fail("issued certificate does not match the client key"))?;
        Ok(Arc::new(key))
    }
}
impl PublicKeyData for Key {
    fn der_bytes(&self) -> &[u8] {
        match self.handle.as_ref() {
            Handle::Software(pair) => pair.der_bytes(),
            #[cfg(any(target_os = "linux", windows))]
            Handle::Tpm(k) => &k.public,
            #[cfg(target_os = "macos")]
            Handle::Enclave(_, public) => public,
        }
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}
impl rcgen::SigningKey for Key {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        match self.handle.as_ref() {
            Handle::Software(pair) => pair.sign(message),
            #[cfg(any(target_os = "linux", windows))]
            Handle::Tpm(k) => k.sign(message).map_err(|_| rcgen::Error::RemoteKeyError),
            #[cfg(target_os = "macos")]
            Handle::Enclave(key, _) => key
                .create_signature(
                    security_framework::key::Algorithm::ECDSASignatureMessageX962SHA256,
                    message,
                )
                .map_err(|_| rcgen::Error::RemoteKeyError),
        }
    }
}
impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SCHEME)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.subject_public_key_info().into())
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ECDSA
    }
}
impl Signer for Key {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        rcgen::SigningKey::sign(self, message)
            .map_err(|_| rustls::Error::General("client signing failed".into()))
    }
    fn scheme(&self) -> SignatureScheme {
        SCHEME
    }
}

struct Identity {
    store: KeyStore,
    generation: Option<String>,
    subject: pyle_common::Sub,
    server: String,
    expires: u64,
    tls: Arc<CertifiedKey>,
}
static IDENTITIES: LazyLock<Mutex<HashMap<PathBuf, Identity>>> = LazyLock::new(Default::default);

pub(crate) fn forget(dir: &ProfileDir) {
    IDENTITIES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&dir.dir);
}

pub(crate) fn remember(dir: &ProfileDir, profile: &Profile, credentials: &Credentials) {
    let mut keys = IDENTITIES.lock().unwrap_or_else(|e| e.into_inner());
    keys.retain(|_, k| k.expires > unix_secs(SystemTime::now()));
    if profile.key_store == KeyStore::File {
        keys.remove(&dir.dir);
        return;
    }
    keys.insert(
        dir.dir.clone(),
        Identity {
            store: profile.key_store,
            generation: profile.generation.clone(),
            subject: profile.identity.sub.clone(),
            server: profile.server.clone(),
            expires: unix_secs(credentials.certificate.not_after),
            tls: credentials.tls.clone(),
        },
    );
}

fn cached(dir: &ProfileDir, p: &Profile) -> Option<Arc<CertifiedKey>> {
    let keys = IDENTITIES.lock().unwrap_or_else(|e| e.into_inner());
    let k = keys.get(&dir.dir)?;
    (k.generation == p.generation
        && k.store == p.key_store
        && k.server == p.server
        && k.subject == p.identity.sub
        && k.expires > unix_secs(SystemTime::now()) + 5)
        .then(|| k.tls.clone())
}

pub(crate) async fn identity(dir: &ProfileDir, p: &Profile) -> Result<Arc<CertifiedKey>> {
    if let Some(key) = cached(dir, p) {
        return Ok(key);
    }
    let dir = dir.clone();
    let expected = p.clone();
    tokio::task::spawn_blocking(move || {
        let _guard = dir.lock()?;
        let mut current = dir.load()?.ok_or_else(|| fail(session::LOGIN_AGAIN))?;
        if expected.server != current.server
            || expected.generation != current.generation
            || expected.identity.sub != current.identity.sub
            || expected.key_store != current.key_store
            || current.key_store == KeyStore::File
            || current.not_after <= unix_secs(SystemTime::now())
        {
            return Err(fail("login changed, reconnect to pyle"));
        }
        if let Some(key) = cached(&dir, &current) {
            return Ok(key);
        }
        let h = Http::new();
        let token = session::refresh_locked(&h, &dir, &mut current)?;
        let cred = session::issue(&h, &current.server, token.expose(), current.key_store)?;
        if cred.certificate.identity.sub != current.identity.sub {
            return Err(fail("unexpected certificate identity"));
        }
        remember(&dir, &current, &cred);
        Ok(cred.tls)
    })
    .await
    .map_err(|_| fail("client identity task failed"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires an isolated swtpm on port 2321"]
    fn simulated_tpm_csr() {
        use x509_parser::{certification_request::X509CertificationRequest, prelude::FromDer};
        let key = Key {
            store: KeyStore::Tpm,
            handle: Arc::new(Handle::Tpm(Box::new(tpm::Key::simulated().unwrap()))),
        };
        assert!(key.file_pem().is_none());
        let request = rcgen::CertificateParams::default()
            .serialize_request(&key)
            .unwrap();
        let (_, csr) = X509CertificationRequest::from_der(request.der()).unwrap();
        csr.verify_signature().unwrap();
        let Handle::Tpm(k) = key.handle.as_ref() else {
            panic!("expected TPM")
        };
        // swtpm has no kernel resource manager. Free the transient slots
        // used by createprimary and sign, exclusively on this test simulator.
        assert!(
            std::process::Command::new("/usr/bin/tpm2_flushcontext")
                .args(["-T", "swtpm:host=127.0.0.1,port=2321", "-t"])
                .status()
                .unwrap()
                .success()
        );
        let proof = k.attest("0x81010044", &[9; 32]).unwrap();
        assert_eq!(proof.attestation.len(), 228);
        assert!(!proof.signature.is_empty());
    }
    fn signing_roundtrip(store: KeyStore) {
        let key = Key::new(store).unwrap();
        assert!(key.file_pem().is_none());
        let params = rcgen::CertificateParams::default();
        let csr = params.serialize_request(&key).unwrap();
        assert!(!csr.der().is_empty());
        let cert = params.self_signed(&key).unwrap();
        let signed = key.certified(&cert.pem()).unwrap();
        assert!(
            signed
                .key
                .choose_scheme(&[SignatureScheme::RSA_PSS_SHA256])
                .is_none()
        );
        let signer = signed.key.choose_scheme(&[SCHEME]).unwrap();
        assert!(!signer.sign(b"test").unwrap().is_empty());
        assert!(
            Key::new(KeyStore::Memory)
                .unwrap()
                .certified(&cert.pem())
                .is_err()
        );
    }
    #[test]
    fn memory_key_stays_in_process() {
        signing_roundtrip(KeyStore::Memory);
    }
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires a physical Mac with a Secure Enclave"]
    fn enclave_signs_without_export() {
        signing_roundtrip(KeyStore::SecureEnclave);
    }
    #[cfg(any(target_os = "linux", windows))]
    #[test]
    #[ignore = "requires a TPM with ECDSA P-256 support"]
    fn tpm_signs_without_export() {
        signing_roundtrip(KeyStore::Tpm)
    }
}
