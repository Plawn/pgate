//! Persistent device signing identity, separate from the ephemeral mTLS key.
use crate::{
    Result, fail,
    store::{Home, KeyStore},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use pyle_common::DeviceId;
use pyle_common::devices::{DeviceChallenge, DeviceProof};
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const SERVICE: &str = "pyle.devices.v1";

fn account(server: &str, sub: &str) -> Result<String> {
    let (url, base) = crate::normalize_server(server)?;
    if url.scheme() != "https"
        && !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
    {
        return Err(fail("HTTPS required for device enrollment"));
    }
    if sub.is_empty() || sub.len() > 256 || sub.chars().any(char::is_control) {
        return Err(fail("invalid device subject"));
    }
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(format!("{base}\0{sub}").as_bytes())))
}

fn signing_key(server: &str, sub: &str) -> Result<Ed25519KeyPair> {
    let account = account(server, sub)?;
    let _guard = Home::locate()?
        .profile(&format!(".device-{account}"))
        .lock()?;
    let unavailable = || fail("device identity requires an unlocked system keyring");
    let entry = crate::keyring::entry(SERVICE, &account).map_err(|_| unavailable())?;
    let bytes = match entry.get_secret() {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(keyring_core::Error::NoEntry) => {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed).map_err(|_| fail("device key generation failed"))?;
            entry.set_secret(&*seed).map_err(|_| unavailable())?;
            let saved = Zeroizing::new(entry.get_secret().map_err(|_| unavailable())?);
            if *saved != *seed {
                return Err(unavailable());
            }
            saved
        }
        Err(_) => return Err(unavailable()),
    };
    Ed25519KeyPair::from_seed_unchecked(&bytes)
        .map_err(|_| fail("invalid device identity in system keyring"))
}

fn fingerprint(key: &Ed25519KeyPair) -> DeviceId {
    DeviceId::from_digest(Sha256::digest(key.public_key().as_ref()).into())
}

/// Create or recover this OS account's device identity before preapproval.
/// The private key remains in the OS credential store between calls.
pub fn device_id(server: &str, sub: &str) -> Result<DeviceId> {
    signing_key(server, sub).map(|key| fingerprint(&key))
}

pub(crate) fn prove(
    server: &str,
    challenge: DeviceChallenge,
    csr: &str,
    store: KeyStore,
) -> Result<(DeviceId, DeviceProof)> {
    if challenge.nonce.len() != 44
        || !STANDARD
            .decode(&challenge.nonce)
            .is_ok_and(|bytes| bytes.len() == 32)
    {
        return Err(fail("invalid device challenge"));
    }
    let label =
        std::env::var("PYLE_DEVICE_NAME").unwrap_or_else(|_| std::env::consts::OS.to_owned());
    if label.trim().is_empty() || label.len() > 96 || label.chars().any(char::is_control) {
        return Err(fail(
            "PYLE_DEVICE_NAME must be nonempty and at most 96 bytes",
        ));
    }
    let key = signing_key(server, &challenge.sub)?;
    let mdm = crate::mdm::prove(&challenge.sub, &challenge.nonce, csr)?;
    let mut proof = DeviceProof {
        public_key: STANDARD.encode(key.public_key().as_ref()),
        nonce: challenge.nonce,
        signature: String::new(),
        label,
        os: std::env::consts::OS.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        key_store: match store {
            KeyStore::Memory => "memory",
            KeyStore::File => "file",
            KeyStore::SecureEnclave => "secure-enclave",
            KeyStore::Tpm => "tpm",
        }
        .into(),
        mdm,
    };
    proof.signature = STANDARD.encode(key.sign(&proof.message(&challenge.sub, csr)).as_ref());
    Ok((fingerprint(&key), proof))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires a working OS keyring, uses one random disposable account"]
    fn device_keyring_round_trip() {
        let server = "https://device-test.invalid";
        let mut random = [0; 32];
        getrandom::fill(&mut random).unwrap();
        let sub = STANDARD.encode(random);
        let entry = crate::keyring::entry(SERVICE, &account(server, &sub).unwrap()).unwrap();
        assert!(matches!(
            entry.get_secret(),
            Err(keyring_core::Error::NoEntry)
        ));
        let id = device_id(server, &sub).unwrap();
        let signed = prove(
            server,
            DeviceChallenge {
                nonce: STANDARD.encode([1; 32]),
                sub: pyle_common::Sub::of(&sub),
            },
            "test CSR",
            KeyStore::Memory,
        );
        entry.delete_credential().unwrap();
        let (second, proof) = signed.unwrap();
        assert_eq!(id, second);
        let key = STANDARD.decode(&proof.public_key).unwrap();
        let signature = STANDARD.decode(&proof.signature).unwrap();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
            .verify(&proof.message(&sub, "test CSR"), &signature)
            .unwrap();
    }

    #[test]
    fn separate_accounts_per_issuer_and_subject() {
        let a = account("https://a.example/", "alice").unwrap();
        assert_eq!(a, account("https://a.example", "alice").unwrap());
        assert_ne!(a, account("https://b.example", "alice").unwrap());
        assert_ne!(a, account("https://a.example", "bob").unwrap());
        assert!(account("http://a.example", "alice").is_err());
    }
}
