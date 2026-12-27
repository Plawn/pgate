//! Pluggable CA signing backend (`PEM`, HashiCorp Vault, AWS KMS, PKCS#11).
//!
//! Any hardware or remote KMS that implements [`CaSigner`] can sign short-lived
//! user certificates and upstream database certificates without exposing the
//! CA private key to `pyled`'s memory or filesystem.

use rcgen::{KeyPair, PublicKeyData, SignatureAlgorithm, SigningKey};

use crate::CaError;

/// A cryptographic signing backend for an X.509 Certificate Authority.
pub trait CaSigner: Send + Sync + 'static {
    /// Signature algorithm matching the CA certificate's public key.
    fn algorithm(&self) -> &'static SignatureAlgorithm;

    /// Raw public key bytes (the BIT STRING payload of SubjectPublicKeyInfo),
    /// verified against the CA certificate at boot.
    fn public_key_raw(&self) -> &[u8];

    /// Signs the X.509 TBSCertificate bytes, returning the ASN.1 DER signature
    /// (for ECDSA) or raw signature bytes (for Ed25519 / RSA).
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CaError>;
}

/// Local PEM private key signer (default backend).
pub struct PemSigner {
    key: KeyPair,
}

// Omit the signing material, including the underlying provider's Debug output.
impl std::fmt::Debug for PemSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PemSigner").finish_non_exhaustive()
    }
}

impl PemSigner {
    pub fn from_pem(key_pem: &str) -> Result<Self, CaError> {
        let key = KeyPair::from_pem(key_pem)
            .map_err(|e| CaError::InvalidCa(format!("private key: {e}")))?;
        Ok(Self { key })
    }
}

impl CaSigner for PemSigner {
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.key.algorithm()
    }

    fn public_key_raw(&self) -> &[u8] {
        self.key.public_key_raw()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CaError> {
        SigningKey::sign(&self.key, message).map_err(|e| CaError::Signing(e.to_string()))
    }
}

/// Adapter bridging `Box<dyn CaSigner>` to `rcgen::SigningKey`.
pub(crate) struct DynSigner(pub(crate) Box<dyn CaSigner>);

impl PublicKeyData for DynSigner {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key_raw()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.0.algorithm()
    }
}

impl SigningKey for DynSigner {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.0.sign(msg).map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

/// Infers the matching `rcgen::SignatureAlgorithm` and raw public key bytes
/// from a PEM-encoded CA certificate (used by remote KMS signers at boot).
pub fn ca_public_key_info(
    cert_pem: &str,
) -> Result<(&'static SignatureAlgorithm, Vec<u8>), CaError> {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
        .map_err(|e| CaError::InvalidCa(format!("certificate: {e}")))?;
    let (_, x509) = x509_parser::parse_x509_certificate(&cert_der)
        .map_err(|e| CaError::InvalidCa(format!("certificate: {e}")))?;
    let spki = x509.public_key();
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    let raw = spki.subject_public_key.data.as_ref().to_vec();
    let alg = match alg_oid.as_str() {
        // id-ecPublicKey (1.2.840.10045.2.1): distinguish P-256 vs P-384 by uncompressed point size
        "1.2.840.10045.2.1" => match raw.len() {
            65 => &rcgen::PKCS_ECDSA_P256_SHA256,
            97 => &rcgen::PKCS_ECDSA_P384_SHA384,
            other => {
                return Err(CaError::InvalidCa(format!(
                    "unsupported EC curve public key length {other} (expected P-256 or P-384)"
                )));
            }
        },
        // id-Ed25519
        "1.3.101.112" => &rcgen::PKCS_ED25519,
        other => {
            return Err(CaError::InvalidCa(format!(
                "unsupported CA key algorithm OID {other} for remote signer"
            )));
        }
    };
    Ok((alg, raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CertificateAuthority, TrustStore};
    use pyle_common::Identity;
    use rcgen::{CertificateParams, PKCS_ECDSA_P256_SHA256};
    use secrecy::ExposeSecret;
    use std::time::{Duration, SystemTime};

    struct CustomRemoteSigner(PemSigner);

    impl CaSigner for CustomRemoteSigner {
        fn algorithm(&self) -> &'static SignatureAlgorithm {
            self.0.algorithm()
        }
        fn public_key_raw(&self) -> &[u8] {
            self.0.public_key_raw()
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CaError> {
            self.0.sign(message)
        }
    }

    #[test]
    fn custom_signer_signs_and_verifies_user_cert() {
        let generated =
            CertificateAuthority::generate("KMS Test CA", Duration::from_secs(3600)).unwrap();
        let (alg, raw) = ca_public_key_info(&generated.cert_pem).unwrap();
        assert_eq!(alg, &PKCS_ECDSA_P256_SHA256);
        assert_eq!(raw.len(), 65);

        let signer =
            CustomRemoteSigner(PemSigner::from_pem(generated.key_pem.expose_secret()).unwrap());
        let ca = CertificateAuthority::from_signer(&generated.cert_pem, signer).unwrap();

        let client_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let csr = CertificateParams::default()
            .serialize_request(&client_key)
            .unwrap()
            .pem()
            .unwrap();

        let id = Identity::of("sub-kms", "alice", ["analysts"]);
        let issued = ca.sign_csr(&csr, &id, Duration::from_secs(600)).unwrap();
        let trust = TrustStore::from_pems([ca.cert_pem()]).unwrap();
        let verified = trust.verify_pem(&issued.pem, SystemTime::now()).unwrap();
        assert_eq!(verified.identity.sub.as_str(), "sub-kms");
    }
}
