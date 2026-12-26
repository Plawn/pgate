//! Verification of MDM-deployed machine certificates (ACME / SCEP).
//!
//! Unlike user certificates, MDM machine certificates are issued by the
//! organization's own MDM PKI (e.g. Smallstep, Vault, SCEP/ACME server) and
//! stored in the OS hardware keystore (macOS Secure Enclave / System Keychain,
//! Windows TPM). `pgated` only holds the public MDM CA chain and verifies that
//! a client's challenge signature comes from a valid, unexpired machine cert.

use std::time::{SystemTime, UNIX_EPOCH};

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};
use serde::Deserialize;
use webpki::{EndEntityCert, KeyUsage};
use x509_parser::extensions::GeneralName;

use crate::CaError;

const MAX_CHAIN_PEM_BYTES: usize = 64 * 1024;
const MAX_CHAIN_CERTS: usize = 8;

/// Where to extract the hardware device identifier (serial number / UDID) from
/// an MDM-deployed machine certificate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SerialSource {
    /// Subject Common Name (`CN=...`), the most common convention in SCEP/ACME MDM profiles.
    #[default]
    Cn,
    /// First `DNSName` entry in the Subject Alternative Name extension.
    SanDns,
    /// First `URI` entry in the Subject Alternative Name extension.
    SanUri,
    /// Subject `serialNumber` attribute (OID `2.5.4.5`).
    SubjectSerial,
    /// A custom X.509 extension OID (e.g. Apple ACME attestation serial OID).
    Oid(String),
}

/// Verified metadata extracted from an MDM machine certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMdmCert {
    /// Hardware serial / UDID extracted according to [`SerialSource`].
    pub serial: String,
    /// Raw DER bytes of the leaf certificate (for fingerprinting).
    pub leaf_der: Vec<u8>,
    /// Certificate serial number in canonical lowercase hex.
    pub cert_serial: String,
}

/// Trusted MDM Certificate Authorities used to verify machine certificates.
#[derive(Debug, Clone)]
pub struct MdmTrustStore {
    anchors: Vec<TrustAnchor<'static>>,
}

impl MdmTrustStore {
    /// Builds an MDM trust store from one or more PEM bundles.
    pub fn from_pems<I, S>(pems: I) -> Result<Self, CaError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut anchors = Vec::new();
        for pem in pems {
            for cert in CertificateDer::pem_slice_iter(pem.as_ref().as_bytes()) {
                let cert = cert.map_err(|e| CaError::InvalidCa(format!("MDM CA: {e}")))?;
                let anchor = webpki::anchor_from_trusted_cert(&cert)
                    .map_err(|e| CaError::InvalidCa(format!("MDM CA: {e}")))?
                    .to_owned();
                anchors.push(anchor);
            }
        }
        if anchors.is_empty() {
            return Err(CaError::InvalidCa("no trusted MDM CA certificate".into()));
        }
        Ok(Self { anchors })
    }

    /// Verifies the MDM certificate chain, checks `signature` over `message`
    /// with the leaf certificate's public key, and extracts the device serial.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_proof(
        &self,
        cert_chain_pem: &str,
        algorithm: &str,
        message: &[u8],
        signature: &[u8],
        now: SystemTime,
        require_client_auth_eku: bool,
        serial_source: &SerialSource,
    ) -> Result<VerifiedMdmCert, CaError> {
        if cert_chain_pem.is_empty() || cert_chain_pem.len() > MAX_CHAIN_PEM_BYTES {
            return Err(CaError::InvalidCertificate(
                "invalid MDM certificate chain size".into(),
            ));
        }

        let mut chain = Vec::new();
        for cert in CertificateDer::pem_slice_iter(cert_chain_pem.as_bytes()) {
            let cert = cert.map_err(|e| CaError::InvalidCertificate(format!("MDM cert: {e}")))?;
            chain.push(cert);
            if chain.len() > MAX_CHAIN_CERTS {
                return Err(CaError::InvalidCertificate(
                    "MDM certificate chain too long".into(),
                ));
            }
        }
        let Some((leaf, intermediates)) = chain.split_first() else {
            return Err(CaError::InvalidCertificate(
                "empty MDM certificate chain".into(),
            ));
        };

        let end_entity = EndEntityCert::try_from(leaf)
            .map_err(|e| CaError::InvalidCertificate(format!("MDM leaf cert: {e}")))?;

        let now_unix = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| CaError::InvalidRequest("verification time before 1970".into()))?;

        // ClientAuth OID: 1.3.6.1.5.5.7.3.2
        let usage = if require_client_auth_eku {
            KeyUsage::client_auth()
        } else {
            KeyUsage::required_if_present(&[43, 6, 1, 5, 5, 7, 3, 2])
        };

        end_entity
            .verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &self.anchors,
                intermediates,
                UnixTime::since_unix_epoch(now_unix),
                usage,
                None,
                None,
            )
            .map_err(|e| match e {
                webpki::Error::CertExpired { .. } => CaError::Expired,
                webpki::Error::CertNotValidYet { .. } => CaError::NotYetValid,
                webpki::Error::UnknownIssuer => CaError::UntrustedIssuer,
                webpki::Error::InvalidSignatureForPublicKey => CaError::UntrustedIssuer,
                other => CaError::InvalidCertificate(format!("MDM chain: {other}")),
            })?;

        let sig_alg = signature_algorithm(algorithm)?;
        end_entity
            .verify_signature(sig_alg, message, signature)
            .map_err(|_| CaError::InvalidCertificate("invalid MDM proof signature".into()))?;

        let (_, x509) = x509_parser::parse_x509_certificate(leaf.as_ref())
            .map_err(|e| CaError::InvalidCertificate(format!("MDM leaf parse: {e}")))?;

        // `webpki::KeyUsage::client_auth()` permits certificates with NO EKU extension.
        // When `require_client_auth_eku` is enabled, enforce explicit presence of
        // `id-kp-clientAuth` (1.3.6.1.5.5.7.3.2) on the leaf certificate.
        if require_client_auth_eku {
            let has_client_auth = x509
                .extended_key_usage()
                .ok()
                .flatten()
                .is_some_and(|ext| ext.value.client_auth);
            if !has_client_auth {
                return Err(CaError::InvalidCertificate(
                    "MDM certificate missing required id-kp-clientAuth EKU".into(),
                ));
            }
        }

        let serial = extract_serial(&x509, serial_source)?;
        let cert_serial = crate::serial_to_string(x509.raw_serial());

        Ok(VerifiedMdmCert {
            serial,
            leaf_der: leaf.as_ref().to_vec(),
            cert_serial,
        })
    }
}

fn signature_algorithm(
    name: &str,
) -> Result<&'static dyn rustls_pki_types::SignatureVerificationAlgorithm, CaError> {
    match name {
        "ecdsa-p256-sha256" => Ok(webpki::ring::ECDSA_P256_SHA256),
        "ecdsa-p384-sha384" => Ok(webpki::ring::ECDSA_P384_SHA384),
        "rsa-pss-sha256" => Ok(webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY),
        "rsa-pkcs1-sha256" => Ok(webpki::ring::RSA_PKCS1_2048_8192_SHA256),
        _ => Err(CaError::InvalidCertificate(format!(
            "unsupported MDM proof algorithm: {name}"
        ))),
    }
}

fn extract_serial(
    cert: &x509_parser::certificate::X509Certificate<'_>,
    source: &SerialSource,
) -> Result<String, CaError> {
    let raw = match source {
        SerialSource::Cn => cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .map(str::to_owned),
        SerialSource::SubjectSerial => {
            // OID 2.5.4.5 = serialNumber
            cert.subject()
                .iter_attributes()
                .find(|a| a.attr_type().to_id_string() == "2.5.4.5")
                .and_then(|a| a.as_str().ok())
                .map(str::to_owned)
        }
        SerialSource::SanDns => cert
            .subject_alternative_name()
            .ok()
            .flatten()
            .and_then(|ext| {
                ext.value.general_names.iter().find_map(|gn| match gn {
                    GeneralName::DNSName(name) => Some((*name).to_owned()),
                    _ => None,
                })
            }),
        SerialSource::SanUri => cert
            .subject_alternative_name()
            .ok()
            .flatten()
            .and_then(|ext| {
                ext.value.general_names.iter().find_map(|gn| match gn {
                    GeneralName::URI(uri) => Some((*uri).to_owned()),
                    _ => None,
                })
            }),
        SerialSource::Oid(oid) => cert
            .extensions()
            .iter()
            .find(|ext| ext.oid.to_id_string() == *oid)
            .and_then(|ext| std::str::from_utf8(ext.value).ok())
            .map(|s| s.trim().to_owned()),
    };

    let Some(serial) = raw else {
        return Err(CaError::InvalidCertificate(
            "MDM certificate missing device serial identifier".into(),
        ));
    };
    let serial = serial.trim().to_owned();
    if serial.is_empty() || serial.len() > 128 || serial.chars().any(char::is_control) {
        return Err(CaError::InvalidCertificate(
            "MDM certificate has invalid device serial identifier".into(),
        ));
    }
    Ok(serial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    };

    fn make_mdm_ca_and_leaf(cn: &str) -> (String, String, KeyPair) {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.distinguished_name = DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Corp MDM CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::default();
        leaf_params.distinguished_name = DistinguishedName::new();
        leaf_params.distinguished_name.push(DnType::CommonName, cn);
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        (ca_cert.pem(), leaf_cert.pem(), leaf_key)
    }

    #[test]
    fn verifies_valid_mdm_cert_and_rejects_tampered_message_or_wrong_ca() {
        let (ca_pem, leaf_pem, leaf_key) = make_mdm_ca_and_leaf("C02MDM123456");
        let (other_ca_pem, _, _) = make_mdm_ca_and_leaf("OTHER");
        let store = MdmTrustStore::from_pems([ca_pem]).unwrap();
        let other_store = MdmTrustStore::from_pems([other_ca_pem]).unwrap();

        let msg = pgate_common::devices::MdmProof::message("alice", "nonce123", "csr-pem");
        let sig = rcgen::SigningKey::sign(&leaf_key, &msg).unwrap();

        let verified = store
            .verify_proof(
                &leaf_pem,
                "ecdsa-p256-sha256",
                &msg,
                &sig,
                SystemTime::now(),
                true,
                &SerialSource::Cn,
            )
            .unwrap();
        assert_eq!(verified.serial, "C02MDM123456");

        // Tampered message fails signature check.
        assert!(
            store
                .verify_proof(
                    &leaf_pem,
                    "ecdsa-p256-sha256",
                    b"other-message",
                    &sig,
                    SystemTime::now(),
                    true,
                    &SerialSource::Cn,
                )
                .is_err()
        );

        // Wrong CA fails chain verification.
        assert!(matches!(
            other_store.verify_proof(
                &leaf_pem,
                "ecdsa-p256-sha256",
                &msg,
                &sig,
                SystemTime::now(),
                true,
                &SerialSource::Cn,
            ),
            Err(CaError::UntrustedIssuer)
        ));
    }

    #[test]
    fn strict_eku_rejects_cert_without_client_auth_eku() {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::default();
        leaf_params.distinguished_name = DistinguishedName::new();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "C02NOEKU");
        // No EKU extension set!
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let store = MdmTrustStore::from_pems([ca_cert.pem()]).unwrap();
        let msg = pgate_common::devices::MdmProof::message("alice", "nonce", "csr");
        let sig = rcgen::SigningKey::sign(&leaf_key, &msg).unwrap();

        // Rejected when require_client_auth_eku = true
        assert!(
            store
                .verify_proof(
                    &leaf_cert.pem(),
                    "ecdsa-p256-sha256",
                    &msg,
                    &sig,
                    SystemTime::now(),
                    true,
                    &SerialSource::Cn,
                )
                .is_err()
        );
        // Accepted when require_client_auth_eku = false
        assert!(
            store
                .verify_proof(
                    &leaf_cert.pem(),
                    "ecdsa-p256-sha256",
                    &msg,
                    &sig,
                    SystemTime::now(),
                    false,
                    &SerialSource::Cn,
                )
                .is_ok()
        );
    }
}
