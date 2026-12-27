#![deny(missing_debug_implementations)]
//! The internal user CA: short-lived client certificates that carry the SSO
//! identity.
//!
//! - [`CertificateAuthority`] signs a CSR into a client certificate embedding
//!   an [`Identity`](pyle_common::Identity). The user's private key never
//!   reaches the server.
//! - [`TrustStore`] checks such a certificate against one or several trusted
//!   CAs and rebuilds the identity, with the serial and expiry.
//!
//! The certificate layout is described in [`extension`] and, for operators,
//! in `docs/reference/certificates.md`.
//!
//! This CA is only for *user* certificates. The server certificate `pyled`
//! presents on its ports is unrelated and can come from any PKI.

mod authority;
mod client;
mod error;
pub mod extension;
pub mod mdm;
pub mod signer;
pub mod ssh;
mod trust;

pub use authority::{CertificateAuthority, GeneratedCa, IssuedCertificate};
pub use client::ClientCredentials;
pub use error::CaError;
pub use mdm::{MdmTrustStore, SerialSource, VerifiedMdmCert};
pub use signer::{CaSigner, PemSigner, ca_public_key_info};
pub use ssh::{
    GeneratedSshCa, IssuedSshCertificate, SshCertificateAuthority, SshTrustStore,
    VerifiedSshCertificate,
};
pub use trust::{TrustStore, VerifiedCertificate, read_certificate};

/// Extract the signed, uncompressed SEC1 point for TPM name verification.
pub fn p256_csr_key(pem: &str) -> Option<[u8; 65]> {
    use rcgen::PublicKeyData;
    let csr = rcgen::CertificateSigningRequestParams::from_pem(pem).ok()?;
    let point: [u8; 65] = csr.public_key.der_bytes().try_into().ok()?;
    (csr.public_key.algorithm() == &rcgen::PKCS_ECDSA_P256_SHA256 && point[0] == 4).then_some(point)
}

/// Extracts the raw SubjectPublicKeyInfo (SPKI) DER bytes from a PEM-encoded
/// X.509 certificate, for cryptographic key-identity comparisons.
pub fn cert_spki_der(pem: &str) -> Result<Vec<u8>, CaError> {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    let cert_der = CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|e| CaError::InvalidCa(format!("certificate: {e}")))?;
    let (_, x509) = x509_parser::parse_x509_certificate(&cert_der)
        .map_err(|e| CaError::InvalidCa(format!("certificate: {e}")))?;
    Ok(x509.public_key().raw.to_vec())
}

/// Canonical text form of a serial number: lowercase hex of the big-endian
/// integer, without leading zero bytes.
fn serial_to_string(bytes: &[u8]) -> String {
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    bytes[start..].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::serial_to_string;

    #[test]
    fn serial_text_form() {
        assert_eq!(serial_to_string(&[0x00, 0x8f, 0x01]), "8f01");
        assert_eq!(serial_to_string(&[0x0a, 0x00]), "0a00");
        assert_eq!(serial_to_string(&[0x00]), "00");
    }
}
