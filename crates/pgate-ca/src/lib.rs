//! The internal user CA: short-lived client certificates that carry the SSO
//! identity.
//!
//! - [`CertificateAuthority`] signs a CSR into a client certificate embedding
//!   an [`Identity`](pgate_common::Identity). The user's private key never
//!   reaches the server.
//! - [`TrustStore`] checks such a certificate against one or several trusted
//!   CAs and rebuilds the identity, with the serial and expiry.
//!
//! The certificate layout is described in [`extension`] and, for operators,
//! in `docs/reference/certificates.md`.
//!
//! This CA is only for *user* certificates. The server certificate `pgated`
//! presents on its ports is unrelated and can come from any PKI.

mod authority;
mod client;
mod error;
pub mod extension;
mod trust;

pub use authority::{CertificateAuthority, GeneratedCa, IssuedCertificate};
pub use client::ClientCredentials;
pub use error::CaError;
pub use trust::{TrustStore, VerifiedCertificate, read_certificate};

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
