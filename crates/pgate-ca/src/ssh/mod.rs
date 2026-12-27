//! OpenSSH Certificate Authority and verifier for the SSH bastion.
//!
//! - [`SshCertificateAuthority`] signs short-lived OpenSSH user certificates
//!   carrying a [`pgate_common::Identity`], ephemeral upstream user
//!   certificates for target hosts (`TrustedUserCAKeys`), and SSH host
//!   certificates.
//! - [`SshTrustStore`] verifies user certificates against the active CA and
//!   any rotated trusted CAs, extracting the embedded identity.

mod authority;
pub mod extension;
mod trust;

pub use authority::{GeneratedSshCa, IssuedSshCertificate, SshCertificateAuthority};
pub use trust::{SshTrustStore, VerifiedSshCertificate};
