/// Everything that can go wrong while issuing or checking a user certificate.
#[derive(Debug, thiserror::Error)]
pub enum CaError {
    /// The CA certificate or key cannot be used (unreadable, not a CA,
    /// certificate and key do not match, empty trust store…).
    #[error("invalid CA material: {0}")]
    InvalidCa(String),
    /// The CSR is malformed, badly signed or uses an unsupported key type.
    #[error("invalid certificate signing request: {0}")]
    InvalidCsr(String),
    /// The identity cannot be embedded in a certificate (too many groups…).
    #[error("identity cannot be embedded in a certificate: {0}")]
    IdentityTooLarge(String),
    /// Issuance parameters are unusable (zero lifetime…).
    #[error("invalid issuance request: {0}")]
    InvalidRequest(String),
    #[error("certificate has expired")]
    Expired,
    #[error("certificate is not valid yet")]
    NotYetValid,
    #[error("certificate is not signed by a trusted CA")]
    UntrustedIssuer,
    /// The certificate is malformed, fails chain validation for another
    /// reason, or does not carry a pgate identity.
    #[error("invalid certificate: {0}")]
    InvalidCertificate(String),
    #[error("certificate generation failed: {0}")]
    Signing(String),
}
