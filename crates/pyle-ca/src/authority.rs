//! The signing side: the user CA and certificate issuance.

use std::time::{Duration, SystemTime};

use pyle_common::Identity;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, CustomExtension,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519, SerialNumber,
};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use time::OffsetDateTime;

use crate::extension::{self, IDENTITY_OID};
use crate::signer::{CaSigner, DynSigner, PemSigner};
use crate::{CaError, serial_to_string};

/// Certificates are valid slightly before their issuance time, so that a
/// client whose clock runs a little behind can use them right away.
pub(crate) const CLOCK_SKEW: Duration = Duration::from_secs(60);

/// A freshly generated CA, as PEM. The key must be stored with care: whoever
/// holds it can mint an identity for anyone.
#[derive(Debug)]
pub struct GeneratedCa {
    pub cert_pem: String,
    pub key_pem: secrecy::SecretString,
}

/// A user certificate signed by the CA.
#[derive(Debug, Clone)]
pub struct IssuedCertificate {
    /// The certificate, PEM encoded.
    pub pem: String,
    /// Serial number, lowercase hex. The same string comes back from
    /// [`TrustStore::verify`](crate::TrustStore::verify); it is the key for
    /// revocation and audit.
    pub serial: String,
    /// End of validity (second precision).
    pub not_after: SystemTime,
}

/// The internal CA that signs user certificates.
///
/// It only ever sees CSRs: the user's private key never leaves their machine.
pub struct CertificateAuthority {
    pub(crate) issuer: Issuer<'static, DynSigner>,
    cert_der: CertificateDer<'static>,
    cert_pem: String,
}

impl std::fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateAuthority")
            .finish_non_exhaustive()
    }
}

impl CertificateAuthority {
    /// Generates a new self-signed ECDSA P-256 CA.
    pub fn generate(common_name: &str, validity: Duration) -> Result<GeneratedCa, CaError> {
        if validity.is_zero() {
            return Err(CaError::InvalidRequest("zero CA validity".into()));
        }
        let signing = |e: rcgen::Error| CaError::Signing(e.to_string());
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(signing)?;
        let now = SystemTime::now();

        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        // Path length 0: this CA signs user certificates, never another CA.
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.serial_number = Some(random_serial()?);
        params.not_before = OffsetDateTime::from(now - CLOCK_SKEW);
        params.not_after = OffsetDateTime::from(now + validity);

        let cert = params.self_signed(&key).map_err(signing)?;
        Ok(GeneratedCa {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem().into(),
        })
    }

    /// Loads a CA from its PEM certificate and PEM private key (PKCS#8).
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, CaError> {
        let signer = PemSigner::from_pem(key_pem)?;
        Self::from_signer(cert_pem, signer)
    }

    /// Loads a CA from its PEM certificate and a pluggable [`CaSigner`] backend
    /// (Vault Transit, AWS KMS, PKCS#11 HSM, or local PEM).
    pub fn from_signer(cert_pem: &str, signer: impl CaSigner) -> Result<Self, CaError> {
        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| CaError::InvalidCa(format!("certificate: {e}")))?;

        let (_, x509) = x509_parser::parse_x509_certificate(&cert_der)
            .map_err(|e| CaError::InvalidCa(format!("certificate: {e}")))?;
        if !x509.is_ca() {
            return Err(CaError::InvalidCa("certificate is not a CA".into()));
        }
        if !x509.validity().is_valid() {
            return Err(CaError::InvalidCa(
                "CA certificate is expired or not yet valid".into(),
            ));
        }
        if x509.public_key().subject_public_key.data.as_ref() != signer.public_key_raw() {
            return Err(CaError::InvalidCa(
                "certificate and signing key do not match".into(),
            ));
        }

        let issuer = Issuer::from_ca_cert_der(&cert_der, DynSigner(Box::new(signer)))
            .map_err(|e| CaError::InvalidCa(format!("certificate: {e}")))?;
        Ok(Self {
            issuer,
            cert_pem: cert_pem.to_owned(),
            cert_der,
        })
    }

    /// The CA certificate, PEM encoded (public: clients and the trust store).
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// The CA certificate, DER encoded.
    pub fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert_der
    }

    /// Signs `csr_pem` into a client certificate carrying `identity`, valid
    /// for `ttl` from now.
    ///
    /// Only the public key of the CSR is used, after its signature has been
    /// checked (proof of possession). Whatever subject or extensions the CSR
    /// asks for are ignored: the identity comes from the caller, who got it
    /// from a validated Keycloak token.
    pub fn sign_csr(
        &self,
        csr_pem: &str,
        identity: &Identity,
        ttl: Duration,
    ) -> Result<IssuedCertificate, CaError> {
        self.sign_csr_at(csr_pem, identity, ttl, SystemTime::now())
    }

    /// [`sign_csr`](Self::sign_csr) with an explicit issuance time.
    pub fn sign_csr_at(
        &self,
        csr_pem: &str,
        identity: &Identity,
        ttl: Duration,
        now: SystemTime,
    ) -> Result<IssuedCertificate, CaError> {
        if ttl.is_zero() {
            return Err(CaError::InvalidRequest("zero certificate lifetime".into()));
        }
        let identity_ext = extension::encode(identity)?;

        let csr = CertificateSigningRequestParams::from_pem(csr_pem)
            .map_err(|e| CaError::InvalidCsr(e.to_string()))?;
        let alg = csr.public_key.algorithm();
        if ![
            &PKCS_ECDSA_P256_SHA256,
            &PKCS_ECDSA_P384_SHA384,
            &PKCS_ED25519,
        ]
        .contains(&alg)
        {
            return Err(CaError::InvalidCsr(
                "unsupported key type (expected ECDSA P-256, ECDSA P-384 or Ed25519)".into(),
            ));
        }

        let serial = random_serial()?;
        let serial_string = serial_to_string(&serial.to_bytes());
        let not_after = OffsetDateTime::from(now + ttl)
            .replace_nanosecond(0)
            .map_err(|e| CaError::Signing(e.to_string()))?;

        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, identity.sub.as_str());
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.custom_extensions = vec![CustomExtension::from_oid_content(
            IDENTITY_OID,
            identity_ext,
        )];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(serial);
        params.not_before = OffsetDateTime::from(now - CLOCK_SKEW);
        params.not_after = not_after;

        let cert = params
            .signed_by(&csr.public_key, &self.issuer)
            .map_err(|e| CaError::Signing(e.to_string()))?;

        // Verify the signature locally against our CA certificate so a remote
        // KMS/Vault key mismatch or rotation can never emit an unusable cert.
        let (_, issued_x509) = x509_parser::parse_x509_certificate(cert.der().as_ref())
            .map_err(|e| CaError::Signing(format!("parse issued cert: {e}")))?;
        let (_, ca_x509) = x509_parser::parse_x509_certificate(self.cert_der.as_ref())
            .map_err(|e| CaError::InvalidCa(format!("parse CA cert: {e}")))?;
        issued_x509
            .verify_signature(Some(ca_x509.public_key()))
            .map_err(|e| {
                CaError::Signing(format!(
                    "issued certificate signature failed local CA verification: {e}"
                ))
            })?;

        Ok(IssuedCertificate {
            pem: cert.pem(),
            serial: serial_string,
            not_after: SystemTime::from(not_after),
        })
    }
}

/// 127 random bits: unique without a counter, and unguessable.
pub(crate) fn random_serial() -> Result<SerialNumber, CaError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| CaError::Signing(format!("random source: {e}")))?;
    // Positive, and with a non-zero leading byte so that the DER integer and
    // its hex form always have the same 16 bytes.
    bytes[0] &= 0x7f;
    if bytes[0] == 0 {
        bytes[0] = 1;
    }
    Ok(SerialNumber::from_slice(&bytes))
}
