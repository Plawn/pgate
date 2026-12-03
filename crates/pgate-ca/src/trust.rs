//! The verifying side: trusted CAs and identity extraction.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pgate_common::Identity;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};
use webpki::{EndEntityCert, KeyUsage};

use crate::authority::CLOCK_SKEW;
use crate::extension::{self, identity_oid_string};
use crate::{CaError, serial_to_string};

/// What a valid user certificate says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCertificate {
    pub identity: Identity,
    /// Serial number, lowercase hex — same string as
    /// [`IssuedCertificate::serial`](crate::IssuedCertificate::serial).
    pub serial: String,
    /// End of validity.
    pub not_after: SystemTime,
    /// When it was signed: the start of validity, without the minute a
    /// certificate is backdated by. What tells a certificate that predates a
    /// change (a group withdrawn, say) from one issued after it.
    pub issued_at: SystemTime,
}

/// The user CAs whose certificates are accepted.
///
/// Several CAs can be trusted at once: during a rotation the new CA signs
/// while certificates of the old one stay valid until they expire.
#[derive(Debug, Clone)]
pub struct TrustStore {
    certs: Vec<CertificateDer<'static>>,
    anchors: Vec<TrustAnchor<'static>>,
}

impl TrustStore {
    /// Builds a store from PEM documents; each may hold several certificates.
    pub fn from_pems<I, S>(pems: I) -> Result<Self, CaError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut certs = Vec::new();
        let mut anchors = Vec::new();
        for pem in pems {
            for cert in CertificateDer::pem_slice_iter(pem.as_ref().as_bytes()) {
                let cert = cert.map_err(|e| CaError::InvalidCa(format!("certificate: {e}")))?;
                let anchor = webpki::anchor_from_trusted_cert(&cert)
                    .map_err(|e| CaError::InvalidCa(format!("certificate: {e}")))?
                    .to_owned();
                anchors.push(anchor);
                certs.push(cert);
            }
        }
        if certs.is_empty() {
            return Err(CaError::InvalidCa("no trusted CA certificate".into()));
        }
        Ok(Self { certs, anchors })
    }

    /// The trusted CA certificates (DER), e.g. to build the root store of a
    /// TLS client-certificate verifier.
    pub fn ca_certs(&self) -> &[CertificateDer<'static>] {
        &self.certs
    }

    /// Checks that `cert_der` is a client certificate signed by a trusted CA
    /// and valid at `now`, then extracts what it says.
    pub fn verify(&self, cert_der: &[u8], now: SystemTime) -> Result<VerifiedCertificate, CaError> {
        let der = CertificateDer::from(cert_der);
        let end_entity = EndEntityCert::try_from(&der)
            .map_err(|e| CaError::InvalidCertificate(e.to_string()))?;
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| CaError::InvalidRequest("verification time before 1970".into()))?;

        end_entity
            .verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &self.anchors,
                &[],
                UnixTime::since_unix_epoch(now),
                KeyUsage::client_auth(),
                None,
                None,
            )
            .map_err(|e| match e {
                webpki::Error::CertExpired { .. } => CaError::Expired,
                webpki::Error::CertNotValidYet { .. } => CaError::NotYetValid,
                webpki::Error::UnknownIssuer => CaError::UntrustedIssuer,
                // A CA with the same name but another key: still not ours.
                webpki::Error::InvalidSignatureForPublicKey => CaError::UntrustedIssuer,
                other => CaError::InvalidCertificate(other.to_string()),
            })?;

        let verified = read_certificate(cert_der)?;
        // webpki still accepts a certificate during the second of its
        // `notAfter`; a session is closed at that instant, so a new one is
        // not opened after it either.
        if UNIX_EPOCH + now >= verified.not_after {
            return Err(CaError::Expired);
        }
        Ok(verified)
    }

    /// [`verify`](Self::verify) for a PEM encoded certificate.
    pub fn verify_pem(
        &self,
        cert_pem: &str,
        now: SystemTime,
    ) -> Result<VerifiedCertificate, CaError> {
        let der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| CaError::InvalidCertificate(e.to_string()))?;
        self.verify(&der, now)
    }
}

/// Extracts identity, serial and expiry from a certificate **without checking
/// anything**: only for a certificate that has just been validated against the
/// trust store (by [`TrustStore::verify`] or by a TLS handshake configured with
/// [`TrustStore::ca_certs`]).
pub fn read_certificate(cert_der: &[u8]) -> Result<VerifiedCertificate, CaError> {
    let invalid = |what: &str| CaError::InvalidCertificate(what.to_owned());

    let (rest, x509) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| CaError::InvalidCertificate(e.to_string()))?;
    if !rest.is_empty() {
        return Err(invalid("trailing data"));
    }

    let mut names = x509.subject().iter_common_name();
    let sub = names
        .next()
        .ok_or_else(|| invalid("no common name"))?
        .as_str()
        .map_err(|_| invalid("unreadable common name"))?;
    if names.next().is_some() {
        return Err(invalid("several common names"));
    }

    let oid = identity_oid_string();
    let ext = x509
        .extensions()
        .iter()
        .find(|ext| ext.oid.to_id_string() == oid)
        .ok_or_else(|| invalid("no pgate identity extension"))?;
    let identity = extension::decode(sub, ext.value)?;

    let not_after = u64::try_from(x509.validity().not_after.timestamp())
        .map_err(|_| invalid("expiry before 1970"))?;
    let not_before = u64::try_from(x509.validity().not_before.timestamp())
        .map_err(|_| invalid("start of validity before 1970"))?;
    Ok(VerifiedCertificate {
        identity,
        serial: serial_to_string(x509.raw_serial()),
        not_after: UNIX_EPOCH + Duration::from_secs(not_after),
        issued_at: UNIX_EPOCH + Duration::from_secs(not_before) + CLOCK_SKEW,
    })
}
