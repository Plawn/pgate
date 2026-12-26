//! MDM machine-certificate discovery and challenge signing.
//!
//! On macOS, searches the System/Login Keychains via `Security.framework` for
//! a valid, unexpired identity (certificate + private key, including Secure
//! Enclave keys provisioned by an ACME MDM profile) matching the configured
//! label or exact issuer CN, selects the signing algorithm from the certificate's
//! SPKI, appends any matching intermediate CA certificates found in the Keychain,
//! and signs the server's single-use challenge.

use pgate_common::devices::MdmProof;

use crate::{Result, fail};

/// Criteria used to locate the MDM-deployed machine certificate in the OS keystore.
#[derive(Clone, Debug, Default)]
pub struct MdmCertFilter {
    pub label: Option<String>,
    pub issuer_cn: Option<String>,
}

impl MdmCertFilter {
    fn from_policy_and_env() -> Result<(Self, bool)> {
        let policy = crate::enterprise::policy()?;
        let label = policy.mdm_cert_label.clone().or_else(|| {
            std::env::var("PGATE_MDM_CERT_LABEL")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });
        let issuer_cn = policy.mdm_cert_issuer_cn.clone().or_else(|| {
            std::env::var("PGATE_MDM_CERT_ISSUER_CN")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });
        Ok((Self { label, issuer_cn }, policy.require_mdm_cert))
    }

    fn is_configured(&self) -> bool {
        self.label.is_some() || self.issuer_cn.is_some()
    }
}

/// Attempts to produce an [`MdmProof`] for `(sub, nonce, csr)` using the OS
/// MDM machine certificate.
pub(crate) fn prove(sub: &str, nonce: &str, csr: &str) -> Result<Option<MdmProof>> {
    let (filter, required) = MdmCertFilter::from_policy_and_env()?;
    if !required && !filter.is_configured() {
        return Ok(None);
    }
    let message = MdmProof::message(sub, nonce, csr);
    match sign_with_os_identity(&filter, &message)? {
        Some(proof) => Ok(Some(proof)),
        None if required => Err(fail(
            "machine policy requires an MDM machine certificate, but no matching valid identity was found in the OS keystore",
        )),
        None => Ok(None),
    }
}

#[cfg(target_os = "macos")]
fn sign_with_os_identity(filter: &MdmCertFilter, message: &[u8]) -> Result<Option<MdmProof>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};

    let results = ItemSearchOptions::new()
        .class(ItemClass::identity())
        .load_refs(true)
        .limit(Limit::All)
        .search()
        .map_err(|e| fail(format!("macOS Keychain identity search failed: {e}")))?;

    let mut matched_any = false;
    for item in results {
        let SearchResult::Ref(Reference::Identity(identity)) = item else {
            continue;
        };
        let Ok(cert) = identity.certificate() else {
            continue;
        };
        let summary = cert.subject_summary();
        if let Some(expected_label) = &filter.label
            && !summary.contains(expected_label.as_str())
        {
            continue;
        }
        let der = cert.to_der();
        let Ok((_, x509)) = x509_parser::parse_x509_certificate(&der) else {
            continue;
        };
        // Skip expired or not-yet-valid certificates.
        if !x509.validity().is_valid() {
            continue;
        }
        // Compare against the parsed Issuer Common Name, not a raw DER substring.
        if let Some(expected_issuer) = &filter.issuer_cn {
            let issuer_matches = x509
                .issuer()
                .iter_common_name()
                .filter_map(|attr| attr.as_str().ok())
                .any(|cn| cn == expected_issuer.as_str());
            if !issuer_matches {
                continue;
            }
        }
        matched_any = true;

        let Ok(key) = identity.private_key() else {
            continue;
        };
        // Choose exact signing algorithm(s) matching the certificate's SPKI.
        let candidates = algorithms_for_spki(&x509);
        for &(alg_name, alg) in candidates {
            if let Ok(sig) = key.create_signature(alg, message) {
                let mut chain_pem = der_to_pem(&der);
                for inter_der in find_intermediates(x509.issuer().as_raw()) {
                    chain_pem.push_str(&der_to_pem(&inter_der));
                }
                return Ok(Some(MdmProof {
                    cert_chain_pem: chain_pem,
                    algorithm: alg_name.into(),
                    signature: STANDARD.encode(sig),
                }));
            }
        }
    }
    if matched_any {
        return Err(fail(
            "matched MDM certificate(s) in macOS Keychain, but none could sign the challenge",
        ));
    }
    Ok(None)
}

#[cfg(target_os = "macos")]
fn algorithms_for_spki(
    x509: &x509_parser::certificate::X509Certificate<'_>,
) -> &'static [(&'static str, security_framework::key::Algorithm)] {
    use security_framework::key::Algorithm;
    let spki = x509.public_key();
    let oid = spki.algorithm.algorithm.to_id_string();
    match oid.as_str() {
        // id-ecPublicKey: distinguish P-256 (65 bytes) vs P-384 (97 bytes)
        "1.2.840.10045.2.1" => match spki.subject_public_key.data.len() {
            65 => &[(
                "ecdsa-p256-sha256",
                Algorithm::ECDSASignatureMessageX962SHA256,
            )],
            97 => &[(
                "ecdsa-p384-sha384",
                Algorithm::ECDSASignatureMessageX962SHA384,
            )],
            _ => &[],
        },
        // rsaEncryption
        "1.2.840.113549.1.1.1" => &[
            ("rsa-pss-sha256", Algorithm::RSASignatureMessagePSSSHA256),
            (
                "rsa-pkcs1-sha256",
                Algorithm::RSASignatureMessagePKCS1v15SHA256,
            ),
        ],
        _ => &[],
    }
}

/// Looks up up to 3 intermediate CA certificates in the macOS Keychain matching
/// the leaf's issuer DN (non-self-signed CA certs).
#[cfg(target_os = "macos")]
fn find_intermediates(issuer_raw: &[u8]) -> Vec<Vec<u8>> {
    use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};
    let Ok(results) = ItemSearchOptions::new()
        .class(ItemClass::certificate())
        .load_refs(true)
        .limit(Limit::All)
        .search()
    else {
        return Vec::new();
    };
    let all_ders: Vec<Vec<u8>> = results
        .into_iter()
        .filter_map(|item| match item {
            SearchResult::Ref(Reference::Certificate(c)) => Some(c.to_der()),
            _ => None,
        })
        .collect();

    let mut chain = Vec::new();
    let mut current_issuer = issuer_raw.to_vec();
    for _ in 0..3 {
        let next = all_ders.iter().find_map(|der| {
            let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
            if !cert.is_ca() || !cert.validity().is_valid() {
                return None;
            }
            // Skip self-signed root CAs (server already trusts the root).
            if cert.subject().as_raw() == cert.issuer().as_raw() {
                return None;
            }
            if cert.subject().as_raw() == current_issuer.as_slice() {
                Some((der.clone(), cert.issuer().as_raw().to_vec()))
            } else {
                None
            }
        });
        match next {
            Some((der, next_issuer)) => {
                chain.push(der);
                current_issuer = next_issuer;
            }
            None => break,
        }
    }
    chain
}

#[cfg(not(target_os = "macos"))]
fn sign_with_os_identity(_filter: &MdmCertFilter, _message: &[u8]) -> Result<Option<MdmProof>> {
    Ok(None)
}

#[cfg(target_os = "macos")]
fn der_to_pem(der: &[u8]) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let b64 = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}
