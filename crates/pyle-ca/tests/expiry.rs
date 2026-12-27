//! The instant a certificate stops being accepted: its `notAfter`, the same
//! instant an open session is closed.

use secrecy::ExposeSecret;
use std::time::{Duration, SystemTime};

use pyle_ca::{CaError, CertificateAuthority, TrustStore};
use pyle_common::Identity;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

const SECOND: Duration = Duration::from_secs(1);

fn bob() -> Identity {
    Identity::of(
        "6f1c2a50-0000-4000-8000-0000000000b0",
        "bob",
        ["db-app-read", "db-app-write"],
    )
}

#[test]
fn a_certificate_is_refused_from_its_not_after_on() {
    let generated = CertificateAuthority::generate("pyle user CA", 3600 * SECOND).unwrap();
    let ca = CertificateAuthority::from_pem(&generated.cert_pem, generated.key_pem.expose_secret())
        .unwrap();
    let trust = TrustStore::from_pems([ca.cert_pem()]).unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();

    let now = SystemTime::now();
    let issued = ca.sign_csr_at(&csr, &bob(), 60 * SECOND, now).unwrap();
    let not_after = trust.verify_pem(&issued.pem, now).unwrap().not_after;

    assert!(trust.verify_pem(&issued.pem, not_after - SECOND).is_ok());
    for at in [not_after, not_after + SECOND] {
        assert!(matches!(
            trust.verify_pem(&issued.pem, at),
            Err(CaError::Expired)
        ));
    }
}
