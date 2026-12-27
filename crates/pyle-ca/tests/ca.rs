use secrecy::ExposeSecret;
use std::time::{Duration, SystemTime};

use pyle_ca::{CaError, CertificateAuthority, TrustStore, read_certificate};
use pyle_common::Identity;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256, PKCS_ED25519, PKCS_RSA_SHA256,
};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

const HOUR: Duration = Duration::from_secs(3600);
const TEN_YEARS: Duration = Duration::from_secs(10 * 365 * 24 * 3600);

fn new_ca(name: &str) -> CertificateAuthority {
    let generated = CertificateAuthority::generate(name, TEN_YEARS).unwrap();
    CertificateAuthority::from_pem(&generated.cert_pem, generated.key_pem.expose_secret()).unwrap()
}

/// What the CLI does: a key pair that stays local, and a CSR for it.
fn client_csr() -> String {
    csr_for(&KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap())
}

fn csr_for(key: &KeyPair) -> String {
    CertificateParams::default()
        .serialize_request(key)
        .unwrap()
        .pem()
        .unwrap()
}

fn bob() -> Identity {
    Identity::of(
        "6f1c2a50-0000-4000-8000-0000000000b0",
        "bob",
        ["db-app-read", "db-app-write"],
    )
}

fn der(pem: &str) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()
}

#[test]
fn sign_then_verify_round_trip() {
    let ca = new_ca("pyle user CA");
    let trust = TrustStore::from_pems([ca.cert_pem()]).unwrap();
    let identity = bob().with_admin(true);
    let now = SystemTime::now();

    let issued = ca
        .sign_csr_at(&client_csr(), &identity, 8 * HOUR, now)
        .unwrap();
    let verified = trust.verify_pem(&issued.pem, now).unwrap();

    assert_eq!(verified.identity, identity);
    assert_eq!(verified.serial, issued.serial);
    assert_eq!(verified.serial.len(), 32, "{}", verified.serial);
    assert_eq!(verified.not_after, issued.not_after);
    let ttl = verified.not_after.duration_since(now).unwrap();
    assert!(ttl > (8 * HOUR).saturating_sub(Duration::from_secs(1)) && ttl <= 8 * HOUR);
    // The backdating is not part of the issue time.
    let age = now.duration_since(verified.issued_at).unwrap();
    assert!(age < Duration::from_secs(1), "{age:?}");

    // Still valid one second before the end, refused one second after.
    assert!(
        trust
            .verify_pem(&issued.pem, now + 8 * HOUR - Duration::from_secs(1))
            .is_ok()
    );
    assert!(matches!(
        trust.verify_pem(&issued.pem, now + 8 * HOUR + Duration::from_secs(1)),
        Err(CaError::Expired)
    ));
}

#[test]
fn non_admin_and_no_groups_survive_the_round_trip() {
    let ca = new_ca("pyle user CA");
    let trust = TrustStore::from_pems([ca.cert_pem()]).unwrap();
    let identity = Identity::of("sub-alice", "alice", Vec::<String>::new());

    let issued = ca.sign_csr(&client_csr(), &identity, HOUR).unwrap();
    let verified = trust.verify_pem(&issued.pem, SystemTime::now()).unwrap();

    assert_eq!(verified.identity, identity);
    assert!(!verified.identity.is_admin);
}

#[test]
fn ed25519_client_keys_are_accepted() {
    let ca = new_ca("pyle user CA");
    let trust = TrustStore::from_pems([ca.cert_pem()]).unwrap();
    let csr = csr_for(&KeyPair::generate_for(&PKCS_ED25519).unwrap());

    let issued = ca.sign_csr(&csr, &bob(), HOUR).unwrap();
    assert!(trust.verify_pem(&issued.pem, SystemTime::now()).is_ok());
}

#[test]
fn serials_are_unique() {
    let ca = new_ca("pyle user CA");
    let csr = client_csr();
    let a = ca.sign_csr(&csr, &bob(), HOUR).unwrap();
    let b = ca.sign_csr(&csr, &bob(), HOUR).unwrap();
    assert_ne!(a.serial, b.serial);
}

#[test]
fn expired_certificate_is_refused() {
    let ca = new_ca("pyle user CA");
    let trust = TrustStore::from_pems([ca.cert_pem()]).unwrap();
    let now = SystemTime::now();

    let issued = ca
        .sign_csr_at(&client_csr(), &bob(), 8 * HOUR, now - 24 * HOUR)
        .unwrap();

    assert!(matches!(
        trust.verify_pem(&issued.pem, now),
        Err(CaError::Expired)
    ));
}

#[test]
fn certificate_from_the_future_is_refused() {
    let ca = new_ca("pyle user CA");
    let trust = TrustStore::from_pems([ca.cert_pem()]).unwrap();
    let now = SystemTime::now();

    let issued = ca
        .sign_csr_at(&client_csr(), &bob(), HOUR, now + 24 * HOUR)
        .unwrap();

    assert!(matches!(
        trust.verify_pem(&issued.pem, now),
        Err(CaError::NotYetValid)
    ));
}

#[test]
fn certificate_signed_by_another_ca_is_refused() {
    let ours = new_ca("pyle user CA");
    // Same subject name on purpose: only the key tells them apart.
    let theirs = new_ca("pyle user CA");
    let stranger = new_ca("some other CA");
    let trust = TrustStore::from_pems([ours.cert_pem()]).unwrap();
    let now = SystemTime::now();

    for other in [&theirs, &stranger] {
        let issued = other.sign_csr(&client_csr(), &bob(), HOUR).unwrap();
        assert!(matches!(
            trust.verify_pem(&issued.pem, now),
            Err(CaError::UntrustedIssuer)
        ));
    }
}

#[test]
fn several_trusted_cas_allow_rotation() {
    let old = new_ca("pyle user CA 2026");
    let new = new_ca("pyle user CA 2027");
    let now = SystemTime::now();
    let from_old = old.sign_csr(&client_csr(), &bob(), HOUR).unwrap();
    let from_new = new.sign_csr(&client_csr(), &bob(), HOUR).unwrap();

    // One PEM bundle or separate documents: both work.
    let bundle = format!("{}{}", old.cert_pem(), new.cert_pem());
    for trust in [
        TrustStore::from_pems([bundle.as_str()]).unwrap(),
        TrustStore::from_pems([old.cert_pem(), new.cert_pem()]).unwrap(),
    ] {
        assert_eq!(trust.ca_certs().len(), 2);
        assert!(trust.verify_pem(&from_old.pem, now).is_ok());
        assert!(trust.verify_pem(&from_new.pem, now).is_ok());
    }

    // Rotation over: the old CA is dropped, its certificates stop working.
    let after = TrustStore::from_pems([new.cert_pem()]).unwrap();
    assert!(matches!(
        after.verify_pem(&from_old.pem, now),
        Err(CaError::UntrustedIssuer)
    ));
    assert!(after.verify_pem(&from_new.pem, now).is_ok());
}

#[test]
fn what_the_csr_asks_for_is_ignored() {
    let ca = new_ca("pyle user CA");
    let trust = TrustStore::from_pems([ca.cert_pem()]).unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();

    // A CSR claiming to be someone else, and a CA on top of it.
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "sub-of-an-admin");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let csr = params.serialize_request(&key).unwrap().pem().unwrap();

    let issued = ca.sign_csr(&csr, &bob(), HOUR).unwrap();
    let verified = trust.verify_pem(&issued.pem, SystemTime::now()).unwrap();
    assert_eq!(verified.identity, bob());

    let cert = der(&issued.pem);
    let (_, x509) = x509_parser::parse_x509_certificate(&cert).unwrap();
    assert!(!x509.is_ca());
    let eku = x509.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.client_auth && !eku.server_auth && !eku.any);
}

#[test]
fn tampered_or_unsupported_csr_is_refused() {
    let ca = new_ca("pyle user CA");

    // Flip one bit of the signature (the last bytes of the DER).
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut der = CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .der()
        .to_vec();
    let last = der.len() - 1;
    der[last] ^= 0x01;
    let tampered = pem_encode("CERTIFICATE REQUEST", &der);
    assert!(matches!(
        ca.sign_csr(&tampered, &bob(), HOUR),
        Err(CaError::InvalidCsr(_))
    ));

    assert!(matches!(
        ca.sign_csr("not a csr", &bob(), HOUR),
        Err(CaError::InvalidCsr(_))
    ));

    // RSA keys are not issued certificates.
    let rsa = KeyPair::from_pem_and_sign_algo(RSA_TEST_KEY, &PKCS_RSA_SHA256).unwrap();
    assert!(matches!(
        ca.sign_csr(&csr_for(&rsa), &bob(), HOUR),
        Err(CaError::InvalidCsr(_))
    ));
}

#[test]
fn too_many_groups_is_refused_at_issuance() {
    let ca = new_ca("pyle user CA");
    let groups: Vec<String> = (0..200).map(|i| format!("group-{i}")).collect();
    let identity = Identity::of("sub", "dave", groups);

    let err = ca.sign_csr(&client_csr(), &identity, HOUR).unwrap_err();
    assert!(matches!(err, CaError::IdentityTooLarge(_)), "{err}");
}

#[test]
fn zero_lifetime_is_refused() {
    let ca = new_ca("pyle user CA");
    assert!(matches!(
        ca.sign_csr(&client_csr(), &bob(), Duration::ZERO),
        Err(CaError::InvalidRequest(_))
    ));
}

#[test]
fn ca_loading_checks_the_material() {
    let a = CertificateAuthority::generate("A", TEN_YEARS).unwrap();
    let b = CertificateAuthority::generate("B", TEN_YEARS).unwrap();

    // Certificate of one CA with the key of another.
    let err = CertificateAuthority::from_pem(&a.cert_pem, b.key_pem.expose_secret()).unwrap_err();
    assert!(err.to_string().contains("do not match"), "{err}");

    // A user certificate is not a CA.
    let ca = CertificateAuthority::from_pem(&a.cert_pem, a.key_pem.expose_secret()).unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = ca.sign_csr(&csr_for(&key), &bob(), HOUR).unwrap();
    let err = CertificateAuthority::from_pem(&leaf.pem, &key.serialize_pem()).unwrap_err();
    assert!(err.to_string().contains("not a CA"), "{err}");

    assert!(CertificateAuthority::from_pem("garbage", a.key_pem.expose_secret()).is_err());
    assert!(CertificateAuthority::from_pem(&a.cert_pem, "garbage").is_err());
    assert!(TrustStore::from_pems(Vec::<String>::new()).is_err());
    assert!(TrustStore::from_pems(["garbage"]).is_err());
}

#[test]
fn a_user_certificate_cannot_sign_another_one() {
    let ca = new_ca("pyle user CA");
    let trust = TrustStore::from_pems([ca.cert_pem()]).unwrap();

    // Bob tries to use his own certificate and key as an issuer.
    let bob_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let bob_cert = ca.sign_csr(&csr_for(&bob_key), &bob(), HOUR).unwrap();
    let issuer = rcgen::Issuer::from_ca_cert_pem(&bob_cert.pem, bob_key).unwrap();
    let forged_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let forged = CertificateParams::default()
        .signed_by(&forged_key, &issuer)
        .unwrap();

    assert!(trust.verify(forged.der(), SystemTime::now()).is_err());
}

#[test]
fn read_certificate_needs_the_identity_extension() {
    // A plain client certificate from the right CA but without the extension
    // cannot be turned into an identity.
    let generated = CertificateAuthority::generate("pyle user CA", TEN_YEARS).unwrap();
    let ca_key = KeyPair::from_pem(generated.key_pem.expose_secret()).unwrap();
    let issuer = rcgen::Issuer::from_ca_cert_pem(&generated.cert_pem, ca_key).unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let plain = CertificateParams::default()
        .signed_by(&key, &issuer)
        .unwrap();

    let err = read_certificate(plain.der()).unwrap_err();
    assert!(err.to_string().contains("identity extension"), "{err}");
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in der.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | (b as u32) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                b64.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                b64.push('=');
            }
        }
    }
    let body: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        body.join("\n")
    )
}

/// Throwaway 2048-bit RSA key, only to build a CSR the CA must refuse.
const RSA_TEST_KEY: &str = include_str!("rsa-test-key.pem");
