//! Shared by the in-process tests: a throwaway user CA and server certificate,
//! so a test boot needs no file on disk. (The token validator is replaced by
//! r2e's `TestJwt`.)
#![allow(dead_code)]

pub mod pg;

use std::time::Duration;

use pgate_ca::CertificateAuthority;
use pgate_proxy::ca::UserCa;
use pgate_proxy::pg::tls::PgTls;
use pgate_proxy::pg::upstream::Targets;

pub const CERT_TTL: Duration = Duration::from_secs(8 * 3600);

pub fn user_ca() -> UserCa {
    let generated =
        CertificateAuthority::generate("pgate test CA", Duration::from_secs(24 * 3600)).unwrap();
    let authority =
        CertificateAuthority::from_pem(&generated.cert_pem, &generated.key_pem).unwrap();
    UserCa::new(authority, &[], CERT_TTL).unwrap()
}

/// A fresh client key and its CSR (PEM).
pub fn csr() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    rcgen::CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap()
}

/// A self-signed server certificate for `localhost` and its key (PEM).
pub fn server_cert() -> (String, String) {
    let cert = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    (cert.cert.pem(), cert.signing_key.serialize_pem())
}

/// TLS for the PostgreSQL port, with a throwaway server certificate.
pub fn pg_tls() -> PgTls {
    let (cert, key) = server_cert();
    PgTls::from_pem(&cert, &key).unwrap()
}

/// No target database: a test boot reads no CA bundle from the disk.
pub fn targets() -> Targets {
    Targets::default()
}
