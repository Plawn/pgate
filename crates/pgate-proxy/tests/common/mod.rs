//! Shared by the in-process tests: a throwaway user CA, so a test boot needs
//! no file on disk. (The token validator is replaced by r2e's `TestJwt`.)
#![allow(dead_code)]

use std::time::Duration;

use pgate_ca::CertificateAuthority;
use pgate_proxy::ca::UserCa;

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
