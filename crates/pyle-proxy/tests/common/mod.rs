//! Shared by the in-process tests: a throwaway user CA and server certificate,
//! so a test boot needs no file on disk. (The token validator is replaced by
//! r2e's `TestJwt`.)
#![allow(dead_code)]

pub mod fake_pg;
pub mod fake_s3;
pub mod pg;
#[cfg(unix)]
pub mod real_pg;
pub mod recorded;
pub mod relay;
pub mod requests;
pub mod tls_client;
pub mod trail;

use std::time::Duration;

use pyle_common::api::LockInfo;
use pyle_common::{Sub, Username};
use pyle_proxy::ca::UserCa;
use pyle_proxy::config::{DatabaseSettings, KeyExchange, RoleSettings};
use pyle_proxy::pg::tls::PgTls;
use pyle_proxy::pg::upstream::{Target, Targets};
use pyle_proxy::store::Store;

pub const CERT_TTL: Duration = Duration::from_secs(8 * 3600);

pub fn user_ca() -> UserCa {
    let authority = pyle_testkit::user_authority("pyle test CA", Duration::from_secs(24 * 3600));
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
    PgTls::from_pem(&cert, &key, KeyExchange::default())
        .unwrap()
        .with_ca(&cert)
        .unwrap()
}

/// No state database: locks and sessions live in the process.
pub fn store() -> Store {
    Store::memory()
}

/// A lock on `sub`, without an end.
pub fn lock(sub: &str) -> LockInfo {
    LockInfo {
        sub: Sub::of(sub),
        username: None,
        reason: "left the company".into(),
        author: Username::of("root"),
        created_at: pyle_proxy::locks::unix_now(),
        expires_at: None,
    }
}

/// The catalog of `application.yaml` (database `demo`, roles `demo_ro` and
/// `demo_rw`) with nothing behind it: a test boot reads no CA bundle from the
/// disk, and the development policy still validates against it.
pub fn targets() -> Targets {
    demo_targets(false)
}

pub fn scoped_targets() -> Targets {
    demo_targets(true)
}

fn demo_targets(read_only: bool) -> Targets {
    let mut demo = DatabaseSettings::plaintext("127.0.0.1", 1);
    for role in ["demo_ro", "demo_rw"] {
        demo.roles.insert(
            pyle_common::RoleName::of(role),
            RoleSettings {
                read_only: read_only && role == "demo_ro",
                ..Default::default()
            },
        );
    }
    Targets::new([Target::new(&pyle_common::DatabaseName::of("demo"), &demo, None).unwrap()])
}
