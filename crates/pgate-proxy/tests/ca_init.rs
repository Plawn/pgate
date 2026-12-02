//! `pgated ca init` on the real binary: the files it writes are a usable CA.

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime};

use pgate_ca::{CertificateAuthority, TrustStore};

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pgated-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn ca_init(cert: &PathBuf, key: &PathBuf) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pgated"))
        .args(["ca", "init", "--cert"])
        .arg(cert)
        .arg("--key")
        .arg(key)
        .output()
        .unwrap()
}

#[test]
fn ca_init_writes_a_usable_ca_and_never_overwrites() {
    let dir = scratch_dir("ca-init");
    let (cert, key) = (dir.join("ca.crt"), dir.join("ca.key"));

    let out = ca_init(&cert, &key);
    assert!(out.status.success(), "{out:?}");

    let cert_pem = std::fs::read_to_string(&cert).unwrap();
    let key_pem = std::fs::read_to_string(&key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "key mode {mode:o}");
    }

    // The generated pair signs, and its certificate verifies what it signed.
    let ca = CertificateAuthority::from_pem(&cert_pem, &key_pem).unwrap();
    let trust = TrustStore::from_pems([cert_pem.as_str()]).unwrap();
    let client = rcgen::KeyPair::generate().unwrap();
    let csr = rcgen::CertificateParams::default()
        .serialize_request(&client)
        .unwrap()
        .pem()
        .unwrap();
    let identity = pgate_common::Identity::new("sub-1", "alice", ["db-app-read"]);
    let issued = ca
        .sign_csr(&csr, &identity, Duration::from_secs(3600))
        .unwrap();
    let verified = trust.verify_pem(&issued.pem, SystemTime::now()).unwrap();
    assert_eq!(verified.identity, identity);

    // A second run must not replace the CA.
    let again = ca_init(&cert, &key);
    assert_eq!(again.status.code(), Some(1), "{again:?}");
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));
    assert_eq!(std::fs::read_to_string(&key).unwrap(), key_pem);
    assert_eq!(std::fs::read_to_string(&cert).unwrap(), cert_pem);

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn ca_init_leaves_nothing_behind_when_one_file_exists() {
    let dir = scratch_dir("ca-init-partial");
    let (cert, key) = (dir.join("ca.crt"), dir.join("ca.key"));
    std::fs::write(&cert, "existing").unwrap();

    let out = ca_init(&cert, &key);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!key.exists());
    assert_eq!(std::fs::read_to_string(&cert).unwrap(), "existing");

    std::fs::remove_dir_all(&dir).unwrap();
}
