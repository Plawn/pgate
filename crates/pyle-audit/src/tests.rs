use super::*;
use ring::{rand::SystemRandom, signature::KeyPair};

#[test]
fn signed_session_requires_all_frames_and_close() {
    let dir = tempfile::tempdir().unwrap();
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key_path = dir.path().join("signer");
    fs::write(&key_path, key.as_ref()).unwrap();
    let dest = Destination::load(dir.path(), &key_path, 4096).unwrap();
    let public = STANDARD.encode(dest.key.public_key());
    let open = || Event::Open {
        subject: "alice".into(),
        database: "orders".into(),
        role: "reader".into(),
        device: None,
        request: None,
    };
    let mut log = dest.start("session", open()).unwrap();
    assert!(dest.start("session", open()).is_err());
    let path = dir.path().join("session.audit");
    log.append(Event::Frame {
        tag: b'Q',
        bytes: 12,
        sql_digest: None,
    })
    .unwrap();
    assert!(verify(&path, &public).is_err());
    log.append(Event::Close {
        reason: "closed".into(),
    })
    .unwrap();
    assert_eq!(verify(&path, &public).unwrap().frames, 1);
    let reviewer = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let review_key = dir.path().join("reviewer");
    let report = dir.path().join("report");
    fs::write(&review_key, reviewer.as_ref()).unwrap();
    let trusted = STANDARD.encode(
        Ed25519KeyPair::from_pkcs8(reviewer.as_ref())
            .unwrap()
            .public_key(),
    );
    assert!(attest(&path, &public, &key_path, &report).is_err());
    let result = attest(&path, &public, &review_key, &report).unwrap();
    assert_eq!(
        check_report(&path, &public, &report, &trusted).unwrap(),
        result
    );
    assert!(attest(&path, &public, &review_key, &report).is_err());
    let changed = fs::read_to_string(&report)
        .unwrap()
        .replace("session", "changed");
    fs::write(&report, changed).unwrap();
    assert!(check_report(&path, &public, &report, &trusted).is_err());
    let data = fs::read_to_string(&path).unwrap();
    let lines: Vec<_> = data.split_inclusive('\n').collect();
    for invalid in [
        data.replace("alice", "carol"),
        format!("{}{}", lines[0], lines[2]),
        format!("{}{}{}{}", lines[0], lines[1], lines[1], lines[2]),
        format!("{data}extra"),
    ] {
        fs::write(&path, invalid).unwrap();
        assert!(verify(&path, &public).is_err());
    }
    let mut limited = dest.start("limited", open()).unwrap();
    assert!(
        limited
            .append(Event::Close {
                reason: "z".repeat(4096)
            })
            .is_err()
    );
}
