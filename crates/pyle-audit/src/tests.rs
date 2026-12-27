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
