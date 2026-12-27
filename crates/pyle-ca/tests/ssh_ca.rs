use secrecy::ExposeSecret;
use std::time::{Duration, SystemTime};

use pyle_ca::{CaError, SshCertificateAuthority, SshTrustStore};
use pyle_common::{Acr, Authentication, Identity};
use ssh_key::{Certificate, PrivateKey};

fn user_ed25519_pubkey() -> String {
    let mut seed = [0u8; 32];
    seed[0] = 42;
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&seed);
    PrivateKey::new(kp.into(), "alice@laptop")
        .unwrap()
        .public_key()
        .to_openssh()
        .unwrap()
}

#[test]
fn ssh_user_cert_round_trip_and_rotation() {
    let ca1_gen = SshCertificateAuthority::generate("ca1").unwrap();
    let ca2_gen = SshCertificateAuthority::generate("ca2").unwrap();
    let ca1 =
        SshCertificateAuthority::from_openssh(ca1_gen.private_key_openssh.expose_secret()).unwrap();
    let ca2 =
        SshCertificateAuthority::from_openssh(ca2_gen.private_key_openssh.expose_secret()).unwrap();

    let id = Identity::of("sub-alice", "alice", ["/ops", "/dev"])
        .with_admin(true)
        .with_authentication(Authentication {
            acr: Some(Acr::of("mfa")),
            at: Some(1_796_000_000),
        });
    let pubkey = user_ed25519_pubkey();
    let now = SystemTime::now();
    let issued = ca1
        .sign_user_key_at(&pubkey, &id, Duration::from_secs(3600), now)
        .unwrap();
    let cert = Certificate::from_openssh(&issued.certificate).unwrap();

    // Verify with CA1 alone.
    let trust1 = SshTrustStore::from_openssh_keys([ca1.public_key_openssh()]).unwrap();
    let verified = trust1.verify_user_at(&cert, now).unwrap();
    assert_eq!(verified.identity, id);
    assert_eq!(verified.serial, issued.serial);

    // Rejected by CA2 alone.
    let trust2 = SshTrustStore::from_openssh_keys([ca2.public_key_openssh()]).unwrap();
    assert!(matches!(
        trust2.verify_user_at(&cert, now),
        Err(CaError::InvalidCertificate(_))
    ));

    // Accepted by trust store holding both CA2 (active) and CA1 (rotated).
    let trust_both =
        SshTrustStore::from_openssh_keys([ca2.public_key_openssh(), ca1.public_key_openssh()])
            .unwrap();
    assert_eq!(trust_both.verify_user_at(&cert, now).unwrap().identity, id);

    // Rejected after expiry.
    let expired = now + Duration::from_secs(3601);
    assert!(matches!(
        trust1.verify_user_at(&cert, expired),
        Err(CaError::InvalidCertificate(_))
    ));
}

#[test]
fn ssh_host_cert_and_upstream_cert_validation() {
    let host_ca_gen = SshCertificateAuthority::generate("host-ca").unwrap();
    let host_ca =
        SshCertificateAuthority::from_openssh(host_ca_gen.private_key_openssh.expose_secret())
            .unwrap();
    let host_pub = user_ed25519_pubkey();

    let issued_host = host_ca
        .sign_host_key(
            &host_pub,
            &["prod-web-01.internal".into()],
            "prod-web-01",
            Duration::from_secs(86400),
        )
        .unwrap();
    let host_cert = Certificate::from_openssh(&issued_host.certificate).unwrap();
    let host_trust = SshTrustStore::from_openssh_keys([host_ca.public_key_openssh()]).unwrap();

    // Valid principal passes.
    host_trust
        .verify_host(&host_cert, &["prod-web-01.internal".into()])
        .unwrap();

    // Wrong principal fails.
    assert!(
        host_trust
            .verify_host(&host_cert, &["other.internal".into()])
            .is_err()
    );

    // Host cert cannot be used as a user cert.
    assert!(host_trust.verify_user(&host_cert).is_err());

    // Upstream user cert carries expected principal and port-forwarding option.
    let up_pub = ssh_key::PublicKey::from_openssh(&host_pub).unwrap();
    let up_cert = host_ca
        .sign_upstream_key(
            &up_pub,
            "ubuntu",
            "pyle:alice:s1",
            false,
            Duration::from_secs(60),
        )
        .unwrap();
    assert_eq!(up_cert.valid_principals(), &["ubuntu".to_string()]);
    assert!(up_cert.extensions().get("permit-pty").is_some());
    assert!(up_cert.extensions().get("permit-port-forwarding").is_none());
}
