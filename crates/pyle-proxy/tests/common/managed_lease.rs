//! Exercise the real certificate API, PostgreSQL registry and relay with a
//! disposable MDM authority. No workstation keychain or vendor API required.
use super::*;
use pyle_common::devices::MdmProof;
use pyle_proxy::mdm::{
    MdmVerifier,
    provider::DevicePosture,
    sync::{PostureObservation, apply_posture},
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair as MachineKey, KeyUsagePurpose, SigningKey,
};
use std::sync::LazyLock;

static AUTHORITY: LazyLock<(String, Issuer<'static, MachineKey>)> = LazyLock::new(|| {
    let key = MachineKey::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&key).unwrap();
    (ca.pem(), Issuer::new(params, key))
});

pub fn verifier() -> MdmVerifier {
    MdmVerifier::from_pems(
        std::slice::from_ref(&AUTHORITY.0),
        pyle_ca::SerialSource::Cn,
        true,
    )
    .unwrap()
}

pub async fn exercise(
    app: &TestApp,
    server: &Server,
    token: &str,
    key: &Ed25519KeyPair,
    sub: &str,
) {
    let serial = format!("machine-{sub}");
    let machine = MachineKey::generate().unwrap();
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, serial.as_str());
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let leaf = params.signed_by(&machine, &AUTHORITY.1).unwrap();
    let tls = MachineKey::generate().unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&tls)
        .unwrap()
        .pem()
        .unwrap();
    let issue = || async {
        let mut body = request(app, token, key, &csr, "second").await;
        let message = MdmProof::message(sub, body["device"]["nonce"].as_str().unwrap(), &csr);
        body["device"]["mdm"] = json!(MdmProof {
            cert_chain_pem: leaf.pem(),
            algorithm: "ecdsa-p256-sha256".into(),
            signature: STANDARD.encode(machine.sign(&message).unwrap()),
        });
        body["delegation"] = json!({"database":"demo","role":"demo_ro"});
        app.post("/api/v1/certs/device")
            .bearer(token)
            .json(&body)
            .send()
            .await
    };
    // A valid machine certificate alone is insufficient with a freshness policy.
    let refusal = issue().await;
    refusal.assert_forbidden();
    assert!(
        refusal
            .text()
            .contains("device does not meet delegation requirements")
    );
    let posture = async |state: DevicePosture| {
        apply_posture(
            server.locks.store(),
            &server.sessions,
            "test",
            &serial,
            &state,
            PostureObservation::default(),
        )
        .await
        .unwrap()
        .unwrap()
    };
    assert_eq!(
        posture(DevicePosture::Compliant {
            os_version: None,
            disk_encrypted: None
        })
        .await,
        (1, 0)
    );
    let response = issue().await;
    response.assert_ok();
    let cert: CertResponse = response.json();
    let identity = server
        .ca
        .trust()
        .verify_pem(&cert.certificate, SystemTime::now())
        .unwrap()
        .identity;
    assert_eq!(identity.delegation.unwrap().role, "demo_ro");
    let device = identity.device.unwrap();
    assert!(device.mdm_verified);
    assert_eq!(device.mdm_serial.as_deref(), Some(serial.as_str()));
    assert!(!device.tpm_attested);
    let cert = ClientCert {
        cert_pem: cert.certificate,
        key_pem: tls.serialize_pem(),
    };
    let mut active = server.tls(Some(&cert)).await;
    open(&mut active, "demo_ro", "demo").await;
    assert_eq!(posture(DevicePosture::Unenrolled).await, (1, 1));
    let closed = tokio::time::timeout(Duration::from_secs(4), read_refusal(&mut active))
        .await
        .unwrap();
    assert_eq!(closed.code, "57P01");
    let mut again = server.tls(Some(&cert)).await;
    assert_eq!(
        connect_as(&mut again, "demo_ro", "demo").await.code,
        "28000"
    );
    issue().await.assert_forbidden();
}
