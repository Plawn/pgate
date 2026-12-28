use super::*;
use crate::{config::PyleSettings, store::Store};
use pyle_common::{Identity, RoleName, devices::DeviceBinding};

fn settings() -> PyleSettings {
    serde_yaml::from_str(
        r#"
store:
  url: postgres://localhost/test
devices:
  mode: manual
  default: optional
  tpm_enrollment: /etc/pyled/aks.json
  databases:
    demo:
      require: approved
      roles:
        writer: attested
databases:
  demo:
    host: localhost
    roles:
      reader: {}
      writer: {}
"#,
    )
    .unwrap()
}

#[test]
fn policies_use_the_granted_role_and_reject_misconfiguration() {
    let mut s = settings();
    s.devices.validate(&s).unwrap();
    assert!(s.devices.accepts_legacy());
    assert_eq!(
        s.devices.effective_requirements("demo", "writer"),
        EffectiveRequirements {
            approved: true,
            mdm: false,
            tpm: true
        }
    );
    assert_eq!(
        s.devices.effective_requirements("demo", "reader"),
        EffectiveRequirements {
            approved: true,
            ..Default::default()
        }
    );
    assert_eq!(
        s.devices.effective_requirements("other", "writer"),
        EffectiveRequirements::default()
    );
    s.devices.default = Requirement::Approved;
    assert!(!s.devices.accepts_legacy());
    s.devices.tpm_enrollment = None;
    assert!(s.devices.validate(&s).is_err());
    let mut s = settings();
    s.devices
        .databases
        .get_mut("demo")
        .unwrap()
        .roles
        .insert(RoleName::of("writer"), Requirement::Optional);
    assert!(s.devices.validate(&s).is_err());
    let mut s = settings();
    s.store.url = None;
    assert!(s.devices.validate(&s).is_err());
    let mut s = settings();
    s.devices.mode = Mode::Preapproved;
    assert!(s.devices.validate(&s).is_err());
    assert!(
        serde_json::from_str::<DeviceSettings>(r#"{"preapproved":{"alice":["dev_short"]}}"#)
            .is_err()
    );
    s.devices.preapproved.insert(
        pyle_common::Sub::of("alice"),
        vec![pyle_common::DeviceId::from_digest([0xaa; 32])],
    );
    s.devices.validate(&s).unwrap();
}

#[tokio::test]
async fn legacy_certificates_and_store_outages() {
    let mut store = Store::memory();
    let mut user = Identity::of("alice", "alice", ["readers"]);
    assert!(store.device_allowed(&user, "demo", "reader").await);
    store.devices = settings().devices.into();
    assert!(!store.device_allowed(&user, "demo", "reader").await);
    assert!(store.device_allowed(&user, "other", "reader").await);
    user.device = Some(DeviceBinding {
        id: pyle_common::DeviceId::from_digest([0xbb; 32]),
        tpm_attested: true,
        mdm_verified: false,
        mdm_serial: None,
    });
    assert!(!store.device_allowed(&user, "demo", "writer").await);
    assert!(!store.device_allowed(&user, "other", "reader").await);
}

#[test]
fn managed_and_attested_are_cumulative_in_either_order() {
    let both = EffectiveRequirements {
        approved: true,
        mdm: true,
        tpm: true,
    };
    for (db, role) in [
        (Requirement::Managed, Requirement::Attested),
        (Requirement::Attested, Requirement::Managed),
    ] {
        let mut settings = settings().devices;
        let rule = settings.databases.get_mut("demo").unwrap();
        rule.require = Some(db);
        rule.roles.insert(RoleName::of("writer"), role);
        assert_eq!(settings.effective_requirements("demo", "writer"), both);
        settings.mode = Mode::Disabled;
        assert_eq!(
            settings.effective_requirements("demo", "writer"),
            EffectiveRequirements::default()
        );
    }
}
