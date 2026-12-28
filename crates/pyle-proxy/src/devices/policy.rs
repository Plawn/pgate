use crate::config::PyleSettings;
use pyle_common::{DatabaseName, RoleName};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Disabled,
    Manual,
    Automatic,
    Preapproved,
    Managed,
    Attested,
}

#[derive(Clone, Copy, Debug, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Requirement {
    Optional,
    #[default]
    Approved,
    Managed,
    Attested,
}

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Rule {
    pub require: Option<Requirement>,
    pub roles: BTreeMap<RoleName, Requirement>,
}

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct DeviceSettings {
    pub mode: Mode,
    pub default: Requirement,
    pub databases: BTreeMap<DatabaseName, Rule>,
    pub preapproved: BTreeMap<String, Vec<String>>,
    pub max_per_user: Option<std::num::NonZeroU32>,
    /// Optional AK registry for deployments with mixed device trust.
    pub tpm_enrollment: Option<String>,
    /// Generic MDM machine-certificate trust and posture synchronization.
    pub mdm: crate::mdm::MdmSettings,
}

pub fn valid_id(id: &str) -> bool {
    id.strip_prefix("dev_").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    })
}

/// Cumulative device trust requirements for a `(database, role)` pair.
/// MDM (`managed`) and TPM (`attested`) are independent properties combined by union.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EffectiveRequirements {
    pub approved: bool,
    pub mdm: bool,
    pub tpm: bool,
}

impl Requirement {
    fn weakens(self, base: Self) -> bool {
        match self {
            Self::Optional => base != Self::Optional,
            Self::Approved => matches!(base, Self::Managed | Self::Attested),
            Self::Managed | Self::Attested => false,
        }
    }
}

impl EffectiveRequirements {
    fn include(&mut self, level: Requirement) {
        self.approved |= level != Requirement::Optional;
        self.mdm |= level == Requirement::Managed;
        self.tpm |= level == Requirement::Attested;
    }
}

impl DeviceSettings {
    fn minimum(&self) -> EffectiveRequirements {
        let mut req = EffectiveRequirements::default();
        match self.mode {
            Mode::Managed => req.include(Requirement::Managed),
            Mode::Attested => req.include(Requirement::Attested),
            _ => {}
        }
        req
    }

    pub fn effective_requirements(&self, db: &str, role: &str) -> EffectiveRequirements {
        let mut req = self.minimum();
        if self.enabled() {
            let rule = self.databases.get(db);
            req.include(rule.and_then(|r| r.require).unwrap_or(self.default));
            if let Some(level) = rule.and_then(|r| r.roles.get(role)) {
                req.include(*level);
            }
        }
        req
    }

    pub(crate) fn is_preapproved(&self, sub: &str, device_id: &str) -> bool {
        self.preapproved
            .get(sub)
            .is_some_and(|ids| ids.iter().any(|id| id == device_id))
    }

    pub fn enabled(&self) -> bool {
        self.mode != Mode::Disabled
    }

    pub fn validate(&self, s: &PyleSettings) -> Result<(), String> {
        if !self.enabled() {
            if !self.databases.is_empty()
                || !self.preapproved.is_empty()
                || self.tpm_enrollment.is_some()
                || self.max_per_user.is_some()
                || self.default != Requirement::Approved
                || self.mdm.has_ca()
                || self.mdm.webhook_secret.is_some()
                || self.mdm.provider.is_some()
                || self.mdm.max_posture_age_secs.is_some()
            {
                return Err("configure pyle.devices.mode before setting device rules".into());
            }
            return Ok(());
        }
        self.mdm.validate()?;
        if s.store.url().is_none() {
            return Err("device enrollment requires pyle.store.url".into());
        }
        if self.tpm_enrollment.is_some() && s.api.tpm_enrollment.is_some() {
            return Err("choose global or per-resource TPM enrollment".into());
        }
        if self.mode == Mode::Preapproved && self.preapproved.is_empty() {
            return Err("preapproved mode requires device fingerprints".into());
        }
        for (sub, ids) in &self.preapproved {
            if sub.trim().is_empty() || ids.is_empty() || !ids.iter().all(|id| valid_id(id)) {
                return Err("invalid device preapproval".into());
            }
        }
        let mut required = self.minimum();
        required.include(self.default);
        for (db, rule) in &self.databases {
            let target = s
                .databases
                .get(db)
                .ok_or_else(|| format!("unknown device policy database {db}"))?;
            let base = rule.require.unwrap_or(self.default);
            required.include(base);
            for (role, level) in &rule.roles {
                if !target.roles.contains_key(role) {
                    return Err(format!("unknown role {role} on {db}"));
                }
                if level.weakens(base) {
                    return Err(format!(
                        "role {db}/{role} weakens the database device requirement"
                    ));
                }
                required.include(*level);
            }
        }
        if required.tpm && self.tpm_enrollment.is_none() && s.api.tpm_enrollment.is_none() {
            return Err("attested device rules require a TPM enrollment registry".into());
        }
        if required.mdm && !self.mdm.has_ca() {
            return Err("managed device rules require pyle.devices.mdm.ca_certs".into());
        }
        Ok(())
    }

    pub fn accepts_legacy(&self) -> bool {
        !self.enabled()
            || (!self.minimum().approved
                && (self.default == Requirement::Optional
                    || self
                        .databases
                        .values()
                        .any(|r| r.require == Some(Requirement::Optional))))
    }
}
