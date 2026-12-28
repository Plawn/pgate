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

#[derive(Clone, Copy, Debug, Deserialize, Default, PartialEq, Eq, PartialOrd, Ord)]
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

impl DeviceSettings {
    pub fn effective_requirements(&self, db: &str, role: &str) -> EffectiveRequirements {
        if !self.enabled() {
            return EffectiveRequirements::default();
        }
        let mut req = EffectiveRequirements::default();
        let mut add = |level: Requirement| match level {
            Requirement::Optional => {}
            Requirement::Approved => req.approved = true,
            Requirement::Managed => {
                req.approved = true;
                req.mdm = true;
            }
            Requirement::Attested => {
                req.approved = true;
                req.tpm = true;
            }
        };
        if self.mode == Mode::Managed {
            add(Requirement::Managed);
        }
        if self.mode == Mode::Attested {
            add(Requirement::Attested);
        }
        if let Some(rule) = self.databases.get(db) {
            let base = rule.require.unwrap_or(self.default);
            add(base);
            if let Some(&role_req) = rule.roles.get(role) {
                add(role_req);
            }
        } else {
            add(self.default);
        }
        req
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
        let mut attested = self.default == Requirement::Attested || self.mode == Mode::Attested;
        let mut managed = self.default == Requirement::Managed || self.mode == Mode::Managed;
        for (db, rule) in &self.databases {
            let target = s
                .databases
                .get(db)
                .ok_or_else(|| format!("unknown device policy database {db}"))?;
            let base = rule.require.unwrap_or(self.default);
            attested |= base == Requirement::Attested;
            managed |= base == Requirement::Managed;
            for (role, level) in &rule.roles {
                if !target.roles.contains_key(role) {
                    return Err(format!("unknown role {role} on {db}"));
                }
                if *level < base
                    && !matches!(
                        (base, *level),
                        (Requirement::Attested, Requirement::Managed)
                            | (Requirement::Managed, Requirement::Attested)
                    )
                {
                    return Err(format!(
                        "role {db}/{role} weakens the database device requirement"
                    ));
                }
                attested |= *level == Requirement::Attested;
                managed |= *level == Requirement::Managed;
            }
        }
        if attested && self.tpm_enrollment.is_none() && s.api.tpm_enrollment.is_none() {
            return Err("attested device rules require a TPM enrollment registry".into());
        }
        if managed && !self.mdm.has_ca() {
            return Err("managed device rules require pyle.devices.mdm.ca_certs".into());
        }
        Ok(())
    }

    pub fn requirement(&self, db: &str, role: &str) -> Requirement {
        if !self.enabled() {
            return Requirement::Optional;
        }
        if self.mode == Mode::Attested {
            return Requirement::Attested;
        }
        let specific = self
            .databases
            .get(db)
            .and_then(|r| r.roles.get(role).copied().or(r.require))
            .unwrap_or(self.default);
        if self.mode == Mode::Managed {
            specific.max(Requirement::Managed)
        } else {
            specific
        }
    }
    pub fn accepts_legacy(&self) -> bool {
        !self.enabled()
            || (!matches!(self.mode, Mode::Attested | Mode::Managed)
                && (self.default == Requirement::Optional
                    || self
                        .databases
                        .values()
                        .any(|r| r.require == Some(Requirement::Optional))))
    }
}
