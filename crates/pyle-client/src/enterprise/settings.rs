//! Parse each source independently. A managed setting overrides only the
//! corresponding local field, including when its value is explicitly false.
use serde::{Deserialize, Deserializer};
use std::{io, time::Duration};

#[derive(Deserialize)]
#[serde(try_from = "u64")]
struct Lifetime(Duration);

impl TryFrom<u64> for Lifetime {
    type Error = &'static str;

    fn try_from(seconds: u64) -> Result<Self, Self::Error> {
        match seconds {
            1..=86400 => Ok(Self(Duration::from_secs(seconds))),
            _ => Err("agent lifetime outside 1..86400 seconds"),
        }
    }
}

#[derive(Deserialize)]
#[serde(try_from = "Vec<String>")]
pub(super) struct Signers(Vec<[u8; 32]>);

impl TryFrom<Vec<String>> for Signers {
    type Error = &'static str;

    fn try_from(keys: Vec<String>) -> Result<Self, Self::Error> {
        const INVALID: &str = "expected Ed25519 signing public keys (base64 SPKI)";
        if keys.is_empty() {
            return Err(INVALID);
        }
        keys.iter()
            .map(|s| super::public_key(s).ok_or(INVALID))
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

impl Signers {
    pub(super) fn iter(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.0.iter()
    }
}

#[derive(Default)]
pub(crate) struct Policy {
    pub(super) allow_file_credentials: bool,
    pub require_hardware_key: bool,
    pub require_user_verification: bool,
    pub require_agent_delegation: bool,
    pub stop_on_lock: bool,
    max_lifetime_secs: Option<Lifetime>,
    pub(super) trusted_signers: Option<Signers>,
    pub require_mdm_cert: bool,
    pub mdm_cert_label: Option<String>,
    pub mdm_cert_issuer_cn: Option<String>,
}

impl Policy {
    pub(crate) fn max_lifetime(&self) -> Duration {
        self.max_lifetime_secs
            .as_ref()
            .map_or(Duration::from_secs(86400), |v| v.0)
    }
}

// Absence inherits the local flag. JSON null is not a boolean.
fn flag<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(d).map(Some)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Settings {
    #[serde(deserialize_with = "flag")]
    allow_file_credentials: Option<bool>,
    #[serde(deserialize_with = "flag")]
    require_hardware_key: Option<bool>,
    #[serde(deserialize_with = "flag")]
    require_user_verification: Option<bool>,
    #[serde(deserialize_with = "flag")]
    require_agent_delegation: Option<bool>,
    #[serde(deserialize_with = "flag")]
    stop_on_lock: Option<bool>,
    #[serde(deserialize_with = "flag")]
    require_mdm_cert: Option<bool>,
    max_lifetime_secs: Option<Lifetime>,
    trusted_signers: Option<Signers>,
    mdm_cert_label: Option<String>,
    mdm_cert_issuer_cn: Option<String>,
}

impl Settings {
    fn read(bytes: Option<&[u8]>) -> io::Result<Self> {
        let Some(bytes) = bytes else {
            return Ok(Self::default());
        };
        // Serde also accepts positional arrays for structs, including [true].
        // Only a named setting can enable file credentials.
        if !bytes.trim_ascii_start().starts_with(b"{") {
            return Err(io::Error::other("expected a policy object"));
        }
        serde_json::from_slice(bytes).map_err(io::Error::other)
    }

    pub(super) fn resolve(local: Option<&[u8]>, managed: Option<&[u8]>) -> io::Result<Policy> {
        let unmanaged = local.is_none() && managed.is_none();
        let base = Self::read(local)?;
        let mdm = Self::read(managed)?;
        Ok(Policy {
            allow_file_credentials: mdm
                .allow_file_credentials
                .or(base.allow_file_credentials)
                .unwrap_or(unmanaged),
            require_hardware_key: mdm
                .require_hardware_key
                .or(base.require_hardware_key)
                .unwrap_or_default(),
            require_user_verification: mdm
                .require_user_verification
                .or(base.require_user_verification)
                .unwrap_or_default(),
            require_agent_delegation: mdm
                .require_agent_delegation
                .or(base.require_agent_delegation)
                .unwrap_or_default(),
            stop_on_lock: mdm.stop_on_lock.or(base.stop_on_lock).unwrap_or_default(),
            require_mdm_cert: mdm
                .require_mdm_cert
                .or(base.require_mdm_cert)
                .unwrap_or_default(),
            max_lifetime_secs: mdm.max_lifetime_secs.or(base.max_lifetime_secs),
            trusted_signers: mdm.trusted_signers.or(base.trusted_signers),
            mdm_cert_label: mdm.mdm_cert_label.or(base.mdm_cert_label),
            mdm_cert_issuer_cn: mdm.mdm_cert_issuer_cn.or(base.mdm_cert_issuer_cn),
        })
    }

    #[cfg(test)]
    pub(super) fn parse(bytes: &[u8]) -> io::Result<Policy> {
        Self::resolve(Some(bytes), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_absence_of_both_policies_permits_file_credentials_by_default() {
        assert!(
            Settings::resolve(None, None)
                .unwrap()
                .allow_file_credentials
        );
        assert!(
            !Settings::resolve(None, Some(b"{}"))
                .unwrap()
                .allow_file_credentials
        );
    }

    #[test]
    fn managed_overrides_preserve_unspecified_restrictions() {
        let local = br#"{"require_hardware_key":true,"stop_on_lock":true,"max_lifetime_secs":1}"#;
        let managed = br#"{"stop_on_lock":false,"max_lifetime_secs":86400}"#;
        let policy = Settings::resolve(Some(local), Some(managed)).unwrap();
        assert!(policy.require_hardware_key);
        assert!(!policy.stop_on_lock);
        assert_eq!(policy.max_lifetime(), Duration::from_secs(86400));
        for bad in [
            "[]",
            "[true]",
            r#"{"max_lifetime_secs":86401}"#,
            r#"{"stop_on_lock":null}"#,
            r#"{"stop_on_lock":true,"stop_on_lock":false}"#,
        ] {
            assert!(Settings::resolve(Some(bad.as_bytes()), Some(managed)).is_err());
            assert!(Settings::resolve(Some(local), Some(bad.as_bytes())).is_err());
        }
    }
}
