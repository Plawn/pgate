//! How `pgated` logs in to its targets: settings of `auth` and of
//! `pgate.database_ca`.

use std::num::NonZeroU64;

use serde::Deserialize;

use super::unset;

/// How `pgated` proves to a target that it may take a role.
#[derive(Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum UpstreamAuthMethod {
    /// The password of each role, by SCRAM-SHA-256.
    #[default]
    Scram,
    Password,
    #[serde(skip)]
    Auto,
    /// A certificate signed for the session by `pgate.database_ca`, named
    /// after the role: the `cert` method of `pg_hba.conf`.
    Cert,
    /// A token signed for the session with the AWS credentials of `pgated`:
    /// IAM database authentication of Amazon RDS and Aurora.
    RdsIam,
}

impl UpstreamAuthMethod {
    /// The value as written in the configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Password => "password",
            Self::Scram => "scram",
            Self::Cert => "cert",
            Self::RdsIam => "rds-iam",
        }
    }
}

/// The CA `pgated` signs its own client certificates with.
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseCaSettings {
    /// Path or inline PEM of the CA certificate, as written by `pgated ca init`.
    #[serde(deserialize_with = "unset::when_empty")]
    pub cert: Option<String>,
    /// Path or inline PEM of its private key: a file, a mounted secret, or inline PEM.
    /// Omit when `signer` is set (Vault Transit or AWS KMS).
    #[serde(deserialize_with = "unset::when_empty")]
    pub key: Option<String>,
    /// Optional remote KMS signer replacing `key`.
    pub signer: Option<crate::kms::CaSignerConfig>,
    /// Lifetime of the certificate of one session. It only has to outlive
    /// the handshake. Never zero: `pgated` does not start on `0`.
    pub cert_ttl_secs: NonZeroU64,
}

// Hand-written: `key` (and certificate) may hold inline PEM material.
impl std::fmt::Debug for DatabaseCaSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseCaSettings")
            .field(
                "cert",
                &self.cert.as_deref().map(crate::pem_source::describe),
            )
            .field("key", &self.key.as_deref().map(crate::pem_source::describe))
            .field("signer", &self.signer)
            .field("cert_ttl_secs", &self.cert_ttl_secs)
            .finish()
    }
}

impl Default for DatabaseCaSettings {
    fn default() -> Self {
        Self {
            cert: None,
            key: None,
            signer: None,
            cert_ttl_secs: NonZeroU64::new(300).expect("not zero"),
        }
    }
}
