//! What `pgated` holds to log in to its targets without a password, and the
//! one place where a database's `auth` meets it.

use std::sync::Arc;

use super::{AwsIdentity, DatabaseCa, RdsIam, TokenSource, UpstreamAuth};
use crate::config::{DatabaseSettings, PgateSettings, UpstreamAuthMethod, UpstreamTls};

/// What signs for `pgated`: each is there only when the configuration calls
/// for it.
#[derive(Clone, Default)]
pub struct Issuers {
    /// `pgate.database_ca`, for `auth: cert`.
    pub database_ca: Option<Arc<DatabaseCa>>,
    /// The AWS identity of `pgated`, for `auth: rds-iam`.
    pub aws: Option<AwsIdentity>,
}

impl Issuers {
    /// Reads the database CA, and looks for an AWS identity only when a
    /// database asks for one.
    pub async fn from_settings(settings: &PgateSettings) -> Result<Self, String> {
        let database_ca = DatabaseCa::from_settings(settings)?;
        let by_iam = |database: &DatabaseSettings| database.auth == UpstreamAuthMethod::RdsIam;
        let aws = if settings.databases.values().any(by_iam) {
            let identity = AwsIdentity::from_environment().await?;
            // Credentials that are missing now may be there at the first
            // session (an instance role being attached): worth a line, not a
            // refusal to start.
            if let Err(error) = identity.check().await {
                tracing::warn!(%error, "`auth: rds-iam`: no AWS credentials for now");
            }
            Some(identity)
        } else {
            None
        };
        Ok(Self { database_ca, aws })
    }

    /// How every role of this database logs in when it is not by password;
    /// `None` for `auth: scram`. `Err` when the database asks for a method
    /// the rest of the configuration does not provide for.
    pub(super) fn passwordless(
        &self,
        settings: &DatabaseSettings,
    ) -> Result<Option<UpstreamAuth>, String> {
        let method = settings.auth;
        if method != UpstreamAuthMethod::RdsIam && settings.aws_region.is_some() {
            return Err("aws_region is set, and only `auth: rds-iam` uses it".into());
        }
        if method != UpstreamAuthMethod::Scram && settings.tls != UpstreamTls::VerifyFull {
            return Err(match method {
                UpstreamAuthMethod::RdsIam => {
                    "`auth: rds-iam` needs `tls: verify-full`: the token is sent as a \
                     password, to nobody but the instance"
                }
                _ => {
                    "`auth: cert` needs `tls: verify-full`: the certificate is presented \
                     in the TLS handshake"
                }
            }
            .into());
        }
        match method {
            UpstreamAuthMethod::Scram => Ok(None),
            UpstreamAuthMethod::Cert => match &self.database_ca {
                Some(ca) => Ok(Some(UpstreamAuth::Certificate(ca.clone()))),
                None => Err("`auth: cert` needs pgate.database_ca (cert and key)".into()),
            },
            UpstreamAuthMethod::RdsIam => {
                let identity = self
                    .aws
                    .as_ref()
                    .ok_or("`auth: rds-iam` needs the AWS identity of pgated")?;
                let signer = RdsIam::new(identity, settings.aws_region.as_deref())?;
                Ok(Some(UpstreamAuth::Token(Arc::new(TokenSource::RdsIam(
                    signer,
                )))))
            }
        }
    }
}
