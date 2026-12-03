//! IAM database authentication of Amazon RDS and Aurora: instead of a
//! password, a URL of the instance signed (SigV4, service `rds-db`) with the
//! AWS credentials of `pgated`, which the instance checks against IAM.
//!
//! The token is signed for one session and handed to the handshake; nothing
//! keeps it. The AWS credentials themselves stay with the provider of the
//! standard chain, which renews them.

use std::fmt;
use std::time::{Duration, SystemTime};

use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
use aws_sigv4::http_request::{
    SignableBody, SignableRequest, SignatureLocation, SigningSettings, sign,
};
use aws_sigv4::sign::v4;

use crate::aws::{AwsIdentity, describe, percent_encoded};

/// The longest RDS accepts; a token is used within the second.
const TOKEN_LIFETIME: Duration = Duration::from_secs(900);

/// Signs the tokens of one database.
#[derive(Clone)]
pub struct RdsIam {
    credentials: SharedCredentialsProvider,
    region: String,
}

impl fmt::Debug for RdsIam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RdsIam")
            .field("region", &self.region)
            .finish_non_exhaustive()
    }
}

impl RdsIam {
    /// `region`: the one the database names, else the one of `identity`.
    /// `Err` when neither does.
    pub fn new(identity: &AwsIdentity, region: Option<&str>) -> Result<Self, String> {
        let region = region.or(identity.region.as_deref()).ok_or(
            "`auth: rds-iam` needs the region of the instance: set aws_region, or AWS_REGION \
             in the environment of pgated",
        )?;
        Ok(Self {
            credentials: identity.credentials.clone(),
            region: region.to_owned(),
        })
    }

    /// The token that logs `role` in on `host:port`, valid 15 minutes from
    /// `now`. `Err` is for the logs of `pgated`; it never holds a secret.
    pub async fn token(
        &self,
        host: &str,
        port: u16,
        role: &str,
        now: SystemTime,
    ) -> Result<String, String> {
        let credentials = self
            .credentials
            .provide_credentials()
            .await
            .map_err(|error| format!("no AWS credentials: {}", describe(&error)))?;
        let identity = credentials.into();
        let mut settings = SigningSettings::default();
        settings.expires_in = Some(TOKEN_LIFETIME);
        settings.signature_location = SignatureLocation::QueryParams;
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.region)
            .name("rds-db")
            .time(now)
            .settings(settings)
            .build()
            .map_err(|error| format!("cannot sign the IAM token: {error}"))?;
        let url = format!(
            "https://{host}:{port}/?Action=connect&DBUser={}",
            percent_encoded(role)
        );
        let signable =
            SignableRequest::new("GET", &url, std::iter::empty(), SignableBody::Bytes(&[]))
                .map_err(|error| format!("cannot sign the IAM token: {error}"))?;
        let (instructions, _signature) = sign(signable, &params.into())
            .map_err(|error| format!("cannot sign the IAM token: {error}"))?
            .into_parts();
        let mut request = http::Request::builder()
            .uri(&url)
            .body(())
            .map_err(|error| format!("cannot sign the IAM token: {error}"))?;
        instructions.apply_to_request_http1x(&mut request);
        let signed = request.uri().to_string();
        // The token is the URL without its scheme.
        Ok(signed
            .strip_prefix("https://")
            .unwrap_or(&signed)
            .to_owned())
    }
}

#[cfg(test)]
mod tests;
