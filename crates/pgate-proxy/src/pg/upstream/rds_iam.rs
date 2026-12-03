//! IAM database authentication of Amazon RDS and Aurora: instead of a
//! password, a URL of the instance signed (SigV4, service `rds-db`) with the
//! AWS credentials of `pgated`, which the instance checks against IAM.
//!
//! The token is signed for one session and handed to the handshake; nothing
//! keeps it. The AWS credentials themselves stay with the provider of the
//! standard chain, which renews them.

use std::fmt;
use std::time::{Duration, SystemTime};

use aws_config::BehaviorVersion;
use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
use aws_sigv4::http_request::{
    SignableBody, SignableRequest, SignatureLocation, SigningSettings, sign,
};
use aws_sigv4::sign::v4;
use aws_smithy_http_client::tls::{Provider, rustls_provider::CryptoMode};

/// The longest RDS accepts; a token is used within the second.
const TOKEN_LIFETIME: Duration = Duration::from_secs(900);

/// The AWS identity of `pgated`: where its credentials come from, and the
/// region of its environment when there is one.
#[derive(Clone)]
pub struct AwsIdentity {
    credentials: SharedCredentialsProvider,
    region: Option<String>,
}

impl AwsIdentity {
    pub fn new(credentials: impl ProvideCredentials + 'static, region: Option<&str>) -> Self {
        Self {
            credentials: SharedCredentialsProvider::new(credentials),
            region: region.map(str::to_owned),
        }
    }

    /// The standard chain: environment variables, shared profile, web
    /// identity (EKS), container credentials (ECS, EKS Pod Identity),
    /// instance role (IMDS). Nothing is asked yet: credentials are fetched
    /// when the first token is signed, and renewed before they expire.
    pub async fn from_environment() -> Result<Self, String> {
        let http = aws_smithy_http_client::Builder::new()
            .tls_provider(Provider::Rustls(CryptoMode::Ring))
            .build_https();
        let config = aws_config::defaults(BehaviorVersion::latest())
            .http_client(http)
            .load()
            .await;
        let credentials = config
            .credentials_provider()
            .ok_or("the AWS credential chain is empty")?;
        Ok(Self {
            credentials,
            region: config.region().map(|region| region.as_ref().to_owned()),
        })
    }

    /// `Err`: why no credentials can be had right now. Says nothing of what
    /// IAM allows them.
    pub async fn check(&self) -> Result<(), String> {
        self.credentials
            .provide_credentials()
            .await
            .map(drop)
            .map_err(|error| describe(&error))
    }
}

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

/// A role name as a query value: everything but unreserved characters is
/// escaped (RFC 3986), which is also what SigV4 signs.
fn percent_encoded(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

/// An error with its causes: the first line of an AWS error says little.
fn describe(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests;
