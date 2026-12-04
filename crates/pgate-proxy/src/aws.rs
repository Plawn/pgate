//! The AWS identity of `pgated`, and what its signatures share: used to log
//! in to Amazon RDS (`auth: rds-iam`) and to write session recordings to S3.

use aws_config::BehaviorVersion;
use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
use aws_smithy_http_client::tls::{Provider, rustls_provider::CryptoMode};

/// The AWS identity of `pgated`: where its credentials come from, and the
/// region of its environment when there is one.
#[derive(Clone)]
pub struct AwsIdentity {
    pub(crate) credentials: SharedCredentialsProvider,
    pub(crate) region: Option<String>,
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
            .tls_provider(Provider::Rustls(CryptoMode::AwsLc))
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

/// A role name as a query value: everything but unreserved characters is
/// escaped (RFC 3986), which is also what SigV4 signs.
pub(crate) fn percent_encoded(value: &str) -> String {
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
pub(crate) fn describe(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}
