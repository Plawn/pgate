//! The archive of recordings: an S3 bucket, written with Object Lock so that
//! a segment, once there, is neither changed nor deleted before its term.
//!
//! Three calls of the S3 API and no more: `PutObject`, `ListObjectsV2`,
//! `GetObject` (and `GetObjectLockConfiguration` once, at boot). Signed like
//! the tokens of `auth: rds-iam`, with the AWS identity of `pyled`.

use std::time::{Duration, SystemTime};

use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings,
    UriPathNormalizationMode, sign,
};
use aws_sigv4::sign::v4;
use aws_smithy_types::date_time::{DateTime, Format};
use base64::Engine;
use md5::{Digest, Md5};

use super::listing;
use crate::aws::{AwsIdentity, describe, percent_encoded};
use crate::config::{ObjectLock, RecordingSettings};
use crate::locks::unix_now;
use secrecy::ExposeSecret;

/// Budget of one call to the archive.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    /// No answer: the network, or no AWS credentials to sign with.
    #[error("the recording archive cannot be reached: {0}")]
    Unreachable(String),
    /// An answer that is a refusal. Never holds a secret.
    #[error("the recording archive answered {status}: {detail}")]
    Refused { status: u16, detail: String },
}

impl ArchiveError {
    /// Whether the same call may succeed a moment later: no answer, an
    /// error of the service, or being asked to slow down.
    pub(super) fn may_pass(&self) -> bool {
        match self {
            Self::Unreachable(_) => true,
            Self::Refused { status, .. } => *status >= 500 || matches!(status, 408 | 429),
        }
    }
}

/// What is asked for each segment written.
#[derive(Clone, Copy, Debug)]
enum Retention {
    Locked { mode: &'static str, days: u32 },
    BucketDefault,
}

pub struct Archive {
    http: reqwest::Client,
    credentials: SharedCredentialsProvider,
    region: String,
    /// The bucket, as an address: keys are appended after a `/`.
    bucket_url: secrecy::SecretString,
    prefix: String,
    retention: Retention,
}

impl Archive {
    /// `bucket`: `pyle.recording.bucket`. `Err` says what in the settings
    /// cannot be.
    pub fn new(
        bucket: &str,
        settings: &RecordingSettings,
        identity: &AwsIdentity,
    ) -> Result<Self, String> {
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
        if !bucket.chars().all(plain) {
            return Err(format!(
                "pyle.recording.bucket {bucket:?} is not a bucket name"
            ));
        }
        let prefix = &settings.prefix;
        if prefix.starts_with('/') || !prefix.chars().all(|c| plain(c) || c == '/') {
            return Err(format!(
                "pyle.recording.prefix {prefix:?}: letters, digits, `-`, `_`, `.` and `/` \
                 only, and no leading `/`"
            ));
        }
        let region = settings.region.as_deref().or(identity.region.as_deref());
        let (bucket_url, region) = match (&settings.endpoint, region) {
            // Another service than Amazon's: the bucket in the path, and a
            // region only because a signature names one.
            (Some(endpoint), region) => (
                format!(
                    "{}/{bucket}",
                    endpoint.expose_secret().trim_end_matches('/')
                ),
                region.unwrap_or("us-east-1"),
            ),
            (None, Some(region)) if bucket.contains('.') => (
                format!("https://s3.{region}.amazonaws.com/{bucket}"),
                region,
            ),
            (None, Some(region)) => (
                format!("https://{bucket}.s3.{region}.amazonaws.com"),
                region,
            ),
            (None, None) => {
                return Err(
                    "pyle.recording needs the region of the bucket: set region, or AWS_REGION \
                     in the environment of pyled"
                        .into(),
                );
            }
        };
        let days = settings.retention_days.get();
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(CALL_TIMEOUT)
                .build()
                .map_err(|error| format!("pyle.recording: {error}"))?,
            credentials: identity.credentials.clone(),
            region: region.to_owned(),
            bucket_url: bucket_url.into(),
            prefix: prefix.clone(),
            retention: match settings.object_lock {
                ObjectLock::Compliance => Retention::Locked {
                    mode: "COMPLIANCE",
                    days,
                },
                ObjectLock::Governance => Retention::Locked {
                    mode: "GOVERNANCE",
                    days,
                },
                ObjectLock::BucketDefault => Retention::BucketDefault,
            },
        })
    }

    /// The key of one segment of a session.
    pub fn key(&self, session: &str, segment: u32) -> String {
        format!("{}{segment:06}.jsonl.gz", self.folder(session))
    }

    fn folder(&self, session: &str) -> String {
        format!("{}sessions/{session}/", self.prefix)
    }

    /// Writes one object, locked until its term.
    pub async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), ArchiveError> {
        // Object Lock wants the body's digest with it.
        let digest = base64::engine::general_purpose::STANDARD.encode(Md5::digest(&body));
        let mut headers = vec![("content-md5", digest)];
        if let Retention::Locked { mode, days } = self.retention {
            // To the second: the form every S3 implementation reads.
            let until = unix_now() + u64::from(days) * 24 * 3600;
            let until = DateTime::from_secs(i64::try_from(until).unwrap_or(i64::MAX))
                .fmt(Format::DateTime)
                .map_err(|error| ArchiveError::Unreachable(error.to_string()))?;
            headers.push(("x-amz-object-lock-mode", mode.to_owned()));
            headers.push(("x-amz-object-lock-retain-until-date", until));
        }
        let url = format!("{}/{key}", self.bucket_url.expose_secret());
        self.call("PUT", &url, &headers, body).await.map(drop)
    }

    /// The keys of the segments of a session, in order.
    pub async fn segments(&self, session: &str) -> Result<Vec<String>, ArchiveError> {
        let folder = self.folder(session);
        let (mut keys, mut token) = (Vec::new(), None::<String>);
        loop {
            let mut url = format!(
                "{}?list-type=2&prefix={}",
                self.bucket_url.expose_secret(),
                percent_encoded(&folder)
            );
            if let Some(token) = &token {
                url.push_str(&format!("&continuation-token={}", percent_encoded(token)));
            }
            let page = self.call("GET", &url, &[], Vec::new()).await?;
            let page = listing::read(&String::from_utf8_lossy(&page));
            keys.extend(page.keys);
            token = page.next;
            if token.is_none() {
                break;
            }
        }
        keys.sort();
        Ok(keys)
    }

    pub async fn get(&self, key: &str) -> Result<Vec<u8>, ArchiveError> {
        let url = format!("{}/{key}", self.bucket_url.expose_secret());
        self.call("GET", &url, &[], Vec::new()).await
    }

    /// Whether the bucket has Object Lock on: without it the retention asked
    /// for each segment is refused, or worth nothing.
    pub async fn locked(&self) -> Result<bool, ArchiveError> {
        let url = format!("{}?object-lock=", self.bucket_url.expose_secret());
        match self.call("GET", &url, &[], Vec::new()).await {
            Ok(answer) => Ok(String::from_utf8_lossy(&answer)
                .contains("<ObjectLockEnabled>Enabled</ObjectLockEnabled>")),
            Err(ArchiveError::Refused { status: 404, .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn call(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, String)],
        body: Vec<u8>,
    ) -> Result<Vec<u8>, ArchiveError> {
        let unsigned = |error: &dyn std::fmt::Display| {
            ArchiveError::Unreachable(format!("cannot sign the request: {error}"))
        };
        let credentials = self
            .credentials
            .provide_credentials()
            .await
            .map_err(|error| {
                ArchiveError::Unreachable(format!("no AWS credentials: {}", describe(&error)))
            })?;
        let identity = credentials.into();
        let mut settings = SigningSettings::default();
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.region)
            .name("s3")
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .map_err(|error| unsigned(&error))?;
        let signable = SignableRequest::new(
            method,
            url,
            headers.iter().map(|(name, value)| (*name, value.as_str())),
            SignableBody::Bytes(&body),
        )
        .map_err(|error| unsigned(&error))?;
        let (instructions, _signature) = sign(signable, &params.into())
            .map_err(|error| unsigned(&error))?
            .into_parts();
        let mut request = http::Request::builder().method(method).uri(url);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let mut request = request.body(body).map_err(|error| unsigned(&error))?;
        instructions.apply_to_request_http1x(&mut request);
        let request = reqwest::Request::try_from(request).map_err(|error| unsigned(&error))?;

        let unreachable =
            |error: reqwest::Error| ArchiveError::Unreachable(describe(&error.without_url()));
        let answer = self.http.execute(request).await.map_err(unreachable)?;
        let status = answer.status();
        let body = answer.bytes().await.map_err(unreachable)?;
        if status.is_success() {
            return Ok(body.to_vec());
        }
        Err(ArchiveError::Refused {
            status: status.as_u16(),
            detail: listing::refusal(&String::from_utf8_lossy(&body)),
        })
    }
}
