//! The signature is compared with values computed apart from this code, by
//! the SigV4 algorithm as AWS documents it.

use std::time::{Duration, UNIX_EPOCH};

use aws_credential_types::Credentials;

use super::*;
use secrecy::ExposeSecret;

const HOST: &str = "demo.cluster-abc.eu-west-3.rds.amazonaws.com";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

/// 2026-12-03T10:15:00Z.
fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_796_292_900)
}

fn signer(session_token: Option<&str>) -> RdsIam {
    let credentials = Credentials::new(
        "AKIDEXAMPLE",
        SECRET,
        session_token.map(str::to_owned),
        None,
        "test",
    );
    RdsIam::new(&AwsIdentity::new(credentials, None), Some("eu-west-3")).unwrap()
}

#[tokio::test]
async fn the_token_is_the_signed_address_of_the_instance() {
    let token = signer(None)
        .token(HOST, 5432, "demo_ro", now())
        .await
        .unwrap();
    assert!(!format!("{token:?}").contains("X-Amz-"));
    let token = token.expose_secret();
    assert_eq!(
        token,
        format!(
            "{HOST}:5432/?Action=connect&DBUser=demo_ro\
             &X-Amz-Algorithm=AWS4-HMAC-SHA256\
             &X-Amz-Credential=AKIDEXAMPLE%2F20261203%2Feu-west-3%2Frds-db%2Faws4_request\
             &X-Amz-Date=20261203T101500Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host\
             &X-Amz-Signature=9d103bcce2707829c0931f3135d3bf0239d449fa9824dc73a087f4073cd27054"
        )
    );
    assert!(!token.contains(SECRET));
}

#[tokio::test]
async fn temporary_credentials_put_their_session_token_in_it() {
    let token = signer(Some("AQoDYXdzEJr/+tok=en"))
        .token(HOST, 5432, "demo_ro", now())
        .await
        .unwrap();
    assert!(!format!("{token:?}").contains("X-Amz-"));
    let token = token.expose_secret();
    assert!(
        token.ends_with(
            "&X-Amz-Signature=8d6191fb8e575c2278c7350bdf2d520cce865c571361ce91a46cb7c3479bee15\
             &X-Amz-Security-Token=AQoDYXdzEJr%2F%2Btok%3Den"
        ),
        "{token}"
    );
}

#[tokio::test]
async fn a_role_name_is_escaped_before_it_is_signed() {
    let token = signer(None)
        .token(HOST, 5432, "app user@x", now())
        .await
        .unwrap();
    assert!(!format!("{token:?}").contains("X-Amz-"));
    let token = token.expose_secret();
    assert!(token.contains("DBUser=app%20user%40x&"), "{token}");
    assert!(
        token.ends_with(
            "&X-Amz-Signature=b63867c8422b0c6a4805aa1da255c93223a8c3a4c345c08637aee85c00217e1a"
        ),
        "{token}"
    );
}

#[test]
fn the_region_is_the_databases_or_the_environments() {
    let credentials = || Credentials::new("AKIDEXAMPLE", SECRET, None, None, "test");
    let nowhere = AwsIdentity::new(credentials(), None);
    let error = RdsIam::new(&nowhere, None).unwrap_err();
    assert!(error.contains("aws_region"), "{error}");
    let somewhere = AwsIdentity::new(credentials(), Some("eu-west-1"));
    assert_eq!(RdsIam::new(&somewhere, None).unwrap().region, "eu-west-1");
    assert_eq!(
        RdsIam::new(&somewhere, Some("us-east-1")).unwrap().region,
        "us-east-1"
    );
}

#[tokio::test]
async fn missing_credentials_are_said_without_a_token() {
    let identity = AwsIdentity::new(Failing, None);
    assert!(identity.check().await.is_err());
    let error = RdsIam::new(&identity, Some("eu-west-3"))
        .unwrap()
        .token(HOST, 5432, "demo_ro", now())
        .await
        .unwrap_err();
    assert!(error.starts_with("no AWS credentials: "), "{error}");
}

/// A chain in which nothing has credentials.
#[derive(Debug)]
struct Failing;

impl ProvideCredentials for Failing {
    fn provide_credentials<'a>(
        &'a self,
    ) -> aws_credential_types::provider::future::ProvideCredentials<'a>
    where
        Self: 'a,
    {
        let error = aws_credential_types::provider::error::CredentialsError::not_loaded(
            "no provider in the chain had credentials",
        );
        aws_credential_types::provider::future::ProvideCredentials::ready(Err(error))
    }
}
