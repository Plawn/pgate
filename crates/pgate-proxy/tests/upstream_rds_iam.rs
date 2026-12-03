//! `auth: rds-iam`: what the configuration must say before `pgated` starts,
//! and the session opened on a stand-in for an RDS instance, which asks for a
//! password in clear over TLS and gets a token signed for it.

mod common;

use aws_credential_types::Credentials;
use aws_credential_types::provider::error::CredentialsError;
use aws_credential_types::provider::{ProvideCredentials, future};
use common::fake_pg::*;
use common::pg::*;
use common::relay::alice;
use common::relay::*;
use pgate_common::{DatabaseName, RoleName};
use pgate_proxy::config::{DatabaseSettings, RoleSettings, UpstreamAuthMethod, UpstreamTls};
use pgate_proxy::pg::protocol::Startup;
use pgate_proxy::pg::upstream::{
    AwsIdentity, Issuers, Target, UpstreamAuth, UpstreamError, connect,
};

const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

fn aws(region: Option<&str>) -> Issuers {
    let credentials = Credentials::new("AKIDEXAMPLE", SECRET_KEY, None, None, "test");
    Issuers {
        database_ca: None,
        aws: Some(AwsIdentity::new(credentials, region)),
    }
}

/// A chain in which nothing has credentials.
#[derive(Debug)]
struct NoCredentials;

impl ProvideCredentials for NoCredentials {
    fn provide_credentials<'a>(&'a self) -> future::ProvideCredentials<'a>
    where
        Self: 'a,
    {
        future::ProvideCredentials::ready(Err(CredentialsError::not_loaded(
            "no provider in the chain had credentials",
        )))
    }
}

fn by_iam(port: u16) -> DatabaseSettings {
    let mut settings = DatabaseSettings::plaintext("localhost", port);
    settings.tls = UpstreamTls::VerifyFull;
    settings.auth = UpstreamAuthMethod::RdsIam;
    settings.aws_region = Some("eu-west-3".into());
    settings.connect_timeout_secs = 2;
    for role in ["demo_ro", "demo_rw"] {
        settings
            .roles
            .insert(RoleName::of(role), RoleSettings::default());
    }
    settings
}

fn build(settings: &DatabaseSettings, issuers: &Issuers) -> Result<Target, String> {
    let (ca, _) = common::server_cert();
    Target::with_issuers(&DatabaseName::of("demo"), settings, Some(&ca), issuers)
}

fn refusal(settings: &DatabaseSettings, issuers: &Issuers) -> String {
    build(settings, issuers).expect_err("accepted")
}

fn target_for(fake: &FakePostgres, issuers: &Issuers) -> Target {
    let settings = by_iam(fake.addr.port());
    Target::with_issuers(
        &DatabaseName::of("demo"),
        &settings,
        fake.cert_pem.as_deref(),
        issuers,
    )
    .unwrap()
}

async fn login(target: &Target, role: &str) -> Result<(), UpstreamError> {
    let startup = Startup {
        protocol: 3 << 16,
        user: "someone".into(),
        database: "demo".into(),
        params: Vec::new(),
    };
    let auth = target.role(role).unwrap();
    connect(target, &RoleName::of(role), auth, &startup)
        .await
        .map(drop)
}

#[test]
fn the_setting_reads_as_rds_iam() {
    let method: UpstreamAuthMethod = serde_json::from_str("\"rds-iam\"").unwrap();
    assert_eq!(method, UpstreamAuthMethod::RdsIam);
    assert_eq!(method.as_str(), "rds-iam");
}

#[test]
fn every_role_of_an_rds_iam_database_logs_in_by_token() {
    let target = build(&by_iam(5432), &aws(None)).unwrap();
    assert!(matches!(
        target.role("demo_ro"),
        Some(UpstreamAuth::Token(_))
    ));
}

#[test]
fn rds_iam_needs_tls() {
    let mut settings = by_iam(5432);
    settings.tls = UpstreamTls::Disable;
    assert!(refusal(&settings, &aws(None)).contains("verify-full"));
}

#[test]
fn rds_iam_needs_a_region() {
    let mut settings = by_iam(5432);
    settings.aws_region = None;
    assert!(refusal(&settings, &aws(None)).contains("aws_region"));
    // The region of the environment `pgated` runs in is enough.
    assert!(build(&settings, &aws(Some("eu-west-1"))).is_ok());
}

#[test]
fn rds_iam_takes_no_password() {
    let mut settings = by_iam(5432);
    settings.roles.get_mut("demo_ro").unwrap().password = Some("secret".into());
    let error = refusal(&settings, &aws(None));
    assert!(error.contains("roles.demo_ro"), "{error}");
    assert!(error.contains("rds-iam"), "{error}");
    assert!(!error.contains("secret"));
}

#[test]
fn a_region_without_rds_iam_is_refused() {
    let mut settings = by_iam(5432);
    settings.auth = UpstreamAuthMethod::Scram;
    assert!(refusal(&settings, &aws(None)).contains("aws_region"));
}

#[tokio::test]
async fn the_session_opens_with_a_token_signed_for_the_role() {
    let mut fake = FakePostgres::start_with(Script::TakeToken, true).await;
    let port = fake.addr.port();
    let server = proxy_to(target_for(&fake, &aws(None))).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    open(&mut client, "demo_ro", "demo").await;

    assert!(matches!(fake.next_event().await, Event::Startup(_)));
    let Event::Password(token) = fake.next_event().await else {
        panic!("the target was not answered");
    };
    let address = format!("localhost:{port}/?Action=connect&DBUser=demo_ro&");
    assert!(token.starts_with(&address), "{token}");
    for field in [
        "X-Amz-Algorithm=AWS4-HMAC-SHA256",
        "X-Amz-Credential=AKIDEXAMPLE%2F",
        "%2Feu-west-3%2Frds-db%2Faws4_request",
        "X-Amz-Expires=900",
        "X-Amz-Signature=",
    ] {
        assert!(token.contains(field), "{field} missing: {token}");
    }
    assert!(!token.contains(SECRET_KEY));
}

#[tokio::test]
async fn a_refused_token_is_not_shown_to_anyone() {
    let mut fake = FakePostgres::start_with(Script::RefuseToken, true).await;
    let target = target_for(&fake, &aws(None));

    let error = login(&target, "demo_ro").await.unwrap_err();
    assert!(matches!(
        error,
        UpstreamError::Refused {
            authenticated: false,
            ..
        }
    ));
    let logged = format!("{error} {error:?}");
    assert!(logged.contains("PAM authentication failed"), "{logged}");
    fake.next_event().await;
    let Event::Password(token) = fake.next_event().await else {
        panic!("the target was not answered");
    };
    let signature = token.rsplit("X-Amz-Signature=").next().unwrap();
    assert!(!logged.contains(signature), "the token is in: {logged}");
    assert!(!logged.contains("X-Amz"), "the token is in: {logged}");

    let server = proxy_to(target).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut client, "demo_ro", "demo").await;
    assert_eq!(refusal.code, "08004", "{refusal:?}");
    let told = format!("{refusal:?}");
    for secret in ["X-Amz", "PAM", "localhost", "AKIDEXAMPLE"] {
        assert!(!told.contains(secret), "{secret} leaked: {told}");
    }
}

#[tokio::test]
async fn without_credentials_the_target_is_not_even_reached() {
    let mut fake = FakePostgres::start_with(Script::TakeToken, true).await;
    let nobody = Issuers {
        database_ca: None,
        aws: Some(AwsIdentity::new(NoCredentials, None)),
    };
    let target = target_for(&fake, &nobody);

    let error = login(&target, "demo_ro").await.unwrap_err();
    let UpstreamError::Auth(reason) = &error else {
        panic!("{error:?}");
    };
    assert!(
        reason.starts_with("rds-iam: no AWS credentials: "),
        "{reason}"
    );
    fake.assert_untouched().await;

    let server = proxy_to(target).await;
    let mut client = server.tls(Some(&server.login(&alice()))).await;
    let refusal = connect_as(&mut client, "demo_ro", "demo").await;
    assert_eq!(refusal.code, "08004", "{refusal:?}");
    assert_eq!(
        refusal.message,
        "pgate could not log in to database \"demo\" as role \"demo_ro\""
    );
}

#[tokio::test]
async fn a_password_is_still_never_sent_in_clear() {
    // The same question, asked of a role that logs in by password.
    let mut fake = FakePostgres::start_with(Script::AskCleartext, true).await;
    let error = login(&fake.target("demo"), "demo_ro").await.unwrap_err();
    assert!(matches!(error, UpstreamError::Auth(_)), "{error:?}");
    assert!(matches!(fake.next_event().await, Event::Startup(_)));
}
