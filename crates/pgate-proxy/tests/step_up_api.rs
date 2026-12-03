//! What the control API knows of the authentication: the certificate carries
//! the level and the time of the login behind the token, and the list of
//! databases says what each asks, for the CLI to ask Keycloak for it.

mod common;

use std::num::NonZeroU64;
use std::time::SystemTime;

use pgate_common::api::{CertResponse, DatabasesResponse};
use pgate_common::{Acr, Authentication, DatabaseName, RoleName, StepUp};
use pgate_proxy::PgatedApp;
use pgate_proxy::ca::UserCa;
use pgate_proxy::config::{DatabaseSettings, RoleSettings};
use pgate_proxy::pg::upstream::{Target, Targets};
use r2e_test::{TestApp, TestJwt};
use serde_json::{Value, json};

/// `demo` of `common::targets`, asking for the level 2 within ten minutes.
fn demanding() -> Targets {
    let mut demo = DatabaseSettings::plaintext("127.0.0.1", 1);
    for role in ["demo_ro", "demo_rw"] {
        demo.roles
            .insert(RoleName::of(role), RoleSettings::default());
    }
    demo.require_acr = vec![Acr::of("2")];
    demo.max_auth_age_secs = NonZeroU64::new(600);
    Targets::new([Target::new(&DatabaseName::of("demo"), &demo, None).unwrap()])
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(common::targets()).override_bean(common::store()))]
async fn the_certificate_carries_how_and_when_the_token_was_obtained(
    app: TestApp,
    jwt: TestJwt,
    #[inject] ca: UserCa,
) {
    let issued_to = async |acr: Option<Value>, auth_time: Option<u64>| {
        let mut token = jwt
            .token_builder("sub-alice")
            .claim("preferred_username", "alice")
            .claim("groups", json!(["db-app-read"]));
        if let Some(acr) = acr {
            token = token.claim("acr", acr);
        }
        if let Some(auth_time) = auth_time {
            token = token.claim("auth_time", json!(auth_time));
        }
        let response = app
            .post("/api/v1/certs")
            .bearer(&token.build())
            .json(&json!({ "csr": common::csr() }))
            .send()
            .await;
        response.assert_ok();
        let body: CertResponse = response.json();
        let verified = ca.trust().verify_pem(&body.certificate, SystemTime::now());
        verified.unwrap().identity.authentication
    };

    // Keycloak sends its levels as text; a bare number reads the same.
    for acr in [json!("2"), json!(2)] {
        let authentication = issued_to(Some(acr), Some(1_796_289_242)).await;
        assert_eq!(authentication.acr, Some(Acr::of("2")));
        assert_eq!(authentication.at, Some(1_796_289_242));
    }
    // A realm that says neither: nothing is made up.
    assert_eq!(issued_to(None, None).await, Authentication::unknown());
    assert_eq!(
        issued_to(Some(json!("")), None).await,
        Authentication::unknown()
    );
}

#[r2e::test(app = PgatedApp, with = |b| b.override_bean(common::user_ca()).override_bean(common::pg_tls()).override_bean(demanding()).override_bean(common::store()))]
async fn the_list_of_databases_says_what_each_asks_of_the_authentication(
    app: TestApp,
    jwt: TestJwt,
) {
    let token = jwt
        .token_builder("sub-alice")
        .claim("preferred_username", "alice")
        .claim("groups", json!(["db-app-read"]))
        .build();
    let response = app.get("/api/v1/databases").bearer(&token).send().await;
    response.assert_ok();
    let [demo] = &response.json::<DatabasesResponse>().databases[..] else {
        panic!("one database")
    };
    let asked = StepUp::new(vec![Acr::of("2")], NonZeroU64::new(600));
    assert_eq!(demo.step_up, asked);
    let body: Value = response.json();
    assert_eq!(
        body["databases"][0]["step_up"],
        json!({ "acr": ["2"], "max_auth_age_secs": 600 })
    );
}
