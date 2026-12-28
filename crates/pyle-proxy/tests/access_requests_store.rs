//! Access requests against the `postgres-state` container of the
//! docker-compose stack: asked, answered and used.
//!
//! `cargo test -p pyle-proxy --test access_requests_store -- --ignored`

mod common;

use common::requests::*;
use pyle_common::RoleName;
use pyle_common::api::RequestState;
use pyle_proxy::access_requests::{RequestError, Verdict};
use pyle_proxy::locks::unix_now;
use pyle_proxy::policy::Decision;

#[tokio::test]
#[ignore = "needs the docker-compose stack"]
async fn a_request_is_asked_approved_and_used() {
    let pyled = instance().await;
    let alice = somebody("alice", &["db-app-read"]);
    let lead = somebody("lea", &["leads"]);

    let asked = pyled.requests.create(&alice, asking(600)).await.unwrap();
    assert_eq!(asked.state, RequestState::Pending);
    assert_eq!(
        (asked.sub.as_str(), asked.reason.as_str()),
        (alice.sub.as_str(), "incident 42")
    );
    assert_eq!(asked.groups, ["db-app-read"]);
    assert!(!writes(&pyled.policy, &alice));
    // Once at a time.
    let again = pyled.requests.create(&alice, asking(60)).await;
    assert!(
        matches!(again, Err(RequestError::AlreadyPending { .. })),
        "{again:?}"
    );

    assert_eq!(
        pyled.requests.mine(&alice).await.unwrap(),
        std::slice::from_ref(&asked)
    );
    assert!(pyled.requests.mine(&lead).await.unwrap().is_empty());
    let waiting = pyled.requests.list(&lead, false).await.unwrap();
    assert!(waiting.contains(&asked), "{waiting:?}");

    let before = unix_now();
    let approved = pyled
        .requests
        .decide(&lead, &asked.id, Verdict::Approve)
        .await
        .unwrap();
    let RequestState::Approved {
        decided_by,
        expires_at,
        ..
    } = &approved.state
    else {
        panic!("{approved:?}")
    };
    assert_eq!(decided_by.as_str(), "lea");
    assert!(
        (before + 600..=before + 602).contains(expires_at),
        "{expires_at}"
    );
    // At once on the instance that answered.
    let Decision::Allow(grant) = pyled.policy.authorize(&alice, "demo", "demo_rw") else {
        panic!("denied")
    };
    assert_eq!(
        grant.request.map(|request| request.id),
        Some(asked.id.clone())
    );

    // Answered: no longer waiting, not to be answered twice.
    assert!(
        !pyled
            .requests
            .list(&lead, false)
            .await
            .unwrap()
            .contains(&approved)
    );
    assert!(
        pyled
            .requests
            .list(&lead, true)
            .await
            .unwrap()
            .contains(&approved)
    );
    let twice = pyled
        .requests
        .decide(&lead, &asked.id, Verdict::Approve)
        .await;
    assert!(
        matches!(
            twice,
            Err(RequestError::NotPending {
                status: "approved",
                ..
            })
        ),
        "{twice:?}"
    );
    // Held for a time is not held: more time can be asked for before the end.
    let longer = pyled.requests.create(&alice, asking(1200)).await.unwrap();
    pyled
        .requests
        .decide(&lead, &longer.id, Verdict::Approve)
        .await
        .unwrap();
    let Decision::Allow(grant) = pyled.policy.authorize(&alice, "demo", "demo_rw") else {
        panic!("denied")
    };
    assert_eq!(grant.request.map(|request| request.id), Some(longer.id));
}

#[tokio::test]
#[ignore = "needs the docker-compose stack"]
async fn who_may_ask_and_who_may_answer() {
    let pyled = instance().await;
    let alice = somebody("alice", &["db-app-read"]);
    let stranger = somebody("eve", &["finance"]);
    let lead = somebody("lea", &["leads"]);
    // Asks, and would be an approver of their own request.
    let both = somebody("zoe", &["db-app-read", "leads"]);
    let mut admin = somebody("carol", &[]);
    admin.is_admin = true;

    let refused = pyled.requests.create(&stranger, asking(600)).await;
    assert!(
        matches!(refused, Err(RequestError::NotRequestable { .. })),
        "{refused:?}"
    );
    let mut held = asking(600);
    held.role = RoleName::of("demo_ro");
    let refused = pyled.requests.create(&alice, held).await;
    assert!(
        matches!(refused, Err(RequestError::AlreadyHeld { .. })),
        "{refused:?}"
    );
    let refused = pyled.requests.create(&alice, asking(3601)).await;
    assert!(
        matches!(refused, Err(RequestError::TooLong { .. })),
        "{refused:?}"
    );

    let own = pyled.requests.create(&both, asking(600)).await.unwrap();
    for verdict in [Verdict::Approve, Verdict::Deny { note: None }] {
        let refused = pyled.requests.decide(&both, &own.id, verdict).await;
        assert!(
            matches!(refused, Err(RequestError::OwnRequest)),
            "{refused:?}"
        );
    }
    // The administrator role reads every request and answers none.
    assert!(
        pyled
            .requests
            .list(&admin, false)
            .await
            .unwrap()
            .contains(&own)
    );
    for other in [&alice, &stranger, &admin] {
        let refused = pyled
            .requests
            .decide(other, &own.id, Verdict::Approve)
            .await;
        assert!(
            matches!(refused, Err(RequestError::NotApprover)),
            "{refused:?}"
        );
    }
    let refused = pyled.requests.list(&alice, false).await;
    assert!(
        matches!(refused, Err(RequestError::NoRequestsToAnswer)),
        "{refused:?}"
    );
    let missing = pyled
        .requests
        .decide(
            &lead,
            &pyle_common::RequestId::of("no-such-request"),
            Verdict::Approve,
        )
        .await;
    assert!(
        matches!(missing, Err(RequestError::NotFound(_))),
        "{missing:?}"
    );

    let note = Some(
        "not during the freeze"
            .parse::<pyle_common::Reason>()
            .unwrap(),
    );
    let denied = pyled
        .requests
        .decide(&lead, &own.id, Verdict::Deny { note: note.clone() })
        .await;
    let denied = denied.unwrap();
    assert!(
        matches!(&denied.state, RequestState::Denied { decided_by, note: said, .. }
            if decided_by.as_str() == "lea" && *said == note),
        "{denied:?}"
    );
    assert!(!writes(&pyled.policy, &both));
    // Denied is not forever: the same thing can be asked again.
    pyled.requests.create(&both, asking(60)).await.unwrap();
}
