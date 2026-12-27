use r2e::r2e_tracing::tracing_subscriber::Registry;
use r2e::r2e_tracing::tracing_subscriber::layer::SubscriberExt;

use super::*;

fn trail() -> (Audit, impl tracing::Subscriber) {
    let audit = Audit::new(Store::memory(), true, None, "i-1");
    let subscriber = Registry::default().with(AuditLayer::into(audit.clone()));
    (audit, subscriber)
}

#[tokio::test]
async fn audit_events_are_kept_with_their_fields() {
    let (audit, subscriber) = trail();
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            target: TARGET,
            event = "pg_session_end",
            sub = "s-1",
            username = %"alice",
            session = "abcd",
            database = "app",
            role = "app_ro",
            bytes_from_client = 12u64,
            truncated = false,
            missing = None::<&str>,
            "pg session closed"
        );
        // Not an audit event: another target.
        tracing::info!(event = "noise", "something else");
        // Not one either: it does not say what happened.
        tracing::info!(target: TARGET, sub = "s-1", "no event name");
    });

    let events = audit.search(&AuditQuery::default()).await.unwrap();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.event, "pg_session_end");
    assert_eq!(event.instance, "i-1");
    assert_eq!(event.sub.as_deref(), Some("s-1"));
    assert_eq!(event.username.as_deref(), Some("alice"));
    assert_eq!(event.session.as_deref(), Some("abcd"));
    assert_eq!(event.database.as_deref(), Some("app"));
    assert!(event.at_ms > 0);
    assert_eq!(event.detail["role"], "app_ro");
    assert_eq!(event.detail["bytes_from_client"], 12);
    assert_eq!(event.detail["truncated"], false);
    assert_eq!(event.detail["message"], "pg session closed");
    assert!(!event.detail.contains_key("missing"));
    assert!(!event.detail.contains_key("sub"));
}

#[tokio::test]
async fn a_search_narrows_and_returns_the_most_recent_first() {
    let (audit, subscriber) = trail();
    tracing::subscriber::with_default(subscriber, || {
        for (event, user, database) in [
            ("cert_issued", "alice", None),
            ("pg_session_start", "alice", Some("app")),
            ("pg_session_start", "bob", Some("app")),
            ("pg_session_end", "alice", Some("app")),
        ] {
            tracing::info!(target: TARGET, event, username = user, database, "x");
        }
    });
    let search = |query: AuditQuery| {
        let audit = audit.clone();
        async move {
            let events = audit.search(&query).await.unwrap();
            events
                .into_iter()
                .map(|e| format!("{} {}", e.event, e.username.unwrap()))
                .collect::<Vec<_>>()
        }
    };

    let user = Some("alice".to_owned());
    let alice = search(AuditQuery {
        user: user.clone(),
        ..AuditQuery::default()
    })
    .await;
    assert_eq!(
        alice,
        [
            "pg_session_end alice",
            "pg_session_start alice",
            "cert_issued alice"
        ]
    );
    let started = search(AuditQuery {
        event: Some("pg_session_start".to_owned()),
        database: Some("app".to_owned()),
        ..AuditQuery::default()
    })
    .await;
    assert_eq!(started, ["pg_session_start bob", "pg_session_start alice"]);
    let last = search(AuditQuery {
        user,
        limit: Some(1),
        ..AuditQuery::default()
    })
    .await;
    assert_eq!(last, ["pg_session_end alice"]);
    let later = search(AuditQuery {
        since: Some(u64::MAX / 1000),
        ..AuditQuery::default()
    })
    .await;
    assert!(later.is_empty());
}

#[tokio::test]
async fn memory_keeps_the_last_events_only() {
    let (audit, subscriber) = trail();
    tracing::subscriber::with_default(subscriber, || {
        for n in 0..RECENT_MAX + 5 {
            tracing::info!(target: TARGET, event = "cert_issued", n, "x");
        }
    });
    let events = audit
        .search(&AuditQuery {
            limit: Some(MAX_LIMIT),
            ..AuditQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(events.len(), RECENT_MAX);
    assert_eq!(events[0].detail["n"], RECENT_MAX + 4);
    assert_eq!(events.last().unwrap().detail["n"], 5);
}

#[tokio::test]
async fn a_search_by_application_reads_a_part_of_it_case_aside() {
    let (audit, subscriber) = trail();
    tracing::subscriber::with_default(subscriber, || {
        for application_name in ["pyle-mcp/claude-code", "pyle-cli/run", "psql"] {
            tracing::info!(target: TARGET, event = "pg_session_start", application_name, "x");
        }
        tracing::info!(target: TARGET, event = "pg_session_end", "x");
    });
    let by = |application: &'static str| {
        let audit = audit.clone();
        async move {
            let events = audit
                .search_by(&AuditQuery::default(), Some(application))
                .await
                .unwrap();
            events
                .into_iter()
                .map(|e| e.detail["application_name"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        }
    };

    assert_eq!(by("pyle-mcp/").await, ["pyle-mcp/claude-code"]);
    assert_eq!(by("CLI/run").await, ["pyle-cli/run"]);
    assert_eq!(by("pyle-").await, ["pyle-cli/run", "pyle-mcp/claude-code"]);
    assert!(by("pgadmin").await.is_empty());
    // Blank: no filter, the events without an application included.
    let all = audit.search_by(&AuditQuery::default(), Some(" ")).await;
    assert_eq!(all.unwrap().len(), 4);
}

fn persisted_event(seq: usize) -> AuditEvent {
    AuditEvent {
        at_ms: seq as u64,
        instance: "i-1".into(),
        event: format!("e-{seq}"),
        sub: None,
        username: None,
        session: None,
        database: None,
        detail: Default::default(),
    }
}

#[tokio::test]
async fn failed_flush_keeps_events_recorded_in_flight_in_order() {
    let audit = Audit {
        inner: Arc::new(Inner {
            store: Store::memory(),
            persisted: true,
            instance: "i-1".into(),
            retention: None,
            pending: Mutex::default(),
            recent: Mutex::default(),
            redact_content: false,
            spool: None,
            flushing: tokio::sync::Mutex::default(),
            siem: siem::SiemFanout::default(),
        }),
    };
    for seq in 0..3 {
        audit.record(persisted_event(seq));
    }

    // Take the batch, record concurrent events while the store write fails,
    // and verify requeue keeps both in exact chronological order.
    let batch = audit.take_pending();
    audit.record(persisted_event(3));
    audit.record(persisted_event(4));
    audit.requeue_failed(batch.into_iter().skip(1));

    let names: Vec<String> = audit
        .inner
        .pending
        .lock()
        .unwrap()
        .iter()
        .map(|event| event.event.clone())
        .collect();
    assert_eq!(names, ["e-1", "e-2", "e-3", "e-4"]);
}

#[tokio::test]
async fn failed_flush_drops_oldest_past_pending_max_and_counts_them() {
    let audit = Audit {
        inner: Arc::new(Inner {
            store: Store::memory(),
            persisted: true,
            instance: "i-1".into(),
            retention: None,
            pending: Mutex::default(),
            recent: Mutex::default(),
            redact_content: false,
            spool: None,
            flushing: tokio::sync::Mutex::default(),
            siem: siem::SiemFanout::default(),
        }),
    };
    for seq in 0..PENDING_MAX {
        audit.record(persisted_event(seq));
    }
    let before = METRICS.audit_dropped.get();
    let batch = audit.take_pending();
    for seq in PENDING_MAX..PENDING_MAX + 5 {
        audit.record(persisted_event(seq));
    }
    audit.requeue_failed(batch.into_iter());
    assert_eq!(METRICS.audit_dropped.get() - before, 5);
    let pending = audit.inner.pending.lock().unwrap();
    assert_eq!(pending.len(), PENDING_MAX);
    assert_eq!(pending.front().unwrap().event, "e-5");
    assert_eq!(
        pending.back().unwrap().event,
        format!("e-{}", PENDING_MAX + 4)
    );
}

#[test]
fn concurrent_records_during_requeue_are_never_lost() {
    let audit = Audit {
        inner: Arc::new(Inner {
            store: Store::memory(),
            persisted: true,
            instance: "i-1".into(),
            retention: None,
            pending: Mutex::default(),
            recent: Mutex::default(),
            redact_content: false,
            spool: None,
            flushing: tokio::sync::Mutex::default(),
            siem: siem::SiemFanout::default(),
        }),
    };
    let producer = audit.clone();
    let handle = std::thread::spawn(move || {
        for seq in 0..500 {
            producer.record(persisted_event(10_000 + seq));
        }
    });
    for round in 0..200 {
        let batch = audit.take_pending();
        audit.requeue_failed(std::iter::once(persisted_event(round)).chain(batch));
    }
    handle.join().unwrap();
    let pending = audit.inner.pending.lock().unwrap();
    assert_eq!(pending.len(), 700);
}

fn disk_queue(dir: &std::path::Path) -> spool::Settings {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    spool::Settings {
        directory: dir.into(),
        max_bytes: 4096,
    }
}

#[tokio::test]
async fn local_queue_resumes_after_failed_store_and_rejects_a_second_owner() {
    let dir = tempfile::tempdir().unwrap();
    let config = disk_queue(dir.path());
    let mut audit = Audit::new(Store::memory(), false, None, "a");
    assert!(audit.enable_spool(&config).is_err());
    Arc::get_mut(&mut audit.inner).unwrap().persisted = true;
    audit.enable_spool(&config).unwrap();
    assert!(spool::Spool::open(&config).is_err());
    for seq in 0..50 {
        audit.record(persisted_event(seq));
    }
    assert!(audit.flush().await.is_err());
    let pending = audit.inner.pending.lock().unwrap().len();
    assert!(pending > 0 && pending < 50);
    let bytes = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|f| f.unwrap().metadata().unwrap().len())
        .sum::<u64>();
    assert!(bytes > 0 && bytes <= config.max_bytes);
    drop(audit);
    let mut queue = spool::Spool::open(&config).unwrap();
    let mut count = 0;
    while let Some((id, events)) = queue.front().unwrap() {
        for event in events {
            assert_eq!(event, persisted_event(count));
            count += 1;
        }
        queue.ack(&id).unwrap();
    }
    assert_eq!(count + pending, 50);
}

#[tokio::test]
#[ignore = "requires an isolated PYLE_TEST_STORE_URL"]
async fn audit_restart_after_lost_ack_delivers_exactly_once() {
    let store = Store::connect(
        &std::env::var("PYLE_TEST_STORE_URL").unwrap(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = disk_queue(dir.path());
    let mut event = persisted_event(1);
    event.at_ms = crate::locks::unix_now() * 1000;
    event.session = Some(format!("restart-{}-{}", std::process::id(), event.at_ms));
    let mut queue = spool::Spool::open(&config).unwrap();
    queue.append(&[event.clone(), event.clone()]).unwrap();
    let (id, batch) = queue.front().unwrap().unwrap();
    store.audit_deliver(&batch, Some(&id)).await.unwrap();
    drop(queue); // crash before deleting the file
    let mut audit = Audit::new(store.clone(), true, None, "new-instance");
    audit.enable_spool(&config).unwrap();
    audit.flush().await.unwrap();
    let result = store
        .audit_search(
            &AuditQuery {
                session: event.session.clone(),
                ..Default::default()
            },
            None,
            10,
        )
        .await
        .unwrap();
    assert_eq!(result, vec![event.clone(), event]);
    drop(audit);
    assert!(
        spool::Spool::open(&config)
            .unwrap()
            .front()
            .unwrap()
            .is_none()
    );
}
