use super::*;
use pyle_common::api::AuditEvent;
use serde_json::{Map, Value};

fn sample_event(name: &str) -> AuditEvent {
    AuditEvent {
        at_ms: 1_700_000_000_123,
        instance: "pyled-1".into(),
        event: name.into(),
        sub: Some("sub-alice".into()),
        username: Some("alice".into()),
        session: Some("sess-1".into()),
        database: Some("prod".into()),
        detail: Map::new(),
    }
}

#[test]
fn formats_rfc5424_splunk_hec_and_otlp_with_severity() {
    let info = sample_event("session_opened");
    let warn = sample_event("device_quarantined");

    assert!(format_rfc5424("pyled", &info).contains("<134>1 "));
    assert!(format_rfc5424("pyled", &warn).contains("<132>1 "));

    let hec = format_splunk_hec("pyled", "_json", std::slice::from_ref(&info));
    let parsed: Value = serde_json::from_str(hec.trim()).unwrap();
    assert_eq!(parsed["source"], "pyled");
    assert_eq!(parsed["event"]["sub"], "sub-alice");

    let otlp = serde_json::to_value(format_otlp_logs("pyled", &[info, warn])).unwrap();
    assert_eq!(
        otlp.pointer("/resourceLogs/0/scopeLogs/0/logRecords/0/severityText")
            .and_then(Value::as_str),
        Some("INFO")
    );
    assert_eq!(
        otlp.pointer("/resourceLogs/0/scopeLogs/0/logRecords/1/severityText")
            .and_then(Value::as_str),
        Some("WARN")
    );
}

#[tokio::test]
async fn shutdown_drains_partial_batches_and_preserves_splunk_auth_on_retry() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty};
    use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/events", listener.local_addr().unwrap());
    let config = serde_json::from_value(serde_json::json!({
        "type":"splunk_hec", "url":url, "token":"test-only", "flush_interval_secs":60
    }))
    .unwrap();
    let (sent, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        for status in [429, 200] {
            let (socket, _) = listener.accept().await.unwrap();
            let service = service_fn(|request: Request<Incoming>| async {
                assert_eq!(request.headers()["authorization"], "Splunk test-only");
                let body = request.into_body().collect().await.unwrap().to_bytes();
                sent.send(body).unwrap();
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(status)
                        .body(Empty::<Bytes>::new())
                        .unwrap(),
                )
            });
            http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(socket), service)
                .await
                .unwrap();
        }
    });
    let fanout = SiemFanout::start(&[config]).unwrap();
    let event = sample_event("session_opened");
    fanout.send(&event);
    fanout.clone().shutdown().await;
    assert!(fanout.is_empty());
    tokio::time::timeout(std::time::Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    let expected = format_splunk_hec("pyled", "_json", &[event]);
    assert_eq!(seen.try_recv().unwrap(), expected);
    assert_eq!(seen.try_recv().unwrap(), expected);
}
