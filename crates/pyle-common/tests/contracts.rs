//! Decoders must still accept old exports. Writers must preserve versioned fields.
use pyle_common::{api::AuditResponse, cast::to_asciicast_v2, recording::RecordingLine};
use serde_json::Value;

#[test]
fn http_audit_and_cli_export_share_a_contract() {
    let mut document: Value =
        serde_json::from_str(include_str!("../../../tests/contracts/audit-v1.json")).unwrap();
    assert_eq!(
        document.as_object_mut().unwrap().remove("version"),
        Some(Value::from(1))
    );
    let response: AuditResponse = serde_json::from_value(document.clone()).unwrap();
    assert_eq!(serde_json::to_value(response).unwrap(), document);
}

fn load(data: &str) -> Vec<RecordingLine> {
    data.lines()
        .map(|line| {
            let old: Value = serde_json::from_str(line).unwrap();
            let event: RecordingLine = serde_json::from_value(old.clone()).unwrap();
            let new = serde_json::to_value(&event).unwrap();
            for (key, value) in old.as_object().unwrap() {
                assert_eq!(new.get(key), Some(value), "{key}");
            }
            event
        })
        .collect()
}

#[test]
fn legacy_recordings_and_ssh_terminal_events_replay() {
    let old = load(include_str!(
        "../../../tests/contracts/recording-legacy.jsonl"
    ));
    let RecordingLine::Start(start) = &old[0] else {
        panic!("missing start")
    };
    assert_eq!(start.engine, pyle_common::Engine::Postgres);
    assert_eq!(start.protocol, pyle_common::Protocol::Postgres);
    assert!(matches!(old[2], RecordingLine::Lost(_)));
    let ssh = load(include_str!("../../../tests/contracts/terminal-v1.jsonl"));
    let cast = to_asciicast_v2(&ssh);
    let lines: Vec<Value> = cast
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(lines[0]["version"], 2);
    assert_eq!(lines[1][2], "hello\r\n");
    assert_eq!(lines[2][2], "96x26");
}
