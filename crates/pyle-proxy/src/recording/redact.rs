//! Preserve durations, counts and outcomes, never attempt to parse and
//! partially redact an arbitrary SQL dialect or interactive shell transcript.
use pyle_common::recording::{RecordedStatement, StatementOutcome, TerminalEvent};

fn mask(text: &mut String) {
    *text = "[redacted]".into();
}

pub(super) fn statement(mut event: RecordedStatement, enabled: bool) -> RecordedStatement {
    if enabled {
        mask(&mut event.statement);
        event.truncated = true;
        match &mut event.outcome {
            StatementOutcome::Error { message, .. } => mask(message),
            StatementOutcome::Ok { tag, .. } => *tag = None,
            StatementOutcome::Unfinished => {}
        }
    }
    event
}

pub(super) fn terminal(mut event: TerminalEvent, enabled: bool) -> TerminalEvent {
    if enabled {
        match &mut event {
            TerminalEvent::Exec { command, .. } => mask(command),
            TerminalEvent::Input { data, .. } | TerminalEvent::Output { data, .. } => mask(data),
            TerminalEvent::Pty { term, .. } => mask(term),
            TerminalEvent::Resize { .. } | TerminalEvent::PortForward { .. } => {}
        }
    }
    event
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyle_common::recording::StatementKind;

    #[test]
    fn metadata_does_not_repeat_query_or_server_error() {
        let line = RecordedStatement {
            seq: 1,
            at_ms: 2,
            duration_ms: 3,
            kind: StatementKind::Query,
            statement: "select 'marker'".into(),
            truncated: false,
            outcome: StatementOutcome::Error {
                code: "22001".into(),
                message: "marker".into(),
            },
        };
        let clean = statement(line.clone(), true);
        assert!(clean.truncated);
        assert!(!serde_json::to_string(&clean).unwrap().contains("marker"));
        assert_eq!(statement(line.clone(), false), line);
        for event in [
            TerminalEvent::Exec {
                at_ms: 0,
                command: "marker".into(),
                exit_status: None,
            },
            TerminalEvent::Input {
                at_ms: 0,
                data: "marker".into(),
            },
            TerminalEvent::Output {
                at_ms: 0,
                data: "marker".into(),
            },
        ] {
            assert!(
                !serde_json::to_string(&terminal(event, true))
                    .unwrap()
                    .contains("marker")
            );
        }
    }
}
