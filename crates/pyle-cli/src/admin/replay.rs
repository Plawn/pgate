//! `pyle admin replay`: what a recorded session ran, read back in order.

use pyle_common::SessionId;
use pyle_common::recording::{RecordedStatement, RecordingLine, RecordingPage, StatementOutcome};

use super::*;

pub fn replay(
    profile: Option<String>,
    session: &SessionId,
    json: bool,
    export_cast: Option<std::path::PathBuf>,
) -> Result<()> {
    let admin = Admin::open(profile)?;
    let base = admin.url(&["sessions", session, "recording"])?;
    let mut lines = Vec::new();
    let (mut segment, mut segments) = (0, 1);
    // The recording of an open session grows: `segments` is read again.
    while segment < segments {
        let reply = admin
            .http
            .get_auth(&format!("{base}?segment={segment}"), admin.token.expose())?;
        let page: RecordingPage = accepted(reply, &format!("read the recording of {session}"))?
            .json("segment of the recording")?;
        segments = page.segments;
        segment += 1;
        if json && export_cast.is_none() {
            for line in &page.lines {
                let line = serde_json::to_string(line)
                    .map_err(|e| fail(format!("cannot print a line of the recording: {e}")))?;
                println!("{line}");
            }
        } else {
            lines.extend(page.lines);
        }
    }
    if let Some(path) = export_cast {
        let cast = pyle_common::cast::to_asciicast_v2(&lines);
        std::fs::write(&path, cast)
            .map_err(|e| fail(format!("cannot write {}: {e}", path.display())))?;
        println!("Exported asciinema v2 recording to {}", path.display());
    } else if !json {
        print!("{}", transcript(session, &lines));
    }
    Ok(())
}

/// The lines of a recording, as a header, a table and how it ended.
pub(super) fn transcript(session: &SessionId, lines: &[RecordingLine]) -> String {
    let (mut head, mut rows, mut tail) = (String::new(), Vec::new(), String::new());
    for line in lines {
        match line {
            RecordingLine::Start(start) => {
                head = format!(
                    "Session {}: {} on {} as {}, from {}, opened {} (instance {}).\n",
                    start.session,
                    start.username,
                    start.database,
                    start.role,
                    start.client_addr,
                    utc(start.started_at_ms),
                    start.instance
                );
            }
            RecordingLine::Statement(statement) => rows.push(vec![
                statement.seq.to_string(),
                utc(statement.at_ms),
                format!("{} ms", statement.duration_ms),
                statement.kind.as_str().to_owned(),
                result(statement),
                text(statement),
            ]),
            RecordingLine::Terminal(event) => {
                use pyle_common::recording::TerminalEvent;
                let (at_ms, kind, summary) = match event {
                    TerminalEvent::Pty {
                        at_ms,
                        cols,
                        rows,
                        term,
                    } => (*at_ms, "pty", format!("{term} {cols}x{rows}")),
                    TerminalEvent::Resize { at_ms, cols, rows } => {
                        (*at_ms, "resize", format!("{cols}x{rows}"))
                    }
                    TerminalEvent::Exec {
                        at_ms,
                        command,
                        exit_status,
                    } => (
                        *at_ms,
                        "exec",
                        match exit_status {
                            Some(code) => format!("{command} (exit {code})"),
                            None => command.clone(),
                        },
                    ),
                    TerminalEvent::PortForward {
                        at_ms,
                        target_host,
                        target_port,
                        action,
                    } => (
                        *at_ms,
                        "port_forward",
                        format!("{action} {target_host}:{target_port}"),
                    ),
                    TerminalEvent::Output { at_ms, data } => {
                        (*at_ms, "output", format!("{} bytes", data.len()))
                    }
                    TerminalEvent::Input { at_ms, data } => {
                        (*at_ms, "input", format!("{} bytes", data.len()))
                    }
                };
                rows.push(vec![
                    "-".to_owned(),
                    utc(at_ms),
                    "-".to_owned(),
                    kind.to_owned(),
                    "OK".to_owned(),
                    summary,
                ]);
            }
            RecordingLine::Lost(gap) => {
                let missing = match gap.statements {
                    0 => "not recorded from here on".to_owned(),
                    1 => "1 statement not recorded".to_owned(),
                    n => format!("{n} statements not recorded"),
                };
                rows.push(vec![
                    "-".to_owned(),
                    utc(gap.at_ms),
                    "-".to_owned(),
                    "-".to_owned(),
                    "LOST".to_owned(),
                    format!("{missing} ({})", gap.reason),
                ]);
            }
            RecordingLine::End(end) => {
                tail = format!(
                    "Ended {}: {}; {} statements, {} not recorded.\n",
                    utc(end.ended_at_ms),
                    end.reason,
                    end.statements,
                    end.lost
                );
            }
        }
    }
    if head.is_empty() {
        head = format!("Session {session}: the beginning of the recording is missing.\n");
    }
    if tail.is_empty() {
        tail =
            "No end in the recording: the session is open, or pyled stopped with it.\n".to_owned();
    }
    let table = if rows.is_empty() {
        "No statement.\n".to_owned()
    } else {
        table(&["#", "AT", "TOOK", "KIND", "RESULT", "STATEMENT"], rows)
    };
    format!("{head}{table}{tail}")
}

fn result(statement: &RecordedStatement) -> String {
    match &statement.outcome {
        StatementOutcome::Ok {
            tag: Some(tag),
            rows: _,
        } => tag.clone(),
        StatementOutcome::Ok {
            tag: None,
            rows: Some(rows),
        } => format!("{rows} rows, suspended"),
        StatementOutcome::Ok {
            tag: None,
            rows: None,
        } => "empty".to_owned(),
        StatementOutcome::Error { code, .. } => format!("ERROR {code}"),
        StatementOutcome::Unfinished => "unfinished".to_owned(),
    }
}

/// The statement on one line, with the error of the target after it.
fn text(statement: &RecordedStatement) -> String {
    let mut text = statement
        .statement
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if statement.truncated {
        text.push('…');
    }
    if let StatementOutcome::Error { message, .. } = &statement.outcome {
        text.push_str(&format!("  -- {message}"));
    }
    text
}

#[cfg(test)]
mod tests {
    use pyle_common::recording::{RecordingEnd, RecordingGap, StatementKind};

    use super::*;

    fn statement(seq: u64, text: &str, outcome: StatementOutcome) -> RecordingLine {
        RecordingLine::Statement(RecordedStatement {
            seq,
            at_ms: 1_800_000_000_000 + seq * 1000,
            duration_ms: 3,
            kind: StatementKind::Query,
            statement: text.to_owned(),
            truncated: false,
            outcome,
        })
    }

    #[test]
    fn a_recording_reads_as_a_table_between_its_two_ends() {
        let session = SessionId::of("ab12");
        let lines = [
            statement(
                1,
                "select *\n  from t",
                StatementOutcome::Ok {
                    tag: Some("SELECT 3".into()),
                    rows: Some(3),
                },
            ),
            statement(
                2,
                "select nope",
                StatementOutcome::Error {
                    code: "42703".into(),
                    message: "column \"nope\" does not exist".into(),
                },
            ),
            RecordingLine::Lost(RecordingGap {
                at_ms: 1_800_000_003_000,
                statements: 2,
                reason: "queue_full".into(),
            }),
            RecordingLine::End(RecordingEnd {
                ended_at_ms: 1_800_000_004_000,
                reason: "client_closed".into(),
                statements: 4,
                lost: 2,
            }),
        ];
        let text = transcript(&session, &lines);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 6, "{text}");
        assert!(lines[0].contains("the beginning of the recording is missing"));
        assert!(lines[2].ends_with("SELECT 3     select * from t"), "{text}");
        assert!(
            lines[3].ends_with("ERROR 42703  select nope  -- column \"nope\" does not exist"),
            "{text}"
        );
        assert!(
            lines[4].ends_with("LOST         2 statements not recorded (queue_full)"),
            "{text}"
        );
        assert!(lines[5].contains("client_closed; 4 statements, 2 not recorded"));
    }

    #[test]
    fn an_open_session_has_no_end_yet() {
        let text = transcript(&SessionId::of("ab12"), &[]);
        assert!(text.contains("No statement."));
        assert!(text.contains("the session is open"));
    }
}
