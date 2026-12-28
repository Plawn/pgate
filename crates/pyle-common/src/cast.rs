//! Asciinema v2 (`.cast`) export from [`RecordingLine`] streams.
//!
//! Spec: <https://docs.asciinema.org/manual/asciicast/v2/>
//! - Line 1: JSON header object `{version: 2, width, height, timestamp, title}`.
//! - Subsequent lines: `[elapsed_secs, code, data]` (`"o"` output, `"i"` input,
//!   `"r"` resize `"WxH"`).

use crate::recording::{RecordingLine, TerminalEvent};

/// Converts a sequence of [`RecordingLine`] (typically all segments of a
/// recorded SSH session) into an asciinema v2 `.cast` document.
pub fn to_asciicast_v2(lines: &[RecordingLine]) -> String {
    let mut started_at_ms: Option<u64> = None;
    let mut title = String::from("pyle ssh session");
    let mut width: u32 = 80;
    let mut height: u32 = 24;

    for line in lines {
        match line {
            RecordingLine::Start(start) => {
                started_at_ms = Some(start.started_at_ms);
                title = format!("{}@{} ({})", start.role, start.database, start.username);
            }
            RecordingLine::Terminal(TerminalEvent::Pty { cols, rows, .. }) => {
                width = (*cols).max(1);
                height = (*rows).max(1);
                break;
            }
            _ => {}
        }
    }

    let base_ms = started_at_ms.unwrap_or_else(|| {
        lines
            .iter()
            .find_map(|l| match l {
                RecordingLine::Terminal(ev) => Some(event_at_ms(ev)),
                _ => None,
            })
            .unwrap_or(0)
    });

    #[derive(serde::Serialize)]
    struct Header {
        version: u8,
        width: u32,
        height: u32,
        timestamp: u64,
        title: String,
    }
    let header = Header {
        version: 2,
        width,
        height,
        timestamp: base_ms / 1000,
        title,
    };
    let mut out = serde_json::to_string(&header).expect("asciicast header");
    out.push('\n');

    for line in lines {
        let RecordingLine::Terminal(ev) = line else {
            continue;
        };
        let elapsed = (event_at_ms(ev).saturating_sub(base_ms)) as f64 / 1000.0;
        let entry = match ev {
            TerminalEvent::Output { data, .. } => serde_json::to_string(&(elapsed, "o", data)),
            TerminalEvent::Input { data, .. } => serde_json::to_string(&(elapsed, "i", data)),
            TerminalEvent::Resize { cols, rows, .. } => {
                serde_json::to_string(&(elapsed, "r", format!("{cols}x{rows}")))
            }
            TerminalEvent::Exec { command, .. } => {
                serde_json::to_string(&(elapsed, "m", format!("exec: {command}")))
            }
            TerminalEvent::Pty { .. } | TerminalEvent::PortForward { .. } => continue,
        };
        out.push_str(&entry.expect("asciicast event"));
        out.push('\n');
    }
    out
}

fn event_at_ms(ev: &TerminalEvent) -> u64 {
    match ev {
        TerminalEvent::Pty { at_ms, .. }
        | TerminalEvent::Output { at_ms, .. }
        | TerminalEvent::Input { at_ms, .. }
        | TerminalEvent::Resize { at_ms, .. }
        | TerminalEvent::Exec { at_ms, .. }
        | TerminalEvent::PortForward { at_ms, .. } => *at_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recording::RecordingStart;
    use crate::{DatabaseName, Engine, Protocol, ResourceKind, RoleName, SessionId, Sub, Username};

    #[test]
    fn renders_valid_asciicast_v2() {
        let lines = vec![
            RecordingLine::Start(RecordingStart {
                resource_kind: ResourceKind::Ssh,
                engine: Engine::Postgres,
                protocol: Protocol::Postgres,
                session: SessionId::of("s1"),
                sub: Sub::of("sub-alice"),
                username: Username::of("alice"),
                database: DatabaseName::of("prod-web-01"),
                role: RoleName::of("ubuntu"),
                client_addr: "127.0.0.1:12345".into(),
                started_at_ms: 1_700_000_000_000,
                instance: "pyled-1".into(),
            }),
            RecordingLine::Terminal(TerminalEvent::Pty {
                at_ms: 1_700_000_000_100,
                cols: 120,
                rows: 40,
                term: "xterm-256color".into(),
            }),
            RecordingLine::Terminal(TerminalEvent::Output {
                at_ms: 1_700_000_000_500,
                data: "hello\r\n".into(),
            }),
            RecordingLine::Terminal(TerminalEvent::Resize {
                at_ms: 1_700_000_001_000,
                cols: 100,
                rows: 30,
            }),
        ];
        let cast = to_asciicast_v2(&lines);
        let rows: Vec<serde_json::Value> = cast
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["version"], 2);
        assert_eq!(rows[0]["width"], 120);
        assert_eq!(rows[0]["height"], 40);
        assert_eq!(rows[0]["title"], "ubuntu@prod-web-01 (alice)");
        assert_eq!(rows[1], serde_json::json!([0.5, "o", "hello\r\n"]));
        assert_eq!(rows[2], serde_json::json!([1.0, "r", "100x30"]));
    }
}
