//! The recording of a session: what `pgated` writes to its archive, one line
//! of JSON after the other, and what `pgate admin replay` reads back.
//!
//! A recording says what was run, when, for how long and how it ended. It
//! never holds a result, nor the value of a bound parameter.

use serde::{Deserialize, Serialize};

use crate::{DatabaseName, RoleName, SessionId, Sub, Username};

/// One line of a recording.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RecordingLine {
    /// First line: whose session this is.
    Start(RecordingStart),
    Statement(RecordedStatement),
    /// One event of a recorded SSH terminal session.
    Terminal(TerminalEvent),
    /// Statements that were run but could not be recorded.
    Lost(RecordingGap),
    /// Last line. Missing when `pgated` stopped without closing the session.
    End(RecordingEnd),
}

/// One event captured during an SSH bastion session (convertible to asciinema v2).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TerminalEvent {
    Pty {
        at_ms: u64,
        cols: u32,
        rows: u32,
        term: String,
    },
    Output {
        at_ms: u64,
        data: String,
    },
    Input {
        at_ms: u64,
        data: String,
    },
    Resize {
        at_ms: u64,
        cols: u32,
        rows: u32,
    },
    Exec {
        at_ms: u64,
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_status: Option<u32>,
    },
    PortForward {
        at_ms: u64,
        target_host: String,
        target_port: u16,
        action: String,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RecordingStart {
    #[serde(default)]
    pub resource_kind: crate::ResourceKind,
    #[serde(default = "crate::api::postgres")]
    pub engine: crate::Engine,
    #[serde(default = "crate::api::pg_protocol")]
    pub protocol: crate::Protocol,
    pub session: SessionId,
    pub sub: Sub,
    pub username: Username,
    pub database: DatabaseName,
    pub role: RoleName,
    pub client_addr: String,
    /// Unix time, in milliseconds.
    pub started_at_ms: u64,
    /// The instance of `pgated` that held the session.
    pub instance: String,
}

/// How a statement reached the target.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StatementKind {
    /// Simple protocol: the text as sent, which may hold several commands.
    Query,
    /// Extended protocol: a prepared statement refused when it was parsed.
    Parse,
    /// Extended protocol: a prepared statement refused when its parameters
    /// were bound.
    Bind,
    /// Extended protocol: a prepared statement run with bound parameters.
    Execute,
    /// The end of an extended-protocol exchange, when the commit it carries
    /// fails. No text.
    Sync,
    /// A function called by its identifier (`FunctionCall`). No text.
    FunctionCall,
}

impl StatementKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Parse => "parse",
            Self::Bind => "bind",
            Self::Execute => "execute",
            Self::Sync => "sync",
            Self::FunctionCall => "function_call",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RecordedStatement {
    /// Order in the session, from 1.
    pub seq: u64,
    /// When the client sent it: Unix time, in milliseconds.
    pub at_ms: u64,
    /// From there to the answer of the target.
    pub duration_ms: u64,
    pub kind: StatementKind,
    pub statement: String,
    /// The text was longer than what is kept, or was not seen at all (a
    /// statement prepared too long ago).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(flatten)]
    pub outcome: StatementOutcome,
}

/// How the target answered.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum StatementOutcome {
    Ok {
        /// The command tag (`SELECT 3`, `UPDATE 1`), the last one when the
        /// text held several commands. Absent when the portal was suspended
        /// before its end, or the query was empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tag: Option<String>,
        /// Rows returned or touched.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rows: Option<u64>,
    },
    Error {
        /// SQLSTATE.
        code: String,
        message: String,
    },
    /// The session ended before the target answered.
    Unfinished,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RecordingGap {
    pub at_ms: u64,
    /// How many statements are missing here.
    pub statements: u64,
    pub reason: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RecordingEnd {
    pub ended_at_ms: u64,
    /// The `reason` of `pg_session_end`.
    pub reason: String,
    /// Statements seen in the session.
    pub statements: u64,
    /// The ones that are not in the recording.
    pub lost: u64,
}

/// `GET /api/v1/admin/sessions/{id}/recording`: one segment of a recording.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RecordingPage {
    pub session: SessionId,
    /// The segment these lines come from, from 0.
    pub segment: u32,
    /// How many segments the recording has.
    pub segments: u32,
    pub lines: Vec<RecordingLine>,
}
