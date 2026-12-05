//! The kinds of failure a script can tell apart, their exit codes and their
//! codes in JSON (docs/usage/cli.md, docs/usage/cli-json.md); and how a refusal of
//! pgated, over HTTP or in PostgreSQL, is sorted into them.

use std::process::ExitCode;

use serde_json::{Value, json};

use crate::error::CliError;
use crate::output::Format;

/// Why a command failed, as far as a script needs to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// Anything else: exit code 1.
    Generic,
    /// The command line itself: 2.
    Usage,
    /// No login, or a session the identity provider ended: 3.
    NotLoggedIn,
    /// The certificate of the login is past its end: 3.
    CertificateExpired,
    /// The policy refuses the database, the role or the action: 4.
    Denied,
    /// The identity is locked: 5.
    Locked,
    /// The database asks for a stronger or more recent login: 6.
    StepUp,
    /// pgated, or the database behind it, cannot be reached: 7.
    Unreachable,
    /// The statement of `pgate db query` failed in PostgreSQL: 1.
    Query,
}

impl ErrorKind {
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Generic | Self::Query => 1,
            Self::Usage => 2,
            Self::NotLoggedIn | Self::CertificateExpired => 3,
            Self::Denied => 4,
            Self::Locked => 5,
            Self::StepUp => 6,
            Self::Unreachable => 7,
        }
    }

    /// The `error.code` of the JSON output.
    pub fn code(self) -> &'static str {
        match self {
            Self::Generic => "error",
            Self::Usage => "usage",
            Self::NotLoggedIn => "not_logged_in",
            Self::CertificateExpired => "certificate_expired",
            Self::Denied => "denied",
            Self::Locked => "locked",
            Self::StepUp => "step_up_required",
            Self::Unreachable => "unreachable",
            Self::Query => "query_failed",
        }
    }

    /// An answer of the control API that is not a success. pgated says
    /// "this identity is locked" when it is the lock that refuses.
    pub fn of_http(status: u16, reason: &str) -> Self {
        match status {
            401 => Self::NotLoggedIn,
            403 if reason.starts_with("this identity is locked") => Self::Locked,
            403 => Self::Denied,
            502..=504 => Self::Unreachable,
            _ => Self::Generic,
        }
    }

    /// An `ErrorResponse` received while connecting, from pgated or from the
    /// local tunnel. pgated refuses with SQLSTATE 28000 for every reason; the
    /// words tell them apart (crates/pgate-proxy/src/pg/session/).
    pub fn of_connection(sqlstate: &str, message: &str, hint: Option<&str>) -> Self {
        let hint = hint.unwrap_or_default();
        match sqlstate {
            "28000" if hint.contains("pgate login --step-up") => Self::StepUp,
            "28000" if message.starts_with("this identity is locked") => Self::Locked,
            "28000" if message.contains("certificate has expired") => Self::CertificateExpired,
            "28000"
                if message.contains("client certificate is required")
                    || message.contains("not logged in") =>
            {
                Self::NotLoggedIn
            }
            "28000" | "28P01" | "42501" => Self::Denied,
            // Connection failures, the target refusing or not ready.
            "08006" | "08001" | "08004" | "57P03" | "53300" => Self::Unreachable,
            _ => Self::Query,
        }
    }
}

/// Says why the command failed, on stderr, and gives its exit code.
pub fn report(error: &CliError, format: Format) -> ExitCode {
    match format {
        Format::Json => eprintln!("{}", error_json(error)),
        Format::Human => {
            eprintln!("pgate: {}", error.message);
            if let Some(detail) = &error.detail {
                eprintln!("{detail}");
            }
            if let Some(hint) = &error.hint {
                eprintln!("hint: {hint}");
            }
        }
    }
    ExitCode::from(error.kind.exit_code())
}

/// `{"error": {"code", "message", "hint"}}`, with `detail` and `sqlstate`
/// when PostgreSQL gave them.
pub fn error_json(error: &CliError) -> Value {
    let mut body = json!({
        "code": error.kind.code(),
        "message": error.message,
        "hint": error.hint,
    });
    if let Some(detail) = &error.detail {
        body["detail"] = json!(detail);
    }
    if let Some(sqlstate) = &error.sqlstate {
        body["sqlstate"] = json!(sqlstate);
    }
    json!({ "version": crate::output::VERSION, "error": body })
}

/// A command line clap refused, or `--help` and `--version`, which are not
/// errors. In JSON mode the refusal is an error object like the others.
pub fn usage(error: clap::Error, format: Format) -> ExitCode {
    use clap::error::ErrorKind as Clap;
    if matches!(error.kind(), Clap::DisplayHelp | Clap::DisplayVersion) || format == Format::Human {
        let _ = error.print();
        return ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(2));
    }
    let message = error.kind().to_string();
    let rendered = error.render().to_string();
    // The first line of clap's text, without its `error: `.
    let first = rendered.lines().next().unwrap_or(&message);
    let first = first.strip_prefix("error: ").unwrap_or(first);
    let usage =
        CliError::new(ErrorKind::Usage, first).with_hint("`pgate --help` lists the commands");
    report(&usage, format)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_its_exit_code() {
        let codes = [
            (ErrorKind::Generic, 1),
            (ErrorKind::Usage, 2),
            (ErrorKind::NotLoggedIn, 3),
            (ErrorKind::CertificateExpired, 3),
            (ErrorKind::Denied, 4),
            (ErrorKind::Locked, 5),
            (ErrorKind::StepUp, 6),
            (ErrorKind::Unreachable, 7),
            (ErrorKind::Query, 1),
        ];
        for (kind, code) in codes {
            assert_eq!(kind.exit_code(), code, "{kind:?}");
        }
    }

    #[test]
    fn refusals_of_the_api_are_sorted() {
        assert_eq!(ErrorKind::of_http(401, "expired"), ErrorKind::NotLoggedIn);
        let locked = "this identity is locked: left the company";
        assert_eq!(ErrorKind::of_http(403, locked), ErrorKind::Locked);
        let admin = "this needs the pgate administrator role";
        assert_eq!(ErrorKind::of_http(403, admin), ErrorKind::Denied);
        assert_eq!(
            ErrorKind::of_http(503, "store down"),
            ErrorKind::Unreachable
        );
        assert_eq!(ErrorKind::of_http(409, "already held"), ErrorKind::Generic);
    }

    #[test]
    fn refusals_of_pgated_are_sorted_by_their_words() {
        let kind = ErrorKind::of_connection;
        let step_up = "Run `pgate login --step-up vault`, then connect again.";
        let stronger = "database \"vault\" asks for a stronger authentication than yours";
        assert_eq!(kind("28000", stronger, Some(step_up)), ErrorKind::StepUp);
        let contact = Some("Contact your administrator.");
        assert_eq!(
            kind("28000", "this identity is locked", contact),
            ErrorKind::Locked
        );
        let expired = "your pgate certificate has expired";
        assert_eq!(kind("28000", expired, None), ErrorKind::CertificateExpired);
        let denied = "alice is not allowed to connect to database \"demo\" as role \"demo_rw\"";
        assert_eq!(kind("28000", denied, None), ErrorKind::Denied);
        let tunnel = "cannot reach pgated: 127.0.0.1:1: connection refused";
        assert_eq!(kind("08006", tunnel, None), ErrorKind::Unreachable);
        let read_only = "cannot execute INSERT in a read-only transaction";
        assert_eq!(kind("25006", read_only, None), ErrorKind::Query);
    }
}
