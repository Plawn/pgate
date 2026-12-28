//! The kinds of failure a script can tell apart, their exit codes and their
//! codes in JSON (docs/usage/cli.md, docs/usage/cli-json.md); and how a refusal of
//! pyled, over HTTP or in PostgreSQL, is sorted into them.

use std::process::ExitCode;

use serde::Serialize;

use crate::error::CliError;
use crate::output::Format;

pub use crate::error::ErrorKind;
/// Says why the command failed, on stderr, and gives its exit code.
pub fn report(error: &CliError, format: Format) -> ExitCode {
    match format {
        Format::Json => eprintln!("{}", error_json(error)),
        Format::Human => {
            eprintln!("pyle: {}", error.message);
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
fn error_json(error: &CliError) -> impl std::fmt::Display {
    #[derive(Serialize)]
    struct Failure<'a> {
        error: ErrorBody<'a>,
    }
    #[derive(Serialize)]
    struct ErrorBody<'a> {
        code: &'static str,
        message: &'a str,
        hint: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sqlstate: Option<&'a str>,
    }
    crate::output::versioned(Failure {
        error: ErrorBody {
            code: error.kind.code(),
            message: &error.message,
            hint: error.hint.as_deref(),
            detail: error.detail.as_deref(),
            sqlstate: error.sqlstate.as_deref(),
        },
    })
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
        CliError::new(ErrorKind::Usage, first).with_hint("`pyle --help` lists the commands");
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
        let admin = "this needs the pyle administrator role";
        assert_eq!(ErrorKind::of_http(403, admin), ErrorKind::Denied);
        assert_eq!(
            ErrorKind::of_http(503, "store down"),
            ErrorKind::Unreachable
        );
        assert_eq!(ErrorKind::of_http(409, "already held"), ErrorKind::Generic);
    }

    #[test]
    fn refusals_of_pyled_are_sorted_by_their_words() {
        let kind = ErrorKind::of_connection;
        let step_up = "Run `pyle login --step-up vault`, then connect again.";
        let stronger = "database \"vault\" asks for a stronger authentication than yours";
        assert_eq!(kind("28000", stronger, Some(step_up)), ErrorKind::StepUp);
        let contact = Some("Contact your administrator.");
        assert_eq!(
            kind("28000", "this identity is locked", contact),
            ErrorKind::Locked
        );
        let expired = "your pyle certificate has expired";
        assert_eq!(kind("28000", expired, None), ErrorKind::CertificateExpired);
        let denied = "alice is not allowed to connect to database \"demo\" as role \"demo_rw\"";
        assert_eq!(kind("28000", denied, None), ErrorKind::Denied);
        let tunnel = "cannot reach pyled: 127.0.0.1:1: connection refused";
        assert_eq!(kind("08006", tunnel, None), ErrorKind::Unreachable);
        let read_only = "cannot execute INSERT in a read-only transaction";
        assert_eq!(kind("25006", read_only, None), ErrorKind::Query);
    }
}
