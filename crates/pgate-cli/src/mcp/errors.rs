//! What a refusal is told as to an agent: what happened, and what it can do
//! about it, which is not what a person at a terminal can do. An agent
//! cannot log in, nor authenticate again; it can ask the person to, ask for
//! a role, or stop trying.

use pgate_common::DatabaseName;
use pgate_common::access::RequestableRole;

use crate::commands::human_duration;
use crate::error::{CliError, ErrorKind};

/// What the refusal is about, when it is about one database.
pub struct About<'a> {
    pub database: &'a DatabaseName,
    /// The roles of the database the policy gives on request.
    pub requestable: &'a [RequestableRole],
}

/// The text of a tool that failed.
pub fn told(error: &CliError, about: Option<&About>) -> String {
    let mut text = format!("{}: {}", error.kind.code(), error.message);
    if let Some(detail) = &error.detail {
        text.push_str(&format!("\n{detail}"));
    }
    if let Some(sqlstate) = &error.sqlstate {
        text.push_str(&format!("\nSQLSTATE {sqlstate}"));
    }
    text.push_str(&format!("\nWhat to do: {}", advice(error, about)));
    text
}

fn advice(error: &CliError, about: Option<&About>) -> String {
    match error.kind {
        ErrorKind::CertificateExpired | ErrorKind::NotLoggedIn => {
            "the login of the user to pgate is over and only they can renew it, in their \
             browser. Ask the user to run `! pgate login`, then call the tool again."
                .to_owned()
        }
        ErrorKind::StepUp => {
            let database = about.map_or_else(
                || "<database>".to_owned(),
                |about| about.database.to_string(),
            );
            format!(
                "this database asks the user for a stronger or more recent authentication, \
                 which only they can give. Ask the user to run \
                 `! pgate login --step-up {database}`, then call the tool again."
            )
        }
        ErrorKind::Locked => "the identity of the user is locked by an administrator of pgate. \
             There is nothing to try and nothing to ask for: stop, and tell the user."
            .to_owned(),
        ErrorKind::Denied => denied(about),
        ErrorKind::Unreachable => "pgated or the database behind it could not be reached. \
             Tell the user; the same call may work later."
            .to_owned(),
        ErrorKind::Usage => {
            "correct the arguments: `database` is a name or an alias `list_databases` gives, \
             `role` one of the roles it lists for that database."
                .to_owned()
        }
        ErrorKind::Query | ErrorKind::Generic => statement(error),
    }
}

fn denied(about: Option<&About>) -> String {
    let nothing = "the policy of pgate does not open this, and nothing can be asked for \
                   here. Do not retry: tell the user, who can ask the administrators of pgate.";
    let Some(about) = about.filter(|about| !about.requestable.is_empty()) else {
        return nothing.to_owned();
    };
    let roles: Vec<String> = (about.requestable.iter())
        .map(|asked| {
            let longest = human_duration(asked.max_ttl_secs.get());
            format!("`{}` (for {longest} at most)", asked.role)
        })
        .collect();
    format!(
        "the policy does not open this now, but on `{}` it gives on request: {}. With the \
         agreement of the user, call `request_access` with the database, the role, a reason \
         and a duration; an approver then has to accept it, and `list_requests` shows where \
         the request stands.",
        about.database,
        roles.join(", ")
    )
}

/// A statement PostgreSQL refused, or anything else: the limits of this
/// server are said as such, the rest is for the agent to read.
fn statement(error: &CliError) -> String {
    let message = error.message.as_str();
    let ours = match error.sqlstate.as_deref() {
        Some("25006") => Some(
            "this server only reads: every statement runs in a READ ONLY transaction and \
             there is no way around it here. If the change is wanted, give the statement to \
             the user, who can run it with `pgate db query --write`.",
        ),
        Some("57014") if message.contains("statement timeout") => {
            Some("the statement ran longer than its timeout: narrow it, or raise `timeout_secs`.")
        }
        Some("42601") if message.contains("multiple commands") => {
            Some("one statement per call: send them one by one.")
        }
        _ => None,
    };
    match (ours, &error.hint) {
        (Some(ours), _) => ours.to_owned(),
        (None, Some(hint)) => hint.clone(),
        (None, None) if error.kind == ErrorKind::Query => {
            "read the message of PostgreSQL and correct the statement; `describe_schema` \
             gives the tables and their columns."
                .to_owned()
        }
        (None, None) => "tell the user what failed.".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use pgate_common::RoleName;

    use super::*;
    use crate::error::fail_as;

    fn on_request(role: &str) -> RequestableRole {
        RequestableRole {
            role: RoleName::of(role),
            max_ttl_secs: NonZeroU64::new(3600).unwrap(),
        }
    }

    #[test]
    fn a_login_that_is_over_is_for_the_user_to_renew() {
        let expired = fail_as(
            ErrorKind::CertificateExpired,
            "your certificate has expired",
        );
        let text = told(&expired, None);
        assert!(text.starts_with("certificate_expired: your certificate has expired\n"));
        assert!(
            text.contains("Ask the user to run `! pgate login`"),
            "{text}"
        );

        let vault = DatabaseName::of("vault");
        let about = About {
            database: &vault,
            requestable: &[],
        };
        let text = told(&fail_as(ErrorKind::StepUp, "asks for more"), Some(&about));
        assert!(text.contains("`! pgate login --step-up vault`"), "{text}");
    }

    #[test]
    fn a_refusal_of_the_policy_proposes_what_can_be_asked_for() {
        let demo = DatabaseName::of("demo");
        let refused = fail_as(ErrorKind::Denied, "role demo_rw is not allowed");
        let requestable = [on_request("demo_rw")];
        let about = About {
            database: &demo,
            requestable: &requestable,
        };
        let text = told(&refused, Some(&about));
        assert!(text.contains("`demo_rw` (for 1h 00m at most)"), "{text}");
        assert!(text.contains("call `request_access`"), "{text}");

        let closed = About {
            database: &demo,
            requestable: &[],
        };
        for about in [None, Some(&closed)] {
            let text = told(&refused, about);
            assert!(text.contains("Do not retry"), "{text}");
            assert!(!text.contains("request_access"), "{text}");
        }
        let locked = told(&fail_as(ErrorKind::Locked, "this identity is locked"), None);
        assert!(locked.contains("nothing to try"), "{locked}");
    }

    #[test]
    fn the_limits_of_the_server_are_not_those_of_the_command_line() {
        let mut read_only = fail_as(ErrorKind::Query, "cannot execute INSERT");
        read_only.sqlstate = Some("25006".to_owned());
        read_only.hint = Some("add --write to change data".to_owned());
        let text = told(&read_only, None);
        assert!(text.contains("this server only reads"), "{text}");
        assert!(!text.contains("add --write"), "{text}");
        assert!(text.contains("SQLSTATE 25006"), "{text}");

        let mut syntax = fail_as(ErrorKind::Query, "syntax error at or near \"selec\"");
        syntax.sqlstate = Some("42601".to_owned());
        assert!(told(&syntax, None).contains("correct the statement"));
        syntax.hint = Some("Perhaps you meant SELECT.".to_owned());
        assert!(told(&syntax, None).ends_with("What to do: Perhaps you meant SELECT."));
    }
}
