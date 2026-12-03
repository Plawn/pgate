//! What a database asks of the authentication behind a session, beyond a
//! valid certificate: a level (`require_acr`), a recent login
//! (`max_auth_age_secs`). Looked at once the policy has opened the database:
//! somebody who may not use it is not told what it asks.

use pgate_common::authentication::Unmet;
use pgate_common::{Acr, RoleName};

use super::*;
use crate::access_requests::webhook::lifetime;

/// `Some`: what the client is told instead of being let in. The refusal is
/// in the audit trail by then.
pub(super) fn refusal(
    target: &Target,
    session: &ClientSession,
    identity: &Identity,
    role: &RoleName,
) -> Option<ErrorResponse> {
    let asked = target.step_up()?;
    let unmet = asked.check(&identity.authentication, unix_now()).err()?;
    let database = &target.name;
    let accepted = asked.acr().join(", ");
    let presented = identity.authentication.acr.as_ref().map(Acr::as_str);
    let auth_age_secs = identity
        .authentication
        .at
        .map(|at| unix_now().saturating_sub(at));

    metrics::connection_refused("step_up_required");
    tracing::warn!(
        target: "pgate::audit",
        event = "pg_step_up_required",
        reason = unmet.reason(),
        peer = %session.peer,
        sub = %identity.sub,
        username = %identity.username,
        serial = %session.cert_serial,
        %database,
        %role,
        required_acr = %accepted,
        acr = presented,
        max_auth_age_secs = asked.max_age_secs().map(|max| max.get()),
        auth_age_secs,
        "pg connection refused: authentication not strong or recent enough"
    );

    let (message, detail) = match unmet {
        Unmet::Acr { presented } => (
            format!("database \"{database}\" asks for a stronger authentication than yours"),
            format!(
                "Level (acr) asked: {accepted}. Yours: {}.",
                presented.as_ref().map_or("not stated", Acr::as_str)
            ),
        ),
        Unmet::Age { age_secs } => (
            format!("database \"{database}\" asks for a more recent authentication than yours"),
            format!(
                "Asked: at most {} ago. Yours: {}.",
                asked.max_age_secs().map_or_else(String::new, |max| age(max.get())),
                age_secs.map_or_else(|| "not stated".to_owned(), |secs| format!("{} ago", age(secs)))
            ),
        ),
    };
    Some(
        ErrorResponse::fatal(sqlstate::INVALID_AUTHORIZATION, message)
            .detail(detail)
            .hint(format!(
                "Run `pgate login --step-up {database}`, then connect again."
            )),
    )
}

fn age(secs: u64) -> String {
    if secs == 0 {
        return "0s".to_owned();
    }
    lifetime(secs)
}
