//! What the policy opens to a client, and the connection to the target.

use super::*;
use pyle_common::GroupName;

/// What the policy opened to a client: a target, and the role to take there.
pub(super) struct Access<'a> {
    pub(super) target: &'a Arc<Target>,
    pub(super) auth: &'a UpstreamAuth,
    /// The role is the one the policy granted, which is not the one asked
    /// for when it was defaulted; the group is why, for the audit.
    pub(super) grant: Grant,
}

/// Asks the policy, then the catalog. `Err` is what the client is told.
///
/// One answer for "no such database", "no such role" and "not for you": the
/// port does not say what exists to somebody who may not use it. The roles
/// named in a refusal are the ones this identity may use.
///
/// `identity` is the one of the certificate without the groups in `lost`,
/// which Keycloak no longer gives it.
pub(super) fn authorize<'a>(
    ctx: &'a SessionContext,
    session: &ClientSession,
    identity: &Identity,
    lost: &[GroupName],
) -> Result<Access<'a>, ErrorResponse> {
    let (database, requested) = (&session.startup.database, &session.startup.user);

    let usable_roles = match ctx.policy.authorize(identity, database, requested) {
        Decision::Allow(grant) => {
            let known = ctx
                .targets
                .get(database)
                .filter(|target| target.engine == pyle_common::Engine::Postgres)
                .filter(|target| {
                    identity.delegation.is_none() || target.read_only_roles.contains(&grant.role)
                })
                .filter(|target| {
                    target
                        .operations
                        .get(&grant.role)
                        .is_none_or(|op| op.allows_session(&grant, &identity.sub))
                })
                .and_then(|target| Some((target, target.role(&grant.role)?)));
            if let Some((target, auth)) = known {
                // Allowed; whether they proved who they are well enough for
                // this database is another question, with its own answer.
                if let Some(refusal) = step_up::refusal(target, session, identity, &grant.role) {
                    return Err(refusal);
                }
                return Ok(Access {
                    target,
                    auth,
                    grant,
                });
            }
            Vec::new()
        }
        Decision::Deny(denial) => denial.usable_roles,
    };
    metrics::connection_refused("access_denied");
    tracing::warn!(
        target: "pyle::audit",
        event = "pg_access_denied",
        peer = %session.peer,
        sub = %identity.sub,
        username = %identity.username,
        %database,
        role = %requested,
        withdrawn = %lost.join(","),
        "pg access denied"
    );
    let hint = if !lost.is_empty() {
        // Maybe why; a fresh certificate tells for sure.
        format!("{} {LOGIN_HINT}", membership_detail(lost))
    } else if usable_roles.is_empty() {
        "`pyle db ls` lists the databases and roles you may use.".to_owned()
    } else {
        format!(
            "Roles you may use on \"{database}\": {}.",
            usable_roles.join(", ")
        )
    };
    Err(ErrorResponse::fatal(
        sqlstate::INVALID_AUTHORIZATION,
        format!(
            "{} is not allowed to connect to database \"{database}\" as role \"{requested}\"",
            identity.username
        ),
    )
    .hint(hint))
}

pub(super) fn unix_secs(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map(|at| at.as_secs())
        .unwrap_or_default()
}

/// Opens the session on the target, within its connect timeout. `Err` is the
/// encoded `ErrorResponse` for the client; the details go to the audit.
pub(super) async fn open_upstream(
    access: &Access<'_>,
    session: &ClientSession,
) -> Result<Upstream, Vec<u8>> {
    let (target, role) = (access.target, &access.grant.role);
    let database = &session.startup.database;
    let timeout = target.connect_timeout();

    let connecting = upstream::connect(target, role, access.auth, &session.startup);
    let began = Instant::now();
    let connected = rt::timeout(timeout, connecting).await;
    let outcome = if matches!(connected, Ok(Ok(_))) {
        "ok"
    } else {
        "failed"
    };
    METRICS
        .upstream_connect
        .with_label_values(&[target.name.as_str(), outcome])
        .observe(began.elapsed().as_secs_f64());
    let failed = match connected {
        Ok(Ok(upstream)) => return Ok(upstream),
        Ok(Err(error)) => Some(error),
        Err(_) => None,
    };
    metrics::connection_refused("upstream_failed");
    let refusal = match &failed {
        // Past authentication the target speaks to the role, about the
        // session (connection limit, database gone): pass it on.
        Some(UpstreamError::Refused {
            authenticated: true,
            raw,
            ..
        }) => raw.clone(),
        // Anything else is about how pyle reaches or logs in to the target:
        // hosts, credentials, pg_hba. That stays in our logs.
        Some(UpstreamError::Auth(_) | UpstreamError::Refused { .. }) => ErrorResponse::fatal(
            sqlstate::CONNECTION_REJECTED,
            format!("pyle could not log in to database \"{database}\" as role \"{role}\""),
        )
        .hint("This is a pyle configuration problem: contact your administrator.")
        .encode(),
        _ => ErrorResponse::fatal(
            sqlstate::CONNECTION_FAILURE,
            format!("pyle could not reach database \"{database}\""),
        )
        .hint("Try again later; if it lasts, contact your administrator.")
        .encode(),
    };
    let error = match failed {
        Some(error) => error.to_string(),
        None => format!("no answer within {timeout:?}"),
    };
    tracing::warn!(
        target: "pyle::audit",
        event = "pg_upstream_failed",
        peer = %session.peer,
        sub = %session.identity.sub,
        username = %session.identity.username,
        %database,
        %role,
        %error,
        "could not open the session on the target"
    );
    Err(refusal)
}
