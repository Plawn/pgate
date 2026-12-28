//! Admission checks on either side of the upstream connection.
use super::*;
use pyle_common::SessionId;

pub(super) async fn check<'a>(
    ctx: &'a SessionContext,
    session: &ClientSession,
    issued_at: u64,
    expires_at: u64,
) -> Result<Access<'a>, ErrorResponse> {
    let memberships = ctx.locks.memberships();
    let (current, lost) = memberships.current(&session.identity, issued_at);
    memberships.record(&current, expires_at).await;
    let access = authorize(ctx, session, &current, &lost)?;
    let store = ctx.locks.store();
    if !store
        .delegation_allowed(&session.cert_serial, &current, expires_at)
        .await
    {
        audit_refusal(
            session.peer,
            "delegation",
            Some(&session.identity),
            Some(&session.startup),
        );
        return Err(ErrorResponse::fatal(
            sqlstate::INVALID_AUTHORIZATION,
            "delegation unavailable",
        ));
    }
    if !store
        .device_allowed(
            &session.identity,
            &access.grant.database,
            &access.grant.role,
        )
        .await
    {
        audit_refusal(
            session.peer,
            "device",
            Some(&session.identity),
            Some(&session.startup),
        );
        return Err(ErrorResponse::fatal(
            sqlstate::INVALID_AUTHORIZATION,
            "device not authorized for this role",
        ));
    }
    Ok(access)
}

/// Run after registration, before AuthenticationOk. The caller owns cleanup
/// of the registered session on every refusal, including journal failure.
pub(super) async fn prepare(
    ctx: &SessionContext,
    session: &ClientSession,
    target: &Target,
    grant: &Grant,
    id: &SessionId,
    expires_at: u64,
) -> Result<Option<pyle_audit::Journal>, ErrorResponse> {
    let identity = &session.identity;
    let journal = if let Some(destination) = &target.strict_audit {
        let start = pyle_audit::Event::Open {
            subject: identity.sub.to_string(),
            database: grant.database.to_string(),
            role: grant.role.to_string(),
            device: identity.device.as_ref().map(|d| d.id.to_string()),
            request: grant.request.as_ref().map(|r| r.id.to_string()),
        };
        let writer = crate::pg::strict::start(destination.clone(), id.to_string(), start).await
            .map_err(|error| {
                tracing::error!(target: "pyle::audit", event="strict_audit_unavailable", session=%id, %error, "refused session");
                ErrorResponse::fatal(sqlstate::CONNECTION_REJECTED, "required audit journal unavailable")
            })?;
        Some(writer)
    } else {
        None
    };

    // Access can change while opening the upstream or the journal.
    if expires_at <= unix_now() {
        return Err(ErrorResponse::fatal(
            sqlstate::INVALID_AUTHORIZATION,
            "access expired before session could start",
        ));
    }
    if !ctx
        .locks
        .store()
        .device_allowed(identity, &grant.database, &grant.role)
        .await
    {
        return Err(ErrorResponse::fatal(
            sqlstate::INVALID_AUTHORIZATION,
            "device authorization expired",
        ));
    }
    if let Some((reason, refusal)) = lock_refusal(&ctx.locks, identity) {
        audit_refusal(session.peer, reason, Some(identity), Some(&session.startup));
        return Err(refusal);
    }
    if let Some(groups) = ctx.locks.memberships().revokes(
        &identity.sub,
        unix_secs(session.cert_issued_at),
        &grant.granted_by,
    ) {
        audit_refusal(
            session.peer,
            "membership_changed",
            Some(identity),
            Some(&session.startup),
        );
        return Err(membership_refusal(&groups));
    }
    Ok(journal)
}
