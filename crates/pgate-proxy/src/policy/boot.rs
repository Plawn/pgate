//! The policy at boot, and read again on `SIGHUP`.

use super::*;

/// The policy of the configuration. `pgated` does not start on a policy that
/// does not validate.
#[producer]
pub async fn load_policy(
    settings: PgateSettings,
    targets: Targets,
    grants: Grants,
) -> Result<Policy, BootError> {
    let enabled = grants.is_enabled();
    let policy = Policy::load_with(&settings.policy, &targets, grants)
        .map_err(|error| BootError::from(error.to_string()))?;
    let rules = policy.rules();
    if !enabled && !rules.requestable.is_empty() {
        tracing::warn!(
            "the policy names requestable roles but pgate.store.url is not set: \
             access requests are disabled"
        );
    }
    // A granted role `pgated` holds no secret for only works on a target that
    // trusts the proxy's address: worth a line, not a refusal to start.
    for rule in &rules.rules {
        let Some(target) = targets.get(&rule.database) else {
            continue;
        };
        for role in &rule.roles {
            if matches!(target.role(role), Some(UpstreamAuth::None)) {
                tracing::warn!(
                    database = %rule.database,
                    %role,
                    "a granted role has no password configured"
                );
            }
        }
    }
    tracing::info!(
        rules = rules.rules.len(),
        requestable = rules.requestable.len(),
        file = settings.policy.file.as_deref().unwrap_or("none"),
        "policy loaded"
    );
    Ok(policy)
}

/// Reloads `policy` each time the process receives `SIGHUP`, until `shutdown`.
#[cfg(unix)]
pub async fn reload_on_sighup(policy: Policy, shutdown: CancelToken) {
    use tokio::signal::unix::{SignalKind, signal};

    let mut hangups = match signal(SignalKind::hangup()) {
        Ok(hangups) => hangups,
        Err(error) => {
            tracing::error!(%error, "cannot listen for SIGHUP: the policy will not be reloaded");
            return;
        }
    };
    loop {
        r2e::rt::select! {
            _ = shutdown.cancelled() => return,
            received = hangups.recv() => if received.is_none() { return },
        }
        match policy.reload() {
            Ok(rules) => tracing::info!(
                target: "pgate::audit",
                event = "policy_reloaded",
                rules,
                "policy reloaded"
            ),
            Err(error) => tracing::error!(
                target: "pgate::audit",
                event = "policy_reload_failed",
                %error,
                "policy not reloaded: the previous one stays in force"
            ),
        }
    }
}

#[cfg(not(unix))]
pub async fn reload_on_sighup(_policy: Policy, shutdown: CancelToken) {
    shutdown.cancelled().await;
}
