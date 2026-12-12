//! The JSON documents of `pgate status` and `pgate db ls`
//! (docs/usage/cli-json.md): every key always present, `null` when there is
//! nothing to say, so that a script reads them without guessing.

use pgate_common::api::DatabaseAccess;
use serde_json::{Value, json};

use super::*;
use crate::resolve::{self, Source};

/// Where a value comes from: `{"type": "option"}`, `{"type": "variable",
/// "name": ..}`, `{"type": "file", "path": ..}` or `{"type": "profile"}`.
pub(crate) fn source(source: &Source) -> Value {
    match source {
        Source::Option => json!({ "type": "option" }),
        Source::Variable(name) => json!({ "type": "variable", "name": name }),
        Source::File(path) => json!({ "type": "file", "path": path.display().to_string() }),
        Source::Profile => json!({ "type": "profile" }),
    }
}

/// The databases of `pgate db ls`.
pub(crate) fn databases(databases: &[DatabaseAccess]) -> Value {
    let databases: Vec<Value> = databases
        .iter()
        .map(|database| {
            let temporary: Vec<Value> = database
                .temporary
                .iter()
                .map(|held| json!({ "role": held.role, "expires_at": held.expires_at }))
                .collect();
            let requestable: Vec<Value> = database
                .requestable
                .iter()
                .map(|asked| json!({ "role": asked.role, "max_ttl_secs": asked.max_ttl_secs }))
                .collect();
            let step_up = database.step_up.as_ref().map(|step_up| {
                json!({ "acr": step_up.acr(), "max_auth_age_secs": step_up.max_age_secs() })
            });
            json!({
                "name": database.name,
                "engine": database.engine,
                "protocols": database.protocols,
                "roles": database.roles,
                "temporary": temporary,
                "requestable": requestable,
                "step_up": step_up,
            })
        })
        .collect();
    json!({ "databases": databases })
}

/// What `pgate status` says, as a document.
pub(super) fn status(
    context: &resolve::Context,
    chosen: &resolve::Chosen<String>,
    profile: &Profile,
    others: &[String],
    now: u64,
) -> Value {
    let identity = &profile.identity;
    let target = context.target(None, None).ok();
    let database = target.as_ref().map(|target| {
        let database = &target.database;
        json!({ "name": database.value, "source": source(&database.source) })
    });
    let role = target
        .as_ref()
        .and_then(|target| target.role.as_ref())
        .map(|role| json!({ "name": role.value, "source": source(&role.source) }));
    let mut status = json!({
        "profile": { "name": chosen.value, "source": source(&chosen.source) },
        "server": profile.server,
        "user": identity.username,
        "sub": identity.sub,
        "groups": identity.groups,
        "admin": identity.is_admin,
        "certificate": {
            "serial": profile.serial,
            "not_after": profile.not_after,
            "expires_in_secs": profile.not_after.saturating_sub(now),
            "expired": profile.not_after <= now,
        },
        "other_profiles": others,
        "database": database,
        "role": role,
        "project": project(context),
    });
    if let Some(device) = &identity.device {
        status["device"] = json!(device);
    }
    status
}

/// The project file found here; `used` false when it names another server
/// than the profile's.
fn project(context: &resolve::Context) -> Value {
    let Some(found) = context.found() else {
        return Value::Null;
    };
    let used = context.project().is_some();
    let databases: Vec<Value> = found
        .databases()
        .iter()
        .map(|entry| {
            json!({
                "alias": entry.alias.as_str(),
                "database": entry.database,
                "role": entry.role,
                "variable": entry.env.to_string(),
                "default": entry == found.default(),
            })
        })
        .collect();
    json!({
        "file": found.path().display().to_string(),
        "used": used,
        "server": found.server(),
        "databases": databases,
    })
}
