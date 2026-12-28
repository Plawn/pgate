//! Offline, read-only review of successful PostgreSQL session opens.
//! A logged granting group is a witness, not a complete membership snapshot.
use super::*;
use pyle_common::{Sub, Username, api::AuditEvent};

#[derive(Deserialize)]
struct Export {
    version: u32,
    persisted: bool,
    events: Vec<AuditEvent>,
}

#[derive(serde::Serialize)]
struct Impact {
    session: Option<String>,
    outcome: &'static str,
}

fn observed(event: &AuditEvent) -> Option<(DatabaseName, RoleName, GroupName)> {
    Some((
        DatabaseName::new(event.database.as_ref()?.as_str()).ok()?,
        RoleName::new(event.detail.get("role")?.as_str()?).ok()?,
        GroupName::new(event.detail.get("group")?.as_str()?).ok()?,
    ))
}

fn assess(
    event: &AuditEvent,
    view: &Evaluation<'_>,
    snapshots: &BTreeMap<String, Vec<GroupName>>,
) -> &'static str {
    let Some((db, role, witness)) = observed(event) else {
        return "missing_context";
    };
    let Some(sub) = event.sub.as_ref().and_then(|v| Sub::new(v.as_str()).ok()) else {
        return "missing_context";
    };
    let Some(user) = event
        .username
        .as_ref()
        .and_then(|v| Username::new(v.as_str()).ok())
    else {
        return "missing_context";
    };
    let complete = event.session.as_ref().and_then(|s| snapshots.get(s));
    if complete.is_some_and(|g| !g.contains(&witness)) {
        return "inconsistent_groups";
    }
    let identity = Identity::new(
        sub,
        user,
        complete.cloned().unwrap_or_else(|| vec![witness]),
    );
    let guidance = view.explain_role(&identity, &db, &role);
    if matches!(guidance, Guidance::Allow(_)) {
        return "allow";
    }
    if event.detail.get("request").is_some_and(|v| !v.is_null()) {
        return "missing_grant_history";
    }
    if complete.is_none() {
        return "missing_groups";
    }
    if matches!(guidance, Guidance::Request { .. }) {
        "request"
    } else {
        "deny"
    }
}

pub(super) fn run(file: &Path, audit: &Path, groups: Option<&Path>, format: Format) -> Result<()> {
    let rules = rules(file)?;
    let export: Export = serde_json::from_slice(
        &std::fs::read(audit).map_err(|e| fail(format!("{}: {e}", audit.display())))?,
    )
    .map_err(|e| fail(format!("expected pyle --json admin audit output: {e}")))?;
    if export.version != output::VERSION {
        return Err(fail("unsupported audit export version"));
    }
    let snapshots = groups.map(read).transpose()?.unwrap_or_default();
    let mut seen = BTreeSet::new();
    let mut results = Vec::new();
    for event in export
        .events
        .iter()
        .filter(|e| e.event == "pg_session_start")
    {
        let view = Evaluation {
            rules: &rules,
            now: event.at_ms / 1000,
            grants: &[],
        };
        if let Some((db, role, _)) = observed(event) {
            seen.insert((db, role));
        }
        results.push(Impact {
            session: event.session.clone(),
            outcome: assess(event, &view, &snapshots),
        });
    }
    if results.is_empty() {
        return Err(fail("export contains no pg_session_start events"));
    }
    let unobserved: BTreeSet<_> = rules
        .rules
        .iter()
        .flat_map(|rule| {
            rule.roles
                .iter()
                .map(|role| (rule.database.clone(), role.clone()))
        })
        .filter(|pair| !seen.contains(pair))
        .collect();
    #[derive(serde::Serialize)]
    struct Replay<'a> {
        persisted: bool,
        sessions: &'a [Impact],
        unobserved_roles: &'a BTreeSet<(DatabaseName, RoleName)>,
    }
    output::show(
        format,
        || {
            let mut text = String::new();
            if !export.persisted {
                text.push_str("Partial history from one instance.\n");
            }
            for item in &results {
                text.push_str(&format!(
                    "{}  {}\n",
                    item.session.as_deref().unwrap_or("?"),
                    item.outcome
                ));
            }
            for (database, role) in &unobserved {
                text.push_str(&format!("Not observed in sample  {database}  {role}\n"));
            }
            text
        },
        || Replay {
            persisted: export.persisted,
            sessions: &results,
            unobserved_roles: &unobserved,
        },
    );
    Ok(())
}
