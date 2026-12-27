//! `pyle admin audit`: the audit trail, filtered, for holders of the
//! administrator role.

use pyle_common::api::{AuditQuery, AuditResponse};

use super::tables::*;
use super::{Admin, accepted};
use crate::error::{Result, fail};
use crate::output::{self, Format};

pub struct AuditOptions {
    pub profile: Option<String>,
    pub query: AuditQuery,
    /// How far back, in seconds.
    pub since: Option<u64>,
    pub format: Format,
}

pub fn audit(options: AuditOptions) -> Result<()> {
    let admin = Admin::open(options.profile)?;
    let query = AuditQuery {
        since: options.since.map(|back| now().saturating_sub(back)),
        ..options.query
    };
    let mut url = url::Url::parse(&admin.url(&["audit"])?)
        .map_err(|e| fail(format!("invalid server URL {}: {e}", admin.server)))?;
    {
        let mut pairs = url.query_pairs_mut();
        let filters = [
            ("user", &query.user),
            ("sub", &query.sub),
            ("event", &query.event),
            ("database", &query.database),
            ("session", &query.session),
        ];
        for (name, value) in filters {
            if let Some(value) = value {
                pairs.append_pair(name, value);
            }
        }
        if let Some(since) = query.since {
            pairs.append_pair("since", &since.to_string());
        }
        if let Some(limit) = query.limit {
            pairs.append_pair("limit", &limit.to_string());
        }
    }
    let reply = admin.http.get_auth(url.as_str(), admin.token.expose())?;
    let found: AuditResponse = accepted(reply, "read the audit trail")?.json("audit events")?;
    output::show(
        options.format,
        || audit_table(&found.events),
        || super::json::audit(&found.events, found.persisted),
    );
    // In JSON, `persisted` says it.
    if !found.persisted && options.format == Format::Human {
        eprintln!(
            "This pyled does not keep its audit trail in the state store: these are the last \
             events of the instance that answered. The complete trail is in the logs."
        );
    }
    Ok(())
}
