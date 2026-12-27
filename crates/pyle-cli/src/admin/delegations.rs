use super::{Admin, Format, Result, accepted, output};
use pyle_common::api::RevokeDelegation;
use serde_json::Value;

pub fn delegations(
    profile: Option<String>,
    format: Format,
    revoke: Option<String>,
    reason: Option<String>,
) -> Result<()> {
    let admin = Admin::open(profile)?;
    let result: Value = if let Some(id) = revoke {
        let reply = admin.http.post_json(
            &admin.url(&["delegations", "revoke"])?,
            admin.token.expose(),
            &RevokeDelegation {
                id,
                reason: reason.unwrap_or_default(),
            },
        )?;
        accepted(reply, "revoke delegation")?.json("revocation")?
    } else {
        let reply = admin
            .http
            .get_auth(&admin.url(&["delegations"])?, admin.token.expose())?;
        accepted(reply, "list delegations")?.json("delegation registry")?
    };
    output::show(format, || render(&result), || result.clone());
    Ok(())
}

fn render(value: &Value) -> String {
    use std::fmt::Write;
    let Some(rows) = value["delegations"].as_array() else {
        return format!("{} revoked\n", value["id"].as_str().unwrap_or_default());
    };
    let mut out = if value["shared"] == true {
        "Shared registry\n"
    } else {
        "Local registry\n"
    }
    .to_owned();
    for row in rows {
        let text = |key: &str| row[key].as_str().unwrap_or("-");
        let _ = writeln!(
            out,
            "{}  {}  {}/{}  device={}  expires={}",
            text("serial"),
            text("subject"),
            text("database_name"),
            text("role_name"),
            text("device_id"),
            row["expires_at"]
        );
    }
    out
}
