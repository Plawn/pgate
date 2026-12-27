use super::{Admin, Format, Result, accepted, output};
use crate::cli::DeviceAction;
use pyle_common::devices::{DeviceDecision, Inventory};

pub fn devices(
    profile: Option<String>,
    format: Format,
    all: bool,
    action: Option<DeviceAction>,
) -> Result<()> {
    let admin = Admin::open(profile)?;
    let (verb, id, reason) = match action {
        Some(DeviceAction::Approve { id, reason }) => ("approve", id, reason),
        Some(DeviceAction::Revoke { id, reason }) => ("revoke", id, reason),
        Some(DeviceAction::Ls) | None => {
            let url = if all {
                admin.url(&["devices"])?
            } else {
                admin.api(&["devices"])?
            };
            let reply = admin.http.get_auth(&url, admin.token.expose())?;
            let list: Inventory = accepted(reply, "list devices")?.json("device inventory")?;
            output::show(format, || display(&list), || serde_json::json!(list));
            return Ok(());
        }
    };
    let reply = admin.http.post_json(
        &admin.url(&["devices", verb])?,
        admin.token.expose(),
        &DeviceDecision { id, reason },
    )?;
    let result: serde_json::Value =
        accepted(reply, &format!("{verb} device"))?.json("device decision")?;
    output::show(
        format,
        || {
            format!(
                "{} {}\n",
                result["id"].as_str().unwrap_or_default(),
                result["status"].as_str().unwrap_or_default()
            )
        },
        || result.clone(),
    );
    Ok(())
}

fn display(list: &Inventory) -> String {
    use std::fmt::Write;
    if !list.enabled {
        return "Device management is disabled.\n".into();
    }
    if list.devices.is_empty() {
        return "No enrolled devices.\n".into();
    }
    let mut table = String::new();
    for d in &list.devices {
        let _ = writeln!(
            table,
            "{}  {}  {} ({})  {}",
            d.id, d.status, d.username, d.sub, d.label
        );
        let _ = writeln!(
            table,
            "  reported: {} / {} / {}   TPM: {}   MDM: {} ({})   posture: {}   last seen (unix): {}",
            d.os,
            d.version,
            d.key_store,
            d.tpm_attested,
            d.mdm_verified,
            d.mdm_serial.as_deref().unwrap_or("-"),
            d.posture_status,
            d.last_seen
        );
        if let Some(reason) = &d.posture_reason {
            let _ = writeln!(table, "  posture reason: {reason}");
        }
        if let (Some(author), Some(reason)) = (&d.decided_by, &d.reason) {
            let _ = writeln!(table, "  {author}: {reason}");
        }
    }
    table
}
