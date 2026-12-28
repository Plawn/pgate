use super::{Admin, Format, Result, accepted, output};
use crate::cli::DeviceAction;
use pyle_common::devices::{Decision, DeviceDecision, DeviceDecisionResponse, Inventory};

pub fn devices(
    profile: Option<String>,
    format: Format,
    all: bool,
    action: Option<DeviceAction>,
) -> Result<()> {
    let admin = Admin::open(profile)?;
    let (verb, expected, id, reason) = match action {
        Some(DeviceAction::Approve { id, reason }) => ("approve", Decision::Approved, id, reason),
        Some(DeviceAction::Revoke { id, reason }) => ("revoke", Decision::Revoked, id, reason),
        Some(DeviceAction::Ls) | None => {
            let url = if all {
                admin.url(&["devices"])?
            } else {
                admin.api(&["devices"])?
            };
            let reply = admin.http.get_auth(&url, admin.token.expose())?;
            let list: Inventory = accepted(reply, "list devices")?.json("device inventory")?;
            output::show(format, || display(&list), || &list);
            return Ok(());
        }
    };
    let request = DeviceDecision { id, reason };
    let reply = admin.http.post_json(
        &admin.url(&["devices", verb])?,
        admin.token.expose(),
        &request,
    )?;
    let result: DeviceDecisionResponse =
        accepted(reply, &format!("{verb} device"))?.json("device decision")?;
    if result.id != request.id || result.status != expected {
        return Err(crate::error::fail(
            "device decision does not match the request",
        ));
    }
    output::show(
        format,
        || format!("{} {}\n", result.id, result.status.as_str()),
        || &result,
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
            d.id,
            d.status.as_str(),
            d.username,
            d.sub,
            d.label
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
            d.posture_status.as_str(),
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
