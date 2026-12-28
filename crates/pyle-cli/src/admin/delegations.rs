use super::{Admin, Format, Result, accepted, output};
use pyle_common::api::RevokeDelegation;
use pyle_common::api::{DelegationsResponse, RevocationResponse};

pub fn delegations(
    profile: Option<String>,
    format: Format,
    revoke: Option<RevokeDelegation>,
) -> Result<()> {
    let admin = Admin::open(profile)?;
    if let Some(request) = revoke {
        let reply = admin.http.post_json(
            &admin.url(&["delegations", "revoke"])?,
            admin.token.expose(),
            &request,
        )?;
        let result: RevocationResponse =
            accepted(reply, "revoke delegation")?.json("revocation")?;
        let RevocationResponse::Revoked { id } = &result;
        if id != &request.id {
            return Err(crate::error::fail(
                "revocation does not match the requested certificate",
            ));
        }
        output::show(format, || format!("{id} revoked\n"), || &result);
    } else {
        let reply = admin
            .http
            .get_auth(&admin.url(&["delegations"])?, admin.token.expose())?;
        let result: DelegationsResponse =
            accepted(reply, "list delegations")?.json("delegation registry")?;
        output::show(format, || render(&result), || &result);
    }
    Ok(())
}

fn render(value: &DelegationsResponse) -> String {
    use std::fmt::Write;
    let mut out = if value.shared {
        "Shared registry\n"
    } else {
        "Local registry\n"
    }
    .to_owned();
    for row in &value.delegations {
        let _ = writeln!(
            out,
            "{}  {}  {}/{}  device={}  expires={}",
            row.serial,
            row.subject,
            row.database_name,
            row.role_name,
            row.device_id.as_deref().unwrap_or("-"),
            row.expires_at
        );
    }
    out
}
