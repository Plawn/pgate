//! `pyle status`: who is logged in, where, for how long, and what said
//! which profile and which database the commands run here work on.

use std::fmt::Write as _;

use super::*;
use crate::output::{self, Format};
use crate::resolve::Context;

pub fn status(context: &Context, format: Format) -> Result<()> {
    let home = &context.home;
    let chosen = context.profile()?.ok_or_else(not_logged_in)?;
    let (dir, profile) = selected_profile(home, Some(chosen.value.clone()))?;
    let profile = profile.ok_or_else(not_logged_in)?;
    let others: Vec<String> = home
        .profiles()
        .into_iter()
        .filter(|name| *name != dir.name)
        .collect();
    let now = unix_secs(SystemTime::now());

    match format {
        Format::Json => {
            let document = super::json::status(context, &chosen, &profile, &others, now);
            println!("{}", output::versioned(document));
        }
        Format::Human => print!("{}", text(context, &chosen, &profile, &others, now)),
    }
    if profile.not_after <= now {
        return Err(fail_as(
            ErrorKind::CertificateExpired,
            "your certificate has expired: run `pyle login`",
        ));
    }
    Ok(())
}

fn text(
    context: &Context,
    chosen: &crate::resolve::Chosen<String>,
    profile: &Profile,
    others: &[String],
    now: u64,
) -> String {
    let identity = &profile.identity;
    let mut text = String::new();
    let mut line = |label: &str, value: String| {
        let _ = writeln!(text, "{label:<14}{value}");
    };
    line("Profile:", format!("{} ({})", chosen.value, chosen.source));
    line("Server:", profile.server.clone());
    line("User:", identity.username.to_string());
    line("Subject:", identity.sub.to_string());
    if let Some(device) = &identity.device {
        line("Device:", device.id.to_string());
    }
    let groups = identity.groups.iter().map(ToString::to_string);
    let groups: Vec<String> = groups.collect();
    line(
        "Groups:",
        match groups.is_empty() {
            true => "(none)".to_owned(),
            false => groups.join(", "),
        },
    );
    line(
        "Admin:",
        if identity.is_admin { "yes" } else { "no" }.to_owned(),
    );
    let certificate = if profile.not_after <= now {
        format!(
            "EXPIRED {} ago (serial {})",
            human_duration(now - profile.not_after),
            profile.serial
        )
    } else {
        format!(
            "valid for {} (until {}, serial {})",
            human_duration(profile.not_after - now),
            utc(profile.not_after),
            profile.serial
        )
    };
    line("Certificate:", certificate);
    line("Client key:", format!("{:?}", profile.key_store));
    line("Token store:", format!("{:?}", profile.token_store));
    if !others.is_empty() {
        let _ = writeln!(text, "Other profiles: {}", others.join(", "));
    }
    text.push_str(&project::status_lines(context));
    text
}
