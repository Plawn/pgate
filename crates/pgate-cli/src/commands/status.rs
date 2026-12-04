//! `pgate status`: who is logged in, where, for how long, and what said
//! which profile and which database the commands run here work on.

use super::*;
use crate::resolve::Context;

pub fn status(context: &Context) -> Result<()> {
    let home = &context.home;
    let chosen = context.profile()?.ok_or_else(not_logged_in)?;
    let (dir, profile) = selected_profile(home, Some(chosen.value))?;
    let profile = profile.ok_or_else(not_logged_in)?;
    let identity = &profile.identity;

    println!("Profile:      {} ({})", dir.name, chosen.source);
    println!("Server:       {}", profile.server);
    println!("User:         {}", identity.username);
    println!("Subject:      {}", identity.sub);
    println!(
        "Groups:       {}",
        if identity.groups.is_empty() {
            "(none)".to_owned()
        } else {
            identity.groups.join(", ")
        }
    );
    println!(
        "Admin:        {}",
        if identity.is_admin { "yes" } else { "no" }
    );

    let others: Vec<String> = home
        .profiles()
        .into_iter()
        .filter(|name| *name != dir.name)
        .collect();
    let now = unix_secs(SystemTime::now());
    let expired = profile.not_after <= now;
    if expired {
        println!(
            "Certificate:  EXPIRED {} ago (serial {})",
            human_duration(now - profile.not_after),
            profile.serial
        );
    } else {
        println!(
            "Certificate:  valid for {} (until {}, serial {})",
            human_duration(profile.not_after - now),
            utc(profile.not_after),
            profile.serial
        );
    }
    if !others.is_empty() {
        println!("Other profiles: {}", others.join(", "));
    }
    print!("{}", project::status_lines(context));
    if expired {
        return Err(fail("your certificate has expired: run `pgate login`"));
    }
    Ok(())
}
