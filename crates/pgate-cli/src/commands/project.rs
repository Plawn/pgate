//! What the project file of the current directory changes for `pgate login`
//! and `pgate status`.

use std::io::{BufRead, IsTerminal, Write};

use super::*;
use crate::project::Project;
use crate::resolve;

/// Where `pgate login` goes when only the project says it: the profile
/// already logged in to the server of the project, else a new one, once the
/// person has agreed to it.
pub(super) fn login_target(home: &Home, project: &Project) -> Result<(ProfileDir, String)> {
    let server = project.server();
    if let Some(name) = resolve::login_for(home, &server) {
        return Ok((home.profile(&name), server));
    }
    confirm_new_server(project)?;
    let name = profile_name_for(project.server_url());
    Ok((home.profile(&name), server))
}

/// A file found in a repository must not be enough to send somebody to the
/// login page of a server they have never used: that is how a cloned
/// repository would phish. Asked at the terminal; refused where nobody can
/// answer, before anything is sent to that server.
fn confirm_new_server(project: &Project) -> Result<()> {
    let (file, server) = (project.path().display(), project.server());
    let stderr = std::io::stderr();
    if !std::io::stdin().is_terminal() || !stderr.is_terminal() {
        return Err(fail(format!(
            "{file} asks for the pgate server {server}, where you have never logged in: \
             if you trust it, run `pgate login --server {server}`"
        )));
    }
    eprint!(
        "{file} asks for the pgate server {server}, where you have never logged in.\n\
         Logging in opens the login page that server names. Continue? [y/N] "
    );
    let _ = stderr.lock().flush();
    let mut answer = String::new();
    let read = std::io::stdin().lock().read_line(&mut answer);
    let answer = answer.trim().to_ascii_lowercase();
    if read.is_ok() && matches!(answer.as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(fail(format!(
            "not logged in: {server} was not contacted. \
             `pgate login --server {server}` logs in without asking"
        )))
    }
}

/// The lines of `pgate status` about the project: its file, its databases,
/// and the database and role a command without argument would use.
pub(super) fn status_lines(context: &resolve::Context) -> String {
    let mut lines = String::new();
    if let Ok(target) = context.target(None, None) {
        let (database, source) = (&target.database.value, &target.database.source);
        lines.push_str(&format!("Database:     {database} ({source})\n"));
        if let Some(role) = &target.role {
            lines.push_str(&format!("Role:         {} ({})\n", role.value, role.source));
        }
    }
    let Some(found) = context.found() else {
        return lines;
    };
    let file = found.path().display();
    let Some(project) = context.project() else {
        lines.push_str(&format!(
            "Project file: {file} (not used: it is for {}, another server than this profile's)\n",
            found.server()
        ));
        return lines;
    };
    lines.push_str(&format!("Project file: {file}\n"));
    let header = ["ALIAS", "DATABASE", "ROLE", "VARIABLE"].map(str::to_owned);
    let mut rows = vec![(false, header)];
    for entry in project.databases() {
        let role = entry.role.as_ref();
        let cells = [
            entry.alias.to_string(),
            entry.database.to_string(),
            role.map_or_else(|| "-".to_owned(), ToString::to_string),
            entry.env.to_string(),
        ];
        rows.push((entry == project.default(), cells));
    }
    let width = |column: usize| {
        let cells = rows.iter().map(|(_, cells)| cells[column].chars().count());
        cells.max().unwrap_or_default()
    };
    let widths = [width(0), width(1), width(2)];
    for (default, cells) in &rows {
        // The star marks the database of the commands that name none.
        lines.push_str(if *default { "* " } else { "  " });
        for (cell, width) in cells.iter().zip(widths) {
            lines.push_str(&format!("{cell:width$}  "));
        }
        lines.push_str(&cells[3]);
        lines.push('\n');
    }
    lines
}
