//! Where the project file is: in the directory a command runs from or in
//! one above it, no higher than the root of the git repository.

use std::path::{Path, PathBuf};

use super::Project;
use crate::error::{Result, fail};

pub const FILE_NAME: &str = ".pyle.toml";

/// The file that speaks for `start`, if any. The search stops at the first
/// directory that holds a `.git` (the root of a repository, or of a work
/// tree): a file above it belongs to something else.
pub(super) fn find(start: &Path) -> Option<PathBuf> {
    for dir in start.ancestors() {
        for name in [FILE_NAME, ".pgate.toml"] {
            let file = dir.join(name);
            if file.is_file() {
                return Some(file);
            }
        }
        if dir.join(".git").exists() {
            return None;
        }
    }
    None
}

/// The project of the directory `start`, read and checked.
pub fn load(start: &Path) -> Result<Option<Project>> {
    let Some(path) = find(start) else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|error| fail(format!("{}: {error}", path.display())))?;
    match Project::parse(&text, path.clone()) {
        Ok(project) => Ok(Some(project)),
        Err(reason) => Err(fail(format!("{}: {}", path.display(), reason.trim_end()))),
    }
}
