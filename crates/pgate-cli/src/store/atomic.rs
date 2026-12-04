//! Files written whole or not at all.

use std::fs;
use std::io::Write;
use std::path::Path;

use crate::error::{Result, fail};

/// Writes through a temporary file and a rename, so a reader sees the old
/// content or the new one, never half of it. `private` files are created
/// `0600` from the start, inside a `0700` directory.
pub fn write_atomic(path: &Path, content: &[u8], private: bool) -> Result<()> {
    let io = |e: std::io::Error| fail(format!("{}: {e}", path.display()));
    let dir = path
        .parent()
        .ok_or_else(|| fail("path without a directory"))?;
    create_private_dir(dir).map_err(io)?;

    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|e| fail(format!("no random source: {e}")))?;
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let file_name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = dir.join(format!(".{file_name}.{suffix}.tmp"));

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private; // The user profile directory is already private there.

    let written = options
        .open(&tmp)
        .and_then(|mut file| {
            file.write_all(content)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, path));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written.map_err(io)
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_writes_replace_and_protect() {
        let dir = std::env::temp_dir().join(format!("pgate-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("secret");

        write_atomic(&path, b"one", true).unwrap();
        write_atomic(&path, b"two", true).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "two");
        // No temporary file is left behind.
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
