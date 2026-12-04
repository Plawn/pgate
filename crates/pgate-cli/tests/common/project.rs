//! A repository with a `.pgate.toml`, to run `pgate` from.

use std::path::{Path, PathBuf};
use std::process::Output;

use super::Home;

/// A directory with a `.git`, removed at the end of the test.
pub struct Repository(PathBuf);

impl Repository {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pgate-repo-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::create_dir_all(dir.join("src/deep")).unwrap();
        // As a process started in it sees it (the temporary directory of
        // macOS is behind a link).
        Self(dir.canonicalize().unwrap())
    }

    /// Writes the project file and says where it is.
    pub fn project(&self, content: &str) -> PathBuf {
        let file = self.0.join(".pgate.toml");
        std::fs::write(&file, content).unwrap();
        file
    }

    /// A directory below the root, where commands are run from.
    pub fn below(&self) -> PathBuf {
        self.0.join("src/deep")
    }

    /// `pgate` run from below the root, with these variables set.
    pub fn run_with(&self, home: &Home, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut command = home.pgate(args);
        command.current_dir(self.below());
        command.envs(env.iter().copied());
        command.output().unwrap()
    }

    pub fn run(&self, home: &Home, args: &[&str]) -> Output {
        self.run_with(home, args, &[])
    }
}

impl Drop for Repository {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn shown(path: &Path) -> String {
    path.display().to_string()
}
