//! Shared by the CLI tests: a stub of pyled and of the identity provider,
//! and a `~/.pyle` of their own.
#![allow(dead_code)]

pub mod closed;
pub mod json;
pub mod mcp;
pub mod project;
pub mod tunnel;

pub use pyle_testkit::oidc::Stub;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

/// A `~/.pyle` of its own, removed at the end of the test.
pub struct Home(pub PathBuf);

impl Home {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pyle-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    pub fn pyle(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pyle"));
        command
            .args(args)
            .env("PYLE_HOME", &self.0)
            // Tests must never touch the keyring of whoever runs them.
            .env("PYLE_TOKEN_STORE", "file")
            .env("PYLE_KEY_STORE", "file")
            .env_remove("PYLE_PROFILE")
            .env_remove("PYLE_SERVER")
            .env_remove("PYLE_DATABASE")
            .env_remove("PYLE_ROLE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.pyle(args).output().unwrap()
    }

    pub fn profile(&self, name: &str) -> PathBuf {
        self.0.join("profiles").join(name)
    }

    /// Directory holding the active generation's credentials for `profile_dir`.
    pub fn generation(&self, name: &str) -> PathBuf {
        active_generation(&self.profile(name))
    }

    /// Runs a browser login to its end, playing the browser and the user.
    pub fn login(&self, stub: &Stub, extra: &[&str]) -> Output {
        let server = stub.url();
        let mut args = vec!["login", "--no-browser", "--server", &server];
        args.extend(extra);
        let mut child = self.pyle(&args).spawn().unwrap();
        let (authorize_url, stderr) = login_url(&mut child);
        browse(&stub.approve(&authorize_url));
        finish(child, stderr)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn active_generation(profile_dir: &std::path::Path) -> PathBuf {
    let text = std::fs::read_to_string(profile_dir.join("profile.json")).unwrap();
    let json: Value = serde_json::from_str(&text).unwrap();
    match json["generation"].as_str() {
        Some(gen_id) => profile_dir.join("generations").join(gen_id),
        None => profile_dir.to_path_buf(),
    }
}

pub type Stderr = BufReader<std::process::ChildStderr>;

/// Reads the login URL `pyle login --no-browser` prints.
pub fn login_url(child: &mut Child) -> (String, Stderr) {
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let url = next_login_url(&mut stderr);
    (url, stderr)
}

/// The next login URL of a command that goes to the provider more than once.
pub fn next_login_url(stderr: &mut Stderr) -> String {
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        if stderr.read_line(&mut line).unwrap() == 0 {
            panic!("pyle ended without a login URL: {seen}");
        }
        if line.starts_with("http") {
            return line.trim().to_owned();
        }
        seen.push_str(&line);
    }
}

pub fn finish(child: Child, mut stderr: Stderr) -> Output {
    let mut rest = Vec::new();
    stderr.read_to_end(&mut rest).unwrap();
    let mut output = child.wait_with_output().unwrap();
    output.stderr = rest;
    output
}

/// A browser following a redirect to the loopback callback.
pub fn browse(url: &str) -> String {
    let url = url::Url::parse(url).unwrap();
    let mut stream = TcpStream::connect(url.socket_addrs(|| None).unwrap()[0]).unwrap();
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    write!(stream, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[track_caller]
pub fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        text(&output.stdout),
        text(&output.stderr)
    );
}

#[track_caller]
pub fn assert_fails_with(output: &Output, needle: &str) {
    assert_fails_as(output, 1, needle);
}

/// A failure with exit code `code` (docs/usage/cli.md) that says `needle`.
#[track_caller]
pub fn assert_fails_as(output: &Output, code: i32, needle: &str) {
    let stderr = text(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "{stderr}");
    assert!(stderr.contains(needle), "expected `{needle}` in: {stderr}");
}

pub fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        if entry.path().is_dir() {
            found.extend(files_under(&entry.path()));
        } else {
            found.push(entry.path());
        }
    }
    found
}
