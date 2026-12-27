//! Windows CNG via a dedicated, non-interactive system PowerShell process.
//! The fixed program receives only SHA-256 digests on its anonymous pipe.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{
    io::{self, BufRead, BufReader, Write},
    os::windows::process::CommandExt,
    process::{Child, ChildStdout, Command, Stdio},
    sync::Mutex,
};

pub(super) struct Key {
    pub public: Vec<u8>,
    worker: Mutex<Worker>,
}
struct Worker {
    process: Child,
    output: BufReader<ChildStdout>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        drop(self.process.stdin.take());
        let _ = self.process.wait();
    }
}
impl Worker {
    fn response(&mut self, size: usize) -> io::Result<Vec<u8>> {
        let mut line = String::new();
        self.output.read_line(&mut line)?;
        STANDARD
            .decode(line.trim())
            .ok()
            .filter(|v| v.len() == size)
            .ok_or_else(|| {
                io::Error::other(
                    "Microsoft Platform Crypto Provider unavailable or invalid response",
                )
            })
    }
}
impl Key {
    pub fn create() -> io::Result<Self> {
        let bin = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| io::Error::other("Windows system directory unavailable"))?
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let mut process = Command::new(bin)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-NoLogo",
                "-Command",
                include_str!("platform.ps1"),
            ])
            .creation_flags(0x08000000)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let output = BufReader::new(
            process
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("CNG pipe unavailable"))?,
        );
        let mut worker = Worker { process, output };
        let mut public = vec![4];
        public.extend(worker.response(64)?);
        Ok(Self {
            public,
            worker: Mutex::new(worker),
        })
    }
    pub fn sign(&self, message: &[u8]) -> io::Result<Vec<u8>> {
        let mut worker = self
            .worker
            .lock()
            .map_err(|_| io::Error::other("CNG unavailable"))?;
        let pipe = worker
            .process
            .stdin
            .as_mut()
            .ok_or_else(|| io::Error::other("CNG pipe unavailable"))?;
        writeln!(pipe, "{}", STANDARD.encode(Sha256::digest(message)))?;
        let rs = worker.response(64)?;
        Ok(yasna::construct_der(|w| {
            w.write_sequence(|seq| {
                seq.next().write_bigint_bytes(&rs[..32], true);
                seq.next().write_bigint_bytes(&rs[32..], true);
            })
        }))
    }
}
