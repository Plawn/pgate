//! Ephemeral OpenSSH target. Only the public CA goes into the container.
use std::process::Command;

pub struct Target(String);

fn docker(args: &[&str]) -> String {
    let output = Command::new("docker").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

impl Target {
    pub fn start(ca: &str) -> (Self, std::net::SocketAddr, String) {
        let target = Self(docker(&[
            "run",
            "--rm",
            "-d",
            "-p",
            "127.0.0.1::22",
            "-e",
            &format!("PYLE_TEST_CA={ca}"),
            "pyle-openssh-test:local",
        ]));
        let addr = docker(&["port", &target.0, "22"]).parse().unwrap();
        let host = docker(&[
            "exec",
            &target.0,
            "sh",
            "-ec",
            "for i in $(seq 1 50); do if test -s /etc/ssh/test-host.pub && nc -z 127.0.0.1 22; then cat /etc/ssh/test-host.pub; exit; fi; sleep .1; done; exit 1",
        ]);
        (target, addr, host)
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = Command::new("docker").args(["logs", &self.0]).status();
        }
        let _ = Command::new("docker")
            .args(["stop", "-t", "2", &self.0])
            .status();
    }
}
