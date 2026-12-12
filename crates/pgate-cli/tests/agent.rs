//! Separate processes, a temporary identity provider and a real mTLS listener.
#![cfg(unix)]
mod common;
use common::{tunnel::*, *};
use serde_json::json;
use std::{
    io::{BufRead, BufReader},
    net::TcpStream,
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn isolated_login_and_scoped_tunnel_lifetime() {
    let stub = Stub::start();
    let pgated = FakePgated::start(&stub.ca_pem);
    stub.state().proxy = pgated.advertised();
    stub.state().databases = json!([
        {"name":"demo","roles":["demo_ro","demo_rw"],"read_only_roles":["demo_ro","demo_rw"]},
        {"name":"other","roles":["other_ro"]}
    ]);
    let home = Home::new("agt");
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_pgate-agent"))
            .env("PGATE_HOME", &home.0)
            .env("PGATE_KEY_STORE", "memory")
            .args([
                "--server",
                &stub.url(),
                "--no-browser",
                "--allow",
                &format!("{}=demo:demo_ro", env!("CARGO_BIN_EXE_pgate")),
                "--allow",
                &format!(
                    "{}=demo:demo_ro",
                    std::env::current_exe().unwrap().display()
                ),
                "--lifetime",
                "30",
            ])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let (url, mut log) = login_url(&mut daemon.0);
    browse(&stub.approve(&url));
    let mut line = String::new();
    log.read_line(&mut line).unwrap();
    assert!(line.contains("pgate-agent ready"), "{line}");
    assert!(!home.0.join("profiles").exists());
    let run = |args: &[&str]| {
        home.pgate(args)
            .env_remove("PGATE_AGENT_BIN")
            .output()
            .unwrap()
    };
    let list = run(&["agent", "ls", "--json"]);
    assert_success(&list);
    let list: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list["databases"].as_array().unwrap().len(), 1);
    assert_eq!(list["databases"][0]["roles"], json!(["demo_ro"]));
    assert_eq!(list["databases"][0]["read_only_roles"], json!(["demo_ro"]));
    let denied = run(&["agent", "run", "demo", "--role", "demo_rw", "--", "true"]);
    assert!(!denied.status.success());
    // Check server-side authorization independently of SDK filtering.
    let request = |body: serde_json::Value| {
        use std::{
            io::{Read, Write},
            os::unix::net::UnixStream,
        };
        let mut socket = UnixStream::connect(home.0.join("ipc/agent.sock")).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let data = serde_json::to_vec(&body).unwrap();
        socket
            .write_all(&(data.len() as u32).to_be_bytes())
            .unwrap();
        socket.write_all(&data).unwrap();
        let mut header = [0; 4];
        socket.read_exact(&mut header).unwrap();
        let mut reply = vec![0; u32::from_be_bytes(header) as usize];
        socket.read_exact(&mut reply).unwrap();
        serde_json::from_slice::<serde_json::Value>(&reply).unwrap()
    };
    let allowed = request(json!("Access"));
    let session = allowed["Access"]["session"].as_str().unwrap();
    for (role, id) in [("demo_rw", session), ("demo_ro", "previous-session")] {
        assert_eq!(
            request(json!({"Open":{"session":id,"database":"demo","role":role,
            "engine":"postgres","protocol":"postgres"}})),
            json!("Denied")
        );
    }
    // Same user, different binary. The daemon must refuse discovery too.
    let other = home.0.join("second-cli");
    std::fs::copy(env!("CARGO_BIN_EXE_pgate"), &other).unwrap();
    let rejected = Command::new(other)
        .env("PGATE_HOME", &home.0)
        .env("PGATE_AGENT_BIN", env!("CARGO_BIN_EXE_pgate-agent"))
        .args(["agent", "ls"])
        .output()
        .unwrap();
    assert_fails_with(&rejected, "denied");
    assert!(rejected.stdout.is_empty());
    let mut child = home
        .pgate(&[
            "agent",
            "run",
            "demo",
            "--role",
            "demo_ro",
            "--",
            "sh",
            "-c",
            r#"echo "$PGPORT $PGPASSWORD"; read -r done"#,
        ])
        .env_remove("PGATE_AGENT_BIN")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut port = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let mut fields = port.split_whitespace();
    let port = fields.next().unwrap().parse::<u16>().unwrap();
    let mut tunnel = Tunnel {
        child,
        port,
        banner: format!("Local password: {}", fields.next().unwrap()),
    };
    let mut client = tunnel.startup(&[("user", "ignored"), ("database", "other")]);
    assert_eq!(read(&mut client, WELCOME.len()), WELCOME);
    assert_eq!(stub.state().certificates, 1);
    drop(tunnel.child.stdin.take());
    tunnel.child.wait().unwrap();
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    assert!(!home.0.join("profiles").exists());
    let pid = rustix::process::Pid::from_raw(daemon.0.id() as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    assert!(daemon.0.wait().unwrap().success());
    assert!(stub.state().refresh_tokens.is_empty());
}

// Exercise the parent/monitor protocol without asking the developer for Touch ID.
#[cfg(target_os = "macos")]
#[test]
fn monitor_loss_cancels_pending_login_and_active_agent() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let stub = Stub::start();
    let pgated = FakePgated::start(&stub.ca_pem);
    stub.state().proxy = pgated.advertised();
    stub.state().databases = json!([]);
    let home = Home::new("monitor");
    fs::create_dir(&home.0).unwrap();
    let agent = home.0.join("pgate-agent");
    fs::copy(env!("CARGO_BIN_EXE_pgate-agent"), &agent).unwrap();
    let monitor = home.0.join("pgate-session");
    fs::write(
        &monitor,
        r#"#!/bin/sh
[ "$1" = verify ] && [ "$2" = watch ] || exit 1
printf READY
while [ ! -f "$PGATE_HOME/locked" ]; do sleep 0.05; done
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&monitor, fs::Permissions::from_mode(0o700)).unwrap();
    for complete in [false, true] {
        let locked = home.0.join("locked");
        let mut daemon = Daemon(
            Command::new(&agent)
                .env("PGATE_HOME", &home.0)
                .env("PGATE_KEY_STORE", "memory")
                .args([
                    "--server",
                    &stub.url(),
                    "--no-browser",
                    "--stop-on-lock",
                    "--require-user-verification",
                    "--allow",
                    &format!("{}=demo:demo_ro", env!("CARGO_BIN_EXE_pgate")),
                ])
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let (url, mut log) = login_url(&mut daemon.0);
        if complete {
            browse(&stub.approve(&url));
            let mut line = String::new();
            log.read_line(&mut line).unwrap();
            assert!(line.contains("pgate-agent ready"), "{line}");
        }
        fs::write(&locked, []).unwrap();
        let mut status = None;
        for _ in 0..100 {
            status = daemon.0.try_wait().unwrap();
            if status.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            status.expect("agent stayed alive after lock").success(),
            complete
        );
        assert!(!home.0.join("ipc/agent.sock").exists());
        assert_eq!(stub.state().certificates, u32::from(complete));
        fs::remove_file(locked).unwrap();
    }
}
