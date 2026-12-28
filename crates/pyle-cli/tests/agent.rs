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
    check_tunnel(false);
}

#[test]
fn delegated_agent_presents_only_the_requested_scope_over_mtls() {
    check_tunnel(true);
}

fn check_tunnel(delegated: bool) {
    let stub = Stub::start();
    let pyled = FakePyled::start(&stub.ca_pem);
    stub.state().proxy = pyled.advertised();
    stub.state().databases = json!([
        {"name":"demo","roles":["demo_ro","demo_rw","temporary"],
         "read_only_roles":["demo_ro","temporary"],
         "temporary":[{"role":"temporary","expires_at":4102444800u64}]},
        {"name":"other","roles":["other_ro"]}
    ]);
    let home = Home::new(if delegated { "delegated" } else { "agt" });
    let mut args = Vec::new();
    if delegated {
        // Even explicitly allow-listed write roles cannot be delegated.
        args.extend([
            "--delegate",
            "--allow",
            concat!(env!("CARGO_BIN_EXE_pyle"), "=demo:demo_rw"),
            "--allow",
            concat!(env!("CARGO_BIN_EXE_pyle"), "=demo:temporary"),
        ]);
    }
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_pyle-agent"))
            .env("PYLE_HOME", &home.0)
            .env("PYLE_KEY_STORE", "memory")
            .args(args)
            .args([
                "--server",
                &stub.url(),
                "--no-browser",
                "--allow",
                &format!("{}=demo:demo_ro", env!("CARGO_BIN_EXE_pyle")),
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
    assert!(line.contains("pyle-agent ready"), "{line}");
    assert!(!home.0.join("profiles").exists());
    let run = |args: &[&str]| {
        home.pyle(args)
            .env_remove("PYLE_AGENT_BIN")
            .output()
            .unwrap()
    };
    let list = run(&["agent", "ls", "--json"]);
    assert_success(&list);
    let list: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list["delegated"], delegated);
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
    std::fs::copy(env!("CARGO_BIN_EXE_pyle"), &other).unwrap();
    let rejected = Command::new(other)
        .env("PYLE_HOME", &home.0)
        .env("PYLE_AGENT_BIN", env!("CARGO_BIN_EXE_pyle-agent"))
        .args(["agent", "ls"])
        .output()
        .unwrap();
    assert_fails_with(&rejected, "denied");
    assert!(rejected.stdout.is_empty());
    assert_eq!(stub.state().certificates, 1);
    if delegated {
        // An older gateway returning a parent certificate must never produce a lease.
        let denied = run(&["agent", "run", "demo", "--role", "demo_ro", "--", "true"]);
        assert_fails_with(&denied, "denied");
        stub.state().delegation_ttl = Some(Duration::from_secs(3));
        stub.state().locked = true;
        let denied = run(&["agent", "run", "demo", "--role", "demo_ro", "--", "true"]);
        assert_fails_with(&denied, "denied");
        stub.state().locked = false;
    }
    let mut child = home
        .pyle(&[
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
        .env_remove("PYLE_AGENT_BIN")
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
    assert_eq!(stub.state().certificates, if delegated { 3 } else { 1 });
    let trust = pyle_ca::TrustStore::from_pems([&stub.ca_pem]).unwrap();
    let seen = trust
        .verify(
            &pyled.client_certs.lock().unwrap()[0],
            std::time::SystemTime::now(),
        )
        .unwrap();
    if delegated {
        let scope = seen.identity.delegation.unwrap();
        assert_eq!(scope.database, "demo");
        assert_eq!(scope.role, "demo_ro");
        // The listener must release active connections even with the IPC
        // client still alive. The parent certificate is valid for hours.
        assert_eq!(std::io::Read::read(&mut client, &mut [0]).unwrap(), 0);
        assert!(tunnel.child.try_wait().unwrap().is_none());
        assert_eq!(stub.state().certificates, 3);
        assert!(seen.not_after.duration_since(seen.issued_at).unwrap() <= Duration::from_secs(300));
    } else {
        assert!(seen.identity.delegation.is_none());
    }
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
    let pyled = FakePyled::start(&stub.ca_pem);
    stub.state().proxy = pyled.advertised();
    stub.state().databases = json!([
        {"name":"demo","roles":["demo_ro"],"read_only_roles":["demo_ro"]}
    ]);
    stub.state().delegation_ttl = Some(Duration::from_secs(300));
    let home = Home::new("monitor");
    fs::create_dir(&home.0).unwrap();
    let agent = home.0.join("pyle-agent");
    fs::copy(env!("CARGO_BIN_EXE_pyle-agent"), &agent).unwrap();
    let monitor = home.0.join("pyle-session");
    fs::write(
        &monitor,
        r#"#!/bin/sh
[ "$1" = verify ] || exit 1
if [ "$2" = once ]; then
  printf '%s' "$3" > "$PYLE_HOME/prompt"
  [ -f "$PYLE_HOME/approved" ] || exit 1
  printf READY
  exit 0
fi
[ "$2" = watch ] || exit 1
printf READY
while [ ! -f "$PYLE_HOME/locked" ]; do sleep 0.05; done
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&monitor, fs::Permissions::from_mode(0o700)).unwrap();
    for complete in [false, true] {
        let locked = home.0.join("locked");
        let mut daemon = Daemon(
            Command::new(&agent)
                .env("PYLE_HOME", &home.0)
                .env("PYLE_KEY_STORE", "memory")
                .args([
                    "--server",
                    &stub.url(),
                    "--no-browser",
                    "--delegate",
                    "--stop-on-lock",
                    "--require-user-verification",
                    "--allow",
                    &format!("{}=demo:demo_ro", env!("CARGO_BIN_EXE_pyle")),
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
            assert!(line.contains("pyle-agent ready"), "{line}");
            let run = || {
                home.pyle(&["agent", "run", "demo", "--role", "demo_ro", "--", "true"])
                    .env("PYLE_AGENT_BIN", &agent)
                    .output()
                    .unwrap()
            };
            assert_fails_with(&run(), "denied");
            assert_eq!(
                fs::read_to_string(home.0.join("prompt")).unwrap(),
                "Allow 'pyle' to use 'demo' as 'demo_ro' for up to 5 minutes?"
            );
            assert_eq!(stub.state().certificates, 1);
            fs::write(home.0.join("approved"), []).unwrap();
            assert_success(&run());
            fs::remove_file(home.0.join("approved")).unwrap();
            assert_fails_with(&run(), "denied");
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
        assert_eq!(stub.state().certificates, 2 * u32::from(complete));
        fs::remove_file(locked).unwrap();
    }
}
