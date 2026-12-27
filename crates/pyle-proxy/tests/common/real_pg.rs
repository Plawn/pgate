//! Shared by the tests against the docker-compose target: a proxy in front
//! of it, and what `psql` needs to go through it as one user.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use super::pg::*;
use pyle_common::{DatabaseName, GroupName, Identity, RoleName};
use pyle_proxy::config::{
    DatabaseSettings, ListenerSettings, PolicyRule, RoleSettings, UpstreamTls,
};
use pyle_proxy::locks::Locks;
use pyle_proxy::pg::upstream::{Target, Targets};
use pyle_proxy::policy::Policy;
use pyle_proxy::sessions::Sessions;

/// A proxy in front of the docker-compose target, and what `psql` needs to
/// go through it as one user.
pub struct Setup {
    pub server: Server,
    pub dir: PathBuf,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Setup {
    pub async fn new(test: &str, passwords: [(&str, &str); 2]) -> Self {
        let (locks, sessions) = (Locks::default(), Sessions::default());
        Self::on(test, passwords, "sub-bob", locks, sessions).await
    }

    /// As the identity `sub`, on a proxy that keeps its locks and its
    /// sessions where the caller says.
    pub async fn on(
        test: &str,
        passwords: [(&str, &str); 2],
        sub: &str,
        locks: Locks,
        sessions: Sessions,
    ) -> Self {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let ca = std::fs::read_to_string(format!("{root}/dev/certs/target-ca.crt"))
            .expect("run ./dev/gen-certs.sh first");
        let mut settings = DatabaseSettings::plaintext("localhost", 5441);
        settings.tls = UpstreamTls::VerifyFull;
        for (role, password) in passwords {
            let password = Some(password.to_owned());
            settings.roles.insert(
                pyle_common::RoleName::of(role),
                RoleSettings {
                    password: password.map(Into::into),
                    read_only: false,
                },
            );
        }
        let targets = Targets::new([Target::new(
            &pyle_common::DatabaseName::of("demo"),
            &settings,
            Some(&ca),
        )
        .unwrap()]);
        let rule = PolicyRule {
            group: GroupName::of("db-app-write"),
            database: DatabaseName::of("demo"),
            roles: vec![RoleName::of("demo_ro"), RoleName::of("demo_rw")],
        };
        let policy = Policy::new(vec![rule], &targets).unwrap();
        let settings = ListenerSettings::default();
        let server = Server::start_on(settings, targets, policy, locks, sessions).await;

        let bob = Identity::of(sub, "bob", ["db-app-write"]);
        let cert = server.login(&bob);
        let dir = std::env::temp_dir().join(format!("pyle-psql-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cert.pem"), &cert.cert_pem).unwrap();
        std::fs::write(dir.join("key.pem"), &cert.key_pem).unwrap();
        // libpq refuses a key others can read.
        std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        std::fs::write(dir.join("server.pem"), &server.server_cert).unwrap();
        Self { server, dir }
    }

    pub fn psql(&self, role: &str) -> Command {
        let file = |name: &str| self.dir.join(name).display().to_string();
        let mut command = Command::new("psql");
        command
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("PGCONNECT_TIMEOUT", "10")
            // Messages are matched below: not in the language of the machine.
            .env("LC_ALL", "C")
            .arg(format!(
                "host=localhost port={} dbname=demo user={role} sslmode=verify-full \
                 sslrootcert={} sslcert={} sslkey={}",
                self.server.addr.port(),
                file("server.pem"),
                file("cert.pem"),
                file("key.pem"),
            ))
            .args(["-X", "-A", "-t", "-q", "-v", "ON_ERROR_STOP=1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Runs `script` and returns what `psql` printed, failing on any error.
    pub async fn run(&self, role: &str, script: &str) -> String {
        let output = self.output(role, script).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "psql failed: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    }

    pub async fn output(&self, role: &str, script: &str) -> Output {
        let mut command = self.psql(role);
        command.args(["-c", script]);
        tokio::task::spawn_blocking(move || command.output().expect("psql is not installed"))
            .await
            .unwrap()
    }
}

pub const DEV_PASSWORDS: [(&str, &str); 2] = [("demo_ro", "demo_ro"), ("demo_rw", "demo_rw")];
