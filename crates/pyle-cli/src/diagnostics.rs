//! Read-only checks. Reports are built from a closed set of status codes,
//! never from redacted environment dumps, local logs or remote error messages.
use crate::{
    error::{Result, fail},
    output::{self, Format},
    resolve::Context,
};
use pyle_client::{
    http::Http,
    store::{KeyStore, Profile, ProfileDir, TokenStorePreference},
};
use pyle_common::health::{Liveness, Outcome, ReadinessResponse};
use serde::Serialize;
use std::{
    io::Write,
    path::PathBuf,
    process::ExitCode,
    time::{Duration, SystemTime},
};

#[derive(clap::Args)]
pub struct Options {
    /// Explicit pyled URL, also useful before the first login.
    #[arg(long, env = "PYLE_SERVER", hide_env_values = true)]
    server: Option<String>,
    /// Do not contact pyled.
    #[arg(long)]
    offline: bool,
    /// Also require an authorized connection to the local pyle-agent.
    #[arg(long)]
    agent: bool,
}

pub enum Mode {
    Doctor,
    Bundle(Option<PathBuf>),
}

#[derive(Serialize)]
struct Check {
    name: &'static str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'static str>,
}

#[derive(Default)]
struct Report(Vec<Check>);

impl Report {
    fn check(&mut self, name: &'static str, ok: bool, hint: &'static str) {
        self.0.push(Check {
            name,
            status: if ok { "ok" } else { "failed" },
            hint: (!ok).then_some(hint),
        });
    }
    fn skip(&mut self, name: &'static str, why: &'static str) {
        self.0.push(Check {
            name,
            status: "skipped",
            hint: Some(why),
        });
    }

    fn local(&mut self, profile: Option<String>) -> Option<String> {
        self.check(
            "storage_settings",
            KeyStore::from_env().is_ok() && TokenStorePreference::from_env().is_ok(),
            "Check PYLE_KEY_STORE, PYLE_TOKEN_STORE and machine policy.",
        );
        let Ok(context) = Context::load(profile) else {
            self.check(
                "configuration",
                false,
                "Check the project file and PYLE_HOME.",
            );
            return None;
        };
        let Ok(name) = context.profile_name() else {
            self.check(
                "profile",
                false,
                "Select an existing profile or sign in to this project.",
            );
            return None;
        };
        if name.is_none() {
            self.skip(
                "profile",
                "No selected profile. Use pyle login for persistent access.",
            );
            return None;
        }
        let Ok((dir, Some(p))) = crate::commands::selected_profile(&context.home, name) else {
            self.check(
                "profile",
                false,
                "Check the selected profile or sign in again.",
            );
            return None;
        };
        self.check("profile", true, "");
        self.check(
            "profile_storage",
            p.check_storage().is_ok(),
            "Sign in again using storage allowed by the machine policy.",
        );
        self.check(
            "certificate",
            certificate_ok(&dir, &p),
            "Check the clock and renew the local certificate with pyle login.",
        );
        Some(p.server)
    }

    fn remote(&mut self, server: &str) {
        let Ok((url, base)) = pyle_client::normalize_server(server) else {
            self.check(
                "server_url",
                false,
                "Use a pyled HTTPS URL without credentials or query parameters.",
            );
            return;
        };
        if url.scheme() != "https"
            && !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
        {
            self.check(
                "server_url",
                false,
                "Use HTTPS except for local development.",
            );
            return;
        }
        let http = Http::with_timeout(Duration::from_secs(4));
        let alive = http
            .get(&format!("{base}/healthz"))
            .ok()
            .is_some_and(|r| r.status == 200 && r.json::<Liveness>("health").is_ok());
        self.check(
            "healthz",
            alive,
            "Check DNS, connectivity, TLS trust and pyled liveness.",
        );
        let ready = http
            .get(&format!("{base}/readyz"))
            .ok()
            .and_then(|r| Some((r.status, r.json::<ReadinessResponse>("readiness").ok()?)));
        let good = ready
            .as_ref()
            .is_some_and(|(status, v)| *status == 200 && v.checks.ready());
        self.check("readyz", good, "Inspect /readyz on each pyled instance.");
        if let Some((_, body)) = ready {
            self.check(
                "keycloak",
                body.checks.keycloak == Outcome::Ok,
                "Check Keycloak availability and the configured JWKS URL from pyled.",
            );
            if body.checks.store == Outcome::Disabled {
                self.skip("state_store", "This instance uses in-memory state.");
            } else {
                self.check(
                    "state_store",
                    body.checks.store == Outcome::Ok,
                    "Check the pyled PostgreSQL state store.",
                );
            }
        }
        self.check(
            "sso_configuration",
            pyle_client::session::auth_config(&http, &base).is_ok_and(|a| {
                !a.client_id.trim().is_empty() && pyle_client::normalize_server(&a.issuer).is_ok()
            }),
            "Check the /api/v1/auth route and the OIDC configuration.",
        );
    }
}

fn certificate_ok(dir: &ProfileDir, p: &Profile) -> bool {
    let (Ok(ca), Ok(cert)) = (
        std::fs::read_to_string(dir.ca_path(p)),
        std::fs::read_to_string(dir.cert_path(p)),
    ) else {
        return false;
    };
    pyle_ca::TrustStore::from_pems([ca.as_str()])
        .and_then(|trust| trust.verify_pem(&cert, SystemTime::now()))
        .is_ok_and(|verified| {
            verified.serial == p.serial && verified.identity.sub == p.identity.sub
        })
}

pub fn execute(
    options: Options,
    profile: Option<String>,
    format: Format,
    mode: Mode,
) -> Result<ExitCode> {
    pyle_client::enterprise::verify_application()
        .map_err(|_| fail("cannot validate machine policy or CLI signature"))?;
    let mut report = Report::default();
    let saved = report.local(profile);
    if options.offline {
        report.skip("server", "Offline mode.");
    } else if let Some(server) = options.server.or(saved) {
        report.remote(&server);
    } else {
        report.skip("server", "Choose a profile or supply --server.");
    }
    if options.agent {
        let ok = pyle_client::tunnel::runtime()
            .and_then(|rt| rt.block_on(pyle_client::broker::access()))
            .is_ok();
        report.check(
            "agent",
            ok,
            "Check pyle-agent, its signature and this executable's grants.",
        );
    }
    let passed = report.0.iter().all(|c| c.status != "failed");
    #[derive(Serialize)]
    struct Diagnostics<'a> {
        ok: bool,
        cli_version: &'static str,
        os: &'static str,
        architecture: &'static str,
        checks: &'a [Check],
    }
    #[derive(Serialize)]
    struct Written {
        written: bool,
        ok: bool,
    }
    let data = Diagnostics {
        ok: passed,
        cli_version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        architecture: std::env::consts::ARCH,
        checks: &report.0,
    };
    match mode {
        Mode::Doctor => {
            output::show(
                format,
                || {
                    let mut text = String::new();
                    for c in &report.0 {
                        text.push_str(&format!("{:<8} {}", c.status, c.name));
                        if let Some(hint) = c.hint {
                            text.push_str("  ");
                            text.push_str(hint)
                        }
                        text.push('\n');
                    }
                    text
                },
                || data,
            );
            Ok(if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Mode::Bundle(path) => {
            let json = serde_json::to_string_pretty(&output::versioned(data))
                .map_err(|_| fail("cannot encode report"))?;
            if let Some(path) = path {
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut file = opts
                    .open(path)
                    .map_err(|_| fail("choose a new writable output file"))?;
                writeln!(file, "{json}")
                    .and_then(|_| file.sync_all())
                    .map_err(|_| fail("failed to write report"))?;
                output::show(
                    format,
                    || "Support report written.\n".into(),
                    || Written {
                        written: true,
                        ok: passed,
                    },
                );
            } else {
                println!("{json}")
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
