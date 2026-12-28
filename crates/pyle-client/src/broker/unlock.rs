//! An unlock belongs to one agent instance. Losing the OS monitor closes it.
use super::*;
#[cfg(any(target_os = "macos", windows))]
use std::process::Stdio;
use tokio::{
    process::Command,
    time::{Instant, timeout},
};

pub struct Unlock {
    #[cfg(any(target_os = "macos", windows))]
    child: Option<tokio::process::Child>,
    #[cfg(target_os = "linux")]
    watch: bool,
    pub(super) verify: bool,
    started: Instant,
    max: Duration,
}

impl Unlock {
    /// Machine requirements always take precedence over command-line flags.
    pub async fn new(verify: bool, watch: bool) -> Result<Self> {
        crate::enterprise::verify_self("agent")?;
        let p = crate::enterprise::policy()?;
        let verify = verify || p.require_user_verification;
        let watch = watch || p.stop_on_lock;
        let monitor = Self::monitor(verify, watch, None).await?;
        #[cfg(not(any(target_os = "macos", windows)))]
        drop(monitor);
        Ok(Self {
            #[cfg(any(target_os = "macos", windows))]
            child: monitor,
            #[cfg(target_os = "linux")]
            watch,
            verify,
            started: Instant::now(),
            max: Duration::from_secs(p.max_lifetime_secs.unwrap_or(86400)),
        })
    }

    // A one-shot confirmation never replaces the lifetime lock monitor.
    pub(super) async fn confirm(prompt: &str) -> Result<()> {
        Self::monitor(true, false, Some(prompt)).await.map(drop)
    }

    async fn monitor(
        verify: bool,
        watch: bool,
        prompt: Option<&str>,
    ) -> Result<Option<tokio::process::Child>> {
        #[cfg(any(target_os = "macos", windows))]
        if verify || watch {
            let path = std::env::current_exe()
                .map_err(io)?
                .with_file_name(format!("pyle-session{}", std::env::consts::EXE_SUFFIX));
            let exe = ipc::Executable::trusted(&path, "session")
                .map_err(|e| fail(format!("cannot verify pyle-session: {e}")))?;
            let mut child = Command::new(&exe.path)
                .args([
                    if verify { "verify" } else { "skip" },
                    if watch { "watch" } else { "once" },
                ])
                .args(prompt)
                .kill_on_drop(true)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|e| fail(format!("cannot start pyle-session: {e}")))?;
            let mut response = [0; 5];
            let failed = || fail("user verification refused or session unavailable");
            timeout(
                Duration::from_secs(90),
                child
                    .stdout
                    .as_mut()
                    .ok_or_else(failed)?
                    .read_exact(&mut response),
            )
            .await
            .map_err(|_| failed())?
            .map_err(|_| failed())?;
            if &response != b"READY" {
                return Err(failed());
            }
            if watch {
                return Ok(Some(child));
            }
            if !timeout(Duration::from_secs(3), child.wait())
                .await
                .map_err(|_| failed())?
                .map_err(|_| failed())?
                .success()
            {
                return Err(failed());
            }
        }
        #[cfg(target_os = "linux")]
        {
            if verify || prompt.is_some() {
                return Err(fail("local user verification requires macOS or Windows"));
            }
            if watch && !unlocked().await {
                return Err(fail("an active unlocked logind session is required"));
            }
        }
        Ok(None)
    }

    pub(super) async fn stopped(&mut self) {
        #[cfg(any(target_os = "macos", windows))]
        if let Some(child) = &mut self.child {
            let _ = child.wait().await;
            return;
        }
        #[cfg(target_os = "linux")]
        if self.watch {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if !unlocked().await {
                    return;
                }
            }
        }
        std::future::pending().await
    }

    pub(super) fn deadline(&self, lifetime: Duration) -> Instant {
        self.started + self.max.min(lifetime)
    }
}

#[cfg(target_os = "linux")]
async fn unlocked() -> bool {
    let result = timeout(
        Duration::from_secs(2),
        Command::new("/usr/bin/loginctl")
            .env_clear()
            .args([
                "show-session",
                "self",
                "--property=Active",
                "--property=LockedHint",
                "--no-pager",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await;
    let Ok(Ok(out)) = result else { return false };
    let text = String::from_utf8_lossy(&out.stdout);
    out.status.success()
        && text.lines().any(|l| l == "Active=yes")
        && text.lines().any(|l| l == "LockedHint=no")
}
