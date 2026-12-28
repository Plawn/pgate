//! OS-authenticated local transport. The request never names its own executable.
use super::*;
#[cfg(windows)]
pub(crate) use interprocess::local_socket::tokio::Stream;
#[cfg(windows)]
use interprocess::local_socket::{GenericNamespaced, ListenerOptions, tokio::prelude::*};
use same_file::Handle;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
use std::{
    io,
    path::{Path, PathBuf},
};
#[cfg(unix)]
pub(crate) use tokio::net::UnixStream as Stream;

pub struct Listener {
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(unix)]
    _lock: std::fs::File,
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(windows)]
    inner: interprocess::local_socket::tokio::Listener,
}
#[cfg(unix)]
impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
#[cfg(unix)]
fn directory() -> io::Result<PathBuf> {
    let dir = crate::store::Home::locate()
        .map_err(io::Error::other)?
        .root()
        .join("ipc");
    if !dir.is_absolute() {
        return Err(io::Error::other("agent requires absolute PYLE_HOME"));
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&dir)?;
    let m = dir.symlink_metadata()?;
    if !m.is_dir() || m.uid() != rustix::process::geteuid().as_raw() || m.mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "agent requires a private IPC directory (0700)",
        ));
    }
    Ok(dir)
}
#[cfg(any(windows, test))]
fn pipe_name(root: &Path) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let mut name = String::from("pyle-v1-");
    for byte in Sha256::digest(root.as_os_str().as_encoded_bytes()).iter() {
        write!(name, "{byte:02x}").expect("writing to a String");
    }
    name
}

#[cfg(windows)]
fn name() -> io::Result<interprocess::local_socket::Name<'static>> {
    let home = crate::store::Home::locate().map_err(io::Error::other)?;
    pipe_name(home.root()).to_ns_name::<GenericNamespaced>()
}

impl Listener {
    pub fn bind() -> io::Result<Self> {
        #[cfg(unix)]
        {
            let dir = directory()?;
            let lock = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(dir.join("agent.lock"))?;
            lock.try_lock()
                .map_err(|_| io::Error::other("pyle-agent already running"))?;
            let path = dir.join("agent.sock");
            if path
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_socket())
            {
                std::fs::remove_file(&path)?;
            }
            Ok(Self {
                inner: tokio::net::UnixListener::bind(&path)?,
                _lock: lock,
                path,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                inner: ListenerOptions::new().name(name()?).create_tokio()?,
            })
        }
    }
    pub async fn accept(&self) -> io::Result<Stream> {
        #[cfg(unix)]
        {
            Ok(self.inner.accept().await?.0)
        }
        #[cfg(windows)]
        {
            self.inner.accept().await
        }
    }
}
pub async fn connect() -> io::Result<Stream> {
    #[cfg(unix)]
    let s = Stream::connect(directory()?.join("agent.sock")).await?;
    #[cfg(windows)]
    let s = Stream::connect(name()?).await?;
    let expected = match std::env::var_os("PYLE_AGENT_BIN") {
        Some(path) => PathBuf::from(path),
        None => {
            let bin = format!("pyle-agent{}", std::env::consts::EXE_SUFFIX);
            let sibling = std::env::current_exe()?.with_file_name(&bin);
            if sibling.is_file() {
                sibling
            } else {
                #[cfg(unix)]
                let dir = std::env::home_dir().map(|p| p.join(".local/bin"));
                #[cfg(windows)]
                let dir =
                    std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("pyle/bin"));
                dir.ok_or_else(|| io::Error::other("set PYLE_AGENT_BIN"))?
                    .join(bin)
            }
        }
    };
    if !Executable::trusted(&expected, "agent")?.matches(&peer(&s)?) {
        return Err(io::Error::other("unexpected pyle-agent executable"));
    }
    Ok(s)
}

pub(super) struct Executable {
    pub path: PathBuf,
    handle: Handle,
    modified: SystemTime,
}
impl Executable {
    pub fn trusted(path: &Path, role: &str) -> io::Result<Self> {
        let exe = Self::pin(path)?;
        crate::enterprise::policy()
            .map_err(io::Error::other)?
            .verify(&exe.path, role)?;
        if !exe.matches(&Self::pin(path)?) {
            return Err(io::Error::other("executable changed during verification"));
        }
        Ok(exe)
    }
    fn pin(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() || !path.is_file() {
            return Err(io::Error::other(
                "expected an absolute executable file path",
            ));
        }
        let path = path.canonicalize()?;
        let handle = Handle::from_path(&path)?;
        let modified = handle.as_file().metadata()?.modified()?;
        Ok(Self {
            path,
            handle,
            modified,
        })
    }
    pub fn recheck(&self, stream: &Stream) -> crate::Result<()> {
        if self.matches(&peer(stream).map_err(super::io)?) {
            Ok(())
        } else {
            Err(crate::fail("peer executable changed during request"))
        }
    }
    pub fn matches(&self, other: &Self) -> bool {
        self.path == other.path && self.handle == other.handle && self.modified == other.modified
    }
}
pub(super) fn peer(stream: &Stream) -> io::Result<Executable> {
    let denied = || io::Error::other("cannot authenticate local peer");
    #[cfg(unix)]
    let pid = {
        let cred = stream.peer_cred()?;
        if cred.uid() != rustix::process::geteuid().as_raw() {
            return Err(denied());
        }
        u32::try_from(cred.pid().ok_or_else(denied)?).map_err(|_| denied())?
    };
    #[cfg(windows)]
    let pid = stream.peer_creds()?.pid().ok_or_else(denied)?;
    if pid == 0 {
        return Err(denied());
    }
    #[cfg(target_os = "linux")]
    {
        let proc = PathBuf::from(format!("/proc/{pid}/exe"));
        let image = Handle::from_path(&proc)?;
        let exe = Executable::pin(&std::fs::read_link(proc)?)?;
        if image != exe.handle {
            return Err(denied());
        }
        Ok(exe)
    }
    #[cfg(not(target_os = "linux"))]
    {
        use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
        let (pid, own) = (Pid::from_u32(pid), Pid::from_u32(std::process::id()));
        let mut system = System::new();
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid, own]),
            true,
            ProcessRefreshKind::nothing()
                .with_exe(UpdateKind::Always)
                .with_user(UpdateKind::Always),
        );
        let p = system.process(pid).ok_or_else(denied)?;
        if p.user_id().ok_or_else(denied)?
            != system
                .process(own)
                .and_then(|p| p.user_id())
                .ok_or_else(denied)?
        {
            return Err(denied());
        }
        Executable::pin(p.exe().ok_or_else(denied)?)
    }
}

#[test]
fn windows_pipe_name_is_scoped_to_the_home() {
    let first = pipe_name(Path::new("one"));
    assert_eq!(first, pipe_name(Path::new("one")));
    assert_ne!(first, pipe_name(Path::new("two")));
    let hex = first.strip_prefix("pyle-v1-").unwrap();
    assert_eq!(hex.len(), 64);
    assert!(hex.bytes().all(|c| c.is_ascii_hexdigit()));
}
