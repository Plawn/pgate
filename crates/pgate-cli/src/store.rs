//! What `pgate` keeps on disk: one directory per profile under `~/.pgate`.
//!
//! ```text
//! ~/.pgate/
//!   current                    name of the profile used by default
//!   profiles/<name>/
//!     profile.json             server, identity, certificate expiry
//!     key.pem                  private key (0600), never leaves this machine
//!     cert.pem                 short-lived client certificate
//!     ca.pem                   CA that signed it
//!     server-ca.pem            CA of the server's PostgreSQL port, when the
//!                              server hands one out
//!     refresh_token            0600, only when no system keyring is used
//! ```

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use pgate_common::Identity;
use serde::{Deserialize, Serialize};

use crate::error::{Result, fail};

const KEYRING_SERVICE: &str = "pgate";

/// Where the refresh token of a profile lives.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TokenStore {
    Keyring,
    File,
}

/// `PGATE_TOKEN_STORE`: `auto` (keyring when it works, else a 0600 file),
/// `keyring` or `file`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenStorePreference {
    Auto,
    Keyring,
    File,
}

impl TokenStorePreference {
    pub fn from_env() -> Result<Self> {
        match std::env::var("PGATE_TOKEN_STORE").as_deref() {
            Err(_) | Ok("") | Ok("auto") => Ok(Self::Auto),
            Ok("keyring") => Ok(Self::Keyring),
            Ok("file") => Ok(Self::File),
            Ok(other) => Err(fail(format!(
                "PGATE_TOKEN_STORE must be auto, keyring or file (got `{other}`)"
            ))),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Profile {
    /// Base URL of the pgated control API.
    pub server: String,
    pub issuer: String,
    pub client_id: String,
    pub token_endpoint: String,
    pub revocation_endpoint: Option<String>,
    /// Identity carried by the current certificate.
    pub identity: Identity,
    pub serial: String,
    /// End of validity of the certificate, seconds since the Unix epoch.
    pub not_after: u64,
    pub token_store: TokenStore,
    /// Where the PostgreSQL port of the server is, as of the last login.
    #[serde(default)]
    pub pg: Option<PgEndpoint>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PgEndpoint {
    pub host: String,
    pub port: u16,
}

pub struct Home {
    root: PathBuf,
}

impl Home {
    /// `$PGATE_HOME`, or `~/.pgate`.
    pub fn locate() -> Result<Self> {
        let root = match std::env::var_os("PGATE_HOME") {
            Some(path) if !path.is_empty() => PathBuf::from(path),
            _ => std::env::home_dir()
                .ok_or_else(|| fail("cannot find your home directory; set PGATE_HOME"))?
                .join(".pgate"),
        };
        Ok(Self { root })
    }

    pub fn profile(&self, name: &str) -> ProfileDir {
        ProfileDir {
            name: name.to_owned(),
            dir: self.root.join("profiles").join(name),
        }
    }

    /// The profile used when `--profile` is not given.
    pub fn current(&self) -> Option<String> {
        let name = fs::read_to_string(self.root.join("current")).ok()?;
        let name = name.trim();
        (!name.is_empty() && is_valid_profile_name(name)).then(|| name.to_owned())
    }

    pub fn set_current(&self, name: &str) -> Result<()> {
        write_atomic(&self.root.join("current"), name.as_bytes(), false)
    }

    pub fn clear_current(&self) {
        let _ = fs::remove_file(self.root.join("current"));
    }

    /// Names of the profiles that hold a login, sorted.
    pub fn profiles(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.root.join("profiles"))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.path().join("profile.json").is_file())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        names.sort();
        names
    }
}

pub struct ProfileDir {
    pub name: String,
    dir: PathBuf,
}

impl ProfileDir {
    pub fn key_path(&self) -> PathBuf {
        self.dir.join("key.pem")
    }

    pub fn cert_path(&self) -> PathBuf {
        self.dir.join("cert.pem")
    }

    pub fn ca_path(&self) -> PathBuf {
        self.dir.join("ca.pem")
    }

    /// The CA the PostgreSQL port of the server is verified against; `None`
    /// when the server relies on the trust store of the machine.
    pub fn server_ca_path(&self) -> Option<PathBuf> {
        let path = self.dir.join("server-ca.pem");
        path.is_file().then_some(path)
    }

    pub fn save_server_ca(&self, ca_pem: Option<&str>) -> Result<()> {
        let path = self.dir.join("server-ca.pem");
        match ca_pem {
            Some(pem) => write_atomic(&path, pem.as_bytes(), false),
            None => match fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    Err(fail(format!("{}: {e}", path.display())))
                }
                _ => Ok(()),
            },
        }
    }

    fn token_path(&self) -> PathBuf {
        self.dir.join("refresh_token")
    }

    fn keyring_entry(&self) -> std::result::Result<keyring::Entry, keyring::Error> {
        keyring::Entry::new(KEYRING_SERVICE, &self.name)
    }

    /// `None` when nobody is logged in on this profile.
    pub fn load(&self) -> Result<Option<Profile>> {
        let path = self.dir.join("profile.json");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(fail(format!("{}: {e}", path.display()))),
        };
        serde_json::from_str(&text).map(Some).map_err(|e| {
            fail(format!(
                "{} is damaged ({e}); run `pgate login`",
                path.display()
            ))
        })
    }

    pub fn save(&self, profile: &Profile) -> Result<()> {
        let text = serde_json::to_vec_pretty(profile).map_err(|e| fail(e.to_string()))?;
        write_atomic(&self.dir.join("profile.json"), &text, false)
    }

    /// Stores key, certificate and CA of a fresh login.
    pub fn save_credentials(&self, key_pem: &str, cert_pem: &str, ca_pem: &str) -> Result<()> {
        write_atomic(&self.key_path(), key_pem.as_bytes(), true)?;
        write_atomic(&self.cert_path(), cert_pem.as_bytes(), false)?;
        write_atomic(&self.ca_path(), ca_pem.as_bytes(), false)
    }

    /// Stores the refresh token and says where it went.
    pub fn save_refresh_token(
        &self,
        token: &str,
        preference: TokenStorePreference,
    ) -> Result<TokenStore> {
        if preference != TokenStorePreference::File {
            match self
                .keyring_entry()
                .and_then(|entry| entry.set_password(token))
            {
                Ok(()) => {
                    let _ = fs::remove_file(self.token_path());
                    return Ok(TokenStore::Keyring);
                }
                Err(e) if preference == TokenStorePreference::Keyring => {
                    return Err(fail(format!("the system keyring refused the token: {e}")));
                }
                // No keyring on this machine (headless Linux…): use the file.
                Err(_) => {}
            }
        }
        write_atomic(&self.token_path(), token.as_bytes(), true)?;
        Ok(TokenStore::File)
    }

    pub fn load_refresh_token(&self, store: TokenStore) -> Option<String> {
        let token = match store {
            TokenStore::Keyring => self.keyring_entry().ok()?.get_password().ok()?,
            TokenStore::File => fs::read_to_string(self.token_path()).ok()?,
        };
        let token = token.trim();
        (!token.is_empty()).then(|| token.to_owned())
    }

    /// Drops the keyring entry of this profile, if any.
    pub fn forget_keyring_token(&self) {
        if let Ok(entry) = self.keyring_entry() {
            let _ = entry.delete_credential();
        }
    }

    /// Removes key, certificate, token and profile. Missing pieces are fine.
    pub fn delete(&self, store: Option<TokenStore>) -> Result<()> {
        if store == Some(TokenStore::Keyring) {
            self.forget_keyring_token();
        }
        match fs::remove_dir_all(&self.dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(fail(format!("{}: {e}", self.dir.display()))),
        }
    }
}

/// Profile names become directory names: keep them boring.
pub fn is_valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// The default profile of a server: its host, plus the port when one is
/// spelled out (`pgate.example.com`, `localhost-8080`).
pub fn profile_name_for(server: &url::Url) -> String {
    let host = server.host_str().unwrap_or("default");
    let name = match server.port() {
        Some(port) => format!("{host}-{port}"),
        None => host.to_owned(),
    };
    let name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    name.trim_start_matches('.').to_owned()
}

/// Writes through a temporary file and a rename, so a reader sees the old
/// content or the new one, never half of it. `private` files are created
/// `0600` from the start, inside a `0700` directory.
pub fn write_atomic(path: &Path, content: &[u8], private: bool) -> Result<()> {
    let io = |e: std::io::Error| fail(format!("{}: {e}", path.display()));
    let dir = path
        .parent()
        .ok_or_else(|| fail("path without a directory"))?;
    create_private_dir(dir).map_err(io)?;

    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|e| fail(format!("no random source: {e}")))?;
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let file_name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = dir.join(format!(".{file_name}.{suffix}.tmp"));

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private; // The user profile directory is already private there.

    let written = options
        .open(&tmp)
        .and_then(|mut file| {
            file.write_all(content)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, path));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written.map_err(io)
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names_come_from_the_server_url() {
        let name = |url: &str| profile_name_for(&url::Url::parse(url).unwrap());
        assert_eq!(name("https://pgate.example.com"), "pgate.example.com");
        assert_eq!(name("https://PGate.Example.com/"), "pgate.example.com");
        assert_eq!(name("http://localhost:8080"), "localhost-8080");
        assert_eq!(name("http://[::1]:8080"), "---1--8080");
        assert!(is_valid_profile_name(&name("http://[::1]:8080")));
    }

    #[test]
    fn profile_names_cannot_leave_the_profiles_directory() {
        for bad in ["", "..", ".hidden", "a/b", "a\\b", "a b"] {
            assert!(!is_valid_profile_name(bad), "{bad:?}");
        }
        assert!(is_valid_profile_name("prod_eu-1.example"));
    }

    #[test]
    fn atomic_writes_replace_and_protect() {
        let dir = std::env::temp_dir().join(format!("pgate-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("secret");

        write_atomic(&path, b"one", true).unwrap();
        write_atomic(&path, b"two", true).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "two");
        // No temporary file is left behind.
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
