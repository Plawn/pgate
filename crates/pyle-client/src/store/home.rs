//! The directories: `~/.pyle` and one profile under it.

use std::fs;
use std::path::PathBuf;

use super::atomic::write_atomic;
use super::generation::delete_keyring_account;
use super::names::is_valid_profile_name;
use super::profile::{Profile, TokenStore, TokenStorePreference, is_valid_generation_id};
use crate::error::{Result, fail};

pub(super) const KEYRING_SERVICE: &str = "pyle";

pub struct Home {
    root: PathBuf,
}

impl Home {
    pub fn from_root(root: PathBuf) -> Self {
        Self { root }
    }

    /// `$PYLE_HOME`, or `~/.pyle`.
    pub fn locate() -> Result<Self> {
        let root = match std::env::var_os("PYLE_HOME") {
            Some(path) if !path.is_empty() => PathBuf::from(path),
            _ => std::env::home_dir()
                .ok_or_else(|| fail("cannot find your home directory; set PYLE_HOME"))?
                .join(".pyle"),
        };
        Ok(Self { root })
    }

    pub(crate) fn root(&self) -> &std::path::Path {
        &self.root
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

#[derive(Clone)]
pub struct ProfileDir {
    pub name: String,
    pub(crate) dir: PathBuf,
}

impl ProfileDir {
    /// Serialize refresh token rotation across CLI and desktop processes.
    pub fn lock(&self) -> Result<fs::File> {
        let parent = self
            .dir
            .parent()
            .and_then(std::path::Path::parent)
            .ok_or_else(|| fail("invalid profile"))?;
        let io = |e: std::io::Error| fail(e.to_string());
        super::atomic::create_private_dir(parent).map_err(io)?;
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(parent.join(format!(".{}.lock", self.name)))
            .map_err(io)?;
        file.lock().map_err(io)?;
        Ok(file)
    }
    pub fn endpoint_ca(
        &self,
        profile: &Profile,
        protocol: pyle_common::Protocol,
    ) -> Option<PathBuf> {
        if protocol == pyle_common::Protocol::Postgres {
            return self.server_ca_path(profile);
        }
        let path = self
            .active_dir(profile)
            .join(format!("{protocol:?}-ca.pem"));
        path.is_file().then_some(path)
    }

    pub(super) fn generations_dir(&self) -> PathBuf {
        self.dir.join("generations")
    }

    pub(super) fn generation_dir(&self, id: &str) -> PathBuf {
        self.generations_dir().join(id)
    }

    fn active_dir(&self, profile: &Profile) -> PathBuf {
        match profile.generation.as_deref() {
            Some(gen_id) => self.generation_dir(gen_id),
            None => self.dir.clone(),
        }
    }

    pub fn root(&self) -> &std::path::Path {
        &self.dir
    }

    pub fn key_path(&self, profile: &Profile) -> PathBuf {
        self.active_dir(profile).join("key.pem")
    }

    pub fn cert_path(&self, profile: &Profile) -> PathBuf {
        self.active_dir(profile).join("cert.pem")
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn ca_path(&self, profile: &Profile) -> PathBuf {
        self.active_dir(profile).join("ca.pem")
    }

    /// The CA the PostgreSQL port of the server is verified against; `None`
    /// when the server relies on the trust store of the machine.
    pub fn server_ca_path(&self, profile: &Profile) -> Option<PathBuf> {
        let path = self.active_dir(profile).join("server-ca.pem");
        path.is_file().then_some(path)
    }

    pub fn save_server_ca(&self, profile: &Profile, ca_pem: Option<&str>) -> Result<()> {
        let path = self.active_dir(profile).join("server-ca.pem");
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

    fn token_path(&self, profile: &Profile) -> PathBuf {
        self.active_dir(profile).join("refresh_token")
    }

    fn keyring_entry(
        &self,
        profile: &Profile,
    ) -> std::result::Result<keyring_core::Entry, keyring_core::Error> {
        crate::keyring::entry(KEYRING_SERVICE, profile.keyring_account(&self.name))
    }

    /// `None` when nobody is logged in on this profile.
    pub fn load(&self) -> Result<Option<Profile>> {
        let path = self.dir.join("profile.json");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(fail(format!("{}: {e}", path.display()))),
        };
        let profile: Profile = serde_json::from_str(&text).map_err(|e| {
            fail(format!(
                "{} is damaged ({e}); run `pyle login`",
                path.display()
            ))
        })?;
        if let Some(gen_id) = &profile.generation
            && !is_valid_generation_id(gen_id)
        {
            return Err(fail(format!(
                "{} has an invalid generation `{gen_id}`; run `pyle login`",
                path.display()
            )));
        }
        if let Some(key) = profile.token_key.as_deref()
            && key.starts_with("v2:")
            && key
                != profile.bound_account(
                    &self.name,
                    profile.generation.as_deref().unwrap_or_default(),
                )
        {
            return Err(fail("this profile does not match the keyring account"));
        }
        Ok(Some(profile))
    }

    pub fn save(&self, profile: &Profile) -> Result<()> {
        let text = serde_json::to_vec_pretty(profile).map_err(|e| fail(e.to_string()))?;
        write_atomic(&self.dir.join("profile.json"), &text, false)
    }

    /// Updates the refresh token in place for the active generation (used on
    /// OIDC token rotation outside a full login).
    pub fn save_refresh_token(
        &self,
        profile: &Profile,
        token: &str,
        preference: TokenStorePreference,
    ) -> Result<TokenStore> {
        crate::enterprise::policy()?
            .check(profile.key_store, preference == TokenStorePreference::File)?;
        if preference != TokenStorePreference::File {
            match self
                .keyring_entry(profile)
                .and_then(|entry| entry.set_password(token))
            {
                Ok(()) => {
                    let _ = fs::remove_file(self.token_path(profile));
                    return Ok(TokenStore::Keyring);
                }
                Err(_) => {
                    return Err(fail(
                        "the system keyring refused the token. No file fallback was used",
                    ));
                }
            }
        }
        write_atomic(&self.token_path(profile), token.as_bytes(), true)?;
        Ok(TokenStore::File)
    }

    pub fn load_refresh_token(&self, profile: &Profile) -> Option<crate::oidc::Token> {
        crate::enterprise::policy()
            .ok()?
            .check(profile.key_store, profile.token_store == TokenStore::File)
            .ok()?;
        let token = match profile.token_store {
            TokenStore::Keyring => self.keyring_entry(profile).ok()?.get_password().ok()?,
            TokenStore::File => fs::read_to_string(self.token_path(profile)).ok()?,
        };
        let token = zeroize::Zeroizing::new(token);
        let token = token.trim();
        (!token.is_empty()).then(|| token.to_owned().into())
    }

    /// Removes key, certificate, token and profile. Missing pieces are fine.
    pub fn delete(&self, profile: Option<&Profile>) -> Result<()> {
        if let Some(profile) = profile
            && profile.token_store == TokenStore::Keyring
        {
            delete_keyring_account(profile.keyring_account(&self.name));
        }
        crate::agent::forget(self);
        match fs::remove_dir_all(&self.dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(fail(format!("{}: {e}", self.dir.display()))),
        }
    }
}
