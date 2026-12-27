//! Staging and atomic switching of complete profile generations.
//!
//! Every file of a login (key, certificate, CA, optional server CA and refresh
//! token) is written into `generations/<id>/` first, then made active by a
//! single atomic replacement of `profile.json`. An interrupted or concurrent
//! login never leaves pieces of different generations mixed together.

use std::fs;
use std::path::Path;

use super::atomic::{create_private_dir, random_hex, sync_dir, write_atomic};
use super::home::{KEYRING_SERVICE, ProfileDir};
use super::profile::{Profile, TokenStore, TokenStorePreference};
use crate::error::{Result, fail};

/// Everything that belongs to one profile generation.
pub struct NewGeneration<'a> {
    pub key_pem: &'a str,
    pub cert_pem: &'a str,
    pub ca_pem: &'a str,
    pub server_ca_pem: Option<&'a str>,
    pub refresh_token: Option<&'a str>,
    pub token_preference: TokenStorePreference,
}

impl ProfileDir {
    /// Stages a complete generation, switches `profile.json` atomically to it,
    /// and cleans up the previous generation only after the switch succeeds.
    pub fn commit_generation(
        &self,
        profile: &mut Profile,
        previous: Option<&Profile>,
        input: NewGeneration<'_>,
    ) -> Result<()> {
        crate::enterprise::policy()?.check(
            profile.key_store,
            input.token_preference == TokenStorePreference::File,
        )?;
        let gen_id = random_hex(8)?;
        let gen_dir = self.generation_dir(&gen_id);
        let io = |e: std::io::Error| fail(format!("{}: {e}", gen_dir.display()));
        create_private_dir(&self.dir).map_err(io)?;
        create_private_dir(&self.generations_dir()).map_err(io)?;
        create_private_dir(&gen_dir).map_err(io)?;

        let mut staged_keyring_account: Option<String> = None;
        let result = (|| -> Result<(TokenStore, Option<String>)> {
            if profile.key_store == super::KeyStore::File {
                if input.key_pem.is_empty() {
                    return Err(fail("missing file key"));
                }
                write_atomic(&gen_dir.join("key.pem"), input.key_pem.as_bytes(), true)?;
            } else if !input.key_pem.is_empty() {
                return Err(fail("protected profiles cannot store private key material"));
            }
            write_atomic(&gen_dir.join("cert.pem"), input.cert_pem.as_bytes(), false)?;
            write_atomic(&gen_dir.join("ca.pem"), input.ca_pem.as_bytes(), false)?;
            if let Some(ca) = input.server_ca_pem {
                write_atomic(&gen_dir.join("server-ca.pem"), ca.as_bytes(), false)?;
            }
            for (p, e) in &profile.endpoints {
                if let Some(ca) = &e.ca {
                    write_atomic(&gen_dir.join(format!("{p:?}-ca.pem")), ca.as_bytes(), false)?;
                }
            }
            let (token_store, token_key) = match input.refresh_token {
                Some(token) => self.stage_refresh_token(
                    &gen_dir,
                    profile.bound_account(&self.name, &gen_id),
                    token,
                    input.token_preference,
                    &mut staged_keyring_account,
                )?,
                None => (TokenStore::File, None),
            };
            sync_dir(&gen_dir).map_err(io)?;
            profile.generation = Some(gen_id.clone());
            profile.token_store = token_store;
            profile.token_key = token_key.clone();
            self.save(profile)?;
            Ok((token_store, token_key))
        })();

        if let Err(err) = result {
            if let Some(account) = staged_keyring_account {
                delete_keyring_account(&account);
            }
            let _ = fs::remove_dir_all(&gen_dir);
            return Err(err);
        }

        // Only remove the generation this commit replaced; leave any sibling
        // directory that a concurrent login may be staging.
        if let Some(prev) = previous {
            self.cleanup_replaced(prev, profile);
        }
        Ok(())
    }

    fn stage_refresh_token(
        &self,
        gen_dir: &Path,
        account: String,
        token: &str,
        preference: TokenStorePreference,
        staged_keyring_account: &mut Option<String>,
    ) -> Result<(TokenStore, Option<String>)> {
        if preference != TokenStorePreference::File {
            match crate::keyring::entry(KEYRING_SERVICE, &account)
                .and_then(|entry| entry.set_password(token))
            {
                Ok(()) => {
                    *staged_keyring_account = Some(account.clone());
                    return Ok((TokenStore::Keyring, Some(account)));
                }
                Err(_) => {
                    return Err(fail(
                        "the system keyring refused the token. No file fallback was used",
                    ));
                }
            }
        }
        write_atomic(&gen_dir.join("refresh_token"), token.as_bytes(), true)?;
        Ok((TokenStore::File, None))
    }

    fn cleanup_replaced(&self, previous: &Profile, active: &Profile) {
        if previous.token_store == TokenStore::Keyring {
            let prev_account = previous.keyring_account(&self.name);
            let active_account = (active.token_store == TokenStore::Keyring)
                .then(|| active.keyring_account(&self.name));
            if active_account != Some(prev_account) {
                delete_keyring_account(prev_account);
            }
        }
        match &previous.generation {
            Some(prev_gen) if active.generation.as_deref() != Some(prev_gen.as_str()) => {
                let _ = fs::remove_dir_all(self.generation_dir(prev_gen));
            }
            None => {
                // Migrated from legacy flat layout: drop obsolete root files.
                for name in [
                    "key.pem",
                    "cert.pem",
                    "ca.pem",
                    "server-ca.pem",
                    "refresh_token",
                ] {
                    let _ = fs::remove_file(self.dir.join(name));
                }
            }
            _ => {}
        }
    }
}

pub(super) fn delete_keyring_account(account: &str) {
    if let Ok(entry) = crate::keyring::entry(KEYRING_SERVICE, account) {
        let _ = entry.delete_credential();
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use pyle_common::Identity;

    use super::*;
    use crate::store::Home;

    fn sample_profile(serial: &str) -> Profile {
        Profile {
            server: "https://pyle.example.com".into(),
            issuer: "https://idp.example.com".into(),
            client_id: "pyle-cli".into(),
            token_endpoint: "https://idp.example.com/token".into(),
            revocation_endpoint: None,
            identity: Identity::of("sub-alice", "alice", ["readers"]),
            serial: serial.into(),
            not_after: 4_000_000_000,
            token_store: TokenStore::File,
            pg: None,
            endpoints: Default::default(),
            databases: vec![],
            generation: None,
            key_store: Default::default(),
            token_key: None,
        }
    }

    fn temp_home(tag: &str) -> (PathBuf, Home) {
        let root = std::env::temp_dir().join(format!("pyle-gen-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = Home::from_root(root.clone());
        (root, home)
    }

    #[test]
    fn protected_generation_rejects_export_and_binds_the_keyring_destination() {
        let (root, home) = temp_home("protected");
        let dir = home.profile("local");
        let mut profile = sample_profile("test");
        profile.key_store = crate::store::KeyStore::Memory;
        let inputs = |key_pem| NewGeneration {
            key_pem,
            cert_pem: "cert",
            ca_pem: "ca",
            server_ca_pem: None,
            refresh_token: None,
            token_preference: TokenStorePreference::Keyring,
        };
        assert!(
            dir.commit_generation(&mut profile, None, inputs("forbidden"))
                .is_err()
        );
        assert!(dir.load().unwrap().is_none());
        dir.commit_generation(&mut profile, None, inputs(""))
            .unwrap();
        assert!(!dir.key_path(&profile).exists());
        profile.token_key =
            Some(profile.bound_account("local", profile.generation.as_deref().unwrap()));
        profile.token_store = TokenStore::Keyring;
        dir.save(&profile).unwrap();
        assert!(dir.load().unwrap().is_some());
        profile.token_endpoint.push_str("/changed");
        dir.save(&profile).unwrap();
        assert!(dir.load().is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    #[ignore = "requires a working OS keyring. Uses only a random disposable account"]
    fn keyring_round_trip_and_logout() {
        let (root, home) = temp_home("keyring");
        let dir = home.profile("test");
        let mut profile = sample_profile("test");
        profile.key_store = crate::store::KeyStore::Memory;
        dir.commit_generation(
            &mut profile,
            None,
            NewGeneration {
                key_pem: "",
                cert_pem: "cert",
                ca_pem: "ca",
                server_ca_pem: None,
                refresh_token: Some("synthetic"),
                token_preference: TokenStorePreference::Auto,
            },
        )
        .unwrap();
        let reread = dir.load().unwrap().unwrap();
        let first = dir.load_refresh_token(&reread);
        let rotated = dir.save_refresh_token(&reread, "rotated", TokenStorePreference::Keyring);
        let second = dir.load_refresh_token(&reread);
        let files = fs::read_dir(dir.generation_dir(reread.generation.as_deref().unwrap()))
            .unwrap()
            .count();
        dir.delete(Some(&reread)).unwrap();
        assert_eq!(files, 2);
        assert_eq!(first.as_ref().map(|t| t.expose()), Some("synthetic"));
        assert_eq!(rotated.unwrap(), TokenStore::Keyring);
        assert_eq!(second.as_ref().map(|t| t.expose()), Some("rotated"));
        assert!(dir.load_refresh_token(&reread).is_none());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn logout_removes_only_the_selected_profile_even_without_revocation_endpoint() {
        let (root, home) = temp_home("logout");
        for name in ["current", "second"] {
            home.profile(name)
                .commit_generation(
                    &mut sample_profile(name),
                    None,
                    NewGeneration {
                        key_pem: "key",
                        cert_pem: "cert",
                        ca_pem: "ca",
                        server_ca_pem: None,
                        refresh_token: Some("token"),
                        token_preference: TokenStorePreference::File,
                    },
                )
                .unwrap();
        }
        home.set_current("current").unwrap();
        assert!(crate::logout_profile(&home, "../current").is_err());
        let result = crate::logout_profile(&home, "second").unwrap().unwrap();
        assert!(result.revocation_error.is_some());
        assert_eq!(home.current().as_deref(), Some("current"));
        assert!(!home.profile("second").dir.exists());
        assert!(crate::logout_profile(&home, "second").unwrap().is_none());
        crate::logout_profile(&home, "current").unwrap().unwrap();
        assert!(home.current().is_none());
        assert!(home.profiles().is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn failed_commit_preserves_previous_generation_intact() {
        let (root, home) = temp_home("rollback");
        let dir = home.profile("prod");

        let mut first = sample_profile("ser-1");
        dir.commit_generation(
            &mut first,
            None,
            NewGeneration {
                key_pem: "key-1",
                cert_pem: "cert-1",
                ca_pem: "ca-1",
                server_ca_pem: Some("srv-ca-1"),
                refresh_token: Some("tok-1"),
                token_preference: TokenStorePreference::File,
            },
        )
        .unwrap();
        let first_gen = first.generation.clone().unwrap();

        // Force a failure before profile.json is replaced by making `generations`
        // read-only or by blocking a file? Use a failing token write via an
        // unwritable target: simulate failure by making profile.json a directory.
        let mut second = sample_profile("ser-2");
        let blocker = dir.dir.join("profile.json");
        let saved_profile_json = fs::read(&blocker).unwrap();
        fs::remove_file(&blocker).unwrap();
        fs::create_dir(&blocker).unwrap();
        let err = dir.commit_generation(
            &mut second,
            Some(&first),
            NewGeneration {
                key_pem: "key-2",
                cert_pem: "cert-2",
                ca_pem: "ca-2",
                server_ca_pem: None,
                refresh_token: Some("tok-2"),
                token_preference: TokenStorePreference::File,
            },
        );
        assert!(err.is_err());
        fs::remove_dir(&blocker).unwrap();
        fs::write(&blocker, saved_profile_json).unwrap();

        // Only the first generation remains, completely untouched.
        let loaded = dir.load().unwrap().unwrap();
        assert_eq!(loaded.serial, "ser-1");
        assert_eq!(loaded.generation.as_deref(), Some(first_gen.as_str()));
        assert_eq!(fs::read_to_string(dir.key_path(&loaded)).unwrap(), "key-1");
        assert_eq!(
            fs::read_to_string(dir.cert_path(&loaded)).unwrap(),
            "cert-1"
        );
        assert_eq!(
            dir.load_refresh_token(&loaded).as_ref().map(|t| t.expose()),
            Some("tok-1")
        );
        let gen_entries: Vec<_> = fs::read_dir(dir.generations_dir())
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(gen_entries.len(), 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn concurrent_commits_never_mix_pieces_of_different_generations() {
        let (root, home) = temp_home("concurrent");
        let home = Arc::new(home);
        let mut handles = Vec::new();
        for i in 0..8 {
            let home = Arc::clone(&home);
            handles.push(std::thread::spawn(move || {
                let dir = home.profile("shared");
                let tag = format!("g{i}");
                let mut profile = sample_profile(&tag);
                dir.commit_generation(
                    &mut profile,
                    None,
                    NewGeneration {
                        key_pem: &format!("key-{tag}"),
                        cert_pem: &format!("cert-{tag}"),
                        ca_pem: &format!("ca-{tag}"),
                        server_ca_pem: Some(&format!("srv-{tag}")),
                        refresh_token: Some(&format!("tok-{tag}")),
                        token_preference: TokenStorePreference::File,
                    },
                )
                .unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let dir = home.profile("shared");
        let active = dir.load().unwrap().unwrap();
        let tag = &active.serial;
        assert_eq!(
            fs::read_to_string(dir.key_path(&active)).unwrap(),
            format!("key-{tag}")
        );
        assert_eq!(
            fs::read_to_string(dir.cert_path(&active)).unwrap(),
            format!("cert-{tag}")
        );
        assert_eq!(
            fs::read_to_string(dir.ca_path(&active)).unwrap(),
            format!("ca-{tag}")
        );
        assert_eq!(
            fs::read_to_string(dir.server_ca_path(&active).unwrap()).unwrap(),
            format!("srv-{tag}")
        );
        assert_eq!(
            dir.load_refresh_token(&active).as_ref().map(|t| t.expose()),
            Some(format!("tok-{tag}").as_str())
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn legacy_flat_profile_loads_and_migrates_cleanly() {
        let (root, home) = temp_home("legacy");
        let dir = home.profile("legacy");
        let legacy = sample_profile("ser-legacy");
        dir.save(&legacy).unwrap();
        write_atomic(&dir.dir.join("key.pem"), b"legacy-key", true).unwrap();
        write_atomic(&dir.dir.join("cert.pem"), b"legacy-cert", false).unwrap();
        write_atomic(&dir.dir.join("refresh_token"), b"legacy-tok", true).unwrap();

        let loaded = dir.load().unwrap().unwrap();
        assert_eq!(loaded.generation, None);
        assert_eq!(
            fs::read_to_string(dir.key_path(&loaded)).unwrap(),
            "legacy-key"
        );
        assert_eq!(
            dir.load_refresh_token(&loaded).as_ref().map(|t| t.expose()),
            Some("legacy-tok")
        );

        let mut upgraded = sample_profile("ser-new");
        dir.commit_generation(
            &mut upgraded,
            Some(&loaded),
            NewGeneration {
                key_pem: "new-key",
                cert_pem: "new-cert",
                ca_pem: "new-ca",
                server_ca_pem: None,
                refresh_token: Some("new-tok"),
                token_preference: TokenStorePreference::File,
            },
        )
        .unwrap();
        assert!(upgraded.generation.is_some());
        assert!(!dir.dir.join("key.pem").exists());
        assert_eq!(
            fs::read_to_string(dir.key_path(&upgraded)).unwrap(),
            "new-key"
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
