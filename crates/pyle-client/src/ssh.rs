//! Client-side SSH bastion helpers: Ed25519 key generation, short-lived
//! OpenSSH certificate issuance (`POST /api/v1/ssh/certs`), `known_hosts`
//! management, and SSH host discovery (`GET /api/v1/ssh/hosts`).

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use pyle_common::ssh::{
    SshCertRequest, SshCertResponse, SshEndpointInfo, SshHostAccess, SshHostsResponse,
};
use ssh_key::{Certificate, LineEnding, PrivateKey};

use crate::error::{Result, fail, refused};
use crate::http::Http;
use crate::session;
use crate::store::{Profile, ProfileDir};

const RENEW_MARGIN_SECS: u64 = 300;

/// Local file paths of the user's SSH credentials inside a profile directory.
#[derive(Debug, Clone)]
pub struct SshCredentialPaths {
    pub key: PathBuf,
    pub pub_key: PathBuf,
    pub cert: PathBuf,
    pub known_hosts: PathBuf,
}

/// Resolved SSH bastion endpoint (`host`, `port`) and local credential paths.
#[derive(Debug, Clone)]
pub struct SshPrepared {
    pub bastion_host: String,
    pub bastion_port: u16,
    pub paths: SshCredentialPaths,
}

/// Lists all SSH hosts accessible to the logged-in user.
pub fn list_hosts(http: &Http, server: &str, access_token: &str) -> Result<Vec<SshHostAccess>> {
    let reply = http.get_auth(&format!("{server}/api/v1/ssh/hosts"), access_token)?;
    if !reply.is_success() {
        return Err(refused(&reply, "cannot list SSH hosts"));
    }
    let body: SshHostsResponse = reply.json("answer from pyled")?;
    Ok(body.hosts)
}

/// Ensures the profile has an Ed25519 SSH keypair, a valid short-lived OpenSSH
/// user certificate, and an up-to-date `known_hosts` file for the bastion.
pub fn prepare(http: &Http, dir: &ProfileDir, profile: &mut Profile) -> Result<SshPrepared> {
    let proxy = session::discover(http, &profile.server)?;
    let endpoint = proxy
        .ssh
        .ok_or_else(|| fail("SSH bastion is not enabled on this server"))?;
    let (bastion_host, bastion_port) = resolve_bastion(&profile.server, &endpoint)?;

    let paths = credential_paths(dir);
    let pub_key_line = ensure_keypair(&paths)?;

    if !cert_is_fresh(&paths.cert) {
        let access_token = session::access_token(http, dir, profile)?;
        let issued = request_cert(http, &profile.server, access_token.expose(), &pub_key_line)?;
        let mut line = issued.certificate;
        if !line.ends_with('\n') {
            line.push('\n');
        }
        write_file_mode(&paths.cert, line.as_bytes(), 0o600)?;
    }

    write_known_hosts(&paths.known_hosts, &bastion_host, bastion_port, &endpoint)?;

    Ok(SshPrepared {
        bastion_host,
        bastion_port,
        paths,
    })
}

fn credential_paths(dir: &ProfileDir) -> SshCredentialPaths {
    let base = dir.root();
    SshCredentialPaths {
        key: base.join("ssh_id_ed25519"),
        pub_key: base.join("ssh_id_ed25519.pub"),
        cert: base.join("ssh_id_ed25519-cert.pub"),
        known_hosts: base.join("ssh_known_hosts"),
    }
}

fn ensure_keypair(paths: &SshCredentialPaths) -> Result<String> {
    if paths.key.exists() && paths.pub_key.exists() {
        let pub_text = std::fs::read_to_string(&paths.pub_key)
            .map_err(|e| fail(format!("cannot read {}: {e}", paths.pub_key.display())))?;
        if !pub_text.trim().is_empty() {
            return Ok(pub_text.trim().to_owned());
        }
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| fail(format!("random source failed: {e}")))?;
    let private = PrivateKey::new(
        ssh_key::private::Ed25519Keypair::from_seed(&seed).into(),
        "pyle-ssh",
    )
    .map_err(|e| fail(format!("cannot generate SSH key: {e}")))?;
    let priv_str = private
        .to_openssh(LineEnding::LF)
        .map_err(|e| fail(format!("cannot encode SSH key: {e}")))?;
    let pub_str = private
        .public_key()
        .to_openssh()
        .map_err(|e| fail(format!("cannot encode SSH public key: {e}")))?;
    write_file_mode(&paths.key, priv_str.as_bytes(), 0o600)?;
    let mut pub_line = pub_str.clone();
    pub_line.push('\n');
    write_file_mode(&paths.pub_key, pub_line.as_bytes(), 0o644)?;
    Ok(pub_str)
}

fn cert_is_fresh(cert_path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(cert_path) else {
        return false;
    };
    let Ok(cert) = Certificate::from_openssh(raw.trim()) else {
        return false;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    cert.valid_before() > now.saturating_add(RENEW_MARGIN_SECS)
}

fn request_cert(
    http: &Http,
    server: &str,
    access_token: &str,
    public_key: &str,
) -> Result<SshCertResponse> {
    let body = SshCertRequest {
        device_capable: false,
        device: None,
        public_key: public_key.to_owned(),
        ttl_secs: None,
        attestation: None,
    };
    let reply = http.post_json(&format!("{server}/api/v1/ssh/certs"), access_token, &body)?;
    if !reply.is_success() {
        return Err(refused(&reply, "SSH certificate refused"));
    }
    reply.json("answer from pyled")
}

fn resolve_bastion(server: &str, endpoint: &SshEndpointInfo) -> Result<(String, u16)> {
    let host = match &endpoint.host {
        Some(h) if !h.trim().is_empty() => h.clone(),
        _ => {
            let parsed = url::Url::parse(server)
                .map_err(|e| fail(format!("invalid server URL `{server}`: {e}")))?;
            parsed
                .host_str()
                .ok_or_else(|| fail("server URL has no host"))?
                .to_owned()
        }
    };
    if endpoint.port == 0 {
        return Err(fail("server advertised SSH bastion port 0"));
    }
    Ok((host, endpoint.port))
}

fn write_known_hosts(path: &Path, host: &str, port: u16, endpoint: &SshEndpointInfo) -> Result<()> {
    let host_pattern = if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    };
    let mut lines = Vec::new();
    if let Some(ca) = &endpoint.host_ca {
        lines.push(format!("@cert-authority {host_pattern} {}", ca.trim()));
    }
    if let Some(key) = &endpoint.host_key {
        lines.push(format!("{host_pattern} {}", key.trim()));
    }
    let content = format!("{}\n", lines.join("\n"));
    write_file_mode(path, content.as_bytes(), 0o600)
}

fn write_file_mode(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| fail(format!("cannot create {}: {e}", parent.display())))?;
    }
    std::fs::write(path, data)
        .map_err(|e| fail(format!("cannot write {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| fail(format!("cannot chmod {}: {e}", path.display())))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}
