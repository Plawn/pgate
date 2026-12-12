//! TPM 2.0 through tpm2-tools and the kernel resource manager. The context
//! blob is TPM-wrapped. Its authorization travels only over a private pipe.
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
    sync::Mutex,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

pub(super) struct Key {
    pub public: Vec<u8>,
    handle: Mutex<Handle>,
}
struct Handle {
    dir: TempDir,
    tcti: &'static str,
    authorization: Zeroizing<[u8; 32]>,
}
impl Handle {
    fn invoke(&self, tool: &str, args: &[&str]) -> io::Result<()> {
        // Never allow an inherited TCTI configuration to redirect the TPM.
        let mut cmd = Command::new(tool);
        cmd.env_clear()
            .current_dir(self.dir.path())
            .args(["-T", self.tcti, "-Q"])
            .args(args)
            .args(["-p", "file:-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = cmd.spawn()?;
        let sent = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing TPM pipe"))?
            .write_all(&*self.authorization);
        let status = child.wait()?;
        sent?;
        if !status.success() {
            return Err(io::Error::other(
                "TPM operation failed. Check tpm2-tools and /dev/tpmrm0 access",
            ));
        }
        Ok(())
    }
}
impl Key {
    pub fn create() -> io::Result<Self> {
        Self::open("device:/dev/tpmrm0")
    }
    #[cfg(test)]
    pub(super) fn simulated() -> io::Result<Self> {
        Self::open("swtpm:host=127.0.0.1,port=2321")
    }
    fn open(tcti: &'static str) -> io::Result<Self> {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/dev/shm")?;
        let mut authorization = Zeroizing::new([0; 32]);
        // tpm2-tools reads file:- as a string. Avoid embedded NUL or newline.
        authorization.copy_from_slice(
            crate::oidc::random_token(24)
                .map_err(io::Error::other)?
                .as_bytes(),
        );
        let handle = Handle {
            dir,
            authorization,
            tcti,
        };
        // TPMU_PUBLIC_ID in the native format used by tpm2_createprimary -u.
        let mut unique = Zeroizing::new([[0u8; 34]; 2]);
        for coord in unique.iter_mut() {
            coord[..2].copy_from_slice(&32u16.to_ne_bytes());
            getrandom::fill(&mut coord[2..])
                .map_err(|_| io::Error::other("random source unavailable"))?;
        }
        let path = handle.dir.path();
        fs::write(path.join("unique"), unique.as_flattened())?;
        handle.invoke(
            "/usr/bin/tpm2_createprimary",
            &[
                "-C",
                if cfg!(test) || std::env::var_os("PGATE_TPM_AK").is_some() {
                    "o"
                } else {
                    "n"
                },
                "-d",
                "creation.hash",
                "-t",
                "creation.ticket",
                "-G",
                "ecc256:ecdsa-sha256",
                "-a",
                "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign|noda",
                "-c",
                "signing.ctx",
                "-u",
                "unique",
                "-f",
                "der",
                "-o",
                "public.der",
            ],
        )?;
        fs::remove_file(path.join("unique"))?;
        let der = fs::read(path.join("public.der"))?;
        if der.len() != 91 || der[26] != 4 {
            return Err(io::Error::other("unexpected TPM P-256 public key"));
        }
        Ok(Self {
            public: der[26..].to_vec(),
            handle: Mutex::new(handle),
        })
    }
    pub fn attest(&self, ak: &str, nonce: &[u8; 32]) -> io::Result<pgate_common::api::TpmProof> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let h = self
            .handle
            .lock()
            .map_err(|_| io::Error::other("TPM unavailable"))?;
        let path = h.dir.path();
        fs::write(path.join("nonce"), nonce)?;
        let status = Command::new("/usr/bin/tpm2_certifycreation")
            .env_clear()
            .current_dir(path)
            .args([
                "-T",
                h.tcti,
                "-Q",
                "-C",
                ak,
                "-c",
                "signing.ctx",
                "-d",
                "creation.hash",
                "-t",
                "creation.ticket",
                "-q",
                "nonce",
                "-g",
                "sha256",
                "-s",
                "ecdsa",
                "-o",
                "signature",
                "--attestation=claim",
                "-f",
                "plain",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(io::Error::other(
                "cannot certify key with the configured AK",
            ));
        }
        Ok(pgate_common::api::TpmProof {
            attestation: STANDARD.encode(fs::read(path.join("claim"))?),
            signature: STANDARD.encode(fs::read(path.join("signature"))?),
        })
    }
    pub fn sign(&self, message: &[u8]) -> io::Result<Vec<u8>> {
        let h = self
            .handle
            .lock()
            .map_err(|_| io::Error::other("TPM unavailable"))?;
        let path = h.dir.path();
        fs::write(path.join("digest"), Sha256::digest(message))?;
        h.invoke(
            "/usr/bin/tpm2_sign",
            &[
                "-c",
                "signing.ctx",
                "-g",
                "sha256",
                "-s",
                "ecdsa",
                "-f",
                "plain",
                "-o",
                "signed",
                "-d",
                "digest",
            ],
        )?;
        let signed = fs::read(path.join("signed"))?;
        fs::remove_file(path.join("signed"))?;
        Ok(signed)
    }
}
