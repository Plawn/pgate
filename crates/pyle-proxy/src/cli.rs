//! Command line of `pyled`: without a subcommand it serves; `ca init`
//! creates the user CA and exits; `health` asks a running `pyled` how it is
//! (the health check of a container that has neither shell nor curl).

use secrecy::ExposeSecret;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, Subcommand};
use pyle_ca::{CertificateAuthority, SshCertificateAuthority};

#[derive(Parser)]
#[command(
    name = "pyled",
    version,
    about = "PostgreSQL access proxy and control API"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the proxy and the control API (default).
    Serve,
    /// Connect one private PostgreSQL target to a dedicated gateway listener.
    Worker { config: PathBuf },
    /// Manage the internal CA that signs user certificates.
    Ca {
        #[command(subcommand)]
        command: CaCommand,
    },
    /// Exit 0 when the `pyled` of this machine answers on `/health`.
    Health {
        /// Port of the control API; `R2E_SERVER_PORT` when it is set.
        #[arg(long)]
        port: Option<u16>,
    },
}

#[derive(Subcommand)]
enum CaCommand {
    /// Generate a new user CA (ECDSA P-256). Never overwrites a file.
    Init {
        /// Where to write the CA certificate (PEM, public).
        #[arg(long)]
        cert: PathBuf,
        /// Where to write the CA private key (PEM, created with mode 0600).
        #[arg(long)]
        key: PathBuf,
        /// Common name of the CA.
        #[arg(long, default_value = "pyle user CA")]
        common_name: String,
        /// Validity of the CA certificate, in days.
        #[arg(long, default_value_t = 3650, value_parser = clap::value_parser!(u32).range(1..))]
        validity_days: u32,
        /// Exit 0 without writing when both files are already there: what a
        /// job run at every start asks for.
        #[arg(long)]
        if_missing: bool,
    },
    /// Generate an Ed25519 OpenSSH CA or bastion host keypair. Never overwrites a file.
    InitSsh {
        /// Where to write the OpenSSH public key (mode 0644).
        #[arg(long)]
        pub_key: PathBuf,
        /// Where to write the OpenSSH private key (mode 0600).
        #[arg(long)]
        key: PathBuf,
        /// Key comment embedded in the OpenSSH keypair.
        #[arg(long, default_value = "pyle ssh CA")]
        comment: String,
        /// Exit 0 without writing when both files already exist.
        #[arg(long)]
        if_missing: bool,
    },
}

/// Parses the command line. Returns when `pyled` should serve; runs an
/// administration command and exits the process otherwise.
pub async fn dispatch() {
    match Cli::parse().command {
        None | Some(Command::Serve) => {}
        Some(Command::Worker { config }) => {
            if let Err(error) = crate::pg::upstream::worker::run(&config).await {
                eprintln!("worker failed: {error}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }
        Some(Command::Health { port }) => {
            let port = port
                .or_else(|| std::env::var("R2E_SERVER_PORT").ok()?.parse().ok())
                .unwrap_or(8080);
            match health(port) {
                Ok(()) => std::process::exit(0),
                Err(message) => {
                    eprintln!("unhealthy: {message}");
                    std::process::exit(1);
                }
            }
        }
        Some(Command::Ca {
            command:
                CaCommand::Init {
                    cert,
                    key,
                    common_name,
                    validity_days,
                    if_missing,
                },
        }) => {
            if if_missing && cert.exists() && key.exists() {
                println!("CA already there: {}", cert.display());
                std::process::exit(0);
            }
            match ca_init(&cert, &key, &common_name, validity_days) {
                Ok(()) => {
                    println!("CA certificate: {}", cert.display());
                    println!("CA private key: {} (keep it secret)", key.display());
                    std::process::exit(0);
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    std::process::exit(1);
                }
            }
        }
        Some(Command::Ca {
            command:
                CaCommand::InitSsh {
                    pub_key,
                    key,
                    comment,
                    if_missing,
                },
        }) => {
            if if_missing && pub_key.exists() && key.exists() {
                println!("SSH keypair already there: {}", pub_key.display());
                std::process::exit(0);
            }
            match ssh_ca_init(&pub_key, &key, &comment) {
                Ok(()) => {
                    println!("SSH public key: {}", pub_key.display());
                    println!("SSH private key: {} (keep it secret)", key.display());
                    std::process::exit(0);
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    std::process::exit(1);
                }
            }
        }
    }
}

/// One `GET /health` on the loopback, by hand: the answer is a status line.
fn health(port: u16) -> Result<(), String> {
    const TIMEOUT: Duration = Duration::from_secs(3);
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&address, TIMEOUT).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(TIMEOUT)))
        .and_then(|()| stream.write_all(b"GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n"))
        .map_err(|e| e.to_string())?;
    let mut status = [0u8; 12];
    stream.read_exact(&mut status).map_err(|e| e.to_string())?;
    let status = String::from_utf8_lossy(&status);
    match status.strip_prefix("HTTP/1.") {
        Some(rest) if rest.get(2..) == Some("200") => Ok(()),
        _ => Err(format!("answered \"{status}\"")),
    }
}

fn ca_init(cert: &Path, key: &Path, common_name: &str, validity_days: u32) -> Result<(), String> {
    for path in [cert, key] {
        if path.exists() {
            return Err(format!(
                "{} already exists, refusing to overwrite",
                path.display()
            ));
        }
    }
    let validity = Duration::from_secs(u64::from(validity_days) * 24 * 3600);
    let ca = CertificateAuthority::generate(common_name, validity).map_err(|e| e.to_string())?;

    write_new(key, ca.key_pem.expose_secret().as_bytes(), 0o600)?;
    if let Err(e) = write_new(cert, ca.cert_pem.as_bytes(), 0o644) {
        // Do not leave a key without its certificate behind.
        let _ = std::fs::remove_file(key);
        return Err(e);
    }
    Ok(())
}

fn ssh_ca_init(pub_key: &Path, key: &Path, comment: &str) -> Result<(), String> {
    for path in [pub_key, key] {
        if path.exists() {
            return Err(format!(
                "{} already exists, refusing to overwrite",
                path.display()
            ));
        }
    }
    let generated = SshCertificateAuthority::generate(comment).map_err(|e| e.to_string())?;
    write_new(
        key,
        generated.private_key_openssh.expose_secret().as_bytes(),
        0o600,
    )?;
    let mut pub_line = generated.public_key_openssh;
    pub_line.push('\n');
    if let Err(e) = write_new(pub_key, pub_line.as_bytes(), 0o644) {
        let _ = std::fs::remove_file(key);
        return Err(e);
    }
    Ok(())
}

/// Creates `path` (failing if it exists) with `mode` from the start, so the
/// key is never readable by others, even briefly.
fn write_new(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    options
        .open(path)
        .and_then(|mut file| file.write_all(content))
        .map_err(|e| format!("{}: {e}", path.display()))
}
