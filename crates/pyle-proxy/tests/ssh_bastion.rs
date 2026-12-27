//! Integration tests for the native SSH bastion (`russh` server + upstream
//! client with ephemeral OpenSSH certificates, strict host-key verification,
//! `direct-tcpip` port forwarding policy, and live revocation).

mod common;
use pyle_testkit::openssh;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use pyle_ca::{SshCertificateAuthority, SshTrustStore};
use pyle_common::{GroupName, HostName, Identity, OsUser};
use pyle_proxy::config::{
    PortForwardSettings, PyleSettings, SshHostSettings, SshPolicyRule, SshSettings,
    SshUpstreamCaSettings, SshUserCaSettings,
};
use pyle_proxy::locks::Locks;
use pyle_proxy::recording::Recordings;
use pyle_proxy::sessions::{CloseReason, Sessions};
use pyle_proxy::ssh::authorize::{SshContext, finish_session, wait_stop};
use pyle_proxy::ssh::server::BastionHandler;
use pyle_proxy::ssh::{SshCa, SshCatalog, SshPolicy};
use r2e::rt::CancelToken;
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::server::{self, Auth, ChannelOpenHandle, Config, Msg, Session};
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, Disconnect, MethodKind, MethodSet,
};
use ssh_key::{Certificate, PrivateKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Mock upstream target `sshd` that accepts ephemeral certificates signed by
/// `upstream_ca` for principal `"ubuntu"`, handles `exec`, and relays `direct-tcpip`.
struct MockTargetServer {
    upstream_ca_pubkey: ssh_key::PublicKey,
}

impl server::Handler for MockTargetServer {
    type Error = russh::Error;

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        cert: &Certificate,
    ) -> Result<Auth, Self::Error> {
        let trust = SshTrustStore::from_public_keys(vec![self.upstream_ca_pubkey.clone()]).unwrap();
        let fp = self
            .upstream_ca_pubkey
            .fingerprint(ssh_key::HashAlg::Sha256);
        let valid =
            cert.validate([fp].iter()).is_ok() && cert.valid_principals().iter().any(|p| p == user);
        let _ = trust;
        Ok(if valid { Auth::Accept } else { Auth::reject() })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"shell-ready".to_vec())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data);
        session.channel_success(channel)?;
        if cmd == "sleep" {
            // Stay open until revoked/disconnected.
            return Ok(());
        }
        let reply = format!("ran:{cmd}");
        session.data(channel, reply.into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Ok(mut tcp) =
            tokio::net::TcpStream::connect((host_to_connect, port_to_connect as u16)).await
        else {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        reply.accept().await;
        let id = channel.id();
        let handle = session.handle();
        let mut ch_stream = channel.into_stream();
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut ch_stream, &mut tcp).await;
            let _ = handle.close(id).await;
        });
        Ok(())
    }
}

struct TestClient;

impl russh::client::Handler for TestClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn gen_ed25519(comment: &str) -> PrivateKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    PrivateKey::new(
        ssh_key::private::Ed25519Keypair::from_seed(&seed).into(),
        comment,
    )
    .unwrap()
}

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = stream.write_all(&buf[..n]).await;
                }
            });
        }
    });
    addr
}

async fn spawn_mock_target(
    host_key: PrivateKey,
    upstream_ca_pub: ssh_key::PublicKey,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut methods = MethodSet::empty();
    methods.push(MethodKind::PublicKey);
    let mut cfg = Config::default();
    cfg.keys = vec![host_key];
    cfg.methods = methods;
    cfg.auth_rejection_time = Duration::from_millis(10);
    let cfg = Arc::new(cfg);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cfg = cfg.clone();
            let handler = MockTargetServer {
                upstream_ca_pubkey: upstream_ca_pub.clone(),
            };
            tokio::spawn(async move {
                if let Ok(sess) = server::run_stream(cfg, stream, handler).await {
                    let _ = sess.await;
                }
            });
        }
    });
    addr
}

async fn spawn_bastion(ctx: Arc<SshContext>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bastion_key = ctx.ca.get().unwrap().bastion_host_key.clone();
    let mut methods = MethodSet::empty();
    methods.push(MethodKind::PublicKey);
    let mut cfg = Config::default();
    cfg.keys = vec![bastion_key];
    cfg.methods = methods;
    cfg.auth_rejection_time = Duration::from_millis(10);
    let cfg = Arc::new(cfg);

    tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let ctx = ctx.clone();
            let cfg = cfg.clone();
            tokio::spawn(async move {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let handler = BastionHandler::new(ctx.clone(), peer, tx);
                let Ok(session) = server::run_stream(cfg, stream, handler).await else {
                    return;
                };
                let handle = session.handle();
                let mut task = tokio::spawn(session);
                let mut access = tokio::select! {
                    res = rx => match res {
                        Ok(a) => a,
                        Err(_) => return,
                    },
                    _ = &mut task => return,
                };
                let shutdown = CancelToken::new();
                let reason = tokio::select! {
                    _ = &mut task => "client_closed",
                    reason = wait_stop(&mut access.open, access.expires, &shutdown, Duration::from_secs(1)) => {
                        let _ = handle.disconnect(Disconnect::ByApplication, reason.to_owned(), "en".into()).await;
                        let _ = tokio::time::timeout(Duration::from_secs(2), &mut task).await;
                        reason
                    }
                };
                let rec = access.info.recorder.clone();
                drop(access.info);
                finish_session(&access.start, access.open, rec, reason).await;
            });
        }
    });
    addr
}

struct Fixture {
    _container: Option<openssh::Target>,
    archive: Option<Recordings>,
    bastion_addr: SocketAddr,
    echo_addr: SocketAddr,
    sessions: Sessions,
    alice_key: PrivateKey,
    alice_cert: Certificate,
    #[cfg(unix)]
    bastion_public: String,
}

async fn fixture() -> Fixture {
    with_target(false).await
}

async fn with_target(real: bool) -> Fixture {
    let user_ca_gen = SshCertificateAuthority::generate("user-ca").unwrap();
    let upstream_ca_gen = SshCertificateAuthority::generate("upstream-ca").unwrap();
    let bastion_key = gen_ed25519("bastion");
    let target_key = gen_ed25519("target");

    let upstream_ca_pub =
        ssh_key::PublicKey::from_openssh(&upstream_ca_gen.public_key_openssh).unwrap();
    let archive = real.then(|| {
        use aws_credential_types::Credentials;
        use pyle_proxy::{aws::AwsIdentity, config::RecordingSettings, recording::Archive};
        let settings = RecordingSettings {
            endpoint: Some("http://localhost:9002".into()),
            prefix: "tests/ssh/".into(),
            retention_days: std::num::NonZeroU32::new(1).unwrap(),
            ..Default::default()
        };
        let identity = AwsIdentity::new(
            Credentials::new("minioadmin", "minioadmin", None, None, "test"),
            None,
        );
        let bucket = Archive::new("pyle-recordings", &settings, &identity).unwrap();
        Recordings::new(bucket, &settings)
    });
    let (container, target_addr, host_key, echo_addr) = if real {
        let (target, addr, key) = openssh::Target::start(&upstream_ca_gen.public_key_openssh);
        (Some(target), addr, key, "127.0.0.1:23456".parse().unwrap())
    } else {
        let echo = spawn_echo_server().await;
        let addr = spawn_mock_target(target_key.clone(), upstream_ca_pub).await;
        (
            None,
            addr,
            target_key.public_key().to_openssh().unwrap(),
            echo,
        )
    };

    let mut hosts = BTreeMap::new();
    hosts.insert(
        HostName::of("web-01"),
        SshHostSettings {
            address: "127.0.0.1".into(),
            port: target_addr.port(),
            host_key: Some(host_key),
            host_principals: Vec::new(),
            logins: vec![OsUser::of("ubuntu")],
            port_forwarding: PortForwardSettings {
                allowed_targets: vec![format!("127.0.0.1:{}", echo_addr.port())],
            },
            connect_timeout_secs: 5,
            record_sessions: real,
            record_input: false,
            require_acr: Vec::new(),
            max_auth_age_secs: None,
        },
    );

    let mut settings = PyleSettings {
        ssh: SshSettings {
            enabled: true,
            user_ca: SshUserCaSettings {
                key: Some(user_ca_gen.private_key_openssh.clone()),
                trusted: Vec::new(),
                cert_ttl_secs: NonZeroU64::new(3600).unwrap(),
            },
            upstream_ca: SshUpstreamCaSettings {
                key: Some(upstream_ca_gen.private_key_openssh.clone()),
                cert_ttl_secs: NonZeroU64::new(60).unwrap(),
            },
            hosts,
            ..Default::default()
        },
        ..Default::default()
    };
    settings.ssh.listener.host_key = Some(
        bastion_key
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap()
            .to_string()
            .into(),
    );
    settings.policy.ssh_rules = vec![SshPolicyRule {
        group: GroupName::of("/ops"),
        host: HostName::of("web-01"),
        logins: vec![OsUser::of("ubuntu")],
        allow_port_forwarding: true,
    }];

    let ca = SshCa::load(&settings).unwrap();
    let catalog = SshCatalog::load(&settings, &ca).unwrap();
    let policy = SshPolicy::load(settings.policy.ssh_rules.clone(), Vec::new(), &catalog).unwrap();
    let sessions = Sessions::default();
    let ctx = Arc::new(SshContext {
        ca: ca.clone(),
        catalog,
        policy,
        locks: Locks::default(),
        sessions: sessions.clone(),
        recordings: archive.clone().unwrap_or_else(Recordings::none),
        proxy_protocol: false,
        handshake_timeout: Duration::from_secs(5),
        drain_timeout: Duration::from_secs(1),
    });

    let bastion_addr = spawn_bastion(ctx).await;

    // Issue a short-lived OpenSSH user cert for alice in group /ops.
    let alice_key = gen_ed25519("alice");
    let alice_id = Identity::of("sub-alice", "alice", ["/ops"]);
    let issued = ca
        .get()
        .unwrap()
        .user_ca
        .sign_user_key(
            &alice_key.public_key().to_openssh().unwrap(),
            &alice_id,
            Duration::from_secs(300),
        )
        .unwrap();
    let alice_cert = Certificate::from_openssh(&issued.certificate).unwrap();

    Fixture {
        _container: container,
        archive,
        bastion_addr,
        echo_addr,
        sessions,
        alice_key,
        alice_cert,
        #[cfg(unix)]
        bastion_public: bastion_key.public_key().to_openssh().unwrap(),
    }
}

async fn wait_closed(sessions: &Sessions) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !sessions.local().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("SSH session remained active");
}

#[tokio::test]
async fn ssh_bastion_exec_port_forwarding_and_live_revocation() {
    let Fixture {
        bastion_addr,
        echo_addr,
        sessions,
        alice_key,
        alice_cert,
        ..
    } = fixture().await;
    // 1. Authorized exec works end-to-end.
    let mut handle = russh::client::connect(
        Arc::new(russh::client::Config::default()),
        bastion_addr,
        TestClient,
    )
    .await
    .unwrap();
    let auth = handle
        .authenticate_openssh_cert(
            "ubuntu@web-01",
            PrivateKeyWithHashAlg::new(Arc::new(alice_key.clone()), None),
            alice_cert.clone(),
        )
        .await
        .unwrap();
    assert!(auth.success(), "expected auth success");

    let mut ch = handle.channel_open_session().await.unwrap();
    ch.exec(true, "hello-bastion").await.unwrap();
    let mut output = Vec::new();
    while let Some(msg) = ch.wait().await {
        if let ChannelMsg::Data { data } = msg {
            output.extend_from_slice(&data);
        }
    }
    assert_eq!(String::from_utf8_lossy(&output), "ran:hello-bastion");

    // 2. Port forwarding to allowlisted echo server succeeds.
    let pf_ch = handle
        .channel_open_direct_tcpip("127.0.0.1", u32::from(echo_addr.port()), "127.0.0.1", 55555)
        .await
        .unwrap();
    let mut pf_stream = pf_ch.into_stream();
    pf_stream.write_all(b"ping-bastion").await.unwrap();
    let mut echo_buf = [0u8; 12];
    pf_stream.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, b"ping-bastion");

    // 3. Port forwarding to a disallowed port is rejected by policy.
    let denied = handle
        .channel_open_direct_tcpip("127.0.0.1", 9999, "127.0.0.1", 55556)
        .await;
    assert!(denied.is_err(), "disallowed port forward must be rejected");

    // 4. Live revocation closes the active session immediately.
    let active = sessions.local();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].resource_kind, pyle_common::ResourceKind::Ssh);
    assert!(sessions.close(active[0].id.as_str(), CloseReason::Killed { author: None }));

    wait_closed(&sessions).await;

    // 5. Unauthorized login is rejected.
    let mut handle2 = russh::client::connect(
        Arc::new(russh::client::Config::default()),
        bastion_addr,
        TestClient,
    )
    .await
    .unwrap();
    let denied_auth = handle2
        .authenticate_openssh_cert(
            "root@web-01",
            PrivateKeyWithHashAlg::new(Arc::new(alice_key), None),
            alice_cert,
        )
        .await
        .unwrap();
    assert!(
        !denied_auth.success(),
        "unauthorized root login must be refused"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn openssh_certificate_shell_exec_and_revoked_forward() {
    check_openssh(false).await;
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires a disposable OpenSSH container and MinIO"]
async fn openssh_server_pty_recording_and_revocation() {
    check_openssh(true).await;
}

#[cfg(unix)]
async fn check_openssh(real: bool) {
    use std::{fs, process::Stdio};
    use tokio::{process::Command, time::timeout};
    let f = with_target(real).await;
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("id");
    f.alice_key
        .write_openssh_file(&key, ssh_key::LineEnding::LF)
        .unwrap();
    fs::write(
        dir.path().join("id-cert.pub"),
        f.alice_cert.to_openssh().unwrap(),
    )
    .unwrap();
    let known = dir.path().join("known_hosts");
    let port = f.bastion_addr.port();
    let write_host =
        |public: &str| fs::write(&known, format!("[127.0.0.1]:{port} {public}\n")).unwrap();
    let ssh = || {
        let mut cmd = Command::new("ssh");
        cmd.current_dir(dir.path())
            .kill_on_drop(true)
            .env_remove("SSH_AUTH_SOCK")
            .args([
                "-F",
                "/dev/null",
                "-T",
                "-i",
                "id",
                "-l",
                "ubuntu@web-01",
                "-oBatchMode=yes",
                "-oConnectTimeout=5",
                "-oIdentitiesOnly=yes",
                "-oStrictHostKeyChecking=yes",
                "-oUserKnownHostsFile=known_hosts",
                "-oGlobalKnownHostsFile=/dev/null",
                "-p",
                &port.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    };
    let limit = Duration::from_secs(10);
    write_host(&gen_ed25519("wrong").public_key().to_openssh().unwrap());
    let refused = timeout(limit, ssh().args(["127.0.0.1", "probe"]).output())
        .await
        .unwrap()
        .unwrap();
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    write_host(&f.bastion_public);
    if let Some(archive) = &f.archive {
        let mut exec = ssh();
        let cmd = exec.args(["127.0.0.1", "printf exec-ok"]).output();
        let result = timeout(limit, cmd).await.unwrap().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, b"exec-ok");
        wait_closed(&f.sessions).await;
        let mut shell = ssh()
            .env("TERM", "xterm")
            .args(["-tt", "127.0.0.1"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let session = timeout(limit, async {
            loop {
                if let Some(session) = f.sessions.local().pop() {
                    return session.id;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("no live shell");
        shell
            .stdin
            .take()
            .unwrap()
            .write_all(b"test -t 0 && printf 'pyle-%s\n' ready\nexit\n")
            .await
            .unwrap();
        let result = timeout(limit, shell.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(
            String::from_utf8_lossy(&result.stdout).contains("pyle-ready"),
            "{:?}",
            result.stdout
        );
        wait_closed(&f.sessions).await;
        timeout(limit, async {
            loop {
                if let Some(page) = archive.read(&session, 0).await.unwrap() {
                    let lines = page.lines;
                    let cast = pyle_common::cast::to_asciicast_v2(&lines);
                    if cast.contains("pyle-ready") {
                        assert!(lines.iter().any(|line| matches!(
                            line,
                            pyle_common::recording::RecordingLine::Terminal(
                                pyle_common::recording::TerminalEvent::Pty { .. }
                            )
                        )));
                        let header: serde_json::Value =
                            serde_json::from_str(cast.lines().next().unwrap()).unwrap();
                        assert_eq!(header["version"], 2);
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("missing recorded PTY output");
        let transfers = Command::new("sh")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/e2e/openssh/transfers.sh"
            ))
            .arg(port.to_string())
            .current_dir(dir.path())
            .kill_on_drop(true)
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let result = timeout(Duration::from_secs(60), transfers.wait_with_output())
            .await
            .expect("SSH transfers stalled")
            .unwrap();
        assert!(
            result.status.success(),
            "SSH transfers failed: {}",
            result.status
        );
        wait_closed(&f.sessions).await;
    } else {
        for (command, expected) in [(Some("probe"), "ran:probe"), (None, "shell-ready")] {
            let mut cmd = ssh();
            cmd.arg("127.0.0.1").args(command);
            let result = timeout(limit, cmd.output()).await.unwrap().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(result.stdout, expected.as_bytes());
            wait_closed(&f.sessions).await;
        }
    }
    let denied = timeout(
        limit,
        ssh().args(["-W", "127.0.0.1:1", "127.0.0.1"]).output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!denied.status.success());
    wait_closed(&f.sessions).await;
    let mut tunnel = ssh()
        .args(["-W", &f.echo_addr.to_string(), "127.0.0.1"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = tunnel.stdout.take().unwrap();
    tunnel
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"ping")
        .await
        .unwrap();
    let mut buffer = [0; 4];
    timeout(limit, output.read_exact(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer, b"ping");
    let active = f.sessions.local();
    assert_eq!(active.len(), 1);
    assert!(
        f.sessions
            .close(active[0].id.as_str(), CloseReason::Killed { author: None })
    );
    timeout(limit, tunnel.wait()).await.unwrap().unwrap();
    assert_eq!(output.read(&mut buffer).await.unwrap(), 0);
    wait_closed(&f.sessions).await;
}
