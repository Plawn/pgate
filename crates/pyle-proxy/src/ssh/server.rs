//! `russh::server::Handler` for one client SSH connection to the bastion.
//!
//! Authenticates exclusively via OpenSSH user certificates signed by
//! `SshUserCa`, opens an upstream SSH session on demand, relays PTY/exec and
//! policy-checked `direct-tcpip` channels, and streams terminal events to the
//! recording archive.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use pyle_common::recording::TerminalEvent;
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId, ChannelMsg, ChannelOpenFailure, Pty};
use ssh_key::Certificate;
use tokio::sync::Mutex;

use super::authorize::{SshAccess, SshContext, SshSessionInfo};
use super::upstream::{self, UpstreamHandler};
use crate::recording;

/// Shared handle to close the session when live revocation triggers.
pub struct BastionHandler {
    ctx: Arc<SshContext>,
    peer: SocketAddr,
    /// Set once `auth_openssh_certificate` succeeds.
    access: Option<Arc<SshSessionInfo>>,
    /// Channel carrying [`SshAccess`] (including [`OpenSession`]) out to the
    /// connection supervisor so it can enforce live revocation and cleanup.
    started_tx: Option<tokio::sync::oneshot::Sender<SshAccess>>,
    /// Upstream SSH session handle, created lazily on first channel open.
    upstream: Arc<Mutex<Option<Arc<russh::client::Handle<UpstreamHandler>>>>>,
    /// Active client channel_id → upstream channel handle (for PTY/exec/data).
    channels: HashMap<ChannelId, russh::ChannelWriteHalf<russh::client::Msg>>,
}

impl BastionHandler {
    pub fn new(
        ctx: Arc<SshContext>,
        peer: SocketAddr,
        started_tx: tokio::sync::oneshot::Sender<SshAccess>,
    ) -> Self {
        Self {
            ctx,
            peer,
            access: None,
            started_tx: Some(started_tx),
            upstream: Arc::new(Mutex::new(None)),
            channels: HashMap::new(),
        }
    }

    async fn ensure_upstream(
        &self,
    ) -> Result<Arc<russh::client::Handle<UpstreamHandler>>, String> {
        let mut guard = self.upstream.lock().await;
        if let Some(handle) = guard.as_ref() {
            return Ok(handle.clone());
        }
        let access = self
            .access
            .as_ref()
            .ok_or_else(|| "not authenticated".to_owned())?;
        let ca = self
            .ctx
            .ca
            .get()
            .ok_or_else(|| "SSH CA unavailable".to_owned())?;
        let handle = upstream::connect(
            &access.host,
            access.login.as_str(),
            access.identity.username.as_str(),
            access.session_id.as_str(),
            access.allow_port_forwarding,
            ca,
        )
        .await?;
        let handle = Arc::new(handle);
        *guard = Some(handle.clone());
        Ok(handle)
    }

    fn record(&self, event: TerminalEvent) {
        if let Some(access) = &self.access
            && let Some(rec) = &access.recorder
        {
            rec.record_terminal(event);
        }
    }
}

impl server::Handler for BastionHandler {
    type Error = russh::Error;

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> Result<Auth, Self::Error> {
        let Some(ca) = self.ctx.ca.get() else {
            return Ok(Auth::reject());
        };
        let verified = match ca.user_trust.verify_user(certificate) {
            Ok(v) => v,
            Err(error) => {
                tracing::warn!(
                    target: "pyle::audit",
                    event = "ssh_auth_failed",
                    peer = %self.peer,
                    %error,
                    "invalid OpenSSH user certificate"
                );
                return Ok(Auth::reject());
            }
        };
        match self.ctx.authorize(&verified, user, self.peer).await {
            Ok(access) => {
                self.access = Some(access.info.clone());
                if let Some(tx) = self.started_tx.take() {
                    let _ = tx.send(access);
                }
                Ok(Auth::Accept)
            }
            Err(_) => Ok(Auth::reject()),
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let upstream = match self.ensure_upstream().await {
            Ok(u) => u,
            Err(error) => {
                tracing::warn!(peer = %self.peer, %error, "failed to open upstream SSH session");
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
                return Ok(());
            }
        };
        let up_channel = match upstream.channel_open_session().await {
            Ok(ch) => ch,
            Err(error) => {
                tracing::warn!(peer = %self.peer, %error, "upstream session channel failed");
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
                return Ok(());
            }
        };

        let client_id = channel.id();
        reply.accept().await;
        let (mut up_read, up_write) = up_channel.split();
        self.channels.insert(client_id, up_write);

        let handle = session.handle();
        let recorder = self.access.as_ref().and_then(|a| a.recorder.clone());
        tokio::spawn(async move {
            while let Some(msg) = up_read.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        if let Some(rec) = &recorder {
                            rec.record_terminal(TerminalEvent::Output {
                                at_ms: recording::now_ms(),
                                data: String::from_utf8_lossy(&data).into_owned(),
                            });
                        }
                        if handle.data(client_id, data).await.is_err() {
                            break;
                        }
                    }
                    ChannelMsg::ExtendedData { data, ext } => {
                        if let Some(rec) = &recorder {
                            rec.record_terminal(TerminalEvent::Output {
                                at_ms: recording::now_ms(),
                                data: String::from_utf8_lossy(&data).into_owned(),
                            });
                        }
                        if handle.extended_data(client_id, ext, data).await.is_err() {
                            break;
                        }
                    }
                    ChannelMsg::Eof => {
                        let _ = handle.eof(client_id).await;
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        let _ = handle.exit_status_request(client_id, exit_status).await;
                    }
                    ChannelMsg::Close => {
                        let _ = handle.close(client_id).await;
                        break;
                    }
                    _ => {}
                }
            }
        });
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(access) = self.access.as_ref() else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let Ok(target_port) = u16::try_from(port_to_connect) else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        if !access.allow_port_forwarding || !access.host.allows_port_forward(host_to_connect, target_port) {
            tracing::warn!(
                target: "pyle::audit",
                event = "ssh_port_forward_denied",
                session = %access.session_id,
                sub = %access.identity.sub,
                host = %access.host.name,
                target_host = host_to_connect,
                target_port,
                "SSH port forwarding refused by policy"
            );
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let upstream = match self.ensure_upstream().await {
            Ok(u) => u,
            Err(_) => {
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
                return Ok(());
            }
        };
        let up_channel = match upstream
            .channel_open_direct_tcpip(
                host_to_connect,
                port_to_connect,
                originator_address,
                originator_port,
            )
            .await
        {
            Ok(ch) => ch,
            Err(_) => {
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
                return Ok(());
            }
        };

        tracing::info!(
            target: "pyle::audit",
            event = "ssh_port_forward_open",
            session = %access.session_id,
            sub = %access.identity.sub,
            host = %access.host.name,
            target_host = host_to_connect,
            target_port,
            "SSH port forward opened"
        );
        self.record(TerminalEvent::PortForward {
            at_ms: recording::now_ms(),
            target_host: host_to_connect.to_owned(),
            target_port,
            action: "open".into(),
        });

        let client_id = channel.id();
        reply.accept().await;
        let (mut up_read, up_write) = up_channel.split();
        self.channels.insert(client_id, up_write);

        let handle = session.handle();
        tokio::spawn(async move {
            while let Some(msg) = up_read.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        if handle.data(client_id, data).await.is_err() {
                            break;
                        }
                    }
                    ChannelMsg::Eof => {
                        let _ = handle.eof(client_id).await;
                    }
                    ChannelMsg::Close => {
                        let _ = handle.close(client_id).await;
                        break;
                    }
                    _ => {}
                }
            }
        });
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(up) = self.channels.get(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        match up
            .request_pty(true, term, col_width, row_height, pix_width, pix_height, modes)
            .await
        {
            Ok(()) => {
                self.record(TerminalEvent::Pty {
                    at_ms: recording::now_ms(),
                    cols: col_width,
                    rows: row_height,
                    term: term.to_owned(),
                });
                session.channel_success(channel)?;
            }
            Err(_) => session.channel_failure(channel)?,
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(up) = self.channels.get(&channel) {
            let _ = up
                .window_change(col_width, row_height, pix_width, pix_height)
                .await;
            self.record(TerminalEvent::Resize {
                at_ms: recording::now_ms(),
                cols: col_width,
                rows: row_height,
            });
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(up) = self.channels.get(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        match up.request_shell(true).await {
            Ok(()) => session.channel_success(channel)?,
            Err(_) => session.channel_failure(channel)?,
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        if let Some(access) = &self.access {
            tracing::info!(
                target: "pyle::audit",
                event = "ssh_exec",
                session = %access.session_id,
                sub = %access.identity.sub,
                username = %access.identity.username,
                host = %access.host.name,
                login = %access.login,
                command = crate::audit::content(&command),
                "SSH exec command"
            );
        }
        self.record(TerminalEvent::Exec {
            at_ms: recording::now_ms(),
            command,
            exit_status: None,
        });
        let Some(up) = self.channels.get(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        match up.exec(true, data).await {
            Ok(()) => session.channel_success(channel)?,
            Err(_) => session.channel_failure(channel)?,
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(access) = &self.access
            && access.host.record_input
            && let Some(rec) = &access.recorder
        {
            rec.record_terminal(TerminalEvent::Input {
                at_ms: recording::now_ms(),
                data: String::from_utf8_lossy(data).into_owned(),
            });
        }
        if let Some(up) = self.channels.get(&channel) {
            let _ = up.data(data).await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(up) = self.channels.get(&channel) {
            let _ = up.eof().await;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(up) = self.channels.remove(&channel) {
            let _ = up.close().await;
        }
        Ok(())
    }
}
