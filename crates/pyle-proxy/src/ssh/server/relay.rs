//! Route upstream channel events back to the corresponding client channel.
use super::BastionHandler;
use crate::recording::{self, Recorder};
use crate::ssh::upstream::{self, UpstreamHandler};
use pyle_common::recording::TerminalEvent;
use russh::{Channel, ChannelId, ChannelMsg, client, server};
use std::sync::Arc;

pub(super) enum Relay {
    Terminal(Option<Arc<Recorder>>),
    Forward,
}

impl Relay {
    fn output(&self, data: &[u8]) {
        if let Self::Terminal(Some(recorder)) = self {
            recorder.record_terminal(TerminalEvent::Output {
                at_ms: recording::now_ms(),
                data: String::from_utf8_lossy(data).into_owned(),
            });
        }
    }
}

impl BastionHandler {
    pub(super) async fn ensure_upstream(
        &self,
    ) -> Result<&russh::client::Handle<UpstreamHandler>, String> {
        self.upstream
            .get_or_try_init(|| async {
                let access = self
                    .access
                    .as_ref()
                    .ok_or_else(|| "not authenticated".to_owned())?;
                let ca = self
                    .ctx
                    .ca
                    .get()
                    .ok_or_else(|| "SSH CA unavailable".to_owned())?;
                upstream::connect(
                    &access.host,
                    access.login.as_str(),
                    access.identity.username.as_str(),
                    access.session_id.as_str(),
                    access.allow_port_forwarding,
                    ca,
                )
                .await
            })
            .await
    }

    pub(super) async fn attach(
        &mut self,
        id: ChannelId,
        upstream: Channel<client::Msg>,
        reply: server::ChannelOpenHandle,
        handle: server::Handle,
        relay: Relay,
    ) {
        reply.accept().await;
        let (mut reader, writer) = upstream.split();
        self.channels.insert(id, writer);
        tokio::spawn(async move {
            while let Some(message) = reader.wait().await {
                match message {
                    ChannelMsg::Data { data } => {
                        relay.output(&data);
                        if handle.data(id, data).await.is_err() {
                            break;
                        }
                    }
                    ChannelMsg::ExtendedData { data, ext }
                        if matches!(relay, Relay::Terminal(_)) =>
                    {
                        relay.output(&data);
                        if handle.extended_data(id, ext, data).await.is_err() {
                            break;
                        }
                    }
                    ChannelMsg::ExitStatus { exit_status }
                        if matches!(relay, Relay::Terminal(_)) =>
                    {
                        let _ = handle.exit_status_request(id, exit_status).await;
                    }
                    ChannelMsg::Eof => {
                        let _ = handle.eof(id).await;
                    }
                    ChannelMsg::Close => {
                        let _ = handle.close(id).await;
                        break;
                    }
                    _ => {}
                }
            }
        });
    }
}
