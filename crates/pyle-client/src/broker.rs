//! Optional local agent. Only typed access discovery and tunnel leases cross
//! the IPC boundary. There is deliberately no sign, export or HTTP pass-through.
mod access;
mod delegation;
mod ipc;
mod live;
mod service;
mod workload;
pub use workload::{read_workload_token, workload_tunnels};
mod unlock;
use crate::{Result, fail, store::KeyStore, tunnel::Connection};
pub use access::Grant;
pub(crate) use ipc::Stream;
pub use live::LiveIdentity;
use pyle_common::{DatabaseName, Engine, Protocol, RoleName, api::DatabaseAccess};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
pub use service::Agent;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
pub use unlock::Unlock;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Access,
    Open {
        database: DatabaseName,
        role: RoleName,
        engine: Engine,
        protocol: Protocol,
        session: String,
    },
}
#[derive(Serialize, Deserialize)]
enum Reply {
    Access(Access),
    Lease {
        port: u16,
        #[serde(serialize_with = "lease_password")]
        password: SecretString,
    },
    Denied,
}

// Only this private IPC field may serialize the lease credential.
fn lease_password<S: serde::Serializer>(
    password: &SecretString,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(password.expose_secret())
}

/// Only data the calling executable has been granted.
#[derive(Serialize, Deserialize)]
pub struct Access {
    /// Every lease uses a fresh, non-renewable delegated certificate.
    #[serde(default)]
    pub delegated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<pyle_common::devices::DeviceBinding>,
    pub username: pyle_common::Username,
    pub expires: u64,
    pub key_store: KeyStore,
    pub databases: Vec<DatabaseAccess>,
    // Reject a stale selection after an agent restart or change of identity.
    session: String,
}

async fn send(stream: &mut Stream, value: &impl Serialize) -> Result<()> {
    let payload =
        Zeroizing::new(serde_json::to_vec(value).map_err(|_| fail("agent encoding failed"))?);
    let size = u32::try_from(payload.len()).map_err(|_| fail("oversized agent frame"))?;
    stream.write_u32(size).await.map_err(io)?;
    stream.write_all(&payload).await.map_err(io)?;
    stream.flush().await.map_err(io)
}
fn io(_: std::io::Error) -> crate::Error {
    fail("agent connection closed")
}
async fn read<T: serde::de::DeserializeOwned>(stream: &mut Stream, max: usize) -> Result<T> {
    let size = stream.read_u32().await.map_err(io)? as usize;
    if size == 0 || size > max {
        return Err(fail("invalid agent frame size"));
    }
    let mut payload = Zeroizing::new(vec![0; size]);
    stream.read_exact(&mut payload).await.map_err(io)?;
    serde_json::from_slice(&payload).map_err(|_| fail("invalid agent message"))
}
async fn request(req: Request, delegated: bool) -> Result<(Reply, Stream)> {
    // A delegated Open can include a 90-second OS confirmation and device proof.
    let seconds = if delegated { 125 } else { 10 };
    tokio::time::timeout(Duration::from_secs(seconds), async {
        let mut s = ipc::connect().await.map_err(|e| {
            fail(format!(
                "cannot verify pyle-agent ({e}). Check PYLE_AGENT_BIN and start pyle-agent"
            ))
        })?;
        send(&mut s, &req).await?;
        let reply = read(&mut s, 1024 * 1024).await?;
        if matches!(reply, Reply::Denied) {
            return Err(fail("pyle-agent denied this application or role"));
        }
        Ok((reply, s))
    })
    .await
    .map_err(|_| fail("pyle-agent timed out"))?
}
pub async fn access() -> Result<Access> {
    match request(Request::Access, false).await?.0 {
        Reply::Access(a)
            if !a.delegated && crate::enterprise::policy()?.require_agent_delegation =>
        {
            Err(fail("machine policy requires a delegating pyle-agent"))
        }
        Reply::Access(a) => Ok(a),
        _ => Err(fail("unexpected agent response")),
    }
}
impl Access {
    pub async fn connect(
        &self,
        database: &DatabaseName,
        role: &RoleName,
        protocol: Option<Protocol>,
    ) -> Result<Connection> {
        let db = self
            .databases
            .iter()
            .find(|db| db.name == *database && db.roles.contains(role))
            .ok_or_else(|| fail("no agent grant for this database and role"))?;
        let protocol = protocol.unwrap_or_else(|| db.engine.default_protocol());
        let (reply, lease) = request(
            Request::Open {
                database: database.clone(),
                role: role.clone(),
                engine: db.engine,
                protocol,
                session: self.session.clone(),
            },
            self.delegated,
        )
        .await?;
        match reply {
            Reply::Lease { port, password } if port > 0 && !password.expose_secret().is_empty() => {
                Ok(Connection::from_agent(port, password, lease))
            }
            _ => Err(fail("invalid agent lease")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lease_wire_format_is_unchanged() {
        let wire = r#"{"Lease":{"port":42000,"password":"sentinel-lease"}}"#;
        let reply: Reply = serde_json::from_str(wire).unwrap();
        assert_eq!(serde_json::to_string(&reply).unwrap(), wire);
        let Reply::Lease { password, .. } = reply else {
            panic!("expected lease")
        };
        assert!(!format!("{password:?}").contains("sentinel"));
    }
}
