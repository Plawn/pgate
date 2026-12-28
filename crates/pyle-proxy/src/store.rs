//! The state store: a PostgreSQL database shared by every `pyled` instance
//! (locks, known identities and what their certificates say, open sessions),
//! or nothing at all.
//!
//! Without a store the state lives in the memory of the one instance: fine
//! for development and tests, wrong for anything that restarts or scales.
//! All the SQL of `pyled` is in this file.

use std::time::Duration;

use pyle_common::api::{AuditEvent, AuditQuery, LockInfo, SessionInfo};
use pyle_common::{GroupName, InvalidName, Sub, Username};
use r2e::prelude::*;
use sqlx::postgres::{PgListener, PgPool, PgPoolOptions};

use crate::config::PyleSettings;

/// A lock or a withdrawal was written or removed; the payload is its `sub`.
pub const LOCKS_CHANNEL: &str = "pgate_locks";
/// A session must be closed; the payload is its id.
pub const KILL_CHANNEL: &str = "pgate_kill";
/// A cancel request reached an instance that does not hold the session; the
/// payload is the client's key (`CancelKey::to_payload`).
pub const CANCEL_CHANNEL: &str = "pgate_cancel";

/// An access request was approved; the payload is its id.
pub const ACCESS_CHANNEL: &str = "pgate_access";

/// A session row not refreshed for this long belongs to a dead instance.
const SESSION_STALE_SECS: i64 = 60;

mod access;
mod audit;
mod delegations;
mod devices;
pub use delegations::Lease;
mod identities;
mod locks;
mod rate;
pub(crate) mod scim;
mod sessions;

pub use self::access::ActiveGrant;

pub type StoreError = sqlx::Error;

#[derive(Clone, Default)]
pub struct Store {
    pub(crate) devices: std::sync::Arc<crate::devices::DeviceSettings>,
    pool: Option<PgPool>,
    leases: delegations::Registry,
}

/// A name read back from the store. One that no longer passes validation
/// is a decoding error, like a column of the wrong type.
fn name<T: TryFrom<String, Error = InvalidName>>(raw: String) -> Result<T, StoreError> {
    T::try_from(raw).map_err(|error| sqlx::Error::Decode(Box::new(error)))
}

/// Decode a text column using the same enum variants as the wire format.
fn decode_text<T: serde::de::DeserializeOwned>(raw: String) -> Result<T, StoreError> {
    T::deserialize(serde::de::value::StringDeserializer::<
        serde::de::value::Error,
    >::new(raw))
    .map_err(|error| sqlx::Error::Decode(Box::new(error)))
}

fn names<T: TryFrom<String, Error = InvalidName>>(raw: Vec<String>) -> Result<Vec<T>, StoreError> {
    raw.into_iter().map(name).collect()
}

/// Names as the text array a query binds.
fn texts<T: AsRef<str>>(names: &[T]) -> Vec<&str> {
    names.iter().map(AsRef::as_ref).collect()
}

type LockRow = (String, Option<String>, String, String, i64, Option<i64>);

/// An identity holding a certificate that has not expired, with every group
/// those certificates may carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    pub sub: Sub,
    pub username: Username,
    pub groups: Vec<GroupName>,
    pub expires_at: u64,
}

/// Groups an identity was taken out of. The certificates issued up to `at`
/// may still name them, and are not believed on that point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawal {
    pub sub: Sub,
    pub groups: Vec<GroupName>,
    pub at: u64,
    /// End of the last certificate concerned: nothing to remember after.
    pub expires_at: u64,
}
type SessionRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    i64,
    Option<String>,
    String,
    String,
    Option<String>,
    String,
);

fn secs(value: i64) -> u64 {
    u64::try_from(value).unwrap_or_default()
}

fn stamp(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

impl Store {
    /// No database: the caller keeps everything in memory.
    pub fn memory() -> Self {
        Self::default()
    }

    pub(crate) async fn save_challenge(&self, sub: &str, nonce: &[u8]) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM pgate_tpm_challenges WHERE expires_at <= now()")
            .execute(self.pool()?)
            .await?;
        sqlx::query("INSERT INTO pgate_tpm_challenges (subject, nonce) VALUES ($1, $2)")
            .bind(sub)
            .bind(nonce)
            .execute(self.pool()?)
            .await?;
        Ok(())
    }

    pub(crate) async fn consume_challenge(
        &self,
        sub: &str,
        nonce: &[u8],
    ) -> Result<bool, StoreError> {
        Ok(sqlx::query("DELETE FROM pgate_tpm_challenges WHERE subject = $1 AND nonce = $2 AND expires_at > now()")
            .bind(sub).bind(nonce).execute(self.pool()?).await?.rows_affected() == 1)
    }

    /// Connects and brings the schema up to date.
    pub async fn connect(url: &str, timeout: Duration) -> Result<Self, String> {
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(timeout)
            .connect(url)
            .await
            .map_err(|error| format!("cannot reach the state store: {error}"))?;
        // Takes an advisory lock: instances booting together do not race.
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|error| format!("cannot migrate the state store: {error}"))?;
        Ok(Self {
            pool: Some(pool),
            ..Self::default()
        })
    }

    pub fn is_shared(&self) -> bool {
        self.pool.is_some()
    }

    /// The pool, for the callers that only exist with a database.
    fn pool(&self) -> Result<&PgPool, StoreError> {
        self.pool.as_ref().ok_or(sqlx::Error::PoolClosed)
    }

    /// A connection that receives what the other instances announce.
    pub async fn listen(&self) -> Result<PgListener, StoreError> {
        let mut listener = PgListener::connect_with(self.pool()?).await?;
        listener
            .listen_all([LOCKS_CHANNEL, KILL_CHANNEL, CANCEL_CHANNEL, ACCESS_CHANNEL])
            .await?;
        Ok(listener)
    }

    pub async fn notify(&self, channel: &str, payload: &str) -> Result<(), StoreError> {
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(channel)
            .bind(payload)
            .execute(self.pool()?)
            .await?;
        Ok(())
    }

    /// Whether the store answers, for the readiness probe.
    pub async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1").execute(self.pool()?).await?;
        Ok(())
    }
}

/// Opens the store named by `pyle.store.url`. A store that is configured and
/// cannot be reached stops the boot: without it `pyled` would not know who
/// is locked.
#[producer]
pub async fn load_store(settings: PyleSettings) -> Result<Store, BootError> {
    settings.devices.validate(&settings)?;
    if settings.scim.bearer_token.is_some() && settings.store.url().is_none() {
        return Err("pyle.scim.bearer_token requires pyle.store.url".into());
    }
    let store = &settings.store;
    let Some(url) = store.url() else {
        tracing::warn!(
            "pyle.store.url is not set: locks and sessions are kept in memory, \
             lost on restart and not shared between instances"
        );
        return Ok(Store::memory());
    };
    let timeout = Duration::from_secs(store.connect_timeout_secs.max(1));
    let mut store = Store::connect(url, timeout).await?;
    store.devices = std::sync::Arc::new(settings.devices);
    Ok(store)
}
