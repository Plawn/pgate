//! Cancel keys: the ones clients hold, and the backends they stand for.
//!
//! A client never sees the `BackendKeyData` of the target. `pyled` hands out
//! a key of its own and keeps, for the life of the session, what it maps to.
//! A `CancelRequest` arrives on a fresh, unauthenticated connection: the key
//! is all that authorizes it, so it is random and compared in full.
//!
//! The table lives in the memory of one `pyled`. With several instances
//! behind a load balancer, a cancel request lands on any of them: the one
//! that does not know the key announces it on the state store
//! (`pgate_cancel`), and the instance that holds the session passes it on.
//! The key crosses the state database to get there; whoever can listen on
//! that database can already close any session.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use r2e::rt;
use secrecy::{ExposeSecret, SecretSlice};

use crate::pg::protocol::CancelKey;
use crate::pg::upstream::{self, Target};

/// Budget for passing a cancel request on to a target, or to the instance
/// that holds the session.
pub const CANCEL_TIMEOUT: Duration = Duration::from_secs(10);

/// Asks `target` to cancel what its backend `backend` is running. `from` is
/// who asked, for the logs: a peer, or another instance.
pub async fn pass_on(target: &Target, backend: &CancelKey, from: impl Display) {
    match rt::timeout(CANCEL_TIMEOUT, upstream::cancel(target, backend)).await {
        Ok(Ok(())) => tracing::debug!(%from, database = %target.name, "cancel request relayed"),
        Ok(Err(error)) => {
            tracing::warn!(%from, database = %target.name, %error, "cancel request not relayed");
        }
        Err(_) => {
            tracing::warn!(%from, database = %target.name, "cancel request timed out");
        }
    }
}

struct Entry {
    secret: SecretSlice<u8>,
    target: Arc<Target>,
    backend: CancelKey,
}

#[derive(Default)]
pub struct CancelRegistry {
    sessions: Mutex<HashMap<u32, Entry>>,
}

impl CancelRegistry {
    /// Issues the key a client will hold for the backend `backend` of
    /// `target`. The mapping lasts as long as the returned registration.
    pub fn register(self: &Arc<Self>, target: Arc<Target>, backend: CancelKey) -> Registration {
        // Same length as the target's secret: 4 bytes in protocol 3.0, where
        // the client expects exactly that, longer from 3.2.
        let mut secret = vec![0u8; backend.secret.expose_secret().len().max(4)];
        random(&mut secret);
        let secret = SecretSlice::from(secret);
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let process_id = loop {
            let mut candidate = [0u8; 4];
            random(&mut candidate);
            // Clients read a signed integer and some dislike 0 or negatives.
            let candidate = u32::from_be_bytes(candidate) & 0x7fff_ffff;
            if candidate != 0 && !sessions.contains_key(&candidate) {
                break candidate;
            }
        };
        sessions.insert(
            process_id,
            Entry {
                secret: secret.clone(),
                target,
                backend,
            },
        );
        Registration {
            registry: self.clone(),
            key: CancelKey { process_id, secret },
        }
    }

    /// The backend a client's key stands for.
    pub fn resolve(&self, key: &CancelKey) -> Option<(Arc<Target>, CancelKey)> {
        let sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = sessions.get(&key.process_id)?;
        constant_time_eq(entry.secret.expose_secret(), key.secret.expose_secret())
            .then(|| (entry.target.clone(), entry.backend.clone()))
    }

    pub fn len(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A key handed to one client. Dropped with the session: the key dies then.
pub struct Registration {
    registry: Arc<CancelRegistry>,
    key: CancelKey,
}

impl Registration {
    pub fn key(&self) -> &CancelKey {
        &self.key
    }

    /// The `BackendKeyData` message carrying this key.
    pub fn backend_key_data(&self) -> Vec<u8> {
        let mut message = vec![b'K'];
        message.extend(((8 + self.key.secret.expose_secret().len()) as u32).to_be_bytes());
        message.extend(self.key.process_id.to_be_bytes());
        message.extend_from_slice(self.key.secret.expose_secret());
        message
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.registry
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key.process_id);
    }
}

impl PartialEq for CancelKey {
    fn eq(&self, other: &Self) -> bool {
        self.process_id == other.process_id
            && constant_time_eq(self.secret.expose_secret(), other.secret.expose_secret())
    }
}
impl Eq for CancelKey {}

impl CancelKey {
    /// The payload of a `pgate_cancel` notification: `<pid>:<secret in hex>`.
    pub fn to_payload(&self) -> String {
        use std::fmt::Write;
        let secret = self.secret.expose_secret();
        let mut payload = String::with_capacity(11 + 2 * secret.len());
        write!(payload, "{}:", self.process_id).expect("writing to a String");
        for byte in secret {
            write!(payload, "{byte:02x}").expect("writing to a String");
        }
        payload
    }

    /// `None` for anything that is not what [`to_payload`](Self::to_payload)
    /// writes.
    pub fn from_payload(payload: &str) -> Option<Self> {
        let (process_id, hex) = payload.split_once(':')?;
        let process_id = process_id.parse().ok()?;
        if hex.is_empty() || hex.len() % 2 != 0 || hex.len() > 512 || !hex.is_ascii() {
            return None;
        }
        let secret = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        Some(Self {
            process_id,
            secret: secret.into(),
        })
    }
}

fn random(buffer: &mut [u8]) {
    // No entropy source means no unguessable key: better no process at all.
    getrandom::fill(buffer).expect("the system random source is unavailable");
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DatabaseSettings;

    fn target() -> Arc<Target> {
        let settings = DatabaseSettings::plaintext("127.0.0.1", 5432);
        Arc::new(Target::new(&pyle_common::DatabaseName::of("demo"), &settings, None).unwrap())
    }

    fn backend() -> CancelKey {
        CancelKey {
            process_id: 4242,
            secret: vec![1, 2, 3, 4].into(),
        }
    }

    #[test]
    fn cancel_secrets_stay_out_of_debug_logs() {
        let key = backend();
        assert!(!format!("{key:?}").contains("[1, 2, 3, 4]"));
        assert_eq!(
            format!("{key:#?}"),
            format!(
                "{:#?}",
                CancelKey {
                    process_id: key.process_id,
                    secret: vec![9; 4].into()
                }
            )
        );
    }

    #[test]
    fn a_key_resolves_to_its_backend_until_the_session_ends() {
        let registry = Arc::new(CancelRegistry::default());
        let registration = registry.register(target(), backend());
        let key = registration.key().clone();
        // The client's key is not the backend's.
        assert_eq!(key.secret.expose_secret().len(), 4);
        assert_ne!(key, backend());

        let (_, resolved) = registry.resolve(&key).unwrap();
        assert_eq!(resolved, backend());

        drop(registration);
        assert!(registry.resolve(&key).is_none());
        assert!(registry.is_empty());
    }

    #[test]
    fn a_key_survives_the_trip_through_a_notification() {
        let key = CancelKey {
            process_id: 0x7fff_ffff,
            secret: vec![0x00, 0x0f, 0xa5, 0xff].into(),
        };
        assert_eq!(key.to_payload(), "2147483647:000fa5ff");
        assert_eq!(CancelKey::from_payload(&key.to_payload()), Some(key));
        for garbage in ["", "12", "12:", "12:abc", "x:00", "12:zz", "-1:00", "12:é0"] {
            assert_eq!(CancelKey::from_payload(garbage), None, "{garbage}");
        }
    }

    #[test]
    fn a_wrong_secret_resolves_to_nothing() {
        let registry = Arc::new(CancelRegistry::default());
        let registration = registry.register(target(), backend());
        let mut key = registration.key().clone();
        secrecy::ExposeSecretMut::expose_secret_mut(&mut key.secret)[0] ^= 1;
        assert!(registry.resolve(&key).is_none());
        key.secret = SecretSlice::default();
        assert!(registry.resolve(&key).is_none());
        // The backend's own key is not accepted either.
        assert!(registry.resolve(&backend()).is_none());
    }

    #[test]
    fn the_message_is_a_backend_key_data() {
        let registry = Arc::new(CancelRegistry::default());
        let registration = registry.register(target(), backend());
        let message = registration.backend_key_data();
        assert_eq!(message[0], b'K');
        assert_eq!(message[1..5], 12u32.to_be_bytes());
        assert_eq!(message[5..9], registration.key().process_id.to_be_bytes());
        assert_eq!(message[9..], registration.key().secret.expose_secret()[..]);
    }
}
