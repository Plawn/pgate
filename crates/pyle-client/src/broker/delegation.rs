//! Only the broker can mint a lease. Its live TLS identity never owns the
//! parent's access token, refresh token or renewable certificate.
use super::{live::Snapshot, *};
use crate::{Http, oidc::Token, session};
use pyle_common::identity::Delegation;
use std::sync::{Arc, RwLock};

pub(super) struct Delegator {
    token: RwLock<Arc<Token>>,
    verify: bool,
    prompt: tokio::sync::Mutex<()>,
}

impl Delegator {
    pub fn new(token: Token, verify: bool) -> Self {
        Self {
            token: RwLock::new(Arc::new(token)),
            verify,
            prompt: tokio::sync::Mutex::new(()),
        }
    }

    pub fn rotate(&self, token: Token) -> Result<()> {
        *self.token.write().map_err(|_| fail("agent stopped"))? = Arc::new(token);
        Ok(())
    }

    pub async fn confirm(
        &self,
        app: &ipc::Executable,
        db: &DatabaseName,
        role: &RoleName,
    ) -> Result<()> {
        if self.verify {
            // Do not queue or share approvals between concurrent callers.
            let _guard = self
                .prompt
                .try_lock()
                .map_err(|_| fail("confirmation in progress"))?;
            // Avoid control characters, bidi overrides and ambiguous truncation
            // in the system dialog. The executable label comes from the IPC peer.
            let application = app
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| fail("cannot display application name"))?;
            let prompt = format!(
                "Allow '{}' to use '{}' as '{}' for up to 5 minutes?",
                application.escape_default(),
                db.escape_default(),
                role.escape_default()
            );
            if prompt.len() > 240 {
                return Err(fail("delegation prompt too long"));
            }
            Unlock::confirm(&prompt).await?;
        }
        Ok(())
    }

    pub fn issue(
        &self,
        server: &str,
        store: KeyStore,
        parent: &RwLock<Snapshot>,
        scope: Delegation,
    ) -> Result<Snapshot> {
        let token = self
            .token
            .read()
            .map_err(|_| fail("agent stopped"))?
            .clone();
        // This performs a new key generation, TPM attestation and device/MDM
        // challenge when enabled. issue_scoped checks the signed scope.
        let credentials = session::issue_scoped(
            &Http::new(),
            server,
            token.expose(),
            store,
            Some(scope.clone()),
        )?;
        let current = parent.read().map_err(|_| fail("agent stopped"))?;
        let source = &current.credentials.certificate.identity;
        let issued = &credentials.certificate;
        let identity = &issued.identity;
        if !same_parent(source, identity)
            || identity.is_admin
            || issued.not_after > issued.issued_at + Delegation::MAX_TTL
            || !current.permitted(&scope.database, &scope.role, Protocol::Postgres)
        {
            return Err(fail("invalid delegated identity or expired parent"));
        }
        let db = current
            .databases
            .iter()
            .find(|db| db.name == scope.database && eligible(db, &scope.role))
            .ok_or_else(|| fail("delegated access withdrawn"))?;
        let snapshot = Snapshot {
            credentials,
            databases: vec![db.clone()],
        };
        if !snapshot.permitted(&scope.database, &scope.role, Protocol::Postgres) {
            return Err(fail("delegation unavailable"));
        }
        Ok(snapshot)
    }
}

fn same_parent(parent: &pyle_common::Identity, child: &pyle_common::Identity) -> bool {
    parent.sub == child.sub && parent.device == child.device
}

pub(super) fn eligible(db: &DatabaseAccess, role: &RoleName) -> bool {
    db.engine == Engine::Postgres
        && db.protocols.contains(&Protocol::Postgres)
        && db.read_only_roles.contains(role)
        && !db.temporary.iter().any(|grant| grant.role == *role)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyle_common::{Identity, devices::DeviceBinding};

    #[test]
    fn delegated_identity_cannot_drop_or_change_device_proofs() {
        let binding = DeviceBinding {
            id: pyle_common::DeviceId::from_digest([1; 32]),
            tpm_attested: true,
            mdm_verified: true,
            mdm_serial: Some("mac-1".into()),
        };
        let parent = Identity::of("alice", "alice", ["read"]).with_device(Some(binding.clone()));
        assert!(same_parent(&parent, &parent));
        assert!(!same_parent(&parent, &parent.clone().with_device(None)));
        let other = Identity::of("bob", "alice", ["read"]).with_device(Some(binding.clone()));
        assert!(!same_parent(&parent, &other));
        for change in [
            DeviceBinding {
                id: pyle_common::DeviceId::from_digest([2; 32]),
                ..binding.clone()
            },
            DeviceBinding {
                tpm_attested: false,
                ..binding.clone()
            },
            DeviceBinding {
                mdm_verified: false,
                ..binding.clone()
            },
            DeviceBinding {
                mdm_serial: Some("mac-2".into()),
                ..binding
            },
        ] {
            assert!(!same_parent(
                &parent,
                &parent.clone().with_device(Some(change))
            ));
        }
    }
}
