//! Executable grants and the per-application view of the current login.
use super::{
    delegation::Delegator,
    live::{self, Current, Open},
    *,
};
use crate::tunnel::{ApplicationName, Tunnel};
use pyle_common::{api::ProxyResponse, identity::Delegation};
use std::{path::Path, str::FromStr};

/// An explicit executable, database and role. No patterns or default grants.
pub struct Grant {
    exe: ipc::Executable,
    database: DatabaseName,
    role: RoleName,
}

impl FromStr for Grant {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        let (path, scope) = s
            .rsplit_once('=')
            .ok_or("expected /path/app=database:role")?;
        let (db, role) = scope.split_once(':').ok_or("expected database:role")?;
        if db.contains(['*', ':']) || role.contains(['*', ':']) {
            return Err("invalid agent scope".into());
        }
        Ok(Self {
            exe: ipc::Executable::trusted(Path::new(path), "application")
                .map_err(|e| format!("cannot pin {path}: {e}"))?,
            database: DatabaseName::new(db).map_err(|e| e.to_string())?,
            role: RoleName::new(role).map_err(|e| e.to_string())?,
        })
    }
}

pub(super) struct Shared {
    pub(super) delegator: Option<Delegator>,
    pub(super) grants: Vec<Grant>,
    pub(super) current: Current,
    pub(super) server: String,
    pub(super) proxy: ProxyResponse,
    pub(super) store: KeyStore,
    pub(super) session: String,
}

fn granted(db: &DatabaseAccess, role: &RoleName, grants: &[&Grant], delegated: bool) -> bool {
    (!delegated || delegation::eligible(db, role))
        && grants
            .iter()
            .any(|g| g.database == db.name && g.role == *role)
}

fn filtered(dbs: &[DatabaseAccess], grants: &[&Grant], delegated: bool) -> Vec<DatabaseAccess> {
    dbs.iter()
        .filter_map(|db| {
            let mut d = db.clone();
            d.roles.retain(|role| granted(db, role, grants, delegated));
            d.temporary.retain(|t| d.roles.contains(&t.role));
            d.read_only_roles.retain(|r| d.roles.contains(r));
            d.requestable.clear();
            (!d.roles.is_empty()).then_some(d)
        })
        .collect()
}

pub(super) enum Authorized {
    Access(Access),
    Open(Open),
}

impl Shared {
    pub(super) fn authorize(&self, req: Request, app: &ipc::Executable) -> Result<Authorized> {
        let deny = || fail("denied");
        let grants = self
            .grants
            .iter()
            .filter(|g| g.exe.matches(app))
            .collect::<Vec<_>>();
        if grants.is_empty()
            || crate::enterprise::policy()?
                .verify(&app.path, "application")
                .is_err()
        {
            return Err(deny());
        }
        let snapshot = self.current.read().map_err(|_| deny())?;
        let who = &snapshot.credentials.certificate.identity;
        let delegated = self.delegator.is_some();
        let Request::Open {
            database,
            role,
            engine,
            protocol,
            session,
        } = req
        else {
            return Ok(Authorized::Access(Access {
                delegated,
                databases: filtered(&snapshot.databases, &grants, delegated),
                username: who.username.to_string(),
                device: who.device.clone(),
                expires: snapshot.expires(),
                key_store: self.store,
                session: self.session.clone(),
            }));
        };
        if session != self.session
            || (delegated && protocol != Protocol::Postgres)
            || !snapshot.databases.iter().any(|db| {
                db.name == database
                    && db.engine == engine
                    && db.roles.contains(&role)
                    && granted(db, &role, &grants, delegated)
            })
            || !snapshot.permitted(&database, &role, protocol)
        {
            return Err(deny());
        }
        let app = app
            .path
            .file_stem()
            .and_then(|n| n.to_str())
            .unwrap_or("app");
        let label = app
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(40)
            .collect::<String>();
        Ok(Authorized::Open(Open {
            database,
            role,
            engine,
            protocol,
            application: ApplicationName::new(format!("pyle-agent/{label}")).map_err(fail)?,
        }))
    }

    pub(super) fn tunnel(&self, open: Open) -> Result<(Tunnel, Option<tokio::time::Instant>)> {
        let (endpoint, ca) = live::endpoint(&self.server, &self.proxy, open.protocol)?;
        let (current, lifetime) = match &self.delegator {
            None => (self.current.clone(), None),
            Some(delegator) => {
                let snapshot = delegator.issue(
                    &self.server,
                    self.store,
                    &self.current,
                    Delegation {
                        database: open.database.clone(),
                        role: open.role.clone(),
                    },
                )?;
                let remaining = snapshot
                    .credentials
                    .certificate
                    .not_after
                    .duration_since(SystemTime::now())
                    .map_err(|_| fail("delegation expired"))?;
                (
                    snapshot.shared(),
                    Some(tokio::time::Instant::now() + remaining.min(Delegation::MAX_TTL)),
                )
            }
        };
        let tunnel = open.tunnel(&self.server, current, endpoint, ca)?;
        Ok((tunnel, lifetime))
    }
}
