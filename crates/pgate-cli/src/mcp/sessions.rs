//! The PostgreSQL sessions of the server: one per database and role, opened
//! at the first call that needs it and used again by the next ones, for as
//! long as the certificate of the login is valid.

use std::collections::HashMap;

use pgate_common::{DatabaseName, RoleName};
use tokio::runtime::Runtime;

use crate::db;
use crate::error::{ErrorKind, Result};
use crate::query::{self, Answer, Limits, Schema, Session, TableFilter, Target};
use crate::tunnel::{self, ApplicationName};

/// The profile, the database and the role asked for.
type Key = (Option<String>, DatabaseName, Option<RoleName>);

struct Open {
    session: Session,
    /// The role of the session: the one asked for, else the one picked.
    role: Option<RoleName>,
}

pub struct Sessions {
    /// Where the sessions and their tunnels live, between the calls too.
    runtime: Runtime,
    open: HashMap<Key, Open>,
}

impl Sessions {
    pub fn new() -> Result<Self> {
        Ok(Self {
            runtime: tunnel::runtime()?,
            open: HashMap::new(),
        })
    }

    /// One statement, with the role it ran as.
    pub fn query(
        &mut self,
        target: &Target,
        application: &ApplicationName,
        sql: &str,
        limits: &Limits,
    ) -> Result<(Answer, Option<RoleName>)> {
        self.attempt(target, application, |runtime, session| {
            runtime.block_on(session.query(sql, limits))
        })
    }

    /// The tables and views, with the role they were read as.
    pub fn schema(
        &mut self,
        target: &Target,
        application: &ApplicationName,
        table: Option<&TableFilter>,
    ) -> Result<(Vec<Schema>, Option<RoleName>)> {
        self.attempt(target, application, |runtime, session| {
            runtime.block_on(session.schema(table))
        })
    }

    /// Ends every session as a client does.
    pub fn close(&mut self) {
        for (_, open) in self.open.drain() {
            self.runtime.block_on(open.session.close());
        }
    }

    /// Runs `work` on the session of `target`. A session pgated closed since
    /// the last call is opened again, once: these calls change nothing.
    fn attempt<T>(
        &mut self,
        target: &Target,
        application: &ApplicationName,
        work: impl Fn(&Runtime, &mut Session) -> Result<T>,
    ) -> Result<(T, Option<RoleName>)> {
        let key: Key = (
            target.profile.clone(),
            target.database.clone(),
            target.role.clone(),
        );
        // A session outlives no certificate: looked at on every call.
        let (profile, database, role) = key.clone();
        if let Err(error) = db::access(profile, database, role) {
            self.close();
            return Err(error);
        }
        let mut retried = false;
        loop {
            let reused = (self.open.get(&key)).is_some_and(|open| !open.session.is_closed());
            if !reused {
                self.forget(&key);
                let (tunnel, role, _) = query::tunnel(target.clone(), application.clone())?;
                let session = self.runtime.block_on(Session::open(tunnel))?;
                self.open.insert(key.clone(), Open { session, role });
            }
            let Some(open) = self.open.get_mut(&key) else {
                continue;
            };
            let error = match work(&self.runtime, &mut open.session) {
                Ok(done) => return Ok((done, open.role.clone())),
                Err(error) => error,
            };
            let closed = open.session.is_closed();
            if closed || error.kind == ErrorKind::Unreachable {
                self.forget(&key);
            }
            if !(closed && reused) || retried {
                return Err(error);
            }
            retried = true;
        }
    }

    fn forget(&mut self, key: &Key) {
        if let Some(open) = self.open.remove(key) {
            self.runtime.block_on(open.session.close());
        }
    }
}
