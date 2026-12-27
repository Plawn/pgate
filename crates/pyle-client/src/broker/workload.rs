//! Single-use workload login. No profile, token renewal, IPC or key export.
use super::service::{LiveIdentity, Snapshot};
use super::*;
use crate::{
    Http, session,
    tunnel::{ApplicationName, Source, Tunnel},
};
use std::{
    io::Read,
    sync::{Arc, RwLock},
};

pub fn read_workload_token(reader: impl Read) -> Result<crate::oidc::Token> {
    const LIMIT: u64 = 64 * 1024;
    let mut buffer = zeroize::Zeroizing::new(String::new());
    reader
        .take(LIMIT + 1)
        .read_to_string(&mut buffer)
        .map_err(|_| fail("cannot read workload token"))?;
    let token = buffer.trim();
    if buffer.len() as u64 > LIMIT
        || token.is_empty()
        || !token.bytes().all(|c| c.is_ascii_graphic())
    {
        return Err(fail(
            "expected one workload token on stdin (64 KiB maximum)",
        ));
    }
    Ok(token.to_owned().into())
}

/// Uses the same in-memory credential checks as an agent lease. Each tunnel
/// is pinned to one explicit database and role for this certificate's lifetime.
pub fn workload_tunnels(
    server: &str,
    token: crate::oidc::Token,
    delegate: bool,
    targets: Vec<(DatabaseName, RoleName)>,
) -> Result<(Vec<Tunnel>, u64)> {
    let (_, server) = crate::normalize_server(server)?;
    let delegation = if delegate {
        let [(database, role)] = targets.as_slice() else {
            return Err(fail("a delegation requires one explicit database and role"));
        };
        Some(pyle_common::identity::Delegation {
            database: database.clone(),
            role: role.clone(),
        })
    } else {
        None
    };
    let http = Http::new();
    let credentials = session::issue_scoped(
        &http,
        &server,
        token.expose(),
        KeyStore::from_env()?,
        delegation,
    )?;
    let databases = session::databases(&http, &server, token.expose())?;
    drop(token);
    let proxy = session::discover(&http, &server)?;
    let subject = credentials.certificate.identity.sub.clone();
    let snapshot = Snapshot {
        credentials,
        databases,
    };
    let remaining = snapshot
        .expires()
        .saturating_sub(crate::unix_secs(SystemTime::now()));
    let current = Arc::new(RwLock::new(snapshot));
    let mut tunnels = Vec::new();
    for (database, role) in targets {
        let denied = || fail(format!("workload cannot use {database} as {role}"));
        let held = current.read().map_err(|_| denied())?;
        let db = held
            .databases
            .iter()
            .find(|db| db.name == database)
            .ok_or_else(denied)?;
        let engine = db.engine;
        let protocol = engine.default_protocol();
        if !held.permitted(&database, &role, protocol) {
            return Err(denied());
        }
        let (host, port, ca) = match proxy.endpoints.get(&protocol) {
            Some(e) => (e.host.clone(), e.port, e.ca.clone()),
            None if protocol == Protocol::Postgres => {
                (proxy.host.clone(), proxy.port, proxy.ca.clone())
            }
            None => return Err(denied()),
        };
        let endpoint = session::resolve(&server, host, port)?;
        tunnels.push(Tunnel {
            database: database.to_string(),
            user: role.to_string(),
            subject: subject.clone(),
            profile_server: server.clone(),
            host: endpoint.host,
            port: endpoint.port,
            engine,
            protocol,
            local_password: None,
            source: Source::Agent(LiveIdentity {
                current: current.clone(),
                ca,
                database,
                role,
                protocol,
            }),
            application: ApplicationName::cli("run"),
        });
    }
    Ok((tunnels, remaining))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_bounded_token_only() {
        assert_eq!(
            read_workload_token("synthetic\n".as_bytes())
                .unwrap()
                .expose(),
            "synthetic"
        );
        for bad in ["".to_string(), "one\ntwo".to_string(), "a".repeat(65537)] {
            assert!(read_workload_token(bad.as_bytes()).is_err());
        }
    }
}
