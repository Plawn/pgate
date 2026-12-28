//! One database of a login, and the libpq environment that reaches it.

use std::path::Path;
use std::time::SystemTime;

use pyle_common::{DatabaseName, RoleName};

use crate::commands::{not_logged_in, selected_profile, unix_secs};
use crate::error::{ErrorKind, Result, fail, fail_as};
use crate::http::Http;
use crate::session;
use crate::store::{Home, PgEndpoint, Profile, ProfileDir};
use crate::tunnel::{ApplicationName, Tunnel};

pub const CERTIFICATE_EXPIRED: &str = "your certificate has expired: run `pyle login`";

/// One database of the current profile, ready to be connected to.
pub(crate) struct Access {
    pub(crate) dir: ProfileDir,
    pub(crate) profile: Profile,
    pub(crate) endpoint: PgEndpoint,
    pub(crate) engine: pyle_common::Engine,
    pub(crate) database: DatabaseName,
    /// What goes in the `user` of the startup message: the role asked for,
    /// else the user name, for which the server picks the role.
    pub(crate) user: String,
    /// Seconds of validity left on the certificate.
    pub(crate) remaining: u64,
}

pub(crate) fn access(
    profile: Option<String>,
    database: DatabaseName,
    role: Option<RoleName>,
) -> Result<Access> {
    let home = Home::locate()?;
    let (dir, profile) = selected_profile(&home, profile)?;
    let mut profile = profile.ok_or_else(not_logged_in)?;

    profile.check_storage()?;
    let now = unix_secs(SystemTime::now());
    if profile.not_after <= now {
        return Err(fail_as(ErrorKind::CertificateExpired, CERTIFICATE_EXPIRED));
    }
    let mut paths = vec![dir.cert_path(&profile)];
    if profile.key_store == crate::store::KeyStore::File {
        paths.push(dir.key_path(&profile));
    }
    for path in paths {
        if !path.is_file() {
            return Err(fail(format!(
                "{} is missing: run `pyle login`",
                path.display()
            )));
        }
    }
    // A profile written before the server said where its port is.
    let engine = profile
        .databases
        .iter()
        .find(|d| d.name == database)
        .map(|d| d.engine)
        .unwrap_or(pyle_common::Engine::Postgres);
    if engine == pyle_common::Engine::Postgres && profile.pg.is_none() {
        session::refresh_pg_endpoint(&Http::new(), &dir, &mut profile)?;
    }
    let endpoint = profile.endpoint(engine.default_protocol())?;
    let remaining = profile.not_after - now;
    let user = role.map_or_else(
        || profile.identity.username.to_string(),
        RoleName::into_string,
    );
    Ok(Access {
        engine,
        user,
        dir,
        profile,
        endpoint,
        database,
        remaining,
    })
}

impl Access {
    pub(crate) fn into_tunnel(self, application: ApplicationName) -> Tunnel {
        Tunnel {
            protocol: self.engine.default_protocol(),
            engine: self.engine,
            profile_server: self.profile.server,
            subject: self.profile.identity.sub,
            local_password: None,
            source: self.dir.into(),
            host: self.endpoint.host,
            port: self.endpoint.port,
            database: self.database.into_string(),
            user: self.user,
            application,
        }
    }

    /// The native listener may have its own host, port and trust roots.
    pub(super) fn proxy_tunnel(self, native: bool) -> Result<Tunnel> {
        let application = ApplicationName::cli("proxy");
        if !native {
            return Ok(self.into_tunnel(application));
        }
        let protocol = pyle_common::Protocol::ClickhouseNative;
        if !self
            .profile
            .databases
            .iter()
            .any(|d| d.name == self.database && d.protocols.contains(&protocol))
        {
            return Err(fail("ClickHouse Native not enabled on this target"));
        }
        let endpoint = self.profile.endpoint(protocol)?;
        Ok(Tunnel {
            protocol,
            host: endpoint.host,
            port: endpoint.port,
            ..self.into_tunnel(application)
        })
    }

    /// The libpq environment of a direct connection to pyled.
    pub(super) fn environment(&self) -> Vec<(&'static str, String)> {
        let path = |path: &Path| path.to_string_lossy().into_owned();
        use pyle_common::Engine;
        if matches!(
            self.engine,
            Engine::Doris | Engine::Mysql | Engine::Clickhouse
        ) {
            let keys = if matches!(self.engine, Engine::Doris | Engine::Mysql) {
                [
                    "MYSQL_HOST",
                    "MYSQL_TCP_PORT",
                    "MYSQL_DATABASE",
                    "MYSQL_USER",
                    "MYSQL_SSL_CERT",
                    "MYSQL_SSL_KEY",
                    "MYSQL_SSL_CA",
                ]
            } else {
                [
                    "CLICKHOUSE_HOST",
                    "CLICKHOUSE_PORT",
                    "CLICKHOUSE_DATABASE",
                    "CLICKHOUSE_USER",
                    "CLICKHOUSE_SSL_CERT",
                    "CLICKHOUSE_SSL_KEY",
                    "CLICKHOUSE_SSL_CA",
                ]
            };
            let mut vars = vec![
                (keys[0], self.endpoint.host.clone()),
                (keys[1], self.endpoint.port.to_string()),
                (keys[2], self.database.to_string()),
                (keys[3], self.user.clone()),
                (keys[4], path(&self.dir.cert_path(&self.profile))),
                (keys[5], path(&self.dir.key_path(&self.profile))),
            ];
            if let Some(ca) = self
                .dir
                .endpoint_ca(&self.profile, self.engine.default_protocol())
            {
                vars.push((keys[6], path(&ca)))
            }
            return vars;
        }
        vec![
            ("PGHOST", self.endpoint.host.clone()),
            ("PGPORT", self.endpoint.port.to_string()),
            ("PGDATABASE", self.database.to_string()),
            ("PGUSER", self.user.clone()),
            ("PGSSLMODE", "verify-full".into()),
            ("PGSSLCERT", path(&self.dir.cert_path(&self.profile))),
            ("PGSSLKEY", path(&self.dir.key_path(&self.profile))),
            (
                "PGSSLROOTCERT",
                match self.dir.server_ca_path(&self.profile) {
                    Some(ca) => path(&ca),
                    // libpq 16 and later: the trust store of the machine.
                    None => "system".into(),
                },
            ),
        ]
    }
}
