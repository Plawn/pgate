//! One database of a login, and the libpq environment that reaches it.

use std::path::Path;
use std::time::SystemTime;

use pgate_common::{DatabaseName, RoleName};

use crate::commands::{not_logged_in, selected_profile, unix_secs};
use crate::error::{ErrorKind, Result, fail, fail_as};
use crate::http::Http;
use crate::session;
use crate::store::{Home, PgEndpoint, ProfileDir};

pub const CERTIFICATE_EXPIRED: &str = "your certificate has expired: run `pgate login`";

/// One database of the current profile, ready to be connected to.
pub(crate) struct Access {
    pub(crate) dir: ProfileDir,
    pub(crate) endpoint: PgEndpoint,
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

    let now = unix_secs(SystemTime::now());
    if profile.not_after <= now {
        return Err(fail_as(ErrorKind::CertificateExpired, CERTIFICATE_EXPIRED));
    }
    for path in [dir.key_path(), dir.cert_path()] {
        if !path.is_file() {
            return Err(fail(format!(
                "{} is missing: run `pgate login`",
                path.display()
            )));
        }
    }
    // A profile written before the server said where its port is.
    if profile.pg.is_none() {
        session::refresh_pg_endpoint(&Http::new(), &dir, &mut profile)?;
    }
    let endpoint = profile.pg.clone().ok_or_else(not_logged_in)?;
    Ok(Access {
        user: role.map_or_else(
            || profile.identity.username.to_string(),
            RoleName::into_string,
        ),
        dir,
        endpoint,
        database,
        remaining: profile.not_after - now,
    })
}

impl Access {
    /// The libpq environment of a direct connection to pgated.
    pub(super) fn environment(&self) -> Vec<(&'static str, String)> {
        let path = |path: &Path| path.to_string_lossy().into_owned();
        vec![
            ("PGHOST", self.endpoint.host.clone()),
            ("PGPORT", self.endpoint.port.to_string()),
            ("PGDATABASE", self.database.to_string()),
            ("PGUSER", self.user.clone()),
            ("PGSSLMODE", "verify-full".into()),
            ("PGSSLCERT", path(&self.dir.cert_path())),
            ("PGSSLKEY", path(&self.dir.key_path())),
            (
                "PGSSLROOTCERT",
                match self.dir.server_ca_path() {
                    Some(ca) => path(&ca),
                    // libpq 16 and later: the trust store of the machine.
                    None => "system".into(),
                },
            ),
        ]
    }
}
