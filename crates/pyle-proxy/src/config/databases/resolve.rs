//! Expansion of `pyle.databases` and `pyle.instances` into a single flat
//! catalog of logical databases.

use std::collections::BTreeMap;

use pyle_common::{DatabaseName, InstanceName, RoleName};

use super::{DatabaseSettings, InstanceDatabaseSettings, InstanceSettings};
use crate::config::PyleSettings;

/// One logical database after merging any parent [`InstanceSettings`].
#[derive(Clone, Debug)]
pub struct ResolvedDatabase {
    pub settings: DatabaseSettings,
    /// Config path of this database for error messages
    /// (e.g. `pyle.databases.demo` or `pyle.instances.pg_prod.databases.billing`).
    pub source: String,
    /// Config path of the `tls_ca` field for error messages.
    pub tls_ca_source: String,
    /// Exact `r2e` config key for each role's password, so `LiveConfigRegistry`
    /// rotates secrets whether defined on an instance or on a database.
    pub role_password_keys: BTreeMap<RoleName, String>,
}

impl PyleSettings {
    /// Expands `pyle.databases` and `pyle.instances` into a single flat map of
    /// logical databases, rejecting duplicate logical database names.
    pub fn resolved_databases(&self) -> Result<BTreeMap<DatabaseName, ResolvedDatabase>, String> {
        let mut resolved = BTreeMap::new();

        for (name, db) in &self.databases {
            let source = format!("pyle.databases.{name}");
            let tls_ca_source = format!("{source}.tls_ca");
            let role_password_keys = db
                .roles
                .keys()
                .map(|role| (role.clone(), format!("{source}.roles.{role}.password")))
                .collect();
            resolved.insert(
                name.clone(),
                ResolvedDatabase {
                    settings: db.clone(),
                    source,
                    tls_ca_source,
                    role_password_keys,
                },
            );
        }

        for (inst_name, inst) in &self.instances {
            for (db_name, overrides) in &inst.databases.0 {
                let entry = merge_instance_db(inst_name, inst, db_name, overrides);
                if let Some(existing) = resolved.get(db_name) {
                    return Err(format!(
                        "database \"{db_name}\" is declared twice: in {} and in {}",
                        existing.source, entry.source
                    ));
                }
                resolved.insert(db_name.clone(), entry);
            }
        }

        Ok(resolved)
    }
}

fn merge_instance_db(
    inst_name: &InstanceName,
    inst: &InstanceSettings,
    db_name: &DatabaseName,
    overrides: &InstanceDatabaseSettings,
) -> ResolvedDatabase {
    let inst_path = format!("pyle.instances.{inst_name}");
    let source = format!("{inst_path}.databases.{db_name}");
    let tls_ca_source = format!("{inst_path}.tls_ca");

    let mut roles = BTreeMap::new();
    let mut role_password_keys = BTreeMap::new();

    if overrides.inherit_roles {
        for (role, role_settings) in &inst.roles {
            roles.insert(role.clone(), role_settings.clone());
            role_password_keys.insert(role.clone(), format!("{inst_path}.roles.{role}.password"));
        }
    }

    for (role, role_settings) in &overrides.roles {
        roles.insert(role.clone(), role_settings.clone());
        role_password_keys.insert(role.clone(), format!("{source}.roles.{role}.password"));
    }

    let mut operations = inst.operations.clone();
    for (role, op) in &overrides.operations {
        operations.insert(role.clone(), op.clone());
    }

    let settings = DatabaseSettings {
        worker: inst.worker.clone(),
        strict_audit: overrides
            .strict_audit
            .clone()
            .or_else(|| inst.strict_audit.clone()),
        operations,
        engine: inst.engine,
        native_port: inst.native_port,
        host: inst.host.clone(),
        port: inst.port,
        dbname: overrides.dbname.clone(),
        tls: inst.tls,
        tls_ca: inst.tls_ca.clone(),
        tls_server_name: inst.tls_server_name.clone(),
        tls_key_exchange: inst.tls_key_exchange,
        auth: inst.auth,
        aws_region: inst.aws_region.clone(),
        roles,
        connect_timeout_secs: overrides
            .connect_timeout_secs
            .unwrap_or(inst.connect_timeout_secs),
        log_queries: overrides.log_queries.unwrap_or(inst.log_queries),
        log_queries_max_bytes: overrides
            .log_queries_max_bytes
            .unwrap_or(inst.log_queries_max_bytes),
        record_sessions: overrides.record_sessions.unwrap_or(inst.record_sessions),
        require_acr: overrides
            .require_acr
            .clone()
            .unwrap_or_else(|| inst.require_acr.clone()),
        max_auth_age_secs: overrides.max_auth_age_secs.or(inst.max_auth_age_secs),
    };

    ResolvedDatabase {
        settings,
        source,
        tls_ca_source,
        role_password_keys,
    }
}
