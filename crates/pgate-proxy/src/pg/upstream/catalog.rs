//! The catalog: the targets of `pgate.databases`, built at boot.

use std::collections::BTreeMap;
use std::sync::Arc;

use pgate_common::DatabaseName;
use r2e::prelude::*;

use super::{DatabaseCa, Target};
use crate::config::{PgateSettings, UpstreamTls};

/// The targets of `pgate.databases`.
#[derive(Clone, Default)]
pub struct Targets(Arc<BTreeMap<DatabaseName, Arc<Target>>>);

impl Targets {
    pub fn new(targets: impl IntoIterator<Item = Target>) -> Self {
        Self(Arc::new(
            targets
                .into_iter()
                .map(|target| (target.name.clone(), Arc::new(target)))
                .collect(),
        ))
    }

    pub fn get(&self, name: &str) -> Option<&Arc<Target>> {
        self.0.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Target>> {
        self.0.values()
    }
}

#[producer]
pub async fn load_targets(settings: PgateSettings) -> Result<Targets, BootError> {
    let database_ca = DatabaseCa::from_settings(&settings)?;
    let mut targets = Vec::new();
    for (name, database) in &settings.databases {
        let ca = match (&database.tls, &database.tls_ca) {
            (UpstreamTls::VerifyFull, Some(path)) => Some(
                std::fs::read_to_string(path)
                    .map_err(|e| format!("pgate.databases.{name}.tls_ca {path}: {e}"))?,
            ),
            _ => None,
        };
        let target =
            Target::with_database_ca(name, database, ca.as_deref(), database_ca.clone())
                .map_err(|e| format!("pgate.databases.{name}: {e}"))?;
        targets.push(target);
    }
    Ok(Targets::new(targets))
}
