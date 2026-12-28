//! The catalog: the targets of `pyle.databases`, built at boot.

use std::collections::BTreeMap;
use std::sync::Arc;

use pyle_common::DatabaseName;
use r2e::prelude::*;

use super::{Issuers, Target};
use crate::config::{PyleSettings, UpstreamTls};
use crate::pem_source;

/// The targets of `pyle.databases`.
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
pub async fn load_targets(
    settings: PyleSettings,
    live: r2e::config::LiveConfigRegistry,
) -> Result<Targets, BootError> {
    let issuers = Issuers::from_settings(&settings).await?;
    let mut targets = Vec::new();
    for (name, database) in &settings.databases {
        let ca = match (&database.tls, &database.tls_ca) {
            (UpstreamTls::VerifyFull, Some(source)) => Some(pem_source::read(
                source,
                &format!("pyle.databases.{name}.tls_ca"),
            )?),
            _ => None,
        };
        let target = Target::with_live_issuers(name, database, ca.as_deref(), &issuers, Some(&live))
            .map_err(|e| format!("pyle.databases.{name}: {e}"))?;
        targets.push(target);
    }
    Ok(Targets::new(targets))
}
