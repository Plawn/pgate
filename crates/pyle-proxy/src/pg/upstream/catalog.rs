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
    let databases = settings.resolved_databases()?;
    let issuers = Issuers::from_settings(&settings).await?;
    let mut targets = Vec::new();
    for (name, resolved) in &databases {
        let ca = match (&resolved.settings.tls, &resolved.settings.tls_ca) {
            (UpstreamTls::VerifyFull, Some(source)) => {
                Some(pem_source::read(source, &resolved.tls_ca_source)?)
            }
            _ => None,
        };
        let target = Target::with_live_issuers(
            name,
            &resolved.settings,
            ca.as_deref(),
            &issuers,
            Some(&live),
            Some(&resolved.role_password_keys),
        )
        .map_err(|e| format!("{}: {e}", resolved.source))?;
        targets.push(target);
    }
    Ok(Targets::new(targets))
}
