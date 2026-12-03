//! `pgate.console`: the read-only web console of the administrators.

use serde::{Deserialize, Deserializer};

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct ConsoleSettings {
    /// Serve the console under `/console`. `false`: the path answers 404.
    pub enabled: bool,
    /// Public OIDC client the console logs in with. A token issued to it
    /// only reads, whether the console is served or not.
    #[serde(deserialize_with = "named")]
    pub client_id: String,
}

impl Default for ConsoleSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            client_id: "pgate-console".into(),
        }
    }
}

/// A client without a name would make every token without `azp` one of the
/// console.
fn named<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let name = String::deserialize(deserializer)?;
    if name.trim().is_empty() {
        return Err(serde::de::Error::custom("client_id is empty"));
    }
    Ok(name)
}
