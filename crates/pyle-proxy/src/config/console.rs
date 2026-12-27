//! `pyle.console`: the web console (read-only by default) of the administrators.

use serde::{Deserialize, Deserializer};

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct ConsoleSettings {
    /// Serve the console under `/console`. `false`: the path answers 404.
    pub enabled: bool,
    /// Opt-in actions. The matching client role and ordinary checks are also required.
    pub actions: Vec<crate::console::Action>,
    /// Public OIDC client the console logs in with. A token issued to it
    /// only reads unless explicit actions are enabled and granted.
    #[serde(deserialize_with = "named")]
    pub client_id: String,
}

impl Default for ConsoleSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            actions: Vec::new(),
            client_id: "pyle-console".into(),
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
