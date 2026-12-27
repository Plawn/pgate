//! Administrator web console. Read-only by default. Write routes are
//! individually enabled and require dedicated roles in the validated JWT.

mod actions;
pub use actions::Action;
pub(crate) use actions::Permissions;
mod assets;
mod read_only;

use std::sync::{Arc, OnceLock};

use pyle_common::api::ConsoleConfigResponse;
use r2e::http::header::HeaderValue;
use r2e::prelude::*;

pub use assets::{index, routes};
pub use read_only::refuse_writes;

use crate::config::PyleSettings;

/// Shared by the HTTP layers, installed when the app is assembled, and by
/// the settings, read after.
#[derive(Clone, Default)]
pub struct Console {
    configured: Arc<OnceLock<Configured>>,
}

struct Configured {
    client_id: String,
    actions: Vec<Action>,
    /// `None`: the console is not served.
    served: Option<Served>,
}

struct Served {
    login: ConsoleConfigResponse,
    content_security_policy: HeaderValue,
}

impl Console {
    fn configure(&self, settings: &PyleSettings) -> Result<(), BootError> {
        let console = &settings.console;
        let served = match console.enabled {
            true => Some(Served {
                login: ConsoleConfigResponse {
                    issuer: settings.auth.issuer.clone(),
                    client_id: console.client_id.clone(),
                },
                content_security_policy: assets::content_security_policy(&settings.auth.issuer)?,
            }),
            false => None,
        };
        let _ = self.configured.set(Configured {
            actions: console.actions.clone(),
            client_id: console.client_id.clone(),
            served,
        });
        Ok(())
    }

    /// The OIDC client of the console, once the settings are read.
    fn client_id(&self) -> Option<&str> {
        Some(self.configured.get()?.client_id.as_str())
    }

    fn served(&self) -> Option<&Served> {
        self.configured.get()?.served.as_ref()
    }

    /// Where the page logs in; `None` when the console is off.
    pub fn login(&self) -> Option<&ConsoleConfigResponse> {
        Some(&self.served()?.login)
    }
}

/// Tells that the settings were applied to [`Console`]: what a controller
/// injects to answer for the console.
#[derive(Clone)]
pub struct ConsoleAccess(pub Console);

#[producer]
pub async fn open_console(
    settings: PyleSettings,
    console: Console,
) -> Result<ConsoleAccess, BootError> {
    console.configure(&settings)?;
    if settings.console.enabled {
        if cfg!(console_built) {
            tracing::info!(client_id = %settings.console.client_id, "web console served under /console");
        } else {
            tracing::warn!(
                "this pyled was compiled without the web console: /console says how to build it"
            );
        }
    }
    Ok(ConsoleAccess(console))
}
