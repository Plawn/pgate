use pgate_common::api::ProxyResponse;
use r2e::prelude::*;
use serde::Serialize;

use crate::config::PgateSettings;
use crate::pg::listener::PgListenerHandle;
use crate::pg::tls::PgTls;

#[derive(Serialize)]
pub struct Info {
    pub name: &'static str,
    pub version: &'static str,
    /// Address the PostgreSQL port is bound to; `null` until it is serving.
    pub pg_listen: Option<String>,
}

/// Unauthenticated build/liveness information. Carries no secret.
#[controller(path = "/api/v1/info")]
pub struct InfoController {
    #[inject]
    listener: PgListenerHandle,
}

#[routes]
impl InfoController {
    #[get("/")]
    async fn info(&self) -> Json<Info> {
        Json(Info {
            name: "pgated",
            version: env!("CARGO_PKG_VERSION"),
            pg_listen: self.listener.local_addr().map(|a| a.to_string()),
        })
    }
}

/// Where the PostgreSQL port is and how to trust it. Public: it says nothing
/// a port scan and a TLS handshake would not.
#[controller(path = "/api/v1/proxy")]
pub struct ProxyController {
    #[inject]
    settings: PgateSettings,
    #[inject]
    listener: PgListenerHandle,
    #[inject]
    tls: PgTls,
}

#[routes]
impl ProxyController {
    #[get("/")]
    async fn proxy(&self) -> Json<ProxyResponse> {
        let listener = &self.settings.listener;
        let bound = self.listener.local_addr().map(|addr| addr.port());
        let configured = || listener.listen.rsplit(':').next()?.parse().ok();
        Json(ProxyResponse {
            host: listener
                .public_host
                .clone()
                .filter(|host| !host.is_empty()),
            port: listener
                .public_port
                .or(bound)
                .or_else(configured)
                .unwrap_or(5432),
            ca: self.tls.ca_pem().map(str::to_owned),
        })
    }
}
