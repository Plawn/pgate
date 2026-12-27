use pgate_common::api::ProxyResponse;
use r2e::prelude::*;
use serde::Serialize;

use crate::pg::listener::PgListenerHandle;
use crate::ssh::SshListenerHandle;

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
    listener: PgListenerHandle,
    #[inject]
    ssh_listener: SshListenerHandle,
}

#[routes]
impl ProxyController {
    #[get("/")]
    async fn proxy(&self) -> Json<ProxyResponse> {
        let endpoints = self.listener.endpoints();
        let pg = endpoints.get(&pgate_common::Protocol::Postgres);
        Json(ProxyResponse {
            host: pg.and_then(|e| e.host.clone()),
            port: pg.map_or(0, |e| e.port),
            ca: pg.and_then(|e| e.ca.clone()),
            endpoints,
            ssh: self.ssh_listener.endpoint(),
        })
    }
}
