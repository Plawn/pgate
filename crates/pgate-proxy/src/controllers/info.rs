use r2e::prelude::*;
use serde::Serialize;

use crate::pg::listener::PgListenerHandle;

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
