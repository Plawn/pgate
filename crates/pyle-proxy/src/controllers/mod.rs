mod access;
pub mod admin;
pub mod certs;
pub mod console;
pub mod databases;
pub mod health;
pub mod info;
pub mod integrations;
mod issuance;
pub mod mdm;
pub mod recordings;
pub mod requests;
pub mod scim;
pub mod ssh;
pub mod sync;
mod webhook;

#[derive(serde::Serialize)]
pub(crate) struct ErrorBody {
    pub error: &'static str,
}

fn store_error(error: crate::store::StoreError) -> r2e::prelude::HttpError {
    use r2e::prelude::*;
    tracing::error!(%error, "state store request failed");
    HttpError::from_status(
        StatusCode::SERVICE_UNAVAILABLE,
        "the state store is unreachable, try again later",
    )
}
