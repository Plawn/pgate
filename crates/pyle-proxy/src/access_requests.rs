//! Access for a time, on request: see docs/access/access-requests.md.

mod grants;
mod service;
pub mod webhook;

pub use self::grants::{CreateGrants, Grants, create_grants};
pub use self::service::{
    AccessRequests, CreateAccessRequests, RequestError, Verdict, create_access_requests,
};
