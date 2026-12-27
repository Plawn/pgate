//! Types shared by `pgated` (proxy + control API) and `pgate` (CLI).
//!
//! This crate stays free of any runtime or framework dependency: it is linked
//! into the CLI, which must not pull r2e.

pub mod access;
pub mod api;
pub mod authentication;
pub mod cast;
pub mod devices;
pub mod error;
pub mod identity;
pub mod lock;
pub mod names;
pub mod recording;
pub mod ssh;

pub use authentication::{Authentication, StepUp};
pub use error::Error;
pub use identity::Identity;
pub use names::{
    Acr, DatabaseName, GroupName, HostName, InvalidName, OsUser, RequestId, RoleName, SessionId,
    Sub, Username,
};
pub use ssh::ResourceKind;

pub use db_core::{Engine, Protocol};
