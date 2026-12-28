//! Types shared by `pyled` (proxy + control API) and `pyle` (CLI).
//!
//! This crate stays free of any runtime or framework dependency: it is linked
//! into the CLI, which must not pull r2e.

pub mod access;
pub mod api;
pub mod authentication;
pub mod cast;
pub mod decision;
pub mod devices;
pub mod error;
pub mod health;
pub mod identity;
pub mod lock;
pub mod names;
pub mod reason;
pub use reason::Reason;
pub mod recording;
pub mod ssh;

pub use authentication::{Authentication, StepUp};
pub use error::Error;
pub use identity::Identity;
pub use names::{
    Acr, CertificateSerial, DatabaseName, DeviceId, GroupName, HostName, InstanceName, InvalidName,
    OsUser, RequestId, RoleName, SessionId, Sub, Username,
};
pub use ssh::ResourceKind;

pub use db_core::{Engine, Protocol};
