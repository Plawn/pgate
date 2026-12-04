//! `pgate db connect`, `pgate db env`, `pgate db proxy`: three ways to hand
//! the certificate of the current login to a PostgreSQL client.

mod access;
mod connect;
mod env;
mod proxy;

pub(crate) use self::access::access;
pub use self::connect::connect;
pub use self::env::env;
pub use self::proxy::{ProxyOptions, proxy};
