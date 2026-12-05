//! `pgate mcp`: the databases of the login, read only, for a coding agent
//! that speaks the Model Context Protocol on its standard input and output
//! (docs/usage/mcp.md). The agent gets no key, no certificate and no password: it
//! asks for rows, and pgated sees sessions of `pgate-mcp/<client>`.

mod calls;
mod errors;
mod server;
mod sessions;
mod tools;

pub use self::server::serve;
