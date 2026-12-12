//! What `pgate` keeps on disk: one directory per profile under `~/.pgate`.
//!
//! ```text
//! ~/.pgate/
//!   current                    name of the profile used by default
//!   profiles/<name>/
//!     profile.json             active metadata and generation pointer (swapped atomically)
//!     generations/<id>/
//!       key.pem                only for explicit file mode (0600)
//!       cert.pem               short-lived client certificate
//!       ca.pem                 CA that signed it
//!       server-ca.pem          CA of the server's PostgreSQL port, when handed out
//!       refresh_token          0600, only for explicit file token storage
//! ```

mod atomic;
mod generation;
mod home;
mod names;
mod profile;

pub use generation::NewGeneration;
pub use home::{Home, ProfileDir};
pub use names::{is_valid_profile_name, profile_name_for};
pub use profile::{KeyStore, PgEndpoint, Profile, TokenStore, TokenStorePreference};
