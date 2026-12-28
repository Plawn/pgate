//! Persistent storage for SCIM 2.0 users, groups, and immutable external
//! identity bindings (Slack team+user, Teams tenant+OID).

mod external;
mod groups;
mod users;

pub use external::ExternalIdentityRecord;
pub use groups::{ScimGroupPatchOp, ScimGroupRecord};
pub use users::ScimUserRecord;

#[cfg(test)]
mod tests;
