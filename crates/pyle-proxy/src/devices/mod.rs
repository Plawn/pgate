//! Device enrollment and per-resource minimum trust. The database, never
//! client metadata, is authoritative for device ownership and approval.

mod enrollment;
mod inventory;
mod policy;
#[cfg(test)]
mod tests;

pub(crate) use enrollment::Enrollment;
pub use enrollment::{bind, challenge};
pub use inventory::{decide, inventory, unavailable};
pub use policy::{DeviceSettings, EffectiveRequirements, Mode, Requirement, Rule, valid_id};
