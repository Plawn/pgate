//! Attach the latest immutable snapshots to a single clock reading.
use super::*;
use pyle_policy::Evaluation;

impl Policy {
    fn evaluate<T>(&self, f: impl FnOnce(Evaluation<'_>) -> T) -> T {
        f(Evaluation {
            rules: &self.rules(),
            grants: &self.inner.grants.snapshot(),
            now: crate::locks::unix_now(),
        })
    }

    pub fn authorize(&self, identity: &Identity, database: &str, requested: &str) -> Decision {
        self.evaluate(|view| view.authorize(identity, database, requested))
    }

    pub fn accesses(&self, identity: &Identity) -> Vec<Access> {
        self.evaluate(|view| view.accesses(identity))
    }

    pub fn holds(&self, identity: &Identity, database: &str, role: &str) -> bool {
        self.evaluate(|view| view.holds(identity, database, role))
    }
}
