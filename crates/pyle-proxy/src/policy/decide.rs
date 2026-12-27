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
        self.evaluate(|view| {
            let actual = view.authorize(identity, database, requested);
            if let Some(rules) = &self.inner.observe {
                // Both policies see exactly the same timestamp and live grants.
                let hypothetical =
                    Evaluation { rules, ..view }.authorize(identity, database, requested);
                if actual != hypothetical {
                    let held = |decision: &Decision| match decision {
                        Decision::Allow(grant) => Some((
                            grant.role.to_string(),
                            grant.request.as_ref().map(|r| r.expires_at),
                        )),
                        Decision::Deny(_) => None,
                    };
                    let active = held(&actual);
                    let candidate = held(&hypothetical);
                    // The client sees only the live decision. Never emit SQL.
                    tracing::info!(
                        target: "pyle::audit",
                        event = "policy_observed_difference",
                        sub = %identity.sub,
                        database,
                        requested,
                        active_role = active.as_ref().map(|(role,_)|role.as_str()),
                        candidate_role = candidate.as_ref().map(|(role,_)|role.as_str()),
                        active_expiry = active.as_ref().and_then(|(_,expiry)|*expiry),
                        candidate_expiry = candidate.as_ref().and_then(|(_,expiry)|*expiry),
                        "candidate policy changed a decision"
                    );
                }
            }
            actual
        })
    }

    pub fn accesses(&self, identity: &Identity) -> Vec<Access> {
        self.evaluate(|view| view.accesses(identity))
    }

    pub fn holds(&self, identity: &Identity, database: &str, role: &str) -> bool {
        self.evaluate(|view| view.holds(identity, database, role))
    }
}
