//! Reconcile past grants with an independently maintained review ledger.
//! The operator controls ledger authenticity (for example via protected Git).
use super::*;
use pyle_common::{
    RequestId, Sub, Username,
    access::{AccessRequest, RequestState},
};

#[derive(Deserialize)]
struct History {
    version: u32,
    requests: Vec<AccessRequest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    id: RequestId,
    database: DatabaseName,
    role: RoleName,
    sub: Sub,
    expires_at: u64,
    reviewer: Username,
    reviewed_at: u64,
    evidence: String,
}

#[derive(serde::Serialize)]
struct Finding {
    id: RequestId,
    database: DatabaseName,
    role: RoleName,
    sub: Sub,
    expires_at: u64,
    status: &'static str,
}

fn reconcile(history: History, reviews: Vec<Review>, now: u64) -> Result<Vec<Finding>> {
    if history.version != output::VERSION {
        return Err(fail("unsupported request export version"));
    }
    let mut ledger = BTreeMap::new();
    for review in reviews {
        if ledger.insert(review.id.clone(), review).is_some() {
            return Err(fail("duplicate review ID"));
        }
    }
    let mut seen = BTreeSet::new();
    let mut findings = Vec::new();
    for item in history.requests {
        if !seen.insert(item.id.clone()) {
            return Err(fail("duplicate request ID"));
        }
        let (decided_by, expires_at) = match item.state {
            RequestState::Approved {
                decided_by,
                expires_at,
                ..
            }
            | RequestState::Expired {
                decided_by,
                expires_at,
                ..
            } => (decided_by, expires_at),
            RequestState::Denied { .. } | RequestState::Pending => continue,
        };
        let status = match ledger.remove(&item.id) {
            Some(review)
                if review.sub != item.sub
                    || review.database != item.database
                    || review.role != item.role
                    || review.expires_at != expires_at
                    || review.reviewer == item.username
                    || review.reviewer == decided_by
                    || review.reviewed_at < expires_at
                    || review.reviewed_at > now
                    || review.evidence.trim().is_empty() =>
            {
                "invalid_review"
            }
            Some(_) => "reviewed",
            None if expires_at > now => "active",
            None => "review_required",
        };
        findings.push(Finding {
            id: item.id,
            database: item.database,
            role: item.role,
            sub: item.sub,
            expires_at,
            status,
        });
    }
    if !ledger.is_empty() {
        return Err(fail(
            "review without a corresponding grant. Check the export period and --all",
        ));
    }
    Ok(findings)
}

pub(super) fn run(history: &Path, ledger: Option<&Path>, format: Format) -> Result<()> {
    let history: History = serde_json::from_slice(
        &std::fs::read(history).map_err(|e| fail(e.to_string()))?,
    )
    .map_err(|e| {
        fail(format!(
            "expected pyle --json admin requests --all output: {e}"
        ))
    })?;
    let reviews = ledger.map(read).transpose()?.unwrap_or_default();
    let items = reconcile(
        history,
        reviews,
        crate::commands::unix_secs(std::time::SystemTime::now()),
    )?;
    let missing = items
        .iter()
        .filter(|item| matches!(item.status, "review_required" | "invalid_review"))
        .count();
    #[derive(serde::Serialize)]
    struct Assessment<'a> {
        grants: &'a [Finding],
        outstanding: usize,
    }
    output::show(
        format,
        || {
            let mut table = String::from("REQUEST  DATABASE  ROLE  EXPIRES  REVIEW\n");
            for item in &items {
                table.push_str(&format!(
                    "{}  {}  {}  {}  {}\n",
                    item.id, item.database, item.role, item.expires_at, item.status
                ));
            }
            table
        },
        || Assessment {
            grants: &items,
            outstanding: missing,
        },
    );
    if missing != 0 {
        return Err(fail(format!(
            "{missing} grants need independent review. Check the review ledger"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_self_review_early_or_mismatched_evidence() {
        for (from, to) in [
            ("carol", "alice"),
            ("carol", "bob"),
            ("1730000400", "1730000300"),
            ("s1", "s2"),
            ("INC-42", "''"),
        ] {
            let history =
                serde_json::from_str(include_str!("../../../../tests/contracts/requests-v1.json"))
                    .unwrap();
            let ledger = include_str!("../../../../examples/access-reviews.yaml").replace(from, to);
            let result =
                reconcile(history, serde_yaml::from_str(&ledger).unwrap(), 1730000500).unwrap();
            assert_eq!(result[0].status, "invalid_review");
        }
    }
}
