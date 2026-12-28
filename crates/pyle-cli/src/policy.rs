//! Offline policy review. No credentials, project or server access required.
mod replay;
mod review;
mod ssh;
use crate::{
    error::{Result, fail},
    output::{self, Format},
};
use clap::Subcommand;
use pyle_common::{DatabaseName, GroupName, Identity, RoleName};
use pyle_policy::{Evaluation, Guidance, Rules};
use serde::Deserialize;
#[derive(serde::Serialize)]
struct Passed {
    passed: usize,
}

#[derive(serde::Serialize)]
#[serde(untagged)]
enum Report {
    Matching { rules: Vec<Row> },
    Diff { added: Vec<Row>, removed: Vec<Row> },
}

impl Report {
    fn sections(&self) -> Vec<(&'static str, &[Row])> {
        match self {
            Self::Matching { rules } => vec![("rules", rules)],
            Self::Diff { added, removed } => vec![("added", added), ("removed", removed)],
        }
    }
}
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub enum Action {
    /// List group grants and requestable roles on one database in a standalone policy.
    WhoCan {
        file: PathBuf,
        database: DatabaseName,
    },
    /// List database grants for one group.
    WhatCan { file: PathBuf, group: GroupName },
    /// Compare standing grants, approval groups and request lifetimes between two files.
    Diff {
        before: PathBuf,
        after: PathBuf,
        /// Exit unsuccessfully on additions or changes to approval conditions.
        #[arg(long)]
        require_review: bool,
    },
    /// Flag expired grants without a matching independent review.
    Review {
        /// JSON export from pyle --json admin requests --all.
        history: PathBuf,
        /// YAML ledger of post-expiry reviews.
        #[arg(long)]
        ledger: Option<PathBuf>,
    },
    /// Check SSH login, forwarding and request expectations offline.
    TestSsh { file: PathBuf, cases: PathBuf },
    /// Review PostgreSQL session opens from an admin audit JSON export without changing access.
    Replay {
        file: PathBuf,
        audit: PathBuf,
        /// Optional YAML map of session IDs to all groups at login.
        #[arg(long)]
        groups: Option<PathBuf>,
    },
    /// Check a list of expected decisions against the same rules as the proxy.
    Test { file: PathBuf, cases: PathBuf },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    identity: Identity,
    database: DatabaseName,
    role: RoleName,
    expect: Expected,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Expected {
    Allow,
    Request,
    Deny,
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = std::fs::read(path).map_err(|e| fail(format!("{}: {e}", path.display())))?;
    serde_yaml::from_slice(&bytes).map_err(|e| fail(format!("{}: {e}", path.display())))
}

fn rules(path: &Path) -> Result<Rules> {
    let rules: Rules = read(path)?;
    check_rules(rules.problems())?;
    Ok(rules)
}

fn check_rules(problems: Vec<String>) -> Result<()> {
    if problems.is_empty() {
        Ok(())
    } else {
        Err(fail(format!("invalid policy: {}", problems.join("; "))))
    }
}

// Compare typed keys, including approvers and lifetimes, independently of YAML order.
#[derive(Clone, serde::Serialize, PartialOrd, Ord, PartialEq, Eq)]
struct Row {
    group: GroupName,
    database: DatabaseName,
    role: RoleName,
    mode: &'static str,
    ttl: Option<u64>,
    approvers: BTreeSet<GroupName>,
}

fn rows(path: &Path) -> Result<BTreeSet<Row>> {
    let policy = rules(path)?;
    let mut result = BTreeSet::new();
    for rule in policy.rules {
        for role in rule.roles {
            result.insert(Row {
                group: rule.group.clone(),
                database: rule.database.clone(),
                role,
                mode: "allow",
                ttl: None,
                approvers: BTreeSet::new(),
            });
        }
    }
    for rule in policy.requestable {
        for role in rule.roles {
            result.insert(Row {
                group: rule.group.clone(),
                database: rule.database.clone(),
                role,
                mode: "request",
                ttl: Some(rule.max_ttl_secs.get()),
                approvers: rule.approvers.iter().cloned().collect(),
            });
        }
    }
    Ok(result)
}

pub fn execute(action: Action, format: Format) -> Result<()> {
    let mut review = false;
    let report = match action {
        Action::Review { history, ledger } => {
            return review::run(&history, ledger.as_deref(), format);
        }
        Action::TestSsh { file, cases } => return ssh::check(&file, &cases, format),
        Action::WhoCan { file, database } => Report::Matching {
            rules: rows(&file)?
                .into_iter()
                .filter(|r| r.database == database)
                .collect(),
        },
        Action::WhatCan { file, group } => Report::Matching {
            rules: rows(&file)?
                .into_iter()
                .filter(|r| r.group == group)
                .collect(),
        },
        Action::Diff {
            before,
            after,
            require_review,
        } => {
            let old = rows(&before)?;
            let new = rows(&after)?;
            review = require_review && !new.is_subset(&old);
            Report::Diff {
                added: new.difference(&old).cloned().collect(),
                removed: old.difference(&new).cloned().collect(),
            }
        }
        Action::Replay {
            file,
            audit,
            groups,
        } => {
            return replay::run(&file, &audit, groups.as_deref(), format);
        }
        Action::Test { file, cases } => {
            let rules = rules(&file)?;
            let cases: Vec<Case> = read(&cases)?;
            if cases.is_empty() {
                return Err(fail("no policy cases"));
            }
            let view = Evaluation {
                rules: &rules,
                grants: &[],
                now: 0,
            };
            for (index, case) in cases.iter().enumerate() {
                if !rules.rules.iter().any(|r| r.database == case.database)
                    && !rules
                        .requestable
                        .iter()
                        .any(|r| r.database == case.database)
                {
                    return Err(fail(format!(
                        "case {}: unknown database {}",
                        index + 1,
                        case.database
                    )));
                }
                let actual = match view.explain_role(&case.identity, &case.database, &case.role) {
                    Guidance::Allow(_) => Expected::Allow,
                    Guidance::Request { .. } => Expected::Request,
                    Guidance::Deny => Expected::Deny,
                };
                if actual != case.expect {
                    return Err(fail(format!(
                        "case {}: expected {:?}, got {actual:?}",
                        index + 1,
                        case.expect
                    )));
                }
            }
            output::show(
                format,
                || format!("{} policy cases passed\n", cases.len()),
                || Passed {
                    passed: cases.len(),
                },
            );
            return Ok(());
        }
    };
    output::show(
        format,
        || {
            let mut text = String::new();
            for (change, rows) in report.sections() {
                for r in rows {
                    text.push_str(&format!(
                        "{change}  {}  {}  {}  {}",
                        r.group, r.database, r.role, r.mode
                    ));
                    if let Some(ttl) = r.ttl {
                        text.push_str(&format!("  {ttl}s  {:?}", r.approvers));
                    }
                    text.push('\n');
                }
            }
            if text.is_empty() {
                "No matching rules or changes.\n".into()
            } else {
                text
            }
        },
        || &report,
    );
    if review {
        return Err(fail(
            "policy adds or changes rights. Review the diff before deployment",
        ));
    }
    Ok(())
}
