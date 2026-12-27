//! Test SSH policy independently of network reachability and target keys.
use super::*;
use pyle_common::{HostName, OsUser};
use pyle_policy::ssh::{SshPolicyRule, SshRequestableRule, explain};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    #[serde(default)]
    ssh_rules: Vec<SshPolicyRule>,
    #[serde(default)]
    ssh_requestable: Vec<SshRequestableRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    identity: Identity,
    host: HostName,
    /// Omit to exercise the protocol's implicit login.
    login: Option<OsUser>,
    expect: Expected,
    forwarding: Option<bool>,
    max_ttl_secs: Option<u64>,
}

pub(super) fn check(file: &Path, cases: &Path, format: Format) -> Result<()> {
    let policy: Policy = read(file)?;
    let cases: Vec<Login> = read(cases)?;
    let mut keys = BTreeSet::new();
    for r in &policy.ssh_rules {
        if r.logins.is_empty() || !keys.insert((&r.group, &r.host)) {
            return Err(fail("empty or duplicate SSH rule"));
        }
    }
    keys.clear();
    for r in &policy.ssh_requestable {
        if r.logins.is_empty() || r.approvers.is_empty() || !keys.insert((&r.group, &r.host)) {
            return Err(fail("invalid requestable SSH rule"));
        }
    }
    if cases.is_empty() {
        return Err(fail("no SSH policy cases"));
    }
    for (i, case) in cases.iter().enumerate() {
        if !policy.ssh_rules.iter().any(|r| r.host == case.host)
            && !policy.ssh_requestable.iter().any(|r| r.host == case.host)
        {
            return Err(fail(format!(
                "case {}: unknown SSH host {}",
                i + 1,
                case.host
            )));
        }
        let guidance = explain(
            &policy.ssh_rules,
            &policy.ssh_requestable,
            &case.identity,
            &case.host,
            case.login.as_deref().unwrap_or_default(),
        );
        let (actual, forwarding, ttl) = match guidance {
            Guidance::Allow(grant) => (Expected::Allow, grant.allow_port_forwarding, None),
            Guidance::Request { max_ttl_secs } => {
                (Expected::Request, false, Some(max_ttl_secs.get()))
            }
            Guidance::Deny => (Expected::Deny, false, None),
        };
        if actual != case.expect
            || case.forwarding.is_some_and(|v| v != forwarding)
            || case.max_ttl_secs.is_some_and(|v| Some(v) != ttl)
        {
            return Err(fail(format!(
                "case {}: expected {:?}, forwarding {:?}, TTL {:?}, got {actual:?}, forwarding {forwarding}, TTL {ttl:?}",
                i + 1,
                case.expect,
                case.forwarding,
                case.max_ttl_secs
            )));
        }
    }
    output::show(
        format,
        || format!("{} SSH policy cases passed\n", cases.len()),
        || json!({"passed":cases.len()}),
    );
    Ok(())
}
