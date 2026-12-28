use super::*;
use crate::store::scim::ScimGroupPatchOp;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct PatchRequest {
    #[serde(alias = "operations", default)]
    pub(super) operations: Vec<PatchOperation>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PatchOperation {
    op: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    value: Option<Value>,
}

pub(super) fn parse_user_patch_active(ops: &[PatchOperation]) -> Result<Option<bool>, HttpError> {
    if ops.is_empty() {
        return Err(HttpError::bad_request("empty SCIM PATCH Operations"));
    }
    let mut result = None;
    for op in ops {
        let verb = op.op.to_ascii_lowercase();
        if !matches!(verb.as_str(), "replace" | "add") {
            return Err(HttpError::bad_request(format!(
                "unsupported SCIM User PATCH op `{}`",
                op.op
            )));
        }
        match op.path.as_deref() {
            Some(p) if p.eq_ignore_ascii_case("active") => {
                let b = op.value.as_ref().and_then(Value::as_bool).ok_or_else(|| {
                    HttpError::bad_request("SCIM `active` value must be a boolean")
                })?;
                result = Some(b);
            }
            None | Some("") => {
                let obj = op
                    .value
                    .as_ref()
                    .and_then(Value::as_object)
                    .ok_or_else(|| HttpError::bad_request("SCIM PATCH value must be an object"))?;
                if let Some(val) = obj.get("active") {
                    let b = val.as_bool().ok_or_else(|| {
                        HttpError::bad_request("SCIM `active` value must be a boolean")
                    })?;
                    result = Some(b);
                }
            }
            Some(other) => {
                return Err(HttpError::bad_request(format!(
                    "unsupported SCIM User PATCH path `{other}`"
                )));
            }
        }
    }
    Ok(result)
}

pub(super) fn parse_group_patch_ops(
    ops: &[PatchOperation],
) -> Result<Vec<ScimGroupPatchOp>, HttpError> {
    if ops.is_empty() {
        return Err(HttpError::bad_request("empty SCIM PATCH Operations"));
    }
    let mut parsed = Vec::with_capacity(ops.len());
    for op in ops {
        let verb = op.op.to_ascii_lowercase();
        let path = op.path.as_deref().unwrap_or("");
        match verb.as_str() {
            "add" if path.is_empty() || path.eq_ignore_ascii_case("members") => {
                let ids = extract_member_ids(op.value.as_ref());
                if ids.is_empty() {
                    return Err(HttpError::bad_request(
                        "SCIM add members requires member values",
                    ));
                }
                parsed.push(ScimGroupPatchOp::Add(ids));
            }
            "remove" if path.eq_ignore_ascii_case("members") && op.value.is_none() => {
                // RFC 7644 §3.5.2.2: remove with path "members" and no value clears all members.
                parsed.push(ScimGroupPatchOp::Replace(Vec::new()));
            }
            "remove" => {
                let mut ids = extract_member_ids(op.value.as_ref());
                if ids.is_empty()
                    && let Some(uid) = parse_member_filter(path)
                {
                    ids.push(uid);
                }
                if ids.is_empty() {
                    return Err(HttpError::bad_request(format!(
                        "unsupported SCIM Group remove path `{path}`"
                    )));
                }
                parsed.push(ScimGroupPatchOp::Remove(ids));
            }
            "replace" if path.eq_ignore_ascii_case("members") => {
                let ids = parse_replace_member_ids(op.value.as_ref())?;
                parsed.push(ScimGroupPatchOp::Replace(ids));
            }
            _ => {
                return Err(HttpError::bad_request(format!(
                    "unsupported SCIM Group PATCH op `{}` path `{path}`",
                    op.op
                )));
            }
        }
    }
    Ok(parsed)
}

/// Strictly validates `replace` on `members`: requires a JSON array where every
/// entry is an object carrying a non-empty string `"value"`, so a malformed
/// payload can never silently wipe all group memberships.
fn parse_replace_member_ids(value: Option<&Value>) -> Result<Vec<String>, HttpError> {
    let arr = value
        .and_then(Value::as_array)
        .ok_or_else(|| HttpError::bad_request("SCIM replace members value must be an array"))?;
    let mut ids = Vec::with_capacity(arr.len());
    for entry in arr {
        let id = entry
            .get("value")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HttpError::bad_request(
                    "each SCIM member entry must have a non-empty string `value`",
                )
            })?;
        ids.push(id.to_owned());
    }
    Ok(ids)
}

fn extract_member_ids(value: Option<&Value>) -> Vec<String> {
    let Some(val) = value else {
        return Vec::new();
    };
    if let Some(arr) = val.as_array() {
        return arr
            .iter()
            .filter_map(|v| v.get("value").and_then(Value::as_str).map(str::to_owned))
            .collect();
    }
    if let Some(s) = val.get("value").and_then(Value::as_str) {
        return vec![s.to_owned()];
    }
    Vec::new()
}

/// Parses `members[value eq "usr_123"]` as sent by Okta / Entra ID SCIM PATCH.
fn parse_member_filter(path: &str) -> Option<String> {
    let inner = path.split('[').nth(1)?.strip_suffix(']')?;
    let rhs = inner
        .split_once("eq")
        .or_else(|| inner.split_once("EQ"))?
        .1
        .trim();
    let unquoted = rhs
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| rhs.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(rhs);
    (!unquoted.is_empty()).then(|| unquoted.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_okta_and_entra_scim_patch_operations() {
        let entra: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "Replace", "path": "active", "value": false}]
        }))
        .unwrap();
        assert_eq!(
            parse_user_patch_active(&entra.operations).unwrap(),
            Some(false)
        );

        let okta: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "replace", "value": {"active": false}}]
        }))
        .unwrap();
        assert_eq!(
            parse_user_patch_active(&okta.operations).unwrap(),
            Some(false)
        );

        // Non-boolean active must fail with 400.
        let bad: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "replace", "path": "active", "value": "false"}]
        }))
        .unwrap();
        assert!(parse_user_patch_active(&bad.operations).is_err());

        // Full remove of members without value clears all members (RFC 7644 §3.5.2.2).
        let clear: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "remove", "path": "members"}]
        }))
        .unwrap();
        assert!(matches!(
            parse_group_patch_ops(&clear.operations).unwrap().as_slice(),
            [ScimGroupPatchOp::Replace(ids)] if ids.is_empty()
        ));

        // Unknown path fails atomically.
        let unknown: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "replace", "path": "unknownField", "value": "x"}]
        }))
        .unwrap();
        assert!(parse_group_patch_ops(&unknown.operations).is_err());

        assert_eq!(
            parse_member_filter(r#"members[value eq "usr_abc123"]"#),
            Some("usr_abc123".into())
        );
        assert_eq!(
            parse_eq_filter(Some(r#"userName eq "alice@corp.example""#), "userName").unwrap(),
            Some("alice@corp.example".into())
        );
    }
}
