use super::*;
use crate::store::scim::ScimGroupPatchOp;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct PatchRequest {
    #[serde(alias = "operations", default)]
    operations: Vec<PatchOperation>,
}

#[derive(Debug, Deserialize)]
struct PatchOperation {
    #[serde(rename = "op")]
    verb: Verb,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    value: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(from = "String")]
enum Verb {
    Add,
    Replace,
    Remove,
    Unsupported(String),
}

impl From<String> for Verb {
    fn from(raw: String) -> Self {
        if raw.eq_ignore_ascii_case("add") {
            Self::Add
        } else if raw.eq_ignore_ascii_case("replace") {
            Self::Replace
        } else if raw.eq_ignore_ascii_case("remove") {
            Self::Remove
        } else {
            // Report unknown verbs as a SCIM 400, just like unsupported paths.
            Self::Unsupported(raw)
        }
    }
}

impl PatchRequest {
    fn operations(&self) -> Result<&[PatchOperation], HttpError> {
        if self.operations.is_empty() {
            return Err(HttpError::bad_request("empty SCIM PATCH Operations"));
        }
        Ok(&self.operations)
    }

    pub(super) fn user_active(&self) -> Result<Option<bool>, HttpError> {
        let mut result = None;
        for op in self.operations()? {
            match &op.verb {
                Verb::Add | Verb::Replace => {}
                Verb::Remove => {
                    return Err(HttpError::bad_request(
                        "unsupported SCIM User PATCH op `remove`",
                    ));
                }
                Verb::Unsupported(name) => {
                    return Err(HttpError::bad_request(format!(
                        "unsupported SCIM User PATCH op `{name}`"
                    )));
                }
            }
            let value = match op.path.as_deref() {
                Some(p) if p.eq_ignore_ascii_case("active") => op.value.as_ref(),
                None | Some("") => {
                    let obj = op
                        .value
                        .as_ref()
                        .and_then(Value::as_object)
                        .ok_or_else(|| {
                            HttpError::bad_request("SCIM PATCH value must be an object")
                        })?;
                    let Some(value) = obj.get("active") else {
                        continue;
                    };
                    Some(value)
                }
                Some(other) => {
                    return Err(HttpError::bad_request(format!(
                        "unsupported SCIM User PATCH path `{other}`"
                    )));
                }
            };
            result =
                Some(value.and_then(Value::as_bool).ok_or_else(|| {
                    HttpError::bad_request("SCIM `active` value must be a boolean")
                })?);
        }
        Ok(result)
    }

    pub(super) fn group_ops(&self) -> Result<Vec<ScimGroupPatchOp>, HttpError> {
        self.operations()?
            .iter()
            .map(PatchOperation::group_op)
            .collect()
    }
}

impl PatchOperation {
    fn group_op(&self) -> Result<ScimGroupPatchOp, HttpError> {
        let path = self.path.as_deref().unwrap_or("");
        let members = path.eq_ignore_ascii_case("members");
        let value = self.value.as_ref();
        match &self.verb {
            Verb::Add if path.is_empty() || members => {
                let ids = extract_member_ids(value);
                if ids.is_empty() {
                    return Err(HttpError::bad_request(
                        "SCIM add members requires member values",
                    ));
                }
                Ok(ScimGroupPatchOp::Add(ids))
            }
            // RFC 7644 §3.5.2.2 removes all members when no value is supplied.
            Verb::Remove if members && value.is_none() => Ok(ScimGroupPatchOp::Replace(Vec::new())),
            Verb::Remove => {
                let mut ids = extract_member_ids(value);
                if ids.is_empty() {
                    ids.push(parse_member_filter(path).ok_or_else(|| {
                        HttpError::bad_request(format!(
                            "unsupported SCIM Group remove path `{path}`"
                        ))
                    })?);
                }
                Ok(ScimGroupPatchOp::Remove(ids))
            }
            Verb::Replace if members => {
                parse_replace_member_ids(value).map(ScimGroupPatchOp::Replace)
            }
            Verb::Unsupported(name) => Err(HttpError::bad_request(format!(
                "unsupported SCIM Group PATCH op `{name}` path `{path}`"
            ))),
            Verb::Add | Verb::Replace => Err(HttpError::bad_request(format!(
                "unsupported SCIM Group PATCH path `{path}`"
            ))),
        }
    }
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
    fn verbs_are_case_insensitive_and_unknown_operations_reject_the_whole_patch() {
        let patch = |verb: &str| {
            serde_json::from_value::<PatchRequest>(json!({
                "operations":[
                    {"op":"aDd","path":"members","value":{"value":"alice"}},
                    {"op":verb,"path":"members"}
                ]
            }))
            .unwrap()
        };
        assert!(matches!(patch("REMOVE").group_ops().unwrap().as_slice(),
            [ScimGroupPatchOp::Add(_),ScimGroupPatchOp::Replace(ids)] if ids.is_empty()));
        assert!(patch("merge").group_ops().is_err());
    }

    #[test]
    fn parses_okta_and_entra_scim_patch_operations() {
        let entra: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "Replace", "path": "active", "value": false}]
        }))
        .unwrap();
        assert_eq!(entra.user_active().unwrap(), Some(false));

        let okta: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "replace", "value": {"active": false}}]
        }))
        .unwrap();
        assert_eq!(okta.user_active().unwrap(), Some(false));

        // Non-boolean active must fail with 400.
        let bad: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "replace", "path": "active", "value": "false"}]
        }))
        .unwrap();
        assert!(bad.user_active().is_err());

        // Full remove of members without value clears all members (RFC 7644 §3.5.2.2).
        let clear: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "remove", "path": "members"}]
        }))
        .unwrap();
        assert!(matches!(
            clear.group_ops().unwrap().as_slice(),
            [ScimGroupPatchOp::Replace(ids)] if ids.is_empty()
        ));

        // Unknown path fails atomically.
        let unknown: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "replace", "path": "unknownField", "value": "x"}]
        }))
        .unwrap();
        assert!(unknown.group_ops().is_err());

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
