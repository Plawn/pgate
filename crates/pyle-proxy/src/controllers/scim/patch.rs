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
    value: PatchValue,
}

// Only an omitted value can clear the entire group. Invalid inputs are
// retained until the controller can return a SCIM 400 for the whole patch.
#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum PatchValue {
    #[default]
    #[serde(skip)]
    Missing,
    Boolean(bool),
    Active {
        active: bool,
    },
    Members(Vec<ScimMemberRef>),
    Member(ScimMemberRef),
    Invalid(serde::de::IgnoredAny),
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
            let active = match (op.path.as_deref(), &op.value) {
                (Some(path), PatchValue::Boolean(active))
                    if path.eq_ignore_ascii_case("active") =>
                {
                    *active
                }
                (None | Some(""), PatchValue::Active { active }) => *active,
                (Some(path), _) if !path.is_empty() && !path.eq_ignore_ascii_case("active") => {
                    return Err(HttpError::bad_request(format!(
                        "unsupported SCIM User PATCH path `{path}`"
                    )));
                }
                _ => {
                    return Err(HttpError::bad_request(
                        "SCIM `active` value must be a boolean",
                    ));
                }
            };
            result = Some(active);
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
        let ids = |entries: &[ScimMemberRef]| {
            entries
                .iter()
                .map(|entry| entry.value.as_str().to_owned())
                .collect()
        };
        match (&self.verb, &self.value) {
            (Verb::Remove, PatchValue::Missing) if members => {
                Ok(ScimGroupPatchOp::Replace(Vec::new()))
            }
            (Verb::Remove, PatchValue::Missing) => {
                let id = parse_member_filter(path).ok_or_else(|| {
                    HttpError::bad_request(format!("unsupported SCIM Group remove path `{path}`"))
                })?;
                Ok(ScimGroupPatchOp::Remove(vec![id]))
            }
            (Verb::Replace, PatchValue::Members(entries)) if members => {
                Ok(ScimGroupPatchOp::Replace(ids(entries)))
            }
            (Verb::Add | Verb::Remove, value) if members || path.is_empty() => {
                let entries = match value {
                    PatchValue::Members(entries) if !entries.is_empty() => entries.as_slice(),
                    PatchValue::Member(entry) => std::slice::from_ref(entry),
                    _ => {
                        return Err(HttpError::bad_request(
                            "expected non-empty SCIM member values",
                        ));
                    }
                };
                if matches!(self.verb, Verb::Add) {
                    Ok(ScimGroupPatchOp::Add(ids(entries)))
                } else {
                    Ok(ScimGroupPatchOp::Remove(ids(entries)))
                }
            }
            (Verb::Unsupported(name), _) => Err(HttpError::bad_request(format!(
                "unsupported SCIM Group PATCH op `{name}` path `{path}`"
            ))),
            _ => Err(HttpError::bad_request(format!(
                "unsupported SCIM Group PATCH path or value for `{path}`"
            ))),
        }
    }
}

/// Parses `members[value eq "usr_123"]` as sent by Okta / Entra ID SCIM PATCH.
fn parse_member_filter(path: &str) -> Option<String> {
    let (attr, inner) = path.split_once('[')?;
    if !attr.eq_ignore_ascii_case("members") {
        return None;
    }
    let inner = inner.strip_suffix(']')?.trim();
    let (field, rest) = inner.split_once(char::is_whitespace)?;
    let (operator, rhs) = rest.trim_start().split_once(char::is_whitespace)?;
    if !field.eq_ignore_ascii_case("value") || !operator.eq_ignore_ascii_case("eq") {
        return None;
    }
    let rhs = rhs.trim();
    let id = match rhs.chars().next()? {
        '"' => serde_json::from_str::<String>(rhs).ok()?,
        '\'' => rhs.strip_prefix('\'')?.strip_suffix('\'')?.to_owned(),
        _ if !rhs.contains(['[', ']', '"', '\'']) && !rhs.contains(char::is_whitespace) => {
            rhs.to_owned()
        }
        _ => return None,
    };
    MemberId::try_from(id).ok().map(|id| id.as_str().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_values_never_clear_or_partially_update_a_group() {
        for verb in ["add", "remove", "replace"] {
            for value in [
                json!(null),
                json!([{"value":"alice"},{}]),
                json!([{"value":" "}]),
                json!([{"value":7}]),
                json!("alice"),
                json!(["alice"]),
                json!([["alice"]]),
            ] {
                let patch: PatchRequest = serde_json::from_value(json!({
                    "Operations": [{"op":verb, "path":"members", "value":value}]
                }))
                .unwrap();
                assert!(patch.group_ops().is_err(), "{verb} {value}");
            }
        }
        for path in [
            "other[value eq 123]",
            "members[name eq 123]",
            "members[value eq 123]junk",
            "members[value eq 123][other]",
        ] {
            assert!(parse_member_filter(path).is_none(), "{path}");
        }
    }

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
