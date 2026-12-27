//! Dedicated workload issuer. Only reached with signature, issuer, audience
//! and time claims already checked by the server's OIDC validator.
use super::{HttpError, PyleIdentity, StandardClaims};
use pyle_common::{GroupName, Identity};
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, tag = "provider", rename_all = "snake_case")]
pub enum Workload {
    Github {
        repository: String,
        repository_id: String,
        branch: String,
        environment: String,
        workflow_ref: String,
        group: GroupName,
    },
    Gitlab {
        project_path: String,
        project_id: String,
        branch: String,
        environment: String,
        group: GroupName,
    },
    Kubernetes {
        namespace: String,
        service_account: String,
        uid: String,
        group: GroupName,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct Job {
    pub expires: u64,
    pub source: String,
    pub commit: Option<String>,
    pub run: String,
}

fn denied() -> HttpError {
    HttpError::forbidden("workload claims do not match the configured job")
}

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Workload {
    pub(super) fn authenticate(
        &self,
        claims: &StandardClaims,
        now: u64,
    ) -> Result<PyleIdentity, HttpError> {
        let issued_at = claims.iat.filter(|iat| *iat <= now).ok_or_else(denied)?;
        // Reusing a token must never extend the original job window.
        let expires = claims
            .exp
            .ok_or_else(denied)?
            .min(issued_at.saturating_add(300));
        if expires <= now || claims.sub.is_empty() {
            return Err(denied());
        }
        let text = |name: &str| {
            claims
                .get(name)
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(denied)
        };
        let matches = |name: &str, expected: &str| {
            if text(name)? == expected {
                Ok(())
            } else {
                Err(denied())
            }
        };
        let number = |name: &str| text(name)?.parse::<u64>().map_err(|_| denied());
        let sha = || {
            let hash = text("sha")?;
            if !matches!(hash.len(), 40 | 64) || !hash.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(denied());
            }
            Ok(Some(hash.to_owned()))
        };
        let (source, run, commit, group) = match self {
            Self::Github {
                repository,
                repository_id,
                branch,
                environment,
                workflow_ref,
                group,
            } => {
                matches("repository", repository)?;
                matches("repository_id", repository_id)?;
                matches("ref", &format!("refs/heads/{branch}"))?;
                matches("environment", environment)?;
                matches("workflow_ref", workflow_ref)?;
                matches("event_name", "push")?;
                let run = format!(
                    "gh:{}:{}:{}",
                    number("repository_id")?,
                    number("run_id")?,
                    number("run_attempt")?
                );
                (repository.clone(), run, sha()?, group)
            }
            Self::Gitlab {
                project_path,
                project_id,
                branch,
                environment,
                group,
            } => {
                matches("project_path", project_path)?;
                matches("project_id", project_id)?;
                matches("ref_type", "branch")?;
                matches("ref", branch)?;
                matches("environment", environment)?;
                matches("pipeline_source", "push")?;
                let run = format!(
                    "gl:{}:{}:{}",
                    number("project_id")?,
                    number("pipeline_id")?,
                    number("job_id")?
                );
                (project_path.clone(), run, sha()?, group)
            }
            Self::Kubernetes {
                namespace,
                service_account,
                uid,
                group,
            } => {
                let info = claims.get("kubernetes.io").ok_or_else(denied)?;
                let expected = format!("system:serviceaccount:{namespace}:{service_account}");
                if claims.sub != expected
                    || namespace.is_empty()
                    || uid.is_empty()
                    || service_account.is_empty()
                    || info["namespace"].as_str() != Some(namespace)
                    || info["serviceaccount"]["name"].as_str() != Some(service_account)
                    || info["serviceaccount"]["uid"].as_str() != Some(uid)
                {
                    return Err(denied());
                }
                let pod = info["pod"]["uid"]
                    .as_str()
                    .filter(|id| {
                        !id.is_empty()
                            && id.len() <= 64
                            && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    })
                    .ok_or_else(denied)?;
                (expected, format!("k8s:{uid}:{pod}"), None, group)
            }
        };
        // The certificate CN has a 64-character limit. Keep the complete
        // run ID in the signed username and audit record even for two UUIDs.
        let subject = if run.len() > 64 {
            use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
            use sha2::{Digest, Sha256};
            format!(
                "job:{}",
                URL_SAFE_NO_PAD.encode(Sha256::digest(run.as_bytes()))
            )
        } else {
            run.clone()
        };
        let identity =
            Identity::parse(subject, run.clone(), vec![group.to_string()]).map_err(|_| denied())?;
        Ok(PyleIdentity {
            identity,
            roles: Vec::new(),
            console: None,
            issued_at,
            token_expiry: Some(expires),
            admin_from_role: false,
            admin_groups: Vec::new(),
            job: Some(Job {
                expires,
                source,
                commit,
                run,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn verify(config: Value, mut claims: Value, required: &[&str]) {
        let config: Workload = serde_json::from_value(config).unwrap();
        claims["iat"] = json!(1000);
        claims["exp"] = json!(1900);
        claims["groups"] = json!(["admin"]);
        claims["resource_access"] = json!({"pyle-api":{"roles":["pyle-admin"]}});
        let check =
            |value: Value, now| config.authenticate(&serde_json::from_value(value).unwrap(), now);
        let user = check(claims.clone(), 1005).unwrap();
        assert!(!user.identity.is_admin);
        assert!(user.identity.sub.as_str().len() <= 64);
        assert!(user.roles.is_empty());
        assert_eq!(user.identity.groups, [GroupName::of("release")]);
        assert_eq!(user.job.unwrap().expires, 1300);
        assert!(check(claims.clone(), 1300).is_err());
        assert!(check(claims.clone(), 999).is_err());
        for key in required {
            let mut other = claims.clone();
            other[*key] = json!("unexpected");
            assert!(check(other, 1005).is_err(), "{key}");
        }
        claims["exp"] = json!(1007);
        assert_eq!(
            check(claims.clone(), 1006).unwrap().job.unwrap().expires,
            1007
        );
        assert!(check(claims, 1007).is_err());
    }

    #[test]
    fn github_requires_pinned_push() {
        verify(
            json!({"provider":"github","repository":"org/app","repository_id":"11","branch":"main","environment":"prod","workflow_ref":"release@main","group":"release"}),
            json!({"sub":"repo:org/app:environment:prod","repository":"org/app","repository_id":"11","ref":"refs/heads/main","environment":"prod","workflow_ref":"release@main","event_name":"push","run_id":"20","run_attempt":"1","sha":"a".repeat(40)}),
            &[
                "repository",
                "repository_id",
                "ref",
                "environment",
                "workflow_ref",
                "event_name",
                "run_id",
                "run_attempt",
                "sha",
            ],
        );
    }

    #[test]
    fn gitlab_requires_branch_and_environment() {
        verify(
            json!({"provider":"gitlab","project_path":"org/app","project_id":"11","branch":"main","environment":"prod","group":"release"}),
            json!({"sub":"project_path:org/app","project_path":"org/app","project_id":"11","ref":"main","environment":"prod","ref_type":"branch","pipeline_source":"push","pipeline_id":"20","job_id":"1","sha":"b".repeat(40)}),
            &[
                "project_path",
                "project_id",
                "ref",
                "environment",
                "ref_type",
                "pipeline_source",
                "pipeline_id",
                "job_id",
                "sha",
            ],
        );
    }

    #[test]
    fn kubernetes_requires_bound_pod_and_account_uid() {
        verify(
            json!({"provider":"kubernetes","namespace":"prod","service_account":"deploy","uid":"60d75af2-c47e-4063-8046-71abc6b5cbed","group":"release"}),
            json!({"sub":"system:serviceaccount:prod:deploy","kubernetes.io":{"namespace":"prod","serviceaccount":{"name":"deploy","uid":"60d75af2-c47e-4063-8046-71abc6b5cbed"},"pod":{"uid":"dfac54ab-cb60-46b1-88ad-5aad222e1d96"}}}),
            &["sub", "kubernetes.io"],
        );
    }
}
