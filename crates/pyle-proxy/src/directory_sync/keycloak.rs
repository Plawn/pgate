//! The Keycloak admin API, as much of it as the synchronization needs: one
//! user, and the groups of one user.
//!
//! `pyled` logs in as a confidential client (client credentials); its
//! service account needs the `view-users` role of `realm-management` and
//! nothing else. A `sub` is taken to be the id of the user in Keycloak,
//! which is what Keycloak puts there unless the realm was told otherwise.

use std::time::{Duration, Instant};

use reqwest::{StatusCode, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tokio::sync::Mutex;

use pyle_common::{GroupName, Sub};

use super::{Directory, DirectoryError, UserState};
use crate::config::PyleSettings;

/// A user in more groups than this is not looked at: a list cut short would
/// read as groups taken away.
const MAX_GROUPS: usize = 1000;

/// A token is asked again this long before it expires.
const TOKEN_MARGIN: Duration = Duration::from_secs(10);

pub struct KeycloakDirectory {
    http: reqwest::Client,
    token_url: Url,
    /// `…/admin/realms/<realm>`.
    admin: Url,
    client_id: String,
    client_secret: secrecy::SecretString,
    token: Mutex<Option<Token>>,
}

struct Token {
    value: secrecy::SecretString,
    until: Instant,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: secrecy::SecretString,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct UserRepresentation {
    enabled: Option<bool>,
}

#[derive(Deserialize)]
struct GroupRepresentation {
    name: Option<String>,
    path: Option<String>,
}

fn error(message: impl Into<String>) -> DirectoryError {
    DirectoryError(message.into())
}

/// `base` with `segments` added to its path, each one escaped.
fn join(base: &Url, segments: &[&str]) -> Url {
    let mut url = base.clone();
    // Checked when the directory was built: these URLs have a path.
    if let Ok(mut path) = url.path_segments_mut() {
        path.pop_if_empty().extend(segments);
    }
    url
}

impl KeycloakDirectory {
    /// The directory of the configuration; `None` when the synchronization
    /// has no client secret, which is how it is turned off.
    pub fn from_settings(settings: &PyleSettings) -> Result<Option<Self>, String> {
        let sync = &settings.keycloak_sync;
        let Some(secret) = sync.client_secret() else {
            return Ok(None);
        };
        let issuer = settings.auth.issuer.trim_end_matches('/');
        let admin = match sync
            .admin_url
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret)
            .filter(|url| !url.is_empty())
        {
            Some(url) => url.trim_end_matches('/').to_owned(),
            None if issuer.contains("/realms/") => issuer.replacen("/realms/", "/admin/realms/", 1),
            None => {
                return Err(format!(
                    "pyle.keycloak_sync.admin_url must be set: the admin API cannot be derived \
                     from the issuer \"{issuer}\""
                ));
            }
        };
        // Asked where the admin API is: a token is only good for the host it
        // was issued through, and an explicit `admin_url` is how `pyled`
        // reaches Keycloak when the public issuer is not routable from it.
        let realm = if admin.contains("/admin/realms/") {
            admin.replacen("/admin/realms/", "/realms/", 1)
        } else {
            issuer.to_owned()
        };
        let token_url = format!("{realm}/protocol/openid-connect/token");
        Self::new(
            &token_url,
            &admin,
            &sync.client_id,
            secret,
            sync.timeout(),
            settings.auth.allow_insecure_jwks_url,
        )
        .map(Some)
    }

    pub fn new(
        token_url: &str,
        admin_url: &str,
        client_id: &str,
        client_secret: &str,
        timeout: Duration,
        allow_http: bool,
    ) -> Result<Self, String> {
        let parse = |what: &str, url: &str| -> Result<Url, String> {
            let parsed =
                Url::parse(url).map_err(|e| format!("invalid Keycloak {what} URL: {e}"))?;
            match parsed.scheme() {
                "https" => {}
                // The client secret and the answers travel on this link.
                "http" if allow_http => {}
                _ => {
                    return Err(format!(
                        "the Keycloak {what} URL is not https (plain http is accepted \
                         with pyle.auth.allow_insecure_jwks_url, for local development)"
                    ));
                }
            }
            if parsed.cannot_be_a_base() {
                return Err(format!("invalid Keycloak {what} URL"));
            }
            Ok(parsed)
        };
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|e| format!("cannot build the Keycloak HTTP client: {e}"))?;
        Ok(Self {
            http,
            token_url: parse("token", token_url)?,
            admin: parse("admin", admin_url)?,
            client_id: client_id.to_owned(),
            client_secret: client_secret.into(),
            token: Mutex::new(None),
        })
    }

    async fn token(&self) -> Result<secrecy::SecretString, DirectoryError> {
        let mut cached = self.token.lock().await;
        if let Some(token) = cached.as_ref()
            && token.until > Instant::now()
        {
            return Ok(token.value.clone());
        }
        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", &self.client_id),
            (
                "client_secret",
                secrecy::ExposeSecret::expose_secret(&self.client_secret),
            ),
        ];
        let response = self
            .http
            .post(self.token_url.clone())
            .form(&form)
            .send()
            .await
            .map_err(|e| error(format!("no token: {}", e.without_url())))?;
        if !response.status().is_success() {
            return Err(error(format!(
                "no token: client \"{}\" was answered {}",
                self.client_id,
                response.status()
            )));
        }
        let token: TokenResponse = response
            .json()
            .await
            .map_err(|e| error(format!("unreadable token response: {}", e.without_url())))?;
        let lifetime = Duration::from_secs(token.expires_in.unwrap_or(60));
        *cached = Some(Token {
            value: token.access_token.clone(),
            until: Instant::now() + lifetime.saturating_sub(TOKEN_MARGIN),
        });
        Ok(token.access_token)
    }

    /// `None`: Keycloak answered 404. Any other failure is an error, never
    /// an answer.
    async fn get<T: DeserializeOwned>(&self, url: Url) -> Result<Option<T>, DirectoryError> {
        let token = self.token().await?;
        let response = self
            .http
            .get(url)
            .bearer_auth(secrecy::ExposeSecret::expose_secret(&token))
            .send()
            .await
            .map_err(|e| error(format!("Keycloak user lookup: {}", e.without_url())))?;
        match response.status() {
            StatusCode::NOT_FOUND => Ok(None),
            status if status.is_success() => response.json().await.map(Some).map_err(|e| {
                error(format!(
                    "Keycloak user lookup: unreadable answer: {}",
                    e.without_url()
                ))
            }),
            status => {
                if status == StatusCode::UNAUTHORIZED {
                    // Revoked or rotated under us: ask for another next time.
                    *self.token.lock().await = None;
                }
                Err(error(format!(
                    "Keycloak user lookup: answered {status} (the service account of \"{}\" needs the \
                     view-users role of realm-management)",
                    self.client_id
                )))
            }
        }
    }
}

impl Directory for KeycloakDirectory {
    fn name(&self) -> &str {
        "Keycloak"
    }

    async fn user(&self, sub: &Sub) -> Result<UserState, DirectoryError> {
        let user: Option<UserRepresentation> = self.get(join(&self.admin, &["users", sub])).await?;
        let Some(user) = user else {
            // "No such user" is only believed from a realm that answers: a
            // wrong admin URL says 404 to everything.
            let count: Option<u64> = self.get(join(&self.admin, &["users", "count"])).await?;
            if count.is_none() {
                return Err(error(format!(
                    "the admin API at {} does not know the realm",
                    self.admin
                )));
            }
            return Ok(UserState::Deleted);
        };
        // Keycloak always says; if it ever does not, nobody is locked over
        // a missing field.
        if user.enabled == Some(false) {
            return Ok(UserState::Disabled);
        }

        let mut url = join(&self.admin, &["users", sub, "groups"]);
        url.query_pairs_mut()
            .append_pair("briefRepresentation", "true")
            .append_pair("max", &MAX_GROUPS.to_string());
        let groups: Option<Vec<GroupRepresentation>> = self.get(url).await?;
        // Deleted between the two requests.
        let Some(groups) = groups else {
            return Ok(UserState::Deleted);
        };
        if groups.len() >= MAX_GROUPS {
            return Err(error(format!(
                "user {sub} is in {MAX_GROUPS} groups or more"
            )));
        }
        Ok(UserState::Enabled {
            // By name and by path: a certificate may carry either, depending
            // on the realm's group mapper.
            groups: Some(
                groups
                    .into_iter()
                    .flat_map(|group| [group.name, group.path])
                    .flatten()
                    .filter_map(|group| GroupName::new(group).ok())
                    .collect(),
            ),
        })
    }
}
