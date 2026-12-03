//! The Keycloak synchronization against the development Keycloak
//! (`docker compose up -d`): a user made for the test is taken out of a
//! group, disabled, then deleted, and each time `pgated` follows.
//!
//! Ignored by default, since it needs the docker-compose stack:
//!
//! ```sh
//! cargo test -p pgate-proxy --test directory_sync -- --ignored
//! ```

use std::time::Duration;

use pgate_common::{DatabaseName, GroupName, Identity, RoleName, Sub, Username};
use pgate_proxy::directory_sync::{AUTHOR, Directory, DirectorySync, KeycloakDirectory, UserState};
use pgate_proxy::locks::{LockState, Locks, unix_now};
use pgate_proxy::sessions::{CloseReason, NewSession, Sessions};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};

const KEYCLOAK: &str = "http://localhost:8081";
const SECRET: &str = "pgate-sync-dev-secret";
const HOUR: u64 = 3600;

fn directory(realm: &str, secret: &str) -> KeycloakDirectory {
    KeycloakDirectory::new(
        &format!("{KEYCLOAK}/realms/pgate/protocol/openid-connect/token"),
        &format!("{KEYCLOAK}/admin/realms/{realm}"),
        "pgate-sync",
        secret,
        Duration::from_secs(5),
        true,
    )
    .unwrap()
}

/// The realm, as its administrator: what the test changes, `pgated` only
/// reads.
struct Admin {
    http: Client,
    token: String,
}

impl Admin {
    async fn login() -> Self {
        let http = Client::new();
        let form = [
            ("grant_type", "password"),
            ("client_id", "admin-cli"),
            ("username", "admin"),
            ("password", "admin"),
        ];
        let response = http
            .post(format!(
                "{KEYCLOAK}/realms/master/protocol/openid-connect/token"
            ))
            .form(&form)
            .send()
            .await
            .expect("is `docker compose up -d` running?");
        let body: Value = response.json().await.unwrap();
        let token = body["access_token"].as_str().unwrap().to_owned();
        Self { http, token }
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let url = format!("{KEYCLOAK}/admin/realms/pgate/{path}");
        let mut request = self.http.request(method, &url).bearer_auth(&self.token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert!(
            status.is_success() || status == StatusCode::NOT_FOUND,
            "{url}: {status} {text}"
        );
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }

    async fn id_of(&self, path: &str) -> Option<String> {
        let found = self.call(Method::GET, path, None).await;
        found[0]["id"].as_str().map(str::to_owned)
    }

    /// A new enabled user in `db-app-read`; one left by a previous run is
    /// removed first.
    async fn user(&self, username: &str) -> String {
        let search = format!("users?username={username}&exact=true");
        if let Some(old) = self.id_of(&search).await {
            self.call(Method::DELETE, &format!("users/{old}"), None)
                .await;
        }
        let user = json!({ "username": username, "enabled": true, "groups": ["/db-app-read"] });
        self.call(Method::POST, "users", Some(user)).await;
        self.id_of(&search)
            .await
            .expect("the user was just created")
    }
}

#[tokio::test]
#[ignore = "needs the docker-compose Keycloak"]
async fn what_changes_in_keycloak_is_followed() {
    let admin = Admin::login().await;
    let username = format!("sync-test-{}", std::process::id());
    let sub = admin.user(&username).await;
    let group = admin
        .id_of("groups?search=db-app-read&exact=true")
        .await
        .expect("the realm has the group db-app-read");

    // What Keycloak says, read with the service account.
    let keycloak = directory("pgate", SECRET);
    let state = keycloak.user(&Sub::of(&sub)).await.unwrap();
    assert_eq!(
        state,
        UserState::Enabled {
            groups: Some(vec![
                GroupName::of("db-app-read"),
                GroupName::of("/db-app-read")
            ])
        }
    );

    // The user logged in, and has two sessions: one through the group, one
    // that does not depend on it.
    let (locks, sessions) = (Locks::default(), Sessions::default());
    let identity = Identity::of(sub.as_str(), username.as_str(), ["db-app-read"]);
    locks
        .memberships()
        .record(&identity, unix_now() + HOUR)
        .await;
    let session = |granted_by: &[&str]| NewSession {
        started_at: unix_now(),
        expires_at: unix_now() + HOUR,
        granted_by: granted_by
            .iter()
            .map(|group| GroupName::of(group))
            .collect(),
        cert_issued_at: unix_now() - 60,
        ..NewSession::new(
            Sub::of(&sub),
            Username::of(&username),
            DatabaseName::of("demo"),
            RoleName::of("demo_ro"),
        )
    };
    let mut through_the_group = sessions.open(session(&["db-app-read"])).await;
    let mut other = sessions.open(session(&[])).await;
    let sync = DirectorySync::new(
        keycloak,
        locks.clone(),
        sessions.clone(),
        Duration::from_secs(8 * HOUR),
    );

    let report = sync.cycle().await.unwrap();
    assert_eq!((report.checked, report.locked, report.withdrawn), (1, 0, 0));

    // Out of the group: the session that stood on it ends.
    let membership = format!("users/{sub}/groups/{group}");
    admin.call(Method::DELETE, &membership, None).await;
    let report = sync.cycle().await.unwrap();
    assert_eq!((report.withdrawn, report.sessions_closed), (1, 1));
    assert_eq!(
        through_the_group.closed().await,
        CloseReason::MembershipChanged {
            groups: vec![GroupName::of("db-app-read")]
        }
    );
    assert_eq!(locks.check(&sub), LockState::Free);

    // Disabled: locked, and the other session ends too.
    let user = format!("users/{sub}");
    admin
        .call(Method::PUT, &user, Some(json!({ "enabled": false })))
        .await;
    let report = sync.cycle().await.unwrap();
    assert_eq!((report.locked, report.sessions_closed), (1, 1));
    assert_eq!(
        other.closed().await,
        CloseReason::Locked {
            reason: "disabled in Keycloak".into()
        }
    );
    assert!(matches!(locks.check(&sub), LockState::Locked(lock) if lock.author == AUTHOR));

    // Enabled again: the lock goes.
    admin
        .call(Method::PUT, &user, Some(json!({ "enabled": true })))
        .await;
    let report = sync.cycle().await.unwrap();
    assert_eq!(report.unlocked, 1);
    assert_eq!(locks.check(&sub), LockState::Free);

    // Deleted: locked again.
    admin.call(Method::DELETE, &user, None).await;
    let report = sync.cycle().await.unwrap();
    assert_eq!(report.locked, 1);
    let LockState::Locked(lock) = locks.check(&sub) else {
        panic!("a deleted user is not locked");
    };
    assert_eq!(lock.reason, "deleted from Keycloak");
    assert_eq!(lock.username.as_deref(), Some(username.as_str()));
}

#[tokio::test]
#[ignore = "needs the docker-compose Keycloak"]
async fn a_keycloak_that_cannot_be_read_is_an_error_not_an_answer() {
    let sub = &Sub::of("00000000-0000-0000-0000-000000000000");
    // The realm answers, and has no such user.
    assert_eq!(
        directory("pgate", SECRET).user(sub).await.unwrap(),
        UserState::Deleted
    );

    // A wrong admin URL says 404 to everything: nobody is deleted for that.
    let wrong_realm = directory("no-such-realm", SECRET).user(sub).await;
    assert!(wrong_realm.is_err(), "{wrong_realm:?}");

    let wrong_secret = directory("pgate", "not-the-secret").user(sub).await;
    let error = wrong_secret.unwrap_err().to_string();
    assert!(error.contains("no token"), "{error}");

    // Nothing listens there.
    let down = KeycloakDirectory::new(
        "http://127.0.0.1:9/token",
        "http://127.0.0.1:9/admin/realms/pgate",
        "pgate-sync",
        SECRET,
        Duration::from_secs(2),
        true,
    )
    .unwrap();
    assert!(down.user(sub).await.is_err());

    // The secret does not travel in clear unless the configuration says so.
    let plain = KeycloakDirectory::new(
        "http://keycloak.example/token",
        "http://keycloak.example/admin/realms/pgate",
        "pgate-sync",
        SECRET,
        Duration::from_secs(2),
        false,
    );
    assert!(plain.is_err());
}
