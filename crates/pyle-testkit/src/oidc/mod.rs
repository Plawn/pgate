//! Local OIDC issuer and Pyle control plane, including PKCE and device flow.
mod requests;
mod serve;
pub use self::serve::serve;

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pyle_ca::CertificateAuthority;
use pyle_common::{Acr, Authentication, Identity};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Default)]
pub struct State {
    pub counter: u32,
    /// Authorization code -> PKCE challenge it was issued for.
    pub codes: HashMap<String, String>,
    pub refresh_tokens: HashSet<String>,
    pub access_tokens: HashSet<String>,
    pub revoked: Vec<String>,
    /// Device code -> (PKCE challenge, polls answered `authorization_pending`).
    pub device: HashMap<String, (String, u32)>,
    pub device_denied: bool,
    pub locked: bool,
    pub certificates: u32,
    /// None simulates a legacy server that ignores a requested scope.
    pub delegation_ttl: Option<Duration>,
    /// What `GET /api/v1/databases` answers.
    pub databases: Value,
    /// What `GET /api/v1/proxy` answers; null for a port nothing listens on.
    pub proxy: Value,
    /// Whether the signed-in user holds the administrator role.
    pub admin: bool,
    /// What `GET /api/v1/admin/locks` answers.
    pub locks: Vec<Value>,
    /// What `GET /api/v1/admin/sessions` answers.
    pub sessions: Vec<Value>,
    /// What `GET /api/v1/admin/audit` answers, newest first; whatever the
    /// filters, which the stub does not apply.
    pub audit: Vec<Value>,
    /// Bodies received by `POST /api/v1/admin/locks`.
    pub lock_requests: Vec<Value>,
    /// The access requests pyled knows; empty when it has no state store.
    pub requests: Vec<Value>,
    /// Whether pyled has a state store to keep access requests in.
    pub store: bool,
    /// Whether the signed-in user belongs to an approvers group.
    pub approver: bool,
    /// Whether the realm has a flow for the levels a login asks for; without
    /// one it authenticates at the level 1 whatever is asked.
    pub levels: bool,
    /// How the user last authenticated: `acr`, and when (Unix seconds).
    pub authenticated: Option<(String, u64)>,
    /// The parameters of the authorization requests approved so far.
    pub authorizations: Vec<HashMap<String, String>>,
}

impl State {
    pub fn issue_tokens(&mut self) -> Value {
        self.counter += 1;
        let (access, refresh) = (
            format!("access-{}", self.counter),
            format!("refresh-{}", self.counter),
        );
        self.access_tokens.insert(access.clone());
        self.refresh_tokens.insert(refresh.clone());
        json!({ "access_token": access, "refresh_token": refresh, "token_type": "Bearer" })
    }
}

pub struct Stub {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<State>>,
    pub ca_pem: String,
}

impl Stub {
    pub fn start() -> Self {
        let authority = crate::user_authority("stub user CA", Duration::from_secs(3600));
        let ca_pem = authority.cert_pem().to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                serve(stream, addr, &shared, &authority);
            }
        });
        Self {
            addr,
            state,
            ca_pem,
        }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// What the identity provider does once the user has logged in: checks
    /// the authorization request and redirects the browser with a code.
    pub fn approve(&self, authorize_url: &str) -> String {
        let url = url::Url::parse(authorize_url).unwrap();
        assert_eq!(url.path(), "/realms/pyle/auth");
        let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(params["client_id"], "pyle-cli");
        assert_eq!(params["response_type"], "code");
        assert_eq!(params["code_challenge_method"], "S256");
        assert!(params["scope"].split(' ').any(|s| s == "openid"));
        let redirect = &params["redirect_uri"];
        assert!(redirect.starts_with("http://127.0.0.1:"), "{redirect}");
        assert!(params["state"].len() >= 16);

        let mut state = self.state();
        // The session of the browser is kept, unless the request wants a
        // more recent login or a level the realm can give.
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let now = now.unwrap().as_secs();
        let max_age = params.get("max_age").map(|age| age.parse::<u64>().unwrap());
        let (mut acr, mut at) = state.authenticated.clone().unwrap_or(("1".into(), now));
        if max_age.is_some_and(|max| now - at >= max) {
            at = now;
        }
        if let Some(asked) = params.get("acr_values").filter(|_| state.levels) {
            acr = asked.split(' ').next().unwrap().to_owned();
        }
        state.authenticated = Some((acr, at));
        state.authorizations.push(params.clone());
        state.counter += 1;
        let code = format!("code-{}", state.counter);
        state
            .codes
            .insert(code.clone(), params["code_challenge"].clone());
        format!("{redirect}?state={}&code={code}", params["state"])
    }
}
