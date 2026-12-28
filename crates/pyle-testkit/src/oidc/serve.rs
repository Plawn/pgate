//! The stub of pyled and of the identity provider: one thread, every route.

use super::*;

const ADMIN: &str = "/api/v1/admin/";

pub fn serve(stream: TcpStream, addr: SocketAddr, state: &Mutex<State>, ca: &CertificateAuthority) {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let (mut length, mut bearer) = (0usize, None);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) <= 2 {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.trim().parse().unwrap(),
            "authorization" => bearer = value.trim().strip_prefix("Bearer ").map(str::to_owned),
            _ => {}
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).unwrap();
    let form: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let mut parts = request_line.split_whitespace();
    let route = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let base = format!("http://{addr}");
    let realm = format!("{base}/realms/pyle");
    let mut state = state.lock().unwrap();
    let oauth_error = |code: &str| (400, json!({ "error": code }));

    let (status, answer) = match route {
        ("GET", "/api/v1/auth") => (200, json!({ "issuer": realm, "client_id": "pyle-cli" })),
        ("GET", "/realms/pyle/.well-known/openid-configuration") => (
            200,
            json!({
                "issuer": realm,
                "authorization_endpoint": format!("{realm}/auth"),
                "token_endpoint": format!("{realm}/token"),
                "device_authorization_endpoint": format!("{realm}/device"),
                "revocation_endpoint": format!("{realm}/revoke"),
            }),
        ),
        ("POST", "/realms/pyle/token") => {
            assert_eq!(form["client_id"], "pyle-cli");
            let pkce_ok = |challenge: &str| {
                form.get("code_verifier").is_some_and(|verifier| {
                    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) == challenge
                })
            };
            match form["grant_type"].as_str() {
                "authorization_code" => match state.codes.remove(&form["code"]) {
                    Some(challenge)
                        if pkce_ok(&challenge)
                            && form["redirect_uri"].starts_with("http://127.0.0.1:") =>
                    {
                        (200, state.issue_tokens())
                    }
                    _ => oauth_error("invalid_grant"),
                },
                "refresh_token" => {
                    // Rotation: a refresh token works once.
                    if state.refresh_tokens.remove(&form["refresh_token"]) {
                        (200, state.issue_tokens())
                    } else {
                        oauth_error("invalid_grant")
                    }
                }
                "urn:ietf:params:oauth:grant-type:device_code" => {
                    if state.device_denied {
                        oauth_error("access_denied")
                    } else {
                        match state.device.get_mut(&form["device_code"]) {
                            Some((_, pending)) if *pending > 0 => {
                                *pending -= 1;
                                oauth_error("authorization_pending")
                            }
                            Some((challenge, _)) if pkce_ok(challenge) => {
                                state.device.clear();
                                (200, state.issue_tokens())
                            }
                            _ => oauth_error("invalid_grant"),
                        }
                    }
                }
                _ => oauth_error("unsupported_grant_type"),
            }
        }
        ("POST", "/realms/pyle/device") => {
            assert_eq!(form["client_id"], "pyle-cli");
            assert_eq!(form["code_challenge_method"], "S256");
            state
                .device
                .insert("device-1".into(), (form["code_challenge"].clone(), 1));
            (
                200,
                json!({
                    "device_code": "device-1",
                    "user_code": "WDJB-MJHT",
                    "verification_uri": format!("{realm}/device"),
                    "verification_uri_complete": format!("{realm}/device?user_code=WDJB-MJHT"),
                    "expires_in": 60,
                    "interval": 0,
                }),
            )
        }
        ("POST", "/realms/pyle/revoke") => {
            let token = form["token"].clone();
            state.refresh_tokens.remove(&token);
            state.revoked.push(token);
            (200, json!({}))
        }
        ("GET", "/api/v1/proxy") if state.proxy.is_null() => {
            (200, json!({ "host": null, "port": 1, "ca": null }))
        }
        ("GET", "/api/v1/proxy") => (200, state.proxy.clone()),
        ("GET", "/api/v1/devices")
            if bearer
                .as_ref()
                .is_some_and(|token| state.access_tokens.contains(token)) =>
        {
            (200, json!({"enabled":true,"devices":[]}))
        }
        ("GET", "/api/v1/databases") => {
            if !bearer.is_some_and(|token| state.access_tokens.contains(&token)) {
                (401, json!({ "error": "Unauthorized" }))
            } else if state.locked {
                (403, json!({ "error": "this identity is locked" }))
            } else {
                (200, json!({ "databases": state.databases }))
            }
        }
        ("POST", "/api/v1/certs") => {
            if !bearer.is_some_and(|token| state.access_tokens.contains(&token)) {
                (401, json!({ "error": "Unauthorized" }))
            } else if state.locked {
                (403, json!({ "error": "this identity is locked" }))
            } else {
                let request: Value = serde_json::from_slice(&body).unwrap();
                let identity = Identity::of("sub-alice", "alice", ["db-app-read", "db-app-write"]);
                // As pyled copies them from the token of the session.
                let authentication = match &state.authenticated {
                    Some((acr, at)) => Authentication {
                        acr: Some(Acr::of(acr)),
                        at: Some(*at),
                    },
                    None => Authentication::unknown(),
                };
                let mut identity = identity.with_authentication(authentication);
                let ttl = match state.delegation_ttl {
                    Some(ttl) if !request["delegation"].is_null() => {
                        identity.delegation =
                            serde_json::from_value(request["delegation"].clone()).unwrap();
                        ttl
                    }
                    _ => Duration::from_secs(8 * 3600),
                };
                let issued = ca
                    .sign_csr(request["csr"].as_str().unwrap(), &identity, ttl)
                    .unwrap();
                state.certificates += 1;
                let not_after = issued
                    .not_after
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                (
                    200,
                    json!({
                        "certificate": issued.pem,
                        "ca_chain": ca.cert_pem(),
                        "serial": issued.serial,
                        "not_after": not_after,
                    }),
                )
            }
        }
        (method, path)
            if path.contains("/requests")
                && bearer
                    .as_ref()
                    .is_some_and(|token| state.access_tokens.contains(token)) =>
        {
            super::requests::route(method, path, &body, &mut state)
                .unwrap_or((404, json!({ "error": "not found" })))
        }
        (method, path) if path.starts_with(ADMIN) => {
            let named = |segment: &str| {
                url::form_urlencoded::parse(segment.as_bytes())
                    .next()
                    .map(|(name, _)| name.into_owned())
                    .unwrap_or_default()
            };
            if !bearer.is_some_and(|token| state.access_tokens.contains(&token)) {
                (401, json!({ "error": "Unauthorized" }))
            } else if !state.admin {
                (
                    403,
                    json!({ "error": "this needs the pyle administrator role" }),
                )
            } else {
                match (method, &path[ADMIN.len()..]) {
                    ("GET", "devices") => (200, json!({"enabled":false,"devices":[]})),
                    ("POST", verb @ ("devices/approve" | "devices/revoke")) => {
                        let decision: pyle_common::devices::DeviceDecision =
                            serde_json::from_slice(&body).unwrap();
                        let status = if verb == "devices/approve" {
                            "approved"
                        } else {
                            "revoked"
                        };
                        if decision.reason.is_empty() {
                            (400, json!({"error":"missing reason"}))
                        } else {
                            (200, json!({"id":decision.id,"status":status}))
                        }
                    }
                    ("GET", "locks") => (200, json!({ "locks": state.locks })),
                    ("POST", "locks") => {
                        let request: Value = serde_json::from_slice(&body).unwrap();
                        state.lock_requests.push(request.clone());
                        if request["user"] == "ghost" {
                            (
                                404,
                                json!({ "error": "pyle has never seen a user named \"ghost\"" }),
                            )
                        } else {
                            let lock = json!({
                                "sub": request["sub"].as_str().unwrap_or("sub-of-user"),
                                "username": request["user"],
                                "reason": request["reason"],
                                "author": "carol",
                                "created_at": 1_000,
                                "expires_at": request["ttl_secs"].as_u64().map(|ttl| u64::MAX / 2 + ttl),
                            });
                            state.locks.push(lock.clone());
                            (200, json!({ "lock": lock, "sessions_closed": 2 }))
                        }
                    }
                    ("DELETE", rest) if rest.starts_with("locks/") => {
                        let user = named(&rest["locks/".len()..]);
                        let found = state
                            .locks
                            .iter()
                            .position(|lock| lock["username"] == user || lock["sub"] == user);
                        match found {
                            Some(at) => (200, state.locks.remove(at)),
                            None => (404, json!({ "error": format!("\"{user}\" is not locked") })),
                        }
                    }
                    ("GET", "sessions") => (200, json!({ "sessions": state.sessions })),
                    ("GET", rest) if rest.starts_with("audit") => {
                        (200, json!({ "events": state.audit, "persisted": true }))
                    }
                    ("DELETE", rest) if rest.starts_with("sessions/") => {
                        let id = named(&rest["sessions/".len()..]);
                        match state
                            .sessions
                            .iter()
                            .position(|session| session["id"] == id)
                        {
                            Some(at) => (200, state.sessions.remove(at)),
                            None => (404, json!({ "error": format!("no open session \"{id}\"") })),
                        }
                    }
                    _ => (404, json!({ "error": "not found" })),
                }
            }
        }
        _ => (404, json!({ "error": "not found" })),
    };
    let text = answer.to_string();
    let mut stream = reader.into_inner();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
}
