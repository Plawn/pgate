//! `pyle login`.

use super::*;

pub struct LoginOptions {
    pub server: Option<String>,
    pub profile: Option<String>,
    pub device: bool,
    pub no_browser: bool,
    pub force: bool,
    pub timeout: Duration,
    /// The project of the current directory: where to log in when neither
    /// `--server` nor a profile says it.
    pub project: Option<crate::project::Project>,
}

pub fn login(options: LoginOptions) -> Result<()> {
    let home = Home::locate()?;
    let http = Http::new();
    let (dir, server) = login_target(&home, &options)?;
    let guard = dir.load()?.map(|_| dir.lock()).transpose()?;
    let existing = dir.load()?;

    let key_store = crate::store::KeyStore::from_env()?;
    let token_store = TokenStorePreference::from_env()?;
    // A live session only needs a new certificate, not a new login.
    if !options.force
        && existing.as_ref().is_some_and(|p| {
            p.key_store == key_store
                && matches!(
                    (p.token_store, token_store),
                    (TokenStore::Keyring, TokenStorePreference::Keyring)
                        | (TokenStore::File, TokenStorePreference::File)
                )
        })
        && let Some(mut profile) = existing.clone().filter(|p| p.server == server)
        && let Ok(access_token) = session::refresh_locked(&http, &dir, &mut profile)
    {
        let credentials = session::request_certificate(&http, &server, access_token.expose())?;
        if let Ok(dbs) = session::databases(&http, &server, access_token.expose()) {
            profile.databases = dbs
        }
        let refresh_token = dir.load_refresh_token(&profile);
        let preference = match profile.token_store {
            TokenStore::Keyring => TokenStorePreference::Keyring,
            TokenStore::File => TokenStorePreference::File,
        };
        let previous = profile.clone();
        store_login(
            &http,
            &dir,
            &mut profile,
            Some(&previous),
            &credentials,
            refresh_token.as_ref().map(|t| t.expose()),
            preference,
        )?;
        home.set_current(&dir.name)?;
        eprintln!("Session still valid: certificate renewed.");
        return print_logged_in(&profile);
    }

    drop(guard);
    let (profile, _) = fresh_login(&http, &dir, server, existing, &options, &Demand::default())?;
    home.set_current(&dir.name)?;
    print_logged_in(&profile)
}

/// Through the identity provider, asking it for `demand`: a new session, a
/// new certificate, both stored. Also the access token of that session, good
/// for a call to the control API right after.
pub(super) fn fresh_login(
    http: &Http,
    dir: &ProfileDir,
    server: String,
    existing: Option<Profile>,
    options: &LoginOptions,
    demand: &Demand,
) -> Result<(Profile, pyle_client::oidc::Token)> {
    let preference = TokenStorePreference::from_env()?;
    let auth = session::auth_config(http, &server)?;
    let provider = oidc::discover(http, &auth.issuer)?;
    let tokens = if options.device {
        device_flow(http, &provider, &auth.client_id, demand)?
    } else {
        browser_flow(http, &provider, &auth.client_id, options, demand)?
    };
    let credentials = session::request_certificate(http, &server, tokens.access_token.expose())?;

    if tokens.refresh_token.is_none() && credentials.requires_refresh() {
        return Err(fail("protected CLI profiles require a refresh token"));
    }
    if tokens.refresh_token.is_none() {
        eprintln!(
            "warning: the identity provider gave no refresh token; \
             commands that call the API will ask you to log in again"
        );
    }
    let mut profile = Profile {
        server,
        issuer: auth.issuer,
        client_id: auth.client_id,
        token_endpoint: provider.token_endpoint,
        revocation_endpoint: provider.revocation_endpoint,
        identity: credentials.certificate.identity.clone(),
        serial: String::new(),
        not_after: 0,
        token_store: TokenStore::File,
        pg: None,
        endpoints: Default::default(),
        databases: vec![],
        generation: None,
        key_store: Default::default(),
        token_key: None,
    };
    let _guard = dir.lock()?;
    profile.databases =
        session::databases(http, &profile.server, tokens.access_token.expose()).unwrap_or_default();
    store_login(
        http,
        dir,
        &mut profile,
        existing.as_ref(),
        &credentials,
        tokens.refresh_token.as_ref().map(|t| t.expose()),
        preference,
    )?;
    Ok((profile, tokens.access_token))
}

/// Which profile and which server a login is for.
pub(super) fn login_target(home: &Home, options: &LoginOptions) -> Result<(ProfileDir, String)> {
    let named = match &options.profile {
        Some(name) if !is_valid_profile_name(name) => {
            return Err(fail(format!(
                "invalid profile name `{name}`: use letters, digits, `.`, `-` and `_`"
            )));
        }
        other => other.clone(),
    };
    match (&options.server, &options.project) {
        (Some(server), _) => {
            let (url, server) = normalize_server(server)?;
            let name = named.unwrap_or_else(|| profile_name_for(&url));
            Ok((home.profile(&name), server))
        }
        // Neither --server nor --profile: the server of the project.
        (None, Some(project)) if named.is_none() => project::login_target(home, project),
        // No --server: log in again where this profile already points.
        (None, _) => {
            let name = named.or_else(|| home.current()).ok_or_else(|| {
                fail("which server? run `pyle login --server https://pyle.example.com`")
            })?;
            let dir = home.profile(&name);
            let profile = dir.load()?.ok_or_else(|| {
                fail(format!(
                    "profile `{name}` has no server yet: run `pyle login --server <url>`"
                ))
            })?;
            Ok((dir, profile.server))
        }
    }
}

/// Validates the server URL and strips what does not belong to a base URL.
pub use pyle_client::normalize_server;
pub(super) fn browser_flow(
    http: &Http,
    provider: &Provider,
    client_id: &str,
    options: &LoginOptions,
    demand: &Demand,
) -> Result<Tokens> {
    let callback = Callback::bind()?;
    let redirect_uri = callback.redirect_uri();
    let pkce = Pkce::generate()?;
    let state = oidc::random_token(24)?;
    let url = oidc::authorize_url(provider, client_id, &redirect_uri, &state, &pkce, demand)?;
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err(fail(format!("refusing to open non-HTTP(S) URL `{url}`")));
    }

    if options.no_browser || open::that(&url).is_err() {
        eprintln!("Open this URL in a browser on this machine to log in:\n{url}");
    } else {
        eprintln!("Your browser was opened to log in. If it was not, open:\n{url}");
    }
    let code = callback.wait_for_code(&state, options.timeout)?;
    oidc::exchange_code(http, provider, client_id, &code, &redirect_uri, &pkce)
}

pub(super) fn device_flow(
    http: &Http,
    provider: &Provider,
    client_id: &str,
    demand: &Demand,
) -> Result<Tokens> {
    oidc::device_login(http, provider, client_id, demand, |prompt| {
        eprintln!(
            "To log in, open {} on any device and enter the code: {}",
            prompt.verification_uri.expose(),
            prompt.user_code.expose()
        );
        if let Some(complete) = &prompt.verification_uri_complete {
            eprintln!("Direct link: {}", complete.expose());
        }
        eprintln!("Waiting for approval…");
    })
}

use pyle_client::store_login;
pub(super) fn print_logged_in(profile: &Profile) -> Result<()> {
    if profile.key_store == crate::store::KeyStore::File || profile.token_store == TokenStore::File
    {
        eprintln!(
            "warning: this profile uses file credentials. Other programs running as this user can read them."
        );
    }
    let remaining = profile
        .not_after
        .saturating_sub(unix_secs(SystemTime::now()));
    println!(
        "Logged in to {} as {}. Certificate valid for {}.",
        profile.server,
        profile.identity.username,
        human_duration(remaining)
    );
    Ok(())
}
