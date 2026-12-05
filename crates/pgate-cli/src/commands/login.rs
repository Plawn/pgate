//! `pgate login`.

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
    let existing = dir.load()?;

    // A live session only needs a new certificate, not a new login.
    if !options.force
        && let Some(mut profile) = existing.clone().filter(|p| p.server == server)
        && let Ok(access_token) = session::access_token(&http, &dir, &mut profile)
    {
        let credentials = session::request_certificate(&http, &server, &access_token)?;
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
            refresh_token.as_deref(),
            preference,
        )?;
        home.set_current(&dir.name)?;
        eprintln!("Session still valid: certificate renewed.");
        return print_logged_in(&profile);
    }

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
) -> Result<(Profile, String)> {
    let preference = TokenStorePreference::from_env()?;
    let auth = session::auth_config(http, &server)?;
    let provider = oidc::discover(http, &auth.issuer)?;
    let tokens = if options.device {
        device_flow(http, &provider, &auth.client_id, demand)?
    } else {
        browser_flow(http, &provider, &auth.client_id, options, demand)?
    };
    let credentials = session::request_certificate(http, &server, &tokens.access_token)?;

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
        generation: None,
        token_key: None,
    };
    store_login(
        http,
        dir,
        &mut profile,
        existing.as_ref(),
        &credentials,
        tokens.refresh_token.as_deref(),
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
                fail("which server? run `pgate login --server https://pgate.example.com`")
            })?;
            let dir = home.profile(&name);
            let profile = dir.load()?.ok_or_else(|| {
                fail(format!(
                    "profile `{name}` has no server yet: run `pgate login --server <url>`"
                ))
            })?;
            Ok((dir, profile.server))
        }
    }
}

/// Validates the server URL and strips what does not belong to a base URL.
pub(crate) fn normalize_server(server: &str) -> Result<(url::Url, String)> {
    let url =
        url::Url::parse(server).map_err(|e| fail(format!("invalid server URL `{server}`: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(fail(format!(
            "invalid server URL `{server}`: expected https://host[:port]"
        )));
    }
    if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
        return Err(fail(format!(
            "invalid server URL `{server}`: no credentials, query or fragment"
        )));
    }
    let base = url.as_str().trim_end_matches('/').to_owned();
    Ok((url, base))
}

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
            prompt.verification_uri, prompt.user_code
        );
        if let Some(complete) = &prompt.verification_uri_complete {
            eprintln!("Direct link: {complete}");
        }
        eprintln!("Waiting for approval…");
    })
}

pub(super) fn store_login(
    http: &Http,
    dir: &ProfileDir,
    profile: &mut Profile,
    previous: Option<&Profile>,
    credentials: &Credentials,
    refresh_token: Option<&str>,
    token_preference: TokenStorePreference,
) -> Result<()> {
    let certificate = &credentials.certificate;
    profile.identity = certificate.identity.clone();
    profile.serial = certificate.serial.clone();
    profile.not_after = unix_secs(certificate.not_after);

    // Best effort: a server that cannot say where its PostgreSQL port is must
    // not cost the user the login they just went through. Keep the previous
    // server CA when renewing if `/api/v1/proxy` could not be reached.
    let server_ca = match session::pg_endpoint(http, &profile.server) {
        Ok((endpoint, ca)) => {
            profile.pg = Some(endpoint);
            ca
        }
        Err(error) => {
            eprintln!("warning: {error}");
            previous
                .and_then(|prev| dir.server_ca_path(prev))
                .and_then(|path| std::fs::read_to_string(path).ok())
        }
    };

    dir.commit_generation(
        profile,
        previous,
        crate::store::NewGeneration {
            key_pem: &credentials.key_pem,
            cert_pem: &credentials.cert_pem,
            ca_pem: &credentials.ca_pem,
            server_ca_pem: server_ca.as_deref(),
            refresh_token,
            token_preference,
        },
    )
}

pub(super) fn print_logged_in(profile: &Profile) -> Result<()> {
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
