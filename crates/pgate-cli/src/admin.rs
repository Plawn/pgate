//! `pgate admin …`: locks, sessions and recordings, for holders of the
//! administrator role;
//! access requests, for who asks and who answers.

mod replay;
pub mod requests;
mod tables;

use std::num::NonZeroU64;
use std::time::{SystemTime, UNIX_EPOCH};

pub use self::replay::replay;
use self::tables::*;

use pgate_common::api::{
    AuditEvent, AuditQuery, AuditResponse, LockInfo, LockRequest, LockResponse, LockTarget,
    LocksResponse, SessionInfo, SessionsResponse,
};

use crate::commands::{human_duration, not_logged_in, selected_profile};
use crate::error::{Result, fail, refused};
use crate::http::{Http, Reply};
use crate::output::Format;
use crate::session;
use crate::store::Home;

pub struct LockOptions {
    pub profile: Option<String>,
    pub target: LockTarget,
    pub reason: String,
    pub ttl_secs: Option<NonZeroU64>,
}

/// A signed-in user: where pgated is, and the token to show it.
struct Admin {
    http: Http,
    server: String,
    token: String,
}

impl Admin {
    fn open(profile: Option<String>) -> Result<Self> {
        let home = Home::locate()?;
        let (dir, profile) = selected_profile(&home, profile)?;
        let mut profile = profile.ok_or_else(not_logged_in)?;
        let http = Http::new();
        let token = session::access_token(&http, &dir, &mut profile)?;
        Ok(Self {
            http,
            server: profile.server,
            token,
        })
    }

    /// `segments` under `/api/v1/admin`, each one escaped.
    fn url(&self, segments: &[&str]) -> Result<String> {
        self.api(&[&["admin"], segments].concat())
    }

    /// `segments` under `/api/v1`, each one escaped.
    fn api(&self, segments: &[&str]) -> Result<String> {
        let mut url = url::Url::parse(&self.server)
            .map_err(|e| fail(format!("invalid server URL {}: {e}", self.server)))?;
        url.path_segments_mut()
            .map_err(|()| fail(format!("invalid server URL {}", self.server)))?
            .pop_if_empty()
            .extend(["api", "v1"])
            .extend(segments);
        Ok(url.into())
    }
}

/// Turns anything but a success into the reason pgated gave.
fn accepted(reply: Reply, action: &str) -> Result<Reply> {
    match reply.status {
        200..300 => Ok(reply),
        401 => Err(refused(
            &reply,
            format!(
                "pgated did not accept your identity token: {}",
                reply.reason()
            ),
        )),
        403 | 404 => Err(refused(
            &reply,
            format!("cannot {action}: {}", reply.reason()),
        )),
        status => Err(refused(
            &reply,
            format!("cannot {action} (HTTP {status}): {}", reply.reason()),
        )),
    }
}

pub fn lock(options: LockOptions) -> Result<()> {
    let admin = Admin::open(options.profile)?;
    let request = LockRequest {
        target: options.target,
        reason: options.reason,
        ttl_secs: options.ttl_secs,
    };
    let reply = admin
        .http
        .post_json(&admin.url(&["locks"])?, &admin.token, &request)?;
    let locked: LockResponse =
        accepted(reply, &format!("lock {}", request.target))?.json("answer to the lock")?;
    let until = match locked.lock.expires_at {
        Some(at) => format!(" for {}", human_duration(at.saturating_sub(now()))),
        None => String::new(),
    };
    println!(
        "{} is locked{until}: no certificate, no new session.",
        display_name(&locked.lock)
    );
    match locked.sessions_closed {
        0 => println!(
            "No session was open on the instance that answered; the others close theirs within seconds."
        ),
        1 => println!("1 open session closed."),
        n => println!("{n} open sessions closed."),
    }
    Ok(())
}

pub fn unlock(profile: Option<String>, user: String) -> Result<()> {
    let admin = Admin::open(profile)?;
    let reply = admin
        .http
        .delete_auth(&admin.url(&["locks", &user])?, &admin.token)?;
    let lock: LockInfo = accepted(reply, &format!("unlock {user}"))?.json("removed lock")?;
    println!("{} is unlocked.", display_name(&lock));
    Ok(())
}

pub fn locks(profile: Option<String>) -> Result<()> {
    let admin = Admin::open(profile)?;
    let reply = admin.http.get_auth(&admin.url(&["locks"])?, &admin.token)?;
    let listed: LocksResponse = accepted(reply, "list the locks")?.json("list of locks")?;
    print!("{}", locks_table(&listed.locks, now()));
    Ok(())
}

pub fn sessions(profile: Option<String>) -> Result<()> {
    let admin = Admin::open(profile)?;
    let reply = admin
        .http
        .get_auth(&admin.url(&["sessions"])?, &admin.token)?;
    let listed: SessionsResponse =
        accepted(reply, "list the sessions")?.json("list of sessions")?;
    print!("{}", sessions_table(&listed.sessions, now()));
    Ok(())
}

pub fn kill(profile: Option<String>, id: String) -> Result<()> {
    let admin = Admin::open(profile)?;
    let reply = admin
        .http
        .delete_auth(&admin.url(&["sessions", &id])?, &admin.token)?;
    let session: SessionInfo =
        accepted(reply, &format!("close session {id}"))?.json("closed session")?;
    println!(
        "Session {} closed ({} on {} as {}).",
        session.id, session.username, session.database, session.role
    );
    Ok(())
}

pub struct AuditOptions {
    pub profile: Option<String>,
    pub query: AuditQuery,
    /// How far back, in seconds.
    pub since: Option<u64>,
    pub format: Format,
}

pub fn audit(options: AuditOptions) -> Result<()> {
    let admin = Admin::open(options.profile)?;
    let query = AuditQuery {
        since: options.since.map(|back| now().saturating_sub(back)),
        ..options.query
    };
    let mut url = url::Url::parse(&admin.url(&["audit"])?)
        .map_err(|e| fail(format!("invalid server URL {}: {e}", admin.server)))?;
    {
        let mut pairs = url.query_pairs_mut();
        let filters = [
            ("user", &query.user),
            ("sub", &query.sub),
            ("event", &query.event),
            ("database", &query.database),
            ("session", &query.session),
        ];
        for (name, value) in filters {
            if let Some(value) = value {
                pairs.append_pair(name, value);
            }
        }
        if let Some(since) = query.since {
            pairs.append_pair("since", &since.to_string());
        }
        if let Some(limit) = query.limit {
            pairs.append_pair("limit", &limit.to_string());
        }
    }
    let reply = admin.http.get_auth(url.as_str(), &admin.token)?;
    let found: AuditResponse = accepted(reply, "read the audit trail")?.json("audit events")?;
    if options.format == Format::Json {
        for event in found.events.iter().rev() {
            let line = serde_json::to_string(event)
                .map_err(|e| fail(format!("cannot print an audit event: {e}")))?;
            println!("{line}");
        }
    } else {
        print!("{}", audit_table(&found.events));
    }
    if !found.persisted {
        eprintln!(
            "This pgated does not keep its audit trail in the state store: these are the last \
             events of the instance that answered. The complete trail is in the logs."
        );
    }
    Ok(())
}

/// Who `pgate admin lock USER` is about: a user name, or a Keycloak id
/// with `--sub`.
pub fn lock_target(user: &str, by_sub: bool) -> Result<LockTarget> {
    let target = if by_sub {
        user.parse().map(LockTarget::Sub)
    } else {
        user.parse().map(LockTarget::User)
    };
    target.map_err(|error| fail(error.to_string()))
}

/// [`parse_ttl`], for a lock: never zero.
pub fn parse_lock_ttl(text: &str) -> std::result::Result<NonZeroU64, String> {
    let secs = parse_ttl(text)?;
    NonZeroU64::new(secs).ok_or_else(|| "the duration must be greater than zero".to_owned())
}

/// `30m`, `8h`, `7d`, `90s`, or a bare number of seconds.
pub fn parse_ttl(text: &str) -> std::result::Result<u64, String> {
    let text = text.trim();
    let (digits, unit) = match text.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((at, _)) => text.split_at(at),
        None => (text, "s"),
    };
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err("expected a duration such as 30m, 8h or 7d".to_owned()),
    };
    let secs = digits
        .parse::<u64>()
        .ok()
        .and_then(|count| count.checked_mul(scale))
        .ok_or_else(|| "expected a duration such as 30m, 8h or 7d".to_owned())?;
    if secs == 0 {
        return Err("the duration must be greater than zero".to_owned());
    }
    Ok(secs)
}

#[cfg(test)]
mod tests;
