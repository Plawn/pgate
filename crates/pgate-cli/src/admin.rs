//! `pgate admin …`: locks and sessions, for holders of the administrator role.

use std::time::{SystemTime, UNIX_EPOCH};

use pgate_common::api::{
    LockInfo, LockRequest, LockResponse, LocksResponse, SessionInfo, SessionsResponse,
};

use crate::commands::{human_duration, not_logged_in, selected_profile};
use crate::error::{Result, fail};
use crate::http::{Http, Reply};
use crate::session;
use crate::store::Home;

pub struct LockOptions {
    pub profile: Option<String>,
    /// A user name, or a Keycloak id when `by_sub`.
    pub user: String,
    pub by_sub: bool,
    pub reason: String,
    pub ttl_secs: Option<u64>,
}

/// A signed-in administrator: where pgated is, and the token to show it.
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
        let mut url = url::Url::parse(&self.server)
            .map_err(|e| fail(format!("invalid server URL {}: {e}", self.server)))?;
        url.path_segments_mut()
            .map_err(|()| fail(format!("invalid server URL {}", self.server)))?
            .pop_if_empty()
            .extend(["api", "v1", "admin"])
            .extend(segments);
        Ok(url.into())
    }
}

/// Turns anything but a success into the reason pgated gave.
fn accepted(reply: Reply, action: &str) -> Result<Reply> {
    match reply.status {
        200..300 => Ok(reply),
        401 => Err(fail(format!(
            "pgated did not accept your identity token: {}",
            reply.reason()
        ))),
        403 | 404 => Err(fail(format!("cannot {action}: {}", reply.reason()))),
        status => Err(fail(format!(
            "cannot {action} (HTTP {status}): {}",
            reply.reason()
        ))),
    }
}

pub fn lock(options: LockOptions) -> Result<()> {
    let admin = Admin::open(options.profile)?;
    let mut request = LockRequest {
        reason: options.reason,
        ttl_secs: options.ttl_secs,
        ..LockRequest::default()
    };
    if options.by_sub {
        request.sub = Some(options.user.clone());
    } else {
        request.user = Some(options.user.clone());
    }
    let reply = admin
        .http
        .post_json(&admin.url(&["locks"])?, &admin.token, &request)?;
    let locked: LockResponse =
        accepted(reply, &format!("lock {}", options.user))?.json("answer to the lock")?;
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

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

fn display_name(lock: &LockInfo) -> &str {
    lock.username.as_deref().unwrap_or(&lock.sub)
}

fn ago(at: u64, now: u64) -> String {
    format!("{} ago", human_duration(now.saturating_sub(at)))
}

fn locks_table(locks: &[LockInfo], now: u64) -> String {
    if locks.is_empty() {
        return "Nobody is locked.\n".to_owned();
    }
    let rows = locks
        .iter()
        .map(|lock| {
            vec![
                lock.username.clone().unwrap_or_else(|| "-".to_owned()),
                lock.sub.clone(),
                ago(lock.created_at, now),
                match lock.expires_at {
                    Some(at) => format!("in {}", human_duration(at.saturating_sub(now))),
                    None => "never".to_owned(),
                },
                lock.author.clone(),
                lock.reason.clone(),
            ]
        })
        .collect();
    table(&["USER", "ID", "LOCKED", "EXPIRES", "BY", "REASON"], rows)
}

fn sessions_table(sessions: &[SessionInfo], now: u64) -> String {
    if sessions.is_empty() {
        return "No session is open.\n".to_owned();
    }
    let rows = sessions
        .iter()
        .map(|session| {
            vec![
                session.id.clone(),
                session.username.clone(),
                session.database.clone(),
                session.role.clone(),
                session.client_addr.clone(),
                ago(session.started_at, now),
                format!(
                    "in {}",
                    human_duration(session.expires_at.saturating_sub(now))
                ),
                session.instance.clone(),
            ]
        })
        .collect();
    table(
        &[
            "SESSION",
            "USER",
            "DATABASE",
            "ROLE",
            "CLIENT",
            "OPENED",
            "CERT EXPIRES",
            "INSTANCE",
        ],
        rows,
    )
}

/// Columns padded to their widest cell; the last one is left as it is.
fn table(header: &[&str], rows: Vec<Vec<String>>) -> String {
    let mut widths: Vec<usize> = header.iter().map(|title| title.len()).collect();
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: &mut dyn Iterator<Item = &str>| {
        let mut line = String::new();
        for (index, cell) in cells.enumerate() {
            if index + 1 == widths.len() {
                line.push_str(cell);
            } else {
                let width = widths[index];
                line.push_str(&format!("{cell:width$}  "));
            }
        }
        line.push('\n');
        line
    };
    let mut table = line(&mut header.iter().copied());
    for row in &rows {
        table.push_str(&line(&mut row.iter().map(String::as_str)));
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttls_are_read_with_their_unit() {
        assert_eq!(parse_ttl("90"), Ok(90));
        assert_eq!(parse_ttl("90s"), Ok(90));
        assert_eq!(parse_ttl("30m"), Ok(1800));
        assert_eq!(parse_ttl("8h"), Ok(28_800));
        assert_eq!(parse_ttl("7d"), Ok(604_800));
        for wrong in [
            "",
            "h",
            "0",
            "0h",
            "1w",
            "1.5h",
            "-1h",
            "99999999999999999999d",
        ] {
            assert!(parse_ttl(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn tables_line_up() {
        let locks = [
            LockInfo {
                sub: "sub-bob".into(),
                username: Some("bob".into()),
                reason: "stolen laptop".into(),
                author: "carol".into(),
                created_at: 1_000,
                expires_at: None,
            },
            LockInfo {
                sub: "0b5c".into(),
                username: None,
                reason: "contract ended".into(),
                author: "carol".into(),
                created_at: 1_000,
                expires_at: Some(1_000 + 3 * 3600),
            },
        ];
        assert_eq!(
            locks_table(&locks, 1_000 + 3600),
            "USER  ID       LOCKED      EXPIRES    BY     REASON\n\
             bob   sub-bob  1h 00m ago  never      carol  stolen laptop\n\
             -     0b5c     1h 00m ago  in 2h 00m  carol  contract ended\n"
        );
        assert_eq!(locks_table(&[], 0), "Nobody is locked.\n");
        assert_eq!(sessions_table(&[], 0), "No session is open.\n");
    }
}
