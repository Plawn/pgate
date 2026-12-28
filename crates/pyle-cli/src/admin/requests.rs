//! `pyle request …` for who asks, `pyle admin requests|approve|deny` for
//! who answers: access for a time, on request (docs/access/access-requests.md).

use std::num::NonZeroU64;

use pyle_common::api::{
    AccessRequest, AccessRequestsResponse, DenyBody, NewAccessRequest, RequestState,
};
use pyle_common::{DatabaseName, RequestId, RoleName};

use super::tables::{ago, now, table};
use super::{Admin, human_duration};
use crate::error::{Result, refused};
use crate::http::Reply;
use crate::output::{self, Format};

pub struct CreateOptions {
    pub profile: Option<String>,
    pub database: DatabaseName,
    pub role: RoleName,
    pub reason: pyle_common::Reason,
    pub ttl_secs: NonZeroU64,
    pub format: Format,
}

/// Turns anything but a success into the reason pyled gave: every refusal
/// of these routes is a sentence meant for the user.
fn answered(reply: Reply, action: &str) -> Result<Reply> {
    match reply.status {
        200..300 => Ok(reply),
        401 => Err(refused(
            &reply,
            format!(
                "pyled did not accept your identity token: {}",
                reply.reason()
            ),
        )),
        400 | 403 | 404 | 409 | 501 => Err(refused(
            &reply,
            format!("cannot {action}: {}", reply.reason()),
        )),
        status => Err(refused(
            &reply,
            format!("cannot {action} (HTTP {status}): {}", reply.reason()),
        )),
    }
}

/// Sends one request and gives back what pyled recorded.
pub(crate) fn ask(profile: Option<String>, new: &NewAccessRequest) -> Result<AccessRequest> {
    let client = Admin::open(profile)?;
    let url = client.api(&["requests"])?;
    let reply = client.http.post_json(&url, client.token.expose(), new)?;
    let action = format!("ask for role {} on database {}", new.role, new.database);
    answered(reply, &action)?.json("the request")
}

/// The requests of the caller, newest first.
pub(crate) fn asked(profile: Option<String>) -> Result<Vec<AccessRequest>> {
    let client = Admin::open(profile)?;
    let reply = client
        .http
        .get_auth(&client.api(&["requests"])?, client.token.expose())?;
    let listed: AccessRequestsResponse =
        answered(reply, "list your requests")?.json("list of requests")?;
    Ok(listed.requests)
}

pub fn create(options: CreateOptions) -> Result<()> {
    let new = NewAccessRequest {
        database: options.database,
        role: options.role,
        reason: options.reason,
        ttl_secs: options.ttl_secs,
    };
    let asked = ask(options.profile, &new)?;
    if options.format == Format::Json {
        let document = super::json::Created {
            request: super::json::request(&asked),
            next: None,
        };
        println!("{}", output::versioned(document));
        return Ok(());
    }
    println!(
        "Request {} sent: role {} on database {} for {}.",
        asked.id,
        asked.role,
        asked.database,
        human_duration(asked.ttl_secs.get())
    );
    println!("It waits for an approver; `pyle request ls` shows where it stands.");
    Ok(())
}

pub fn mine(profile: Option<String>, format: Format) -> Result<()> {
    let requests = asked(profile)?;
    let text = || match requests.is_empty() {
        true => "You have asked for nothing.\n".to_owned(),
        false => requests_table(&requests, false, now()),
    };
    output::show(format, text, || super::json::requests(&requests));
    Ok(())
}

pub fn to_answer(profile: Option<String>, all: bool, format: Format) -> Result<()> {
    let client = Admin::open(profile)?;
    let mut url = client.url(&["requests"])?;
    if all {
        url.push_str("?all=true");
    }
    let reply = client.http.get_auth(&url, client.token.expose())?;
    let listed: AccessRequestsResponse =
        answered(reply, "list the requests")?.json("list of requests")?;
    let text = || match (listed.requests.is_empty(), all) {
        (true, true) => "No request.\n".to_owned(),
        (true, false) => "No request is waiting for an answer.\n".to_owned(),
        (false, _) => requests_table(&listed.requests, true, now()),
    };
    output::show(format, text, || super::json::requests(&listed.requests));
    Ok(())
}

pub fn approve(profile: Option<String>, id: RequestId) -> Result<()> {
    let client = Admin::open(profile)?;
    let url = client.url(&["requests", &id, "approve"])?;
    #[derive(serde::Serialize)]
    struct Approve {}
    let reply = client
        .http
        .post_json(&url, client.token.expose(), &Approve {})?;
    let approved: AccessRequest =
        answered(reply, &format!("approve request {id}"))?.json("the request")?;
    let left = approved
        .state
        .expires_at()
        .map(|at| at.saturating_sub(now()))
        .unwrap_or(approved.ttl_secs.get());
    println!(
        "Request {} approved: {} holds role {} on database {} for {}.",
        approved.id,
        approved.username,
        approved.role,
        approved.database,
        human_duration(left)
    );
    Ok(())
}

pub fn deny(profile: Option<String>, id: RequestId, reason: Option<String>) -> Result<()> {
    let client = Admin::open(profile)?;
    let url = client.url(&["requests", &id, "deny"])?;
    let reply = client
        .http
        .post_json(&url, client.token.expose(), &DenyBody { reason })?;
    let denied: AccessRequest =
        answered(reply, &format!("deny request {id}"))?.json("the request")?;
    println!(
        "Request {} denied: {} does not get role {} on database {}.",
        denied.id, denied.username, denied.role, denied.database
    );
    Ok(())
}

/// Newest first, as pyled answers. `with_user`: for who answers them.
pub(super) fn requests_table(requests: &[AccessRequest], with_user: bool, now: u64) -> String {
    let mut header = vec![
        "ID", "DATABASE", "ROLE", "FOR", "STATUS", "ASKED", "ANSWER", "REASON",
    ];
    if with_user {
        header.insert(1, "USER");
    }
    let rows = requests
        .iter()
        .map(|request| {
            let (status, answer) = match &request.state {
                RequestState::Pending => ("pending".to_owned(), "-".to_owned()),
                RequestState::Approved {
                    decided_by,
                    expires_at,
                    ..
                } => (
                    format!(
                        "approved, {} left",
                        human_duration(expires_at.saturating_sub(now))
                    ),
                    format!("by {decided_by}"),
                ),
                RequestState::Denied {
                    decided_by, note, ..
                } => (
                    "denied".to_owned(),
                    match note {
                        Some(note) => format!("by {decided_by}: {note}"),
                        None => format!("by {decided_by}"),
                    },
                ),
                RequestState::Expired { decided_by, .. } => {
                    ("expired".to_owned(), format!("by {decided_by}"))
                }
            };
            let mut row = vec![
                request.id.to_string(),
                request.database.to_string(),
                request.role.to_string(),
                human_duration(request.ttl_secs.get()),
                status,
                ago(request.requested_at, now),
                answer,
                request.reason.to_string(),
            ];
            if with_user {
                row.insert(1, request.username.to_string());
            }
            row
        })
        .collect();
    table(&header, rows)
}
