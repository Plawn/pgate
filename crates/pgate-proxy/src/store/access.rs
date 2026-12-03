//! Access requests, and the grants the approved ones are.

use std::num::NonZeroU64;

use pgate_common::api::{AccessRequest, NewAccessRequest, RequestState};
use pgate_common::{DatabaseName, Identity, RequestId, RoleName};

use super::*;

/// An approved request that has not expired: `sub` may use `role` on
/// `database` until `expires_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveGrant {
    pub id: RequestId,
    pub sub: Sub,
    pub database: DatabaseName,
    pub role: RoleName,
    pub expires_at: u64,
}

/// How many requests a listing returns at most, newest first.
const LISTED: i64 = 200;
/// A request nothing happened to for this long is forgotten; the audit
/// trail keeps what was asked and decided.
const KEPT_DAYS: i32 = 90;

/// An approved request past its end reads as expired even before an
/// instance has marked it.
macro_rules! columns {
    () => {
        "id, sub, username, database, role, groups, reason, ttl_secs, \
         CASE WHEN status = 'approved' AND expires_at <= now() THEN 'expired' ELSE status END, \
         extract(epoch FROM requested_at)::bigint, decided_by, \
         extract(epoch FROM decided_at)::bigint, decision_note, \
         extract(epoch FROM expires_at)::bigint"
    };
}

type RequestRow = (
    String,
    String,
    String,
    String,
    String,
    Vec<String>,
    String,
    i64,
    String,
    i64,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<i64>,
);

fn undecodable(what: &str) -> StoreError {
    sqlx::Error::Decode(format!("access request: {what}").into())
}

fn request(row: RequestRow) -> Result<AccessRequest, StoreError> {
    let (id, sub, username, database, role, groups, reason, ttl, status, requested_at, by, at, note, end) =
        row;
    let decided = || -> Result<(Username, u64), StoreError> {
        let by = by.clone().ok_or_else(|| undecodable("decided by nobody"))?;
        let at = at.ok_or_else(|| undecodable("decided at no time"))?;
        Ok((name(by)?, secs(at)))
    };
    let ends = || end.map(secs).ok_or_else(|| undecodable("approved without an end"));
    let state = match status.as_str() {
        "pending" => RequestState::Pending,
        "approved" => {
            let (decided_by, decided_at) = decided()?;
            RequestState::Approved {
                decided_by,
                decided_at,
                expires_at: ends()?,
            }
        }
        "expired" => {
            let (decided_by, decided_at) = decided()?;
            RequestState::Expired {
                decided_by,
                decided_at,
                expires_at: ends()?,
            }
        }
        "denied" => {
            let (decided_by, decided_at) = decided()?;
            RequestState::Denied {
                decided_by,
                decided_at,
                note: note.clone(),
            }
        }
        _ => return Err(undecodable("unknown status")),
    };
    Ok(AccessRequest {
        id: name(id)?,
        sub: name(sub)?,
        username: name(username)?,
        database: name(database)?,
        role: name(role)?,
        groups: names(groups)?,
        reason,
        ttl_secs: NonZeroU64::new(secs(ttl)).ok_or_else(|| undecodable("no lifetime"))?,
        requested_at: secs(requested_at),
        state,
    })
}

fn requests(rows: Vec<RequestRow>) -> Result<Vec<AccessRequest>, StoreError> {
    rows.into_iter().map(request).collect()
}

impl Store {
    /// Records a request. `None`: the same identity is already waiting for
    /// an answer about that role.
    pub async fn create_request(
        &self,
        id: &RequestId,
        requester: &Identity,
        new: &NewAccessRequest,
        groups: &[GroupName],
    ) -> Result<Option<AccessRequest>, StoreError> {
        let row: Option<RequestRow> = sqlx::query_as(concat!(
            "INSERT INTO pgate_access_requests \
                 (id, sub, username, database, role, groups, reason, ttl_secs) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (sub, database, role) WHERE status = 'pending' DO NOTHING \
             RETURNING ", columns!()
        ))
        .bind(id.as_str())
        .bind(requester.sub.as_str())
        .bind(requester.username.as_str())
        .bind(new.database.as_str())
        .bind(new.role.as_str())
        .bind(texts(groups))
        .bind(&new.reason)
        .bind(stamp(new.ttl_secs.get()))
        .fetch_optional(self.pool()?)
        .await?;
        row.map(request).transpose()
    }

    pub async fn request(&self, id: &str) -> Result<Option<AccessRequest>, StoreError> {
        let row: Option<RequestRow> = sqlx::query_as(concat!(
            "SELECT ", columns!(), " FROM pgate_access_requests WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(self.pool()?)
        .await?;
        row.map(request).transpose()
    }

    /// The requests of one identity, newest first.
    pub async fn requests_of(&self, sub: &str) -> Result<Vec<AccessRequest>, StoreError> {
        let rows = sqlx::query_as(concat!(
            "SELECT ", columns!(), " FROM pgate_access_requests WHERE sub = $1 \
             ORDER BY requested_at DESC, id LIMIT $2"
        ))
        .bind(sub)
        .bind(LISTED)
        .fetch_all(self.pool()?)
        .await?;
        requests(rows)
    }

    /// Everybody's requests, newest first; `pending`: only the ones waiting
    /// for an answer.
    pub async fn requests(&self, pending: bool) -> Result<Vec<AccessRequest>, StoreError> {
        let rows = sqlx::query_as(concat!(
            "SELECT ", columns!(), " FROM pgate_access_requests WHERE status = 'pending' OR NOT $1 \
             ORDER BY requested_at DESC, id LIMIT $2"
        ))
        .bind(pending)
        .bind(LISTED)
        .fetch_all(self.pool()?)
        .await?;
        requests(rows)
    }

    /// Approves a pending request: the access starts now and lasts what was
    /// asked. `None`: it is no longer pending, or it is the approver's own,
    /// which the statement itself refuses. The other instances are told.
    pub async fn approve_request(
        &self,
        id: &str,
        approver: &Identity,
    ) -> Result<Option<AccessRequest>, StoreError> {
        let mut tx = self.pool()?.begin().await?;
        let row: Option<RequestRow> = sqlx::query_as(concat!(
            "UPDATE pgate_access_requests SET status = 'approved', decided_by = $2, \
                 decided_by_sub = $3, decided_at = now(), \
                 expires_at = now() + ttl_secs * interval '1 second' \
             WHERE id = $1 AND status = 'pending' AND sub <> $3 RETURNING ", columns!()
        ))
        .bind(id)
        .bind(approver.username.as_str())
        .bind(approver.sub.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        // Delivered at commit: a listener never sees the news before the row.
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(ACCESS_CHANNEL)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        row.map(request).transpose()
    }

    /// Refuses a pending request. `None`: as for an approval.
    pub async fn deny_request(
        &self,
        id: &str,
        approver: &Identity,
        note: Option<&str>,
    ) -> Result<Option<AccessRequest>, StoreError> {
        let row: Option<RequestRow> = sqlx::query_as(concat!(
            "UPDATE pgate_access_requests SET status = 'denied', decided_by = $2, \
                 decided_by_sub = $3, decided_at = now(), decision_note = $4 \
             WHERE id = $1 AND status = 'pending' AND sub <> $3 RETURNING ", columns!()
        ))
        .bind(id)
        .bind(approver.username.as_str())
        .bind(approver.sub.as_str())
        .bind(note)
        .fetch_optional(self.pool()?)
        .await?;
        row.map(request).transpose()
    }

    /// Marks the approved requests past their end and returns them: each is
    /// returned once, to one instance. Forgets the very old ones.
    pub async fn expire_requests(&self) -> Result<Vec<AccessRequest>, StoreError> {
        let rows = sqlx::query_as(concat!(
            "UPDATE pgate_access_requests SET status = 'expired' \
             WHERE status = 'approved' AND expires_at <= now() RETURNING ", columns!()
        ))
        .fetch_all(self.pool()?)
        .await?;
        sqlx::query(
            "DELETE FROM pgate_access_requests \
             WHERE coalesce(expires_at, decided_at, requested_at) \
                   < now() - make_interval(days => $1)",
        )
        .bind(KEPT_DAYS)
        .execute(self.pool()?)
        .await?;
        requests(rows)
    }

    /// The accesses in force, the one that lasts longest first.
    pub async fn active_grants(&self) -> Result<Vec<ActiveGrant>, StoreError> {
        let rows: Vec<(String, String, String, String, i64)> = sqlx::query_as(
            "SELECT id, sub, database, role, extract(epoch FROM expires_at)::bigint \
             FROM pgate_access_requests WHERE status = 'approved' AND expires_at > now() \
             ORDER BY expires_at DESC, id",
        )
        .fetch_all(self.pool()?)
        .await?;
        rows.into_iter()
            .map(|(id, sub, database, role, expires_at)| {
                Ok(ActiveGrant {
                    id: name(id)?,
                    sub: name(sub)?,
                    database: name(database)?,
                    role: name(role)?,
                    expires_at: secs(expires_at),
                })
            })
            .collect()
    }
}
