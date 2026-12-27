use pyle_common::SessionId;
use pyle_common::recording::RecordingPage;
use r2e::prelude::*;
use serde::Deserialize;

use crate::controllers::admin::admin;
use crate::locks::Locks;
use crate::rate_limit::ApiRateLimit;
use crate::recording::{ReadError, Recordings};
use crate::security::PyleIdentity;

#[derive(Deserialize)]
pub struct SegmentQuery {
    /// Which segment of the recording, from 0.
    #[serde(default)]
    segment: u32,
}

/// What recorded sessions ran. Needs the administrator role, and every
/// reading is in the audit trail.
#[controller(path = "/api/v1/admin")]
pub struct RecordingsController {
    #[inject(identity)]
    user: PyleIdentity,
    #[inject]
    locks: Locks,
    #[inject]
    recordings: Recordings,
}

#[routes]
impl RecordingsController {
    #[post("/sessions/{id}/live")]
    #[guard(ApiRateLimit::spec())]
    async fn live(&self, Path(id): Path<String>) -> Result<Json<serde_json::Value>, HttpError> {
        let author = admin(&self.user, &self.locks)?;
        self.user
            .check_action(&self.locks, crate::console::Action::FollowSsh)?;
        let output = self.recordings.live_output(&id).ok_or_else(|| {
            HttpError::not_found("no active recorded SSH session on this gateway")
        })?;
        tracing::info!(target:"pyle::audit",event="ssh_live_read",session=%id,%author,"SSH output viewed");
        Ok(Json(serde_json::json!({"output":output})))
    }

    /// One segment of the recording of a session, open or closed.
    #[get("/sessions/{id}/recording")]
    #[guard(ApiRateLimit::spec())]
    async fn recording(
        &self,
        Path(id): Path<String>,
        Query(query): Query<SegmentQuery>,
    ) -> Result<Json<RecordingPage>, HttpError> {
        let author = admin(&self.user, &self.locks)?;
        let segment = query.segment;
        let missing = || HttpError::not_found(format!("no recording of session \"{id}\""));
        let session = SessionId::new(id.clone()).map_err(|_| missing())?;
        let page = match self.recordings.read(&session, segment).await {
            Ok(Some(page)) => page,
            Ok(None) if segment == 0 => return Err(missing()),
            Ok(None) => {
                return Err(HttpError::not_found(format!(
                    "the recording of session \"{id}\" has no segment {segment}"
                )));
            }
            Err(error @ ReadError::NoArchive) => {
                return Err(HttpError::from_status(
                    StatusCode::NOT_IMPLEMENTED,
                    format!("{error}: set pyle.recording.bucket"),
                ));
            }
            Err(ReadError::Archive(error)) => {
                tracing::error!(%session, %error, "recording archive request failed");
                return Err(HttpError::from_status(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "the recording archive is unreachable, try again later",
                ));
            }
            Err(error @ ReadError::Damaged { .. }) => {
                tracing::error!(%session, %error, "recording segment unreadable");
                return Err(HttpError::internal(error.to_string()));
            }
        };
        tracing::info!(
            target: "pyle::audit",
            event = "recording_read",
            %session,
            segment,
            segments = page.segments,
            %author,
            "session recording read by an administrator"
        );
        Ok(Json(page))
    }

    /// Exports all segments of an SSH session recording in asciinema v2 (`.cast`) format.
    #[get("/sessions/{id}/recording/cast")]
    #[guard(ApiRateLimit::spec())]
    async fn recording_cast(&self, Path(id): Path<String>) -> Result<String, HttpError> {
        let author = admin(&self.user, &self.locks)?;
        let missing = || HttpError::not_found(format!("no recording of session \"{id}\""));
        let session = SessionId::new(id.clone()).map_err(|_| missing())?;
        let mut all_lines = Vec::new();
        let mut segment = 0u32;
        loop {
            let page = match self.recordings.read(&session, segment).await {
                Ok(Some(page)) => page,
                Ok(None) if segment == 0 => return Err(missing()),
                Ok(None) => break,
                Err(error @ ReadError::NoArchive) => {
                    return Err(HttpError::from_status(
                        StatusCode::NOT_IMPLEMENTED,
                        format!("{error}: set pyle.recording.bucket"),
                    ));
                }
                Err(ReadError::Archive(error)) => {
                    tracing::error!(%session, %error, "recording archive request failed");
                    return Err(HttpError::from_status(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the recording archive is unreachable, try again later",
                    ));
                }
                Err(error @ ReadError::Damaged { .. }) => {
                    tracing::error!(%session, %error, "recording segment unreadable");
                    return Err(HttpError::internal(error.to_string()));
                }
            };
            let total = page.segments;
            all_lines.extend(page.lines);
            segment += 1;
            if segment >= total {
                break;
            }
        }
        tracing::info!(
            target: "pyle::audit",
            event = "recording_read",
            %session,
            format = "asciicast-v2",
            segments = segment,
            %author,
            "session recording exported as asciicast v2 by an administrator"
        );
        Ok(pyle_common::cast::to_asciicast_v2(&all_lines))
    }
}
