//! Client-side wall-clock breakdown of one remote build, reported as `client_phases` in
//! `xcloom build --remote --json`.
//!
//! Every value is a `std::time::Instant` difference taken in this process. A phase that did
//! not run, or a boundary that was not observed, stays `None` and is omitted from the JSON.
//!
//! The spans run one after another and never overlap, except `queue_wait_ms`, which is the
//! leading part of `stream_ms`:
//!
//! ```text
//! pipeline entry
//! ├─ prepare_ms                config, auth, git metadata, tunnel, /health
//! ├─ scan_ms                   scan + hash the tree, build the manifest
//! ├─ inline_delta_fallback_ms  rejected inline-delta attempt and the `.xcloom/last-sync.json`
//! │                            scope reset after it (only on fallback)
//! ├─ upload_ms                 POST /v1/blobs/missing + blob uploads (full sync only)
//! ├─ create_ms                 POST /v1/builds/manifest that created the build, plus the
//! │                            `.xcloom/last-sync.json` write after it
//! ├─ stream_ms                 SSE stream / polling until a terminal status
//! │  └─ queue_wait_ms          stream start .. first non-queued status after a queued one
//! ├─ explain_ms                GET /v1/builds/:id/explain (failed builds only)
//! └─ download_ms               archive `--out` or `--download-app` download + unpack
//! cli_total_ms                 pipeline entry .. JSON returned
//! ```
//!
//! The sum of the sequential spans is at most `cli_total_ms`; the rest is unattributed glue
//! between spans (reading the build ID, console URL attachment, ASC-writes normalization).
//! The `.xcloom/last-sync.json` reads belong to `scan_ms` and its writes to `create_ms` or
//! `inline_delta_fallback_ms`.

use serde::Serialize;
use serde_json::Value;
use std::time::Instant;

/// Which source-sync path created the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SyncPath {
    /// `POST /v1/builds/manifest` with an inline delta against the last synced manifest.
    InlineDelta,
    /// `POST /v1/blobs/missing`, blob uploads, then the full manifest.
    Full,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize)]
pub(crate) struct ClientPhases {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) sync_path: Option<SyncPath>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) prepare_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) scan_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) inline_delta_fallback_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) upload_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) create_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) queue_wait_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) stream_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) explain_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) download_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) cli_total_ms: Option<f64>,
}

impl ClientPhases {
    /// Insert `client_phases` into a build JSON object. Non-objects are left untouched.
    pub(crate) fn attach(&self, doc: &mut Value) {
        if let Some(obj) = doc.as_object_mut()
            && let Ok(v) = serde_json::to_value(self)
        {
            obj.insert("client_phases".into(), v);
        }
    }
}

/// Milliseconds from `from` to `to`, rounded to 0.01 ms (0 when `to` precedes `from`).
pub(crate) fn ms_between(from: Instant, to: Instant) -> f64 {
    let ms = to.saturating_duration_since(from).as_secs_f64() * 1000.0;
    (ms * 100.0).round() / 100.0
}

/// Milliseconds elapsed since `from`.
pub(crate) fn ms_since(from: Instant) -> f64 {
    ms_between(from, Instant::now())
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum QueueState {
    /// No status observed yet.
    #[default]
    Unseen,
    /// The first observed status was `queued`; still queued.
    Queued,
    /// Left `queued` at this instant, after at least one `queued` observation.
    Left(Instant),
    /// The first observed status was not `queued`: the transition was never seen.
    NotObserved,
}

/// Records when a streamed build leaves `queued`, from SSE `status`/`done` frames and
/// fallback polls.
///
/// The transition counts only when the first status seen on the stream is `queued` and a later
/// status is not. The recorded instant is when that first non-queued status reached the client;
/// the server pushes a status frame on connect and on every change, and wakes its stream loop at
/// least every 2 s, so the true transition happened at most one server wake-up earlier. A build
/// whose first observed status is already past `queued` reports no queue wait.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct QueueObserver {
    state: QueueState,
}

impl QueueObserver {
    pub(crate) fn observe(&mut self, status: &str) {
        self.observe_at(status, Instant::now());
    }

    pub(crate) fn observe_at(&mut self, status: &str, at: Instant) {
        let status = status.trim();
        if status.is_empty() {
            return;
        }
        self.state = match (self.state, status == "queued") {
            (QueueState::Unseen, true) => QueueState::Queued,
            (QueueState::Unseen, false) => QueueState::NotObserved,
            (QueueState::Queued, false) => QueueState::Left(at),
            (s, _) => s,
        };
    }

    /// Queue wait measured from `stream_start`, or `None` when the transition was not observed.
    pub(crate) fn queue_wait_ms(&self, stream_start: Instant) -> Option<f64> {
        match self.state {
            QueueState::Left(at) => Some(ms_between(stream_start, at)),
            _ => None,
        }
    }
}

#[cfg(test)]
#[path = "client_phases_tests.rs"]
mod tests;
