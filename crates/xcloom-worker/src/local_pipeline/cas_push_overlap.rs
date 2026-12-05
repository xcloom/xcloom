//! Post-build Direct-CAS push that a remote job overlaps with its artifact work.
//!
//! The Direct pipeline starts uploading new CAS blobs as soon as the build ends. A local build
//! waits for that upload inside the pipeline. A remote job instead passes a [`DeferredCasPush`]
//! slot: the pipeline leaves the running upload there and returns, the job packs and uploads the
//! artifact while the push continues, and the job waits for what is left right before it reports
//! `/finish`.
//!
//! The control plane accepts Direct-CAS requests for a worker build while the build is `running`.
//! A control plane that also offers a post-finish window says so in the claim
//! (`direct_cas_post_finish_push_sec`): a build that succeeded may then report `/finish` with
//! `cas_push_pending: true` and keep pushing for that long, so the user does not wait for the
//! push. [`plan_cas_push`] picks between the two; without the window the wait stays before
//! `/finish`. Either way the `--once` worker waits for the push before it exits, so a push never
//! races the guest reset that follows it.

use serde_json::{json, Map, Value};
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use xcloom_cas::{DirectCasPushHandle, DirectCasSyncStats};

/// `cas_push_mode` of a push that ran concurrently with artifact packing and upload and was
/// waited for before `/finish`.
pub const CAS_PUSH_MODE_OVERLAPPED: &str = "overlapped";

/// `cas_push_mode` of a bounded network push started right after the build.
pub const CAS_PUSH_MODE_SYNC: &str = "sync";

/// `cas_push_mode` of a push the job kept running after `/finish`, inside the control plane's
/// post-finish window.
pub const CAS_PUSH_MODE_AFTER_FINISH: &str = "after_finish";

/// How long before the control plane's post-finish window closes the worker stops waiting for a
/// push it continued after `/finish`. A request sent near the end still reaches the server
/// inside the window.
pub const POST_FINISH_PUSH_MARGIN: Duration = Duration::from_secs(30);

/// Longest post-finish window the worker uses, whatever the claim says.
const MAX_POST_FINISH_WINDOW: Duration = Duration::from_secs(600);

/// The post-finish Direct-CAS window a claimed job's control plane offers
/// (`direct_cas_post_finish_push_sec`). `None` when it offers none (an older control plane, or a
/// read-only build) or one no longer than [`POST_FINISH_PUSH_MARGIN`].
pub fn post_finish_push_window(job: &Value) -> Option<Duration> {
    let secs = job.get("direct_cas_post_finish_push_sec")?.as_u64()?;
    let window = Duration::from_secs(secs).min(MAX_POST_FINISH_WINDOW);
    (window > POST_FINISH_PUSH_MARGIN).then_some(window)
}

/// What a remote job does with its running push once its artifact work has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasPushPlan {
    /// The server stopped the build: abort the upload.
    Abort,
    /// Wait for the push (up to its flush bound), then report `/finish`.
    WaitBeforeFinish,
    /// Report `/finish` with `cas_push_pending`, then wait for the push at most `bound`.
    FinishFirst { bound: Duration },
}

/// Pure choice for [`CasPushPlan`]: only a successful build on a control plane that offers a
/// post-finish window finishes first (the server opens the window for `succeeded` builds only).
pub fn plan_cas_push(canceled: bool, ok: bool, window: Option<Duration>) -> CasPushPlan {
    if canceled {
        return CasPushPlan::Abort;
    }
    match window {
        Some(w) if ok => CasPushPlan::FinishFirst {
            bound: w.saturating_sub(POST_FINISH_PUSH_MARGIN),
        },
        _ => CasPushPlan::WaitBeforeFinish,
    }
}

/// A running post-build push and the flush bound it was started with
/// (`XCLOOM_REMOTE_CAS_PUSH_FLUSH_MS`; `None` waits until it ends).
pub struct PendingCasPush {
    base_url: String,
    handle: DirectCasPushHandle,
    flush_timeout: Option<Duration>,
}

/// What waiting for a [`PendingCasPush`] produced. Only a remote runner reads
/// the wait time and finish fields; a local build uses `stats` and `warning`.
#[derive(Debug, Default)]
pub struct SettledCasPush {
    /// Upload counters. `remote_cas_push_ms` runs from the push start to its end (or to the
    /// flush deadline), so it includes the part that overlapped other work.
    pub stats: DirectCasSyncStats,
    /// Time the caller was blocked waiting for the push.
    pub wait_ms: u64,
    /// The push failed; the build itself is unaffected.
    pub warning: Option<String>,
}

impl PendingCasPush {
    pub fn new(
        base_url: impl Into<String>,
        handle: DirectCasPushHandle,
        flush_timeout: Option<Duration>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            handle,
            flush_timeout,
        }
    }

    /// The same push with its flush bound lowered to at most `bound`.
    pub fn bounded_by(mut self, bound: Duration) -> Self {
        self.flush_timeout = Some(self.flush_timeout.map_or(bound, |t| t.min(bound)));
        self
    }

    /// The flush bound [`Self::settle`] waits for.
    pub fn flush_timeout(&self) -> Option<Duration> {
        self.flush_timeout
    }

    /// Wait for the push, aborting it at the flush bound. A timed-out push keeps the blobs it
    /// already uploaded and sets `background_push_timed_out`.
    pub async fn settle(self) -> SettledCasPush {
        let t_wait = Instant::now();
        let res = self.handle.flush_bounded(self.flush_timeout).await;
        let wait_ms = t_wait.elapsed().as_millis() as u64;
        match res {
            Ok(stats) => SettledCasPush {
                stats,
                wait_ms,
                warning: None,
            },
            Err(err) => SettledCasPush {
                wait_ms,
                warning: Some(format!(
                    "XCLOOM-DIRECT-CAS-PUSH-WARN: remote direct-CAS push to {} failed (local build succeeded): {err:#}",
                    self.base_url
                )),
                ..SettledCasPush::default()
            },
        }
    }
}

impl SettledCasPush {
    /// Phase times of a completed push (`missing`, `upload`, `manifest`).
    fn phases_ms(&self) -> Value {
        json!({
            "missing": self.stats.push_missing_ms,
            "upload": self.stats.push_upload_ms,
            "manifest": self.stats.push_manifest_ms,
        })
    }

    /// `ok`, `timed_out`, or `failed`.
    pub fn outcome(&self) -> &'static str {
        if self.warning.is_some() {
            "failed"
        } else if self.stats.background_push_timed_out {
            "timed_out"
        } else {
            "ok"
        }
    }

    /// One log line for a push that ran after `/finish`, when no build log is open any more:
    /// counts and times only, never a URL or the error text.
    pub fn after_finish_log_line(&self, build_id: &str) -> String {
        let mut line = format!(
            "xcloom-worker: cas_push mode={CAS_PUSH_MODE_AFTER_FINISH} build={build_id} outcome={} waited_after_finish_ms={}",
            self.outcome(),
            self.wait_ms
        );
        if self.outcome() == "ok" {
            let s = &self.stats;
            let _ = write!(
                line,
                " pushed={} push_ms={} missing_ms={} upload_ms={} manifest_ms={}",
                s.remote_cas_pushed,
                s.remote_cas_push_ms,
                s.push_missing_ms,
                s.push_upload_ms,
                s.push_manifest_ms
            );
        }
        line
    }

    /// Finish `extra` fields of an overlapped push: `cas_push_wait_ms` always, the upload count
    /// when the push completed, and `cas_push_timed_out` when the flush bound cut it short.
    pub fn finish_extras(&self) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("cas_push_wait_ms".into(), json!(self.wait_ms));
        if self.warning.is_none() && !self.stats.background_push_timed_out {
            out.insert(
                "remote_cas_pushed".into(),
                json!(self.stats.remote_cas_pushed),
            );
            out.insert("cas_push_phases_ms".into(), self.phases_ms());
        }
        if self.stats.background_push_timed_out {
            out.insert("cas_push_timed_out".into(), json!(true));
        }
        out
    }
}

/// Hand-off slot for a push the caller waits for after the pipeline returns. A remote job's
/// self-heal retry can run the pipeline twice; only a successful attempt starts a push.
#[derive(Default)]
pub struct DeferredCasPush(Mutex<Option<PendingCasPush>>);

impl DeferredCasPush {
    pub(crate) fn put(&self, push: PendingCasPush) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(push);
    }

    pub fn take(&self) -> Option<PendingCasPush> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

#[cfg(test)]
#[path = "cas_push_overlap_tests.rs"]
mod tests;
