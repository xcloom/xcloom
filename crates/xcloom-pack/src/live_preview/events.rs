//! The event stream of `xcloom preview --live`: one JSON object per line on stdout under
//! `--json`, and appended to the session's `events.ndjson` (see [`super::session_ipc`]), which
//! `xcloom hot wait` and the MCP `xcloom_hot` tool read.
//!
//! Every line carries `schema_version` and `event`. A hot-reload attempt is named by its
//! generation (`gen`), which only grows; `compiling`, then exactly one of `compile_failed`,
//! `needs_full_ota`, `applied` or `apply_failed`, carry it. [`first_outcome_after`] is the rule
//! `xcloom hot wait --after-gen N` uses to pick its answer.

use super::full_ota::OtaStateUpdate;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use xcloom_core::diagnostics::CompilerDiagnostic;
use xcloom_core::edge_tunnel::patch_chain::{BaselineUuid, DeviceState};

/// The `schema_version` of every line.
pub const LIVE_EVENT_SCHEMA_VERSION: u32 = 1;

/// Where a hot-reload attempt stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorPhase {
    Compile,
    /// A type's stored layout changed (reported as `needs_full_ota`, kept for completeness of
    /// the phase vocabulary shared with `xcloom hot`).
    Layout,
    Sign,
    /// The patch did not reach the device, or the device did not answer.
    Delivery,
    Dlopen,
    Rebind,
    Timeout,
}

impl ErrorPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Compile => "compile",
            Self::Layout => "layout",
            Self::Sign => "sign",
            Self::Delivery => "delivery",
            Self::Dlopen => "dlopen",
            Self::Rebind => "rebind",
            Self::Timeout => "timeout",
        }
    }
}

/// Where the time of one applied hot patch went, in milliseconds. `compile_ms`, `upload_ms` and
/// `ack_ms` are measured on the host, `device_fetch_ms` and `rebind_ms` on the device; each is a
/// duration on one clock, so the two clocks need no sync. The segments, in pipeline order:
///
/// - `compile_ms` (host): the direct engine compiles, links and signs the patch dylib with the
///   session's signing material. A Keychain `codesign` re-sign that follows it (Keychain signing
///   mode) is not included.
/// - not measured: from the end of the compile to the start of the upload. The session hands
///   the patch to the delivery job, and the push checks pairing and the relay room status, asks
///   for device approval when needed, rotates a room that is due, and syncs the relay cursor to
///   reserve the sequence number.
/// - `upload_ms` (host): compress, encrypt and upload the patch to the relay (inline, or the
///   chunks the relay lacks plus a chunk manifest), ending when the relay accepted it. A room
///   rotation that falls due at that moment is included.
/// - `device_fetch_ms` (device): open the envelope: decrypt, decompress and verify it, and for
///   a chunked patch download the chunks the device has not cached. Receiving the envelope
///   itself on the device's long poll is not included (it is part of `ack_ms`).
/// - `rebind_ms` (device): from just after the patch is written to the app's temporary
///   directory until it is loaded: `dlopen` (off the main thread when the branch runtime is
///   linked), the wait for the main thread and the branch-switch lock, and the rebind of the
///   replaced functions
///   (`xcloom_branch_apply_hot_patch`, or the patch's own constructor during `dlopen` without
///   the branch runtime). `dlopen` and the rebind are not timed apart; the runtime reports the
///   same span as `dlopen_ms`. It ends before the patch chain is saved and SwiftUI views are
///   redrawn.
/// - `ack_ms` (host): the host's wait for the receipt (from the end of the upload) minus
///   `device_fetch_ms` and `rebind_ms`: syncing room state after the upload, the relay handing
///   the envelope to the device's long poll, device work outside the two device segments
///   (writing the patch file, saving the chain, redrawing views, sealing the receipt), and the
///   receipt's way back through the relay.
///
/// `compile_ms + upload_ms + device_fetch_ms + rebind_ms + ack_ms` is the time from the start of
/// the compile to the receipt minus the unmeasured hand-off above. A field is absent when it was
/// not measured; a `.dev` runtime older than this report sends no device segments, and then
/// `ack_ms` is absent too because the wait cannot be split.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchSegments {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compile_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_fetch_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebind_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack_ms: Option<u64>,
}

impl PatchSegments {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The delivery segments of one link: `upload_ms` as measured, and the host's wait for the
    /// receipt split into the device's own fetch and rebind time and the remainder (`ack_ms`).
    /// Without both device segments the wait is not split. A device segment longer than the wait
    /// (a coarse device clock) leaves `ack_ms` at 0.
    pub fn for_delivery(
        upload_ms: u64,
        receipt_wait_ms: u64,
        device_fetch_ms: Option<u64>,
        rebind_ms: Option<u64>,
    ) -> Self {
        let ack_ms = match (device_fetch_ms, rebind_ms) {
            (Some(f), Some(r)) => Some(receipt_wait_ms.saturating_sub(f.saturating_add(r))),
            _ => None,
        };
        Self {
            compile_ms: None,
            upload_ms: Some(upload_ms),
            device_fetch_ms,
            rebind_ms,
            ack_ms,
        }
    }

    /// `compact` text for a terminal line: the measured segments, in pipeline order.
    pub fn summary(&self) -> String {
        [
            ("compile", self.compile_ms),
            ("upload", self.upload_ms),
            ("device fetch", self.device_fetch_ms),
            ("rebind", self.rebind_ms),
            ("ack", self.ack_ms),
        ]
        .iter()
        .filter_map(|(name, v)| v.map(|ms| format!("{name} {ms}ms")))
        .collect::<Vec<_>>()
        .join(" | ")
    }
}

/// Session totals for the closing `summary` line.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LiveSummary {
    pub applied: u64,
    pub failed: u64,
    pub consecutive_failures: usize,
    pub degraded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_applied_gen: Option<u64>,
    pub avg_compile_ms: f64,
    pub avg_roundtrip_ms: f64,
    pub total_cancels: u64,
    pub total_deferrals: u64,
    pub interrupted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LiveEventKind {
    SessionReady {
        session_id: String,
        bundle_id: String,
        device_label: String,
        watched_files: usize,
        manual_apply: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        baseline_uuid: Option<BaselineUuid>,
        latest_gen: u64,
    },
    DeviceState {
        state: DeviceState,
    },
    ChangeDetected {
        files: Vec<String>,
    },
    Compiling {
        #[serde(rename = "gen")]
        generation: u64,
        files: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
    },
    CompileFailed {
        #[serde(rename = "gen")]
        generation: u64,
        phase: ErrorPhase,
        error: String,
        diagnostics: Vec<CompilerDiagnostic>,
    },
    /// Hot patches cannot carry these changes; `gen` is set when a hot-reload attempt ended here.
    NeedsFullOta {
        #[serde(rename = "gen", default, skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
        reasons: Vec<String>,
        auto_rebuilding: bool,
    },
    OtaState(OtaStateUpdate),
    Applied {
        #[serde(rename = "gen")]
        generation: u64,
        baseline_uuid: BaselineUuid,
        rebound_swift: usize,
        rebound_objc: usize,
        /// `segments.compile_ms`, or 0 when it is not known.
        compile_ms: u64,
        /// Host wall time of the delivery that reported this patch loaded: from the start of
        /// its first push (pairing check, approval, room sync) through the upload and the last
        /// receipt of that delivery. It includes `upload_ms` and every link sent in it.
        roundtrip_ms: u64,
        /// Where the time went ([`PatchSegments`]); absent when nothing was measured.
        #[serde(default, skip_serializing_if = "PatchSegments::is_empty")]
        segments: PatchSegments,
    },
    ApplyFailed {
        #[serde(rename = "gen")]
        generation: u64,
        phase: ErrorPhase,
        error: String,
    },
    /// An apply request found no change to compile and no rebuild pending.
    ApplyNoop {
        request_id: String,
    },
    /// A device artifact (voice pin, repro capsule) was saved or rejected; the payload is the
    /// artifact record.
    DeviceArtifact {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        saved: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rejected: Option<serde_json::Value>,
    },
    /// The `.dev` app reported that an earlier process of it crashed or was terminated in the
    /// foreground; the report is saved at `json_path`.
    DeviceCrash {
        crash_id: String,
        /// `crashed` or `foreground_termination`.
        verdict: String,
        /// The innermost frame, symbolicated; absent when nothing resolved it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        top_frame: Option<String>,
        /// The hot patch generation the innermost frame is in.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        top_frame_patch_gen: Option<u64>,
        /// The newest patch the crashed process had loaded.
        applied_gen: u64,
        json_path: String,
        summary: String,
    },
    Summary(LiveSummary),
}

/// One line of the stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveEvent {
    pub schema_version: u32,
    /// Unix milliseconds when the session produced it.
    pub ts_ms: u64,
    #[serde(flatten)]
    pub kind: LiveEventKind,
}

impl LiveEvent {
    pub fn new(ts_ms: u64, kind: LiveEventKind) -> Self {
        Self {
            schema_version: LIVE_EVENT_SCHEMA_VERSION,
            ts_ms,
            kind,
        }
    }

    /// The event as one line of JSON, without the newline.
    pub fn to_line(&self) -> Result<String> {
        serde_json::to_string(self).context("serializing live event")
    }

    /// Parse one line; fails on another schema version.
    pub fn parse_line(line: &str) -> Result<Self> {
        let ev: Self = serde_json::from_str(line).context("parsing live event line")?;
        anyhow::ensure!(
            ev.schema_version == LIVE_EVENT_SCHEMA_VERSION,
            "live event schema_version {} is not supported (this build reads {})",
            ev.schema_version,
            LIVE_EVENT_SCHEMA_VERSION
        );
        Ok(ev)
    }
}

/// The answer of `xcloom hot wait` / `xcloom hot apply --wait`, with its exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HotWaitOutcome {
    Applied,
    CompileFailed,
    NeedsFullOta,
    Timeout,
    /// Any other failure (delivery, dlopen, rebind, a session that ended).
    Error,
    Usage,
}

impl HotWaitOutcome {
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Applied => 0,
            Self::Error => 1,
            Self::Usage => 2,
            Self::CompileFailed => 10,
            Self::NeedsFullOta => 11,
            Self::Timeout => 12,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::CompileFailed => "compile_failed",
            Self::NeedsFullOta => "needs_full_ota",
            Self::Timeout => "timeout",
            Self::Error => "error",
            Self::Usage => "usage",
        }
    }
}

/// The generation and outcome an event settles, if it ends a hot-reload attempt.
pub fn terminal_outcome(kind: &LiveEventKind) -> Option<(u64, HotWaitOutcome)> {
    match kind {
        LiveEventKind::Applied { generation, .. } => Some((*generation, HotWaitOutcome::Applied)),
        LiveEventKind::CompileFailed { generation, .. } => {
            Some((*generation, HotWaitOutcome::CompileFailed))
        }
        LiveEventKind::NeedsFullOta {
            generation: Some(g),
            ..
        } => Some((*g, HotWaitOutcome::NeedsFullOta)),
        LiveEventKind::ApplyFailed { generation, .. } => Some((*generation, HotWaitOutcome::Error)),
        _ => None,
    }
}

/// The first attempt after `after_gen` that settled, in stream order.
pub fn first_outcome_after<'a>(
    events: impl IntoIterator<Item = &'a LiveEvent>,
    after_gen: u64,
) -> Option<(u64, HotWaitOutcome)> {
    events
        .into_iter()
        .filter_map(|e| terminal_outcome(&e.kind))
        .find(|(g, _)| *g > after_gen)
}

fn one_line(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn file_summary(files: &[String]) -> String {
    match files {
        [] => "(no files)".to_string(),
        [one] => one.clone(),
        [first, rest @ ..] => format!("{first} (+{} more)", rest.len()),
    }
}

/// The terminal line for an event, or `None` for events the terminal does not show.
pub fn render_event_line(kind: &LiveEventKind) -> Option<String> {
    use LiveEventKind as K;
    Some(match kind {
        K::SessionReady { .. } | K::DeviceArtifact { .. } | K::Summary(_) => return None,
        K::DeviceState { state } => format!(
            "[device] build {} | patch {} | {}",
            state.baseline_uuid,
            state.applied_gen,
            if state.foreground {
                "foreground"
            } else {
                "background"
            }
        ),
        K::ChangeDetected { files } => format!("changed: {}", file_summary(files)),
        K::Compiling {
            generation, files, ..
        } => {
            format!("[#{generation}] compiling {}", file_summary(files))
        }
        K::CompileFailed {
            generation,
            phase,
            error,
            diagnostics,
        } => {
            let first = diagnostics
                .iter()
                .find(|d| d.severity == "error")
                .map(|d| {
                    let at = match (&d.file, d.line) {
                        (Some(f), Some(l)) => format!("{f}:{l}: "),
                        (Some(f), None) => format!("{f}: "),
                        _ => String::new(),
                    };
                    format!("{at}{}", one_line(&d.message))
                })
                .unwrap_or_else(|| one_line(error));
            format!(
                "[#{generation}] {} failed: {first} | the phone keeps running the last good patch",
                phase.as_str()
            )
        }
        K::NeedsFullOta {
            generation,
            reasons,
            auto_rebuilding,
        } => {
            let what = match reasons.as_slice() {
                [] => "(no reason given)".to_string(),
                [one] => one_line(one),
                [first, rest @ ..] => format!("{} (+{} more)", one_line(first), rest.len()),
            };
            let prefix = generation.map(|g| format!("[#{g}] ")).unwrap_or_default();
            let next = if *auto_rebuilding {
                "a full .dev rebuild starts once edits pause"
            } else {
                "run `xcloom hot apply` (or `xcloom preview`) to rebuild and reinstall"
            };
            format!("{prefix}needs a full .dev reinstall: {what}; {next}")
        }
        K::OtaState(u) => {
            let mut line = format!("[ota] {}", serde_json::to_value(u.state).ok()?.as_str()?);
            if let Some(b) = &u.new_baseline_uuid {
                line.push_str(&format!(" build {b}"));
            }
            if let Some(url) = &u.manifest_url {
                line.push_str(&format!(" | {url}"));
            }
            if let Some(r) = &u.reason {
                line.push_str(&format!(" | {}", one_line(r)));
            }
            line
        }
        K::Applied {
            generation,
            rebound_swift,
            rebound_objc,
            compile_ms,
            roundtrip_ms,
            segments,
            ..
        } => {
            // Without `ack_ms` (a `.dev` runtime that reports no device segments) the wait for
            // the device is not split, so the whole delivery time is shown instead.
            let timing = match (segments.upload_ms, segments.ack_ms) {
                (Some(_), Some(_)) => segments.summary(),
                (Some(_), None) => format!("{} | device {roundtrip_ms}ms", segments.summary()),
                (None, _) => format!("compile {compile_ms}ms | device {roundtrip_ms}ms"),
            };
            format!(
                "[#{generation}] applied | {timing} | rebound swift={rebound_swift} objc={rebound_objc}"
            )
        }
        K::ApplyFailed {
            generation,
            phase,
            error,
        } => format!(
            "[#{generation}] {} failed: {} | the phone keeps running the last good patch",
            phase.as_str(),
            one_line(error)
        ),
        K::ApplyNoop { request_id } => format!("apply {request_id}: nothing to apply"),
        K::DeviceCrash {
            summary, json_path, ..
        } => format!("[device] {} | {json_path}", one_line(summary)),
    })
}

#[cfg(test)]
#[path = "events_tests.rs"]
mod tests;
