//! Line-delimited JSON RPC protocol for the resident auto-expiring `xcloom sim daemon`.

use crate::capture::{SimScreenshotReport, SimScreenshotRequest};
use crate::display::SimDisplayTarget;
use crate::session::SettleMode;
use crate::telemetry::{ActionOutcome, SimActOptions, SimActionKind, TreeDiffSummary};
use crate::tree::UiTreeSnapshot;
use crate::view_inspector::ViewInspectorLaunchReceipt;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Client-to-daemon RPC request over the local `AF_UNIX` socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Ping,
    Status,
    Shutdown,
    Snapshot {
        #[serde(default = "default_booted")]
        udid: String,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
        #[serde(default)]
        include_private_views: bool,
        #[serde(default)]
        inspect_bundle_id: Option<String>,
        #[serde(default)]
        inspect_port: Option<u16>,
    },
    Tap {
        #[serde(default = "default_booted")]
        udid: String,
        target: String,
        #[serde(default = "default_tap_settle")]
        settle: SettleMode,
        #[serde(default)]
        after_snapshot: bool,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
        #[serde(default)]
        include_private_views: bool,
        #[serde(default)]
        inspect_bundle_id: Option<String>,
        /// Take the first usable match of a selector that matches several elements (see
        /// [`crate::selector::SelectOptions`]).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        first: bool,
    },
    Type {
        #[serde(default = "default_booted")]
        udid: String,
        #[serde(default)]
        target: Option<String>,
        text: String,
        #[serde(default = "default_tap_settle")]
        settle: SettleMode,
        #[serde(default)]
        after_snapshot: bool,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
        #[serde(default)]
        include_private_views: bool,
        /// See [`DaemonRequest::Tap::first`].
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        first: bool,
    },
    Swipe {
        #[serde(default = "default_booted")]
        udid: String,
        #[serde(default)]
        direction: Option<String>,
        #[serde(default = "default_swipe_distance")]
        distance: f64,
        #[serde(default)]
        start: Option<(f64, f64)>,
        #[serde(default)]
        end: Option<(f64, f64)>,
        #[serde(default = "default_swipe_duration_ms")]
        duration_ms: u64,
        #[serde(default)]
        settle: SettleMode,
        #[serde(default)]
        after_snapshot: bool,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
        #[serde(default)]
        include_private_views: bool,
    },
    Drag {
        #[serde(default = "default_booted")]
        udid: String,
        waypoints: Vec<(f64, f64)>,
        #[serde(default = "default_drag_duration_ms")]
        duration_ms: u64,
        #[serde(default)]
        steps: Option<usize>,
        #[serde(default = "default_tap_settle")]
        settle: SettleMode,
        #[serde(default)]
        after_snapshot: bool,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
        #[serde(default)]
        include_private_views: bool,
    },
    Button {
        #[serde(default = "default_booted")]
        udid: String,
        button: String,
        #[serde(default = "default_tap_settle")]
        settle: SettleMode,
    },
    Key {
        #[serde(default = "default_booted")]
        udid: String,
        key: String,
        #[serde(default = "default_tap_settle")]
        settle: SettleMode,
    },
    Launch {
        #[serde(default = "default_booted")]
        udid: String,
        bundle_id: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default = "default_true")]
        terminate_existing: bool,
        #[serde(default)]
        clear_state: bool,
        #[serde(default)]
        inspect: bool,
        #[serde(default)]
        inspect_port: Option<u16>,
        #[serde(default)]
        settle_ms: u64,
    },
    OpenUrl {
        #[serde(default = "default_booted")]
        udid: String,
        url: String,
    },
    Screenshot {
        #[serde(default = "default_booted")]
        udid: String,
        out_path: PathBuf,
        #[serde(default)]
        settle_ms: u64,
        /// Accept a near-uniform frame without accessibility confirmation (intentionally
        /// solid-colour screens). Without it, a near-uniform frame passes only when the AX tree
        /// shows rendered app UI.
        #[serde(default)]
        allow_blank: bool,
    },
    Settle {
        #[serde(default = "default_booted")]
        udid: String,
        #[serde(default)]
        mode: SettleMode,
    },
    InvalidateCache {
        #[serde(default = "default_booted")]
        udid: String,
    },
    /// Boot and lease an exclusive Shutdown simulator via `SimLeaseGuard` (`boot_device_with` /
    /// `sim-boot`), owned by the daemon and shut down cleanly on `ReleaseLease` or daemon exit.
    EnsureLease {
        #[serde(default)]
        udid: Option<String>,
        #[serde(default)]
        stock: bool,
    },
    /// Release a simulator previously leased via `EnsureLease` (shuts down only daemon-booted sims).
    ReleaseLease {
        udid: String,
    },
    /// Execute an interactive simulator action (`tap`, `type`, `swipe`, `button`, `key`,
    /// `open_url`, `launch`) through the resident daemon with optional `--wait-change`,
    /// `--return-tree`, and `--telemetry` collection (RSS, OSLog errors, symbolicated crashes,
    /// tree diff) using native CoreSimulator HID + accessibility with zero `axe` subprocesses.
    Act {
        #[serde(default = "default_booted")]
        udid: String,
        action: SimActionKind,
        #[serde(default)]
        options: SimActOptions,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
        #[serde(default)]
        include_private_views: bool,
    },
    /// Full hardened simulator screenshot capture (`xcloom sim screenshot` / MCP screenshot)
    /// executing inside the resident daemon so warm CoreSimulator display/framebuffer handles
    /// are reused across invocations.
    CaptureScreenshot {
        req: SimScreenshotRequest,
    },
}

impl DaemonRequest {
    /// Returns `true` for read-only or idempotent requests that are safe to replay after a
    /// post-write disconnect or timeout. Non-idempotent input/lifecycle mutations (`Tap`, `Type`,
    /// `Swipe`, `Button`, `Key`, `Launch`, `OpenUrl`, `Act`, mutating `CaptureScreenshot`,
    /// `EnsureLease`, `ReleaseLease`, `Shutdown`) MUST NOT be automatically re-sent once written
    /// to the daemon socket.
    pub fn is_idempotent(&self) -> bool {
        match self {
            Self::Ping
            | Self::Status
            | Self::Snapshot { .. }
            | Self::Screenshot { .. }
            | Self::Settle { .. }
            | Self::InvalidateCache { .. } => true,
            Self::CaptureScreenshot { req } => {
                req.install.is_none()
                    && req.launch.is_none()
                    && !req.auto_unfold
                    && !req.status_bar
                    && req.ui.is_empty()
            }
            _ => false,
        }
    }

    /// Returns `true` when auto-spawning a cold daemon on a pre-write connect failure makes sense.
    pub fn allows_cold_spawn(&self) -> bool {
        !matches!(self, Self::Shutdown)
    }
}

fn default_booted() -> String {
    "booted".to_string()
}

fn default_tap_settle() -> SettleMode {
    SettleMode::None
}

fn default_swipe_distance() -> f64 {
    280.0
}

fn default_swipe_duration_ms() -> u64 {
    350
}

fn default_drag_duration_ms() -> u64 {
    400
}

fn default_true() -> bool {
    true
}

/// Daemon status payload (`xcloom sim daemon status`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub running: bool,
    pub pid: u32,
    pub socket_path: String,
    pub uptime_ms: u64,
    pub idle_ms: u64,
    pub idle_timeout_secs: u64,
    pub active_sessions: Vec<String>,
    pub cached_snapshots: usize,
    pub native_hid_ready: bool,
    pub warm_hid_connections: usize,
    #[serde(default)]
    pub session_reconnects: u64,
    #[serde(default)]
    pub hid_reconnects: u64,
}

/// Unified `@e1/@e2` snapshot response returned by `DaemonRequest::Snapshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonSnapshotResult {
    pub udid: String,
    pub snapshot: UiTreeSnapshot,
    pub compact_text: String,
    pub sources: Vec<String>,
    pub elapsed_ms: u64,
    /// Snapshot indices under a later presentation layer (see
    /// [`crate::occlusion::under_later_layer_indices`]); used to rank selector matches, not sent.
    #[serde(skip)]
    pub under_later_layer: Vec<usize>,
}

/// Post-action snapshot delta returned when `--after-snapshot` is requested.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonAfterSnapshot {
    /// `null` when the action ran without a settle wait (`--settle none`): nothing was observed.
    pub settled: Option<bool>,
    pub settle_waited_ms: Option<u64>,
    /// `true` when a frame after the action differed from the frame before it; `null` when no
    /// frames were compared.
    pub changed_from_baseline: Option<bool>,
    pub snapshot: UiTreeSnapshot,
    pub compact_text: String,
    pub delta: TreeDiffSummary,
}

/// Response payload for interactive gesture/action RPCs (`tap`, `type`, `swipe`, `button`, `key`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonActionResult {
    pub udid: String,
    pub action: String,
    pub driver: String,
    pub detail: String,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settle_waited_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_snapshot: Option<DaemonAfterSnapshot>,
}

/// Response payload for `DaemonRequest::Launch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonLaunchResult {
    pub udid: String,
    pub bundle_id: String,
    pub detail: String,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspector: Option<ViewInspectorLaunchReceipt>,
    /// `true` only when this daemon wiped the app's data container before launching. A daemon
    /// built before `clear_state` existed ignores that request field and omits this one, which
    /// then reads as `false`.
    #[serde(default)]
    pub state_cleared: bool,
}

/// Fail closed when the caller asked for `clear_state` but the daemon's launch receipt does not
/// confirm the wipe (for example a stale resident daemon that predates `clear_state` and
/// silently dropped the field).
pub fn verify_launch_state_cleared(
    clear_state_requested: bool,
    launch: Option<&DaemonLaunchResult>,
) -> anyhow::Result<()> {
    if !clear_state_requested {
        return Ok(());
    }
    match launch {
        Some(l) if l.state_cleared => Ok(()),
        Some(l) => anyhow::bail!(
            "launch requested clear_state for '{}' but the simulator daemon did not confirm clearing app state (state_cleared=false); the resident daemon is probably older than this CLI. Stop it with `xcloom sim daemon stop` and retry",
            l.bundle_id
        ),
        None => anyhow::bail!(
            "launch requested clear_state but the simulator daemon response has no launch receipt to confirm app state was cleared"
        ),
    }
}

/// Response payload for `DaemonRequest::Screenshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonScreenshotResult {
    pub udid: String,
    pub path: PathBuf,
    pub bytes: usize,
    pub width_px: u32,
    pub height_px: u32,
    pub elapsed_ms: u64,
    /// `true` when the frame has visible content, or is near-uniform while the accessibility tree
    /// shows rendered app UI. `false` for a near-uniform frame accepted only via `allow_blank`.
    #[serde(default = "default_true")]
    pub content_drawn: bool,
}

/// Response payload for `DaemonRequest::Settle`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonSettleResult {
    pub udid: String,
    pub settled: bool,
    pub waited_ms: u64,
    pub frames_observed: u32,
    pub changed_from_baseline: bool,
}

/// Envelope returned by the daemon for every RPC request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Machine-readable code of `error` (a [`crate::error::SimError`] code), when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<DaemonStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<DaemonSnapshotResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<DaemonActionResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<DaemonLaunchResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot: Option<DaemonScreenshotResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settle: Option<DaemonSettleResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ActionOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_report: Option<SimScreenshotReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl DaemonResponse {
    /// An error response that keeps the [`crate::error::SimError`] code of `err`, if any.
    pub fn from_error(err: &anyhow::Error) -> Self {
        Self {
            error_code: crate::error::SimError::find(err).map(|e| e.code.to_string()),
            ..Self::err(format!("{err:#}"))
        }
    }

    /// The error of a failed response, as a [`crate::error::SimError`] when it carries a known
    /// code. `fallback` is the message when the response has none.
    pub fn into_error(self, fallback: &str) -> anyhow::Error {
        let msg = self.error.unwrap_or_else(|| fallback.to_string());
        match self
            .error_code
            .as_deref()
            .and_then(crate::error::SimError::known_code)
        {
            Some(code) => crate::error::SimError::err(code, msg),
            None => anyhow::anyhow!(msg),
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error_code: None,
            error: Some(msg.into()),
            status: None,
            snapshot: None,
            action: None,
            launch: None,
            screenshot: None,
            settle: None,
            outcome: None,
            screenshot_report: None,
            message: None,
        }
    }

    pub fn ok_msg(msg: impl Into<String>) -> Self {
        Self {
            ok: true,
            error_code: None,
            error: None,
            status: None,
            snapshot: None,
            action: None,
            launch: None,
            screenshot: None,
            settle: None,
            outcome: None,
            screenshot_report: None,
            message: Some(msg.into()),
        }
    }
}
