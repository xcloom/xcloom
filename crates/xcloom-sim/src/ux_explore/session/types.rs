//! Public options, persisted session record, and JSON result schemas for `xcloom ux session`.

use super::super::audit::{UxCowStats, UxFinding};
use crate::display::SimDisplayTarget;
use crate::lease::{Caller, LeaseToken};
use crate::occlusion::OcclusionScan;
use crate::telemetry::{SymbolicatedCrashSummary, TreeDiffSummary};
use crate::tree::UiTreeSnapshot;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Schema version for `session.json` and all `xcloom ux session` JSON payloads.
pub const UX_SESSION_SCHEMA_VERSION: u32 = 1;

/// Reserved name of the baseline CoW snapshot captured automatically on `ux session start`.
pub const UX_SESSION_ROOT_SNAPSHOT: &str = "root";

pub(super) const SESSION_STATE_FILE: &str = "session.json";
pub(super) const SESSION_LOCK_FILE: &str = ".session.lock";
pub(super) const GRAPH_FILE: &str = "ux-graph.json";
pub(super) const MAX_SESSION_JSON_BYTES: u64 = 32 * 1024 * 1024;
pub(super) const MAX_SCREENSHOT_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const MAX_SEEN_OSLOG_LINES: usize = 512;
pub(super) const DEFAULT_SWIPE_DISTANCE: f64 = 280.0;

/// Configuration for `xcloom ux session start`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxSessionStartOptions {
    pub session_dir: PathBuf,
    pub bundle_id: Option<String>,
    pub app: Option<PathBuf>,
    pub udid: Option<String>,
    pub device_type: Option<String>,
    pub runtime: Option<String>,
    pub min_os: Option<String>,
    pub stock: bool,
    pub display: Option<SimDisplayTarget>,
    pub launch_args: Vec<String>,
    pub dsym: Option<PathBuf>,
    pub settle_ms: u64,
    pub wait_secs: u64,
    pub ttl_secs: u64,
    /// Optional explicit owner PID for auto-leased simulators (defaults to `default_lease_owner_pid()`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pid: Option<u32>,
}

impl Default for UxSessionStartOptions {
    fn default() -> Self {
        Self {
            session_dir: PathBuf::from("./ux-session"),
            bundle_id: None,
            app: None,
            udid: None,
            device_type: None,
            runtime: None,
            min_os: None,
            stock: false,
            display: None,
            launch_args: Vec::new(),
            dsym: None,
            settle_ms: 1500,
            wait_secs: 60,
            ttl_secs: 900,
            owner_pid: None,
        }
    }
}

/// Explicit interactive step command executed by `xcloom ux session step`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UxSessionStepAction {
    Tap {
        target: String,
    },
    Swipe {
        direction: String,
        #[serde(default = "default_swipe_distance")]
        distance: f64,
    },
    Type {
        text: String,
        #[serde(default)]
        target: Option<String>,
    },
    Back,
    Relaunch,
}

fn default_swipe_distance() -> f64 {
    DEFAULT_SWIPE_DISTANCE
}

impl UxSessionStepAction {
    pub fn action_label(&self) -> &'static str {
        match self {
            Self::Tap { .. } => "tap",
            Self::Swipe { .. } => "swipe",
            Self::Type { .. } => "type",
            Self::Back => "back",
            Self::Relaunch => "relaunch",
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Tap { target } => {
                let trimmed = target.trim();
                if trimmed.is_empty() {
                    bail!("tap target must not be empty");
                }
                for prefix in ["id:", "label:", "label~:"] {
                    if let Some(rest) = trimmed.strip_prefix(prefix)
                        && rest.trim().is_empty()
                    {
                        bail!("tap selector '{trimmed}' has an empty query after '{prefix}'");
                    }
                }
            }
            Self::Swipe {
                direction,
                distance,
            } => {
                let norm = direction.trim().to_ascii_lowercase();
                if !matches!(norm.as_str(), "up" | "down" | "left" | "right") {
                    bail!(
                        "invalid swipe direction '{}' (expected up, down, left, or right)",
                        direction
                    );
                }
                if !distance.is_finite() || *distance <= 0.0 || *distance > 2000.0 {
                    bail!("swipe distance must be finite and in (0, 2000] (got {distance})");
                }
            }
            Self::Type { text, target } => {
                if text.is_empty() {
                    bail!("type text must not be empty");
                }
                if let Some(t) = target
                    && t.trim().is_empty()
                {
                    bail!("type target must not be empty when specified");
                }
            }
            Self::Back | Self::Relaunch => {}
        }
        Ok(())
    }
}

/// Metadata recorded for each named APFS CoW checkpoint inside `<session_dir>/snapshots/<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxSessionCheckpointMeta {
    pub name: String,
    pub node_id: String,
    pub created_at_unix: u64,
    pub clonefile_used: bool,
    pub files_copied: usize,
    pub container_bytes: u64,
    pub step_index: usize,
}

/// Audit log entry recorded whenever `ux session backtrack` restores a named checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxSessionBacktrackEvent {
    pub snapshot_name: String,
    pub from_node_id: String,
    pub to_node_id: String,
    #[serde(default)]
    pub diverged: bool,
    pub timestamp_unix: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Compact interactive element entry exposed in `UxSessionTreeSummary`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UxSessionElementBrief {
    pub ref_id: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub identifier: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    pub enabled: bool,
    pub bounds: [f64; 4],
}

/// Compact accessibility tree summary returned to the agent on `start`, `step`, and `backtrack`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UxSessionTreeSummary {
    pub title: String,
    pub fingerprint: String,
    pub viewport_width: f64,
    pub viewport_height: f64,
    pub element_count: usize,
    pub interactive_count: usize,
    pub elements: Vec<UxSessionElementBrief>,
}

fn default_session_lease_ttl() -> u64 {
    900
}

/// Persisted session state stored at `<session_dir>/session.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxSessionRecord {
    pub schema_version: u32,
    pub session_id: String,
    pub session_dir: PathBuf,
    pub active: bool,
    pub started_at_unix: u64,
    pub updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at_unix: Option<u64>,
    pub udid: String,
    pub device_name: String,
    pub bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<SimDisplayTarget>,
    #[serde(default)]
    pub launch_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsym: Option<PathBuf>,
    pub settle_ms: u64,
    pub owned_lease: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_owner_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_owner_start_time: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_acquired_at: Option<u64>,
    /// Token of the owned pool lease; records from before tokens fall back to `lease_owner_pid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<LeaseToken>,
    #[serde(default = "default_session_lease_ttl")]
    pub lease_ttl_secs: u64,
    pub released_and_shut_down: bool,
    pub current_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_snapshot: Option<String>,
    pub current_screenshot_rel: String,
    pub step_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_app_name: Option<String>,
    #[serde(default)]
    pub known_crash_paths: Vec<PathBuf>,
    #[serde(default, alias = "pre_run_logs")]
    pub seen_error_logs: Vec<String>,
    #[serde(default)]
    pub checkpoints: Vec<UxSessionCheckpointMeta>,
    #[serde(default)]
    pub backtrack_events: Vec<UxSessionBacktrackEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tree: Option<UiTreeSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_occlusion: Option<OcclusionScan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_store_dir: Option<PathBuf>,
}

impl UxSessionRecord {
    /// Who this session is to the lease pool when it owns a lease: its lease token, or for
    /// records written before tokens, the recorded owner process.
    pub fn lease_caller(&self) -> Result<Caller> {
        if !self.owned_lease {
            bail!(
                "UX session '{}' does not own a simulator lease",
                self.session_id
            );
        }
        if let Some(t) = self.lease_token.as_ref().filter(|t| !t.is_empty()) {
            return Ok(Caller::Token(t.clone()));
        }
        let owner_pid = self.lease_owner_pid.ok_or_else(|| {
            anyhow::anyhow!(
                "UX session '{}' has owned_lease=true but is missing lease_token and lease_owner_pid",
                self.session_id
            )
        })?;
        Ok(Caller::Pid(owner_pid))
    }
}

/// Structured result emitted by `ux session start`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxSessionState {
    /// Where the slim plan of the simulator this session leased came from; absent without a
    /// lease.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_source: Option<crate::boot::SlimPlanSource>,
    pub schema_version: u32,
    pub ok: bool,
    pub session_id: String,
    pub session_dir: PathBuf,
    pub active: bool,
    pub udid: String,
    pub device_name: String,
    pub bundle_id: String,
    pub owned_lease: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_owner_pid: Option<u32>,
    pub current_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_snapshot: Option<String>,
    pub available_snapshots: Vec<String>,
    pub step_count: usize,
    pub findings: Vec<UxFinding>,
    pub screenshot_path: PathBuf,
    pub graph_path: PathBuf,
    pub tree_summary: UxSessionTreeSummary,
    pub cow_stats: UxCowStats,
}

/// Structured result emitted by `ux session step`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxSessionStepResult {
    pub schema_version: u32,
    pub ok: bool,
    pub session_id: String,
    pub session_dir: PathBuf,
    pub step_index: usize,
    pub edge_id: String,
    pub status: String,
    pub action: String,
    pub from_node_id: String,
    pub to_node_id: String,
    pub current_node_id: String,
    pub is_loop_edge: bool,
    pub dead_tap: bool,
    pub crashed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visual_mismatch_pct: Option<f64>,
    pub tree_diff: TreeDiffSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oslog_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crashes: Vec<SymbolicatedCrashSummary>,
    pub new_findings: Vec<UxFinding>,
    pub all_findings_count: usize,
    pub screenshot_path: PathBuf,
    pub graph_path: PathBuf,
    pub tree_summary: UxSessionTreeSummary,
}

/// Structured result emitted by `ux session checkpoint`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxSessionCheckpointResult {
    pub schema_version: u32,
    pub ok: bool,
    pub session_id: String,
    pub session_dir: PathBuf,
    pub checkpoint: UxSessionCheckpointMeta,
    pub current_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_to_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub available_snapshots: Vec<String>,
    pub snapshot_dir: PathBuf,
}

/// Structured result emitted by `ux session backtrack`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxSessionBacktrackResult {
    pub schema_version: u32,
    pub ok: bool,
    pub session_id: String,
    pub session_dir: PathBuf,
    pub snapshot_name: String,
    pub from_node_id: String,
    pub expected_node_id: String,
    pub current_node_id: String,
    pub diverged: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub findings: Vec<UxFinding>,
    pub screenshot_path: PathBuf,
    pub tree_summary: UxSessionTreeSummary,
    pub restores_performed: usize,
}

/// Pure read-only status summary emitted by `ux session status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxSessionStatusResult {
    pub schema_version: u32,
    pub ok: bool,
    pub session_id: String,
    pub session_dir: PathBuf,
    pub active: bool,
    pub udid: String,
    pub device_name: String,
    pub bundle_id: String,
    pub owned_lease: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_owner_pid: Option<u32>,
    pub released_and_shut_down: bool,
    pub current_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_snapshot: Option<String>,
    pub step_count: usize,
    pub nodes_count: usize,
    pub edges_count: usize,
    pub findings_count: usize,
    pub error_findings: usize,
    pub warning_findings: usize,
    pub checkpoints: Vec<UxSessionCheckpointMeta>,
    pub available_snapshots: Vec<String>,
    pub backtrack_count: usize,
    pub verdict: String,
    pub graph_path: PathBuf,
}

/// Structured result emitted by `ux session stop`.
///
/// Note: `ok: true` indicates the session teardown operation succeeded; app UX audit quality is
/// reported separately via `verdict` (`"pass"`, `"fail"`, or `"unverified"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxSessionStopResult {
    pub schema_version: u32,
    pub ok: bool,
    pub session_id: String,
    pub session_dir: PathBuf,
    pub active: bool,
    pub restored_root: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restore_warnings: Vec<String>,
    pub released_and_shut_down: bool,
    pub verdict: String,
    pub nodes_count: usize,
    pub edges_count: usize,
    pub findings_count: usize,
    pub graph_path: PathBuf,
}
