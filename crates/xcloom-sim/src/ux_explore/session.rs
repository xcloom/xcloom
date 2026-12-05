//! Stateful interactive APFS CoW exploration sessions (`xcloom ux session`, Automatic UX Testing
//! System Pass 4).
//!
//! Gives coding agents step-by-step interactive control (`start`, `step`, `checkpoint`,
//! `backtrack`, `status`, `stop`) over an iOS Simulator app while maintaining:
//! - Exclusive (`LOCK_EX | LOCK_NB`) and shared (`LOCK_SH | LOCK_NB`) per-session `flock` guards
//! - Identity-pinned simulator lease renewal and ownership-verified release on shared Macs
//! - Atomic `O_NOFOLLOW` persistence of `<session_dir>/session.json` and `<session_dir>/ux-graph.json`
//! - Named APFS `clonefile(2)` + `cfprefsd` container checkpoints under `<session_dir>/snapshots/`
//! - Continuous per-step AX tree diff, PNG visual diff, dead-tap, crash, OSLog, and layout audits
//! - 100% compatibility with Pass 3 (`xcloom ux report` and `xcloom ux verify-pack`).

use super::audit::{
    audit_ux_tree_with_occlusion, ax_application_name,
    compute_interactive_signature_set_with_occlusion, compute_state_fingerprint_with_occlusion,
    extract_actionable_candidates_with_occlusion, states_match_for_restore_with_occlusion,
    UxBackendTapReceipt, UxBudgetStatus, UxCowStats, UxExploreEdge, UxExploreGraph,
    UxExploreSummary, UxFeelProbeStatus, UxFinding, UxForegroundStatus, UxReplayStep,
    UxSharedStateIsolation, UxStateNode, UX_DEAD_TAP_MAX_MISMATCH_PCT,
};
use super::live_backend::LiveSimExploreBackend;
use super::report::{
    prepare_confined_out_dir, reject_symlink_components, validate_ux_report_output_path,
    write_bytes_atomic_nofollow,
};
use super::UxExploreBackend;
use crate::boot::resolve_target_device;
use crate::capture::{
    is_app_ui_ready_tree, is_near_uniform_frame, is_springboard_ax_root, resolve_app_bundle_id,
};
use crate::display::SimDisplayTarget;
use crate::lease::{
    default_lease_owner_pid, lease_dir, lease_simulator_request, now_epoch_secs,
    release_lease_report, release_lease_with, renew_lease, renew_lease_in_dir, Caller,
    LeaseRequest, LeaseToken, ReleaseOutcome, SimHost, SimLease,
};
use crate::occlusion::OcclusionScan;
use crate::png_diff::compare_png_bytes;
use crate::runtime_launch::launch_env::validate_bundle_id;
use crate::runtime_launch::AppGroupsInspection;
use crate::snapshot::{
    cow_namespace_leaf, default_ux_cow_snapshots_root, resolve_cow_snapshot_store_dir,
    sim_volume_anchor_for_app,
};
use crate::telemetry::{diff_ui_trees, SymbolicatedCrashSummary, TreeDiffSummary};
use crate::tree::{UiElementNode, UiTreeSnapshot};
use crate::udid::validate_strict_sim_udid;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Schema version for `session.json` and all `xcloom ux session` JSON payloads.
pub const UX_SESSION_SCHEMA_VERSION: u32 = 1;

/// Reserved name of the baseline CoW snapshot captured automatically on `ux session start`.
pub const UX_SESSION_ROOT_SNAPSHOT: &str = "root";

const SESSION_STATE_FILE: &str = "session.json";
const SESSION_LOCK_FILE: &str = ".session.lock";
const GRAPH_FILE: &str = "ux-graph.json";
const MAX_SESSION_JSON_BYTES: u64 = 32 * 1024 * 1024;
const MAX_SCREENSHOT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SEEN_OSLOG_LINES: usize = 512;
const DEFAULT_SWIPE_DISTANCE: f64 = 280.0;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn generate_session_id(udid: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let short_udid: String = udid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect::<String>()
        .to_ascii_lowercase();
    let suffix = if short_udid.is_empty() {
        "sim".to_string()
    } else {
        short_udid
    };
    format!(
        "uxs-{suffix}-{}-{:x}",
        std::process::id(),
        nanos & 0xffff_ffff
    )
}

/// Validate a session directory path using the shared confinement validator (no `..`, no symlinks,
/// no NUL bytes, never `/` or bare `$HOME`).
pub fn validate_ux_session_dir(path: &Path) -> Result<()> {
    validate_ux_report_output_path(path, "session_dir")
}

/// Validate a checkpoint name strictly against `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`.
pub fn validate_ux_checkpoint_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("checkpoint name must not be empty");
    }
    if name.len() > 64 {
        bail!(
            "checkpoint name '{}' exceeds maximum length of 64 characters",
            name
        );
    }
    if name.contains('\0') {
        bail!("checkpoint name must not contain NUL bytes");
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        bail!(
            "checkpoint name '{}' must start with an ASCII letter or digit (pattern: ^[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}$)",
            name
        );
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        bail!(
            "checkpoint name '{}' contains invalid characters (allowed: ^[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}$)",
            name
        );
    }
    Ok(())
}

fn validate_optional_input_path(path: Option<&Path>, label: &str) -> Result<()> {
    let Some(p) = path else {
        return Ok(());
    };
    let raw = p.to_string_lossy();
    if raw.trim().is_empty() {
        bail!("{label} path must not be empty");
    }
    if raw.contains('\0') {
        bail!("{label} path must not contain NUL bytes");
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            bail!(
                "{label} path '{}' must not contain '..' path traversal components",
                p.display()
            );
        }
    }
    reject_symlink_components(p, label)?;
    Ok(())
}

fn ensure_confined_subdir(canon_session_dir: &Path, name: &str) -> Result<PathBuf> {
    let sub = canon_session_dir.join(name);
    match fs::symlink_metadata(&sub) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing symlinked subdirectory '{}' inside session_dir",
                    sub.display()
                );
            }
            if !meta.is_dir() {
                bail!(
                    "'{}' exists inside session_dir and is not a directory",
                    sub.display()
                );
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(&sub)
                .with_context(|| format!("creating session subdir {}", sub.display()))?;
        }
        Err(e) => {
            return Err(e).with_context(|| format!("inspecting session subdir {}", sub.display()));
        }
    }
    let canon_sub = fs::canonicalize(&sub)
        .with_context(|| format!("canonicalizing session subdir {}", sub.display()))?;
    if !canon_sub.starts_with(canon_session_dir) {
        bail!(
            "session subdir '{}' resolves outside session_dir '{}'",
            sub.display(),
            canon_session_dir.display()
        );
    }
    Ok(canon_sub)
}

enum ConfinedRead {
    Bytes(Vec<u8>),
    NotFound,
}

fn read_confined_file_optional(
    canon_session_dir: &Path,
    rel: &str,
    max_bytes: u64,
) -> Result<ConfinedRead> {
    let rel_path = Path::new(rel);
    let mut cur = canon_session_dir.to_path_buf();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            bail!(
                                "refusing symlinked path '{}' inside session_dir",
                                cur.display()
                            );
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(ConfinedRead::NotFound),
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("inspecting '{}' in session_dir", cur.display())
                        });
                    }
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("refusing unsafe relative path '{}' inside session_dir", rel);
            }
        }
    }
    let canon = fs::canonicalize(&cur)
        .with_context(|| format!("canonicalizing '{}' inside session_dir", rel))?;
    if !canon.starts_with(canon_session_dir) {
        bail!(
            "path '{}' resolves outside session_dir '{}'",
            rel,
            canon_session_dir.display()
        );
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(&canon)
        .with_context(|| format!("opening '{}'", canon.display()))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("'{}' is not a regular file", canon.display());
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading '{}'", canon.display()))?;
    if bytes.len() as u64 > max_bytes {
        bail!(
            "file '{}' exceeds {} byte safety cap",
            canon.display(),
            max_bytes
        );
    }
    Ok(ConfinedRead::Bytes(bytes))
}

fn read_confined_file(canon_session_dir: &Path, rel: &str, max_bytes: u64) -> Result<Vec<u8>> {
    match read_confined_file_optional(canon_session_dir, rel, max_bytes)? {
        ConfinedRead::Bytes(b) => Ok(b),
        ConfinedRead::NotFound => bail!(
            "'{}' not found inside session_dir '{}'",
            rel,
            canon_session_dir.display()
        ),
    }
}

fn resolve_existing_session_dir(session_dir: &Path) -> Result<PathBuf> {
    validate_ux_session_dir(session_dir)?;
    let meta = fs::symlink_metadata(session_dir)
        .with_context(|| format!("inspecting session_dir '{}'", session_dir.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked session_dir '{}'", session_dir.display());
    }
    if !meta.is_dir() {
        bail!(
            "session_dir '{}' does not exist or is not a directory",
            session_dir.display()
        );
    }
    fs::canonicalize(session_dir)
        .with_context(|| format!("canonicalizing session_dir '{}'", session_dir.display()))
}

/// Non-blocking `flock` guard (`LOCK_EX | LOCK_NB` for mutators, `LOCK_SH | LOCK_NB` for status
/// readers) protecting `<session_dir>/session.json` and `<session_dir>/ux-graph.json` from
/// concurrent mutation races and torn reads.
pub(crate) struct SessionFileLock {
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    _lock_path: PathBuf,
}

impl SessionFileLock {
    pub(crate) fn acquire(canon_session_dir: &Path) -> Result<Self> {
        Self::acquire_mode(canon_session_dir, true)
    }

    pub(crate) fn acquire_shared(canon_session_dir: &Path) -> Result<Self> {
        Self::acquire_mode(canon_session_dir, false)
    }

    fn acquire_mode(canon_session_dir: &Path, exclusive: bool) -> Result<Self> {
        let lock_path = canon_session_dir.join(SESSION_LOCK_FILE);
        if let Ok(meta) = fs::symlink_metadata(&lock_path) {
            if meta.file_type().is_symlink() {
                bail!("refusing symlinked session lock '{}'", lock_path.display());
            }
            if meta.is_dir() {
                bail!("session lock path '{}' is a directory", lock_path.display());
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;

            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&lock_path)
                .with_context(|| format!("opening session lock {}", lock_path.display()))?;
            let flags = if exclusive {
                libc::LOCK_EX | libc::LOCK_NB
            } else {
                libc::LOCK_SH | libc::LOCK_NB
            };
            let rc = unsafe { libc::flock(file.as_raw_fd(), flags) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                {
                    bail!(
                        "UX session '{}' is currently locked by another active operation (concurrent access refused)",
                        canon_session_dir.display()
                    );
                }
                return Err(err)
                    .with_context(|| format!("acquiring flock on {}", lock_path.display()));
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            let _ = exclusive;
            Ok(Self {
                _lock_path: lock_path,
            })
        }
    }
}

#[cfg(unix)]
impl Drop for SessionFileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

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
    pub visual_mismatch_pct: f64,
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

fn summarize_tree_with_occlusion(
    tree: &UiTreeSnapshot,
    occlusion: Option<&OcclusionScan>,
) -> UxSessionTreeSummary {
    let (fp, title) = compute_state_fingerprint_with_occlusion(tree, occlusion);
    let (cands, _) = extract_actionable_candidates_with_occlusion(tree, occlusion, &[], &[]);
    let elements: Vec<UxSessionElementBrief> = tree
        .elements
        .iter()
        .take(64)
        .map(|el| UxSessionElementBrief {
            ref_id: el.ref_id.clone(),
            role: el.role.clone(),
            identifier: el.identifier.clone(),
            label: el.label.clone(),
            value: el.value.clone(),
            enabled: el.enabled,
            bounds: [el.x, el.y, el.width, el.height],
        })
        .collect();
    UxSessionTreeSummary {
        title,
        fingerprint: fp,
        viewport_width: tree.viewport_width,
        viewport_height: tree.viewport_height,
        element_count: tree.element_count,
        interactive_count: cands.len(),
        elements,
    }
}

fn recompute_graph_summary(graph: &mut UxExploreGraph) {
    let mut all_findings: Vec<UxFinding> = Vec::new();
    for node in &graph.nodes {
        all_findings.extend(node.findings.iter().cloned());
        for vc in &node.variant_checks {
            all_findings.extend(vc.findings.iter().cloned());
        }
    }
    for edge in &graph.edges {
        all_findings.extend(edge.findings.iter().cloned());
    }

    let mut error_findings = 0usize;
    let mut warning_findings = 0usize;
    for f in &all_findings {
        match f.severity.as_str() {
            "error" => error_findings += 1,
            "warning" => warning_findings += 1,
            _ => {}
        }
    }

    let failed_edges = graph
        .edges
        .iter()
        .filter(|e| {
            matches!(
                e.status.as_str(),
                "restore_failed"
                    | "replay_diverged"
                    | "tap_failed"
                    | "action_failed"
                    | "capture_failed"
            )
        })
        .count();
    let successful_edges = graph.edges.len().saturating_sub(failed_edges);

    let layout_warnings = all_findings
        .iter()
        .filter(|f| {
            f.severity == "warning"
                && matches!(
                    f.code.as_str(),
                    "HIG_TAP_TARGET_TOO_SMALL"
                        | "TEXT_TRUNCATION"
                        | "SIBLING_OVERLAP"
                        | "CONTROL_OVERLAPS_TEXT"
                        | "VIEWPORT_OVERFLOW"
                        | "DUO_HINGE_CREASE_OCCLUSION"
                )
        })
        .count();
    let layout_errors = all_findings
        .iter()
        .filter(|f| f.severity == "error" && f.code == "VIEWPORT_OVERFLOW")
        .count();

    let oslog_finding_count = all_findings
        .iter()
        .filter(|f| f.code.eq_ignore_ascii_case("OSLOG_ERROR"))
        .count();
    let oslog_edge_count = graph
        .edges
        .iter()
        .filter(|e| !e.oslog_errors.is_empty())
        .count();

    let summary = UxExploreSummary {
        nodes_discovered: graph.nodes.len(),
        edges_explored: successful_edges,
        failed_edges,
        restore_failures: 0,
        replay_divergences: 0,
        capture_failures: graph
            .edges
            .iter()
            .filter(|e| e.status == "capture_failed")
            .count(),
        variant_failures: 0,
        loop_edges: graph.edges.iter().filter(|e| e.is_loop_edge).count(),
        dead_taps: graph.edges.iter().filter(|e| e.dead_tap).count(),
        crashes: graph.edges.iter().map(|e| e.crashes.len()).sum(),
        oslog_error_edges: oslog_edge_count.max(oslog_finding_count),
        layout_warnings,
        layout_errors,
        skipped_destructive: 0,
        total_findings: all_findings.len(),
        error_findings,
        warning_findings,
        variant_checks_run: 0,
    };

    let has_failures = error_findings > 0
        || summary.crashes > 0
        || summary.dead_taps > 0
        || summary.failed_edges > 0;
    let verdict = if has_failures {
        "fail".to_string()
    } else if summary.edges_explored == 0 {
        "unverified".to_string()
    } else {
        "pass".to_string()
    };
    let passed = verdict == "pass";

    graph.ok = passed;
    graph.passed = passed;
    graph.verdict = verdict;
    graph.summary = summary;
    graph.findings = all_findings;
    graph.generated_at_unix = now_unix_secs();
}

fn persist_session_and_graph(
    canon_session_dir: &Path,
    record: &UxSessionRecord,
    graph: &UxExploreGraph,
) -> Result<()> {
    let graph_bytes = serde_json::to_vec_pretty(graph)?;
    let rec_bytes = serde_json::to_vec_pretty(record)?;
    write_bytes_atomic_nofollow(&canon_session_dir.join(GRAPH_FILE), &graph_bytes)?;
    write_bytes_atomic_nofollow(&canon_session_dir.join(SESSION_STATE_FILE), &rec_bytes)?;
    Ok(())
}

fn load_session_record(canon_session_dir: &Path) -> Result<UxSessionRecord> {
    let bytes = read_confined_file(
        canon_session_dir,
        SESSION_STATE_FILE,
        MAX_SESSION_JSON_BYTES,
    )
    .with_context(|| {
        format!(
            "reading {} in session_dir '{}'",
            SESSION_STATE_FILE,
            canon_session_dir.display()
        )
    })?;
    let rec: UxSessionRecord = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "parsing {SESSION_STATE_FILE} in {}",
            canon_session_dir.display()
        )
    })?;
    if rec.schema_version != UX_SESSION_SCHEMA_VERSION {
        bail!(
            "unsupported session schema_version {} (expected {UX_SESSION_SCHEMA_VERSION})",
            rec.schema_version
        );
    }
    let _ = validate_strict_sim_udid(&rec.udid).with_context(|| {
        format!(
            "invalid udid '{}' in {}",
            rec.udid,
            canon_session_dir.join(SESSION_STATE_FILE).display()
        )
    })?;
    let _ = validate_bundle_id(&rec.bundle_id).with_context(|| {
        format!(
            "invalid bundle_id '{}' in {}",
            rec.bundle_id,
            canon_session_dir.join(SESSION_STATE_FILE).display()
        )
    })?;
    Ok(rec)
}

fn load_session_graph(canon_session_dir: &Path) -> Result<UxExploreGraph> {
    let bytes = read_confined_file(canon_session_dir, GRAPH_FILE, MAX_SESSION_JSON_BYTES)
        .with_context(|| {
            format!(
                "reading {} in session_dir '{}'",
                GRAPH_FILE,
                canon_session_dir.display()
            )
        })?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing {GRAPH_FILE} in {}", canon_session_dir.display()))
}

/// Inspect `canon_session_dir` before acquiring any simulator lease so corrupt, symlinked, active,
/// or un-released prior session directories fail closed BEFORE touching simulator resources.
fn validate_session_dir_ready_for_start(canon_session_dir: &Path) -> Result<()> {
    let state_path = canon_session_dir.join(SESSION_STATE_FILE);
    match fs::symlink_metadata(&state_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing symlinked '{}' inside session_dir",
                    state_path.display()
                );
            }
            if !meta.is_file() {
                bail!(
                    "'{}' exists inside session_dir and is not a regular file",
                    state_path.display()
                );
            }
            let existing = load_session_record(canon_session_dir).with_context(|| {
                format!(
                    "existing '{}' is corrupt or invalid; remove or choose a fresh --session-dir",
                    state_path.display()
                )
            })?;
            if existing.active {
                bail!(
                    "an active UX session ('{}') already exists in '{}'; stop it first with `xcloom ux session stop` or choose a new --session-dir",
                    existing.session_id,
                    canon_session_dir.display()
                );
            }
            if existing.owned_lease && !existing.released_and_shut_down {
                bail!(
                    "prior UX session ('{}') in '{}' still has an unreleased owned simulator lease on {}; run `xcloom ux session stop` or `xcloom sim lease --release {}` first",
                    existing.session_id,
                    canon_session_dir.display(),
                    existing.udid,
                    existing.udid
                );
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspecting '{}'", state_path.display())),
    }
}

fn parse_point_target(target: &str) -> Option<(f64, f64)> {
    let trimmed = target.trim();
    let (lhs, rhs) = trimmed.split_once(',')?;
    let x: f64 = lhs.trim().parse().ok()?;
    let y: f64 = rhs.trim().parse().ok()?;
    if x.is_finite() && y.is_finite() {
        Some((x, y))
    } else {
        None
    }
}

fn is_syntax_safe_selector_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw == raw.trim()
        && !raw.contains('#')
        && !raw.contains('@')
        && !raw.contains('"')
        && !raw.contains('\\')
        && !raw.contains('\n')
        && !raw.contains('\r')
}

pub(crate) fn selector_for_element(el: &UiElementNode) -> String {
    if is_syntax_safe_selector_token(&el.identifier) {
        return format!("id:{}", el.identifier);
    }
    if is_syntax_safe_selector_token(&el.label) {
        return format!("label:{}", el.label);
    }
    let cx = el.x + el.width / 2.0;
    let cy = el.y + el.height / 2.0;
    format!("{:.0},{:.0}", cx.round(), cy.round())
}

fn resolve_tap_target(
    target: &str,
    before_tree: &UiTreeSnapshot,
) -> Result<(String, String, String, (f64, f64))> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        bail!("tap target must not be empty");
    }
    if let Some((x, y)) = parse_point_target(trimmed) {
        return Ok((
            trimmed.to_string(),
            "Point".to_string(),
            trimmed.to_string(),
            (x, y),
        ));
    }
    if trimmed.starts_with("@e") {
        let el = before_tree
            .elements
            .iter()
            .find(|e| e.ref_id == trimmed)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "element ref '{}' not found in current session screen tree ({} elements)",
                    trimmed,
                    before_tree.elements.len()
                )
            })?;
        let center = (el.x + el.width / 2.0, el.y + el.height / 2.0);
        return Ok((
            selector_for_element(el),
            el.role.clone(),
            if el.label.is_empty() {
                el.identifier.clone()
            } else {
                el.label.clone()
            },
            center,
        ));
    }
    let matched = if let Some(id_val) = trimmed.strip_prefix("id:") {
        if id_val.trim().is_empty() {
            bail!("tap selector '{trimmed}' has an empty id query");
        }
        before_tree.elements.iter().find(|e| e.identifier == id_val)
    } else if let Some(lbl_val) = trimmed.strip_prefix("label:") {
        if lbl_val.trim().is_empty() {
            bail!("tap selector '{trimmed}' has an empty label query");
        }
        before_tree.elements.iter().find(|e| e.label == lbl_val)
    } else if let Some(lbl_sub) = trimmed.strip_prefix("label~:") {
        if lbl_sub.trim().is_empty() {
            bail!("tap selector '{trimmed}' has an empty substring label query");
        }
        let low = lbl_sub.to_ascii_lowercase();
        before_tree
            .elements
            .iter()
            .find(|e| e.label.to_ascii_lowercase().contains(&low))
    } else {
        before_tree
            .elements
            .iter()
            .find(|e| e.identifier == trimmed || e.label == trimmed)
    };
    let el = matched.ok_or_else(|| {
        anyhow::anyhow!(
            "no element matching selector '{}' in current session screen tree ({} elements); inspect tree_summary or pass explicit x,y coordinates",
            trimmed,
            before_tree.elements.len()
        )
    })?;
    let center = (el.x + el.width / 2.0, el.y + el.height / 2.0);
    Ok((
        trimmed.to_string(),
        el.role.clone(),
        if el.label.is_empty() {
            trimmed.to_string()
        } else {
            el.label.clone()
        },
        center,
    ))
}

fn find_back_button(tree: &UiTreeSnapshot) -> Option<&UiElementNode> {
    const BACK_LABELS: &[&str] = &["back", "返回", "戻る", "zurück", "retour", "atrás"];
    tree.elements.iter().find(|el| {
        if !el.enabled || !matches!(el.role.as_str(), "Button" | "Link") {
            return false;
        }
        let lbl = el.label.trim().to_ascii_lowercase();
        let id = el.identifier.trim().to_ascii_lowercase();
        BACK_LABELS.iter().any(|k| lbl == *k) || id.contains("backbutton") || id == "back"
    })
}

fn push_seen_logs(seen: &mut Vec<String>, new_lines: &[String]) {
    let mut existing: HashSet<String> = seen.iter().cloned().collect();
    for line in new_lines {
        if existing.insert(line.clone()) {
            seen.push(line.clone());
        }
    }
    if seen.len() > MAX_SEEN_OSLOG_LINES {
        let drop_n = seen.len() - MAX_SEEN_OSLOG_LINES;
        seen.drain(0..drop_n);
    }
}

/// Resolve the owner PID for an auto-leased interactive session (NEVER allows PID 0 / `--ttl-only`).
pub(crate) fn resolve_session_owner_pid(explicit: Option<u32>) -> Result<u32> {
    if let Some(pid) = explicit {
        if pid == 0 {
            bail!("--owner-pid must be a positive process ID (TTL-only simulator leases are refused for interactive sessions)");
        }
        return Ok(pid);
    }
    default_lease_owner_pid().ok_or_else(|| {
        anyhow::anyhow!(
            "cannot infer persistent parent process PID (ppid <= 1); pass --owner-pid <PID> or an explicit --udid <UUID>"
        )
    })
}

/// Verify and renew a session's owned lease in `dir` before touching the simulator. Fails closed
/// if the lease expired, its owner exited, or another owner took over the simulator.
pub(crate) fn verify_and_renew_owned_lease_in_dir(
    dir: &Path,
    record: &UxSessionRecord,
    now_secs: u64,
) -> Result<()> {
    if !record.owned_lease {
        return Ok(());
    }
    let caller = record.lease_caller()?;
    let _ = renew_lease_in_dir(
        dir,
        &record.udid,
        Some(record.lease_ttl_secs),
        &caller,
        now_secs,
    )
    .with_context(|| {
        format!(
            "refusing to drive simulator {} for UX session '{}': owned lease is no longer valid or was taken over",
            record.udid, record.session_id
        )
    })?;
    Ok(())
}

/// Identity-checked release of an owned simulator lease: NEVER releases or shuts down another
/// owner's lease. Returns `(shut_down, optional_warning)`.
pub(crate) fn release_owned_lease_for_record_with(
    host: &mut dyn SimHost,
    dir: &Path,
    record: &UxSessionRecord,
) -> (bool, Option<String>) {
    if !record.owned_lease || record.released_and_shut_down {
        return (record.released_and_shut_down, None);
    }
    let caller = match record.lease_caller() {
        Ok(c) => c,
        Err(err) => {
            return (
                false,
                Some(format!(
                    "cannot verify owned lease identity for {}: {err:#}; leaving simulator running",
                    record.udid
                )),
            );
        }
    };
    match release_lease_with(host, dir, &record.udid, true, &caller, now_epoch_secs()) {
        Ok(ReleaseOutcome {
            released: true,
            shut_down,
            kept_running_reason,
            ..
        }) => {
            let warn = if !shut_down {
                kept_running_reason
            } else {
                None
            };
            (shut_down, warn)
        }
        Ok(ReleaseOutcome {
            released: false,
            kept_running_reason,
            ..
        }) => (
            false,
            Some(kept_running_reason.unwrap_or_else(|| {
                format!(
                    "owned lease for {} was not released because it is no longer held by this session",
                    record.udid
                )
            })),
        ),
        Err(err) => (
            false,
            Some(format!(
                "failed to release/shut down owned simulator {}: {err:#}",
                record.udid
            )),
        ),
    }
}

/// Start a stateful interactive CoW UX session against any [`UxExploreBackend`].
pub fn ux_session_start<B: UxExploreBackend>(
    opts: &UxSessionStartOptions,
    bundle_id: &str,
    backend: &mut B,
    owned_lease: bool,
) -> Result<UxSessionState> {
    ux_session_start_with_owned_lease(opts, bundle_id, backend, owned_lease, None)
}

pub(crate) fn ux_session_start_with_owned_lease<B: UxExploreBackend>(
    opts: &UxSessionStartOptions,
    bundle_id: &str,
    backend: &mut B,
    owned_lease: bool,
    owned: Option<SimLease>,
) -> Result<UxSessionState> {
    let canon_session_dir = prepare_confined_out_dir(&opts.session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_session_dir, "assets")?;
    let _snaps_dir = ensure_confined_subdir(&canon_session_dir, "snapshots")?;
    let _lock = SessionFileLock::acquire(&canon_session_dir)?;
    ux_session_start_locked(
        opts,
        bundle_id,
        backend,
        owned_lease,
        owned,
        &canon_session_dir,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn ux_session_start_locked<B: UxExploreBackend>(
    opts: &UxSessionStartOptions,
    bundle_id: &str,
    backend: &mut B,
    owned_lease: bool,
    owned: Option<SimLease>,
    canon_session_dir: &Path,
    snapshot_store_dir: Option<PathBuf>,
    cow_fallback_note: Option<String>,
) -> Result<UxSessionState> {
    let _ = validate_bundle_id(bundle_id)?;
    let _ = validate_strict_sim_udid(backend.udid())?;
    let normalized_display = opts.display;
    validate_optional_input_path(opts.app.as_deref(), "app")?;
    validate_optional_input_path(opts.dsym.as_deref(), "dsym")?;
    validate_session_dir_ready_for_start(canon_session_dir)?;

    let t0 = Instant::now();
    let started_at = now_unix_secs();
    let session_id = generate_session_id(backend.udid());

    let shared_not_isolated = match backend.read_app_groups(bundle_id) {
        AppGroupsInspection::Known(groups) => UxSharedStateIsolation {
            status: "known".to_string(),
            app_groups: groups,
            reason: None,
        },
        AppGroupsInspection::Unknown { reason } => UxSharedStateIsolation {
            status: "unknown".to_string(),
            app_groups: Vec::new(),
            reason: Some(reason),
        },
    };

    let seen_error_logs: Vec<String> = backend
        .recent_error_logs(bundle_id, 15)
        .unwrap_or_default()
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let known_crash_paths: Vec<PathBuf> = backend
        .recent_crashes(bundle_id, opts.dsym.as_deref())
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.ips_path)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    backend.launch_root_app(bundle_id, &opts.launch_args)?;
    let root_fg = backend.foreground_app_status(bundle_id);
    let (root_tree, root_occ) = backend.capture_tree_with_occlusion(normalized_display)?;
    let root_png = backend.capture_screenshot(normalized_display)?;
    if matches!(
        root_fg,
        UxForegroundStatus::NotRunning | UxForegroundStatus::RunningOther(_)
    ) || is_springboard_ax_root(&root_tree)
        || !is_app_ui_ready_tree(&root_tree, None)
    {
        bail!(
            "target app '{}' did not stay in the foreground with a ready UI tree after launch (foreground status: {:?}, springboard={}); refusing to start session on SpringBoard or an unready screen",
            bundle_id,
            root_fg,
            is_springboard_ax_root(&root_tree)
        );
    }
    if backend.requires_non_blank_screenshots() && is_near_uniform_frame(&root_png) {
        bail!(
            "target app '{}' root screenshot after launch is blank/uniform; refusing to start session on a blank frame",
            bundle_id
        );
    }

    let root_app_name = ax_application_name(&root_tree);
    let tree_summary = summarize_tree_with_occlusion(&root_tree, root_occ.as_ref());
    let mut root_findings = audit_ux_tree_with_occlusion(
        &root_tree,
        root_occ.as_ref(),
        Some("n0"),
        normalized_display,
        None,
    );

    let root_shot_rel = "assets/n0.png".to_string();
    let root_shot_abs = canon_session_dir.join(&root_shot_rel);
    write_bytes_atomic_nofollow(&root_shot_abs, &root_png)?;

    let mut cow_stats = UxCowStats {
        enabled: true,
        ..Default::default()
    };
    if let Some(note) = cow_fallback_note {
        cow_stats.warnings.push(note);
    }
    let mut checkpoints: Vec<UxSessionCheckpointMeta> = Vec::new();
    let mut root_snap_opt: Option<String> = None;

    match backend.save_cow_snapshot_info(UX_SESSION_ROOT_SNAPSHOT, bundle_id) {
        Ok(receipt) => {
            // Relaunch app immediately because saving a CoW snapshot stops the app to flush cfprefsd.
            backend.launch_app(bundle_id, &opts.launch_args)?;
            cow_stats.snapshots_saved += 1;
            cow_stats.clonefile_used |= receipt.clonefile_used;
            checkpoints.push(UxSessionCheckpointMeta {
                name: UX_SESSION_ROOT_SNAPSHOT.to_string(),
                node_id: "n0".to_string(),
                created_at_unix: started_at,
                clonefile_used: receipt.clonefile_used,
                files_copied: receipt.files_copied,
                container_bytes: receipt.container_bytes,
                step_index: 0,
            });
            root_snap_opt = Some(UX_SESSION_ROOT_SNAPSHOT.to_string());
        }
        Err(err) => {
            // Relaunch app best-effort even when root snapshot save failed.
            if let Err(launch_err) = backend.launch_app(bundle_id, &opts.launch_args) {
                cow_stats.warnings.push(format!(
                    "relaunch after failed root snapshot also failed: {launch_err:#}"
                ));
            }
            cow_stats.snapshot_failures += 1;
            let msg = format!(
                "failed to save baseline CoW snapshot '{}': {err:#}",
                UX_SESSION_ROOT_SNAPSHOT
            );
            cow_stats.warnings.push(msg.clone());
            // Attach to n0 so recompute_graph_summary preserves this finding across subsequent steps/stop.
            root_findings.push(UxFinding {
                code: "COW_SNAPSHOT_FAILED".to_string(),
                severity: "warning".to_string(),
                node_id: Some("n0".to_string()),
                edge_id: None,
                variant: None,
                element_ref: None,
                element_label: None,
                bounds: None,
                message: msg,
                suggestion: "Check simulator app data container permissions before checkpointing or backtracking.".to_string(),
            });
        }
    }

    let root_node = UxStateNode {
        id: "n0".to_string(),
        fingerprint: tree_summary.fingerprint.clone(),
        title: tree_summary.title.clone(),
        depth: 0,
        viewport_width: root_tree.viewport_width,
        viewport_height: root_tree.viewport_height,
        element_count: root_tree.element_count,
        interactive_count: tree_summary.interactive_count,
        screenshot_rel: root_shot_rel.clone(),
        cow_snapshot: root_snap_opt.clone(),
        path_from_root: Vec::new(),
        has_non_tap_ancestry: false,
        skipped_actions: Vec::new(),
        findings: root_findings,
        variant_checks: Vec::new(),
        interactive_signatures: compute_interactive_signature_set_with_occlusion(
            &root_tree,
            root_occ.as_ref(),
        ),
    };

    let graph_path = canon_session_dir.join(GRAPH_FILE);
    let mut graph = UxExploreGraph {
        schema_version: 1,
        ok: true,
        passed: false,
        verdict: "unverified".to_string(),
        generated_at_unix: started_at,
        udid: backend.udid().to_string(),
        device_name: backend.device_name().to_string(),
        bundle_id: bundle_id.to_string(),
        app_path: opts.app.clone(),
        out_dir: canon_session_dir.to_path_buf(),
        graph_path: graph_path.clone(),
        leased_by_explore: owned_lease,
        released_and_shut_down: false,
        slim_source: None,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        budget: UxBudgetStatus {
            strategy: "interactive_session".to_string(),
            max_depth: 0,
            max_nodes: 0,
            max_edges: 0,
            max_seconds: 0,
            stop_reason: "session_active".to_string(),
        },
        cow_stats: cow_stats.clone(),
        shared_not_isolated,
        feel_probe: UxFeelProbeStatus {
            status: "unavailable".to_string(),
            reason: "feel probe dylib not attached in interactive session mode".to_string(),
        },
        variant_nodes_capped_at: None,
        summary: UxExploreSummary::default(),
        nodes: vec![root_node],
        edges: Vec::new(),
        findings: Vec::new(),
    };
    recompute_graph_summary(&mut graph);

    let (lease_owner_pid, lease_owner_start_time, lease_acquired_at, lease_token) = match owned {
        Some(l) => (
            Some(l.owner_pid),
            l.owner_start_time,
            Some(l.acquired_at_epoch_secs),
            Some(l.token).filter(|t| !t.is_empty()),
        ),
        None => (None, None, None, None),
    };

    let available_snapshots: Vec<String> = checkpoints.iter().map(|c| c.name.clone()).collect();
    let record = UxSessionRecord {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        session_id: session_id.clone(),
        session_dir: canon_session_dir.to_path_buf(),
        active: true,
        started_at_unix: started_at,
        updated_at_unix: started_at,
        stopped_at_unix: None,
        udid: backend.udid().to_string(),
        device_name: backend.device_name().to_string(),
        bundle_id: bundle_id.to_string(),
        app_path: opts.app.clone(),
        display: normalized_display,
        launch_args: opts.launch_args.clone(),
        dsym: opts.dsym.clone(),
        settle_ms: opts.settle_ms,
        owned_lease,
        lease_owner_pid,
        lease_owner_start_time,
        lease_acquired_at,
        lease_token,
        lease_ttl_secs: opts.ttl_secs.max(120),
        released_and_shut_down: false,
        current_node_id: "n0".to_string(),
        current_snapshot: root_snap_opt.clone(),
        current_screenshot_rel: root_shot_rel,
        step_count: 0,
        root_app_name,
        known_crash_paths,
        seen_error_logs,
        checkpoints,
        backtrack_events: Vec::new(),
        last_tree: Some(root_tree),
        last_occlusion: root_occ,
        snapshot_store_dir,
    };

    persist_session_and_graph(canon_session_dir, &record, &graph)?;

    Ok(UxSessionState {
        slim_source: None,
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: true,
        session_id,
        session_dir: canon_session_dir.to_path_buf(),
        active: true,
        udid: record.udid,
        device_name: record.device_name,
        bundle_id: record.bundle_id,
        owned_lease,
        lease_owner_pid,
        current_node_id: record.current_node_id,
        current_snapshot: root_snap_opt,
        available_snapshots,
        step_count: 0,
        findings: graph.findings,
        screenshot_path: root_shot_abs,
        graph_path,
        tree_summary,
        cow_stats,
    })
}

/// Execute one explicit interactive action inside an active UX session, auditing visual diff,
/// AX tree diff, dead taps, crashes, OSLog errors, and layout/HIG issues.
pub fn ux_session_step<B: UxExploreBackend>(
    session_dir: &Path,
    action: &UxSessionStepAction,
    backend: &mut B,
) -> Result<UxSessionStepResult> {
    action.validate()?;
    let canon_session_dir = resolve_existing_session_dir(session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_session_dir, "assets")?;
    let _lock = SessionFileLock::acquire(&canon_session_dir)?;
    ux_session_step_locked(&canon_session_dir, action, backend)
}

fn ux_session_step_locked<B: UxExploreBackend>(
    canon_session_dir: &Path,
    action: &UxSessionStepAction,
    backend: &mut B,
) -> Result<UxSessionStepResult> {
    let mut record = load_session_record(canon_session_dir)?;
    if !record.active {
        bail!(
            "UX session '{}' in '{}' is already stopped; start a new session to run steps",
            record.session_id,
            canon_session_dir.display()
        );
    }
    let mut graph = load_session_graph(canon_session_dir)?;

    let disp = record.display;
    let (before_tree, before_occ) = match record.last_tree.clone() {
        Some(t) => (t, record.last_occlusion.clone()),
        None => backend.capture_tree_with_occlusion(disp)?,
    };
    let before_png = match read_confined_file_optional(
        canon_session_dir,
        &record.current_screenshot_rel,
        MAX_SCREENSHOT_BYTES,
    )? {
        ConfinedRead::Bytes(bytes) => bytes,
        ConfinedRead::NotFound => backend.capture_screenshot(disp)?,
    };

    let step_index = record.step_count + 1;
    let edge_id = format!("e{step_index}");
    let from_node_id = record.current_node_id.clone();

    let t0 = Instant::now();

    // Resolve action target BEFORE dispatching or writing artifacts so missing selectors fail
    // closed cleanly without mutating the simulator or polluting ux-graph.json.
    let (target_selector, target_role, target_label, tap_point, receipt_res): (
        String,
        String,
        String,
        [f64; 2],
        Result<UxBackendTapReceipt>,
    ) = match action {
        UxSessionStepAction::Tap { target } => {
            let (sel, role, label, pt) = resolve_tap_target(target, &before_tree)?;
            let res = backend.tap_element(&sel, pt, disp, record.settle_ms);
            (sel, role, label, [pt.0, pt.1], res)
        }
        UxSessionStepAction::Swipe {
            direction,
            distance,
        } => {
            let norm = direction.trim().to_ascii_lowercase();
            let res = backend.swipe(&norm, *distance, disp, record.settle_ms);
            (
                format!("swipe:{norm}"),
                "Gesture".to_string(),
                format!("swipe {norm}"),
                [
                    before_tree.viewport_width / 2.0,
                    before_tree.viewport_height / 2.0,
                ],
                res,
            )
        }
        UxSessionStepAction::Type { text, target } => {
            let sel = target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let res = backend.type_text(sel.as_deref(), text, disp, record.settle_ms);
            (
                sel.unwrap_or_else(|| "[focused]".to_string()),
                "TextField".to_string(),
                format!("type ({} chars)", text.chars().count()),
                [0.0, 0.0],
                res,
            )
        }
        UxSessionStepAction::Back => {
            if let Some(btn) = find_back_button(&before_tree) {
                let sel = selector_for_element(btn);
                let pt = (btn.x + btn.width / 2.0, btn.y + btn.height / 2.0);
                let res = backend.tap_element(&sel, pt, disp, record.settle_ms);
                (
                    sel,
                    btn.role.clone(),
                    if btn.label.is_empty() {
                        "Back".to_string()
                    } else {
                        btn.label.clone()
                    },
                    [pt.0, pt.1],
                    res,
                )
            } else {
                let res = backend.swipe("right", 260.0, disp, record.settle_ms);
                (
                    "swipe:right".to_string(),
                    "Navigation".to_string(),
                    "back (edge swipe)".to_string(),
                    [16.0, before_tree.viewport_height / 2.0],
                    res,
                )
            }
        }
        UxSessionStepAction::Relaunch => {
            let res = backend
                .launch_app(&record.bundle_id, &record.launch_args)
                .map(|()| UxBackendTapReceipt {
                    driver: "simctl_launch".to_string(),
                    settled_ms: Some(t0.elapsed().as_millis() as u64),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                });
            (
                record.bundle_id.clone(),
                "Application".to_string(),
                "relaunch".to_string(),
                [0.0, 0.0],
                res,
            )
        }
    };

    let before_rel = format!("assets/{edge_id}_before.png");
    let after_rel = format!("assets/{edge_id}_after.png");
    let after_shot_abs = canon_session_dir.join(&after_rel);

    let (action_err_opt, receipt) = match receipt_res {
        Ok(r) => (None, r),
        Err(err) => (
            Some(format!("{err:#}")),
            UxBackendTapReceipt {
                driver: "failed".to_string(),
                settled_ms: None,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            },
        ),
    };

    let after_fg = backend.foreground_app_status(&record.bundle_id);
    let after_tree_res = if action_err_opt.is_none() {
        backend.capture_tree_with_occlusion(disp)
    } else {
        Err(anyhow::anyhow!(
            "{}",
            action_err_opt.as_deref().unwrap_or("action failed")
        ))
    };

    let known_crashes: HashSet<PathBuf> = record.known_crash_paths.iter().cloned().collect();
    let mut new_crashes: Vec<SymbolicatedCrashSummary> = backend
        .recent_crashes(&record.bundle_id, record.dsym.as_deref())
        .unwrap_or_default()
        .into_iter()
        .filter(|c| !known_crashes.contains(&c.ips_path))
        .collect();
    if new_crashes.is_empty()
        && (matches!(after_fg, UxForegroundStatus::NotRunning)
            || action_err_opt.is_some()
            || after_tree_res.is_err())
    {
        backend.wait_for_crash_flush();
        new_crashes = backend
            .recent_crashes(&record.bundle_id, record.dsym.as_deref())
            .unwrap_or_default()
            .into_iter()
            .filter(|c| !known_crashes.contains(&c.ips_path))
            .collect();
    }
    for c in &new_crashes {
        if !record.known_crash_paths.contains(&c.ips_path) {
            record.known_crash_paths.push(c.ips_path.clone());
        }
    }

    let seen_logs_set: HashSet<String> = record.seen_error_logs.iter().cloned().collect();
    let new_error_logs: Vec<String> = backend
        .recent_error_logs(&record.bundle_id, 10)
        .unwrap_or_default()
        .into_iter()
        .filter(|line| !seen_logs_set.contains(line))
        .take(20)
        .collect();
    push_seen_logs(&mut record.seen_error_logs, &new_error_logs);

    // Handle action failure or post-step tree capture failure WITHOUT losing crash/OSLog telemetry.
    if action_err_opt.is_some() || after_tree_res.is_err() {
        let after_png = backend
            .capture_screenshot(disp)
            .unwrap_or_else(|_| before_png.clone());
        write_bytes_atomic_nofollow(&canon_session_dir.join(&before_rel), &before_png)?;
        write_bytes_atomic_nofollow(&after_shot_abs, &after_png)?;

        let mut edge_findings = Vec::new();
        let mut new_findings = Vec::new();
        let err_detail = action_err_opt
            .clone()
            .or_else(|| after_tree_res.as_ref().err().map(|e| format!("{e:#}")))
            .unwrap_or_else(|| "unknown step error".to_string());
        let edge_status = if !new_crashes.is_empty() {
            let f = UxFinding {
                code: "APP_CRASH".to_string(),
                severity: "error".to_string(),
                node_id: Some(from_node_id.clone()),
                edge_id: Some(edge_id.clone()),
                variant: None,
                element_ref: None,
                element_label: Some(target_label.clone()),
                bounds: None,
                message: format!(
                    "App crashed during {} '{}' ({} crash report(s)): {}",
                    action.action_label(),
                    target_label,
                    new_crashes.len(),
                    err_detail
                ),
                suggestion:
                    "Inspect symbolicated crash frames and backtrack to the previous checkpoint."
                        .to_string(),
            };
            edge_findings.push(f.clone());
            new_findings.push(f);
            "crashed"
        } else if action_err_opt.is_some() {
            let f = UxFinding {
                code: "ACTION_FAILED".to_string(),
                severity: "error".to_string(),
                node_id: Some(from_node_id.clone()),
                edge_id: Some(edge_id.clone()),
                variant: None,
                element_ref: None,
                element_label: Some(target_label.clone()),
                bounds: None,
                message: format!(
                    "{} '{}' failed: {}",
                    action.action_label(),
                    target_label,
                    err_detail
                ),
                suggestion: "Check element availability or relaunch/backtrack the app.".to_string(),
            };
            edge_findings.push(f.clone());
            new_findings.push(f);
            "action_failed"
        } else {
            let f = UxFinding {
                code: "CAPTURE_FAILED".to_string(),
                severity: "error".to_string(),
                node_id: Some(from_node_id.clone()),
                edge_id: Some(edge_id.clone()),
                variant: None,
                element_ref: None,
                element_label: Some(target_label.clone()),
                bounds: None,
                message: format!(
                    "Accessibility tree capture failed after {} '{}': {}",
                    action.action_label(),
                    target_label,
                    err_detail
                ),
                suggestion:
                    "Check whether the app hung on the main thread, then relaunch or backtrack."
                        .to_string(),
            };
            edge_findings.push(f.clone());
            new_findings.push(f);
            "capture_failed"
        };

        if !new_error_logs.is_empty() {
            let f = UxFinding {
                code: "OSLOG_ERROR".to_string(),
                severity: "warning".to_string(),
                node_id: Some(from_node_id.clone()),
                edge_id: Some(edge_id.clone()),
                variant: None,
                element_ref: None,
                element_label: Some(target_label.clone()),
                bounds: None,
                message: format!(
                    "{} OSLog error/fault line(s) after {} '{}': {}",
                    new_error_logs.len(),
                    action.action_label(),
                    target_label,
                    new_error_logs[0]
                ),
                suggestion:
                    "Inspect simulator logs with `xcloom logs --bundle-id <id> --level error`."
                        .to_string(),
            };
            edge_findings.push(f.clone());
            new_findings.push(f);
        }

        graph.edges.push(UxExploreEdge {
            id: edge_id.clone(),
            status: edge_status.to_string(),
            from_node: from_node_id.clone(),
            to_node: from_node_id.clone(),
            is_loop_edge: true,
            action: action.action_label().to_string(),
            target_selector,
            target_role,
            target_label,
            tap_point,
            driver: receipt.driver,
            elapsed_ms: receipt.elapsed_ms,
            settled_ms: receipt.settled_ms,
            visual_mismatch_pct: 0.0,
            dead_tap: false,
            before_screenshot_rel: before_rel,
            after_screenshot_rel: after_rel.clone(),
            tree_diff: TreeDiffSummary::default(),
            oslog_errors: new_error_logs.clone(),
            crashes: new_crashes.clone(),
            findings: edge_findings,
        });
        graph.elapsed_ms = graph
            .elapsed_ms
            .saturating_add(t0.elapsed().as_millis() as u64);
        recompute_graph_summary(&mut graph);

        record.step_count = step_index;
        record.current_screenshot_rel = after_rel;
        record.updated_at_unix = now_unix_secs();
        record.last_tree = None;
        record.last_occlusion = None;
        persist_session_and_graph(canon_session_dir, &record, &graph)?;

        return Ok(UxSessionStepResult {
            schema_version: UX_SESSION_SCHEMA_VERSION,
            ok: true,
            session_id: record.session_id,
            session_dir: canon_session_dir.to_path_buf(),
            step_index,
            edge_id,
            status: edge_status.to_string(),
            action: action.action_label().to_string(),
            from_node_id: from_node_id.clone(),
            to_node_id: from_node_id.clone(),
            current_node_id: from_node_id,
            is_loop_edge: true,
            dead_tap: false,
            crashed: !new_crashes.is_empty(),
            visual_mismatch_pct: 0.0,
            tree_diff: TreeDiffSummary::default(),
            oslog_errors: new_error_logs,
            crashes: new_crashes,
            new_findings,
            all_findings_count: graph.findings.len(),
            screenshot_path: after_shot_abs,
            graph_path: graph.graph_path,
            tree_summary: summarize_tree_with_occlusion(&before_tree, before_occ.as_ref()),
        });
    }

    let (after_tree, after_occ) = after_tree_res?;
    let after_png = backend.capture_screenshot(disp)?;
    write_bytes_atomic_nofollow(&canon_session_dir.join(&before_rel), &before_png)?;
    write_bytes_atomic_nofollow(&after_shot_abs, &after_png)?;

    let visual_mismatch_pct = compare_png_bytes(&before_png, &after_png, 4, 100.0, false)
        .map(|(d, _)| (d.mismatch_pct * 1000.0).round() / 1000.0)
        .unwrap_or(100.0);
    let tree_diff = diff_ui_trees(Some(&before_tree), Some(&after_tree));
    let (before_fp, _) =
        compute_state_fingerprint_with_occlusion(&before_tree, before_occ.as_ref());
    let tree_summary = summarize_tree_with_occlusion(&after_tree, after_occ.as_ref());

    let escaped_app = match &after_fg {
        UxForegroundStatus::RunningOther(_) => true,
        UxForegroundStatus::NotRunning => new_crashes.is_empty(),
        _ => {
            is_springboard_ax_root(&after_tree)
                || record
                    .root_app_name
                    .as_deref()
                    .zip(ax_application_name(&after_tree).as_deref())
                    .is_some_and(|(exp, act)| !exp.eq_ignore_ascii_case(act))
        }
    };

    let mut new_findings: Vec<UxFinding> = Vec::new();
    let mut edge_findings: Vec<UxFinding> = Vec::new();

    if !new_crashes.is_empty() {
        let f = UxFinding {
            code: "APP_CRASH".to_string(),
            severity: "error".to_string(),
            node_id: Some(from_node_id.clone()),
            edge_id: Some(edge_id.clone()),
            variant: None,
            element_ref: None,
            element_label: Some(target_label.clone()),
            bounds: None,
            message: format!(
                "App crashed during {} '{}' ({} crash report(s))",
                action.action_label(),
                target_label,
                new_crashes.len()
            ),
            suggestion:
                "Inspect symbolicated crash frames and backtrack to the previous checkpoint."
                    .to_string(),
        };
        edge_findings.push(f.clone());
        new_findings.push(f);
    }

    if escaped_app && new_crashes.is_empty() {
        let f = UxFinding {
            code: "APP_ESCAPED".to_string(),
            severity: "error".to_string(),
            node_id: Some(from_node_id.clone()),
            edge_id: Some(edge_id.clone()),
            variant: None,
            element_ref: None,
            element_label: Some(target_label.clone()),
            bounds: None,
            message: format!(
                "Target app '{}' left foreground after {} '{}'",
                record.bundle_id,
                action.action_label(),
                target_label
            ),
            suggestion:
                "Use `ux session step relaunch` or `ux session backtrack` to return to the app."
                    .to_string(),
        };
        edge_findings.push(f.clone());
        new_findings.push(f);
    }

    let tree_unchanged = tree_diff.added_elements.is_empty()
        && tree_diff.removed_elements.is_empty()
        && tree_diff.focus_changed_to.is_none()
        && tree_summary.fingerprint == before_fp;
    let dead_tap = matches!(action, UxSessionStepAction::Tap { .. })
        && tree_unchanged
        && visual_mismatch_pct < UX_DEAD_TAP_MAX_MISMATCH_PCT
        && new_crashes.is_empty()
        && !escaped_app;
    if dead_tap {
        let f = UxFinding {
            code: "DEAD_TAP".to_string(),
            severity: "warning".to_string(),
            node_id: Some(from_node_id.clone()),
            edge_id: Some(edge_id.clone()),
            variant: None,
            element_ref: None,
            element_label: Some(target_label.clone()),
            bounds: None,
            message: format!(
                "Tapping '{}' produced no UI tree diff and {:.3}% visual change",
                target_label, visual_mismatch_pct
            ),
            suggestion: "Verify button action wiring, hit-testing frame, and enabled state."
                .to_string(),
        };
        edge_findings.push(f.clone());
        new_findings.push(f);
    }

    if !new_error_logs.is_empty() {
        let f = UxFinding {
            code: "OSLOG_ERROR".to_string(),
            severity: "warning".to_string(),
            node_id: Some(from_node_id.clone()),
            edge_id: Some(edge_id.clone()),
            variant: None,
            element_ref: None,
            element_label: Some(target_label.clone()),
            bounds: None,
            message: format!(
                "{} OSLog error/fault line(s) after {} '{}': {}",
                new_error_logs.len(),
                action.action_label(),
                target_label,
                new_error_logs[0]
            ),
            suggestion: "Inspect simulator logs with `xcloom logs --bundle-id <id> --level error`."
                .to_string(),
        };
        edge_findings.push(f.clone());
        new_findings.push(f);
    }

    let app_left_or_crashed = !new_crashes.is_empty() || escaped_app;
    let (to_node_id, is_loop_edge) = if app_left_or_crashed {
        // Mirror `ux_explore/mod.rs`: never mint a UxStateNode or audit findings from SpringBoard
        // or a crashed/external app surface.
        (from_node_id.clone(), true)
    } else if let Some(existing_id) = graph
        .nodes
        .iter()
        .find(|n| n.fingerprint == tree_summary.fingerprint)
        .map(|n| n.id.clone())
    {
        (existing_id, true)
    } else {
        let new_id = format!("n{}", graph.nodes.len());
        let node_shot_rel = format!("assets/{new_id}.png");
        write_bytes_atomic_nofollow(&canon_session_dir.join(&node_shot_rel), &after_png)?;
        let node_findings = audit_ux_tree_with_occlusion(
            &after_tree,
            after_occ.as_ref(),
            Some(&new_id),
            disp,
            None,
        );
        new_findings.extend(node_findings.iter().cloned());

        let parent_node = graph.nodes.iter().find(|n| n.id == from_node_id);
        let new_depth = parent_node.map(|n| n.depth + 1).unwrap_or(1);
        let parent_has_non_tap = parent_node.is_some_and(|n| n.has_non_tap_ancestry);
        let has_non_tap_ancestry =
            parent_has_non_tap || !matches!(action, UxSessionStepAction::Tap { .. });
        let mut path_from_root = parent_node
            .map(|n| n.path_from_root.clone())
            .unwrap_or_default();
        if matches!(action, UxSessionStepAction::Tap { .. }) {
            path_from_root.push(UxReplayStep {
                selector: target_selector.clone(),
                label: target_label.clone(),
                tap_x: tap_point[0],
                tap_y: tap_point[1],
            });
        }
        graph.nodes.push(UxStateNode {
            id: new_id.clone(),
            fingerprint: tree_summary.fingerprint.clone(),
            title: tree_summary.title.clone(),
            depth: new_depth,
            viewport_width: after_tree.viewport_width,
            viewport_height: after_tree.viewport_height,
            element_count: after_tree.element_count,
            interactive_count: tree_summary.interactive_count,
            screenshot_rel: node_shot_rel,
            cow_snapshot: None,
            path_from_root,
            has_non_tap_ancestry,
            skipped_actions: Vec::new(),
            findings: node_findings,
            variant_checks: Vec::new(),
            interactive_signatures: compute_interactive_signature_set_with_occlusion(
                &after_tree,
                after_occ.as_ref(),
            ),
        });
        (new_id, false)
    };

    let edge_status = if !new_crashes.is_empty() {
        "crashed"
    } else if escaped_app {
        "app_escaped"
    } else {
        "ok"
    };

    graph.edges.push(UxExploreEdge {
        id: edge_id.clone(),
        status: edge_status.to_string(),
        from_node: from_node_id.clone(),
        to_node: to_node_id.clone(),
        is_loop_edge,
        action: action.action_label().to_string(),
        target_selector,
        target_role,
        target_label,
        tap_point,
        driver: receipt.driver,
        elapsed_ms: receipt.elapsed_ms,
        settled_ms: receipt.settled_ms,
        visual_mismatch_pct,
        dead_tap,
        before_screenshot_rel: before_rel,
        after_screenshot_rel: after_rel.clone(),
        tree_diff: tree_diff.clone(),
        oslog_errors: new_error_logs.clone(),
        crashes: new_crashes.clone(),
        findings: edge_findings,
    });
    graph.elapsed_ms = graph
        .elapsed_ms
        .saturating_add(t0.elapsed().as_millis() as u64);
    recompute_graph_summary(&mut graph);

    record.step_count = step_index;
    record.current_node_id = to_node_id.clone();
    record.current_screenshot_rel = after_rel;
    record.updated_at_unix = now_unix_secs();
    record.last_tree = if app_left_or_crashed {
        None
    } else {
        Some(after_tree)
    };
    record.last_occlusion = if app_left_or_crashed { None } else { after_occ };

    persist_session_and_graph(canon_session_dir, &record, &graph)?;

    Ok(UxSessionStepResult {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: true,
        session_id: record.session_id,
        session_dir: canon_session_dir.to_path_buf(),
        step_index,
        edge_id,
        status: edge_status.to_string(),
        action: action.action_label().to_string(),
        from_node_id,
        to_node_id: to_node_id.clone(),
        current_node_id: to_node_id,
        is_loop_edge,
        dead_tap,
        crashed: !new_crashes.is_empty(),
        visual_mismatch_pct,
        tree_diff,
        oslog_errors: new_error_logs,
        crashes: new_crashes,
        new_findings,
        all_findings_count: graph.findings.len(),
        screenshot_path: after_shot_abs,
        graph_path: graph.graph_path,
        tree_summary,
    })
}

/// Capture a named APFS CoW container + `cfprefsd` checkpoint inside the session's snapshot store.
pub fn ux_session_checkpoint<B: UxExploreBackend>(
    session_dir: &Path,
    name: &str,
    backend: &mut B,
) -> Result<UxSessionCheckpointResult> {
    validate_ux_checkpoint_name(name)?;
    if name == UX_SESSION_ROOT_SNAPSHOT {
        bail!(
            "checkpoint name '{}' is reserved for the baseline session snapshot and cannot be overwritten",
            UX_SESSION_ROOT_SNAPSHOT
        );
    }
    let canon_session_dir = resolve_existing_session_dir(session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_session_dir, "assets")?;
    let _lock = SessionFileLock::acquire(&canon_session_dir)?;
    let record = load_session_record(&canon_session_dir)?;
    let snaps_dir = resolve_session_snapshot_store(&canon_session_dir, &record)?;
    ux_session_checkpoint_locked(&canon_session_dir, &snaps_dir, name, backend)
}

fn ux_session_checkpoint_locked<B: UxExploreBackend>(
    canon_session_dir: &Path,
    snaps_dir: &Path,
    name: &str,
    backend: &mut B,
) -> Result<UxSessionCheckpointResult> {
    let mut record = load_session_record(canon_session_dir)?;
    if !record.active {
        bail!(
            "UX session '{}' is already stopped; cannot create checkpoint '{}'",
            record.session_id,
            name
        );
    }
    let mut graph = load_session_graph(canon_session_dir)?;

    let pre_checkpoint_node_id = record.current_node_id.clone();
    let pre_checkpoint_fp = graph
        .nodes
        .iter()
        .find(|n| n.id == pre_checkpoint_node_id)
        .map(|n| n.fingerprint.clone());

    let save_res = backend.save_cow_snapshot_info(name, &record.bundle_id);
    // ALWAYS relaunch the app even if snapshot save failed, because saving a CoW snapshot stops
    // the app to flush cfprefsd.
    let launch_res = backend.launch_app(&record.bundle_id, &record.launch_args);
    let receipt = save_res?;
    launch_res?;

    // Re-capture post-relaunch tree & screenshot so `last_tree` and `current_node_id` stay
    // truthful if cold relaunch reset transient navigation state (e.g., back to n0).
    let disp = record.display;
    let (post_tree, post_occ) = backend.capture_tree_with_occlusion(disp)?;
    let post_png = backend.capture_screenshot(disp)?;
    let post_shot_rel = format!("assets/checkpoint_{name}.png");
    write_bytes_atomic_nofollow(&canon_session_dir.join(&post_shot_rel), &post_png)?;
    let (post_fp, _) = compute_state_fingerprint_with_occlusion(&post_tree, post_occ.as_ref());

    let mut reset_to_node: Option<String> = None;
    let mut warning: Option<String> = None;
    if pre_checkpoint_fp.as_deref() != Some(post_fp.as_str()) {
        if let Some(matched) = graph.nodes.iter().find(|n| n.fingerprint == post_fp) {
            let matched_id = matched.id.clone();
            if matched_id != pre_checkpoint_node_id {
                warning = Some(format!(
                    "relaunch after saving checkpoint '{}' reset UI from {} to {}",
                    name, pre_checkpoint_node_id, matched_id
                ));
                reset_to_node = Some(matched_id.clone());
                record.current_node_id = matched_id;
            }
        } else {
            warning = Some(format!(
                "relaunch after saving checkpoint '{}' landed on a different screen fingerprint ({})",
                name, post_fp
            ));
        }
    }

    let now = now_unix_secs();
    let meta = UxSessionCheckpointMeta {
        name: name.to_string(),
        node_id: pre_checkpoint_node_id.clone(),
        created_at_unix: now,
        clonefile_used: receipt.clonefile_used,
        files_copied: receipt.files_copied,
        container_bytes: receipt.container_bytes,
        step_index: record.step_count,
    };

    record.checkpoints.retain(|c| c.name != name);
    record.checkpoints.push(meta.clone());
    record.current_snapshot = Some(name.to_string());
    record.current_screenshot_rel = post_shot_rel;
    record.last_tree = Some(post_tree);
    record.last_occlusion = post_occ;
    record.updated_at_unix = now;

    graph.cow_stats.snapshots_saved += 1;
    graph.cow_stats.clonefile_used |= receipt.clonefile_used;
    if let Some(node) = graph
        .nodes
        .iter_mut()
        .find(|n| n.id == pre_checkpoint_node_id)
    {
        node.cow_snapshot = Some(name.to_string());
    }
    graph.generated_at_unix = now;

    persist_session_and_graph(canon_session_dir, &record, &graph)?;
    let available_snapshots = record.checkpoints.iter().map(|c| c.name.clone()).collect();

    Ok(UxSessionCheckpointResult {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: true,
        session_id: record.session_id,
        session_dir: canon_session_dir.to_path_buf(),
        checkpoint: meta,
        current_node_id: record.current_node_id,
        reset_to_node,
        warning,
        available_snapshots,
        snapshot_dir: snaps_dir.join(name),
    })
}

/// Restore a named CoW checkpoint (default `"root"`), relaunch the app, verify screen capture
/// against the checkpoint's node, and update `current_node_id` truthfully.
pub fn ux_session_backtrack<B: UxExploreBackend>(
    session_dir: &Path,
    snapshot_name: Option<&str>,
    backend: &mut B,
) -> Result<UxSessionBacktrackResult> {
    let target_name = snapshot_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(UX_SESSION_ROOT_SNAPSHOT);
    validate_ux_checkpoint_name(target_name)?;

    let canon_session_dir = resolve_existing_session_dir(session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_session_dir, "assets")?;
    let _lock = SessionFileLock::acquire(&canon_session_dir)?;
    ux_session_backtrack_locked(&canon_session_dir, target_name, backend)
}

fn ux_session_backtrack_locked<B: UxExploreBackend>(
    canon_session_dir: &Path,
    target_name: &str,
    backend: &mut B,
) -> Result<UxSessionBacktrackResult> {
    let mut record = load_session_record(canon_session_dir)?;
    if !record.active {
        bail!(
            "UX session '{}' is already stopped; cannot backtrack to '{}'",
            record.session_id,
            target_name
        );
    }
    let cp = record
        .checkpoints
        .iter()
        .find(|c| c.name == target_name)
        .cloned()
        .ok_or_else(|| {
            let avail: Vec<&str> = record.checkpoints.iter().map(|c| c.name.as_str()).collect();
            anyhow::anyhow!(
                "checkpoint '{}' not found in UX session '{}' (available: {})",
                target_name,
                record.session_id,
                if avail.is_empty() {
                    "none".to_string()
                } else {
                    avail.join(", ")
                }
            )
        })?;

    let mut graph = load_session_graph(canon_session_dir)?;
    let mut warnings = backend.restore_cow_snapshot(target_name, &record.bundle_id)?;
    backend.launch_app(&record.bundle_id, &record.launch_args)?;

    let disp = record.display;
    let (mut tree, mut occ) = backend.capture_tree_with_occlusion(disp)?;
    let (mut actual_fp, _) = compute_state_fingerprint_with_occlusion(&tree, occ.as_ref());

    let target_node = graph.nodes.iter().find(|n| n.id == cp.node_id).cloned();
    let mut matched_expected = target_node.as_ref().is_none_or(|tn| {
        states_match_for_restore_with_occlusion(
            &tn.fingerprint,
            &tn.interactive_signatures,
            &actual_fp,
            &tree,
            occ.as_ref(),
        )
    });

    // If cold relaunch reset transient navigation state and we have a tap-only path_from_root,
    // replay the path once to reach the checkpoint's node cleanly.
    if !matched_expected
        && let Some(ref tn) = target_node
        && !tn.path_from_root.is_empty()
        && !tn.has_non_tap_ancestry
    {
        let mut replay_ok = true;
        for step in &tn.path_from_root {
            if let Err(err) = backend.tap_element(
                &step.selector,
                (step.tap_x, step.tap_y),
                disp,
                record.settle_ms,
            ) {
                warnings.push(format!(
                    "backtrack path replay failed on '{}': {err:#}",
                    step.selector
                ));
                replay_ok = false;
                break;
            }
            graph.cow_stats.replay_steps_executed += 1;
        }
        if replay_ok {
            let (replayed_tree, replayed_occ) = backend.capture_tree_with_occlusion(disp)?;
            tree = replayed_tree;
            occ = replayed_occ;
            let (replayed_fp, _) = compute_state_fingerprint_with_occlusion(&tree, occ.as_ref());
            actual_fp = replayed_fp;
            matched_expected = states_match_for_restore_with_occlusion(
                &tn.fingerprint,
                &tn.interactive_signatures,
                &actual_fp,
                &tree,
                occ.as_ref(),
            );
        }
    }

    let png = backend.capture_screenshot(disp)?;
    let bt_idx = record.backtrack_events.len() + 1;
    let shot_rel = format!("assets/backtrack_{bt_idx}_{target_name}.png");
    let shot_abs = canon_session_dir.join(&shot_rel);
    write_bytes_atomic_nofollow(&shot_abs, &png)?;

    let diverged = !matched_expected;
    let landed_node_id = if matched_expected {
        cp.node_id.clone()
    } else if let Some(matched) = graph.nodes.iter().find(|n| n.fingerprint == actual_fp) {
        warnings.push(format!(
            "backtrack to '{}' expected node {} but relaunched onto existing node {} (fingerprint={})",
            target_name, cp.node_id, matched.id, actual_fp
        ));
        matched.id.clone()
    } else {
        warnings.push(format!(
            "backtrack to '{}' diverged: expected node {} but landed on unrecognized screen fingerprint {}",
            target_name, cp.node_id, actual_fp
        ));
        "unknown".to_string()
    };

    let tree_summary = summarize_tree_with_occlusion(&tree, occ.as_ref());
    let findings =
        audit_ux_tree_with_occlusion(&tree, occ.as_ref(), Some(&landed_node_id), disp, None);
    let from_node_id = record.current_node_id.clone();
    let now = now_unix_secs();

    record.current_node_id = landed_node_id.clone();
    record.current_snapshot = if diverged {
        None
    } else {
        Some(target_name.to_string())
    };
    record.current_screenshot_rel = shot_rel;
    record.updated_at_unix = now;
    record.last_tree = Some(tree);
    record.last_occlusion = occ;
    record.backtrack_events.push(UxSessionBacktrackEvent {
        snapshot_name: target_name.to_string(),
        from_node_id: from_node_id.clone(),
        to_node_id: landed_node_id.clone(),
        diverged,
        timestamp_unix: now,
        warnings: warnings.clone(),
    });

    graph.cow_stats.restores_performed += 1;
    for w in &warnings {
        graph.cow_stats.warnings.push(w.clone());
    }
    graph.generated_at_unix = now;

    persist_session_and_graph(canon_session_dir, &record, &graph)?;

    Ok(UxSessionBacktrackResult {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: !diverged,
        session_id: record.session_id,
        session_dir: canon_session_dir.to_path_buf(),
        snapshot_name: target_name.to_string(),
        from_node_id,
        expected_node_id: cp.node_id,
        current_node_id: landed_node_id,
        diverged,
        warnings,
        findings,
        screenshot_path: shot_abs,
        tree_summary,
        restores_performed: graph.cow_stats.restores_performed,
    })
}

/// Pure read-only inspection of `<session_dir>/session.json` and `<session_dir>/ux-graph.json`
/// protected by a non-blocking shared `flock(LOCK_SH | LOCK_NB)`.
pub fn ux_session_status(session_dir: &Path) -> Result<UxSessionStatusResult> {
    let canon_session_dir = resolve_existing_session_dir(session_dir)?;
    let _lock = SessionFileLock::acquire_shared(&canon_session_dir)?;
    let record = load_session_record(&canon_session_dir)?;
    let graph = load_session_graph(&canon_session_dir)?;
    let available_snapshots = record.checkpoints.iter().map(|c| c.name.clone()).collect();
    Ok(UxSessionStatusResult {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: true,
        session_id: record.session_id,
        session_dir: canon_session_dir,
        active: record.active,
        udid: record.udid,
        device_name: record.device_name,
        bundle_id: record.bundle_id,
        owned_lease: record.owned_lease,
        lease_owner_pid: record.lease_owner_pid,
        released_and_shut_down: record.released_and_shut_down,
        current_node_id: record.current_node_id,
        current_snapshot: record.current_snapshot,
        step_count: record.step_count,
        nodes_count: graph.nodes.len(),
        edges_count: graph.edges.len(),
        findings_count: graph.findings.len(),
        error_findings: graph.summary.error_findings,
        warning_findings: graph.summary.warning_findings,
        checkpoints: record.checkpoints,
        available_snapshots,
        backtrack_count: record.backtrack_events.len(),
        verdict: graph.verdict,
        graph_path: graph.graph_path,
    })
}

/// Stop an interactive UX session, optionally restoring the baseline `"root"` CoW snapshot,
/// terminating the app best-effort, and persisting the final Pass-3-compatible `ux-graph.json`.
pub fn ux_session_stop<B: UxExploreBackend>(
    session_dir: &Path,
    backend: &mut B,
    restore_root: bool,
) -> Result<UxSessionStopResult> {
    ux_session_stop_with_lease_releaser(session_dir, Some(backend), restore_root, |_| (false, None))
}

/// Internal testable stop helper holding ONE exclusive `SessionFileLock` across load -> optional
/// restore/terminate -> guaranteed owned-lease release -> atomic persistence.
pub(crate) fn ux_session_stop_with_lease_releaser<B, F>(
    session_dir: &Path,
    backend: Option<&mut B>,
    restore_root: bool,
    mut release_owned_lease: F,
) -> Result<UxSessionStopResult>
where
    B: UxExploreBackend,
    F: FnMut(&UxSessionRecord) -> (bool, Option<String>),
{
    let canon_session_dir = resolve_existing_session_dir(session_dir)?;
    let _lock = SessionFileLock::acquire(&canon_session_dir)?;
    ux_session_stop_locked(
        &canon_session_dir,
        backend,
        restore_root,
        &mut release_owned_lease,
    )
}

fn ux_session_stop_locked<B, F>(
    canon_session_dir: &Path,
    backend: Option<&mut B>,
    restore_root: bool,
    release_owned_lease: &mut F,
) -> Result<UxSessionStopResult>
where
    B: UxExploreBackend,
    F: FnMut(&UxSessionRecord) -> (bool, Option<String>),
{
    let mut record = load_session_record(canon_session_dir)?;
    let mut graph = load_session_graph(canon_session_dir)?;

    let mut restored_root = false;
    let mut restore_warnings: Vec<String> = Vec::new();

    if record.active {
        if let Some(b) = backend {
            if restore_root
                && record
                    .checkpoints
                    .iter()
                    .any(|c| c.name == UX_SESSION_ROOT_SNAPSHOT)
            {
                match b.restore_cow_snapshot(UX_SESSION_ROOT_SNAPSHOT, &record.bundle_id) {
                    Ok(warns) => {
                        restored_root = true;
                        graph.cow_stats.restores_performed += 1;
                        for w in warns {
                            graph.cow_stats.warnings.push(w.clone());
                            restore_warnings.push(w);
                        }
                        record.current_node_id = "n0".to_string();
                        record.current_snapshot = Some(UX_SESSION_ROOT_SNAPSHOT.to_string());
                    }
                    Err(err) => {
                        let msg = format!(
                            "failed to restore '{}' snapshot during stop (proceeding with teardown): {err:#}",
                            UX_SESSION_ROOT_SNAPSHOT
                        );
                        graph.cow_stats.warnings.push(msg.clone());
                        restore_warnings.push(msg);
                    }
                }
            }
            if let Err(err) = b.terminate_app(&record.bundle_id) {
                restore_warnings.push(format!("terminate_app warning: {err:#}"));
            }
        } else if restore_root {
            restore_warnings.push(
                "simulator backend unavailable during stop; skipped --restore-root and proceeded with teardown"
                    .to_string(),
            );
        }
    }

    // Always attempt identity-checked owned lease release (even if prior stop failed before
    // releasing, or if restore_root/backend failed above).
    if record.owned_lease && !record.released_and_shut_down {
        let (shut_down, warn) = release_owned_lease(&record);
        if let Some(w) = warn {
            restore_warnings.push(w);
        }
        record.released_and_shut_down = shut_down;
        graph.released_and_shut_down = shut_down;
    }

    let now = now_unix_secs();
    if record.active {
        record.active = false;
        record.stopped_at_unix = Some(now);
        graph.budget.stop_reason = "session_stopped".to_string();
    }
    record.updated_at_unix = now;

    recompute_graph_summary(&mut graph);
    persist_session_and_graph(canon_session_dir, &record, &graph)?;

    // Clean up any relocated external working CoW snapshot store once the session is stopped
    // (stopped sessions refuse further backtracks, so leaving cached container copies wastes space).
    if let Some(ref ext_snap_dir) = record.snapshot_store_dir {
        cleanup_relocated_session_snapshot_store(canon_session_dir, ext_snap_dir);
    }

    Ok(UxSessionStopResult {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: true,
        session_id: record.session_id,
        session_dir: canon_session_dir.to_path_buf(),
        active: false,
        restored_root,
        restore_warnings,
        released_and_shut_down: record.released_and_shut_down,
        verdict: graph.verdict,
        nodes_count: graph.nodes.len(),
        edges_count: graph.edges.len(),
        findings_count: graph.findings.len(),
        graph_path: graph.graph_path,
    })
}

/// Live RAII rollback guard for `run_ux_session_start`: releases and shuts down a newly leased
/// simulator (using identity-verified release) if session initialization fails before
/// `session.json` is persisted.
struct StartLeaseRollbackGuard {
    udid: String,
    caller: Caller,
    armed: bool,
}

impl StartLeaseRollbackGuard {
    fn new(udid: String, caller: Caller) -> Self {
        Self {
            udid,
            caller,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StartLeaseRollbackGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Err(err) = release_lease_report(&self.udid, true, &self.caller) {
                eprintln!(
                    "xcloom: warning: failed to release/shut down simulator {} after failed ux session start: {err:#}",
                    self.udid
                );
            }
            self.armed = false;
        }
    }
}

fn expected_relocated_session_leaf(canon_session_dir: &Path) -> String {
    cow_namespace_leaf(&format!("session:{}", canon_session_dir.display()))
}

fn cleanup_relocated_session_snapshot_store(canon_session_dir: &Path, candidate: &Path) {
    let cow_root = default_ux_cow_snapshots_root();
    cleanup_relocated_session_snapshot_store_with_cow_root(
        canon_session_dir,
        candidate,
        cow_root.as_deref(),
    );
}

pub(crate) fn cleanup_relocated_session_snapshot_store_with_cow_root(
    canon_session_dir: &Path,
    candidate: &Path,
    cow_root: Option<&Path>,
) {
    // Only remove THIS session's exact relocated leaf under `cow_root`; never delete
    // `cow_root`, another session's snapshot store, anything inside `canon_session_dir`, or any
    // symlink/arbitrary path from a tampered `session.json`.
    let Some(cow_root) = cow_root else {
        return;
    };
    if reject_symlink_components(cow_root, "CoW snapshot cache root").is_err()
        || reject_symlink_components(candidate, "session snapshot store").is_err()
    {
        return;
    }
    let Ok(canon_cow_root) = fs::canonicalize(cow_root) else {
        return;
    };
    let expected_relocated =
        canon_cow_root.join(expected_relocated_session_leaf(canon_session_dir));
    if candidate.starts_with(canon_session_dir) {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(candidate) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return;
    }
    if let Ok(canon_cand) = fs::canonicalize(candidate)
        && canon_cand == expected_relocated
    {
        let _ = fs::remove_dir_all(&canon_cand);
    }
}

fn resolve_session_snapshot_store(
    canon_session_dir: &Path,
    record: &UxSessionRecord,
) -> Result<PathBuf> {
    let cow_root = default_ux_cow_snapshots_root();
    resolve_session_snapshot_store_with_cow_root(canon_session_dir, record, cow_root.as_deref())
}

pub(crate) fn resolve_session_snapshot_store_with_cow_root(
    canon_session_dir: &Path,
    record: &UxSessionRecord,
    cow_root: Option<&Path>,
) -> Result<PathBuf> {
    let Some(ref persisted) = record.snapshot_store_dir else {
        return ensure_confined_subdir(canon_session_dir, "snapshots");
    };

    if !persisted.is_absolute()
        || persisted
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        bail!(
            "refusing invalid session snapshot store path '{}' (must be absolute with no '..')",
            persisted.display()
        );
    }
    reject_symlink_components(persisted, "session snapshot store")?;

    let expected_local = canon_session_dir.join("snapshots");
    if persisted == &expected_local {
        return ensure_confined_subdir(canon_session_dir, "snapshots");
    }

    let Some(cow_root) = cow_root else {
        bail!(
            "refusing relocated session snapshot store '{}': CoW snapshot cache root is unavailable (HOME unset)",
            persisted.display()
        );
    };
    reject_symlink_components(cow_root, "CoW snapshot cache root")?;

    let expected_leaf = expected_relocated_session_leaf(canon_session_dir);
    let expected_raw = cow_root.join(&expected_leaf);
    let expected_canon = fs::canonicalize(cow_root)
        .ok()
        .map(|canon_root| canon_root.join(&expected_leaf));
    let matches_expected =
        persisted == &expected_raw || expected_canon.as_deref() == Some(persisted.as_path());
    if !matches_expected {
        bail!(
            "refusing tampered session snapshot store '{}': expected '{}' or '{}'",
            persisted.display(),
            expected_local.display(),
            expected_canon.as_ref().unwrap_or(&expected_raw).display()
        );
    }

    // Only create directories AFTER verifying `persisted` matches this session's exact expected path.
    fs::create_dir_all(cow_root)
        .with_context(|| format!("creating CoW snapshot cache root {}", cow_root.display()))?;
    let canon_cow_root = fs::canonicalize(cow_root).with_context(|| {
        format!(
            "canonicalizing CoW snapshot cache root {}",
            cow_root.display()
        )
    })?;
    let expected_final = canon_cow_root.join(&expected_leaf);
    fs::create_dir_all(&expected_final).with_context(|| {
        format!(
            "creating session snapshot store {}",
            expected_final.display()
        )
    })?;
    reject_symlink_components(&expected_final, "session snapshot store")?;
    let canon_persisted = fs::canonicalize(&expected_final).with_context(|| {
        format!(
            "canonicalizing session snapshot store {}",
            expected_final.display()
        )
    })?;
    if canon_persisted != expected_final {
        bail!(
            "refusing session snapshot store '{}' whose canonical path '{}' does not match expected '{}'",
            persisted.display(),
            canon_persisted.display(),
            expected_final.display()
        );
    }
    Ok(canon_persisted)
}

/// Live macOS entrypoint for `xcloom ux session start`.
pub fn run_ux_session_start(opts: &UxSessionStartOptions) -> Result<UxSessionState> {
    if !cfg!(target_os = "macos") {
        bail!("xcloom ux session start requires macOS with CoreSimulator");
    }
    validate_ux_session_dir(&opts.session_dir)?;
    validate_optional_input_path(opts.app.as_deref(), "app")?;
    validate_optional_input_path(opts.dsym.as_deref(), "dsym")?;
    let normalized_display = opts.display;
    let resolved_bundle = match (opts.bundle_id.as_deref(), opts.app.as_deref()) {
        (Some(bid), _) if !bid.trim().is_empty() => validate_bundle_id(bid.trim())?.to_string(),
        (_, Some(app)) => resolve_app_bundle_id(app, None)?,
        _ => bail!("xcloom ux session start requires --bundle-id <BUNDLE_ID> or --app <PATH.app>"),
    };

    // Acquire exclusive session lock and validate any existing `session.json` BEFORE leasing or
    // booting any simulator or installing `--app`.
    let canon_dir = prepare_confined_out_dir(&opts.session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_dir, "assets")?;
    let preferred_snapshot_root = ensure_confined_subdir(&canon_dir, "snapshots")?;
    let _lock = SessionFileLock::acquire(&canon_dir)?;
    validate_session_dir_ready_for_start(&canon_dir)?;

    let mut slim_source = None;
    let (udid, device_name, iphone_duo, owned_record, mut rollback_guard) = match opts
        .udid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => {
            let strict_udid = validate_strict_sim_udid(explicit).with_context(|| {
                format!("invalid --udid '{explicit}' (canonical UUID required)")
            })?;
            let dev = resolve_target_device(strict_udid.as_str(), true)?;
            let duo = dev.is_iphone_duo();
            (dev.udid, dev.name, duo, None, None)
        }
        None => {
            let owner_pid = resolve_session_owner_pid(opts.owner_pid)?;
            let dt = opts.device_type.as_deref().unwrap_or("iPhone");
            let mut req = LeaseRequest::new(dt, Some(owner_pid), opts.ttl_secs.max(120));
            req.runtime_filter = opts.runtime.clone();
            req.min_os = opts.min_os.clone();
            req.slim = !opts.stock;
            let resolved = super::live_backend::explore_slim_plan(opts.app.as_deref(), opts.stock);
            req.slim_plan = resolved.plan;
            slim_source = Some(resolved.source);
            req.wait_secs = opts.wait_secs;
            let lease = lease_simulator_request(&req)?;
            let guard = StartLeaseRollbackGuard::new(
                lease.udid.clone(),
                Caller::Token(lease.token.clone()),
            );
            let dev = resolve_target_device(&lease.udid, true)?;
            let duo = dev.is_iphone_duo();
            (
                lease.udid.clone(),
                lease.device_name.clone(),
                duo,
                Some(lease),
                Some(guard),
            )
        }
    };

    if let Some(app_path) = opts.app.as_deref() {
        crate::sim_install_app(&udid, app_path)?;
    }

    let volume_anchor = sim_volume_anchor_for_app(&udid, &resolved_bundle);
    let cow_fallback_root = default_ux_cow_snapshots_root();
    let cow_ns = format!("session:{}", canon_dir.display());
    let snap_resolution = resolve_cow_snapshot_store_dir(
        &preferred_snapshot_root,
        volume_anchor.as_deref(),
        cow_fallback_root.as_deref(),
        &cow_ns,
    );
    let (snapshot_root, persisted_snap_dir, cow_fallback_note) = if snap_resolution
        .relocated_for_cow
    {
        let prep_relocated = (|| -> Result<PathBuf> {
            reject_symlink_components(
                &snap_resolution.store_dir,
                "relocated session snapshot store",
            )?;
            fs::create_dir_all(&snap_resolution.store_dir).with_context(|| {
                format!(
                    "creating relocated CoW snapshot store {}",
                    snap_resolution.store_dir.display()
                )
            })?;
            fs::canonicalize(&snap_resolution.store_dir).with_context(|| {
                format!(
                    "canonicalizing relocated CoW snapshot store {}",
                    snap_resolution.store_dir.display()
                )
            })
        })();
        match prep_relocated {
                Ok(canon_reloc) => (canon_reloc.clone(), Some(canon_reloc), None),
                Err(err) => (
                    preferred_snapshot_root.clone(),
                    None,
                    Some(format!(
                        "relocated CoW snapshot store '{}' was rejected/unavailable ({err:#}); falling back to '{}' (cross-volume EXDEV copy fallback may occur)",
                        snap_resolution.store_dir.display(),
                        preferred_snapshot_root.display()
                    )),
                ),
            }
    } else {
        let note = (!snap_resolution.same_volume_as_anchor)
            .then_some(snap_resolution.note)
            .flatten();
        (preferred_snapshot_root, None, note)
    };

    struct RelocatedSnapshotRollbackGuard {
        canon_session_dir: PathBuf,
        path: Option<PathBuf>,
    }
    impl Drop for RelocatedSnapshotRollbackGuard {
        fn drop(&mut self) {
            if let Some(ref p) = self.path {
                cleanup_relocated_session_snapshot_store(&self.canon_session_dir, p);
            }
        }
    }
    let mut snap_rollback_guard = RelocatedSnapshotRollbackGuard {
        canon_session_dir: canon_dir.clone(),
        path: persisted_snap_dir.clone(),
    };

    let mut backend = LiveSimExploreBackend::new_for_session(
        udid,
        device_name,
        iphone_duo,
        normalized_display,
        snapshot_root,
    );
    let owned_lease = rollback_guard.is_some();
    let mut state = ux_session_start_locked(
        opts,
        &resolved_bundle,
        &mut backend,
        owned_lease,
        owned_record,
        &canon_dir,
        persisted_snap_dir,
        cow_fallback_note,
    )?;
    snap_rollback_guard.path = None;
    if let Some(ref mut g) = rollback_guard {
        g.disarm();
    }
    state.slim_source = slim_source;
    Ok(state)
}

fn build_live_backend_from_record(
    canon_session_dir: &Path,
    record: &UxSessionRecord,
) -> Result<LiveSimExploreBackend> {
    if !cfg!(target_os = "macos") {
        bail!("xcloom ux session requires macOS with CoreSimulator");
    }
    let dev = resolve_target_device(&record.udid, true)?;
    let duo = dev.is_iphone_duo();
    let snapshot_root = resolve_session_snapshot_store(canon_session_dir, record)?;
    Ok(LiveSimExploreBackend::new_for_session(
        record.udid.clone(),
        record.device_name.clone(),
        duo,
        record.display,
        snapshot_root,
    ))
}

fn verify_and_renew_live_owned_lease(record: &UxSessionRecord) -> Result<()> {
    if !record.owned_lease {
        return Ok(());
    }
    let caller = record.lease_caller()?;
    let _ = renew_lease(&record.udid, Some(record.lease_ttl_secs), &caller)
        .with_context(|| {
            format!(
                "refusing to drive simulator {} for UX session '{}': owned lease expired or was taken over",
                record.udid, record.session_id
            )
        })?;
    Ok(())
}

/// Live macOS entrypoint for `xcloom ux session step`.
pub fn run_ux_session_step(
    session_dir: &Path,
    action: &UxSessionStepAction,
) -> Result<UxSessionStepResult> {
    action.validate()?;
    let canon_dir = resolve_existing_session_dir(session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_dir, "assets")?;
    let _lock = SessionFileLock::acquire(&canon_dir)?;
    let record = load_session_record(&canon_dir)?;
    verify_and_renew_live_owned_lease(&record)?;
    let mut backend = build_live_backend_from_record(&canon_dir, &record)?;
    ux_session_step_locked(&canon_dir, action, &mut backend)
}

/// Live macOS entrypoint for `xcloom ux session checkpoint`.
pub fn run_ux_session_checkpoint(
    session_dir: &Path,
    name: &str,
) -> Result<UxSessionCheckpointResult> {
    validate_ux_checkpoint_name(name)?;
    if name == UX_SESSION_ROOT_SNAPSHOT {
        bail!(
            "checkpoint name '{}' is reserved for the baseline session snapshot and cannot be overwritten",
            UX_SESSION_ROOT_SNAPSHOT
        );
    }
    let canon_dir = resolve_existing_session_dir(session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_dir, "assets")?;
    let _lock = SessionFileLock::acquire(&canon_dir)?;
    let record = load_session_record(&canon_dir)?;
    verify_and_renew_live_owned_lease(&record)?;
    let snaps_dir = resolve_session_snapshot_store(&canon_dir, &record)?;
    let mut backend = build_live_backend_from_record(&canon_dir, &record)?;
    ux_session_checkpoint_locked(&canon_dir, &snaps_dir, name, &mut backend)
}

/// Live macOS entrypoint for `xcloom ux session backtrack`.
pub fn run_ux_session_backtrack(
    session_dir: &Path,
    snapshot_name: Option<&str>,
) -> Result<UxSessionBacktrackResult> {
    let target_name = snapshot_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(UX_SESSION_ROOT_SNAPSHOT);
    validate_ux_checkpoint_name(target_name)?;
    let canon_dir = resolve_existing_session_dir(session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_dir, "assets")?;
    let _lock = SessionFileLock::acquire(&canon_dir)?;
    let record = load_session_record(&canon_dir)?;
    verify_and_renew_live_owned_lease(&record)?;
    let mut backend = build_live_backend_from_record(&canon_dir, &record)?;
    ux_session_backtrack_locked(&canon_dir, target_name, &mut backend)
}

/// Pure read-only entrypoint for `xcloom ux session status`.
pub fn run_ux_session_status(session_dir: &Path) -> Result<UxSessionStatusResult> {
    ux_session_status(session_dir)
}

/// Live macOS entrypoint for `xcloom ux session stop`. Holds ONE exclusive `SessionFileLock` across
/// load, best-effort restore/terminate, identity-verified owned-lease release, and atomic persistence.
pub fn run_ux_session_stop(session_dir: &Path, restore_root: bool) -> Result<UxSessionStopResult> {
    let canon_dir = resolve_existing_session_dir(session_dir)?;
    let _lock = SessionFileLock::acquire(&canon_dir)?;
    let record = load_session_record(&canon_dir)?;

    let mut backend_opt = if record.active {
        // Verify owned lease identity BEFORE interacting with the simulator (never restore/terminate
        // on a simulator another agent now owns!).
        let lease_ok = !record.owned_lease
            || verify_and_renew_owned_lease_in_dir(&lease_dir(), &record, now_epoch_secs()).is_ok();
        if lease_ok {
            build_live_backend_from_record(&canon_dir, &record).ok()
        } else {
            None
        }
    } else {
        None
    };

    // RAII fallback guard so even if `load_session_graph` or `persist_session_and_graph` fails
    // before the normal teardown step runs, our identity-verified owned lease is still released.
    let mut stop_lease_guard = if record.owned_lease && !record.released_and_shut_down {
        record
            .lease_caller()
            .ok()
            .map(|c| StartLeaseRollbackGuard::new(record.udid.clone(), c))
    } else {
        None
    };

    let mut releaser = |rec: &UxSessionRecord| -> (bool, Option<String>) {
        if let Some(ref mut g) = stop_lease_guard {
            g.disarm();
        }
        release_owned_lease_for_record_with(&mut crate::lease::SystemSimHost, &lease_dir(), rec)
    };

    ux_session_stop_locked(
        &canon_dir,
        backend_opt.as_mut(),
        restore_root,
        &mut releaser,
    )
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
