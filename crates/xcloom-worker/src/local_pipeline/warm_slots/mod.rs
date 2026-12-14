//! Fixed-path warm build slots for multi-worktree local `xcodebuild` runs.
//!
//! Several git worktrees of one repository share a bounded pool of fixed-path slots under
//! `<cache_dir>/warm-slots/<repo_key>/slot-<0..N-1>/`, each pairing a mirrored `src/` checkout
//! with a persistent `DerivedData/` directory bound to that fixed path. Content-diff syncing
//! (accelerated by a per-slot metadata manifest) leaves unchanged files untouched (preserving
//! their `mtime` and inode for Xcode/llbuild) while bumping the `mtime` of changed files so
//! checkouts of older commits always trigger recompilation.

mod eligibility;
mod git;
mod pool;
mod products;
mod sync;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(test)]
use eligibility::check_warm_slot_eligibility_with_platform;
pub use eligibility::{absolutize_xcodebuild_paths, check_warm_slot_eligibility};
pub(crate) use git::resolve_git_toplevel_and_common_dir;
pub use git::{read_git_head, repo_key_for_worktree, resolve_git_dir, sync_slot_local_gitdir};
pub use pool::{
    acquire_warm_slot, clean_warm_slot_pool, list_warm_slot_pool_status, WarmSlotLease,
};
#[cfg(test)]
pub use products::rewrite_slot_path_in_line;
pub use products::{materialize_slot_products, sync_package_resolved_back, SlotPathRewriter};
pub use sync::sync_worktree_to_slot;

/// Enable or disable fixed-path warm build slots (`0`/`off`/`false`/`no` disables; default enabled on macOS).
pub const ENV_WARM_SLOTS: &str = "XCLOOM_WARM_SLOTS";
/// Maximum number of warm build slots per repository family (default `3`, clamped to `1..=16`).
pub const ENV_WARM_SLOTS_MAX: &str = "XCLOOM_WARM_SLOTS_MAX";
/// Maximum seconds to wait when all warm build slots are busy before falling back in-place (default `15`).
pub const ENV_WARM_SLOTS_WAIT_SECS: &str = "XCLOOM_WARM_SLOTS_WAIT_SECS";

pub const DEFAULT_WARM_SLOTS_MAX: usize = 3;
pub const MIN_WARM_SLOTS_MAX: usize = 1;
pub const MAX_WARM_SLOTS_MAX: usize = 16;
pub const DEFAULT_WARM_SLOTS_WAIT_SECS: u64 = 15;

/// Directory/file names skipped consistently across eligibility scan, worktree sync, and pruning.
/// Note: `xcuserdata` is intentionally NOT skipped as a whole so user-local `.xcscheme` files
/// under `xcuserdata/*/xcschemes` stay available; volatile Xcode UI/debugger state inside it
/// (`xcdebugger`, `*.xcuserstate`) is skipped instead.
const SKIP_ENTRY_NAMES: &[&str] = &[
    ".git",
    "DerivedData",
    ".xcloom",
    ".DS_Store",
    ".build",
    "SourcePackages",
    ".xcloom-gen-stamp",
    "xcdebugger",
];

pub(super) static TEMP_SYNC_SEQ: AtomicU64 = AtomicU64::new(1);

/// Resolved warm build slots configuration.
#[derive(Debug, Clone)]
pub struct WarmSlotConfig {
    pub enabled: bool,
    pub max_slots: usize,
    pub wait_timeout: Duration,
}

impl Default for WarmSlotConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_slots: DEFAULT_WARM_SLOTS_MAX,
            wait_timeout: Duration::from_secs(DEFAULT_WARM_SLOTS_WAIT_SECS),
        }
    }
}

impl WarmSlotConfig {
    /// Resolve configuration from CLI flag + environment lookup (injectable for tests).
    pub fn from_lookup(no_warm_slots: bool, get: impl Fn(&str) -> Option<String>) -> Self {
        let env_enabled = !matches!(
            get(ENV_WARM_SLOTS)
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref(),
            Some("0" | "off" | "no" | "false" | "disable" | "disabled")
        );
        let max_slots = get(ENV_WARM_SLOTS_MAX)
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_WARM_SLOTS_MAX)
            .clamp(MIN_WARM_SLOTS_MAX, MAX_WARM_SLOTS_MAX);
        let wait_secs = get(ENV_WARM_SLOTS_WAIT_SECS)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_WARM_SLOTS_WAIT_SECS);
        Self {
            enabled: !no_warm_slots && env_enabled,
            max_slots,
            wait_timeout: Duration::from_secs(wait_secs),
        }
    }

    pub fn from_process_env(no_warm_slots: bool) -> Self {
        Self::from_lookup(no_warm_slots, |k| std::env::var(k).ok())
    }
}

/// JSON metadata stored inside `slot.lock`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarmSlotMetadata {
    pub pid: u32,
    pub worktree_path: String,
    pub git_head: String,
    pub last_used_unix_s: u64,
}

/// Statistics returned by [`sync_worktree_to_slot`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WarmSlotSyncStats {
    pub synced_files: usize,
    pub unchanged_files: usize,
    pub removed_files: usize,
    pub sync_ms: f64,
}

/// Report emitted in the local `xcodebuild` build JSON as `"warm_slot"`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WarmSlotReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_files: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unchanged_files: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_files: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affinity_hit: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

impl WarmSlotReport {
    pub fn skipped(reason: impl Into<String>) -> Self {
        Self {
            skipped_reason: Some(reason.into()),
            ..Default::default()
        }
    }

    pub fn active(slot_index: usize, affinity_hit: bool, stats: &WarmSlotSyncStats) -> Self {
        Self {
            slot_index: Some(slot_index),
            synced_files: Some(stats.synced_files),
            unchanged_files: Some(stats.unchanged_files),
            removed_files: Some(stats.removed_files),
            sync_ms: Some(stats.sync_ms),
            affinity_hit: Some(affinity_hit),
            skipped_reason: None,
        }
    }
}

/// Eligibility verdict for using a warm build slot on a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarmSlotEligibility {
    Eligible,
    Bypass(String),
}

/// Parameters for [`prepare_warm_slot`].
#[derive(Debug, Clone)]
pub struct WarmSlotRequest {
    pub caller_repo: PathBuf,
    pub cache_dir: PathBuf,
    pub workspace_root: Option<PathBuf>,
    pub no_warm_slots: bool,
    pub untrusted_pr: bool,
    pub derived_data_override: bool,
    pub quiet: bool,
}

/// Outcome of preparing warm build slots for one `xcodebuild` run.
pub enum WarmSlotPreparation {
    Active {
        lease: WarmSlotLease,
        report: WarmSlotReport,
    },
    Skipped(WarmSlotReport),
}

/// Status snapshot of one warm build slot (`xcloom xcodebuild --status`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarmSlotStatusEntry {
    pub slot_index: usize,
    pub slot_dir: PathBuf,
    pub locked: bool,
    pub warm: bool,
    pub pid: u32,
    pub worktree_path: String,
    pub git_head: String,
    pub last_used_unix_s: u64,
    pub derived_data_bytes: u64,
}

/// Result of cleaning a repository's warm slot pool (`xcloom clean` / `xcloom xcodebuild --clean`).
#[derive(Debug, Clone, Default)]
pub struct WarmSlotCleanOutcome {
    pub removed: Vec<(PathBuf, u64)>,
    pub skipped_notes: Vec<String>,
}

/// Root directory under `<cache_dir>` containing all per-repository warm slot pools.
pub fn warm_slots_root(cache_dir: &Path) -> PathBuf {
    cache_dir.join("warm-slots")
}

pub(super) fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn should_skip_name(name: &str) -> bool {
    SKIP_ENTRY_NAMES.contains(&name) || name.ends_with(".xcuserstate")
}

/// High-level entry point called from `run_local_xcodebuild_branch`: checks eligibility, acquires
/// an affinity-ranked warm slot, and syncs `caller_repo` into `slot/src`.
pub fn prepare_warm_slot(req: &WarmSlotRequest) -> WarmSlotPreparation {
    let cfg = WarmSlotConfig::from_process_env(req.no_warm_slots);
    match check_warm_slot_eligibility(
        &req.caller_repo,
        &req.cache_dir,
        req.workspace_root.as_deref(),
        &cfg,
        req.untrusted_pr,
        req.derived_data_override,
    ) {
        WarmSlotEligibility::Bypass(reason) => {
            WarmSlotPreparation::Skipped(WarmSlotReport::skipped(reason))
        }
        WarmSlotEligibility::Eligible => {
            let repo_key = repo_key_for_worktree(&req.caller_repo);
            let pool_dir = warm_slots_root(&req.cache_dir).join(&repo_key);
            let git_head = read_git_head(&req.caller_repo);
            match acquire_warm_slot(&pool_dir, &req.caller_repo, &git_head, &cfg, req.quiet) {
                Ok(Some(lease)) => match sync_worktree_to_slot(&req.caller_repo, lease.src_dir()) {
                    Ok(stats) => {
                        let report = WarmSlotReport::active(
                            lease.slot_index(),
                            lease.affinity_hit(),
                            &stats,
                        );
                        WarmSlotPreparation::Active { lease, report }
                    }
                    Err(err) => {
                        if !req.quiet {
                            eprintln!(
                                "xcloom (local): warm build slot sync bypassed ({err}); building in-place"
                            );
                        }
                        WarmSlotPreparation::Skipped(WarmSlotReport::skipped(format!(
                            "sync failed: {err}"
                        )))
                    }
                },
                Ok(None) => WarmSlotPreparation::Skipped(WarmSlotReport::skipped(
                    "all warm build slots busy (wait timeout elapsed)".to_string(),
                )),
                Err(err) => WarmSlotPreparation::Skipped(WarmSlotReport::skipped(format!(
                    "slot acquisition failed: {err}"
                ))),
            }
        }
    }
}
