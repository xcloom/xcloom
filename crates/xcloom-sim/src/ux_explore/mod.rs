//! APFS CoW state-tree UX explorer (`xcloom ux explore`, Automatic UX Testing System Pass 2).
//!
//! Deterministically explores an iOS Simulator app's interactive controls using BFS/DFS with:
//! - Normalized accessibility-tree state fingerprinting (tracking control values & enabled states
//!   while ignoring system scrollbars and ticking timestamps)
//! - APFS `clonefile(2)` + binary-plist `defaults export/import` checkpoints (`SimSnapshotStore`)
//!   with zero double-side-effect replay
//! - Honest App Group reporting via [`crate::runtime_launch::read_sim_app_group_entitlements`] (`shared_not_isolated`)
//! - Destructive, billing, and system TCC permission prompt guards (`--deny-pattern` / `--allow-pattern`)
//! - Automatic UX audits per node and edge (`audit.rs`) and honest failure recording
//! - Optional multi-trait variant rechecks (`--check-variants dark,ax-xxxl,duo-unfolded`)
//! - Structured `<out>/ux-graph.json` + node and edge PNG artifacts for Pass 3 Trace Viewer.

use crate::display::SimDisplayTarget;
pub mod audit;
pub mod live_backend;
pub mod report;
mod report_assets;
mod runner;
pub mod session;

pub use audit::{
    audit_ux_tree, audit_ux_tree_with_occlusion, ax_application_name, classify_action_safety,
    compute_state_fingerprint, compute_state_fingerprint_with_occlusion,
    extract_actionable_candidates, extract_actionable_candidates_with_occlusion,
    is_system_scroll_bar, normalize_dynamic_text, screen_has_system_permission_prompt,
    ux_pattern_matches, validate_explore_budgets, ActionSafety, UxActionCandidate,
    UxBackendTapReceipt, UxBudgetStatus, UxCowStats, UxExploreEdge, UxExploreGraph,
    UxExploreOptions, UxExploreStrategy, UxExploreSummary, UxFeelProbeStatus, UxFinding,
    UxForegroundStatus, UxReplayStep, UxSharedStateIsolation, UxSkippedAction, UxStateNode,
    UxVariantCheck, UxVariantKind, DEFAULT_DESTRUCTIVE_PATTERNS, UX_DEAD_TAP_MAX_MISMATCH_PCT,
    UX_DUO_CREASE_WIDTH_PT, UX_MAX_VARIANT_NODES, UX_MIN_HIG_TAP_TARGET_PT,
};
pub use live_backend::{run_ux_explore, run_ux_explore_with_cancel, LiveSimExploreBackend};
pub use report::{
    escape_html, generate_ux_report, scrub_foreign_host_paths, serialize_json_for_html_script,
    validate_ux_report_output_path, validate_ux_repro_pack_path, verify_ux_repro_pack,
    verify_ux_repro_pack_result, UxReportOptions, UxReportResult, UxReproPackEntry,
    UxReproPackManifest, UxVerifyPackResult, MAX_REPRO_PACK_COMPRESSED_BYTES,
    MAX_REPRO_PACK_UNCOMPRESSED_BYTES, UX_REPORT_SCHEMA_VERSION, UX_REPRO_PACK_FORMAT,
};
pub use runner::run_ux_explore_with_backend_and_cancel;
pub use session::{
    run_ux_session_backtrack, run_ux_session_checkpoint, run_ux_session_start,
    run_ux_session_status, run_ux_session_step, run_ux_session_stop, ux_session_backtrack,
    ux_session_checkpoint, ux_session_start, ux_session_status, ux_session_step, ux_session_stop,
    validate_ux_checkpoint_name, validate_ux_session_dir, UxSessionBacktrackEvent,
    UxSessionBacktrackResult, UxSessionCheckpointMeta, UxSessionCheckpointResult,
    UxSessionElementBrief, UxSessionRecord, UxSessionStartOptions, UxSessionState,
    UxSessionStatusResult, UxSessionStepAction, UxSessionStepResult, UxSessionStopResult,
    UxSessionTreeSummary, UX_SESSION_ROOT_SNAPSHOT, UX_SESSION_SCHEMA_VERSION,
};

use crate::runtime_launch::AppGroupsInspection;
use crate::telemetry::SymbolicatedCrashSummary;
use crate::tree::UiTreeSnapshot;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

/// Receipt returned by saving an APFS CoW app-state snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UxSnapshotSaveReceipt {
    pub clonefile_used: bool,
    pub files_copied: usize,
    pub container_bytes: u64,
}

/// Abstract simulator driver backend so `run_ux_explore_with_backend` and interactive UX sessions
/// are 100% unit-testable without booting real simulators or sleeping.
pub trait UxExploreBackend {
    fn udid(&self) -> &str;
    fn device_name(&self) -> &str;
    fn is_iphone_duo(&self) -> bool;
    /// `true` on live simulator backends where blank/uniform root screenshots must fail closed.
    fn requires_non_blank_screenshots(&self) -> bool {
        false
    }
    fn read_app_groups(&self, bundle_id: &str) -> AppGroupsInspection;
    /// Relaunch used for restores mid-exploration; must stay cheap.
    fn launch_app(&mut self, bundle_id: &str, launch_args: &[String]) -> Result<()>;
    /// First launch that produces root n0. Live backends verify ready, non-blank app UI here;
    /// the default just calls [`UxExploreBackend::launch_app`].
    fn launch_root_app(&mut self, bundle_id: &str, launch_args: &[String]) -> Result<()> {
        self.launch_app(bundle_id, launch_args)
    }
    fn capture_tree(&mut self, display: Option<SimDisplayTarget>) -> Result<UiTreeSnapshot>;
    fn capture_tree_with_occlusion(
        &mut self,
        display: Option<SimDisplayTarget>,
    ) -> Result<(UiTreeSnapshot, Option<crate::occlusion::OcclusionScan>)> {
        Ok((self.capture_tree(display)?, None))
    }
    fn capture_screenshot(&mut self, display: Option<SimDisplayTarget>) -> Result<Vec<u8>>;
    fn tap_element(
        &mut self,
        selector: &str,
        fallback_point: (f64, f64),
        display: Option<SimDisplayTarget>,
        settle_ms: u64,
    ) -> Result<UxBackendTapReceipt>;
    fn swipe(
        &mut self,
        direction: &str,
        distance: f64,
        display: Option<SimDisplayTarget>,
        settle_ms: u64,
    ) -> Result<UxBackendTapReceipt> {
        let _ = (direction, distance, display, settle_ms);
        bail!("swipe is not supported by this UX backend")
    }
    fn type_text(
        &mut self,
        target: Option<&str>,
        text: &str,
        display: Option<SimDisplayTarget>,
        settle_ms: u64,
    ) -> Result<UxBackendTapReceipt> {
        let _ = (target, text, display, settle_ms);
        bail!("type_text is not supported by this UX backend")
    }
    fn terminate_app(&mut self, bundle_id: &str) -> Result<()> {
        let _ = bundle_id;
        Ok(())
    }
    fn save_cow_snapshot(&mut self, name: &str, bundle_id: &str) -> Result<bool>;
    fn save_cow_snapshot_info(
        &mut self,
        name: &str,
        bundle_id: &str,
    ) -> Result<UxSnapshotSaveReceipt> {
        let clonefile_used = self.save_cow_snapshot(name, bundle_id)?;
        Ok(UxSnapshotSaveReceipt {
            clonefile_used,
            files_copied: 0,
            container_bytes: 0,
        })
    }
    fn restore_cow_snapshot(&mut self, name: &str, bundle_id: &str) -> Result<Vec<String>>;
    fn foreground_app_status(&mut self, bundle_id: &str) -> UxForegroundStatus {
        let _ = bundle_id;
        UxForegroundStatus::RunningTarget
    }
    fn wait_for_crash_flush(&mut self) {}
    fn recent_crashes(
        &mut self,
        bundle_id: &str,
        dsym: Option<&Path>,
    ) -> Result<Vec<SymbolicatedCrashSummary>>;
    fn recent_error_logs(&mut self, bundle_id: &str, window_secs: u64) -> Result<Vec<String>>;
    fn apply_variant(&mut self, variant: UxVariantKind) -> Result<Option<SimDisplayTarget>>;
    fn restore_baseline_ui(&mut self) -> Result<()>;
}

pub(crate) fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

/// Core deterministic APFS CoW state-tree explorer driven by any [`UxExploreBackend`].
pub fn run_ux_explore_with_backend<B: UxExploreBackend>(
    backend: &mut B,
    bundle_id: &str,
    opts: &UxExploreOptions,
    leased_by_explore: bool,
) -> Result<UxExploreGraph> {
    run_ux_explore_with_backend_and_cancel(backend, bundle_id, opts, leased_by_explore, None)
}

#[cfg(test)]
#[path = "../ux_explore_tests.rs"]
mod tests;
