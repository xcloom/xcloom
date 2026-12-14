//! Deterministic UX audit rules, fingerprinting, safety guards, and data types for
//! `xcloom ux explore`.

use crate::boot::SimDisplayTarget;
use crate::occlusion::OcclusionScan;
use crate::telemetry::{SymbolicatedCrashSummary, TreeDiffSummary};
use crate::tree::{is_sane_ax_frame, UiElementNode, UiTreeSnapshot};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

/// Minimum Apple HIG hit-target size in points.
pub const UX_MIN_HIG_TAP_TARGET_PT: f64 = 44.0;

/// Configured iPhone Duo fold crease width in points (matches `xcloom-canvas` layout auditor).
pub const UX_DUO_CREASE_WIDTH_PT: f64 = 24.0;

/// Visual pixel mismatch threshold below which an unchanged tree + unchanged screen counts as `DEAD_TAP`.
pub const UX_DEAD_TAP_MAX_MISMATCH_PCT: f64 = 0.08;

/// Maximum unique nodes re-checked under `--check-variants`.
pub const UX_MAX_VARIANT_NODES: usize = 6;

/// Minimum Jaccard overlap of interactive controls on a screen to accept a restored screen whose
/// dynamic non-interactive copy (e.g., live relative-time counters) drifted slightly on relaunch.
pub const UX_RESTORE_INTERACTIVE_JACCARD_MIN: f64 = 0.70;

/// Built-in destructive, billing, and system-permission labels skipped by default unless explicitly allowed.
pub const DEFAULT_DESTRUCTIVE_PATTERNS: &[&str] = &[
    // English destructive / billing / account
    "delete",
    "remove",
    "erase",
    "reset all",
    "wipe",
    "destroy",
    "clear all",
    "buy",
    "subscribe",
    "purchase",
    "pay",
    "checkout",
    "upgrade",
    "restore purchases",
    "log out",
    "logout",
    "sign out",
    "signout",
    "deactivate",
    "close account",
    "revoke",
    "uninstall",
    // SF Symbol / icon names for destructive controls
    "trash",
    "xmark.bin",
    // System TCC / tracking permission dialogs (mutates state outside app data container)
    "don't allow",
    "allow while using",
    "allow once",
    "ask app not to track",
    // Simplified Chinese
    "删除",
    "移除",
    "清除全部",
    "重置",
    "购买",
    "订阅",
    "支付",
    "退出登录",
    "注销",
    "不允许",
    "仅使用期间允许",
    // German / Japanese / French / Spanish
    "löschen",
    "entfernen",
    "abmelden",
    "kaufen",
    "削除",
    "購入",
    "退会",
    "ログアウト",
    "supprimer",
    "eliminar",
];

/// Phrases indicating a system TCC / privacy permission prompt is currently presented on screen.
const TCC_PROMPT_INDICATORS: &[&str] = &[
    "don't allow",
    "allow while using",
    "allow once",
    "ask app not to track",
    "would like to send you notifications",
    "would like to access",
    "不允许",
    "仅使用期间允许",
    "想给您发送通知",
    "想访问您的",
    "許可しない",
    "nicht erlauben",
    "ne pas autoriser",
    "no permitir",
];

/// Approval button labels blocked ONLY when a system TCC permission prompt is visible on screen,
/// preventing explorer taps from permanently mutating simulator-wide TCC state outside CoW.
const TCC_PROMPT_APPROVAL_LABELS: &[&str] = &[
    "allow",
    "ok",
    "allow full access",
    "allow notifications",
    "allow tracking",
    "continue",
    "允许",
    "好",
    "好的",
    "許可",
    "erlauben",
    "autoriser",
    "permitir",
];

/// Exploration traversal order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UxExploreStrategy {
    #[default]
    Bfs,
    Dfs,
}

impl UxExploreStrategy {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bfs" => Ok(Self::Bfs),
            "dfs" => Ok(Self::Dfs),
            other => bail!("invalid exploration strategy '{other}' (expected bfs or dfs)"),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Bfs => "bfs",
            Self::Dfs => "dfs",
        }
    }
}

/// Supported multi-trait variant rechecks on discovered unique nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UxVariantKind {
    Light,
    Dark,
    AxXxxl,
    DuoUnfolded,
}

impl UxVariantKind {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "light" => Ok(Self::Light),
            "dark" => Ok(Self::Dark),
            "ax-xxxl" | "ax_xxxl" | "xxxl" | "accessibility-extra-extra-extra-large" => {
                Ok(Self::AxXxxl)
            }
            "duo-unfolded" | "duo_unfolded" | "unfolded" | "duo" => Ok(Self::DuoUnfolded),
            other => {
                bail!("invalid variant '{other}' (expected light, dark, ax-xxxl, or duo-unfolded)")
            }
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
            Self::AxXxxl => "ax-xxxl",
            Self::DuoUnfolded => "duo-unfolded",
        }
    }
}

/// Validate exploration budgets and display option BEFORE acquiring or booting any simulator.
pub fn validate_explore_budgets(opts: &UxExploreOptions) -> Result<Option<SimDisplayTarget>> {
    if opts.max_depth == 0 {
        bail!("max_depth must be >= 1 (got 0)");
    }
    if opts.max_nodes == 0 {
        bail!("max_nodes must be >= 1 (got 0)");
    }
    if opts.max_edges == 0 {
        bail!("max_edges must be >= 1 (got 0)");
    }
    if opts.max_seconds == 0 {
        bail!("max_seconds must be >= 1 (got 0)");
    }
    Ok(opts.display)
}

/// Configuration for `xcloom ux explore`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxExploreOptions {
    pub udid: Option<String>,
    pub app: Option<PathBuf>,
    pub bundle_id: Option<String>,
    pub device_type: Option<String>,
    pub runtime: Option<String>,
    pub min_os: Option<String>,
    pub stock: bool,
    pub out_dir: PathBuf,
    pub strategy: UxExploreStrategy,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_edges: usize,
    pub max_seconds: u64,
    pub deny_patterns: Vec<String>,
    pub allow_patterns: Vec<String>,
    pub check_variants: Vec<UxVariantKind>,
    pub display: Option<SimDisplayTarget>,
    pub launch_args: Vec<String>,
    pub dsym: Option<PathBuf>,
    pub use_cow_snapshots: bool,
    pub keep_snapshots: bool,
    pub settle_ms: u64,
    pub wait_secs: u64,
    pub ttl_secs: u64,
    pub fail_on_error: bool,
}

impl Default for UxExploreOptions {
    fn default() -> Self {
        Self {
            udid: None,
            app: None,
            bundle_id: None,
            device_type: None,
            runtime: None,
            min_os: None,
            stock: false,
            out_dir: PathBuf::from("./ux-explore"),
            strategy: UxExploreStrategy::Bfs,
            max_depth: 3,
            max_nodes: 24,
            max_edges: 64,
            max_seconds: 120,
            deny_patterns: Vec::new(),
            allow_patterns: Vec::new(),
            check_variants: Vec::new(),
            display: None,
            launch_args: Vec::new(),
            dsym: None,
            use_cow_snapshots: true,
            keep_snapshots: false,
            settle_ms: 1500,
            wait_secs: 60,
            ttl_secs: 900,
            fail_on_error: true,
        }
    }
}

/// Result of checking whether the target app is currently active in the simulator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UxForegroundStatus {
    RunningTarget,
    RunningOther(String),
    NotRunning,
    Unavailable(String),
}

/// Interactive UI element selected as a candidate transition edge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UxActionCandidate {
    pub selector: String,
    pub ref_id: String,
    pub role: String,
    pub identifier: String,
    pub label: String,
    pub tap_x: f64,
    pub tap_y: f64,
    pub width: f64,
    pub height: f64,
}

/// Interactive element intentionally skipped during exploration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxSkippedAction {
    pub ref_id: String,
    pub role: String,
    pub label: String,
    pub identifier: String,
    pub reason: String,
}

/// Safety classification for an interactive control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionSafety {
    Allowed,
    Skipped { reason: String },
}

/// Automated UX finding detected on a state node, edge, or variant recheck.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UxFinding {
    pub code: String,
    /// `"error"`, `"warning"`, or `"info"`.
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<[f64; 4]>,
    pub message: String,
    pub suggestion: String,
}

/// One replay step from a snapshot checkpoint or root to reach a state node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UxReplayStep {
    pub selector: String,
    pub label: String,
    pub tap_x: f64,
    pub tap_y: f64,
}

/// Outcome of a multi-trait variant check on one discovered state node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxVariantCheck {
    pub variant: String,
    pub skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_rel: Option<String>,
    pub element_count: usize,
    pub findings: Vec<UxFinding>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Unique discovered screen state node in [`UxExploreGraph`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxStateNode {
    pub id: String,
    pub fingerprint: String,
    pub title: String,
    pub depth: usize,
    pub viewport_width: f64,
    pub viewport_height: f64,
    pub element_count: usize,
    pub interactive_count: usize,
    pub screenshot_rel: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cow_snapshot: Option<String>,
    pub path_from_root: Vec<UxReplayStep>,
    /// True when reaching this node involved non-tap steps (swipe/type/back/relaunch) so tap-only
    /// E2E replay exporters skip emitting an incomplete tap-only YAML file.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_non_tap_ancestry: bool,
    pub skipped_actions: Vec<UxSkippedAction>,
    pub findings: Vec<UxFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variant_checks: Vec<UxVariantCheck>,
    /// In-memory set of interactive control signatures for resilient screen identity verification
    /// when a live app has ticking dynamic copy on relaunch.
    #[serde(skip)]
    pub(crate) interactive_signatures: BTreeSet<String>,
}

/// One explored transition edge between two states.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxExploreEdge {
    pub id: String,
    /// `"ok"`, `"crashed"`, `"app_escaped"`, `"restore_failed"`, `"replay_diverged"`,
    /// `"tap_failed"`, or `"capture_failed"`.
    pub status: String,
    pub from_node: String,
    pub to_node: String,
    pub is_loop_edge: bool,
    pub action: String,
    pub target_selector: String,
    pub target_role: String,
    pub target_label: String,
    pub tap_point: [f64; 2],
    pub driver: String,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visual_mismatch_pct: Option<f64>,
    pub dead_tap: bool,
    pub before_screenshot_rel: String,
    pub after_screenshot_rel: String,
    pub tree_diff: TreeDiffSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oslog_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crashes: Vec<SymbolicatedCrashSummary>,
    pub findings: Vec<UxFinding>,
}

/// Honest status of runtime feel probe telemetry during exploration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxFeelProbeStatus {
    pub status: String,
    pub reason: String,
}

/// Honest reporting of shared App Groups not isolated by single-container CoW snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxSharedStateIsolation {
    pub status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// APFS CoW state checkpointing telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxCowStats {
    pub enabled: bool,
    pub snapshots_saved: usize,
    pub snapshot_failures: usize,
    pub restores_performed: usize,
    pub clonefile_used: bool,
    pub replay_steps_executed: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Budget configuration and termination reason recorded in [`UxExploreGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxBudgetStatus {
    pub strategy: String,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_edges: usize,
    pub max_seconds: u64,
    pub stop_reason: String,
}

/// Aggregate counters summarizing an exploration run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxExploreSummary {
    pub nodes_discovered: usize,
    pub edges_explored: usize,
    pub failed_edges: usize,
    pub restore_failures: usize,
    pub replay_divergences: usize,
    pub capture_failures: usize,
    pub variant_failures: usize,
    pub loop_edges: usize,
    pub dead_taps: usize,
    pub crashes: usize,
    pub oslog_error_edges: usize,
    pub layout_warnings: usize,
    pub layout_errors: usize,
    pub skipped_destructive: usize,
    pub total_findings: usize,
    pub error_findings: usize,
    pub warning_findings: usize,
    pub variant_checks_run: usize,
}

/// Complete persisted exploration graph (`<out>/ux-graph.json`) and CLI/MCP return payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxExploreGraph {
    pub schema_version: u32,
    pub ok: bool,
    pub passed: bool,
    /// `"pass"`, `"fail"`, or `"unverified"`.
    pub verdict: String,
    pub generated_at_unix: u64,
    pub udid: String,
    pub device_name: String,
    pub bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_path: Option<PathBuf>,
    pub out_dir: PathBuf,
    pub graph_path: PathBuf,
    pub leased_by_explore: bool,
    pub released_and_shut_down: bool,
    /// Where the slim plan of the simulator explore leased came from; absent without a lease.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_source: Option<crate::boot::SlimPlanSource>,
    pub elapsed_ms: u64,
    pub budget: UxBudgetStatus,
    pub cow_stats: UxCowStats,
    pub shared_not_isolated: UxSharedStateIsolation,
    pub feel_probe: UxFeelProbeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant_nodes_capped_at: Option<usize>,
    pub summary: UxExploreSummary,
    pub nodes: Vec<UxStateNode>,
    pub edges: Vec<UxExploreEdge>,
    pub findings: Vec<UxFinding>,
}

/// Receipt returned by a single backend tap operation.
#[derive(Debug, Clone)]
pub struct UxBackendTapReceipt {
    pub driver: String,
    pub settled_ms: Option<u64>,
    pub elapsed_ms: u64,
}

/// Returns `true` for VoiceOver/UIKit system scroll indicators exposed as `Slider` / `ScrollBar`
/// controls (e.g. `"Vertical scroll bar, 2 pages"`, `"垂直滚动条"`, `"縦スクロールバー"`).
pub fn is_system_scroll_bar(el: &UiElementNode) -> bool {
    if el.role == "ScrollBar" {
        return true;
    }
    let low = el.label.trim().to_ascii_lowercase();
    low.starts_with("vertical scroll bar")
        || low.starts_with("horizontal scroll bar")
        || low.contains("滚动条")
        || low.contains("スクロールバー")
        || low.contains("bildlaufleiste")
        || low.contains("barre de défilement")
}

/// Extract the frontmost `Application` accessibility root name (e.g. `"Scamp"`, `"Safari"`,
/// `"Settings"`, `"SpringBoard"`), if exposed by the accessibility tree.
pub fn ax_application_name(tree: &UiTreeSnapshot) -> Option<String> {
    tree.elements
        .iter()
        .find(|el| el.role == "Application" && !el.label.trim().is_empty())
        .map(|el| el.label.trim().to_string())
}

/// Returns `true` when the accessibility tree appears to show an iOS system TCC/privacy alert.
pub fn screen_has_system_permission_prompt(tree: &UiTreeSnapshot) -> bool {
    tree.elements.iter().any(|el| {
        let low = el.label.trim().to_ascii_lowercase();
        TCC_PROMPT_INDICATORS.iter().any(|ind| low.contains(ind))
    })
}

/// Normalize dynamic tokens (timestamps, counts, currency, UUID-like hex) to `#` so recurring
/// screens with ticking clocks or counters collapse to one stable fingerprint.
pub fn normalize_dynamic_text(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut in_num = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_digit() {
            if !in_num {
                out.push('#');
                in_num = true;
            }
        } else if in_num && matches!(ch, ':' | '.' | ',' | '/' | '-' | '%') {
            continue;
        } else {
            in_num = false;
            out.push(ch.to_ascii_lowercase());
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_occluded(el: &UiElementNode, occlusion: Option<&OcclusionScan>) -> bool {
    occlusion.is_some_and(|scan| scan.covered_by(&el.ref_id).is_some())
}

/// Extract structural signatures of interactive non-scrollbar controls visible on a screen,
/// used to verify screen identity after restore without breaking on ticking relative timestamps.
/// Intentionally depends only on the accessibility tree (not live hit-test occlusion probes) so
/// restore matching remains deterministic across intermittent hit-test flakiness.
pub(crate) fn compute_interactive_signature_set_with_occlusion(
    tree: &UiTreeSnapshot,
    _occlusion: Option<&OcclusionScan>,
) -> BTreeSet<String> {
    let vw = tree.viewport_width.max(1.0);
    let vh = tree.viewport_height.max(1.0);
    let mut out = BTreeSet::new();
    for el in &tree.elements {
        if is_system_scroll_bar(el) || !el.is_interactive_control() {
            continue;
        }
        if !is_sane_ax_frame(el.x, el.y, el.width, el.height) {
            continue;
        }
        let visible =
            el.x + el.width > -4.0 && el.x < vw + 4.0 && el.y + el.height > -4.0 && el.y < vh + 4.0;
        if !visible {
            continue;
        }
        out.insert(format!(
            "{}|{}|{}|{}",
            el.role,
            normalize_dynamic_text(&el.identifier),
            normalize_dynamic_text(&el.label),
            el.enabled
        ));
    }
    out
}

/// Verify whether a restored/replayed screen still represents `target_node`:
/// exact fingerprint match ALWAYS passes; otherwise, require `>= 70%` Jaccard
/// overlap of visible interactive controls so live ticking copy passes while true screen
/// divergence fails closed as `REPLAY_DIVERGED`.
pub(crate) fn states_match_for_restore_with_occlusion(
    target_fp: &str,
    target_interactive_sigs: &BTreeSet<String>,
    actual_fp: &str,
    actual_tree: &UiTreeSnapshot,
    actual_occlusion: Option<&OcclusionScan>,
) -> bool {
    if actual_fp == target_fp {
        return true;
    }
    if target_interactive_sigs.is_empty() {
        return false;
    }
    let actual_sigs =
        compute_interactive_signature_set_with_occlusion(actual_tree, actual_occlusion);
    if actual_sigs.is_empty() {
        return false;
    }
    let inter = target_interactive_sigs.intersection(&actual_sigs).count();
    let union = target_interactive_sigs.union(&actual_sigs).count();
    union > 0 && (inter as f64 / union as f64) >= UX_RESTORE_INTERACTIVE_JACCARD_MIN
}

/// Compute a deterministic structural screen fingerprint (`s_<16 hex>`) and a concise human title
/// from an accessibility tree snapshot.
pub fn compute_state_fingerprint(tree: &UiTreeSnapshot) -> (String, String) {
    compute_state_fingerprint_with_occlusion(tree, None)
}

/// Compute a deterministic structural screen fingerprint (`s_<16 hex>`) and an occlusion-aware
/// concise human title from an accessibility tree snapshot.
///
/// The fingerprint hash intentionally depends ONLY on the deterministic accessibility tree so an
/// intermittent `axe` hit-test miss never splits one screen into duplicate graph nodes or causes
/// false `REPLAY_DIVERGED` failures; meanwhile `title` excludes elements covered by a presented
/// sheet, alert, or other overlay (`occlusion.covered_by(&el.ref_id).is_some()`) so presented
/// sheets take their own visible heading instead of the obscured background title.
pub fn compute_state_fingerprint_with_occlusion(
    tree: &UiTreeSnapshot,
    occlusion: Option<&OcclusionScan>,
) -> (String, String) {
    let mut signatures = BTreeSet::new();
    let mut title_candidate: Option<String> = None;
    let mut lower_heading_candidate: Option<String> = None;

    for el in &tree.elements {
        if is_system_scroll_bar(el) {
            continue;
        }
        if !is_sane_ax_frame(el.x, el.y, el.width, el.height) {
            continue;
        }
        let vw = tree.viewport_width.max(1.0);
        let vh = tree.viewport_height.max(1.0);
        let visible =
            el.x + el.width > -4.0 && el.x < vw + 4.0 && el.y + el.height > -4.0 && el.y < vh + 4.0;
        if !visible {
            continue;
        }

        if !is_occluded(el, occlusion) {
            let trimmed_label = el.label.trim();
            if !trimmed_label.is_empty() {
                if title_candidate.is_none()
                    && matches!(el.role.as_str(), "Heading" | "NavigationBar" | "StaticText")
                    && el.y < vh * 0.35
                {
                    title_candidate = Some(trimmed_label.chars().take(48).collect());
                } else if lower_heading_candidate.is_none()
                    && matches!(el.role.as_str(), "Heading" | "NavigationBar")
                {
                    // Medium-detent modal sheets can present their visible header below 35% height.
                    lower_heading_candidate = Some(trimmed_label.chars().take(48).collect());
                }
            }
        }

        let norm_id = normalize_dynamic_text(&el.identifier);
        let norm_label = normalize_dynamic_text(&el.label);
        let norm_val = if el.is_interactive_control() {
            let tv = el.value.trim().to_ascii_lowercase();
            if matches!(tv.as_str(), "0" | "1" | "on" | "off" | "true" | "false") {
                tv
            } else {
                normalize_dynamic_text(&el.value)
            }
        } else {
            String::new()
        };
        if el.is_interactive_control()
            || matches!(
                el.role.as_str(),
                "Heading" | "NavigationBar" | "TabBar" | "Alert" | "Sheet" | "StaticText"
            )
        {
            signatures.insert(format!(
                "{}|{}|{}|{}|{}|{}",
                el.role, norm_id, norm_label, norm_val, el.selected, el.enabled
            ));
        }
    }

    if signatures.is_empty() {
        signatures.insert(format!(
            "empty|{}x{}",
            tree.viewport_width.round() as i64,
            tree.viewport_height.round() as i64
        ));
    }

    let mut hasher = Sha256::new();
    for sig in &signatures {
        hasher.update(sig.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hex::encode(hasher.finalize());
    let fp = format!("s_{}", &digest[..16]);

    let title = title_candidate
        .or(lower_heading_candidate)
        .or_else(|| {
            tree.elements
                .iter()
                .find(|e| {
                    !is_system_scroll_bar(e)
                        && !is_occluded(e, occlusion)
                        && !e.label.trim().is_empty()
                })
                .map(|e| e.label.trim().chars().take(48).collect())
        })
        .unwrap_or_else(|| format!("Screen {}", &digest[..6]));

    (fp, title)
}

fn contains_word_bounded(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let abs = start + rel;
        let end = abs + needle.len();
        let before_ok = haystack[..abs]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        let after_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
        start = abs + needle.chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// Case-insensitive pattern matching supporting `*` wildcards and word-bounded short ASCII tokens.
pub fn ux_pattern_matches(text_lower: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if pat.contains('*') {
        let parts: Vec<&str> = pat.split('*').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            return true;
        }
        let mut cursor = text_lower;
        for part in parts {
            let Some(pos) = cursor.find(part) else {
                return false;
            };
            cursor = &cursor[pos + part.len()..];
        }
        return true;
    }
    if pat.is_ascii() && pat.len() <= 5 && pat.chars().all(|c| c.is_ascii_alphabetic()) {
        contains_word_bounded(text_lower, &pat)
    } else {
        text_lower.contains(&pat)
    }
}

fn allow_pattern_explicitly_covers_deny(
    allow: &str,
    default_deny: &str,
    node: &UiElementNode,
    combined_lower: &str,
) -> bool {
    let trimmed = allow.trim();
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '*') {
        return false;
    }
    if !ux_pattern_matches(combined_lower, trimmed) {
        return false;
    }
    let allow_low = trimmed.to_ascii_lowercase();
    let label_low = node.label.trim().to_ascii_lowercase();
    let id_low = node.identifier.trim().to_ascii_lowercase();
    ux_pattern_matches(&allow_low, default_deny)
        || ux_pattern_matches(default_deny, &allow_low)
        || (!label_low.is_empty() && allow_low == label_low)
        || (!id_low.is_empty() && allow_low == id_low)
}

/// Classify whether tapping `node` is allowed or blocked by built-in / user-supplied destructive guards.
pub fn classify_action_safety(
    node: &UiElementNode,
    custom_deny: &[String],
    allow_patterns: &[String],
) -> ActionSafety {
    let combined =
        format!("{} {} {}", node.label, node.identifier, node.value).to_ascii_lowercase();
    for deny in custom_deny {
        if ux_pattern_matches(&combined, deny) {
            return ActionSafety::Skipped {
                reason: format!("custom_deny:{deny}"),
            };
        }
    }
    for &default_deny in DEFAULT_DESTRUCTIVE_PATTERNS {
        if ux_pattern_matches(&combined, default_deny) {
            let overridden = allow_patterns.iter().any(|allow| {
                allow_pattern_explicitly_covers_deny(allow, default_deny, node, &combined)
            });
            if !overridden {
                return ActionSafety::Skipped {
                    reason: format!("destructive_guard:{default_deny}"),
                };
            }
        }
    }
    ActionSafety::Allowed
}

fn selector_token_is_syntax_safe(raw: &str) -> bool {
    !raw.is_empty() && !raw.contains('#') && !raw.contains('@') && !raw.contains('\n')
}

fn preferred_selector_for_node(
    node: &UiElementNode,
    id_counts: &HashMap<&str, usize>,
    label_counts: &HashMap<&str, usize>,
) -> String {
    let id = node.identifier.trim();
    if selector_token_is_syntax_safe(id) && id_counts.get(id).copied().unwrap_or(0) == 1 {
        return format!("id:{id}");
    }
    let label = node.label.trim();
    if selector_token_is_syntax_safe(label) && label_counts.get(label).copied().unwrap_or(0) == 1 {
        return format!("label:{label}");
    }
    let (cx, cy) = node.center_point();
    format!("{:.0},{:.0}", cx.round(), cy.round())
}

/// Extract ordered actionable interactive controls and intentionally skipped actions from a screen.
pub fn extract_actionable_candidates(
    tree: &UiTreeSnapshot,
    custom_deny: &[String],
    allow_patterns: &[String],
) -> (Vec<UxActionCandidate>, Vec<UxSkippedAction>) {
    extract_actionable_candidates_with_occlusion(tree, None, custom_deny, allow_patterns)
}

/// [`extract_actionable_candidates`] skipping controls covered by a presented sheet/overlay.
pub fn extract_actionable_candidates_with_occlusion(
    tree: &UiTreeSnapshot,
    occlusion: Option<&OcclusionScan>,
    custom_deny: &[String],
    allow_patterns: &[String],
) -> (Vec<UxActionCandidate>, Vec<UxSkippedAction>) {
    let vw = tree.viewport_width.max(1.0);
    let vh = tree.viewport_height.max(1.0);
    let has_tcc_prompt = screen_has_system_permission_prompt(tree);
    let mut candidates = Vec::new();
    let mut skipped = Vec::new();
    let mut seen_keys = BTreeSet::new();
    let mut seen_labeled_centers: BTreeSet<(i64, i64)> = BTreeSet::new();

    let mut id_counts: HashMap<&str, usize> = HashMap::new();
    let mut label_counts: HashMap<&str, usize> = HashMap::new();
    for el in &tree.elements {
        if is_occluded(el, occlusion) {
            continue;
        }
        let id = el.identifier.trim();
        if !id.is_empty() {
            *id_counts.entry(id).or_insert(0) += 1;
        }
        let lbl = el.label.trim();
        if !lbl.is_empty() {
            *label_counts.entry(lbl).or_insert(0) += 1;
        }
    }

    for el in &tree.elements {
        if !el.is_interactive_control() {
            continue;
        }
        if !is_sane_ax_frame(el.x, el.y, el.width, el.height) || el.width < 2.0 || el.height < 2.0 {
            continue;
        }
        let (cx, cy) = el.center_point();
        if cx <= 1.0 || cx >= vw - 1.0 || cy <= 20.0 || cy >= vh - 1.0 {
            continue;
        }
        if is_occluded(el, occlusion) {
            skipped.push(UxSkippedAction {
                ref_id: el.ref_id.clone(),
                role: el.role.clone(),
                label: el.label.clone(),
                identifier: el.identifier.clone(),
                reason: "occluded_by_overlay".to_string(),
            });
            continue;
        }
        if !el.enabled {
            skipped.push(UxSkippedAction {
                ref_id: el.ref_id.clone(),
                role: el.role.clone(),
                label: el.label.clone(),
                identifier: el.identifier.clone(),
                reason: "disabled_control".to_string(),
            });
            continue;
        }
        if el.role == "Tab" && el.selected {
            skipped.push(UxSkippedAction {
                ref_id: el.ref_id.clone(),
                role: el.role.clone(),
                label: el.label.clone(),
                identifier: el.identifier.clone(),
                reason: "already_selected_tab".to_string(),
            });
            continue;
        }
        if is_system_scroll_bar(el) {
            skipped.push(UxSkippedAction {
                ref_id: el.ref_id.clone(),
                role: el.role.clone(),
                label: el.label.clone(),
                identifier: el.identifier.clone(),
                reason: "system_scroll_bar".to_string(),
            });
            continue;
        }
        // When an iOS TCC permission dialog is presented, guard approval buttons ("Allow", "OK", etc.)
        // as well so explorer never mutates simulator-wide privacy permissions outside CoW.
        if has_tcc_prompt {
            let lbl_low = el.label.trim().to_ascii_lowercase();
            if TCC_PROMPT_APPROVAL_LABELS.iter().any(|p| lbl_low == *p) {
                let overridden = allow_patterns
                    .iter()
                    .any(|a| allow_pattern_explicitly_covers_deny(a, &lbl_low, el, &lbl_low));
                if !overridden {
                    skipped.push(UxSkippedAction {
                        ref_id: el.ref_id.clone(),
                        role: el.role.clone(),
                        label: el.label.clone(),
                        identifier: el.identifier.clone(),
                        reason: format!("destructive_guard:tcc_permission:{lbl_low}"),
                    });
                    continue;
                }
            }
        }
        match classify_action_safety(el, custom_deny, allow_patterns) {
            ActionSafety::Skipped { reason } => {
                skipped.push(UxSkippedAction {
                    ref_id: el.ref_id.clone(),
                    role: el.role.clone(),
                    label: el.label.clone(),
                    identifier: el.identifier.clone(),
                    reason,
                });
                continue;
            }
            ActionSafety::Allowed => {}
        }

        let qx = (cx / 8.0).round() as i64;
        let qy = (cy / 8.0).round() as i64;
        let has_label_or_id = !el.label.trim().is_empty() || !el.identifier.trim().is_empty();
        // SwiftUI Menus commonly expose both a labeled PopUpButton and an unlabeled inner Button
        // at the exact same tap center; avoid exploring the redundant unlabeled wrapper twice.
        if !has_label_or_id && seen_labeled_centers.contains(&(qx, qy)) {
            continue;
        }

        let dedup_key = format!(
            "{}|{}|{}|{},{}",
            el.role,
            el.identifier.trim(),
            el.label.trim(),
            qx,
            qy
        );
        if !seen_keys.insert(dedup_key) {
            continue;
        }
        if has_label_or_id {
            seen_labeled_centers.insert((qx, qy));
        }

        candidates.push(UxActionCandidate {
            selector: preferred_selector_for_node(el, &id_counts, &label_counts),
            ref_id: el.ref_id.clone(),
            role: el.role.clone(),
            identifier: el.identifier.clone(),
            label: if el.label.trim().is_empty() {
                el.identifier.clone()
            } else {
                el.label.clone()
            },
            tap_x: (cx * 10.0).round() / 10.0,
            tap_y: (cy * 10.0).round() / 10.0,
            width: el.width,
            height: el.height,
        });
    }

    (candidates, skipped)
}

fn is_system_standard_control_role(role: &str) -> bool {
    matches!(
        role,
        "Switch"
            | "Toggle"
            | "Slider"
            | "Stepper"
            | "SegmentedControl"
            | "PageControl"
            | "CheckBox"
    )
}

fn element_is_visible(el: &UiElementNode, vw: f64, vh: f64) -> bool {
    is_sane_ax_frame(el.x, el.y, el.width, el.height)
        && el.width > 0.5
        && el.height > 0.5
        && el.x + el.width > 0.0
        && el.x < vw
        && el.y + el.height > 0.0
        && el.y < vh
}

fn is_intentional_ellipsis_phrase(trimmed: &str) -> bool {
    let base = trimmed
        .trim_end_matches('…')
        .trim_end_matches("...")
        .trim()
        .to_ascii_lowercase();
    const INTENTIONAL_SUFFIXES: &[&str] = &[
        "loading",
        "searching",
        "connecting",
        "syncing",
        "saving",
        "updating",
        "preparing",
        "fetching",
        "more",
        "加载中",
        "搜索中",
        "连接中",
        "同步中",
    ];
    INTENTIONAL_SUFFIXES
        .iter()
        .any(|suf| base == *suf || base.ends_with(&format!(" {suf}")))
}

/// Returns `true` for iOS software keyboard, predictive candidate bar, or input-dock elements
/// owned by the OS (`UIKeyboard*`, `TUICandidate*`, `UIPredictionView*`, `UIInputSet*`, `_UIKB*`,
/// `KeyboardDock*`, AX `Keyboard`/`Key` controls) so layout audits never blame system keyboard
/// candidate bars on the app.
pub fn is_system_keyboard_or_candidate_element(el: &UiElementNode) -> bool {
    let role = el.role.trim();
    let id = el.identifier.trim();
    if matches!(role, "Keyboard" | "Key" | "KeyboardKey") {
        return true;
    }
    const SYSTEM_KB_TOKENS: &[&str] = &[
        "uikeyboard",
        "tuicandidate",
        "tuikeyboard",
        "uipredictionview",
        "tuipredictionview",
        "uiinputset",
        "_uikb",
        "keyboarddock",
        "uisystemkeyboard",
        "uiremotekeyboard",
        "uitexteffectswindow",
        "uikeyplane",
        "tuiautofill",
        "uiautocomplete",
        "uiemojisearch",
        "tuiemojisearch",
        "proactivequicktype",
        "candidatebar",
        "predictionbar",
        "autocorrectionbar",
        "textinputui",
    ];
    let role_low = role.to_ascii_lowercase();
    let id_low = id.to_ascii_lowercase();
    SYSTEM_KB_TOKENS
        .iter()
        .any(|tok| role_low.contains(tok) || id_low.contains(tok))
}

/// Detect bounding rectangles `[x0, y0, x1, y1]` of active system software keyboard or predictive
/// candidate-bar containers when real keyboard evidence is present (an explicit system keyboard /
/// candidate container OR at least 4 `Key`/`KeyboardKey` elements). Never triggers on standalone
/// app buttons like `"Emoji"` or `"Dictation"`.
fn detect_system_keyboard_rects(tree: &UiTreeSnapshot) -> Vec<[f64; 4]> {
    let mut rects: Vec<[f64; 4]> = Vec::new();
    let mut key_count = 0usize;
    let mut key_bounds: Option<[f64; 4]> = None;

    for el in &tree.elements {
        if !is_sane_ax_frame(el.x, el.y, el.width, el.height) || el.width <= 0.5 || el.height <= 0.5
        {
            continue;
        }
        let x0 = el.x;
        let y0 = el.y;
        let x1 = el.x + el.width;
        let y1 = el.y + el.height;

        if matches!(el.role.as_str(), "Key" | "KeyboardKey") {
            key_count += 1;
            key_bounds = Some(match key_bounds {
                Some([bx0, by0, bx1, by1]) => [bx0.min(x0), by0.min(y0), bx1.max(x1), by1.max(y1)],
                None => [x0, y0, x1, y1],
            });
            continue;
        }
        if is_system_keyboard_or_candidate_element(el) {
            rects.push([x0, y0, x1, y1]);
        }
    }

    if key_count >= 4
        && let Some(kb) = key_bounds
    {
        rects.push(kb);
    }
    rects
}

fn frame_inside_any_rect(el: &UiElementNode, rects: &[[f64; 4]]) -> bool {
    const TOL: f64 = 2.0;
    let x0 = el.x;
    let y0 = el.y;
    let x1 = el.x + el.width;
    let y1 = el.y + el.height;
    rects.iter().any(|&[rx0, ry0, rx1, ry1]| {
        x0 >= rx0 - TOL && y0 >= ry0 - TOL && x1 <= rx1 + TOL && y1 <= ry1 + TOL
    })
}

/// Deterministic layout & Apple HIG audit over a captured simulator accessibility tree.
pub fn audit_ux_tree(
    tree: &UiTreeSnapshot,
    node_id: Option<&str>,
    display: Option<SimDisplayTarget>,
    variant: Option<&str>,
) -> Vec<UxFinding> {
    audit_ux_tree_with_occlusion(tree, None, node_id, display, variant)
}

/// [`audit_ux_tree`] excluding elements covered by a presented sheet, alert, or other overlay
/// (`occlusion.covered_by(&el.ref_id).is_some()`) from layout, overlap, truncation, and tap-target
/// checks so obscured background views are never blamed on the presented sheet.
pub fn audit_ux_tree_with_occlusion(
    tree: &UiTreeSnapshot,
    occlusion: Option<&OcclusionScan>,
    node_id: Option<&str>,
    display: Option<SimDisplayTarget>,
    variant: Option<&str>,
) -> Vec<UxFinding> {
    let mut findings = Vec::new();
    let vw = tree.viewport_width;
    let vh = tree.viewport_height;
    let nid = node_id.map(str::to_string);
    let var = variant.map(str::to_string);
    let kb_rects = detect_system_keyboard_rects(tree);

    let mut visible_controls: Vec<&UiElementNode> = Vec::new();
    let mut visible_texts: Vec<&UiElementNode> = Vec::new();

    for el in &tree.elements {
        let is_private_chrome =
            el.identifier.trim().is_empty() && crate::tree::is_private_uikit_chrome_name(&el.role);
        if is_occluded(el, occlusion)
            || is_system_scroll_bar(el)
            || is_system_keyboard_or_candidate_element(el)
            || is_private_chrome
            || frame_inside_any_rect(el, &kb_rects)
            || !element_is_visible(el, vw, vh)
        {
            continue;
        }
        if matches!(el.role.as_str(), "StaticText" | "Heading") && !el.label.trim().is_empty() {
            visible_texts.push(el);
        }
        let bounds = Some([el.x, el.y, el.width, el.height]);
        let label_opt = (!el.label.trim().is_empty()).then(|| el.label.clone());

        // 1. Viewport horizontal overflow (`error` severity, matching `xcloom matrix`)
        const OVERFLOW_TOL: f64 = 4.0;
        if vw > 1.0
            && el.role != "Image"
            && (el.x < -OVERFLOW_TOL || el.x + el.width > vw + OVERFLOW_TOL)
        {
            findings.push(UxFinding {
                code: "VIEWPORT_OVERFLOW".to_string(),
                severity: "error".to_string(),
                node_id: nid.clone(),
                edge_id: None,
                variant: var.clone(),
                element_ref: Some(el.ref_id.clone()),
                element_label: label_opt.clone(),
                bounds,
                message: format!(
                    "{} extends horizontally beyond viewport ({:.0}..{:.0}pt vs 0..{:.0}pt)",
                    el.concise_tag(),
                    el.x,
                    el.x + el.width,
                    vw
                ),
                suggestion: "Constrain horizontal layout or enable wrapping / scrolling so content stays within safe bounds.".to_string(),
            });
        }

        // 2. Text truncation heuristic (warning) on StaticText/Heading copy only
        if matches!(el.role.as_str(), "StaticText" | "Heading") {
            let truncated_text = [&el.label, &el.value].into_iter().find(|s| {
                let t = s.trim();
                t.chars().count() >= 12
                    && (t.ends_with('…') || t.ends_with("..."))
                    && !is_intentional_ellipsis_phrase(t)
            });
            if let Some(txt) = truncated_text {
                findings.push(UxFinding {
                    code: "TEXT_TRUNCATION".to_string(),
                    severity: "warning".to_string(),
                    node_id: nid.clone(),
                    edge_id: None,
                    variant: var.clone(),
                    element_ref: Some(el.ref_id.clone()),
                    element_label: Some(txt.trim().to_string()),
                    bounds,
                    message: format!("{} shows truncated text {:?}", el.concise_tag(), txt.trim()),
                    suggestion: "Allow multi-line wrapping (.lineLimit(nil) / ViewThatFits) or shorten copy for Dynamic Type sizes.".to_string(),
                });
            }
        }

        if el.is_interactive_control() && el.enabled {
            visible_controls.push(el);

            // 3. Apple HIG 44x44pt minimum tap target (warning)
            if !is_system_standard_control_role(&el.role)
                && (el.width < UX_MIN_HIG_TAP_TARGET_PT - 0.5
                    || el.height < UX_MIN_HIG_TAP_TARGET_PT - 0.5)
            {
                findings.push(UxFinding {
                    code: "HIG_TAP_TARGET_TOO_SMALL".to_string(),
                    severity: "warning".to_string(),
                    node_id: nid.clone(),
                    edge_id: None,
                    variant: var.clone(),
                    element_ref: Some(el.ref_id.clone()),
                    element_label: label_opt.clone(),
                    bounds,
                    message: format!(
                        "{} hit target is {:.0}x{:.0}pt (Apple HIG minimum is 44x44pt)",
                        el.concise_tag(),
                        el.width,
                        el.height
                    ),
                    suggestion: "Add .frame(minWidth: 44, minHeight: 44) and .contentShape(Rectangle()) to enlarge the interactive hit target.".to_string(),
                });
            }

            // 4. iPhone Duo inner unfolded hinge crease occlusion (warning)
            let is_duo_unfolded = display.is_some_and(SimDisplayTarget::is_inner_unfolded)
                || variant == Some("duo-unfolded")
                || ((vw - 951.0).abs() <= 4.0 && (vh - 669.0).abs() <= 4.0)
                || ((vw - 669.0).abs() <= 4.0 && (vh - 951.0).abs() <= 4.0);
            if is_duo_unfolded && vw.max(vh) >= 620.0 {
                let landscape = vw >= vh;
                let (axis_len, start, span) = if landscape {
                    (vw, el.x, el.width)
                } else {
                    (vh, el.y, el.height)
                };
                if span < axis_len * 0.75 {
                    let mid = axis_len * 0.5;
                    let half = UX_DUO_CREASE_WIDTH_PT * 0.5;
                    let crease_lo = mid - half;
                    let crease_hi = mid + half;
                    let end = start + span;
                    if end > crease_lo && start < crease_hi {
                        findings.push(UxFinding {
                            code: "DUO_HINGE_CREASE_OCCLUSION".to_string(),
                            severity: "warning".to_string(),
                            node_id: nid.clone(),
                            edge_id: None,
                            variant: var.clone(),
                            element_ref: Some(el.ref_id.clone()),
                            element_label: label_opt.clone(),
                            bounds,
                            message: format!(
                                "{} intersects iPhone Duo fold crease band ({:.1}..{:.1}pt)",
                                el.concise_tag(),
                                crease_lo,
                                crease_hi
                            ),
                            suggestion: "Use GeometryProxy.reservedRegions(kind: .division), NavigationSplitView, or ArrangementView to avoid placing interactive controls over the hinge.".to_string(),
                        });
                    }
                }
            }
        }
    }

    // 5. Sibling interactive control overlap (warning)
    for i in 0..visible_controls.len() {
        let a = visible_controls[i];
        let area_a = a.width * a.height;
        for b in visible_controls.iter().skip(i + 1) {
            let ix0 = a.x.max(b.x);
            let iy0 = a.y.max(b.y);
            let ix1 = (a.x + a.width).min(b.x + b.width);
            let iy1 = (a.y + a.height).min(b.y + b.height);
            if ix1 <= ix0 || iy1 <= iy0 {
                continue;
            }
            let inter_area = (ix1 - ix0) * (iy1 - iy0);
            let area_b = b.width * b.height;
            let min_area = area_a.min(area_b).max(1.0);
            let overlap_ratio = inter_area / min_area;
            if overlap_ratio > 0.20 && overlap_ratio < 0.85 {
                findings.push(UxFinding {
                    code: "SIBLING_OVERLAP".to_string(),
                    severity: "warning".to_string(),
                    node_id: nid.clone(),
                    edge_id: None,
                    variant: var.clone(),
                    element_ref: Some(a.ref_id.clone()),
                    element_label: (!a.label.trim().is_empty()).then(|| a.label.clone()),
                    bounds: Some([a.x, a.y, a.width, a.height]),
                    message: format!(
                        "{} overlaps sibling control {} ({:.0}% overlap)",
                        a.concise_tag(),
                        b.concise_tag(),
                        overlap_ratio * 100.0
                    ),
                    suggestion: "Adjust spacing, stack layout, or safe-area insets so sibling interactive controls do not collide.".to_string(),
                });
            }
        }
    }

    // 6. Interactive control overlapping distinct StaticText/Heading (warning)
    for ctrl in &visible_controls {
        if !matches!(ctrl.role.as_str(), "Button" | "Link" | "Tab" | "TextField") {
            continue;
        }
        for txt in &visible_texts {
            if !ctrl.label.trim().is_empty()
                && ctrl.label.trim().eq_ignore_ascii_case(txt.label.trim())
            {
                continue;
            }
            let contained_in_ctrl = txt.x >= ctrl.x - 2.0
                && txt.y >= ctrl.y - 2.0
                && (txt.x + txt.width) <= (ctrl.x + ctrl.width + 2.0)
                && (txt.y + txt.height) <= (ctrl.y + ctrl.height + 2.0);
            if contained_in_ctrl {
                continue;
            }
            let ix0 = ctrl.x.max(txt.x);
            let iy0 = ctrl.y.max(txt.y);
            let ix1 = (ctrl.x + ctrl.width).min(txt.x + txt.width);
            let iy1 = (ctrl.y + ctrl.height).min(txt.y + txt.height);
            if ix1 <= ix0 + 4.0 || iy1 <= iy0 + 4.0 {
                continue;
            }
            findings.push(UxFinding {
                code: "CONTROL_OVERLAPS_TEXT".to_string(),
                severity: "warning".to_string(),
                node_id: nid.clone(),
                edge_id: None,
                variant: var.clone(),
                element_ref: Some(ctrl.ref_id.clone()),
                element_label: (!ctrl.label.trim().is_empty()).then(|| ctrl.label.clone()),
                bounds: Some([ctrl.x, ctrl.y, ctrl.width, ctrl.height]),
                message: format!(
                    "{} overlaps text {} ({:.0}x{:.0}pt intersection)",
                    ctrl.concise_tag(),
                    txt.concise_tag(),
                    ix1 - ix0,
                    iy1 - iy0
                ),
                suggestion: "Wrap content in a ScrollView or use safeAreaInset(edge: .bottom) so large Dynamic Type text does not collide with pinned controls.".to_string(),
            });
        }
    }

    findings
}
