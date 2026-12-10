use super::git_fs::*;
use super::{ForkBase, NodePreviewState};
use crate::direct_bridge::{
    canvas_direct_cas_dir, try_compile_canvas_hot_patch_via_direct, CanvasNodeBuildSummary,
};
use crate::feel_gate::CanvasNodeFeelSummary;
use crate::hot_reload::{
    try_compile_hot_patch, HotPatchCompileRequest, HotPatchCompileResult, StoredLayoutCheck,
};
use crate::motion_video::NodeMotionVideo;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::diagnostics::CompilerDiagnostic;
use xcloom_sim::png_diff::VisualDiffSummary;

pub(super) const SKIPPED_TOP_DIRS: &[&str] = &[
    ".xcloom",
    ".velox",
    ".git",
    "target",
    ".build",
    "DerivedData",
    "node_modules",
];

/// Maximum number of screen nodes (one worktree each) a single populate run may create.
pub const POPULATE_SCREEN_LIMIT: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BranchAxis {
    #[default]
    #[serde(alias = "Root", alias = "ROOT")]
    Root,
    #[serde(alias = "Variant", alias = "VARIANT")]
    Variant,
    #[serde(alias = "Flow", alias = "FLOW")]
    Flow,
    #[serde(alias = "FanOut", alias = "fanout", alias = "FANOUT")]
    FanOut,
}

impl BranchAxis {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Root => "ROOT",
            Self::Variant => "VARIANT",
            Self::Flow => "FLOW",
            Self::FanOut => "FANOUT",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeEnvProfile {
    /// Optional device model identifier (`"iphone-18-pro"`, `"iphone-17-pro"`, `"iphone-duo"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    /// Optional `iPhone Duo` (`iPhone19,4` / `V68`) posture (`"folded"`, `"unfolded"`, `"unfolded_portrait"`, `"tent"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duo_posture: Option<String>,
    pub device_idiom: String,
    pub width_pt: u32,
    pub height_pt: u32,
    /// `"light"` or `"dark"`
    pub appearance: String,
    /// `"medium"` or `"xxxl"`
    pub dynamic_type: String,
    /// `"en"` or `"ar"`
    pub locale: String,
    /// Expand UI strings 2x with accented pseudo-localization brackets to expose truncation bugs.
    #[serde(default)]
    pub pseudo_locale_2x: bool,
    /// Optional target deep-link route (`myapp://checkout/confirm`) opened on boot/fork.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_link_url: Option<String>,
}

impl Default for NodeEnvProfile {
    fn default() -> Self {
        Self {
            device_model: None,
            duo_posture: None,
            device_idiom: "phone".to_string(),
            width_pt: 393,
            height_pt: 852,
            appearance: "light".to_string(),
            dynamic_type: "medium".to_string(),
            locale: "en".to_string(),
            pseudo_locale_2x: false,
            deep_link_url: None,
        }
    }
}

/// Mandatory open-source & native iOS 27.1 API reuse instruction injected into AI variant prompts.
pub const OPEN_SOURCE_REUSE_PROMPT_DIRECTIVE: &str = "Reuse existing mature open-source implementations/packages (e.g., `openHacking/DuoKit` and `iPhone-Duo-by-Examples` for iPhone Duo fold/hinge adaptation, standard SwiftPM/UI libraries) and native iOS/SwiftUI system containers (`NavigationSplitView`, `.tabViewStyle(.sidebarAdaptable)`, `GeometryProxy.reservedRegions`, `ArrangementView`) directly — never reinvent custom layout engines, device frames, or bespoke UI primitives from scratch.";

/// Normalize any `iPhone Duo` (`iPhone19,4` / `V68`) posture string or alias to one of the 4
/// canonical postures: `"folded"`, `"unfolded"`, `"unfolded_portrait"`, or `"tent"`.
pub fn normalize_duo_posture(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "folded" | "cover" | "outer" => Some("folded"),
        "unfolded" | "inner" | "main" => Some("unfolded"),
        "unfolded_portrait" | "unfolded-portrait" | "portrait" => Some("unfolded_portrait"),
        "tent" => Some("tent"),
        _ => None,
    }
}

/// Canonical logical `(width_pt, height_pt)` table for the 4 `iPhone Duo` (`iPhone19,4`) postures:
/// - `"folded"`: `466 × 678pt` Cover display (no crease)
/// - `"unfolded"`: `951 × 669pt` 7.6" landscape inner display (vertical 24pt crease `x = 463.5..487.5pt`)
/// - `"unfolded_portrait"`: `669 × 951pt` 7.6" portrait inner display (horizontal 24pt crease `y = 463.5..487.5pt`)
/// - `"tent"`: `669 × 951pt` laptop/tabletop fold (top `669×463.5` + bottom `669×463.5`, horizontal 24pt crease `y = 463.5..487.5pt`)
pub fn duo_posture_dimensions(posture: &str) -> Option<(u32, u32)> {
    match normalize_duo_posture(posture)? {
        "folded" => Some((466, 678)),
        "unfolded" => Some((951, 669)),
        "unfolded_portrait" | "tent" => Some((669, 951)),
        _ => None,
    }
}

impl NodeEnvProfile {
    pub fn pseudo_2x_preset(&self) -> Self {
        Self {
            pseudo_locale_2x: true,
            ..self.clone()
        }
    }

    /// `iPhone Duo` (`iPhone19,4` / `V68`) Outer / Cover display (`"primary"`, `466×678pt`).
    pub fn iphone_duo_folded_preset(&self) -> Self {
        Self {
            device_model: Some("iphone-duo".to_string()),
            duo_posture: Some("folded".to_string()),
            device_idiom: "phone".to_string(),
            width_pt: 466,
            height_pt: 678,
            ..self.clone()
        }
    }

    /// `iPhone Duo` (`iPhone19,4` / `V68`) 7.6" Inner Unfolded landscape display (`"primary-1"`, `951×669pt`).
    pub fn iphone_duo_unfolded_preset(&self) -> Self {
        Self {
            device_model: Some("iphone-duo".to_string()),
            duo_posture: Some("unfolded".to_string()),
            device_idiom: "phone".to_string(),
            width_pt: 951,
            height_pt: 669,
            ..self.clone()
        }
    }

    /// `iPhone Duo` (`iPhone19,4` / `V68`) 7.6" Inner Unfolded portrait display (`669×951pt`).
    pub fn iphone_duo_unfolded_portrait_preset(&self) -> Self {
        Self {
            device_model: Some("iphone-duo".to_string()),
            duo_posture: Some("unfolded_portrait".to_string()),
            device_idiom: "phone".to_string(),
            width_pt: 669,
            height_pt: 951,
            ..self.clone()
        }
    }

    /// `iPhone Duo` (`iPhone19,4` / `V68`) horizontal-crease laptop/tabletop Tent pose (`669×951pt`, posture `"tent"`).
    pub fn iphone_duo_tent_preset(&self) -> Self {
        Self {
            device_model: Some("iphone-duo".to_string()),
            duo_posture: Some("tent".to_string()),
            device_idiom: "phone".to_string(),
            width_pt: 669,
            height_pt: 951,
            ..self.clone()
        }
    }

    /// Infer the canonical `iPhone Duo` posture (`"folded"`, `"unfolded"`, `"unfolded_portrait"`, `"tent"`)
    /// for explicit logical dimensions `(w_pt, h_pt)`, or `None` for non-Duo devices.
    pub fn infer_duo_posture_for_dims(&self, w_pt: u32, h_pt: u32) -> Option<&'static str> {
        if self
            .device_model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|m| !xcloom_sim::is_iphone_duo_device_type(m))
        {
            return None;
        }
        let explicit = self.duo_posture.as_deref().and_then(normalize_duo_posture);
        if (w_pt, h_pt) == (466, 678) {
            return Some("folded");
        }
        if matches!((w_pt, h_pt), (951, 669) | (890, 626)) {
            return Some("unfolded");
        }
        if matches!((w_pt, h_pt), (669, 951) | (626, 890)) {
            return if explicit == Some("tent") {
                Some("tent")
            } else {
                Some("unfolded_portrait")
            };
        }
        if let Some(p) = explicit {
            return Some(p);
        }
        if self
            .device_model
            .as_deref()
            .is_some_and(xcloom_sim::is_iphone_duo_device_type)
        {
            if w_pt >= 800 || (w_pt > h_pt && w_pt >= 600) {
                return Some("unfolded");
            }
            if h_pt >= 800 && w_pt >= 600 {
                return Some("unfolded_portrait");
            }
            return Some("folded");
        }
        None
    }

    /// Infer the canonical `iPhone Duo` posture (`"folded"`, `"unfolded"`, `"unfolded_portrait"`, `"tent"`),
    /// or `None` when this environment profile represents a non-Duo device.
    pub fn infer_duo_posture(&self) -> Option<&'static str> {
        self.infer_duo_posture_for_dims(self.width_pt, self.height_pt)
    }

    pub fn is_iphone_duo(&self) -> bool {
        self.infer_duo_posture().is_some()
    }

    /// Toggle `iPhone Duo` fold state (`466×678` Cover <-> `951×669` Unfolded).
    pub fn toggled_duo_posture(&self) -> Self {
        if self.infer_duo_posture() == Some("folded") {
            self.iphone_duo_unfolded_preset()
        } else {
            self.iphone_duo_folded_preset()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeTelemetryHud {
    pub fps: Option<f64>,
    pub hitch_ms: Option<f64>,
    pub rss_bytes: Option<u64>,
    pub rss_delta_bytes: Option<i64>,
    pub ipa_delta_bytes: Option<i64>,
    pub last_patch_ms: Option<f64>,
    pub oslog_faults: usize,
    /// `"ok"`, `"warn"`, or `"hitch"`
    pub health: String,
}

impl Default for NodeTelemetryHud {
    fn default() -> Self {
        Self {
            fps: None,
            hitch_ms: None,
            rss_bytes: None,
            rss_delta_bytes: None,
            ipa_delta_bytes: None,
            last_patch_ms: None,
            oslog_faults: 0,
            health: "unknown".to_string(),
        }
    }
}

impl NodeTelemetryHud {
    /// `"unknown"` when nothing was measured, otherwise `"ok"`, `"warn"`, or `"hitch"`.
    pub fn recompute_health(&mut self) {
        if self.fps.is_none()
            && self.hitch_ms.is_none()
            && self.rss_bytes.is_none()
            && self.rss_delta_bytes.is_none()
            && self.oslog_faults == 0
        {
            self.health = "unknown".to_string();
        } else if self.hitch_ms.is_some_and(|h| h >= 16.7)
            || self.fps.is_some_and(|f| f < 45.0)
            || self.oslog_faults > 0
        {
            self.health = "hitch".to_string();
        } else if self.hitch_ms.is_some_and(|h| h >= 8.0)
            || self.fps.is_some_and(|f| f < 56.0)
            || self.rss_delta_bytes.is_some_and(|d| d > 50 * 1024 * 1024)
        {
            self.health = "warn".to_string();
        } else {
            self.health = "ok".to_string();
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct CanvasNodeRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiffStat {
    pub files_changed: usize,
    pub insertions: usize,
    pub deletions: usize,
    pub summary: String,
}

impl DiffStat {
    pub fn clean() -> Self {
        Self {
            files_changed: 0,
            insertions: 0,
            deletions: 0,
            summary: "clean".to_string(),
        }
    }

    pub fn from_counts(files_changed: usize, insertions: usize, deletions: usize) -> Self {
        let summary = if files_changed == 0 && insertions == 0 && deletions == 0 {
            "clean".to_string()
        } else {
            format!("+{insertions} / -{deletions} ({files_changed}f)")
        };
        Self {
            files_changed,
            insertions,
            deletions,
            summary,
        }
    }
}

/// Discovered Swift screen, `#Preview`, `PreviewProvider`, or tab/navigation destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredAppScreen {
    pub name: String,
    /// `"preview"`, `"preview_provider"`, `"tab"`, `"navigation_screen"`, or `"view"`
    pub kind: String,
    pub rel_path: String,
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_link_url: Option<String>,
}

/// Normalized `(0.0..=1.0, 0.0..=1.0)` spatial design/code review pin anchored onto a `FrameNode`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodePinComment {
    pub id: String,
    pub x_norm: f64,
    pub y_norm: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element_id: Option<String>,
    pub author: String,
    pub text: String,
    #[serde(default)]
    pub resolved: bool,
    pub created_at: String,
}

/// Autosaved version checkpoint (`v1`, `v2`, ...) stored under `.xcloom/canvas/nodes/<id>/versions/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeVersionEntry {
    pub version: u64,
    pub label: String,
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compile_ms: Option<f64>,
    pub diff_stat: DiffStat,
    pub patch_path: PathBuf,
    pub frame_png_path: PathBuf,
}

/// Visual pixel-diff heatmap + unified source diff report comparing two `FrameNode`s.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeComparisonReport {
    pub node_a_id: String,
    pub node_b_id: String,
    /// `None` when either node lacks a frame captured from a real preview host (see
    /// `visual_unavailable_reason`); the code diff is always computed.
    pub visual_diff: Option<VisualDiffSummary>,
    /// Fraction of changed pixels in `0.0..=1.0`.
    pub changed_ratio: Option<f64>,
    pub changed_bbox: Option<[u32; 4]>,
    #[serde(skip_serializing, default)]
    pub diff_heatmap_png: Vec<u8>,
    pub diff_heatmap_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visual_unavailable_reason: Option<String>,
    pub unified_diff: String,
    pub diff_stat: DiffStat,
}

/// Exported GitHub Pull Request visual evidence bundle (Markdown + Before/After/Heatmap PNGs + patch).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrEvidenceBundle {
    pub node_id: String,
    pub baseline_node_id: String,
    pub out_dir: PathBuf,
    pub markdown_path: PathBuf,
    pub markdown: String,
    pub before_png_path: PathBuf,
    pub after_png_path: PathBuf,
    pub diff_png_path: PathBuf,
    pub patch_path: PathBuf,
    pub changed_ratio: f64,
    pub diff_stat: DiffStat,
}

/// Per-frame metadata of a motion burst captured from a live preview host (`nodes/<id>/motion/`).
///
/// Frames are fetched by polling the host's `GET /frame` endpoint, so `capture_interval_ms` is
/// the wall-clock time between two successive HTTP captures (including the round trip and PNG
/// encoding). It is **not** a render frame interval and must not be read as frame pacing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MotionFrameMeta {
    pub index: usize,
    pub elapsed_ms: f64,
    #[serde(alias = "frame_delta_ms")]
    pub capture_interval_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameNode {
    pub id: String,
    pub parent_id: Option<String>,
    pub axis: BranchAxis,
    pub label: String,
    pub env: NodeEnvProfile,
    pub pos: (f64, f64),
    pub worktree_dir: PathBuf,
    pub container_dir: Option<PathBuf>,
    pub replay_actions: Vec<serde_json::Value>,
    pub frame_png_path: PathBuf,
    pub tree_json_path: Option<PathBuf>,
    pub control_port: Option<u16>,
    pub pid: Option<u32>,
    pub patch_gen: u64,
    pub telemetry: NodeTelemetryHud,
    pub diff_stat: DiffStat,
    pub status: String,
    pub created_at: String,
    #[serde(default)]
    pub pin_comments: Vec<NodePinComment>,
    /// `"queued"`, `"editing"`, `"hot_reloaded"`, or `"failed"`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(default)]
    pub last_diagnostics: Vec<CompilerDiagnostic>,
    /// Real recorded or attached MP4 motion clip (`None` when absent; never fabricated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motion_video: Option<NodeMotionVideo>,
    /// Optional explicit booted iOS Simulator UDID bound to this node for Tier 3 live streaming & gestures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulator_udid: Option<String>,
    /// Persisted multi-surface capture manifest (Main App + Widget / Live Activity / Dynamic Island).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surfaces: Option<xcloom_sandbox::MultiSurfaceManifest>,
    /// Objective `xcloom-feel` hitch + scroll-jump gate summary (`None` until evaluated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feel: Option<CanvasNodeFeelSummary>,
    /// Summary of the most recent direct-engine build on this variant node (`None` until built).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_build: Option<CanvasNodeBuildSummary>,
}

impl FrameNode {
    pub fn card_rect(&self) -> CanvasNodeRect {
        let width = if self.env.width_pt >= 620 {
            700.0
        } else {
            340.0
        };
        let height = if self.env.height_pt >= 880 && self.env.width_pt >= 600 {
            760.0
        } else {
            490.0
        };
        CanvasNodeRect {
            x: self.pos.0,
            y: self.pos.1,
            width,
            height,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanvasGraph {
    pub version: u32,
    pub repo_root: PathBuf,
    pub root_node_id: String,
    pub nodes: Vec<FrameNode>,
    pub active_selected_id: Option<String>,
}

/// Staged hot-patch compilation unit prepared under a brief `CanvasWorkspace` lock so `swiftc`,
/// loopback `/reload` HTTP, and `git diff` execute outside the workspace lock.
#[derive(Debug, Clone)]
pub struct PreparedHotPatch {
    pub node_id: String,
    pub prev_png: Option<Vec<u8>>,
    pub layout_check: StoredLayoutCheck,
    pub compile_req: HotPatchCompileRequest,
    pub repo_root: PathBuf,
    pub worktree_dir: PathBuf,
    pub canvas_dir: PathBuf,
    pub node_direct_work_dir: PathBuf,
    pub has_macos_preview_host: bool,
    pub is_root: bool,
}

impl PreparedHotPatch {
    pub fn compile_and_diff(&self) -> Result<(HotPatchCompileResult, DiffStat)> {
        let direct_cas_dir = canvas_direct_cas_dir(&self.canvas_dir);
        let res = match try_compile_canvas_hot_patch_via_direct(
            &self.compile_req,
            &self.worktree_dir,
            &self.repo_root,
            &self.node_direct_work_dir,
            &direct_cas_dir,
            &self.layout_check,
            self.has_macos_preview_host,
        )? {
            Some(direct_res) => direct_res,
            None => try_compile_hot_patch(&self.compile_req, Some(&self.worktree_dir))?,
        };
        let stat =
            compute_node_diff_stat_standalone(&self.repo_root, &self.worktree_dir, self.is_root)?;
        Ok((res, stat))
    }
}

/// Preserve an authoritative Direct binary ABI `layout_check` produced during compilation
/// instead of overwriting it with the pre-compile CST fallback check.
pub(crate) fn merge_hot_patch_layout_check(
    existing: Option<StoredLayoutCheck>,
    fallback: &StoredLayoutCheck,
) -> StoredLayoutCheck {
    existing.unwrap_or_else(|| fallback.clone())
}

/// Staged node promotion unit so `git checkout`/`commit` and tree sync execute outside `CanvasWorkspace` lock.
#[derive(Debug, Clone)]
pub struct PreparedNodePromotion {
    pub repo_root: PathBuf,
    pub root_node_id: String,
    pub node: FrameNode,
    pub node_artifacts: PathBuf,
    pub branch_name: Option<String>,
    pub apply_to_root: bool,
    /// Lineage fork base (required for `apply_to_root` on non-root nodes).
    pub fork_base: Option<ForkBase>,
}

impl PreparedNodePromotion {
    pub fn execute(&self) -> Result<PromoteResult> {
        let is_root = self.node.id == self.root_node_id;
        let applying = self.apply_to_root && self.node.worktree_dir != self.repo_root;
        if applying && self.fork_base.is_none() {
            bail!(
                "node '{}' has no recorded fork base (created by an older XCLoom), so its real changes cannot be separated from the repository root; refusing --apply-to-root. Apply nodes/{}/winner.patch manually instead",
                self.node.id,
                self.node.id
            );
        }
        let stat =
            compute_node_diff_stat_standalone(&self.repo_root, &self.node.worktree_dir, is_root)?;
        fs::create_dir_all(&self.node_artifacts)?;
        let patch_path = self.node_artifacts.join("winner.patch");

        let diff_text = export_unified_diff(&self.repo_root, &self.node.worktree_dir)?;
        fs::write(&patch_path, &diff_text)?;

        let mut committed_branch: Option<String> = None;
        let mut commit_sha: Option<String> = None;

        if !is_root && is_git_repo(&self.node.worktree_dir) {
            let slug =
                sanitize_branch_slug(self.branch_name.as_deref().unwrap_or(&self.node.label));
            let full_branch = if slug.starts_with("canvas/") {
                slug
            } else {
                format!("canvas/{slug}")
            };

            let checkout = Command::new("git")
                .arg("-C")
                .arg(&self.node.worktree_dir)
                .args(["checkout", "-B", &full_branch])
                .output();
            if checkout.as_ref().is_ok_and(|o| o.status.success()) {
                committed_branch = Some(full_branch);
                let _ = Command::new("git")
                    .arg("-C")
                    .arg(&self.node.worktree_dir)
                    .args(["add", "-A", "--", ".", ":!.xcloom", ":!.velox"])
                    .output();
                let commit_out = Command::new("git")
                    .arg("-C")
                    .arg(&self.node.worktree_dir)
                    .args([
                        "-c",
                        "user.name=XCLoom Canvas",
                        "-c",
                        "user.email=canvas@xcloom.local",
                        "commit",
                        "--allow-empty",
                        "-m",
                        &format!("feat(canvas): promote {}", self.node.label),
                    ])
                    .output();
                if commit_out.is_ok_and(|o| o.status.success())
                    && let Ok(rev) = Command::new("git")
                        .arg("-C")
                        .arg(&self.node.worktree_dir)
                        .args(["rev-parse", "HEAD"])
                        .output()
                    && rev.status.success()
                {
                    commit_sha = Some(String::from_utf8_lossy(&rev.stdout).trim().to_string());
                }
            }
        } else if let Some(b) = self.branch_name.as_deref().filter(|s| !s.trim().is_empty()) {
            let slug = sanitize_branch_slug(b);
            committed_branch = Some(if slug.starts_with("canvas/") {
                slug
            } else {
                format!("canvas/{slug}")
            });
        }

        let applied_paths = match (&self.fork_base, applying) {
            (Some(base), true) => {
                apply_node_changes_to_root(&self.node.worktree_dir, &self.repo_root, base)?
            }
            _ => Vec::new(),
        };

        Ok(PromoteResult {
            node_id: self.node.id.clone(),
            label: self.node.label.clone(),
            branch_name: committed_branch,
            applied_to_root: self.apply_to_root,
            commit_sha,
            patch_path,
            diff_stat: stat,
            applied_paths,
        })
    }
}

/// Agent command execution for one prompt variant, prepared under the graph lock and run without it.
#[derive(Debug, Clone)]
pub struct PreparedVariantRun {
    pub node_id: String,
    pub worktree_dir: PathBuf,
    pub prompt: String,
    pub rendered_cmd: String,
    pub variant_index: usize,
    pub(super) before: BTreeMap<String, String>,
}

/// Result of running a variant agent command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantRunOutcome {
    pub node_id: String,
    pub exit_ok: bool,
    /// `true` when the worktree content differs after the agent ran.
    pub changed: bool,
    pub detail: String,
}

impl PreparedVariantRun {
    /// Run the agent command (`/bin/sh -c`) inside the variant worktree. Never touches the graph.
    pub fn run(&self) -> VariantRunOutcome {
        let wt_str = self.worktree_dir.to_string_lossy().into_owned();
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg(&self.rendered_cmd)
            .current_dir(&self.worktree_dir)
            .env("XCLOOM_WORKTREE", &wt_str)
            .env("XCLOOM_PROMPT", &self.prompt)
            .env("XCLOOM_NODE_ID", &self.node_id)
            .env("XCLOOM_VARIANT_INDEX", self.variant_index.to_string())
            .output();
        let changed = content_fingerprint(&self.worktree_dir) != self.before;
        match out {
            Ok(o) if o.status.success() => VariantRunOutcome {
                node_id: self.node_id.clone(),
                exit_ok: true,
                changed,
                detail: if changed {
                    "agent edited the worktree".to_string()
                } else {
                    "agent exited 0 without changing any file".to_string()
                },
            },
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr);
                let tail: String = stderr
                    .chars()
                    .rev()
                    .take(800)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                VariantRunOutcome {
                    node_id: self.node_id.clone(),
                    exit_ok: false,
                    changed,
                    detail: format!("exit status {}: {}", o.status, tail.trim()),
                }
            }
            Err(e) => VariantRunOutcome {
                node_id: self.node_id.clone(),
                exit_ok: false,
                changed,
                detail: format!("could not spawn /bin/sh: {e}"),
            },
        }
    }
}

/// SHA-256 of every regular file under `root` (skipping VCS/build/canvas directories and symlinks).
pub(super) fn content_fingerprint(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for rel in walk_regular_files(root) {
        if let Ok(bytes) = fs::read(root.join(&rel)) {
            out.insert(rel, sha256_hex(&bytes));
        }
    }
    out
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

/// Relative paths (`/`-separated) of regular files under `root`, skipping VCS/build/canvas
/// directories and symlinks.
pub(super) fn walk_regular_files(root: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if should_skip_entry_name(name) {
                continue;
            }
            if meta.is_dir() {
                walk(base, &p, out);
            } else if meta.is_file()
                && let Ok(rel) = p.strip_prefix(base)
            {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

pub(super) fn compute_node_diff_stat_standalone(
    repo_root: &Path,
    worktree_dir: &Path,
    is_root: bool,
) -> Result<DiffStat> {
    if is_git_repo(worktree_dir) && git_has_head_commit(worktree_dir) {
        Ok(compute_git_diff_stat(worktree_dir))
    } else if is_root {
        Ok(DiffStat::clean())
    } else {
        compute_tree_diff_stat(repo_root, worktree_dir)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromoteResult {
    pub node_id: String,
    pub label: String,
    pub branch_name: Option<String>,
    pub applied_to_root: bool,
    pub commit_sha: Option<String>,
    pub patch_path: PathBuf,
    pub diff_stat: DiffStat,
    /// Repository-relative paths written or deleted in the root by `apply_to_root`.
    #[serde(default)]
    pub applied_paths: Vec<String>,
}

/// Real-time SSE broadcast event emitted on canvas graph mutations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CanvasEvent {
    GraphReset {
        graph: CanvasGraph,
    },
    NodeAdded {
        node: FrameNode,
    },
    NodeUpdated {
        node: FrameNode,
    },
    NodeDeleted {
        id: String,
    },
    PreviewUpdated {
        node_id: String,
        preview: NodePreviewState,
    },
    StreamFocusChanged {
        focused_node_id: Option<String>,
        preempted_node_id: Option<String>,
    },
}

impl CanvasEvent {
    pub fn event_name(&self) -> &'static str {
        match self {
            Self::GraphReset { .. } => "graph_reset",
            Self::NodeAdded { .. } => "node_added",
            Self::NodeUpdated { .. } => "node_updated",
            Self::NodeDeleted { .. } => "node_deleted",
            Self::PreviewUpdated { .. } => "preview_updated",
            Self::StreamFocusChanged { .. } => "stream_focus_changed",
        }
    }
}
