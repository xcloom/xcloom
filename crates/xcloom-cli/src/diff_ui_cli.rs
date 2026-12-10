//! Visual, layout, runtime feel, and binary-size regression diff CLI (`xcloom diff-ui`) and
//! MCP (`xcloom_diff_ui`) handlers.
//!
//! Supports two modes:
//! 1. Artifact directory mode (`--base-dir <dir> --head-dir <dir>`): compares matching PNG frames
//!    plus optional `manifest.json`, `layout.json`, `feel.json`, and `xray.json` directly on disk.
//! 2. Git range mode (`xcloom diff-ui main..HEAD`): checks out isolated detached worktrees via
//!    `DiffUiWorktreePair`, builds and captures both refs on one slim iOS Simulator, runs `xray`
//!    on both `.app` bundles, and feeds them into the same diff/composite/Markdown pipeline.

use crate::matrix_cli::{
    build_parallel_matrix_plan, open_path_on_macos, parse_matrix_devices, parse_matrix_states,
    persist_standalone_matrix_output, resolve_app_bundle_id, resolve_effective_sim_slim,
    run_matrix_capture_on_sim, validate_parallel_workers, CancelOnDrop, MatrixCaptureSettings,
    ParallelCancelContext,
};
use crate::output::{CliError, Output};
use anyhow::{bail, Context, Result};
use clap::Args;
use rand::TryRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use xcloom_canvas::diff_ui::{
    annotation_rects_from_matrix_findings, assemble_diff_ui_report, compare_png_frames_with_masks,
    compose_diff_ui_matrix_png, diff_layout_audits, extract_issue_annotation_rect,
    parse_diff_ui_range, render_diff_ui_markdown, BinarySizeSnapshot, DiffUiAssembleInput,
    DiffUiBudgets, DiffUiReport, DiffUiStateInput, DiffUiVerdict, DiffUiWorktreePair, FeelSnapshot,
    IssueAnnotationRect, PixelDiffOptions, StateDiffCompositeInput, DEFAULT_PIXEL_THRESHOLD,
};
use xcloom_canvas::diff_ui_baseline::{
    discover_baseline_config, render_default_baseline_template, DIFF_UI_BASELINE_FILENAME,
};
use xcloom_canvas::diff_ui_pr::{
    format_pr_comment_marker, render_pr_comment_body, upsert_github_pr_comment, validate_gh_repo,
    PrCommentRenderOptions, PrCommentUpsertAction, PrCommentUpsertOptions, PrCommentUpsertReport,
};
use xcloom_canvas::feel_gate::CanvasNodeFeelSummary;
use xcloom_canvas::layout_audit::{LayoutAuditIssue, LayoutAuditReport};
use xcloom_canvas::matrix_act::{MatrixActResponse, MatrixCellReport};
use xcloom_core::config::home_dir;
use xcloom_feel::FeelAuditReport;
use xcloom_sim::{
    ensure_matrix_probe_dylib_in_dir, execute_parallel_matrix_shards_with_cancel, AppSlimPlan,
    MatrixCapturePolicy, MatrixCellSpec, MatrixLayoutFinding, MatrixRawCellCapture,
    MatrixShardRunner, MatrixStateShard, ParallelMatrixPlan, ParallelMatrixTelemetry, SettleMode,
    SimLeaseGuard, SimLeaseTarget, DEFAULT_MATRIX_SETTLE_MS,
};
use xcloom_worker::{run_local_pipeline, LocalBuildEngine, LocalBuildOptions};
use xcloom_xray::analyze_target_with_linkmap;

fn default_repo() -> PathBuf {
    PathBuf::from(".")
}

fn default_parallel() -> usize {
    1
}

fn default_settle_ms() -> u64 {
    DEFAULT_MATRIX_SETTLE_MS
}

/// CLI arguments for `xcloom diff-ui`.
#[derive(Args, Debug, Clone)]
pub struct DiffUiArgs {
    /// Git ref range (`base..head`, `base...head`, or `base` vs `HEAD`); omit when passing `--base-dir` and `--head-dir`
    #[arg(value_name = "RANGE")]
    pub range: Option<String>,
    /// Git repository root (default: current directory)
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Xcode scheme to build in git-range mode (auto-detected when omitted)
    #[arg(long)]
    pub scheme: Option<String>,
    /// Output directory for per-state 3-panel diff PNGs, `diff-matrix.png`, and `diff-ui-report.json` (default: `<repo>/.xcloom/diff-ui`)
    #[arg(long = "out-dir", visible_alias = "out", value_name = "DIR")]
    pub out_dir: Option<PathBuf>,
    /// Write the GitHub PR Markdown health card to this path
    #[arg(long = "out-md", value_name = "FILE")]
    pub out_md: Option<PathBuf>,
    /// Pre-captured baseline artifact directory (PNGs + optional `manifest.json`, `layout.json`, `feel.json`, `xray.json`)
    #[arg(long = "base-dir", value_name = "DIR")]
    pub base_dir: Option<PathBuf>,
    /// Pre-captured head artifact directory (PNGs + optional `manifest.json`, `layout.json`, `feel.json`, `xray.json`)
    #[arg(long = "head-dir", value_name = "DIR")]
    pub head_dir: Option<PathBuf>,
    /// Per-channel RGB delta threshold (`0..=255`; defaults to baseline config or `6`)
    #[arg(long = "pixel-threshold", value_name = "N")]
    pub pixel_threshold: Option<u8>,
    /// Maximum allowed changed-pixel percentage (`0.0..=100.0`) before failing the verdict
    #[arg(long = "max-changed-pct")]
    pub max_changed_pct: Option<f64>,
    /// Explicitly disable the default changed-pixel failure budget when no explicit threshold is configured
    #[arg(long = "no-pixel-budget", conflicts_with = "max_changed_pct")]
    pub no_pixel_budget: bool,
    /// Comma-separated trait/viewport states in git-range mode (default: `light,dark,compact,dark-ax-xxxl`)
    #[arg(long)]
    pub states: Option<String>,
    /// Explicit iOS Simulator UUID or model name to lease in git-range mode (defaults to an available Shutdown iPhone)
    #[arg(long)]
    pub udid: Option<String>,
    /// Simulator device family or model in git-range mode (`iphone-se`, `iphone-pro`, `iphone-duo`, `ipad`, exact name, or UDID)
    #[arg(long = "device-type", alias = "device", value_name = "MODEL")]
    pub device_type: Option<String>,
    /// Comma-separated list of 2–4 device models/families to diff in git-range mode (e.g. `iphone-se,iphone-pro,ipad`)
    #[arg(
        long,
        value_name = "CSV",
        conflicts_with_all = ["udid", "device_type"]
    )]
    pub devices: Option<String>,
    /// Optional simulator OS runtime filter in git-range mode (e.g. `27.3` or `latest`)
    #[arg(long, value_name = "VER")]
    pub runtime: Option<String>,
    /// Optional minimum simulator OS version floor in git-range mode (e.g. `27.0`)
    #[arg(long = "min-os", value_name = "VER")]
    pub min_os: Option<String>,
    /// Boot simulators in full stock mode (all Apple daemons enabled) instead of slimming
    #[arg(long)]
    pub stock: bool,
    /// Number of concurrent slim simulator shards in git-range mode (`1..=8`, bounded by host load and simulator waterline)
    #[arg(long, default_value_t = 1, value_name = "N")]
    pub parallel: usize,
    /// Path to a `.xcloom-ui-baseline.json` mask and tolerance config (auto-discovers `<repo>/.xcloom-ui-baseline.json` when omitted)
    #[arg(long = "baseline-config", value_name = "FILE")]
    pub baseline_config: Option<PathBuf>,
    /// Disable automatic discovery of `<repo>/.xcloom-ui-baseline.json`
    #[arg(long = "no-baseline-config", conflicts_with = "baseline_config")]
    pub no_baseline_config: bool,
    /// Write a starter `.xcloom-ui-baseline.json` file (refuses to overwrite unless `--force` is passed) and exit
    #[arg(long = "init-baseline")]
    pub init_baseline: bool,
    /// Allow `--init-baseline` to overwrite an existing baseline config file
    #[arg(long)]
    pub force: bool,
    /// Upsert an idempotent Markdown UI diff health card on GitHub Pull Request `#<N>` via `gh`.
    /// When XCLoom Cloud credentials are present and neither `--dry-run-comment` nor
    /// `--composite-image-url` is given, the screenshots and report are first uploaded to XCLoom
    /// Cloud so the card links the hosted images
    #[arg(long = "comment-pr", value_name = "NUMBER")]
    pub comment_pr: Option<u64>,
    /// Explicit GitHub repository (`owner/repo`) used with `--comment-pr`
    #[arg(long = "gh-repo", value_name = "OWNER/REPO")]
    pub gh_repo: Option<String>,
    /// Render and print the GitHub PR Markdown health card without posting it with `gh` or
    /// uploading to XCLoom Cloud; its image links stay local unless `--upload` or
    /// `--composite-image-url` is given
    #[arg(long = "dry-run-comment")]
    pub dry_run_comment: bool,
    /// Optional composite diff matrix image URL or repo-relative path embedded in the PR health card
    #[arg(long = "composite-image-url", value_name = "URL")]
    pub composite_image_url: Option<String>,
    /// Optional CI workflow run URL linked in the PR health card footer
    #[arg(long = "run-url", value_name = "URL")]
    pub run_url: Option<String>,
    /// Open `diff-matrix.png` in Preview on macOS after completion (ignored with `--json`)
    #[arg(long)]
    pub open: bool,
    /// Upload `diff-matrix.png`, per-state diff PNGs, and `diff-ui-report.json` to XCLoom Cloud (`/a/<id>`)
    #[arg(long)]
    pub upload: bool,
    /// Optional XCLoom Cloud build ID to attach the uploaded visual audit to (falls back to XCLOOM_BUILD_ID)
    #[arg(long = "build-id", value_name = "BUILD_ID")]
    pub build_id: Option<String>,
    /// Print the regression report as JSON
    #[arg(long)]
    pub json: bool,
}

/// Clap-free configuration shared by `xcloom diff-ui` and MCP `xcloom_diff_ui`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DiffUiOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range: Option<String>,
    #[serde(alias = "repo_dir")]
    pub repo: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_md: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pixel_threshold: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_changed_pct: Option<f64>,
    #[serde(default)]
    pub no_pixel_budget: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub states: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub launch_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taps: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_for: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    #[serde(default = "default_settle_ms")]
    pub settle_ms: u64,
    #[serde(default)]
    pub capture: MatrixCapturePolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_os: Option<String>,
    #[serde(default)]
    pub stock: bool,
    #[serde(default = "default_parallel")]
    pub parallel: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_config: Option<PathBuf>,
    #[serde(default)]
    pub no_baseline_config: bool,
    #[serde(default)]
    pub init_baseline: bool,
    #[serde(default)]
    pub force: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment_pr: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gh_repo: Option<String>,
    #[serde(default)]
    pub dry_run_comment: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub composite_image_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_url: Option<String>,
    #[serde(default)]
    pub open: bool,
    #[serde(default)]
    pub upload: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    pub json: bool,
}

impl Default for DiffUiOptions {
    fn default() -> Self {
        Self {
            range: None,
            repo: default_repo(),
            scheme: None,
            out_dir: None,
            out_md: None,
            base_dir: None,
            head_dir: None,
            pixel_threshold: None,
            max_changed_pct: None,
            no_pixel_budget: false,
            states: None,
            launch_args: Vec::new(),
            taps: Vec::new(),
            open_url: None,
            wait_for: None,
            seed: None,
            settle_ms: DEFAULT_MATRIX_SETTLE_MS,
            capture: MatrixCapturePolicy::Auto,
            udid: None,
            device_type: None,
            devices: Vec::new(),
            runtime: None,
            min_os: None,
            stock: false,
            parallel: 1,
            baseline_config: None,
            no_baseline_config: false,
            init_baseline: false,
            force: false,
            comment_pr: None,
            gh_repo: None,
            dry_run_comment: false,
            composite_image_url: None,
            run_url: None,
            open: false,
            upload: false,
            build_id: None,
            json: false,
        }
    }
}

impl DiffUiOptions {
    pub fn sim_target(&self) -> SimLeaseTarget {
        SimLeaseTarget {
            udid: self.udid.clone(),
            device_type: self.device_type.clone(),
            runtime: self.runtime.clone(),
            min_os: self.min_os.clone(),
            stock: self.stock,
        }
    }

    pub(crate) fn capture_settings(&self) -> MatrixCaptureSettings {
        MatrixCaptureSettings::new(
            self.launch_args.clone(),
            self.capture,
            self.settle_ms,
            false,
        )
    }

    pub fn with_repo_config_defaults(&self, repo_root: &Path) -> Self {
        let mut merged = self.clone();
        let Ok(Some(cfg)) = xcloom_core::config::XCLoomRepoConfig::load_optional(repo_root) else {
            return merged;
        };
        if merged.udid.is_none() && merged.device_type.is_none() && merged.devices.is_empty() {
            if !cfg.matrix.devices.is_empty() {
                merged.devices = cfg.matrix.devices;
            } else if cfg.sim.device_type.is_some() {
                merged.device_type = cfg.sim.device_type;
            }
        }
        if merged.runtime.is_none() {
            merged.runtime = cfg.sim.runtime;
        }
        if merged.min_os.is_none() {
            merged.min_os = cfg.sim.min_os;
        }
        if !merged.stock && cfg.sim.stock {
            merged.stock = true;
        }
        if merged.states.is_none() {
            merged.states = cfg.matrix.states;
        }
        if merged.launch_args.is_empty() && !cfg.matrix.launch_args.is_empty() {
            merged.launch_args = cfg.matrix.launch_args;
        }
        if merged.taps.is_empty() && !cfg.matrix.tap.is_empty() {
            merged.taps = cfg.matrix.tap;
        }
        if merged.open_url.is_none() {
            merged.open_url = cfg.matrix.open_url;
        }
        if merged.wait_for.is_none() {
            merged.wait_for = cfg.matrix.wait_for;
        }
        if merged.seed.is_none() {
            merged.seed = cfg.matrix.seed;
        }
        if merged.settle_ms == DEFAULT_MATRIX_SETTLE_MS
            && let Some(ms) = cfg.matrix.settle_ms
        {
            merged.settle_ms = ms;
        }
        if merged.capture == MatrixCapturePolicy::Auto
            && let Some(ref cap_raw) = cfg.matrix.capture
            && let Ok(parsed) = cap_raw.parse()
        {
            merged.capture = parsed;
        }
        merged
    }
}

impl From<&DiffUiArgs> for DiffUiOptions {
    fn from(a: &DiffUiArgs) -> Self {
        let devices = parse_matrix_devices(a.devices.as_deref()).unwrap_or_default();
        Self {
            range: a.range.clone(),
            repo: a.repo.clone(),
            scheme: a.scheme.clone(),
            out_dir: a.out_dir.clone(),
            out_md: a.out_md.clone(),
            base_dir: a.base_dir.clone(),
            head_dir: a.head_dir.clone(),
            pixel_threshold: a.pixel_threshold,
            max_changed_pct: a.max_changed_pct,
            no_pixel_budget: a.no_pixel_budget,
            states: a.states.clone(),
            launch_args: Vec::new(),
            taps: Vec::new(),
            open_url: None,
            wait_for: None,
            seed: None,
            settle_ms: DEFAULT_MATRIX_SETTLE_MS,
            capture: MatrixCapturePolicy::Auto,
            udid: a.udid.clone(),
            device_type: a.device_type.clone(),
            devices,
            runtime: a.runtime.clone(),
            min_os: a.min_os.clone(),
            stock: a.stock,
            parallel: a.parallel,
            baseline_config: a.baseline_config.clone(),
            no_baseline_config: a.no_baseline_config,
            init_baseline: a.init_baseline,
            force: a.force,
            comment_pr: a.comment_pr,
            gh_repo: a.gh_repo.clone(),
            dry_run_comment: a.dry_run_comment,
            composite_image_url: a.composite_image_url.clone(),
            run_url: a.run_url.clone(),
            open: a.open,
            upload: a.upload,
            build_id: a.build_id.clone(),
            json: a.json,
        }
    }
}

/// Complete CLI/MCP output artifact bundle for `xcloom diff-ui`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffUiCommandOutput {
    pub ok: bool,
    pub verdict: DiffUiVerdict,
    pub out_dir: PathBuf,
    pub matrix_png: PathBuf,
    pub report_json: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markdown_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_config_path: Option<PathBuf>,
    #[serde(default)]
    pub masked_pixels_total: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_ignore_regions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parallel_plan: Option<ParallelMatrixPlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parallel_telemetry: Option<ParallelMatrixTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_comment: Option<PrCommentUpsertReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_audit: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_unavailable: Option<String>,
    pub state_diff_pngs: BTreeMap<String, PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub state_base_pngs: BTreeMap<String, PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub state_head_pngs: BTreeMap<String, PathBuf>,
    pub report: DiffUiReport,
    pub markdown: String,
    /// Where the slim plan the capture simulators were leased with came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_source: Option<xcloom_sim::SlimPlanSource>,
}

fn reject_symlink_if_exists(path: &Path, label: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!("refusing symlinked {label} '{}'", path.display());
    }
    Ok(())
}

/// Write `bytes` to `dest` atomically via a sibling temporary file (`O_CREAT | O_EXCL`) and
/// `rename`, refusing a symlinked destination leaf.
pub(crate) fn write_bytes_atomic_nofollow(dest: &Path, bytes: &[u8], label: &str) -> Result<()> {
    use std::io::Write;
    reject_symlink_if_exists(dest, label)?;
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating parent directory for {label} {}", dest.display()))?;
    reject_symlink_if_exists(dest, label)?;

    let stem = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let mut nonce = [0u8; 8];
    rand::rngs::SysRng
        .try_fill_bytes(&mut nonce)
        .expect("OS CSPRNG failed");
    let tmp_path = parent.join(format!(
        ".{stem}.xcloom-tmp-{}-{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| format!("creating temp file for {label} {}", tmp_path.display()))?;
    if let Err(err) = f
        .write_all(bytes)
        .and_then(|()| crate::durable::sync_to_disk(&f))
    {
        drop(f);
        drop(fs::remove_file(&tmp_path));
        return Err(err)
            .with_context(|| format!("writing temp file for {label} {}", dest.display()));
    }
    drop(f);
    if let Err(err) = fs::rename(&tmp_path, dest) {
        drop(fs::remove_file(&tmp_path));
        return Err(err)
            .with_context(|| format!("renaming temp file into {label} {}", dest.display()));
    }
    Ok(())
}

fn write_file_atomic_no_symlink(dest: &Path, bytes: &[u8], label: &str) -> Result<()> {
    write_bytes_atomic_nofollow(dest, bytes, label)
}

/// Confine an MCP-supplied output path strictly inside `canon_repo`, rejecting `..` traversal
/// outside the repository and any symlinked leaf or intermediate component inside the repository.
pub(crate) fn confine_mcp_output_path(
    canon_repo: &Path,
    raw: &Path,
    tool_name: &str,
    label: &str,
) -> Result<PathBuf> {
    use std::path::Component;

    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        canon_repo.join(raw)
    };
    reject_symlink_if_exists(&candidate, label)?;

    // Walk up until we reach the deepest existing ancestor, collecting non-existing tail segments.
    let mut existing = candidate.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        if let Ok(meta) = fs::symlink_metadata(&existing)
            && meta.file_type().is_symlink()
        {
            bail!(
                "{tool_name}: refusing symlinked {label} '{}'",
                existing.display()
            );
        }
        let Some(name) = existing.file_name().map(std::ffi::OsStr::to_os_string) else {
            bail!(
                "{tool_name}: {label} '{}' has no existing ancestor directory",
                raw.display()
            );
        };
        tail.push(name);
        let Some(parent) = existing.parent() else {
            bail!(
                "{tool_name}: {label} '{}' has no existing ancestor directory",
                raw.display()
            );
        };
        existing = parent.to_path_buf();
    }
    tail.reverse();

    // Reject `..` or root/prefix components in the raw path's non-existing suffix.
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            // Allow `..` only if every existing prefix resolves cleanly inside `canon_repo` and
            // no unresolved `..` remains in the non-existing tail; check tail explicitly below.
        }
    }
    for seg in &tail {
        if seg == ".." || seg == "." {
            bail!(
                "{tool_name}: refusing relative traversal segment in {label} '{}'",
                raw.display()
            );
        }
    }

    let canon_existing = fs::canonicalize(&existing).with_context(|| {
        format!(
            "{tool_name}: resolving ancestor '{}' for {label}",
            existing.display()
        )
    })?;
    if !canon_existing.starts_with(canon_repo) {
        bail!(
            "{tool_name}: {label} '{}' must stay confined inside repository '{}'",
            raw.display(),
            canon_repo.display()
        );
    }

    // Refuse symlinked directories anywhere along the existing path inside `canon_repo`.
    if let Ok(rel_existing) = canon_existing.strip_prefix(canon_repo) {
        let mut cursor = canon_repo.to_path_buf();
        for comp in rel_existing.components() {
            if let Component::Normal(seg) = comp {
                cursor.push(seg);
                reject_symlink_if_exists(&cursor, label)?;
            }
        }
    }
    // Also reject when the caller pointed directly at a symlink inside `canon_repo` whose target
    // happens to stay inside `canon_repo` (canonicalize would otherwise hide that symlink).
    if let Ok(rel_raw) = existing.strip_prefix(canon_repo) {
        let mut cursor = canon_repo.to_path_buf();
        for comp in rel_raw.components() {
            if let Component::Normal(seg) = comp {
                cursor.push(seg);
                reject_symlink_if_exists(&cursor, label)?;
            }
        }
    } else if let Ok(meta) = fs::symlink_metadata(&existing)
        && meta.file_type().is_symlink()
    {
        bail!(
            "{tool_name}: refusing symlinked {label} '{}'",
            existing.display()
        );
    }

    let mut confined = canon_existing;
    for seg in tail {
        confined.push(seg);
    }
    if !confined.starts_with(canon_repo) {
        bail!(
            "{tool_name}: {label} '{}' escapes repository '{}'",
            raw.display(),
            canon_repo.display()
        );
    }
    reject_symlink_if_exists(&confined, label)?;
    Ok(confined)
}

fn create_diff_ui_scratch_tempdir() -> Result<tempfile::TempDir> {
    if let Some(cache_dir) = xcloom_core::cache_root::cache_root_override() {
        let parent = cache_dir.join("diff-ui-scratch");
        fs::create_dir_all(&parent).with_context(|| {
            format!(
                "creating XCLOOM_LOCAL_CACHE_DIR/XCLOOM_CACHE_DIR diff-ui scratch dir {}",
                parent.display()
            )
        })?;
        return tempfile::Builder::new()
            .prefix("diff-ui-")
            .tempdir_in(&parent)
            .with_context(|| {
                format!(
                    "creating diff-ui scratch tempdir under {}",
                    parent.display()
                )
            });
    }
    tempfile::tempdir().context("creating diff-ui scratch dir")
}

fn sanitize_filename_token(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        "state".to_string()
    } else {
        clean
    }
}

fn collect_png_map(dir: &Path) -> Result<BTreeMap<String, PathBuf>> {
    if !dir.is_dir() {
        bail!("artifact directory does not exist: {}", dir.display());
    }
    let mut all_pngs = BTreeMap::new();
    let rd = fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?;
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let is_png = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("png"));
        if !is_png {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            all_pngs.insert(stem.to_string(), path);
        }
    }
    // Prefer individual state frames over composite stitches when both are present.
    if all_pngs.len() > 1 {
        all_pngs.remove("composite");
        all_pngs.remove("diff-matrix");
    }
    Ok(all_pngs)
}

fn matrix_cell_to_layout_report(cell: &MatrixCellReport) -> LayoutAuditReport {
    let issues: Vec<LayoutAuditIssue> = cell
        .findings
        .iter()
        .map(|f| LayoutAuditIssue {
            code: f.code.clone(),
            severity: f.severity.clone(),
            element_id: Some(f.element_id.clone()),
            related_element_id: None,
            message: format!(
                "{} ({:.0},{:.0} {:.0}x{:.0}pt)",
                f.message, f.frame.x, f.frame.y, f.frame.w, f.frame.h
            ),
            suggestion: format!("Inspect {} in state {}", f.element_id, cell.label),
        })
        .collect();
    let mut score: u8 = 100;
    for issue in &issues {
        let penalty = match issue.severity.to_ascii_lowercase().as_str() {
            "error" | "critical" => 25,
            "warning" | "warn" => 10,
            _ => 2,
        };
        score = score.saturating_sub(penalty);
    }
    let passed = !issues.iter().any(|i| {
        matches!(
            i.severity.to_ascii_lowercase().as_str(),
            "error" | "critical" | "warning" | "warn"
        )
    });
    LayoutAuditReport {
        node_id: cell.id.clone(),
        viewport_width_pt: f64::from(cell.width_pt),
        viewport_height_pt: f64::from(cell.height_pt),
        passed,
        score,
        issues,
        evidence: "snapshot".to_string(),
        source: "uikit_view_hierarchy".to_string(),
        limitations: Vec::new(),
    }
}

struct DirAuxArtifacts {
    labels: BTreeMap<String, String>,
    layouts: BTreeMap<String, LayoutAuditReport>,
    fallback_layout: Option<LayoutAuditReport>,
    matrix_findings: BTreeMap<String, Vec<MatrixLayoutFinding>>,
    feel: Option<FeelSnapshot>,
    size: Option<BinarySizeSnapshot>,
}

fn load_feel_snapshot_file(path: &Path) -> Result<Option<FeelSnapshot>> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let val: Value =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    if let Ok(audit) = serde_json::from_value::<FeelAuditReport>(val.clone()) {
        return Ok(Some(FeelSnapshot::from_feel_audit_report(&audit)));
    }
    if (val.get("scroll_jumps_count").is_some()
        || val.get("max_hitch_ms").is_some() && val.get("flicker_detected").is_none())
        && let Ok(summary) = serde_json::from_value::<CanvasNodeFeelSummary>(val.clone())
    {
        return Ok(Some(FeelSnapshot::from_canvas_feel_summary(&summary)));
    }
    let snap: FeelSnapshot = serde_json::from_value(val)
        .with_context(|| format!("decoding FeelSnapshot from {}", path.display()))?;
    Ok(Some(snap))
}

fn load_xray_snapshot_file(path: &Path) -> Result<Option<BinarySizeSnapshot>> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let val: Value =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    let target = val.get("report").filter(|v| v.is_object()).unwrap_or(&val);
    let snap = BinarySizeSnapshot::from_xray_json(target)
        .with_context(|| format!("decoding BinarySizeSnapshot from {}", path.display()))?;
    Ok(Some(snap))
}

fn load_dir_aux_artifacts(dir: &Path) -> Result<DirAuxArtifacts> {
    let mut labels = BTreeMap::new();
    let mut layouts = BTreeMap::new();
    let mut fallback_layout = None;
    let mut matrix_findings = BTreeMap::new();

    let manifest_p = dir.join("manifest.json");
    if manifest_p.is_file() {
        let raw = fs::read_to_string(&manifest_p)
            .with_context(|| format!("reading {}", manifest_p.display()))?;
        if let Ok(resp) = serde_json::from_str::<MatrixActResponse>(&raw) {
            for cell in &resp.cells {
                let stem_key = cell
                    .cell_png_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(String::from)
                    .unwrap_or_else(|| cell.id.clone());
                labels.insert(stem_key.clone(), cell.label.clone());
                labels.insert(cell.id.clone(), cell.label.clone());
                let rep = matrix_cell_to_layout_report(cell);
                layouts.insert(stem_key.clone(), rep.clone());
                layouts.insert(cell.id.clone(), rep);
                matrix_findings.insert(stem_key, cell.findings.clone());
                matrix_findings.insert(cell.id.clone(), cell.findings.clone());
            }
        }
    }

    let layout_p = dir.join("layout.json");
    if layout_p.is_file() {
        let raw = fs::read_to_string(&layout_p)
            .with_context(|| format!("reading {}", layout_p.display()))?;
        let val: Value = serde_json::from_str(&raw)
            .with_context(|| format!("parsing {}", layout_p.display()))?;
        if let Ok(single) = serde_json::from_value::<LayoutAuditReport>(val.clone()) {
            fallback_layout = Some(single);
        } else if let Ok(map) = serde_json::from_value::<BTreeMap<String, LayoutAuditReport>>(val) {
            for (k, v) in map {
                layouts.insert(k, v);
            }
        } else {
            bail!(
                "{} must be a LayoutAuditReport object or map of state_id -> LayoutAuditReport",
                layout_p.display()
            );
        }
    }

    // Per-state `<state>.layout.json` files take precedence when present.
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Some(state_id) = fname.strip_suffix(".layout.json") {
                let raw =
                    fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
                let rep: LayoutAuditReport = serde_json::from_str(&raw)
                    .with_context(|| format!("parsing {}", p.display()))?;
                layouts.insert(state_id.to_string(), rep);
            }
        }
    }

    let feel = load_feel_snapshot_file(&dir.join("feel.json"))?;
    let size = load_xray_snapshot_file(&dir.join("xray.json"))?;

    Ok(DirAuxArtifacts {
        labels,
        layouts,
        fallback_layout,
        matrix_findings,
        feel,
        size,
    })
}

fn png_header_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() >= 24 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if w > 0 && h > 0 {
            return Some((w, h));
        }
    }
    None
}

fn friendly_state_label_with_dims(state_id: &str, dims: Option<(u32, u32)>) -> String {
    match state_id {
        "light_standard" => match dims {
            Some((w, h)) => format!("Light {w}x{h}"),
            None => "Light".to_string(),
        },
        "dark_standard" => match dims {
            Some((w, h)) => format!("Dark {w}x{h}"),
            None => "Dark".to_string(),
        },
        "compact_se" => match dims {
            Some((w, h)) => format!("Compact {w}x{h}"),
            None => "Compact".to_string(),
        },
        "dark_ax_xxxl" => "Dark + AX-XXXL".to_string(),
        "light_ax_xxxl" => "Light + AX-XXXL".to_string(),
        "rtl" => match dims {
            Some((w, h)) => format!("RTL {w}x{h}"),
            None => "RTL".to_string(),
        },
        "dark_rtl" => "Dark + RTL".to_string(),
        // Other ids are the capture's own names (`cell-dark_ax_xxxl`); rewriting them would
        // print a label no file or flag uses.
        other => other.to_string(),
    }
}

#[cfg(test)]
fn friendly_state_label(state_id: &str) -> String {
    friendly_state_label_with_dims(state_id, None)
}

/// Write a starter `.xcloom-ui-baseline.json` file atomically (`O_CREAT | O_EXCL` unless `force`
/// is true), refusing symlinks.
pub(crate) fn init_baseline_config_file(
    repo_root: &Path,
    explicit_path: Option<&Path>,
    force: bool,
) -> Result<PathBuf> {
    let dest = explicit_path
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join(DIFF_UI_BASELINE_FILENAME));
    reject_symlink_if_exists(&dest, "baseline_config")?;
    let template = render_default_baseline_template();
    if force {
        write_file_atomic_no_symlink(&dest, template.as_bytes(), "baseline_config")?;
    } else {
        if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "creating parent directory for baseline config {}",
                    dest.display()
                )
            })?;
        }
        reject_symlink_if_exists(&dest, "baseline_config")?;
        let mut f = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(CliError::err(
                    "baseline_exists",
                    format!(
                        "baseline config already exists at '{}' (pass --force to overwrite)",
                        dest.display()
                    ),
                ));
            }
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!(
                    "creating starter baseline config '{}'",
                    dest.display()
                )));
            }
        };
        f.write_all(template.as_bytes())
            .and_then(|()| crate::durable::sync_to_disk(&f))
            .with_context(|| format!("writing starter baseline config '{}'", dest.display()))?;
    }
    Ok(fs::canonicalize(&dest).unwrap_or(dest))
}

struct CompareDirsRequest<'a> {
    repo_root: &'a Path,
    base_dir: &'a Path,
    head_dir: &'a Path,
    base_ref: String,
    head_ref: String,
    base_commit: Option<String>,
    head_commit: Option<String>,
    scheme: Option<String>,
    out_dir: &'a Path,
    out_md: Option<&'a Path>,
    pixel_threshold: Option<u8>,
    max_changed_pct: Option<f64>,
    no_pixel_budget: bool,
    baseline_config: Option<&'a Path>,
    no_baseline_config: bool,
    parallel_plan: Option<ParallelMatrixPlan>,
    parallel_telemetry: Option<ParallelMatrixTelemetry>,
    comment_pr: Option<u64>,
    gh_repo: Option<&'a str>,
    dry_run_comment: bool,
    composite_image_url: Option<&'a str>,
    run_url: Option<&'a str>,
    size_unavailable: Option<String>,
}

fn validate_pixel_budget_flags(no_pixel_budget: bool, max_changed_pct: Option<f64>) -> Result<()> {
    if no_pixel_budget && max_changed_pct.is_some() {
        return Err(CliError::err(
            "usage_error",
            "cannot combine `no_pixel_budget` (`--no-pixel-budget`) with `max_changed_pct` (`--max-changed-pct`)",
        ));
    }
    if let Some(pct) = max_changed_pct
        && (!pct.is_finite() || !(0.0..=100.0).contains(&pct))
    {
        return Err(CliError::err(
                "usage_error",
                format!(
                    "`max_changed_pct` (`--max-changed-pct`) must be a finite percentage in 0.0..=100.0 (got {pct})"
                ),
            ));
    }
    Ok(())
}

fn compare_artifact_directories(req: CompareDirsRequest<'_>) -> Result<DiffUiCommandOutput> {
    validate_pixel_budget_flags(req.no_pixel_budget, req.max_changed_pct)?;
    let base_pngs = collect_png_map(req.base_dir)?;
    let head_pngs = collect_png_map(req.head_dir)?;

    let mut matched_keys: Vec<String> = base_pngs
        .keys()
        .filter(|k| head_pngs.contains_key(*k))
        .cloned()
        .collect();
    matched_keys.sort();

    let mut missing_in_head: Vec<String> = base_pngs
        .keys()
        .filter(|k| !head_pngs.contains_key(*k))
        .cloned()
        .collect();
    missing_in_head.sort();

    let mut added_in_head: Vec<String> = head_pngs
        .keys()
        .filter(|k| !base_pngs.contains_key(*k))
        .cloned()
        .collect();
    added_in_head.sort();

    if matched_keys.is_empty() {
        let base_names: Vec<&str> = base_pngs.keys().map(String::as_str).collect();
        let head_names: Vec<&str> = head_pngs.keys().map(String::as_str).collect();
        bail!(
            "no matching PNG filenames found between base ({}) [{}] and head ({}) [{}]",
            req.base_dir.display(),
            base_names.join(", "),
            req.head_dir.display(),
            head_names.join(", ")
        );
    }

    let loaded_baseline = if req.no_baseline_config {
        None
    } else {
        discover_baseline_config(req.repo_root, req.baseline_config)?
    };
    let baseline_config_path = loaded_baseline.as_ref().map(|(p, _)| p.clone());
    let baseline_cfg = loaded_baseline.as_ref().map(|(_, c)| c);

    let base_aux = load_dir_aux_artifacts(req.base_dir)?;
    let head_aux = load_dir_aux_artifacts(req.head_dir)?;

    reject_symlink_if_exists(req.out_dir, "out_dir")?;
    fs::create_dir_all(req.out_dir).with_context(|| {
        format!(
            "creating diff-ui output directory {}",
            req.out_dir.display()
        )
    })?;
    let canon_out_dir = fs::canonicalize(req.out_dir).unwrap_or_else(|_| req.out_dir.to_path_buf());

    let mut state_inputs = Vec::with_capacity(matched_keys.len());
    let mut composite_inputs = Vec::with_capacity(matched_keys.len());
    let mut state_diff_pngs = BTreeMap::new();
    let mut state_base_pngs = BTreeMap::new();
    let mut state_head_pngs = BTreeMap::new();
    let mut masked_pixels_total: u64 = 0;
    let mut active_ignore_regions: Vec<String> = Vec::new();
    let mut seen_ignore_regions: BTreeSet<String> = BTreeSet::new();

    for state_id in &matched_keys {
        let base_png_bytes = fs::read(&base_pngs[state_id])
            .with_context(|| format!("reading base PNG {}", base_pngs[state_id].display()))?;
        let head_png_bytes = fs::read(&head_pngs[state_id])
            .with_context(|| format!("reading head PNG {}", head_pngs[state_id].display()))?;
        state_base_pngs.insert(state_id.clone(), base_pngs[state_id].clone());
        state_head_pngs.insert(state_id.clone(), head_pngs[state_id].clone());

        let frame_dims = png_header_dimensions(&head_png_bytes)
            .or_else(|| png_header_dimensions(&base_png_bytes));
        let label = head_aux
            .labels
            .get(state_id)
            .or_else(|| base_aux.labels.get(state_id))
            .cloned()
            .unwrap_or_else(|| friendly_state_label_with_dims(state_id, frame_dims));

        let base_layout = base_aux
            .layouts
            .get(state_id)
            .or(base_aux.fallback_layout.as_ref());
        let head_layout = head_aux
            .layouts
            .get(state_id)
            .or(head_aux.fallback_layout.as_ref());

        let layout_diff = match (base_layout, head_layout) {
            (Some(b), Some(h)) => Some(diff_layout_audits(b, h)),
            _ => None,
        };

        let mut new_issue_rects: Vec<IssueAnnotationRect> = Vec::new();
        if let Some(ref ldiff) = layout_diff {
            for issue in &ldiff.new_issues {
                if let Some(rect) = extract_issue_annotation_rect(issue) {
                    new_issue_rects.push(rect);
                }
            }
            if new_issue_rects.is_empty()
                && !ldiff.new_issues.is_empty()
                && let Some(findings) = head_aux.matrix_findings.get(state_id)
            {
                let new_codes: BTreeSet<&str> =
                    ldiff.new_issues.iter().map(|i| i.code.as_str()).collect();
                let filtered: Vec<MatrixLayoutFinding> = findings
                    .iter()
                    .filter(|f| new_codes.contains(f.code.as_str()))
                    .cloned()
                    .collect();
                new_issue_rects.extend(annotation_rects_from_matrix_findings(&filtered));
            }
        }

        let (eff_threshold, ignore_regions) = if let Some(cfg) = baseline_cfg {
            let resolved =
                cfg.resolve_for_state(state_id, req.pixel_threshold, req.max_changed_pct)?;
            (resolved.pixel_threshold, resolved.ignore_regions)
        } else {
            (
                req.pixel_threshold.unwrap_or(DEFAULT_PIXEL_THRESHOLD),
                Vec::new(),
            )
        };

        let visual = compare_png_frames_with_masks(
            &base_png_bytes,
            &head_png_bytes,
            &PixelDiffOptions {
                pixel_threshold: eff_threshold,
                render_composite: true,
                state_label: Some(label.clone()),
                new_issue_rects,
                annotation_scale: 1.0,
            },
            &ignore_regions,
        )
        .with_context(|| format!("comparing PNG frames for state '{state_id}'"))?;

        masked_pixels_total = masked_pixels_total.saturating_add(visual.masked_pixels);
        for region_label in &visual.active_ignore_regions {
            if seen_ignore_regions.insert(region_label.clone()) {
                active_ignore_regions.push(region_label.clone());
            }
        }

        let safe_stem = sanitize_filename_token(state_id);
        let diff_png_path = canon_out_dir.join(format!("{safe_stem}.diff.png"));
        write_file_atomic_no_symlink(&diff_png_path, &visual.panel_png, "state diff PNG")?;
        state_diff_pngs.insert(state_id.clone(), diff_png_path);

        let new_layout_issues = layout_diff.as_ref().map_or(0, |l| l.new_issues.len());
        composite_inputs.push(StateDiffCompositeInput {
            state_id: state_id.clone(),
            label: label.clone(),
            panel_png: visual.panel_png.clone(),
            changed_percent: visual.changed_percent,
            new_layout_issues,
            size_mismatch: visual.size_mismatch,
        });

        state_inputs.push(DiffUiStateInput {
            state_id: state_id.clone(),
            label,
            visual,
            layout: layout_diff,
        });
    }

    let matrix_png_bytes = compose_diff_ui_matrix_png(&composite_inputs)
        .context("stitching diff-ui composite matrix PNG")?;
    let matrix_png_path = canon_out_dir.join("diff-matrix.png");
    write_file_atomic_no_symlink(&matrix_png_path, &matrix_png_bytes, "diff-matrix.png")?;

    let budgets = if req.no_pixel_budget {
        let mut b = baseline_cfg
            .map(|cfg| cfg.to_diff_ui_budgets(None))
            .unwrap_or_default();
        b.max_changed_percent = None;
        b.per_state_max_changed_percent.clear();
        b.warn_changed_percent = None;
        b.no_pixel_budget = true;
        b.budget_source = Some("disabled".to_string());
        b
    } else if let Some(cfg) = baseline_cfg {
        let mut b = cfg.to_diff_ui_budgets(req.max_changed_pct);
        let src = if req.max_changed_pct.is_some() {
            "cli"
        } else if b.max_changed_percent.is_some() || !b.per_state_max_changed_percent.is_empty() {
            "baseline_config"
        } else {
            "default"
        };
        b.budget_source = Some(src.to_string());
        b
    } else {
        let src = if req.max_changed_pct.is_some() {
            "cli"
        } else {
            "default"
        };
        DiffUiBudgets {
            max_changed_percent: req.max_changed_pct,
            budget_source: Some(src.to_string()),
            ..DiffUiBudgets::default()
        }
    };

    let mut report = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: req.base_ref,
        head_ref: req.head_ref,
        base_commit: req.base_commit,
        head_commit: req.head_commit,
        states: state_inputs,
        missing_in_head,
        added_in_head,
        feel_base: base_aux.feel,
        feel_head: head_aux.feel,
        size_base: base_aux.size,
        size_head: head_aux.size,
        budgets,
    })?;
    if let Some(ref reason) = req.size_unavailable {
        report
            .warn_reasons
            .push(format!("size_unavailable: {reason}"));
        if report.verdict == DiffUiVerdict::Pass {
            report.verdict = DiffUiVerdict::Warn;
        }
    }

    let report_json_path = canon_out_dir.join("diff-ui-report.json");
    let mut report_doc = serde_json::to_value(&report)?;
    if let Some(obj) = report_doc.as_object_mut() {
        if let Some(ref reason) = req.size_unavailable {
            obj.insert("size_unavailable".to_string(), json!(reason));
        }
        if let Some(ref cfg_path) = baseline_config_path {
            obj.insert("baseline_config_path".to_string(), json!(cfg_path));
        }
        if masked_pixels_total > 0 {
            obj.insert(
                "masked_pixels_total".to_string(),
                json!(masked_pixels_total),
            );
        }
        if !active_ignore_regions.is_empty() {
            obj.insert(
                "active_ignore_regions".to_string(),
                json!(&active_ignore_regions),
            );
        }
        if let Some(ref plan) = req.parallel_plan {
            obj.insert("parallel_plan".to_string(), serde_json::to_value(plan)?);
        }
        if let Some(ref telemetry) = req.parallel_telemetry {
            obj.insert(
                "parallel_telemetry".to_string(),
                serde_json::to_value(telemetry)?,
            );
        }
    }
    write_file_atomic_no_symlink(
        &report_json_path,
        &serde_json::to_vec_pretty(&report_doc)?,
        "diff-ui-report.json",
    )?;

    let image_ref = if let Some(md_p) = req.out_md {
        let md_parent = md_p
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .and_then(|p| fs::canonicalize(p).ok());
        match md_parent {
            Some(mp) => matrix_png_path
                .strip_prefix(&mp)
                .map(|rel| rel.to_string_lossy().into_owned())
                .unwrap_or_else(|_| matrix_png_path.display().to_string()),
            None => matrix_png_path.display().to_string(),
        }
    } else {
        "diff-matrix.png".to_string()
    };

    let markdown = render_diff_ui_markdown(&report, Some(&image_ref));
    let mut written_md = None;
    if let Some(md_path) = req.out_md {
        write_file_atomic_no_symlink(md_path, markdown.as_bytes(), "out_md")?;
        written_md = Some(fs::canonicalize(md_path).unwrap_or_else(|_| md_path.to_path_buf()));
    }

    let pr_comment = if req.comment_pr.is_some() || req.dry_run_comment {
        let pr_body = render_pr_comment_body(
            &report,
            &PrCommentRenderOptions {
                scheme: req.scheme.clone(),
                composite_image_url: req
                    .composite_image_url
                    .map(str::to_string)
                    .or_else(|| Some(image_ref.clone())),
                state_image_urls: BTreeMap::new(),
                baseline_config_path: baseline_config_path
                    .as_ref()
                    .map(|p| p.display().to_string()),
                repro_command: None,
                run_url: req.run_url.map(str::to_string),
            },
        );
        if let Some(pr_number) = req.comment_pr {
            Some(upsert_github_pr_comment(&PrCommentUpsertOptions {
                pr_number,
                gh_repo: req.gh_repo.map(str::to_string),
                scheme: req.scheme.clone(),
                body: pr_body,
                dry_run: req.dry_run_comment,
                repo_dir: Some(req.repo_root.to_path_buf()),
            })?)
        } else {
            if let Some(slug) = req.gh_repo {
                validate_gh_repo(slug)?;
            }
            Some(PrCommentUpsertReport {
                action: PrCommentUpsertAction::DryRun,
                dry_run: true,
                pr_number: 0,
                gh_repo: req.gh_repo.map(str::to_string),
                marker: format_pr_comment_marker(req.scheme.as_deref())?,
                comment_id: None,
                comment_url: None,
                planned_endpoint: "dry-run (pass --comment-pr <N> to target a GitHub PR)"
                    .to_string(),
                body: pr_body,
            })
        }
    } else {
        None
    };

    Ok(DiffUiCommandOutput {
        ok: report.verdict != DiffUiVerdict::Fail,
        verdict: report.verdict,
        out_dir: canon_out_dir,
        matrix_png: matrix_png_path,
        report_json: report_json_path,
        markdown_path: written_md,
        baseline_config_path,
        masked_pixels_total,
        active_ignore_regions,
        parallel_plan: req.parallel_plan,
        parallel_telemetry: req.parallel_telemetry,
        pr_comment,
        cloud_audit: None,
        size_unavailable: req.size_unavailable,
        state_diff_pngs,
        state_base_pngs,
        state_head_pngs,
        report,
        markdown,
        slim_source: None,
    })
}

/// Retains the detached worktrees and scratch tempdir until every `spawn_blocking` parallel shard
/// thread has joined and dropped its `Arc` clone, preventing `DiffUiWorktreePair::drop` from
/// racing active simulator installs/launches on cancellation.
struct WorktreeRetention {
    worktrees: DiffUiWorktreePair,
    _scratch_root: tempfile::TempDir,
}

struct DiffUiShardRunner {
    handle: tokio::runtime::Handle,
    app_path: PathBuf,
    bundle_id: String,
    probe_dylib_path: PathBuf,
    cells_by_id: BTreeMap<String, MatrixCellSpec>,
    slim_plan: Option<AppSlimPlan>,
    sim_target: SimLeaseTarget,
    seed: Option<String>,
    open_url: Option<String>,
    taps: Vec<String>,
    wait_for: Option<String>,
    capture_settings: MatrixCaptureSettings,
}

impl MatrixShardRunner for DiffUiShardRunner {
    type Output = MatrixRawCellCapture;

    fn run_shard(
        &self,
        shard: &MatrixStateShard,
        cancel: &AtomicBool,
    ) -> Result<Vec<Self::Output>> {
        if cancel.load(Ordering::Acquire) {
            bail!(
                "diff-ui shard {} canceled before simulator lease",
                shard.shard_index
            );
        }
        let shard_cells: Vec<MatrixCellSpec> = shard
            .states
            .iter()
            .map(|id| {
                self.cells_by_id
                    .get(id)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("unknown diff-ui matrix cell id '{id}'"))
            })
            .collect::<Result<Vec<_>>>()?;

        let sim_guard = SimLeaseGuard::acquire_for_target(&self.sim_target, self.slim_plan.clone())
            .with_context(|| {
                format!(
                    "acquiring simulator for diff-ui shard {}",
                    shard.shard_index
                )
            })?;
        if cancel.load(Ordering::Acquire) {
            let _ = sim_guard.release();
            bail!(
                "diff-ui shard {} canceled after simulator lease",
                shard.shard_index
            );
        }
        let udid = sim_guard.udid().to_string();
        let res = self.handle.block_on(run_matrix_capture_on_sim(
            &udid,
            &self.app_path,
            &self.bundle_id,
            &self.probe_dylib_path,
            self.seed.as_deref(),
            self.open_url.as_deref(),
            &self.taps,
            self.wait_for.as_deref(),
            &shard_cells,
            &self.capture_settings,
            cancel,
        ));
        let release_res = sim_guard.release();
        let raw_cells = res?.cells;
        release_res.with_context(|| {
            format!(
                "shutting down leased simulator after diff-ui shard {}",
                shard.shard_index
            )
        })?;
        Ok(raw_cells)
    }
}

#[allow(clippy::too_many_arguments)]
async fn capture_ref_matrix_parallel(
    plan: &ParallelMatrixPlan,
    worktree_dir: &Path,
    app_path: &Path,
    probe_dylib_path: &Path,
    cells: &[MatrixCellSpec],
    slim_plan: Option<AppSlimPlan>,
    sim_target: SimLeaseTarget,
    effective_opts: &DiffUiOptions,
    artifact_out_dir: &Path,
    worktree_retention: Arc<WorktreeRetention>,
    cancel_ctx: &ParallelCancelContext,
) -> Result<ParallelMatrixTelemetry> {
    let bundle_id = resolve_app_bundle_id(app_path, None)?;
    let cells_by_id: BTreeMap<String, MatrixCellSpec> =
        cells.iter().map(|c| (c.id.clone(), c.clone())).collect();
    let runner = DiffUiShardRunner {
        handle: tokio::runtime::Handle::current(),
        app_path: app_path.to_path_buf(),
        bundle_id,
        probe_dylib_path: probe_dylib_path.to_path_buf(),
        cells_by_id,
        slim_plan,
        sim_target,
        seed: effective_opts.seed.clone(),
        open_url: effective_opts.open_url.clone(),
        taps: effective_opts.taps.clone(),
        wait_for: effective_opts.wait_for.clone(),
        capture_settings: effective_opts.capture_settings(),
    };
    let plan_clone = plan.clone();
    let cancel_flag = Arc::clone(&cancel_ctx.cancel);
    let worker_guard = cancel_ctx.track_worker();
    let outcome = tokio::task::spawn_blocking(move || {
        // Drop order is LIFO: `worktree_retention` drops strictly AFTER
        // `execute_parallel_matrix_shards_with_cancel` joins every scoped shard thread, and
        // `worker_guard` drops last so `wait_workers_idle()` observes cleanup completion.
        let _worker_guard = worker_guard;
        let _worktree_retention = worktree_retention;
        execute_parallel_matrix_shards_with_cancel(&plan_clone, &runner, cancel_flag)
    })
    .await
    .context("joining parallel diff-ui shard coordinator")??;
    let raw_cells: Vec<MatrixRawCellCapture> =
        outcome.items.into_iter().map(|it| it.output).collect();
    let repo_copy = worktree_dir.to_path_buf();
    let out_copy = artifact_out_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        persist_standalone_matrix_output(
            &repo_copy,
            Some(&out_copy),
            &raw_cells,
            false,
            None,
            SettleMode::None,
            0,
        )
    })
    .await
    .context("joining matrix stitch worker")??;
    Ok(outcome.telemetry)
}

#[allow(clippy::too_many_arguments)]
async fn capture_ref_matrix_on_leased_sim(
    udid: &str,
    worktree_dir: &Path,
    app_path: &Path,
    probe_dylib_path: &Path,
    cells: &[MatrixCellSpec],
    effective_opts: &DiffUiOptions,
    artifact_out_dir: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    let bundle_id = resolve_app_bundle_id(app_path, None)?;
    let capture_settings = effective_opts.capture_settings();
    let raw_cells = run_matrix_capture_on_sim(
        udid,
        app_path,
        &bundle_id,
        probe_dylib_path,
        effective_opts.seed.as_deref(),
        effective_opts.open_url.as_deref(),
        &effective_opts.taps,
        effective_opts.wait_for.as_deref(),
        cells,
        &capture_settings,
        cancel,
    )
    .await?
    .cells;
    let repo_copy = worktree_dir.to_path_buf();
    let out_copy = artifact_out_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        persist_standalone_matrix_output(
            &repo_copy,
            Some(&out_copy),
            &raw_cells,
            false,
            None,
            SettleMode::None,
            0,
        )
    })
    .await
    .context("joining matrix stitch worker")??;
    Ok(())
}

async fn build_worktree_sim_app(
    worktree_dir: &Path,
    derived_data_dir: PathBuf,
    work_dir: PathBuf,
    scheme: Option<&str>,
    quiet: bool,
) -> Result<PathBuf> {
    let build_res = run_local_pipeline(LocalBuildOptions {
        repo_dir: worktree_dir.to_path_buf(),
        mode: "build".to_string(),
        scheme: scheme.unwrap_or_default().to_string(),
        platform: "ios-simulator".to_string(),
        engine: LocalBuildEngine::Auto,
        derived_data_dir_override: Some(derived_data_dir),
        work_dir_override: Some(work_dir),
        quiet,
        ..Default::default()
    })
    .await?;
    if build_res["status"].as_str() != Some("succeeded") {
        bail!(
            "diff-ui build failed in {}: {}",
            worktree_dir.display(),
            build_res["error"]
                .as_str()
                .unwrap_or("unknown build failure")
        );
    }
    let app_path = PathBuf::from(build_res["app_path"].as_str().ok_or_else(|| {
        anyhow::anyhow!(
            "diff-ui build in {} succeeded without producing an `.app` bundle",
            worktree_dir.display()
        )
    })?);
    Ok(app_path)
}

/// Count actionable findings for a hosted `diff-ui` Cloud audit: every new layout regression
/// plus every non-layout blocking failure reason (pixel-budget overruns, missing baseline states,
/// feel regressions, binary size budget overruns), guaranteeing `findings_count >= 1` whenever
/// `report.verdict == DiffUiVerdict::Fail`.
pub(crate) fn compute_diff_ui_audit_findings_count(report: &DiffUiReport) -> usize {
    let layout_new_issues: usize = report
        .states
        .iter()
        .map(|s| s.layout.as_ref().map_or(0, |l| l.new_issues.len()))
        .sum();
    let non_layout_fail_reasons = report
        .fail_reasons
        .iter()
        .filter(|reason| {
            !reason.contains("new critical layout regression(s)")
                && !reason.contains("new layout warning(s)")
        })
        .count();
    let mut total = layout_new_issues + non_layout_fail_reasons;
    if report.verdict == DiffUiVerdict::Fail && total == 0 {
        total = report.fail_reasons.len().max(1);
    }
    total
}

/// Whether `diff-ui` uploads to XCLoom Cloud without `--upload`: only for a real PR comment
/// (`--comment-pr` without `--dry-run-comment`; a dry run must not publish screenshots), when the
/// caller gave no `--composite-image-url` of its own and cloud credentials are present.
pub(crate) fn should_auto_upload(
    comment_pr: Option<u64>,
    dry_run_comment: bool,
    composite_image_url: Option<&str>,
    has_credentials: bool,
) -> bool {
    comment_pr.is_some() && !dry_run_comment && composite_image_url.is_none() && has_credentials
}

async fn finalize_diff_ui_cloud_and_pr(
    mut out: DiffUiCommandOutput,
    repo_root: &Path,
    opts: &DiffUiOptions,
) -> Result<DiffUiCommandOutput> {
    let wants_pr = opts.comment_pr.is_some() || opts.dry_run_comment;
    let should_auto_upload = should_auto_upload(
        opts.comment_pr,
        opts.dry_run_comment,
        opts.composite_image_url.as_deref(),
        xcloom_core::config::CloudCredentials::resolve_effective(None, None).is_some(),
    );

    let mut hosted_composite_url: Option<String> = None;
    let mut hosted_audit_url: Option<String> = None;

    if opts.upload || should_auto_upload {
        let (repo_slug, branch, commit_sha) = crate::cloud_cli::detect_git_context(repo_root);
        let verdict = match out.verdict {
            DiffUiVerdict::Pass => "pass",
            DiffUiVerdict::Warn => "warn",
            DiffUiVerdict::Fail => "fail",
        };
        let findings_count = compute_diff_ui_audit_findings_count(&out.report);
        let report_json = fs::read_to_string(&out.report_json).unwrap_or_else(|_| {
            serde_json::to_string(&out.report).unwrap_or_else(|_| "{}".to_string())
        });
        let primary_state_id = out
            .report
            .states
            .iter()
            .find(|s| {
                s.visual.changed_percent > 0.0
                    || s.visual.size_mismatch
                    || s.layout.as_ref().is_some_and(|l| !l.new_issues.is_empty())
            })
            .or_else(|| out.report.states.first())
            .map(|s| s.state_id.as_str());
        let primary_base_png =
            primary_state_id.and_then(|id| out.state_base_pngs.get(id).map(PathBuf::as_path));
        let primary_head_png =
            primary_state_id.and_then(|id| out.state_head_pngs.get(id).map(PathBuf::as_path));
        let primary_diff_png =
            primary_state_id.and_then(|id| out.state_diff_pngs.get(id).map(PathBuf::as_path));
        let primary_tok = primary_state_id.map(sanitize_filename_token);
        let primary_base_name =
            primary_base_png.and_then(|_| primary_tok.as_deref().map(|t| format!("{t}_base.png")));
        let primary_head_name =
            primary_head_png.and_then(|_| primary_tok.as_deref().map(|t| format!("{t}_head.png")));
        let primary_diff_name =
            primary_diff_png.and_then(|_| primary_tok.as_deref().map(|t| format!("{t}_diff.png")));

        let mut extra_assets: Vec<(String, PathBuf)> = Vec::new();
        for (state, p) in &out.state_base_pngs {
            let name = format!("{}_base.png", sanitize_filename_token(state));
            if primary_base_name.as_deref() != Some(name.as_str()) {
                extra_assets.push((name, p.clone()));
            }
        }
        for (state, p) in &out.state_head_pngs {
            let name = format!("{}_head.png", sanitize_filename_token(state));
            if primary_head_name.as_deref() != Some(name.as_str()) {
                extra_assets.push((name, p.clone()));
            }
        }
        for (state, p) in &out.state_diff_pngs {
            let name = format!("{}_diff.png", sanitize_filename_token(state));
            if primary_diff_name.as_deref() != Some(name.as_str()) {
                extra_assets.push((name, p.clone()));
            }
        }
        let upload_res =
            crate::cloud_cli::upload_cloud_audit(crate::cloud_cli::CloudAuditUploadRequest {
                kind: "diff-ui",
                repo: &repo_slug,
                pr_number: opts.comment_pr,
                build_id: opts.build_id.as_deref(),
                branch: &branch,
                commit_sha: &commit_sha,
                verdict,
                findings_count,
                report_json,
                composite_png: Some(&out.matrix_png),
                base_png: primary_base_png,
                base_png_name: primary_base_name,
                head_png: primary_head_png,
                head_png_name: primary_head_name,
                diff_png: primary_diff_png,
                diff_png_name: primary_diff_name,
                extra_assets,
            })
            .await;
        match upload_res {
            Ok(uploaded) => {
                hosted_composite_url = uploaded["composite_image_url"].as_str().map(str::to_string);
                hosted_audit_url = uploaded["url"].as_str().map(str::to_string);
                out.cloud_audit = Some(uploaded);
            }
            Err(err) if opts.upload => return Err(err),
            Err(err) => {
                if !opts.json {
                    eprintln!(
                        "xcloom diff-ui: warning: auto-upload to XCLoom Cloud failed (falling back to local image path): {err:#}"
                    );
                }
            }
        }
    }

    if wants_pr {
        let image_ref = opts
            .composite_image_url
            .clone()
            .or(hosted_composite_url)
            .unwrap_or_else(|| "diff-matrix.png".to_string());
        let effective_run_url = opts.run_url.clone().or(hosted_audit_url);
        let pr_body = render_pr_comment_body(
            &out.report,
            &PrCommentRenderOptions {
                scheme: opts.scheme.clone(),
                composite_image_url: Some(image_ref),
                state_image_urls: BTreeMap::new(),
                baseline_config_path: out
                    .baseline_config_path
                    .as_ref()
                    .map(|p| p.display().to_string()),
                repro_command: None,
                run_url: effective_run_url,
            },
        );
        out.pr_comment = if let Some(pr_number) = opts.comment_pr {
            Some(upsert_github_pr_comment(&PrCommentUpsertOptions {
                pr_number,
                gh_repo: opts.gh_repo.clone(),
                scheme: opts.scheme.clone(),
                body: pr_body,
                dry_run: opts.dry_run_comment,
                repo_dir: Some(repo_root.to_path_buf()),
            })?)
        } else {
            if let Some(ref slug) = opts.gh_repo {
                validate_gh_repo(slug)?;
            }
            Some(PrCommentUpsertReport {
                action: PrCommentUpsertAction::DryRun,
                dry_run: true,
                pr_number: 0,
                gh_repo: opts.gh_repo.clone(),
                marker: format_pr_comment_marker(opts.scheme.as_deref())?,
                comment_id: None,
                comment_url: None,
                planned_endpoint: "dry-run (pass --comment-pr <N> to target a GitHub PR)"
                    .to_string(),
                body: pr_body,
            })
        };
    }

    Ok(out)
}

/// Core `xcloom diff-ui` executor shared by the CLI and MCP `xcloom_diff_ui`.
#[allow(dead_code)]
pub async fn execute_diff_ui(opts: &DiffUiOptions) -> Result<DiffUiCommandOutput> {
    execute_diff_ui_with_cancel(opts, ParallelCancelContext::new()).await
}

/// Cooperative-cancellation variant of [`execute_diff_ui`] that propagates `SIGINT`, future drop,
/// and MCP `notifications/cancelled` into parallel simulator shards and keeps detached worktrees
/// alive until all `spawn_blocking` workers have joined.
pub(crate) async fn execute_diff_ui_with_cancel(
    opts: &DiffUiOptions,
    cancel_ctx: ParallelCancelContext,
) -> Result<DiffUiCommandOutput> {
    validate_pixel_budget_flags(opts.no_pixel_budget, opts.max_changed_pct)?;
    let _cancel_on_drop = CancelOnDrop(Arc::clone(&cancel_ctx.cancel));
    let repo_real = fs::canonicalize(&opts.repo).unwrap_or_else(|_| opts.repo.clone());
    let out_dir = opts
        .out_dir
        .clone()
        .unwrap_or_else(|| repo_real.join(".xcloom").join("diff-ui"));

    match (&opts.base_dir, &opts.head_dir) {
        (Some(base_dir), Some(head_dir)) => {
            let (base_ref, head_ref) = match opts.range.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(spec) => {
                    let parsed = parse_diff_ui_range(spec)?;
                    (parsed.base_ref, parsed.head_ref)
                }
                None => (
                    base_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("base")
                        .to_string(),
                    head_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("head")
                        .to_string(),
                ),
            };
            let out = compare_artifact_directories(CompareDirsRequest {
                repo_root: &repo_real,
                base_dir,
                head_dir,
                base_ref,
                head_ref,
                base_commit: None,
                head_commit: None,
                scheme: opts.scheme.clone(),
                out_dir: &out_dir,
                out_md: opts.out_md.as_deref(),
                pixel_threshold: opts.pixel_threshold,
                max_changed_pct: opts.max_changed_pct,
                no_pixel_budget: opts.no_pixel_budget,
                baseline_config: opts.baseline_config.as_deref(),
                no_baseline_config: opts.no_baseline_config,
                parallel_plan: None,
                parallel_telemetry: None,
                comment_pr: None,
                gh_repo: opts.gh_repo.as_deref(),
                dry_run_comment: false,
                composite_image_url: opts.composite_image_url.as_deref(),
                run_url: opts.run_url.as_deref(),
                size_unavailable: None,
            })?;
            finalize_diff_ui_cloud_and_pr(out, &repo_real, opts).await
        }
        (Some(_), None) | (None, Some(_)) => Err(CliError::err(
            "invalid_arguments",
            "pass both `--base-dir <dir>` and `--head-dir <dir>` together, or pass a git `<range>` (e.g. `main..HEAD`)",
        )),
        (None, None) => {
            let range_spec = opts
                .range
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CliError::err(
                        "missing_range",
                        "pass a git ref range (e.g. `xcloom diff-ui main..HEAD`) or `--base-dir <dir> --head-dir <dir>`",
                    )
                })?;
            let parsed_range = parse_diff_ui_range(range_spec)?;
            if !cfg!(target_os = "macos") {
                bail!(
                    "xcloom diff-ui git-range mode requires macOS with CoreSimulator (use `--base-dir` and `--head-dir` to compare pre-captured artifacts on Linux)"
                );
            }

            let effective_opts = opts.with_repo_config_defaults(&repo_real);
            let cells = parse_matrix_states(effective_opts.states.as_deref())?;
            let state_ids: Vec<String> = cells.iter().map(|c| c.id.clone()).collect();
            validate_parallel_workers(effective_opts.parallel)?;

            let scratch_root = create_diff_ui_scratch_tempdir()?;
            let worktrees =
                DiffUiWorktreePair::checkout_range(&repo_real, &parsed_range, scratch_root.path())?;
            let run_dir = worktrees.run_dir().to_path_buf();
            let artifacts_tmp = tempfile::Builder::new()
                .prefix("artifacts-")
                .tempdir_in(scratch_root.path())
                .context("creating diff-ui capture staging")?;
            let base_art_dir = artifacts_tmp.path().join("base");
            let head_art_dir = artifacts_tmp.path().join("head");
            fs::create_dir_all(&base_art_dir)?;
            fs::create_dir_all(&head_art_dir)?;
            let retention = Arc::new(WorktreeRetention {
                worktrees,
                _scratch_root: scratch_root,
            });

            let base_app = build_worktree_sim_app(
                retention.worktrees.base_path(),
                run_dir.join("derived-data-base"),
                run_dir.join("local-work-base"),
                opts.scheme.as_deref(),
                opts.json,
            )
            .await
            .with_context(|| format!("building base ref '{}'", retention.worktrees.base_ref()))?;
            if cancel_ctx.is_cancelled() {
                bail!("xcloom diff-ui canceled after building base ref");
            }
            let head_app = build_worktree_sim_app(
                retention.worktrees.head_path(),
                run_dir.join("derived-data-head"),
                run_dir.join("local-work-head"),
                opts.scheme.as_deref(),
                opts.json,
            )
            .await
            .with_context(|| format!("building head ref '{}'", retention.worktrees.head_ref()))?;
            if cancel_ctx.is_cancelled() {
                bail!("xcloom diff-ui canceled after building head ref");
            }

            // Collect real binary size snapshots for both refs via xcloom-xray; surface any error
            // explicitly instead of silently dropping the size dimension from the report.
            let mut size_errors: Vec<String> = Vec::new();
            match analyze_target_with_linkmap(&base_app, None) {
                Ok(rep) => {
                    let snap = BinarySizeSnapshot::from_xray_report(&rep);
                    fs::write(
                        base_art_dir.join("xray.json"),
                        serde_json::to_vec_pretty(&snap)?,
                    )?;
                }
                Err(err) => {
                    size_errors.push(format!("base xray failed: {err:#}"));
                }
            }
            match analyze_target_with_linkmap(&head_app, None) {
                Ok(rep) => {
                    let snap = BinarySizeSnapshot::from_xray_report(&rep);
                    fs::write(
                        head_art_dir.join("xray.json"),
                        serde_json::to_vec_pretty(&snap)?,
                    )?;
                }
                Err(err) => {
                    size_errors.push(format!("head xray failed: {err:#}"));
                }
            }
            let size_unavailable = (!size_errors.is_empty()).then(|| size_errors.join("; "));

            let probe_cache_dir = home_dir().join(".cache").join("xcloom").join("sim-probes");
            let probe_dylib = ensure_matrix_probe_dylib_in_dir(&probe_cache_dir)
                .context("ensuring libxcloom_matrix_probe.dylib for diff-ui")?;

            // The one slim-plan resolver, on the head app; an app it cannot analyze leases with
            // the default profile.
            let resolved_slim = xcloom_sim::resolve_slim_plan(xcloom_sim::SlimPlanInputs::for_app(
                &head_app,
                effective_opts.stock,
            ));
            for w in &resolved_slim.warnings {
                eprintln!("xcloom: {w}");
            }
            let slim_source = resolved_slim.source;
            let slim_plan = resolved_slim.plan;

            // Recompute the effective slim mode (`XCLOOM_SIM_NO_SLIM=1` / `--stock`) and parallel
            // plan immediately before EACH simulator capture wave (base, then head).
            let sim_target = effective_opts.sim_target();
            let slim_enabled = !effective_opts.stock && resolve_effective_sim_slim()?;
            let base_plan = build_parallel_matrix_plan(
                effective_opts.parallel,
                state_ids.clone(),
                effective_opts.udid.as_deref(),
                slim_enabled,
            )?;

            let capture_settings = effective_opts.capture_settings();
            let (parallel_plan, parallel_telemetry) = if effective_opts.devices.len() >= 2 {
                // Multi-device git-range diff: capture each requested physical device (base then
                // head on the same simulator) and combine into base/head artifact sets.
                let mut base_all_cells: Vec<MatrixRawCellCapture> = Vec::new();
                let mut head_all_cells: Vec<MatrixRawCellCapture> = Vec::new();
                let base_bundle_id = resolve_app_bundle_id(&base_app, None)?;
                let head_bundle_id = resolve_app_bundle_id(&head_app, None)?;
                let per_dev_cells: Vec<MatrixCellSpec> = if effective_opts.states.is_some() {
                    cells.clone()
                } else {
                    parse_matrix_states(Some("light"))?
                };
                for (d_idx, dev_query) in effective_opts.devices.iter().enumerate() {
                    let dev_target = SimLeaseTarget {
                        udid: None,
                        device_type: Some(dev_query.clone()),
                        runtime: effective_opts.runtime.clone(),
                        min_os: effective_opts.min_os.clone(),
                        stock: effective_opts.stock,
                    };
                    let sim_guard =
                        SimLeaseGuard::acquire_for_target(&dev_target, slim_plan.clone())
                            .with_context(|| {
                                format!(
                                    "acquiring simulator for diff-ui --devices entry '{dev_query}'"
                                )
                            })?;
                    let udid = sim_guard.udid().to_string();
                    let dev_label = sim_guard.device_name().to_string();
                    let dev_slug: String = dev_query
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() {
                                c.to_ascii_lowercase()
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    let base_cap = run_matrix_capture_on_sim(
                        &udid,
                        &base_app,
                        &base_bundle_id,
                        &probe_dylib.path,
                        effective_opts.seed.as_deref(),
                        effective_opts.open_url.as_deref(),
                        &effective_opts.taps,
                        effective_opts.wait_for.as_deref(),
                        &per_dev_cells,
                        &capture_settings,
                        &cancel_ctx.cancel,
                    )
                    .await;
                    let head_cap = match &base_cap {
                        Ok(_) => Some(
                            run_matrix_capture_on_sim(
                                &udid,
                                &head_app,
                                &head_bundle_id,
                                &probe_dylib.path,
                                effective_opts.seed.as_deref(),
                                effective_opts.open_url.as_deref(),
                                &effective_opts.taps,
                                effective_opts.wait_for.as_deref(),
                                &per_dev_cells,
                                &capture_settings,
                                &cancel_ctx.cancel,
                            )
                            .await,
                        ),
                        Err(_) => None,
                    };
                    let rel_res = sim_guard.release();
                    let mut b_cells = base_cap?.cells;
                    let mut h_cells = head_cap.unwrap()?.cells;
                    rel_res.context("shutting down simulator after diff-ui device capture")?;
                    for c in &mut b_cells {
                        c.id = format!("d{}_{}_{}", d_idx + 1, dev_slug, c.id);
                        c.label = format!("{dev_label} · {}", c.label);
                    }
                    for c in &mut h_cells {
                        c.id = format!("d{}_{}_{}", d_idx + 1, dev_slug, c.id);
                        c.label = format!("{dev_label} · {}", c.label);
                    }
                    base_all_cells.extend(b_cells);
                    head_all_cells.extend(h_cells);
                }
                let base_repo = retention.worktrees.base_path().to_path_buf();
                let base_dir_out = base_art_dir.clone();
                tokio::task::spawn_blocking(move || {
                    persist_standalone_matrix_output(
                        &base_repo,
                        Some(&base_dir_out),
                        &base_all_cells,
                        false,
                        None,
                        SettleMode::None,
                        0,
                    )
                })
                .await
                .context("joining diff-ui base multi-device stitch worker")??;
                let head_repo = retention.worktrees.head_path().to_path_buf();
                let head_dir_out = head_art_dir.clone();
                tokio::task::spawn_blocking(move || {
                    persist_standalone_matrix_output(
                        &head_repo,
                        Some(&head_dir_out),
                        &head_all_cells,
                        false,
                        None,
                        SettleMode::None,
                        0,
                    )
                })
                .await
                .context("joining diff-ui head multi-device stitch worker")??;
                (base_plan, None)
            } else if effective_opts.parallel == 1 || effective_opts.udid.is_some() {
                let sim_guard =
                    SimLeaseGuard::acquire_for_target(&sim_target, slim_plan)
                        .context("acquiring iOS Simulator for xcloom diff-ui")?;
                let udid = sim_guard.udid().to_string();

                capture_ref_matrix_on_leased_sim(
                    &udid,
                    retention.worktrees.base_path(),
                    &base_app,
                    &probe_dylib.path,
                    &cells,
                    &effective_opts,
                    &base_art_dir,
                    &cancel_ctx.cancel,
                )
                .await
                .with_context(|| {
                    format!(
                        "capturing UI matrix for base ref '{}'",
                        retention.worktrees.base_ref()
                    )
                })?;

                capture_ref_matrix_on_leased_sim(
                    &udid,
                    retention.worktrees.head_path(),
                    &head_app,
                    &probe_dylib.path,
                    &cells,
                    &effective_opts,
                    &head_art_dir,
                    &cancel_ctx.cancel,
                )
                .await
                .with_context(|| {
                    format!(
                        "capturing UI matrix for head ref '{}'",
                        retention.worktrees.head_ref()
                    )
                })?;

                sim_guard
                    .release()
                    .context("shutting down leased simulator after xcloom diff-ui")?;
                (base_plan, None)
            } else {
                // Wave 1 (base ref) with fresh post-build plan.
                let base_tel = if base_plan.actual_workers > 1 {
                    Some(
                        capture_ref_matrix_parallel(
                            &base_plan,
                            retention.worktrees.base_path(),
                            &base_app,
                            &probe_dylib.path,
                            &cells,
                            slim_plan.clone(),
                            sim_target.clone(),
                            &effective_opts,
                            &base_art_dir,
                            Arc::clone(&retention),
                            &cancel_ctx,
                        )
                        .await
                        .with_context(|| {
                            format!(
                                "capturing UI matrix in parallel for base ref '{}'",
                                retention.worktrees.base_ref()
                            )
                        })?,
                    )
                } else {
                    let sim_guard =
                        SimLeaseGuard::acquire_for_target(&sim_target, slim_plan.clone())
                            .context("acquiring iOS Simulator for diff-ui base capture")?;
                    let udid = sim_guard.udid().to_string();
                    let cap_res = capture_ref_matrix_on_leased_sim(
                        &udid,
                        retention.worktrees.base_path(),
                        &base_app,
                        &probe_dylib.path,
                        &cells,
                        &effective_opts,
                        &base_art_dir,
                        &cancel_ctx.cancel,
                    )
                    .await;
                    let rel_res = sim_guard.release();
                    cap_res.with_context(|| {
                        format!(
                            "capturing UI matrix for base ref '{}'",
                            retention.worktrees.base_ref()
                        )
                    })?;
                    rel_res.context("shutting down leased simulator after diff-ui base capture")?;
                    None
                };

                if cancel_ctx.is_cancelled() {
                    bail!("xcloom diff-ui canceled before head capture wave");
                }

                // Wave 2 (head ref) with freshly recomputed host load & active simulator waterline.
                let head_slim_enabled = !effective_opts.stock && resolve_effective_sim_slim()?;
                let head_plan = build_parallel_matrix_plan(
                    effective_opts.parallel,
                    state_ids,
                    effective_opts.udid.as_deref(),
                    head_slim_enabled,
                )?;
                let head_tel = if head_plan.actual_workers > 1 {
                    Some(
                        capture_ref_matrix_parallel(
                            &head_plan,
                            retention.worktrees.head_path(),
                            &head_app,
                            &probe_dylib.path,
                            &cells,
                            slim_plan,
                            sim_target.clone(),
                            &effective_opts,
                            &head_art_dir,
                            Arc::clone(&retention),
                            &cancel_ctx,
                        )
                        .await
                        .with_context(|| {
                            format!(
                                "capturing UI matrix in parallel for head ref '{}'",
                                retention.worktrees.head_ref()
                            )
                        })?,
                    )
                } else {
                    let sim_guard = SimLeaseGuard::acquire_for_target(&sim_target, slim_plan)
                        .context("acquiring iOS Simulator for diff-ui head capture")?;
                    let udid = sim_guard.udid().to_string();
                    let cap_res = capture_ref_matrix_on_leased_sim(
                        &udid,
                        retention.worktrees.head_path(),
                        &head_app,
                        &probe_dylib.path,
                        &cells,
                        &effective_opts,
                        &head_art_dir,
                        &cancel_ctx.cancel,
                    )
                    .await;
                    let rel_res = sim_guard.release();
                    cap_res.with_context(|| {
                        format!(
                            "capturing UI matrix for head ref '{}'",
                            retention.worktrees.head_ref()
                        )
                    })?;
                    rel_res.context("shutting down leased simulator after diff-ui head capture")?;
                    None
                };
                (head_plan, head_tel.or(base_tel))
            };

            let base_ref = retention.worktrees.base_ref().to_string();
            let head_ref = retention.worktrees.head_ref().to_string();
            let base_commit = Some(retention.worktrees.base_commit().to_string());
            let head_commit = Some(retention.worktrees.head_commit().to_string());
            let artifacts_out = compare_artifact_directories(CompareDirsRequest {
                repo_root: &repo_real,
                base_dir: &base_art_dir,
                head_dir: &head_art_dir,
                base_ref,
                head_ref,
                base_commit,
                head_commit,
                scheme: opts.scheme.clone(),
                out_dir: &out_dir,
                out_md: opts.out_md.as_deref(),
                pixel_threshold: opts.pixel_threshold,
                max_changed_pct: opts.max_changed_pct,
                no_pixel_budget: opts.no_pixel_budget,
                baseline_config: opts.baseline_config.as_deref(),
                no_baseline_config: opts.no_baseline_config,
                parallel_plan: Some(parallel_plan),
                parallel_telemetry,
                comment_pr: None,
                gh_repo: opts.gh_repo.as_deref(),
                dry_run_comment: false,
                composite_image_url: opts.composite_image_url.as_deref(),
                run_url: opts.run_url.as_deref(),
                size_unavailable,
            });
            // All parallel shards have already joined; clean up detached worktrees explicitly.
            if let Ok(mut owned) = Arc::try_unwrap(retention) {
                owned.worktrees.cleanup()?;
            }
            let mut out = artifacts_out?;
            out.slim_source = Some(slim_source);
            finalize_diff_ui_cloud_and_pr(out, &repo_real, opts).await
        }
    }
}

#[cfg(test)]
async fn run_diff_ui_with_shutdown<F, S>(fut: F, shutdown: S) -> Result<DiffUiCommandOutput>
where
    F: std::future::Future<Output = Result<DiffUiCommandOutput>>,
    S: std::future::Future<Output = ()>,
{
    run_diff_ui_with_cancel_and_shutdown(fut, ParallelCancelContext::new(), shutdown).await
}

async fn run_diff_ui_with_cancel_and_shutdown<F, S>(
    fut: F,
    cancel_ctx: ParallelCancelContext,
    shutdown: S,
) -> Result<DiffUiCommandOutput>
where
    F: std::future::Future<Output = Result<DiffUiCommandOutput>>,
    S: std::future::Future<Output = ()>,
{
    let maybe_res = {
        tokio::select! {
            res = fut => Some(res),
            _ = shutdown => {
                cancel_ctx.cancel();
                None
            }
        }
    };
    match maybe_res {
        Some(res) => res,
        None => {
            cancel_ctx.wait_workers_idle().await;
            Err(CliError::err(
                "interrupted",
                "xcloom diff-ui interrupted by signal; temporary worktrees and leased simulator cleaned up",
            ))
        }
    }
}

pub(crate) async fn run_diff_ui_cmd(args: DiffUiArgs, out: Output) -> Result<()> {
    let as_json = out.json_with(args.json);
    if args.init_baseline {
        let written =
            init_baseline_config_file(&args.repo, args.baseline_config.as_deref(), args.force)?;
        let payload = json!({
            "ok": true,
            "initialized": true,
            "path": written,
            "schema_version": xcloom_canvas::diff_ui_baseline::DIFF_UI_BASELINE_SCHEMA_VERSION,
        });
        return out.emit_or(as_json, &payload, || {
            println!("Wrote starter UI baseline config: {}", written.display());
            println!(
                "Next: review presets/ignore_regions, then run `xcloom diff-ui main..HEAD --baseline-config {}`",
                written.display()
            );
        });
    }

    let devices = parse_matrix_devices(args.devices.as_deref())?;
    let mut opts = DiffUiOptions::from(&args);
    opts.devices = devices;
    opts.json = as_json;
    let cancel_ctx = ParallelCancelContext::new();
    let result = run_diff_ui_with_cancel_and_shutdown(
        execute_diff_ui_with_cancel(&opts, cancel_ctx.clone()),
        cancel_ctx,
        crate::tunnel_cli::wait_for_shutdown_signal(),
    )
    .await?;
    if opts.json {
        crate::emit_json_line(serde_json::to_string_pretty(&result)?);
    } else {
        if let Some(ref pr) = result.pr_comment {
            if pr.dry_run {
                print!("{}", pr.body);
                if !pr.body.ends_with('\n') {
                    println!();
                }
                println!();
            } else {
                println!("{}", result.markdown);
            }
        } else {
            println!("{}", result.markdown);
        }
        println!("Artifacts: {}", result.out_dir.display());
        println!("Composite: {}", result.matrix_png.display());
        if let Some(ref md) = result.markdown_path {
            println!("Markdown : {}", md.display());
        }
        if result.baseline_config_path.is_some() || result.masked_pixels_total > 0 {
            let cfg_disp = result
                .baseline_config_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".to_string());
            let masks_disp = if result.active_ignore_regions.is_empty() {
                String::new()
            } else {
                format!("; masks: {}", result.active_ignore_regions.join(", "))
            };
            println!(
                "Baseline : {cfg_disp} (masked {} px{masks_disp})",
                result.masked_pixels_total
            );
        }
        if let Some(ref plan) = result.parallel_plan
            && (plan.requested_workers > 1 || plan.throttle_reason.is_some())
        {
            let speed = result
                .parallel_telemetry
                .as_ref()
                .map(|t| format!(" ({:.2}x speedup)", t.speedup_ratio))
                .unwrap_or_default();
            let throttle = plan
                .throttle_reason
                .as_deref()
                .map(|r| format!(" | throttled: {r}"))
                .unwrap_or_default();
            println!(
                "Parallel : {}/{} worker(s){speed}{throttle}",
                plan.actual_workers, plan.requested_workers
            );
        }
        if let Some(ref audit) = result.cloud_audit
            && let Some(url) = audit["url"].as_str()
        {
            println!("Hosted   : {url}");
        }
        if let Some(ref pr) = result.pr_comment {
            let target = pr
                .comment_url
                .as_deref()
                .unwrap_or(pr.planned_endpoint.as_str());
            println!(
                "PR Card  : {} (PR #{}, {})",
                pr.action.as_str(),
                pr.pr_number,
                target
            );
        }
        if opts.open {
            open_path_on_macos(&result.matrix_png);
        }
    }
    if result.verdict == DiffUiVerdict::Fail {
        return Err(CliError::err(
            "diff_ui_regression",
            format!("diff-ui failed: {}", result.report.fail_reasons.join("; ")),
        ));
    }
    Ok(())
}

/// Dispatch MCP `xcloom_diff_ui` with strict repository confinement on output paths.
#[allow(dead_code)]
pub(crate) async fn run_mcp_diff_ui(args_obj: &Value) -> Result<String> {
    run_mcp_diff_ui_with_cancel(args_obj, ParallelCancelContext::new()).await
}

/// Cooperative-cancellation MCP `xcloom_diff_ui` handler with strict repository confinement.
pub(crate) async fn run_mcp_diff_ui_with_cancel(
    args_obj: &Value,
    cancel_ctx: ParallelCancelContext,
) -> Result<String> {
    let mut opts: DiffUiOptions =
        serde_json::from_value(args_obj.clone()).context("parsing xcloom_diff_ui arguments")?;
    opts.json = true;
    let canon_repo = fs::canonicalize(&opts.repo).with_context(|| {
        format!(
            "xcloom_diff_ui: `repo_dir` '{}' does not exist",
            opts.repo.display()
        )
    })?;
    if !canon_repo.is_dir() {
        bail!(
            "xcloom_diff_ui: `repo_dir` '{}' is not a directory",
            opts.repo.display()
        );
    }
    opts.repo = canon_repo.clone();
    if opts.init_baseline {
        let raw_target = opts
            .baseline_config
            .clone()
            .unwrap_or_else(|| canon_repo.join(DIFF_UI_BASELINE_FILENAME));
        let confined_target = confine_mcp_output_path(
            &canon_repo,
            &raw_target,
            "xcloom_diff_ui",
            "baseline_config",
        )?;
        let written = init_baseline_config_file(&canon_repo, Some(&confined_target), opts.force)?;
        return Ok(serde_json::to_string_pretty(&json!({
            "ok": true,
            "initialized": true,
            "path": written,
            "schema_version": xcloom_canvas::diff_ui_baseline::DIFF_UI_BASELINE_SCHEMA_VERSION,
        }))?);
    }
    let default_out_dir = canon_repo.join(".xcloom").join("diff-ui");
    opts.out_dir = Some(match opts.out_dir {
        Some(ref raw) => confine_mcp_output_path(&canon_repo, raw, "xcloom_diff_ui", "out_dir")?,
        None => {
            confine_mcp_output_path(&canon_repo, &default_out_dir, "xcloom_diff_ui", "out_dir")?
        }
    });
    if let Some(ref raw_md) = opts.out_md {
        opts.out_md = Some(confine_mcp_output_path(
            &canon_repo,
            raw_md,
            "xcloom_diff_ui",
            "out_md",
        )?);
    }
    let res = execute_diff_ui_with_cancel(&opts, cancel_ctx).await?;
    Ok(serde_json::to_string_pretty(&res)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcloom_sim::png_diff::{encode_png_rgba, RgbaImage};

    #[test]
    fn unknown_state_ids_are_shown_as_they_are() {
        assert_eq!(
            friendly_state_label("cell-dark_ax_xxxl"),
            "cell-dark_ax_xxxl"
        );
        assert_eq!(friendly_state_label("dark_ax_xxxl"), "Dark + AX-XXXL");
    }

    fn make_solid_png(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
        encode_png_rgba(&RgbaImage {
            width: w,
            height: h,
            pixels: rgba.repeat((w as usize) * (h as usize)),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn diff_ui_artifact_dir_mode_detects_visual_layout_feel_and_size_diffs() {
        let td = tempfile::tempdir().unwrap();
        let base_dir = td.path().join("base");
        let head_dir = td.path().join("head");
        let out_dir = td.path().join("out");
        let out_md = td.path().join("pr-card.md");
        fs::create_dir_all(&base_dir).unwrap();
        fs::create_dir_all(&head_dir).unwrap();

        let base_light = make_solid_png(32, 32, [240, 240, 240, 255]);
        let mut head_light_img = RgbaImage {
            width: 32,
            height: 32,
            pixels: [240u8, 240, 240, 255].repeat(32 * 32),
        };
        // Change a 16x16 quadrant (25% of pixels).
        for y in 0..16 {
            for x in 0..16 {
                let idx = (y * 32 + x) * 4;
                head_light_img.pixels[idx..idx + 4].copy_from_slice(&[20, 40, 220, 255]);
            }
        }
        let head_light = encode_png_rgba(&head_light_img).unwrap();
        let same_dark = make_solid_png(32, 32, [18, 20, 28, 255]);

        fs::write(base_dir.join("light_standard.png"), &base_light).unwrap();
        fs::write(head_dir.join("light_standard.png"), &head_light).unwrap();
        fs::write(base_dir.join("dark_standard.png"), &same_dark).unwrap();
        fs::write(head_dir.join("dark_standard.png"), &same_dark).unwrap();

        fs::write(
            base_dir.join("feel.json"),
            serde_json::to_vec(&FeelSnapshot {
                hitch_count: 0,
                max_hitch_ms: Some(8.0),
                p95_frame_ms: Some(8.5),
                ..FeelSnapshot::default()
            })
            .unwrap(),
        )
        .unwrap();
        fs::write(
            head_dir.join("feel.json"),
            serde_json::to_vec(&FeelSnapshot {
                hitch_count: 0,
                max_hitch_ms: Some(8.2),
                p95_frame_ms: Some(8.6),
                ..FeelSnapshot::default()
            })
            .unwrap(),
        )
        .unwrap();

        fs::write(
            base_dir.join("xray.json"),
            serde_json::to_vec(&serde_json::json!({
                "report": {
                    "uncompressed_bytes": 1_000_000,
                    "compressed_bytes": 400_000,
                    "categories": [["Mach-O Binaries", 600_000], ["Assets", 400_000]]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            head_dir.join("xray.json"),
            serde_json::to_vec(&serde_json::json!({
                "report": {
                    "uncompressed_bytes": 1_050_000,
                    "compressed_bytes": 420_000,
                    "categories": [["Mach-O Binaries", 650_000], ["Assets", 400_000]]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let res = execute_diff_ui(&DiffUiOptions {
            base_dir: Some(base_dir.clone()),
            head_dir: Some(head_dir.clone()),
            out_dir: Some(out_dir.clone()),
            out_md: Some(out_md.clone()),
            pixel_threshold: Some(6),
            max_changed_pct: Some(10.0),
            ..DiffUiOptions::default()
        })
        .await
        .unwrap();

        assert_eq!(res.verdict, DiffUiVerdict::Fail);
        assert!(!res.ok);
        assert!(res.matrix_png.is_file());
        assert!(res.report_json.is_file());
        assert!(out_md.is_file());
        assert_eq!(res.state_diff_pngs.len(), 2);
        assert!(res.report.binary_size_delta.is_some());
        assert_eq!(
            res.report
                .binary_size_delta
                .as_ref()
                .unwrap()
                .bundle_delta_bytes,
            50_000
        );
        let md = fs::read_to_string(&out_md).unwrap();
        assert!(md.contains("XCLoom UI Regression Report: FAIL"));
        assert!(md.contains("diff-matrix.png"));
    }

    #[tokio::test]
    async fn mcp_diff_ui_confines_out_dir_and_out_md_and_refuses_symlinks() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        let outside = td.path().join("outside");
        let base_dir = td.path().join("base");
        let head_dir = td.path().join("head");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&base_dir).unwrap();
        fs::create_dir_all(&head_dir).unwrap();

        let png = make_solid_png(8, 8, [10, 20, 30, 255]);
        fs::write(base_dir.join("light.png"), &png).unwrap();
        fs::write(head_dir.join("light.png"), &png).unwrap();

        // 1. Escaping `out_md` outside repo must be rejected without writing the file.
        let escape_md = outside.join("pwn.md");
        let err = run_mcp_diff_ui(&serde_json::json!({
            "repo_dir": repo,
            "base_dir": base_dir,
            "head_dir": head_dir,
            "out_md": escape_md,
        }))
        .await
        .expect_err("must reject out_md outside repo");
        assert!(format!("{err:#}").contains("confined"), "{err:#}");
        assert!(!escape_md.exists());

        // 2. Escaping `out_dir` outside repo must be rejected.
        let escape_dir = outside.join("out");
        assert!(run_mcp_diff_ui(&serde_json::json!({
            "repo_dir": repo,
            "base_dir": base_dir,
            "head_dir": head_dir,
            "out_dir": escape_dir,
        }))
        .await
        .is_err());
        assert!(!escape_dir.exists());

        // 3. Symlinked leaf inside repo must be refused.
        #[cfg(unix)]
        {
            let victim = outside.join("victim.md");
            fs::write(&victim, "original").unwrap();
            let link_md = repo.join("link.md");
            std::os::unix::fs::symlink(&victim, &link_md).unwrap();
            let sym_err = run_mcp_diff_ui(&serde_json::json!({
                "repo_dir": repo,
                "base_dir": base_dir,
                "head_dir": head_dir,
                "out_md": link_md,
            }))
            .await
            .expect_err("must refuse symlinked out_md");
            assert!(format!("{sym_err:#}").contains("symlink"), "{sym_err:#}");
            assert_eq!(fs::read_to_string(&victim).unwrap(), "original");
        }

        // 4. Confined paths inside repo succeed and write out_md atomically.
        let confined_out = repo.join(".xcloom/diff-out");
        let confined_md = repo.join(".xcloom/pr.md");
        let ok_raw = run_mcp_diff_ui(&serde_json::json!({
            "repo_dir": repo,
            "base_dir": base_dir,
            "head_dir": head_dir,
            "out_dir": confined_out,
            "out_md": confined_md,
        }))
        .await
        .unwrap();
        let ok_doc: Value = serde_json::from_str(&ok_raw).unwrap();
        assert_eq!(ok_doc["verdict"], "pass");
        assert!(confined_md.is_file());
    }

    #[tokio::test]
    async fn diff_ui_shutdown_select_drops_in_flight_work_and_runs_guards() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };

        let dropped = Arc::new(AtomicBool::new(false));
        struct DropSentinel(Arc<AtomicBool>);
        impl Drop for DropSentinel {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let d_clone = Arc::clone(&dropped);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let work = async move {
            let _guard = DropSentinel(d_clone);
            let _ = started_tx.send(());
            std::future::pending::<Result<DiffUiCommandOutput>>().await
        };
        let shutdown = async move {
            let _ = started_rx.await;
        };
        let err = run_diff_ui_with_shutdown(work, shutdown)
            .await
            .expect_err("shutdown must interrupt diff-ui with non-zero error");
        assert!(format!("{err:#}").contains("interrupted"), "{err:#}");
        assert!(
            dropped.load(Ordering::SeqCst),
            "RAII cleanup guards must run when diff-ui is interrupted"
        );
    }

    #[test]
    fn diff_ui_surfaces_size_unavailable_warning_in_report_and_markdown() {
        let td = tempfile::tempdir().unwrap();
        let base_dir = td.path().join("base");
        let head_dir = td.path().join("head");
        let out_dir = td.path().join("out");
        fs::create_dir_all(&base_dir).unwrap();
        fs::create_dir_all(&head_dir).unwrap();
        let png = make_solid_png(8, 8, [90, 90, 90, 255]);
        fs::write(base_dir.join("light.png"), &png).unwrap();
        fs::write(head_dir.join("light.png"), &png).unwrap();

        let res = compare_artifact_directories(CompareDirsRequest {
            repo_root: td.path(),
            base_dir: &base_dir,
            head_dir: &head_dir,
            base_ref: "main".into(),
            head_ref: "HEAD".into(),
            base_commit: None,
            head_commit: None,
            scheme: None,
            out_dir: &out_dir,
            out_md: None,
            pixel_threshold: Some(6),
            max_changed_pct: None,
            no_pixel_budget: false,
            baseline_config: None,
            no_baseline_config: true,
            parallel_plan: None,
            parallel_telemetry: None,
            comment_pr: None,
            gh_repo: None,
            dry_run_comment: false,
            composite_image_url: None,
            run_url: None,
            size_unavailable: Some("base xray failed: invalid Mach-O".to_string()),
        })
        .unwrap();
        assert_eq!(
            res.size_unavailable.as_deref(),
            Some("base xray failed: invalid Mach-O")
        );
        assert_eq!(res.verdict, DiffUiVerdict::Warn);
        assert!(res
            .report
            .warn_reasons
            .iter()
            .any(|w| w.contains("size_unavailable")));
        assert!(res.markdown.contains("size_unavailable"));
        let persisted: Value =
            serde_json::from_str(&fs::read_to_string(&res.report_json).unwrap()).unwrap();
        assert_eq!(
            persisted["size_unavailable"],
            serde_json::json!("base xray failed: invalid Mach-O")
        );
    }

    #[tokio::test]
    async fn diff_ui_init_baseline_respects_o_excl_force_masks_and_dry_run_pr_comment() {
        let td = tempfile::tempdir().unwrap();
        let mut env = xcloom_test_support::EnvGuard::new();
        env.isolate_cloud(&td.path().join("cloud"));
        let repo = td.path().join("repo");
        let base_dir = td.path().join("base");
        let head_dir = td.path().join("head");
        let out_dir = repo.join(".xcloom/diff-ui");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&base_dir).unwrap();
        fs::create_dir_all(&head_dir).unwrap();

        // 1. `--init-baseline` writes starter config and refuses overwrite without `--force`.
        let cfg_path = init_baseline_config_file(&repo, None, false).unwrap();
        assert!(cfg_path.is_file());
        let dup_err = init_baseline_config_file(&repo, None, false)
            .expect_err("must refuse overwriting existing baseline without --force");
        assert!(format!("{dup_err:#}").contains("--force"), "{dup_err:#}");
        init_baseline_config_file(&repo, None, true).unwrap();

        // 2. Diff inside top status bar (y < 5.5% of 100px = 6px) is masked by `ios-status-bar` preset.
        let base_png = make_solid_png(40, 100, [240, 240, 240, 255]);
        let mut head_img = RgbaImage {
            width: 40,
            height: 100,
            pixels: [240u8, 240, 240, 255].repeat(40 * 100),
        };
        for y in 0..4 {
            for x in 0..40 {
                let idx = (y * 40 + x) * 4;
                head_img.pixels[idx..idx + 4].copy_from_slice(&[10, 10, 220, 255]);
            }
        }
        let head_png = encode_png_rgba(&head_img).unwrap();
        fs::write(base_dir.join("light_standard.png"), &base_png).unwrap();
        fs::write(head_dir.join("light_standard.png"), &head_png).unwrap();

        let res = execute_diff_ui(&DiffUiOptions {
            repo: repo.clone(),
            base_dir: Some(base_dir.clone()),
            head_dir: Some(head_dir.clone()),
            out_dir: Some(out_dir.clone()),
            comment_pr: Some(42),
            gh_repo: Some("acme/ios-app".to_string()),
            dry_run_comment: true,
            ..DiffUiOptions::default()
        })
        .await
        .unwrap();

        assert_eq!(res.verdict, DiffUiVerdict::Pass);
        assert!(res.baseline_config_path.is_some());
        assert!(res.masked_pixels_total > 0);
        assert!(res
            .active_ignore_regions
            .iter()
            .any(|m| m.contains("ios-status-bar")));
        let pr = res.pr_comment.as_ref().expect("dry-run PR comment report");
        assert!(pr.dry_run);
        assert_eq!(pr.pr_number, 42);
        assert!(pr.body.contains("<!-- xcloom-diff-ui-card:v1 -->"));
        assert!(pr.body.contains("masked px"));

        // 3. Disabling auto-discovery sees the unmasked status bar pixels and fails max_changed_pct.
        let unmasked = execute_diff_ui(&DiffUiOptions {
            repo,
            base_dir: Some(base_dir),
            head_dir: Some(head_dir),
            out_dir: Some(out_dir),
            no_baseline_config: true,
            max_changed_pct: Some(0.5),
            ..DiffUiOptions::default()
        })
        .await
        .unwrap();
        assert_eq!(unmasked.masked_pixels_total, 0);
        assert_eq!(unmasked.verdict, DiffUiVerdict::Fail);
    }

    #[test]
    fn auto_upload_happens_only_for_a_real_pr_comment_with_credentials_and_no_given_image() {
        let url = Some("https://ci.example/matrix.png");
        // (--comment-pr, --dry-run-comment, --composite-image-url, logged in) => auto-upload
        let cases = [
            ((Some(42), false, None, true), true),
            ((Some(42), true, None, true), false),
            ((Some(42), false, url, true), false),
            ((Some(42), false, None, false), false),
            ((None, true, None, true), false),
            ((None, false, None, true), false),
            ((Some(42), true, url, false), false),
        ];
        for ((pr, dry_run, image, logged_in), want) in cases {
            assert_eq!(
                should_auto_upload(pr, dry_run, image, logged_in),
                want,
                "comment_pr={pr:?} dry_run={dry_run} image={image:?} logged_in={logged_in}"
            );
        }
    }

    /// With XCLoom Cloud credentials present, `--comment-pr N --dry-run-comment` renders the
    /// comment without sending anything to the cloud. Adding `--upload` to the same flags sends
    /// the upload to the same server: the dry run does not override an explicit upload, and the
    /// server was reachable all along.
    #[tokio::test]
    async fn diff_ui_dry_run_comment_sends_nothing_to_a_logged_in_cloud() {
        use axum::http::{Method, StatusCode, Uri};
        use std::sync::Mutex;

        let td = tempfile::tempdir().unwrap();
        let calls: Arc<Mutex<Vec<(Method, String)>>> = Arc::default();
        let seen = Arc::clone(&calls);
        let app = axum::Router::new().fallback(move |method: Method, uri: Uri| {
            let seen = Arc::clone(&seen);
            async move {
                seen.lock().unwrap().push((method, uri.path().to_string()));
                StatusCode::SERVICE_UNAVAILABLE
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut env = xcloom_test_support::EnvGuard::new();
        env.isolate_cloud(&td.path().join("cloud"))
            .set("XCLOOM_CLOUD_URL", format!("http://{addr}"))
            .set("XCLOOM_TOKEN", "vxe_diff_ui_dry_run_test");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let repo = td.path().join("repo");
        let (base_dir, head_dir) = (td.path().join("base"), td.path().join("head"));
        for dir in [&repo, &base_dir, &head_dir] {
            fs::create_dir_all(dir).unwrap();
        }
        let png = make_solid_png(8, 8, [240, 240, 240, 255]);
        fs::write(base_dir.join("light_standard.png"), &png).unwrap();
        fs::write(head_dir.join("light_standard.png"), &png).unwrap();
        let opts = DiffUiOptions {
            repo,
            base_dir: Some(base_dir),
            head_dir: Some(head_dir),
            out_dir: Some(td.path().join("repo/.xcloom/diff-ui")),
            no_baseline_config: true,
            comment_pr: Some(42),
            gh_repo: Some("acme/ios-app".to_string()),
            dry_run_comment: true,
            json: true,
            ..DiffUiOptions::default()
        };

        let res = execute_diff_ui(&opts).await.unwrap();
        let pr = res.pr_comment.as_ref().expect("dry-run PR comment report");
        assert!(pr.dry_run);
        assert_eq!(pr.pr_number, 42);
        assert!(pr.body.contains("diff-matrix.png"), "{}", pr.body);
        assert!(res.cloud_audit.is_none());
        assert_eq!(calls.lock().unwrap().as_slice(), []);

        let err = execute_diff_ui(&DiffUiOptions {
            upload: true,
            ..opts
        })
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("/v1/audits"), "{err:#}");
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            [(Method::POST, "/v1/audits".to_string())]
        );
    }

    #[tokio::test]
    async fn diff_ui_shutdown_cancels_parallel_shards_and_joins_before_dropping_worktree() {
        use std::sync::Mutex;
        use xcloom_sim::{plan_parallel_matrix, ParallelMatrixPlanInput};

        let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        struct FakeWorktreeDrop(Arc<Mutex<Vec<&'static str>>>);
        impl Drop for FakeWorktreeDrop {
            fn drop(&mut self) {
                self.0.lock().unwrap().push("worktree_dropped");
            }
        }

        struct CancellingShardRunner {
            started_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            events: Arc<Mutex<Vec<&'static str>>>,
        }
        impl MatrixShardRunner for CancellingShardRunner {
            type Output = String;

            fn run_shard(
                &self,
                shard: &MatrixStateShard,
                cancel: &AtomicBool,
            ) -> Result<Vec<Self::Output>> {
                if shard.shard_index == 0
                    && let Some(tx) = self.started_tx.lock().unwrap().take()
                {
                    let _ = tx.send(());
                }
                while !cancel.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
                self.events.lock().unwrap().push("shard_exited");
                bail!("canceled")
            }
        }

        let cancel_ctx = ParallelCancelContext::new();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let events_work = Arc::clone(&events);
        let ctx_work = cancel_ctx.clone();

        let work = async move {
            let retention = Arc::new(FakeWorktreeDrop(Arc::clone(&events_work)));
            let plan = plan_parallel_matrix(&ParallelMatrixPlanInput {
                requested_parallel: 2,
                states: vec!["s1".into(), "s2".into()],
                host_load_1m: 1.0,
                active_sim_effective_weight: 0.0,
                max_effective_weight: 4.0,
                max_host_load: 60.0,
                slim_enabled: true,
            });
            let runner = CancellingShardRunner {
                started_tx: Mutex::new(Some(started_tx)),
                events: Arc::clone(&events_work),
            };
            let cancel_flag = Arc::clone(&ctx_work.cancel);
            let worker_guard = ctx_work.track_worker();
            let retention_bg = Arc::clone(&retention);
            let _ = tokio::task::spawn_blocking(move || {
                let _worker_guard = worker_guard;
                let _retention_bg = retention_bg;
                execute_parallel_matrix_shards_with_cancel(&plan, &runner, cancel_flag)
            })
            .await;
            unreachable!("shutdown should interrupt before returning")
        };

        let shutdown = async move {
            let _ = started_rx.await;
        };

        let err = run_diff_ui_with_cancel_and_shutdown(work, cancel_ctx.clone(), shutdown)
            .await
            .expect_err("must return interrupted error");
        assert!(format!("{err:#}").contains("interrupted"), "{err:#}");
        assert!(cancel_ctx.is_cancelled());

        let log = events.lock().unwrap().clone();
        assert_eq!(
            log.last().copied(),
            Some("worktree_dropped"),
            "worktree run_dir must drop strictly AFTER every shard exits: {log:?}"
        );
        assert!(
            log.iter().filter(|&&e| e == "shard_exited").count() >= 1,
            "at least one active shard must have exited cleanly before worktree drop: {log:?}"
        );
    }

    #[tokio::test]
    async fn diff_ui_default_flags_fail_total_visual_change_and_missing_states_in_head() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(&repo).unwrap();

        // G1: 100% pixel difference with default flags (no baseline config, no --max-changed-pct)
        // MUST fail closed instead of returning Pass.
        let base_a = td.path().join("base-a");
        let head_a = td.path().join("head-a");
        let out_a = td.path().join("out-a");
        fs::create_dir_all(&base_a).unwrap();
        fs::create_dir_all(&head_a).unwrap();
        let white = make_solid_png(16, 16, [255, 255, 255, 255]);
        let black = make_solid_png(16, 16, [0, 0, 0, 255]);
        fs::write(base_a.join("light_standard.png"), &white).unwrap();
        fs::write(head_a.join("light_standard.png"), &black).unwrap();

        let res_g1 = execute_diff_ui(&DiffUiOptions {
            repo: repo.clone(),
            base_dir: Some(base_a.clone()),
            head_dir: Some(head_a.clone()),
            out_dir: Some(out_a),
            no_baseline_config: true,
            ..DiffUiOptions::default()
        })
        .await
        .unwrap();
        assert_eq!(res_g1.verdict, DiffUiVerdict::Fail);
        assert!(!res_g1.ok);
        assert_eq!(res_g1.report.budget_source.as_deref(), Some("default"));
        assert!(res_g1
            .report
            .fail_reasons
            .iter()
            .any(|r| r.contains("exceeds default max budget")));
        let persisted_g1: Value =
            serde_json::from_str(&fs::read_to_string(&res_g1.report_json).unwrap()).unwrap();
        assert_eq!(persisted_g1["verdict"], "fail");
        assert_eq!(persisted_g1["budget_source"], "default");

        // Explicit --no-pixel-budget opts out cleanly.
        let res_opt_out = execute_diff_ui(&DiffUiOptions {
            repo: repo.clone(),
            base_dir: Some(base_a),
            head_dir: Some(head_a),
            out_dir: Some(td.path().join("out-opt-out")),
            no_baseline_config: true,
            no_pixel_budget: true,
            ..DiffUiOptions::default()
        })
        .await
        .unwrap();
        assert_eq!(res_opt_out.verdict, DiffUiVerdict::Pass);
        assert!(res_opt_out.ok);
        assert_eq!(
            res_opt_out.report.budget_source.as_deref(),
            Some("disabled")
        );

        // G2: base has 3 states and head only has 1 -> MUST fail reporting the 2 missing states.
        let base_b = td.path().join("base-b");
        let head_b = td.path().join("head-b");
        let out_b = td.path().join("out-b");
        fs::create_dir_all(&base_b).unwrap();
        fs::create_dir_all(&head_b).unwrap();
        fs::write(base_b.join("light_standard.png"), &white).unwrap();
        fs::write(base_b.join("dark_standard.png"), &white).unwrap();
        fs::write(base_b.join("compact_se.png"), &white).unwrap();
        fs::write(head_b.join("light_standard.png"), &white).unwrap();

        let res_g2 = execute_diff_ui(&DiffUiOptions {
            repo: repo.clone(),
            base_dir: Some(base_b.clone()),
            head_dir: Some(head_b.clone()),
            out_dir: Some(out_b),
            no_baseline_config: true,
            ..DiffUiOptions::default()
        })
        .await
        .unwrap();
        assert_eq!(res_g2.verdict, DiffUiVerdict::Fail);
        assert!(!res_g2.ok);
        assert_eq!(
            res_g2.report.missing_in_head,
            vec!["compact_se".to_string(), "dark_standard".to_string()]
        );
        assert!(res_g2.report.added_in_head.is_empty());
        assert!(res_g2
            .report
            .fail_reasons
            .iter()
            .any(|r| r.contains("compact_se") && r.contains("dark_standard")));
        let persisted_g2: Value =
            serde_json::from_str(&fs::read_to_string(&res_g2.report_json).unwrap()).unwrap();
        assert_eq!(
            persisted_g2["missing_in_head"],
            serde_json::json!(["compact_se", "dark_standard"])
        );

        // When head contains all base states plus a newly added state, added_in_head is recorded
        // informatively without failing the verdict.
        fs::write(head_b.join("dark_standard.png"), &white).unwrap();
        fs::write(head_b.join("compact_se.png"), &white).unwrap();
        fs::write(head_b.join("rtl.png"), &white).unwrap();
        let res_added = execute_diff_ui(&DiffUiOptions {
            repo,
            base_dir: Some(base_b),
            head_dir: Some(head_b),
            out_dir: Some(td.path().join("out-added")),
            no_baseline_config: true,
            ..DiffUiOptions::default()
        })
        .await
        .unwrap();
        assert_eq!(res_added.verdict, DiffUiVerdict::Pass);
        assert!(res_added.ok);
        assert!(res_added.report.missing_in_head.is_empty());
        assert_eq!(res_added.report.added_in_head, vec!["rtl".to_string()]);
    }

    #[tokio::test]
    async fn diff_ui_rejects_conflicting_or_invalid_pixel_budget_and_labels_mixed_baseline_source()
    {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        let base_dir = td.path().join("base");
        let head_dir = td.path().join("head");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&base_dir).unwrap();
        fs::create_dir_all(&head_dir).unwrap();
        let white = make_solid_png(16, 16, [255, 255, 255, 255]);
        let black = make_solid_png(16, 16, [0, 0, 0, 255]);
        fs::write(base_dir.join("light_standard.png"), &white).unwrap();
        fs::write(head_dir.join("light_standard.png"), &black).unwrap();
        fs::write(base_dir.join("dark_standard.png"), &white).unwrap();
        fs::write(head_dir.join("dark_standard.png"), &white).unwrap();

        // 1. Conflicting `no_pixel_budget: true` + `max_changed_pct: Some(...)` MUST fail as usage_error.
        let conflict_err = execute_diff_ui(&DiffUiOptions {
            repo: repo.clone(),
            base_dir: Some(base_dir.clone()),
            head_dir: Some(head_dir.clone()),
            out_dir: Some(td.path().join("out-conflict")),
            no_baseline_config: true,
            no_pixel_budget: true,
            max_changed_pct: Some(1.0),
            ..DiffUiOptions::default()
        })
        .await
        .unwrap_err();
        assert_eq!(crate::output::error_code(&conflict_err), "usage_error");

        // 2. NaN and out-of-range `max_changed_pct` MUST fail closed as usage_error.
        for bad_pct in [f64::NAN, f64::INFINITY, -0.1, 100.1] {
            let err = execute_diff_ui(&DiffUiOptions {
                repo: repo.clone(),
                base_dir: Some(base_dir.clone()),
                head_dir: Some(head_dir.clone()),
                out_dir: Some(td.path().join("out-bad-pct")),
                no_baseline_config: true,
                max_changed_pct: Some(bad_pct),
                ..DiffUiOptions::default()
            })
            .await
            .unwrap_err();
            assert_eq!(
                crate::output::error_code(&err),
                "usage_error",
                "expected usage_error for max_changed_pct={bad_pct}, got {err:#}"
            );
        }

        // 3. Baseline config with only a per-state override for dark_standard (no global default)
        //    must label budget_source as `baseline_config+default` when light_standard falls back.
        let partial_cfg = repo.join(".xcloom-ui-baseline.json");
        fs::write(
            &partial_cfg,
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "states": {
                    "dark_standard": {
                        "max_changed_percent": 2.0
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let mixed = execute_diff_ui(&DiffUiOptions {
            repo,
            base_dir: Some(base_dir),
            head_dir: Some(head_dir),
            out_dir: Some(td.path().join("out-mixed")),
            ..DiffUiOptions::default()
        })
        .await
        .unwrap();
        assert_eq!(mixed.verdict, DiffUiVerdict::Fail);
        assert_eq!(
            mixed.report.budget_source.as_deref(),
            Some("baseline_config+default")
        );
        assert_eq!(mixed.report.default_max_changed_percent, Some(0.5));
        // Budget failure with zero layout issues must report findings_count >= 1 (1 failing state).
        assert_eq!(compute_diff_ui_audit_findings_count(&mixed.report), 1);
    }

    #[test]
    fn compute_diff_ui_audit_findings_count_includes_pixel_budget_without_double_counting_layout() {
        let mut rep = DiffUiReport {
            base_ref: "base".into(),
            head_ref: "head".into(),
            base_commit: None,
            head_commit: None,
            verdict: DiffUiVerdict::Pass,
            fail_reasons: Vec::new(),
            warn_reasons: Vec::new(),
            states: Vec::new(),
            missing_in_head: Vec::new(),
            added_in_head: Vec::new(),
            budget_source: Some("default".into()),
            default_max_changed_percent: Some(0.5),
            max_changed_percent: 0.0,
            total_new_layout_issues: 0,
            total_resolved_layout_issues: 0,
            total_new_critical_issues: 0,
            feel_delta: None,
            binary_size_delta: None,
        };
        assert_eq!(compute_diff_ui_audit_findings_count(&rep), 0);

        // Two pixel budget overruns with zero layout issues -> findings_count == 2.
        rep.verdict = DiffUiVerdict::Fail;
        rep.fail_reasons = vec![
            "Light · Standard: changed pixels 70.74% exceeds default max budget 0.50%".into(),
            "Dark · Standard: changed pixels 12.10% exceeds default max budget 0.50%".into(),
        ];
        assert_eq!(compute_diff_ui_audit_findings_count(&rep), 2);

        // Layout summary fail reason does not double-count if layout issues are counted separately,
        // and even when `states` has no attached layout detail a fail verdict still counts >= 1.
        rep.fail_reasons = vec!["Light · Standard: 3 new critical layout regression(s)".into()];
        assert_eq!(compute_diff_ui_audit_findings_count(&rep), 1);
    }

    #[test]
    fn diff_ui_options_honors_all_nine_matrix_keys_and_sim_defaults() {
        let td = tempfile::tempdir().unwrap();
        fs::write(
            td.path().join(".xcloom.json"),
            r#"{
                "sim": {
                    "device_type": "iphone-pro",
                    "runtime": "27.3",
                    "min_os": "27.0",
                    "stock": true
                },
                "matrix": {
                    "devices": ["iphone-se", "iphone-pro"],
                    "states": "light,dark",
                    "launch_args": ["-UI_TEST", "1"],
                    "tap": ["Settings", "Account"],
                    "open_url": "myapp://profile",
                    "wait_for": "Sign Out",
                    "seed": "logged-in",
                    "settle_ms": 1200,
                    "capture": "offscreen"
                }
            }"#,
        )
        .unwrap();

        let merged = DiffUiOptions::default().with_repo_config_defaults(td.path());
        assert_eq!(merged.devices, vec!["iphone-se", "iphone-pro"]);
        assert_eq!(merged.runtime.as_deref(), Some("27.3"));
        assert_eq!(merged.min_os.as_deref(), Some("27.0"));
        assert!(merged.stock);
        assert_eq!(merged.states.as_deref(), Some("light,dark"));
        assert_eq!(merged.launch_args, vec!["-UI_TEST", "1"]);
        assert_eq!(merged.taps, vec!["Settings", "Account"]);
        assert_eq!(merged.open_url.as_deref(), Some("myapp://profile"));
        assert_eq!(merged.wait_for.as_deref(), Some("Sign Out"));
        assert_eq!(merged.seed.as_deref(), Some("logged-in"));
        assert_eq!(merged.settle_ms, 1200);
        assert_eq!(merged.capture, MatrixCapturePolicy::Offscreen);
        let cap = merged.capture_settings();
        assert_eq!(cap.launch_args, vec!["-UI_TEST", "1"]);
        assert_eq!(cap.sweep.policy, MatrixCapturePolicy::Offscreen);
        assert_eq!(cap.sweep.settle_max_ms, 1200);
    }
}
