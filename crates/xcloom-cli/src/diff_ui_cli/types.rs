//! CLI and MCP option types and command output structures for `xcloom diff-ui`.

use crate::matrix_cli::{parse_matrix_devices, MatrixCaptureSettings};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use xcloom_canvas::diff_ui::{DiffUiReport, DiffUiVerdict};
use xcloom_canvas::diff_ui_pr::PrCommentUpsertReport;
use xcloom_sim::{
    MatrixCapturePolicy, ParallelMatrixPlan, ParallelMatrixTelemetry, SimLeaseTarget,
    DEFAULT_MATRIX_SETTLE_MS,
};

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_source: Option<xcloom_sim::SlimPlanSource>,
}
