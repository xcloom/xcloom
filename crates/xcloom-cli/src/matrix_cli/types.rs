//! CLI/MCP option types, state and device CSV parsing, parallel cancellation context,
//! waterline planning, and compact-cell partitioning for `xcloom matrix`.

use anyhow::{bail, Result};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use xcloom_canvas::matrix_act::MatrixCellReport;
use xcloom_sim::boot::{list_simulators, sim_no_slim_env_enabled};
use xcloom_sim::{
    default_duo_four_cell_matrix, list_active_leases, plan_parallel_matrix, CompactSimulatorInfo,
    MatrixCapturePolicy, MatrixCellSpec, MatrixRawCellCapture, MatrixSweepOptions,
    ParallelMatrixPlan, ParallelMatrixPlanInput, ParallelMatrixTelemetry, SettleMode,
    SimLeaseTarget, SlimPlanSummary, COMPACT_DEVICE_CLASS, DEFAULT_MATRIX_SETTLE_MS,
    DEFAULT_MAX_EFFECTIVE_WEIGHT, DEFAULT_MAX_HOST_LOAD, DEFAULT_MAX_PARALLEL_WORKERS,
    MATRIX_SETTLE_QUIET_MS, SLIM_EFFECTIVE_WEIGHT, STOCK_EFFECTIVE_WEIGHT,
};
use xcloom_worker::LocalBuildEngine;

fn default_repo() -> PathBuf {
    PathBuf::from(".")
}

/// CLI arguments for `xcloom matrix`.
#[derive(Args, Debug, Clone)]
pub struct MatrixArgs {
    /// Project directory containing the Xcode project, workspace or Package.swift
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Xcode scheme to build when `--app` is omitted (auto-detected when omitted)
    #[arg(long)]
    pub scheme: Option<String>,
    /// Xcode build configuration override when `--app` is omitted (e.g. Staging, Release; defaults to .xcloom.json / .xcscheme)
    #[arg(long)]
    pub configuration: Option<String>,
    /// Prebuilt iOS Simulator `.app` bundle path (skips compiling when provided)
    #[arg(long, alias = "target")]
    pub app: Option<PathBuf>,
    /// Override `CFBundleIdentifier` read from `<app>/Info.plist`
    #[arg(long = "bundle-id")]
    pub bundle_id: Option<String>,
    /// Accessibility identifier or element label to tap before capturing (repeatable for multi-step flows: `--tap A --tap B`; replayed per Dynamic Type content-size relaunch group under `auto`/`screen` capture)
    #[arg(long)]
    pub tap: Vec<String>,
    /// Optional deep link URL opened via `simctl openurl` after app launch and before `--tap` / capture (replayed per Dynamic Type content-size relaunch group under `auto`/`screen` capture)
    #[arg(long = "open-url", value_name = "URL")]
    pub open_url: Option<String>,
    /// Optional accessibility identifier or element label to wait for before capturing (replayed per Dynamic Type content-size relaunch group under `auto`/`screen` capture)
    #[arg(long = "wait-for", value_name = "SELECTOR")]
    pub wait_for: Option<String>,
    /// Argument passed to the app at launch (repeatable, e.g. `--launch-arg=-skip-onboarding`)
    #[arg(long = "launch-arg", value_name = "ARG", allow_hyphen_values = true)]
    pub launch_args: Vec<String>,
    /// Comma-separated states, up to 4: `light`, `dark`, `compact`, `dark-ax-xxxl`, `light-ax-xxxl`, `rtl`, `dark-rtl`, `duo`, or one iPhone Duo cell (`duo-cover-light`, `duo-cover-dark`, `duo-unfolded-light`, `duo-unfolded-dark`, `duo-unfolded-dark-ax-xxxl`, `duo-unfolded-rtl`); default: `light,dark,compact,dark-ax-xxxl`
    #[arg(long)]
    pub states: Option<String>,
    /// How cells are captured: `auto` (real simulator screenshot for every cell that fits the display, offscreen otherwise), `screen` (screenshots only), or `offscreen` (in-process rendering; no Liquid Glass or WKWebView content)
    #[arg(long, default_value = "auto", value_name = "MODE")]
    pub capture: MatrixCapturePolicy,
    /// Longest wait, in ms, for the screen to stop changing before each capture (`0` = capture at once)
    #[arg(long = "settle-ms", default_value_t = DEFAULT_MATRIX_SETTLE_MS, value_name = "MS")]
    pub settle_ms: u64,
    /// Keep findings raised on private UIKit / WebKit views (`_UITouchPassthroughView`, bar backgrounds), which are filtered by default
    #[arg(long = "include-private-views")]
    pub include_private_views: bool,
    /// Output directory for `composite.png`, per-cell PNGs, and `manifest.json` (default: `<repo>/.xcloom/matrix`)
    #[arg(long, visible_alias = "out-dir")]
    pub out: Option<PathBuf>,
    /// Explicit iOS Simulator UUID or model name to boot and sweep (defaults to an available Shutdown iPhone)
    #[arg(long)]
    pub udid: Option<String>,
    /// Simulator device family or model (`iphone-se`, `iphone-pro`, `iphone-pro-max`, `iphone-air`, `iphone-duo`, `ipad`, `ipad-mini`, `ipad-pro`, exact name, or UDID)
    #[arg(long = "device-type", alias = "device", value_name = "MODEL")]
    pub device_type: Option<String>,
    /// Comma-separated list of 2–4 device models/families for a multi-device comparison matrix (e.g. `iphone-se,iphone-pro,ipad`); creates temporary simulators automatically when needed
    #[arg(
        long,
        value_name = "CSV",
        conflicts_with_all = ["udid", "device_type"]
    )]
    pub devices: Option<String>,
    /// Optional simulator OS runtime filter (e.g. `27.3` or `latest`)
    #[arg(long, value_name = "VER")]
    pub runtime: Option<String>,
    /// Optional minimum simulator OS version floor (e.g. `27.0`)
    #[arg(long = "min-os", value_name = "VER")]
    pub min_os: Option<String>,
    /// Boot simulators in full stock mode (all Apple daemons enabled) instead of slimming
    #[arg(long)]
    pub stock: bool,
    /// Explicit Shutdown iPhone SE-class (375x667pt) simulator UUID for `compact` cells (otherwise a Shutdown SE simulator on this Mac is used, and a temporary one is created and deleted after the sweep only when none is free)
    #[arg(long = "compact-udid")]
    pub compact_udid: Option<String>,
    /// Keep the simulator booted after the sweep, leased to the parent process, so later `xcloom matrix`, `test` and `run` calls reuse it without a cold boot (single-shard sweeps)
    #[arg(long = "keep-sim")]
    pub keep_sim: bool,
    /// Token of a simulator lease you hold (`token` from `xcloom sim lease --json`; default: XCLOOM_SIM_LEASE_TOKEN, else the lease `xcloom run` kept in .xcloom/hot-session.json); a booted simulator you hold whose slim plan fits the app is reused and left running
    #[arg(long = "lease-token", value_name = "TOKEN")]
    pub lease_token: Option<String>,
    /// Local macOS build engine when `--app` is omitted: auto (default: direct when eligible, else explicit fallback to xcodebuild), direct, or xcodebuild
    #[arg(
        long = "engine",
        value_name = "auto|direct|xcodebuild",
        value_parser = clap::builder::PossibleValuesParser::new(LocalBuildEngine::NAMES),
        ignore_case = true
    )]
    pub engine: Option<String>,
    /// Direct-engine L2 remote CAS when `--app` is omitted: auto (the XCLoom Cloud login from `xcloom login`), s3://bucket[/prefix], r2://bucket[/prefix], file:///path, or http(s):// URL (also XCLOOM_REMOTE_CAS_URL or .xcloom.json `remote_cas`)
    #[arg(long = "remote-cas", value_name = "auto|URL")]
    pub remote_cas: Option<String>,
    /// Pull-only mode for `--remote-cas` (never push blobs or manifests)
    #[arg(long = "remote-cas-read-only")]
    pub remote_cas_read_only: bool,
    /// Bearer token for an http(s) `--remote-cas` (also XCLOOM_REMOTE_CAS_TOKEN)
    #[arg(long = "remote-cas-token", value_name = "TOKEN")]
    pub remote_cas_token: Option<String>,
    /// Optional saved simulator app snapshot (`xcloom sim snapshot save`) to restore before launch
    #[arg(long = "seed", value_name = "SNAPSHOT")]
    pub seed: Option<String>,
    /// Number of concurrent slim simulator shards (`1..=8`, bounded automatically by host load and simulator waterline)
    #[arg(long, default_value_t = 1, value_name = "N")]
    pub parallel: usize,
    /// Open `composite.png` in Preview on macOS after capture (ignored with `--json`)
    #[arg(long)]
    pub open: bool,
    /// Upload `composite.png` and `manifest.json` to XCLoom Cloud for a shareable `/a/<id>` audit URL
    #[arg(long)]
    pub upload: bool,
    /// Optional GitHub PR number associated with `--upload`
    #[arg(long = "pr-number", value_name = "NUMBER")]
    pub pr_number: Option<u64>,
    /// Optional XCLoom Cloud build ID to attach the uploaded matrix audit to (falls back to XCLOOM_BUILD_ID)
    #[arg(long = "build-id", value_name = "BUILD_ID")]
    pub build_id: Option<String>,
    /// Print the matrix capture result as JSON
    #[arg(long)]
    pub json: bool,
}

fn default_parallel() -> usize {
    1
}

fn default_settle_ms() -> u64 {
    DEFAULT_MATRIX_SETTLE_MS
}

/// Clap-free options struct shared by `xcloom matrix` and MCP `xcloom_matrix`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MatrixOptions {
    #[serde(alias = "repo_dir")]
    pub repo: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tap: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taps: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_for: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub launch_args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub states: Option<String>,
    pub capture: MatrixCapturePolicy,
    #[serde(default = "default_settle_ms")]
    pub settle_ms: u64,
    pub include_private_views: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out: Option<PathBuf>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compact_udid: Option<String>,
    #[serde(default)]
    pub keep_sim: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_cas: Option<String>,
    #[serde(default)]
    pub remote_cas_read_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_cas_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    #[serde(default = "default_parallel")]
    pub parallel: usize,
    #[serde(default)]
    pub open: bool,
    #[serde(default)]
    pub upload: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    pub json: bool,
}

impl Default for MatrixOptions {
    fn default() -> Self {
        Self {
            repo: default_repo(),
            scheme: None,
            configuration: None,
            app: None,
            bundle_id: None,
            tap: None,
            taps: Vec::new(),
            open_url: None,
            wait_for: None,
            launch_args: Vec::new(),
            states: None,
            capture: MatrixCapturePolicy::Auto,
            settle_ms: DEFAULT_MATRIX_SETTLE_MS,
            include_private_views: false,
            out: None,
            udid: None,
            device_type: None,
            devices: Vec::new(),
            runtime: None,
            min_os: None,
            stock: false,
            compact_udid: None,
            keep_sim: false,
            lease_token: None,
            engine: None,
            remote_cas: None,
            remote_cas_read_only: false,
            remote_cas_token: None,
            seed: None,
            parallel: 1,
            open: false,
            upload: false,
            pr_number: None,
            build_id: None,
            json: false,
        }
    }
}

impl MatrixOptions {
    /// Combined ordered tap targets from legacy single `tap` plus repeatable `taps`.
    pub fn effective_taps(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(ref single) = self.tap {
            let trimmed = single.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
        for t in &self.taps {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
        out
    }

    /// Build a [`SimLeaseTarget`] from the configured simulator flags.
    pub fn sim_target(&self) -> SimLeaseTarget {
        SimLeaseTarget {
            udid: self.udid.clone(),
            device_type: self.device_type.clone(),
            runtime: self.runtime.clone(),
            min_os: self.min_os.clone(),
            stock: self.stock,
        }
    }

    /// Merge unset options from `<repo_root>/.xcloom.json` (`sim` and `matrix` blocks). Explicit
    /// CLI/MCP values always take precedence.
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
        if merged.tap.is_none() && merged.taps.is_empty() && !cfg.matrix.tap.is_empty() {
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

/// Parse a comma-separated `--devices` list into `0..=4` deduplicated device queries.
pub fn parse_matrix_devices(raw_csv: Option<&str>) -> Result<Vec<String>> {
    let Some(raw) = raw_csv else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for tok in matrix_csv_entries("--devices", raw)? {
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(tok))
        {
            out.push(tok.to_string());
        }
    }
    if out.len() > 4 {
        bail!(
            "xcloom matrix --devices accepts at most 4 devices for a 2x2 comparison matrix (got {}: {})",
            out.len(),
            out.join(", ")
        );
    }
    Ok(out)
}

fn matrix_csv_entries<'a>(flag: &str, raw: &'a str) -> Result<Vec<&'a str>> {
    if raw.trim().is_empty() {
        bail!("{flag} requires at least one value (got an empty string); leave out {flag} for the default");
    }
    let entries: Vec<&str> = raw.split(',').map(str::trim).collect();
    if entries.iter().any(|e| e.is_empty()) {
        bail!("{flag} '{raw}' has an empty entry; separate values with single commas");
    }
    Ok(entries)
}

impl From<&MatrixArgs> for MatrixOptions {
    fn from(a: &MatrixArgs) -> Self {
        let devices = parse_matrix_devices(a.devices.as_deref()).unwrap_or_default();
        Self {
            repo: a.repo.clone(),
            scheme: a.scheme.clone(),
            configuration: a.configuration.clone(),
            app: a.app.clone(),
            bundle_id: a.bundle_id.clone(),
            tap: None,
            taps: a.tap.clone(),
            open_url: a.open_url.clone(),
            wait_for: a.wait_for.clone(),
            launch_args: a.launch_args.clone(),
            states: a.states.clone(),
            capture: a.capture,
            settle_ms: a.settle_ms,
            include_private_views: a.include_private_views,
            out: a.out.clone(),
            udid: a.udid.clone(),
            device_type: a.device_type.clone(),
            devices,
            runtime: a.runtime.clone(),
            min_os: a.min_os.clone(),
            stock: a.stock,
            compact_udid: a.compact_udid.clone(),
            keep_sim: a.keep_sim,
            lease_token: a.lease_token.clone(),
            engine: a.engine.clone(),
            remote_cas: a.remote_cas.clone(),
            remote_cas_read_only: a.remote_cas_read_only,
            remote_cas_token: a.remote_cas_token.clone(),
            seed: a.seed.clone(),
            parallel: a.parallel,
            open: a.open,
            upload: a.upload,
            pr_number: a.pr_number,
            build_id: a.build_id.clone(),
            json: a.json,
        }
    }
}

/// Metadata for the leased simulator that ran the matrix sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixSimulatorInfo {
    pub udid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub boot_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_plan: Option<SlimPlanSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_source: Option<xcloom_sim::SlimPlanSource>,
    #[serde(default)]
    pub created_temporary: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reused_warm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_running_reason: Option<String>,
}

/// Per-device facet summary emitted when `--devices` runs across 2–4 devices with multiple states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixDeviceFacetReport {
    pub device_query: String,
    pub device_name: String,
    pub slug: String,
    pub udid: String,
    pub created_temporary: bool,
    pub composite_png: PathBuf,
    pub manifest_json: PathBuf,
    pub findings_count: usize,
    pub ok: bool,
}

/// Structured output emitted by `xcloom matrix --json` and MCP `xcloom_matrix`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatrixCommandReport {
    pub ok: bool,
    pub composite_png: PathBuf,
    pub manifest_json: PathBuf,
    pub composite_width_px: u32,
    pub composite_height_px: u32,
    pub elapsed_ms: u64,
    pub findings_count: usize,
    pub action_performed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_summary: Option<String>,
    pub bundle_id: String,
    pub app_path: PathBuf,
    pub engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_fallback_reason: Option<String>,
    pub simulator: MatrixSimulatorInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact_simulator: Option<CompactSimulatorInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parallel_plan: Option<ParallelMatrixPlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parallel_telemetry: Option<ParallelMatrixTelemetry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_facets: Vec<MatrixDeviceFacetReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices_index_json: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_audit: Option<Value>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub content_size_sync_timed_out: bool,
    pub cells: Vec<MatrixCellReport>,
}

/// Default 4-state standalone matrix: Light, Dark, Compact SE, Dark + AX-XXXL.
pub fn default_standalone_matrix_cells() -> Vec<MatrixCellSpec> {
    vec![
        state_token_to_cell("light").expect("valid default light cell"),
        state_token_to_cell("dark").expect("valid default dark cell"),
        state_token_to_cell("compact").expect("valid default compact cell"),
        state_token_to_cell("dark-ax-xxxl").expect("valid default dark-ax-xxxl cell"),
    ]
}

pub(super) fn state_token_to_cell(raw: &str) -> Result<MatrixCellSpec> {
    let norm = raw.trim().to_ascii_lowercase().replace('_', "-");
    if let Some(duo) = xcloom_sim::duo_matrix_cell(&norm) {
        return Ok(duo);
    }
    let (id, label, style, dynamic_type, direction, (width_pt, height_pt)) = match norm.as_str() {
        "light" | "light-standard" | "standard" => {
            ("light_standard", "Light", "light", "large", "ltr", (0, 0))
        }
        "dark" | "dark-standard" => ("dark_standard", "Dark", "dark", "large", "ltr", (0, 0)),
        "compact" | "compact-se" | "se" => {
            ("compact_se", "Compact SE", "light", "large", "ltr", (0, 0))
        }
        "dark-ax-xxxl" | "ax-xxxl" | "ax" | "xxxl" => (
            "dark_ax_xxxl",
            "Dark + AX-XXXL",
            "dark",
            "ax_xxxl",
            "ltr",
            (0, 0),
        ),
        "light-ax-xxxl" => (
            "light_ax_xxxl",
            "Light + AX-XXXL",
            "light",
            "ax_xxxl",
            "ltr",
            (0, 0),
        ),
        "rtl" | "light-rtl" => ("rtl", "RTL", "light", "large", "rtl", (0, 0)),
        "dark-rtl" => ("dark_rtl", "Dark + RTL", "dark", "large", "rtl", (0, 0)),
        other => return Err(unknown_matrix_state(other)),
    };
    Ok(MatrixCellSpec {
        id: id.to_string(),
        label: label.to_string(),
        style: style.to_string(),
        dynamic_type: dynamic_type.to_string(),
        direction: direction.to_string(),
        width_pt,
        height_pt,
        device_class: (id == "compact_se").then(|| COMPACT_DEVICE_CLASS.to_string()),
    })
}

const MATRIX_STATE_NAMES: &[&str] = &[
    "light",
    "dark",
    "compact",
    "dark-ax-xxxl",
    "light-ax-xxxl",
    "rtl",
    "dark-rtl",
    "duo",
];
const MATRIX_STATE_ALIASES: &[&str] = &[
    "light-standard",
    "standard",
    "dark-standard",
    "compact-se",
    "se",
    "ax-xxxl",
    "ax",
    "xxxl",
    "light-rtl",
];

fn unknown_matrix_state(token: &str) -> anyhow::Error {
    let duo: Vec<String> = xcloom_sim::DUO_MATRIX_CELL_IDS
        .iter()
        .map(|id| id.replace('_', "-"))
        .collect();
    let names: Vec<&str> = MATRIX_STATE_NAMES
        .iter()
        .chain(MATRIX_STATE_ALIASES)
        .copied()
        .chain(duo.iter().map(String::as_str))
        .collect();
    let shared_start = |n: &str| {
        token
            .chars()
            .zip(n.chars())
            .take_while(|(a, b)| a == b)
            .count()
    };
    let hint = xcloom_core::suggest::closest_name(token, names.iter().copied())
        .or_else(|| {
            names
                .iter()
                .copied()
                .filter(|n| shared_start(n) >= 2 && shared_start(n) * 2 >= token.chars().count())
                .min_by_key(|n| (n.len(), *n))
        })
        .map(|s| format!(" (did you mean '{s}'?)"))
        .unwrap_or_default();
    anyhow::anyhow!(
        "unsupported matrix state '{token}'{hint}; valid states: {}, {}",
        MATRIX_STATE_NAMES.join(", "),
        duo.join(", ")
    )
}

/// Check `--states` before anything is built or booted.
pub(crate) fn validate_matrix_states(states_csv: Option<&str>) -> Result<()> {
    parse_matrix_states(states_csv)
        .map(drop)
        .map_err(|e| crate::output::CliError::err("usage_error", format!("{e:#}")))
}

/// Check `--devices` entries against this Mac's simulators and runtimes before building.
pub(crate) fn validate_matrix_devices(devices: &[String]) -> Result<()> {
    match xcloom_sim::check_device_queries(devices)? {
        Some(why) => Err(crate::output::CliError::err(
            "usage_error",
            format!("xcloom matrix --devices: {why}"),
        )),
        None => Ok(()),
    }
}

/// Parse `--states <CSV>` into `1..=4` [`MatrixCellSpec`] entries for the `2x2` sweep.
pub fn parse_matrix_states(states_csv: Option<&str>) -> Result<Vec<MatrixCellSpec>> {
    let Some(raw) = states_csv else {
        return Ok(default_standalone_matrix_cells());
    };
    let tokens = matrix_csv_entries("--states", raw)?;
    let mut cells = Vec::new();
    let mut seen_ids = BTreeSet::new();
    for token in tokens {
        if token.eq_ignore_ascii_case("duo") {
            for duo_cell in default_duo_four_cell_matrix() {
                if seen_ids.insert(duo_cell.id.clone()) {
                    cells.push(duo_cell);
                }
            }
            continue;
        }
        let spec = state_token_to_cell(token)?;
        if seen_ids.insert(spec.id.clone()) {
            cells.push(spec);
        }
    }
    if cells.len() > 4 {
        bail!(
            "xcloom matrix accepts at most 4 states for the 2x2 composite PNG (got {}: {})",
            cells.len(),
            cells
                .iter()
                .map(|c| c.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(cells)
}

/// Shared cooperative cancellation and blocking-worker join tracker for parallel simulator
/// sweeps (`xcloom matrix`, `xcloom diff-ui`, and their MCP tools).
#[derive(Clone, Default)]
pub(crate) struct ParallelCancelContext {
    pub(crate) cancel: Arc<AtomicBool>,
    active_workers: Arc<AtomicUsize>,
    idle_notify: Arc<tokio::sync::Notify>,
}

/// RAII guard decrementing `ParallelCancelContext::active_workers` and notifying waiters on drop.
pub(crate) struct ActiveWorkerGuard {
    active_workers: Arc<AtomicUsize>,
    idle_notify: Arc<tokio::sync::Notify>,
}

impl Drop for ActiveWorkerGuard {
    fn drop(&mut self) {
        if self.active_workers.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle_notify.notify_waiters();
        }
    }
}

impl ParallelCancelContext {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    pub(crate) fn track_worker(&self) -> ActiveWorkerGuard {
        self.active_workers.fetch_add(1, Ordering::AcqRel);
        ActiveWorkerGuard {
            active_workers: Arc::clone(&self.active_workers),
            idle_notify: Arc::clone(&self.idle_notify),
        }
    }

    pub(crate) async fn wait_workers_idle(&self) {
        loop {
            let notified = self.idle_notify.notified();
            if self.active_workers.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// Resolve whether simulator booting runs in slim mode vs stock mode, honoring `XCLOOM_SIM_NO_SLIM=1`.
pub(crate) fn resolve_effective_sim_slim() -> Result<bool> {
    Ok(!sim_no_slim_env_enabled())
}

/// Validate `--parallel` bounds before starting slow build or worktree steps.
pub(crate) fn validate_parallel_workers(requested_parallel: usize) -> Result<()> {
    if requested_parallel == 0 || requested_parallel > DEFAULT_MAX_PARALLEL_WORKERS {
        bail!(
            "--parallel must be between 1 and {DEFAULT_MAX_PARALLEL_WORKERS} (got {requested_parallel})"
        );
    }
    Ok(())
}

/// Estimate currently active simulator effective weight on this host (`stock = 1.0`, `slim = 1/3`).
pub(crate) fn query_active_sim_effective_weight() -> f64 {
    if !cfg!(target_os = "macos") {
        return 0.0;
    }
    let Ok(booted) = list_simulators(true) else {
        return 0.0;
    };
    if booted.is_empty() {
        return 0.0;
    }
    let leases = list_active_leases().unwrap_or_default();
    let slim_udids: BTreeSet<String> = leases
        .iter()
        .filter(|l| l.slim)
        .map(|l| l.udid.to_ascii_uppercase())
        .collect();
    booted
        .iter()
        .map(|dev| {
            if slim_udids.contains(&dev.udid.to_ascii_uppercase()) {
                SLIM_EFFECTIVE_WEIGHT
            } else {
                STOCK_EFFECTIVE_WEIGHT
            }
        })
        .sum()
}

/// Build a waterline-safe [`ParallelMatrixPlan`] respecting host 1m load (`60.0`), active
/// simulator weight (`4.0`), and explicit `--udid` pinning.
pub(crate) fn build_parallel_matrix_plan(
    requested_parallel: usize,
    states: Vec<String>,
    explicit_udid: Option<&str>,
    slim_enabled: bool,
) -> Result<ParallelMatrixPlan> {
    validate_parallel_workers(requested_parallel)?;
    let has_explicit_udid = explicit_udid.map(str::trim).is_some_and(|s| !s.is_empty());
    if has_explicit_udid && requested_parallel > 1 {
        let active_sim_effective_weight = if xcloom_core::config::is_cargo_test_process() {
            0.0
        } else {
            query_active_sim_effective_weight()
        };
        let mut plan = plan_parallel_matrix(&ParallelMatrixPlanInput {
            requested_parallel: 1,
            states,
            host_load_1m: xcloom_core::host_load::load_average_1m().unwrap_or(0.0),
            active_sim_effective_weight,
            max_effective_weight: DEFAULT_MAX_EFFECTIVE_WEIGHT,
            max_host_load: DEFAULT_MAX_HOST_LOAD,
            slim_enabled,
        });
        plan.requested_workers = requested_parallel;
        plan.throttle_reason = Some(
            "explicit --udid pins execution to 1 simulator worker; omit --udid to fan out across multiple simulators".to_string(),
        );
        return Ok(plan);
    }
    let host_load_1m = xcloom_core::host_load::load_average_1m().unwrap_or(f64::NAN);
    let active_sim_effective_weight = query_active_sim_effective_weight();
    Ok(plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel,
        states,
        host_load_1m,
        active_sim_effective_weight,
        max_effective_weight: DEFAULT_MAX_EFFECTIVE_WEIGHT,
        max_host_load: DEFAULT_MAX_HOST_LOAD,
        slim_enabled,
    }))
}

/// How the app is launched and how cells are captured and filtered (`--launch-arg`, `--capture`,
/// `--settle-ms`, `--include-private-views`).
#[derive(Debug, Clone)]
pub(crate) struct MatrixCaptureSettings {
    pub(crate) launch_args: Vec<String>,
    pub(crate) sweep: MatrixSweepOptions,
    pub(crate) include_private_views: bool,
}

impl Default for MatrixCaptureSettings {
    fn default() -> Self {
        Self::from_options(&MatrixOptions::default())
    }
}

impl MatrixCaptureSettings {
    pub(crate) fn new(
        launch_args: Vec<String>,
        capture: MatrixCapturePolicy,
        settle_ms: u64,
        include_private_views: bool,
    ) -> Self {
        Self {
            launch_args,
            sweep: MatrixSweepOptions {
                policy: capture,
                settle_max_ms: settle_ms,
            },
            include_private_views,
        }
    }

    pub(super) fn from_options(opts: &MatrixOptions) -> Self {
        Self::new(
            opts.launch_args.clone(),
            opts.capture,
            opts.settle_ms,
            opts.include_private_views,
        )
    }

    pub(super) fn settle_mode(&self) -> SettleMode {
        if self.sweep.settle_max_ms == 0 {
            SettleMode::None
        } else {
            SettleMode::Stable {
                quiet_ms: MATRIX_SETTLE_QUIET_MS,
                max_wait_ms: self.sweep.settle_max_ms,
            }
        }
    }
}

pub(super) type IndexedMatrixCell = (usize, MatrixCellSpec);

/// Split requested cells into `(main_cells, compact_cells)` while keeping each cell's original
/// index so the final `2x2` composite preserves the caller's ordering.
pub(super) fn partition_matrix_cells(
    cells: &[MatrixCellSpec],
    use_separate_compact: bool,
    offscreen_fallback_375: bool,
) -> (Vec<IndexedMatrixCell>, Vec<IndexedMatrixCell>) {
    let mut main_cells = Vec::new();
    let mut compact_cells = Vec::new();
    for (idx, cell) in cells.iter().enumerate() {
        let is_compact = cell.device_class.as_deref() == Some(COMPACT_DEVICE_CLASS);
        if is_compact && use_separate_compact {
            compact_cells.push((idx, cell.clone()));
        } else {
            let mut spec = cell.clone();
            if is_compact && offscreen_fallback_375 && spec.uses_native_viewport() {
                spec.width_pt = 375;
                spec.height_pt = 667;
                spec.label = "Compact 375x667".to_string();
            }
            main_cells.push((idx, spec));
        }
    }
    (main_cells, compact_cells)
}

/// Reassemble partitioned main and compact captures into the caller's original cell order.
pub(super) fn merge_partitioned_cells(
    total: usize,
    main_out: Vec<(usize, MatrixRawCellCapture)>,
    compact_out: Vec<(usize, MatrixRawCellCapture)>,
) -> Result<Vec<MatrixRawCellCapture>> {
    let mut slots: Vec<Option<MatrixRawCellCapture>> = vec![None; total];
    for (idx, cap) in main_out.into_iter().chain(compact_out) {
        if idx >= total {
            bail!("matrix cell index {idx} out of range for {total} requested cells");
        }
        slots[idx] = Some(cap);
    }
    slots
        .into_iter()
        .enumerate()
        .map(|(i, slot)| {
            slot.ok_or_else(|| anyhow::anyhow!("matrix capture missing cell at index {i}"))
        })
        .collect()
}

pub(super) fn slugify_device_query(raw: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "device".to_string()
    } else {
        trimmed
    }
}
