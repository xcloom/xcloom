//! Zero-config standalone `xcloom matrix` CLI & `xcloom_matrix` MCP handler.
//!
//! Builds an iOS Simulator `.app` (or uses `--app`), acquires an isolated slim `Shutdown` iPhone
//! simulator via `xcloom_sim::SimLeaseGuard` (`BootOptions::from_env(true, false)` +
//! `reject_already_booted = true`), injects `libxcloom_matrix_probe.dylib` with a fresh per-launch
//! CSPRNG `SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN`, optionally taps `--tap`, executes a simultaneous
//! 4-state `TraitSweepMatrix` via `MatrixProbeClient`, delegates red-box layout annotation and
//! `2x2` composite PNG stitching to `xcloom_canvas::matrix_act::finalize_and_persist_matrix_capture`,
//! and guarantees clean app teardown + simulator shutdown on every exit path.

use crate::output::Output;
use anyhow::{bail, Context, Result};
use clap::Args;
use rand::TryRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use xcloom_canvas::matrix_act::{
    finalize_and_persist_matrix_capture, load_persisted_matrix_hashes, MatrixActResponse,
    MatrixCellReport, MATRIX_FAILING_SEVERITY,
};
use xcloom_core::config::home_dir;
use xcloom_sim::boot::{list_simulators, sim_no_slim_env_enabled};
use xcloom_sim::{
    default_duo_four_cell_matrix, ensure_matrix_probe_dylib_in_dir,
    execute_parallel_matrix_shards_with_cancel, format_device_type_short_name,
    get_simulator_app_data_container, group_matrix_cells_by_content_size, is_compact_device_type,
    list_active_leases, plan_cell_captures, plan_parallel_matrix, run_matrix_sweep,
    runtime_device_type, sim_install_app, CompactSimulatorInfo, MatrixCapturePolicy,
    MatrixCellCapture, MatrixCellSpec, MatrixProbeClient, MatrixProbeDiscovery,
    MatrixRawCellCapture, MatrixShardRunner, MatrixStateShard, MatrixSweepOptions,
    MatrixWindowGeometry, ParallelMatrixPlan, ParallelMatrixPlanInput, ParallelMatrixTelemetry,
    SettleMode, SimContentSizeGuard, SimLeaseGuard, SimLeaseTarget, SlimPlanSummary,
    COMPACT_DEVICE_CLASS, DEFAULT_MATRIX_SETTLE_MS, DEFAULT_MAX_EFFECTIVE_WEIGHT,
    DEFAULT_MAX_HOST_LOAD, DEFAULT_MAX_PARALLEL_WORKERS, MATRIX_PROBE_DISCOVERY_FILENAME,
    MATRIX_SETTLE_QUIET_MS, SLIM_EFFECTIVE_WEIGHT, STOCK_EFFECTIVE_WEIGHT,
};
use xcloom_worker::{run_local_pipeline, LocalBuildEngine, LocalBuildOptions};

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
/// An explicit empty value or an empty entry is an error, as for `--states`.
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

/// The trimmed entries of a comma-separated `flag` value; an empty value or entry is an error.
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
    /// The slim plan in effect on the simulator after it was acquired (applied by XCLoom, or
    /// observed after a boot by a host queue); `None` for a stock simulator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_plan: Option<SlimPlanSummary>,
    /// Where the slim plan the simulators were leased with came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_source: Option<xcloom_sim::SlimPlanSource>,
    #[serde(default)]
    pub created_temporary: bool,
    /// The sweep ran on a booted simulator the caller already held.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reused_warm: bool,
    /// Why the simulator was left running after the sweep (`--keep-sim`, or a caller's lease).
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

/// Default 4-state standalone matrix: Light, Dark, Compact SE, Dark + AX-XXXL. Every cell uses
/// its simulator's native window size (resolved when the app is running); Compact SE runs on an
/// iPhone SE-class simulator, so it is a real 375x667pt screen.
pub fn default_standalone_matrix_cells() -> Vec<MatrixCellSpec> {
    vec![
        state_token_to_cell("light").expect("valid default light cell"),
        state_token_to_cell("dark").expect("valid default dark cell"),
        state_token_to_cell("compact").expect("valid default compact cell"),
        state_token_to_cell("dark-ax-xxxl").expect("valid default dark-ax-xxxl cell"),
    ]
}

fn state_token_to_cell(raw: &str) -> Result<MatrixCellSpec> {
    let norm = raw.trim().to_ascii_lowercase().replace('_', "-");
    if let Some(duo) = xcloom_sim::duo_matrix_cell(&norm) {
        return Ok(duo);
    }
    // (id, label, style, dynamic type, direction, viewport); a `0x0` viewport is the simulator
    // window's native size.
    let (id, label, style, dynamic_type, direction, (width_pt, height_pt)) = match norm.as_str() {
        "light" | "light-standard" | "standard" => {
            ("light_standard", "Light", "light", "large", "ltr", (0, 0))
        }
        "dark" | "dark-standard" => ("dark_standard", "Dark", "dark", "large", "ltr", (0, 0)),
        // Native size on an iPhone SE-class simulator: 375x667pt with its own status bar and
        // safe areas (see `run_matrix_capture_on_sim`).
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

/// Canonical `--states` names, in the order errors list them; the Duo cells follow.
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
/// Other spellings [`state_token_to_cell`] accepts, offered as suggestions too.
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

/// The error for a `--states` token that is not a state: the valid names and the closest one.
fn unknown_matrix_state(token: &str) -> anyhow::Error {
    let duo: Vec<String> = xcloom_sim::DUO_MATRIX_CELL_IDS
        .iter()
        .map(|id| id.replace('_', "-"))
        .collect();
    let names = MATRIX_STATE_NAMES
        .iter()
        .chain(MATRIX_STATE_ALIASES)
        .copied()
        .chain(duo.iter().map(String::as_str));
    let names: Vec<&str> = names.collect();
    // `lite` is three edits from `light`; a shared start of at least half the input also counts.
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

/// Check `--states` before anything is built or booted: an unknown state or more than four is a
/// `usage_error` (exit 2) right away, not after a full app build.
pub(crate) fn validate_matrix_states(states_csv: Option<&str>) -> Result<()> {
    parse_matrix_states(states_csv)
        .map(drop)
        .map_err(|e| crate::output::CliError::err("usage_error", format!("{e:#}")))
}

/// Check `--devices` entries against this Mac's simulators and runtimes (read-only `simctl
/// list`) before anything is built: a misspelled device is a `usage_error` with the closest name.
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
/// `None` (no `--states`) means the default four states. An explicit empty value or an empty
/// entry (`--states ''`, `light,,dark`) is an error: it usually comes from an unset shell
/// variable, and running the default sweep instead would boot simulators nobody asked for.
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

pub use xcloom_sim::resolve_app_bundle_id;

fn generate_runner_token() -> String {
    let mut raw = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut raw)
        .expect("OS CSPRNG failed");
    hex::encode(raw)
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

/// RAII guard tripping `cancel` when an async execution future is dropped early.
pub(crate) struct CancelOnDrop(pub(crate) Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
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

/// Resolve whether simulator booting runs in slim mode (`1/3` waterline weight) vs stock mode
/// (`1.0` waterline weight), honoring `XCLOOM_SIM_NO_SLIM=1`.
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

/// Load previous cell hashes from `<out_dir>/manifest.json` when an explicit `--out` dir is reused.
fn load_hashes_from_manifest(manifest_path: &Path) -> BTreeMap<String, String> {
    let Ok(meta) = fs::symlink_metadata(manifest_path) else {
        return BTreeMap::new();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return BTreeMap::new();
    }
    let Ok(bytes) = fs::read(manifest_path) else {
        return BTreeMap::new();
    };
    let Ok(prev) = serde_json::from_slice::<MatrixActResponse>(&bytes) else {
        return BTreeMap::new();
    };
    prev.cells.into_iter().map(|c| (c.id, c.sha256)).collect()
}

/// Persist the finalized `2x2` composite PNG, per-cell PNGs, and `manifest.json` via
/// `xcloom_canvas::matrix_act::finalize_and_persist_matrix_capture` without duplicating any PNG or
/// layout logic. When `explicit_out` is provided, places the artifacts directly inside `explicit_out`
/// using atomic symlink-refusing writes (`write_bytes_atomic_nofollow`).
#[allow(clippy::too_many_arguments)]
pub fn persist_standalone_matrix_output(
    repo_root: &Path,
    explicit_out: Option<&Path>,
    raw_cells: &[xcloom_sim::MatrixRawCellCapture],
    action_performed: bool,
    action_summary: Option<String>,
    settle_mode: SettleMode,
    settle_ms: u64,
) -> Result<(MatrixActResponse, PathBuf)> {
    if let Some(out_dir) = explicit_out {
        if let Ok(meta) = fs::symlink_metadata(out_dir)
            && meta.file_type().is_symlink()
        {
            bail!(
                "refusing symlinked matrix output dir '{}'",
                out_dir.display()
            );
        }
        fs::create_dir_all(out_dir)
            .with_context(|| format!("creating matrix output dir {}", out_dir.display()))?;
        let canonical_out = fs::canonicalize(out_dir).unwrap_or_else(|_| out_dir.to_path_buf());
        let prev_hashes = load_hashes_from_manifest(&canonical_out.join("manifest.json"));
        let stage = tempfile::tempdir_in(&canonical_out).with_context(|| {
            format!(
                "creating matrix staging dir inside {}",
                canonical_out.display()
            )
        })?;
        let (mut resp, _) = finalize_and_persist_matrix_capture(
            "standalone",
            stage.path(),
            raw_cells,
            &prev_hashes,
            action_performed,
            action_summary,
            settle_mode,
            settle_ms,
        )?;
        let stage_matrix = stage.path().join("matrix");
        let final_composite = canonical_out.join("composite.png");
        let composite_bytes = fs::read(stage_matrix.join("composite.png"))
            .context("reading staged matrix composite PNG")?;
        crate::diff_ui_cli::write_bytes_atomic_nofollow(
            &final_composite,
            &composite_bytes,
            "matrix composite.png",
        )?;
        resp.composite_png_path = final_composite;
        for cell in &mut resp.cells {
            if let Some(fname) = cell.cell_png_path.file_name().map(PathBuf::from) {
                let dst = canonical_out.join(&fname);
                let cell_bytes = fs::read(&cell.cell_png_path).with_context(|| {
                    format!("reading staged cell PNG {}", cell.cell_png_path.display())
                })?;
                crate::diff_ui_cli::write_bytes_atomic_nofollow(
                    &dst,
                    &cell_bytes,
                    "matrix cell PNG",
                )?;
                cell.cell_png_path = dst;
            }
        }
        let manifest_path = canonical_out.join("manifest.json");
        let manifest_bytes = serde_json::to_vec_pretty(&resp)?;
        crate::diff_ui_cli::write_bytes_atomic_nofollow(
            &manifest_path,
            &manifest_bytes,
            "matrix manifest.json",
        )?;
        return Ok((resp, manifest_path));
    }

    let base_dir = repo_root.join(".xcloom");
    let prev_hashes = load_persisted_matrix_hashes(&base_dir);
    let (resp, _) = finalize_and_persist_matrix_capture(
        "standalone",
        &base_dir,
        raw_cells,
        &prev_hashes,
        action_performed,
        action_summary,
        settle_mode,
        settle_ms,
    )?;
    let manifest_path = base_dir.join("matrix").join("manifest.json");
    Ok((resp, manifest_path))
}

/// Estimate currently active simulator effective weight on this host (`stock = 1.0`, `slim = 1/3`),
/// matching the waterline a shared Mac's simulator boot queue applies.
pub(crate) fn query_active_sim_effective_weight() -> f64 {
    if !cfg!(target_os = "macos") {
        return 0.0;
    }
    let booted = match list_simulators(true) {
        Ok(list) => list,
        Err(_) => return 0.0,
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
    let mut weight = 0.0;
    for dev in &booted {
        if slim_udids.contains(&dev.udid.to_ascii_uppercase()) {
            weight += SLIM_EFFECTIVE_WEIGHT;
        } else {
            weight += STOCK_EFFECTIVE_WEIGHT;
        }
    }
    weight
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

    fn from_options(opts: &MatrixOptions) -> Self {
        Self::new(
            opts.launch_args.clone(),
            opts.capture,
            opts.settle_ms,
            opts.include_private_views,
        )
    }

    fn settle_mode(&self) -> SettleMode {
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

/// Extract up to `max_items` readable visible accessibility elements from a matrix probe `/tree`
/// JSON response so `--tap` failures and `--wait-for` timeouts tell the caller what is actually on
/// screen (Playwright-style actionable hint).
pub(crate) fn format_visible_tree_hints(tree: &Value, max_items: usize) -> String {
    let mut interactive = Vec::new();
    let mut passive = Vec::new();
    let mut seen = BTreeSet::new();

    fn visit(
        node: &Value,
        seen: &mut BTreeSet<String>,
        interactive: &mut Vec<String>,
        passive: &mut Vec<String>,
    ) {
        if let Some(arr) = node.as_array() {
            for item in arr {
                visit(item, seen, interactive, passive);
            }
            return;
        }
        let Some(obj) = node.as_object() else {
            return;
        };
        let label = obj
            .get("label")
            .or_else(|| obj.get("title"))
            .or_else(|| obj.get("text"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let id = obj
            .get("identifier")
            .or_else(|| obj.get("accessibility_id"))
            .or_else(|| obj.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let role = obj
            .get("role")
            .or_else(|| obj.get("class"))
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("Element");
        let hidden = obj.get("hidden").and_then(Value::as_bool).unwrap_or(false);
        if !hidden && (!label.is_empty() || !id.is_empty()) {
            let desc = match (!label.is_empty(), !id.is_empty()) {
                (true, true) if label != id => format!("[{role}] \"{label}\" (id: {id})"),
                (true, _) => format!("[{role}] \"{label}\""),
                (false, true) => format!("[{role}] (id: {id})"),
                (false, false) => String::new(),
            };
            if !desc.is_empty() && seen.insert(desc.clone()) {
                let role_low = role.to_ascii_lowercase();
                let is_interactive = role_low.contains("button")
                    || role_low.contains("field")
                    || role_low.contains("cell")
                    || role_low.contains("link")
                    || role_low.contains("tab")
                    || role_low.contains("switch")
                    || role_low.contains("control")
                    || obj
                        .get("interactive")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                if is_interactive {
                    interactive.push(desc);
                } else {
                    passive.push(desc);
                }
            }
        }
        for key in ["elements", "children", "nodes", "tree"] {
            if let Some(sub) = obj.get(key) {
                visit(sub, seen, interactive, passive);
            }
        }
    }

    visit(tree, &mut seen, &mut interactive, &mut passive);
    let combined: Vec<String> = interactive
        .into_iter()
        .chain(passive)
        .take(max_items)
        .collect();
    if combined.is_empty() {
        return "  (no labeled or identified accessibility elements visible on screen)".to_string();
    }
    combined
        .into_iter()
        .map(|s| format!("  - {s}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// True when any visible element in a matrix probe `/tree` response matches `selector` by exact
/// accessibility identifier, exact label, or case-insensitive substring.
pub(crate) fn tree_contains_selector(tree: &Value, selector: &str) -> bool {
    let needle = selector.trim();
    if needle.is_empty() {
        return true;
    }
    let needle_low = needle.to_ascii_lowercase();
    fn visit(node: &Value, needle: &str, needle_low: &str) -> bool {
        if let Some(arr) = node.as_array() {
            return arr.iter().any(|item| visit(item, needle, needle_low));
        }
        let Some(obj) = node.as_object() else {
            return false;
        };
        if obj.get("hidden").and_then(Value::as_bool).unwrap_or(false) {
            return false;
        }
        for field in ["identifier", "accessibility_id", "label", "title", "text"] {
            if let Some(val) = obj.get(field).and_then(Value::as_str).map(str::trim)
                && !val.is_empty()
                && (val.eq_ignore_ascii_case(needle)
                    || val.to_ascii_lowercase().contains(needle_low))
            {
                return true;
            }
        }
        for key in ["elements", "children", "nodes", "tree"] {
            if let Some(sub) = obj.get(key)
                && visit(sub, needle, needle_low)
            {
                return true;
            }
        }
        false
    }
    visit(tree, needle, &needle_low)
}

/// Open an output image or HTML report in the macOS default viewer (`--open`).
pub(crate) fn open_path_on_macos(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        if let Err(err) = Command::new("/usr/bin/open").arg(path).spawn() {
            eprintln!("xcloom: warning: could not open {}: {err}", path.display());
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
    }
}

/// Cells captured on one simulator plus the `--tap` outcome and settle time.
pub(crate) struct SimMatrixCapture {
    pub(crate) cells: Vec<MatrixRawCellCapture>,
    pub(crate) action_performed: bool,
    pub(crate) action_summary: Option<String>,
    pub(crate) settle_waited_ms: u64,
    pub(crate) content_size_sync_timed_out: bool,
}

struct SingleLaunchMatrixGroupCtx<'a> {
    udid: &'a str,
    bundle_id: &'a str,
    probe_dylib_path: &'a Path,
    seed: Option<&'a str>,
    open_url: Option<&'a str>,
    taps: &'a [String],
    wait_for: Option<&'a str>,
    settings: &'a MatrixCaptureSettings,
    cancel: &'a AtomicBool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_matrix_capture_on_sim(
    udid: &str,
    app_path: &Path,
    bundle_id: &str,
    probe_dylib_path: &Path,
    seed: Option<&str>,
    open_url: Option<&str>,
    taps: &[String],
    wait_for: Option<&str>,
    cells: &[MatrixCellSpec],
    settings: &MatrixCaptureSettings,
    cancel: &AtomicBool,
) -> Result<SimMatrixCapture> {
    if cancel.load(Ordering::Acquire) {
        bail!("matrix capture canceled before app install on {udid}");
    }

    sim_install_app(udid, app_path)
        .with_context(|| format!("installing {} onto simulator {udid}", app_path.display()))?;

    if cancel.load(Ordering::Acquire) {
        bail!("matrix capture canceled after app install on {udid}");
    }

    let groups = group_matrix_cells_by_content_size(cells, settings.sweep.policy);
    let mut content_size_guard = if settings.sweep.policy != MatrixCapturePolicy::Offscreen {
        let udid_owned = udid.to_string();
        Some(
            tokio::task::spawn_blocking(move || SimContentSizeGuard::new(udid_owned))
                .await
                .context("joining simulator content_size reader")?,
        )
    } else {
        None
    };

    let mut ordered_cells: Vec<Option<MatrixRawCellCapture>> = vec![None; cells.len()];
    let mut action_performed = false;
    let mut action_summary: Option<String> = None;
    let mut settle_waited_ms = 0u64;
    let mut content_size_sync_timed_out = false;
    let group_ctx = SingleLaunchMatrixGroupCtx {
        udid,
        bundle_id,
        probe_dylib_path,
        seed,
        open_url,
        taps,
        wait_for,
        settings,
        cancel,
    };

    let run_res: Result<()> = async {
        for (target_content_size, group_entries) in groups {
            if cancel.load(Ordering::Acquire) {
                bail!(
                    "matrix capture canceled before content_size group '{target_content_size}' on {udid}"
                );
            }
            if let Some(mut guard) = content_size_guard.take() {
                let target_owned = target_content_size.clone();
                let (guard, set_res) = tokio::task::spawn_blocking(move || {
                    let res = guard.set(&target_owned);
                    (guard, res)
                })
                .await
                .context("joining simulator content_size update")?;
                content_size_guard = Some(guard);
                let applied = set_res.with_context(|| {
                    format!("setting simulator {udid} content_size to '{target_content_size}'")
                })?;
                if !applied {
                    content_size_sync_timed_out = true;
                }
            }
            let group_cells: Vec<MatrixCellSpec> =
                group_entries.iter().map(|(_, c)| c.clone()).collect();
            let cap = run_single_launch_matrix_group(&group_ctx, &group_cells).await?;
            action_performed |= cap.action_performed;
            if action_summary.is_none() {
                action_summary = cap.action_summary;
            }
            settle_waited_ms += cap.settle_waited_ms;
            content_size_sync_timed_out |= cap.content_size_sync_timed_out;
            for ((orig_idx, _), captured) in group_entries.into_iter().zip(cap.cells) {
                ordered_cells[orig_idx] = Some(captured);
            }
        }
        Ok(())
    }
    .await;

    let restore_res = if let Some(mut guard) = content_size_guard {
        tokio::task::spawn_blocking(move || guard.restore())
            .await
            .context("joining simulator content_size restore")?
    } else {
        Ok(())
    };
    run_res?;
    restore_res.context("restoring simulator content_size after matrix capture")?;

    let final_cells = ordered_cells
        .into_iter()
        .map(|c| c.context("matrix capture missing expected cell"))
        .collect::<Result<Vec<_>>>()?;

    Ok(SimMatrixCapture {
        cells: final_cells,
        action_performed,
        action_summary,
        settle_waited_ms,
        content_size_sync_timed_out,
    })
}

async fn run_single_launch_matrix_group(
    ctx: &SingleLaunchMatrixGroupCtx<'_>,
    cells: &[MatrixCellSpec],
) -> Result<SimMatrixCapture> {
    let udid = ctx.udid;
    let bundle_id = ctx.bundle_id;
    let probe_dylib_path = ctx.probe_dylib_path;
    let seed = ctx.seed;
    let open_url = ctx.open_url;
    let taps = ctx.taps;
    let wait_for = ctx.wait_for;
    let settings = ctx.settings;
    let cancel = ctx.cancel;

    let mut app_guard = xcloom_sim::SimAppRunGuard::new(udid.to_string(), bundle_id.to_string());

    if let Some(seed_name) = seed.map(str::trim).filter(|s| !s.is_empty()) {
        let store = xcloom_sim::snapshot::SimSnapshotStore::open_default()?;
        xcloom_sim::snapshot::apply_seed_snapshot(&store, udid, bundle_id, seed_name)
            .with_context(|| {
                format!("applying seed snapshot '{seed_name}' onto simulator {udid}")
            })?;
    }

    if cancel.load(Ordering::Acquire) {
        bail!("matrix capture canceled before app launch on {udid}");
    }

    let data_container = get_simulator_app_data_container(udid, bundle_id)
        .with_context(|| format!("resolving simulator container for {bundle_id} on {udid}"))?;
    let app_tmp = data_container.join("tmp");
    fs::create_dir_all(&app_tmp)
        .with_context(|| format!("creating simulator app tmp dir {}", app_tmp.display()))?;
    let injected_dylib = app_tmp.join("libxcloom_matrix_probe.dylib");
    fs::copy(probe_dylib_path, &injected_dylib).with_context(|| {
        format!(
            "staging {} -> {}",
            probe_dylib_path.display(),
            injected_dylib.display()
        )
    })?;
    let disc_file = app_tmp.join(MATRIX_PROBE_DISCOVERY_FILENAME);
    if disc_file.exists() {
        fs::remove_file(&disc_file).ok();
    }

    let runner_token = generate_runner_token();
    let launch_udid = udid.to_string();
    let launch_bid = bundle_id.to_string();
    let launch_args = settings.launch_args.clone();
    let launch_env = vec![
        (
            "SIMCTL_CHILD_DYLD_INSERT_LIBRARIES".to_string(),
            injected_dylib.to_string_lossy().into_owned(),
        ),
        (
            "SIMCTL_CHILD_XCLOOM_MATRIX_PORT".to_string(),
            "0".to_string(),
        ),
        (
            "SIMCTL_CHILD_XCLOOM_MATRIX_READY_FILE".to_string(),
            disc_file.to_string_lossy().into_owned(),
        ),
        (
            "SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN".to_string(),
            runner_token.clone(),
        ),
    ];
    tokio::task::spawn_blocking(move || {
        xcloom_sim::sim_launch_app_with_terminate(
            &launch_udid,
            &launch_bid,
            &launch_args,
            &launch_env,
            true,
        )
    })
    .await
    .context("joining simulator launch worker")?
    .with_context(|| format!("launching {bundle_id} with matrix probe on {udid}"))?;

    let mut poll = tokio::time::interval(Duration::from_millis(80));
    let mut ready: Option<(MatrixProbeClient, Value)> = None;
    let mut last_state = String::from("probe discovery file not written yet");
    for _ in 0..250 {
        if cancel.load(Ordering::Acquire) {
            bail!("matrix capture canceled while waiting for probe readiness on {udid}");
        }
        poll.tick().await;
        if cancel.load(Ordering::Acquire) {
            bail!("matrix capture canceled while waiting for probe readiness on {udid}");
        }
        if let Ok(disc) = MatrixProbeDiscovery::from_json_file(&disc_file)
            && let Ok(ep) = disc.to_endpoint()
        {
            let candidate = MatrixProbeClient::new(ep)
                .with_token(&runner_token)
                .with_private_views(settings.include_private_views);
            match candidate.health().await {
                Ok(h) => {
                    last_state = format!("disc={disc:?} health={h}");
                    if h.get("has_window").and_then(Value::as_bool) == Some(true) {
                        ready = Some((candidate, h));
                        break;
                    }
                }
                Err(e) => {
                    last_state = format!("disc={disc:?} health_err={e:#}");
                }
            }
        }
    }
    let (client, health) = ready.ok_or_else(|| {
        anyhow::anyhow!(
            "timed out waiting for injected libxcloom_matrix_probe UIWindow on {udid} ({last_state})"
        )
    })?;
    let geometry = MatrixWindowGeometry::from_health(&health)?;
    let mut cells = cells.to_vec();
    let plan = plan_cell_captures(&mut cells, &geometry, settings.sweep.policy)?;

    if cancel.load(Ordering::Acquire) {
        bail!("matrix capture canceled before probe action on {udid}");
    }

    let mut action_performed = false;
    let mut action_steps: Vec<String> = Vec::new();
    if let Some(url) = open_url.map(str::trim).filter(|s| !s.is_empty()) {
        let open_out = xcloom_core::simctl_runner::SimctlCommand::openurl(udid, url)
            .output()
            .with_context(|| format!("opening deep link '{url}' on simulator {udid}"))?;
        if !open_out.status.success() {
            bail!(
                "simctl openurl '{url}' failed on {udid}: {}",
                String::from_utf8_lossy(&open_out.stderr).trim()
            );
        }
        action_performed = true;
        action_steps.push(format!("open-url '{url}'"));
        tokio::time::sleep(Duration::from_millis(350)).await;
    }

    for (idx, raw_target) in taps.iter().enumerate() {
        let target = raw_target.trim();
        if target.is_empty() {
            continue;
        }
        if cancel.load(Ordering::Acquire) {
            bail!(
                "matrix capture canceled before tap step {} on {udid}",
                idx + 1
            );
        }
        match client
            .accessibility_act(&json!({
                "op": "tap",
                "target_id": target,
                "target": target,
            }))
            .await
        {
            Ok(receipt) => {
                action_performed |= receipt.performed;
                action_steps.push(format!(
                    "tap {} '{}' ({})",
                    receipt.hit_element.role, receipt.hit_element.label, receipt.resolved_by
                ));
                if idx + 1 < taps.len() {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            Err(err) => {
                let hints = match client.fetch_tree().await {
                    Ok(tree) => format!(
                        "\nVisible elements on screen (top 10):\n{}",
                        format_visible_tree_hints(&tree, 10)
                    ),
                    Err(_) => String::new(),
                };
                bail!(
                    "tapping '{target}' (step {}/{}) via matrix probe failed: {err:#}{hints}",
                    idx + 1,
                    taps.len()
                );
            }
        }
    }

    if let Some(selector) = wait_for.map(str::trim).filter(|s| !s.is_empty()) {
        let max_wait = Duration::from_millis(settings.sweep.settle_max_ms.max(5000));
        let deadline = Instant::now() + max_wait;
        let mut wait_tick = tokio::time::interval(Duration::from_millis(150));
        let mut matched = false;
        let mut last_tree: Option<Value> = None;
        while Instant::now() <= deadline {
            if cancel.load(Ordering::Acquire) {
                bail!("matrix capture canceled while waiting for '{selector}' on {udid}");
            }
            wait_tick.tick().await;
            if let Ok(tree) = client.fetch_tree().await {
                if tree_contains_selector(&tree, selector) {
                    matched = true;
                    break;
                }
                last_tree = Some(tree);
            }
        }
        if !matched {
            let hints = last_tree
                .as_ref()
                .map(|t| {
                    format!(
                        "\nVisible elements on screen (top 10):\n{}",
                        format_visible_tree_hints(t, 10)
                    )
                })
                .unwrap_or_default();
            bail!(
                "timed out after {} ms waiting for '--wait-for {selector}' on {udid}{hints}",
                max_wait.as_millis()
            );
        }
        action_steps.push(format!("wait-for '{selector}'"));
    }
    let action_summary = (!action_steps.is_empty()).then(|| action_steps.join(" -> "));

    if cancel.load(Ordering::Acquire) {
        bail!("matrix capture canceled before capturing states on {udid}");
    }

    let sweep = run_matrix_sweep(&client, udid, &cells, &plan, &geometry, settings.sweep)
        .await
        .context("capturing trait/viewport matrix from simulator app")?;

    app_guard.finish();
    Ok(SimMatrixCapture {
        cells: sweep.cells,
        action_performed,
        action_summary,
        settle_waited_ms: sweep.settle_waited_ms,
        content_size_sync_timed_out: sweep.content_size_sync_timed_out,
    })
}

type LeasedShardSimInfo = (
    String,
    Option<String>,
    String,
    bool,
    Option<SlimPlanSummary>,
);

struct ParallelSimMatrixRunner {
    handle: tokio::runtime::Handle,
    app_path: PathBuf,
    bundle_id: String,
    probe_dylib_path: PathBuf,
    seed: Option<String>,
    open_url: Option<String>,
    taps: Vec<String>,
    wait_for: Option<String>,
    sim_target: SimLeaseTarget,
    cells_by_id: BTreeMap<String, MatrixCellSpec>,
    settings: MatrixCaptureSettings,
    slim_plan: Option<xcloom_sim::AppSlimPlan>,
    leased_info: std::sync::Mutex<Option<LeasedShardSimInfo>>,
    action_info: std::sync::Mutex<(bool, Option<String>)>,
    /// Longest settle time spent by any shard.
    settle_waited_ms: AtomicU64,
    content_size_sync_timed_out: AtomicBool,
}

impl MatrixShardRunner for ParallelSimMatrixRunner {
    type Output = MatrixRawCellCapture;

    fn run_shard(
        &self,
        shard: &MatrixStateShard,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Vec<Self::Output>> {
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            bail!(
                "matrix shard {} canceled before simulator lease",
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
                    .ok_or_else(|| anyhow::anyhow!("unknown matrix cell id '{id}'"))
            })
            .collect::<Result<Vec<_>>>()?;

        let sim_guard = SimLeaseGuard::acquire_for_target(&self.sim_target, self.slim_plan.clone())
            .with_context(|| {
                format!("acquiring simulator for matrix shard {}", shard.shard_index)
            })?;
        if cancel.load(Ordering::Acquire) {
            let _ = sim_guard.release();
            bail!(
                "matrix shard {} canceled after simulator lease",
                shard.shard_index
            );
        }
        let udid = sim_guard.udid().to_string();
        let device_name = Some(sim_guard.device_name().to_string());
        let boot_backend = sim_guard.boot_backend().to_string();
        let created_temp = sim_guard.created_temporary();
        if let Ok(mut slot) = self.leased_info.lock()
            && slot.is_none()
        {
            *slot = Some((
                udid.clone(),
                device_name,
                boot_backend,
                created_temp,
                sim_guard.slim_plan().cloned(),
            ));
        }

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
            &self.settings,
            cancel,
        ));
        let release_res = sim_guard.release();
        let capture = res?;
        release_res.with_context(|| {
            format!(
                "shutting down leased simulator after matrix shard {}",
                shard.shard_index
            )
        })?;
        self.settle_waited_ms
            .fetch_max(capture.settle_waited_ms, Ordering::AcqRel);
        if capture.content_size_sync_timed_out {
            self.content_size_sync_timed_out
                .store(true, Ordering::Release);
        }
        if capture.action_performed
            && let Ok(mut act) = self.action_info.lock()
        {
            act.0 = true;
            if act.1.is_none() {
                act.1 = capture.action_summary;
            }
        }
        Ok(capture.cells)
    }
}

type IndexedMatrixCell = (usize, MatrixCellSpec);

/// Split requested cells into `(main_cells, compact_cells)` while keeping each cell's original
/// index so the final `2x2` composite preserves the caller's ordering.
///
/// When `use_separate_compact` is `true`, cells with `device_class == Some("compact")` go into
/// `compact_cells` so they execute on a real 375x667pt iPhone SE-class simulator. When
/// `offscreen_fallback_375` is `true` (`--capture offscreen`), compact cells stay on the main
/// simulator with an explicit `375x667` in-process window size instead of booting a second device.
fn partition_matrix_cells(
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
fn merge_partitioned_cells(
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

fn slugify_device_query(raw: &str) -> String {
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

/// Core standalone `xcloom matrix` execution shared by the CLI and MCP `xcloom_matrix`.
#[allow(dead_code)]
pub async fn execute_standalone_matrix(opts: &MatrixOptions) -> Result<MatrixCommandReport> {
    execute_standalone_matrix_with_cancel(opts, ParallelCancelContext::new()).await
}

/// Cooperative-cancellation variant of [`execute_standalone_matrix`] used by CLI `SIGINT` handling
/// and MCP `notifications/cancelled`.
pub(crate) async fn execute_standalone_matrix_with_cancel(
    opts: &MatrixOptions,
    cancel_ctx: ParallelCancelContext,
) -> Result<MatrixCommandReport> {
    let _cancel_on_drop = CancelOnDrop(Arc::clone(&cancel_ctx.cancel));
    let t0 = Instant::now();

    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(
        fs::canonicalize(&opts.repo).unwrap_or_else(|_| opts.repo.clone()),
    );
    let mut effective_opts = opts.with_repo_config_defaults(&repo_real);
    if effective_opts.devices.len() > 4 {
        bail!(
            "xcloom matrix --devices accepts at most 4 devices (got {}: {})",
            effective_opts.devices.len(),
            effective_opts.devices.join(", ")
        );
    }
    // States and devices (from flags, MCP arguments or `.xcloom.json`) are checked before the
    // app is built or a simulator is leased.
    validate_matrix_states(effective_opts.states.as_deref())?;
    validate_matrix_devices(&effective_opts.devices)?;
    if effective_opts.devices.len() == 1
        && effective_opts.udid.is_none()
        && effective_opts.device_type.is_none()
    {
        effective_opts.device_type = effective_opts.devices.pop();
    }
    let opts = &effective_opts;
    let taps = opts.effective_taps();
    validate_parallel_workers(opts.parallel)?;
    matrix_sim::validate_keep_sim(opts)?;

    let (app_path, engine, engine_fallback_reason) = if let Some(ref explicit_app) = opts.app {
        if !explicit_app.is_dir() {
            bail!(
                "xcloom matrix: --app path does not exist or is not a .app directory: {}",
                explicit_app.display()
            );
        }
        let canon = fs::canonicalize(explicit_app).unwrap_or_else(|_| explicit_app.clone());
        (canon, "prebuilt".to_string(), None)
    } else {
        let vcfg = xcloom_core::config::XCLoomRepoConfig::load_optional(&repo_real)
            .ok()
            .flatten();
        let container_path =
            crate::devux::run_helpers::discover_repo_container_path(&repo_real, vcfg.as_ref());
        let scheme_hint = opts
            .scheme
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                vcfg.as_ref()
                    .map(|c| c.scheme.trim())
                    .filter(|s| !s.is_empty())
            });
        let confine_root = crate::devux::run_helpers::resolve_cli_confine_root(
            &repo_real,
            container_path.as_deref(),
            vcfg.as_ref(),
            false,
        );
        let effective_configuration = crate::devux::run_helpers::resolve_cli_configuration(
            opts.configuration.as_deref().unwrap_or(""),
            vcfg.as_ref(),
            container_path.as_deref(),
            scheme_hint,
            "build",
            Some(&confine_root),
        );
        let build_res = run_local_pipeline(LocalBuildOptions {
            repo_dir: repo_real.clone(),
            mode: "build".to_string(),
            scheme: opts.scheme.clone().unwrap_or_default(),
            configuration: effective_configuration,
            platform: "ios-simulator".to_string(),
            engine: xcloom_worker::resolve_local_build_engine(opts.engine.as_deref())?,
            remote_cas_disabled: crate::build_flow::note_auto_remote_cas_without_login(
                xcloom_worker::resolve_direct_remote_cas(
                    opts.remote_cas.as_deref(),
                    opts.remote_cas_token.as_deref(),
                    opts.remote_cas_read_only,
                    false,
                    &repo_real,
                    None,
                ),
                opts.json,
            ),
            remote_cas_url: opts.remote_cas.clone(),
            remote_cas_token: opts.remote_cas_token.clone(),
            remote_cas_read_only: opts.remote_cas_read_only,
            quiet: opts.json,
            ..Default::default()
        })
        .await?;
        if build_res["status"].as_str() != Some("succeeded") {
            bail!(
                "xcloom matrix: build failed: {}",
                build_res["error"]
                    .as_str()
                    .unwrap_or("unknown build failure")
            );
        }
        let built_app = PathBuf::from(build_res["app_path"].as_str().ok_or_else(|| {
            anyhow::anyhow!("xcloom matrix: build succeeded without producing an `.app` bundle")
        })?);
        let eng = build_res["engine"].as_str().unwrap_or("auto").to_string();
        let fallback = build_res["engine_fallback_reason"]
            .as_str()
            .map(str::to_string);
        (built_app, eng, fallback)
    };

    if cancel_ctx.is_cancelled() {
        bail!("xcloom matrix canceled before simulator capture");
    }

    let bundle_id = resolve_app_bundle_id(&app_path, opts.bundle_id.as_deref())?;

    if !cfg!(target_os = "macos") {
        bail!("xcloom matrix requires macOS with CoreSimulator");
    }

    // Compile/reuse libxcloom_matrix_probe.dylib before booting a simulator so simulator hold time
    // stays minimal.
    let probe_cache_dir = home_dir().join(".cache").join("xcloom").join("sim-probes");
    let probe_dylib = ensure_matrix_probe_dylib_in_dir(&probe_cache_dir)
        .context("ensuring libxcloom_matrix_probe.dylib for iphonesimulator")?;

    // The one slim-plan resolver: `--stock` decides, else the built (or given) `.app`.
    let resolved_slim =
        xcloom_sim::resolve_slim_plan(xcloom_sim::SlimPlanInputs::for_app(&app_path, opts.stock));
    for w in &resolved_slim.warnings {
        eprintln!("xcloom: {w}");
    }
    let slim_source = resolved_slim.source;
    let slim_plan: Option<xcloom_sim::AppSlimPlan> = resolved_slim.plan;
    let settings = MatrixCaptureSettings::from_options(opts);
    let settle_mode = settings.settle_mode();

    // Multi-device comparison mode (`--devices "iphone-se,iphone-pro,ipad"`):
    // - 1 state (default `light` when `--states` is omitted, or explicit single state): capture all
    //   2–4 real physical devices and stitch them side-by-side into ONE `composite.png`.
    // - 2–4 states: capture each device facet into `<out>/<device-slug>/composite.png`, stitch the
    //   first state from each device into a top-level `<out>/composite.png`, and write
    //   `<out>/devices-index.json`.
    if opts.devices.len() >= 2 {
        let multi_cells = match opts
            .states
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => parse_matrix_states(Some(raw))?,
            None => vec![state_token_to_cell("light")?],
        };
        let multi_state = multi_cells.len() > 1;
        let base_out_dir = opts
            .out
            .clone()
            .unwrap_or_else(|| repo_real.join(".xcloom").join("matrix"));
        let mut overview_cells: Vec<MatrixRawCellCapture> = Vec::new();
        let mut device_facets: Vec<MatrixDeviceFacetReport> = Vec::new();
        let mut first_sim_info: Option<MatrixSimulatorInfo> = None;
        let mut action_performed = false;
        let mut action_summary = None;
        let mut settle_waited_ms = 0u64;
        let mut content_size_sync_timed_out = false;
        let mut all_ok = true;

        for (idx, dev_query) in opts.devices.iter().enumerate() {
            if cancel_ctx.is_cancelled() {
                bail!("xcloom matrix canceled before device '{dev_query}'");
            }
            let dev_target = SimLeaseTarget {
                udid: None,
                device_type: Some(dev_query.clone()),
                runtime: opts.runtime.clone(),
                min_os: opts.min_os.clone(),
                stock: opts.stock,
            };
            let sim_guard = SimLeaseGuard::acquire_for_target(&dev_target, slim_plan.clone())
                .with_context(|| {
                    format!(
                        "acquiring simulator for --devices entry '{dev_query}' in xcloom matrix"
                    )
                })?;
            let dev_udid = sim_guard.udid().to_string();
            let dev_name = sim_guard.device_name().to_string();
            let dev_backend = sim_guard.boot_backend().to_string();
            let dev_temp = sim_guard.created_temporary();
            let dev_slim_plan = sim_guard.slim_plan().cloned();

            // Inside an explicit multi-device sweep, every requested state runs directly on that
            // device's real screen geometry rather than spawning a separate SE compact simulator.
            let dev_specs: Vec<MatrixCellSpec> = multi_cells
                .iter()
                .map(|c| {
                    let mut s = c.clone();
                    s.device_class = None;
                    s
                })
                .collect();

            let cap_res = run_matrix_capture_on_sim(
                &dev_udid,
                &app_path,
                &bundle_id,
                &probe_dylib.path,
                opts.seed.as_deref(),
                opts.open_url.as_deref(),
                &taps,
                opts.wait_for.as_deref(),
                &dev_specs,
                &settings,
                &cancel_ctx.cancel,
            )
            .await;
            let rel_res = sim_guard.release();
            let dev_cap = cap_res
                .with_context(|| format!("capturing matrix on device '{dev_name}' ({dev_udid})"))?;
            rel_res.with_context(|| {
                format!("shutting down simulator '{dev_name}' ({dev_udid}) after matrix capture")
            })?;

            action_performed |= dev_cap.action_performed;
            if action_summary.is_none() {
                action_summary = dev_cap.action_summary.clone();
            }
            settle_waited_ms = settle_waited_ms.max(dev_cap.settle_waited_ms);
            content_size_sync_timed_out |= dev_cap.content_size_sync_timed_out;
            if first_sim_info.is_none() {
                first_sim_info = Some(MatrixSimulatorInfo {
                    udid: dev_udid.clone(),
                    device_name: Some(dev_name.clone()),
                    boot_backend: dev_backend,
                    slim_plan: dev_slim_plan,
                    slim_source: Some(slim_source.clone()),
                    created_temporary: dev_temp,
                    ..Default::default()
                });
            }

            let slug = format!("{:02}-{}", idx + 1, slugify_device_query(dev_query));
            let short_dev_label = if dev_name.trim().is_empty()
                || dev_name.to_ascii_lowercase().contains("(temporary)")
            {
                runtime_device_type(&dev_udid)
                    .map(|dt| format_device_type_short_name(&dt))
                    .unwrap_or_else(|| format_device_type_short_name(dev_query))
            } else {
                dev_name.clone()
            };

            if multi_state {
                let facet_out = base_out_dir.join(&slug);
                let repo_copy = repo_real.clone();
                let facet_cells = dev_cap.cells.clone();
                let facet_act = dev_cap.action_performed;
                let facet_sum = dev_cap.action_summary.clone();
                let facet_waited = dev_cap.settle_waited_ms;
                let (facet_resp, facet_manifest) = tokio::task::spawn_blocking(move || {
                    persist_standalone_matrix_output(
                        &repo_copy,
                        Some(&facet_out),
                        &facet_cells,
                        facet_act,
                        facet_sum,
                        settle_mode,
                        facet_waited,
                    )
                })
                .await
                .context("joining per-device matrix stitch worker")??;
                all_ok &= facet_resp.ok;
                device_facets.push(MatrixDeviceFacetReport {
                    device_query: dev_query.clone(),
                    device_name: short_dev_label.clone(),
                    slug: slug.clone(),
                    udid: dev_udid,
                    created_temporary: dev_temp,
                    composite_png: facet_resp.composite_png_path,
                    manifest_json: facet_manifest,
                    findings_count: facet_resp.total_findings_count,
                    ok: facet_resp.ok,
                });
            }

            if let Some(mut first_cell) = dev_cap.cells.into_iter().next() {
                let state_suffix = if multi_cells[0].id == "light_standard" {
                    String::new()
                } else {
                    format!(" ({})", multi_cells[0].label)
                };
                first_cell.id = format!("device_{}_{}", idx + 1, slugify_device_query(dev_query));
                first_cell.label = format!("{short_dev_label}{state_suffix}");
                overview_cells.push(first_cell);
            }
        }

        let out_opt = opts.out.clone();
        let repo_for_stitch = repo_real.clone();
        let (act_resp, manifest_path) = tokio::task::spawn_blocking(move || {
            persist_standalone_matrix_output(
                &repo_for_stitch,
                out_opt.as_deref(),
                &overview_cells,
                action_performed,
                action_summary,
                settle_mode,
                settle_waited_ms,
            )
        })
        .await
        .context("joining multi-device matrix PNG stitching worker")??;

        let devices_index_json = if !device_facets.is_empty() {
            let idx_path = base_out_dir.join("devices-index.json");
            let idx_doc = json!({
                "devices": opts.devices,
                "states": multi_cells.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
                "overview_composite_png": act_resp.composite_png_path,
                "facets": device_facets,
            });
            crate::diff_ui_cli::write_bytes_atomic_nofollow(
                &idx_path,
                &serde_json::to_vec_pretty(&idx_doc)?,
                "matrix devices-index.json",
            )?;
            Some(idx_path)
        } else {
            None
        };

        let total_findings = if device_facets.is_empty() {
            act_resp.total_findings_count
        } else {
            device_facets.iter().map(|f| f.findings_count).sum()
        };

        return Ok(MatrixCommandReport {
            ok: act_resp.ok && all_ok,
            composite_png: act_resp.composite_png_path,
            manifest_json: manifest_path,
            composite_width_px: act_resp.composite_width_px,
            composite_height_px: act_resp.composite_height_px,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            findings_count: total_findings,
            action_performed: act_resp.action_performed,
            action_summary: act_resp.action_summary,
            bundle_id,
            app_path,
            engine,
            engine_fallback_reason,
            simulator: first_sim_info.unwrap_or(MatrixSimulatorInfo {
                udid: "multi-device".to_string(),
                boot_backend: "slim".to_string(),
                ..Default::default()
            }),
            compact_simulator: None,
            parallel_plan: None,
            parallel_telemetry: None,
            device_facets,
            devices_index_json,
            cloud_audit: None,
            content_size_sync_timed_out,
            cells: act_resp.cells,
        });
    }

    let cells = parse_matrix_states(opts.states.as_deref())?;
    let state_ids: Vec<String> = cells.iter().map(|c| c.id.clone()).collect();
    let sim_target = opts.sim_target();

    // Partition `compact` cells onto a real 375x667pt iPhone SE-class simulator unless the caller
    // requested `--capture offscreen` or already pinned an SE-class simulator via `--udid` /
    // `--device-type`.
    let has_compact_cell = cells
        .iter()
        .any(|c| c.device_class.as_deref() == Some(COMPACT_DEVICE_CLASS));
    let requested_compact_device = opts
        .device_type
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .is_some_and(|low| {
            matches!(
                low.as_str(),
                "iphone-se" | "iphone se" | "se" | "compact" | "compact-se"
            ) || is_compact_device_type(&low)
        });
    let main_udid_is_compact = opts.compact_udid.is_none()
        && (requested_compact_device
            || opts
                .udid
                .as_deref()
                .and_then(runtime_device_type)
                .as_deref()
                .is_some_and(is_compact_device_type));
    let offscreen_mode = opts.capture == MatrixCapturePolicy::Offscreen;
    let use_separate_compact = has_compact_cell && !offscreen_mode && !main_udid_is_compact;
    let (main_indexed, compact_indexed) =
        partition_matrix_cells(&cells, use_separate_compact, offscreen_mode);
    let main_specs: Vec<MatrixCellSpec> = main_indexed.iter().map(|(_, c)| c.clone()).collect();
    matrix_sim::validate_keep_sim_cells(opts.keep_sim, main_specs.len())?;
    let main_state_ids: Vec<String> = main_specs.iter().map(|c| c.id.clone()).collect();

    // Snapshot effective slim mode (honoring XCLOOM_SIM_NO_SLIM=1 / --stock) and current post-build
    // host load / active simulator waterline immediately before launching the simulator capture wave.
    let slim_enabled = !opts.stock && resolve_effective_sim_slim()?;
    let parallel_plan = build_parallel_matrix_plan(
        opts.parallel,
        if main_state_ids.is_empty() {
            state_ids
        } else {
            main_state_ids
        },
        opts.udid.as_deref(),
        slim_enabled,
    )?;

    // What the single-shard path reports about its simulator (the parallel path records the
    // plan of its first shard in `leased_info`).
    let mut main_slim_plan: Option<SlimPlanSummary> = None;
    let mut main_reused_warm = false;
    let mut main_kept_running_reason: Option<String> = None;
    let (
        mut udid,
        mut device_name,
        mut boot_backend,
        mut created_temporary,
        mut main_out,
        mut action_performed,
        mut action_summary,
        mut settle_waited_ms,
        mut content_size_sync_timed_out,
        parallel_telemetry,
    ) = if main_specs.is_empty() {
        (
            String::new(),
            None,
            String::new(),
            false,
            Vec::new(),
            false,
            None,
            0u64,
            false,
            None,
        )
    } else if parallel_plan.actual_workers > 1 {
        let cells_by_id: BTreeMap<String, MatrixCellSpec> = main_specs
            .iter()
            .map(|c| (c.id.clone(), c.clone()))
            .collect();
        let runner = ParallelSimMatrixRunner {
            handle: tokio::runtime::Handle::current(),
            app_path: app_path.clone(),
            bundle_id: bundle_id.clone(),
            probe_dylib_path: probe_dylib.path.clone(),
            seed: opts.seed.clone(),
            open_url: opts.open_url.clone(),
            taps: taps.clone(),
            wait_for: opts.wait_for.clone(),
            sim_target: sim_target.clone(),
            cells_by_id,
            settings: settings.clone(),
            slim_plan: slim_plan.clone(),
            leased_info: std::sync::Mutex::new(None),
            action_info: std::sync::Mutex::new((false, None)),
            settle_waited_ms: AtomicU64::new(0),
            content_size_sync_timed_out: AtomicBool::new(false),
        };
        let plan_clone = parallel_plan.clone();
        let cancel_flag = Arc::clone(&cancel_ctx.cancel);
        let worker_guard = cancel_ctx.track_worker();
        let (outcome, leased, act_performed, act_summary, waited, cs_timed_out) =
            tokio::task::spawn_blocking(move || -> Result<_> {
                let _worker_guard = worker_guard;
                let outcome =
                    execute_parallel_matrix_shards_with_cancel(&plan_clone, &runner, cancel_flag)?;
                let leased = runner
                    .leased_info
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .unwrap_or_else(|| {
                        (
                            "parallel-pool".to_string(),
                            None,
                            "slim".to_string(),
                            false,
                            None,
                        )
                    });
                let (act_performed, act_summary) = runner
                    .action_info
                    .lock()
                    .ok()
                    .map(|g| g.clone())
                    .unwrap_or((false, None));
                let waited = runner.settle_waited_ms.load(Ordering::Acquire);
                let cs_timed_out = runner.content_size_sync_timed_out.load(Ordering::Acquire);
                Ok((
                    outcome,
                    leased,
                    act_performed,
                    act_summary,
                    waited,
                    cs_timed_out,
                ))
            })
            .await
            .context("joining parallel matrix worker coordinator")??;

        let indexed: Vec<(usize, MatrixRawCellCapture)> = main_indexed
            .iter()
            .map(|(i, _)| *i)
            .zip(outcome.items.into_iter().map(|it| it.output))
            .collect();
        main_slim_plan = leased.4;
        (
            leased.0,
            leased.1,
            leased.2,
            leased.3,
            indexed,
            act_performed,
            act_summary,
            waited,
            cs_timed_out,
            Some(outcome.telemetry),
        )
    } else {
        let main_sim =
            matrix_sim::MainSim::acquire(opts, &sim_target, slim_plan.as_ref(), &repo_real)?;
        let main_udid = main_sim.udid().to_string();
        let main_dev_name = Some(main_sim.device_name().to_string());
        let main_backend = main_sim.boot_backend().to_string();
        let main_temp = main_sim.created_temporary();
        main_slim_plan = main_sim.slim_plan().cloned();
        main_reused_warm = main_sim.reused_warm();
        let cap_res = run_matrix_capture_on_sim(
            &main_udid,
            &app_path,
            &bundle_id,
            &probe_dylib.path,
            opts.seed.as_deref(),
            opts.open_url.as_deref(),
            &taps,
            opts.wait_for.as_deref(),
            &main_specs,
            &settings,
            &cancel_ctx.cancel,
        )
        .await;
        // Keep the simulator only after a completed capture; a failed or canceled one shuts down
        // what this run booted, and both errors are reported when both steps fail.
        let rel_res = main_sim.release(matrix_sim::keep_after_capture(opts.keep_sim, &cap_res));
        let (capture, kept) = matrix_sim::capture_with_release(cap_res, rel_res)?;
        main_kept_running_reason = kept;
        let indexed: Vec<(usize, MatrixRawCellCapture)> = main_indexed
            .iter()
            .map(|(i, _)| *i)
            .zip(capture.cells)
            .collect();
        (
            main_udid,
            main_dev_name,
            main_backend,
            main_temp,
            indexed,
            capture.action_performed,
            capture.action_summary,
            capture.settle_waited_ms,
            capture.content_size_sync_timed_out,
            None,
        )
    };

    let mut compact_simulator_info: Option<CompactSimulatorInfo> = None;
    let mut compact_out: Vec<(usize, MatrixRawCellCapture)> = Vec::new();
    if !compact_indexed.is_empty() {
        // A Shutdown SE simulator on this Mac is reused; a temporary one is created (and deleted
        // on release) only when none is free.
        let (compact_guard, compact_info) =
            matrix_sim::acquire_compact_sim(opts, slim_plan.as_ref())?;
        let compact_specs: Vec<MatrixCellSpec> =
            compact_indexed.iter().map(|(_, c)| c.clone()).collect();
        let compact_backend = compact_guard.boot_backend().to_string();
        let compact_slim_plan = compact_guard.slim_plan().cloned();
        let compact_capture_res = run_matrix_capture_on_sim(
            &compact_info.udid,
            &app_path,
            &bundle_id,
            &probe_dylib.path,
            opts.seed.as_deref(),
            opts.open_url.as_deref(),
            &taps,
            opts.wait_for.as_deref(),
            &compact_specs,
            &settings,
            &cancel_ctx.cancel,
        )
        .await;
        let release_res = compact_guard.release();
        let compact_capture = compact_capture_res?;
        release_res.context("releasing the compact simulator after xcloom matrix")?;

        if udid.is_empty() {
            udid = compact_info.udid.clone();
            device_name = Some(format_device_type_short_name(&compact_info.device_type));
            boot_backend = compact_backend;
            created_temporary = compact_info.created;
            main_slim_plan = compact_slim_plan;
        }
        action_performed |= compact_capture.action_performed;
        if action_summary.is_none() {
            action_summary = compact_capture.action_summary;
        }
        settle_waited_ms = settle_waited_ms.max(compact_capture.settle_waited_ms);
        content_size_sync_timed_out |= compact_capture.content_size_sync_timed_out;
        compact_out = compact_indexed
            .iter()
            .map(|(i, _)| *i)
            .zip(compact_capture.cells)
            .collect();
        compact_simulator_info = Some(compact_info);
    }

    let merged_cells =
        merge_partitioned_cells(cells.len(), std::mem::take(&mut main_out), compact_out)?;
    let capture = SimMatrixCapture {
        cells: merged_cells,
        action_performed,
        action_summary,
        settle_waited_ms,
        content_size_sync_timed_out,
    };

    let out_opt = opts.out.clone();
    let repo_for_stitch = repo_real.clone();
    let (act_resp, manifest_path) = tokio::task::spawn_blocking(move || {
        persist_standalone_matrix_output(
            &repo_for_stitch,
            out_opt.as_deref(),
            &capture.cells,
            capture.action_performed,
            capture.action_summary,
            settle_mode,
            capture.settle_waited_ms,
        )
    })
    .await
    .context("joining matrix PNG stitching worker")??;

    Ok(MatrixCommandReport {
        ok: act_resp.ok,
        composite_png: act_resp.composite_png_path,
        manifest_json: manifest_path,
        composite_width_px: act_resp.composite_width_px,
        composite_height_px: act_resp.composite_height_px,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        findings_count: act_resp.total_findings_count,
        action_performed: act_resp.action_performed,
        action_summary: act_resp.action_summary,
        bundle_id,
        app_path,
        engine,
        engine_fallback_reason,
        simulator: MatrixSimulatorInfo {
            udid,
            device_name,
            boot_backend,
            slim_plan: main_slim_plan,
            slim_source: Some(slim_source),
            created_temporary,
            reused_warm: main_reused_warm,
            kept_running_reason: main_kept_running_reason,
        },
        compact_simulator: compact_simulator_info,
        parallel_plan: Some(parallel_plan),
        parallel_telemetry,
        device_facets: Vec::new(),
        devices_index_json: None,
        cloud_audit: None,
        content_size_sync_timed_out: capture.content_size_sync_timed_out,
        cells: act_resp.cells,
    })
}

/// Format a concise human-readable summary of a [`MatrixCommandReport`].
pub fn format_matrix_human_summary(rep: &MatrixCommandReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "xcloom matrix: {} ({}x{} px) in {} ms | {} | findings: {} | engine: {} | sim: {}",
        rep.composite_png.display(),
        rep.composite_width_px,
        rep.composite_height_px,
        rep.elapsed_ms,
        if rep.ok {
            "ok"
        } else {
            "FAILED (error findings)"
        },
        rep.findings_count,
        rep.engine,
        rep.simulator.udid,
    ));
    if let Some(ref reason) = rep.engine_fallback_reason {
        lines.push(format!("  engine fallback: {reason}"));
    }
    if let Some(ref plan) = rep.parallel_plan
        && (plan.requested_workers > 1 || plan.throttle_reason.is_some())
    {
        let speed = rep
            .parallel_telemetry
            .as_ref()
            .map(|t| format!(" ({:.2}x speedup)", t.speedup_ratio))
            .unwrap_or_default();
        lines.push(format!(
            "  parallel: {}/{} worker(s) (projected weight {:.2}){speed}",
            plan.actual_workers, plan.requested_workers, plan.projected_effective_weight
        ));
        if let Some(ref why) = plan.throttle_reason {
            lines.push(format!("  throttle_reason: {why}"));
        }
    }
    if let Some(ref sp) = rep.simulator.slim_plan {
        lines.push(format!("  slim_plan: {}", sp.format_inline()));
    }
    if rep.simulator.reused_warm {
        lines.push(format!(
            "  reused warm simulator {} held by the caller",
            rep.simulator.udid
        ));
    }
    if let Some(ref why) = rep.simulator.kept_running_reason {
        lines.push(format!("  kept running: {why}"));
    }
    if let Some(ref cs) = rep.compact_simulator {
        let lifecycle = if cs.created { "temporary" } else { "existing" };
        lines.push(format!(
            "  compact_sim: {} ({}, {lifecycle})",
            cs.udid, cs.device_type
        ));
    }
    if let Some(ref summary) = rep.action_summary {
        lines.push(format!("  action: {summary}"));
    }
    if !rep.device_facets.is_empty() {
        if let Some(ref idx) = rep.devices_index_json {
            lines.push(format!("  devices_index: {}", idx.display()));
        }
        for facet in &rep.device_facets {
            let status = if facet.ok { "ok" } else { "FAILED" };
            let temp_note = if facet.created_temporary {
                ", temporary"
            } else {
                ""
            };
            lines.push(format!(
                "  device {:<20} ({}{temp_note}) | {status} | findings: {} | {}",
                facet.device_name,
                facet.udid,
                facet.findings_count,
                facet.composite_png.display()
            ));
        }
    }
    for cell in &rep.cells {
        let unsettled = if cell.settled == Some(false) {
            ", screen still changing"
        } else {
            ""
        };
        lines.push(format!(
            "  - {:<22} {}x{}pt ({}, {}, {}) [{}{unsettled}] -> {} finding(s)",
            cell.label,
            cell.width_pt,
            cell.height_pt,
            cell.style,
            cell.dynamic_type,
            cell.direction,
            cell.capture.as_str(),
            cell.findings.len(),
        ));
        for finding in &cell.findings {
            lines.push(format!(
                "      [{}] {} ({}): {}",
                finding.code, finding.element_id, finding.severity, finding.message
            ));
        }
        if let Some(note) = cell.counts.truncation_coverage_note() {
            lines.push(format!("      note: {note}"));
        }
    }
    if rep
        .cells
        .iter()
        .any(|c| c.capture == MatrixCellCapture::Offscreen)
    {
        lines.push(
            "  note: offscreen cells are rendered in-process and do not show WKWebView content or Liquid Glass backdrops"
                .to_string(),
        );
    }
    if let Some(ref audit) = rep.cloud_audit {
        if let Some(url) = audit["url"].as_str() {
            lines.push(format!("  hosted_audit: {url}"));
        }
        if let Some(img) = audit["composite_image_url"].as_str() {
            lines.push(format!("  composite_url: {img}"));
        }
    }
    lines.join("\n")
}

/// CLI entrypoint for `xcloom matrix`.
pub async fn run_matrix_cmd(args: MatrixArgs, out: Output) -> Result<()> {
    validate_matrix_states(args.states.as_deref())?;
    let devices = parse_matrix_devices(args.devices.as_deref())
        .map_err(|e| crate::output::CliError::err("usage_error", format!("{e:#}")))?;
    let mut opts = MatrixOptions::from(&args);
    opts.devices = devices;
    opts.json = out.json_with(args.json);
    let cancel_ctx = ParallelCancelContext::new();
    let maybe_rep = {
        let fut = execute_standalone_matrix_with_cancel(&opts, cancel_ctx.clone());
        let shutdown = crate::tunnel_cli::wait_for_shutdown_signal();
        tokio::select! {
            res = fut => Some(res),
            _ = shutdown => {
                cancel_ctx.cancel();
                None
            }
        }
    };
    let mut rep = match maybe_rep {
        Some(res) => res?,
        None => {
            cancel_ctx.wait_workers_idle().await;
            return Err(crate::output::CliError::err(
                "interrupted",
                "xcloom matrix interrupted by signal; leased simulators cleaned up",
            ));
        }
    };
    if opts.upload {
        let (repo_slug, branch, commit_sha) = crate::cloud_cli::detect_git_context(&opts.repo);
        let verdict = if rep.ok { "pass" } else { "fail" };
        let report_json = fs::read_to_string(&rep.manifest_json)
            .unwrap_or_else(|_| serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string()));
        let uploaded =
            crate::cloud_cli::upload_cloud_audit(crate::cloud_cli::CloudAuditUploadRequest {
                kind: "matrix",
                repo: &repo_slug,
                pr_number: opts.pr_number,
                build_id: opts.build_id.as_deref(),
                branch: &branch,
                commit_sha: &commit_sha,
                verdict,
                findings_count: rep.findings_count,
                report_json,
                composite_png: Some(&rep.composite_png),
                base_png: None,
                base_png_name: None,
                head_png: None,
                head_png_name: None,
                diff_png: None,
                diff_png_name: None,
                extra_assets: Vec::new(),
            })
            .await?;
        rep.cloud_audit = Some(uploaded);
    }
    out.emit_or(opts.json, &rep, || {
        println!("{}", format_matrix_human_summary(&rep));
        if opts.open {
            open_path_on_macos(&rep.composite_png);
        }
    })?;
    matrix_exit_status(&rep)
}

/// Turn a report that failed the pass rule (`ok: false`, see
/// `xcloom_canvas::matrix_act::matrix_cells_pass`) into a non-zero exit after it was printed.
pub(crate) fn matrix_exit_status(rep: &MatrixCommandReport) -> Result<()> {
    if rep.ok {
        return Ok(());
    }
    let errors = rep
        .cells
        .iter()
        .flat_map(|c| &c.findings)
        .filter(|f| f.severity == MATRIX_FAILING_SEVERITY)
        .count();
    Err(crate::output::CliError::err(
        "matrix_layout_errors",
        format!(
            "matrix found {errors} error-severity layout finding(s) (manifest: {})",
            rep.manifest_json.display()
        ),
    ))
}

/// Parse and confine MCP `xcloom_matrix` options, enforcing strict repository confinement on `out`.
pub(crate) fn parse_mcp_matrix_options(args_obj: &Value) -> Result<MatrixOptions> {
    let parallel = match args_obj.get("parallel") {
        None | Some(Value::Null) => 1usize,
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| {
                anyhow::anyhow!("xcloom_matrix: argument `parallel` must be a positive integer")
            })?,
        Some(_) => bail!("xcloom_matrix: argument `parallel` must be a positive integer"),
    };
    let raw_repo = PathBuf::from(args_obj["repo_dir"].as_str().unwrap_or("."));
    let canon_repo = fs::canonicalize(&raw_repo).with_context(|| {
        format!(
            "xcloom_matrix: `repo_dir` '{}' does not exist",
            raw_repo.display()
        )
    })?;
    if !canon_repo.is_dir() {
        bail!(
            "xcloom_matrix: `repo_dir` '{}' is not a directory",
            raw_repo.display()
        );
    }
    let raw_out = args_obj["out"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let confined_out = match raw_out {
        Some(ref p) => Some(crate::diff_ui_cli::confine_mcp_output_path(
            &canon_repo,
            p,
            "xcloom_matrix",
            "out",
        )?),
        None => {
            let default_out = canon_repo.join(".xcloom").join("matrix");
            let _ = crate::diff_ui_cli::confine_mcp_output_path(
                &canon_repo,
                &default_out,
                "xcloom_matrix",
                "out",
            )?;
            None
        }
    };
    validate_matrix_states(args_obj["states"].as_str())?;
    let devices = match args_obj.get("devices") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => parse_matrix_devices(Some(s))
            .map_err(|e| crate::output::CliError::err("usage_error", format!("{e:#}")))?,
        Some(Value::Array(items)) => {
            let mut list = Vec::new();
            for v in items {
                let s = v.as_str().ok_or_else(|| {
                    anyhow::anyhow!("xcloom_matrix: `devices` entries must be strings")
                })?;
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err(crate::output::CliError::err(
                        "usage_error",
                        "xcloom_matrix: `devices` has an empty entry",
                    ));
                }
                list.push(trimmed.to_string());
            }
            if list.len() > 4 {
                bail!(
                    "xcloom_matrix: `devices` accepts at most 4 devices (got {})",
                    list.len()
                );
            }
            list
        }
        Some(_) => bail!("xcloom_matrix: `devices` must be a CSV string or array of strings"),
    };
    let taps = match args_obj.get("taps") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str().map(str::to_string).ok_or_else(|| {
                    anyhow::anyhow!("xcloom_matrix: `taps` must be an array of strings")
                })
            })
            .collect::<Result<Vec<_>>>()?,
        Some(_) => bail!("xcloom_matrix: `taps` must be an array of strings"),
    };
    use crate::mcp_args::{parse_flag, parse_opt_str};
    const TOOL: &str = "xcloom_matrix";
    let engine = match parse_opt_str(args_obj, TOOL, "engine")? {
        Some(raw) => {
            xcloom_worker::resolve_local_build_engine(Some(&raw))
                .map_err(|e| anyhow::anyhow!("{TOOL}: invalid `engine`: {e}"))?;
            Some(raw)
        }
        None => None,
    };
    let keep_sim = parse_flag(args_obj, TOOL, "keep_sim")?;
    let lease_token = parse_opt_str(args_obj, TOOL, "lease_token")?;
    let remote_cas = parse_opt_str(args_obj, TOOL, "remote_cas")?;
    let remote_cas_read_only = parse_flag(args_obj, TOOL, "remote_cas_read_only")?;
    Ok(MatrixOptions {
        repo: canon_repo,
        scheme: args_obj["scheme"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        configuration: args_obj["configuration"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        app: args_obj["app"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from),
        bundle_id: args_obj["bundle_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        tap: args_obj["tap"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        taps,
        open_url: args_obj["open_url"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        wait_for: args_obj["wait_for"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        states: args_obj["states"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        launch_args: match args_obj.get("launch_args") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| {
                    v.as_str().map(str::to_string).ok_or_else(|| {
                        anyhow::anyhow!("xcloom_matrix: `launch_args` must be an array of strings")
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            Some(_) => bail!("xcloom_matrix: `launch_args` must be an array of strings"),
        },
        capture: match args_obj["capture"].as_str() {
            Some(raw) => raw
                .parse()
                .map_err(|e: anyhow::Error| anyhow::anyhow!("xcloom_matrix: {e}"))?,
            None => MatrixCapturePolicy::Auto,
        },
        settle_ms: match args_obj.get("settle_ms") {
            None | Some(Value::Null) => DEFAULT_MATRIX_SETTLE_MS,
            Some(v) => v.as_u64().ok_or_else(|| {
                anyhow::anyhow!(
                    "xcloom_matrix: argument `settle_ms` must be a non-negative integer"
                )
            })?,
        },
        include_private_views: args_obj["include_private_views"].as_bool().unwrap_or(false),
        out: confined_out,
        udid: args_obj["udid"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        device_type: args_obj["device_type"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        devices,
        runtime: args_obj["runtime"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        min_os: args_obj["min_os"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        stock: args_obj["stock"].as_bool().unwrap_or(false),
        compact_udid: args_obj["compact_udid"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        keep_sim,
        lease_token,
        engine,
        remote_cas,
        remote_cas_read_only,
        remote_cas_token: None,
        seed: args_obj["seed"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        parallel,
        open: false,
        upload: args_obj["upload"].as_bool().unwrap_or(false),
        pr_number: args_obj["pr_number"].as_u64(),
        build_id: args_obj["build_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        json: true,
    })
}

/// MCP entrypoint for `xcloom_matrix`.
#[allow(dead_code)]
pub async fn run_mcp_matrix(args_obj: &Value) -> Result<String> {
    run_mcp_matrix_with_cancel(args_obj, ParallelCancelContext::new()).await
}

/// Cooperative-cancellation MCP entrypoint for `xcloom_matrix`.
pub(crate) async fn run_mcp_matrix_with_cancel(
    args_obj: &Value,
    cancel_ctx: ParallelCancelContext,
) -> Result<String> {
    let opts = parse_mcp_matrix_options(args_obj)?;
    let rep = execute_standalone_matrix_with_cancel(&opts, cancel_ctx).await?;
    Ok(serde_json::to_string_pretty(&rep)?)
}

#[path = "matrix_sim.rs"]
mod matrix_sim;

#[cfg(test)]
#[path = "matrix_cli_exit_tests.rs"]
mod exit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use xcloom_sim::png_diff::{decode_png_rgba, encode_png_rgba, RgbaImage};
    use xcloom_sim::{MatrixLayoutFinding, MatrixRawCellCapture, MatrixRect};

    fn solid_png(width: u32, height: u32, rgba: [u8; 4]) -> Vec<u8> {
        let img = RgbaImage {
            width,
            height,
            pixels: rgba.repeat((width as usize) * (height as usize)),
        };
        encode_png_rgba(&img).expect("encode test PNG")
    }

    #[test]
    fn default_states_cover_light_dark_compact_and_ax_xxxl() {
        let cells = parse_matrix_states(None).unwrap();
        assert_eq!(cells.len(), 4);
        assert_eq!(cells[0].label, "Light");
        assert!(
            cells[0].uses_native_viewport(),
            "standard cells follow the simulator window size instead of a fixed 393x852"
        );
        assert_eq!(cells[1].label, "Dark");
        assert_eq!(cells[1].style, "dark");
        assert_eq!(cells[2].label, "Compact SE");
        assert!(cells[2].uses_native_viewport());
        assert_eq!(cells[2].device_class.as_deref(), Some(COMPACT_DEVICE_CLASS));
        assert_eq!(cells[3].label, "Dark + AX-XXXL");
        assert_eq!(cells[3].dynamic_type, "ax_xxxl");
        assert!(cells[3].uses_native_viewport());
    }

    #[test]
    fn partition_and_merge_matrix_cells_preserves_order_and_offscreen_fallback() {
        let cells = parse_matrix_states(None).unwrap();
        let (main_sep, compact_sep) = partition_matrix_cells(&cells, true, false);
        assert_eq!(
            main_sep
                .iter()
                .map(|(i, c)| (*i, c.id.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (0, "light_standard"),
                (1, "dark_standard"),
                (3, "dark_ax_xxxl")
            ]
        );
        assert_eq!(
            compact_sep
                .iter()
                .map(|(i, c)| (*i, c.id.as_str()))
                .collect::<Vec<_>>(),
            vec![(2, "compact_se")]
        );

        let dummy_cap = |c: &MatrixCellSpec| MatrixRawCellCapture {
            id: c.id.clone(),
            label: c.label.clone(),
            width_pt: 375,
            height_pt: 667,
            style: c.style.clone(),
            dynamic_type: c.dynamic_type.clone(),
            direction: c.direction.clone(),
            png_bytes: Vec::new(),
            counts: Default::default(),
            findings: Vec::new(),
            capture: MatrixCellCapture::Screen,
            settled: Some(true),
        };
        let merged = merge_partitioned_cells(
            cells.len(),
            main_sep.iter().map(|(i, c)| (*i, dummy_cap(c))).collect(),
            compact_sep
                .iter()
                .map(|(i, c)| (*i, dummy_cap(c)))
                .collect(),
        )
        .unwrap();
        let ids: Vec<&str> = merged.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "light_standard",
                "dark_standard",
                "compact_se",
                "dark_ax_xxxl"
            ]
        );

        // Offscreen fallback keeps compact on the main simulator with explicit 375x667 viewport.
        let (main_off, compact_off) = partition_matrix_cells(&cells, false, true);
        assert!(compact_off.is_empty());
        assert_eq!(main_off.len(), 4);
        assert_eq!(
            (main_off[2].1.width_pt, main_off[2].1.height_pt),
            (375, 667)
        );
        assert_eq!(main_off[2].1.label, "Compact 375x667");
    }

    #[test]
    fn duo_tokens_select_single_cells_including_standard_dark_unfolded() {
        let cells =
            parse_matrix_states(Some("duo-cover-dark,duo_unfolded_dark,duo-unfolded-rtl")).unwrap();
        let ids: Vec<&str> = cells.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            ["duo_cover_dark", "duo_unfolded_dark", "duo_unfolded_rtl"]
        );
        assert_eq!(cells[1].dynamic_type, "large");
        let duo = parse_matrix_states(Some("duo")).unwrap();
        assert!(duo.iter().any(|c| c.id == "duo_unfolded_dark"));
        let err = parse_matrix_states(Some("duo-unfolded-sepia")).unwrap_err();
        assert!(err.to_string().contains("duo-unfolded-dark"), "{err}");
    }

    #[test]
    fn custom_states_support_rtl_dedup_duo_and_reject_over_four_or_unknown() {
        let rtl_cells = parse_matrix_states(Some("light,rtl,compact,dark-ax-xxxl")).unwrap();
        assert_eq!(rtl_cells.len(), 4);
        assert_eq!(rtl_cells[1].direction, "rtl");

        let dedup = parse_matrix_states(Some("light, LIGHT, dark")).unwrap();
        assert_eq!(dedup.len(), 2);

        let duo = parse_matrix_states(Some("duo")).unwrap();
        assert_eq!(duo.len(), 4);
        assert_eq!(duo[0].width_pt, 466);

        let too_many =
            parse_matrix_states(Some("light,dark,compact,dark-ax-xxxl,rtl")).unwrap_err();
        assert!(too_many.to_string().contains("at most 4"));

        let bad = parse_matrix_states(Some("light,bogus_mode")).unwrap_err();
        assert!(bad.to_string().contains("unsupported matrix state"));
    }

    #[test]
    fn resolve_bundle_id_reads_info_plist_and_respects_override() {
        let td = tempfile::tempdir().unwrap();
        let app = td.path().join("Demo.app");
        fs::create_dir_all(&app).unwrap();
        fs::write(
            app.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>dev.xcloom.sample</string>
</dict></plist>"#,
        )
        .unwrap();

        assert_eq!(
            resolve_app_bundle_id(&app, None).unwrap(),
            "dev.xcloom.sample"
        );
        assert_eq!(
            resolve_app_bundle_id(&app, Some("dev.xcloom.override")).unwrap(),
            "dev.xcloom.override"
        );
    }

    #[test]
    fn persist_standalone_matrix_output_reuses_canvas_compositor_and_draws_red_box() {
        let td = tempfile::tempdir().unwrap();
        let out_dir = td.path().join("custom-out");
        let raw_cells = vec![
            MatrixRawCellCapture {
                id: "light_standard".into(),
                label: "Light 393x852".into(),
                width_pt: 80,
                height_pt: 80,
                style: "light".into(),
                dynamic_type: "large".into(),
                direction: "ltr".into(),
                png_bytes: solid_png(80, 80, [240, 240, 240, 255]),
                counts: xcloom_sim::MatrixElementCounts {
                    elements_count: 4,
                    text_elements_count: 2,
                    ..Default::default()
                },
                findings: vec![],
                capture: MatrixCellCapture::Screen,
                settled: Some(true),
            },
            MatrixRawCellCapture {
                id: "dark_ax_xxxl".into(),
                label: "Dark + AX-XXXL".into(),
                width_pt: 80,
                height_pt: 80,
                style: "dark".into(),
                dynamic_type: "ax_xxxl".into(),
                direction: "ltr".into(),
                png_bytes: solid_png(80, 80, [20, 22, 28, 255]),
                counts: xcloom_sim::MatrixElementCounts {
                    elements_count: 4,
                    text_elements_count: 4,
                    truncation_unchecked_text_count: Some(3),
                    ..Default::default()
                },
                findings: vec![MatrixLayoutFinding {
                    code: "TEXT_TRUNCATION".into(),
                    severity: "warning".into(),
                    element_id: "title_lbl".into(),
                    role: "UILabel".into(),
                    label: "Long Title".into(),
                    frame: MatrixRect {
                        x: 8.0,
                        y: 12.0,
                        w: 60.0,
                        h: 24.0,
                    },
                    message: "UILabel truncated".into(),
                    suggestion: "Use multiline".into(),
                }],
                capture: MatrixCellCapture::Offscreen,
                settled: None,
            },
        ];

        let (resp, manifest_p) = persist_standalone_matrix_output(
            td.path(),
            Some(&out_dir),
            &raw_cells,
            true,
            Some("tap UIButton 'Go' (accessibility_id)".into()),
            SettleMode::None,
            0,
        )
        .unwrap();

        let canonical_out = fs::canonicalize(&out_dir).unwrap();
        assert_eq!(resp.total_findings_count, 1);
        assert!(resp.composite_png_path.starts_with(&canonical_out));
        assert!(resp.composite_png_path.is_file());
        assert!(manifest_p.is_file());
        let leftover_tmps: Vec<_> = fs::read_dir(&canonical_out)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "atomic manifest write must not leave .tmp files behind: {leftover_tmps:?}"
        );
        assert_eq!(resp.cells.len(), 2);
        assert!(resp.cells[0].cell_png_path.is_file());

        let decoded = decode_png_rgba(&fs::read(&resp.composite_png_path).unwrap()).unwrap();
        let red_pixels = decoded
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[0] >= 220 && px[1] <= 80 && px[2] <= 80)
            .count();
        assert!(
            red_pixels >= 100,
            "expected red bounding box pixels in composite PNG, found {red_pixels}"
        );

        let report = MatrixCommandReport {
            ok: true,
            composite_png: resp.composite_png_path,
            manifest_json: manifest_p,
            composite_width_px: resp.composite_width_px,
            composite_height_px: resp.composite_height_px,
            elapsed_ms: 420,
            findings_count: resp.total_findings_count,
            action_performed: resp.action_performed,
            action_summary: resp.action_summary,
            bundle_id: "dev.xcloom.sample".into(),
            app_path: td.path().join("Demo.app"),
            engine: "direct".into(),
            engine_fallback_reason: None,
            simulator: MatrixSimulatorInfo {
                udid: "550E8400-E29B-41D4-A716-446655440000".into(),
                device_name: None,
                boot_backend: "xcrun_simctl_boot".into(),
                slim_plan: None,
                created_temporary: false,
                ..Default::default()
            },
            compact_simulator: None,
            parallel_plan: None,
            parallel_telemetry: None,
            device_facets: Vec::new(),
            devices_index_json: None,
            cloud_audit: None,
            content_size_sync_timed_out: false,
            cells: resp.cells,
        };
        let human = format_matrix_human_summary(&report);
        assert!(human.contains("findings: 1"));
        assert!(human.contains("TEXT_TRUNCATION"));
        assert!(
            human.contains("note: TEXT_TRUNCATION not checked for 3 element(s) showing text"),
            "{human}"
        );
        assert!(human.contains("note: TEXT_TRUNCATION coverage unknown"));
    }

    #[test]
    fn parallel_matrix_plan_validates_bounds_and_explicit_udid_throttle() {
        let states = vec![
            "light_standard".to_string(),
            "dark_standard".to_string(),
            "compact_se".to_string(),
            "dark_ax_xxxl".to_string(),
        ];
        assert!(build_parallel_matrix_plan(0, states.clone(), None, true).is_err());
        assert!(build_parallel_matrix_plan(9, states.clone(), None, true).is_err());

        let pinned = build_parallel_matrix_plan(
            4,
            states,
            Some("550E8400-E29B-41D4-A716-446655440000"),
            true,
        )
        .unwrap();
        assert_eq!(pinned.requested_workers, 4);
        assert_eq!(pinned.actual_workers, 1);
        assert!(
            pinned
                .throttle_reason
                .as_deref()
                .is_some_and(|r| r.contains("--udid")),
            "expected explicit --udid throttle reason, got: {:?}",
            pinned.throttle_reason
        );
    }

    #[test]
    fn mcp_matrix_confines_out_path_and_refuses_symlinks_on_artifacts() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        let outside = td.path().join("outside");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // Valid relative out inside repo succeeds.
        let ok = parse_mcp_matrix_options(&json!({
            "repo_dir": repo.to_string_lossy(),
            "out": "artifacts/matrix"
        }))
        .unwrap();
        assert!(ok
            .out
            .as_ref()
            .unwrap()
            .starts_with(fs::canonicalize(&repo).unwrap()));

        // Parent traversal outside repo is refused.
        let trav = parse_mcp_matrix_options(&json!({
            "repo_dir": repo.to_string_lossy(),
            "out": "../outside/matrix"
        }))
        .unwrap_err();
        assert!(format!("{trav:#}").contains("xcloom_matrix"), "{trav:#}");

        // Absolute path outside repo is refused.
        let abs_err = parse_mcp_matrix_options(&json!({
            "repo_dir": repo.to_string_lossy(),
            "out": outside.to_string_lossy()
        }))
        .unwrap_err();
        assert!(format!("{abs_err:#}").contains("confined"), "{abs_err:#}");

        // Symlinked directory inside repo pointing outside is refused.
        #[cfg(unix)]
        {
            let link_dir = repo.join("sym_out");
            std::os::unix::fs::symlink(&outside, &link_dir).unwrap();
            let sym_err = parse_mcp_matrix_options(&json!({
                "repo_dir": repo.to_string_lossy(),
                "out": "sym_out"
            }))
            .unwrap_err();
            assert!(
                format!("{sym_err:#}").contains("symlink")
                    || format!("{sym_err:#}").contains("confined"),
                "{sym_err:#}"
            );

            // Symlinked composite.png or manifest.json inside explicit out dir is refused by atomic writer.
            let out_dir = repo.join("safe_out");
            fs::create_dir_all(&out_dir).unwrap();
            let victim = outside.join("victim.txt");
            fs::write(&victim, "keep").unwrap();
            std::os::unix::fs::symlink(&victim, out_dir.join("composite.png")).unwrap();
            let raw_cells = vec![MatrixRawCellCapture {
                id: "light_standard".into(),
                label: "Light 393x852".into(),
                width_pt: 20,
                height_pt: 20,
                style: "light".into(),
                dynamic_type: "large".into(),
                direction: "ltr".into(),
                png_bytes: solid_png(20, 20, [240, 240, 240, 255]),
                counts: xcloom_sim::MatrixElementCounts {
                    elements_count: 1,
                    ..Default::default()
                },
                findings: vec![],
                capture: MatrixCellCapture::Screen,
                settled: Some(true),
            }];
            let err = persist_standalone_matrix_output(
                &repo,
                Some(&out_dir),
                &raw_cells,
                false,
                None,
                SettleMode::None,
                0,
            )
            .unwrap_err();
            assert!(format!("{err:#}").contains("symlink"), "{err:#}");
            assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        }
    }

    #[test]
    fn stock_mode_plan_counts_1_0_per_worker_and_never_exceeds_4_0_waterline() {
        let states: Vec<String> = (0..8).map(|i| format!("s{i}")).collect();
        let stock_plan = plan_parallel_matrix(&ParallelMatrixPlanInput {
            requested_parallel: 8,
            states,
            host_load_1m: 1.0,
            active_sim_effective_weight: 0.0,
            max_effective_weight: DEFAULT_MAX_EFFECTIVE_WEIGHT,
            max_host_load: DEFAULT_MAX_HOST_LOAD,
            slim_enabled: false,
        });
        assert_eq!(stock_plan.per_worker_weight, STOCK_EFFECTIVE_WEIGHT);
        assert_eq!(stock_plan.actual_workers, 4);
        assert!(stock_plan.projected_effective_weight <= DEFAULT_MAX_EFFECTIVE_WEIGHT + 1e-6);
    }

    #[test]
    fn parse_matrix_devices_deduplicates_and_enforces_four_device_cap() {
        let parsed = parse_matrix_devices(Some("iphone-se, iphone-pro, ipad, IPHONE-SE")).unwrap();
        assert_eq!(parsed, vec!["iphone-se", "iphone-pro", "ipad"]);

        let err = parse_matrix_devices(Some("iphone-se,iphone-pro,iphone-air,ipad,ipad-mini"))
            .unwrap_err();
        assert!(format!("{err:#}").contains("at most 4"), "{err:#}");
    }

    #[test]
    fn format_visible_tree_hints_prioritizes_interactive_and_matches_wait_for() {
        let tree = json!({
            "ok": true,
            "elements": [
                {"role": "StaticText", "label": "Welcome to Demo", "identifier": "welcome_title"},
                {"role": "Button", "label": "Continue", "identifier": "onboarding_continue"},
                {"role": "Button", "label": "Skip", "identifier": ""},
                {"role": "Button", "label": "HiddenBtn", "identifier": "hidden_btn", "hidden": true}
            ]
        });
        let hints = format_visible_tree_hints(&tree, 10);
        assert!(hints.contains("[Button] \"Continue\" (id: onboarding_continue)"));
        assert!(hints.contains("[Button] \"Skip\""));
        assert!(
            !hints.contains("HiddenBtn"),
            "hidden elements must be omitted"
        );
        assert!(
            hints.find("Continue").unwrap() < hints.find("Welcome to Demo").unwrap(),
            "interactive elements should appear ahead of passive text"
        );
        assert!(tree_contains_selector(&tree, "onboarding_continue"));
        assert!(tree_contains_selector(&tree, "welcome"));
        assert!(!tree_contains_selector(&tree, "HiddenBtn"));
    }

    #[test]
    fn repo_config_defaults_fill_unset_matrix_and_sim_options_without_overriding_cli() {
        let td = tempfile::tempdir().unwrap();
        fs::write(
            td.path().join(".xcloom.json"),
            r#"{
                "sim": { "device_type": "iphone-pro", "runtime": "27.3", "min_os": "27.0", "stock": true },
                "matrix": {
                    "devices": ["iphone-se", "iphone-pro", "ipad"],
                    "states": "light,dark",
                    "launch_args": ["-AppleLanguages", "(en)"],
                    "tap": ["Skip", "Settings"],
                    "open_url": "myapp://settings",
                    "wait_for": "settings_title",
                    "seed": "logged-in",
                    "settle_ms": 1800,
                    "capture": "screen"
                }
            }"#,
        )
        .unwrap();

        let defaults = MatrixOptions::default().with_repo_config_defaults(td.path());
        assert_eq!(defaults.devices, vec!["iphone-se", "iphone-pro", "ipad"]);
        assert_eq!(defaults.runtime.as_deref(), Some("27.3"));
        assert_eq!(defaults.min_os.as_deref(), Some("27.0"));
        assert!(defaults.stock);
        assert_eq!(defaults.states.as_deref(), Some("light,dark"));
        assert_eq!(defaults.launch_args, vec!["-AppleLanguages", "(en)"]);
        assert_eq!(defaults.effective_taps(), vec!["Skip", "Settings"]);
        assert_eq!(defaults.open_url.as_deref(), Some("myapp://settings"));
        assert_eq!(defaults.wait_for.as_deref(), Some("settings_title"));
        assert_eq!(defaults.seed.as_deref(), Some("logged-in"));
        assert_eq!(defaults.settle_ms, 1800);
        assert_eq!(defaults.capture, MatrixCapturePolicy::Screen);

        // Explicit CLI flags must always override `.xcloom.json`.
        let explicit = MatrixOptions {
            device_type: Some("iphone-duo".into()),
            states: Some("duo".into()),
            taps: vec!["Continue".into()],
            ..Default::default()
        }
        .with_repo_config_defaults(td.path());
        assert_eq!(explicit.device_type.as_deref(), Some("iphone-duo"));
        assert!(explicit.devices.is_empty());
        assert_eq!(explicit.states.as_deref(), Some("duo"));
        assert_eq!(explicit.effective_taps(), vec!["Continue"]);
    }

    #[test]
    fn resolve_effective_sim_slim_honors_no_slim_via_canonical_helper() {
        let mut env = xcloom_test_support::EnvGuard::new();
        env.set("XCLOOM_SIM_NO_SLIM", "1");
        env.set(
            "XCLOOM_SIM_BOOT_CMD",
            "[\"/nonexistent/missing-placeholder\"]",
        );
        assert!(
            !resolve_effective_sim_slim().unwrap(),
            "XCLOOM_SIM_NO_SLIM=1 must disable slim via sim_no_slim_env_enabled even with invalid boot hook"
        );
        env.remove("XCLOOM_SIM_NO_SLIM");
        assert!(resolve_effective_sim_slim().unwrap());
    }
}
