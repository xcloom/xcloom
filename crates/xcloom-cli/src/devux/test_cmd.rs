//! `xcloom test`: run a test suite through the Direct Engine or `xcodebuild`, parse its output,
//! and build the structured test report.

use super::{
    lease_sim_for_direct_test, run_helpers, test_crashes, test_direct_helpers, test_reporting,
    test_xcodebuild, TestSimulatorReport,
};

use anyhow::{bail, Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};
use xcloom_cas::{
    DirectCasManifestEntry, DirectCasPushHandle, DirectCasPushRequest, DirectCasScopePlan,
    DirectCasSyncStats, DirectRemoteCasClient, SpmAttributionContext,
};
use xcloom_core::config::{repo_id_for_dir, ApplePlatform, XCLoomRepoConfig};
use xcloom_core::diagnostics::{parse_xcode_diagnostics, CompilerDiagnostic};
use xcloom_core::test_results::console::{self, ConsoleLine};
use xcloom_core::test_results::Outcome;
use xcloom_direct::{
    build_macos_direct_tests, default_global_direct_cas_dir, direct_no_cache_env_enabled,
    preflight_direct_macos_test_eligibility_with_specs, DirectAutoPreflight, DirectTestFilterSpec,
    MacosDirectTestBuildOptions,
};
use xcloom_sim::{SlimPlanSummary, SlimSuspectReport, SymbolicatedCrashSummary};
use xcloom_worker::{
    resolve_direct_remote_cas, resolve_local_build_engine, LocalBuildEngine, RemoteCasResolution,
};

#[derive(Args, Clone, Default)]
pub struct TestArgs {
    #[arg(
        long,
        default_value = ".",
        help = "Project directory containing the Xcode project, workspace or Package.swift"
    )]
    pub repo: PathBuf,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "Xcode scheme or test target to run (detected automatically when omitted; ignored for SwiftPM packages)"
    )]
    pub scheme: String,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "Xcode build configuration override (e.g. Staging, Release; defaults to .xcloom.json / .xcscheme)"
    )]
    pub configuration: String,
    #[arg(
        long,
        value_name = "SPEC",
        help = "Filter test target, suite, class, or case (repeatable and comma-separated, e.g. `--filter AuthTests`, `--filter AuthTests/testLogin`, or `--filter AppTests`)"
    )]
    pub filter: Vec<String>,
    #[arg(
        long = "only-testing",
        value_name = "SPEC",
        help = "Filter test target(s) using Apple `-only-testing` syntax (`Target`, `Target/Suite`, or `Target/Suite/testMethod`; repeatable and comma-separated)"
    )]
    pub only_testing: Vec<String>,
    #[arg(
        long,
        help = "Run tests locally on this machine (compatibility flag; `xcloom test` always runs locally)"
    )]
    pub local: bool,
    #[arg(
        long,
        help = "Boot the test simulator in full stock mode (all Apple daemons enabled, e.g. for App Intents, CoreSpotlight, or MapKit integration tests) instead of slimming background daemons"
    )]
    pub stock: bool,
    #[arg(
        long = "rerun-failed-stock",
        help = "When a slim-mode simulator test run fails, rerun only the failing tests once under `--stock` and label tests that pass on stock as `slim_suspect` (also enabled by XCLOOM_TEST_RERUN_FAILED_STOCK=1)"
    )]
    pub rerun_failed_stock: bool,
    #[arg(
        long = "no-cache",
        help = "Bypass compilation and test-binary caches (also enabled by XCLOOM_DIRECT_NO_CACHE=1) and compile tests fresh"
    )]
    pub no_cache: bool,
    #[arg(
        long = "engine",
        value_name = "auto|direct|xcodebuild",
        value_parser = clap::builder::PossibleValuesParser::new(xcloom_worker::LocalBuildEngine::NAMES), ignore_case = true,
        help = "Local macOS test engine: auto (default: selects direct for supported .xcodeproj/project.yml unit tests, else falls back explicitly to xcodebuild), direct, or xcodebuild"
    )]
    pub engine: Option<String>,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        value_parser = crate::args::PlatformValueParser,
        help = "Target platform for direct test runs: ios-simulator (default) or macos"
    )]
    pub platform: String,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "iOS Simulator UDID or name to run tests on, for both engines (boots it if shut down, through XCLOOM_SIM_BOOT_CMD or a `sim-boot` queue on PATH when present; a simulator that was already booted is reused and left running)"
    )]
    pub udid: String,
    #[arg(
        long = "device-type",
        value_name = "MODEL",
        help = "Simulator device family or model when --udid is omitted (e.g. iphone-se, iphone-pro, iphone-duo, ipad, or exact name)"
    )]
    pub device_type: Option<String>,
    #[arg(
        long,
        value_name = "VER",
        help = "Optional simulator OS runtime filter (e.g. 27.3 or latest)"
    )]
    pub runtime: Option<String>,
    #[arg(
        long = "min-os",
        value_name = "VER",
        help = "Optional minimum simulator OS version floor (e.g. 27.0)"
    )]
    pub min_os: Option<String>,
    #[arg(
        long = "workspace-root",
        value_name = "DIR",
        help = "Monorepo root that may hold local SwiftPM packages the project references with `../` paths (default: `workspace_root` in .xcloom.json, else the git root)"
    )]
    pub workspace_root: Option<PathBuf>,
    #[arg(
        long = "shutdown-after",
        conflicts_with = "keep_sim",
        help = "Shut down the simulator after the tests if this run booted it, confirm it reports Shutdown, and fail the run if it does not (a simulator that was already booted is never shut down; without this flag the shutdown is best-effort)"
    )]
    pub shutdown_after: bool,
    #[arg(
        long = "keep-sim",
        conflicts_with = "shutdown_after",
        help = "Keep the leased simulator booted after tests finish so subsequent `xcloom test` calls in this session reuse it without a cold boot"
    )]
    pub keep_sim: bool,
    #[arg(
        long = "lease-token",
        value_name = "TOKEN",
        help = "Token of a simulator lease you hold (`token` from `xcloom sim lease --json`; default: XCLOOM_SIM_LEASE_TOKEN). With --udid, reuses that leased simulator and leaves it running; without the token, another holder's lease on --udid is refused"
    )]
    pub lease_token: Option<String>,
    #[arg(
        long = "cloned-source-packages-dir",
        value_name = "DIR",
        help = "Pre-seeded SwiftPM SourcePackages directory (checkouts/ and artifacts/) for offline `--engine direct` test runs"
    )]
    pub cloned_source_packages_dir: Option<PathBuf>,
    #[arg(
        long = "developer-dir",
        value_name = "DIR",
        help = "Optional Xcode DEVELOPER_DIR override for direct test compilation and execution"
    )]
    pub developer_dir: Option<PathBuf>,
    #[arg(
        long = "cache-dir",
        value_name = "DIR",
        help = "Optional direct CAS cache directory override"
    )]
    pub cache_dir: Option<PathBuf>,
    #[arg(
        long = "work-dir",
        value_name = "DIR",
        help = "Optional direct build working directory override"
    )]
    pub work_dir: Option<PathBuf>,
    #[arg(
        long = "remote-cas",
        value_name = "auto|URL",
        help = "Direct-engine L2 remote CAS: auto (use the XCLoom Cloud login from `xcloom login`; without a login it runs with no remote CAS and prints a note), s3://bucket[/prefix], r2://bucket[/prefix], file:///path, or http(s):// URL (also XCLOOM_REMOTE_CAS_URL or .xcloom.json `remote_cas`)"
    )]
    pub remote_cas: Option<String>,
    #[arg(
        long = "remote-cas-read-only",
        help = "Pull-only mode for `--remote-cas` (never push blobs or manifests)"
    )]
    pub remote_cas_read_only: bool,
    #[arg(
        long = "remote-cas-token",
        value_name = "TOKEN",
        help = "Bearer token for authenticating against `--remote-cas` (defaults to XCLOOM_REMOTE_CAS_TOKEN or XCLOOM_TOKEN)"
    )]
    pub remote_cas_token: Option<String>,
    #[arg(
        long = "untrusted-pr",
        help = "Treat the repository as an untrusted PR (disable repo shell script build phases and plugins)"
    )]
    pub untrusted_pr: bool,
    #[arg(
        long = "affected",
        num_args = 0..=1,
        default_missing_value = "HEAD~1..HEAD",
        value_name = "BASE..HEAD",
        help = "Run only test targets affected by git changes in `<base>..HEAD` (defaults to `HEAD~1..HEAD`; fails closed to all tests on project/config or unmapped changes)"
    )]
    pub affected: Option<String>,
    #[arg(
        long = "only-failed",
        help = "Re-run only test identifiers recorded as failing in the previous test run (errors cleanly if no prior failures exist)"
    )]
    pub only_failed: bool,
    #[arg(
        long = "retry-flakes",
        default_value_t = 0,
        value_parser = clap::value_parser!(u32).range(0..=10),
        value_name = "N",
        help = "Re-run only failing tests up to N additional times (`0..=10`) and report tests that pass on retry as `PASS (FLAKY)`"
    )]
    pub retry_flakes: u32,
    #[arg(
        long = "dry-run",
        help = "Print the computed `--affected` or `--only-failed` test selection plan without executing tests"
    )]
    pub dry_run: bool,
    #[arg(
        long,
        help = "Upload the structured test summary to XCLoom Cloud (`PUT /v1/builds/<build-id>/summary`)"
    )]
    pub upload: bool,
    #[arg(
        long = "build-id",
        value_name = "BUILD_ID",
        help = "XCLoom Cloud build ID for `--upload` (falls back to XCLOOM_BUILD_ID)"
    )]
    pub build_id: Option<String>,
    #[arg(
        long,
        value_name = "URL",
        help = "XCLoom Cloud API base URL for `--upload` (defaults to XCLOOM_CLOUD_URL or `xcloom login`)"
    )]
    pub url: Option<String>,
    #[arg(
        long,
        help = "Print the test summary (passed, failed, executed, duration_seconds, engine, failures) as JSON"
    )]
    pub json: bool,
    #[arg(skip)]
    pub(crate) extra_filters: Vec<String>,
    #[arg(skip)]
    pub(crate) extra_filter_specs: Vec<DirectTestFilterSpec>,
    #[arg(skip)]
    pub(crate) swift_testing_filter_ids: std::collections::BTreeSet<String>,
    #[arg(skip)]
    pub(crate) skip_warm_caller_lease: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestFailureEntry {
    pub test_case: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuredTestReport {
    pub ok: bool,
    pub runner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_fallback_reason: Option<String>,
    /// Hosted iOS Simulator launch path (`"launch"` via `simctl launch --console`) when Direct
    /// Engine executed one or more hosted iOS Simulator test bundles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_launch: Option<String>,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    #[serde(default)]
    pub flaky: usize,
    pub executed: usize,
    pub duration_secs: f64,
    pub duration_seconds: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_seconds: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_seconds: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_hits: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_misses: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_cas_pulled: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_cas_pull_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_cas_pushed: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_cas_push_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_plan: Option<SlimPlanSummary>,
    /// iOS Simulator used by this run and whether it was shut down afterwards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulator: Option<TestSimulatorReport>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub would_run: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected_filters: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected_tests: Option<crate::test_extras_cli::AffectedSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flake_report: Option<xcloom_worker::test_flakes::FlakeRunReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_suspect: Option<SlimSuspectReport>,
    pub failures: Vec<TestFailureEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub diagnostics: Vec<CompilerDiagnostic>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub crashes: Vec<SymbolicatedCrashSummary>,
    #[serde(skip)]
    pub(crate) pass_result: Option<xcloom_worker::test_flakes::TestPassResult>,
    #[serde(skip)]
    pub(crate) swift_testing_ids: std::collections::BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_upload: Option<Value>,
    /// Expected and missing tests, where the results came from, and the run's artifacts.
    #[serde(flatten)]
    pub completeness: xcloom_core::test_results::ReportCompleteness,
}

fn resolve_direct_test_project_path(repo_real: &Path, vcfg: Option<&XCLoomRepoConfig>) -> PathBuf {
    if let Some(cfg) = vcfg {
        if !cfg.workspace.trim().is_empty() {
            return repo_real.join(cfg.workspace.trim());
        }
        if !cfg.project.trim().is_empty() {
            return repo_real.join(cfg.project.trim());
        }
    }
    repo_real.to_path_buf()
}

pub(super) fn build_direct_test_options(
    args: &TestArgs,
    project_path: PathBuf,
    scheme_opt: Option<String>,
    platform: ApplePlatform,
    work_dir: &Path,
    cache_dir: &Path,
    sp_dirs: &[PathBuf],
) -> MacosDirectTestBuildOptions {
    let mut build_opts = MacosDirectTestBuildOptions::new(project_path, work_dir, cache_dir);
    if !args.configuration.trim().is_empty() {
        build_opts = build_opts.with_configuration(args.configuration.trim());
    } else {
        // Leave empty so `build_macos_direct_tests` resolves `.xcscheme` / `.pbxproj` default
        // configuration unless `.xcloom.json` supplies an explicit configuration.
        build_opts.configuration.clear();
    }
    let no_cache = args.no_cache || direct_no_cache_env_enabled();
    if args.cache_dir.is_none() && !no_cache && !args.untrusted_pr {
        build_opts.global_cache_dir = default_global_direct_cas_dir();
    }
    build_opts.platform = platform;
    build_opts.scheme_or_target = scheme_opt;
    build_opts.developer_dir = args.developer_dir.clone();
    build_opts.allow_untrusted_plugins = !args.untrusted_pr;
    build_opts.allow_run_scripts = !args.untrusted_pr;
    build_opts.cloned_source_packages_dirs = sp_dirs.to_vec();
    build_opts.no_cache = no_cache;
    build_opts.filter_specs = crate::test_extras_cli::effective_direct_filter_specs(args);
    build_opts.swift_testing_filter_ids = args.swift_testing_filter_ids.clone();
    build_opts
}

/// SwiftPM `SourcePackages` directories for direct test runs: `--cloned-source-packages-dir`,
/// else `XCLOOM_SPM_SOURCE_PACKAGES_DIR`, else (trusted runs) the snapshot a local build already
/// verified for the current `Package.resolved`.
pub(crate) fn test_source_packages_dirs(
    args: &TestArgs,
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
) -> Vec<PathBuf> {
    if let Some(ref sp) = args.cloned_source_packages_dir {
        return vec![sp.clone()];
    }
    if let Some(env_sp) = std::env::var("XCLOOM_SPM_SOURCE_PACKAGES_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        return vec![PathBuf::from(env_sp.trim())];
    }
    if args.untrusted_pr {
        return Vec::new();
    }
    let cache_root = xcloom_core::cache_root::cache_root();
    xcloom_worker::verified_source_packages_snapshot_in(
        repo_real,
        vcfg,
        &cache_root,
        args.developer_dir.as_deref(),
    )
    .into_iter()
    .collect()
}

/// The cache directory a direct test run keeps between runs: `--cache-dir`, else the shared
/// `direct-cas` directory (under `untrusted/` for `--untrusted-pr`). `None` under `--no-cache`,
/// where the run uses a temporary one. The test preflight reads the same directory.
pub(crate) fn persistent_direct_test_cache_dir(args: &TestArgs) -> Option<PathBuf> {
    if let Some(dir) = &args.cache_dir {
        return Some(dir.clone());
    }
    if args.no_cache || direct_no_cache_env_enabled() {
        return None;
    }
    let cache_root = xcloom_core::cache_root::cache_root();
    Some(if args.untrusted_pr {
        cache_root.join("untrusted").join("direct-cas")
    } else {
        cache_root.join("direct-cas")
    })
}

/// Pre-build unsupported-input error surfaced by `build_macos_direct_tests` before any simulator
/// is leased or test runs. Under `--engine auto` (trusted runs), callers fall back to `xcodebuild`
/// (or `swift test`) with `reason`; under `--engine direct` or `--untrusted-pr`, `source` is
/// returned unchanged without falling back.
#[derive(Debug)]
struct DirectTestAutoFallbackError {
    reason: String,
    source: anyhow::Error,
}

impl std::fmt::Display for DirectTestAutoFallbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.source)
    }
}

impl std::error::Error for DirectTestAutoFallbackError {}

fn direct_test_auto_fallback_reason(err: &anyhow::Error) -> Option<String> {
    let unsup = xcloom_direct::DirectUnsupportedError::find(err)?;
    let detail = unsup.reason().trim();
    if detail.is_empty() {
        Some("direct test build reported unsupported input".to_string())
    } else {
        Some(detail.to_string())
    }
}

fn unwrap_direct_test_fallback_err(err: anyhow::Error) -> anyhow::Error {
    match err.downcast::<DirectTestAutoFallbackError>() {
        Ok(fb) => fb.source,
        Err(other) => other,
    }
}

async fn execute_direct_test_suite(
    args: &TestArgs,
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    platform: ApplePlatform,
    extra_sp_dirs: &[PathBuf],
    t0: Instant,
) -> Result<StructuredTestReport> {
    let repo_id = repo_id_for_dir(repo_real);
    let cache_root = xcloom_core::cache_root::cache_root();
    let no_cache = args.no_cache || direct_no_cache_env_enabled();
    let (cache_dir, _no_cache_cas_tmp) = match persistent_direct_test_cache_dir(args) {
        Some(dir) => (dir, None),
        None => {
            let tmp = tempfile::tempdir()?;
            (tmp.path().to_path_buf(), Some(tmp))
        }
    };
    let _no_cache_work_tmp = if no_cache && args.work_dir.is_none() {
        Some(tempfile::tempdir()?)
    } else {
        None
    };
    let work_dir = args
        .work_dir
        .clone()
        .or_else(|| _no_cache_work_tmp.as_ref().map(|t| t.path().to_path_buf()))
        .unwrap_or_else(|| {
            if args.untrusted_pr {
                cache_root
                    .join("local-dd")
                    .join("untrusted")
                    .join(&repo_id)
                    .join("direct-test")
            } else {
                cache_root
                    .join("local-dd")
                    .join(&repo_id)
                    .join("direct-test")
            }
        });
    let project_path = resolve_direct_test_project_path(repo_real, vcfg);
    let scheme_opt = if !args.scheme.trim().is_empty() {
        Some(args.scheme.trim().to_string())
    } else {
        vcfg.map(|c| c.scheme.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let mut sp_dirs = test_source_packages_dirs(args, repo_real, vcfg);
    for d in extra_sp_dirs {
        if !sp_dirs.contains(d) {
            sp_dirs.push(d.clone());
        }
    }
    let workspace_confine_root = run_helpers::resolve_cli_confine_root(
        repo_real,
        Some(&project_path),
        vcfg,
        args.untrusted_pr,
    );
    let effective_config = run_helpers::resolve_cli_configuration(
        &args.configuration,
        vcfg,
        Some(&project_path),
        scheme_opt.as_deref(),
        "test",
        Some(&workspace_confine_root),
    );
    let mut build_opts = build_direct_test_options(
        args,
        project_path,
        scheme_opt.clone(),
        platform,
        &work_dir,
        &cache_dir,
        &sp_dirs,
    );
    if let Some(ref cfg_name) = effective_config {
        build_opts = build_opts.with_configuration(cfg_name);
    }
    build_opts.extra_build_settings =
        test_direct_helpers::resolve_direct_test_extra_settings(vcfg, args.untrusted_pr);
    let (direct_script_env, fw_warnings) =
        test_direct_helpers::resolve_direct_test_script_env(repo_real, vcfg, args.untrusted_pr);
    if !args.json {
        for warning in &fw_warnings {
            eprintln!("xcloom test (local): warning: {warning}");
        }
    }
    build_opts.script_env = direct_script_env;
    build_opts.workspace_confine_root = Some(workspace_confine_root);

    let remote_cas_cfg = if no_cache {
        None
    } else {
        let resolution = resolve_direct_remote_cas(
            args.remote_cas.as_deref(),
            args.remote_cas_token.as_deref(),
            args.remote_cas_read_only,
            args.untrusted_pr,
            repo_real,
            None,
        );
        match resolution {
            RemoteCasResolution::Ready(cfg) => Some(cfg),
            other => {
                crate::build_flow::note_auto_remote_cas_without_login(other, args.json);
                None
            }
        }
    };
    let remote_cas_flush_timeout = remote_cas_cfg
        .as_ref()
        .and_then(|c| c.background_push_flush_ms)
        .map(Duration::from_millis);
    let remote_cas_client = match remote_cas_cfg {
        Some(cfg) => Some(DirectRemoteCasClient::new(cfg)?),
        None => None,
    };
    let mut pull_stats = DirectCasSyncStats::default();
    let mut push_stats = DirectCasSyncStats::default();
    let mut prior_remote_entries: BTreeMap<(String, String), DirectCasManifestEntry> =
        BTreeMap::new();
    let mut remote_test_plan: Option<DirectCasScopePlan> = None;

    if let Some(ref client) = remote_cas_client {
        fs::create_dir_all(&cache_dir)?;
        let repo_bg = repo_real.to_path_buf();
        let scheme_bg = scheme_opt.clone();
        let config_bg = effective_config
            .clone()
            .unwrap_or_else(|| "Debug".to_string());
        let dev_bg = args.developer_dir.clone();
        let cas_bg = cache_dir.clone();
        let extra_bg = build_opts.extra_build_settings.clone();
        let (proj_plan, test_plan) = tokio::task::spawn_blocking(move || {
            test_direct_helpers::compute_direct_test_scope_plans(
                &repo_bg,
                scheme_bg.as_deref(),
                platform,
                &config_bg,
                dev_bg.as_deref(),
                &cas_bg,
                &extra_bg,
            )
        })
        .await
        .context("joining direct test remote-cas scope task")??;

        let fetch_scopes =
            test_direct_helpers::merge_test_prefetch_scope_keys(&proj_plan, &test_plan);
        let (ps, entries) = client
            .prefetch_scopes(
                &fetch_scopes,
                &cache_dir,
                build_opts.global_cache_dir.as_deref(),
            )
            .await?;
        pull_stats = ps;
        prior_remote_entries = entries;
        remote_test_plan = Some(test_plan);
    }

    let build_start_sys = SystemTime::now();
    let global_cas_for_push = build_opts.global_cache_dir.clone();
    let sp_dirs_for_push = build_opts.cloned_source_packages_dirs.clone();
    let built = match tokio::task::spawn_blocking(move || build_macos_direct_tests(&build_opts))
        .await
        .context("joining direct test build task")?
    {
        Ok(b) => b,
        Err(err) => {
            if let Some(reason) = direct_test_auto_fallback_reason(&err) {
                return Err(anyhow::Error::new(DirectTestAutoFallbackError {
                    reason,
                    source: err,
                }));
            }
            return Err(err);
        }
    };

    // Overlap remote CAS upload with simulator boot and test execution so network latency never
    // sits on the critical path before tests start; flush with a bounded deadline after tests end.
    let mut remote_push_handle: Option<(String, DirectCasPushHandle)> = None;
    if let (Some(client), Some(plan)) = (&remote_cas_client, &remote_test_plan)
        && !args.untrusted_pr
        && !client.is_read_only()
    {
        let spm_attribution = (!plan.spm_pin_scopes.is_empty()).then(|| SpmAttributionContext {
            repo_root: repo_real.to_path_buf(),
            cloned_source_packages_dirs: sp_dirs_for_push,
            spm_pin_scopes: plan.spm_pin_scopes.clone(),
        });
        let push_req = DirectCasPushRequest {
            cas_dir: cache_dir.clone(),
            global_cas_dir: global_cas_for_push,
            global_modified_since: Some(build_start_sys),
            project_scope_key: Some(plan.project_scope_key.clone()),
            package_resolved_scope_key: plan.package_resolved_scope_key.clone(),
            prior_manifest_entries: prior_remote_entries,
            used_global_entries: built.used_global_cas_entries.clone(),
            spm_attribution,
        };
        remote_push_handle = Some((
            client.base_url().to_string(),
            client.start_background_push(push_req),
        ));
    }
    let t_run = Instant::now();

    let sim_defaults = run_helpers::merge_sim_repo_defaults(
        (!args.udid.trim().is_empty()).then_some(args.udid.as_str()),
        args.device_type.as_deref(),
        args.runtime.as_deref(),
        args.min_os.as_deref(),
        args.stock,
        vcfg,
    );
    let mut test_slim_source: Option<xcloom_sim::SlimPlanSource> = None;
    let sim_session = if platform == ApplePlatform::IosSimulator {
        let mut built_bundles: Vec<&Path> = Vec::new();
        for b in &built.bundles {
            if let Some(ref host_app) = b.test_host_app_path
                && host_app.exists()
            {
                built_bundles.push(host_app.as_path());
            }
            if b.xctest_bundle_path.exists() {
                built_bundles.push(b.xctest_bundle_path.as_path());
            }
        }
        // The built bundles list every framework they link; the repository is read only when
        // nothing was built (see `xcloom_sim::slim_plan_source`).
        let resolved = xcloom_sim::resolve_slim_plan(xcloom_sim::SlimPlanInputs {
            explicit: sim_defaults.stock.then_some(None),
            app_bundles: built_bundles,
            project_dir: repo_real.exists().then_some(repo_real),
            ..Default::default()
        });
        for w in &resolved.warnings {
            eprintln!("xcloom: {w}");
        }
        test_slim_source = Some(resolved.source);
        let derived_plan = resolved.plan;
        Some(lease_sim_for_direct_test(
            &args.udid,
            sim_defaults.device_type.as_deref(),
            sim_defaults.runtime.as_deref(),
            sim_defaults.min_os.as_deref(),
            !sim_defaults.stock,
            derived_plan,
            args.lease_token.as_deref(),
            args.skip_warm_caller_lease,
        )?)
    } else {
        None
    };

    let mut fw_paths = vec![built.platform_frameworks_dir.display().to_string()];
    if built.platform_private_frameworks_dir.is_dir() {
        fw_paths.push(built.platform_private_frameworks_dir.display().to_string());
    }
    fw_paths.push(built.products_dir.display().to_string());
    let fw_path_val = fw_paths.join(":");
    let lib_path_val = format!(
        "{}:{}",
        built.platform_usr_lib_dir.display(),
        built.products_dir.display()
    );

    let sim_udid = sim_session.as_ref().map(|s| s.udid.as_str());
    let untrusted_env = args
        .untrusted_pr
        .then(|| test_xcodebuild::build_untrusted_test_env(args.developer_dir.as_deref()));
    // Snapshot pre-existing DiagnosticReports BEFORE executing test bundles so prior crashes
    // within the lookback window never falsely fail a passing test run.
    let crash_baseline = test_crashes::TestCrashBaseline::capture();
    let mut run_dir = xcloom_core::test_results::TestRunDir::create(
        &xcloom_core::cache_root::cache_root(),
        xcloom_core::test_results::TEST_RUNS_KEEP,
    )
    .context("creating the test run artifact directory")?;
    let suite_run = crate::test_extras_cli::run_direct_bundles_for_test_suite(
        &built,
        args,
        sim_udid,
        &fw_path_val,
        &lib_path_val,
        untrusted_env.as_ref(),
        &mut run_dir,
    )?;

    let run_seconds = t_run.elapsed().as_secs_f64();
    let crashes = test_crashes::collect_direct_test_crashes(
        &built,
        &args.scheme,
        run_seconds,
        &crash_baseline,
    );
    let st_index = crate::test_extras_cli::swift_testing_index_for_repo(repo_real, args, &[]);
    let mut rep = parse_test_output(
        "direct",
        suite_run.all_ok,
        &suite_run.console,
        t0.elapsed().as_secs_f64(),
        crashes,
        Some(&st_index),
    );
    if let Err(err) = run_dir.write_raw_log(&suite_run.console) {
        rep.diagnostics
            .push(crate::test_extras_cli::test_level_diagnostic(
                "warning",
                format!("could not keep the raw test log: {err:#}"),
            ));
    }
    test_reporting::apply_direct_results(&mut rep, &suite_run, run_dir.artifacts());
    xcloom_worker::merge_dedup_diagnostics(
        &mut rep.diagnostics,
        built.diagnostics.into_iter().chain(suite_run.diagnostics),
    );
    rep.engine = Some("direct".to_string());
    rep.build_seconds = Some(built.build_seconds);
    rep.run_seconds = Some(run_seconds);
    rep.cas_hits = Some(built.cas_hits);
    rep.cas_misses = Some(built.cas_misses);
    rep.slim_plan = sim_session.as_ref().and_then(|s| s.applied_slim_plan());
    if let Some(sess) = sim_session {
        let mut sim_rep = sess.finish_with_keep(args.shutdown_after, args.keep_sim)?;
        sim_rep.slim_source = test_slim_source;
        rep.record_simulator(sim_rep, args.shutdown_after);
    }
    if let Some((base_url, handle)) = remote_push_handle.take() {
        match handle.flush_bounded(remote_cas_flush_timeout).await {
            Ok(stats) => push_stats = stats,
            Err(err) => {
                eprintln!(
                    "XCLOOM-DIRECT-CAS-PUSH-WARN: remote direct-CAS push to {base_url} failed (local test run succeeded): {err:#}"
                );
            }
        }
    }
    if remote_cas_client.is_some() {
        rep.remote_cas_pulled = Some(pull_stats.remote_cas_pulled);
        rep.remote_cas_pull_ms = Some(pull_stats.remote_cas_pull_ms);
        rep.remote_cas_pushed = Some(push_stats.remote_cas_pushed);
        rep.remote_cas_push_ms = Some(push_stats.remote_cas_push_ms);
    }
    Ok(rep)
}

/// 3. Structured Test Runner (`xcloom test` & MCP `xcloom_test`)
pub async fn execute_test_suite(args: &TestArgs) -> Result<StructuredTestReport> {
    xcloom_core::cache_root::warn_if_cache_volume_low();
    Box::pin(crate::test_extras_cli::execute_test_with_extras(args)).await
}

pub(crate) async fn execute_test_suite_single_pass(
    args: &TestArgs,
) -> Result<StructuredTestReport> {
    let t0 = Instant::now();
    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(
        crate::project_detect::resolve_repo_dir(&args.repo)?,
    );

    let vcfg = XCLoomRepoConfig::with_workspace_root_override(
        XCLoomRepoConfig::load_optional(&repo_real).ok().flatten(),
        args.workspace_root.as_deref(),
    )?;

    if let Some(warning) = xcloom_worker::prepare_local_project_generator(
        &repo_real,
        vcfg.as_ref(),
        "test",
        args.developer_dir.as_deref(),
        args.untrusted_pr,
        args.dry_run,
        // The unchanged-stamp note is build-cache detail; `xcloom test` never prints it.
        true,
    )?
    .warning
    {
        eprintln!("xcloom test: warning: {warning}");
    }

    let _ = args.local; // Compatibility flag: `xcloom test` always executes locally.
    let layout = test_direct_helpers::detect_local_test_project_layout(&repo_real, vcfg.as_ref());
    let has_spm = layout.has_spm;
    let explicit_xcode = layout.explicit_xcode;

    let requested_engine = resolve_local_build_engine(args.engine.as_deref())?;

    if has_spm && (!explicit_xcode || std::env::consts::OS != "macos") {
        let run_swiftpm_test_fallback =
            |fallback_reason: Option<String>| -> Result<StructuredTestReport> {
                if args.untrusted_pr {
                    test_xcodebuild::enforce_untrusted_swiftpm_test_policy(
                        &repo_real,
                        vcfg.as_ref(),
                        false,
                    )?;
                }
                let mut cmd = Command::new("swift");
                cmd.arg("test").current_dir(&repo_real);
                test_xcodebuild::configure_swift_test_env(
                    &mut cmd,
                    args.untrusted_pr,
                    args.developer_dir.as_deref(),
                );
                let _spm_no_cache_tmp = if args.no_cache || direct_no_cache_env_enabled() {
                    let td = tempfile::tempdir()?;
                    cmd.args(["--scratch-path", &td.path().to_string_lossy()]);
                    Some(td)
                } else {
                    None
                };
                let effective_filters = crate::test_extras_cli::effective_runner_filters(args);
                if let Some(pat) =
                    crate::test_extras_cli::format_swiftpm_filter_arg(&effective_filters)
                {
                    cmd.args(["--filter", &pat]);
                }
                let out = cmd.output().context("running `swift test`")?;
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                let st_index =
                    crate::test_extras_cli::swift_testing_index_for_repo(&repo_real, args, &[]);
                let mut rep = parse_test_output(
                    "swiftpm",
                    out.status.success(),
                    &combined,
                    t0.elapsed().as_secs_f64(),
                    Vec::new(),
                    Some(&st_index),
                );
                rep.engine = Some("swiftpm".to_string());
                rep.engine_fallback_reason = fallback_reason;
                Ok(rep)
            };

        if std::env::consts::OS != "macos" {
            if requested_engine == LocalBuildEngine::Direct {
                bail!("XCLOOM-DIRECT-UNSUPPORTED: `--engine direct` requires macOS");
            }
            return run_swiftpm_test_fallback(None);
        }

        let spm_platform = if !args.platform.trim().is_empty() {
            args.platform.parse::<ApplePlatform>()?
        } else {
            ApplePlatform::MacOs
        };
        let effective_filters = crate::test_extras_cli::effective_runner_filters(args);
        let effective_filter_specs = crate::test_extras_cli::effective_direct_filter_specs(args);
        let mut sp_dirs = test_source_packages_dirs(args, &repo_real, vcfg.as_ref());

        let resolve_spm_snapshot_for_test = |missing_identities: &[String]| -> Result<PathBuf> {
            if !args.json {
                eprintln!(
                        "xcloom test (local): resolving {} remote SwiftPM package(s) ({}) into shared snapshot...",
                        missing_identities.len(),
                        missing_identities.join(", ")
                    );
            }
            let confine = xcloom_direct::resolve_trusted_project_confine_root(
                &repo_real,
                &repo_real,
                vcfg.as_ref(),
                args.untrusted_pr,
            );
            let cache_root = xcloom_core::cache_root::cache_root();
            let extra_dev: Vec<String> = args
                .developer_dir
                .as_deref()
                .filter(|d| !d.as_os_str().is_empty())
                .map(|d| vec![format!("DEVELOPER_DIR={}", d.display())])
                .unwrap_or_default();
            let (dev_dir, xcode_build) = xcloom_worker::resolve_early_xcode_build_and_dev_dir(
                &repo_real,
                vcfg.as_ref(),
                "build",
                &extra_dev,
            );
            let timeout = xcloom_worker::direct_spm_resolve_timeout();
            xcloom_worker::resolve_standalone_spm_to_shared_snapshot(
                &repo_real,
                &confine,
                &cache_root,
                dev_dir.as_deref().or(args.developer_dir.as_deref()),
                &xcode_build,
                timeout,
            )
        };

        match requested_engine {
            LocalBuildEngine::Direct => {
                if args.untrusted_pr {
                    xcloom_worker::validate_local_untrusted_pr_inputs(
                        &repo_real,
                        "test",
                        vcfg.as_ref(),
                        &[],
                    )?;
                } else if xcloom_worker::direct_auto_resolve_spm_enabled() {
                    let pf = preflight_direct_macos_test_eligibility_with_specs(
                        &repo_real,
                        vcfg.as_ref(),
                        &args.scheme,
                        spm_platform,
                        &sp_dirs,
                        true,
                        Some(&repo_real),
                        &effective_filter_specs,
                        &args.swift_testing_filter_ids,
                        args.developer_dir.as_deref(),
                        persistent_direct_test_cache_dir(args).as_deref(),
                    );
                    if let DirectAutoPreflight::NeedsRemoteSpmResolve {
                        ref missing_identities,
                        ..
                    } = pf
                    {
                        let snap = tokio::task::block_in_place(|| {
                            resolve_spm_snapshot_for_test(missing_identities)
                        })?;
                        if !sp_dirs.contains(&snap) {
                            sp_dirs.push(snap);
                        }
                    }
                }
                return execute_direct_test_suite(
                    args,
                    &repo_real,
                    vcfg.as_ref(),
                    spm_platform,
                    &sp_dirs,
                    t0,
                )
                .await
                .map_err(unwrap_direct_test_fallback_err);
            }
            LocalBuildEngine::Xcodebuild => {
                if spm_platform == ApplePlatform::IosSimulator {
                    if args.untrusted_pr {
                        xcloom_worker::validate_local_untrusted_pr_inputs(
                            &repo_real,
                            "test",
                            vcfg.as_ref(),
                            &[],
                        )?;
                    }
                    return test_xcodebuild::execute_xcodebuild_test_pass(
                        args,
                        &repo_real,
                        vcfg.as_ref(),
                        spm_platform,
                        &effective_filters,
                        None,
                        t0,
                    );
                }
                return run_swiftpm_test_fallback(None);
            }
            LocalBuildEngine::Auto => {
                let mut verdict = preflight_direct_macos_test_eligibility_with_specs(
                    &repo_real,
                    vcfg.as_ref(),
                    &args.scheme,
                    spm_platform,
                    &sp_dirs,
                    !args.untrusted_pr,
                    Some(&repo_real),
                    &effective_filter_specs,
                    &args.swift_testing_filter_ids,
                    args.developer_dir.as_deref(),
                    persistent_direct_test_cache_dir(args).as_deref(),
                );
                if let DirectAutoPreflight::NeedsRemoteSpmResolve {
                    ref missing_identities,
                    ..
                } = verdict
                    && !args.untrusted_pr
                    && xcloom_worker::direct_auto_resolve_spm_enabled()
                {
                    match tokio::task::block_in_place(|| {
                        resolve_spm_snapshot_for_test(missing_identities)
                    }) {
                        Ok(snap) => {
                            if !sp_dirs.contains(&snap) {
                                sp_dirs.push(snap);
                            }
                            verdict = preflight_direct_macos_test_eligibility_with_specs(
                                &repo_real,
                                vcfg.as_ref(),
                                &args.scheme,
                                spm_platform,
                                &sp_dirs,
                                true,
                                Some(&repo_real),
                                &effective_filter_specs,
                                &args.swift_testing_filter_ids,
                                args.developer_dir.as_deref(),
                                persistent_direct_test_cache_dir(args).as_deref(),
                            );
                        }
                        Err(err) => {
                            verdict = DirectAutoPreflight::Fallback {
                                reason: format!("remote SwiftPM auto-resolution failed ({err})"),
                            };
                        }
                    }
                }
                match verdict {
                    DirectAutoPreflight::Eligible { .. } => {
                        match execute_direct_test_suite(
                            args,
                            &repo_real,
                            vcfg.as_ref(),
                            spm_platform,
                            &sp_dirs,
                            t0,
                        )
                        .await
                        {
                            Ok(rep) => return Ok(rep),
                            Err(err) => {
                                if !args.untrusted_pr {
                                    match err.downcast::<DirectTestAutoFallbackError>() {
                                        Ok(fb) => {
                                            if spm_platform == ApplePlatform::IosSimulator {
                                                if !args.json {
                                                    eprintln!(
                                                        "xcloom test (local): engine=auto falling back to xcodebuild: {}",
                                                        fb.reason
                                                    );
                                                }
                                                return test_xcodebuild::execute_xcodebuild_test_pass(
                                                    args,
                                                    &repo_real,
                                                    vcfg.as_ref(),
                                                    spm_platform,
                                                    &effective_filters,
                                                    Some(fb.reason),
                                                    t0,
                                                );
                                            }
                                            if !args.json {
                                                eprintln!(
                                                    "xcloom test (local): engine=auto falling back to swift test: {}",
                                                    fb.reason
                                                );
                                            }
                                            return run_swiftpm_test_fallback(Some(fb.reason));
                                        }
                                        Err(other) => return Err(other),
                                    }
                                }
                                return Err(unwrap_direct_test_fallback_err(err));
                            }
                        }
                    }
                    DirectAutoPreflight::InvalidInput { kind, reason } => {
                        return Err(
                            xcloom_direct::DirectInvalidInputError::new(kind, reason).into()
                        );
                    }
                    other => {
                        let reason = other.fallback_reason().unwrap_or_default();
                        if spm_platform == ApplePlatform::IosSimulator && !args.untrusted_pr {
                            if !args.json {
                                eprintln!(
                                    "xcloom test (local): engine=auto falling back to xcodebuild: {reason}"
                                );
                            }
                            return test_xcodebuild::execute_xcodebuild_test_pass(
                                args,
                                &repo_real,
                                vcfg.as_ref(),
                                spm_platform,
                                &effective_filters,
                                Some(reason),
                                t0,
                            );
                        }
                        if !args.json && !args.untrusted_pr {
                            eprintln!(
                                "xcloom test (local): engine=auto falling back to swift test: {reason}"
                            );
                        }
                        return run_swiftpm_test_fallback(Some(reason));
                    }
                }
            }
        }
    }

    if std::env::consts::OS != "macos" {
        bail!(
            "xcodebuild XCTest requires macOS (no Package.swift found in {})",
            repo_real.display()
        );
    }

    if args.untrusted_pr {
        xcloom_worker::validate_local_untrusted_pr_inputs(&repo_real, "test", vcfg.as_ref(), &[])?;
    }

    let test_platform = if !args.platform.trim().is_empty() {
        args.platform.parse::<ApplePlatform>()?
    } else {
        ApplePlatform::IosSimulator
    };
    let mut sp_dirs = test_source_packages_dirs(args, &repo_real, vcfg.as_ref());
    let resolved_test_project = resolve_direct_test_project_path(&repo_real, vcfg.as_ref());
    let effective_filters = crate::test_extras_cli::effective_runner_filters(args);
    let effective_filter_specs = crate::test_extras_cli::effective_direct_filter_specs(args);
    let resolve_xcodeproj_spm = |missing_identities: &[String]| -> Result<PathBuf> {
        if !args.json {
            eprintln!(
                "xcloom test (local): resolving {} remote SwiftPM package(s) ({}) for direct test build...",
                missing_identities.len(),
                missing_identities.join(", ")
            );
        }
        let cache_root = xcloom_core::cache_root::cache_root();
        test_direct_helpers::resolve_xcodeproj_remote_spm_for_test(
            &repo_real,
            vcfg.as_ref(),
            &args.scheme,
            args.developer_dir.as_deref(),
            args.work_dir.as_deref(),
            &cache_root,
        )
    };
    let (effective_engine, fallback_reason) = match requested_engine {
        LocalBuildEngine::Direct => {
            if !args.untrusted_pr && xcloom_worker::direct_auto_resolve_spm_enabled() {
                let pf = preflight_direct_macos_test_eligibility_with_specs(
                    &repo_real,
                    vcfg.as_ref(),
                    &args.scheme,
                    test_platform,
                    &sp_dirs,
                    true,
                    Some(&resolved_test_project),
                    &effective_filter_specs,
                    &args.swift_testing_filter_ids,
                    args.developer_dir.as_deref(),
                    persistent_direct_test_cache_dir(args).as_deref(),
                );
                if let DirectAutoPreflight::NeedsRemoteSpmResolve {
                    ref missing_identities,
                    ..
                } = pf
                {
                    let sp_dir =
                        tokio::task::block_in_place(|| resolve_xcodeproj_spm(missing_identities))?;
                    if !sp_dirs.contains(&sp_dir) {
                        sp_dirs.push(sp_dir);
                    }
                }
            }
            (LocalBuildEngine::Direct, None)
        }
        LocalBuildEngine::Xcodebuild => (LocalBuildEngine::Xcodebuild, None),
        LocalBuildEngine::Auto => {
            let mut verdict = preflight_direct_macos_test_eligibility_with_specs(
                &repo_real,
                vcfg.as_ref(),
                &args.scheme,
                test_platform,
                &sp_dirs,
                !args.untrusted_pr,
                Some(&resolved_test_project),
                &effective_filter_specs,
                &args.swift_testing_filter_ids,
                args.developer_dir.as_deref(),
                persistent_direct_test_cache_dir(args).as_deref(),
            );
            if let DirectAutoPreflight::NeedsRemoteSpmResolve {
                ref missing_identities,
                ..
            } = verdict
                && test_direct_helpers::can_auto_resolve_xcodeproj_spm(
                    &repo_real,
                    vcfg.as_ref(),
                    &args.scheme,
                    args.untrusted_pr,
                )
            {
                match tokio::task::block_in_place(|| resolve_xcodeproj_spm(missing_identities)) {
                    Ok(sp_dir) => {
                        if !sp_dirs.contains(&sp_dir) {
                            sp_dirs.push(sp_dir);
                        }
                        verdict = preflight_direct_macos_test_eligibility_with_specs(
                            &repo_real,
                            vcfg.as_ref(),
                            &args.scheme,
                            test_platform,
                            &sp_dirs,
                            true,
                            Some(&resolved_test_project),
                            &effective_filter_specs,
                            &args.swift_testing_filter_ids,
                            args.developer_dir.as_deref(),
                            persistent_direct_test_cache_dir(args).as_deref(),
                        );
                    }
                    Err(err) => {
                        verdict = DirectAutoPreflight::Fallback {
                            reason: format!("remote SwiftPM auto-resolution failed ({err})"),
                        };
                    }
                }
            }
            match verdict {
                DirectAutoPreflight::Eligible { .. } => (LocalBuildEngine::Direct, None),
                DirectAutoPreflight::InvalidInput { kind, reason } => {
                    return Err(xcloom_direct::DirectInvalidInputError::new(kind, reason).into());
                }
                other => {
                    let reason = other.fallback_reason().unwrap_or_default();
                    if !args.json {
                        eprintln!(
                            "xcloom test (local): engine=auto falling back to xcodebuild: {reason}"
                        );
                    }
                    (LocalBuildEngine::Xcodebuild, Some(reason))
                }
            }
        }
    };

    if effective_engine == LocalBuildEngine::Direct {
        match execute_direct_test_suite(
            args,
            &repo_real,
            vcfg.as_ref(),
            test_platform,
            &sp_dirs,
            t0,
        )
        .await
        {
            Ok(rep) => return Ok(rep),
            Err(err) => {
                if requested_engine == LocalBuildEngine::Auto && !args.untrusted_pr {
                    match err.downcast::<DirectTestAutoFallbackError>() {
                        Ok(fb) => {
                            if !args.json {
                                eprintln!(
                                    "xcloom test (local): engine=auto falling back to xcodebuild: {}",
                                    fb.reason
                                );
                            }
                            return test_xcodebuild::execute_xcodebuild_test_pass(
                                args,
                                &repo_real,
                                vcfg.as_ref(),
                                test_platform,
                                &effective_filters,
                                Some(fb.reason),
                                t0,
                            );
                        }
                        Err(other) => return Err(other),
                    }
                }
                return Err(unwrap_direct_test_fallback_err(err));
            }
        }
    }

    test_xcodebuild::execute_xcodebuild_test_pass(
        args,
        &repo_real,
        vcfg.as_ref(),
        test_platform,
        &effective_filters,
        fallback_reason,
        t0,
    )
}

pub fn parse_test_output(
    runner: &str,
    exit_ok: bool,
    raw: &str,
    duration_secs: f64,
    crashes: Vec<SymbolicatedCrashSummary>,
    swift_testing_index: Option<&crate::swift_testing_index::SwiftTestingIndex>,
) -> StructuredTestReport {
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    let mut failures: Vec<TestFailureEntry> = Vec::new();
    let mut ctx = crate::test_extras_cli::RunnerLogContext::new(swift_testing_index);
    // Index of the failure whose message came from the last issue line (for `↳` detail lines).
    let mut detail_target: Option<usize> = None;

    for line in console::logical_lines(raw) {
        let parsed = console::classify(&line);
        if ctx.observe(&parsed) {
            continue;
        }
        if let ConsoleLine::Detail(detail) = parsed {
            if let Some(f) = detail_target.and_then(|i| failures.get_mut(i)) {
                crate::test_extras_cli::append_issue_detail(&mut f.message, detail);
            }
            continue;
        }
        detail_target = None;
        match parsed {
            ConsoleLine::SwiftIssue(issue) if !issue.known => {
                let entry = TestFailureEntry {
                    test_case: ctx.swift_testing_id(&issue.raw_name),
                    file: issue.file,
                    line: issue.line,
                    message: issue.message,
                    label: None,
                };
                let (new, located) = record_swift_failure(&mut failures, entry);
                failed += usize::from(new);
                detail_target = located;
            }
            ConsoleLine::SwiftTest { name, outcome, .. } => match outcome {
                Outcome::Passed | Outcome::ExpectedFailure => passed += 1,
                Outcome::Skipped => skipped += 1,
                Outcome::Failed => {
                    let entry = TestFailureEntry {
                        test_case: ctx.swift_testing_id(&name),
                        file: None,
                        line: None,
                        message: line.clone(),
                        label: None,
                    };
                    failed += usize::from(record_swift_failure(&mut failures, entry).0);
                }
            },
            ConsoleLine::XcTestCase {
                raw_id, outcome, ..
            } => match outcome {
                Outcome::Passed | Outcome::ExpectedFailure => passed += 1,
                Outcome::Skipped => skipped += 1,
                Outcome::Failed => {
                    failed += 1;
                    let tc = crate::test_extras_cli::normalize_test_identifier_with_target(
                        raw_id,
                        ctx.xctest_target(),
                    );
                    if !failures
                        .iter()
                        .any(|f| f.test_case == tc && f.file.is_some())
                    {
                        failures.push(TestFailureEntry {
                            test_case: tc,
                            file: None,
                            line: None,
                            message: line.clone(),
                            label: None,
                        });
                    }
                }
            },
            // A known issue (`withKnownIssue`) does not fail its test.
            ConsoleLine::SwiftIssue(_) => {}
            _ => record_xctest_assertion(&line, ctx.xctest_target(), &mut failures),
        }
    }

    let mut diagnostics = parse_xcode_diagnostics(raw, None, 25);
    if !exit_ok && failures.is_empty() && !diagnostics.iter().any(|d| d.severity == "error") {
        diagnostics.extend(xcloom_worker::runner_failure_diagnostics(raw));
    }
    let (pass_result, swift_testing_ids) = crate::test_extras_cli::parse_test_pass_result_with_meta(
        exit_ok,
        raw,
        duration_secs,
        swift_testing_index,
    );
    let scraped = console::scrape(raw);
    let mut console_only = xcloom_core::test_results::RunResults::empty(
        xcloom_core::test_results::ResultSource::Console,
    );
    if let Some(mismatch) = scraped.stated_mismatch() {
        console_only.inconsistencies.push(mismatch);
    }
    let rec = xcloom_core::test_results::reconcile(None, &console_only, None);
    let mut completeness =
        xcloom_core::test_results::ReportCompleteness::from_reconciliation(&rec, &console_only);
    completeness.expected_failures = scraped.counts().expected_failures;
    let ok = exit_ok && failed == 0 && crashes.is_empty() && !completeness.is_incomplete();
    let executed = passed + failed + skipped;
    StructuredTestReport {
        ok,
        runner: runner.to_string(),
        engine: None,
        engine_fallback_reason: None,
        host_launch: None,
        passed,
        failed,
        skipped,
        flaky: 0,
        executed,
        duration_secs,
        duration_seconds: duration_secs,
        build_seconds: None,
        run_seconds: None,
        cas_hits: None,
        cas_misses: None,
        remote_cas_pulled: None,
        remote_cas_pull_ms: None,
        remote_cas_pushed: None,
        remote_cas_push_ms: None,
        slim_plan: None,
        simulator: None,
        dry_run: false,
        platform: None,
        project: None,
        package: None,
        would_run: Vec::new(),
        selected_filters: Vec::new(),
        affected_tests: None,
        flake_report: None,
        slim_suspect: None,
        failures,
        diagnostics,
        crashes,
        pass_result: Some(pass_result),
        swift_testing_ids,
        cloud_upload: None,
        completeness,
    }
}

/// Record a Swift Testing failure; a located entry replaces a bare one for the same test.
/// Returns whether the test is new to `failures` and the index of the entry when it has a
/// location (the target for `↳` detail lines).
fn record_swift_failure(
    failures: &mut Vec<TestFailureEntry>,
    entry: TestFailureEntry,
) -> (bool, Option<usize>) {
    match failures.iter().position(|f| f.test_case == entry.test_case) {
        Some(i) if failures[i].file.is_none() && entry.file.is_some() => {
            failures[i] = entry;
            (false, Some(i))
        }
        Some(_) => (false, None),
        None => {
            let located = entry.file.is_some();
            failures.push(entry);
            (true, located.then(|| failures.len() - 1))
        }
    }
}

/// Attach an XCTest assertion line (`<file>:<line>: error: -[Mod.Class method] : <message>`)
/// to its test's failure entry.
fn record_xctest_assertion(line: &str, target: Option<&str>, failures: &mut Vec<TestFailureEntry>) {
    let assertion = line.contains(": error: -[")
        || line.contains("XCTAssert")
        || line.contains("Expectation failed");
    // `XCTExpectFailure` prints the failure it expected as `Expected failure in -[...]`.
    if !assertion || line.contains(": Expected failure in -[") {
        return;
    }
    let parts: Vec<&str> = line.splitn(4, ':').collect();
    if parts.len() != 4 {
        return;
    }
    let Ok(ln) = parts[1].trim().parse::<u32>() else {
        return;
    };
    let msg_raw = parts[3].trim();
    let tc = msg_raw
        .find("-[")
        .and_then(|idx| msg_raw[idx..].split(']').next())
        .map(|s| {
            crate::test_extras_cli::normalize_test_identifier_with_target(&format!("{s}]"), target)
        })
        .unwrap_or_else(|| "assertion".into());
    if let Some(existing) = failures
        .iter_mut()
        .find(|f| f.test_case == tc && f.file.is_none())
    {
        existing.file = Some(parts[0].to_string());
        existing.line = Some(ln);
        existing.message = msg_raw.to_string();
    } else {
        failures.push(TestFailureEntry {
            test_case: tc,
            file: Some(parts[0].to_string()),
            line: Some(ln),
            message: msg_raw.to_string(),
            label: None,
        });
    }
}

pub async fn run_test_cmd(args: &TestArgs) -> Result<()> {
    let rep = execute_test_suite(args).await?;
    if args.json {
        crate::emit_json_line(serde_json::to_string_pretty(&rep.to_json_document()?)?);
    } else {
        print!(
            "{}",
            crate::test_extras_cli::render_test_human_report(args, &rep)
        );
        eprint!(
            "{}",
            xcloom_worker::format_compiler_warnings_human(&rep.diagnostics, 20)
        );
    }
    if !rep.ok {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_test_auto_fallback_classifier_distinguishes_unsupported_from_compile_errors() {
        // 1. Typed `DirectUnsupportedError::prefixed` (including wrapped in `.context(...)`)
        //    routes cleanly to auto-fallback with the stripped reason.
        let unsup = anyhow::Error::new(xcloom_direct::DirectUnsupportedError::prefixed(
            "SwiftPM binary target 'SecretSDK' has no .xcframework",
        ))
        .context("building SwiftPM dependencies");
        assert_eq!(
            direct_test_auto_fallback_reason(&unsup).as_deref(),
            Some("SwiftPM binary target 'SecretSDK' has no .xcframework")
        );

        // 2. Real `resolve_xcframework_slice` missing-slice error produced from an on-disk
        //    macOS-only `.xcframework` fixture carries typed `DirectUnsupportedError`.
        let td = tempfile::tempdir().unwrap();
        let xcf = td.path().join("Sparkle.xcframework");
        std::fs::create_dir_all(xcf.join("macos-arm64/Sparkle.framework")).unwrap();
        std::fs::write(
            xcf.join("macos-arm64/Sparkle.framework/Sparkle"),
            b"\xCF\xFA\xED\xFE",
        )
        .unwrap();
        std::fs::write(
            xcf.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AvailableLibraries</key>
  <array><dict>
    <key>BinaryPath</key><string>Sparkle.framework/Sparkle</string>
    <key>LibraryIdentifier</key><string>macos-arm64</string>
    <key>LibraryPath</key><string>Sparkle.framework</string>
    <key>SupportedArchitectures</key><array><string>arm64</string></array>
    <key>SupportedPlatform</key><string>macos</string>
  </dict></array>
</dict></plist>"#,
        )
        .unwrap();
        let missing_slice =
            xcloom_direct::resolve_xcframework_slice(&xcf, ApplePlatform::IosSimulator, "arm64")
                .expect_err("macOS-only Sparkle.xcframework must fail on ios-simulator")
                .context("resolving target xcframeworks");
        let slice_reason = direct_test_auto_fallback_reason(&missing_slice)
            .expect("real missing xcframework slice error must produce an auto-fallback reason");
        assert!(slice_reason.contains("no compatible slice"));
        assert!(slice_reason.contains("Sparkle.xcframework"));

        // 3. Regular compiler errors MUST NEVER trigger xcodebuild fallback, even if Swift/Clang
        //    diagnostics echo the `XCLOOM-DIRECT-UNSUPPORTED:` or `no compatible slice in '`
        //    substrings (e.g. from user `#error(...)` or string literals).
        let compile_err =
            anyhow::anyhow!("swiftc (AppTests) failed (exit 1): error: cannot find 'foo' in scope");
        assert!(
            direct_test_auto_fallback_reason(&compile_err).is_none(),
            "regular compiler errors must never trigger xcodebuild fallback"
        );
        let spoofed_unsup = anyhow::anyhow!(
            "swiftc (AppTests) failed (exit 1): Tests.swift:4:1: error: XCLOOM-DIRECT-UNSUPPORTED: user #error"
        );
        assert!(
            direct_test_auto_fallback_reason(&spoofed_unsup).is_none(),
            "untyped compile diagnostic containing XCLOOM-DIRECT-UNSUPPORTED text must not trigger fallback"
        );
        let spoofed_slice = anyhow::anyhow!(
            "swiftc (AppTests) failed (exit 1): Tests.swift:9:1: error: no compatible slice in 'Foo.xcframework'"
        );
        assert!(
            direct_test_auto_fallback_reason(&spoofed_slice).is_none(),
            "untyped compile diagnostic containing 'no compatible slice' text must not trigger fallback"
        );

        let wrapped = anyhow::Error::new(DirectTestAutoFallbackError {
            reason: slice_reason,
            source: missing_slice,
        });
        let unwrapped = unwrap_direct_test_fallback_err(wrapped);
        assert!(format!("{unwrapped:#}").contains("no compatible slice"));
    }

    #[test]
    fn structured_test_report_serializes_host_launch_only_when_present() {
        let console = "Test Suite 'DemoTests.xctest' started at direct.\n\
Test Case '-[DemoTests.SmokeTests testOk]' passed (0.001 seconds).\n\
\t Executed 1 test, with 0 failures (0 unexpected) in 0.001 (0.001) seconds\n\
Test Suite 'DemoTests.xctest' passed at direct.\n";
        let mut suite_run = crate::test_extras_cli::DirectSuiteRun {
            all_ok: true,
            console: console.to_string(),
            diagnostics: Vec::new(),
            event_streams: Vec::new(),
            swift_testing_without_stream: false,
            host_launch: None,
        };
        let mut rep = parse_test_output(
            "direct",
            suite_run.all_ok,
            &suite_run.console,
            0.5,
            Vec::new(),
            None,
        );
        test_reporting::apply_direct_results(&mut rep, &suite_run, Default::default());
        let without = serde_json::to_value(&rep).unwrap();
        assert!(
            without.get("host_launch").is_none(),
            "host_launch must be omitted for non-hosted direct runs: {without}"
        );
        assert_eq!(without.get("passed").and_then(|v| v.as_u64()), Some(1));

        suite_run.host_launch = Some("launch".to_string());
        test_reporting::apply_direct_results(&mut rep, &suite_run, Default::default());
        let with = serde_json::to_value(&rep).unwrap();
        assert_eq!(
            with.get("host_launch").and_then(|v| v.as_str()),
            Some("launch"),
            "apply_direct_results must propagate host_launch=\"launch\" for hosted runs: {with}"
        );
    }
}
