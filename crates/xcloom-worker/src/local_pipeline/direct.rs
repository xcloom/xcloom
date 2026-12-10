//! Native macOS Direct Build Engine branch of `run_local_pipeline`.

use super::cas_push_overlap::{
    DeferredCasPush, PendingCasPush, CAS_PUSH_MODE_OVERLAPPED, CAS_PUSH_MODE_SYNC,
};
use super::report::{
    assemble_direct_archive_report, assemble_direct_build_report, attach_direct_pipeline_timings,
    build_direct_cache_explain, build_direct_cache_setup_and_report, DirectArchiveReportInput,
    DirectBuildReportInput, DirectPipelineWallInput,
};
use super::stage_hooks::CasOutboxRequest;
use super::*;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};
use xcloom_cas::{
    DirectCasManifestEntry, DirectCasPushRequest, DirectCasScopePlan, DirectCasSyncStats,
    DirectRemoteCasClient, SpmAttributionContext,
};
use xcloom_core::build_num::next_monotonic_build_number;
use xcloom_core::config::{home_dir, ApplePlatform, ExportMethod, XCLoomRepoConfig};
use xcloom_direct::{build_macos_direct, MacosDirectBuildOptions};
use xcloom_pack::{
    assemble_and_stamp_archive_from_products, pack_ipa_from_archive, AssembleArchiveOptions,
    PackIpaOptions,
};
use xcloom_sign::SigningMaterial;

/// Wire explicit `hot_ready` and `source_tags` onto [`MacosDirectBuildOptions`], keeping
/// `direct_opts.hot_ready` bound strictly to `opts.hot_ready` rather than `build_variant.hot_ready`
/// (which also reflects `OTHER_SWIFT_FLAGS=-enable-implicit-dynamic` solely for variant work-dir
/// isolation).
pub(super) fn apply_worker_hot_ready_direct_options(
    opts: &LocalBuildOptions,
    build_variant: &xcloom_direct::BuildVariant,
    direct_opts: &mut MacosDirectBuildOptions,
) {
    direct_opts.hot_ready = opts.hot_ready;
    direct_opts.source_tags = build_variant.source_tags;
}

/// Map [`LocalBuildOptions`] two-layer fields onto [`MacosDirectBuildOptions`], gating
/// `no_runtime` on `DevLayout::TwoLayer` so default `SingleBinary` builds (e.g. `preview` vs
/// `preview --persist`) keep identical direct-build receipt keys.
pub fn apply_local_two_layer_direct_options(
    opts: &LocalBuildOptions,
    direct_opts: &mut MacosDirectBuildOptions,
) {
    let dev_layout = opts.effective_build_variant().dev_layout;
    direct_opts.dev_layout = dev_layout;
    direct_opts.no_runtime = opts.no_runtime && dev_layout == xcloom_direct::DevLayout::TwoLayer;
}

/// Measured pre-staged snapshot hydration stats passed into Direct Engine (see `stage_hooks`).
#[derive(Debug, Clone, Default)]
pub struct DirectStageHydrationSummary {
    pub stage_hydrate_ms: u64,
    pub stage_cas_hits: usize,
    pub stage_spm_hit: bool,
    pub cas_complete: bool,
    pub hydrated_cas_keys: BTreeSet<(String, String)>,
    pub missing_cas_keys: Vec<(String, String)>,
}

/// Attach the build's `perf_audit` record: the engine's `pcm` and `swift` sections plus, when a
/// remote CAS or host outbox was in use, this run's measured `cas` timings from `out`.
pub(super) fn attach_direct_perf_audit(
    out: &mut Value,
    res: &xcloom_direct::MacosDirectBuildResult,
    cas_synced: bool,
) {
    let mut audit = res.perf_audit.clone();
    if cas_synced {
        audit.cas = Some(xcloom_direct::perf_audit::PerfAuditCas {
            pull_ms: out["remote_cas_pull_ms"].as_u64(),
            push_mode: out["cas_push_mode"].as_str().map(String::from),
            push_ms: out["remote_cas_push_ms"].as_u64(),
        });
    }
    audit.finalize();
    out["perf_audit"] = serde_json::to_value(&audit).unwrap_or(Value::Null);
}

pub(super) fn attach_host_stage_and_outbox_fields(
    out: &mut Value,
    stage_summary: Option<&DirectStageHydrationSummary>,
    cas_push_mode: Option<&str>,
    host_outbox_staged: Option<usize>,
    host_outbox_ms: Option<u64>,
) {
    if let Some(ss) = stage_summary {
        out["stage_hydrate_ms"] = json!(ss.stage_hydrate_ms);
        out["stage_cas_hits"] = json!(ss.stage_cas_hits);
        out["stage_spm_hit"] = json!(ss.stage_spm_hit);
    }
    if let Some(mode) = cas_push_mode {
        out["cas_push_mode"] = json!(mode);
    }
    if let Some(staged) = host_outbox_staged {
        out["host_outbox_staged"] = json!(staged);
    }
    if let Some(ms) = host_outbox_ms {
        out["host_outbox_ms"] = json!(ms);
    }
}

pub struct LocalDirectBranchCtx<'a> {
    pub opts: &'a LocalBuildOptions,
    pub repo_real: &'a Path,
    pub repo_id: &'a str,
    pub cache_base: &'a Path,
    pub dd_dir: &'a Path,
    pub work_dir: &'a Path,
    pub vcfg_init: Option<&'a XCLoomRepoConfig>,
    pub platform_early: ApplePlatform,
    pub cfg_early: &'a str,
    pub resolved_package_path: Option<PathBuf>,
    pub xcode_build: String,
    pub developer_dir: Option<PathBuf>,
    pub project_path: PathBuf,
    pub container_args: Vec<String>,
    pub usable_dd_source_packages: Option<PathBuf>,
    pub spm_verified_for_publish: bool,
    pub spm_published_early: bool,
    pub scheme_pre_actions_ran: bool,
    pub prewarmed_cas_prefetch: Option<remote_spm_cache::PrewarmedDirectCasPrefetch>,
    pub stage_hydration_summary: Option<DirectStageHydrationSummary>,
    /// When set, a `build` leaves its remote CAS push running in this slot instead of waiting
    /// for it, and reports `cas_push_mode = "overlapped"` (see `cas_push_overlap`).
    pub deferred_cas_push: Option<&'a DeferredCasPush>,
    pub t_start: Instant,
}

/// Wait for the post-build remote CAS push; a failed push becomes a build warning.
/// Returns `(stats, wait_ms)` where `wait_ms` is the non-overlapped caller wait duration.
async fn wait_for_cas_push(
    push: PendingCasPush,
    warnings: &mut Vec<String>,
) -> (DirectCasSyncStats, u64) {
    let settled = push.settle().await;
    if let Some(warn_msg) = settled.warning {
        eprintln!("{warn_msg}");
        warnings.push(warn_msg);
    }
    (settled.stats, settled.wait_ms)
}

/// Whether a build with `security` is allowed to read/write shared `<cache_base>/cache-explain/`
/// ledgers.
pub(crate) fn should_persist_cache_explain_ledger(
    security: crate::JobSecurityCapabilities,
) -> bool {
    !security.untrusted_source()
}

struct DirectExplainBlockingInput<'a> {
    cache_base: &'a Path,
    worktree: &'a Path,
    breakdowns: &'a [xcloom_direct::direct_macos::ActionKeyBreakdown],
    total_misses: u64,
    truncated_count: u64,
    ledger_access: crate::cache_explain::DirectLedgerAccess,
}

/// Offload blocking Direct action ledger locking, reads, and synced writes onto Tokio's blocking
/// pool so async runtime worker threads never block on filesystem I/O.
async fn enrich_direct_cache_explain_blocking(
    inp: DirectExplainBlockingInput<'_>,
    mut cache_report: Value,
    mut cache_explain: Option<Value>,
) -> (Value, Option<Value>) {
    if inp.breakdowns.is_empty() && inp.truncated_count == 0 {
        return (cache_report, cache_explain);
    }
    let cache_base = inp.cache_base.to_path_buf();
    let worktree = inp.worktree.to_path_buf();
    let breakdowns = inp.breakdowns.to_vec();
    let total_misses = inp.total_misses;
    let truncated_count = inp.truncated_count;
    let ledger_access = inp.ledger_access;
    let fallback_report = cache_report.clone();
    let fallback_explain = cache_explain.clone();
    tokio::task::spawn_blocking(move || {
        crate::cache_explain::enrich_direct_cache_report_and_explain_with_input(
            &crate::cache_explain::DirectCacheExplainInput {
                cache_base: &cache_base,
                worktree: &worktree,
                breakdowns: &breakdowns,
                total_misses,
                truncated_count,
                ledger_access,
            },
            &mut cache_report,
            cache_explain.as_mut(),
        );
        (cache_report, cache_explain)
    })
    .await
    .unwrap_or((fallback_report, fallback_explain))
}

/// Infer the default scheme for a local Direct Engine build when `--scheme` and `.xcloom.json`
/// omit it. Prefers shared `xcshareddata/xcschemes/*.xcscheme` definitions (for both `.xcworkspace`
/// and `.xcodeproj`) ahead of falling back to the `.xcodeproj` stem or target name.
pub(crate) fn infer_default_direct_scheme(
    repo_real: &Path,
    project_path: &Path,
    container_args: &[String],
) -> Option<String> {
    infer_default_direct_scheme_for_platform(repo_real, project_path, container_args, None)
}

pub(crate) fn infer_default_direct_scheme_for_platform(
    repo_real: &Path,
    project_path: &Path,
    container_args: &[String],
    platform: Option<ApplePlatform>,
) -> Option<String> {
    let eff_container_args: Vec<String> = if container_args.len() >= 2 {
        container_args.to_vec()
    } else {
        let container_path =
            if project_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                project_path.parent().unwrap_or(project_path)
            } else {
                project_path
            };
        let ext = container_path.extension().and_then(|s| s.to_str());
        let flag = match ext {
            Some("xcworkspace") => "-workspace",
            Some("xcodeproj") => "-project",
            _ => return None,
        };
        let rel = container_path
            .strip_prefix(repo_real)
            .unwrap_or(container_path)
            .to_string_lossy()
            .into_owned();
        vec![flag.to_string(), rel]
    };

    crate::scheme_discovery::discover_best_app_scheme_in_container(
        repo_real,
        &eff_container_args,
        platform,
    )
}

fn read_explicit_upload_symbols_from_json(path: &Path) -> Option<bool> {
    let raw = fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    val.get("export")
        .and_then(|e| e.get("upload_symbols"))
        .and_then(Value::as_bool)
}

/// Resolve `upload_symbols` for local `archive`/`testflight`/`build` runs:
/// - Honors an explicit CLI/caller override (`Some(false)` for `--no-upload-symbols`, `Some(true)`
///   for explicit opt-in) ahead of `.xcloom.json` and mode defaults.
/// - Otherwise honors an explicit `"export": { "upload_symbols": true|false }` in `.xcloom.json`
///   (or trusted `fallback_config_path` under `--untrusted-pr`).
/// - Otherwise honors `vcfg.export.upload_symbols == true`.
/// - Otherwise defaults to `true` for `archive` / `testflight`, and `false` for other modes.
pub(crate) fn resolve_local_upload_symbols(
    explicit_override: Option<bool>,
    repo_dir: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
    fallback_config_path: Option<&Path>,
    mode: &str,
) -> bool {
    if let Some(explicit) = explicit_override {
        return explicit;
    }
    let explicit_from_file = if untrusted_pr {
        fallback_config_path
            .filter(|p| p.is_file())
            .and_then(read_explicit_upload_symbols_from_json)
    } else {
        let primary = repo_dir.join(".xcloom.json");
        let legacy = repo_dir.join(".velox.json");
        if primary.is_file() {
            read_explicit_upload_symbols_from_json(&primary)
        } else if legacy.is_file() {
            read_explicit_upload_symbols_from_json(&legacy)
        } else {
            fallback_config_path
                .filter(|p| p.is_file())
                .and_then(read_explicit_upload_symbols_from_json)
        }
    };
    if let Some(explicit) = explicit_from_file {
        return explicit;
    }
    if vcfg.is_some_and(|c| c.export.upload_symbols) {
        return true;
    }
    mode == "archive" || mode == "testflight"
}

/// Determine the ordered list of `ProfileChannel`s to probe in the local provisioning cache for
/// a given build `mode`, `export_method`, and whether an `.ipa` is being exported.
pub(crate) fn direct_signing_channel_probe_order(
    mode: &str,
    export_method: ExportMethod,
    has_out_ipa: bool,
) -> Vec<xcloom_sign::profile::ProfileChannel> {
    use xcloom_sign::profile::ProfileChannel;
    if mode == "build" {
        return vec![ProfileChannel::Development];
    }
    if mode == "testflight" {
        return vec![ProfileChannel::AppStore];
    }
    let primary = ProfileChannel::from_export_method(export_method);
    if has_out_ipa {
        return vec![primary];
    }
    match primary {
        ProfileChannel::AppStore => vec![
            ProfileChannel::AppStore,
            ProfileChannel::AdHoc,
            ProfileChannel::Development,
        ],
        ProfileChannel::AdHoc => vec![ProfileChannel::AdHoc, ProfileChannel::Development],
        ProfileChannel::Development => vec![ProfileChannel::Development],
        ProfileChannel::Enterprise => vec![ProfileChannel::Enterprise],
    }
}

/// Resolve script-phase environment variables (`NODE_BINARY`, `FLUTTER_ROOT`, `JAVA_HOME`,
/// `POD_BINARY`, `PUB_CACHE`, `LANG`, `LC_ALL`, `PATH`, `.xcloom.json` `build_env`, and
/// `XCLOOM_BUILD_ENV_PASS`) for Direct Engine `PBXShellScriptBuildPhase` execution.
pub(crate) fn resolve_direct_script_env(
    repo_real: &Path,
    vcfg_init: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
) -> (BTreeMap<String, String>, Vec<String>) {
    let mut direct_script_env: BTreeMap<String, String> = BTreeMap::new();
    let mut framework_env_warnings: Vec<String> = Vec::new();
    if untrusted_pr {
        return (direct_script_env, framework_env_warnings);
    }
    let policy = worktree_cache::CachePolicy::from_process_env();
    let (mut resolved_env, _) = worktree_cache::stable_build_env(std::env::vars(), &policy);
    resolved_env.insert(
        "PATH".into(),
        "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin".into(),
    );
    let user_explicit_keys = collect_user_explicit_env_keys(&policy, vcfg_init);
    if let Some(cfg) = vcfg_init {
        for (k, v) in &cfg.build_env {
            resolved_env.insert(k.clone(), v.clone());
        }
    }
    if let Some(fw_res) = apply_framework_env(repo_real, &mut resolved_env, &user_explicit_keys) {
        framework_env_warnings = collect_framework_env_warnings(&fw_res);
        for k in FRAMEWORK_TOOL_OVERRIDE_KEYS
            .into_iter()
            .chain(FRAMEWORK_LOCALE_KEYS)
        {
            if let Some(v) = resolved_env.get(k) {
                direct_script_env.insert(k.to_string(), v.clone());
            }
        }
        if let Some(path_val) = resolved_env.get("PATH") {
            direct_script_env.insert("PATH".to_string(), path_val.clone());
        }
    }
    if let Some(cfg) = vcfg_init {
        for (k, v) in &cfg.build_env {
            direct_script_env.insert(k.clone(), v.clone());
        }
    }
    for pass_key in &policy.env_pass {
        if let Some(v) = resolved_env.get(pass_key) {
            direct_script_env.insert(pass_key.clone(), v.clone());
        }
    }
    (direct_script_env, framework_env_warnings)
}

pub(crate) fn resolve_effective_direct_remote_cas_config(
    opts: &LocalBuildOptions,
    repo_real: &Path,
) -> Option<xcloom_cas::DirectRemoteCasConfig> {
    if opts.remote_cas_disabled {
        None
    } else if let Some(mut override_cfg) = opts.remote_cas_config_override.clone() {
        // Remote cluster workers construct `remote_cas_config_override` from the control plane's
        // authoritative `direct_cas_read_only` policy; preserve its `read_only` value unless the
        // caller also set `opts.remote_cas_read_only = true`.
        if opts.remote_cas_read_only {
            override_cfg.read_only = true;
        }
        Some(override_cfg)
    } else {
        resolve_direct_remote_cas_config(
            opts.remote_cas_url.as_deref(),
            opts.remote_cas_token.as_deref(),
            opts.remote_cas_read_only,
            opts.security().untrusted_source(),
            repo_real,
            opts.fallback_config_path.as_deref(),
        )
    }
}

pub(crate) fn should_push_direct_remote_cas(
    opts: &LocalBuildOptions,
    client_read_only: bool,
) -> bool {
    // Hard security invariant: a read-only-cache build never pushes, whatever its client
    // config says; a writable build pushes iff its client is writable.
    !opts.security().read_only_cache && !client_read_only
}

pub fn should_stage_direct_host_outbox(
    opts: &LocalBuildOptions,
    remote_cas_client_read_only: Option<bool>,
) -> bool {
    match remote_cas_client_read_only {
        Some(ro) => should_push_direct_remote_cas(opts, ro || opts.remote_cas_read_only),
        None => !opts.security().read_only_cache && !opts.remote_cas_read_only,
    }
}

/// The Direct-CAS copies a finished build makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostBuildCasCopies {
    pub network_push: bool,
    pub outbox: bool,
}

/// Which copies run after a build. A staging outbox only adds a local copy: a build that may
/// push over the network still does when it also stages to an outbox, and a read-only-cache
/// build makes neither.
pub fn post_build_cas_copies(
    opts: &LocalBuildOptions,
    remote_client_read_only: Option<bool>,
    scope_plan_ready: bool,
    has_outbox: bool,
) -> PostBuildCasCopies {
    PostBuildCasCopies {
        network_push: scope_plan_ready
            && remote_client_read_only.is_some_and(|ro| should_push_direct_remote_cas(opts, ro)),
        outbox: has_outbox && should_stage_direct_host_outbox(opts, remote_client_read_only),
    }
}

pub async fn run_local_direct_branch(ctx: LocalDirectBranchCtx<'_>) -> Result<Value> {
    let LocalDirectBranchCtx {
        opts,
        repo_real,
        repo_id,
        cache_base,
        dd_dir,
        work_dir,
        vcfg_init,
        platform_early,
        cfg_early,
        resolved_package_path,
        xcode_build,
        developer_dir,
        project_path,
        container_args,
        usable_dd_source_packages,
        spm_verified_for_publish,
        spm_published_early,
        scheme_pre_actions_ran,
        prewarmed_cas_prefetch,
        stage_hydration_summary,
        deferred_cas_push,
        t_start,
    } = ctx;
    let cfg_early = cfg_early.to_string();

    if opts.mode != "build" && opts.mode != "archive" {
        bail!(
            "XCLOOM-DIRECT-UNSUPPORTED: `--engine direct` currently supports `xcloom build --local` and `xcloom archive --local` (requested mode '{}'; refusing to fall back silently to xcodebuild)",
            opts.mode
        );
    }
    let is_archive_mode = opts.mode == "archive";
    let has_explicit_signing_creds =
        opts.p12_path.is_some() || (opts.cert_path.is_some() && opts.key_path.is_some());
    let direct_signing_material = if let Some(ref p12_p) = opts.p12_path {
        SigningMaterial::from_p12_file(p12_p, &opts.p12_password, opts.cert_chain_path.as_deref())?
    } else if let (Some(cert_p), Some(key_p)) = (&opts.cert_path, &opts.key_path) {
        SigningMaterial::from_files(cert_p, key_p, opts.cert_chain_path.as_deref())?
    } else if opts.cert_path.is_some() || opts.key_path.is_some() {
        bail!("XCLOOM-DIRECT-SIGNING: `--cert` and `--key` must both be provided together");
    } else {
        SigningMaterial::AdHoc
    };

    // Enforce confinement on any explicit `-workspace`/`-project` override (container path and
    // `DEVELOPER_DIR` were already resolved ONCE in `select_local_engine_with_spm_preflight`).
    let comp_mode_env = std::env::var("XCLOOM_COMPILATION_MODE").ok();
    let mut extra_settings: BTreeMap<String, String> =
        options::resolve_repo_swift_compiler_settings(vcfg_init, comp_mode_env.as_deref());
    if let Some(cfg) = &vcfg_init {
        for (k, v) in &cfg.build_settings {
            extra_settings.insert(k.clone(), v.clone());
        }
        if !is_archive_mode {
            for (k, v) in &cfg.build_only_settings {
                extra_settings.insert(k.clone(), v.clone());
            }
        } else {
            for (k, v) in &cfg.version_placeholders {
                extra_settings.insert(k.clone(), v.clone());
            }
        }
    }
    let mut arg_idx = 0usize;
    while arg_idx < opts.extra_xcode_args.len() {
        let arg = opts.extra_xcode_args[arg_idx].as_str();
        if (arg == "-workspace" || arg == "-project") && arg_idx + 1 < opts.extra_xcode_args.len() {
            let raw_c = opts.extra_xcode_args[arg_idx + 1].trim();
            if !raw_c.is_empty() {
                let cand = if Path::new(raw_c).is_absolute() {
                    PathBuf::from(raw_c)
                } else {
                    repo_real.join(raw_c)
                };
                xcloom_direct::ensure_path_confined_to_source_root(
                    &cand,
                    repo_real,
                    &format!("{arg} override"),
                )?;
            }
            arg_idx += 2;
            continue;
        }
        if let Some((k, v)) = arg.split_once('=')
            && k != "DEVELOPER_DIR"
        {
            extra_settings.insert(k.trim().to_string(), v.trim().to_string());
        }
        arg_idx += 1;
    }
    let dev_dir_opt = developer_dir;
    let scheme_opt = if !opts.scheme.trim().is_empty() {
        validate_scheme_name(&opts.scheme)?;
        Some(opts.scheme.trim().to_string())
    } else if let Some(s) = vcfg_init
        .as_ref()
        .map(|c| c.scheme.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        validate_scheme_name(&s)?;
        Some(s)
    } else {
        let inferred = infer_default_direct_scheme_for_platform(
            repo_real,
            &project_path,
            &container_args,
            Some(platform_early),
        );
        if let Some(ref s) = inferred {
            validate_scheme_name(s)?;
        }
        inferred
    };
    let team_id_eff = if !opts.team_id.is_empty() {
        opts.team_id.clone()
    } else if let Some(cert_team) = direct_signing_material.certificate_team_id() {
        cert_team
    } else if let Some(cfg) = &vcfg_init {
        cfg.team_id.clone()
    } else {
        String::new()
    };
    let direct_cas_dir = if opts.security().read_only_cache {
        cache_base.join("untrusted").join("direct-cas")
    } else {
        cache_base.join("direct-cas")
    };
    let build_variant = opts.effective_build_variant();
    let direct_work_dir = xcloom_direct::direct_build_work_dir(dd_dir, &build_variant);
    let remote_cas_cfg = resolve_effective_direct_remote_cas_config(opts, repo_real);
    let requested_auto_remote_cas = !opts.remote_cas_disabled
        && opts.remote_cas_config_override.is_none()
        && (opts
            .remote_cas_url
            .as_deref()
            .is_some_and(options::is_auto_remote_cas_sentinel)
            || std::env::var("XCLOOM_REMOTE_CAS_URL")
                .ok()
                .as_deref()
                .is_some_and(options::is_auto_remote_cas_sentinel));
    if requested_auto_remote_cas && remote_cas_cfg.is_none() {
        return Err(xcloom_core::config::LoginRequired::new(
            "`--remote-cas auto` requires XCLoom Cloud credentials (run `xcloom login` or set XCLOOM_CLOUD_URL + XCLOOM_TOKEN)",
        )
        .into());
    }

    if opts.dry_run {
        return Ok(json!({
            "build_id": "local_direct_dry_run",
            "status": "dry_run",
            "engine": "direct",
            "engine_requested": opts.engine.as_str(),
            "engine_fallback_reason": Value::Null,
            "mode": opts.mode,
            "scheme": scheme_opt.unwrap_or_default(),
            "configuration": cfg_early,
            "platform": platform_early.as_str(),
            "project": project_path,
            "cache_dir": direct_cas_dir,
            "work_dir": direct_work_dir,
            "variant_id": build_variant.id().as_str(),
            "remote_cas": remote_cas_cfg.as_ref().map(|c| c.base_url.as_str()),
            "remote_cas_read_only": remote_cas_cfg.as_ref().map(|c| c.read_only).unwrap_or(false),
            "external_changes": [
                if is_archive_mode {
                    "compile Release directly with Xcode toolchain, generate parallel dSYMs, assemble .xcarchive (no xcodebuild)"
                } else {
                    "compile and link directly with Xcode toolchain (no xcodebuild)"
                }
            ],
        }));
    }

    // Remote compile-only `mode == "build"` invocations (configured via `remote_cas_config_override`
    // or explicit `adhoc_inspect`) compile/ad-hoc-sign physical `ios`/`watchos` targets without
    // requiring host Keychain/provisioning credentials, while local CLI builds and all `archive`
    // builds keep strict fail-closed `XCLOOM-DIRECT-SIGNING` enforcement.
    let effective_adhoc_inspect =
        opts.adhoc_inspect || (!is_archive_mode && opts.remote_cas_config_override.is_some());

    if matches!(platform_early, ApplePlatform::Ios | ApplePlatform::WatchOs)
        && !has_explicit_signing_creds
        && !effective_adhoc_inspect
    {
        let prov_cache =
            xcloom_asc::resolve_provisioning_cache_dir(Some(&cache_base.join("provisioning")))
                .unwrap_or_else(|| cache_base.join("provisioning"));
        let has_parseable_project = match xcloom_direct::detect_project_kind(
            &project_path,
            xcloom_direct::LinuxProjectKind::Auto,
        ) {
            Ok((xcloom_direct::LinuxProjectKind::XcWorkspace, p)) => {
                p.join("contents.xcworkspacedata").is_file()
            }
            Ok((xcloom_direct::LinuxProjectKind::XcodeProj, p)) => {
                p.is_file() || p.join("project.pbxproj").is_file()
            }
            Ok(_) => true,
            Err(_) => false,
        };
        if opts.security().untrusted_source() || (!prov_cache.is_dir() && !has_parseable_project) {
            if !opts.security().untrusted_source() {
                let hint_ch = if is_archive_mode {
                    Some(xcloom_asc::IdentityChannel::Distribution)
                } else {
                    Some(xcloom_asc::IdentityChannel::Development)
                };
                let hint_target = xcloom_asc::KeychainHintTarget {
                    platform: Some(platform_early),
                    simulator_alternative: !is_archive_mode && platform_early == ApplePlatform::Ios,
                };
                if let Some(kc_err) = xcloom_asc::check_unimported_keychain_identity_error_for(
                    (!team_id_eff.is_empty()).then_some(team_id_eff.as_str()),
                    hint_ch,
                    Some(&prov_cache),
                    None,
                    &hint_target,
                ) {
                    return Err(kc_err.into());
                }
            }
            bail!(
                "XCLOOM-DIRECT-SIGNING: `--engine direct` for physical {} requires cached signing credentials in `{}`, `--p12 <file>`, `--cert <file> --key <file>`, or `--adhoc-inspect`",
                platform_early.as_str(),
                prov_cache.display()
            );
        }
    }

    let archive_build_num = if is_archive_mode {
        let explicit_bn = opts
            .build_number
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let bn = explicit_bn.unwrap_or_else(|| {
            if opts.cache_dir_override.is_some() || cfg!(test) {
                Utc::now().format("%Y%m%d%H%M").to_string()
            } else {
                let scope_key =
                    format!("local-{repo_id}-{}", scheme_opt.as_deref().unwrap_or("app"));
                next_monotonic_build_number(&scope_key, None)
            }
        });
        extra_settings.insert("CURRENT_PROJECT_VERSION".into(), bn.clone());
        extra_settings.insert("ENABLE_DEBUG_DYLIB".into(), "NO".into());
        Some(bn)
    } else {
        None
    };

    if is_archive_mode && let Some(ref ao) = opts.archive_out {
        xcloom_pack::prepare_archive_out_dir(ao, opts.overwrite)?;
    }

    let t_senv = Instant::now();
    let (direct_script_env, framework_env_warnings) =
        resolve_direct_script_env(repo_real, vcfg_init, opts.security().lock_hooks_and_plugins);
    let script_env_ms = t_senv.elapsed().as_millis();
    if !opts.quiet {
        for warning in &framework_env_warnings {
            eprintln!("xcloom (local): warning: {warning}");
        }
    }

    let mut direct_opts =
        MacosDirectBuildOptions::new(project_path, direct_work_dir, &direct_cas_dir);
    direct_opts.cancel = opts.cancel.clone();
    direct_opts.progress = opts.direct_progress.clone();
    direct_opts.script_env = direct_script_env;
    direct_opts.workspace_confine_root = Some(if opts.hosted_ephemeral_vm {
        repo_real.to_path_buf()
    } else {
        xcloom_direct::resolve_trusted_project_confine_root(
            repo_real,
            &direct_opts.project_path,
            vcfg_init,
            opts.security().untrusted_source(),
        )
    });
    if !opts.security().read_only_cache
        && !opts.hosted_ephemeral_vm
        && opts.cache_dir_override.is_none()
    {
        direct_opts.global_cache_dir = crate::worktree_cache::global_direct_cas_dir();
    }
    direct_opts.platform = platform_early;
    direct_opts.scheme_or_target = scheme_opt.clone();
    direct_opts.configuration = cfg_early.clone();
    direct_opts.developer_dir = dev_dir_opt;
    direct_opts.allow_untrusted_plugins = !opts.security().lock_hooks_and_plugins;
    direct_opts.allow_run_scripts = !opts.security().lock_hooks_and_plugins;
    direct_opts.team_id = team_id_eff.clone();
    direct_opts.signing_material = direct_signing_material.clone();
    direct_opts.profile_path = opts.explicit_profile.clone();
    direct_opts.extension_profile_paths = opts.extension_profiles.clone();
    direct_opts.profile_search_dirs = opts.profile_search_dirs.clone();
    if !opts.security().untrusted_source() && !opts.hosted_ephemeral_vm {
        direct_opts.provisioning_cache_dir =
            xcloom_asc::resolve_provisioning_cache_dir(Some(&cache_base.join("provisioning")))
                .or_else(|| Some(cache_base.join("provisioning")));
    }
    if platform_early == ApplePlatform::Ios
        && !effective_adhoc_inspect
        && !cfg!(test)
        && opts.cache_dir_override.is_none()
        && direct_opts.profile_search_dirs.is_empty()
    {
        if let Some(prov_cache) =
            xcloom_asc::resolve_provisioning_cache_dir(Some(&cache_base.join("provisioning")))
            && prov_cache.is_dir()
        {
            direct_opts.profile_search_dirs.push(prov_cache);
        }
        let xcode_profs = home_dir().join("Library/MobileDevice/Provisioning Profiles");
        if xcode_profs.is_dir() {
            direct_opts.profile_search_dirs.push(xcode_profs);
        }
    }
    direct_opts.output_ipa = if is_archive_mode {
        None
    } else {
        opts.out_ipa.clone()
    };
    let export_symbols = resolve_local_upload_symbols(
        opts.upload_symbols,
        repo_real,
        vcfg_init,
        opts.security().untrusted_source(),
        opts.fallback_config_path.as_deref(),
        &opts.mode,
    );
    direct_opts.adhoc_inspect = effective_adhoc_inspect;
    direct_opts.generate_dsyms = is_archive_mode && export_symbols;
    direct_opts.scheme_use = Some(if is_archive_mode {
        xcloom_direct::xcscheme::SchemeUse::Archive
    } else {
        xcloom_direct::xcscheme::SchemeUse::Build
    });
    direct_opts.scheme_pre_actions_already_ran = scheme_pre_actions_ran;
    direct_opts.extra_build_settings = extra_settings;
    if let Some(ref sp) = opts.cloned_source_packages_dir {
        direct_opts.cloned_source_packages_dirs.push(sp.clone());
    }
    if let Some(dd_sp) = usable_dd_source_packages
        && dd_sp.is_dir()
        && !direct_opts.cloned_source_packages_dirs.contains(&dd_sp)
    {
        direct_opts.cloned_source_packages_dirs.push(dd_sp);
    }
    direct_opts.code_sign = true;
    apply_worker_hot_ready_direct_options(opts, &build_variant, &mut direct_opts);
    apply_local_two_layer_direct_options(opts, &mut direct_opts);

    let remote_cas_flush_timeout = remote_cas_cfg
        .as_ref()
        .and_then(|c| c.background_push_flush_ms)
        .map(Duration::from_millis);
    let mut remote_cas_client = match remote_cas_cfg {
        Some(ref cfg) => Some(DirectRemoteCasClient::new(cfg.clone())?),
        None => None,
    };
    // Set when the remote cache could not be read and the build went on locally.
    let mut remote_cas_fallback: Option<String> = None;
    let remote_cas_used = remote_cas_client.is_some();
    let stage_hooks = opts.stage_hooks.clone();
    let has_cas_outbox = stage_hooks.as_ref().is_some_and(|h| h.has_cas_outbox());

    // If a pre-staged snapshot is configured and was not already hydrated by the remote worker
    // overlap phase, hydrate pre-staged SPM + Direct-CAS blobs locally via APFS `clonefile(2)`
    // BEFORE consulting network `cas_prefetch`.
    let mut stage_summary = stage_hydration_summary;
    let mut hydrated_in_branch = false;
    if stage_summary.is_none()
        && let Some(ref hooks) = stage_hooks
    {
        match hooks.open_staged_snapshot() {
            Ok(Some(snapshot)) => {
                let t_sh = Instant::now();
                let spm_res = snapshot.hydrate_source_packages(
                    dd_dir,
                    resolved_package_path.as_deref(),
                    Some(&xcode_build),
                );
                let spm_hit = match spm_res {
                    Ok(hit) => {
                        if hit {
                            let dd_sp = dd_dir.join("SourcePackages");
                            if dd_sp.is_dir()
                                && !direct_opts.cloned_source_packages_dirs.contains(&dd_sp)
                            {
                                direct_opts.cloned_source_packages_dirs.push(dd_sp);
                            }
                        }
                        hit
                    }
                    Err(err) => {
                        eprintln!(
                                "xcloom: warning: host stage SPM hydration failed (falling back): {err:#}"
                            );
                        false
                    }
                };
                match snapshot.hydrate_cas(&direct_opts.cache_dir) {
                    Ok(cas_res) => {
                        let hydrated_cas_keys = cas_res.hydrated_keys.into_iter().collect();
                        hydrated_in_branch = true;
                        stage_summary = Some(DirectStageHydrationSummary {
                            stage_hydrate_ms: t_sh.elapsed().as_millis() as u64,
                            stage_cas_hits: cas_res.stage_cas_hits,
                            stage_spm_hit: spm_hit,
                            cas_complete: cas_res.cas_complete,
                            hydrated_cas_keys,
                            missing_cas_keys: cas_res.missing_keys,
                        });
                    }
                    Err(err) => {
                        eprintln!(
                                "xcloom: warning: host stage CAS hydration failed (falling back): {err:#}"
                            );
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                eprintln!(
                        "xcloom: warning: host stage manifest verification failed (falling back to network): {err:#}"
                    );
            }
        }
    }

    let mut pull_stats = DirectCasSyncStats::default();
    let mut pulled_in_branch = false;
    let mut push_stats = DirectCasSyncStats::default();
    let mut push_wait_ms = 0u64;
    let mut prior_remote_entries: BTreeMap<(String, String), DirectCasManifestEntry> =
        BTreeMap::new();
    let mut remote_scope_plan: Option<DirectCasScopePlan> = None;

    let stage_cas_complete = stage_summary
        .as_ref()
        .is_some_and(|s| s.cas_complete && s.missing_cas_keys.is_empty());

    if let Some(prewarmed) = prewarmed_cas_prefetch {
        pull_stats = prewarmed.pull_stats;
        prior_remote_entries = prewarmed.prior_remote_entries;
        remote_scope_plan = Some(prewarmed.plan);
    } else if remote_cas_client.is_some() || has_cas_outbox {
        fs::create_dir_all(&direct_opts.cache_dir)?;
        let repo_bg = repo_real.to_path_buf();
        let scheme_bg = scheme_opt.clone();
        let cfg_bg = cfg_early.clone();
        let dev_bg = direct_opts.developer_dir.clone();
        let cas_bg = direct_opts.cache_dir.clone();
        let extra_bg = direct_opts.extra_build_settings.clone();
        let plan_res = tokio::task::spawn_blocking(move || {
            compute_direct_build_scope_plan(
                &repo_bg,
                scheme_bg.as_deref(),
                platform_early,
                &cfg_bg,
                "project",
                dev_bg.as_deref(),
                &cas_bg,
                &extra_bg,
            )
        })
        .await
        .context("joining direct remote-cas scope probe task")?;

        if let Some(ref client) = remote_cas_client {
            let plan = plan_res?;
            if !stage_cas_complete {
                let fetch_scopes = plan.all_prefetch_scope_keys();
                let fetched = client
                    .prefetch_scopes(
                        &fetch_scopes,
                        &direct_opts.cache_dir,
                        direct_opts.global_cache_dir.as_deref(),
                    )
                    .await;
                match fetched {
                    Ok((ps, entries)) => {
                        pulled_in_branch = true;
                        pull_stats = ps;
                        prior_remote_entries = entries;
                    }
                    Err(err) => {
                        // A cluster worker's control-plane cache counts as required.
                        let required =
                            opts.remote_cas_required || opts.remote_cas_config_override.is_some();
                        remote_cas_fallback = Some(super::remote_cas_fallback::after_read_error(
                            required,
                            client.base_url(),
                            err,
                        )?);
                    }
                }
            }
            remote_scope_plan = Some(plan);
        } else if let Ok(plan) = plan_res {
            remote_scope_plan = Some(plan);
        }
    }

    if remote_cas_fallback.is_some() {
        // Nothing answered the reads; the push would fail the same way.
        remote_cas_client = None;
    }
    let build_start_sys = SystemTime::now();
    let cas_dir_for_push = direct_opts.cache_dir.clone();
    let global_cas_for_push = direct_opts.global_cache_dir.clone();
    let mut sp_dirs_for_push = direct_opts.cloned_source_packages_dirs.clone();

    let t_direct_call = Instant::now();
    let pre_direct_wall_ms = t_direct_call.saturating_duration_since(t_start).as_millis() as u64;
    let mut res = tokio::task::spawn_blocking(move || build_macos_direct(&direct_opts))
        .await
        .context("joining direct macOS build task")??;
    let direct_call_ms = t_direct_call.elapsed().as_millis();
    let t_post_direct = Instant::now();
    // Printed even with --json (stderr), like the stale-project warning: an app built for the
    // SDK's default deployment target only launches on the newest OS.
    for w in res
        .warnings
        .iter()
        .filter(|w| w.starts_with(xcloom_direct::SDK_DEFAULT_DEPLOYMENT_TARGET_WARNING))
    {
        eprintln!("xcloom (local): warning: {w}");
    }

    // A staging outbox from the stage hooks is an extra local copy of the new Direct-CAS
    // objects, never a replacement for the remote push: the network push starts first and the
    // outbox copy overlaps it. `cas_push_mode` names the network push whenever one ran.
    let mut remote_push: Option<PendingCasPush> = None;
    let mut cas_push_mode: Option<&'static str> = None;
    let mut host_outbox_staged: Option<usize> = None;
    let mut host_outbox_ms: Option<u64> = None;

    let copies = post_build_cas_copies(
        opts,
        remote_cas_client.as_ref().map(|c| c.is_read_only()),
        remote_scope_plan.is_some(),
        has_cas_outbox,
    );

    if copies.network_push
        && let (Some(client), Some(plan)) = (&remote_cas_client, &remote_scope_plan)
    {
        let dd_sp = dd_dir.join("SourcePackages");
        if dd_sp.is_dir() && !sp_dirs_for_push.contains(&dd_sp) {
            sp_dirs_for_push.push(dd_sp);
        }
        let spm_attribution = (!plan.spm_pin_scopes.is_empty()).then(|| SpmAttributionContext {
            repo_root: repo_real.to_path_buf(),
            cloned_source_packages_dirs: sp_dirs_for_push,
            spm_pin_scopes: plan.spm_pin_scopes.clone(),
        });
        let push_req = DirectCasPushRequest {
            cas_dir: cas_dir_for_push.clone(),
            global_cas_dir: global_cas_for_push.clone(),
            global_modified_since: Some(build_start_sys),
            project_scope_key: Some(plan.project_scope_key.clone()),
            package_resolved_scope_key: plan.package_resolved_scope_key.clone(),
            prior_manifest_entries: prior_remote_entries,
            used_global_entries: res.used_global_cas_entries.clone(),
            spm_attribution,
        };
        cas_push_mode = Some(CAS_PUSH_MODE_SYNC);
        remote_push = Some(PendingCasPush::new(
            client.base_url(),
            client.start_background_push(push_req),
            remote_cas_flush_timeout,
        ));
    }

    if let Some(hooks) = stage_hooks.filter(|_| copies.outbox) {
        let mut outbox_req = CasOutboxRequest::new(cas_dir_for_push);
        outbox_req.global_cas_dir = global_cas_for_push;
        outbox_req.global_modified_since = Some(build_start_sys);
        outbox_req.used_global_entries = res.used_global_cas_entries.clone();
        if let Some(ref ss) = stage_summary {
            outbox_req.already_staged_keys = ss.hydrated_cas_keys.clone();
        }
        if let Some(ref cfg) = remote_cas_cfg {
            outbox_req.build_id = cfg.build_id.clone();
            outbox_req.zstd_level = cfg.zstd_level;
        }
        if let Some(ref plan) = remote_scope_plan {
            outbox_req.project_scope_key = Some(plan.project_scope_key.clone());
            outbox_req.package_resolved_scope_key = plan.package_resolved_scope_key.clone();
            outbox_req.scope_keys = plan.all_prefetch_scope_keys();
        }
        match tokio::task::spawn_blocking(move || hooks.stage_cas_outbox(outbox_req))
            .await
            .context("joining host outbox staging task")?
        {
            Ok(staged) => {
                // Staged entries are only copied into the outbox; they are reported as
                // `host_outbox_staged`, while `remote_cas_pushed` counts the network push alone.
                cas_push_mode = Some(cas_push_mode.unwrap_or(staged.push_mode));
                host_outbox_staged = Some(staged.staged_entries);
                host_outbox_ms = Some(staged.elapsed_ms);
            }
            Err(err) => {
                let warn_msg = format!(
                    "XCLOOM-HOST-OUTBOX-WARN: staging direct-CAS to host outbox failed (build succeeded): {err:#}"
                );
                eprintln!("{warn_msg}");
                res.warnings.push(warn_msg);
            }
        }
    }

    // Publish ONLY verified/freshly-resolved `SourcePackages/checkouts` under the shared worktree
    // store so subsequent worktrees reuse them on Build #1 (never publish stale checkouts, under
    // `--untrusted-pr`, inside disposable ephemeral VMs, or a second time if preflight published).
    if super::may_publish_shared_source_packages(opts)
        && !spm_published_early
        && spm_verified_for_publish
        && dd_dir.join("SourcePackages").join("checkouts").is_dir()
    {
        publish_direct_source_packages_if_present(
            cache_base,
            dd_dir,
            resolved_package_path.as_deref(),
            &xcode_build,
        );
    }

    if !is_archive_mode {
        let mut push_overlapped = false;
        if let Some(push) = remote_push.take() {
            match deferred_cas_push {
                Some(slot) => {
                    slot.put(push);
                    cas_push_mode = Some(CAS_PUSH_MODE_OVERLAPPED);
                    push_overlapped = true;
                }
                None => {
                    let (stats, wait_ms) = wait_for_cas_push(push, &mut res.warnings).await;
                    push_stats = stats;
                    push_wait_ms = wait_ms;
                }
            }
        }
        let post_direct_wall_ms = t_post_direct.elapsed().as_millis() as u64;
        let total_seconds = t_start.elapsed().as_secs_f64();
        let trace_report = super::trace_store::build_trace_report_from_direct_result_with_scheme(
            &res,
            Some(repo_real),
            scheme_opt.as_deref(),
            total_seconds * 1000.0,
            pull_stats.remote_cas_pull_ms as f64,
            push_stats.remote_cas_push_ms as f64,
            None,
        );
        if let Err(err) = super::trace_store::persist_build_trace_report_scoped(
            cache_base,
            opts.security().untrusted_source(),
            Some(repo_id),
            &trace_report,
        ) && !opts.quiet
        {
            eprintln!("xcloom (local): warning: persisting direct build trace failed: {err:#}");
        }
        let (cache_setup, cache_report) =
            build_direct_cache_setup_and_report(&res, &direct_cas_dir, &pull_stats, &push_stats);
        let cache_explain = build_direct_cache_explain(&res);
        let (cache_report, cache_explain) = enrich_direct_cache_explain_blocking(
            DirectExplainBlockingInput {
                cache_base,
                worktree: repo_real,
                breakdowns: &res.action_key_breakdowns,
                total_misses: res.cas_misses as u64,
                truncated_count: res.action_breakdowns_truncated as u64,
                ledger_access: if should_persist_cache_explain_ledger(opts.security()) {
                    crate::cache_explain::DirectLedgerAccess::ReadWrite
                } else {
                    crate::cache_explain::DirectLedgerAccess::Isolated
                },
            },
            cache_report,
            cache_explain,
        )
        .await;
        let cw_record = json!({
            "status": "ok",
            "engine": "direct",
            "scheme": scheme_opt.as_deref().unwrap_or(&res.target_name),
            "worktree": repo_real,
            "derived_data": dd_dir,
            "cache_base": cache_base,
            "cas_path": direct_cas_dir,
            "recorded_at_unix": Utc::now().timestamp(),
            "cache_setup": cache_setup,
            "cache_report": cache_report,
        });
        let _ = crate::cache_explain::write_cache_why_record(work_dir, &cw_record);
        if xcloom_direct::direct_profile_enabled() {
            eprintln!(
                "[direct-profile] pipeline_direct script_env_ms={} build_macos_direct_ms={} post_direct_ms={} total_ms={}",
                script_env_ms,
                direct_call_ms,
                t_post_direct.elapsed().as_millis(),
                t_start.elapsed().as_millis()
            );
        }
        let mut out = assemble_direct_build_report(&DirectBuildReportInput {
            engine_requested: opts.engine,
            mode: &opts.mode,
            scheme: scheme_opt.as_deref(),
            configuration: &cfg_early,
            res: &res,
            total_seconds,
            pull_stats: &pull_stats,
            push_stats: &push_stats,
        });
        out["direct_build_ms"] = json!(direct_call_ms as u64);
        if push_overlapped {
            // Still uploading; the caller measures it when it waits.
            out["remote_cas_pushed"] = Value::Null;
            out["remote_cas_push_ms"] = Value::Null;
        }
        attach_direct_pipeline_timings(
            &mut out,
            &res,
            total_seconds,
            &DirectPipelineWallInput {
                pre_direct_wall_ms,
                post_direct_wall_ms,
                stage_hydrate_in_branch_ms: if hydrated_in_branch {
                    stage_summary.as_ref().map_or(0, |s| s.stage_hydrate_ms)
                } else {
                    0
                },
                pull_in_branch_ms: if pulled_in_branch {
                    pull_stats.remote_cas_pull_ms
                } else {
                    0
                },
                push_wait_ms: if push_overlapped { 0 } else { push_wait_ms },
                host_outbox_ms: host_outbox_ms.unwrap_or(0),
                export_ms: 0,
            },
        );
        out["cache_setup"] = cache_setup;
        out["cache_report"] = cache_report;
        if let Some(explain) = cache_explain {
            out["cache_explain"] = explain;
        }
        attach_host_stage_and_outbox_fields(
            &mut out,
            stage_summary.as_ref(),
            cas_push_mode,
            host_outbox_staged,
            host_outbox_ms,
        );
        attach_direct_perf_audit(&mut out, &res, remote_cas_used || cas_push_mode.is_some());
        attach_framework_env_warnings(&mut out, &framework_env_warnings);
        attach_remote_cas_fallback(&mut out, remote_cas_fallback.as_deref());
        return Ok(out);
    }

    // Direct `archive` mode: assemble & stamp `.xcarchive` (`Products/Applications/<App>.app`,
    // `dSYMs/*.dSYM`, root `Info.plist` with `ApplicationProperties`, `.xcloom-archive`
    // sentinel) via `xcloom-pack`, and export/pack `.ipa` via `xcloom-pack` + pure-Rust
    // `xcloom-sign` when `--out` + signing credentials are supplied!
    let build_num = archive_build_num.unwrap_or_else(|| res.build_number.clone());
    let git_sha = Command::new("git")
        .args([
            "-C",
            &repo_real.to_string_lossy(),
            "rev-parse",
            "--short=9",
            "HEAD",
        ])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "000000000".into());

    let effective_scheme = scheme_opt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&res.target_name);
    let safe_stem = sanitize_artifact_stem(effective_scheme);
    let final_archive_path = opts
        .archive_out
        .clone()
        .unwrap_or_else(|| work_dir.join(format!("{safe_stem}.xcarchive")));
    let staged_archive_path = if opts.archive_out.is_some() {
        work_dir.join(format!("{safe_stem}.staged.xcarchive"))
    } else {
        final_archive_path.clone()
    };
    let asm_opts = AssembleArchiveOptions {
        archive_path: staged_archive_path.clone(),
        build_number: build_num.clone(),
        commit_sha: git_sha,
        commit_plist_key: vcfg_init
            .map(|c| c.commit_plist_key.trim())
            .filter(|s| !s.is_empty())
            .map(String::from),
        resign_identity: "-".to_string(),
        assemble_from_derived_data: None,
        configuration: cfg_early.clone(),
        scheme: effective_scheme.to_string(),
        platform: platform_early,
        allow_async_dsym: false,
        skip_resign: false,
        extra_app_info_plist_defaults: BTreeMap::new(),
    };
    let export_method = vcfg_init
        .as_ref()
        .map(|c| c.export.method.parse::<ExportMethod>())
        .transpose()?
        .unwrap_or_default();
    let export_internal = vcfg_init
        .as_ref()
        .map(|c| c.export.internal_only)
        .unwrap_or(false);

    // If `--p12`/`--cert` were omitted on a device archive, resolve cached XCLoom store credentials
    // using the channel matching the requested build mode / export method!
    let mut archive_resolved_bundle: Option<xcloom_asc::ResolvedSigningBundle> = None;
    if !has_explicit_signing_creds
        && !opts.adhoc_inspect
        && platform_early != ApplePlatform::IosSimulator
        && !opts.security().untrusted_source()
    {
        let prov_cache =
            xcloom_asc::resolve_provisioning_cache_dir(Some(&cache_base.join("provisioning")))
                .unwrap_or_else(|| cache_base.join("provisioning"));
        if prov_cache.is_dir() {
            let mut bids = vec![res.bundle_id.clone()];
            for b in &res.embedded_profile_bundle_ids {
                if !bids.contains(b) {
                    bids.push(b.clone());
                }
            }
            for ch in direct_signing_channel_probe_order(
                &opts.mode,
                export_method,
                opts.out_ipa.is_some(),
            ) {
                let req = xcloom_asc::LocalSigningResolveRequest {
                    cache_root: prov_cache.clone(),
                    team_id: (!team_id_eff.is_empty()).then(|| team_id_eff.clone()),
                    channel: ch,
                    bundle_ids: bids.clone(),
                    required_device_udid: None,
                    entitlements_by_bundle_id: BTreeMap::new(),
                    require_refresh_margin: false,
                    certificate_type: None,
                    now_unix: None,
                };
                if let Ok(resolved) = xcloom_asc::resolve_local_signing_bundle(&req) {
                    archive_resolved_bundle = Some(resolved);
                    break;
                }
            }
        }
    }
    let asm_products = res.products_dir.clone();
    let (asm_mat, asm_team) = if let Some(ref resolved) = archive_resolved_bundle {
        (
            resolved.load_signing_material(None)?,
            resolved.team_id.clone(),
        )
    } else {
        (direct_signing_material.clone(), team_id_eff.clone())
    };
    tokio::task::spawn_blocking(move || {
        assemble_and_stamp_archive_from_products(
            &asm_opts,
            &asm_products,
            Some((&asm_mat, &asm_team)),
        )
    })
    .await
    .context("joining direct archive assembly task")??;

    // Checked while still staged, so a failing archive never replaces the user's --archive-out.
    // An --adhoc-inspect archive is ad-hoc signed and carries no provisioning profile.
    super::archive_check::verify_direct_archive(
        &staged_archive_path,
        platform_early,
        !opts.adhoc_inspect,
    )?;
    if opts.archive_out.is_some() {
        xcloom_pack::commit_staged_archive_to_target(
            &staged_archive_path,
            &final_archive_path,
            opts.overwrite,
        )?;
    }

    let mut archived_dsyms: Vec<PathBuf> = fs::read_dir(final_archive_path.join("dSYMs"))
        .ok()
        .map(|it| {
            it.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("dSYM"))
                .collect()
        })
        .unwrap_or_default();
    archived_dsyms.sort();

    let mut export_sec: Option<f64> = None;
    let mut ipa_path_out: Option<PathBuf> = None;
    let mut ipa_bytes_out: Option<u64> = None;

    if let Some(ref out_ipa) = opts.out_ipa {
        if has_explicit_signing_creds || archive_resolved_bundle.is_some() {
            let mut profile_dirs = opts.profile_search_dirs.clone();
            if let Some(ref ep) = opts.explicit_profile
                && let Some(parent) = ep.parent()
            {
                let pb = parent.to_path_buf();
                if !profile_dirs.contains(&pb) {
                    profile_dirs.push(pb);
                }
            }
            for ext_p in &opts.extension_profiles {
                if let Some(parent) = ext_p.parent() {
                    let pb = parent.to_path_buf();
                    if !profile_dirs.contains(&pb) {
                        profile_dirs.push(pb);
                    }
                }
            }
            let (eff_cert, eff_key, eff_p12, eff_p12_pw, eff_pack_team) =
                if let Some(ref resolved) = archive_resolved_bundle {
                    if !resolved.key_path.as_os_str().is_empty() && resolved.key_path.is_file() {
                        (
                            Some(resolved.cert_path.clone()),
                            Some(resolved.key_path.clone()),
                            None,
                            String::new(),
                            resolved.team_id.clone(),
                        )
                    } else {
                        let pw = resolved
                            .p12_password_path
                            .as_deref()
                            .map(|p| {
                                fs::read_to_string(p)
                                    .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
                            })
                            .transpose()?
                            .unwrap_or_default();
                        (
                            None,
                            None,
                            Some(resolved.p12_path.clone()),
                            pw,
                            resolved.team_id.clone(),
                        )
                    }
                } else {
                    (
                        opts.cert_path.clone(),
                        opts.key_path.clone(),
                        opts.p12_path.clone(),
                        opts.p12_password.clone(),
                        team_id_eff.clone(),
                    )
                };
            let pack_identity = if export_method == ExportMethod::Development {
                "Apple Development".to_string()
            } else if platform_early == ApplePlatform::MacOs {
                String::new()
            } else {
                "Apple Distribution".to_string()
            };
            let pack_opts = PackIpaOptions {
                archive_path: final_archive_path.clone(),
                output_ipa: out_ipa.clone(),
                team_id: eff_pack_team,
                signing_identity: pack_identity,
                export_method,
                internal_only: export_internal,
                upload_symbols: export_symbols,
                profile_dirs,
                allow_xcodebuild_fallback: false,
                asc_auth_flags: Vec::new(),
                cert_path: eff_cert,
                key_path: eff_key,
                cert_chain_path: opts.cert_chain_path.clone(),
                p12_path: eff_p12,
                p12_password: eff_p12_pw,
                explicit_profile: opts.explicit_profile.clone(),
                extension_profiles: opts.extension_profiles.clone(),
                pure_rust_sign: true,
                force_xcodebuild_export: false,
                allow_asc_auto_provision: false,
                asc_creds_override: opts.asc_creds_override.clone(),
                provisioning_cache_dir: opts.cache_dir_override.as_ref().and_then(|d| {
                    let p = d.join("provisioning");
                    xcloom_asc::resolve_provisioning_cache_dir(Some(&p)).or(Some(p))
                }),
                ..Default::default()
            };
            let packed = tokio::task::spawn_blocking(move || pack_ipa_from_archive(&pack_opts))
                .await
                .context("joining direct archive IPA pack task")??;
            export_sec = Some(packed.elapsed_ms as f64 / 1000.0);
            ipa_path_out = Some(packed.ipa_path);
            ipa_bytes_out = Some(packed.ipa_bytes);
        } else if opts.adhoc_inspect || platform_early == ApplePlatform::IosSimulator {
            let t_exp = Instant::now();
            let archived_app = final_archive_path
                .join("Products/Applications")
                .join(res.app_path.file_name().unwrap());
            if let Some(parent) = out_ipa.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            let stage_tmp = tempfile::Builder::new()
                .prefix("xcloom-direct-arch-ipa-")
                .tempdir_in(work_dir)?;
            let payload_app = stage_tmp
                .path()
                .join("Payload")
                .join(archived_app.file_name().unwrap());
            fs::create_dir_all(payload_app.parent().unwrap())?;
            xcloom_core::fs_clone::clone_or_copy_entry(&archived_app, &payload_app)?;
            let zip_info =
                xcloom_pack::pack_directory_to_ipa_zip(stage_tmp.path(), &["Payload"], out_ipa)?;
            export_sec = Some(t_exp.elapsed().as_secs_f64());
            ipa_path_out = Some(out_ipa.clone());
            ipa_bytes_out = Some(zip_info.ipa_bytes);
        } else {
            bail!(
                "XCLOOM-DIRECT-SIGNING: exporting `.ipa` with `xcloom archive --local --engine direct --out` requires `--p12 <file>` or `--cert <file> --key <file>` (or pass `--adhoc-inspect`)"
            );
        }
    }

    if let Some(push) = remote_push.take() {
        let (stats, wait_ms) = wait_for_cas_push(push, &mut res.warnings).await;
        push_stats = stats;
        push_wait_ms = wait_ms;
    }

    let post_direct_wall_ms = t_post_direct.elapsed().as_millis() as u64;
    let total_seconds = t_start.elapsed().as_secs_f64();
    let trace_report = super::trace_store::build_trace_report_from_direct_result_with_scheme(
        &res,
        Some(repo_real),
        scheme_opt.as_deref(),
        total_seconds * 1000.0,
        pull_stats.remote_cas_pull_ms as f64,
        push_stats.remote_cas_push_ms as f64,
        export_sec.map(|s| s * 1000.0),
    );
    if let Err(err) = super::trace_store::persist_build_trace_report_scoped(
        cache_base,
        opts.security().untrusted_source(),
        Some(repo_id),
        &trace_report,
    ) && !opts.quiet
    {
        eprintln!("xcloom (local): warning: persisting direct archive trace failed: {err:#}");
    }
    let (cache_setup, cache_report) =
        build_direct_cache_setup_and_report(&res, &direct_cas_dir, &pull_stats, &push_stats);
    let cache_explain = build_direct_cache_explain(&res);
    let (cache_report, cache_explain) = enrich_direct_cache_explain_blocking(
        DirectExplainBlockingInput {
            cache_base,
            worktree: repo_real,
            breakdowns: &res.action_key_breakdowns,
            total_misses: res.cas_misses as u64,
            truncated_count: res.action_breakdowns_truncated as u64,
            ledger_access: if should_persist_cache_explain_ledger(opts.security()) {
                crate::cache_explain::DirectLedgerAccess::ReadWrite
            } else {
                crate::cache_explain::DirectLedgerAccess::Isolated
            },
        },
        cache_report,
        cache_explain,
    )
    .await;
    let cw_record = json!({
        "status": "ok",
        "engine": "direct",
        "scheme": effective_scheme,
        "worktree": repo_real,
        "derived_data": dd_dir,
        "cache_base": cache_base,
        "cas_path": direct_cas_dir,
        "recorded_at_unix": Utc::now().timestamp(),
        "cache_setup": cache_setup,
        "cache_report": cache_report,
    });
    let _ = crate::cache_explain::write_cache_why_record(work_dir, &cw_record);
    let archived_app_path = final_archive_path
        .join("Products/Applications")
        .join(res.app_path.file_name().unwrap());
    let mut out = assemble_direct_archive_report(DirectArchiveReportInput {
        engine_requested: opts.engine,
        mode: &opts.mode,
        scheme: scheme_opt.as_deref(),
        configuration: &cfg_early,
        build_num: &build_num,
        res: &res,
        archived_app_path,
        final_archive_path,
        archived_dsyms,
        ipa_path_out,
        ipa_bytes_out,
        export_sec,
        total_seconds,
        pull_stats: &pull_stats,
        push_stats: &push_stats,
    });
    out["direct_build_ms"] = json!(direct_call_ms as u64);
    let export_ms = export_sec
        .filter(|v| v.is_finite() && *v > 0.0)
        .map_or(0, |s| (s * 1000.0).round() as u64);
    attach_direct_pipeline_timings(
        &mut out,
        &res,
        total_seconds,
        &DirectPipelineWallInput {
            pre_direct_wall_ms,
            post_direct_wall_ms,
            stage_hydrate_in_branch_ms: if hydrated_in_branch {
                stage_summary.as_ref().map_or(0, |s| s.stage_hydrate_ms)
            } else {
                0
            },
            pull_in_branch_ms: if pulled_in_branch {
                pull_stats.remote_cas_pull_ms
            } else {
                0
            },
            push_wait_ms,
            host_outbox_ms: host_outbox_ms.unwrap_or(0),
            export_ms,
        },
    );
    out["cache_setup"] = cache_setup;
    out["cache_report"] = cache_report;
    if let Some(explain) = cache_explain {
        out["cache_explain"] = explain;
    }
    attach_host_stage_and_outbox_fields(
        &mut out,
        stage_summary.as_ref(),
        cas_push_mode,
        host_outbox_staged,
        host_outbox_ms,
    );
    attach_direct_perf_audit(&mut out, &res, remote_cas_used || cas_push_mode.is_some());
    attach_framework_env_warnings(&mut out, &framework_env_warnings);
    attach_remote_cas_fallback(&mut out, remote_cas_fallback.as_deref());
    Ok(out)
}

/// `remote_cas_fallback` (the one-line note) and the same line in `warnings`, when the build
/// went on without the remote cache.
fn attach_remote_cas_fallback(out: &mut Value, note: Option<&str>) {
    let Some(note) = note else {
        return;
    };
    out["remote_cas_fallback"] = json!(note);
    match out["warnings"].as_array_mut() {
        Some(w) => w.push(json!(note)),
        None => out["warnings"] = json!([note]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infer_default_direct_scheme_prefers_sole_shared_xcscheme_over_xcodeproj_name() {
        let td = tempfile::tempdir().unwrap();
        let proj = td.path().join("Duet.xcodeproj");
        let schemes_dir = proj.join("xcshareddata/xcschemes");
        fs::create_dir_all(&schemes_dir).unwrap();
        fs::write(proj.join("project.pbxproj"), "// minimal").unwrap();
        fs::write(
            schemes_dir.join("DuetApp.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction><BuildActionEntries><BuildActionEntry buildForRunning="YES">
    <BuildableReference BuildableName="Duet.app" BlueprintName="Duet" ReferencedContainer="container:Duet.xcodeproj"/>
  </BuildActionEntry></BuildActionEntries></BuildAction>
</Scheme>"#,
        )
        .unwrap();

        assert_eq!(
            infer_default_direct_scheme(td.path(), &proj, &[]).as_deref(),
            Some("DuetApp")
        );
        assert_eq!(
            infer_default_direct_scheme(
                td.path(),
                &proj,
                &["-project".to_string(), "Duet.xcodeproj".to_string()]
            )
            .as_deref(),
            Some("DuetApp")
        );

        // A sole non-app (`*Tests` / `.appex`) shared scheme must NOT be blindly auto-selected,
        // so omitting `--scheme` falls back cleanly to `select_application_target(None)`.
        let td_non_app = tempfile::tempdir().unwrap();
        let proj_non_app = td_non_app.path().join("Solo.xcodeproj");
        let schemes_non_app = proj_non_app.join("xcshareddata/xcschemes");
        fs::create_dir_all(&schemes_non_app).unwrap();
        fs::write(proj_non_app.join("project.pbxproj"), "// minimal").unwrap();
        fs::write(
            schemes_non_app.join("SoloTests.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction><BuildActionEntries><BuildActionEntry buildForTesting="YES">
    <BuildableReference BuildableName="SoloTests.xctest" BlueprintName="SoloTests" ReferencedContainer="container:Solo.xcodeproj"/>
  </BuildActionEntry></BuildActionEntries></BuildAction>
</Scheme>"#,
        )
        .unwrap();
        assert_eq!(
            infer_default_direct_scheme(td_non_app.path(), &proj_non_app, &[]),
            None
        );
    }

    #[test]
    fn resolve_direct_remote_cas_config_reads_namespace_only_from_trusted_config() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        fs::write(
            repo.join(".xcloom.json"),
            r#"{"remote_cas":"http://127.0.0.1:1925","remote_cas_namespace":"team-ios"}"#,
        )
        .unwrap();
        let fb = td.path().join("trusted-fb.json");
        fs::write(
            &fb,
            r#"{"remote_cas":"http://127.0.0.1:1925","remote_cas_namespace":"trusted-ci"}"#,
        )
        .unwrap();

        let trusted =
            resolve_direct_remote_cas_config(None, Some("tok"), false, false, &repo, Some(&fb))
                .expect("trusted repo resolves remote cas");
        assert_eq!(trusted.namespace.as_deref(), Some("team-ios"));
        assert!(!trusted.read_only);

        let untrusted =
            resolve_direct_remote_cas_config(None, Some("tok"), false, true, &repo, Some(&fb))
                .expect("untrusted pr uses fallback config");
        assert_eq!(
            untrusted.namespace.as_deref(),
            Some("trusted-ci"),
            "untrusted-pr must never read namespace from untrusted repo .xcloom.json"
        );
        assert!(untrusted.read_only);
    }

    #[test]
    fn remote_cas_override_preserves_server_rw_while_local_untrusted_pr_stays_read_only() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(&repo).unwrap();

        // 1. Hosted Beta worker override with `read_only = false` and hooks locked (the worker
        //    sets explicit capabilities) preserves R/W and permits Direct-CAS push.
        let mut server_rw_cfg = xcloom_cas::DirectRemoteCasConfig::new("https://api.xcloom.dev");
        server_rw_cfg.read_only = false;
        let hosted_own_repo = LocalBuildOptions {
            untrusted_pr: true,
            capabilities: Some(crate::job_capabilities::JobSecurityCapabilities {
                read_only_cache: false,
                lock_hooks_and_plugins: true,
                ..Default::default()
            }),
            remote_cas_read_only: false,
            remote_cas_config_override: Some(server_rw_cfg.clone()),
            ..Default::default()
        };
        let eff_rw = resolve_effective_direct_remote_cas_config(&hosted_own_repo, &repo)
            .expect("override config present");
        assert!(!eff_rw.read_only);
        assert!(should_push_direct_remote_cas(
            &hosted_own_repo,
            eff_rw.read_only
        ));
        // Without explicit capabilities `untrusted_pr` means a read-only cache: no push even
        // through a writable override.
        let legacy = LocalBuildOptions {
            capabilities: None,
            ..hosted_own_repo.clone()
        };
        assert!(!should_push_direct_remote_cas(&legacy, false));

        // 2. Explicit `opts.remote_cas_read_only = true` overrides even an R/W override config.
        let hosted_ro_opt = LocalBuildOptions {
            untrusted_pr: true,
            remote_cas_read_only: true,
            remote_cas_config_override: Some(server_rw_cfg),
            ..Default::default()
        };
        let eff_ro_opt = resolve_effective_direct_remote_cas_config(&hosted_ro_opt, &repo).unwrap();
        assert!(eff_ro_opt.read_only);
        assert!(!should_push_direct_remote_cas(
            &hosted_ro_opt,
            eff_ro_opt.read_only
        ));

        // 3. Hosted Beta fork PR (`override.read_only = true`) stays read-only and never pushes.
        let mut server_ro_cfg = xcloom_cas::DirectRemoteCasConfig::new("https://api.xcloom.dev");
        server_ro_cfg.read_only = true;
        let hosted_fork_pr = LocalBuildOptions {
            untrusted_pr: true,
            remote_cas_config_override: Some(server_ro_cfg),
            ..Default::default()
        };
        let eff_fork = resolve_effective_direct_remote_cas_config(&hosted_fork_pr, &repo).unwrap();
        assert!(eff_fork.read_only);
        assert!(!should_push_direct_remote_cas(
            &hosted_fork_pr,
            eff_fork.read_only
        ));

        // 4. Local CLI `--untrusted-pr` (no override) ALWAYS forces `read_only = true` and never pushes.
        let local_untrusted = LocalBuildOptions {
            untrusted_pr: true,
            remote_cas_url: Some("https://api.xcloom.dev".into()),
            remote_cas_token: Some("tok".into()),
            remote_cas_read_only: false,
            remote_cas_config_override: None,
            ..Default::default()
        };
        let eff_local =
            resolve_effective_direct_remote_cas_config(&local_untrusted, &repo).unwrap();
        assert!(eff_local.read_only);
        assert!(!should_push_direct_remote_cas(&local_untrusted, false));
        assert!(!should_push_direct_remote_cas(
            &local_untrusted,
            eff_local.read_only
        ));
    }

    #[test]
    fn resolve_local_upload_symbols_defaults_true_for_archive_testflight_and_honors_explicit_false()
    {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(&repo).unwrap();

        // No config file: defaults true for archive/testflight, false for build.
        assert!(resolve_local_upload_symbols(
            None, &repo, None, false, None, "archive"
        ));
        assert!(resolve_local_upload_symbols(
            None,
            &repo,
            None,
            false,
            None,
            "testflight"
        ));
        assert!(!resolve_local_upload_symbols(
            None, &repo, None, false, None, "build"
        ));

        // Config file omitting export.upload_symbols: still defaults true for archive/testflight.
        fs::write(repo.join(".xcloom.json"), r#"{"scheme":"Demo"}"#).unwrap();
        let vcfg_default = XCLoomRepoConfig::default();
        assert!(resolve_local_upload_symbols(
            None,
            &repo,
            Some(&vcfg_default),
            false,
            None,
            "archive"
        ));
        // Explicit CLI `--no-upload-symbols` (`Some(false)`) overrides default and `.xcloom.json`.
        assert!(!resolve_local_upload_symbols(
            Some(false),
            &repo,
            Some(&vcfg_default),
            false,
            None,
            "archive"
        ));
        assert!(!resolve_local_upload_symbols(
            Some(false),
            &repo,
            Some(&vcfg_default),
            false,
            None,
            "testflight"
        ));

        // Explicit `"export": { "upload_symbols": false }` disables symbols unless overridden `Some(true)`.
        fs::write(
            repo.join(".xcloom.json"),
            r#"{"scheme":"Demo","export":{"upload_symbols":false}}"#,
        )
        .unwrap();
        assert!(!resolve_local_upload_symbols(
            None,
            &repo,
            Some(&vcfg_default),
            false,
            None,
            "archive"
        ));
        assert!(!resolve_local_upload_symbols(
            None,
            &repo,
            Some(&vcfg_default),
            false,
            None,
            "testflight"
        ));
        assert!(resolve_local_upload_symbols(
            Some(true),
            &repo,
            Some(&vcfg_default),
            false,
            None,
            "archive"
        ));

        // Explicit `"export": { "upload_symbols": true }` enables symbols even for build,
        // and explicit CLI `--no-upload-symbols` (`Some(false)`) STILL overrides it!
        fs::write(
            repo.join(".xcloom.json"),
            r#"{"scheme":"Demo","export":{"upload_symbols":true}}"#,
        )
        .unwrap();
        assert!(resolve_local_upload_symbols(
            None,
            &repo,
            Some(&vcfg_default),
            false,
            None,
            "build"
        ));
        assert!(!resolve_local_upload_symbols(
            Some(false),
            &repo,
            Some(&vcfg_default),
            false,
            None,
            "archive"
        ));
        assert!(!resolve_local_upload_symbols(
            Some(false),
            &repo,
            Some(&vcfg_default),
            false,
            None,
            "testflight"
        ));
    }

    #[test]
    fn direct_signing_channel_probe_order_matches_requested_mode_and_export_method() {
        use xcloom_sign::profile::ProfileChannel;
        assert_eq!(
            direct_signing_channel_probe_order("build", ExportMethod::AppStore, false),
            vec![ProfileChannel::Development]
        );
        assert_eq!(
            direct_signing_channel_probe_order("testflight", ExportMethod::AdHoc, true),
            vec![ProfileChannel::AppStore]
        );
        assert_eq!(
            direct_signing_channel_probe_order("archive", ExportMethod::AdHoc, true),
            vec![ProfileChannel::AdHoc]
        );
        assert_eq!(
            direct_signing_channel_probe_order("archive", ExportMethod::Development, true),
            vec![ProfileChannel::Development]
        );
        assert_eq!(
            direct_signing_channel_probe_order("archive", ExportMethod::Enterprise, true),
            vec![ProfileChannel::Enterprise]
        );
        assert_eq!(
            direct_signing_channel_probe_order("archive", ExportMethod::AppStore, true),
            vec![ProfileChannel::AppStore]
        );
        assert_eq!(
            direct_signing_channel_probe_order("archive", ExportMethod::AdHoc, false),
            vec![ProfileChannel::AdHoc, ProfileChannel::Development]
        );
    }
}
