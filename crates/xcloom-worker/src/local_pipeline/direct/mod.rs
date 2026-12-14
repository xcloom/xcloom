//! Native macOS Direct Build Engine branch of `run_local_pipeline`.

mod archive;
mod cas;

#[cfg(test)]
pub(crate) use cas::should_persist_cache_explain_ledger;
pub use cas::DirectStageHydrationSummary;
pub(in crate::local_pipeline) use cas::{
    attach_direct_perf_audit, attach_host_stage_and_outbox_fields,
};

use crate::local_pipeline::archive_check;
use crate::local_pipeline::cas_push_overlap::{DeferredCasPush, CAS_PUSH_MODE_OVERLAPPED};
use crate::local_pipeline::framework_env::{
    apply_framework_env, collect_framework_env_warnings, collect_user_explicit_env_keys,
    FRAMEWORK_LOCALE_KEYS, FRAMEWORK_TOOL_OVERRIDE_KEYS,
};
use crate::local_pipeline::options::{
    self, resolve_direct_remote_cas_config, validate_scheme_name, LocalBuildOptions,
};
use crate::local_pipeline::pipeline::mark_direct_report_invariant_failed;
use crate::local_pipeline::remote_spm_cache;
use crate::local_pipeline::report::{
    assemble_direct_build_report, attach_direct_pipeline_timings, DirectBuildReportInput,
    DirectPipelineWallInput,
};
use crate::local_pipeline::support::attach_framework_env_warnings;
use crate::worktree_cache;
use anyhow::{bail, Context, Result};
use archive::finalize_direct_archive_mode;
use cas::{
    attach_remote_cas_fallback, hydrate_stage_and_prefetch_remote_cas,
    persist_direct_trace_and_cache_why, start_post_build_cas_and_spm_publish, wait_for_cas_push,
    DirectCasHydrationState, DirectTraceAndCacheWhyInput, PostBuildCasInputs,
    PostBuildPublishState,
};
use chrono::Utc;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};
use xcloom_cas::DirectCasSyncStats;
use xcloom_core::build_num::next_monotonic_build_number;
use xcloom_core::config::{home_dir, ApplePlatform, ExportMethod, XCLoomRepoConfig};
use xcloom_direct::{build_macos_direct, MacosDirectBuildOptions};
use xcloom_sign::SigningMaterial;

/// Wire explicit `hot_ready` and `source_tags` onto [`MacosDirectBuildOptions`], keeping
/// `direct_opts.hot_ready` bound strictly to `opts.hot_ready` rather than `build_variant.hot_ready`
/// (which also reflects `OTHER_SWIFT_FLAGS=-enable-implicit-dynamic` solely for variant work-dir
/// isolation).
pub(in crate::local_pipeline) fn apply_worker_hot_ready_direct_options(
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

enum DirectPostBuildStage {
    Build,
    Archive { build_num: String },
}

struct PreparedDirectInputs<'a> {
    ctx: LocalDirectBranchCtx<'a>,
    cfg_early: String,
    is_archive_mode: bool,
    has_explicit_signing_creds: bool,
    direct_signing_material: SigningMaterial,
    extra_settings: BTreeMap<String, String>,
    scheme_opt: Option<String>,
    team_id_eff: String,
    direct_cas_dir: PathBuf,
    build_variant: xcloom_direct::BuildVariant,
    direct_work_dir: PathBuf,
    remote_cas_cfg: Option<xcloom_cas::DirectRemoteCasConfig>,
    effective_adhoc_inspect: bool,
}

enum PrepareDirectOutcome<'a> {
    DryRun(Value),
    Ready(Box<PreparedDirectInputs<'a>>),
}

fn prepare_direct_branch_inputs<'a>(
    ctx: LocalDirectBranchCtx<'a>,
) -> Result<PrepareDirectOutcome<'a>> {
    let opts = ctx.opts;
    let repo_real = ctx.repo_real;
    let cache_base = ctx.cache_base;
    let dd_dir = ctx.dd_dir;
    let vcfg_init = ctx.vcfg_init;
    let platform_early = ctx.platform_early;
    let cfg_early = ctx.cfg_early.to_string();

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
    if let Some(cfg) = vcfg_init {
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

    let scheme_opt = if !opts.scheme.trim().is_empty() {
        validate_scheme_name(&opts.scheme)?;
        Some(opts.scheme.trim().to_string())
    } else if let Some(s) = vcfg_init
        .map(|c| c.scheme.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        validate_scheme_name(&s)?;
        Some(s)
    } else {
        let inferred = infer_default_direct_scheme_for_platform(
            repo_real,
            &ctx.project_path,
            &ctx.container_args,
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
    } else if let Some(cfg) = vcfg_init {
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
        return Ok(PrepareDirectOutcome::DryRun(json!({
            "build_id": "local_direct_dry_run",
            "status": "dry_run",
            "engine": "direct",
            "engine_requested": opts.engine.as_str(),
            "engine_fallback_reason": Value::Null,
            "mode": opts.mode,
            "scheme": scheme_opt.unwrap_or_default(),
            "configuration": cfg_early,
            "platform": platform_early.as_str(),
            "project": ctx.project_path,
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
        })));
    }

    // Remote compile-only `mode == "build"` invocations (configured via `remote_cas_config_override`
    // or explicit `adhoc_inspect`) compile/ad-hoc-sign physical `ios`/`watchos` targets without
    // requiring host Keychain/provisioning credentials, while local CLI builds and all `archive`
    // builds keep strict fail-closed `XCLOOM-DIRECT-SIGNING` enforcement.
    let effective_adhoc_inspect =
        opts.adhoc_inspect || (!is_archive_mode && opts.remote_cas_config_override.is_some());

    Ok(PrepareDirectOutcome::Ready(Box::new(
        PreparedDirectInputs {
            ctx,
            cfg_early,
            is_archive_mode,
            has_explicit_signing_creds,
            direct_signing_material,
            extra_settings,
            scheme_opt,
            team_id_eff,
            direct_cas_dir,
            build_variant,
            direct_work_dir,
            remote_cas_cfg,
            effective_adhoc_inspect,
        },
    )))
}

fn enforce_direct_device_signing_prereq(prep: &PreparedDirectInputs<'_>) -> Result<()> {
    let opts = prep.ctx.opts;
    let platform_early = prep.ctx.platform_early;
    if !matches!(platform_early, ApplePlatform::Ios | ApplePlatform::WatchOs)
        || prep.has_explicit_signing_creds
        || prep.effective_adhoc_inspect
    {
        return Ok(());
    }
    let prov_cache =
        xcloom_asc::resolve_provisioning_cache_dir(Some(&prep.ctx.cache_base.join("provisioning")))
            .unwrap_or_else(|| prep.ctx.cache_base.join("provisioning"));
    let has_parseable_project = match xcloom_direct::detect_project_kind(
        &prep.ctx.project_path,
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
            let hint_ch = if prep.is_archive_mode {
                Some(xcloom_asc::IdentityChannel::Distribution)
            } else {
                Some(xcloom_asc::IdentityChannel::Development)
            };
            let hint_target = xcloom_asc::KeychainHintTarget {
                platform: Some(platform_early),
                simulator_alternative: !prep.is_archive_mode
                    && platform_early == ApplePlatform::Ios,
            };
            if let Some(kc_err) = xcloom_asc::check_unimported_keychain_identity_error_for(
                (!prep.team_id_eff.is_empty()).then_some(prep.team_id_eff.as_str()),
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
    Ok(())
}

struct BuiltDirectOptions {
    direct_opts: MacosDirectBuildOptions,
    post_build_stage: DirectPostBuildStage,
    export_symbols: bool,
    framework_env_warnings: Vec<String>,
    script_env_ms: u128,
}

fn build_macos_direct_options(prep: &mut PreparedDirectInputs<'_>) -> Result<BuiltDirectOptions> {
    let opts = prep.ctx.opts;
    let post_build_stage = if prep.is_archive_mode {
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
                let scope_key = format!(
                    "local-{}-{}",
                    prep.ctx.repo_id,
                    prep.scheme_opt.as_deref().unwrap_or("app")
                );
                next_monotonic_build_number(&scope_key, None)
            }
        });
        prep.extra_settings
            .insert("CURRENT_PROJECT_VERSION".into(), bn.clone());
        prep.extra_settings
            .insert("ENABLE_DEBUG_DYLIB".into(), "NO".into());
        if let Some(ref ao) = opts.archive_out {
            xcloom_pack::prepare_archive_out_dir(ao, opts.overwrite)?;
        }
        DirectPostBuildStage::Archive { build_num: bn }
    } else {
        DirectPostBuildStage::Build
    };

    let t_senv = Instant::now();
    let (direct_script_env, framework_env_warnings) = resolve_direct_script_env(
        prep.ctx.repo_real,
        prep.ctx.vcfg_init,
        opts.security().lock_hooks_and_plugins,
    );
    let script_env_ms = t_senv.elapsed().as_millis();
    if !opts.quiet {
        for warning in &framework_env_warnings {
            eprintln!("xcloom (local): warning: {warning}");
        }
    }

    let project_path = std::mem::take(&mut prep.ctx.project_path);
    let direct_work_dir = std::mem::take(&mut prep.direct_work_dir);
    let mut direct_opts =
        MacosDirectBuildOptions::new(project_path, direct_work_dir, &prep.direct_cas_dir);
    direct_opts.cancel = opts.cancel.clone();
    direct_opts.progress = opts.direct_progress.clone();
    direct_opts.script_env = direct_script_env;
    direct_opts.workspace_confine_root = Some(if opts.hosted_ephemeral_vm {
        prep.ctx.repo_real.to_path_buf()
    } else {
        xcloom_direct::resolve_trusted_project_confine_root(
            prep.ctx.repo_real,
            &direct_opts.project_path,
            prep.ctx.vcfg_init,
            opts.security().untrusted_source(),
        )
    });
    if !opts.security().read_only_cache
        && !opts.hosted_ephemeral_vm
        && opts.cache_dir_override.is_none()
    {
        direct_opts.global_cache_dir = worktree_cache::global_direct_cas_dir();
    }
    direct_opts.platform = prep.ctx.platform_early;
    direct_opts.scheme_or_target = prep.scheme_opt.clone();
    direct_opts.configuration = prep.cfg_early.clone();
    direct_opts.developer_dir = prep.ctx.developer_dir.take();
    direct_opts.allow_untrusted_plugins = !opts.security().lock_hooks_and_plugins;
    direct_opts.allow_run_scripts = !opts.security().lock_hooks_and_plugins;
    direct_opts.team_id = prep.team_id_eff.clone();
    direct_opts.signing_material = prep.direct_signing_material.clone();
    direct_opts.profile_path = opts.explicit_profile.clone();
    direct_opts.extension_profile_paths = opts.extension_profiles.clone();
    direct_opts.profile_search_dirs = opts.profile_search_dirs.clone();
    if !opts.security().untrusted_source() && !opts.hosted_ephemeral_vm {
        direct_opts.provisioning_cache_dir = xcloom_asc::resolve_provisioning_cache_dir(Some(
            &prep.ctx.cache_base.join("provisioning"),
        ))
        .or_else(|| Some(prep.ctx.cache_base.join("provisioning")));
    }
    if prep.ctx.platform_early == ApplePlatform::Ios
        && !prep.effective_adhoc_inspect
        && !cfg!(test)
        && opts.cache_dir_override.is_none()
        && direct_opts.profile_search_dirs.is_empty()
    {
        if let Some(prov_cache) = xcloom_asc::resolve_provisioning_cache_dir(Some(
            &prep.ctx.cache_base.join("provisioning"),
        )) && prov_cache.is_dir()
        {
            direct_opts.profile_search_dirs.push(prov_cache);
        }
        let xcode_profs = home_dir().join("Library/MobileDevice/Provisioning Profiles");
        if xcode_profs.is_dir() {
            direct_opts.profile_search_dirs.push(xcode_profs);
        }
    }
    direct_opts.output_ipa = if prep.is_archive_mode {
        None
    } else {
        opts.out_ipa.clone()
    };
    let export_symbols = resolve_local_upload_symbols(
        opts.upload_symbols,
        prep.ctx.repo_real,
        prep.ctx.vcfg_init,
        opts.security().untrusted_source(),
        opts.fallback_config_path.as_deref(),
        &opts.mode,
    );
    direct_opts.adhoc_inspect = prep.effective_adhoc_inspect;
    direct_opts.generate_dsyms = prep.is_archive_mode && export_symbols;
    direct_opts.scheme_use = Some(if prep.is_archive_mode {
        xcloom_direct::xcscheme::SchemeUse::Archive
    } else {
        xcloom_direct::xcscheme::SchemeUse::Build
    });
    direct_opts.scheme_pre_actions_already_ran = prep.ctx.scheme_pre_actions_ran;
    direct_opts.extra_build_settings = std::mem::take(&mut prep.extra_settings);
    if let Some(ref sp) = opts.cloned_source_packages_dir {
        direct_opts.cloned_source_packages_dirs.push(sp.clone());
    }
    if let Some(dd_sp) = prep.ctx.usable_dd_source_packages.take()
        && dd_sp.is_dir()
        && !direct_opts.cloned_source_packages_dirs.contains(&dd_sp)
    {
        direct_opts.cloned_source_packages_dirs.push(dd_sp);
    }
    direct_opts.code_sign = true;
    apply_worker_hot_ready_direct_options(opts, &prep.build_variant, &mut direct_opts);
    apply_local_two_layer_direct_options(opts, &mut direct_opts);

    Ok(BuiltDirectOptions {
        direct_opts,
        post_build_stage,
        export_symbols,
        framework_env_warnings,
        script_env_ms,
    })
}

struct DirectInvariantFailedInput<'a> {
    prep: &'a PreparedDirectInputs<'a>,
    hydration: &'a DirectCasHydrationState,
    res: &'a xcloom_direct::MacosDirectBuildResult,
    push_stats: &'a DirectCasSyncStats,
    direct_call_ms: u128,
    framework_env_warnings: &'a [String],
    report: Option<&'a xcloom_pack::BundleInvariantsReport>,
    message: &'a str,
}

fn make_direct_invariant_failed_out(inp: DirectInvariantFailedInput<'_>) -> Value {
    let mut out = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: inp.prep.ctx.opts.engine,
        mode: &inp.prep.ctx.opts.mode,
        scheme: inp.prep.scheme_opt.as_deref(),
        configuration: &inp.prep.cfg_early,
        res: inp.res,
        total_seconds: inp.prep.ctx.t_start.elapsed().as_secs_f64(),
        pull_stats: &inp.hydration.pull_stats,
        push_stats: inp.push_stats,
    });
    out["direct_build_ms"] = json!(inp.direct_call_ms as u64);
    attach_framework_env_warnings(&mut out, inp.framework_env_warnings);
    attach_remote_cas_fallback(&mut out, inp.hydration.remote_cas_fallback.as_deref());
    mark_direct_report_invariant_failed(&mut out, inp.report, inp.message);
    out
}

struct DirectRunCommon<'a> {
    prep: &'a PreparedDirectInputs<'a>,
    hydration: &'a DirectCasHydrationState,
    publish: PostBuildPublishState,
    res: xcloom_direct::MacosDirectBuildResult,
    framework_env_warnings: &'a [String],
    direct_call_ms: u128,
    pre_direct_wall_ms: u64,
    t_post_direct: Instant,
    script_env_ms: u128,
    export_symbols: bool,
    pre_publish_invariants: Option<xcloom_pack::BundleInvariantsReport>,
}

async fn finalize_direct_build_mode(mut common: DirectRunCommon<'_>) -> Result<Value> {
    let opts = common.prep.ctx.opts;
    let mut push_stats = DirectCasSyncStats::default();
    let mut push_wait_ms = 0u64;
    let mut push_overlapped = false;
    if let Some(push) = common.publish.remote_push.take() {
        match common.prep.ctx.deferred_cas_push {
            Some(slot) => {
                slot.put(push);
                common.publish.cas_push_mode = Some(CAS_PUSH_MODE_OVERLAPPED);
                push_overlapped = true;
            }
            None => {
                let (stats, wait_ms) = wait_for_cas_push(push, &mut common.res.warnings).await;
                push_stats = stats;
                push_wait_ms = wait_ms;
            }
        }
    }
    let post_direct_wall_ms = common.t_post_direct.elapsed().as_millis() as u64;
    let total_seconds = common.prep.ctx.t_start.elapsed().as_secs_f64();
    let cw_scheme = common
        .prep
        .scheme_opt
        .as_deref()
        .unwrap_or(&common.res.target_name);
    let (cache_setup, cache_report, cache_explain) =
        persist_direct_trace_and_cache_why(DirectTraceAndCacheWhyInput {
            prep: common.prep,
            res: &common.res,
            pull_stats: &common.hydration.pull_stats,
            push_stats: &push_stats,
            total_seconds,
            export_ms: None,
            cw_scheme,
            trace_label: "build",
        })
        .await;
    if xcloom_direct::direct_profile_enabled() {
        eprintln!(
            "[direct-profile] pipeline_direct script_env_ms={} build_macos_direct_ms={} post_direct_ms={} total_ms={}",
            common.script_env_ms,
            common.direct_call_ms,
            common.t_post_direct.elapsed().as_millis(),
            common.prep.ctx.t_start.elapsed().as_millis()
        );
    }
    let mut out = assemble_direct_build_report(&DirectBuildReportInput {
        engine_requested: opts.engine,
        mode: &opts.mode,
        scheme: common.prep.scheme_opt.as_deref(),
        configuration: &common.prep.cfg_early,
        res: &common.res,
        total_seconds,
        pull_stats: &common.hydration.pull_stats,
        push_stats: &push_stats,
    });
    out["direct_build_ms"] = json!(common.direct_call_ms as u64);
    if push_overlapped {
        // Still uploading; the caller measures it when it waits.
        out["remote_cas_pushed"] = Value::Null;
        out["remote_cas_push_ms"] = Value::Null;
    }
    attach_direct_pipeline_timings(
        &mut out,
        &common.res,
        total_seconds,
        &DirectPipelineWallInput {
            pre_direct_wall_ms: common.pre_direct_wall_ms,
            post_direct_wall_ms,
            stage_hydrate_in_branch_ms: if common.hydration.hydrated_in_branch {
                common
                    .hydration
                    .stage_summary
                    .as_ref()
                    .map_or(0, |s| s.stage_hydrate_ms)
            } else {
                0
            },
            pull_in_branch_ms: if common.hydration.pulled_in_branch {
                common.hydration.pull_stats.remote_cas_pull_ms
            } else {
                0
            },
            push_wait_ms: if push_overlapped { 0 } else { push_wait_ms },
            host_outbox_ms: common.publish.host_outbox_ms.unwrap_or(0),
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
        common.hydration.stage_summary.as_ref(),
        common.publish.cas_push_mode,
        common.publish.host_outbox_staged,
        common.publish.host_outbox_ms,
    );
    attach_direct_perf_audit(
        &mut out,
        &common.res,
        common.hydration.remote_cas_used || common.publish.cas_push_mode.is_some(),
    );
    attach_framework_env_warnings(&mut out, common.framework_env_warnings);
    attach_remote_cas_fallback(&mut out, common.hydration.remote_cas_fallback.as_deref());
    if let Some(ref rep) = common.pre_publish_invariants {
        out["bundle_invariants"] = serde_json::to_value(rep).unwrap_or(Value::Null);
    }
    Ok(out)
}

pub async fn run_local_direct_branch(ctx: LocalDirectBranchCtx<'_>) -> Result<Value> {
    let mut prep = match prepare_direct_branch_inputs(ctx)? {
        PrepareDirectOutcome::DryRun(out) => return Ok(out),
        PrepareDirectOutcome::Ready(prep) => *prep,
    };
    enforce_direct_device_signing_prereq(&prep)?;
    let BuiltDirectOptions {
        mut direct_opts,
        post_build_stage,
        export_symbols,
        framework_env_warnings,
        script_env_ms,
    } = build_macos_direct_options(&mut prep)?;

    let mut hydration = hydrate_stage_and_prefetch_remote_cas(&mut prep, &mut direct_opts).await?;
    let cas_inputs = PostBuildCasInputs {
        build_start_sys: SystemTime::now(),
        cas_dir_for_push: direct_opts.cache_dir.clone(),
        global_cas_for_push: direct_opts.global_cache_dir.clone(),
        sp_dirs_for_push: direct_opts.cloned_source_packages_dirs.clone(),
    };

    let t_direct_call = Instant::now();
    let pre_direct_wall_ms = t_direct_call
        .saturating_duration_since(prep.ctx.t_start)
        .as_millis() as u64;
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

    // Verify single-sided bundle invariants BEFORE publishing to remote CAS, staging host outbox,
    // persisting `cache_why: ok`, or assembling an archive, so a broken Direct bundle never
    // pollutes shared caches and under `--engine auto` falls back cleanly to `xcodebuild`.
    let empty_push = DirectCasSyncStats::default();
    let pre_publish_invariants = match archive_check::check_direct_app_invariants_pre_publish(
        &res.app_path,
        prep.ctx.opts.engine,
        (!prep.is_archive_mode).then_some(res.app_path.as_path()),
    ) {
        Ok(archive_check::PrePublishInvariantsOutcome::Skipped) => None,
        Ok(archive_check::PrePublishInvariantsOutcome::Passed(rep)) => Some(rep),
        Ok(archive_check::PrePublishInvariantsOutcome::DirectFailed { report, message }) => {
            return Ok(make_direct_invariant_failed_out(
                DirectInvariantFailedInput {
                    prep: &prep,
                    hydration: &hydration,
                    res: &res,
                    push_stats: &empty_push,
                    direct_call_ms,
                    framework_env_warnings: &framework_env_warnings,
                    report: report.as_ref(),
                    message: &message,
                },
            ));
        }
        Err(err) => {
            if !prep.is_archive_mode
                && let Some(ref ipa) = res.ipa_path
            {
                let _ = fs::remove_file(ipa);
            }
            return Err(err);
        }
    };

    let publish =
        start_post_build_cas_and_spm_publish(&prep, &mut hydration, &mut res, cas_inputs).await?;
    let common = DirectRunCommon {
        prep: &prep,
        hydration: &hydration,
        publish,
        res,
        framework_env_warnings: &framework_env_warnings,
        direct_call_ms,
        pre_direct_wall_ms,
        t_post_direct,
        script_env_ms,
        export_symbols,
        pre_publish_invariants,
    };
    match post_build_stage {
        DirectPostBuildStage::Build => finalize_direct_build_mode(common).await,
        DirectPostBuildStage::Archive { build_num } => {
            finalize_direct_archive_mode(common, build_num).await
        }
    }
}

#[cfg(test)]
#[path = "../direct_tests.rs"]
mod tests;
