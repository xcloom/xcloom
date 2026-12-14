//! Environment setup, Xcode/SDK/container discovery, `product_reuse` short-circuit, warm-slot
//! preparation, and embedded local CAS server startup for `run_local_xcodebuild_branch`.

use super::cmd::{
    build_local_xcodebuild_cmd, ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer,
    LocalXcodebuildCmdInput,
};
use super::LocalXcodebuildBranchCtx;
use crate::local_pipeline::direct::resolve_local_upload_symbols;
use crate::local_pipeline::engine::{resolve_local_build_platform, resolve_local_configuration};
use crate::local_pipeline::framework_env::{
    apply_framework_env, collect_framework_env_warnings, collect_user_explicit_env_keys,
};
use crate::local_pipeline::ios_signing::{
    ensure_ios_app_signed_keychainless, should_use_keychainless_ios_build_signing,
};
use crate::local_pipeline::options::{self, LocalXcodebuildL2CasResolution};
use crate::local_pipeline::prepare_local_project_generator;
use crate::local_pipeline::remote_policy::resolve_local_asc_auth_flags;
use crate::local_pipeline::report::{
    collect_dsym_bundles, finalize_xcodebuild_pipeline_json, local_build_id,
};
use crate::local_pipeline::support::{attach_framework_env_warnings, short_unix_socket_tempdir};
use crate::local_pipeline::warm_slots::{
    absolutize_xcodebuild_paths, prepare_warm_slot, WarmSlotLease, WarmSlotPreparation,
    WarmSlotReport, WarmSlotRequest,
};
use crate::product_reuse;
use crate::scheme_discovery::{
    discover_scheme_build_configuration, discover_xcode_target_detailed,
    infer_headless_project_signing_info, HeadlessProjectSigningInfo,
};
use crate::toolchain_select::{
    inject_sdk_manifest_metadata, resolve_job_xcode_install, select_developer_dir,
    xcode_major_version,
};
use crate::worktree_cache;
use crate::zero_trust::build_scrubbed_untrusted_build_env;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use xcloom_asc::AscCredentials;
use xcloom_cas::{start_unix_cas_server, CasMetrics, CasServerHandle, HybridCasStore};
use xcloom_core::build_num::next_monotonic_build_number;
use xcloom_core::config::{ApplePlatform, ExportMethod, XCLoomRepoConfig};
use xcloom_core::toolchain::{SdkManifest, SemanticVersion, XcodeInstall};
use xcloom_direct::{BuildVariant, RepoSourceTagsOverlay};

pub(super) fn elapsed_ms(t: Instant) -> f64 {
    (t.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

pub(super) struct PreparedXcodebuildEnv {
    pub(super) opts: crate::local_pipeline::options::LocalBuildOptions,
    pub(super) repo_real: PathBuf,
    pub(super) repo_id: String,
    pub(super) t_start: Instant,
    pub(super) cache_base: PathBuf,
    pub(super) l1_dir: PathBuf,
    pub(super) dd_dir: PathBuf,
    pub(super) work_dir: PathBuf,
    pub(super) engine_fallback_reason: Option<String>,
    pub(super) vcfg: Option<XCLoomRepoConfig>,
    pub(super) resolved_local_xcode: Option<XcodeInstall>,
    pub(super) xc_major: u32,
    pub(super) pre_wt_cache: worktree_cache::LocalCacheSession,
    pub(super) build_env: HashMap<String, String>,
    pub(super) framework_env_warnings: Vec<String>,
    pub(super) platform: ApplePlatform,
    pub(super) container_args: Vec<String>,
    pub(super) scheme: String,
    pub(super) team_id: String,
    pub(super) cfg_name: String,
    pub(super) resign_id: String,
    pub(super) export_method: ExportMethod,
    pub(super) export_internal: bool,
    pub(super) export_symbols: bool,
    pub(super) use_xcode_archive: bool,
    pub(super) needs_archive_or_tf: bool,
    pub(super) build_num: String,
    pub(super) git_sha: String,
    pub(super) asc_creds: Option<AscCredentials>,
    pub(super) auth_flags: Vec<String>,
    pub(super) asc_write_log: Arc<Mutex<Vec<String>>>,
    pub(super) local_min_req: Option<String>,
    pub(super) local_sdk_manifest: Option<SdkManifest>,
    pub(super) local_resolved_min: Option<String>,
    pub(super) prov_cache_for_build: Option<PathBuf>,
    pub(super) proj_signing_info: HeadlessProjectSigningInfo,
    pub(super) effective_signing_team: String,
    pub(super) use_keychainless_ios_build_signing: bool,
    pub(super) allow_device_keychain_signing: bool,
    pub(super) build_variant: BuildVariant,
    pub(super) source_tags_cas_dir: PathBuf,
    pub(super) repo_source_tags_overlay: Option<RepoSourceTagsOverlay>,
    pub(super) comp_mode_env: Option<String>,
    pub(super) reuse: product_reuse::ReuseSession,
    pub(super) pipeline_init_ms: f64,
    pub(super) xcode_resolve_ms: f64,
    pub(super) env_and_discover_ms: f64,
    pub(super) git_and_sdk_probe_ms: f64,
}

fn discover_container_and_scheme(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    opts_scheme: &str,
    platform: ApplePlatform,
    build_env: &HashMap<String, String>,
) -> Result<(
    Vec<String>,
    String,
    crate::scheme_discovery::DiscoveredSchemeConfig,
)> {
    if let Some(cfg) = vcfg {
        let req_scheme = if !opts_scheme.is_empty() {
            opts_scheme
        } else {
            cfg.scheme.as_str()
        };
        let ca = if !cfg.workspace.is_empty() {
            vec!["-workspace".into(), cfg.workspace.clone()]
        } else if !cfg.project.is_empty() {
            vec!["-project".into(), cfg.project.clone()]
        } else {
            discover_xcode_target_detailed(repo_real, "", Some(platform), Some(build_env))?
                .container_args
        };
        let (sc, dcfg) = if !req_scheme.is_empty() {
            let dcfg = discover_scheme_build_configuration(repo_real, &ca, req_scheme);
            (req_scheme.to_string(), dcfg)
        } else {
            let det =
                discover_xcode_target_detailed(repo_real, "", Some(platform), Some(build_env))?;
            (det.scheme, det.build_configuration)
        };
        Ok((ca, sc, dcfg))
    } else {
        let det = discover_xcode_target_detailed(
            repo_real,
            opts_scheme,
            Some(platform),
            Some(build_env),
        )?;
        Ok((det.container_args, det.scheme, det.build_configuration))
    }
}

struct ArchiveAscAndSdk {
    needs_archive_or_tf: bool,
    build_num: String,
    git_sha: String,
    asc_creds: Option<AscCredentials>,
    auth_flags: Vec<String>,
    asc_write_log: Arc<Mutex<Vec<String>>>,
    local_min_req: Option<String>,
    local_sdk_manifest: Option<SdkManifest>,
    local_resolved_min: Option<String>,
    git_and_sdk_probe_ms: f64,
}

struct ArchiveSdkProbeInput<'a> {
    opts: &'a crate::local_pipeline::options::LocalBuildOptions,
    repo_real: &'a Path,
    repo_id: &'a str,
    scheme: &'a str,
    platform: ApplePlatform,
    work_dir: &'a Path,
    vcfg: Option<&'a XCLoomRepoConfig>,
    resolved_local_xcode: Option<&'a XcodeInstall>,
}

fn resolve_archive_asc_and_sdk(inp: ArchiveSdkProbeInput<'_>) -> Result<ArchiveAscAndSdk> {
    let ArchiveSdkProbeInput {
        opts,
        repo_real,
        repo_id,
        scheme,
        platform,
        work_dir,
        vcfg,
        resolved_local_xcode,
    } = inp;
    let tf_archives_dir = vcfg
        .map(|c| c.archive_store_dir.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("XCLOOM_ARCHIVE_STORE_DIR")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .map(PathBuf::from);
    let t_git_sdk = Instant::now();
    let needs_archive_or_tf = opts.mode == "archive" || opts.mode == "testflight";
    let scope_key = format!("local-{repo_id}-{scheme}");
    let build_num = opts
        .build_number
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| next_monotonic_build_number(&scope_key, tf_archives_dir.as_deref()));
    let git_sha = if needs_archive_or_tf {
        Command::new("git")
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
            .unwrap_or_else(|| "000000000".into())
    } else {
        String::new()
    };

    let asc_creds = if opts.asc_creds_override.is_some() {
        opts.asc_creds_override.clone()
    } else if needs_archive_or_tf && opts.allow_asc_writes {
        AscCredentials::discover_local()
    } else {
        None
    };
    let mut auth_flags = Vec::new();
    let asc_write_log = Arc::new(Mutex::new(Vec::<String>::new()));
    if needs_archive_or_tf {
        if opts.mode == "testflight" && !opts.dry_run && !opts.allow_asc_writes {
            bail!(
                "local testflight upload requires `--allow-asc-writes` (ASC writes are disabled by default)"
            );
        }
        if opts.mode == "testflight"
            && !opts.dry_run
            && asc_creds.is_none()
            && opts.p12_path.is_none()
        {
            bail!(
                "local testflight upload requires App Store Connect API credentials (~/.appstoreconnect or ASC_* env)"
            );
        }
        auth_flags = resolve_local_asc_auth_flags(opts.allow_asc_writes, asc_creds.as_ref());
    }

    let local_min_req = vcfg
        .and_then(|c| c.minimum_deployment_target.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(String::from);
    let local_sdk_manifest: Option<SdkManifest> = if needs_archive_or_tf || local_min_req.is_some()
    {
        resolved_local_xcode
            .map(|xc| xc.sdk_dir(platform))
            .filter(|d| d.is_dir())
            .and_then(|d| SdkManifest::load_or_probe(&d).ok())
    } else {
        None
    };
    let local_resolved_min = if let Some(ref mf) = local_sdk_manifest {
        let _ = inject_sdk_manifest_metadata(mf, local_min_req.as_deref(), None, Some(work_dir))?;
        if local_min_req.is_some() {
            Some(mf.resolve_deployment_target(local_min_req.as_deref())?)
        } else {
            None
        }
    } else if let Some(ref req_m) = local_min_req {
        Some(SemanticVersion::parse(req_m)?.to_string())
    } else {
        None
    };
    let git_and_sdk_probe_ms = elapsed_ms(t_git_sdk);

    Ok(ArchiveAscAndSdk {
        needs_archive_or_tf,
        build_num,
        git_sha,
        asc_creds,
        auth_flags,
        asc_write_log,
        local_min_req,
        local_sdk_manifest,
        local_resolved_min,
        git_and_sdk_probe_ms,
    })
}

struct IosBuildSigningMode {
    prov_cache_for_build: Option<PathBuf>,
    proj_signing_info: HeadlessProjectSigningInfo,
    effective_signing_team: String,
    use_keychainless_ios_build_signing: bool,
    allow_device_keychain_signing: bool,
}

struct IosSigningProbeInput<'a> {
    opts: &'a crate::local_pipeline::options::LocalBuildOptions,
    repo_real: &'a Path,
    cache_base: &'a Path,
    vcfg: Option<&'a XCLoomRepoConfig>,
    platform: ApplePlatform,
    scheme: &'a str,
    cfg_name: &'a str,
    team_id: &'a str,
}

fn resolve_ios_build_signing_mode(inp: IosSigningProbeInput<'_>) -> IosBuildSigningMode {
    let IosSigningProbeInput {
        opts,
        repo_real,
        cache_base,
        vcfg,
        platform,
        scheme,
        cfg_name,
        team_id,
    } = inp;
    let prov_cache_for_build =
        xcloom_asc::resolve_provisioning_cache_dir(Some(&cache_base.join("provisioning")));
    let proj_signing_info = if opts.mode == "build" && platform == ApplePlatform::Ios {
        let proj_cand = vcfg
            .and_then(|c| {
                let ws = c.workspace.trim();
                let pj = c.project.trim();
                if !ws.is_empty() {
                    Some(repo_real.join(ws))
                } else if !pj.is_empty() {
                    Some(repo_real.join(pj))
                } else {
                    None
                }
            })
            .unwrap_or_else(|| repo_real.to_path_buf());
        infer_headless_project_signing_info(&proj_cand, scheme, cfg_name, platform)
    } else {
        HeadlessProjectSigningInfo::default()
    };
    let effective_signing_team = if !team_id.trim().is_empty() {
        team_id.trim().to_string()
    } else {
        proj_signing_info.dev_team.clone().unwrap_or_default()
    };
    let use_keychainless_ios_build_signing = should_use_keychainless_ios_build_signing(
        opts,
        platform,
        &effective_signing_team,
        &proj_signing_info.bundle_ids,
        prov_cache_for_build.as_deref(),
    );
    let allow_device_keychain_signing = opts.mode == "build"
        && platform == ApplePlatform::Ios
        && !opts.security().untrusted_source()
        && !opts.adhoc_inspect
        && opts.remote_cas_config_override.is_none()
        && !use_keychainless_ios_build_signing;
    IosBuildSigningMode {
        prov_cache_for_build,
        proj_signing_info,
        effective_signing_team,
        use_keychainless_ios_build_signing,
        allow_device_keychain_signing,
    }
}

pub(super) fn prepare_xcodebuild_env(
    ctx: LocalXcodebuildBranchCtx,
) -> Result<PreparedXcodebuildEnv> {
    let LocalXcodebuildBranchCtx {
        opts,
        repo_real,
        repo_id,
        t_start,
        vcfg_init,
        platform_early: _,
        cache_base,
        l1_dir,
        dd_dir,
        work_dir,
        reuse_eligible,
        mut prefetched_tree,
        reuse_request,
        engine_fallback_reason,
        project_generator_prepared,
    } = ctx;

    let pipeline_init_ms = elapsed_ms(t_start);

    let t_xcode_resolve = Instant::now();
    let resolved_local_xcode =
        resolve_job_xcode_install(Some(&repo_real), None, vcfg_init.as_ref(), &opts.mode).ok();
    let dev_dir_init = resolved_local_xcode
        .as_ref()
        .map(|x| x.developer_dir.to_string_lossy().into_owned())
        .unwrap_or_else(select_developer_dir);
    let xc_major = resolved_local_xcode
        .as_ref()
        .map(|x| x.major)
        .unwrap_or_else(|| xcode_major_version(&dev_dir_init));
    let xcode_resolve_ms = elapsed_ms(t_xcode_resolve);

    if !project_generator_prepared
        && !opts.dry_run
        && !opts.security().lock_hooks_and_plugins
        && let Some(cfg) = &vcfg_init
        && !cfg.project_generator.trim().is_empty()
    {
        let gen_out = prepare_local_project_generator(
            &repo_real,
            Some(cfg),
            &opts.mode,
            Some(Path::new(&dev_dir_init)),
            opts.security().lock_hooks_and_plugins,
            opts.dry_run,
            opts.quiet || !opts.explain_cache,
        )?;
        if gen_out.ran {
            prefetched_tree = None;
        }
    }

    let mut pre_wt_cache =
        worktree_cache::LocalCacheSession::new(&repo_real, &dd_dir, &cache_base, &l1_dir);
    pre_wt_cache.set_untrusted_pr(opts.security().untrusted_source());
    if let Some(ref xc) = resolved_local_xcode
        && !xc.product_build_version.is_empty()
    {
        pre_wt_cache.set_xcode_build(xc.product_build_version.clone());
    }

    let t_env_discover = Instant::now();
    let mut build_env: HashMap<String, String> = if opts.security().lock_hooks_and_plugins {
        build_scrubbed_untrusted_build_env(std::env::vars())
    } else {
        pre_wt_cache.filter_env(std::env::vars())
    };
    build_env.insert(
        "PATH".into(),
        "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin".into(),
    );
    if !dev_dir_init.is_empty() {
        build_env.insert("DEVELOPER_DIR".into(), dev_dir_init);
    }

    let vcfg = vcfg_init;
    let user_explicit_keys = collect_user_explicit_env_keys(pre_wt_cache.policy(), vcfg.as_ref());
    if let Some(cfg) = &vcfg {
        for (k, v) in &cfg.build_env {
            build_env.insert(k.clone(), v.clone());
        }
    }
    let framework_env_warnings = if !opts.security().lock_hooks_and_plugins {
        apply_framework_env(&repo_real, &mut build_env, &user_explicit_keys)
            .map(|res| collect_framework_env_warnings(&res))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    if !opts.quiet {
        for warning in &framework_env_warnings {
            eprintln!("xcloom (local): warning: {warning}");
        }
    }

    let has_explicit_device_signing = opts.p12_path.is_some()
        || (opts.cert_path.is_some() && opts.key_path.is_some())
        || opts.explicit_profile.is_some()
        || opts.adhoc_inspect;
    let platform = resolve_local_build_platform(
        &opts.platform,
        vcfg.as_ref().map(|c| c.platform.as_str()),
        &opts.mode,
        has_explicit_device_signing,
        Some(&repo_real),
    )?;
    let (container_args, scheme, discovered_cfg) = discover_container_and_scheme(
        &repo_real,
        vcfg.as_ref(),
        &opts.scheme,
        platform,
        &build_env,
    )?;

    let team_id = if !opts.team_id.is_empty() {
        opts.team_id.clone()
    } else if let Some(cfg) = &vcfg {
        cfg.team_id.clone()
    } else {
        std::env::var("ASC_TEAM_ID").unwrap_or_default()
    };

    let has_explicit_config = opts
        .configuration
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
        || vcfg.as_ref().is_some_and(|c| {
            !matches!(
                c.configuration,
                xcloom_core::config::ConfigurationSpec::Empty
            )
        });
    let cfg_name = if has_explicit_config {
        resolve_local_configuration(&opts, vcfg.as_ref())
    } else if let Some(scheme_cfg) = discovered_cfg.select_for_local_mode(&opts.mode) {
        scheme_cfg.to_string()
    } else {
        resolve_local_configuration(&opts, vcfg.as_ref())
    };
    let resign_id = vcfg
        .as_ref()
        .map(|c| c.signing_identity.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".into());
    let export_method = vcfg
        .as_ref()
        .map(|c| c.export.method.parse::<ExportMethod>())
        .transpose()?
        .unwrap_or_default();
    let export_internal = vcfg
        .as_ref()
        .map(|c| c.export.internal_only)
        .unwrap_or(true);
    let export_symbols = resolve_local_upload_symbols(
        opts.upload_symbols,
        &repo_real,
        vcfg.as_ref(),
        opts.security().untrusted_source(),
        opts.fallback_config_path.as_deref(),
        &opts.mode,
    );
    if opts.mode == "testflight"
        && let Some(ref cfg) = vcfg
    {
        options::require_direct_asc_upload(cfg.export.direct_asc_upload.unwrap_or(true))?;
    }
    let use_xcode_archive = (opts.mode == "archive" || opts.mode == "testflight")
        && (opts.xcode_archive
            || vcfg
                .as_ref()
                .map(|c| c.uses_xcode_archive())
                .unwrap_or(false));

    let env_and_discover_ms = elapsed_ms(t_env_discover);

    let archive_sdk = resolve_archive_asc_and_sdk(ArchiveSdkProbeInput {
        opts: &opts,
        repo_real: &repo_real,
        repo_id: &repo_id,
        scheme: &scheme,
        platform,
        work_dir: &work_dir,
        vcfg: vcfg.as_ref(),
        resolved_local_xcode: resolved_local_xcode.as_ref(),
    })?;
    let ios_signing = resolve_ios_build_signing_mode(IosSigningProbeInput {
        opts: &opts,
        repo_real: &repo_real,
        cache_base: &cache_base,
        vcfg: vcfg.as_ref(),
        platform,
        scheme: &scheme,
        cfg_name: &cfg_name,
        team_id: &team_id,
    });

    let mut reuse = product_reuse::ReuseSession::new(
        &repo_real,
        &dd_dir,
        &cache_base,
        &platform.products_dir_name(&cfg_name),
        reuse_eligible,
    );
    reuse.set_prefetched_tree(prefetched_tree);
    reuse.set_request(
        reuse_request,
        json!({ "scheme": scheme, "platform": platform.as_str() }),
    );
    let build_variant = opts.effective_build_variant();
    let source_tags_cas_dir = if opts.security().read_only_cache {
        cache_base.join("untrusted").join("direct-cas")
    } else {
        cache_base.join("direct-cas")
    };
    let repo_source_tags_overlay = if build_variant.source_tags {
        Some(
            xcloom_direct::prepare_repo_source_tags_vfsoverlay_for_variant(
                &repo_real,
                &build_variant,
                &source_tags_cas_dir,
            )
            .context("preparing -vfsoverlay for --source-tags xcodebuild")?,
        )
    } else {
        None
    };
    let comp_mode_env = std::env::var("XCLOOM_COMPILATION_MODE").ok();

    Ok(PreparedXcodebuildEnv {
        opts,
        repo_real,
        repo_id,
        t_start,
        cache_base,
        l1_dir,
        dd_dir,
        work_dir,
        engine_fallback_reason,
        vcfg,
        resolved_local_xcode,
        xc_major,
        pre_wt_cache,
        build_env,
        framework_env_warnings,
        platform,
        container_args,
        scheme,
        team_id,
        cfg_name,
        resign_id,
        export_method,
        export_internal,
        export_symbols,
        use_xcode_archive,
        needs_archive_or_tf: archive_sdk.needs_archive_or_tf,
        build_num: archive_sdk.build_num,
        git_sha: archive_sdk.git_sha,
        asc_creds: archive_sdk.asc_creds,
        auth_flags: archive_sdk.auth_flags,
        asc_write_log: archive_sdk.asc_write_log,
        local_min_req: archive_sdk.local_min_req,
        local_sdk_manifest: archive_sdk.local_sdk_manifest,
        local_resolved_min: archive_sdk.local_resolved_min,
        prov_cache_for_build: ios_signing.prov_cache_for_build,
        proj_signing_info: ios_signing.proj_signing_info,
        effective_signing_team: ios_signing.effective_signing_team,
        use_keychainless_ios_build_signing: ios_signing.use_keychainless_ios_build_signing,
        allow_device_keychain_signing: ios_signing.allow_device_keychain_signing,
        build_variant,
        source_tags_cas_dir,
        repo_source_tags_overlay,
        comp_mode_env,
        reuse,
        pipeline_init_ms,
        xcode_resolve_ms,
        env_and_discover_ms,
        git_and_sdk_probe_ms: archive_sdk.git_and_sdk_probe_ms,
    })
}

/// Probe `product_reuse` BEFORE acquiring or syncing a warm build slot so reuse hits skip
/// slot locking, syncing, and CAS server startup completely.
pub(super) fn try_product_reuse_hit(
    env: &mut PreparedXcodebuildEnv,
) -> Result<(Option<Value>, f64)> {
    let mut pre_extra_xcode_args = env.opts.extra_xcode_args.clone();
    if let Some(ov_path) = env
        .repo_source_tags_overlay
        .as_ref()
        .and_then(|ov| ov.overlay_path.as_deref())
    {
        xcloom_direct::merge_vfsoverlay_into_xcodebuild_args(&mut pre_extra_xcode_args, ov_path);
    }
    ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
        env.opts.dev_layout,
        env.vcfg.as_ref(),
        &mut pre_extra_xcode_args,
    );

    let t_reuse_check = Instant::now();
    if !env.reuse.is_enabled() {
        return Ok((None, elapsed_ms(t_reuse_check)));
    }
    let t_pre_cache = Instant::now();
    let pre_sock_path = env.work_dir.join("cas-reuse-probe.sock");
    let pre_cas_env = xcloom_cas::xcode_build_env_for_socket(&pre_sock_path, env.xc_major);
    let pre_cache_flags = env.pre_wt_cache.prepare(
        &env.container_args,
        &pre_cas_env,
        env.xc_major,
        &env.build_env,
        env.vcfg.as_ref(),
        &pre_extra_xcode_args,
    );
    let pre_cache_prepare_ms = elapsed_ms(t_pre_cache);
    let pre_locked_packages = env.opts.locked_packages
        || ((env.opts.mode == "archive" || env.opts.mode == "testflight")
            && worktree_cache::package_resolved_path(&env.repo_real, &env.container_args)
                .is_some());
    let mut pre_cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &env.container_args,
        scheme: &env.scheme,
        cfg_name: &env.cfg_name,
        platform: env.platform,
        dd_dir: &env.dd_dir,
        archive_path: None,
        mode: &env.opts.mode,
        use_xcode_archive: env.use_xcode_archive,
        export_symbols: env.export_symbols,
        team_id: &env.team_id,
        build_num: &env.build_num,
        vcfg: env.vcfg.as_ref(),
        comp_mode_override: env.comp_mode_env.as_deref(),
        local_resolved_min: env.local_resolved_min.as_deref(),
        cache_flags: &pre_cache_flags,
        extra_xcode_args: &pre_extra_xcode_args,
        auth_flags: &env.auth_flags,
        allow_untrusted_plugins: !env.opts.security().lock_hooks_and_plugins,
        locked_packages: pre_locked_packages,
        allow_device_keychain_signing: env.allow_device_keychain_signing,
    });
    if let Some(ref custom_xc) = env.opts.xcodebuild_bin_override {
        pre_cmd[0] = custom_xc.to_string_lossy().into_owned();
    }
    let pre_reuse_xcode_build = env.pre_wt_cache.xcode_build().to_string();
    let pre_reuse_identity = product_reuse::BuildIdentity {
        command: &pre_cmd,
        build_env: &env.build_env,
        worktree: &env.repo_real,
        derived_data: &env.dd_dir,
        cache_base: &env.cache_base,
        socket_dir: pre_sock_path.parent().unwrap_or(&env.work_dir),
        xcode_build: &pre_reuse_xcode_build,
    };
    let Some(hit) = env.reuse.try_reuse(&pre_reuse_identity) else {
        return Ok((None, elapsed_ms(t_reuse_check)));
    };
    let product_reuse_check_ms = elapsed_ms(t_reuse_check);
    if !env.opts.quiet {
        println!(
            "xcloom (local): source tree and build settings match an earlier build; using its products"
        );
    }
    let mut reuse_json = env.reuse.json();
    if reuse_json["state"].as_str() == Some("cloned") {
        reuse_json["background_build"] = product_reuse::start_background_build(
            &env.cache_base
                .join("local-work")
                .join(format!("{}.background-build.log", env.repo_id)),
        );
    }
    let reuse_products_dir = env
        .dd_dir
        .join("Build")
        .join("Products")
        .join(env.platform.products_dir_name(&env.cfg_name));
    if env.use_keychainless_ios_build_signing
        && let Some(ref reused_app) = hit.app_path
    {
        let reused_path = Path::new(reused_app);
        let (_team, did_resign) = ensure_ios_app_signed_keychainless(
            reused_path,
            &env.opts,
            &env.effective_signing_team,
            env.prov_cache_for_build.as_deref(),
            &env.proj_signing_info.entitlements_by_bundle_id,
            Some(&env.dd_dir),
            &env.cfg_name,
        )
        .with_context(|| {
            format!(
                "signing reused iOS device build {} without Keychain",
                reused_path.display()
            )
        })?;
        if did_resign && let Err(e) = env.reuse.refresh_products_signature() {
            eprintln!(
                "xcloom: warning: failed to refresh product_reuse marker after signing {}: {e:#}",
                reused_path.display()
            );
        }
    }
    let reuse_dsym_paths = collect_dsym_bundles(&reuse_products_dir);
    let mut out = json!({
        "build_id": local_build_id("local_", &env.build_num),
        "status": "succeeded",
        "mode": env.opts.mode,
        "scheme": env.scheme,
        "platform": env.platform.as_str(),
        "app_path": hit.app_path,
        "dsym_paths": reuse_dsym_paths,
        "export_seconds": Value::Null,
        "upload_seconds": Value::Null,
        "total_seconds": env.t_start.elapsed().as_secs_f64(),
        "cache_hits": 0,
        "cache_misses": 0,
        "cache_hit_rate": Value::Null,
        "ipa_bytes": Value::Null,
        "build_number": "",
        "diagnostics": hit.diagnostics,
        "warnings": env.framework_env_warnings,
        "post_upload": Value::Null,
        "xcodebuild_log": Value::Null,
        "cache_setup": env.pre_wt_cache.setup_json(),
        "cache_report": Value::Null,
        "product_reuse": reuse_json,
        "warm_slot": WarmSlotReport::skipped("answered by product_reuse"),
        "phase_timings_ms": {
            "pipeline_init_ms": env.pipeline_init_ms,
            "xcode_resolve_ms": env.xcode_resolve_ms,
            "cas_server_ready_ms": 0.0,
            "env_and_discover_ms": env.env_and_discover_ms,
            "git_and_sdk_probe_ms": env.git_and_sdk_probe_ms,
            "cache_prepare_ms": pre_cache_prepare_ms,
            "product_reuse_check_ms": product_reuse_check_ms,
            "begin_build_ms": 0.0,
            "xcodebuild_ms": 0.0,
            "priors_fix_ms": 0.0,
            "post_build_collect_ms": 0.0,
        },
    });
    attach_framework_env_warnings(&mut out, &env.framework_env_warnings);
    out["variant_id"] = json!(env.build_variant.id().as_str());
    if let Some(ref ov) = env.repo_source_tags_overlay
        && (ov.swift_files_transformed > 0 || ov.tagged_sites > 0)
    {
        out["transformed_swift_files"] = json!(ov.swift_files_transformed);
        out["source_tagged_sites"] = json!(ov.tagged_sites);
    }
    finalize_xcodebuild_pipeline_json(
        &mut out,
        env.opts.engine,
        env.engine_fallback_reason.as_deref(),
        0.0,
        elapsed_ms(env.t_start),
    );
    Ok((Some(out), product_reuse_check_ms))
}

pub(super) struct PreparedExecWorkspace {
    pub(super) warm_slot_lease: Option<WarmSlotLease>,
    pub(super) warm_slot_report: WarmSlotReport,
    pub(super) exec_repo: PathBuf,
    pub(super) exec_dd: PathBuf,
    pub(super) eff_archive_out: Option<PathBuf>,
    pub(super) eff_extra_xcode_args: Vec<String>,
    pub(super) exec_source_tags_overlay: Option<RepoSourceTagsOverlay>,
}

pub(super) async fn prepare_warm_slot_and_overlay(
    env: &mut PreparedXcodebuildEnv,
) -> Result<PreparedExecWorkspace> {
    let caller_cwd = std::env::current_dir().unwrap_or_else(|_| env.repo_real.clone());
    let abs_paths_res = absolutize_xcodebuild_paths(
        &caller_cwd,
        &env.repo_real,
        env.opts.archive_out.as_deref(),
        &env.opts.extra_xcode_args,
    );
    let dd_override_active = env.opts.derived_data_dir_override.is_some()
        || std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR")
            .ok()
            .is_some_and(|s| !s.trim().is_empty());
    let ws_root_hint = env
        .vcfg
        .as_ref()
        .map(|c| c.workspace_root.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let (
        warm_slot_lease,
        warm_slot_report,
        exec_repo,
        exec_dd,
        eff_archive_out,
        mut eff_extra_xcode_args,
    ) = match abs_paths_res {
        Err(reason) => (
            None,
            WarmSlotReport::skipped(reason),
            env.repo_real.clone(),
            env.dd_dir.clone(),
            env.opts.archive_out.clone(),
            env.opts.extra_xcode_args.clone(),
        ),
        Ok((abs_arch, abs_extra)) => {
            let req = WarmSlotRequest {
                caller_repo: env.repo_real.clone(),
                cache_dir: env.cache_base.clone(),
                workspace_root: ws_root_hint,
                no_warm_slots: env.opts.no_warm_slots,
                untrusted_pr: env.opts.security().untrusted_source(),
                derived_data_override: dd_override_active,
                quiet: env.opts.quiet,
            };
            let prep = tokio::task::spawn_blocking(move || prepare_warm_slot(&req))
                .await
                .context("warm build slot preparation task failed")?;
            match prep {
                WarmSlotPreparation::Active { lease, report } => {
                    let slot_src = lease.src_dir().to_path_buf();
                    let slot_dd = lease.derived_data_dir().to_path_buf();
                    (Some(lease), report, slot_src, slot_dd, abs_arch, abs_extra)
                }
                WarmSlotPreparation::Skipped(report) => (
                    None,
                    report,
                    env.repo_real.clone(),
                    env.dd_dir.clone(),
                    env.opts.archive_out.clone(),
                    env.opts.extra_xcode_args.clone(),
                ),
            }
        }
    };

    let exec_source_tags_overlay = if env.build_variant.source_tags {
        if exec_repo == env.repo_real {
            env.repo_source_tags_overlay.take()
        } else {
            Some(
                xcloom_direct::prepare_repo_source_tags_vfsoverlay_for_variant(
                    &exec_repo,
                    &env.build_variant,
                    &env.source_tags_cas_dir,
                )
                .context("preparing -vfsoverlay for --source-tags warm-slot xcodebuild")?,
            )
        }
    } else {
        None
    };
    if let Some(ov_path) = exec_source_tags_overlay
        .as_ref()
        .and_then(|ov| ov.overlay_path.as_deref())
    {
        xcloom_direct::merge_vfsoverlay_into_xcodebuild_args(&mut eff_extra_xcode_args, ov_path);
    }
    ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
        env.opts.dev_layout,
        env.vcfg.as_ref(),
        &mut eff_extra_xcode_args,
    );

    Ok(PreparedExecWorkspace {
        warm_slot_lease,
        warm_slot_report,
        exec_repo,
        exec_dd,
        eff_archive_out,
        eff_extra_xcode_args,
        exec_source_tags_overlay,
    })
}

pub(super) struct StartedLocalCas {
    pub(super) sock_tmp: tempfile::TempDir,
    pub(super) sock_path: PathBuf,
    pub(super) _sock_lock: Option<worktree_cache::ActivityLock>,
    pub(super) l2_cas: LocalXcodebuildL2CasResolution,
    pub(super) cas_handle: CasServerHandle,
    pub(super) cas_env: Vec<(String, String)>,
    pub(super) cas_metrics: Arc<CasMetrics>,
    pub(super) cas_server_ready_ms: f64,
}

pub(super) fn start_local_cas_server(
    env: &mut PreparedXcodebuildEnv,
    exec_dd: &Path,
) -> Result<StartedLocalCas> {
    let t_cas_ready = Instant::now();
    let sock_tmp = short_unix_socket_tempdir()?;
    let (sock_path, sock_lock) = if env.opts.security().read_only_cache {
        (sock_tmp.path().join("cas-untrusted.sock"), None)
    } else {
        worktree_cache::stable_cas_socket(exec_dd, sock_tmp.path())
    };
    let l2_cas = options::resolve_local_xcodebuild_l2_s3_cas(
        env.opts.remote_cas_disabled,
        env.opts.remote_cas_url.as_deref(),
        env.opts.remote_cas_read_only,
        env.opts.security().untrusted_source(),
        &env.repo_real,
        env.opts.fallback_config_path.as_deref(),
    );
    if let Some(note) = l2_cas.note() {
        if !env.opts.quiet {
            eprintln!("xcloom (local): note: {note}");
        }
        env.framework_env_warnings.push(note.to_string());
    }
    let cas_xcode_build = env
        .resolved_local_xcode
        .as_ref()
        .map(|x| x.product_build_version.as_str())
        .unwrap_or("");
    let cas_sdk_ver = env
        .local_sdk_manifest
        .as_ref()
        .map(|m| m.sdk_version.as_str())
        .unwrap_or("");
    let cas_opts = options::build_local_xcodebuild_cas_options(
        env.opts.security().read_only_cache,
        cas_xcode_build,
        cas_sdk_ver,
        &l2_cas,
    );
    let cas_store = HybridCasStore::new_with_options(
        env.l1_dir.clone(),
        env.work_dir.join("cas-materialized"),
        l2_cas.s3_config().cloned(),
        cas_opts,
    )?;
    let cas_handle = start_unix_cas_server(&sock_path, cas_store)?;
    let cas_env = cas_handle.xcode_build_env_for(env.xc_major);
    let cas_metrics = cas_handle.metrics.clone();
    let cas_server_ready_ms = elapsed_ms(t_cas_ready);
    Ok(StartedLocalCas {
        sock_tmp,
        sock_path,
        _sock_lock: sock_lock,
        l2_cas,
        cas_handle,
        cas_env,
        cas_metrics,
        cas_server_ready_ms,
    })
}

pub(super) fn build_exec_cache_session(
    env: PreparedXcodebuildEnv,
    exec_repo: &Path,
    exec_dd: &Path,
    has_warm_slot: bool,
) -> (PreparedXcodebuildEnv, worktree_cache::LocalCacheSession) {
    if has_warm_slot {
        let mut sess = worktree_cache::LocalCacheSession::new(
            exec_repo,
            exec_dd,
            &env.cache_base,
            &env.l1_dir,
        );
        sess.set_caller_worktree(env.repo_real.clone());
        sess.set_untrusted_pr(env.opts.security().untrusted_source());
        if let Some(ref xc) = env.resolved_local_xcode
            && !xc.product_build_version.is_empty()
        {
            sess.set_xcode_build(xc.product_build_version.clone());
        }
        if !env.opts.security().lock_hooks_and_plugins {
            let _ = sess.filter_env(std::env::vars());
        }
        (env, sess)
    } else {
        let mut env = env;
        let empty_session = worktree_cache::LocalCacheSession::new(
            &env.repo_real,
            &env.dd_dir,
            &env.cache_base,
            &env.l1_dir,
        );
        let pre = std::mem::replace(&mut env.pre_wt_cache, empty_session);
        (env, pre)
    }
}
