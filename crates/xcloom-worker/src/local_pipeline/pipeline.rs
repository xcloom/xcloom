//! `run_local_pipeline`: the local build / archive / TestFlight pipeline entry point.

use super::*;
use crate::toolchain_select::*;
use crate::*;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};

/// Strictly read-only probe of `<cache_base>/provisioning` to determine whether cached signing
/// credentials cover the project's inferred bundle IDs for Direct Engine device builds/archives.
/// Returns `(store_hit, effective_team_id)` without modifying disk or prompting Keychain.
#[allow(clippy::too_many_arguments)]
pub fn probe_local_direct_device_signing(
    cache_base: &Path,
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    cfg_name: &str,
    platform: ApplePlatform,
    mode: &str,
    explicit_team_id: &str,
) -> (bool, String) {
    let prov_cache_opt =
        xcloom_asc::resolve_provisioning_cache_dir(Some(&cache_base.join("provisioning")));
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
    let (bundle_ids, proj_dev_team) =
        crate::scheme_discovery::infer_headless_project_bundle_ids_and_team(
            &proj_cand, scheme, cfg_name, platform,
        );
    let eff_team = if !explicit_team_id.trim().is_empty() {
        explicit_team_id.trim().to_string()
    } else if let Some(cfg_team) = vcfg.map(|c| c.team_id.trim()).filter(|s| !s.is_empty()) {
        cfg_team.to_string()
    } else {
        proj_dev_team.unwrap_or_default()
    };
    let mut store_hit = false;
    if let Some(ref prov_cache) = prov_cache_opt
        && prov_cache.is_dir()
        && !bundle_ids.is_empty()
    {
        let channels: &[xcloom_sign::profile::ProfileChannel] = if mode == "archive" {
            &[
                xcloom_sign::profile::ProfileChannel::AppStore,
                xcloom_sign::profile::ProfileChannel::AdHoc,
                xcloom_sign::profile::ProfileChannel::Development,
            ]
        } else {
            &[
                xcloom_sign::profile::ProfileChannel::Development,
                xcloom_sign::profile::ProfileChannel::AdHoc,
            ]
        };
        for &ch in channels {
            let req = xcloom_asc::LocalSigningResolveRequest {
                cache_root: prov_cache.clone(),
                team_id: (!eff_team.is_empty()).then(|| eff_team.clone()),
                channel: ch,
                bundle_ids: bundle_ids.clone(),
                required_device_udid: None,
                entitlements_by_bundle_id: BTreeMap::new(),
                require_refresh_margin: false,
                certificate_type: None,
                now_unix: None,
            };
            if xcloom_asc::resolve_local_signing_bundle_readonly(&req).is_ok() {
                store_hit = true;
                break;
            }
        }
    }
    (store_hit, eff_team)
}

pub async fn run_local_pipeline(opts: LocalBuildOptions) -> Result<Value> {
    xcloom_core::cache_root::warn_if_cache_volume_low();
    // Checked before the build so an unusable --products-dir fails in seconds, not after it.
    let products = match opts.products_dir.as_deref().filter(|_| !opts.dry_run) {
        Some(dir) => {
            let repo_for_cfg = if !opts.repo_dir.as_os_str().is_empty() {
                opts.repo_dir.as_path()
            } else {
                Path::new(".")
            };
            let cfg_for_products = super::resolve_local_configuration_for_project(
                opts.configuration.as_deref(),
                &opts.mode,
                opts.resolved_repo_config.as_ref(),
                repo_for_cfg,
                Some(opts.scheme.as_str()),
                None,
            );
            Some((
                super::products_dir::prepare_products_root(dir, &opts.mode)?,
                cfg_for_products,
            ))
        }
        None => None,
    };
    // The engine's output is mutable. Keep its writer lock through the last read,
    // including the copy to a caller's private --products-dir on a receipt hit.
    let mut build_lock = None;
    let mut report = Box::pin(run_local_pipeline_inner(opts, &mut build_lock)).await?;
    report::fill_bundle_id_from_app(&mut report);
    if let Some((root, configuration)) = products {
        super::products_dir::place_products(&mut report, &root, &configuration)?;
    }
    Ok(report)
}

async fn run_local_pipeline_inner(
    opts: LocalBuildOptions,
    build_lock: &mut Option<worktree_cache::ActivityLock>,
) -> Result<Value> {
    let repo_candidate = if !opts.repo_dir.as_os_str().is_empty() {
        opts.repo_dir.clone()
    } else if let Some(p) = opts.prebuilt_ipa.as_ref().or(opts.archive_path.as_ref()) {
        p.parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    } else {
        PathBuf::from(".")
    };
    let repo_real = fs::canonicalize(&repo_candidate)
        .with_context(|| format!("resolving repo {}", repo_candidate.display()))?;
    let repo_id = xcloom_core::config::repo_id_for_dir(&repo_real);
    let t_start = Instant::now();

    let vcfg_init = match opts.resolved_repo_config.clone() {
        Some(cfg) => Some(cfg),
        None => XCLoomRepoConfig::load_optional(&repo_real)?,
    };

    if opts.security().untrusted_source() {
        validate_local_untrusted_pr_inputs(
            &repo_real,
            &opts.mode,
            vcfg_init.as_ref(),
            &opts.extra_xcode_args,
        )?;
    }

    let has_explicit_device_signing = opts.p12_path.is_some()
        || (opts.cert_path.is_some() && opts.key_path.is_some())
        || opts.explicit_profile.is_some()
        || opts.adhoc_inspect;
    let platform_early = resolve_local_build_platform(
        &opts.platform,
        vcfg_init.as_ref().map(|c| c.platform.as_str()),
        &opts.mode,
        has_explicit_device_signing,
        Some(&repo_real),
    )?;
    if !opts.scheme.trim().is_empty() {
        validate_scheme_name(&opts.scheme)?;
    }
    let scheme_early = if !opts.scheme.trim().is_empty() {
        opts.scheme.trim().to_string()
    } else {
        vcfg_init
            .as_ref()
            .map(|c| c.scheme.trim().to_string())
            .unwrap_or_default()
    };
    if !scheme_early.is_empty() {
        validate_scheme_name(&scheme_early)?;
    }

    let explicit_container = super::spm_resolve::explicit_container_override(
        &repo_real,
        vcfg_init.as_ref(),
        &opts.extra_xcode_args,
    )?
    .map(|(_, p)| p);

    let t_prereq = Instant::now();
    let mut prereq_warnings: Vec<String> = Vec::new();
    if !opts.dry_run && opts.prebuilt_ipa.is_none() && opts.archive_path.is_none() {
        let mut prereq_env: HashMap<String, String> = HashMap::new();
        if !opts.security().lock_hooks_and_plugins {
            let policy = worktree_cache::CachePolicy::from_process_env();
            let (stable_env, _) = worktree_cache::stable_build_env(std::env::vars(), &policy);
            prereq_env = stable_env;
            if let Some(cfg) = &vcfg_init {
                for (k, v) in &cfg.build_env {
                    prereq_env.insert(k.clone(), v.clone());
                }
            }
        }
        match check_local_framework_prerequisites_with_env_and_container(
            &repo_real,
            Some(&prereq_env),
            explicit_container.as_deref(),
        ) {
            Ok(warnings) => {
                if !opts.quiet {
                    for w in &warnings {
                        eprintln!("xcloom (local): warning: {w}");
                    }
                }
                prereq_warnings = warnings;
            }
            Err(err) => {
                let msg = format!("{err:#}");
                let diagnostics = extract_direct_engine_diagnostics(&msg, Some(&repo_real), 50);
                return Ok(json!({
                    "ok": false,
                    "build_id": "local_preflight",
                    "status": "failed",
                    "engine": Value::Null,
                    "engine_requested": opts.engine.as_str(),
                    "engine_fallback_reason": Value::Null,
                    "mode": opts.mode,
                    "scheme": scheme_early,
                    "platform": platform_early.as_str(),
                    "total_seconds": t_start.elapsed().as_secs_f64(),
                    "diagnostics": diagnostics,
                    "warnings": [],
                    "error": msg,
                }));
            }
        }
    }

    if opts.adhoc_inspect && !opts.suppress_adhoc_inspect_warning {
        if !opts.quiet {
            eprintln!("xcloom (local): warning: {ADHOC_INSPECT_WARNING}");
        }
        prereq_warnings.push(ADHOC_INSPECT_WARNING.to_string());
    }

    let cache_base = opts
        .cache_dir_override
        .clone()
        .unwrap_or_else(xcloom_core::cache_root::cache_root);
    let cas_override = std::env::var("XCLOOM_LOCAL_CAS_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let dd_override = opts.derived_data_dir_override.clone().or_else(|| {
        std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    });
    let (l1_dir, dd_dir, work_dir, build_lock_path) = resolve_local_pipeline_dirs_with_overrides(
        &cache_base,
        &repo_id,
        opts.security().untrusted_source(),
        cas_override,
        dd_override,
        opts.work_dir_override.clone(),
    );
    // What this request is, before anything is derived from it (see `product_reuse::request_digest`).
    // Computed lazily so uncontended Direct Engine builds never walk/hash the entire repository
    // tree or spawn an extra `xcodebuild -version` when `product_reuse` is only consulted on lock
    // contention or the `xcodebuild` fallback branch.
    let reuse_eligible =
        opts.mode == "build" && !opts.security().untrusted_source() && !opts.dry_run;
    let compute_reuse_prefetch = || -> (
        Option<product_reuse::TreeFingerprint>,
        Option<String>,
        Vec<String>,
    ) {
        if !(reuse_eligible && product_reuse::enabled_from_env()) {
            return (None, None, Vec::new());
        }
        let policy = worktree_cache::CachePolicy::from_process_env();
        let (mut stable_env, _) = worktree_cache::stable_build_env(std::env::vars(), &policy);
        stable_env.insert(
            "PATH".into(),
            "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin".into(),
        );
        let user_explicit_keys = collect_user_explicit_env_keys(&policy, vcfg_init.as_ref());
        if let Some(cfg) = &vcfg_init {
            for (k, v) in &cfg.build_env {
                stable_env.insert(k.clone(), v.clone());
            }
        }
        let fw_warnings = match apply_framework_env_for_container(
            &repo_real,
            &mut stable_env,
            &user_explicit_keys,
            explicit_container.as_deref(),
        ) {
            Ok(res) => res
                .map(|r| collect_framework_env_warnings(&r))
                .unwrap_or_default(),
            Err(err) => {
                return (None, None, vec![format!("{err:#}")]);
            }
        };
        let mut own_env: Vec<(String, String)> = std::env::vars()
            .filter(|(k, _)| {
                (k.starts_with("XCLOOM_") || k.starts_with("VELOX_") || k == "DEVELOPER_DIR")
                    && k != product_reuse::ENV_REUSE
                    && k != product_reuse::ENV_PREWARM
            })
            .collect();
        own_env.sort();
        let xcode =
            resolve_job_xcode_install(Some(&repo_real), None, vcfg_init.as_ref(), &opts.mode)
                .map(|x| x.developer_dir.to_string_lossy().into_owned())
                .unwrap_or_else(|_| select_developer_dir());
        let dep_store = product_reuse::dep_snapshot_store_root(&cache_base);
        let tree =
            product_reuse::tree_fingerprint_with_snapshot_store(&repo_real, Some(&dep_store)).ok();
        let req = tree.as_ref().map(|t| {
            let parts = build_product_reuse_request_parts(
                &opts,
                vcfg_init.as_ref(),
                &stable_env,
                &own_env,
                &xcode_build_version(&xcode),
                &dd_dir,
            );
            product_reuse::request_digest_from_tree(t, &parts)
        });
        (tree, req, fw_warnings)
    };
    let mut prefetched_tree: Option<product_reuse::TreeFingerprint> = None;
    let mut reuse_request: Option<String> = None;
    let lock = match worktree_cache::ActivityLock::try_exclusive(&build_lock_path) {
        Some(lock) => lock,
        None => {
            // Another build of this worktree is running (usually the background build started
            // after a clone). The clone an identical request was given is still valid.
            // The background build itself must not take this way out: it can start before the
            // command that spawned it has released the lock, and its job is the real build.
            if !product_reuse::background_rebuild_from_env() {
                let (_tree, req_opt, prefetched_fw_warnings) = compute_reuse_prefetch();
                reuse_request = req_opt;
                if let Some((hit, report, answer)) = reuse_request
                    .as_deref()
                    .and_then(|req| product_reuse::cloned_answer_for_request(&dd_dir, req))
                {
                    if !opts.quiet {
                        for warning in &prefetched_fw_warnings {
                            eprintln!("xcloom (local): warning: {warning}");
                        }
                    }
                    let cloned_dsyms = hit
                        .app_path
                        .as_deref()
                        .and_then(|p| Path::new(p).parent())
                        .map(report::collect_dsym_bundles)
                        .unwrap_or_default();
                    let mut out = json!({
                        "build_id": "local_reused",
                        "status": "succeeded",
                        "mode": opts.mode,
                        "scheme": answer["scheme"],
                        "platform": answer["platform"],
                        "app_path": hit.app_path,
                        "dsym_paths": cloned_dsyms,
                        "export_seconds": Value::Null,
                        "upload_seconds": Value::Null,
                        "total_seconds": t_start.elapsed().as_secs_f64(),
                        "cache_hits": 0,
                        "cache_misses": 0,
                        "cache_hit_rate": Value::Null,
                        "ipa_bytes": Value::Null,
                        "build_number": "",
                        "diagnostics": hit.diagnostics,
                        "warnings": prefetched_fw_warnings,
                        "post_upload": Value::Null,
                        "xcodebuild_log": Value::Null,
                        "cache_setup": Value::Null,
                        "cache_report": Value::Null,
                        "product_reuse": report,
                    });
                    if opts.mode != "build" {
                        out["archive_seconds"] = json!(t_start.elapsed().as_secs_f64());
                    }
                    attach_framework_env_warnings(&mut out, &prefetched_fw_warnings);
                    attach_prereq_warnings(&mut out, &prereq_warnings);
                    return Ok(out);
                }
            }
            if !opts.quiet {
                eprintln!(
                    "xcloom (local): waiting for another build of this worktree to finish..."
                );
            }
            // Another build may mutate the worktree while we wait; invalidate any prefetched tree.
            prefetched_tree = None;
            worktree_cache::ActivityLock::exclusive_blocking(&build_lock_path).with_context(
                || format!("cannot acquire build lock {}", build_lock_path.display()),
            )?
        }
    };
    *build_lock = Some(lock);
    prepare_local_work_dir(&work_dir)?;

    let prereq_ms = t_prereq.elapsed().as_millis();
    let t_gen = Instant::now();
    let mut project_generator_prepared = false;
    if opts.prebuilt_ipa.is_none() && opts.archive_path.is_none() {
        let extra_dev_dir = opts
            .extra_xcode_args
            .iter()
            .rev()
            .find_map(|arg| arg.strip_prefix("DEVELOPER_DIR="))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let gen_out = prepare_local_project_generator(
            &repo_real,
            vcfg_init.as_ref(),
            &opts.mode,
            extra_dev_dir.as_deref(),
            opts.security().lock_hooks_and_plugins,
            opts.dry_run,
            opts.quiet || !opts.explain_cache,
        )?;
        project_generator_prepared = gen_out.ran
            || gen_out.skipped_fresh
            || opts.security().lock_hooks_and_plugins
            || opts.dry_run;
        if gen_out.ran {
            prefetched_tree = None;
        }
        // Printed even with --json (stderr): agents rely on --json and would miss a stale project.
        if let Some(warning) = gen_out.warning {
            eprintln!("xcloom (local): warning: {warning}");
        }
    }

    // Resolve `auto` engine on macOS via fast subprocess-free preflight; fall back explicitly to
    // `xcodebuild` (recording `engine_fallback_reason` + stderr note, never silent!).
    let mut has_direct_device_signing = opts.p12_path.is_some()
        || (opts.cert_path.is_some() && opts.key_path.is_some())
        || opts.adhoc_inspect;
    let mut cli_ws_arg: Option<String> = None;
    let mut cli_proj_arg: Option<String> = None;
    {
        let mut i = 0usize;
        while i + 1 < opts.extra_xcode_args.len() {
            match opts.extra_xcode_args[i].as_str() {
                "-workspace" => {
                    let v = opts.extra_xcode_args[i + 1].trim();
                    if !v.is_empty() {
                        cli_ws_arg = Some(v.to_string());
                    }
                    i += 2;
                    continue;
                }
                "-project" => {
                    let v = opts.extra_xcode_args[i + 1].trim();
                    if !v.is_empty() {
                        cli_proj_arg = Some(v.to_string());
                    }
                    i += 2;
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
    }
    let effective_vcfg_for_preflight: Option<XCLoomRepoConfig> =
        if cli_ws_arg.is_some() || cli_proj_arg.is_some() {
            let mut c = vcfg_init.clone().unwrap_or_default();
            if let Some(ref ws) = cli_ws_arg {
                c.workspace = ws.clone();
                c.project.clear();
            } else if let Some(ref pj) = cli_proj_arg {
                c.project = pj.clone();
                c.workspace.clear();
            }
            Some(c)
        } else {
            vcfg_init.clone()
        };
    let cfg_early = resolve_local_configuration_for_project(
        opts.configuration.as_deref(),
        &opts.mode,
        effective_vcfg_for_preflight.as_ref(),
        &repo_real,
        Some(&scheme_early),
        None,
    );
    if !has_direct_device_signing
        && !opts.security().untrusted_source()
        && ((platform_early == ApplePlatform::Ios && opts.mode == "build")
            || (opts.mode == "archive"
                && super::engine_select::xcodebuild_only_reason(
                    &super::engine_select::XcodebuildOnlySwitches::from_options(
                        &opts,
                        effective_vcfg_for_preflight.as_ref(),
                    ),
                )
                .is_none()))
    {
        let prov_cache_opt =
            xcloom_asc::resolve_provisioning_cache_dir(Some(&cache_base.join("provisioning")));
        let (mut store_hit, eff_team) = probe_local_direct_device_signing(
            &cache_base,
            &repo_real,
            effective_vcfg_for_preflight.as_ref(),
            &scheme_early,
            &cfg_early,
            platform_early,
            &opts.mode,
            &opts.team_id,
        );
        if !store_hit
            && let Some(ref prov_cache) = prov_cache_opt
            && let Some(ref prof_path) = opts.explicit_profile
            && let Ok(pm) = xcloom_sign::ProvisioningProfileMeta::from_file(prof_path)
            && matches!(
                xcloom_asc::match_cached_cert_for_explicit_profile_readonly(
                    prov_cache,
                    (!eff_team.is_empty()).then_some(eff_team.as_str()),
                    &pm,
                ),
                Ok(xcloom_asc::ExplicitProfileStoreLookup::Matched { .. })
            )
        {
            store_hit = true;
        }
        if store_hit {
            has_direct_device_signing = true;
        } else {
            let hint_ch = if opts.mode == "archive" {
                Some(xcloom_asc::IdentityChannel::Distribution)
            } else {
                Some(xcloom_asc::IdentityChannel::Development)
            };
            let hint_target = xcloom_asc::KeychainHintTarget {
                platform: Some(platform_early),
                simulator_alternative: opts.mode == "build" && platform_early == ApplePlatform::Ios,
            };
            if let Some(kc_err) = xcloom_asc::check_unimported_keychain_identity_error_for(
                (!eff_team.is_empty()).then_some(eff_team.as_str()),
                hint_ch,
                prov_cache_opt.as_deref(),
                None,
                &hint_target,
            ) {
                return Err(kc_err.into());
            }
        }
    }
    let gen_ms = t_gen.elapsed().as_millis();
    let t_preflight = Instant::now();
    // Best-effort CLI local-dev SwiftPM bare-repo cache restore (`POST /v1/spm-cache/presign`,
    // `SpmCacheTrustLevel::LocalDev`, `use_cli_endpoint = true`). Falls back to normal local
    // resolution when offline, unauthenticated, or unconnected, and records its structured outcome
    // in the build report / `perf_audit`.
    let mut cli_spm_report = if opts.dry_run {
        json!({ "status": "skipped_dry_run" })
    } else if opts.security().untrusted_source() {
        json!({ "status": "skipped_untrusted" })
    } else if opts.cli_remote_spm_cache.is_none() {
        json!({ "status": "skipped_unconfigured" })
    } else if opts.cloned_source_packages_dir.is_some() {
        json!({ "status": "skipped_cloned_source_packages" })
    } else {
        json!({ "status": "skipped_no_package_resolved" })
    };
    let cli_spm_cfg = opts
        .cli_remote_spm_cache
        .clone()
        .filter(|_| !opts.dry_run && !opts.security().untrusted_source());
    let mut cli_spm_ctx: Option<(PathBuf, String, String, bool)> = None;
    if let Some(ref rcfg) = cli_spm_cfg
        && opts.cloned_source_packages_dir.is_none()
    {
        let (early_dev_dir, early_xcode_build) = resolve_early_xcode_build_and_dev_dir(
            &repo_real,
            effective_vcfg_for_preflight.as_ref(),
            &opts.mode,
            &opts.extra_xcode_args,
        );
        let early_resolved = resolve_direct_container_args_and_path(
            &repo_real,
            effective_vcfg_for_preflight.as_ref(),
            &opts.extra_xcode_args,
        )
        .ok()
        .and_then(|(ca, _)| crate::worktree_cache::package_resolved_path(&repo_real, &ca))
        .or_else(|| {
            crate::worktree_cache::standalone_spm_package_resolved_path(&repo_real, &repo_real)
        });
        if let Some(rp) = early_resolved {
            let local_ready =
                crate::worktree_cache::expected_spm_snapshot_key(Some(&rp), &early_xcode_build)
                    .ok()
                    .flatten()
                    .is_some_and(|k| {
                        crate::worktree_cache::source_packages_matches_key(&dd_dir, &k)
                    });
            let probed_swift =
                crate::toolchain_select::probe_swift_version_for_dev_dir_with_ephemeral(
                    early_dev_dir.as_deref(),
                    false,
                );
            let swift_ver = remote_spm_cache::sanitize_key_segment(&probed_swift, "unknown");
            let bare_hit = if local_ready {
                cli_spm_report = json!({ "status": "local_ready" });
                true
            } else {
                match remote_spm_cache::restore_bare_spm_cache_best_effort(
                    &cache_base,
                    &dd_dir,
                    Some(&rp),
                    &early_xcode_build,
                    &swift_ver,
                    &remote_spm_cache::SpmCacheTrustLevel::LocalDev,
                    Some(rcfg),
                )
                .await
                {
                    remote_spm_cache::BareSpmRestoreOutcome::Hit {
                        namespace,
                        repo_count,
                        file_count,
                        elapsed_ms,
                    } => {
                        cli_spm_report = json!({
                            "status": "hit",
                            "namespace": namespace,
                            "repo_count": repo_count,
                            "file_count": file_count,
                            "elapsed_ms": elapsed_ms,
                        });
                        true
                    }
                    remote_spm_cache::BareSpmRestoreOutcome::Miss { reason, elapsed_ms } => {
                        let status = if reason.to_ascii_lowercase().contains("offline")
                            || reason.contains("Connect")
                            || reason.contains("timed out")
                            || reason.contains("POST ")
                        {
                            "skipped_offline"
                        } else {
                            "miss"
                        };
                        cli_spm_report = json!({
                            "status": status,
                            "reason": reason,
                            "elapsed_ms": elapsed_ms,
                        });
                        false
                    }
                }
            };
            cli_spm_ctx = Some((rp, early_xcode_build, swift_ver, bare_hit));
        }
    }
    let attach_cli_spm_report = |out: &mut Value, report: &Value| {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("cli_spm_cache".into(), report.clone());
            if let Some(pa) = obj.get_mut("perf_audit").and_then(|v| v.as_object_mut()) {
                pa.insert("cli_spm_cache".into(), report.clone());
            }
        }
    };
    let record_save_outcome =
        |report: &mut Value, outcome: remote_spm_cache::BareSpmSaveOutcome| {
            let (save_status, save_ns) = match outcome {
                remote_spm_cache::BareSpmSaveOutcome::Saved { namespace, .. } => {
                    ("saved", Some(namespace))
                }
                remote_spm_cache::BareSpmSaveOutcome::SkippedEmpty => ("skipped_empty", None),
                remote_spm_cache::BareSpmSaveOutcome::SkippedUntrusted => {
                    ("skipped_untrusted", None)
                }
                remote_spm_cache::BareSpmSaveOutcome::SkippedReadOnly => {
                    ("skipped_read_only", None)
                }
                remote_spm_cache::BareSpmSaveOutcome::SkippedOversized { .. } => {
                    ("skipped_oversized", None)
                }
                remote_spm_cache::BareSpmSaveOutcome::SkippedUnsupported { .. } => {
                    ("skipped_unsupported", None)
                }
            };
            if let Some(obj) = report.as_object_mut() {
                obj.insert("save_status".into(), json!(save_status));
                if let Some(ns) = save_ns {
                    obj.insert("save_namespace".into(), json!(ns));
                }
            }
        };
    let spm_resolve_bin = opts
        .xcodebuild_bin_override
        .as_deref()
        .unwrap_or_else(|| Path::new("/usr/bin/xcodebuild"));
    let engine_decision = select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
        opts: &opts,
        repo_real: &repo_real,
        cache_base: &cache_base,
        dd_dir: &dd_dir,
        effective_vcfg: effective_vcfg_for_preflight.as_ref(),
        scheme_early: &scheme_early,
        platform_early,
        cfg_early: &cfg_early,
        has_direct_device_signing,
        has_xcodebuild_override: opts.xcodebuild_bin_override.is_some(),
        spm_resolve_xcodebuild_bin: spm_resolve_bin,
        spm_seed_enabled: direct_spm_seed_enabled(),
        auto_resolve_spm_enabled: direct_auto_resolve_spm_enabled(),
        is_macos_host: cfg!(target_os = "macos"),
    })
    .await;
    if xcloom_direct::direct_profile_enabled() {
        eprintln!(
            "[direct-profile] pipeline_pre prereq_ms={} gen_ms={} preflight_ms={} total_pre_ms={}",
            prereq_ms,
            gen_ms,
            t_preflight.elapsed().as_millis(),
            t_start.elapsed().as_millis()
        );
    }
    let effective_engine = engine_decision.engine;
    let mut engine_fallback_reason = engine_decision.fallback_reason;
    if let Some(err) = engine_decision.invalid_input_error {
        if !opts.dry_run {
            let resolved_scheme = if !scheme_early.trim().is_empty() {
                scheme_early.clone()
            } else {
                direct::infer_default_direct_scheme(
                    &repo_real,
                    &engine_decision.project_path,
                    &engine_decision.container_args,
                )
                .unwrap_or_default()
            };
            let failed_cw = json!({
                "status": "failed",
                "engine": if opts.engine == LocalBuildEngine::Direct || effective_engine == LocalBuildEngine::Direct {
                    "direct"
                } else {
                    effective_engine.as_str()
                },
                "scheme": resolved_scheme,
                "worktree": repo_real,
                "cache_base": cache_base,
                "error": format!("{err}"),
                "recorded_at_unix": chrono::Utc::now().timestamp(),
            });
            let _ = crate::cache_explain::write_cache_why_record(&work_dir, &failed_cw);
        }
        return Err(err.into());
    }
    if let Some(err) = engine_decision.direct_spm_resolve_error {
        if !opts.dry_run {
            let failed_cw = json!({
                "status": "failed",
                "engine": "direct",
                "scheme": scheme_early,
                "worktree": repo_real,
                "cache_base": cache_base,
                "error": err,
                "recorded_at_unix": chrono::Utc::now().timestamp(),
            });
            let _ = crate::cache_explain::write_cache_why_record(&work_dir, &failed_cw);
        }
        return Err(anyhow::anyhow!("{err}"));
    }

    if effective_engine == LocalBuildEngine::Direct {
        let effective_direct_scheme = if !scheme_early.trim().is_empty() {
            scheme_early.clone()
        } else {
            direct::infer_default_direct_scheme(
                &repo_real,
                &engine_decision.project_path,
                &engine_decision.container_args,
            )
            .unwrap_or_default()
        };
        let res = Box::pin(direct::run_local_direct_branch(
            direct::LocalDirectBranchCtx {
                opts: &opts,
                repo_real: &repo_real,
                repo_id: &repo_id,
                cache_base: &cache_base,
                dd_dir: &dd_dir,
                work_dir: &work_dir,
                vcfg_init: vcfg_init.as_ref(),
                platform_early,
                cfg_early: &cfg_early,
                resolved_package_path: engine_decision.resolved_package_path,
                xcode_build: engine_decision.xcode_build,
                developer_dir: engine_decision.developer_dir,
                project_path: engine_decision.project_path,
                container_args: engine_decision.container_args,
                usable_dd_source_packages: engine_decision.usable_dd_source_packages,
                spm_verified_for_publish: engine_decision.spm_verified_for_publish,
                spm_published_early: engine_decision.spm_published_early,
                scheme_pre_actions_ran: engine_decision.scheme_pre_actions_ran,
                prewarmed_cas_prefetch: None,
                stage_hydration_summary: None,
                deferred_cas_push: None,
                t_start,
            },
        ))
        .await;
        match res {
            Ok(mut val) => {
                if let Some(inv_fallback_reason) = evaluate_direct_post_build_invariants(
                    opts.engine,
                    &opts.mode,
                    opts.dry_run,
                    &mut val,
                ) {
                    engine_fallback_reason = Some(inv_fallback_reason);
                } else {
                    if val["status"].as_str() == Some("succeeded")
                        && let (Some(rcfg), Some((rp, xb, sv, false))) =
                            (&cli_spm_cfg, &cli_spm_ctx)
                    {
                        let outcome = remote_spm_cache::save_bare_spm_cache_best_effort(
                            &cache_base,
                            &dd_dir,
                            Some(rp.as_path()),
                            xb,
                            sv,
                            &remote_spm_cache::SpmCacheTrustLevel::LocalDev,
                            Some(rcfg),
                            false,
                        )
                        .await;
                        record_save_outcome(&mut cli_spm_report, outcome);
                    }
                    attach_cli_spm_report(&mut val, &cli_spm_report);
                    attach_prereq_warnings(&mut val, &prereq_warnings);
                    return Ok(val);
                }
            }
            Err(err) => {
                if let Some(inv_fb) = DirectInvariantFallbackError::find(&err) {
                    engine_fallback_reason = Some(inv_fb.reason.clone());
                } else {
                    let msg = format!("{err:#}");
                    let effective_direct_scheme =
                        failed_direct_build_scheme(&effective_direct_scheme, &err);
                    if !opts.dry_run {
                        let failed_cw = json!({
                            "status": "failed",
                            "engine": "direct",
                            "scheme": effective_direct_scheme,
                            "worktree": repo_real,
                            "cache_base": cache_base,
                            "error": msg,
                            "recorded_at_unix": chrono::Utc::now().timestamp(),
                        });
                        let _ = crate::cache_explain::write_cache_why_record(&work_dir, &failed_cw);
                    }
                    if xcloom_asc::KeychainExportError::find(&err).is_some()
                        || xcloom_direct::DirectInvalidInputError::find(&err).is_some()
                        || super::RemoteCacheUnreachable::find(&err).is_some()
                    {
                        return Err(err);
                    }
                    let is_prebuild_policy_err = msg.contains("XCLOOM-DIRECT-SIGNING")
                        || msg.contains("XCLOOM-DIRECT-UNSUPPORTED");
                    if is_prebuild_policy_err {
                        return Err(anyhow::Error::new(LocalPipelineEngineError::new(
                            LocalBuildEngine::Direct,
                            None,
                            err,
                        )));
                    } else {
                        let diagnostics =
                            extract_direct_engine_diagnostics(&msg, Some(&repo_real), 50);
                        let mut out = json!({
                            "ok": false,
                            "build_id": "local_direct",
                            "status": "failed",
                            "mode": opts.mode,
                            "engine": "direct",
                            "engine_requested": opts.engine.as_str(),
                            "engine_fallback_reason": Value::Null,
                            "scheme": effective_direct_scheme,
                            "platform": platform_early.as_str(),
                            "total_seconds": t_start.elapsed().as_secs_f64(),
                            "diagnostics": diagnostics,
                            "warnings": [],
                            "error": msg,
                        });
                        attach_prereq_warnings(&mut out, &prereq_warnings);
                        return Ok(out);
                    }
                }
            }
        }
    }

    if reuse_request.is_none() {
        let (tree, req_opt, _) = compute_reuse_prefetch();
        prefetched_tree = tree;
        reuse_request = req_opt;
    }

    let fallback_for_err = engine_fallback_reason.clone();
    let cache_base_for_save = cache_base.clone();
    let dd_dir_for_save = dd_dir.clone();
    let mut xc_out = Box::pin(xcodebuild::run_local_xcodebuild_branch(
        xcodebuild::LocalXcodebuildBranchCtx {
            opts,
            repo_real,
            repo_id,
            t_start,
            vcfg_init,
            platform_early,
            cache_base,
            l1_dir,
            dd_dir,
            work_dir,
            reuse_eligible,
            prefetched_tree,
            reuse_request,
            engine_fallback_reason,
            project_generator_prepared,
        },
    ))
    .await
    .map_err(|err| {
        if xcloom_asc::KeychainExportError::find(&err).is_some() {
            err
        } else {
            anyhow::Error::new(LocalPipelineEngineError::new(
                LocalBuildEngine::Xcodebuild,
                fallback_for_err,
                err,
            ))
        }
    })?;
    if xc_out["status"].as_str() == Some("succeeded")
        && let (Some(rcfg), Some((rp, xb, sv, false))) = (&cli_spm_cfg, &cli_spm_ctx)
    {
        let outcome = remote_spm_cache::save_bare_spm_cache_best_effort(
            &cache_base_for_save,
            &dd_dir_for_save,
            Some(rp.as_path()),
            xb,
            sv,
            &remote_spm_cache::SpmCacheTrustLevel::LocalDev,
            Some(rcfg),
            false,
        )
        .await;
        record_save_outcome(&mut cli_spm_report, outcome);
    }
    attach_cli_spm_report(&mut xc_out, &cli_spm_report);
    attach_prereq_warnings(&mut xc_out, &prereq_warnings);
    Ok(xc_out)
}

/// Pure request parts hashed into `product_reuse::request_digest_from_tree`, including the
/// 3D `BuildVariantId` so `source_tags: false` vs `true` (and `hot_ready` / `dev_layout`) never
/// collide in `product_reuse`.
pub(super) fn build_product_reuse_request_parts(
    opts: &LocalBuildOptions,
    vcfg: Option<&XCLoomRepoConfig>,
    stable_env: &HashMap<String, String>,
    own_env: &[(String, String)],
    xcode_build: &str,
    dd_dir: &Path,
) -> Vec<String> {
    vec![
        opts.mode.clone(),
        opts.scheme.clone(),
        opts.platform.clone(),
        opts.team_id.clone(),
        opts.effective_build_variant().id().to_string(),
        opts.extra_xcode_args.join("\u{1}"),
        serde_json::to_string(&vcfg).unwrap_or_default(),
        worktree_cache::env_fingerprint(stable_env),
        product_reuse::framework_tool_identities_digest(stable_env),
        format!("{own_env:?}"),
        xcode_build.to_string(),
        dd_dir.to_string_lossy().into_owned(),
    ]
}

/// The `scheme` a failed direct build reports: the scheme it built, or, for a SwiftPM package
/// (which has none), the target the engine was building when it failed, so the summary names
/// it instead of "the app".
fn failed_direct_build_scheme(scheme: &str, err: &anyhow::Error) -> String {
    if !scheme.trim().is_empty() {
        return scheme.to_string();
    }
    xcloom_direct::DirectBuildTarget::find(err)
        .map(|t| t.name.clone())
        .unwrap_or_default()
}

/// Typed error returned by `direct.rs` when single-sided bundle invariants fail under
/// `--engine auto` BEFORE CAS publishing, `cache_why` recording, `--archive-out` commit, or IPA
/// export, so `run_local_pipeline_inner` falls back cleanly to `xcodebuild`.
#[derive(Debug)]
pub(super) struct DirectInvariantFallbackError {
    pub(super) reason: String,
}

impl std::fmt::Display for DirectInvariantFallbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for DirectInvariantFallbackError {}

impl DirectInvariantFallbackError {
    pub(super) fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }

    pub(super) fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|c| c.downcast_ref::<Self>())
    }
}

/// Mark a Direct Engine build JSON report failed with `bundle_invariant_failed` while preserving
/// the `.app` path on disk for inspection under explicit `--engine direct`.
pub(super) fn mark_direct_report_invariant_failed(
    val: &mut Value,
    report: Option<&xcloom_pack::BundleInvariantsReport>,
    message: &str,
) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    obj.insert("ok".into(), json!(false));
    obj.insert("status".into(), json!("failed"));
    obj.insert(
        "error".into(),
        json!({
            "code": "bundle_invariant_failed",
            "message": message,
            "exit_code": 1,
        }),
    );
    if let Some(rep) = report {
        obj.insert(
            "bundle_invariants".into(),
            serde_json::to_value(rep).unwrap_or(Value::Null),
        );
    }
    let warnings = obj
        .entry("warnings".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(arr) = warnings.as_array_mut() {
        if let Some(rep) = report {
            for v in &rep.violations {
                arr.push(Value::String(format!(
                    "bundle invariant {} ({}): {}",
                    v.rule_id, v.bundle, v.detail
                )));
            }
        } else {
            arr.push(Value::String(message.to_string()));
        }
    }
}

/// Run single-sided bundle invariants (`INV-001`..`INV-011`) on a Direct Engine `.app` bundle
/// in `build` mode (`archive` mode validates inside `direct.rs` while the archive is still staged,
/// before committing `--archive-out` or exporting an `.ipa`).
///
/// - Under `--engine auto`: any violation, missing `.app`, or unreadable bundle removes the broken
///   `.app` (when present) and returns `Some(reason)` so the pipeline falls back cleanly to
///   `xcodebuild`.
/// - Under `--engine direct`: preserves the `.app` on disk for diagnosis, attaches
///   `bundle_invariants`, and marks the report failed (`ok: false`, `status: "failed"`,
///   `error.code: "bundle_invariant_failed"`).
pub(super) fn evaluate_direct_post_build_invariants(
    engine_requested: LocalBuildEngine,
    mode: &str,
    dry_run: bool,
    val: &mut Value,
) -> Option<String> {
    if dry_run || mode == "archive" || val["status"].as_str() != Some("succeeded") {
        return None;
    }
    // Already verified pre-publish inside `direct.rs` when `bundle_invariants` is populated.
    if val
        .get("bundle_invariants")
        .and_then(|v| v.get("ok"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return None;
    }
    let Some(app_path_str) = val["app_path"].as_str().filter(|s| !s.trim().is_empty()) else {
        let msg = "direct post-build invariant failed: Direct build succeeded without an app_path"
            .to_string();
        if engine_requested == LocalBuildEngine::Auto {
            return Some(msg);
        }
        mark_direct_report_invariant_failed(val, None, &msg);
        return None;
    };
    let app_path = PathBuf::from(app_path_str);
    let expects_app_bundle = app_path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("app"));
    if !expects_app_bundle {
        if app_path.exists() {
            return None;
        }
        let msg = format!(
            "direct post-build invariant failed: Direct build output missing at {}",
            app_path.display()
        );
        if engine_requested == LocalBuildEngine::Auto {
            return Some(msg);
        }
        mark_direct_report_invariant_failed(val, None, &msg);
        return None;
    }
    if !app_path.is_dir() {
        let msg = format!(
            "direct post-build invariant failed: expected .app bundle directory missing at {}",
            app_path.display()
        );
        if engine_requested == LocalBuildEngine::Auto {
            return Some(msg);
        }
        mark_direct_report_invariant_failed(val, None, &msg);
        return None;
    }
    match xcloom_pack::check_bundle_invariants(&app_path) {
        Ok(rep) if rep.ok => {
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "bundle_invariants".into(),
                    serde_json::to_value(&rep).unwrap_or(Value::Null),
                );
            }
            None
        }
        Ok(rep) => {
            let msg = format!("direct post-build invariant failed: {}", rep.summary_line());
            if engine_requested == LocalBuildEngine::Auto {
                let _ = std::fs::remove_dir_all(&app_path);
                return Some(msg);
            }
            mark_direct_report_invariant_failed(val, Some(&rep), &msg);
            None
        }
        Err(err) => {
            let msg = format!("direct post-build invariant check error: {err:#}");
            if engine_requested == LocalBuildEngine::Auto {
                let _ = std::fs::remove_dir_all(&app_path);
                return Some(msg);
            }
            mark_direct_report_invariant_failed(val, None, &msg);
            None
        }
    }
}

#[cfg(test)]
#[path = "pipeline_tests.rs"]
mod tests;
