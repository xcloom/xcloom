use super::app_bundle::{
    assemble_and_sign_app_bundle, persist_debug_app_hot_index, AppBundleAssembleSpec,
    CompiledMainAppObjects,
};
use super::*;
use crate::direct_profile_enabled;
use crate::pbxproj_build::{
    compute_object_cache_toolchain_digest, detect_project_kind, require_target_bundle_id,
    split_shell_words, LinuxProjectKind, PbxProject, PbxScriptStage, PbxSourceFile,
    ResolvedPbxTarget, SourceLanguage,
};
use crate::spm_graph::{collect_and_reconcile_pbx_spm_seeds, FullSpmGraph, StatHashCache};
use crate::spm_macros::{
    discover_host_swift_plugin_dirs, enforce_zero_trust_spm_tree, swiftc_host_plugin_args,
};
use crate::unsupported::{enforce_supported_inputs, UnsupportedInput, PRODUCT_TYPE_AGGREGATE};
use crate::xcodegen::{
    parse_xcodegen_file, xcodegen_resolve_scheme_target_hint, xcodegen_scheme_unsupported_inputs,
};
use crate::xcscheme::resolve_scheme_blueprint_name;
use anyhow::{bail, Result};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_sign::{ProvisioningProfileMeta, SigningMaterial};

fn make_direct_trace_span(
    name: impl Into<String>,
    category: &str,
    target: &str,
    start_ms: f64,
    duration_ms: f64,
    cached: bool,
) -> xcloom_core::trace::BuildTraceSpan {
    xcloom_core::trace::BuildTraceSpan {
        id: String::new(),
        name: name.into(),
        category: category.to_string(),
        target: target.to_string(),
        file: None,
        start_ms,
        duration_ms,
        cached,
        lane: 0,
        max_rss_bytes: None,
        cpu_time_ms: None,
    }
}

/// Return true when `shared_module_cache` contains no warmed Clang PCM hash bucket subdirectory
/// yet. Must be checked BEFORE writing `Session.modulevalidation` (otherwise a directory listing
/// sees `Session.modulevalidation` and falsely reports the cache as warm).
pub(super) fn is_module_cache_cold(shared_module_cache: &Path) -> bool {
    fs::read_dir(shared_module_cache)
        .map(|rd| !rd.flatten().any(|ent| ent.path().is_dir()))
        .unwrap_or(true)
}

#[allow(clippy::too_many_arguments)]
fn spawn_aligned_cold_sdk_pcm_prewarm(
    tc: &MacosDirectToolchain,
    shared_module_cache: &Path,
    session_file: Option<&Path>,
    prewarm_triple: &str,
    swift_version: &str,
    extra_c_defs: Vec<String>,
    is_debug: bool,
    emit_debug_info: bool,
) -> (
    super::toolchain::PcmPrewarmGate,
    Option<std::thread::JoinHandle<u64>>,
) {
    let pcm_gate: Arc<(Mutex<bool>, Condvar)> = Arc::new((Mutex::new(false), Condvar::new()));
    let fe_p = tc
        .swift_frontend_bin
        .clone()
        .unwrap_or_else(|| tc.swiftc_bin.clone());
    let sdk_p = tc.sdk_path.clone();
    let sdk_ver = tc.sdk_version.clone();
    let mc_p = shared_module_cache.to_path_buf();
    let sf_opt = session_file.map(Path::to_path_buf);
    let dev_p = tc.developer_dir.clone();
    let trip = prewarm_triple.to_string();
    let sv = swift_version.to_string();
    let plat = tc.platform;
    let gate = Arc::clone(&pcm_gate);
    let handle = std::thread::spawn(move || {
        let tp = Instant::now();
        // Tier 1 (~0.8s): warm Foundation + Darwin/CoreFoundation PCMs and immediately release
        // root Swift targets (~2s earlier than waiting on UIKit+SwiftUI).
        let _ = run_sdk_pcm_prewarm_invocation(
            &fe_p,
            &sdk_p,
            &sdk_ver,
            &dev_p,
            plat,
            &mc_p,
            sf_opt.as_deref(),
            &trip,
            &sv,
            &extra_c_defs,
            is_debug,
            emit_debug_info,
            "import Foundation\n",
            "fnd",
        );
        let ms = tp.elapsed().as_millis() as u64;
        let (lock, cv) = &*gate;
        *lock.lock().unwrap() = true;
        cv.notify_all();
        // Tier 2 (non-blocking background): warm UIKit/AppKit + SwiftUI PCMs concurrently before
        // downstream UI modules compile.
        let _ = run_sdk_pcm_prewarm_invocation(
            &fe_p,
            &sdk_p,
            &sdk_ver,
            &dev_p,
            plat,
            &mc_p,
            sf_opt.as_deref(),
            &trip,
            &sv,
            &extra_c_defs,
            is_debug,
            emit_debug_info,
            sdk_pcm_ui_imports(plat),
            "ui",
        );
        ms
    });
    (pcm_gate, Some(handle))
}

struct LoadedAppProject {
    resolved_kind: LinuxProjectKind,
    resolved_project_path: PathBuf,
    proj: PbxProject,
    effective_target_hint: Option<String>,
    /// The `.xcscheme` the scheme resolved to (`None` for XcodeGen or a bare target name).
    scheme_file: Option<PathBuf>,
    /// The parsed `.xcworkspace` of a workspace build.
    workspace: Option<crate::xcworkspace::ParsedXcWorkspace>,
    repo_cfg: Option<XCLoomRepoConfig>,
    /// Root every project path must stay under (the trusted repository root, or the project).
    confine_root: PathBuf,
}

fn load_app_project_with_cache_mode(
    opts: &MacosDirectBuildOptions,
    tc: &MacosDirectToolchain,
    stat_cache: &StatHashCache,
    bypass_pbx_cache: bool,
) -> Result<LoadedAppProject> {
    let (resolved_kind, resolved_project_path) =
        detect_project_kind(&opts.project_path, opts.project_kind)?;

    let mut effective_extra_settings = opts.extra_build_settings.clone();
    if !tc.host_os_build.is_empty()
        && !effective_extra_settings.contains_key("BUILD_MACHINE_OS_BUILD")
    {
        effective_extra_settings.insert("BUILD_MACHINE_OS_BUILD".into(), tc.host_os_build.clone());
    }
    let hint_team = if !opts.team_id.is_empty() {
        opts.team_id.clone()
    } else {
        opts.signing_material
            .certificate_team_id()
            .unwrap_or_default()
    };
    if !hint_team.is_empty() && !effective_extra_settings.contains_key("DEVELOPMENT_TEAM") {
        effective_extra_settings.insert("DEVELOPMENT_TEAM".into(), hint_team);
    }
    if opts.hot_ready {
        let cur_swift = effective_extra_settings
            .get("OTHER_SWIFT_FLAGS")
            .cloned()
            .unwrap_or_else(|| "$(inherited)".to_string());
        if !split_shell_words(&cur_swift)
            .iter()
            .any(|t| t == "-enable-implicit-dynamic")
        {
            effective_extra_settings.insert(
                "OTHER_SWIFT_FLAGS".into(),
                format!("{cur_swift} -Xfrontend -enable-implicit-dynamic"),
            );
        }
        let cur_ld = effective_extra_settings
            .get("OTHER_LDFLAGS")
            .cloned()
            .unwrap_or_else(|| "$(inherited)".to_string());
        if !split_shell_words(&cur_ld)
            .iter()
            .any(|t| t == "-interposable" || t == "-Wl,-interposable")
        {
            effective_extra_settings.insert(
                "OTHER_LDFLAGS".into(),
                format!("{cur_ld} -Wl,-interposable"),
            );
        }
    }

    let (proj, effective_target_hint, scheme_file, workspace, confine_root) = match resolved_kind {
        LinuxProjectKind::XcWorkspace => {
            let confine_root = opts.workspace_confine_root.clone().or_else(|| {
                let ws_root = super::preflight::resolve_workspace_confine_root(
                    &opts.project_path,
                    &resolved_project_path,
                );
                let repo_base = ws_root.as_deref().unwrap_or_else(|| {
                    if opts.project_path.is_dir()
                        && opts.project_path.extension().and_then(|s| s.to_str())
                            != Some("xcworkspace")
                    {
                        &opts.project_path
                    } else {
                        opts.project_path.parent().unwrap_or(&opts.project_path)
                    }
                });
                let untrusted_pr =
                    !opts.allow_untrusted_plugins || xcloom_core::config::is_untrusted_pr_env();
                let vcfg = xcloom_core::config::XCLoomRepoConfig::load_optional_with_policy(
                    repo_base,
                    untrusted_pr,
                )
                .ok()
                .flatten();
                Some(super::preflight::resolve_trusted_project_confine_root(
                    repo_base,
                    &resolved_project_path,
                    vcfg.as_ref(),
                    !opts.allow_run_scripts,
                ))
            });
            let ws = if bypass_pbx_cache {
                let ws_real = fs::canonicalize(&resolved_project_path)
                    .unwrap_or_else(|_| resolved_project_path.clone());
                let confine_canon = confine_root
                    .as_deref()
                    .map(|r| fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf()));
                crate::pbxproj_build::parse_xcworkspace_project_graph(
                    &ws_real,
                    confine_canon.as_deref(),
                    opts.scheme_or_target.as_deref(),
                    |xcodeproj_dir, member_confine| {
                        PbxProject::parse_xcodeproj_for_platform_confined(
                            xcodeproj_dir,
                            &opts.configuration,
                            opts.platform,
                            Some(&tc.sdk_version),
                            &effective_extra_settings,
                            member_confine,
                        )
                    },
                )?
            } else {
                super::preflight::load_or_parse_xcworkspace_cached_confined(
                    &resolved_project_path,
                    confine_root.as_deref(),
                    opts.scheme_or_target.as_deref(),
                    &opts.configuration,
                    opts.platform,
                    &tc.sdk_version,
                    &effective_extra_settings,
                    &opts.cache_dir,
                    stat_cache,
                )?
            };
            let confine = confine_root.unwrap_or_else(|| ws.merged_project.source_root.clone());
            (
                ws.merged_project,
                ws.effective_target_hint,
                ws.scheme_file,
                Some(ws.workspace),
                confine,
            )
        }
        LinuxProjectKind::XcodeProj => {
            let xcodeproj_dir = if resolved_project_path.file_name().and_then(|s| s.to_str())
                == Some("project.pbxproj")
            {
                resolved_project_path
                    .parent()
                    .unwrap_or(&resolved_project_path)
                    .to_path_buf()
            } else {
                resolved_project_path.clone()
            };
            let confine_root = opts.workspace_confine_root.clone().or_else(|| {
                let repo_base = xcodeproj_dir.parent().unwrap_or(&xcodeproj_dir);
                let untrusted_pr =
                    !opts.allow_untrusted_plugins || xcloom_core::config::is_untrusted_pr_env();
                let vcfg = xcloom_core::config::XCLoomRepoConfig::load_optional_with_policy(
                    repo_base,
                    untrusted_pr,
                )
                .ok()
                .flatten();
                Some(super::preflight::resolve_trusted_project_confine_root(
                    repo_base,
                    &xcodeproj_dir,
                    vcfg.as_ref(),
                    !opts.allow_run_scripts,
                ))
            });
            let proj = crate::pbxproj_build::parse_xcodeproj_with_subprojects_graph(
                &resolved_project_path,
                confine_root.as_deref(),
                |xp_dir, member_confine| {
                    if bypass_pbx_cache {
                        PbxProject::parse_xcodeproj_for_platform_confined(
                            xp_dir,
                            &opts.configuration,
                            opts.platform,
                            Some(&tc.sdk_version),
                            &effective_extra_settings,
                            member_confine,
                        )
                    } else {
                        super::preflight::load_or_parse_xcodeproj_cached_confined(
                            xp_dir,
                            &opts.configuration,
                            opts.platform,
                            &tc.sdk_version,
                            &effective_extra_settings,
                            &opts.cache_dir,
                            stat_cache,
                            Some(member_confine),
                        )
                    }
                },
            )
            .map_err(|e| anyhow::anyhow!(super::preflight::explain_confine_root_error(&e)))?;
            let confine = confine_root.unwrap_or_else(|| proj.source_root.clone());
            let scheme_hint = opts.scheme_or_target.as_deref().map(|s| {
                if proj
                    .targets
                    .iter()
                    .any(|t| !t.is_aggregate() && (t.name == s || t.product_name == s))
                {
                    s.to_string()
                } else {
                    resolve_scheme_blueprint_name(&xcodeproj_dir, s, Some(&confine))
                        .unwrap_or_else(|| s.to_string())
                }
            });
            let scheme_file = opts
                .scheme_or_target
                .as_deref()
                .and_then(|s| crate::xcscheme::xcodeproj_scheme_file(&xcodeproj_dir, s));
            (proj, scheme_hint, scheme_file, None, confine)
        }
        LinuxProjectKind::XcodeGen => {
            let mut proj = parse_xcodegen_file(
                &resolved_project_path,
                &opts.configuration,
                Some(&tc.sdk_version),
            )?;
            apply_extra_build_settings_to_targets(&mut proj, &effective_extra_settings)?;
            let confine = proj.source_root.clone();
            let hint = opts
                .scheme_or_target
                .as_deref()
                .and_then(|s| {
                    xcodegen_resolve_scheme_target_hint(
                        &resolved_project_path,
                        &proj.source_root,
                        s,
                        &proj,
                    )
                })
                .or_else(|| opts.scheme_or_target.clone());
            (proj, hint, None, None, confine)
        }
        LinuxProjectKind::SwiftPackage => {
            bail!(
                "internal: standalone Package.swift builds are dispatched directly to build_standalone_spm_direct"
            );
        }
        LinuxProjectKind::Auto => unreachable!(),
    };

    // Note: `XcodeProj` and `XcWorkspace` already evaluate `effective_extra_settings` through
    // `SettingsStack` (expanding `$(inherited)` cleanly), while `XcodeGen` calls
    // `apply_extra_build_settings_to_targets` above. Re-applying here would duplicate or clobber
    // target flags.

    let repo_cfg = if opts.allow_untrusted_plugins {
        XCLoomRepoConfig::load_optional_with_policy(
            &proj.source_root,
            xcloom_core::config::is_untrusted_pr_env(),
        )
        .ok()
        .flatten()
    } else {
        None
    };

    Ok(LoadedAppProject {
        resolved_kind,
        resolved_project_path,
        proj,
        effective_target_hint,
        scheme_file,
        workspace,
        repo_cfg,
        confine_root,
    })
}

struct PlannedAppTargets<'a> {
    app_target: &'a ResolvedPbxTarget,
    build_order: Vec<&'a ResolvedPbxTarget>,
    watchos_companion_apps: Vec<&'a ResolvedPbxTarget>,
    delegated_target_ids: BTreeSet<String>,
    /// Why each delegated target goes to xcodebuild.
    delegated_issues: Vec<UnsupportedInput>,
    warnings: Vec<String>,
}

fn plan_app_targets_and_validate<'a>(
    proj: &'a PbxProject,
    opts: &MacosDirectBuildOptions,
    resolved_kind: LinuxProjectKind,
    resolved_project_path: &Path,
    effective_target_hint: Option<&str>,
    scheme_issues: Vec<UnsupportedInput>,
    specs: &crate::product_spec::live::ActiveXcodeSpecs,
) -> Result<PlannedAppTargets<'a>> {
    let trusted_scripts = opts.allow_untrusted_plugins && opts.allow_run_scripts;
    if let Some(reason) = super::preflight::detect_unknown_configuration_error(
        resolved_kind,
        resolved_project_path,
        proj,
        &opts.configuration,
    ) {
        return Err(DirectInvalidInputError::unknown_configuration(reason).into());
    }
    let app_target = match proj.select_application_target(effective_target_hint) {
        Ok(t) => t,
        Err(e) => {
            if let Some(reason) = super::preflight::detect_unknown_scheme_error(
                resolved_kind,
                resolved_project_path,
                proj,
                opts.scheme_or_target.as_deref().unwrap_or(""),
            ) {
                return Err(DirectInvalidInputError::unknown_scheme(reason).into());
            }
            return Err(e);
        }
    };
    let full_build_order = proj.topological_build_order(&app_target.id)?;
    let mut warnings: Vec<String> = Vec::new();

    // On iOS and iOS Simulator builds, detect embedded watchOS companion app targets so we
    // compile them against `WatchOS.sdk` / `WatchSimulator.sdk`, embed under `<App>.app/Watch/`,
    // sign appropriately, and emit matching `.dSYM`s.
    let (watchos_companion_apps, watchos_owned_ids) =
        collect_watchos_companion_targets(proj, app_target, opts.platform);

    // Filter out cross-platform companion targets (e.g. watchOS targets on iOS Simulator builds).
    let mut build_order: Vec<&ResolvedPbxTarget> = Vec::new();
    for t in full_build_order {
        if t.id != app_target.id && !target_supports_platform(t, opts.platform) {
            if !watchos_owned_ids.contains(t.id.as_str()) {
                warnings.push(format!(
                    "skipped cross-platform dependency target '{}' (not targeting {})",
                    t.name,
                    opts.platform.as_str()
                ));
            }
            continue;
        }
        build_order.push(t);
    }

    let plan_targets_with_watch =
        extend_plan_targets_with_watch(proj, &build_order, &watchos_owned_ids);
    let untrusted_source_build = opts.untrusted_pr
        || !opts.allow_untrusted_plugins
        || xcloom_core::config::is_untrusted_pr_env();
    let mut plan_issues = filter_direct_plan_unsupported_inputs(
        proj,
        app_target,
        &plan_targets_with_watch,
        trusted_scripts,
        opts.platform,
        specs,
        super::eligibility::EligibilityContext {
            untrusted_source_build,
            developer_dir: opts.developer_dir.as_deref(),
        },
    );
    plan_issues.extend(scheme_issues);
    if resolved_kind == LinuxProjectKind::XcodeGen {
        let scheme_use = opts.scheme_use.unwrap_or(crate::xcscheme::SchemeUse::Build);
        plan_issues.extend(xcodegen_scheme_unsupported_inputs(
            resolved_project_path,
            &proj.source_root,
            opts.scheme_or_target.as_deref().unwrap_or(""),
            &build_order,
            scheme_use,
        ));
    }

    // Layer 2: Per-Target Hybrid Delegation isolates exotic dependency targets rather than
    // failing the entire build when `trusted_scripts` is enabled on `.xcodeproj`/`.xcworkspace`.
    let DelegationPlan {
        delegated_ids: delegated_target_ids,
        delegated_issues,
        remaining: remaining_issues,
    } = plan_hybrid_delegation(
        &[app_target],
        &build_order,
        plan_issues,
        trusted_scripts && resolved_kind != LinuxProjectKind::XcodeGen,
    );

    if !opts.allow_untrusted_plugins {
        enforce_zero_trust_spm_tree(
            &proj.source_root,
            &proj.source_root,
            Some(&opts.work_dir),
            false,
        )?;
        let packages_dir = proj.source_root.join("Packages");
        if packages_dir.is_dir() {
            enforce_zero_trust_spm_tree(
                &packages_dir,
                &proj.source_root,
                Some(&opts.work_dir),
                true,
            )?;
        }
    }
    warnings.extend(enforce_supported_inputs(
        &remaining_issues,
        &opts.allow_unsupported,
    )?);

    Ok(PlannedAppTargets {
        app_target,
        build_order,
        watchos_companion_apps,
        delegated_target_ids,
        delegated_issues,
        warnings,
    })
}

struct PreparedSpmAndPrewarm {
    spm_graph_loaded: FullSpmGraph,
    pcm_gate: super::toolchain::PcmPrewarmGate,
    prewarm_handle: Option<std::thread::JoinHandle<u64>>,
    pcm_prewarm_needed: bool,
    graph_ms: u64,
    pcm_audit: crate::perf_audit::PerfAuditPcm,
    pcm_buckets_before: BTreeSet<String>,
}

#[allow(clippy::too_many_arguments)]
fn prepare_pcm_prewarm_and_spm_graph(
    tc: &MacosDirectToolchain,
    opts: &MacosDirectBuildOptions,
    proj: &PbxProject,
    app_target: &ResolvedPbxTarget,
    build_order: &[&ResolvedPbxTarget],
    shared_module_cache: &Path,
    session_file: Option<&Path>,
    mut cache_is_cold: bool,
    target_arch: &str,
    default_min_os: &str,
    prewarm_triple: &str,
    is_debug: bool,
    has_spm_deps: bool,
) -> Result<PreparedSpmAndPrewarm> {
    let spm_seeds = if has_spm_deps {
        collect_and_reconcile_pbx_spm_seeds(proj, build_order, &opts.cloned_source_packages_dirs)
    } else {
        crate::spm_graph::SpmProductSeeds::default()
    };
    let app_swift_count = app_target
        .sources
        .iter()
        .filter(|s| s.language == SourceLanguage::Swift)
        .count();
    let app_swift_ver = app_target
        .build_settings
        .get("SWIFT_VERSION")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(normalize_xcode_swift_language_mode)
        .unwrap_or_else(|| "5".to_string());
    let (app_emit_debug_info, _) = crate::pbxproj_build::debug_info_mode(app_target, is_debug);
    let app_c_defs: Vec<String> = app_target
        .build_settings
        .get("GCC_PREPROCESSOR_DEFINITIONS")
        .map(|s| split_shell_words(s))
        .unwrap_or_default()
        .into_iter()
        .filter(|t| !t.is_empty() && t != "$(inherited)")
        .map(|d| {
            if d.starts_with("-D") {
                d
            } else {
                format!("-D{d}")
            }
        })
        .collect();
    let prewarm_c_defs: Vec<String> = if !has_spm_deps && build_order.len() == 1 {
        app_c_defs.clone()
    } else {
        Vec::new()
    };

    // Seed the slot baked with the app target's own preprocessor definitions first (Clang keys
    // its module-cache bucket on them, e.g. Debug `DEBUG=1`), then the plain slot.
    let mut seed_outcome_opt = None;
    let mut seed_defs_candidates = vec![prewarm_c_defs.clone()];
    if app_c_defs != prewarm_c_defs {
        seed_defs_candidates.insert(0, app_c_defs);
    }
    for seed_defs in &seed_defs_candidates {
        if !cache_is_cold {
            break;
        }
        let pcm_spec = PrebakedPcmSpec::from_toolchain(
            tc,
            target_arch,
            default_min_os,
            &app_swift_ver,
            is_debug,
            app_emit_debug_info,
            seed_defs,
            shared_module_cache,
        );
        let seed_outcome = try_seed_prebaked_sdk_pcm_cache(shared_module_cache, &pcm_spec);
        if direct_profile_enabled() {
            eprintln!("[direct-profile] pcm_seed={seed_outcome:?} defs={seed_defs:?}");
        }
        let done = seed_outcome.is_warm_or_seeded();
        seed_outcome_opt = Some(seed_outcome);
        if done {
            cache_is_cold = false;
            break;
        }
    }
    let pcm_audit = crate::perf_audit::PerfAuditPcm::from_seed_outcome(
        seed_outcome_opt.as_ref(),
        default_min_os,
    );
    let pcm_buckets_before = module_cache_bucket_names(shared_module_cache);
    let pcm_prewarm_needed =
        cache_is_cold && (has_spm_deps || build_order.len() > 1 || app_swift_count > 1);

    let (pcm_gate, mut prewarm_handle) = if !pcm_prewarm_needed
        || (app_swift_ver == "6" && app_emit_debug_info == is_debug && prewarm_c_defs.is_empty())
    {
        spawn_cold_sdk_pcm_prewarm(
            tc,
            shared_module_cache,
            session_file,
            prewarm_triple,
            is_debug,
            pcm_prewarm_needed,
        )
    } else {
        spawn_aligned_cold_sdk_pcm_prewarm(
            tc,
            shared_module_cache,
            session_file,
            prewarm_triple,
            &app_swift_ver,
            prewarm_c_defs,
            is_debug,
            app_emit_debug_info,
        )
    };

    let t_graph = Instant::now();
    let spm_graph_res = if has_spm_deps {
        load_app_spm_graph(
            tc,
            opts,
            &proj.source_root,
            &spm_seeds.locals,
            &spm_seeds.remotes,
            &spm_seeds.products,
            is_debug,
        )
    } else {
        Ok(FullSpmGraph::default())
    };
    let graph_ms = t_graph.elapsed().as_millis() as u64;
    let spm_graph_loaded = match spm_graph_res {
        Ok(g) => g,
        Err(e) => {
            if let Some(h) = prewarm_handle.take() {
                let _ = h.join();
            }
            return Err(e);
        }
    };

    Ok(PreparedSpmAndPrewarm {
        spm_graph_loaded,
        pcm_gate,
        prewarm_handle,
        pcm_prewarm_needed,
        graph_ms,
        pcm_audit,
        pcm_buckets_before,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_spm_and_watch_companions(
    opts: &MacosDirectBuildOptions,
    proj: &PbxProject,
    resolved_project_path: &Path,
    app_target: &ResolvedPbxTarget,
    build_order: &[&ResolvedPbxTarget],
    delegated_target_ids: &BTreeSet<String>,
    watchos_companion_apps: &[&ResolvedPbxTarget],
    has_spm_deps: bool,
    spm_graph_loaded: FullSpmGraph,
    default_min_os: &str,
    repo_min_dt: Option<&str>,
    is_debug: bool,
    host_plugin_flags: &[String],
    resolved_signing_material: &SigningMaterial,
    candidate_profiles: &[ProvisioningProfileMeta],
    watch_team: &str,
    base_build_ctx: DirectBuildCtx<'_>,
    pcm_gate: &super::toolchain::PcmPrewarmGate,
    prewarm_handle: &mut Option<std::thread::JoinHandle<u64>>,
    pcm_prewarm_needed: bool,
) -> Result<(
    CompiledSpmGraphOut,
    Vec<BuiltWatchCompanion>,
    phase_timing::OverlappedPhaseMs,
)> {
    let t_p2 = Instant::now();
    let target_arch =
        macos_direct_target_arch(base_build_ctx.tc.platform, &opts.extra_build_settings);
    let spm_tuning =
        SpmBuildTuning::from_build_settings(&opts.extra_build_settings, is_debug, &target_arch)
            .with_hot_ready(opts.hot_ready)
            .with_generate_dsyms(opts.generate_dsyms);
    let watch_mod_cache_name = if opts.platform == ApplePlatform::IosSimulator {
        "watchsimulator-module-cache"
    } else {
        "watchos-module-cache"
    };
    let watch_shared_module_cache = resolve_build_module_cache_dir(
        &opts.cache_dir,
        opts.global_cache_dir.as_deref(),
        opts.allow_untrusted_plugins,
        watch_mod_cache_name,
    );
    if !watchos_companion_apps.is_empty() {
        fs::create_dir_all(&watch_shared_module_cache)?;
    }

    type WatchThreadOut = (Vec<BuiltWatchCompanion>, u64, u64);
    let (spm_res, watch_res): (Result<CompiledSpmGraphOut>, Result<Option<WatchThreadOut>>) =
        std::thread::scope(|s| {
            let watch_handle = if !watchos_companion_apps.is_empty() {
                let watch_ctx = DirectBuildCtx {
                    shared_module_cache: &watch_shared_module_cache,
                    ..base_build_ctx
                };
                Some(s.spawn(move || -> Result<WatchThreadOut> {
                    let w_start_us = t_p2.elapsed().as_micros() as u64;
                    let mut out = Vec::with_capacity(watchos_companion_apps.len());
                    for wapp in watchos_companion_apps {
                        let built_w = build_embedded_watchos_companion_direct(
                            wapp,
                            proj,
                            resolved_project_path,
                            opts,
                            resolved_signing_material,
                            candidate_profiles,
                            watch_team,
                            is_debug,
                            &watch_ctx,
                        )?;
                        out.push(built_w);
                    }
                    let w_end_us = t_p2.elapsed().as_micros() as u64;
                    Ok((out, w_start_us, w_end_us))
                }))
            } else {
                None
            };

            let ios_spm_res = if has_spm_deps {
                let spm_ctx = base_build_ctx.with_pcm_gate(Some(pcm_gate));
                compile_full_spm_graph_direct(
                    spm_graph_loaded,
                    &SpmGraphCompileSpec {
                        pbx_targets: build_order,
                        delegated_target_ids,
                        extra_spm_roots: &[],
                        app_target_id: &app_target.id,
                        project_path: Some(resolved_project_path),
                        source_root: &proj.source_root,
                        work_root: &opts.work_dir,
                        min_os: default_min_os,
                        repo_min_dt,
                        is_debug,
                        tuning: &spm_tuning,
                        allow_untrusted_plugins: opts.allow_untrusted_plugins,
                        trusted_scripts: opts.allow_untrusted_plugins && opts.allow_run_scripts,
                        configuration: &opts.configuration,
                        generate_dsyms: opts.generate_dsyms,
                        script_env: &opts.script_env,
                        host_plugin_flags,
                        phase2_origin: Some(t_p2),
                    },
                    &spm_ctx,
                )
            } else {
                Ok(CompiledSpmGraphOut::default())
            };

            let watch_out = match watch_handle {
                Some(h) => h
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("watchOS companion build panicked")))
                    .map(Some),
                None => Ok(None),
            };
            (ios_spm_res, watch_out)
        });

    let pw_join_start_us = t_p2.elapsed().as_micros() as u64;
    let had_prewarm_handle = prewarm_handle.is_some();
    let prewarm_ms = prewarm_handle
        .take()
        .and_then(|h| h.join().ok())
        .unwrap_or(0);
    let pw_join_end_us = t_p2.elapsed().as_micros() as u64;
    if direct_profile_enabled() && pcm_prewarm_needed {
        eprintln!("[direct-profile] pcm_prewarm_async_ms={prewarm_ms}");
    }
    if let Some(pcm) = base_build_ctx
        .counters
        .pcm_audit
        .lock()
        .ok()
        .as_deref_mut()
        .and_then(Option::as_mut)
    {
        pcm.prewarm_ms = prewarm_ms;
    }
    let spm_out = spm_res?;
    let watch_out_opt = watch_res?;
    let mut intervals = spm_out.phase2_intervals.clone();
    let watch_out = if let Some((companions, w_start_us, w_end_us)) = watch_out_opt {
        if w_end_us > w_start_us {
            intervals.push(phase_timing::WallInterval {
                start_us: w_start_us,
                end_us: w_end_us,
                bucket: phase_timing::PhaseBucket::Compile,
            });
        }
        companions
    } else {
        Vec::new()
    };
    if had_prewarm_handle && pw_join_end_us > pw_join_start_us {
        intervals.push(phase_timing::WallInterval {
            start_us: pw_join_start_us,
            end_us: pw_join_end_us,
            bucket: if has_spm_deps {
                phase_timing::PhaseBucket::Spm
            } else {
                phase_timing::PhaseBucket::Compile
            },
        });
    }
    let p2_elapsed = t_p2.elapsed();
    let p2_wall_ms = p2_elapsed.as_millis() as u64;
    let p2_wall_us = p2_elapsed.as_micros() as u64;
    let p2_timings = phase_timing::attribute_overlapped_wall_ms(p2_wall_ms, p2_wall_us, &intervals);
    Ok((spm_out, watch_out, p2_timings))
}

type PreprocessedPlistUpdates = BTreeMap<String, (Option<PathBuf>, String)>;

type DepWaveOutcome = (
    BTreeMap<String, BuiltDirectTarget>,
    Option<ActoolResult>,
    Vec<String>,
    PreprocessedPlistUpdates,
);

/// Execute an arbitrary DAG of `node_deps.len()` nodes using a dynamic ready-queue worker pool.
/// Every node runs as soon as all its in-graph dependencies have finished (no wave barriers),
/// panics/errors fail fast without deadlocking waiting workers, and malformed cycles fall back
/// deterministically when `in_flight == 0`.
pub(super) fn run_dag_ready_queue<T, F>(
    node_deps: &[Vec<usize>],
    max_workers: usize,
    run_node: F,
) -> Result<Vec<T>>
where
    T: Send,
    F: Fn(usize) -> Result<T> + Sync,
{
    let n = node_deps.len();
    if n == 0 {
        return Ok(Vec::new());
    }
    let mut in_degree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (u, deps) in node_deps.iter().enumerate() {
        let mut seen: BTreeSet<usize> = BTreeSet::new();
        for &d in deps {
            if d < n && d != u && seen.insert(d) {
                in_degree[u] += 1;
                dependents[d].push(u);
            }
        }
    }
    let mut ready = std::collections::VecDeque::new();
    for (u, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            ready.push_back(u);
        }
    }

    struct DagState {
        ready: std::collections::VecDeque<usize>,
        in_degree: Vec<usize>,
        started: Vec<bool>,
        completed: usize,
        in_flight: usize,
        failed: bool,
    }

    let state = Mutex::new(DagState {
        ready,
        in_degree,
        started: vec![false; n],
        completed: 0,
        in_flight: 0,
        failed: false,
    });
    let cv = Condvar::new();
    let results: Mutex<Vec<Option<T>>> = Mutex::new((0..n).map(|_| None).collect());
    let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);

    struct InFlightGuard<'a> {
        state: &'a Mutex<DagState>,
        cv: &'a Condvar,
        armed: bool,
    }
    impl Drop for InFlightGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                if let Ok(mut st) = self.state.lock() {
                    st.in_flight = st.in_flight.saturating_sub(1);
                    st.failed = true;
                }
                self.cv.notify_all();
            }
        }
    }

    let worker_count = n.min(max_workers.max(1));
    std::thread::scope(|s| {
        for _ in 0..worker_count {
            let state_ref = &state;
            let cv_ref = &cv;
            let deps_ref = &dependents;
            let res_ref = &results;
            let err_ref = &first_err;
            let run_ref = &run_node;
            s.spawn(move || loop {
                let next_u = {
                    let mut st = state_ref.lock().unwrap();
                    loop {
                        if st.failed {
                            return;
                        }
                        if let Some(u) = st.ready.pop_front() {
                            if st.started[u] {
                                continue;
                            }
                            st.started[u] = true;
                            st.in_flight += 1;
                            break Some(u);
                        }
                        if st.completed == n {
                            break None;
                        }
                        if st.in_flight == 0 {
                            // Cyclic dependency fallback: release remaining unstarted nodes so we
                            // never deadlock on malformed project graphs.
                            for i in 0..n {
                                if !st.started[i] {
                                    st.ready.push_back(i);
                                }
                            }
                            continue;
                        }
                        st = cv_ref.wait(st).unwrap();
                    }
                };
                let Some(u) = next_u else {
                    return;
                };
                let mut guard = InFlightGuard {
                    state: state_ref,
                    cv: cv_ref,
                    armed: true,
                };
                match run_ref(u) {
                    Ok(val) => {
                        res_ref.lock().unwrap()[u] = Some(val);
                        guard.armed = false;
                        let mut st = state_ref.lock().unwrap();
                        st.in_flight = st.in_flight.saturating_sub(1);
                        st.completed += 1;
                        for &dep_u in &deps_ref[u] {
                            st.in_degree[dep_u] = st.in_degree[dep_u].saturating_sub(1);
                            if st.in_degree[dep_u] == 0 && !st.started[dep_u] {
                                st.ready.push_back(dep_u);
                            }
                        }
                        cv_ref.notify_all();
                    }
                    Err(e) => {
                        {
                            let mut eg = err_ref.lock().unwrap();
                            if eg.is_none() {
                                *eg = Some(e);
                            }
                        }
                        guard.armed = false;
                        let mut st = state_ref.lock().unwrap();
                        st.in_flight = st.in_flight.saturating_sub(1);
                        st.failed = true;
                        cv_ref.notify_all();
                        return;
                    }
                }
            });
        }
    });

    if let Some(e) = first_err.into_inner().unwrap() {
        return Err(e);
    }
    let slots = results.into_inner().unwrap();
    slots
        .into_iter()
        .enumerate()
        .map(|(i, opt)| opt.ok_or_else(|| anyhow::anyhow!("DAG node {i} did not produce a result")))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_non_app_dependency_waves(
    proj: &PbxProject,
    resolved_project_path: &Path,
    opts: &MacosDirectBuildOptions,
    app_target: &ResolvedPbxTarget,
    build_order: &[&ResolvedPbxTarget],
    delegated_target_ids: &BTreeSet<String>,
    deferred_plist_ids: &BTreeSet<String>,
    preprocess_env: &super::infoplist_preprocess::PreprocessEnv<'_>,
    spm_compiled: &CompiledSpmGraphOut,
    resolved_signing_material: &SigningMaterial,
    candidate_profiles: &[ProvisioningProfileMeta],
    effective_team: &str,
    repo_min_dt: Option<&str>,
    is_debug: bool,
    state_root: &Path,
    host_plugin_flags: &[String],
    base_build_ctx: DirectBuildCtx<'_>,
    timings: &mut MacosDirectPhaseTimingsMs,
    build_origin: Instant,
    trace_spans: &mut Vec<xcloom_core::trace::BuildTraceSpan>,
) -> Result<DepWaveOutcome> {
    let non_app_targets: Vec<&ResolvedPbxTarget> = build_order
        .iter()
        .copied()
        .filter(|t| t.id != app_target.id && builds_as_dependency(t, delegated_target_ids))
        .collect();
    if non_app_targets.is_empty() {
        return Ok((BTreeMap::new(), None, Vec::new(), BTreeMap::new()));
    }

    let has_aggregate_dep = non_app_targets.iter().any(|t| {
        t.product_type == PRODUCT_TYPE_AGGREGATE
            || t.product_type == crate::pbxproj_build::PRODUCT_TYPE_LEGACY
    });
    let id_to_idx: std::collections::HashMap<&str, usize> = non_app_targets
        .iter()
        .enumerate()
        .map(|(i, t)| (t.id.as_str(), i))
        .collect();
    let node_deps: Vec<Vec<usize>> = non_app_targets
        .iter()
        .map(|t| {
            t.dependency_target_ids
                .iter()
                .filter_map(|did| id_to_idx.get(did.as_str()).copied())
                .collect()
        })
        .collect();

    let trusted_scripts = opts.allow_untrusted_plugins && opts.allow_run_scripts;
    let do_prefetch_app_actool = !has_aggregate_dep
        && !spm_compiled.precompiled_pbx.contains_key(&app_target.id)
        && !(trusted_scripts
            && app_target.shell_script_phases.iter().any(|p| {
                matches!(
                    p.stage,
                    PbxScriptStage::PreCompile
                        | PbxScriptStage::PostCompile
                        | PbxScriptStage::PreResources
                )
            }))
        && !target_asset_catalogs(app_target).is_empty();

    let p_jobs = perf_core_jobs();
    let e_bonus = effective_jobs().saturating_sub(p_jobs);
    let budget = CoreBudget::new_with_e_bonus(p_jobs, e_bonus);
    let dag_ctx = DirectBuildCtx {
        budget: Some(&budget),
        ..base_build_ctx
    };
    let dynamic_max_jobs = effective_jobs().max(1);
    let built_deps_shared: Mutex<BTreeMap<String, BuiltDirectTarget>> = Mutex::new(BTreeMap::new());
    let preprocessed_plists_shared: Mutex<PreprocessedPlistUpdates> = Mutex::new(BTreeMap::new());

    type DagTargetOut = (
        String,
        BuiltDirectTarget,
        MacosDirectPhaseTimingsMs,
        f64,
        f64,
    );
    type PrefetchedActoolOut = Option<Result<(ActoolResult, u64)>>;
    let t_dag = Instant::now();
    let (dag_res, pref_res): (Result<Vec<DagTargetOut>>, PrefetchedActoolOut) =
        std::thread::scope(|s| {
            let app_actool_handle = if do_prefetch_app_actool {
                let act_ctx = dag_ctx.with_cache_dir(dag_ctx.effective_signed_cas_root());
                Some(s.spawn(move || -> Result<(ActoolResult, u64)> {
                    let t_act_pref = Instant::now();
                    let app_min_os = resolve_target_min_os(app_target, act_ctx.tc, repo_min_dt)?;
                    let app_dev_lang = app_target
                        .build_settings
                        .get("DEVELOPMENT_LANGUAGE")
                        .cloned()
                        .unwrap_or_else(|| "en".to_string());
                    let app_fams = resolve_target_devices(
                        act_ctx.tc.platform,
                        app_target
                            .build_settings
                            .get("TARGETED_DEVICE_FAMILY")
                            .map(String::as_str),
                    );
                    let cats = target_asset_catalogs(app_target);
                    let app_icon = resolve_target_app_icon_name(app_target, &cats);
                    let accent = app_target
                        .build_settings
                        .get("ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty());
                    let widget_bg = app_target
                        .build_settings
                        .get("ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty());
                    let asset_optimization =
                        resolve_asset_catalog_optimization(&app_target.build_settings);
                    let res = compile_target_xcassets_actool_cached(
                        app_target,
                        &ActoolRequest {
                            catalogs: &cats,
                            source_root: &proj.source_root,
                            dest_bundle_dir: None,
                            min_os: &app_min_os,
                            app_icon_name: app_icon.as_deref(),
                            accent_color_name: accent,
                            widget_bg_color_name: widget_bg,
                            device_families: &app_fams,
                            dev_lang: &app_dev_lang,
                            generate_swift_asset_symbols: target_generates_swift_asset_symbols(
                                app_target,
                            ),
                            generate_swift_asset_symbol_extensions:
                                target_generates_swift_asset_symbol_extensions(app_target),
                            asset_optimization,
                        },
                        &act_ctx,
                    )?;
                    Ok((res, t_act_pref.elapsed().as_millis() as u64))
                }))
            } else {
                None
            };

            let res = run_dag_ready_queue(&node_deps, dynamic_max_jobs, |idx| {
                let target = non_app_targets[idx];
                let dep_snapshot = built_deps_shared.lock().unwrap().clone();
                let is_delegated = delegated_target_ids.contains(&target.id);
                let mut preprocessed_target_owned: Option<ResolvedPbxTarget> = None;
                if !is_delegated && deferred_plist_ids.contains(&target.id) {
                    let mut owned = target.clone();
                    super::infoplist_preprocess::preprocess_target_info_plist(
                        &mut owned,
                        &proj.source_root,
                        preprocess_env,
                    )?;
                    if let Some(from) = owned
                        .build_settings
                        .get(super::infoplist_preprocess::PREPROCESSED_FROM_KEY)
                    {
                        preprocessed_plists_shared.lock().unwrap().insert(
                            owned.id.clone(),
                            (owned.infoplist_file.clone(), from.clone()),
                        );
                        preprocessed_target_owned = Some(owned);
                    }
                }
                let effective_target = preprocessed_target_owned.as_ref().unwrap_or(target);
                let t_start_ms = build_origin.elapsed().as_secs_f64() * 1000.0;
                let (art, tms) = build_dependency_target(
                    &NonAppTargetBuildSpec {
                        target: effective_target,
                        proj,
                        resolved_project_path,
                        built_deps: &dep_snapshot,
                        spm_compiled,
                        opts,
                        signing_material: resolved_signing_material,
                        effective_team_hint: effective_team,
                        candidate_profiles,
                        repo_min_dt,
                        is_debug,
                        state_root,
                        host_plugin_flags,
                        jobs_override: Some(dynamic_max_jobs),
                    },
                    is_delegated,
                    &dag_ctx,
                )?;
                let t_end_ms = build_origin.elapsed().as_secs_f64() * 1000.0;
                built_deps_shared
                    .lock()
                    .unwrap()
                    .insert(target.id.clone(), art.clone());
                Ok((target.id.clone(), art, tms, t_start_ms, t_end_ms))
            });

            let pref = app_actool_handle.map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("app actool prefetch thread panicked")))
            });
            (res, pref)
        });

    let dag_wall_ms = t_dag.elapsed().as_millis() as u64;
    let dag_results = dag_res?;
    let (prefetched_app_actool, pref_actool_ms) = match pref_res.transpose()? {
        Some((res, ms)) => (Some(res), ms),
        None => (None, 0),
    };

    let mut built_deps: BTreeMap<String, BuiltDirectTarget> = BTreeMap::new();
    let mut delegated_names: Vec<String> = Vec::new();
    let mut sum_scripts = 0u64;
    let mut sum_assets = pref_actool_ms;
    let mut sum_compile = 0u64;
    let mut sum_link = 0u64;
    let mut sum_bundle = 0u64;

    for (tid, art, tms, t_start_ms, t_end_ms) in dag_results {
        if delegated_target_ids.contains(&tid)
            && let Some(t) = build_order.iter().find(|t| t.id == tid)
        {
            delegated_names.push(t.name.clone());
        }
        let mut dep_cursor = t_start_ms;
        let before_len = trace_spans.len();
        if tms.scripts_ms > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Scripts {}", art.module_name),
                "other",
                &art.module_name,
                dep_cursor,
                tms.scripts_ms as f64,
                false,
            ));
            dep_cursor += tms.scripts_ms as f64;
        }
        if tms.assets_ms > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Compile assets {}", art.module_name),
                "resource",
                &art.module_name,
                dep_cursor,
                tms.assets_ms as f64,
                false,
            ));
            dep_cursor += tms.assets_ms as f64;
        }
        if tms.compile_ms > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Compile {}", art.module_name),
                "compile-swift",
                &art.module_name,
                dep_cursor,
                tms.compile_ms as f64,
                false,
            ));
            dep_cursor += tms.compile_ms as f64;
        }
        if tms.link_ms > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Link {}", art.module_name),
                "link",
                &art.module_name,
                dep_cursor,
                tms.link_ms as f64,
                false,
            ));
            dep_cursor += tms.link_ms as f64;
        }
        if tms.bundle_sign_ms > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Bundle & sign {}", art.module_name),
                "codesign",
                &art.module_name,
                dep_cursor,
                tms.bundle_sign_ms as f64,
                false,
            ));
        }
        if trace_spans.len() == before_len {
            let wall = (t_end_ms - t_start_ms).max(0.1);
            let is_cached = !art.swift_recompiled_this_build;
            let name = if is_cached {
                format!("Cached {}", art.module_name)
            } else {
                format!("Build {}", art.module_name)
            };
            trace_spans.push(make_direct_trace_span(
                name,
                "target",
                &art.module_name,
                t_start_ms,
                wall,
                is_cached,
            ));
        }
        if direct_profile_enabled() {
            eprintln!(
                "[direct-profile] xcode_non_app target={} scripts={}ms assets={}ms compile={}ms link={}ms bundle_sign={}ms",
                art.module_name,
                tms.scripts_ms,
                tms.assets_ms,
                tms.compile_ms,
                tms.link_ms,
                tms.bundle_sign_ms
            );
        }
        sum_scripts += tms.scripts_ms;
        sum_assets += tms.assets_ms;
        sum_compile += tms.compile_ms;
        sum_link += tms.link_ms;
        sum_bundle += tms.bundle_sign_ms;
        built_deps.insert(tid, art);
    }

    let sum_total = sum_scripts + sum_assets + sum_compile + sum_link + sum_bundle;
    if sum_total > dag_wall_ms && sum_total > 0 {
        let scale = dag_wall_ms as f64 / sum_total as f64;
        timings.scripts_ms += (sum_scripts as f64 * scale) as u64;
        timings.assets_ms += (sum_assets as f64 * scale) as u64;
        timings.compile_ms += (sum_compile as f64 * scale) as u64;
        timings.link_ms += (sum_link as f64 * scale) as u64;
        timings.bundle_sign_ms += (sum_bundle as f64 * scale) as u64;
    } else {
        timings.scripts_ms += sum_scripts;
        timings.assets_ms += sum_assets;
        timings.compile_ms += sum_compile;
        timings.link_ms += sum_link;
        timings.bundle_sign_ms += sum_bundle;
    }

    delegated_names.sort();
    delegated_names.dedup();
    Ok((
        built_deps,
        prefetched_app_actool,
        delegated_names,
        preprocessed_plists_shared.into_inner().unwrap(),
    ))
}

#[allow(clippy::too_many_arguments)]
fn compile_main_app_objects(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    resolved_project_path: &Path,
    opts: &MacosDirectBuildOptions,
    spm_compiled: &CompiledSpmGraphOut,
    inputs: &TargetCompileInputs,
    swift_files: &[&PbxSourceFile],
    app_ctx: &DirectBuildCtx<'_>,
    min_os: &str,
    triple: &str,
    is_debug: bool,
    trusted_scripts: bool,
    target_work_dir: &Path,
    products_dir: &Path,
    app_dir: &Path,
    app_bundle_name: &str,
    final_bundle_id: &str,
    host_plugin_flags: &[String],
    prefetched_app_actool: &mut Option<ActoolResult>,
    timings: &mut MacosDirectPhaseTimingsMs,
) -> Result<CompiledMainAppObjects> {
    if let Some(precomp) = spm_compiled
        .precompiled_pbx
        .get(&target.id)
        .filter(|p| !opts.emit_app_swiftmodule || p.swiftmodule_dir.is_some())
    {
        // Phase-2 wall-clock attribution already accounted for overlapped precompiled targets
        // via `attribute_overlapped_wall_ms`; do not double-count `precomp.compile_ms` / `assets_ms`.
        if direct_profile_enabled() {
            eprintln!(
                "[direct-profile] xcode_app target={} precompiled_overlapped=true (phase2 compile={}ms assets={}ms)",
                target.module_name, precomp.compile_ms, precomp.assets_ms
            );
        }
        return Ok(CompiledMainAppObjects {
            extra_generated_swift: precomp.extra_generated_swift.clone(),
            object_files: precomp.object_files.clone(),
            const_values_files: precomp.const_values_files.clone(),
            compiled_swift_sources: precomp.swift_source_files.clone(),
            swiftmodule_dir: precomp.swiftmodule_dir.clone(),
            swift_compile_cwd: precomp.swift_compile_cwd.clone(),
            swift_base_flags: precomp.swift_base_flags.clone(),
            swift_inc_dir: precomp.swift_inc_dir.clone(),
            swift_dep_search_args: precomp.swift_dep_search_args.clone(),
            swift_header_and_bridge_args: precomp.swift_header_and_bridge_args.clone(),
        });
    }

    let tc = app_ctx.tc;
    let mut extra_generated_swift: Vec<PathBuf> = Vec::new();
    let mut extra_generated_objc: Vec<PbxSourceFile> = Vec::new();
    let mut effective_header_dirs = inputs.effective_header_dirs.clone();
    let mut object_files: Vec<PathBuf> = Vec::new();
    let mut const_values_files: Vec<PathBuf> = Vec::new();
    let mut compiled_swift_sources: Vec<PathBuf> = Vec::new();
    let mut swiftmodule_dir: Option<PathBuf> = None;
    let mut swift_compile_cwd: Option<PathBuf> = None;
    let mut swift_base_flags: Option<Vec<String>> = None;
    let mut swift_inc_dir: Option<PathBuf> = None;
    let mut swift_dep_search_args: Vec<String> = Vec::new();
    let mut swift_header_and_bridge_args: Vec<String> = Vec::new();

    if trusted_scripts && !target.shell_script_phases.is_empty() {
        let t_pre_scripts = Instant::now();
        let pre_out = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            PbxScriptStage::PreCompile,
            &ScriptPhaseEnv {
                target,
                source_root: &proj.source_root,
                project_path: Some(resolved_project_path),
                target_work_dir,
                products_dir,
                bundle_dir: app_dir,
                bundle_rel_name: app_bundle_name,
                bundle_id: final_bundle_id,
                configuration: &opts.configuration,
                is_archive: opts.generate_dsyms,
                tc,
                script_env: &opts.script_env,
            },
            app_ctx,
        )?;
        timings.scripts_ms += t_pre_scripts.elapsed().as_millis() as u64;
        for gen_sf in pre_out.output_swift_files {
            if !swift_files.iter().any(|s| s.path == gen_sf)
                && !extra_generated_swift.contains(&gen_sf)
            {
                extra_generated_swift.push(gen_sf);
            }
        }
    }

    let catalogs = target_asset_catalogs(target);
    if let Some(act) = prefetched_app_actool.take() {
        if let Some(sym) = act.generated_symbols_swift {
            extra_generated_swift.push(sym);
        }
    } else if !catalogs.is_empty() {
        let t_assets = Instant::now();
        let app_icon = resolve_target_app_icon_name(target, &catalogs);
        let accent = target
            .build_settings
            .get("ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let widget_bg = target
            .build_settings
            .get("ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let asset_optimization = resolve_asset_catalog_optimization(&target.build_settings);
        let act = compile_target_xcassets_actool_cached(
            target,
            &ActoolRequest {
                catalogs: &catalogs,
                source_root: &proj.source_root,
                dest_bundle_dir: None,
                min_os,
                app_icon_name: app_icon.as_deref(),
                accent_color_name: accent,
                widget_bg_color_name: widget_bg,
                device_families: &inputs.device_families,
                dev_lang: &inputs.dev_lang,
                generate_swift_asset_symbols: target_generates_swift_asset_symbols(target),
                generate_swift_asset_symbol_extensions:
                    target_generates_swift_asset_symbol_extensions(target),
                asset_optimization,
            },
            app_ctx,
        )?;
        if let Some(sym) = act.generated_symbols_swift {
            extra_generated_swift.push(sym);
        }
        timings.assets_ms += t_assets.elapsed().as_millis() as u64;
    }

    if target_generates_string_catalog_symbols(target) {
        let xcstrings_files = target_xcstrings_files(target);
        if !xcstrings_files.is_empty() {
            let t_xs = Instant::now();
            let gen_xs = generate_xcstrings_swift_symbols_cached(
                &xcstrings_files,
                &proj.source_root,
                app_ctx,
            )?;
            for sym in gen_xs {
                if !extra_generated_swift.contains(&sym) {
                    extra_generated_swift.push(sym);
                }
            }
            timings.assets_ms += t_xs.elapsed().as_millis() as u64;
        }
    }

    let mut model_gen = GeneratedModelSources::default();
    if !target.core_data_models.is_empty()
        || !target.intent_definitions.is_empty()
        || !target.ml_models.is_empty()
    {
        let t_cd = Instant::now();
        if !target.core_data_models.is_empty() {
            let sw_ver = target_effective_swift_version_for_codegen(target);
            model_gen.extend(generate_momc_sources_cached(
                &target.core_data_models,
                &proj.source_root,
                &target.module_name,
                min_os,
                sw_ver.as_deref(),
                app_ctx,
            )?);
        }
        if !target.intent_definitions.is_empty() {
            model_gen.extend(compile_intentdefinitions_cached(
                target,
                &proj.source_root,
                min_os,
                None,
                app_ctx,
            )?);
        }
        if !target.ml_models.is_empty() {
            model_gen.extend(compile_coreml_models_cached(
                target,
                &proj.source_root,
                min_os,
                None,
                app_ctx,
            )?);
        }
        let objc_srcs = model_gen.objc_pbx_sources();
        for sf in &model_gen.swift_files {
            if !extra_generated_swift.contains(sf) {
                extra_generated_swift.push(sf.clone());
            }
        }
        for hd in &model_gen.objc_header_dirs {
            if !effective_header_dirs.contains(hd) {
                effective_header_dirs.push(hd.clone());
            }
        }
        extra_generated_objc.extend(objc_srcs);
        timings.assets_ms += t_cd.elapsed().as_millis() as u64;
    }

    let mut own_gen_hdr_dirs = model_gen.objc_header_dirs.clone();
    if trusted_scripts && !target.build_rules.is_empty() {
        let t_rules = Instant::now();
        let rule_out = run_custom_pbx_build_rules_cached(
            &ScriptPhaseEnv {
                target,
                source_root: &proj.source_root,
                project_path: Some(resolved_project_path),
                target_work_dir,
                products_dir,
                bundle_dir: app_dir,
                bundle_rel_name: app_bundle_name,
                bundle_id: final_bundle_id,
                configuration: &opts.configuration,
                is_archive: opts.generate_dsyms,
                tc,
                script_env: &opts.script_env,
            },
            app_ctx,
        )?;
        timings.scripts_ms += t_rules.elapsed().as_millis() as u64;
        for sf in rule_out.swift_files {
            if !extra_generated_swift.contains(&sf) {
                extra_generated_swift.push(sf);
            }
        }
        for hd in rule_out.header_dirs {
            if !own_gen_hdr_dirs.contains(&hd) {
                own_gen_hdr_dirs.push(hd.clone());
            }
            if !effective_header_dirs.contains(&hd) {
                effective_header_dirs.push(hd);
            }
        }
        extra_generated_objc.extend(rule_out.c_family_sources);
    }

    if let Some(own_proj_hdr_dir) =
        stage_own_project_headers(target, target_work_dir, &own_gen_hdr_dirs)?
        && !effective_header_dirs.contains(&own_proj_hdr_dir)
    {
        effective_header_dirs.insert(0, own_proj_hdr_dir);
    }

    let (emit_debug_info, _want_dsym) = crate::pbxproj_build::debug_info_mode(target, is_debug);
    let objc_header_name = resolve_swift_objc_header_name(target, false)?;

    let t_compile = Instant::now();
    let mut generated_hdr_dir: Option<PathBuf> = None;

    if !swift_files.is_empty() || !extra_generated_swift.is_empty() {
        apply_pbx_resource_hot_routing(
            ResourceHotGateInputs {
                is_debug,
                explicit_hot_ready: opts.hot_ready,
                generate_dsyms: opts.generate_dsyms,
                is_appex: false,
                is_test_bundle: false,
                is_external_pkg: false,
                disabled_by_env: resource_hot_disabled_from_process_env(),
                swift_at_least_6_2: swift_version_at_least(&tc.swift_version, 6, 2),
                platform: tc.platform,
            },
            min_os,
            final_bundle_id,
            app_ctx.cache_dir,
            swift_files,
            &mut extra_generated_swift,
        )?;
        let swift_out = compile_swift_target_direct(
            &SwiftTargetCompileSpec {
                target,
                swift_files,
                extra_generated_swift: &extra_generated_swift,
                source_root: &proj.source_root,
                target_work_dir,
                triple,
                is_debug,
                is_appex: false,
                emit_debug_info,
                emit_module: opts.emit_app_swiftmodule,
                objc_header_name: objc_header_name.as_deref(),
                effective_header_dirs: &effective_header_dirs,
                dep_swiftmodules: &inputs.dep_swiftmodules,
                dep_modulemaps: &inputs.dep_modulemaps,
                dep_framework_dirs: &inputs.dep_framework_dirs,
                underlying_framework_dir: None,
                resolved_xcframeworks: &inputs.resolved_xcframeworks,
                host_plugin_flags,
                target_macro_plugins: &inputs.target_macro_plugins,
                extra_c_defs: &inputs.extra_c_defs,
                jobs_override: None,
                budget_tier: 0,
                has_recompiled_abi_pruned_dep: inputs.has_recompiled_abi_pruned_dep,
            },
            app_ctx,
        )?;
        object_files.extend(swift_out.object_files);
        const_values_files = swift_out.const_values_files;
        compiled_swift_sources = swift_out.swift_source_files;
        swift_compile_cwd = Some(swift_out.compile_cwd);
        swiftmodule_dir = swift_out.swiftmodule_dir;
        generated_hdr_dir = swift_out.generated_header_dir;
        swift_base_flags = Some(swift_out.base_flags);
        swift_inc_dir = Some(swift_out.inc_dir);
        swift_dep_search_args = swift_out.dep_search_args;
        swift_header_and_bridge_args = swift_out.header_and_bridge_args;
    }

    let mut c_family: Vec<&PbxSourceFile> = target
        .sources
        .iter()
        .filter(|s| s.language != SourceLanguage::Swift)
        .collect();
    c_family.extend(extra_generated_objc.iter());
    if !c_family.is_empty() {
        let hdr_fps = compute_c_target_hdr_fingerprints(
            &effective_header_dirs,
            generated_hdr_dir.as_deref(),
            &inputs.dep_framework_dirs,
            &inputs.dep_modulemaps,
            &inputs.resolved_xcframeworks,
            target.prefix_header.as_deref(),
            &proj.source_root,
            app_ctx.hdr_dir_cache,
            app_ctx.stat_cache,
        )?;
        let mut xcf_clang_flags = Vec::new();
        for xcf in &inputs.resolved_xcframeworks {
            xcf_clang_flags.extend(xcf.compiler_flags_clang());
        }
        let shared_c_norm =
            build_shared_c_dep_normalizer(&proj.source_root, Some(&opts.work_dir), app_ctx);
        let c_objs: Vec<PathBuf> = c_family
            .par_iter()
            .map(|src| -> Result<PathBuf> {
                if !src.compiler_flags.is_empty() {
                    crate::pbxproj_build::validate_compiler_flags(&src.compiler_flags)?;
                    validate_direct_flags_with_policy(
                        &src.compiler_flags,
                        crate::flag_policy::FlagDialect::Clang,
                        &proj.source_root,
                        app_ctx.flag_policy,
                        "COMPILER_FLAGS",
                    )?;
                }
                let (flags, unhashed, hdr_fp) =
                    build_c_source_compile_args(&CSourceCompileArgsSpec {
                        target,
                        src,
                        triple,
                        sdk_path: &tc.sdk_path,
                        developer_dir: Some(tc.developer_dir.as_path()),
                        is_debug,
                        is_appex: false,
                        emit_debug_info,
                        source_root: &proj.source_root,
                        shared_module_cache: app_ctx.shared_module_cache,
                        generated_hdr_dir: generated_hdr_dir.as_deref(),
                        effective_header_dirs: &effective_header_dirs,
                        framework_dirs: &inputs.dep_framework_dirs,
                        dep_modulemaps: &inputs.dep_modulemaps,
                        own_framework_module_name: None,
                        extra_c_defs: &inputs.extra_c_defs,
                        extra_cflags: &inputs.extra_cflags,
                        extra_cxxflags: &inputs.extra_cxxflags,
                        xcf_clang_flags: &xcf_clang_flags,
                        extra_pre_flags: &[],
                        hdr_fps: &hdr_fps,
                    });
                compile_c_file_cached_direct_for_target(
                    &target.name,
                    &CCompileSpec {
                        src: &src.path,
                        source_root: &proj.source_root,
                        work_root: Some(&opts.work_dir),
                        flags: &flags,
                        unhashed_flags: &unhashed,
                        hdr_fingerprint: &hdr_fp,
                        use_global_cache: false,
                        normalizer: shared_c_norm.clone(),
                    },
                    app_ctx,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        object_files.extend(c_objs);
    }

    if swift_files.is_empty() && extra_generated_swift.is_empty() {
        app_ctx.counters.record_target_completed(Some(&target.name));
    }

    timings.compile_ms += t_compile.elapsed().as_millis() as u64;
    if direct_profile_enabled() {
        eprintln!(
            "[direct-profile] xcode_app target={} compile={}ms",
            target.module_name,
            t_compile.elapsed().as_millis()
        );
    }

    if trusted_scripts && !target.shell_script_phases.is_empty() {
        let t_post_scripts = Instant::now();
        let _ = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            PbxScriptStage::PostCompile,
            &ScriptPhaseEnv {
                target,
                source_root: &proj.source_root,
                project_path: Some(resolved_project_path),
                target_work_dir,
                products_dir,
                bundle_dir: app_dir,
                bundle_rel_name: app_bundle_name,
                bundle_id: final_bundle_id,
                configuration: &opts.configuration,
                is_archive: opts.generate_dsyms,
                tc,
                script_env: &opts.script_env,
            },
            app_ctx,
        )?;
        timings.scripts_ms += t_post_scripts.elapsed().as_millis() as u64;
    }

    Ok(CompiledMainAppObjects {
        extra_generated_swift,
        object_files,
        const_values_files,
        compiled_swift_sources,
        swiftmodule_dir,
        swift_compile_cwd,
        swift_base_flags,
        swift_inc_dir,
        swift_dep_search_args,
        swift_header_and_bridge_args,
    })
}

/// Build an Xcode project / XcodeGen project natively on macOS using Xcode's direct tools
/// (`swiftc`, `clang`, `ar`, `actool`, `ibtool`, `metal`, `xcstringstool`) and pure-Rust
/// `xcloom-sign` with full-action cross-worktree CAS and sound per-file incremental Swift.
///
/// NEVER invokes `xcodebuild`. Fails closed with an explicit error on unsupported inputs.
pub fn build_macos_direct(opts: &MacosDirectBuildOptions) -> Result<MacosDirectBuildResult> {
    let _cancel_scope =
        crate::pbxproj_build::support::DirectBuildCancelScope::enter(opts.cancel.clone());
    // Keep garbage collection off every cache root this build reads until it returns.
    let _cas_readers = xcloom_core::cas_entry::gate::ReadGuards::acquire(
        std::iter::once(opts.cache_dir.as_path()).chain(opts.global_cache_dir.as_deref()),
    );
    let t_total = Instant::now();
    let quarantined_before = xcloom_core::cas_entry::quarantined_total();
    let recompute_before = xcloom_core::cas_entry::recompute_totals();
    let build_start_time = std::time::SystemTime::now();
    let mut timings = MacosDirectPhaseTimingsMs::default();
    let mut counters = CasCounters::with_progress(opts.progress.clone());
    counters.variant = opts.effective_variant();

    fs::create_dir_all(&opts.work_dir)?;
    fs::create_dir_all(&opts.cache_dir)?;

    // Phase 1: Toolchain probe (memoized in-process + disk) and top-level build receipt check.
    let t_tc = Instant::now();
    let tc = probe_macos_direct_toolchain_with_cache(
        opts.platform,
        opts.developer_dir.as_deref(),
        opts.global_cache_dir.as_deref().or(Some(&opts.cache_dir)),
    )?;
    let tc_ms = t_tc.elapsed().as_millis() as u64;

    let receipt_req_digest = compute_direct_build_request_digest(opts, &tc);
    let pre_receipt_plan_ms = t_total.elapsed().as_millis() as u64;
    let receipt_check_start_ms = t_total.elapsed().as_secs_f64() * 1000.0;
    let t_receipt_check = Instant::now();
    // Schemes with `BuildAction` `<PreActions>` or `<PostActions>` always bypass the top-level
    // receipt fast path so side-effecting scheme hooks run on every build (per-file CAS inside
    // the build still keeps rebuilds fast).
    let scheme_has_build_actions = opts.scheme_pre_actions_already_ran
        || super::bundle::quick_resolve_scheme_has_build_actions(opts);
    if !scheme_has_build_actions
        && let Some(hit_result) = try_validate_direct_build_receipt(
            &opts.work_dir,
            &receipt_req_digest,
            pre_receipt_plan_ms,
            t_total,
        )
    {
        return Ok(hit_result);
    }
    let receipt_check_ms = t_receipt_check.elapsed().as_millis() as u64;
    timings.receipt_ms = timings.receipt_ms.saturating_add(receipt_check_ms);

    let plan_rest_start_ms = t_total.elapsed().as_secs_f64() * 1000.0;
    let t_plan = Instant::now();

    let t_stat_load = Instant::now();
    let stat_cache = StatHashCache::load(&opts.cache_dir);
    let stat_load_ms = t_stat_load.elapsed().as_millis();
    let hdr_dir_cache: Mutex<BTreeMap<PathBuf, [u8; 32]>> = Mutex::new(BTreeMap::new());

    if let Ok((LinuxProjectKind::SwiftPackage, resolved_pkg_path)) =
        detect_project_kind(&opts.project_path, opts.project_kind)
    {
        return super::spm_pkg_build::build_standalone_spm_direct(
            opts,
            &resolved_pkg_path,
            &tc,
            &stat_cache,
            &hdr_dir_cache,
            t_total,
            receipt_check_ms,
        );
    }

    let t_pbx = Instant::now();
    let mut loaded = load_app_project_with_cache_mode(
        opts,
        &tc,
        &stat_cache,
        opts.scheme_pre_actions_already_ran,
    )?;
    let trusted_scripts = opts.allow_untrusted_plugins
        && opts.allow_run_scripts
        && !opts.untrusted_pr
        && !xcloom_core::config::is_untrusted_pr_env();
    let active_specs = crate::product_spec::live::check_active_xcode(
        Some(&tc.developer_dir),
        Some(&opts.cache_dir),
    );
    let scheme_issues = opts
        .scheme_use
        .map(|use_| {
            crate::xcscheme::scheme_file_unsupported_inputs_for_build(
                loaded.scheme_file.as_deref(),
                Some(&loaded.confine_root),
                use_,
                trusted_scripts,
            )
        })
        .unwrap_or_default();
    let build_scheme_actions = if trusted_scripts && opts.scheme_use.is_some() {
        super::bundle::load_build_scheme_actions(
            loaded.scheme_file.as_deref(),
            Some(&loaded.confine_root),
        )
    } else {
        None
    };

    // Validate scheme guard, configuration, and target selection BEFORE running any scheme
    // `<PreActions>`, then execute trusted `BuildAction` `<PreActions>` (unless the caller already
    // ran them before SwiftPM resolution for this invocation) and reload the project fresh so
    // generated Swift sources, `.xcframework`s, and local SwiftPM packages are visible.
    let config_scope = opts.platform.products_dir_name(&opts.configuration);
    let products_dir = opts.work_dir.join("Products").join(&config_scope);
    if let Some(ref sa) = build_scheme_actions
        && !sa.pre_actions.is_empty()
        && !opts.scheme_pre_actions_already_ran
    {
        {
            let initial_plan = plan_app_targets_and_validate(
                &loaded.proj,
                opts,
                loaded.resolved_kind,
                &loaded.resolved_project_path,
                loaded.effective_target_hint.as_deref(),
                scheme_issues.clone(),
                &active_specs,
            )?;
            let t_pre_act = Instant::now();
            super::bundle::run_trusted_scheme_build_actions(
                &sa.pre_actions,
                &super::bundle::SchemeBuildActionEnv {
                    scheme_name: &sa.scheme_name,
                    phase_label: "PreActions",
                    proj: &loaded.proj,
                    app_target: initial_plan.app_target,
                    resolved_project_path: &loaded.resolved_project_path,
                    products_dir: &products_dir,
                    work_dir: &opts.work_dir,
                    configuration: &opts.configuration,
                    is_archive: opts.generate_dsyms,
                    tc: &tc,
                    script_env: &opts.script_env,
                    source_packages_dirs: &opts.cloned_source_packages_dirs,
                    trusted: trusted_scripts,
                },
            )?;
            timings.scripts_ms = timings
                .scripts_ms
                .saturating_add(t_pre_act.elapsed().as_millis() as u64);
        }
        stat_cache.clear_build_memos();
        loaded = load_app_project_with_cache_mode(opts, &tc, &stat_cache, true)?;
    }

    let resolved_kind = loaded.resolved_kind;
    let resolved_project_path = loaded.resolved_project_path;
    let mut proj = loaded.proj;

    // The command sandbox and flag policy depend only on the options and the project, so they
    // are settled before planning; Info.plist preprocessing runs inside them.
    let shared_module_cache = resolve_build_module_cache_dir(
        &opts.cache_dir,
        opts.global_cache_dir.as_deref(),
        opts.allow_untrusted_plugins,
        "module-cache",
    );
    fs::create_dir_all(&shared_module_cache)?;
    let mut extra_read_dirs = opts.cloned_source_packages_dirs.clone();
    for lpkg in &proj.local_spm_packages {
        if !extra_read_dirs.contains(lpkg) {
            extra_read_dirs.push(lpkg.clone());
        }
    }
    let (sandbox, flag_policy) = resolve_direct_macos_sandbox_and_policy(
        opts.sandbox_mode,
        opts.allow_untrusted_plugins,
        &proj.source_root,
        &opts.work_dir,
        &opts.cache_dir,
        opts.global_cache_dir.as_deref(),
        &shared_module_cache,
        &extra_read_dirs,
        &tc,
    )?;
    // Only the targets this build touches (planning reports a bad target selection itself).
    // Defer `INFOPLIST_PREPROCESS = YES` for any target that depends on a `PBXAggregateTarget` or
    // `PBXLegacyTarget` so generated `INFOPLIST_PREFIX_HEADER` files (such as `version.h`) exist
    // after Phase 3 executes those aggregate/legacy dependencies.
    let graph_ids = proj
        .select_application_target(loaded.effective_target_hint.as_deref())
        .map(|app| proj.build_graph_ids(&[app]))
        .unwrap_or_default();
    let deferred_plist_ids =
        super::infoplist_preprocess::target_ids_depending_on_script_targets(&proj, &graph_ids);
    let eager_plist_ids: BTreeSet<String> =
        graph_ids.difference(&deferred_plist_ids).cloned().collect();
    let preprocess_env = super::infoplist_preprocess::PreprocessEnv {
        tc: &tc,
        work_dir: &opts.work_dir,
        confine_root: &loaded.confine_root,
        sandbox: Some(&sandbox),
        flag_policy: Some(&flag_policy),
    };
    super::infoplist_preprocess::preprocess_info_plists(
        &mut proj,
        &eager_plist_ids,
        &preprocess_env,
    )?;
    let repo_min_dt = loaded
        .repo_cfg
        .as_ref()
        .and_then(|c| c.minimum_deployment_target.as_deref());

    let PlannedAppTargets {
        app_target,
        build_order,
        watchos_companion_apps,
        delegated_target_ids,
        delegated_issues,
        mut warnings,
    } = plan_app_targets_and_validate(
        &proj,
        opts,
        resolved_kind,
        &resolved_project_path,
        loaded.effective_target_hint.as_deref(),
        scheme_issues,
        &active_specs,
    )?;
    let app_target_id = app_target.id.clone();
    let build_order_ids: Vec<String> = build_order.iter().map(|t| t.id.clone()).collect();
    let has_watch_companions = !watchos_companion_apps.is_empty();
    for issue in &delegated_issues {
        if let Some(target) = issue.target.as_deref() {
            counters.record_fallback(
                target,
                crate::perf_audit::DirectFallbackCategory::DelegatedTarget,
                format!("built with xcodebuild: [{}] {}", issue.category, issue.item),
            );
        }
    }

    let cache_is_cold = is_module_cache_cold(&shared_module_cache);
    let session_file = opts.work_dir.join("Session.modulevalidation");
    let _ = fs::write(&session_file, b"");

    let default_min_os = resolve_target_min_os(app_target, &tc, repo_min_dt)?;
    if let Some(note) =
        sdk_default_deployment_target_note(app_target, tc.platform, repo_min_dt, &default_min_os)
    {
        warnings.push(note);
    }
    let target_arch = macos_direct_target_arch(tc.platform, &opts.extra_build_settings);
    let prewarm_triple =
        macos_direct_target_triple_for_arch(tc.platform, &target_arch, &default_min_os);
    let host_plugin_dirs =
        discover_host_swift_plugin_dirs(Some(tc.swiftc_bin.as_path()), Some(&tc.sdk_path));
    let host_plugin_flags = swiftc_host_plugin_args(&host_plugin_dirs);
    let is_debug = opts.configuration.eq_ignore_ascii_case("debug");
    let has_spm_deps = build_order
        .iter()
        .any(|t| !t.swift_package_products.is_empty());

    let PreparedSpmAndPrewarm {
        spm_graph_loaded,
        pcm_gate,
        mut prewarm_handle,
        pcm_prewarm_needed,
        graph_ms,
        pcm_audit,
        pcm_buckets_before,
    } = prepare_pcm_prewarm_and_spm_graph(
        &tc,
        opts,
        &proj,
        app_target,
        &build_order,
        &shared_module_cache,
        Some(&session_file),
        cache_is_cold,
        &target_arch,
        &default_min_os,
        &prewarm_triple,
        is_debug,
        has_spm_deps,
    )?;
    if let Ok(mut g) = counters.pcm_audit.lock() {
        *g = Some(pcm_audit);
    }
    if let Some(ref prog) = opts.progress {
        // Count PBX targets in `build_order` (which includes `app_target`). `compile_spm_graph_pipelined`
        // adds the exact count of actually compiled SPM targets (`compile_targets.len()`) once pruned.
        prog.set_targets_total(u32::try_from(build_order.len()).unwrap_or(u32::MAX));
    }
    if direct_profile_enabled() {
        eprintln!(
            "[direct-profile] plan_breakdown total_ms={} tc_ms={} receipt_check_ms={} pbx_and_setup_ms={} graph_ms={} prewarm_async={}",
            pre_receipt_plan_ms + t_plan.elapsed().as_millis() as u64,
            tc_ms,
            receipt_check_ms,
            (t_pbx.elapsed().as_millis() as u64).saturating_sub(graph_ms),
            graph_ms,
            pcm_prewarm_needed
        );
    }

    let t_sign_plan = Instant::now();
    let signing_plan = resolve_direct_signing_plan(
        opts,
        app_target,
        &build_order,
        &watchos_companion_apps,
        &proj,
    )?;
    let signing_plan_ms = t_sign_plan.elapsed().as_millis();
    warnings.extend(signing_plan.warnings);

    let t_pods = Instant::now();
    let cocoapods_state_digest =
        compute_cocoapods_state_digest(proj.cocoapods_pods_root.as_deref(), &stat_cache);
    let cocoapods_ms = t_pods.elapsed().as_millis();
    let local_index_store_path = resolve_local_index_store_path(
        &opts.work_dir,
        opts.untrusted_pr,
        opts.allow_untrusted_plugins,
    );
    if let Some(ref isp) = local_index_store_path {
        fs::create_dir_all(isp)?;
    }
    let plan_rest_ms = t_plan.elapsed().as_millis() as u64;
    timings.plan_ms = pre_receipt_plan_ms.saturating_add(plan_rest_ms);
    let mut trace_spans: Vec<xcloom_core::trace::BuildTraceSpan> = Vec::new();
    if pre_receipt_plan_ms > 0 {
        trace_spans.push(make_direct_trace_span(
            "Probe toolchain",
            "other",
            &app_target.name,
            0.0,
            pre_receipt_plan_ms as f64,
            false,
        ));
    }
    if receipt_check_ms > 0 {
        trace_spans.push(make_direct_trace_span(
            "Check build receipt",
            "other",
            &app_target.name,
            receipt_check_start_ms,
            receipt_check_ms as f64,
            false,
        ));
    }
    if plan_rest_ms > 0 {
        trace_spans.push(make_direct_trace_span(
            "Plan build graph",
            "other",
            &app_target.name,
            plan_rest_start_ms,
            plan_rest_ms as f64,
            false,
        ));
    }
    let mat_dir = opts.work_dir.join("cas-mat");
    let base_build_ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &opts.cache_dir,
        global_cache_dir: opts.global_cache_dir.as_deref(),
        shared_module_cache: &shared_module_cache,
        session_file: Some(&session_file),
        sandbox: Some(&sandbox),
        flag_policy: Some(&flag_policy),
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest,
        source_packages_dirs: &opts.cloned_source_packages_dirs,
        index_store_path: local_index_store_path.as_deref(),
        mat_dir: Some(&mat_dir),
    };

    // Phase 2: Unified SwiftPM DAG overlapped with watchOS companion builds.
    let spm_origin_ms = t_total.elapsed().as_secs_f64() * 1000.0;
    let (spm_compiled, built_watch_companions, p2_timings) = build_spm_and_watch_companions(
        opts,
        &proj,
        &resolved_project_path,
        app_target,
        &build_order,
        &delegated_target_ids,
        &watchos_companion_apps,
        has_spm_deps,
        spm_graph_loaded,
        &default_min_os,
        repo_min_dt,
        is_debug,
        &host_plugin_flags,
        &signing_plan.signing_material,
        &signing_plan.candidate_profiles,
        &signing_plan.effective_team,
        base_build_ctx,
        &pcm_gate,
        &mut prewarm_handle,
        pcm_prewarm_needed,
    )?;
    timings.spm_ms = timings.spm_ms.saturating_add(p2_timings.spm_ms);
    timings.scripts_ms = timings.scripts_ms.saturating_add(p2_timings.scripts_ms);
    timings.assets_ms = timings.assets_ms.saturating_add(p2_timings.assets_ms);
    timings.compile_ms = timings.compile_ms.saturating_add(p2_timings.compile_ms);
    for sp in &spm_compiled.trace_spans {
        let mut shifted = sp.clone();
        shifted.start_ms += spm_origin_ms;
        trace_spans.push(shifted);
    }

    // Phase 3: Non-app dependency targets in topological waves overlapped with app `actool`.
    fs::create_dir_all(&products_dir)?;
    let state_root = opts.work_dir.join("state").join(&config_scope);
    fs::create_dir_all(&state_root)?;

    let (built_deps, mut prefetched_app_actool, delegated_targets, preprocessed_dep_plists) =
        build_non_app_dependency_waves(
            &proj,
            &resolved_project_path,
            opts,
            app_target,
            &build_order,
            &delegated_target_ids,
            &deferred_plist_ids,
            &preprocess_env,
            &spm_compiled,
            &signing_plan.signing_material,
            &signing_plan.candidate_profiles,
            &signing_plan.effective_team,
            repo_min_dt,
            is_debug,
            &state_root,
            &host_plugin_flags,
            base_build_ctx,
            &mut timings,
            t_total,
            &mut trace_spans,
        )?;

    // Propagate deferred Info.plist preprocessing metadata computed during Phase 3 waves back
    // onto `proj.targets` (so receipts hash the preprocessed sources and we never re-run clang -E),
    // then run deferred preprocessing for remaining targets (such as the main app target).
    if !preprocessed_dep_plists.is_empty() {
        for t in &mut proj.targets {
            if let Some((plist_file, from)) = preprocessed_dep_plists.get(&t.id) {
                t.infoplist_file = plist_file.clone();
                t.build_settings.insert(
                    super::infoplist_preprocess::PREPROCESSED_FROM_KEY.to_string(),
                    from.clone(),
                );
            }
        }
    }
    let remaining_deferred_plists: BTreeSet<String> = deferred_plist_ids
        .iter()
        .filter(|id| {
            !delegated_target_ids.contains(*id) && !preprocessed_dep_plists.contains_key(*id)
        })
        .cloned()
        .collect();
    if !remaining_deferred_plists.is_empty() {
        super::infoplist_preprocess::preprocess_info_plists(
            &mut proj,
            &remaining_deferred_plists,
            &preprocess_env,
        )?;
    }
    let proj = proj;
    let build_order: Vec<&ResolvedPbxTarget> = build_order_ids
        .iter()
        .filter_map(|id| proj.targets.iter().find(|t| t.id == *id))
        .collect();
    let app_target = proj
        .targets
        .iter()
        .find(|t| t.id == app_target_id)
        .ok_or_else(|| anyhow::anyhow!("internal: app target '{app_target_id}' disappeared"))?;

    // Phase 4: Compile main application target objects.
    let t_p4_prep = Instant::now();
    let target = app_target;
    let min_os = resolve_target_min_os(target, &tc, repo_min_dt)?;
    let triple = macos_direct_target_triple_for_arch(tc.platform, &target_arch, &min_os);
    let tc_domain = compute_object_cache_toolchain_digest(
        &tc.swift_version,
        &tc.clang_version,
        &tc.sdk_version,
        &tc.sdk_build_version,
        &triple,
    );
    let target_work_dir = opts
        .work_dir
        .join("targets")
        .join(&config_scope)
        .join(&target.module_name);
    fs::create_dir_all(&target_work_dir)?;

    let inputs = collect_target_compile_inputs(&TargetCompileInputsRequest {
        target,
        proj: &proj,
        built_deps: &built_deps,
        spm_compiled: &spm_compiled,
        tc: &tc,
        arch: &target_arch,
        flag_policy: base_build_ctx.flag_policy,
        source_packages_dirs: base_build_ctx.source_packages_dirs,
    })?;
    let bundle_state_path = state_root.join(format!("{}.json", target.module_name));
    let prev_bstate = load_bundle_state(&bundle_state_path);
    let swift_files: Vec<&PbxSourceFile> = target
        .sources
        .iter()
        .filter(|s| s.language == SourceLanguage::Swift)
        .collect();
    let app_bundle_name = format!("{}.app", target.product_name);
    let app_dir = products_dir.join(&app_bundle_name);
    fs::create_dir_all(&app_dir)?;
    let final_bundle_id = require_target_bundle_id(target, None)?;

    let app_ctx = DirectBuildCtx {
        tc_domain: Some(&tc_domain),
        ..base_build_ctx
    };
    let app_cas_ctx = app_ctx.with_cache_dir(app_ctx.effective_signed_cas_root());

    let main_precompiled = spm_compiled
        .precompiled_pbx
        .get(&target.id)
        .is_some_and(|p| !opts.emit_app_swiftmodule || p.swiftmodule_dir.is_some());
    // Every other module-cache writer (SwiftPM graph, dependency waves, watch companions, the
    // cold prewarm) has been joined by now, so buckets that appear during Phase 4 are the app
    // target's own. When the app compiled inside the SwiftPM graph, that worker measured it.
    let buckets_before_app = module_cache_bucket_names(&shared_module_cache);
    timings.plan_ms = timings
        .plan_ms
        .saturating_add(t_p4_prep.elapsed().as_millis() as u64);
    let phase4_start_ms = t_total.elapsed().as_secs_f64() * 1000.0;
    if let Some(ref prog) = opts.progress {
        prog.set_active_target(Some(&target.name));
    }
    let pre_p4_scripts = timings.scripts_ms;
    let pre_p4_assets = timings.assets_ms;
    let pre_p4_compile = timings.compile_ms;
    let compiled = compile_main_app_objects(
        target,
        &proj,
        &resolved_project_path,
        opts,
        &spm_compiled,
        &inputs,
        &swift_files,
        &app_ctx,
        &min_os,
        &triple,
        is_debug,
        trusted_scripts,
        &target_work_dir,
        &products_dir,
        &app_dir,
        &app_bundle_name,
        &final_bundle_id,
        &host_plugin_flags,
        &mut prefetched_app_actool,
        &mut timings,
    )?;
    let primary_buckets_built = if main_precompiled {
        spm_compiled
            .precompiled_pbx
            .get(&target.id)
            .and_then(|p| p.module_cache_buckets_built)
    } else {
        Some(
            module_cache_bucket_names(&shared_module_cache)
                .difference(&buckets_before_app)
                .count(),
        )
    };
    if !main_precompiled {
        let mut p4_cursor = phase4_start_ms;
        let d_scripts = timings.scripts_ms.saturating_sub(pre_p4_scripts);
        if d_scripts > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Scripts {}", target.module_name),
                "other",
                &target.module_name,
                p4_cursor,
                d_scripts as f64,
                false,
            ));
            p4_cursor += d_scripts as f64;
        }
        let d_assets = timings.assets_ms.saturating_sub(pre_p4_assets);
        if d_assets > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Compile assets {}", target.module_name),
                "resource",
                &target.module_name,
                p4_cursor,
                d_assets as f64,
                false,
            ));
            p4_cursor += d_assets as f64;
        }
        let d_compile = timings.compile_ms.saturating_sub(pre_p4_compile);
        if d_compile > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Compile {}", target.module_name),
                "compile-swift",
                &target.module_name,
                p4_cursor,
                d_compile as f64,
                false,
            ));
        }
    }
    if compiled.object_files.is_empty() {
        bail!(
            "target '{}' in {} contains zero compilable source files",
            target.name,
            proj.pbxproj_path.display()
        );
    }

    // Phase 5: Link, embed nested items, generate dSYMs/AppIntents, run scripts, and sign.
    let phase5_start_ms = t_total.elapsed().as_secs_f64() * 1000.0;
    let pre_p5_link = timings.link_ms;
    let pre_p5_assets = timings.assets_ms;
    let pre_p5_scripts = timings.scripts_ms;
    let pre_p5_sign = timings.bundle_sign_ms;
    let pre_p5_dsym = timings.dsym_ms;
    let assembled = assemble_and_sign_app_bundle(
        &AppBundleAssembleSpec {
            target,
            proj: &proj,
            resolved_project_path: &resolved_project_path,
            opts,
            built_deps: &built_deps,
            built_watch_companions: &built_watch_companions,
            inputs: &inputs,
            compiled: &compiled,
            signing_material: &signing_plan.signing_material,
            explicit_main_profile: signing_plan.explicit_main_profile.as_ref(),
            candidate_profiles: &signing_plan.candidate_profiles,
            effective_team: &signing_plan.effective_team,
            min_os: &min_os,
            triple: &triple,
            is_debug,
            trusted_scripts,
            target_work_dir: &target_work_dir,
            products_dir: &products_dir,
            state_root: &state_root,
            app_dir: &app_dir,
            app_bundle_name: &app_bundle_name,
            final_bundle_id: &final_bundle_id,
            bundle_state_path: &bundle_state_path,
            prev_bstate: &prev_bstate,
            app_cas_ctx: &app_cas_ctx,
        },
        &mut timings,
    )?;
    {
        let mut p5_cursor = phase5_start_ms;
        let d_link = timings.link_ms.saturating_sub(pre_p5_link);
        if d_link > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Link {}", target.module_name),
                "link",
                &target.module_name,
                p5_cursor,
                d_link as f64,
                false,
            ));
            p5_cursor += d_link as f64;
        }
        let d_assets = timings.assets_ms.saturating_sub(pre_p5_assets);
        if d_assets > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Stage resources {}", target.module_name),
                "resource",
                &target.module_name,
                p5_cursor,
                d_assets as f64,
                false,
            ));
            p5_cursor += d_assets as f64;
        }
        let d_scripts = timings.scripts_ms.saturating_sub(pre_p5_scripts);
        if d_scripts > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Scripts (bundle) {}", target.module_name),
                "other",
                &target.module_name,
                p5_cursor,
                d_scripts as f64,
                false,
            ));
            p5_cursor += d_scripts as f64;
        }
        let d_sign = timings.bundle_sign_ms.saturating_sub(pre_p5_sign);
        if d_sign > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Bundle & code sign {}", target.module_name),
                "codesign",
                &target.module_name,
                p5_cursor,
                d_sign as f64,
                false,
            ));
            p5_cursor += d_sign as f64;
        }
        let d_dsym = timings.dsym_ms.saturating_sub(pre_p5_dsym);
        if d_dsym > 0 {
            trace_spans.push(make_direct_trace_span(
                format!("Generate dSYMs {}", target.module_name),
                "other",
                &target.module_name,
                p5_cursor,
                d_dsym as f64,
                false,
            ));
        }
    }

    if let Some(ref sa) = build_scheme_actions
        && !sa.post_actions.is_empty()
    {
        let post_before = dir_tree_stat_signature_excluding(&app_dir, &["_CodeSignature"]);
        let nested_before = snapshot_nested_code_items(&app_dir);
        let t_post_act = Instant::now();
        super::bundle::run_trusted_scheme_build_actions(
            &sa.post_actions,
            &super::bundle::SchemeBuildActionEnv {
                scheme_name: &sa.scheme_name,
                phase_label: "PostActions",
                proj: &proj,
                app_target: target,
                resolved_project_path: &resolved_project_path,
                products_dir: &products_dir,
                work_dir: &opts.work_dir,
                configuration: &opts.configuration,
                is_archive: opts.generate_dsyms,
                tc: &tc,
                script_env: &opts.script_env,
                source_packages_dirs: &opts.cloned_source_packages_dirs,
                trusted: trusted_scripts,
            },
        )?;
        timings.scripts_ms = timings
            .scripts_ms
            .saturating_add(t_post_act.elapsed().as_millis() as u64);
        let post_after = dir_tree_stat_signature_excluding(&app_dir, &["_CodeSignature"]);
        let nested_after = snapshot_nested_code_items(&app_dir);
        let nested_mutated = nested_after != nested_before;
        if opts.code_sign && (post_after != post_before || nested_mutated) {
            let t_resign = Instant::now();
            if nested_mutated {
                xcloom_sign::sign_app_tree_preserving_entitlements(
                    &app_dir,
                    &assembled.effective_team,
                    &assembled.entitlements_map,
                    &signing_plan.signing_material,
                    &assembled.sign_settings,
                )?;
            } else {
                xcloom_sign::sign_single_item_with_settings(
                    &app_dir,
                    &assembled.effective_team,
                    assembled.app_entitlements.clone(),
                    &signing_plan.signing_material,
                    &assembled.sign_settings,
                )?;
            }
            timings.bundle_sign_ms = timings
                .bundle_sign_ms
                .saturating_add(t_resign.elapsed().as_millis() as u64);
        }
    }

    // Phase 6: Persist Debug hot-index, pack optional IPA, join background CAS, flush stat cache.
    let finalize_start_ms = t_total.elapsed().as_secs_f64() * 1000.0;
    let t_finalize = Instant::now();
    let app_swiftmodule_dir = compiled.swiftmodule_dir.clone();
    let t_hot = Instant::now();
    if is_debug {
        persist_debug_app_hot_index(
            opts,
            target,
            &proj,
            &app_ctx,
            &swift_files,
            inputs,
            compiled,
            &built_deps,
            &spm_compiled,
            &min_os,
            &triple,
            &app_dir,
            &assembled.code_image_path,
        );
    }
    let hot_ms = t_hot.elapsed().as_millis();

    let (ipa_path, ipa_bytes) = pack_optional_app_ipa(opts, &app_dir, &app_bundle_name)?;
    let t_bg = Instant::now();
    counters.join_bg_cas();
    if let Some(ref prog) = opts.progress {
        prog.set_active_target(None);
    }
    let bg_join_ms = t_bg.elapsed().as_millis() as u64;
    let t_stat_save = Instant::now();
    stat_cache.save_if_dirty();
    let stat_save_ms = t_stat_save.elapsed().as_millis();
    if let Ok(mut g) = counters.pcm_audit.lock()
        && let Some(pcm) = g.as_mut()
    {
        let total = module_cache_bucket_names(&shared_module_cache)
            .difference(&pcm_buckets_before)
            .count();
        pcm.record_buckets_built(total, primary_buckets_built);
    }
    let finalize_ms = t_finalize.elapsed().as_millis() as u64;
    timings.finalize_ms = timings.finalize_ms.saturating_add(finalize_ms);
    if finalize_ms > 0 {
        trace_spans.push(make_direct_trace_span(
            "Finalize build",
            "other",
            &target.name,
            finalize_start_ms,
            finalize_ms as f64,
            false,
        ));
    }
    if direct_profile_enabled() {
        eprintln!(
            "[direct-profile] build_phases stat_load_ms={} plan_ms={} sign_plan_ms={} pods_ms={} hot_ms={} bg_join_ms={} stat_save_ms={} finalize_ms={} total_ms={}",
            stat_load_ms,
            timings.plan_ms,
            signing_plan_ms,
            cocoapods_ms,
            hot_ms,
            bg_join_ms,
            stat_save_ms,
            finalize_ms,
            t_total.elapsed().as_millis()
        );
    }

    let has_delegated = !delegated_targets.is_empty();
    let recompute = xcloom_core::cas_entry::recompute_totals().since(recompute_before);
    let mut result = MacosDirectBuildResult {
        engine: "direct".to_string(),
        project_kind: resolved_kind,
        target_name: target.name.clone(),
        bundle_id: final_bundle_id,
        short_version: target.marketing_version.clone(),
        build_number: target.current_project_version.clone(),
        minimum_os_version: min_os,
        platform: tc.platform.as_str().to_string(),
        app_path: app_dir,
        products_dir,
        dsym_paths: assembled.dsym_paths,
        app_swiftmodule_dir,
        ipa_path,
        ipa_bytes,
        embedded_profile_bundle_ids: assembled.embedded_profile_bundle_ids,
        total_seconds: t_total.elapsed().as_secs_f64(),
        phase_timings_ms: timings,
        cas_hits: counters.hits.load(Ordering::Relaxed),
        cas_quarantined: xcloom_core::cas_entry::quarantined_total()
            .saturating_sub(quarantined_before) as usize,
        cas_entries_reused: recompute.hits,
        cas_hits_with_cost: recompute.hits_with_cost,
        cas_saved_recompute_ms: recompute.saved_recompute_ms(),
        cas_misses: counters.misses.load(Ordering::Relaxed),
        warnings,
        diagnostics: counters.take_diagnostics(),
        compiled_swift_targets: counters.compiled_swift.load(Ordering::Relaxed),
        cached_swift_targets: counters.cached_swift.load(Ordering::Relaxed),
        compiled_spm_targets: counters.compiled_spm.load(Ordering::Relaxed),
        cached_spm_targets: counters.cached_spm.load(Ordering::Relaxed),
        compiled_actool_catalogs: counters.compiled_actool.load(Ordering::Relaxed),
        cached_actool_catalogs: counters.cached_actool.load(Ordering::Relaxed),
        compiled_clang_units: counters.compiled_clang.load(Ordering::Relaxed),
        compiled_resources: counters.compiled_resources.load(Ordering::Relaxed),
        compiled_delegated_targets: counters.compiled_delegated.load(Ordering::Relaxed),
        linked_targets: counters.linked_targets.load(Ordering::Relaxed),
        signed_bundles: counters.signed_bundles.load(Ordering::Relaxed),
        cas_miss_examples: counters.take_miss_examples(),
        abi_pruned_targets: counters.abi_pruned_targets.load(Ordering::Relaxed),
        perfile_o_hits: counters.perfile_o_hits.load(Ordering::Relaxed),
        perfile_o_misses: counters.perfile_o_misses.load(Ordering::Relaxed),
        explicit_module_hits: counters.explicit_module_hits.load(Ordering::Relaxed),
        explicit_module_misses: counters.explicit_module_misses.load(Ordering::Relaxed),
        explicit_scan_cache_hits: counters.explicit_scan_cache_hits.load(Ordering::Relaxed),
        explicit_module_fallback: counters.explicit_module_fallback.load(Ordering::Relaxed),
        delegated_targets,
        used_global_cas_entries: counters.take_used_global_entries(),
        trace_spans,
        perf_audit: counters.perf_audit(),
        always_run_scripts: counters.take_always_run_scripts(),
        receipt_skip_reason: None,
        receipt_skip_path: None,
        action_key_breakdowns: counters.take_action_breakdowns(),
        action_breakdowns_truncated: counters.take_action_breakdowns_truncated(),
        variant_id: Some(opts.effective_variant().id().to_string()),
        transformed_swift_files: counters.transformed_swift_files.load(Ordering::Relaxed),
        source_tagged_sites: counters.source_tagged_sites.load(Ordering::Relaxed),
    };
    let receipt_save_start_ms = t_total.elapsed().as_secs_f64() * 1000.0;
    let t_receipt_save = Instant::now();
    let receipt_outcome = maybe_save_direct_build_receipt(SaveDirectReceiptInput {
        opts,
        request_digest: &receipt_req_digest,
        build_start_time,
        resolved_project_path: &resolved_project_path,
        scheme_file: loaded.scheme_file.as_deref(),
        workspace: loaded.workspace.as_ref(),
        proj: &proj,
        build_order: &build_order,
        trusted_scripts,
        has_delegated,
        has_watch_companions,
        has_scheme_build_actions: build_scheme_actions.is_some(),
        stat_cache: &stat_cache,
        result: &result,
    });
    let receipt_save_ms = t_receipt_save.elapsed().as_millis() as u64;
    result.phase_timings_ms.receipt_ms = result
        .phase_timings_ms
        .receipt_ms
        .saturating_add(receipt_save_ms);
    result.receipt_skip_reason = receipt_outcome.skip_reason();
    result.receipt_skip_path = receipt_outcome.offending_path().map(str::to_string);
    if receipt_save_ms > 0 {
        result.trace_spans.push(make_direct_trace_span(
            "Save build receipt",
            "other",
            &target.name,
            receipt_save_start_ms,
            receipt_save_ms as f64,
            false,
        ));
    }
    result.trace_spans.sort_by(|a, b| {
        a.start_ms
            .total_cmp(&b.start_ms)
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.name.cmp(&b.name))
    });
    for (idx, sp) in result.trace_spans.iter_mut().enumerate() {
        sp.id = format!("direct-{:03}", idx + 1);
    }
    result.total_seconds = t_total.elapsed().as_secs_f64();
    Ok(result)
}
