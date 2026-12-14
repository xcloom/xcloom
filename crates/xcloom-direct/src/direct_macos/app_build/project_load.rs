//! App build Phase 0/1: cold SDK PCM prewarming, cached PBX project loading,
//! target/scheme validation, and SwiftPM graph discovery.

use super::super::hybrid_delegate::{plan_hybrid_delegation, DelegationPlan};
use super::super::keys::MacosDirectBuildOptions;
use super::super::pbx_compile::{load_direct_pbx_project, DirectProjectLoadSpec};
use super::super::pcm_seed::{
    module_cache_bucket_names, try_seed_prebaked_sdk_pcm_cache, PrebakedPcmSpec,
};
use super::super::preflight::{filter_direct_plan_unsupported_inputs, DirectInvalidInputError};
use super::super::spm_build::load_app_spm_graph;
use super::super::toolchain::{
    normalize_xcode_swift_language_mode, spawn_aligned_cold_sdk_pcm_prewarm,
    target_supports_platform, AlignedPcmPrewarmSpec, MacosDirectToolchain,
};
use super::super::watch::{collect_watchos_companion_targets, extend_plan_targets_with_watch};
use crate::direct_profile_enabled;
use crate::pbxproj_build::{
    detect_project_kind, split_shell_words, LinuxProjectKind, PbxProject, ResolvedPbxTarget,
    SourceLanguage,
};
use crate::spm_graph::{collect_and_reconcile_pbx_spm_seeds, FullSpmGraph, StatHashCache};
use crate::spm_macros::enforce_zero_trust_spm_tree;
use crate::unsupported::{enforce_supported_inputs, UnsupportedInput};
use crate::xcodegen::xcodegen_scheme_unsupported_inputs;
use anyhow::Result;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_core::config::XCLoomRepoConfig;

/// Return true when `shared_module_cache` contains no warmed Clang PCM hash bucket subdirectory
/// yet. Must be checked BEFORE writing `Session.modulevalidation` (otherwise a directory listing
/// sees `Session.modulevalidation` and falsely reports the cache as warm).
pub(in crate::direct_macos) fn is_module_cache_cold(shared_module_cache: &Path) -> bool {
    fs::read_dir(shared_module_cache)
        .map(|rd| !rd.flatten().any(|ent| ent.path().is_dir()))
        .unwrap_or(true)
}

pub(super) struct LoadedAppProject {
    pub(super) resolved_kind: LinuxProjectKind,
    pub(super) resolved_project_path: PathBuf,
    pub(super) proj: PbxProject,
    pub(super) effective_target_hint: Option<String>,
    /// The `.xcscheme` the scheme resolved to (`None` for XcodeGen or a bare target name).
    pub(super) scheme_file: Option<PathBuf>,
    /// The parsed `.xcworkspace` of a workspace build.
    pub(super) workspace: Option<crate::xcworkspace::ParsedXcWorkspace>,
    pub(super) repo_cfg: Option<XCLoomRepoConfig>,
    /// Root every project path must stay under (the trusted repository root, or the project).
    pub(super) confine_root: PathBuf,
}

pub(super) fn load_app_project_with_cache_mode(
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

    let loaded = load_direct_pbx_project(&DirectProjectLoadSpec {
        resolved_kind,
        resolved_project_path: &resolved_project_path,
        raw_project_path: &opts.project_path,
        workspace_confine_root: opts.workspace_confine_root.as_deref(),
        scheme_or_target: opts.scheme_or_target.as_deref(),
        configuration: &opts.configuration,
        platform: opts.platform,
        sdk_version: &tc.sdk_version,
        extra_build_settings: &effective_extra_settings,
        cache: Some((&opts.cache_dir, stat_cache)),
        allow_untrusted_plugins: opts.allow_untrusted_plugins,
        allow_run_scripts: opts.allow_run_scripts,
        bypass_pbx_cache,
        for_tests: false,
        explain_confine_errors: true,
        use_trusted_workspace_confine_fallback: true,
    })?;

    let repo_cfg = if opts.allow_untrusted_plugins {
        XCLoomRepoConfig::load_optional_with_policy(
            &loaded.proj.source_root,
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
        proj: loaded.proj,
        effective_target_hint: loaded.effective_target_hint,
        scheme_file: loaded.scheme_file,
        workspace: loaded.workspace,
        repo_cfg,
        confine_root: loaded.confine_root,
    })
}

pub(super) struct PlannedAppTargets<'a> {
    pub(super) app_target: &'a ResolvedPbxTarget,
    pub(super) build_order: Vec<&'a ResolvedPbxTarget>,
    pub(super) watchos_companion_apps: Vec<&'a ResolvedPbxTarget>,
    pub(super) delegated_target_ids: BTreeSet<String>,
    /// Why each delegated target goes to xcodebuild.
    pub(super) delegated_issues: Vec<UnsupportedInput>,
    pub(super) warnings: Vec<String>,
}

pub(super) fn plan_app_targets_and_validate<'a>(
    proj: &'a PbxProject,
    opts: &MacosDirectBuildOptions,
    resolved_kind: LinuxProjectKind,
    resolved_project_path: &Path,
    effective_target_hint: Option<&str>,
    scheme_issues: Vec<UnsupportedInput>,
    specs: &crate::product_spec::live::ActiveXcodeSpecs,
) -> Result<PlannedAppTargets<'a>> {
    let trusted_scripts = opts.allow_untrusted_plugins && opts.allow_run_scripts;
    if let Some(reason) = super::super::preflight::detect_unknown_configuration_error(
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
            if let Some(reason) = super::super::preflight::detect_unknown_scheme_error(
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
        super::super::eligibility::EligibilityContext {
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

pub(super) struct PreparedSpmAndPrewarm {
    pub(super) spm_graph_loaded: FullSpmGraph,
    pub(super) pcm_gate: super::super::toolchain::PcmPrewarmGate,
    pub(super) prewarm_handle: Option<std::thread::JoinHandle<u64>>,
    pub(super) pcm_prewarm_needed: bool,
    pub(super) graph_ms: u64,
    pub(super) pcm_audit: crate::perf_audit::PerfAuditPcm,
    pub(super) pcm_buckets_before: BTreeSet<String>,
}

pub(super) struct PcmPrewarmAndSpmRequest<'a> {
    pub(super) tc: &'a MacosDirectToolchain,
    pub(super) opts: &'a MacosDirectBuildOptions,
    pub(super) proj: &'a PbxProject,
    pub(super) app_target: &'a ResolvedPbxTarget,
    pub(super) build_order: &'a [&'a ResolvedPbxTarget],
    pub(super) shared_module_cache: &'a Path,
    pub(super) session_file: Option<&'a Path>,
    pub(super) cache_is_cold: bool,
    pub(super) target_arch: &'a str,
    pub(super) default_min_os: &'a str,
    pub(super) prewarm_triple: &'a str,
    pub(super) is_debug: bool,
    pub(super) has_spm_deps: bool,
}

pub(super) fn prepare_pcm_prewarm_and_spm_graph(
    req: &PcmPrewarmAndSpmRequest<'_>,
) -> Result<PreparedSpmAndPrewarm> {
    let PcmPrewarmAndSpmRequest {
        tc,
        opts,
        proj,
        app_target,
        build_order,
        shared_module_cache,
        session_file,
        mut cache_is_cold,
        target_arch,
        default_min_os,
        prewarm_triple,
        is_debug,
        has_spm_deps,
    } = *req;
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

    let (pcm_gate, mut prewarm_handle) =
        spawn_aligned_cold_sdk_pcm_prewarm(AlignedPcmPrewarmSpec {
            tc,
            shared_module_cache,
            session_file,
            prewarm_triple,
            swift_version: &app_swift_ver,
            extra_c_defs: prewarm_c_defs,
            is_debug,
            emit_debug_info: app_emit_debug_info,
            pcm_prewarm_needed,
        });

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
