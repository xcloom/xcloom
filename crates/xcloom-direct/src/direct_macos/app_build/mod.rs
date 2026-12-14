//! Direct macOS/iOS app build orchestrator (`build_macos_direct`).
//!
//! Splits project loading, validation, and PCM/SPM preparation (`project_load`) and
//! concurrent SPM/watch/non-app dependency waves (`waves`) from main-app compilation and
//! bundle assembly.

mod project_load;
mod waves;

pub(in crate::direct_macos) use project_load::is_module_cache_cold;
use project_load::{
    load_app_project_with_cache_mode, plan_app_targets_and_validate,
    prepare_pcm_prewarm_and_spm_graph, PcmPrewarmAndSpmRequest, PlannedAppTargets,
    PreparedSpmAndPrewarm,
};
#[cfg(test)]
pub(in crate::direct_macos) use waves::run_dag_ready_queue;
use waves::{
    build_non_app_dependency_waves, build_spm_and_watch_companions, DepWavesRequest,
    Phase2SpmWatchRequest,
};

use super::app_bundle::{
    assemble_and_sign_app_bundle, persist_debug_app_hot_index, AppBundleAssembleOut,
    AppBundleAssembleSpec, DebugAppHotIndexSpec,
};
use super::bundle::scheme_actions::BuildSchemeActions;
use super::bundle::{load_bundle_state, pack_optional_app_ipa, ScriptPhaseEnv};
use super::cocoapods::compute_cocoapods_state_digest;
use super::keys::{CasCounters, MacosDirectPhaseTimingsMs};
use super::keys::{MacosDirectBuildOptions, MacosDirectBuildResult};
use super::non_app::{
    collect_target_compile_inputs, dir_tree_stat_signature_excluding, snapshot_nested_code_items,
    TargetCompileInputsRequest,
};
use super::pbx_compile::{
    compile_pbx_target_objects, make_direct_trace_span, PbxTargetCompileRequest,
};
use super::pcm_seed::{module_cache_bucket_names, resolve_build_module_cache_dir};
use super::receipt::{
    compute_direct_build_request_digest, maybe_save_direct_build_receipt,
    try_validate_direct_build_receipt, SaveDirectReceiptInput,
};
use super::signing::resolve_direct_signing_plan;
use super::toolchain::{
    macos_direct_target_arch, macos_direct_target_triple_for_arch,
    probe_macos_direct_toolchain_with_cache, resolve_direct_macos_sandbox_and_policy,
    resolve_local_index_store_path, resolve_target_min_os, sdk_default_deployment_target_note,
};
use super::DirectBuildCtx;
use crate::direct_profile_enabled;
use crate::pbxproj_build::{
    compute_object_cache_toolchain_digest, detect_project_kind, require_target_bundle_id,
    LinuxProjectKind, PbxProject, PbxSourceFile, ResolvedPbxTarget, SourceLanguage,
};
use crate::spm_graph::StatHashCache;
use crate::spm_macros::{discover_host_swift_plugin_dirs, swiftc_host_plugin_args};
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::Instant;
use xcloom_sign::{ProvisioningProfileMeta, SigningMaterial};

/// Shared immutable build-session context across Phases 2 (SPM + watch companions) and
/// 3 (non-app dependency waves).
pub(super) struct AppBuildSession<'a> {
    pub(super) opts: &'a MacosDirectBuildOptions,
    pub(super) proj: &'a PbxProject,
    pub(super) resolved_project_path: &'a Path,
    pub(super) app_target: &'a ResolvedPbxTarget,
    pub(super) build_order: &'a [&'a ResolvedPbxTarget],
    pub(super) delegated_target_ids: &'a BTreeSet<String>,
    pub(super) signing_material: &'a SigningMaterial,
    pub(super) candidate_profiles: &'a [ProvisioningProfileMeta],
    pub(super) effective_team: &'a str,
    pub(super) repo_min_dt: Option<&'a str>,
    pub(super) is_debug: bool,
    pub(super) host_plugin_flags: &'a [String],
    pub(super) base_build_ctx: DirectBuildCtx<'a>,
}

fn push_cursor_span(
    spans: &mut Vec<xcloom_core::trace::BuildTraceSpan>,
    cursor_ms: &mut f64,
    label: String,
    category: &str,
    target: &str,
    delta_ms: u64,
) {
    if delta_ms > 0 {
        spans.push(make_direct_trace_span(
            label,
            category,
            target,
            *cursor_ms,
            delta_ms as f64,
            false,
        ));
        *cursor_ms += delta_ms as f64;
    }
}

struct MainAppFinalizeSpec<'a> {
    opts: &'a MacosDirectBuildOptions,
    tc: &'a super::toolchain::MacosDirectToolchain,
    resolved_kind: LinuxProjectKind,
    resolved_project_path: &'a Path,
    scheme_file: Option<&'a Path>,
    workspace: Option<&'a crate::xcworkspace::ParsedXcWorkspace>,
    proj: &'a PbxProject,
    build_order: &'a [&'a ResolvedPbxTarget],
    target: &'a ResolvedPbxTarget,
    products_dir: PathBuf,
    app_dir: PathBuf,
    app_bundle_name: &'a str,
    final_bundle_id: String,
    min_os: String,
    triple: &'a str,
    is_debug: bool,
    trusted_scripts: bool,
    has_watch_companions: bool,
    has_scheme_build_actions: bool,
    delegated_targets: Vec<String>,
    warnings: Vec<String>,
    assembled: AppBundleAssembleOut,
    app_ctx: &'a DirectBuildCtx<'a>,
    swift_files: &'a [&'a PbxSourceFile],
    inputs: super::non_app::TargetCompileInputs,
    compiled: super::app_bundle::CompiledMainAppObjects,
    built_deps: &'a BTreeMap<String, super::link::BuiltDirectTarget>,
    spm_compiled: &'a super::spm_build::CompiledSpmGraphOut,
    shared_module_cache: &'a Path,
    pcm_buckets_before: &'a BTreeSet<String>,
    primary_buckets_built: Option<usize>,
    stat_cache: &'a StatHashCache,
    counters: &'a CasCounters,
    receipt_req_digest: &'a str,
    build_start_time: std::time::SystemTime,
    t_total: Instant,
    quarantined_before: u64,
    recompute_before: xcloom_core::cas_entry::RecomputeTotals,
    stat_load_ms: u128,
    signing_plan_ms: u128,
    cocoapods_ms: u128,
}

fn run_scheme_post_actions_and_resign(
    sa: &BuildSchemeActions,
    spec: &AppBundleAssembleSpec<'_>,
    assembled: &AppBundleAssembleOut,
    timings: &mut MacosDirectPhaseTimingsMs,
) -> Result<()> {
    let post_before = dir_tree_stat_signature_excluding(spec.app_dir, &["_CodeSignature"]);
    let nested_before = snapshot_nested_code_items(spec.app_dir);
    let t_post_act = Instant::now();
    super::bundle::run_trusted_scheme_build_actions(
        &sa.post_actions,
        &super::bundle::SchemeBuildActionEnv {
            scheme_name: &sa.scheme_name,
            phase_label: "PostActions",
            proj: spec.proj,
            app_target: spec.target,
            resolved_project_path: spec.resolved_project_path,
            products_dir: spec.products_dir,
            work_dir: &spec.opts.work_dir,
            configuration: &spec.opts.configuration,
            is_archive: spec.opts.generate_dsyms,
            tc: spec.app_cas_ctx.tc,
            script_env: &spec.opts.script_env,
            source_packages_dirs: &spec.opts.cloned_source_packages_dirs,
            trusted: spec.trusted_scripts,
        },
    )?;
    timings.scripts_ms = timings
        .scripts_ms
        .saturating_add(t_post_act.elapsed().as_millis() as u64);
    let post_after = dir_tree_stat_signature_excluding(spec.app_dir, &["_CodeSignature"]);
    let nested_after = snapshot_nested_code_items(spec.app_dir);
    let nested_mutated = nested_after != nested_before;
    if spec.opts.code_sign && (post_after != post_before || nested_mutated) {
        let t_resign = Instant::now();
        if nested_mutated {
            xcloom_sign::sign_app_tree_preserving_entitlements(
                spec.app_dir,
                &assembled.effective_team,
                &assembled.entitlements_map,
                spec.signing_material,
                &assembled.sign_settings,
            )?;
        } else {
            xcloom_sign::sign_single_item_with_settings(
                spec.app_dir,
                &assembled.effective_team,
                assembled.app_entitlements.clone(),
                spec.signing_material,
                &assembled.sign_settings,
            )?;
        }
        timings.bundle_sign_ms = timings
            .bundle_sign_ms
            .saturating_add(t_resign.elapsed().as_millis() as u64);
    }
    Ok(())
}

fn finalize_direct_build_result(
    mut f: MainAppFinalizeSpec<'_>,
    mut timings: MacosDirectPhaseTimingsMs,
    mut trace_spans: Vec<xcloom_core::trace::BuildTraceSpan>,
) -> Result<MacosDirectBuildResult> {
    let finalize_start_ms = f.t_total.elapsed().as_secs_f64() * 1000.0;
    let t_finalize = Instant::now();
    let app_swiftmodule_dir = f.compiled.swiftmodule_dir.clone();
    let t_hot = Instant::now();
    if f.is_debug {
        persist_debug_app_hot_index(DebugAppHotIndexSpec {
            opts: f.opts,
            target: f.target,
            proj: f.proj,
            app_ctx: f.app_ctx,
            swift_files: f.swift_files,
            inputs: f.inputs,
            compiled: f.compiled,
            built_deps: f.built_deps,
            spm_compiled: f.spm_compiled,
            min_os: &f.min_os,
            triple: f.triple,
            app_dir: &f.app_dir,
            app_exec_path: &f.assembled.code_image_path,
        });
    }
    let hot_ms = t_hot.elapsed().as_millis();

    let (ipa_path, ipa_bytes) = pack_optional_app_ipa(f.opts, &f.app_dir, f.app_bundle_name)?;
    let t_bg = Instant::now();
    f.counters.join_bg_cas();
    if let Some(ref prog) = f.opts.progress {
        prog.set_active_target(None);
    }
    let bg_join_ms = t_bg.elapsed().as_millis() as u64;
    let t_stat_save = Instant::now();
    f.stat_cache.save_if_dirty();
    let stat_save_ms = t_stat_save.elapsed().as_millis();
    if let Ok(mut g) = f.counters.pcm_audit.lock()
        && let Some(pcm) = g.as_mut()
    {
        let total = module_cache_bucket_names(f.shared_module_cache)
            .difference(f.pcm_buckets_before)
            .count();
        pcm.record_buckets_built(total, f.primary_buckets_built);
    }
    let finalize_ms = t_finalize.elapsed().as_millis() as u64;
    timings.finalize_ms = timings.finalize_ms.saturating_add(finalize_ms);
    if finalize_ms > 0 {
        trace_spans.push(make_direct_trace_span(
            "Finalize build",
            "other",
            &f.target.name,
            finalize_start_ms,
            finalize_ms as f64,
            false,
        ));
    }
    if direct_profile_enabled() {
        eprintln!(
            "[direct-profile] build_phases stat_load_ms={} plan_ms={} sign_plan_ms={} pods_ms={} hot_ms={} bg_join_ms={} stat_save_ms={} finalize_ms={} total_ms={}",
            f.stat_load_ms,
            timings.plan_ms,
            f.signing_plan_ms,
            f.cocoapods_ms,
            hot_ms,
            bg_join_ms,
            stat_save_ms,
            finalize_ms,
            f.t_total.elapsed().as_millis()
        );
    }

    let has_delegated = !f.delegated_targets.is_empty();
    let recompute = xcloom_core::cas_entry::recompute_totals().since(f.recompute_before);
    let mut result = MacosDirectBuildResult {
        engine: "direct".to_string(),
        project_kind: f.resolved_kind,
        target_name: f.target.name.clone(),
        bundle_id: f.final_bundle_id,
        short_version: f.target.marketing_version.clone(),
        build_number: f.target.current_project_version.clone(),
        minimum_os_version: f.min_os,
        platform: f.tc.platform.as_str().to_string(),
        app_path: f.app_dir,
        products_dir: f.products_dir,
        dsym_paths: std::mem::take(&mut f.assembled.dsym_paths),
        app_swiftmodule_dir,
        ipa_path,
        ipa_bytes,
        embedded_profile_bundle_ids: std::mem::take(&mut f.assembled.embedded_profile_bundle_ids),
        total_seconds: f.t_total.elapsed().as_secs_f64(),
        phase_timings_ms: timings,
        cas_hits: f.counters.hits.load(Ordering::Relaxed),
        cas_quarantined: xcloom_core::cas_entry::quarantined_total()
            .saturating_sub(f.quarantined_before) as usize,
        cas_entries_reused: recompute.hits,
        cas_hits_with_cost: recompute.hits_with_cost,
        cas_saved_recompute_ms: recompute.saved_recompute_ms(),
        cas_misses: f.counters.misses.load(Ordering::Relaxed),
        warnings: f.warnings,
        diagnostics: f.counters.take_diagnostics(),
        compiled_swift_targets: f.counters.compiled_swift.load(Ordering::Relaxed),
        cached_swift_targets: f.counters.cached_swift.load(Ordering::Relaxed),
        compiled_spm_targets: f.counters.compiled_spm.load(Ordering::Relaxed),
        cached_spm_targets: f.counters.cached_spm.load(Ordering::Relaxed),
        compiled_actool_catalogs: f.counters.compiled_actool.load(Ordering::Relaxed),
        cached_actool_catalogs: f.counters.cached_actool.load(Ordering::Relaxed),
        compiled_clang_units: f.counters.compiled_clang.load(Ordering::Relaxed),
        compiled_resources: f.counters.compiled_resources.load(Ordering::Relaxed),
        compiled_delegated_targets: f.counters.compiled_delegated.load(Ordering::Relaxed),
        linked_targets: f.counters.linked_targets.load(Ordering::Relaxed),
        signed_bundles: f.counters.signed_bundles.load(Ordering::Relaxed),
        cas_miss_examples: f.counters.take_miss_examples(),
        abi_pruned_targets: f.counters.abi_pruned_targets.load(Ordering::Relaxed),
        perfile_o_hits: f.counters.perfile_o_hits.load(Ordering::Relaxed),
        perfile_o_misses: f.counters.perfile_o_misses.load(Ordering::Relaxed),
        explicit_module_hits: f.counters.explicit_module_hits.load(Ordering::Relaxed),
        explicit_module_misses: f.counters.explicit_module_misses.load(Ordering::Relaxed),
        explicit_scan_cache_hits: f.counters.explicit_scan_cache_hits.load(Ordering::Relaxed),
        explicit_module_fallback: f.counters.explicit_module_fallback.load(Ordering::Relaxed),
        delegated_targets: f.delegated_targets,
        used_global_cas_entries: f.counters.take_used_global_entries(),
        trace_spans,
        perf_audit: f.counters.perf_audit(),
        always_run_scripts: f.counters.take_always_run_scripts(),
        receipt_hit: false,
        receipt_skip_reason: None,
        receipt_skip_path: None,
        action_key_breakdowns: f.counters.take_action_breakdowns(),
        action_breakdowns_truncated: f.counters.take_action_breakdowns_truncated(),
        variant_id: Some(f.opts.effective_variant().id().to_string()),
        transformed_swift_files: f.counters.transformed_swift_files.load(Ordering::Relaxed),
        source_tagged_sites: f.counters.source_tagged_sites.load(Ordering::Relaxed),
    };
    let receipt_save_start_ms = f.t_total.elapsed().as_secs_f64() * 1000.0;
    let t_receipt_save = Instant::now();
    let receipt_outcome = maybe_save_direct_build_receipt(SaveDirectReceiptInput {
        opts: f.opts,
        request_digest: f.receipt_req_digest,
        build_start_time: f.build_start_time,
        resolved_project_path: f.resolved_project_path,
        scheme_file: f.scheme_file,
        workspace: f.workspace,
        proj: f.proj,
        build_order: f.build_order,
        trusted_scripts: f.trusted_scripts,
        has_delegated,
        has_watch_companions: f.has_watch_companions,
        has_scheme_build_actions: f.has_scheme_build_actions,
        stat_cache: f.stat_cache,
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
            &f.target.name,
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
    result.total_seconds = f.t_total.elapsed().as_secs_f64();
    Ok(result)
}

struct PreparedProjectPhase1 {
    loaded: project_load::LoadedAppProject,
    trusted_scripts: bool,
    active_specs: std::sync::Arc<crate::product_spec::live::ActiveXcodeSpecs>,
    scheme_issues: Vec<crate::UnsupportedInput>,
    build_scheme_actions: Option<BuildSchemeActions>,
    products_dir: PathBuf,
    shared_module_cache: PathBuf,
    sandbox: crate::sandbox::CommandSandbox,
    flag_policy: crate::flag_policy::FlagPathPolicy,
    deferred_plist_ids: BTreeSet<String>,
    repo_min_dt: Option<String>,
}

fn load_and_prepare_app_project(
    opts: &MacosDirectBuildOptions,
    tc: &super::toolchain::MacosDirectToolchain,
    stat_cache: &StatHashCache,
    config_scope: &str,
    timings: &mut MacosDirectPhaseTimingsMs,
) -> Result<PreparedProjectPhase1> {
    let mut loaded = load_app_project_with_cache_mode(
        opts,
        tc,
        stat_cache,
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

    let products_dir = opts.work_dir.join("Products").join(config_scope);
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
                    tc,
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
        loaded = load_app_project_with_cache_mode(opts, tc, stat_cache, true)?;
    }

    let shared_module_cache = resolve_build_module_cache_dir(
        &opts.cache_dir,
        opts.global_cache_dir.as_deref(),
        opts.allow_untrusted_plugins,
        "module-cache",
    );
    fs::create_dir_all(&shared_module_cache)?;
    let mut extra_read_dirs = opts.cloned_source_packages_dirs.clone();
    for lpkg in &loaded.proj.local_spm_packages {
        if !extra_read_dirs.contains(lpkg) {
            extra_read_dirs.push(lpkg.clone());
        }
    }
    let (sandbox, flag_policy) = resolve_direct_macos_sandbox_and_policy(
        opts.sandbox_mode,
        opts.allow_untrusted_plugins,
        &loaded.proj.source_root,
        &opts.work_dir,
        &opts.cache_dir,
        opts.global_cache_dir.as_deref(),
        &shared_module_cache,
        &extra_read_dirs,
        tc,
    )?;
    let graph_ids = loaded
        .proj
        .select_application_target(loaded.effective_target_hint.as_deref())
        .map(|app| loaded.proj.build_graph_ids(&[app]))
        .unwrap_or_default();
    let deferred_plist_ids = super::infoplist_preprocess::target_ids_depending_on_script_targets(
        &loaded.proj,
        &graph_ids,
    );
    let eager_plist_ids: BTreeSet<String> =
        graph_ids.difference(&deferred_plist_ids).cloned().collect();
    let preprocess_env = super::infoplist_preprocess::PreprocessEnv {
        tc,
        work_dir: &opts.work_dir,
        confine_root: &loaded.confine_root,
        sandbox: Some(&sandbox),
        flag_policy: Some(&flag_policy),
    };
    super::infoplist_preprocess::preprocess_info_plists(
        &mut loaded.proj,
        &eager_plist_ids,
        &preprocess_env,
    )?;
    let repo_min_dt = loaded
        .repo_cfg
        .as_ref()
        .and_then(|c| c.minimum_deployment_target.clone());

    Ok(PreparedProjectPhase1 {
        loaded,
        trusted_scripts,
        active_specs,
        scheme_issues,
        build_scheme_actions,
        products_dir,
        shared_module_cache,
        sandbox,
        flag_policy,
        deferred_plist_ids,
        repo_min_dt,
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

    let config_scope = opts.platform.products_dir_name(&opts.configuration);
    let t_pbx = Instant::now();
    let PreparedProjectPhase1 {
        loaded,
        trusted_scripts,
        active_specs,
        scheme_issues,
        build_scheme_actions,
        products_dir,
        shared_module_cache,
        sandbox,
        flag_policy,
        deferred_plist_ids,
        repo_min_dt,
    } = load_and_prepare_app_project(opts, &tc, &stat_cache, &config_scope, &mut timings)?;
    let repo_min_dt = repo_min_dt.as_deref();
    let resolved_kind = loaded.resolved_kind;
    let resolved_project_path = loaded.resolved_project_path;
    let scheme_file = loaded.scheme_file;
    let workspace = loaded.workspace;
    let confine_root = loaded.confine_root;
    let effective_target_hint = loaded.effective_target_hint;
    let mut proj = loaded.proj;
    let preprocess_env = super::infoplist_preprocess::PreprocessEnv {
        tc: &tc,
        work_dir: &opts.work_dir,
        confine_root: &confine_root,
        sandbox: Some(&sandbox),
        flag_policy: Some(&flag_policy),
    };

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
        effective_target_hint.as_deref(),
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
    } = prepare_pcm_prewarm_and_spm_graph(&PcmPrewarmAndSpmRequest {
        tc: &tc,
        opts,
        proj: &proj,
        app_target,
        build_order: &build_order,
        shared_module_cache: &shared_module_cache,
        session_file: Some(&session_file),
        cache_is_cold,
        target_arch: &target_arch,
        default_min_os: &default_min_os,
        prewarm_triple: &prewarm_triple,
        is_debug,
        has_spm_deps,
    })?;
    if let Ok(mut g) = counters.pcm_audit.lock() {
        *g = Some(pcm_audit);
    }
    if let Some(ref prog) = opts.progress {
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
    let mut signing_plan = resolve_direct_signing_plan(
        opts,
        app_target,
        &build_order,
        &watchos_companion_apps,
        &proj,
    )?;
    let signing_plan_ms = t_sign_plan.elapsed().as_millis();
    warnings.extend(std::mem::take(&mut signing_plan.warnings));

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
    for (label, start, dur) in [
        ("Probe toolchain", 0.0, pre_receipt_plan_ms),
        (
            "Check build receipt",
            receipt_check_start_ms,
            receipt_check_ms,
        ),
        ("Plan build graph", plan_rest_start_ms, plan_rest_ms),
    ] {
        if dur > 0 {
            trace_spans.push(make_direct_trace_span(
                label,
                "other",
                &app_target.name,
                start,
                dur as f64,
                false,
            ));
        }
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

    let app_session = AppBuildSession {
        opts,
        proj: &proj,
        resolved_project_path: &resolved_project_path,
        app_target,
        build_order: &build_order,
        delegated_target_ids: &delegated_target_ids,
        signing_material: &signing_plan.signing_material,
        candidate_profiles: &signing_plan.candidate_profiles,
        effective_team: &signing_plan.effective_team,
        repo_min_dt,
        is_debug,
        host_plugin_flags: &host_plugin_flags,
        base_build_ctx,
    };

    let spm_origin_ms = t_total.elapsed().as_secs_f64() * 1000.0;
    let (spm_compiled, built_watch_companions, p2_timings) = build_spm_and_watch_companions(
        &app_session,
        Phase2SpmWatchRequest {
            watchos_companion_apps: &watchos_companion_apps,
            has_spm_deps,
            spm_graph_loaded,
            default_min_os: &default_min_os,
            pcm_gate: &pcm_gate,
            pcm_prewarm_needed,
        },
        &mut prewarm_handle,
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

    fs::create_dir_all(&products_dir)?;
    let state_root = opts.work_dir.join("state").join(&config_scope);
    fs::create_dir_all(&state_root)?;

    let (built_deps, mut prefetched_app_actool, delegated_targets, preprocessed_dep_plists) =
        build_non_app_dependency_waves(
            &app_session,
            &DepWavesRequest {
                deferred_plist_ids: &deferred_plist_ids,
                preprocess_env: &preprocess_env,
                spm_compiled: &spm_compiled,
                state_root: &state_root,
                build_origin: t_total,
            },
            &mut timings,
            &mut trace_spans,
        )?;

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
    let target = proj
        .targets
        .iter()
        .find(|t| t.id == app_target_id)
        .ok_or_else(|| anyhow::anyhow!("internal: app target '{app_target_id}' disappeared"))?;

    let (
        app_dir,
        app_bundle_name,
        final_bundle_id,
        min_os,
        triple,
        tc_domain,
        inputs,
        compiled,
        assembled,
        primary_buckets_built,
    ) = compile_and_assemble_main_app(
        &MainAppPhase45Env {
            opts,
            tc: &tc,
            proj: &proj,
            resolved_project_path: &resolved_project_path,
            target,
            config_scope: &config_scope,
            products_dir: &products_dir,
            state_root: &state_root,
            shared_module_cache: &shared_module_cache,
            target_arch: &target_arch,
            repo_min_dt,
            is_debug,
            trusted_scripts,
            host_plugin_flags: &host_plugin_flags,
            base_build_ctx,
            signing_plan: &signing_plan,
            built_deps: &built_deps,
            built_watch_companions: &built_watch_companions,
            spm_compiled: &spm_compiled,
            build_scheme_actions: build_scheme_actions.as_ref(),
            t_total,
        },
        &mut prefetched_app_actool,
        &mut timings,
        &mut trace_spans,
    )?;
    let swift_files: Vec<&PbxSourceFile> = target
        .sources
        .iter()
        .filter(|s| s.language == SourceLanguage::Swift)
        .collect();
    let app_ctx = DirectBuildCtx {
        tc_domain: Some(&tc_domain),
        ..base_build_ctx
    };

    finalize_direct_build_result(
        MainAppFinalizeSpec {
            opts,
            tc: &tc,
            resolved_kind,
            resolved_project_path: &resolved_project_path,
            scheme_file: scheme_file.as_deref(),
            workspace: workspace.as_ref(),
            proj: &proj,
            build_order: &build_order,
            target,
            products_dir,
            app_dir,
            app_bundle_name: &app_bundle_name,
            final_bundle_id,
            min_os,
            triple: &triple,
            is_debug,
            trusted_scripts,
            has_watch_companions,
            has_scheme_build_actions: build_scheme_actions.is_some(),
            delegated_targets,
            warnings,
            assembled,
            app_ctx: &app_ctx,
            swift_files: &swift_files,
            inputs,
            compiled,
            built_deps: &built_deps,
            spm_compiled: &spm_compiled,
            shared_module_cache: &shared_module_cache,
            pcm_buckets_before: &pcm_buckets_before,
            primary_buckets_built,
            stat_cache: &stat_cache,
            counters: &counters,
            receipt_req_digest: &receipt_req_digest,
            build_start_time,
            t_total,
            quarantined_before,
            recompute_before,
            stat_load_ms,
            signing_plan_ms,
            cocoapods_ms,
        },
        timings,
        trace_spans,
    )
}

struct MainAppPhase45Env<'a> {
    opts: &'a MacosDirectBuildOptions,
    tc: &'a super::toolchain::MacosDirectToolchain,
    proj: &'a PbxProject,
    resolved_project_path: &'a Path,
    target: &'a ResolvedPbxTarget,
    config_scope: &'a str,
    products_dir: &'a Path,
    state_root: &'a Path,
    shared_module_cache: &'a Path,
    target_arch: &'a str,
    repo_min_dt: Option<&'a str>,
    is_debug: bool,
    trusted_scripts: bool,
    host_plugin_flags: &'a [String],
    base_build_ctx: DirectBuildCtx<'a>,
    signing_plan: &'a super::signing::DirectResolvedSigningPlan,
    built_deps: &'a BTreeMap<String, super::link::BuiltDirectTarget>,
    built_watch_companions: &'a [super::watch::BuiltWatchCompanion],
    spm_compiled: &'a super::spm_build::CompiledSpmGraphOut,
    build_scheme_actions: Option<&'a BuildSchemeActions>,
    t_total: Instant,
}

type MainAppPhase45Out = (
    PathBuf,
    String,
    String,
    String,
    String,
    [u8; 32],
    super::non_app::TargetCompileInputs,
    super::app_bundle::CompiledMainAppObjects,
    AppBundleAssembleOut,
    Option<usize>,
);

fn compile_and_assemble_main_app(
    env: &MainAppPhase45Env<'_>,
    prefetched_app_actool: &mut Option<super::resources::ActoolResult>,
    timings: &mut MacosDirectPhaseTimingsMs,
    trace_spans: &mut Vec<xcloom_core::trace::BuildTraceSpan>,
) -> Result<MainAppPhase45Out> {
    let target = env.target;
    let tc = env.tc;
    let opts = env.opts;
    let t_p4_prep = Instant::now();
    let min_os = resolve_target_min_os(target, tc, env.repo_min_dt)?;
    let triple = macos_direct_target_triple_for_arch(tc.platform, env.target_arch, &min_os);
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
        .join(env.config_scope)
        .join(&target.module_name);
    fs::create_dir_all(&target_work_dir)?;

    let inputs = collect_target_compile_inputs(&TargetCompileInputsRequest {
        target,
        proj: env.proj,
        built_deps: env.built_deps,
        spm_compiled: env.spm_compiled,
        tc,
        arch: env.target_arch,
        flag_policy: env.base_build_ctx.flag_policy,
        source_packages_dirs: env.base_build_ctx.source_packages_dirs,
    })?;
    let bundle_state_path = env.state_root.join(format!("{}.json", target.module_name));
    let prev_bstate = load_bundle_state(&bundle_state_path);
    let swift_files: Vec<&PbxSourceFile> = target
        .sources
        .iter()
        .filter(|s| s.language == SourceLanguage::Swift)
        .collect();
    let app_bundle_name = format!("{}.app", target.product_name);
    let app_dir = env.products_dir.join(&app_bundle_name);
    fs::create_dir_all(&app_dir)?;
    let final_bundle_id = require_target_bundle_id(target, None)?;

    let app_ctx = DirectBuildCtx {
        tc_domain: Some(&tc_domain),
        ..env.base_build_ctx
    };
    let app_cas_ctx = app_ctx.with_cache_dir(app_ctx.effective_signed_cas_root());

    let main_precompiled = env
        .spm_compiled
        .precompiled_pbx
        .get(&target.id)
        .is_some_and(|p| !opts.emit_app_swiftmodule || p.swiftmodule_dir.is_some());
    let buckets_before_app = module_cache_bucket_names(env.shared_module_cache);
    timings.plan_ms = timings
        .plan_ms
        .saturating_add(t_p4_prep.elapsed().as_millis() as u64);
    let phase4_start_ms = env.t_total.elapsed().as_secs_f64() * 1000.0;
    if let Some(ref prog) = opts.progress {
        prog.set_active_target(Some(&target.name));
    }
    let pre_p4_scripts = timings.scripts_ms;
    let pre_p4_assets = timings.assets_ms;
    let pre_p4_compile = timings.compile_ms;
    let compiled = compile_pbx_target_objects(
        &PbxTargetCompileRequest {
            target,
            source_root: &env.proj.source_root,
            work_dir: &opts.work_dir,
            spm_compiled: env.spm_compiled,
            inputs: &inputs,
            swift_files: &swift_files,
            target_ctx: &app_ctx,
            script_env: ScriptPhaseEnv {
                target,
                source_root: &env.proj.source_root,
                project_path: Some(env.resolved_project_path),
                target_work_dir: &target_work_dir,
                products_dir: env.products_dir,
                bundle_dir: &app_dir,
                bundle_rel_name: &app_bundle_name,
                bundle_id: &final_bundle_id,
                configuration: &opts.configuration,
                is_archive: opts.generate_dsyms,
                tc,
                script_env: &opts.script_env,
            },
            min_os: &min_os,
            triple: &triple,
            is_debug: env.is_debug,
            is_appex: false,
            is_test_bundle: false,
            explicit_hot_ready: opts.hot_ready,
            generate_dsyms: opts.generate_dsyms,
            trusted_scripts: env.trusted_scripts,
            emit_module: opts.emit_app_swiftmodule,
            require_precomp_swiftmodule: opts.emit_app_swiftmodule,
            stage_module_exports: false,
            validate_c_per_file_flags: true,
            target_work_dir: &target_work_dir,
            host_plugin_flags: env.host_plugin_flags,
            jobs_override: None,
            budget_tier: 0,
            profile_label: Some("xcode_app"),
        },
        prefetched_app_actool,
        timings,
    )?
    .into_main_app_objects();
    let primary_buckets_built = if main_precompiled {
        env.spm_compiled
            .precompiled_pbx
            .get(&target.id)
            .and_then(|p| p.module_cache_buckets_built)
    } else {
        Some(
            module_cache_bucket_names(env.shared_module_cache)
                .difference(&buckets_before_app)
                .count(),
        )
    };
    if !main_precompiled {
        let mut cursor = phase4_start_ms;
        for (label, cat, delta) in [
            (
                format!("Scripts {}", target.module_name),
                "other",
                timings.scripts_ms.saturating_sub(pre_p4_scripts),
            ),
            (
                format!("Compile assets {}", target.module_name),
                "resource",
                timings.assets_ms.saturating_sub(pre_p4_assets),
            ),
            (
                format!("Compile {}", target.module_name),
                "compile-swift",
                timings.compile_ms.saturating_sub(pre_p4_compile),
            ),
        ] {
            push_cursor_span(
                trace_spans,
                &mut cursor,
                label,
                cat,
                &target.module_name,
                delta,
            );
        }
    }
    if compiled.object_files.is_empty() {
        bail!(
            "target '{}' in {} contains zero compilable source files",
            target.name,
            env.proj.pbxproj_path.display()
        );
    }

    let phase5_start_ms = env.t_total.elapsed().as_secs_f64() * 1000.0;
    let pre_p5_link = timings.link_ms;
    let pre_p5_assets = timings.assets_ms;
    let pre_p5_scripts = timings.scripts_ms;
    let pre_p5_sign = timings.bundle_sign_ms;
    let pre_p5_dsym = timings.dsym_ms;
    let assemble_spec = AppBundleAssembleSpec {
        target,
        proj: env.proj,
        resolved_project_path: env.resolved_project_path,
        opts,
        built_deps: env.built_deps,
        built_watch_companions: env.built_watch_companions,
        inputs: &inputs,
        compiled: &compiled,
        signing_material: &env.signing_plan.signing_material,
        explicit_main_profile: env.signing_plan.explicit_main_profile.as_ref(),
        candidate_profiles: &env.signing_plan.candidate_profiles,
        effective_team: &env.signing_plan.effective_team,
        min_os: &min_os,
        triple: &triple,
        is_debug: env.is_debug,
        trusted_scripts: env.trusted_scripts,
        target_work_dir: &target_work_dir,
        products_dir: env.products_dir,
        state_root: env.state_root,
        app_dir: &app_dir,
        app_bundle_name: &app_bundle_name,
        final_bundle_id: &final_bundle_id,
        bundle_state_path: &bundle_state_path,
        prev_bstate: &prev_bstate,
        app_cas_ctx: &app_cas_ctx,
    };
    let assembled = assemble_and_sign_app_bundle(&assemble_spec, timings)?;
    let mut p5_cursor = phase5_start_ms;
    for (label, cat, delta) in [
        (
            format!("Link {}", target.module_name),
            "link",
            timings.link_ms.saturating_sub(pre_p5_link),
        ),
        (
            format!("Stage resources {}", target.module_name),
            "resource",
            timings.assets_ms.saturating_sub(pre_p5_assets),
        ),
        (
            format!("Scripts (bundle) {}", target.module_name),
            "other",
            timings.scripts_ms.saturating_sub(pre_p5_scripts),
        ),
        (
            format!("Bundle & code sign {}", target.module_name),
            "codesign",
            timings.bundle_sign_ms.saturating_sub(pre_p5_sign),
        ),
        (
            format!("Generate dSYMs {}", target.module_name),
            "other",
            timings.dsym_ms.saturating_sub(pre_p5_dsym),
        ),
    ] {
        push_cursor_span(
            trace_spans,
            &mut p5_cursor,
            label,
            cat,
            &target.module_name,
            delta,
        );
    }

    if let Some(sa) = env.build_scheme_actions
        && !sa.post_actions.is_empty()
    {
        run_scheme_post_actions_and_resign(sa, &assemble_spec, &assembled, timings)?;
    }

    Ok((
        app_dir,
        app_bundle_name,
        final_bundle_id,
        min_os,
        triple,
        tc_domain,
        inputs,
        compiled,
        assembled,
        primary_buckets_built,
    ))
}
