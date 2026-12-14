//! Unified SwiftPM and overlapped Xcode target compilation DAG orchestrator.

mod artifacts;
mod dynamic_fw;
mod pbx_overlap;
mod plan;
#[cfg(test)]
mod tests;
mod trace;

pub(super) use artifacts::{
    collect_transitive_spm_interfaces, fingerprint_header_dirs_memoized,
    fingerprint_header_dirs_memoized_with_repo_root, resolve_direct_spm_artifacts,
    resolve_direct_spm_compile_only_artifacts, spm_artifact_from_dir, verify_spm_out_dir,
    BuiltDirectSpmTarget, CachedSpmTargetMeta, CompiledSpmGraphOut, PrecompiledPbxTarget,
    SpmArtifactExtras, SpmInterfaceInfo, SpmTargetProfile,
};
use pbx_overlap::{compile_overlapped_pbx_target, OverlappedPbxShared, PbxCompileInterface};
#[cfg(test)]
pub(super) use plan::resolve_spm_target_min_os_with_sdk_floor;
pub(crate) use plan::simulator_test_framework;
use plan::{
    augment_implicit_sibling_spm_import_deps, collect_needed_spm_targets,
    compute_effective_spm_min_os_map,
};
pub(super) use plan::{
    compute_deferred_overlapped_pbx_ids, discover_shared_spm_import_keys_for_xcode_target,
    load_app_spm_graph, resolve_spm_target_min_os,
};
use trace::{build_spm_trace_spans, log_spm_profile_summary};

use super::bundle::{run_trusted_shell_script_phases, target_asset_catalogs, ScriptPhaseEnv};
use super::core_budget::CoreBudget;
use super::host_macros::{build_host_macros_unified, HostMacroBatchRequest};
use super::hot::DirectHotTargetEntry;
use super::keys::MacosDirectBuildOptions;
use super::objc_fw::{
    resolve_swift_objc_header_name, stage_framework_export, stage_framework_underlying,
    stage_own_project_headers, stage_static_library_module, target_needs_framework_module_staging,
    target_needs_static_module_staging, StagedFrameworkStage,
};
use super::pcm_seed::module_cache_bucket_names;
use super::resource_hot::{
    apply_pbx_resource_hot_routing, is_pbx_test_product_type,
    resource_hot_disabled_from_process_env, swift_version_at_least, ResourceHotGateInputs,
};
use super::resources::{
    compile_ibtool_to_cas, compile_momc_to_cas, compile_xcassets_actool_cached,
    compile_xcstrings_to_cas_entry, target_generates_string_catalog_symbols,
    write_bundle_info_plist_file, ActoolRequest,
};
use super::spm_target::{
    collect_spm_xcassets, compile_single_spm_target_pipelined, SpmSingleTargetSpec,
};
use super::swift_compile::{
    compile_swift_target_direct_with_callback, SwiftStage1Interface, SwiftTargetCompileSpec,
};
use super::toolchain::{
    effective_jobs, perf_core_jobs, resolve_target_devices, resolve_target_min_os,
    MacosDirectToolchain, SpmBuildTuning,
};
use super::DirectBuildCtx;
use crate::pbxproj_build::{
    compute_object_cache_toolchain_digest, parse_spm_package_manifest_confined, PbxResourceItem,
    PbxSourceFile, PbxSwiftPackageProductDep, ResolvedPbxTarget, SourceLanguage,
};
use crate::spm_graph::{
    load_full_spm_graph, normalize_spm_identity, FullSpmGraph, ResolvedSpmTarget, SpmTargetType,
    StatHashCache,
};
use crate::spm_macros::{check_custom_macros_allowed, CompiledHostMacroPlugin, SpmMacroTargetSpec};
use crate::unsupported::is_supported_product_type;
use crate::xcframework::{resolve_xcframework_slice_for_target, ResolvedXcFrameworkSlice};
use anyhow::{bail, Result};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Instant;
use xcloom_core::config::ApplePlatform;

use crate::direct_profile_enabled;

pub(super) struct SpmGraphCompileSpec<'a> {
    pub(super) pbx_targets: &'a [&'a ResolvedPbxTarget],
    pub(super) delegated_target_ids: &'a BTreeSet<String>,
    pub(super) extra_spm_roots: &'a [String],
    pub(super) app_target_id: &'a str,
    pub(super) project_path: Option<&'a Path>,
    pub(super) source_root: &'a Path,
    pub(super) work_root: &'a Path,
    pub(super) min_os: &'a str,
    pub(super) repo_min_dt: Option<&'a str>,
    pub(super) is_debug: bool,
    pub(super) tuning: &'a SpmBuildTuning,
    pub(super) allow_untrusted_plugins: bool,
    pub(super) trusted_scripts: bool,
    pub(super) configuration: &'a str,
    pub(super) generate_dsyms: bool,
    pub(super) script_env: &'a BTreeMap<String, String>,
    pub(super) host_plugin_flags: &'a [String],
    pub(super) phase2_origin: Option<Instant>,
}

pub(super) fn compile_full_spm_graph_direct(
    mut graph: FullSpmGraph,
    spec: &SpmGraphCompileSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<CompiledSpmGraphOut> {
    let phase2_origin = spec.phase2_origin.unwrap_or_else(Instant::now);
    let fn_start_us = phase2_origin.elapsed().as_micros() as u64;
    let SpmGraphCompileSpec {
        pbx_targets,
        delegated_target_ids,
        extra_spm_roots,
        app_target_id,
        source_root,
        work_root,
        min_os,
        is_debug,
        tuning,
        allow_untrusted_plugins,
        trusted_scripts,
        host_plugin_flags,
        ..
    } = *spec;
    let cache_dir = ctx.cache_dir;
    let global_cache_dir = ctx.global_cache_dir;
    let shared_module_cache = ctx.shared_module_cache;
    let session_file = ctx.session_file;
    let sandbox = ctx.sandbox;
    let flag_policy = ctx.flag_policy;
    let pcm_gate = ctx.pcm_gate;
    let hdr_dir_cache = ctx.hdr_dir_cache;
    let stat_cache = ctx.stat_cache;
    let tc = ctx.tc;
    let counters = ctx.counters;
    let mut roots: Vec<String> = extra_spm_roots.to_vec();
    let promoted_units =
        match crate::spm_graph::plan_spm_dynamic_promotions(&graph, pbx_targets, Some(tc.platform))
        {
            crate::spm_graph::SpmPromotionPlan::Planned { promoted } => promoted,
            crate::spm_graph::SpmPromotionPlan::Unsupported(reason) => {
                return Err(anyhow::Error::new(
                    crate::unsupported::DirectUnsupportedError::prefixed(reason),
                ));
            }
        };
    for pt in pbx_targets {
        for req in &pt.swift_package_products {
            let pkg_hint = crate::spm_graph::pbx_spm_dep_pkg_hint(req);
            if let Some(tkeys) =
                graph.resolve_product_targets(&req.product_name, pkg_hint.as_deref())
            {
                for tk in tkeys {
                    if !roots.contains(tk) {
                        roots.push(tk.clone());
                    }
                }
            } else {
                bail!(
                    "SwiftPM product '{}' referenced by target '{}' not found in local or pre-seeded packages (pass --cloned-source-packages-dir <SourcePackages>)",
                req.product_name,
                pt.name
            );
            }
        }
    }

    let needed = collect_needed_spm_targets(&graph, roots);

    if needed.is_empty() {
        return Ok(CompiledSpmGraphOut {
            graph,
            built_targets: BTreeMap::new(),
            dynamic_frameworks: BTreeMap::new(),
            precompiled_pbx: BTreeMap::new(),
            trace_spans: Vec::new(),
            phase2_intervals: Vec::new(),
        });
    }

    // Fail-closed security check for any needed `.macro(...)` targets up front before spawning.
    // Compilation itself runs inside the unified DAG below so non-macro SPM targets start at t=0.
    let macro_targets: Vec<(String, SpmMacroTargetSpec)> = needed
        .iter()
        .filter_map(|k| graph.targets.get(k).map(|t| (k.clone(), t)))
        .filter(|(_, t)| t.target_type == SpmTargetType::Macro)
        .map(|(k, t)| {
            let pin_closure = super::host_macros::macro_pin_closure(&graph, &k);
            (
                k,
                SpmMacroTargetSpec {
                    package_name: t.package_name.clone(),
                    package_dir: t.package_root.clone(),
                    target_name: t.name.clone(),
                    module_name: t.module_name.clone(),
                    custom_path: t
                        .target_dir
                        .strip_prefix(&t.package_root)
                        .ok()
                        .map(|p| p.to_string_lossy().replace('\\', "/")),
                    dependencies: t
                        .dependency_keys
                        .iter()
                        .filter_map(|dk| dk.split_once("::").map(|(_, n)| n.to_string()))
                        .collect(),
                    pin_closure,
                },
            )
        })
        .collect();
    let macro_specs_only: Vec<SpmMacroTargetSpec> =
        macro_targets.iter().map(|(_, ms)| ms.clone()).collect();
    check_custom_macros_allowed(&macro_specs_only, allow_untrusted_plugins)?;
    let macro_cache_root = global_cache_dir.unwrap_or(cache_dir);

    if !pbx_targets.is_empty() {
        let implicit_edges =
            augment_implicit_sibling_spm_import_deps(&mut graph, &needed, tc.platform);
        if direct_profile_enabled() {
            for (tk, deps) in &implicit_edges {
                eprintln!(
                    "[direct-profile] spm_implicit_import target={} added={}",
                    tk,
                    deps.join(",")
                );
            }
        }
    }

    let triple = tc.sdk_target().target_triple(&tuning.arch, min_os);
    let tc_domain = compute_object_cache_toolchain_digest(
        &tc.swift_version,
        &tc.clang_version,
        &tc.sdk_version,
        &tc.sdk_build_version,
        &triple,
    );

    let p_jobs = perf_core_jobs();
    let e_bonus = effective_jobs().saturating_sub(p_jobs);
    let budget = CoreBudget::new_with_e_bonus(p_jobs, e_bonus);
    let canon_source_root =
        fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let effective_min_os_by_target = compute_effective_spm_min_os_map(
        &needed,
        &graph,
        &canon_source_root,
        min_os,
        tc.platform,
        tc.sdk_manifest.min_deployment_target.as_deref(),
    );

    // Identify SwiftPM targets that have downstream dependents (another SPM target, a non-app
    // Xcode library such as `SignalServiceKit`/`WMF`, or a heavy >=40-file target depended on by
    // any overlapped Xcode target such as `JellyfinAPI` -> `Swiftfin`). Those targets run
    // pipelined Stage-1 `-emit-module` first so downstream compilation unlocks in ~1–2s instead
    // of waiting for full `.o` codegen.
    let mut has_spm_dependents: BTreeSet<String> = BTreeSet::new();
    for tk in &needed {
        if let Some(s) = graph.targets.get(tk) {
            if s.target_type == SpmTargetType::Macro {
                continue;
            }
            for dk in graph.compile_dep_keys(tk) {
                if needed.contains(dk) {
                    has_spm_dependents.insert(dk.to_string());
                }
            }
        }
    }
    let mut pbx_lib_spm_priority: BTreeSet<String> = BTreeSet::new();
    {
        fn mark_transitive_spm_deps(
            key: &str,
            graph: &FullSpmGraph,
            needed: &BTreeSet<String>,
            out: &mut BTreeSet<String>,
        ) {
            if !needed.contains(key) || !out.insert(key.to_string()) {
                return;
            }
            if let Some(s) = graph.targets.get(key)
                && s.target_type != SpmTargetType::Macro
            {
                for dk in graph.compile_dep_keys(key) {
                    mark_transitive_spm_deps(dk, graph, needed, out);
                }
            }
        }
        for pt in pbx_targets {
            let is_non_app_lib = pt.id != app_target_id
                && !pt.is_app_extension()
                && is_supported_product_type(&pt.product_type);
            let is_main_app = pt.id == app_target_id;
            if !is_non_app_lib && !is_main_app {
                continue;
            }
            for req in &pt.swift_package_products {
                let pkg_hint = crate::spm_graph::pbx_spm_dep_pkg_hint(req);
                if let Some(tkeys) =
                    graph.resolve_product_targets(&req.product_name, pkg_hint.as_deref())
                {
                    for tk in tkeys {
                        if is_non_app_lib {
                            mark_transitive_spm_deps(
                                tk,
                                &graph,
                                &needed,
                                &mut pbx_lib_spm_priority,
                            );
                            has_spm_dependents.insert(tk.clone());
                        } else if is_main_app && let Some(sp) = graph.targets.get(tk) {
                            let sw_n = sp
                                .sources
                                .iter()
                                .filter(|s| s.language == SourceLanguage::Swift)
                                .count();
                            if sw_n >= 24 {
                                has_spm_dependents.insert(tk.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    // Pre-verify acyclic graph before launching dynamic DAG workers
    {
        let mut check_rem = needed.clone();
        let mut check_done: BTreeSet<String> = BTreeSet::new();
        while !check_rem.is_empty() {
            let ready: Vec<String> = check_rem
                .iter()
                .filter(|tk| {
                    let s = &graph.targets[*tk];
                    s.target_type == SpmTargetType::Macro
                        || graph
                            .compile_dep_keys(tk)
                            .all(|dk| !needed.contains(dk) || check_done.contains(dk))
                })
                .cloned()
                .collect();
            if ready.is_empty() {
                bail!("cyclic dependency in SwiftPM targets: {:?}", check_rem);
            }
            for r in ready {
                check_rem.remove(&r);
                check_done.insert(r);
            }
        }
    }

    let spm_phase_start = Instant::now();
    let prof_records: Mutex<Vec<SpmTargetProfile>> = Mutex::new(Vec::new());
    let extra_trace_spans: Mutex<Vec<xcloom_core::trace::BuildTraceSpan>> = Mutex::new(Vec::new());
    let phase2_intervals: Mutex<Vec<super::phase_timing::WallInterval>> = Mutex::new(Vec::new());
    let interfaces: Mutex<BTreeMap<String, SpmInterfaceInfo>> = Mutex::new(BTreeMap::new());
    let iface_cv = Condvar::new();
    let built: Mutex<BTreeMap<String, BuiltDirectSpmTarget>> = Mutex::new(BTreeMap::new());
    let failed = AtomicBool::new(false);
    let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);

    let publish_iface = |tk: &str, info: SpmInterfaceInfo| {
        let mut guard = interfaces.lock().unwrap();
        guard.insert(tk.to_string(), info);
        iface_cv.notify_all();
    };
    let record_err = |e: anyhow::Error| {
        {
            let mut eg = first_err.lock().unwrap();
            if eg.is_none() {
                *eg = Some(e);
            }
        }
        let _guard = interfaces.lock().unwrap();
        failed.store(true, Ordering::Release);
        iface_cv.notify_all();
    };

    // Pre-populate non-compiling target types immediately (System / Binary / Macro / Plugin / Test)
    let mut compile_targets: Vec<String> = Vec::new();
    for tk in &needed {
        let spec = &graph.targets[tk];
        match spec.target_type {
            SpmTargetType::System => {
                let pub_h = spec.target_dir.is_dir().then(|| spec.target_dir.clone());
                let art = BuiltDirectSpmTarget {
                    key: spec.key.clone(),
                    module_name: spec.module_name.clone(),
                    public_headers_dir: pub_h.clone(),
                    modulemap_path: spec.system_modulemap_path.clone(),
                    linker_frameworks: spec.linker_frameworks.clone(),
                    linker_libraries: spec.linker_libraries.clone(),
                    ..Default::default()
                };
                publish_iface(
                    tk,
                    SpmInterfaceInfo {
                        module_name: spec.module_name.clone(),
                        public_headers_dir: pub_h,
                        modulemap_path: spec.system_modulemap_path.clone(),
                        linker_frameworks: spec.linker_frameworks.clone(),
                        linker_libraries: spec.linker_libraries.clone(),
                        ..Default::default()
                    },
                );
                built.lock().unwrap().insert(tk.clone(), art);
            }
            SpmTargetType::Binary => {
                let Some(ref xcf_p) = spec.binary_xcframework_path else {
                    return Err(crate::unsupported::DirectUnsupportedError::prefixed(format!(
                        "SwiftPM binary target '{}' in package '{}' has no local or pre-seeded .xcframework artifact",
                        spec.name,
                        spec.package_name
                    ))
                    .into());
                };
                let xcfs = vec![resolve_xcframework_slice_for_target(
                    xcf_p,
                    tc.sdk_target(),
                    &tuning.arch,
                )?];
                let art = BuiltDirectSpmTarget {
                    key: spec.key.clone(),
                    module_name: spec.module_name.clone(),
                    xcframeworks: xcfs.clone(),
                    linker_frameworks: spec.linker_frameworks.clone(),
                    linker_libraries: spec.linker_libraries.clone(),
                    ..Default::default()
                };
                publish_iface(
                    tk,
                    SpmInterfaceInfo {
                        module_name: spec.module_name.clone(),
                        xcframeworks: xcfs,
                        linker_frameworks: spec.linker_frameworks.clone(),
                        linker_libraries: spec.linker_libraries.clone(),
                        ..Default::default()
                    },
                );
                built.lock().unwrap().insert(tk.clone(), art);
            }
            SpmTargetType::Macro => {
                // Compiled concurrently inside the unified DAG below so non-macro SPM targets
                // begin compiling immediately at t=0 without waiting on host `swift-syntax`.
            }
            SpmTargetType::Plugin | SpmTargetType::Test => {
                let art = BuiltDirectSpmTarget {
                    key: spec.key.clone(),
                    module_name: spec.module_name.clone(),
                    ..Default::default()
                };
                publish_iface(
                    tk,
                    SpmInterfaceInfo {
                        module_name: spec.module_name.clone(),
                        ..Default::default()
                    },
                );
                built.lock().unwrap().insert(tk.clone(), art);
            }
            SpmTargetType::Regular | SpmTargetType::Executable => {
                compile_targets.push(tk.clone());
            }
        }
    }

    // Unified DAG: launch SwiftPM target workers AND Xcode target (`actool` + Swift/C `.o`)
    // workers in the same thread scope! Each Xcode target runs its `actool` immediately at t=0
    // and starts compiling its `.o` files the instant its upstream SwiftPM `SpmInterfaceInfo`s
    // (Stage-1 `.swiftmodule` / C `module.modulemap`) publish — completely hiding Xcode target
    // compilation and asset compilation behind tail SwiftPM Stage-2 codegen!
    let precompiled_pbx: Mutex<BTreeMap<String, PrecompiledPbxTarget>> =
        Mutex::new(BTreeMap::new());
    let pbx_swiftmods: Mutex<BTreeMap<String, PbxCompileInterface>> = Mutex::new(BTreeMap::new());
    let deferred_pbx_ids =
        compute_deferred_overlapped_pbx_ids(pbx_targets, delegated_target_ids, trusted_scripts);
    let pbx_compile_targets: Vec<&ResolvedPbxTarget> = pbx_targets
        .iter()
        .copied()
        .filter(|t| {
            (t.id == app_target_id || is_supported_product_type(&t.product_type))
                && !deferred_pbx_ids.contains(t.id.as_str())
        })
        .collect();
    let pbx_non_appex_ids: BTreeSet<&str> = pbx_compile_targets
        .iter()
        .filter(|t| t.id != app_target_id && !t.is_app_extension())
        .map(|t| t.id.as_str())
        .collect();

    counters.add_targets_total(u32::try_from(compile_targets.len()).unwrap_or(u32::MAX));

    let overlapped_shared = OverlappedPbxShared {
        graph: &graph,
        spec,
        ctx,
        needed: &needed,
        pbx_non_appex_ids: &pbx_non_appex_ids,
        interfaces: &interfaces,
        iface_cv: &iface_cv,
        pbx_swiftmods: &pbx_swiftmods,
        failed: &failed,
        budget: &budget,
        extra_trace_spans: &extra_trace_spans,
        phase2_intervals: &phase2_intervals,
        phase2_origin,
        spm_phase_start,
    };

    let dag_start_us = phase2_origin.elapsed().as_micros() as u64;
    if dag_start_us > fn_start_us {
        phase2_intervals
            .lock()
            .unwrap()
            .push(super::phase_timing::WallInterval {
                start_us: fn_start_us,
                end_us: dag_start_us,
                bucket: super::phase_timing::PhaseBucket::Spm,
            });
    }

    std::thread::scope(|s| {
        if !macro_targets.is_empty() {
            let macro_targets_ref = &macro_targets;
            let graph_ref = &graph;
            let built_ref = &built;
            let failed_ref = &failed;
            let publish_ref = &publish_iface;
            let err_ref = &record_err;
            let extra_spans_ref = &extra_trace_spans;
            let intervals_ref = &phase2_intervals;
            let budget_ref = &budget;
            s.spawn(move || {
                if failed_ref.load(Ordering::Acquire) {
                    return;
                }
                let macro_batch_start_us = phase2_origin.elapsed().as_micros() as u64;
                let batch_req = HostMacroBatchRequest {
                    macro_targets: macro_targets_ref,
                    graph: graph_ref,
                    target_tc: tc,
                    macro_cache_root,
                    source_root,
                    work_root,
                    allow_untrusted_plugins,
                    budget: budget_ref,
                    ctx,
                    spm_phase_start,
                };
                let res = build_host_macros_unified(
                    &batch_req,
                    |mtk, compiled, macro_start_ms, macro_dur_ms| {
                        let spec = &graph_ref.targets[mtk];
                        extra_spans_ref
                            .lock()
                            .unwrap()
                            .push(xcloom_core::trace::BuildTraceSpan {
                                id: String::new(),
                                name: format!("Host macro {}", spec.name),
                                category: "compile-swift".to_string(),
                                target: spec.module_name.clone(),
                                file: None,
                                start_ms: macro_start_ms,
                                duration_ms: macro_dur_ms.max(0.1),
                                cached: macro_dur_ms < 20.0,
                                lane: 0,
                                max_rss_bytes: None,
                                cpu_time_ms: None,
                            });
                        if direct_profile_enabled() {
                            let macro_end = spm_phase_start.elapsed().as_millis() as u64;
                            eprintln!(
                                "[direct-profile] host_macro target={} ms={} end={}ms",
                                spec.name, macro_dur_ms as u64, macro_end
                            );
                        }
                        let mps = vec![compiled];
                        let art = BuiltDirectSpmTarget {
                            key: spec.key.clone(),
                            module_name: spec.module_name.clone(),
                            macro_plugins: mps.clone(),
                            ..Default::default()
                        };
                        built_ref.lock().unwrap().insert(mtk.to_string(), art);
                        publish_ref(
                            mtk,
                            SpmInterfaceInfo {
                                module_name: spec.module_name.clone(),
                                macro_plugins: mps,
                                ..Default::default()
                            },
                        );
                    },
                );
                let macro_batch_end_us = phase2_origin.elapsed().as_micros() as u64;
                if macro_batch_end_us > macro_batch_start_us {
                    intervals_ref
                        .lock()
                        .unwrap()
                        .push(super::phase_timing::WallInterval {
                            start_us: macro_batch_start_us,
                            end_us: macro_batch_end_us,
                            bucket: super::phase_timing::PhaseBucket::Spm,
                        });
                }
                if let Err(e) = res {
                    err_ref(e);
                }
            });
        }

        for tk in &compile_targets {
            let tk = tk.clone();
            let spec = &graph.targets[&tk];
            let is_spm_leaf = !has_spm_dependents.contains(&tk);
            let is_pbx_lib_dep = pbx_lib_spm_priority.contains(&tk);
            let canon_pkg_root =
                fs::canonicalize(&spec.package_root).unwrap_or_else(|_| spec.package_root.clone());
            let is_in_checkout = graph.checkouts_by_identity.values().any(|co| {
                let cco = fs::canonicalize(co).unwrap_or_else(|_| co.clone());
                canon_pkg_root == cco || canon_pkg_root.starts_with(&cco)
            });
            let is_under_repo = spec.package_root.starts_with(source_root)
                || spec.package_root.starts_with(&canon_source_root)
                || canon_pkg_root.starts_with(&canon_source_root);
            let is_external_pkg = is_in_checkout
                || (!is_under_repo
                    && graph
                        .checkouts_by_identity
                        .keys()
                        .any(|k| k.eq_ignore_ascii_case(&spec.package_identity)));
            let is_promoted_module = promoted_units
                .contains_key(&crate::spm_graph::DynamicSpmUnitKey::Module(tk.clone()));
            let graph_ref = &graph;
            let needed_ref = &needed;
            let interfaces_ref = &interfaces;
            let target_min_os_for_spawn = effective_min_os_by_target
                .get(&tk)
                .cloned()
                .unwrap_or_else(|| min_os.to_string());
            let iface_cv_ref = &iface_cv;
            let built_ref = &built;
            let failed_ref = &failed;
            let budget_ref = &budget;
            let triple_ref = &triple;
            let tc_domain_ref = &tc_domain;
            let publish_ref = &publish_iface;
            let err_ref = &record_err;
            let prof_ref = &prof_records;
            let intervals_ref = &phase2_intervals;
            s.spawn(move || {
                let t_spawn = Instant::now();
                let start_ms = spm_phase_start.elapsed().as_millis() as u64;
                let target_min_os = target_min_os_for_spawn;
                let target_triple = if target_min_os == min_os {
                    triple_ref.clone()
                } else {
                    tc.sdk_target().target_triple(&tuning.arch, &target_min_os)
                };
                let target_tc_domain = if target_triple == *triple_ref {
                    *tc_domain_ref
                } else {
                    compute_object_cache_toolchain_digest(
                        &tc.swift_version,
                        &tc.clang_version,
                        &tc.sdk_version,
                        &tc.sdk_build_version,
                        &target_triple,
                    )
                };
                let spm_ctx = DirectBuildCtx {
                    tc,
                    tc_domain: Some(&target_tc_domain),
                    cache_dir,
                    global_cache_dir,
                    shared_module_cache,
                    session_file,
                    sandbox,
                    flag_policy,
                    stat_cache,
                    hdr_dir_cache,
                    budget: Some(budget_ref),
                    pcm_gate,
                    counters,
                    cocoapods_state_digest: ctx.cocoapods_state_digest,
                    source_packages_dirs: ctx.source_packages_dirs,
                    index_store_path: ctx.index_store_path,
                    mat_dir: ctx.mat_dir,
                };
                // Pre-warm `.xcassets` (`actool`) at t=0 BEFORE blocking on upstream Swift
                // interfaces (`wait_dep`) so heavy SPM asset catalogs (e.g. WMFComponents 6 s)
                // compile concurrently with upstream packages instead of adding to the critical path!
                // Requires empty plugins and Core Data models so `has_swift` matches `spm_target`.
                if graph_ref.has_compile_deps(&tk)
                    && spec.plugin_usages.is_empty()
                    && spec.core_data_models.is_empty()
                {
                    let has_swift = spec
                        .sources
                        .iter()
                        .any(|s| s.language == SourceLanguage::Swift);
                    let xcassets = collect_spm_xcassets(spec);
                    if !xcassets.is_empty() {
                        let pw_start_us = phase2_origin.elapsed().as_micros() as u64;
                        let device_families = resolve_target_devices(tc.platform, None);
                        let _ = compile_xcassets_actool_cached(
                            &ActoolRequest {
                                catalogs: &xcassets,
                                source_root: &spec.package_root,
                                dest_bundle_dir: None,
                                min_os: &target_min_os,
                                app_icon_name: None,
                                accent_color_name: None,
                                widget_bg_color_name: None,
                                device_families: &device_families,
                                dev_lang: "en",
                                generate_swift_asset_symbols: has_swift,
                                generate_swift_asset_symbol_extensions: false,
                                asset_optimization: None,
                            },
                            &spm_ctx,
                        );
                        let pw_end_us = phase2_origin.elapsed().as_micros() as u64;
                        if pw_end_us > pw_start_us {
                            intervals_ref
                                .lock()
                                .unwrap()
                                .push(super::phase_timing::WallInterval {
                                    start_us: pw_start_us,
                                    end_us: pw_end_us,
                                    bucket: super::phase_timing::PhaseBucket::Spm,
                                });
                        }
                    }
                }
                // Wait ONLY for direct upstream interfaces (0 CPU, 0 CoreBudget slots!)
                let dep_ifaces = {
                    let mut guard = interfaces_ref.lock().unwrap();
                    loop {
                        if failed_ref.load(Ordering::Acquire) {
                            return;
                        }
                        let all_ready = graph_ref
                            .compile_dep_keys(&tk)
                            .all(|dk| !needed_ref.contains(dk) || guard.contains_key(dk));
                        if all_ready {
                            break collect_transitive_spm_interfaces(spec, graph_ref, &guard);
                        }
                        guard = iface_cv_ref.wait(guard).unwrap();
                    }
                };
                let wait_iface_ms = t_spawn.elapsed().as_millis() as u64;
                if failed_ref.load(Ordering::Acquire) {
                    return;
                }
                let active_start_us = phase2_origin.elapsed().as_micros() as u64;
                let mut prof = SpmTargetProfile {
                    name: spec.module_name.clone(),
                    start_ms,
                    wait_iface_ms,
                    is_leaf: is_spm_leaf,
                    mode: "hit",
                    ..Default::default()
                };
                let mut promoted_compile_fw_dir: Option<PathBuf> = None;
                let mut promoted_stage_err: Option<anyhow::Error> = None;
                match compile_single_spm_target_pipelined(
                    &SpmSingleTargetSpec {
                        spec,
                        graph: graph_ref,
                        dep_arts: &dep_ifaces.compile,
                        declared_dep_arts: &dep_ifaces.declared,
                        source_root,
                        work_root,
                        min_os: &target_min_os,
                        triple: &target_triple,
                        is_debug,
                        tuning,
                        is_spm_leaf,
                        is_external_pkg,
                        allow_untrusted_plugins,
                        host_plugin_flags,
                        priority_boost: is_pbx_lib_dep,
                        emit_module_doc_and_source_info: is_promoted_module,
                    },
                    &spm_ctx,
                    &mut prof,
                    |mut info| {
                        if is_promoted_module && let Some(ref smd) = info.swiftmodule_dir {
                            match dynamic_fw::stage_promoted_module_compile_framework(
                                work_root,
                                smd,
                                &info.module_name,
                                &target_triple,
                                info.swiftmodule_digest,
                                stat_cache,
                            ) {
                                Ok(fw_parent) => {
                                    promoted_compile_fw_dir = Some(fw_parent.clone());
                                    info.compile_framework_dir = Some(fw_parent);
                                }
                                Err(e) => {
                                    promoted_stage_err = Some(e);
                                    return;
                                }
                            }
                        }
                        publish_ref(&tk, info);
                    },
                ) {
                    Ok(mut art) => {
                        if let Some(e) = promoted_stage_err {
                            err_ref(e);
                            return;
                        }
                        if is_promoted_module {
                            if let Some(fw_parent) = promoted_compile_fw_dir {
                                art.compile_framework_dir = Some(fw_parent);
                            } else if let Some(ref smd) = art.swiftmodule_dir {
                                match dynamic_fw::stage_promoted_module_compile_framework(
                                    work_root,
                                    smd,
                                    &art.module_name,
                                    &target_triple,
                                    art.swiftmodule_digest,
                                    stat_cache,
                                ) {
                                    Ok(fw_parent) => {
                                        art.compile_framework_dir = Some(fw_parent);
                                    }
                                    Err(e) => {
                                        err_ref(e);
                                        return;
                                    }
                                }
                            }
                        }
                        let active_end_us = phase2_origin.elapsed().as_micros() as u64;
                        if active_end_us > active_start_us {
                            intervals_ref
                                .lock()
                                .unwrap()
                                .push(super::phase_timing::WallInterval {
                                    start_us: active_start_us,
                                    end_us: active_end_us,
                                    bucket: super::phase_timing::PhaseBucket::Spm,
                                });
                        }
                        prof.end_ms = spm_phase_start.elapsed().as_millis() as u64;
                        prof_ref.lock().unwrap().push(prof);
                        built_ref.lock().unwrap().insert(tk, art);
                    }
                    Err(e) => {
                        err_ref(e);
                    }
                }
            });
        }

        for &pt in &pbx_compile_targets {
            let shared_ref = &overlapped_shared;
            let precomp_ref = &precompiled_pbx;
            let err_ref = &record_err;
            s.spawn(
                move || match compile_overlapped_pbx_target(shared_ref, pt) {
                    Ok(pc) => {
                        let sm = pc.swiftmodule_dir.clone();
                        let abi_dig = pc.swiftmodule_abi_digest;
                        let abi_pruned = pc.swiftmodule_abi_pruned;
                        let recomp = pc.swift_recompiled_this_build;
                        let cf_dir = pc.compile_framework_dir.clone();
                        let mm_path = pc.modulemap_path.clone();
                        precomp_ref.lock().unwrap().insert(pt.id.clone(), pc);
                        {
                            let _ig = shared_ref.interfaces.lock().unwrap();
                            let mut xg = shared_ref.pbx_swiftmods.lock().unwrap();
                            xg.entry(pt.id.clone()).or_insert(PbxCompileInterface {
                                module_name: pt.module_name.clone(),
                                swiftmodule_dir: sm,
                                swiftmodule_abi_digest: abi_dig,
                                swiftmodule_abi_pruned: abi_pruned,
                                recompiled_this_build: recomp,
                                compile_framework_dir: cf_dir,
                                modulemap_path: mm_path,
                                public_header_dirs: pt.header_search_dirs.clone(),
                            });
                            shared_ref.iface_cv.notify_all();
                        }
                    }
                    Err(e) => {
                        if !shared_ref.failed.load(Ordering::Acquire) {
                            err_ref(e);
                        }
                    }
                },
            );
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }

    let built_targets = built.into_inner().unwrap();
    let dynamic_frameworks = dynamic_fw::link_active_dynamic_spm_products(
        &graph,
        spec,
        ctx,
        &effective_min_os_by_target,
        &built_targets,
        &promoted_units,
    )?;

    let mut recs = prof_records.into_inner().unwrap();
    let extra_spans = extra_trace_spans.into_inner().unwrap();
    let trace_spans = build_spm_trace_spans(&recs, extra_spans);

    log_spm_profile_summary(&mut recs, spm_phase_start);

    Ok(CompiledSpmGraphOut {
        graph,
        built_targets,
        dynamic_frameworks,
        precompiled_pbx: precompiled_pbx.into_inner().unwrap(),
        trace_spans,
        phase2_intervals: phase2_intervals.into_inner().unwrap(),
    })
}
