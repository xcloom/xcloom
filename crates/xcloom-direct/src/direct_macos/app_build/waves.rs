//! App build Phase 2/3: concurrent SwiftPM + watchOS companion builds, ready-queue DAG
//! scheduler, and parallel non-app Xcode dependency waves.

use super::super::bundle::target_asset_catalogs;
use super::super::core_budget::CoreBudget;
use super::super::keys::{MacosDirectBuildOptions, MacosDirectPhaseTimingsMs};
use super::super::link::BuiltDirectTarget;
use super::super::non_app::{build_dependency_target, builds_as_dependency, NonAppTargetBuildSpec};
use super::super::pbx_compile::make_direct_trace_span;
use super::super::pcm_seed::resolve_build_module_cache_dir;
use super::super::phase_timing;
use super::super::resources::{
    compile_target_xcassets_actool_cached, resolve_asset_catalog_optimization,
    resolve_target_app_icon_name, target_generates_swift_asset_symbol_extensions,
    target_generates_swift_asset_symbols, ActoolRequest, ActoolResult,
};
use super::super::spm_build::{
    compile_full_spm_graph_direct, CompiledSpmGraphOut, SpmGraphCompileSpec,
};
use super::super::toolchain::effective_jobs;
use super::super::toolchain::{
    macos_direct_target_arch, perf_core_jobs, resolve_target_devices, resolve_target_min_os,
    SpmBuildTuning,
};
use super::super::watch::{build_embedded_watchos_companion_direct, BuiltWatchCompanion};
use super::super::DirectBuildCtx;
use super::AppBuildSession;
use crate::direct_profile_enabled;
use crate::pbxproj_build::{PbxScriptStage, ResolvedPbxTarget};
use crate::spm_graph::FullSpmGraph;
use crate::unsupported::PRODUCT_TYPE_AGGREGATE;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::Instant;
use xcloom_core::config::ApplePlatform;

impl MacosDirectBuildOptions {
    pub(in crate::direct_macos) fn spm_tuning(&self, is_debug: bool, arch: &str) -> SpmBuildTuning {
        let tuning =
            SpmBuildTuning::from_build_settings(&self.extra_build_settings, is_debug, arch)
                .with_hot_ready(self.hot_ready)
                .with_generate_dsyms(self.generate_dsyms);
        // XCTest loads the host's embedded package frameworks. They must export
        // the same internal symbols the test bundle linked against.
        if self.emit_app_swiftmodule {
            tuning.for_test_dependencies()
        } else {
            tuning
        }
    }
}

pub(super) struct Phase2SpmWatchRequest<'a> {
    pub(super) watchos_companion_apps: &'a [&'a ResolvedPbxTarget],
    pub(super) has_spm_deps: bool,
    pub(super) spm_graph_loaded: FullSpmGraph,
    pub(super) default_min_os: &'a str,
    pub(super) pcm_gate: &'a super::super::toolchain::PcmPrewarmGate,
    pub(super) pcm_prewarm_needed: bool,
}

pub(super) fn build_spm_and_watch_companions(
    session: &AppBuildSession<'_>,
    req: Phase2SpmWatchRequest<'_>,
    prewarm_handle: &mut Option<std::thread::JoinHandle<u64>>,
) -> Result<(
    CompiledSpmGraphOut,
    Vec<BuiltWatchCompanion>,
    phase_timing::OverlappedPhaseMs,
)> {
    let AppBuildSession {
        opts,
        proj,
        resolved_project_path,
        app_target,
        build_order,
        delegated_target_ids,
        signing_material: resolved_signing_material,
        candidate_profiles,
        effective_team: watch_team,
        repo_min_dt,
        is_debug,
        host_plugin_flags,
        base_build_ctx,
    } = *session;
    let Phase2SpmWatchRequest {
        watchos_companion_apps,
        has_spm_deps,
        spm_graph_loaded,
        default_min_os,
        pcm_gate,
        pcm_prewarm_needed,
    } = req;
    let t_p2 = Instant::now();
    let target_arch =
        macos_direct_target_arch(base_build_ctx.tc.platform, &opts.extra_build_settings);
    let spm_tuning = opts.spm_tuning(is_debug, &target_arch);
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
                            &super::super::watch::WatchCompanionBuildSpec {
                                watch_app_target: wapp,
                                proj,
                                resolved_project_path,
                                opts,
                                signing_material: resolved_signing_material,
                                candidate_profiles,
                                effective_team: watch_team,
                                is_debug,
                            },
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

pub(super) type PreprocessedPlistUpdates = BTreeMap<String, (Option<PathBuf>, String)>;

pub(super) type DepWaveOutcome = (
    BTreeMap<String, BuiltDirectTarget>,
    Option<ActoolResult>,
    Vec<String>,
    PreprocessedPlistUpdates,
);

/// Execute an arbitrary DAG of `node_deps.len()` nodes using a dynamic ready-queue worker pool.
/// Every node runs as soon as all its in-graph dependencies have finished (no wave barriers),
/// panics/errors fail fast without deadlocking waiting workers, and malformed cycles fall back
/// deterministically when `in_flight == 0`.
pub(in crate::direct_macos) fn run_dag_ready_queue<T, F>(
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

pub(super) struct DepWavesRequest<'a> {
    pub(super) deferred_plist_ids: &'a BTreeSet<String>,
    pub(super) preprocess_env: &'a super::super::infoplist_preprocess::PreprocessEnv<'a>,
    pub(super) spm_compiled: &'a CompiledSpmGraphOut,
    pub(super) state_root: &'a Path,
    pub(super) build_origin: Instant,
}

fn prefetch_app_actool(
    app_target: &ResolvedPbxTarget,
    source_root: &Path,
    repo_min_dt: Option<&str>,
    act_ctx: &DirectBuildCtx<'_>,
) -> Result<(ActoolResult, u64)> {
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
    let asset_optimization = resolve_asset_catalog_optimization(&app_target.build_settings);
    let res = compile_target_xcassets_actool_cached(
        app_target,
        &ActoolRequest {
            catalogs: &cats,
            source_root,
            dest_bundle_dir: None,
            min_os: &app_min_os,
            app_icon_name: app_icon.as_deref(),
            accent_color_name: accent,
            widget_bg_color_name: widget_bg,
            device_families: &app_fams,
            dev_lang: &app_dev_lang,
            generate_swift_asset_symbols: target_generates_swift_asset_symbols(app_target),
            generate_swift_asset_symbol_extensions: target_generates_swift_asset_symbol_extensions(
                app_target,
            ),
            asset_optimization,
        },
        act_ctx,
    )?;
    Ok((res, t_act_pref.elapsed().as_millis() as u64))
}

pub(super) fn build_non_app_dependency_waves(
    session: &AppBuildSession<'_>,
    req: &DepWavesRequest<'_>,
    timings: &mut MacosDirectPhaseTimingsMs,
    trace_spans: &mut Vec<xcloom_core::trace::BuildTraceSpan>,
) -> Result<DepWaveOutcome> {
    let AppBuildSession {
        opts,
        proj,
        resolved_project_path,
        app_target,
        build_order,
        delegated_target_ids,
        signing_material: resolved_signing_material,
        candidate_profiles,
        effective_team,
        repo_min_dt,
        is_debug,
        host_plugin_flags,
        base_build_ctx,
    } = *session;
    let DepWavesRequest {
        deferred_plist_ids,
        preprocess_env,
        spm_compiled,
        state_root,
        build_origin,
    } = *req;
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
                Some(s.spawn(move || {
                    prefetch_app_actool(app_target, &proj.source_root, repo_min_dt, &act_ctx)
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
                    super::super::infoplist_preprocess::preprocess_target_info_plist(
                        &mut owned,
                        &proj.source_root,
                        preprocess_env,
                    )?;
                    if let Some(from) = owned
                        .build_settings
                        .get(super::super::infoplist_preprocess::PREPROCESSED_FROM_KEY)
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
