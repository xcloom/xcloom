//! Overlapped Xcode target precompilation inside the unified SwiftPM Phase-2 DAG.
//!
//! Runs PreCompile scripts, `actool`/`xcstrings`/`momc` codegen, and bundle-resource CAS
//! pre-warming at t=0, waits only on upstream Stage-1 interfaces, and compiles Swift and
//! C/ObjC sources concurrently with tail SwiftPM codegen.

use super::super::pbx_compile::{
    compile_pbx_c_family_sources, extract_validated_c_flags, generate_pbx_asset_and_model_sources,
    make_direct_trace_span, CCompilePermitMode, PbxCFamilyCompileSpec, PbxSourceCodegenOut,
    PbxSourceCodegenSpec, ValidatedCFlags,
};
use super::super::phase_timing::{PhaseBucket, WallInterval};
use super::{
    apply_pbx_resource_hot_routing, compile_ibtool_to_cas, compile_momc_to_cas,
    compile_swift_target_direct_with_callback, compile_xcstrings_to_cas_entry,
    compute_object_cache_toolchain_digest, direct_profile_enabled, effective_jobs, fs,
    is_pbx_test_product_type, module_cache_bucket_names, resolve_swift_objc_header_name,
    resolve_target_devices, resolve_target_min_os, resolve_xcframework_slice_for_target,
    resource_hot_disabled_from_process_env, run_trusted_shell_script_phases,
    stage_framework_export, stage_framework_underlying, stage_own_project_headers,
    stage_static_library_module, swift_version_at_least, target_asset_catalogs,
    target_generates_string_catalog_symbols, target_needs_framework_module_staging,
    target_needs_static_module_staging, AtomicBool, BTreeMap, BTreeSet, CompiledHostMacroPlugin,
    Condvar, CoreBudget, DirectBuildCtx, FullSpmGraph, Instant, Mutex, Ordering, PathBuf,
    PbxResourceItem, PbxSourceFile, PrecompiledPbxTarget, ResolvedPbxTarget,
    ResolvedXcFrameworkSlice, ResourceHotGateInputs, ScriptPhaseEnv, SourceLanguage,
    SpmGraphCompileSpec, SpmInterfaceInfo, SpmTargetType, StagedFrameworkStage,
    SwiftStage1Interface, SwiftTargetCompileSpec,
};
use crate::pbxproj_build::PbxScriptStage;
use anyhow::Result;
use rayon::prelude::*;
use std::path::Path;
use std::sync::Arc;

#[derive(Clone)]
pub(super) struct PbxCompileInterface {
    pub(super) module_name: String,
    pub(super) swiftmodule_dir: Option<PathBuf>,
    pub(super) swiftmodule_abi_digest: Option<[u8; 32]>,
    pub(super) swiftmodule_abi_pruned: bool,
    pub(super) recompiled_this_build: bool,
    pub(super) compile_framework_dir: Option<PathBuf>,
    pub(super) modulemap_path: Option<PathBuf>,
    pub(super) public_header_dirs: Vec<PathBuf>,
}

pub(super) struct OverlappedPbxShared<'a> {
    pub(super) graph: &'a FullSpmGraph,
    pub(super) spec: &'a SpmGraphCompileSpec<'a>,
    pub(super) ctx: &'a DirectBuildCtx<'a>,
    pub(super) needed: &'a BTreeSet<String>,
    pub(super) pbx_non_appex_ids: &'a BTreeSet<&'a str>,
    pub(super) interfaces: &'a Mutex<BTreeMap<String, SpmInterfaceInfo>>,
    pub(super) iface_cv: &'a Condvar,
    pub(super) pbx_swiftmods: &'a Mutex<BTreeMap<String, PbxCompileInterface>>,
    pub(super) failed: &'a AtomicBool,
    pub(super) budget: &'a CoreBudget,
    pub(super) extra_trace_spans: &'a Mutex<Vec<xcloom_core::trace::BuildTraceSpan>>,
    pub(super) phase2_intervals: &'a Mutex<Vec<WallInterval>>,
    pub(super) phase2_origin: Instant,
    pub(super) spm_phase_start: Instant,
}

struct OverlapTargetEnv<'a> {
    shared: &'a OverlappedPbxShared<'a>,
    pt: &'a ResolvedPbxTarget,
    is_app_main: bool,
    is_appex: bool,
    is_lib: bool,
    target_min_os: String,
    target_triple: String,
    target_work_dir: PathBuf,
    products_dir: PathBuf,
    script_bundle_rel: String,
    script_bundle_dir: PathBuf,
    script_bundle_id: String,
}

type ScriptStageOut = (Option<(f64, u64)>, Vec<PathBuf>);

impl<'a> OverlapTargetEnv<'a> {
    fn push_interval(&self, start_us: u64, bucket: PhaseBucket) {
        let end_us = self.shared.phase2_origin.elapsed().as_micros() as u64;
        if end_us > start_us {
            self.shared
                .phase2_intervals
                .lock()
                .unwrap()
                .push(WallInterval {
                    start_us,
                    end_us,
                    bucket,
                });
        }
    }

    fn run_script_stage(
        &self,
        stage: PbxScriptStage,
        actool_ctx: &DirectBuildCtx<'_>,
    ) -> Result<ScriptStageOut> {
        let spec = self.shared.spec;
        if !spec.trusted_scripts || !self.pt.shell_script_phases.iter().any(|p| p.stage == stage) {
            return Ok((None, Vec::new()));
        }
        let iv_start_us = self.shared.phase2_origin.elapsed().as_micros() as u64;
        fs::create_dir_all(&self.products_dir)?;
        fs::create_dir_all(&self.script_bundle_dir)?;
        let s_start_ms = self.shared.spm_phase_start.elapsed().as_secs_f64() * 1000.0;
        let t_sc = Instant::now();
        let out = run_trusted_shell_script_phases(
            &self.pt.shell_script_phases,
            stage,
            &ScriptPhaseEnv {
                target: self.pt,
                source_root: spec.source_root,
                project_path: spec.project_path,
                target_work_dir: &self.target_work_dir,
                products_dir: &self.products_dir,
                bundle_dir: &self.script_bundle_dir,
                bundle_rel_name: &self.script_bundle_rel,
                bundle_id: &self.script_bundle_id,
                configuration: spec.configuration,
                is_archive: spec.generate_dsyms,
                tc: self.shared.ctx.tc,
                script_env: spec.script_env,
            },
            actool_ctx,
        )?;
        self.push_interval(iv_start_us, PhaseBucket::Scripts);
        let s_ms = t_sc.elapsed().as_millis() as u64;
        let span = (out.any_executed && s_ms > 5).then_some((s_start_ms, s_ms));
        Ok((span, out.output_swift_files))
    }
}

struct OverlapStepAOut {
    pre_script_span: Option<(f64, u64)>,
    extra_generated_swift: Vec<PathBuf>,
    extra_generated_objc: Vec<PbxSourceFile>,
    extra_generated_hdr_dirs: Vec<PathBuf>,
    assets_start_ms: f64,
    assets_ms: u64,
}

fn run_overlap_step_a(
    env: &OverlapTargetEnv<'_>,
    actool_ctx: &DirectBuildCtx<'_>,
) -> Result<OverlapStepAOut> {
    let pt = env.pt;
    let source_root = env.shared.spec.source_root;
    let tc = env.shared.ctx.tc;
    let cache_dir = env.shared.ctx.cache_dir;
    let assets_start_ms = env.shared.spm_phase_start.elapsed().as_secs_f64() * 1000.0;
    let catalogs = target_asset_catalogs(pt);
    let dev_lang = pt
        .build_settings
        .get("DEVELOPMENT_LANGUAGE")
        .cloned()
        .unwrap_or_else(|| "en".to_string());
    let device_families = resolve_target_devices(
        tc.platform,
        pt.build_settings
            .get("TARGETED_DEVICE_FAMILY")
            .map(String::as_str),
    );
    let xcstrings_paths: Vec<PathBuf> = pt
        .resources
        .iter()
        .filter_map(|r| match r {
            PbxResourceItem::XcStrings(p) if p.is_file() => Some(p.clone()),
            _ => None,
        })
        .collect();
    let has_bundle_res_prewarm = !pt.interface_builder_files.is_empty()
        || !pt.core_data_models.is_empty()
        || !xcstrings_paths.is_empty();

    // Run PreCompile scripts, actool/momc codegen, and ibtool/momc/xcstrings
    // bundle-resource CAS pre-warming concurrently at t=0 so Phase 3/5 hits CAS!
    type PreScriptOut = (Option<(f64, u64)>, Vec<PathBuf>);
    type ActoolStepOut = (Vec<PathBuf>, Vec<PbxSourceFile>, Vec<PathBuf>, u64);
    let (pre_res, act_res, prewarm_res_ms): (Result<PreScriptOut>, Result<ActoolStepOut>, u64) =
        std::thread::scope(|step_a| {
            let h_pre =
                step_a.spawn(|| env.run_script_stage(PbxScriptStage::PreCompile, actool_ctx));

            let h_res_prewarm = step_a.spawn(|| -> u64 {
                if !has_bundle_res_prewarm {
                    return 0;
                }
                let iv_start_us = env.shared.phase2_origin.elapsed().as_micros() as u64;
                let t_pw = Instant::now();
                let res_ctx = if env.is_lib {
                    actool_ctx.with_cache_dir(cache_dir)
                } else {
                    *actool_ctx
                };
                if !pt.interface_builder_files.is_empty() {
                    let _ = compile_ibtool_to_cas(
                        &pt.interface_builder_files,
                        source_root,
                        &pt.module_name,
                        &env.target_min_os,
                        &device_families,
                        &res_ctx,
                    );
                }
                if !pt.core_data_models.is_empty() {
                    let _ = compile_momc_to_cas(
                        &pt.core_data_models,
                        source_root,
                        &pt.module_name,
                        &env.target_min_os,
                        &res_ctx,
                    );
                }
                if !xcstrings_paths.is_empty() {
                    xcstrings_paths.par_iter().for_each(|xs| {
                        let _ = compile_xcstrings_to_cas_entry(xs, source_root, &res_ctx);
                    });
                }
                env.push_interval(iv_start_us, PhaseBucket::Assets);
                t_pw.elapsed().as_millis() as u64
            });

            let has_actool_work = !catalogs.is_empty()
                || (target_generates_string_catalog_symbols(pt) && !xcstrings_paths.is_empty())
                || !pt.core_data_models.is_empty();
            let act_iv_start_us =
                has_actool_work.then(|| env.shared.phase2_origin.elapsed().as_micros() as u64);
            let act_r = generate_pbx_asset_and_model_sources(
                &PbxSourceCodegenSpec {
                    target: pt,
                    source_root,
                    min_os: &env.target_min_os,
                    device_families: &device_families,
                    dev_lang: &dev_lang,
                    include_asset_branding: true,
                    include_intents_and_ml: false,
                },
                None,
                actool_ctx,
            )
            .map(|out: PbxSourceCodegenOut| {
                (
                    out.swift_files,
                    out.objc_sources,
                    out.objc_header_dirs,
                    out.assets_ms,
                )
            });
            if let Some(iv_start_us) = act_iv_start_us {
                env.push_interval(iv_start_us, PhaseBucket::Assets);
            }
            let pre_r = h_pre
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("PreCompile script panicked")));
            let pw_ms = h_res_prewarm.join().unwrap_or(0);
            (pre_r, act_r, pw_ms)
        });

    let (pre_script_span, pre_swifts) = pre_res?;
    let mut extra_generated_swift: Vec<PathBuf> = Vec::new();
    for gen_sf in pre_swifts {
        if !pt.sources.iter().any(|s| s.path == gen_sf) && !extra_generated_swift.contains(&gen_sf)
        {
            extra_generated_swift.push(gen_sf);
        }
    }
    let (act_sw, extra_generated_objc, extra_generated_hdr_dirs, act_ms) = act_res?;
    for sf in act_sw {
        if !extra_generated_swift.contains(&sf) {
            extra_generated_swift.push(sf);
        }
    }
    Ok(OverlapStepAOut {
        pre_script_span,
        extra_generated_swift,
        extra_generated_objc,
        extra_generated_hdr_dirs,
        assets_start_ms,
        assets_ms: act_ms.max(prewarm_res_ms),
    })
}

struct OverlapCompileInputs {
    wait_ms: u64,
    compile_iv_start_us: u64,
    resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    target_macro_plugins: Vec<CompiledHostMacroPlugin>,
    effective_header_dirs: Vec<PathBuf>,
    dep_swiftmodules: Vec<(String, PathBuf, Option<[u8; 32]>)>,
    dep_modulemaps: Vec<PathBuf>,
    dep_framework_dirs: Vec<PathBuf>,
    has_recompiled_abi_pruned_dep: bool,
    c_flags: ValidatedCFlags,
    emit_debug_info: bool,
    objc_header_name: Option<String>,
    needs_fw_staging: bool,
    staged_underlying: Option<StagedFrameworkStage>,
}

fn wait_and_assemble_overlap_inputs(
    env: &OverlapTargetEnv<'_>,
    step_a: &OverlapStepAOut,
) -> Result<OverlapCompileInputs> {
    let shared = env.shared;
    let spec = shared.spec;
    let pt = env.pt;
    let tc = shared.ctx.tc;

    let mut req_xcode_lib_deps: Vec<&str> = Vec::new();
    {
        let mut x_seen: BTreeSet<&str> = BTreeSet::new();
        let mut x_stack: Vec<&str> = pt
            .dependency_target_ids
            .iter()
            .map(String::as_str)
            .collect();
        while let Some(did) = x_stack.pop() {
            if !x_seen.insert(did) {
                continue;
            }
            if let Some(dep_pt) = spec.pbx_targets.iter().find(|x| x.id == did) {
                if dep_pt.is_app_extension()
                    || dep_pt.product_type == "com.apple.product-type.application"
                {
                    continue;
                }
                if shared.pbx_non_appex_ids.contains(did) {
                    req_xcode_lib_deps.push(did);
                }
                for next_id in &dep_pt.dependency_target_ids {
                    x_stack.push(next_id.as_str());
                }
            }
        }
    }

    let mut req_spm_order: Vec<String> = Vec::new();
    let mut req_spm_seen: BTreeSet<String> = BTreeSet::new();
    fn visit_spm_req(
        key: &str,
        graph: &FullSpmGraph,
        needed: &BTreeSet<String>,
        seen: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) {
        if !needed.contains(key) || !seen.insert(key.to_string()) {
            return;
        }
        if let Some(sp) = graph.targets.get(key)
            && sp.target_type != SpmTargetType::Macro
        {
            for dk in graph.compile_dep_keys(key) {
                visit_spm_req(dk, graph, needed, seen, order);
            }
        }
        order.push(key.to_string());
    }
    let mut all_spm_prods: Vec<&crate::pbxproj_build::PbxSwiftPackageProductDep> =
        pt.swift_package_products.iter().collect();
    for did in &req_xcode_lib_deps {
        if let Some(dep_pt) = spec.pbx_targets.iter().find(|x| x.id == *did) {
            for req in &dep_pt.swift_package_products {
                if !all_spm_prods.contains(&req) {
                    all_spm_prods.push(req);
                }
            }
        }
    }
    for req in all_spm_prods {
        let pkg_hint = crate::spm_graph::pbx_spm_dep_pkg_hint(req);
        if let Some(tkeys) = shared
            .graph
            .resolve_product_targets(&req.product_name, pkg_hint.as_deref())
        {
            for tk in tkeys {
                visit_spm_req(
                    tk,
                    shared.graph,
                    shared.needed,
                    &mut req_spm_seen,
                    &mut req_spm_order,
                );
            }
        }
    }
    for tk in super::plan::discover_shared_spm_import_keys_for_xcode_target(
        &pt.sources,
        spec.source_root,
        shared.graph,
        shared.needed,
        &req_spm_seen,
        tc.platform,
    ) {
        visit_spm_req(
            &tk,
            shared.graph,
            shared.needed,
            &mut req_spm_seen,
            &mut req_spm_order,
        );
    }

    // Step B: wait ONLY on upstream SPM `SpmInterfaceInfo` + non-appex Xcode Stage-1 interfaces.
    let t_wait = Instant::now();
    let (spm_ifaces, xcode_dep_ifaces): (Vec<SpmInterfaceInfo>, Vec<PbxCompileInterface>) = {
        let mut guard = shared.interfaces.lock().unwrap();
        loop {
            if shared.failed.load(Ordering::Acquire) {
                return Err(anyhow::anyhow!("upstream build failed"));
            }
            let spm_ok = req_spm_order.iter().all(|k| guard.contains_key(k));
            let x_ok = if req_xcode_lib_deps.is_empty() {
                true
            } else {
                let xg = shared.pbx_swiftmods.lock().unwrap();
                req_xcode_lib_deps.iter().all(|did| xg.contains_key(*did))
            };
            if spm_ok && x_ok {
                let ifaces: Vec<SpmInterfaceInfo> = req_spm_order
                    .iter()
                    .filter_map(|k| guard.get(k).cloned())
                    .collect();
                let mut xs = Vec::new();
                if !req_xcode_lib_deps.is_empty() {
                    let xg = shared.pbx_swiftmods.lock().unwrap();
                    for did in &req_xcode_lib_deps {
                        if let Some(xi) = xg.get(*did) {
                            xs.push(xi.clone());
                        }
                    }
                }
                break (ifaces, xs);
            }
            guard = shared.iface_cv.wait(guard).unwrap();
        }
    };
    let wait_ms = t_wait.elapsed().as_millis() as u64;
    let compile_iv_start_us = shared.phase2_origin.elapsed().as_micros() as u64;

    let mut resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice> = Vec::new();
    for xcf_path in &pt.xcframeworks {
        resolved_xcframeworks.push(resolve_xcframework_slice_for_target(
            xcf_path,
            tc.sdk_target(),
            &spec.tuning.arch,
        )?);
    }
    for si in &spm_ifaces {
        for xcf_slice in &si.xcframeworks {
            if !resolved_xcframeworks
                .iter()
                .any(|x| x.xcframework_dir == xcf_slice.xcframework_dir)
            {
                resolved_xcframeworks.push(xcf_slice.clone());
            }
        }
    }

    let mut target_macro_plugins: Vec<CompiledHostMacroPlugin> = Vec::new();
    for si in &spm_ifaces {
        for mp in &si.macro_plugins {
            if !target_macro_plugins
                .iter()
                .any(|x| x.module_name == mp.module_name)
            {
                target_macro_plugins.push(mp.clone());
            }
        }
    }

    let mut effective_header_dirs: Vec<PathBuf> = pt
        .header_search_dirs
        .iter()
        .filter_map(|hd| {
            crate::pbxproj_build::remap_header_search_dir(
                hd,
                &tc.sdk_path,
                spec.source_root,
                shared.ctx.source_packages_dirs,
            )
        })
        .collect();
    for hd in &step_a.extra_generated_hdr_dirs {
        if !effective_header_dirs.contains(hd) {
            effective_header_dirs.push(hd.clone());
        }
    }
    for si in &spm_ifaces {
        if let Some(ref pub_hdr) = si.public_headers_dir
            && !effective_header_dirs.contains(pub_hdr)
        {
            effective_header_dirs.push(pub_hdr.clone());
        }
    }

    let mut dep_swiftmodules: Vec<(String, PathBuf, Option<[u8; 32]>)> = Vec::new();
    let mut dep_modulemaps: Vec<PathBuf> = Vec::new();
    let mut dep_framework_dirs: Vec<PathBuf> = Vec::new();
    let mut has_recompiled_abi_pruned_dep = false;
    for xi in &xcode_dep_ifaces {
        if xi.recompiled_this_build && xi.swiftmodule_abi_pruned {
            has_recompiled_abi_pruned_dep = true;
        }
        if let Some(ref sm) = xi.swiftmodule_dir {
            dep_swiftmodules.push((
                xi.module_name.clone(),
                sm.clone(),
                xi.swiftmodule_abi_digest,
            ));
        }
        if let Some(ref mm) = xi.modulemap_path
            && !dep_modulemaps.contains(mm)
        {
            dep_modulemaps.push(mm.clone());
        }
        if let Some(ref fwd) = xi.compile_framework_dir
            && !dep_framework_dirs.contains(fwd)
        {
            dep_framework_dirs.push(fwd.clone());
        }
        for hd in &xi.public_header_dirs {
            if !effective_header_dirs.contains(hd) {
                effective_header_dirs.push(hd.clone());
            }
        }
    }
    for si in &spm_ifaces {
        if let Some(ref sm) = si.swiftmodule_dir {
            if si.recompiled_this_build && si.abi_pruned {
                has_recompiled_abi_pruned_dep = true;
            }
            dep_swiftmodules.push((si.module_name.clone(), sm.clone(), si.swiftmodule_digest));
        }
        if let Some(ref fwd) = si.compile_framework_dir
            && !dep_framework_dirs.contains(fwd)
        {
            dep_framework_dirs.push(fwd.clone());
        }
        if let Some(ref mm) = si.modulemap_path
            && !dep_modulemaps.contains(mm)
        {
            dep_modulemaps.push(mm.clone());
        }
    }

    if let Some(own_proj_hdr_dir) =
        stage_own_project_headers(pt, &env.target_work_dir, &step_a.extra_generated_hdr_dirs)?
        && !effective_header_dirs.contains(&own_proj_hdr_dir)
    {
        effective_header_dirs.insert(0, own_proj_hdr_dir);
    }

    let c_flags = extract_validated_c_flags(pt, spec.source_root, shared.ctx.flag_policy, true)?;
    let (emit_debug_info, _want_dsym) = crate::pbxproj_build::debug_info_mode(pt, spec.is_debug);
    let objc_header_name =
        resolve_swift_objc_header_name(pt, pt.product_type == "com.apple.product-type.framework")?;
    let needs_fw_staging = target_needs_framework_module_staging(pt);
    let staged_underlying = if needs_fw_staging {
        Some(stage_framework_underlying(pt, &env.target_work_dir)?)
    } else {
        None
    };

    Ok(OverlapCompileInputs {
        wait_ms,
        compile_iv_start_us,
        resolved_xcframeworks,
        target_macro_plugins,
        effective_header_dirs,
        dep_swiftmodules,
        dep_modulemaps,
        dep_framework_dirs,
        has_recompiled_abi_pruned_dep,
        c_flags,
        emit_debug_info,
        objc_header_name,
        needs_fw_staging,
        staged_underlying,
    })
}

type Stage1ExportPack = (
    Option<StagedFrameworkStage>,
    Option<PathBuf>,
    Option<PathBuf>,
);

fn stage_and_publish_pbx_interface(
    env: &OverlapTargetEnv<'_>,
    inputs: &OverlapCompileInputs,
    s1: SwiftStage1Interface,
    pbx_iface_published: &AtomicBool,
    ignore_stage_errors: bool,
) -> Result<Option<Stage1ExportPack>> {
    if !env.is_lib || pbx_iface_published.swap(true, Ordering::AcqRel) {
        return Ok(None);
    }
    let pt = env.pt;
    let mut cf_dir: Option<PathBuf> = None;
    let mut mm_path: Option<PathBuf> = None;
    let mut st_opt: Option<StagedFrameworkStage> = None;
    if inputs.needs_fw_staging {
        let res = stage_framework_export(
            pt,
            &env.target_work_dir,
            s1.generated_header_dir.as_deref(),
            inputs.objc_header_name.as_deref(),
        );
        match res {
            Ok(st) => {
                cf_dir = Some(st.fw_parent_dir.clone());
                st_opt = Some(st);
            }
            Err(_) if ignore_stage_errors => {}
            Err(e) => return Err(e),
        }
    } else if target_needs_static_module_staging(pt) {
        let res = stage_static_library_module(
            pt,
            &env.target_work_dir,
            s1.generated_header_dir.as_deref(),
            inputs.objc_header_name.as_deref(),
        );
        match res {
            Ok(mm) => mm_path = mm,
            Err(_) if ignore_stage_errors => {}
            Err(e) => return Err(e),
        }
    }
    let mut pub_hdrs = inputs.effective_header_dirs.clone();
    if let Some(ref gh) = s1.generated_header_dir
        && !pub_hdrs.contains(gh)
    {
        pub_hdrs.push(gh.clone());
    }
    let _ig = env.shared.interfaces.lock().unwrap();
    env.shared.pbx_swiftmods.lock().unwrap().insert(
        pt.id.clone(),
        PbxCompileInterface {
            module_name: pt.module_name.clone(),
            swiftmodule_dir: s1.swiftmodule_dir,
            swiftmodule_abi_digest: s1.swiftmodule_abi_digest,
            swiftmodule_abi_pruned: s1.swiftmodule_abi_pruned,
            recompiled_this_build: s1.recompiled_this_build,
            compile_framework_dir: cf_dir.clone(),
            modulemap_path: mm_path.clone(),
            public_header_dirs: pub_hdrs,
        },
    );
    env.shared.iface_cv.notify_all();
    Ok(Some((st_opt, cf_dir, mm_path)))
}

fn compile_overlap_c_family_sources(
    env: &OverlapTargetEnv<'_>,
    actool_ctx: &DirectBuildCtx<'_>,
    inputs: &OverlapCompileInputs,
    c_family: &[&PbxSourceFile],
    c_gen_hdr: Option<&Path>,
    c_cf_dir: Option<&Path>,
    c_own_fw_mod: Option<&str>,
) -> Result<Vec<PathBuf>> {
    let spec = env.shared.spec;
    let pbx_c_ctx = actool_ctx
        .with_cache_dir(env.shared.ctx.cache_dir)
        .with_global_cache_dir(None);
    compile_pbx_c_family_sources(
        &PbxCFamilyCompileSpec {
            target: env.pt,
            c_family,
            triple: &env.target_triple,
            is_debug: spec.is_debug,
            is_appex: env.is_appex,
            emit_debug_info: inputs.emit_debug_info,
            source_root: spec.source_root,
            work_root: spec.work_root,
            generated_hdr_dir: c_gen_hdr,
            effective_header_dirs: &inputs.effective_header_dirs,
            own_framework_export_dir: c_cf_dir,
            dep_framework_dirs: &inputs.dep_framework_dirs,
            dep_modulemaps: &inputs.dep_modulemaps,
            own_framework_module_name: c_own_fw_mod,
            resolved_xcframeworks: &inputs.resolved_xcframeworks,
            extra_c_defs: &inputs.c_flags.extra_c_defs,
            extra_cflags: &inputs.c_flags.extra_cflags,
            extra_cxxflags: &inputs.c_flags.extra_cxxflags,
            extra_pre_flags: &[],
            validate_per_file_compiler_flags: false,
            validate_per_file_flag_policy: true,
            permit_mode: if env.is_app_main {
                CCompilePermitMode::BudgetTier1
            } else {
                CCompilePermitMode::BudgetCSlot
            },
        },
        &pbx_c_ctx,
    )
}

fn compile_overlap_swift_and_c(
    env: &OverlapTargetEnv<'_>,
    actool_ctx: &DirectBuildCtx<'_>,
    step_a: &mut OverlapStepAOut,
    inputs: &OverlapCompileInputs,
) -> Result<PrecompiledPbxTarget> {
    let shared = env.shared;
    let spec = shared.spec;
    let pt = env.pt;
    let tc = shared.ctx.tc;
    let underlying_fw_dir = inputs
        .staged_underlying
        .as_ref()
        .filter(|s| s.has_modulemap)
        .map(|s| s.fw_parent_dir.as_path());

    let buckets_before_app = env
        .is_app_main
        .then(|| module_cache_bucket_names(shared.ctx.shared_module_cache));
    let t_compile = Instant::now();
    let mut object_files: Vec<PathBuf> = Vec::new();
    let mut const_values_files: Vec<PathBuf> = Vec::new();
    let mut swift_source_files: Vec<PathBuf> = Vec::new();
    let mut swift_compile_cwd: Option<PathBuf> = None;
    let mut swiftmodule_dir: Option<PathBuf> = None;
    let mut swiftmodule_abi_digest: Option<[u8; 32]> = None;
    let mut swiftmodule_abi_pruned = false;
    let mut swift_recompiled_this_build = false;
    let mut generated_header_dir: Option<PathBuf> = None;
    let mut compile_framework_dir: Option<PathBuf> = None;
    let mut modulemap_path: Option<PathBuf> = None;
    let mut staged_export: Option<StagedFrameworkStage> = None;
    let mut swift_base_flags: Option<Vec<String>> = None;
    let mut swift_inc_dir: Option<PathBuf> = None;
    let mut swift_dep_search_args: Vec<String> = Vec::new();
    let mut swift_header_and_bridge_args: Vec<String> = Vec::new();

    let pbx_iface_published = Arc::new(AtomicBool::new(false));
    let stage1_export_slot: Mutex<Option<Stage1ExportPack>> = Mutex::new(None);
    let mut c_family: Vec<&PbxSourceFile> = pt
        .sources
        .iter()
        .filter(|s| s.language != SourceLanguage::Swift)
        .collect();
    c_family.extend(step_a.extra_generated_objc.iter());

    let swift_files: Vec<&PbxSourceFile> = pt
        .sources
        .iter()
        .filter(|s| s.language == SourceLanguage::Swift)
        .collect();
    if !swift_files.is_empty() || !step_a.extra_generated_swift.is_empty() {
        apply_pbx_resource_hot_routing(
            ResourceHotGateInputs {
                is_debug: spec.is_debug,
                explicit_hot_ready: spec.tuning.explicit_hot_ready,
                generate_dsyms: spec.generate_dsyms,
                is_appex: env.is_appex,
                is_test_bundle: is_pbx_test_product_type(&pt.product_type),
                is_external_pkg: false,
                disabled_by_env: resource_hot_disabled_from_process_env(),
                swift_at_least_6_2: swift_version_at_least(&tc.swift_version, 6, 2),
                platform: tc.platform,
            },
            &env.target_min_os,
            &env.script_bundle_id,
            shared.ctx.cache_dir,
            &swift_files,
            &mut step_a.extra_generated_swift,
        )?;
    }
    let has_swift_work = !swift_files.is_empty() || !step_a.extra_generated_swift.is_empty();
    let overlap_c_with_swift = has_swift_work && !c_family.is_empty();

    type CStage1Gate = (Option<PathBuf>, Option<PathBuf>, Option<String>);
    let initial_c_gate = if overlap_c_with_swift && !env.is_lib && inputs.objc_header_name.is_none()
    {
        Some(Some((None, None, None)))
    } else {
        None
    };
    let c_gate: (Mutex<Option<Option<CStage1Gate>>>, Condvar) =
        (Mutex::new(initial_c_gate), Condvar::new());
    let signal_c_gate = |payload: Option<CStage1Gate>| {
        let mut g = c_gate.0.lock().unwrap();
        if g.is_none() {
            *g = Some(payload);
            c_gate.1.notify_all();
        }
    };

    let run_c_family_with_stage1 = |c_gen_hdr: Option<PathBuf>,
                                    c_cf_dir: Option<PathBuf>,
                                    c_own_fw_mod: Option<String>|
     -> Result<Vec<PathBuf>> {
        compile_overlap_c_family_sources(
            env,
            actool_ctx,
            inputs,
            &c_family,
            c_gen_hdr.as_deref(),
            c_cf_dir.as_deref(),
            c_own_fw_mod.as_deref(),
        )
    };

    let c_objs_overlapped: Result<Vec<PathBuf>> = std::thread::scope(|c_scope| {
        let c_handle = overlap_c_with_swift.then(|| {
            c_scope.spawn(|| -> Result<Vec<PathBuf>> {
                let ready_payload = {
                    let mut g = c_gate.0.lock().unwrap();
                    loop {
                        if let Some(val) = g.take() {
                            break val;
                        }
                        g = c_gate.1.wait(g).unwrap();
                    }
                };
                let Some((c_gen_hdr, c_cf_dir, c_own_fw_mod)) = ready_payload else {
                    return Ok(Vec::new());
                };
                run_c_family_with_stage1(c_gen_hdr, c_cf_dir, c_own_fw_mod)
            })
        });

        let swift_phase_res: Result<()> = (|| -> Result<()> {
            if has_swift_work {
                let btier = if env.is_app_main { 0usize } else { 1usize };
                let max_j = effective_jobs();
                let need_s1_cb = env.is_lib || overlap_c_with_swift;
                let swift_out = compile_swift_target_direct_with_callback(
                    &SwiftTargetCompileSpec {
                        target: pt,
                        swift_files: &swift_files,
                        extra_generated_swift: &step_a.extra_generated_swift,
                        source_root: spec.source_root,
                        target_work_dir: &env.target_work_dir,
                        triple: &env.target_triple,
                        is_debug: spec.is_debug,
                        is_appex: env.is_appex,
                        emit_debug_info: inputs.emit_debug_info,
                        emit_module: env.is_lib,
                        objc_header_name: inputs.objc_header_name.as_deref(),
                        effective_header_dirs: &inputs.effective_header_dirs,
                        dep_swiftmodules: &inputs.dep_swiftmodules,
                        dep_modulemaps: &inputs.dep_modulemaps,
                        dep_framework_dirs: &inputs.dep_framework_dirs,
                        underlying_framework_dir: underlying_fw_dir,
                        resolved_xcframeworks: &inputs.resolved_xcframeworks,
                        host_plugin_flags: spec.host_plugin_flags,
                        target_macro_plugins: &inputs.target_macro_plugins,
                        extra_c_defs: &inputs.c_flags.extra_c_defs,
                        jobs_override: Some(max_j),
                        budget_tier: btier,
                        has_recompiled_abi_pruned_dep: inputs.has_recompiled_abi_pruned_dep,
                    },
                    actool_ctx,
                    need_s1_cb.then_some(|s1: SwiftStage1Interface| {
                        let gen_hdr_for_c = s1.generated_header_dir.clone();
                        if let Ok(Some(pack)) = stage_and_publish_pbx_interface(
                            env,
                            inputs,
                            s1,
                            &pbx_iface_published,
                            true,
                        ) {
                            *stage1_export_slot.lock().unwrap() = Some(pack);
                        }
                        if overlap_c_with_swift {
                            let (cf_for_c, own_mod_for_c) = {
                                let g = stage1_export_slot.lock().unwrap();
                                if let Some((ref st_opt, ref cf_dir, _)) = *g {
                                    let own_m = st_opt
                                        .as_ref()
                                        .filter(|s| s.has_modulemap)
                                        .map(|_| pt.module_name.clone());
                                    (cf_dir.clone(), own_m)
                                } else {
                                    (None, None)
                                }
                            };
                            signal_c_gate(Some((gen_hdr_for_c, cf_for_c, own_mod_for_c)));
                        }
                    }),
                )?;
                object_files.extend(swift_out.object_files);
                const_values_files = swift_out.const_values_files;
                swift_source_files = swift_out.swift_source_files;
                swift_compile_cwd = Some(swift_out.compile_cwd);
                swiftmodule_dir = swift_out.swiftmodule_dir;
                swiftmodule_abi_digest = swift_out.swiftmodule_abi_digest;
                swiftmodule_abi_pruned = swift_out.swiftmodule_abi_pruned;
                swift_recompiled_this_build = swift_out.recompiled_this_build;
                generated_header_dir = swift_out.generated_header_dir;
                swift_base_flags = Some(swift_out.base_flags);
                swift_inc_dir = Some(swift_out.inc_dir);
                swift_dep_search_args = swift_out.dep_search_args;
                swift_header_and_bridge_args = swift_out.header_and_bridge_args;
            }

            if let Some((st_opt, cf_dir, mm_path)) = stage1_export_slot.lock().unwrap().take() {
                staged_export = st_opt;
                compile_framework_dir = cf_dir;
                modulemap_path = mm_path;
            } else if let Some((st_opt, cf_dir, mm_path)) = stage_and_publish_pbx_interface(
                env,
                inputs,
                SwiftStage1Interface {
                    swiftmodule_dir: swiftmodule_dir.clone(),
                    swiftmodule_abi_digest,
                    swiftmodule_abi_pruned,
                    recompiled_this_build: swift_recompiled_this_build,
                    generated_header_dir: generated_header_dir.clone(),
                },
                &pbx_iface_published,
                false,
            )? {
                staged_export = st_opt;
                compile_framework_dir = cf_dir;
                modulemap_path = mm_path;
            }
            Ok(())
        })();

        if overlap_c_with_swift {
            if swift_phase_res.is_ok() {
                let own_m = staged_export
                    .as_ref()
                    .filter(|s| s.has_modulemap)
                    .map(|_| pt.module_name.clone());
                signal_c_gate(Some((
                    generated_header_dir.clone(),
                    compile_framework_dir.clone(),
                    own_m,
                )));
            } else {
                signal_c_gate(None);
            }
        }

        let c_res = if let Some(ch) = c_handle {
            ch.join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("ObjC/C compile thread panicked")))
        } else if !c_family.is_empty() && swift_phase_res.is_ok() {
            let own_m = staged_export
                .as_ref()
                .filter(|s| s.has_modulemap)
                .map(|_| pt.module_name.clone());
            run_c_family_with_stage1(
                generated_header_dir.clone(),
                compile_framework_dir.clone(),
                own_m,
            )
        } else {
            Ok(Vec::new())
        };
        swift_phase_res?;
        c_res
    });
    object_files.extend(c_objs_overlapped?);
    if !has_swift_work {
        shared.ctx.counters.record_target_completed(Some(&pt.name));
    }
    let compile_ms = t_compile.elapsed().as_millis() as u64;
    env.push_interval(inputs.compile_iv_start_us, PhaseBucket::Compile);
    let module_cache_buckets_built = buckets_before_app.map(|before| {
        module_cache_bucket_names(shared.ctx.shared_module_cache)
            .difference(&before)
            .count()
    });
    let compile_end_ms = shared.spm_phase_start.elapsed().as_secs_f64() * 1000.0;
    let compile_start_ms = (compile_end_ms - compile_ms as f64).max(0.0);
    let (post_script_span, _) = env.run_script_stage(PbxScriptStage::PostCompile, actool_ctx)?;
    record_overlap_trace_spans(
        env,
        step_a,
        inputs.wait_ms,
        compile_start_ms,
        compile_ms,
        !swift_recompiled_this_build && !swift_source_files.is_empty(),
        post_script_span,
    );

    Ok(PrecompiledPbxTarget {
        object_files,
        const_values_files,
        swift_source_files,
        swift_compile_cwd,
        swiftmodule_dir,
        swiftmodule_abi_digest,
        swiftmodule_abi_pruned,
        swift_recompiled_this_build,
        generated_hdr_dir: generated_header_dir,
        compile_framework_dir,
        modulemap_path,
        swift_base_flags,
        swift_inc_dir,
        swift_dep_search_args,
        swift_header_and_bridge_args,
        extra_generated_swift: std::mem::take(&mut step_a.extra_generated_swift),
        compile_ms,
        assets_ms: step_a.assets_ms,
        module_cache_buckets_built,
    })
}

fn record_overlap_trace_spans(
    env: &OverlapTargetEnv<'_>,
    step_a: &OverlapStepAOut,
    wait_ms: u64,
    compile_start_ms: f64,
    compile_ms: u64,
    is_cached_compile: bool,
    post_script_span: Option<(f64, u64)>,
) {
    let pt = env.pt;
    {
        let mut spans_g = env.shared.extra_trace_spans.lock().unwrap();
        if let Some((s_start, s_ms)) = step_a.pre_script_span {
            spans_g.push(make_direct_trace_span(
                format!("Script (pre-compile) {}", pt.module_name),
                "other",
                &pt.module_name,
                s_start,
                s_ms as f64,
                false,
            ));
        }
        if step_a.assets_ms > 0 {
            spans_g.push(make_direct_trace_span(
                format!("Compile assets {}", pt.module_name),
                "resource",
                &pt.module_name,
                step_a.assets_start_ms,
                step_a.assets_ms as f64,
                false,
            ));
        }
        if compile_ms > 0 || is_cached_compile {
            let name = if is_cached_compile {
                format!("Cached {}", pt.module_name)
            } else {
                format!("Compile {}", pt.module_name)
            };
            spans_g.push(make_direct_trace_span(
                name,
                "compile-swift",
                &pt.module_name,
                compile_start_ms,
                (compile_ms as f64).max(0.1),
                is_cached_compile,
            ));
        }
        if let Some((s_start, s_ms)) = post_script_span {
            spans_g.push(make_direct_trace_span(
                format!("Script (post-compile) {}", pt.module_name),
                "other",
                &pt.module_name,
                s_start,
                s_ms as f64,
                false,
            ));
        }
    }
    if direct_profile_enabled() {
        eprintln!(
            "[direct-profile] xcode_overlapped target={} wait_iface={}ms assets={}ms compile={}ms end={}ms",
            pt.module_name,
            wait_ms,
            step_a.assets_ms,
            compile_ms,
            env.shared.spm_phase_start.elapsed().as_millis()
        );
    }
}

pub(super) fn compile_overlapped_pbx_target(
    shared: &OverlappedPbxShared<'_>,
    pt: &ResolvedPbxTarget,
) -> Result<PrecompiledPbxTarget> {
    let spec = shared.spec;
    let ctx = shared.ctx;
    let tc = ctx.tc;
    let is_app_main = pt.id == spec.app_target_id;
    let is_appex = !is_app_main && pt.is_app_extension();
    let is_lib = !is_app_main && !is_appex;

    let target_min_os = resolve_target_min_os(pt, tc, spec.repo_min_dt)?;
    let target_triple = tc
        .sdk_target()
        .target_triple(&spec.tuning.arch, &target_min_os);
    let target_tc_domain = compute_object_cache_toolchain_digest(
        &tc.swift_version,
        &tc.clang_version,
        &tc.sdk_version,
        &tc.sdk_build_version,
        &target_triple,
    );
    let target_work_dir = spec
        .work_root
        .join("targets")
        .join(tc.platform.products_dir_name(spec.configuration))
        .join(&pt.module_name);
    fs::create_dir_all(&target_work_dir)?;

    let products_dir = spec
        .work_root
        .join("Products")
        .join(tc.platform.products_dir_name(spec.configuration));
    let script_bundle_rel = if is_app_main {
        format!("{}.app", pt.product_name)
    } else if is_appex {
        format!("{}.appex", pt.product_name)
    } else if pt.product_type == "com.apple.product-type.framework" {
        format!("{}.framework", pt.product_name)
    } else {
        String::new()
    };
    let script_bundle_dir = if is_app_main {
        products_dir.join(&script_bundle_rel)
    } else if script_bundle_rel.is_empty() {
        target_work_dir.clone()
    } else {
        target_work_dir.join(&script_bundle_rel)
    };
    let env = OverlapTargetEnv {
        shared,
        pt,
        is_app_main,
        is_appex,
        is_lib,
        target_min_os,
        target_triple,
        target_work_dir,
        products_dir,
        script_bundle_rel,
        script_bundle_dir,
        script_bundle_id: pt.bundle_id.trim().to_string(),
    };
    let pbx_actool_ctx = DirectBuildCtx {
        tc,
        tc_domain: Some(&target_tc_domain),
        cache_dir: ctx.global_cache_dir.unwrap_or(ctx.cache_dir),
        global_cache_dir: ctx.global_cache_dir,
        shared_module_cache: ctx.shared_module_cache,
        session_file: ctx.session_file,
        sandbox: ctx.sandbox,
        flag_policy: ctx.flag_policy,
        stat_cache: ctx.stat_cache,
        hdr_dir_cache: ctx.hdr_dir_cache,
        budget: Some(shared.budget),
        pcm_gate: ctx.pcm_gate,
        counters: ctx.counters,
        cocoapods_state_digest: ctx.cocoapods_state_digest,
        source_packages_dirs: ctx.source_packages_dirs,
        index_store_path: ctx.index_store_path,
        mat_dir: ctx.mat_dir,
    };

    let mut step_a = run_overlap_step_a(&env, &pbx_actool_ctx)?;
    let inputs = wait_and_assemble_overlap_inputs(&env, &step_a)?;
    compile_overlap_swift_and_c(&env, &pbx_actool_ctx, &mut step_a, &inputs)
}
