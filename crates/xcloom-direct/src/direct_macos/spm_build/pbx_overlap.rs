//! Overlapped Xcode target precompilation inside the unified SwiftPM Phase-2 DAG.
//!
//! Runs PreCompile scripts, `actool`/`xcstrings`/`momc` codegen, and bundle-resource CAS
//! pre-warming at t=0, waits only on upstream Stage-1 interfaces, and compiles Swift and
//! C/ObjC sources concurrently with tail SwiftPM codegen.

use super::*;
use crate::pbxproj_build::{split_shell_words, validate_compiler_flags};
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
    pub(super) phase2_intervals: &'a Mutex<Vec<super::super::phase_timing::WallInterval>>,
    pub(super) phase2_origin: Instant,
    pub(super) spm_phase_start: Instant,
}

pub(super) fn compile_overlapped_pbx_target(
    shared: &OverlappedPbxShared<'_>,
    pt: &ResolvedPbxTarget,
) -> Result<PrecompiledPbxTarget> {
    let SpmGraphCompileSpec {
        pbx_targets,
        app_target_id,
        project_path,
        source_root,
        work_root,
        repo_min_dt,
        is_debug,
        tuning,
        trusted_scripts,
        configuration,
        generate_dsyms,
        script_env,
        host_plugin_flags,
        ..
    } = *shared.spec;
    let ctx = shared.ctx;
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
    let graph_ref = shared.graph;
    let needed_ref = shared.needed;
    let interfaces_ref = shared.interfaces;
    let iface_cv_ref = shared.iface_cv;
    let pbx_smods_ref = shared.pbx_swiftmods;
    let failed_ref = shared.failed;
    let budget_ref = shared.budget;
    let non_appex_ids_ref = shared.pbx_non_appex_ids;
    let extra_spans_ref = shared.extra_trace_spans;
    let phase2_intervals_ref = shared.phase2_intervals;
    let phase2_origin = shared.phase2_origin;
    let spm_phase_start = shared.spm_phase_start;

    let is_app_main = pt.id == app_target_id;
    let is_appex = !is_app_main && pt.is_app_extension();
    let is_lib = !is_app_main && !is_appex;

    let target_min_os = resolve_target_min_os(pt, tc, repo_min_dt)?;
    let target_triple = tc.sdk_target().target_triple(&tuning.arch, &target_min_os);
    let target_tc_domain = compute_object_cache_toolchain_digest(
        &tc.swift_version,
        &tc.clang_version,
        &tc.sdk_version,
        &tc.sdk_build_version,
        &target_triple,
    );
    let target_work_dir = work_root
        .join("targets")
        .join(tc.platform.products_dir_name(configuration))
        .join(&pt.module_name);
    fs::create_dir_all(&target_work_dir)?;

    // Step A (t=0, zero SPM wait!): run PreCompile shell scripts (when trusted),
    // `actool`, and Core Data `momc --action generate` immediately in parallel with SPM!
    let mut extra_generated_swift: Vec<PathBuf> = Vec::new();
    let mut extra_generated_objc: Vec<PbxSourceFile> = Vec::new();
    let mut extra_generated_hdr_dirs: Vec<PathBuf> = Vec::new();
    let products_dir = work_root
        .join("Products")
        .join(tc.platform.products_dir_name(configuration));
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
    let script_bundle_id = pt.bundle_id.trim().to_string();
    let pbx_actool_ctx = DirectBuildCtx {
        tc,
        tc_domain: Some(&target_tc_domain),
        cache_dir: global_cache_dir.unwrap_or(cache_dir),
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
    let assets_start_ms = spm_phase_start.elapsed().as_secs_f64() * 1000.0;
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
    let has_pre_scripts = trusted_scripts
        && pt
            .shell_script_phases
            .iter()
            .any(|p| p.stage == crate::pbxproj_build::PbxScriptStage::PreCompile);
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
            let h_pre = step_a.spawn(|| -> Result<PreScriptOut> {
                if !has_pre_scripts {
                    return Ok((None, Vec::new()));
                }
                let iv_start_us = phase2_origin.elapsed().as_micros() as u64;
                fs::create_dir_all(&products_dir)?;
                fs::create_dir_all(&script_bundle_dir)?;
                let s_start_ms = spm_phase_start.elapsed().as_secs_f64() * 1000.0;
                let t_sc = Instant::now();
                let pre_out = run_trusted_shell_script_phases(
                    &pt.shell_script_phases,
                    crate::pbxproj_build::PbxScriptStage::PreCompile,
                    &ScriptPhaseEnv {
                        target: pt,
                        source_root,
                        project_path,
                        target_work_dir: &target_work_dir,
                        products_dir: &products_dir,
                        bundle_dir: &script_bundle_dir,
                        bundle_rel_name: &script_bundle_rel,
                        bundle_id: &script_bundle_id,
                        configuration,
                        is_archive: generate_dsyms,
                        tc,
                        script_env,
                    },
                    &pbx_actool_ctx,
                )?;
                let iv_end_us = phase2_origin.elapsed().as_micros() as u64;
                if iv_end_us > iv_start_us {
                    phase2_intervals_ref.lock().unwrap().push(
                        super::super::phase_timing::WallInterval {
                            start_us: iv_start_us,
                            end_us: iv_end_us,
                            bucket: super::super::phase_timing::PhaseBucket::Scripts,
                        },
                    );
                }
                let s_ms = t_sc.elapsed().as_millis() as u64;
                let span = (pre_out.any_executed && s_ms > 5).then_some((s_start_ms, s_ms));
                Ok((span, pre_out.output_swift_files))
            });

            let h_res_prewarm = step_a.spawn(|| -> u64 {
                if !has_bundle_res_prewarm {
                    return 0;
                }
                let iv_start_us = phase2_origin.elapsed().as_micros() as u64;
                let t_pw = Instant::now();
                let res_ctx = if is_lib {
                    pbx_actool_ctx.with_cache_dir(cache_dir)
                } else {
                    pbx_actool_ctx
                };
                if !pt.interface_builder_files.is_empty() {
                    let _ = compile_ibtool_to_cas(
                        &pt.interface_builder_files,
                        source_root,
                        &pt.module_name,
                        &target_min_os,
                        &device_families,
                        &res_ctx,
                    );
                }
                if !pt.core_data_models.is_empty() {
                    let _ = compile_momc_to_cas(
                        &pt.core_data_models,
                        source_root,
                        &pt.module_name,
                        &target_min_os,
                        &res_ctx,
                    );
                }
                if !xcstrings_paths.is_empty() {
                    xcstrings_paths.par_iter().for_each(|xs| {
                        let _ = compile_xcstrings_to_cas_entry(xs, source_root, &res_ctx);
                    });
                }
                let iv_end_us = phase2_origin.elapsed().as_micros() as u64;
                if iv_end_us > iv_start_us {
                    phase2_intervals_ref.lock().unwrap().push(
                        super::super::phase_timing::WallInterval {
                            start_us: iv_start_us,
                            end_us: iv_end_us,
                            bucket: super::super::phase_timing::PhaseBucket::Assets,
                        },
                    );
                }
                t_pw.elapsed().as_millis() as u64
            });

            let mut gen_sw = Vec::new();
            let mut gen_ob = Vec::new();
            let mut gen_hd = Vec::new();
            let mut a_ms = 0u64;
            let has_actool_work = !catalogs.is_empty()
                || (target_generates_string_catalog_symbols(pt) && !xcstrings_paths.is_empty())
                || !pt.core_data_models.is_empty();
            let act_iv_start_us =
                has_actool_work.then(|| phase2_origin.elapsed().as_micros() as u64);
            let act_r = (|| -> Result<()> {
                if !catalogs.is_empty() {
                    let t_assets = Instant::now();
                    let app_icon = resolve_target_app_icon_name(pt, &catalogs);
                    let accent = pt
                        .build_settings
                        .get("ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty());
                    let widget_bg = pt
                        .build_settings
                        .get("ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty());
                    let asset_optimization = resolve_asset_catalog_optimization(&pt.build_settings);
                    let act = compile_target_xcassets_actool_cached(
                        pt,
                        &ActoolRequest {
                            catalogs: &catalogs,
                            source_root,
                            dest_bundle_dir: None,
                            min_os: &target_min_os,
                            app_icon_name: app_icon.as_deref(),
                            accent_color_name: accent,
                            widget_bg_color_name: widget_bg,
                            device_families: &device_families,
                            dev_lang: &dev_lang,
                            generate_swift_asset_symbols: target_generates_swift_asset_symbols(pt),
                            generate_swift_asset_symbol_extensions:
                                target_generates_swift_asset_symbol_extensions(pt),
                            asset_optimization,
                        },
                        &pbx_actool_ctx,
                    )?;
                    if let Some(sym) = act.generated_symbols_swift {
                        gen_sw.push(sym);
                    }
                    a_ms = t_assets.elapsed().as_millis() as u64;
                }
                if target_generates_string_catalog_symbols(pt) && !xcstrings_paths.is_empty() {
                    let t_xs = Instant::now();
                    for sym in generate_xcstrings_swift_symbols_cached(
                        &xcstrings_paths,
                        source_root,
                        &pbx_actool_ctx,
                    )? {
                        if !gen_sw.contains(&sym) {
                            gen_sw.push(sym);
                        }
                    }
                    a_ms += t_xs.elapsed().as_millis() as u64;
                }
                if !pt.core_data_models.is_empty() {
                    let t_cd = Instant::now();
                    let sw_ver = target_effective_swift_version_for_codegen(pt);
                    let cd_gen = generate_momc_sources_cached(
                        &pt.core_data_models,
                        source_root,
                        &pt.module_name,
                        &target_min_os,
                        sw_ver.as_deref(),
                        &pbx_actool_ctx,
                    )?;
                    let objc_srcs = cd_gen.objc_pbx_sources();
                    for sf in cd_gen.swift_files {
                        if !gen_sw.contains(&sf) {
                            gen_sw.push(sf);
                        }
                    }
                    gen_hd.extend(cd_gen.objc_header_dirs);
                    gen_ob.extend(objc_srcs);
                    a_ms += t_cd.elapsed().as_millis() as u64;
                }
                Ok(())
            })();
            if let Some(iv_start_us) = act_iv_start_us {
                let iv_end_us = phase2_origin.elapsed().as_micros() as u64;
                if iv_end_us > iv_start_us {
                    phase2_intervals_ref.lock().unwrap().push(
                        super::super::phase_timing::WallInterval {
                            start_us: iv_start_us,
                            end_us: iv_end_us,
                            bucket: super::super::phase_timing::PhaseBucket::Assets,
                        },
                    );
                }
            }
            let pre_r = h_pre
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("PreCompile script panicked")));
            let pw_ms = h_res_prewarm.join().unwrap_or(0);
            (pre_r, act_r.map(|()| (gen_sw, gen_ob, gen_hd, a_ms)), pw_ms)
        });
    let (pre_script_span, pre_swifts) = pre_res?;
    for gen_sf in pre_swifts {
        if !pt.sources.iter().any(|s| s.path == gen_sf) && !extra_generated_swift.contains(&gen_sf)
        {
            extra_generated_swift.push(gen_sf);
        }
    }
    let (act_sw, act_ob, act_hd, act_ms) = act_res?;
    for sf in act_sw {
        if !extra_generated_swift.contains(&sf) {
            extra_generated_swift.push(sf);
        }
    }
    extra_generated_objc.extend(act_ob);
    extra_generated_hdr_dirs.extend(act_hd);
    let assets_ms = act_ms.max(prewarm_res_ms);

    // Collect transitive non-appex Xcode dependency target IDs (mirroring
    // `collect_target_compile_inputs` in `non_app.rs`) so frameworks, static libs,
    // extensions, and the main app see transitive SwiftPM products, headers,
    // `.swiftmodule`s, modulemaps, and framework search dirs.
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
            if let Some(dep_pt) = pbx_targets.iter().find(|x| x.id == did) {
                if dep_pt.is_app_extension()
                    || dep_pt.product_type == "com.apple.product-type.application"
                {
                    continue;
                }
                if non_appex_ids_ref.contains(did) {
                    req_xcode_lib_deps.push(did);
                }
                for next_id in &dep_pt.dependency_target_ids {
                    x_stack.push(next_id.as_str());
                }
            }
        }
    }

    // Compute transitive SPM target keys needed by this target AND its transitive
    // non-appex Xcode dependencies.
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
        if let Some(dep_pt) = pbx_targets.iter().find(|x| x.id == *did) {
            for req in &dep_pt.swift_package_products {
                if !all_spm_prods.contains(&req) {
                    all_spm_prods.push(req);
                }
            }
        }
    }
    for req in all_spm_prods {
        let pkg_hint = req
            .package_identity
            .as_deref()
            .or_else(|| {
                req.package_dir
                    .as_ref()
                    .and_then(|d| d.file_name())
                    .and_then(|s| s.to_str())
            })
            .or(req.remote_url.as_deref())
            .map(normalize_spm_identity);
        if let Some(tkeys) =
            graph_ref.resolve_product_targets(&req.product_name, pkg_hint.as_deref())
        {
            for tk in tkeys {
                visit_spm_req(
                    tk,
                    graph_ref,
                    needed_ref,
                    &mut req_spm_seen,
                    &mut req_spm_order,
                );
            }
        }
    }
    for tk in super::plan::discover_shared_spm_import_keys_for_xcode_target(
        &pt.sources,
        source_root,
        graph_ref,
        needed_ref,
        &req_spm_seen,
        tc.platform,
    ) {
        visit_spm_req(
            &tk,
            graph_ref,
            needed_ref,
            &mut req_spm_seen,
            &mut req_spm_order,
        );
    }

    // Step B: wait ONLY on upstream SPM `SpmInterfaceInfo` + non-appex Xcode
    // Stage-1 interfaces (published immediately after `-emit-module`, BEFORE
    // upstream Stage-2 `.o` codegen or linking!).
    let t_wait = Instant::now();
    let (spm_ifaces, xcode_dep_ifaces): (Vec<SpmInterfaceInfo>, Vec<PbxCompileInterface>) = {
        let mut guard = interfaces_ref.lock().unwrap();
        loop {
            if failed_ref.load(Ordering::Acquire) {
                return Err(anyhow::anyhow!("upstream build failed"));
            }
            let spm_ok = req_spm_order.iter().all(|k| guard.contains_key(k));
            let x_ok = if req_xcode_lib_deps.is_empty() {
                true
            } else {
                let xg = pbx_smods_ref.lock().unwrap();
                req_xcode_lib_deps.iter().all(|did| xg.contains_key(*did))
            };
            if spm_ok && x_ok {
                let ifaces: Vec<SpmInterfaceInfo> = req_spm_order
                    .iter()
                    .filter_map(|k| guard.get(k).cloned())
                    .collect();
                let mut xs = Vec::new();
                if !req_xcode_lib_deps.is_empty() {
                    let xg = pbx_smods_ref.lock().unwrap();
                    for did in &req_xcode_lib_deps {
                        if let Some(xi) = xg.get(*did) {
                            xs.push(xi.clone());
                        }
                    }
                }
                break (ifaces, xs);
            }
            guard = iface_cv_ref.wait(guard).unwrap();
        }
    };
    let wait_ms = t_wait.elapsed().as_millis() as u64;
    let compile_iv_start_us = phase2_origin.elapsed().as_micros() as u64;

    let mut resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice> = Vec::new();
    for xcf_path in &pt.xcframeworks {
        resolved_xcframeworks.push(resolve_xcframework_slice_for_target(
            xcf_path,
            tc.sdk_target(),
            &tuning.arch,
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
                source_root,
                ctx.source_packages_dirs,
            )
        })
        .collect();
    for hd in &extra_generated_hdr_dirs {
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
        if let Some(ref mm) = si.modulemap_path
            && !dep_modulemaps.contains(mm)
        {
            dep_modulemaps.push(mm.clone());
        }
    }

    if let Some(own_proj_hdr_dir) =
        stage_own_project_headers(pt, &target_work_dir, &extra_generated_hdr_dirs)?
        && !effective_header_dirs.contains(&own_proj_hdr_dir)
    {
        effective_header_dirs.insert(0, own_proj_hdr_dir);
    }

    let extra_c_defs: Vec<String> = pt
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
    let extra_cflags: Vec<String> = pt
        .build_settings
        .get("OTHER_CFLAGS")
        .map(|s| split_shell_words(s))
        .unwrap_or_default()
        .into_iter()
        .filter(|t| !t.is_empty() && t != "$(inherited)")
        .collect();
    validate_compiler_flags(&extra_cflags)?;
    validate_direct_flags_with_policy(
        &extra_cflags,
        crate::flag_policy::FlagDialect::Clang,
        source_root,
        ctx.flag_policy,
        "OTHER_CFLAGS",
    )?;
    let extra_cxxflags: Vec<String> = pt
        .build_settings
        .get("OTHER_CPLUSPLUSFLAGS")
        .map(|s| split_shell_words(s))
        .unwrap_or_default()
        .into_iter()
        .filter(|t| !t.is_empty() && t != "$(inherited)")
        .collect();
    validate_compiler_flags(&extra_cxxflags)?;
    validate_direct_flags_with_policy(
        &extra_cxxflags,
        crate::flag_policy::FlagDialect::Clang,
        source_root,
        ctx.flag_policy,
        "OTHER_CPLUSPLUSFLAGS",
    )?;

    let (emit_debug_info, _want_dsym) = crate::pbxproj_build::debug_info_mode(pt, is_debug);
    let objc_header_name =
        resolve_swift_objc_header_name(pt, pt.product_type == "com.apple.product-type.framework")?;
    let needs_fw_staging = target_needs_framework_module_staging(pt);
    let staged_underlying = if needs_fw_staging {
        Some(stage_framework_underlying(pt, &target_work_dir)?)
    } else {
        None
    };
    let underlying_fw_dir = staged_underlying
        .as_ref()
        .filter(|s| s.has_modulemap)
        .map(|s| s.fw_parent_dir.as_path());

    // Step C: Compile Swift + C/ObjC `.o` files overlapped with SPM & sibling targets!
    let buckets_before_app = is_app_main.then(|| module_cache_bucket_names(shared_module_cache));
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

    type Stage1ExportPack = (
        Option<StagedFrameworkStage>,
        Option<PathBuf>,
        Option<PathBuf>,
    );
    let pbx_iface_published = Arc::new(AtomicBool::new(false));
    let stage_and_publish_pbx_iface =
        |s1: SwiftStage1Interface, export_slot: &Mutex<Option<Stage1ExportPack>>| {
            if !is_lib || pbx_iface_published.swap(true, Ordering::AcqRel) {
                return;
            }
            let mut cf_dir: Option<PathBuf> = None;
            let mut mm_path: Option<PathBuf> = None;
            let mut st_opt: Option<StagedFrameworkStage> = None;
            if needs_fw_staging {
                if let Ok(st) = stage_framework_export(
                    pt,
                    &target_work_dir,
                    s1.generated_header_dir.as_deref(),
                    objc_header_name.as_deref(),
                ) {
                    cf_dir = Some(st.fw_parent_dir.clone());
                    st_opt = Some(st);
                }
            } else if target_needs_static_module_staging(pt)
                && let Ok(mm) = stage_static_library_module(
                    pt,
                    &target_work_dir,
                    s1.generated_header_dir.as_deref(),
                    objc_header_name.as_deref(),
                )
            {
                mm_path = mm;
            }
            let mut pub_hdrs = effective_header_dirs.clone();
            if let Some(ref gh) = s1.generated_header_dir
                && !pub_hdrs.contains(gh)
            {
                pub_hdrs.push(gh.clone());
            }
            *export_slot.lock().unwrap() = Some((st_opt, cf_dir.clone(), mm_path.clone()));
            let _ig = interfaces_ref.lock().unwrap();
            pbx_smods_ref.lock().unwrap().insert(
                pt.id.clone(),
                PbxCompileInterface {
                    module_name: pt.module_name.clone(),
                    swiftmodule_dir: s1.swiftmodule_dir,
                    swiftmodule_abi_digest: s1.swiftmodule_abi_digest,
                    swiftmodule_abi_pruned: s1.swiftmodule_abi_pruned,
                    recompiled_this_build: s1.recompiled_this_build,
                    compile_framework_dir: cf_dir,
                    modulemap_path: mm_path,
                    public_header_dirs: pub_hdrs,
                },
            );
            iface_cv_ref.notify_all();
        };

    let stage1_export_slot: Mutex<Option<Stage1ExportPack>> = Mutex::new(None);
    let mut c_family: Vec<&PbxSourceFile> = pt
        .sources
        .iter()
        .filter(|s| s.language != SourceLanguage::Swift)
        .collect();
    c_family.extend(extra_generated_objc.iter());

    let swift_files: Vec<&PbxSourceFile> = pt
        .sources
        .iter()
        .filter(|s| s.language == SourceLanguage::Swift)
        .collect();
    if !swift_files.is_empty() || !extra_generated_swift.is_empty() {
        apply_pbx_resource_hot_routing(
            ResourceHotGateInputs {
                is_debug,
                explicit_hot_ready: tuning.explicit_hot_ready,
                generate_dsyms,
                is_appex,
                is_test_bundle: is_pbx_test_product_type(&pt.product_type),
                is_external_pkg: false,
                disabled_by_env: resource_hot_disabled_from_process_env(),
                swift_at_least_6_2: swift_version_at_least(&tc.swift_version, 6, 2),
                platform: tc.platform,
            },
            &target_min_os,
            &script_bundle_id,
            cache_dir,
            &swift_files,
            &mut extra_generated_swift,
        )?;
    }
    let has_swift_work = !swift_files.is_empty() || !extra_generated_swift.is_empty();
    let overlap_c_with_swift = has_swift_work && !c_family.is_empty();

    // When a target has both Swift and ObjC/C/C++ sources (e.g. `SignalServiceKit`,
    // `WMF`, `Wikipedia`), start `c_family` on E-cores + spare P-cores the instant
    // Swift Stage 1 publishes `<Target>-Swift.h` (or immediately at t=0 if no
    // generated Swift header / framework export is needed) instead of waiting for
    // all of Swift Stage 2 to finish.
    type CStage1Gate = (Option<PathBuf>, Option<PathBuf>, Option<String>);
    let initial_c_gate = if overlap_c_with_swift && !is_lib && objc_header_name.is_none() {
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
        if c_family.is_empty() {
            return Ok(Vec::new());
        }
        let mut c_framework_dirs = Vec::new();
        if let Some(own_fw_export) = c_cf_dir {
            c_framework_dirs.push(own_fw_export);
        }
        for fw_dir in &dep_framework_dirs {
            if !c_framework_dirs.contains(fw_dir) {
                c_framework_dirs.push(fw_dir.clone());
            }
        }
        let hdr_fps = compute_c_target_hdr_fingerprints(
            &effective_header_dirs,
            c_gen_hdr.as_deref(),
            &c_framework_dirs,
            &dep_modulemaps,
            &resolved_xcframeworks,
            pt.prefix_header.as_deref(),
            source_root,
            hdr_dir_cache,
            stat_cache,
        )?;
        let mut xcf_clang_flags = Vec::new();
        for xcf in &resolved_xcframeworks {
            xcf_clang_flags.extend(xcf.compiler_flags_clang());
        }
        let pbx_c_ctx = pbx_actool_ctx
            .with_cache_dir(cache_dir)
            .with_global_cache_dir(None);
        let shared_c_norm = build_shared_c_dep_normalizer(source_root, Some(work_root), &pbx_c_ctx);
        c_family
            .par_iter()
            .map(|src| -> Result<PathBuf> {
                if !src.compiler_flags.is_empty() {
                    validate_direct_flags_with_policy(
                        &src.compiler_flags,
                        crate::flag_policy::FlagDialect::Clang,
                        source_root,
                        pbx_c_ctx.flag_policy,
                        "COMPILER_FLAGS",
                    )?;
                }
                let (flags, unhashed, hdr_fp) =
                    build_c_source_compile_args(&CSourceCompileArgsSpec {
                        target: pt,
                        src,
                        triple: &target_triple,
                        sdk_path: &tc.sdk_path,
                        developer_dir: Some(tc.developer_dir.as_path()),
                        is_debug,
                        is_appex,
                        emit_debug_info,
                        source_root,
                        shared_module_cache,
                        generated_hdr_dir: c_gen_hdr.as_deref(),
                        effective_header_dirs: &effective_header_dirs,
                        framework_dirs: &c_framework_dirs,
                        dep_modulemaps: &dep_modulemaps,
                        own_framework_module_name: c_own_fw_mod.as_deref(),
                        extra_c_defs: &extra_c_defs,
                        extra_cflags: &extra_cflags,
                        extra_cxxflags: &extra_cxxflags,
                        xcf_clang_flags: &xcf_clang_flags,
                        extra_pre_flags: &[],
                        hdr_fps: &hdr_fps,
                    });
                let _permit = if is_app_main {
                    budget_ref.acquire_tier(1, 1)
                } else {
                    budget_ref.acquire_c_slot()
                };
                compile_c_file_cached_direct_for_target(
                    &pt.name,
                    &CCompileSpec {
                        src: &src.path,
                        source_root,
                        work_root: Some(work_root),
                        flags: &flags,
                        unhashed_flags: &unhashed,
                        hdr_fingerprint: &hdr_fp,
                        use_global_cache: false,
                        normalizer: shared_c_norm.clone(),
                    },
                    &pbx_c_ctx,
                )
            })
            .collect::<Result<Vec<_>>>()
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
                let btier = if is_app_main { 0usize } else { 1usize };
                let max_j = effective_jobs();
                let need_s1_cb = is_lib || overlap_c_with_swift;
                let swift_out = compile_swift_target_direct_with_callback(
                    &SwiftTargetCompileSpec {
                        target: pt,
                        swift_files: &swift_files,
                        extra_generated_swift: &extra_generated_swift,
                        source_root,
                        target_work_dir: &target_work_dir,
                        triple: &target_triple,
                        is_debug,
                        is_appex,
                        emit_debug_info,
                        emit_module: is_lib,
                        objc_header_name: objc_header_name.as_deref(),
                        effective_header_dirs: &effective_header_dirs,
                        dep_swiftmodules: &dep_swiftmodules,
                        dep_modulemaps: &dep_modulemaps,
                        dep_framework_dirs: &dep_framework_dirs,
                        underlying_framework_dir: underlying_fw_dir,
                        resolved_xcframeworks: &resolved_xcframeworks,
                        host_plugin_flags,
                        target_macro_plugins: &target_macro_plugins,
                        extra_c_defs: &extra_c_defs,
                        jobs_override: Some(max_j),
                        budget_tier: btier,
                        has_recompiled_abi_pruned_dep,
                    },
                    &pbx_actool_ctx,
                    need_s1_cb.then_some(|s1: SwiftStage1Interface| {
                        let gen_hdr_for_c = s1.generated_header_dir.clone();
                        if is_lib {
                            stage_and_publish_pbx_iface(s1, &stage1_export_slot);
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
            } else if is_lib && !pbx_iface_published.swap(true, Ordering::AcqRel) {
                if needs_fw_staging {
                    let st = stage_framework_export(
                        pt,
                        &target_work_dir,
                        generated_header_dir.as_deref(),
                        objc_header_name.as_deref(),
                    )?;
                    compile_framework_dir = Some(st.fw_parent_dir.clone());
                    staged_export = Some(st);
                } else if target_needs_static_module_staging(pt) {
                    modulemap_path = stage_static_library_module(
                        pt,
                        &target_work_dir,
                        generated_header_dir.as_deref(),
                        objc_header_name.as_deref(),
                    )?;
                }
                let mut pub_hdrs = effective_header_dirs.clone();
                if let Some(ref gh) = generated_header_dir
                    && !pub_hdrs.contains(gh)
                {
                    pub_hdrs.push(gh.clone());
                }
                let _ig = interfaces_ref.lock().unwrap();
                pbx_smods_ref.lock().unwrap().insert(
                    pt.id.clone(),
                    PbxCompileInterface {
                        module_name: pt.module_name.clone(),
                        swiftmodule_dir: swiftmodule_dir.clone(),
                        swiftmodule_abi_digest,
                        swiftmodule_abi_pruned,
                        recompiled_this_build: swift_recompiled_this_build,
                        compile_framework_dir: compile_framework_dir.clone(),
                        modulemap_path: modulemap_path.clone(),
                        public_header_dirs: pub_hdrs,
                    },
                );
                iface_cv_ref.notify_all();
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
        counters.record_target_completed(Some(&pt.name));
    }
    let compile_ms = t_compile.elapsed().as_millis() as u64;
    let compile_iv_end_us = phase2_origin.elapsed().as_micros() as u64;
    if compile_iv_end_us > compile_iv_start_us {
        phase2_intervals_ref
            .lock()
            .unwrap()
            .push(super::super::phase_timing::WallInterval {
                start_us: compile_iv_start_us,
                end_us: compile_iv_end_us,
                bucket: super::super::phase_timing::PhaseBucket::Compile,
            });
    }
    let module_cache_buckets_built = buckets_before_app.map(|before| {
        module_cache_bucket_names(shared_module_cache)
            .difference(&before)
            .count()
    });
    let compile_end_ms = spm_phase_start.elapsed().as_secs_f64() * 1000.0;
    let compile_start_ms = (compile_end_ms - compile_ms as f64).max(0.0);
    let mut post_script_span: Option<(f64, u64)> = None;
    if trusted_scripts
        && pt
            .shell_script_phases
            .iter()
            .any(|p| p.stage == crate::pbxproj_build::PbxScriptStage::PostCompile)
    {
        let iv_start_us = phase2_origin.elapsed().as_micros() as u64;
        fs::create_dir_all(&products_dir)?;
        fs::create_dir_all(&script_bundle_dir)?;
        let s_start_ms = spm_phase_start.elapsed().as_secs_f64() * 1000.0;
        let t_sc = Instant::now();
        let post_out = run_trusted_shell_script_phases(
            &pt.shell_script_phases,
            crate::pbxproj_build::PbxScriptStage::PostCompile,
            &ScriptPhaseEnv {
                target: pt,
                source_root,
                project_path,
                target_work_dir: &target_work_dir,
                products_dir: &products_dir,
                bundle_dir: &script_bundle_dir,
                bundle_rel_name: &script_bundle_rel,
                bundle_id: &script_bundle_id,
                configuration,
                is_archive: generate_dsyms,
                tc,
                script_env,
            },
            &pbx_actool_ctx,
        )?;
        let iv_end_us = phase2_origin.elapsed().as_micros() as u64;
        if iv_end_us > iv_start_us {
            phase2_intervals_ref
                .lock()
                .unwrap()
                .push(super::super::phase_timing::WallInterval {
                    start_us: iv_start_us,
                    end_us: iv_end_us,
                    bucket: super::super::phase_timing::PhaseBucket::Scripts,
                });
        }
        let s_ms = t_sc.elapsed().as_millis() as u64;
        if post_out.any_executed && s_ms > 5 {
            post_script_span = Some((s_start_ms, s_ms));
        }
    }
    {
        let mut spans_g = extra_spans_ref.lock().unwrap();
        if let Some((s_start, s_ms)) = pre_script_span {
            spans_g.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Script (pre-compile) {}", pt.module_name),
                category: "other".to_string(),
                target: pt.module_name.clone(),
                file: None,
                start_ms: s_start,
                duration_ms: s_ms as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
        }
        if assets_ms > 0 {
            spans_g.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Compile assets {}", pt.module_name),
                category: "resource".to_string(),
                target: pt.module_name.clone(),
                file: None,
                start_ms: assets_start_ms,
                duration_ms: assets_ms as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
        }
        let is_cached_compile = !swift_recompiled_this_build && !swift_source_files.is_empty();
        if compile_ms > 0 || is_cached_compile {
            spans_g.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: if is_cached_compile {
                    format!("Cached {}", pt.module_name)
                } else {
                    format!("Compile {}", pt.module_name)
                },
                category: "compile-swift".to_string(),
                target: pt.module_name.clone(),
                file: None,
                start_ms: compile_start_ms,
                duration_ms: (compile_ms as f64).max(0.1),
                cached: is_cached_compile,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
        }
        if let Some((s_start, s_ms)) = post_script_span {
            spans_g.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Script (post-compile) {}", pt.module_name),
                category: "other".to_string(),
                target: pt.module_name.clone(),
                file: None,
                start_ms: s_start,
                duration_ms: s_ms as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
        }
    }
    if direct_profile_enabled() {
        eprintln!(
                            "[direct-profile] xcode_overlapped target={} wait_iface={}ms assets={}ms compile={}ms end={}ms",
                            pt.module_name,
                            wait_ms,
                            assets_ms,
                            compile_ms,
                            spm_phase_start.elapsed().as_millis()
                        );
    }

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
        extra_generated_swift,
        compile_ms,
        assets_ms,
        module_cache_buckets_built,
    })
}
