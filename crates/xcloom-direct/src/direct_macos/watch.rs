use super::*;
use crate::pbxproj_build::{
    build_resolved_app_info_plist_with_manifest, build_resolved_appex_info_plist_with_manifest,
    compute_object_cache_toolchain_digest, require_target_bundle_id, split_shell_words,
    substitute_build_variables, PbxProject, PbxScriptStage, PbxSourceFile, ResolvedPbxTarget,
    SourceLanguage,
};
use crate::spm_graph::{collect_and_reconcile_pbx_spm_seeds, load_full_spm_graph, FullSpmGraph};
use crate::spm_macros::{
    discover_host_swift_plugin_dirs, swiftc_host_plugin_args, CompiledHostMacroPlugin,
};
use crate::unsupported::is_supported_product_type;
use crate::xcframework::{
    resolve_xcframework_slice, stage_dynamic_xcframework_into_app,
    stage_xcframework_companion_bundles, ResolvedXcFrameworkSlice, XcFrameworkLinkage,
};
use anyhow::Result;
use plist::{Dictionary, Value as PlistValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_car::merge_partial_info_plist;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_sign::{write_entitlements_plist_file, ProvisioningProfileMeta, SigningMaterial};

use crate::direct_profile_enabled;

pub(super) struct BuiltWatchCompanion {
    pub(super) app_bundle_dir: PathBuf,
    pub(super) bundle_name: String,
    pub(super) bundle_digest: String,
    pub(super) pre_signed: bool,
    pub(super) entitlements_by_rel_path: BTreeMap<PathBuf, Dictionary>,
    pub(super) embedded_profile_bundle_ids: Vec<String>,
    pub(super) dsym_jobs: Vec<DsymJob>,
}

pub(super) struct WatchSliceExtOut {
    pub(super) unstripped_macho: PathBuf,
    pub(super) spm_deps: Vec<BuiltDirectSpmTarget>,
    pub(super) const_values_files: Vec<PathBuf>,
    pub(super) swift_source_files: Vec<PathBuf>,
    pub(super) compile_cwd: Option<PathBuf>,
}

pub(super) struct WatchSliceOutput {
    pub(super) arch: String,
    pub(super) app_unstripped_macho: PathBuf,
    pub(super) app_spm_deps: Vec<BuiltDirectSpmTarget>,
    pub(super) app_xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(super) app_const_values: Vec<PathBuf>,
    pub(super) app_swift_sources: Vec<PathBuf>,
    pub(super) app_compile_cwd: Option<PathBuf>,
    pub(super) ext_outputs: BTreeMap<String, WatchSliceExtOut>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_embedded_watchos_companion_direct(
    watch_app_target: &ResolvedPbxTarget,
    proj: &PbxProject,
    opts: &MacosDirectBuildOptions,
    signing_material: &SigningMaterial,
    candidate_profiles: &[ProvisioningProfileMeta],
    effective_team: &str,
    is_debug: bool,
    ctx: &DirectBuildCtx<'_>,
) -> Result<BuiltWatchCompanion> {
    let shared_module_cache = ctx.shared_module_cache;
    let stat_cache = ctx.stat_cache;
    let hdr_dir_cache = ctx.hdr_dir_cache;
    let counters = ctx.counters;
    let t_watch = Instant::now();
    let watch_tc = probe_macos_direct_toolchain_with_cache(
        ApplePlatform::WatchOs,
        opts.developer_dir.as_deref(),
        opts.global_cache_dir.as_deref().or(Some(&opts.cache_dir)),
    )?;
    let full_watch_order = proj.topological_build_order(&watch_app_target.id)?;
    let watch_order: Vec<&ResolvedPbxTarget> = full_watch_order
        .into_iter()
        .filter(|t| {
            t.id == watch_app_target.id || target_supports_platform(t, ApplePlatform::WatchOs)
        })
        .collect();
    let watch_min_os = resolve_target_min_os(watch_app_target, &watch_tc, None)?;

    let archs: Vec<String> = {
        let raw = watch_app_target
            .build_settings
            .get("ARCHS")
            .map(|v| substitute_build_variables(v, &watch_app_target.build_settings))
            .unwrap_or_default();
        let explicit: Vec<String> = split_shell_words(&raw)
            .into_iter()
            .filter(|a| matches!(a.as_str(), "arm64" | "arm64_32"))
            .collect();
        if explicit.is_empty() {
            vec!["arm64".to_string(), "arm64_32".to_string()]
        } else {
            explicit
        }
    };

    let host_plugin_dirs = discover_host_swift_plugin_dirs(
        Some(watch_tc.swiftc_bin.as_path()),
        Some(&watch_tc.sdk_path),
    );
    let host_plugin_flags = swiftc_host_plugin_args(&host_plugin_dirs);

    // Seed only SwiftPM packages reachable from the watchOS companion graph (reconciling stale
    // `XCSwiftPackageProductDependency` hints via the unified `spm_graph` helper).
    let has_watch_spm = watch_order
        .iter()
        .any(|t| !t.swift_package_products.is_empty());
    let watch_spm_graph = if has_watch_spm {
        let spm_seeds = collect_and_reconcile_pbx_spm_seeds(
            proj,
            &watch_order,
            &opts.cloned_source_packages_dirs,
        );
        if !opts.allow_untrusted_plugins {
            let confine = opts
                .workspace_confine_root
                .as_deref()
                .unwrap_or(&proj.source_root);
            for local_pkg in &spm_seeds.locals {
                crate::spm_macros::enforce_zero_trust_spm_tree(
                    local_pkg,
                    confine,
                    Some(&opts.work_dir),
                    false,
                )?;
            }
        }
        load_full_spm_graph(
            &watch_tc.swift_bin,
            &watch_tc.developer_dir,
            &watch_tc.swift_version,
            &opts.cache_dir,
            opts.global_cache_dir.as_deref(),
            &proj.source_root,
            &spm_seeds.locals,
            &spm_seeds.remotes,
            &spm_seeds.products,
            &opts.cloned_source_packages_dirs,
            ApplePlatform::WatchOs,
            is_debug,
            opts.allow_untrusted_plugins,
        )?
    } else {
        FullSpmGraph::default()
    };

    let watch_root_work = opts
        .work_dir
        .join("watchos")
        .join(ApplePlatform::WatchOs.products_dir_name(&opts.configuration))
        .join(&watch_app_target.module_name);
    fs::create_dir_all(&watch_root_work)?;
    let watch_cas_root = opts.global_cache_dir.as_deref().unwrap_or(&opts.cache_dir);

    // Compile and link every watchOS architecture slice (`arm64` + `arm64_32`) in parallel!
    let slice_results: Vec<Result<WatchSliceOutput>> = std::thread::scope(|s| {
        let handles: Vec<_> = archs
            .iter()
            .map(|arch| {
                let graph_clone = watch_spm_graph.clone();
                let order_ref = &watch_order;
                let watch_tc_ref = &watch_tc;
                let watch_min_ref = &watch_min_os;
                let watch_work_ref = &watch_root_work;
                let host_pf_ref = &host_plugin_flags;
                s.spawn(move || -> Result<WatchSliceOutput> {
                    let slice_work = watch_work_ref.join(arch);
                    fs::create_dir_all(&slice_work)?;
                    let tuning = SpmBuildTuning::from_build_settings(
                        &opts.extra_build_settings,
                        is_debug,
                        arch,
                    );
                    let watch_spm_ctx = DirectBuildCtx {
                        tc: watch_tc_ref,
                        tc_domain: None,
                        cache_dir: &opts.cache_dir,
                        global_cache_dir: opts.global_cache_dir.as_deref(),
                        shared_module_cache,
                        session_file: ctx.session_file,
                        mat_dir: ctx.mat_dir,
                        sandbox: ctx.sandbox,
                        flag_policy: ctx.flag_policy,
                        stat_cache,
                        hdr_dir_cache,
                        budget: None,
                        pcm_gate: None,
                        counters,
                        cocoapods_state_digest: ctx.cocoapods_state_digest,
                        source_packages_dirs: ctx.source_packages_dirs,
                        index_store_path: ctx.index_store_path,
                    };
                    let empty_delegated = BTreeSet::new();
                    let spm_compiled = if has_watch_spm {
                        compile_full_spm_graph_direct(
                            graph_clone,
                            &SpmGraphCompileSpec {
                                pbx_targets: order_ref,
                                delegated_target_ids: &empty_delegated,
                                extra_spm_roots: &[],
                                app_target_id: &watch_app_target.id,
                                source_root: &proj.source_root,
                                work_root: &slice_work,
                                min_os: watch_min_ref,
                                repo_min_dt: None,
                                is_debug,
                                tuning: &tuning,
                                allow_untrusted_plugins: opts.allow_untrusted_plugins,
                                trusted_scripts: opts.allow_untrusted_plugins
                                    && opts.allow_run_scripts,
                                configuration: &opts.configuration,
                                generate_dsyms: opts.generate_dsyms,
                                script_env: &opts.script_env,
                                host_plugin_flags: host_pf_ref,
                            },
                            &watch_spm_ctx,
                        )?
                    } else {
                        CompiledSpmGraphOut::default()
                    };

                    type WatchCompiledObjs =
                        (Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>, Option<PathBuf>);
                    let trusted_scripts = opts.allow_untrusted_plugins && opts.allow_run_scripts;
                    let compile_or_reuse_objs = |t: &ResolvedPbxTarget,
                                                 spm_deps: &[BuiltDirectSpmTarget],
                                                 xcfs: &[ResolvedXcFrameworkSlice],
                                                 built_map: &BTreeMap<
                        String,
                        BuiltDirectTarget,
                    >,
                                                 t_min_os: &str,
                                                 t_triple: &str,
                                                 t_tc_dom: &[u8; 32],
                                                 is_appex: bool|
                     -> Result<WatchCompiledObjs> {
                        if let Some(pre) = spm_compiled.precompiled_pbx.get(&t.id) {
                            return Ok((
                                pre.object_files.clone(),
                                pre.const_values_files.clone(),
                                pre.swift_source_files.clone(),
                                pre.swift_compile_cwd.clone(),
                            ));
                        }
                        let t_ctx = DirectBuildCtx {
                            tc: watch_tc_ref,
                            tc_domain: Some(t_tc_dom),
                            cache_dir: &opts.cache_dir,
                            global_cache_dir: opts.global_cache_dir.as_deref(),
                            shared_module_cache,
                            session_file: ctx.session_file,
                            mat_dir: ctx.mat_dir,
                            sandbox: ctx.sandbox,
                            flag_policy: ctx.flag_policy,
                            stat_cache,
                            hdr_dir_cache,
                            budget: None,
                            pcm_gate: None,
                            counters,
                            cocoapods_state_digest: ctx.cocoapods_state_digest,
                            source_packages_dirs: ctx.source_packages_dirs,
                            index_store_path: ctx.index_store_path,
                        };
                        let twd = slice_work
                            .join("targets")
                            .join("watchos")
                            .join(&t.module_name);
                        fs::create_dir_all(&twd)?;
                        let swift_files: Vec<&PbxSourceFile> = t
                            .sources
                            .iter()
                            .filter(|s| s.language == SourceLanguage::Swift)
                            .collect();
                        let mut extra_gen = Vec::new();
                        let script_rel = if t.product_type == "com.apple.product-type.application" {
                            format!("{}.app", t.product_name)
                        } else if is_appex {
                            format!("{}.appex", t.product_name)
                        } else {
                            String::new()
                        };
                        if trusted_scripts && !t.shell_script_phases.is_empty() {
                            let pre_out = run_trusted_shell_script_phases(
                                &t.shell_script_phases,
                                PbxScriptStage::PreCompile,
                                &ScriptPhaseEnv {
                                    target: t,
                                    source_root: &proj.source_root,
                                    target_work_dir: &twd,
                                    products_dir: &slice_work,
                                    bundle_dir: &twd,
                                    bundle_rel_name: &script_rel,
                                    bundle_id: t.bundle_id.trim(),
                                    configuration: &opts.configuration,
                                    is_archive: opts.generate_dsyms,
                                    tc: watch_tc_ref,
                                    script_env: &opts.script_env,
                                },
                                &t_ctx,
                            )?;
                            for gf in pre_out.output_swift_files {
                                if !swift_files.iter().any(|s| s.path == gf)
                                    && !extra_gen.contains(&gf)
                                {
                                    extra_gen.push(gf);
                                }
                            }
                        }
                        let cats = target_asset_catalogs(t);
                        if !cats.is_empty() {
                            let dev_lang = t
                                .build_settings
                                .get("DEVELOPMENT_LANGUAGE")
                                .cloned()
                                .unwrap_or_else(|| "en".to_string());
                            let fams = resolve_target_devices(
                                ApplePlatform::WatchOs,
                                t.build_settings
                                    .get("TARGETED_DEVICE_FAMILY")
                                    .map(String::as_str),
                            );
                            let app_icon = resolve_target_app_icon_name(t, &cats);
                            let asset_optimization =
                                resolve_asset_catalog_optimization(&t.build_settings);
                            let act = compile_xcassets_actool_cached(
                                &ActoolRequest {
                                    catalogs: &cats,
                                    source_root: &proj.source_root,
                                    dest_bundle_dir: None,
                                    min_os: t_min_os,
                                    app_icon_name: app_icon.as_deref(),
                                    accent_color_name: t
                                        .build_settings
                                        .get("ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME")
                                        .map(String::as_str)
                                        .filter(|s| !s.is_empty()),
                                    widget_bg_color_name: t
                                        .build_settings
                                        .get("ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME")
                                        .map(String::as_str)
                                        .filter(|s| !s.is_empty()),
                                    device_families: &fams,
                                    dev_lang: &dev_lang,
                                    generate_swift_asset_symbols:
                                        target_generates_swift_asset_symbols(t),
                                    asset_optimization,
                                },
                                &t_ctx.with_cache_dir(watch_cas_root),
                            )?;
                            if let Some(sym) = act.generated_symbols_swift {
                                extra_gen.push(sym);
                            }
                        }
                        if target_generates_string_catalog_symbols(t) {
                            let xcstrings_files = target_xcstrings_files(t);
                            if !xcstrings_files.is_empty() {
                                for sym in generate_xcstrings_swift_symbols_cached(
                                    &xcstrings_files,
                                    &proj.source_root,
                                    &t_ctx.with_cache_dir(watch_cas_root),
                                )? {
                                    if !extra_gen.contains(&sym) {
                                        extra_gen.push(sym);
                                    }
                                }
                            }
                        }
                        let mut dep_smods = Vec::new();
                        let mut dep_mms = Vec::new();
                        let mut dep_fw_dirs = Vec::new();
                        let mut hdr_dirs = t.header_search_dirs.clone();
                        let mut macro_plugs: Vec<CompiledHostMacroPlugin> = Vec::new();
                        for did in &t.dependency_target_ids {
                            if let Some(da) = built_map.get(did) {
                                if let Some(ref sm) = da.swiftmodule_dir {
                                    dep_smods.push((da.module_name.clone(), sm.clone(), None));
                                }
                                for hd in &da.public_header_dirs {
                                    if !hdr_dirs.contains(hd) {
                                        hdr_dirs.push(hd.clone());
                                    }
                                }
                                if let Some(ref mm) = da.modulemap_path
                                    && !dep_mms.contains(mm)
                                {
                                    dep_mms.push(mm.clone());
                                }
                                if let Some(ref fp) = da.compile_framework_dir
                                    && !dep_fw_dirs.contains(fp)
                                {
                                    dep_fw_dirs.push(fp.clone());
                                }
                            }
                        }
                        for sa in spm_deps {
                            if let Some(ref sm) = sa.swiftmodule_dir {
                                dep_smods.push((
                                    sa.module_name.clone(),
                                    sm.clone(),
                                    sa.swiftmodule_digest,
                                ));
                            }
                            if let Some(ref mm) = sa.modulemap_path
                                && !dep_mms.contains(mm)
                            {
                                dep_mms.push(mm.clone());
                            }
                            if let Some(ref ph) = sa.public_headers_dir
                                && !hdr_dirs.contains(ph)
                            {
                                hdr_dirs.push(ph.clone());
                            }
                            for mp in &sa.macro_plugins {
                                if !macro_plugs.iter().any(|x| x.module_name == mp.module_name) {
                                    macro_plugs.push(mp.clone());
                                }
                            }
                        }
                        let c_family: Vec<&PbxSourceFile> = t
                            .sources
                            .iter()
                            .filter(|s| s.language != SourceLanguage::Swift)
                            .collect();
                        let extra_c_defs: Vec<String> = t
                            .build_settings
                            .get("GCC_PREPROCESSOR_DEFINITIONS")
                            .map(|s| {
                                split_shell_words(s)
                                    .into_iter()
                                    .filter(|tok| !tok.is_empty() && tok != "$(inherited)")
                                    .map(|tok| {
                                        if tok.starts_with("-D") {
                                            tok
                                        } else {
                                            format!("-D{tok}")
                                        }
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        let (emit_dbg, _) = crate::pbxproj_build::debug_info_mode(t, is_debug);
                        let mut objs = Vec::new();
                        let mut cvs = Vec::new();
                        let mut ssrcs = Vec::new();
                        let mut compile_cwd = None;
                        let mut generated_hdr_dir: Option<PathBuf> = None;
                        let objc_header_name = resolve_swift_objc_header_name(t, false)?;
                        if !swift_files.is_empty() || !extra_gen.is_empty() {
                            let so = compile_swift_target_direct(
                                &SwiftTargetCompileSpec {
                                    target: t,
                                    swift_files: &swift_files,
                                    extra_generated_swift: &extra_gen,
                                    source_root: &proj.source_root,
                                    target_work_dir: &twd,
                                    triple: t_triple,
                                    is_debug,
                                    is_appex,
                                    emit_debug_info: emit_dbg,
                                    emit_module: t.product_type
                                        != "com.apple.product-type.application"
                                        && !is_appex,
                                    objc_header_name: objc_header_name.as_deref(),
                                    effective_header_dirs: &hdr_dirs,
                                    dep_swiftmodules: &dep_smods,
                                    dep_modulemaps: &dep_mms,
                                    dep_framework_dirs: &dep_fw_dirs,
                                    underlying_framework_dir: None,
                                    resolved_xcframeworks: xcfs,
                                    host_plugin_flags: host_pf_ref,
                                    target_macro_plugins: &macro_plugs,
                                    extra_c_defs: &extra_c_defs,
                                    jobs_override: None,
                                    budget_tier: 1,
                                    has_recompiled_abi_pruned_dep: spm_deps
                                        .iter()
                                        .any(|sa| sa.recompiled_this_build && sa.abi_pruned),
                                },
                                &t_ctx,
                            )?;
                            objs.extend(so.object_files);
                            cvs = so.const_values_files;
                            ssrcs = so.swift_source_files;
                            compile_cwd = Some(so.compile_cwd);
                            generated_hdr_dir = so.generated_header_dir;
                        }
                        if !c_family.is_empty() {
                            let extra_cflags: Vec<String> = t
                                .build_settings
                                .get("OTHER_CFLAGS")
                                .map(|s| {
                                    split_shell_words(s)
                                        .into_iter()
                                        .filter(|tok| !tok.is_empty() && tok != "$(inherited)")
                                        .collect()
                                })
                                .unwrap_or_default();
                            validate_direct_flags_with_policy(
                                &extra_cflags,
                                crate::flag_policy::FlagDialect::Clang,
                                &proj.source_root,
                                t_ctx.flag_policy,
                                "OTHER_CFLAGS",
                            )?;
                            let extra_cxxflags: Vec<String> = t
                                .build_settings
                                .get("OTHER_CPLUSPLUSFLAGS")
                                .map(|s| {
                                    split_shell_words(s)
                                        .into_iter()
                                        .filter(|tok| !tok.is_empty() && tok != "$(inherited)")
                                        .collect()
                                })
                                .unwrap_or_default();
                            validate_direct_flags_with_policy(
                                &extra_cxxflags,
                                crate::flag_policy::FlagDialect::Clang,
                                &proj.source_root,
                                t_ctx.flag_policy,
                                "OTHER_CPLUSPLUSFLAGS",
                            )?;
                            let hdr_fps = compute_c_target_hdr_fingerprints(
                                &hdr_dirs,
                                generated_hdr_dir.as_deref(),
                                &dep_fw_dirs,
                                &dep_mms,
                                xcfs,
                                t.prefix_header.as_deref(),
                                &proj.source_root,
                                hdr_dir_cache,
                                stat_cache,
                            )?;
                            let mut xcf_clang_flags = Vec::new();
                            for xcf in xcfs {
                                xcf_clang_flags.extend(xcf.compiler_flags_clang());
                            }
                            let shared_c_norm = build_shared_c_dep_normalizer(
                                &proj.source_root,
                                Some(&slice_work),
                                &t_ctx,
                            );
                            for src in &c_family {
                                if !src.compiler_flags.is_empty() {
                                    validate_direct_flags_with_policy(
                                        &src.compiler_flags,
                                        crate::flag_policy::FlagDialect::Clang,
                                        &proj.source_root,
                                        t_ctx.flag_policy,
                                        "COMPILER_FLAGS",
                                    )?;
                                }
                                let (flags, unhashed, hdr_fp) =
                                    build_c_source_compile_args(&CSourceCompileArgsSpec {
                                        target: t,
                                        src,
                                        triple: t_triple,
                                        sdk_path: &watch_tc_ref.sdk_path,
                                        is_debug,
                                        is_appex,
                                        emit_debug_info: emit_dbg,
                                        source_root: &proj.source_root,
                                        shared_module_cache,
                                        generated_hdr_dir: generated_hdr_dir.as_deref(),
                                        effective_header_dirs: &hdr_dirs,
                                        framework_dirs: &dep_fw_dirs,
                                        dep_modulemaps: &dep_mms,
                                        own_framework_module_name: None,
                                        extra_c_defs: &extra_c_defs,
                                        extra_cflags: &extra_cflags,
                                        extra_cxxflags: &extra_cxxflags,
                                        xcf_clang_flags: &xcf_clang_flags,
                                        extra_pre_flags: &[],
                                        hdr_fps: &hdr_fps,
                                    });
                                let obj = compile_c_file_cached_direct(
                                    &CCompileSpec {
                                        src: &src.path,
                                        source_root: &proj.source_root,
                                        work_root: Some(&slice_work),
                                        flags: &flags,
                                        unhashed_flags: &unhashed,
                                        hdr_fingerprint: &hdr_fp,
                                        use_global_cache: false,
                                        normalizer: shared_c_norm.clone(),
                                    },
                                    &t_ctx,
                                )?;
                                objs.push(obj);
                            }
                        }
                        if trusted_scripts && !t.shell_script_phases.is_empty() {
                            let _ = run_trusted_shell_script_phases(
                                &t.shell_script_phases,
                                PbxScriptStage::PostCompile,
                                &ScriptPhaseEnv {
                                    target: t,
                                    source_root: &proj.source_root,
                                    target_work_dir: &twd,
                                    products_dir: &slice_work,
                                    bundle_dir: &twd,
                                    bundle_rel_name: &script_rel,
                                    bundle_id: t.bundle_id.trim(),
                                    configuration: &opts.configuration,
                                    is_archive: opts.generate_dsyms,
                                    tc: watch_tc_ref,
                                    script_env: &opts.script_env,
                                },
                                &t_ctx,
                            )?;
                        }
                        Ok((objs, cvs, ssrcs, compile_cwd))
                    };

                    let linked_dir = slice_work.join("linked");
                    fs::create_dir_all(&linked_dir)?;
                    let mut slice_built: BTreeMap<String, BuiltDirectTarget> = BTreeMap::new();
                    let mut ext_outputs: BTreeMap<String, WatchSliceExtOut> = BTreeMap::new();

                    for &wt in order_ref {
                        if wt.id == watch_app_target.id
                            || !is_supported_product_type(&wt.product_type)
                        {
                            continue;
                        }
                        let wt_min = resolve_target_min_os(wt, watch_tc_ref, None)?;
                        let wt_triple = macos_direct_target_triple_for_arch(
                            ApplePlatform::WatchOs,
                            arch,
                            &wt_min,
                        );
                        let wt_tc_dom = compute_object_cache_toolchain_digest(
                            &watch_tc_ref.swift_version,
                            &watch_tc_ref.clang_version,
                            &watch_tc_ref.sdk_version,
                            &watch_tc_ref.sdk_build_version,
                            &wt_triple,
                        );
                        let wt_spm = resolve_direct_spm_artifacts(
                            &wt.swift_package_products,
                            &spm_compiled,
                        )?;
                        let mut wt_xcfs = Vec::new();
                        for xp in &wt.xcframeworks {
                            wt_xcfs.push(resolve_xcframework_slice(
                                xp,
                                ApplePlatform::WatchOs,
                                arch,
                            )?);
                        }
                        for sa in &wt_spm {
                            for xs in &sa.xcframeworks {
                                if !wt_xcfs
                                    .iter()
                                    .any(|x| x.xcframework_dir == xs.xcframework_dir)
                                {
                                    wt_xcfs.push(xs.clone());
                                }
                            }
                        }
                        let is_appex = wt.is_app_extension();
                        let (objs, wt_cvs, wt_ssrcs, wt_cwd) = compile_or_reuse_objs(
                            wt,
                            &wt_spm,
                            &wt_xcfs,
                            &slice_built,
                            &wt_min,
                            &wt_triple,
                            &wt_tc_dom,
                            is_appex,
                        )?;
                        if wt.product_type == "com.apple.product-type.library.static" {
                            let ar_p = linked_dir.join(format!("lib{}.a", wt.product_name));
                            let mut ar_args = vec!["rcs".to_string(), ar_p.display().to_string()];
                            for o in &objs {
                                ar_args.push(o.display().to_string());
                            }
                            run_direct_tool_with_sandbox(
                                &watch_tc_ref.ar_bin,
                                &ar_args,
                                None,
                                watch_tc_ref,
                                ctx.sandbox,
                                "ar rcs (watchos)",
                            )?;
                            slice_built.insert(
                                wt.id.clone(),
                                BuiltDirectTarget {
                                    module_name: wt.module_name.clone(),
                                    product_name: wt.product_name.clone(),
                                    bundle_id: wt.bundle_id.clone(),
                                    short_version: wt.marketing_version.clone(),
                                    product_type: wt.product_type.clone(),
                                    link_path: Some(ar_p),
                                    unstripped_macho_path: None,
                                    swiftmodule_dir: spm_compiled
                                        .precompiled_pbx
                                        .get(&wt.id)
                                        .and_then(|p| p.swiftmodule_dir.clone()),
                                    swiftmodule_abi_digest: spm_compiled
                                        .precompiled_pbx
                                        .get(&wt.id)
                                        .and_then(|p| p.swiftmodule_abi_digest),
                                    swiftmodule_abi_pruned: spm_compiled
                                        .precompiled_pbx
                                        .get(&wt.id)
                                        .is_some_and(|p| p.swiftmodule_abi_pruned),
                                    swift_recompiled_this_build: spm_compiled
                                        .precompiled_pbx
                                        .get(&wt.id)
                                        .is_some_and(|p| p.swift_recompiled_this_build),
                                    dynamic_export_digest: None,
                                    is_mergeable: false,
                                    public_header_dirs: Vec::new(),
                                    compile_framework_dir: None,
                                    modulemap_path: None,
                                    framework_bundle: None,
                                    appex_bundle: None,
                                    resource_bundle: None,
                                    bundle_digest: String::new(),
                                    explicit_entitlements: None,
                                    resolved_xcframeworks: wt_xcfs,
                                    has_cxx: wt_spm.iter().any(|s| s.has_cxx),
                                    pre_signed: false,
                                    embedded_profile_bundle_id: None,
                                    hot_entry: None,
                                },
                            );
                        } else if is_appex {
                            let out_bin = linked_dir.join(&wt.product_name);
                            let wt_link_ctx = DirectBuildCtx {
                                tc: watch_tc_ref,
                                tc_domain: Some(&wt_tc_dom),
                                cache_dir: watch_cas_root,
                                global_cache_dir: opts.global_cache_dir.as_deref(),
                                shared_module_cache,
                                session_file: ctx.session_file,
                                mat_dir: ctx.mat_dir,
                                sandbox: ctx.sandbox,
                                flag_policy: ctx.flag_policy,
                                stat_cache,
                                hdr_dir_cache,
                                budget: None,
                                pcm_gate: None,
                                counters,
                                cocoapods_state_digest: ctx.cocoapods_state_digest,
                                source_packages_dirs: ctx.source_packages_dirs,
                                index_store_path: ctx.index_store_path,
                            };
                            let (_, _, unstripped) = link_target_cached_direct(
                                &LinkTargetSpec {
                                    target: wt,
                                    is_dylib: false,
                                    is_appex: true,
                                    is_unit_test: false,
                                    export_dynamic: false,
                                    bundle_loader: None,
                                    is_debug,
                                    install_name: None,
                                    triple: &wt_triple,
                                    source_root: &proj.source_root,
                                    object_files: &objs,
                                    built_deps: &slice_built,
                                    dep_graph: Some(proj),
                                    spm_deps: &wt_spm,
                                    force_load_spm_keys: None,
                                    xcframeworks: &wt_xcfs,
                                    out_path: &out_bin,
                                    prev_link_key: None,
                                    simulator_entitlements: None,
                                },
                                &wt_link_ctx,
                            )?;
                            ext_outputs.insert(
                                wt.id.clone(),
                                WatchSliceExtOut {
                                    unstripped_macho: unstripped,
                                    spm_deps: wt_spm,
                                    const_values_files: wt_cvs,
                                    swift_source_files: wt_ssrcs,
                                    compile_cwd: wt_cwd,
                                },
                            );
                        }
                    }

                    // Link watchOS companion app executable for this arch slice
                    let app_triple = macos_direct_target_triple_for_arch(
                        ApplePlatform::WatchOs,
                        arch,
                        watch_min_ref,
                    );
                    let app_tc_dom = compute_object_cache_toolchain_digest(
                        &watch_tc_ref.swift_version,
                        &watch_tc_ref.clang_version,
                        &watch_tc_ref.sdk_version,
                        &watch_tc_ref.sdk_build_version,
                        &app_triple,
                    );
                    let app_spm = resolve_direct_spm_artifacts(
                        &watch_app_target.swift_package_products,
                        &spm_compiled,
                    )?;
                    let mut app_xcfs = Vec::new();
                    for xp in &watch_app_target.xcframeworks {
                        app_xcfs.push(resolve_xcframework_slice(xp, ApplePlatform::WatchOs, arch)?);
                    }
                    for sa in &app_spm {
                        for xs in &sa.xcframeworks {
                            if !app_xcfs
                                .iter()
                                .any(|x| x.xcframework_dir == xs.xcframework_dir)
                            {
                                app_xcfs.push(xs.clone());
                            }
                        }
                    }
                    let (app_objs, app_cvs, app_ssrcs, app_cwd) = compile_or_reuse_objs(
                        watch_app_target,
                        &app_spm,
                        &app_xcfs,
                        &slice_built,
                        watch_min_ref,
                        &app_triple,
                        &app_tc_dom,
                        false,
                    )?;
                    let app_out = linked_dir.join(&watch_app_target.product_name);
                    let app_link_ctx = DirectBuildCtx {
                        tc: watch_tc_ref,
                        tc_domain: Some(&app_tc_dom),
                        cache_dir: watch_cas_root,
                        global_cache_dir: opts.global_cache_dir.as_deref(),
                        shared_module_cache,
                        session_file: ctx.session_file,
                        mat_dir: ctx.mat_dir,
                        sandbox: ctx.sandbox,
                        flag_policy: ctx.flag_policy,
                        stat_cache,
                        hdr_dir_cache,
                        budget: None,
                        pcm_gate: None,
                        counters,
                        cocoapods_state_digest: ctx.cocoapods_state_digest,
                        source_packages_dirs: ctx.source_packages_dirs,
                        index_store_path: ctx.index_store_path,
                    };
                    let (_, _, app_unstripped) = link_target_cached_direct(
                        &LinkTargetSpec {
                            target: watch_app_target,
                            is_dylib: false,
                            is_appex: false,
                            is_unit_test: false,
                            export_dynamic: false,
                            bundle_loader: None,
                            is_debug,
                            install_name: None,
                            triple: &app_triple,
                            source_root: &proj.source_root,
                            object_files: &app_objs,
                            built_deps: &slice_built,
                            dep_graph: Some(proj),
                            spm_deps: &app_spm,
                            force_load_spm_keys: None,
                            xcframeworks: &app_xcfs,
                            out_path: &app_out,
                            prev_link_key: None,
                            simulator_entitlements: None,
                        },
                        &app_link_ctx,
                    )?;
                    Ok(WatchSliceOutput {
                        arch: arch.clone(),
                        app_unstripped_macho: app_unstripped,
                        app_spm_deps: app_spm,
                        app_xcframeworks: app_xcfs,
                        app_const_values: app_cvs,
                        app_swift_sources: app_ssrcs,
                        app_compile_cwd: app_cwd,
                        ext_outputs,
                    })
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut slices: Vec<WatchSliceOutput> = Vec::with_capacity(slice_results.len());
    for r in slice_results {
        slices.push(r?);
    }

    let watch_bundle_name = format!("{}.app", watch_app_target.product_name);
    let watch_app_dir = watch_root_work.join("bundle").join(&watch_bundle_name);
    if watch_app_dir.exists() {
        let _ = fs::remove_dir_all(&watch_app_dir);
    }
    fs::create_dir_all(&watch_app_dir)?;

    let mut entitlements_by_rel_path: BTreeMap<PathBuf, Dictionary> = BTreeMap::new();
    let mut embedded_profile_bundle_ids: Vec<String> = Vec::new();
    let mut watch_profile_uuids: BTreeMap<String, String> = BTreeMap::new();
    let mut dsym_jobs: Vec<DsymJob> = Vec::new();
    let mut digest_parts: Vec<String> = Vec::new();

    let watch_res_ctx = DirectBuildCtx {
        tc: &watch_tc,
        tc_domain: None,
        cache_dir: watch_cas_root,
        global_cache_dir: opts.global_cache_dir.as_deref(),
        shared_module_cache,
        session_file: ctx.session_file,
        mat_dir: ctx.mat_dir,
        sandbox: ctx.sandbox,
        flag_policy: ctx.flag_policy,
        stat_cache,
        hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters,
        cocoapods_state_digest: ctx.cocoapods_state_digest,
        source_packages_dirs: ctx.source_packages_dirs,
        index_store_path: ctx.index_store_path,
    };

    // Lipo & assemble embedded watchOS extensions (e.g. `PlugIns/<WatchWidgets>.appex`)
    let trusted_scripts = opts.allow_untrusted_plugins && opts.allow_run_scripts;
    let mut watch_post_link_script_ran = false;
    for &wt in &watch_order {
        if wt.id == watch_app_target.id || !wt.is_app_extension() {
            continue;
        }
        let ext_slices: Vec<(&str, &Path)> = slices
            .iter()
            .filter_map(|s| {
                s.ext_outputs
                    .get(&wt.id)
                    .map(|eo| (s.arch.as_str(), eo.unstripped_macho.as_path()))
            })
            .collect();
        if ext_slices.is_empty() {
            continue;
        }
        let embed_subdir = resolve_appex_embed_subdir_for_platform(
            watch_app_target,
            &wt.id,
            &wt.product_type,
            ApplePlatform::WatchOs,
        );
        let ext_leaf = format!("{}.appex", wt.product_name);
        let ext_rel = PathBuf::from(embed_subdir).join(&ext_leaf);
        let ext_dir = watch_app_dir.join(&ext_rel);
        fs::create_dir_all(&ext_dir)?;
        let ext_exec = ext_dir.join(&wt.product_name);
        let (lipo_key, fat_unstripped) =
            lipo_universal_cached(&ext_slices, &ext_exec, &watch_res_ctx)?;
        let ext_bid_for_dsym = require_target_bundle_id(wt, None).unwrap_or_default();
        dsym_jobs.push(DsymJob {
            bundle_name: ext_leaf.clone(),
            exec_name: wt.product_name.clone(),
            bundle_id: ext_bid_for_dsym,
            short_version: wt.marketing_version.clone(),
            macho_path: fat_unstripped.clone(),
        });
        let strip_ext = should_strip_installed_product(wt, is_debug, opts.generate_dsyms);
        let strip_ext_style = resolve_strip_style(wt);
        let strip_ext_swift = should_strip_swift_symbols(wt);
        let strip_ext_tag = format_strip_tag(strip_ext, strip_ext_style, strip_ext_swift);
        if strip_ext {
            strip_installed_macho_in_place(
                &ext_exec,
                strip_ext_style,
                false,
                strip_ext_swift,
                &watch_tc,
                ctx.sandbox,
            )?;
        }

        let wt_min = resolve_target_min_os(wt, &watch_tc, None)?;
        let wt_dev_lang = wt
            .build_settings
            .get("DEVELOPMENT_LANGUAGE")
            .cloned()
            .unwrap_or_else(|| "en".to_string());
        let wt_fams = resolve_target_devices(
            ApplePlatform::WatchOs,
            wt.build_settings
                .get("TARGETED_DEVICE_FAMILY")
                .map(String::as_str),
        );
        if trusted_scripts
            && wt
                .shell_script_phases
                .iter()
                .any(|p| p.stage == PbxScriptStage::PreResources)
        {
            let ext_twd = watch_root_work.join("ext-scripts").join(&wt.module_name);
            fs::create_dir_all(&ext_twd)?;
            ensure_tree_owner_writable(&ext_dir);
            let ext_bid_pre = require_target_bundle_id(wt, None)?;
            let pr = run_trusted_shell_script_phases(
                &wt.shell_script_phases,
                PbxScriptStage::PreResources,
                &ScriptPhaseEnv {
                    target: wt,
                    source_root: &proj.source_root,
                    target_work_dir: &ext_twd,
                    products_dir: watch_app_dir.parent().unwrap_or(&watch_root_work),
                    bundle_dir: &ext_dir,
                    bundle_rel_name: &ext_leaf,
                    bundle_id: &ext_bid_pre,
                    configuration: &opts.configuration,
                    is_archive: opts.generate_dsyms,
                    tc: &watch_tc,
                    script_env: &opts.script_env,
                },
                &watch_res_ctx,
            )?;
            if pr.any_executed {
                watch_post_link_script_ran = true;
            }
        }
        let wt_res_key = compute_bundle_resources_digest(
            wt,
            &proj.source_root,
            &wt_min,
            &watch_tc,
            &wt_fams,
            &wt_dev_lang,
        )?;
        let (wt_partial, _) = populate_direct_bundle_resources(
            wt,
            &proj.source_root,
            &ext_dir,
            &wt_min,
            &wt_fams,
            &wt_dev_lang,
            &watch_res_ctx,
        )?;
        let ext_bid = require_target_bundle_id(wt, None)?;
        let mut ext_info = build_resolved_appex_info_plist_with_manifest(
            wt,
            &ext_bid,
            &wt.marketing_version,
            &wt.current_project_version,
            &wt_min,
            &watch_tc.sdk_version,
            Some(&watch_tc.sdk_manifest),
        )?;
        merge_partial_info_plist(&mut ext_info, &wt_partial);
        let ext_info_plist = ext_dir.join("Info.plist");
        write_entitlements_plist_file(&ext_info_plist, &ext_info)?;

        let mut ext_intents_key = String::new();
        if let Some(eo) = slices[0].ext_outputs.get(&wt.id) {
            for sa in &eo.spm_deps {
                if let Some(ref bpath) = sa.resource_bundle
                    && let Some(fname) = bpath.file_name()
                {
                    clone_or_copy_entry(bpath, &ext_dir.join(fname))?;
                    digest_parts.push(format!("ext-spm:{}:{}", wt.name, sa.resource_bundle_digest));
                }
            }
            let wt_triple = macos_direct_target_triple_for_arch(
                ApplePlatform::WatchOs,
                &slices[0].arch,
                &wt_min,
            );
            if let Some(ik) = extract_appintents_metadata_cached(
                &AppIntentsExtractSpec {
                    target_name: &wt.name,
                    module_name: &wt.module_name,
                    bundle_id: Some(&ext_bid),
                    info_plist_path: Some(&ext_info_plist),
                    is_debug,
                    min_os: &wt_min,
                    triple: &wt_triple,
                    source_root: &proj.source_root,
                    compile_cwd: eo.compile_cwd.as_deref().unwrap_or(&proj.source_root),
                    swift_sources: &eo.swift_source_files,
                    const_values_files: &eo.const_values_files,
                    binary_file: &fat_unstripped,
                    dest_resources_dir: &ext_dir,
                },
                &watch_res_ctx,
            )? {
                ext_intents_key = ik;
            }
        }

        let ext_staged = stage_bundle_profile_and_entitlements(&BundleProfileStageSpec {
            target: wt,
            bundle_dir: &ext_dir,
            bundle_id: &ext_bid,
            platform: ApplePlatform::WatchOs,
            signing_material,
            explicit_profile: None,
            candidate_profiles,
            initial_team_id: effective_team,
            prev_embedded_profile_digest: None,
            remove_stale_when_unmatched: false,
        })?;
        if ext_staged.profile_matched && !embedded_profile_bundle_ids.contains(&ext_bid) {
            embedded_profile_bundle_ids.push(ext_bid.clone());
            watch_profile_uuids.insert(ext_bid.clone(), ext_staged.profile_uuid.clone());
        }
        if let Some(ent) = ext_staged.entitlements {
            entitlements_by_rel_path.insert(ext_rel, ent);
        }
        if trusted_scripts && !wt.shell_script_phases.is_empty() {
            let ext_twd = watch_root_work.join("ext-scripts").join(&wt.module_name);
            fs::create_dir_all(&ext_twd)?;
            let pl = run_trusted_shell_script_phases(
                &wt.shell_script_phases,
                PbxScriptStage::PostLink,
                &ScriptPhaseEnv {
                    target: wt,
                    source_root: &proj.source_root,
                    target_work_dir: &ext_twd,
                    products_dir: watch_app_dir.parent().unwrap_or(&watch_root_work),
                    bundle_dir: &ext_dir,
                    bundle_rel_name: &ext_leaf,
                    bundle_id: &ext_bid,
                    configuration: &opts.configuration,
                    is_archive: opts.generate_dsyms,
                    tc: &watch_tc,
                    script_env: &opts.script_env,
                },
                &watch_res_ctx,
            )?;
            if pl.any_executed {
                watch_post_link_script_ran = true;
            }
        }
        digest_parts.push(format!(
            "ext:{}:{}:{}:{}:{}:{}",
            wt.name,
            lipo_key,
            wt_res_key,
            ext_staged.profile_digest,
            ext_intents_key,
            strip_ext_tag
        ));
    }

    // Lipo & assemble watchOS companion `.app`
    let app_slices: Vec<(&str, &Path)> = slices
        .iter()
        .map(|s| (s.arch.as_str(), s.app_unstripped_macho.as_path()))
        .collect();
    let watch_app_exec = watch_app_dir.join(&watch_app_target.product_name);
    let (app_lipo_key, app_fat_unstripped) =
        lipo_universal_cached(&app_slices, &watch_app_exec, &watch_res_ctx)?;
    let watch_bid_for_dsym = require_target_bundle_id(watch_app_target, None).unwrap_or_default();
    dsym_jobs.push(DsymJob {
        bundle_name: watch_bundle_name.clone(),
        exec_name: watch_app_target.product_name.clone(),
        bundle_id: watch_bid_for_dsym,
        short_version: watch_app_target.marketing_version.clone(),
        macho_path: app_fat_unstripped.clone(),
    });
    let strip_watch_app =
        should_strip_installed_product(watch_app_target, is_debug, opts.generate_dsyms);
    let strip_watch_style = resolve_strip_style(watch_app_target);
    let strip_watch_swift = should_strip_swift_symbols(watch_app_target);
    let strip_watch_tag = format_strip_tag(strip_watch_app, strip_watch_style, strip_watch_swift);
    if strip_watch_app {
        strip_installed_macho_in_place(
            &watch_app_exec,
            strip_watch_style,
            false,
            strip_watch_swift,
            &watch_tc,
            ctx.sandbox,
        )?;
    }

    let dev_lang = watch_app_target
        .build_settings
        .get("DEVELOPMENT_LANGUAGE")
        .cloned()
        .unwrap_or_else(|| "en".to_string());
    let fams = resolve_target_devices(
        ApplePlatform::WatchOs,
        watch_app_target
            .build_settings
            .get("TARGETED_DEVICE_FAMILY")
            .map(String::as_str),
    );
    if trusted_scripts
        && watch_app_target
            .shell_script_phases
            .iter()
            .any(|p| p.stage == PbxScriptStage::PreResources)
    {
        let app_twd = watch_root_work.join("app-scripts");
        fs::create_dir_all(&app_twd)?;
        ensure_tree_owner_writable(&watch_app_dir);
        let watch_bid_pre = require_target_bundle_id(watch_app_target, None)?;
        let pr = run_trusted_shell_script_phases(
            &watch_app_target.shell_script_phases,
            PbxScriptStage::PreResources,
            &ScriptPhaseEnv {
                target: watch_app_target,
                source_root: &proj.source_root,
                target_work_dir: &app_twd,
                products_dir: watch_app_dir.parent().unwrap_or(&watch_root_work),
                bundle_dir: &watch_app_dir,
                bundle_rel_name: &watch_bundle_name,
                bundle_id: &watch_bid_pre,
                configuration: &opts.configuration,
                is_archive: opts.generate_dsyms,
                tc: &watch_tc,
                script_env: &opts.script_env,
            },
            &watch_res_ctx,
        )?;
        if pr.any_executed {
            watch_post_link_script_ran = true;
        }
    }
    let app_res_key = compute_bundle_resources_digest(
        watch_app_target,
        &proj.source_root,
        &watch_min_os,
        &watch_tc,
        &fams,
        &dev_lang,
    )?;
    let (app_partial, _) = populate_direct_bundle_resources(
        watch_app_target,
        &proj.source_root,
        &watch_app_dir,
        &watch_min_os,
        &fams,
        &dev_lang,
        &watch_res_ctx,
    )?;
    for sa in &slices[0].app_spm_deps {
        if let Some(ref bpath) = sa.resource_bundle
            && let Some(fname) = bpath.file_name()
        {
            clone_or_copy_entry(bpath, &watch_app_dir.join(fname))?;
            digest_parts.push(format!("watch-spm:{}", sa.resource_bundle_digest));
        }
    }
    let primary_watch_arch = archs.first().map(String::as_str).unwrap_or("arm64");
    for xcf in &slices[0].app_xcframeworks {
        if xcf.linkage == XcFrameworkLinkage::DynamicFramework {
            stage_dynamic_xcframework_into_app(xcf, &watch_app_dir, primary_watch_arch)?;
        }
        stage_xcframework_companion_bundles(xcf, &watch_app_dir)?;
    }
    fs::write(watch_app_dir.join("PkgInfo"), b"APPL????")?;

    let watch_bid = require_target_bundle_id(watch_app_target, None)?;
    let mut watch_info = build_resolved_app_info_plist_with_manifest(
        watch_app_target,
        &watch_bid,
        &watch_app_target.marketing_version,
        &watch_app_target.current_project_version,
        &watch_min_os,
        &watch_tc.sdk_version,
        Some(&watch_tc.sdk_manifest),
    )?;
    merge_partial_info_plist(&mut watch_info, &app_partial);
    let watch_info_fmt = watch_app_target
        .build_settings
        .get("INFOPLIST_OUTPUT_FORMAT")
        .map(String::as_str);
    let mut plist_buf = Vec::new();
    plist_buf.push(u8::from(should_write_binary_info_plist(
        ApplePlatform::WatchOs,
        watch_info_fmt,
    )));
    plist::to_writer_xml(&mut plist_buf, &PlistValue::Dictionary(watch_info.clone()))?;
    let watch_info_hash = hash_bytes_hex(&plist_buf);
    let watch_app_info_plist = watch_app_dir.join("Info.plist");
    write_bundle_info_plist_file(
        &watch_app_info_plist,
        &watch_info,
        ApplePlatform::WatchOs,
        watch_info_fmt,
    )?;

    let watch_app_triple =
        macos_direct_target_triple_for_arch(ApplePlatform::WatchOs, &slices[0].arch, &watch_min_os);
    let watch_app_intents_key = extract_appintents_metadata_cached(
        &AppIntentsExtractSpec {
            target_name: &watch_app_target.name,
            module_name: &watch_app_target.module_name,
            bundle_id: Some(&watch_bid),
            info_plist_path: Some(&watch_app_info_plist),
            is_debug,
            min_os: &watch_min_os,
            triple: &watch_app_triple,
            source_root: &proj.source_root,
            compile_cwd: slices[0]
                .app_compile_cwd
                .as_deref()
                .unwrap_or(&proj.source_root),
            swift_sources: &slices[0].app_swift_sources,
            const_values_files: &slices[0].app_const_values,
            binary_file: &app_fat_unstripped,
            dest_resources_dir: &watch_app_dir,
        },
        &watch_res_ctx,
    )?
    .unwrap_or_default();

    let watch_staged = stage_bundle_profile_and_entitlements(&BundleProfileStageSpec {
        target: watch_app_target,
        bundle_dir: &watch_app_dir,
        bundle_id: &watch_bid,
        platform: ApplePlatform::WatchOs,
        signing_material,
        explicit_profile: None,
        candidate_profiles,
        initial_team_id: effective_team,
        prev_embedded_profile_digest: None,
        remove_stale_when_unmatched: false,
    })?;
    if watch_staged.profile_matched && !embedded_profile_bundle_ids.contains(&watch_bid) {
        embedded_profile_bundle_ids.insert(0, watch_bid.clone());
        watch_profile_uuids.insert(watch_bid.clone(), watch_staged.profile_uuid.clone());
    }
    if let Some(ent) = watch_staged.entitlements {
        entitlements_by_rel_path.insert(PathBuf::new(), ent);
    }

    if trusted_scripts && !watch_app_target.shell_script_phases.is_empty() {
        let app_twd = watch_root_work.join("app-scripts");
        fs::create_dir_all(&app_twd)?;
        let pl = run_trusted_shell_script_phases(
            &watch_app_target.shell_script_phases,
            PbxScriptStage::PostLink,
            &ScriptPhaseEnv {
                target: watch_app_target,
                source_root: &proj.source_root,
                target_work_dir: &app_twd,
                products_dir: watch_app_dir.parent().unwrap_or(&watch_root_work),
                bundle_dir: &watch_app_dir,
                bundle_rel_name: &watch_bundle_name,
                bundle_id: &watch_bid,
                configuration: &opts.configuration,
                is_archive: opts.generate_dsyms,
                tc: &watch_tc,
                script_env: &opts.script_env,
            },
            &watch_res_ctx,
        )?;
        if pl.any_executed {
            watch_post_link_script_ran = true;
        }
    }

    let ent_hash = hash_entitlements_map(&entitlements_by_rel_path, None);
    let sign_id_dig =
        signing_identity_digest(signing_material, effective_team, &watch_profile_uuids);
    let post_link_tag = if watch_post_link_script_ran {
        format!(
            "script:{}",
            NEXT_STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )
    } else {
        String::new()
    };
    digest_parts.push(format!(
        "signed-watch-v2:{app_lipo_key}:{app_res_key}:{watch_info_hash}:{}:{ent_hash}:{sign_id_dig}:{watch_app_intents_key}:{strip_watch_tag}:{post_link_tag}",
        watch_staged.profile_digest
    ));
    let bundle_digest = hash_bytes_hex(digest_parts.join("|").as_bytes());

    let mut full_watch_emap: BTreeMap<PathBuf, Dictionary> = BTreeMap::new();
    for (rel, ed) in &entitlements_by_rel_path {
        let p = if rel.as_os_str().is_empty() {
            watch_app_dir.clone()
        } else {
            watch_app_dir.join(rel)
        };
        full_watch_emap.insert(p, ed.clone());
    }
    let sign_out = sign_bundle(
        &watch_app_dir,
        opts.code_sign,
        effective_team,
        signing_material,
        &xcloom_sign::SignSettings::default(),
        BundleSignMode::CasTree {
            cas_root: watch_cas_root,
            cas_subdir: "signed-watch-app",
            bundle_digest: &bundle_digest,
            bundle_leaf: &watch_bundle_name,
            expected_exec_rel: Some(watch_app_target.product_name.as_str()),
            prev_signed_digest: None,
            entitlements_map: &full_watch_emap,
            counters,
            force_in_place: watch_post_link_script_ran,
        },
    )?;
    let pre_signed = sign_out.signed;
    let watch_app_exec = watch_app_dir.join(&watch_app_target.product_name);
    if !watch_app_exec.is_file() {
        anyhow::bail!(
            "watchOS companion target '{}' finished signing without expected executable at {}",
            watch_app_target.name,
            watch_app_exec.display()
        );
    }

    if direct_profile_enabled() {
        eprintln!(
            "[direct-profile] watchos_companion target={} archs={:?} dsyms={} total_ms={}",
            watch_app_target.name,
            archs,
            dsym_jobs.len(),
            t_watch.elapsed().as_millis()
        );
    }

    Ok(BuiltWatchCompanion {
        app_bundle_dir: watch_app_dir,
        bundle_name: watch_bundle_name,
        bundle_digest,
        pre_signed,
        entitlements_by_rel_path,
        embedded_profile_bundle_ids,
        dsym_jobs,
    })
}
