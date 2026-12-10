//! Standalone SwiftPM `Package.swift` unit-test bundle compilation (`build_standalone_spm_direct_tests`).

use super::preflight::{
    resolve_standalone_spm_confine_root, standalone_spm_effective_source_packages_dirs,
};
use super::tests_build::{
    detect_test_frameworks, BuiltDirectTestBundle, MacosDirectTestBuildOptions,
    MacosDirectTestBuildResult,
};
use super::*;
use crate::pbxproj_build::{
    build_resolved_xctest_info_plist_with_manifest, c99_ext_identifier,
    compute_object_cache_toolchain_digest, LinuxProjectKind, PbxResourceItem, PbxSourceFile,
    ResolvedPbxTarget, SourceLanguage,
};
use crate::spm_graph::{
    load_full_spm_graph_with_root_tests, FullSpmGraph, ResolvedSpmTarget, SpmTargetType,
};
use crate::spm_macros::{
    discover_host_swift_plugin_dirs, render_swift6_sendable_bundle_module_accessor,
    swiftc_host_plugin_args, CompiledHostMacroPlugin,
};
use crate::xcframework::{
    stage_dynamic_xcframework_into_app, stage_xcframework_companion_bundles,
    ResolvedXcFrameworkSlice, XcFrameworkLinkage,
};
use anyhow::{bail, Result};
use plist::{Dictionary, Value as PlistValue};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Instant;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_sign::{sign_app_tree_pure, write_entitlements_plist_file, SigningMaterial};

fn select_standalone_spm_test_targets(
    spm_graph: &FullSpmGraph,
    pkg_root: &Path,
    scheme_or_target: Option<&str>,
) -> Result<Vec<ResolvedSpmTarget>> {
    let mut root_tests: Vec<&ResolvedSpmTarget> = spm_graph
        .targets
        .values()
        .filter(|t| {
            t.target_type == SpmTargetType::Test
                && fs::canonicalize(&t.package_root).unwrap_or_else(|_| t.package_root.clone())
                    == pkg_root
        })
        .collect();
    root_tests.sort_by(|a, b| a.name.cmp(&b.name));

    if root_tests.is_empty() {
        bail!(
            "XCLOOM-DIRECT-TEST: standalone Package.swift at {} declares no testTarget",
            pkg_root.display()
        );
    }

    let root_pkg_name = root_tests[0].package_name.clone();
    if let Some(hint) = scheme_or_target.map(str::trim).filter(|s| !s.is_empty()) {
        let matched: Vec<ResolvedSpmTarget> = root_tests
            .iter()
            .filter(|t| t.name == hint || t.module_name == hint)
            .map(|t| (*t).clone())
            .collect();
        if !matched.is_empty() {
            return Ok(matched);
        }
        if hint.eq_ignore_ascii_case(&root_pkg_name) {
            return Ok(root_tests.iter().map(|t| (*t).clone()).collect());
        }
        let avail: Vec<&str> = root_tests.iter().map(|t| t.name.as_str()).collect();
        bail!(
            "XCLOOM-DIRECT-TEST: testTarget '{hint}' not found in {} (available: {:?})",
            pkg_root.display(),
            avail
        );
    }
    Ok(root_tests.iter().map(|t| (*t).clone()).collect())
}

fn collect_spm_test_dep_order(spec: &ResolvedSpmTarget, graph: &FullSpmGraph) -> Vec<String> {
    fn visit(k: &str, graph: &FullSpmGraph, seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
        if !seen.insert(k.to_string()) {
            return;
        }
        if let Some(s) = graph.targets.get(k) {
            for dk in &s.dependency_keys {
                visit(dk, graph, seen, out);
            }
        }
        out.push(k.to_string());
    }
    let mut dep_order: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for dk in &spec.dependency_keys {
        visit(dk, graph, &mut seen, &mut dep_order);
    }
    dep_order
}

#[allow(clippy::too_many_arguments)]
fn stage_spm_test_resource_bundle(
    spec: &ResolvedSpmTarget,
    pkg_root: &Path,
    target_work_dir: &Path,
    min_os: &str,
    device_families: &[String],
    effective_cache_dir: &Path,
    spm_test_ctx: &DirectBuildCtx<'_>,
    extra_generated_swift: &mut Vec<PathBuf>,
    extra_generated_objc: &mut Vec<PbxSourceFile>,
    extra_generated_hdr_dirs: &mut Vec<PathBuf>,
) -> Result<Option<(String, PathBuf, String)>> {
    if spec.resources.is_empty()
        && spec.copy_resources.is_empty()
        && spec.core_data_models.is_empty()
        && spec.core_data_mapping_models.is_empty()
    {
        return Ok(None);
    }
    let bname = super::spm_target::spm_resource_bundle_name(spec);
    let bdir = target_work_dir.join(&bname);
    if bdir.exists() {
        let _ = fs::remove_dir_all(&bdir);
    }
    fs::create_dir_all(&bdir)?;
    let mut xcassets = Vec::new();
    let mut metal_sources = Vec::new();
    let ib_entries = super::spm_target::collect_confined_spm_ib_entries(spec, &spec.package_root)?;
    super::spm_target::validate_spm_bundle_resource_destinations(spec, &ib_entries)?;
    for r in &spec.resources {
        match r {
            PbxResourceItem::XcAssets(p) => xcassets.push(p.clone()),
            PbxResourceItem::XcStrings(p) => {
                let xc_ctx = spm_test_ctx.with_cache_dir(effective_cache_dir);
                let _ = compile_xcstrings_cached(p, pkg_root, &bdir, &xc_ctx)?;
            }
            PbxResourceItem::LocalizedFile { lang, path } => {
                if super::spm_target::is_spm_ib_file(path) {
                    continue;
                }
                if path.exists() {
                    let lp = bdir.join(format!("{lang}.lproj"));
                    fs::create_dir_all(&lp)?;
                    if let Some(fname) = path.file_name() {
                        super::spm_target::copy_spm_resource_dereferencing_symlinks(
                            path,
                            &lp.join(fname),
                            pkg_root,
                        )?;
                    }
                }
            }
            PbxResourceItem::BundleFile(path) => {
                if super::spm_target::is_spm_ib_file(path) {
                    continue;
                }
                if path.is_file()
                    && path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("metal"))
                {
                    if !metal_sources.contains(path) {
                        metal_sources.push(path.clone());
                    }
                } else if path.exists()
                    && let Some(fname) = path.file_name()
                {
                    super::spm_target::copy_spm_resource_dereferencing_symlinks(
                        path,
                        &bdir.join(fname),
                        pkg_root,
                    )?;
                }
            }
        }
    }
    for cp in &spec.copy_resources {
        if cp.exists()
            && let Some(fname) = cp.file_name()
        {
            super::spm_target::copy_spm_resource_dereferencing_symlinks(
                cp,
                &bdir.join(fname),
                pkg_root,
            )?;
        }
    }
    if !xcassets.is_empty() {
        let act = compile_xcassets_actool_cached(
            &ActoolRequest {
                catalogs: &xcassets,
                source_root: pkg_root,
                dest_bundle_dir: Some(&bdir),
                min_os,
                app_icon_name: None,
                accent_color_name: None,
                widget_bg_color_name: None,
                device_families,
                dev_lang: "en",
                generate_swift_asset_symbols: false,
                generate_swift_asset_symbol_extensions: false,
                asset_optimization: None,
            },
            &spm_test_ctx.with_cache_dir(effective_cache_dir),
        )?;
        if let Some(sym) = act.generated_symbols_swift {
            extra_generated_swift.push(sym);
        }
    }
    if !ib_entries.is_empty() {
        let ib_module_name = super::spm_target::spm_resource_bundle_stem(spec);
        let _ = compile_ibtool_entries_cached(
            &ib_entries,
            pkg_root,
            &bdir,
            &ib_module_name,
            min_os,
            device_families,
            &spm_test_ctx.with_cache_dir(effective_cache_dir),
        )?;
    }
    if !metal_sources.is_empty() {
        let _ = compile_metal_cached(
            &metal_sources,
            pkg_root,
            &bdir,
            min_os,
            &spm_test_ctx.with_cache_dir(effective_cache_dir),
        )?;
    }
    if !spec.core_data_models.is_empty() {
        let eff_ctx = spm_test_ctx.with_cache_dir(effective_cache_dir);
        let _ = compile_momc_cached(
            &spec.core_data_models,
            pkg_root,
            &bdir,
            &spec.module_name,
            min_os,
            &eff_ctx,
        )?;
        let cd_gen = generate_momc_sources_cached(
            &spec.core_data_models,
            pkg_root,
            &spec.module_name,
            min_os,
            Some(&spec.swift_language_mode),
            &eff_ctx,
        )?;
        let objc_srcs = cd_gen.objc_pbx_sources();
        for sf in cd_gen.swift_files {
            if !extra_generated_swift.contains(&sf) {
                extra_generated_swift.push(sf);
            }
        }
        for hd in cd_gen.objc_header_dirs {
            if !extra_generated_hdr_dirs.contains(&hd) {
                extra_generated_hdr_dirs.push(hd);
            }
        }
        extra_generated_objc.extend(objc_srcs);
    }
    if !spec.core_data_mapping_models.is_empty() {
        compile_mapc_cached(
            &spec.core_data_mapping_models,
            pkg_root,
            &bdir,
            &spm_test_ctx.with_cache_dir(effective_cache_dir),
        )?;
    }

    let binfo = build_spm_resource_bundle_info_plist(
        &spec.package_name,
        &spec.name,
        min_os,
        device_families,
        spm_test_ctx.tc,
    );
    write_bundle_info_plist_file(
        &bdir.join("Info.plist"),
        &binfo,
        spm_test_ctx.tc.platform,
        None,
    )?;

    let mut bh = Sha256::new();
    let mut bentries = Vec::new();
    collect_dir_files_sorted(&bdir, "", &mut bentries)?;
    for (rel, p) in bentries {
        bh.update(rel.as_bytes());
        bh.update(b"\0");
        let (_, d) = spm_test_ctx.stat_cache.hash_file(&p)?;
        bh.update(d);
    }
    let bdig = hex::encode(bh.finalize());
    let accessor = target_work_dir.join("resource_bundle_accessor.swift");
    fs::write(
        &accessor,
        render_swift6_sendable_bundle_module_accessor(
            &super::spm_target::spm_resource_bundle_stem(spec),
        ),
    )?;
    extra_generated_swift.push(accessor);
    Ok(Some((bname, bdir, bdig)))
}

fn build_spm_test_pbx_target(
    spec: &ResolvedSpmTarget,
    opts: &MacosDirectTestBuildOptions,
    min_os: &str,
    is_debug: bool,
    has_own_resource_bundle: bool,
) -> ResolvedPbxTarget {
    let pkg_c99 = c99_ext_identifier(&spec.package_identity);
    let mut other_swift_flags: Vec<String> = vec![
        "-DSWIFT_PACKAGE".to_string(),
        "-package-name".to_string(),
        pkg_c99,
        if has_own_resource_bundle {
            "-DSWIFT_MODULE_RESOURCE_BUNDLE_AVAILABLE".to_string()
        } else {
            "-DSWIFT_MODULE_RESOURCE_BUNDLE_UNAVAILABLE".to_string()
        },
    ];
    if is_debug {
        other_swift_flags.push("-DDEBUG".to_string());
    }
    other_swift_flags.extend(spec.swift_flags.iter().cloned());

    let mut build_settings = opts.extra_build_settings.clone();
    build_settings.insert("SWIFT_VERSION".into(), spec.swift_language_mode.clone());
    build_settings.insert("OTHER_SWIFT_FLAGS".into(), other_swift_flags.join(" "));
    build_settings.insert("ENABLE_TESTABILITY".into(), "YES".into());
    if !spec.c_flags.is_empty() {
        build_settings.insert("OTHER_CFLAGS".into(), spec.c_flags.join(" "));
    }
    if !spec.cxx_flags.is_empty() {
        build_settings.insert("OTHER_CPLUSPLUSFLAGS".into(), spec.cxx_flags.join(" "));
    }

    ResolvedPbxTarget {
        id: spec.key.clone(),
        name: spec.name.clone(),
        product_name: spec.name.clone(),
        module_name: spec.module_name.clone(),
        product_type: "com.apple.product-type.bundle.unit-test".to_string(),
        bundle_id: format!("io.xcloom.spmtests.{}", spec.module_name),
        marketing_version: "1.0".to_string(),
        current_project_version: "1".to_string(),
        deployment_target: min_os.to_string(),
        explicit_deployment_target: Some(min_os.to_string()),
        infoplist_file: None,
        info_plist_properties: Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        prefix_header: None,
        modulemap_file: None,
        sources: spec.sources.clone(),
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: Vec::new(),
        scn_assets: Vec::new(),
        sprite_atlases: Vec::new(),
        build_rules: Vec::new(),
        extra_build_rule_inputs: Vec::new(),
        copy_files: Vec::new(),
        legacy_target: None,
        shell_script_phases: Vec::new(),
        xcframeworks: Vec::new(),
        system_frameworks: spec.linker_frameworks.clone(),
        system_libraries: spec.linker_libraries.clone(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        build_settings,
        settings_diagnostics: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn compile_and_sign_standalone_spm_test_target(
    spec: &ResolvedSpmTarget,
    opts: &MacosDirectTestBuildOptions,
    pkg_root: &Path,
    confine_root: &Path,
    spm_compiled: &CompiledSpmGraphOut,
    min_os: &str,
    triple: &str,
    is_debug: bool,
    is_macos: bool,
    device_families: &[String],
    host_plugin_flags: &[String],
    spm_tuning: &SpmBuildTuning,
    products_dir: &Path,
    state_root: &Path,
    effective_cache_dir: &Path,
    empty_built_deps: &BTreeMap<String, BuiltDirectTarget>,
    spm_test_ctx: &DirectBuildCtx<'_>,
) -> Result<BuiltDirectTestBundle> {
    let tc = spm_test_ctx.tc;
    let dep_order = collect_spm_test_dep_order(spec, &spm_compiled.graph);
    let target_spm_deps: Vec<BuiltDirectSpmTarget> = dep_order
        .iter()
        .filter_map(|k| spm_compiled.built_targets.get(k).cloned())
        .collect();

    let target_work_dir = opts
        .work_dir
        .join("targets")
        .join(tc.platform.products_dir_name(&opts.configuration))
        .join(&spec.module_name);
    fs::create_dir_all(&target_work_dir)?;

    let mut extra_generated_swift: Vec<PathBuf> = Vec::new();
    let mut extra_generated_objc: Vec<PbxSourceFile> = Vec::new();
    let mut extra_generated_hdr_dirs: Vec<PathBuf> = Vec::new();
    let test_own_res_bundle = stage_spm_test_resource_bundle(
        spec,
        confine_root,
        &target_work_dir,
        min_os,
        device_families,
        effective_cache_dir,
        spm_test_ctx,
        &mut extra_generated_swift,
        &mut extra_generated_objc,
        &mut extra_generated_hdr_dirs,
    )?;

    let spm_test_target =
        build_spm_test_pbx_target(spec, opts, min_os, is_debug, test_own_res_bundle.is_some());

    let mut dep_swiftmodules: Vec<(String, PathBuf, Option<[u8; 32]>)> = Vec::new();
    let mut dep_modulemaps: Vec<PathBuf> = Vec::new();
    let mut effective_header_dirs = spec.header_search_dirs.clone();
    for hd in &extra_generated_hdr_dirs {
        if !effective_header_dirs.contains(hd) {
            effective_header_dirs.push(hd.clone());
        }
    }
    let mut target_macro_plugins: Vec<CompiledHostMacroPlugin> = Vec::new();
    let mut resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice> = Vec::new();
    for spm_art in &target_spm_deps {
        if let Some(ref hd) = spm_art.public_headers_dir
            && !effective_header_dirs.contains(hd)
        {
            effective_header_dirs.push(hd.clone());
        }
        if let Some(ref sm) = spm_art.swiftmodule_dir {
            dep_swiftmodules.push((
                spm_art.module_name.clone(),
                sm.clone(),
                spm_art.swiftmodule_digest,
            ));
        }
        if let Some(ref mm) = spm_art.modulemap_path
            && !dep_modulemaps.contains(mm)
        {
            dep_modulemaps.push(mm.clone());
        }
        for mp in &spm_art.macro_plugins {
            if !target_macro_plugins
                .iter()
                .any(|x| x.sha256_hex == mp.sha256_hex)
            {
                target_macro_plugins.push(mp.clone());
            }
        }
        for xcf in &spm_art.xcframeworks {
            if !resolved_xcframeworks
                .iter()
                .any(|x| x.xcframework_dir == xcf.xcframework_dir)
            {
                resolved_xcframeworks.push(xcf.clone());
            }
        }
    }

    let swift_files: Vec<&PbxSourceFile> = spm_test_target
        .sources
        .iter()
        .filter(|s| s.language == SourceLanguage::Swift)
        .collect();
    let mut c_family: Vec<&PbxSourceFile> = spm_test_target
        .sources
        .iter()
        .filter(|s| s.language != SourceLanguage::Swift)
        .collect();
    c_family.extend(extra_generated_objc.iter());
    let (uses_xctest, uses_swift_testing) = detect_test_frameworks(&swift_files, &c_family);

    let eff_ctx = spm_test_ctx.with_cache_dir(effective_cache_dir);
    let mut object_files: Vec<PathBuf> = Vec::new();
    if !swift_files.is_empty() || !extra_generated_swift.is_empty() {
        let swift_out = compile_swift_target_direct(
            &SwiftTargetCompileSpec {
                target: &spm_test_target,
                swift_files: &swift_files,
                extra_generated_swift: &extra_generated_swift,
                source_root: confine_root,
                target_work_dir: &target_work_dir,
                triple,
                is_debug,
                is_appex: false,
                emit_debug_info: true,
                emit_module: false,
                objc_header_name: None,
                effective_header_dirs: &effective_header_dirs,
                dep_swiftmodules: &dep_swiftmodules,
                dep_modulemaps: &dep_modulemaps,
                dep_framework_dirs: &[],
                underlying_framework_dir: None,
                resolved_xcframeworks: &resolved_xcframeworks,
                host_plugin_flags,
                target_macro_plugins: &target_macro_plugins,
                extra_c_defs: &[],
                jobs_override: None,
                budget_tier: 0,
                has_recompiled_abi_pruned_dep: target_spm_deps
                    .iter()
                    .any(|da| da.recompiled_this_build && da.abi_pruned),
            },
            &eff_ctx,
        )?;
        object_files.extend(swift_out.object_files);
    }
    if !c_family.is_empty() {
        let hdr_fp = fingerprint_header_dirs_memoized_with_repo_root(
            &effective_header_dirs,
            pkg_root,
            Some(confine_root),
            spm_test_ctx.hdr_dir_cache,
            spm_test_ctx.stat_cache,
        );
        let plat_usr_lib = tc.platform_dev_dir.join("usr/lib");
        let test_fw_dirs = test_framework_search_dirs(tc);
        let shared_c_norm =
            build_shared_c_dep_normalizer(confine_root, Some(&opts.work_dir), &eff_ctx);
        let c_objs: Vec<PathBuf> = c_family
            .par_iter()
            .map(|src| -> Result<PathBuf> {
                let (mut flags, mut unhashed) = build_spm_c_source_compile_args(
                    spec,
                    src,
                    triple,
                    &tc.sdk_path,
                    &spm_tuning.clang_opt_flag,
                    spm_tuning.llvm_lto,
                    &effective_header_dirs,
                    &dep_modulemaps,
                    &resolved_xcframeworks,
                    spm_test_ctx.shared_module_cache,
                );
                for fw in &test_fw_dirs {
                    unhashed.push("-F".into());
                    unhashed.push(fw.display().to_string());
                }
                if plat_usr_lib.is_dir() {
                    unhashed.push("-I".into());
                    unhashed.push(plat_usr_lib.display().to_string());
                }
                for cf in &src.compiler_flags {
                    flags.push(cf.clone());
                }
                compile_c_file_cached_direct_for_target(
                    &spec.name,
                    &CCompileSpec {
                        src: &src.path,
                        source_root: confine_root,
                        work_root: Some(&opts.work_dir),
                        flags: &flags,
                        unhashed_flags: &unhashed,
                        hdr_fingerprint: &hdr_fp,
                        use_global_cache: false,
                        normalizer: shared_c_norm.clone(),
                    },
                    &eff_ctx,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        object_files.extend(c_objs);
    }
    if object_files.is_empty() {
        bail!(
            "standalone SwiftPM testTarget '{}' in {} contains zero compilable source files",
            spec.name,
            pkg_root.display()
        );
    }

    let bundle_state_path = state_root.join(format!("spm-{}.xctest.json", spec.module_name));
    let prev_bstate = load_bundle_state(&bundle_state_path);

    let xctest_bundle_name = format!("{}.xctest", spec.name);
    let xctest_dir = products_dir.join(&xctest_bundle_name);
    let xctest_exec_path = if is_macos {
        let mac_dir = xctest_dir.join("Contents/MacOS");
        fs::create_dir_all(&mac_dir)?;
        mac_dir.join(&spec.name)
    } else {
        fs::create_dir_all(&xctest_dir)?;
        xctest_dir.join(&spec.name)
    };
    let xctest_res_dir = if is_macos {
        let r = xctest_dir.join("Contents/Resources");
        fs::create_dir_all(&r)?;
        r
    } else {
        xctest_dir.clone()
    };

    let (link_key, _, _) = link_target_cached_direct(
        &LinkTargetSpec {
            target: &spm_test_target,
            is_dylib: false,
            is_appex: false,
            is_unit_test: true,
            export_dynamic: false,
            bundle_loader: None,
            is_debug,
            install_name: None,
            triple,
            source_root: confine_root,
            object_files: &object_files,
            built_deps: empty_built_deps,
            dep_graph: None,
            spm_deps: &target_spm_deps,
            force_load_spm_keys: None,
            xcframeworks: &resolved_xcframeworks,
            out_path: &xctest_exec_path,
            prev_link_key: Some(&prev_bstate.link_key),
            simulator_entitlements: None,
        },
        &eff_ctx,
    )?;

    let mut embedded_digests = BTreeMap::new();
    if let Some((ref bname, ref bpath, ref bdig)) = test_own_res_bundle {
        let dst = xctest_res_dir.join(bname);
        if prev_bstate.embedded_digests.get(bname).map(String::as_str) != Some(bdig.as_str())
            || !dst.is_dir()
        {
            clone_or_copy_entry(bpath, &dst)?;
        }
        embedded_digests.insert(bname.clone(), bdig.clone());
    }
    for spm_art in &target_spm_deps {
        if let Some(ref bpath) = spm_art.resource_bundle
            && let Some(fname) = bpath.file_name().and_then(|s| s.to_str())
        {
            let d = spm_art.resource_bundle_digest.clone();
            let dst = xctest_res_dir.join(fname);
            if prev_bstate.embedded_digests.get(fname).map(String::as_str) != Some(d.as_str())
                || !dst.is_dir()
            {
                clone_or_copy_entry(bpath, &dst)?;
            }
            embedded_digests.insert(fname.to_string(), d);
        }
    }
    let xctest_fw_parent = if is_macos {
        xctest_dir.join("Contents")
    } else {
        xctest_dir.clone()
    };
    for xcf in &resolved_xcframeworks {
        if xcf.linkage == XcFrameworkLinkage::DynamicFramework {
            stage_dynamic_xcframework_into_app(xcf, &xctest_fw_parent, &spm_tuning.arch)?;
        }
        stage_xcframework_companion_bundles(xcf, &xctest_res_dir)?;
    }

    let xctest_info = build_resolved_xctest_info_plist_with_manifest(
        &spm_test_target,
        &spm_test_target.bundle_id,
        &spm_test_target.marketing_version,
        &spm_test_target.current_project_version,
        min_os,
        &tc.sdk_version,
        Some(&tc.sdk_manifest),
    )?;
    let mut plist_buf = Vec::new();
    plist::to_writer_xml(&mut plist_buf, &PlistValue::Dictionary(xctest_info.clone()))?;
    let info_hash = hash_bytes_hex(&plist_buf);
    let info_plist_path = if is_macos {
        xctest_dir.join("Contents/Info.plist")
    } else {
        xctest_dir.join("Info.plist")
    };
    if prev_bstate.info_plist_hash != info_hash || !info_plist_path.is_file() {
        write_entitlements_plist_file(&info_plist_path, &xctest_info)?;
    }

    let bundle_digest =
        hash_bytes_hex(format!("{link_key}:{info_hash}:{embedded_digests:?}").as_bytes());
    let code_sig_path = if is_macos {
        xctest_dir.join("Contents/_CodeSignature/CodeResources")
    } else {
        xctest_dir.join("_CodeSignature/CodeResources")
    };
    if prev_bstate.signed_bundle_digest != bundle_digest || !code_sig_path.is_file() {
        sign_app_tree_pure(&xctest_dir, "", &BTreeMap::new(), &SigningMaterial::AdHoc)?;
    }

    save_bundle_state(
        &bundle_state_path,
        &BundleIncrementalState {
            link_key,
            resources_key: String::new(),
            info_plist_hash: info_hash,
            embedded_digests,
            signed_bundle_digest: bundle_digest,
            strip_tag: String::new(),
            has_assets_car: false,
            ..Default::default()
        },
    )?;

    Ok(BuiltDirectTestBundle {
        target_name: spec.name.clone(),
        module_name: spec.module_name.clone(),
        xctest_bundle_path: xctest_dir,
        xctest_executable_path: xctest_exec_path,
        test_host_app_path: None,
        test_host_bundle_id: None,
        test_host_executable_path: None,
        storekit_configuration_path: None,
        products_dir: products_dir.to_path_buf(),
        uses_xctest,
        uses_swift_testing,
        skipped_tests: Vec::new(),
        selected_tests: Vec::new(),
        selection_is_allowlist: false,
    })
}

fn parse_spm_os_tuple(v: &str) -> (u32, u32) {
    let mut it = v.trim().split('.');
    let maj = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let min = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    (maj, min)
}

fn normalize_os_major_minor(raw: &str) -> Option<String> {
    let mut it = raw.trim().split('.');
    let maj = it.next()?.parse::<u32>().ok()?;
    let min = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    Some(format!("{maj}.{min}"))
}

fn detect_host_macos_major_minor() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        static HOST_VER: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
        HOST_VER
            .get_or_init(|| {
                let out = std::process::Command::new("/usr/bin/sw_vers")
                    .arg("-productVersion")
                    .output()
                    .ok()?;
                if !out.status.success() {
                    return None;
                }
                normalize_os_major_minor(&String::from_utf8_lossy(&out.stdout))
            })
            .clone()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Resolve the effective deployment target for a standalone SwiftPM `testTarget` itself.
///
/// Matches `swift test` on macOS: library dependencies compile at their declared `platforms:`
/// version (`lib_min_os`), while the test target on `ApplePlatform::MacOs` compiles at
/// `max(lib_min_os, min(host_macos, sdk_version))` unless explicitly overridden via
/// `MACOSX_DEPLOYMENT_TARGET` — allowing tests to use host-available APIs (e.g. `Task.sleep(for:)`
/// or Swift Testing) without ever emitting symbols newer than the running host macOS (which would
/// crash `dyld` when Xcode's SDK version exceeds the host OS version).
pub(super) fn resolve_standalone_spm_test_target_min_os(
    lib_min_os: &str,
    platform: ApplePlatform,
    sdk_version: &str,
    host_macos_version: Option<&str>,
    extra_build_settings: &BTreeMap<String, String>,
) -> String {
    if platform != ApplePlatform::MacOs {
        return lib_min_os.to_string();
    }
    if extra_build_settings
        .get("MACOSX_DEPLOYMENT_TARGET")
        .is_some_and(|s| !s.trim().is_empty())
    {
        return lib_min_os.to_string();
    }
    let host_cap = host_macos_version.and_then(normalize_os_major_minor);
    let sdk_cap = normalize_os_major_minor(sdk_version);
    let runtime_target = match (host_cap, sdk_cap) {
        (Some(h), Some(s)) => {
            if parse_spm_os_tuple(&h) <= parse_spm_os_tuple(&s) {
                h
            } else {
                s
            }
        }
        (Some(h), None) => h,
        (None, Some(_)) | (None, None) => return lib_min_os.to_string(),
    };
    if parse_spm_os_tuple(&runtime_target) > parse_spm_os_tuple(lib_min_os) {
        runtime_target
    } else {
        lib_min_os.to_string()
    }
}

/// Resolve the effective deployment target for standalone SwiftPM `Package.swift` unit tests.
///
/// Prefers explicit `MACOSX_DEPLOYMENT_TARGET` / `IPHONEOS_DEPLOYMENT_TARGET` overrides in
/// `extra_build_settings`, then the maximum declared `platforms:` version across `selected_tests`
/// and their transitive SwiftPM dependencies (clamped to the toolchain floor via
/// `resolve_spm_target_min_os`), falling back to a host-safe default (`14.0` on macOS, `17.0` on
/// iOS Simulator) rather than the SDK's bleeding-edge `DefaultDeploymentTarget` (which can exceed
/// the running host macOS version and fail dyld launch on newer Xcode SDKs).
pub(super) fn resolve_standalone_spm_test_min_os(
    selected_tests: &[ResolvedSpmTarget],
    spm_graph: &FullSpmGraph,
    platform: ApplePlatform,
    extra_build_settings: &BTreeMap<String, String>,
) -> String {
    let setting_key = platform.deployment_target_setting();
    if let Some(explicit) = extra_build_settings
        .get(setting_key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return explicit.to_string();
    }

    let fallback_floor = match platform {
        ApplePlatform::MacOs => "14.0",
        ApplePlatform::Ios | ApplePlatform::IosSimulator => "17.0",
        ApplePlatform::TvOs => "17.0",
        ApplePlatform::WatchOs => "10.0",
        ApplePlatform::VisionOs => "1.0",
    };

    let mut declared_max: Option<String> = None;
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = selected_tests.iter().map(|t| t.key.clone()).collect();
    for tt in selected_tests {
        if tt
            .deployment_target
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            let eff = resolve_spm_target_min_os(tt, fallback_floor, platform, false);
            if declared_max
                .as_deref()
                .is_none_or(|cur| parse_spm_os_tuple(&eff) > parse_spm_os_tuple(cur))
            {
                declared_max = Some(eff);
            }
        }
        for dk in &tt.dependency_keys {
            stack.push(dk.clone());
        }
    }
    while let Some(k) = stack.pop() {
        if !visited.insert(k.clone()) {
            continue;
        }
        if let Some(spec) = spm_graph.targets.get(&k) {
            if spec
                .deployment_target
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                let eff = resolve_spm_target_min_os(spec, fallback_floor, platform, true);
                if declared_max
                    .as_deref()
                    .is_none_or(|cur| parse_spm_os_tuple(&eff) > parse_spm_os_tuple(cur))
                {
                    declared_max = Some(eff);
                }
            }
            for dk in &spec.dependency_keys {
                stack.push(dk.clone());
            }
        }
    }

    declared_max.unwrap_or_else(|| fallback_floor.to_string())
}

/// Compile and sign all selected `testTarget`s of a standalone SwiftPM `Package.swift` directory
/// (without requiring an `.xcodeproj`) into `.xctest` bundles for `macosx` or `iphonesimulator`.
pub(super) fn build_standalone_spm_direct_tests(
    opts: &MacosDirectTestBuildOptions,
    resolved_project_path: &Path,
    xctest_agent_bin: &Path,
    ctx: &DirectBuildCtx<'_>,
    t_total: Instant,
) -> Result<MacosDirectTestBuildResult> {
    let tc = ctx.tc;
    let stat_cache = ctx.stat_cache;
    let hdr_dir_cache = ctx.hdr_dir_cache;
    let counters = ctx.counters;
    let pkg_root_raw = if resolved_project_path.is_file() {
        resolved_project_path
            .parent()
            .unwrap_or(resolved_project_path)
            .to_path_buf()
    } else {
        resolved_project_path.to_path_buf()
    };
    let pkg_root = fs::canonicalize(&pkg_root_raw).unwrap_or(pkg_root_raw);
    let confine_root = resolve_standalone_spm_confine_root(
        &pkg_root,
        opts.workspace_confine_root.as_deref(),
        opts.allow_untrusted_plugins,
    )?;
    let effective_source_packages_dirs =
        standalone_spm_effective_source_packages_dirs(&pkg_root, &opts.cloned_source_packages_dirs);
    let is_debug = opts.configuration.eq_ignore_ascii_case("debug");

    let shared_module_cache = resolve_build_module_cache_dir(
        &opts.cache_dir,
        opts.global_cache_dir.as_deref(),
        opts.allow_untrusted_plugins,
        "module-cache",
    );
    fs::create_dir_all(&shared_module_cache)?;
    let session_file = opts.work_dir.join("Session.modulevalidation");
    let _ = fs::write(&session_file, b"");

    if !opts.allow_untrusted_plugins {
        crate::spm_macros::enforce_zero_trust_spm_tree(
            &pkg_root,
            &confine_root,
            Some(&opts.work_dir),
            true,
        )?;
    }
    let (sandbox, flag_policy) = resolve_direct_macos_sandbox_and_policy(
        crate::sandbox::SandboxMode::Auto,
        opts.allow_untrusted_plugins,
        &confine_root,
        &opts.work_dir,
        &opts.cache_dir,
        opts.global_cache_dir.as_deref(),
        &shared_module_cache,
        &effective_source_packages_dirs,
        tc,
    )?;

    let spm_graph = load_full_spm_graph_with_root_tests(
        &tc.swift_bin,
        &tc.developer_dir,
        &tc.swift_version,
        &opts.cache_dir,
        opts.global_cache_dir.as_deref(),
        &confine_root,
        std::slice::from_ref(&pkg_root),
        &[],
        &[],
        &effective_source_packages_dirs,
        opts.platform,
        is_debug,
        opts.allow_untrusted_plugins,
    )?;

    let selected_tests = select_standalone_spm_test_targets(
        &spm_graph,
        &pkg_root,
        opts.scheme_or_target.as_deref(),
    )?;
    let avail_spm_targets: Vec<(&str, &str, &str)> = selected_tests
        .iter()
        .map(|t| (t.name.as_str(), t.name.as_str(), t.module_name.as_str()))
        .collect();
    let eff_specs = opts.effective_filter_specs();
    super::tests_build::validate_direct_filter_specs_against_aliases(
        &avail_spm_targets,
        &eff_specs,
        &opts.swift_testing_filter_ids,
    )?;

    let mut dep_roots: Vec<String> = Vec::new();
    for tt in &selected_tests {
        for dk in &tt.dependency_keys {
            if !dep_roots.contains(dk) {
                dep_roots.push(dk.clone());
            }
        }
    }

    let min_os = resolve_standalone_spm_test_min_os(
        &selected_tests,
        &spm_graph,
        tc.platform,
        &opts.extra_build_settings,
    );
    let host_macos_ver = (tc.platform == ApplePlatform::MacOs)
        .then(detect_host_macos_major_minor)
        .flatten();
    let test_min_os = resolve_standalone_spm_test_target_min_os(
        &min_os,
        tc.platform,
        &tc.sdk_version,
        host_macos_ver.as_deref(),
        &opts.extra_build_settings,
    );
    let target_arch = macos_direct_target_arch(tc.platform, &opts.extra_build_settings);
    let primary_test_swift_ver = selected_tests
        .first()
        .map(|t| normalize_xcode_swift_language_mode(&t.swift_language_mode))
        .unwrap_or_else(|| "6".to_string());
    let _ = try_seed_prebaked_sdk_pcm_cache(
        &shared_module_cache,
        &PrebakedPcmSpec::from_toolchain(
            tc,
            &target_arch,
            &test_min_os,
            &primary_test_swift_ver,
            is_debug,
            is_debug,
            &[],
            &shared_module_cache,
        ),
    );
    let triple = macos_direct_target_triple_for_arch(tc.platform, &target_arch, &test_min_os);
    let tc_domain = compute_object_cache_toolchain_digest(
        &tc.swift_version,
        &tc.clang_version,
        &tc.sdk_version,
        &tc.sdk_build_version,
        &triple,
    );
    let host_plugin_dirs =
        discover_host_swift_plugin_dirs(Some(tc.swiftc_bin.as_path()), Some(&tc.sdk_path));
    let host_plugin_flags = swiftc_host_plugin_args(&host_plugin_dirs);
    let spm_tuning =
        SpmBuildTuning::from_build_settings(&opts.extra_build_settings, is_debug, &target_arch);

    let mat_dir = opts.work_dir.join("cas-mat");
    let spm_test_ctx = DirectBuildCtx {
        tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &opts.cache_dir,
        global_cache_dir: opts.global_cache_dir.as_deref(),
        shared_module_cache: &shared_module_cache,
        session_file: Some(&session_file),
        sandbox: Some(&sandbox),
        flag_policy: Some(&flag_policy),
        stat_cache,
        hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &effective_source_packages_dirs,
        index_store_path: None,
        mat_dir: Some(&mat_dir),
    };
    let empty_delegated = BTreeSet::new();
    let spm_compiled = if !dep_roots.is_empty() {
        compile_full_spm_graph_direct(
            spm_graph,
            &SpmGraphCompileSpec {
                pbx_targets: &[],
                delegated_target_ids: &empty_delegated,
                extra_spm_roots: &dep_roots,
                app_target_id: "",
                project_path: None,
                source_root: &confine_root,
                work_root: &opts.work_dir,
                min_os: &min_os,
                repo_min_dt: None,
                is_debug,
                tuning: &spm_tuning,
                allow_untrusted_plugins: opts.allow_untrusted_plugins,
                trusted_scripts: opts.allow_untrusted_plugins && opts.allow_run_scripts,
                configuration: &opts.configuration,
                generate_dsyms: false,
                script_env: &opts.script_env,
                host_plugin_flags: &host_plugin_flags,
                phase2_origin: None,
            },
            &spm_test_ctx,
        )?
    } else {
        CompiledSpmGraphOut {
            graph: spm_graph,
            built_targets: BTreeMap::new(),
            dynamic_frameworks: BTreeMap::new(),
            precompiled_pbx: BTreeMap::new(),
            trace_spans: Vec::new(),
            phase2_intervals: Vec::new(),
        }
    };

    let config_scope = opts.platform.products_dir_name(&opts.configuration);
    let products_dir = opts.work_dir.join("Products").join(&config_scope);
    fs::create_dir_all(&products_dir)?;
    let state_root = opts.work_dir.join("state").join(&config_scope);
    fs::create_dir_all(&state_root)?;
    let effective_cache_dir = opts.global_cache_dir.as_deref().unwrap_or(&opts.cache_dir);

    let mut built_bundles: Vec<BuiltDirectTestBundle> = Vec::new();
    let empty_built_deps: BTreeMap<String, BuiltDirectTarget> = BTreeMap::new();
    let is_macos = tc.platform == ApplePlatform::MacOs;
    let device_families = resolve_target_devices(tc.platform, None);

    for spec in &selected_tests {
        let bundle = compile_and_sign_standalone_spm_test_target(
            spec,
            opts,
            &pkg_root,
            &confine_root,
            &spm_compiled,
            &test_min_os,
            &triple,
            is_debug,
            is_macos,
            &device_families,
            &host_plugin_flags,
            &spm_tuning,
            &products_dir,
            &state_root,
            effective_cache_dir,
            &empty_built_deps,
            &spm_test_ctx,
        )?;
        built_bundles.push(bundle);
    }

    let swift_testing_runner_bin = if built_bundles.iter().any(|b| b.uses_swift_testing) {
        super::swift_testing_runner::ensure_swift_testing_runner_bin(tc, effective_cache_dir)?
    } else {
        None
    };

    counters.join_bg_cas();
    stat_cache.save_if_dirty();
    Ok(MacosDirectTestBuildResult {
        engine: "direct".to_string(),
        project_kind: LinuxProjectKind::SwiftPackage,
        platform: tc.platform.as_str().to_string(),
        developer_dir: tc.developer_dir.clone(),
        sdk_path: tc.sdk_path.clone(),
        xctest_agent_bin: xctest_agent_bin.to_path_buf(),
        swift_testing_runner_bin,
        swift_testing_inject_dylib: None,
        xctest_host_inject_dylib: None,
        platform_frameworks_dir: tc.platform_dev_dir.join("Library/Frameworks"),
        platform_private_frameworks_dir: tc.platform_dev_dir.join("Library/PrivateFrameworks"),
        platform_usr_lib_dir: tc.platform_dev_dir.join("usr/lib"),
        products_dir,
        bundles: built_bundles,
        test_env: BTreeMap::new(),
        test_args: Vec::new(),
        build_seconds: t_total.elapsed().as_secs_f64(),
        cas_hits: counters.hits.load(Ordering::Relaxed),
        cas_misses: counters.misses.load(Ordering::Relaxed),
        compiled_spm_targets: counters.compiled_spm.load(Ordering::Relaxed),
        cached_spm_targets: counters.cached_spm.load(Ordering::Relaxed),
        warnings: Vec::new(),
        diagnostics: counters.take_diagnostics(),
        used_global_cas_entries: counters.take_used_global_entries(),
        delegated_targets: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_spm_target(key: &str, dt: Option<&str>, deps: &[&str]) -> ResolvedSpmTarget {
        ResolvedSpmTarget {
            key: key.into(),
            package_identity: "pkg".into(),
            package_name: "Pkg".into(),
            package_root: PathBuf::from("/tmp/pkg"),
            name: key.into(),
            module_name: key.into(),
            target_type: SpmTargetType::Test,
            target_dir: PathBuf::from("/tmp/pkg/Tests"),
            public_headers_dir: None,
            sources: Vec::new(),
            header_search_dirs: Vec::new(),
            resources: Vec::new(),
            copy_resources: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            dependency_keys: deps.iter().map(|s| (*s).to_string()).collect(),
            has_unrepresented_host_deps: false,
            plugin_usages: Vec::new(),
            swift_language_mode: "5".into(),
            deployment_target: dt.map(str::to_string),
            package_access: false,
            swift_flags: Vec::new(),
            c_flags: Vec::new(),
            cxx_flags: Vec::new(),
            c_language_standard: None,
            cxx_language_standard: None,
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
            binary_xcframework_path: None,
            system_modulemap_path: None,
        }
    }

    #[test]
    fn standalone_spm_test_min_os_honors_platforms_transitive_max_and_overrides() {
        let mut graph = FullSpmGraph::default();
        let dep = fake_spm_target("pkg::Lib", Some("13.0"), &[]);
        let tt = fake_spm_target("pkg::LibTests", Some("11.0"), &["pkg::Lib"]);
        graph.targets.insert(dep.key.clone(), dep);
        graph.targets.insert(tt.key.clone(), tt.clone());

        assert_eq!(
            resolve_standalone_spm_test_min_os(
                std::slice::from_ref(&tt),
                &graph,
                ApplePlatform::MacOs,
                &BTreeMap::new(),
            ),
            "13.0"
        );

        // Package declaring `.macOS(.v11)` (like AudioKit) stays at 11.0, never jumping to SDK 27.2.
        let ak = fake_spm_target("ak::AudioKitTests", Some("11.0"), &[]);
        let mut ak_graph = FullSpmGraph::default();
        ak_graph.targets.insert(ak.key.clone(), ak.clone());
        assert_eq!(
            resolve_standalone_spm_test_min_os(
                &[ak],
                &ak_graph,
                ApplePlatform::MacOs,
                &BTreeMap::new(),
            ),
            "11.0"
        );

        // Package omitting `platforms:` gets a host-safe default floor (`14.0` macOS / `17.0` iOS).
        let bare = fake_spm_target("bare::Tests", None, &[]);
        let bare_graph = FullSpmGraph::default();
        assert_eq!(
            resolve_standalone_spm_test_min_os(
                std::slice::from_ref(&bare),
                &bare_graph,
                ApplePlatform::MacOs,
                &BTreeMap::new(),
            ),
            "14.0"
        );
        assert_eq!(
            resolve_standalone_spm_test_min_os(
                &[bare],
                &bare_graph,
                ApplePlatform::IosSimulator,
                &BTreeMap::new(),
            ),
            "17.0"
        );

        // Explicit MACOSX_DEPLOYMENT_TARGET override wins.
        let mut overrides = BTreeMap::new();
        overrides.insert("MACOSX_DEPLOYMENT_TARGET".into(), "15.2".into());
        assert_eq!(
            resolve_standalone_spm_test_min_os(&[tt], &graph, ApplePlatform::MacOs, &overrides),
            "15.2"
        );

        // macOS test targets clamp to min(host_macos, sdk_version) so Xcode 27.2 SDK on macOS 26.6
        // compiles tests for 26.6 (supporting host APIs like Task.sleep without dyld 27.2 crashes).
        assert_eq!(
            resolve_standalone_spm_test_target_min_os(
                "11.0",
                ApplePlatform::MacOs,
                "27.2",
                Some("26.6.2"),
                &BTreeMap::new(),
            ),
            "26.6"
        );
        assert_eq!(
            resolve_standalone_spm_test_target_min_os(
                "11.0",
                ApplePlatform::MacOs,
                "15.4",
                Some("26.6.2"),
                &BTreeMap::new(),
            ),
            "15.4"
        );
        assert_eq!(
            resolve_standalone_spm_test_target_min_os(
                "15.2",
                ApplePlatform::MacOs,
                "27.2",
                Some("26.6.2"),
                &overrides,
            ),
            "15.2"
        );
    }

    #[test]
    fn stage_spm_test_resource_bundle_compiles_ib_keeps_copy_verbatim_and_fails_without_ibtool() {
        let td = tempfile::tempdir().unwrap();
        let pkg_root = td.path().join("SoloTestPkg");
        let test_dir = pkg_root.join("Tests/SoloLibTests");
        fs::create_dir_all(test_dir.join("en.lproj")).unwrap();
        let xib = test_dir.join("Fixture.xib");
        let sb = test_dir.join("en.lproj/Flow.storyboard");
        let copied = test_dir.join("Raw.xib");
        fs::write(&xib, "<document type='xib'/>").unwrap();
        fs::write(&sb, "<document type='storyboard'/>").unwrap();
        fs::write(&copied, "<document raw='1'/>").unwrap();

        let cache_dir = td.path().join("cache");
        let work_dir = td.path().join("work");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&work_dir).unwrap();
        let stat_cache = StatHashCache::load(&cache_dir);
        let hdr_cache = Mutex::new(BTreeMap::new());
        let counters = CasCounters::default();
        let families = vec!["iphone".to_string(), "ipad".to_string()];

        let mut spec = fake_spm_target("solo-test-pkg::Solo-LibTests", Some("17.0"), &[]);
        spec.package_name = "solo-test-pkg".into();
        spec.name = "Solo-LibTests".into();
        spec.module_name = "Solo_LibTests".into();
        spec.package_root = pkg_root.clone();
        spec.target_dir = test_dir.clone();
        spec.target_type = SpmTargetType::Test;
        spec.resources = vec![
            PbxResourceItem::BundleFile(xib.clone()),
            PbxResourceItem::LocalizedFile {
                lang: "en".into(),
                path: sb.clone(),
            },
        ];
        spec.copy_resources = vec![copied.clone()];

        // 1. Missing `ibtool_bin` fails closed with `DirectUnsupportedError`.
        let tc_no_ib = super::super::tests::synthetic_test_toolchain(td.path(), None);
        let ctx_no_ib = DirectBuildCtx {
            tc: &tc_no_ib,
            tc_domain: None,
            cache_dir: &cache_dir,
            global_cache_dir: None,
            shared_module_cache: td.path(),
            session_file: None,
            sandbox: None,
            flag_policy: None,
            stat_cache: &stat_cache,
            hdr_dir_cache: &hdr_cache,
            budget: None,
            pcm_gate: None,
            counters: &counters,
            cocoapods_state_digest: None,
            source_packages_dirs: &[],
            index_store_path: None,
            mat_dir: None,
        };
        let mut gen_swift = Vec::new();
        let mut gen_objc = Vec::new();
        let mut gen_hdrs = Vec::new();
        let err = stage_spm_test_resource_bundle(
            &spec,
            &pkg_root,
            &work_dir,
            "17.0",
            &families,
            &cache_dir,
            &ctx_no_ib,
            &mut gen_swift,
            &mut gen_objc,
            &mut gen_hdrs,
        )
        .unwrap_err();
        assert!(
            crate::unsupported::DirectUnsupportedError::find(&err).is_some()
                && format!("{err:#}").contains("[interface-builder]"),
            "missing ibtool in standalone test resource staging must fail closed, got: {err:#}"
        );

        // 2. Stub `ibtool` compiles `.xib` -> `.nib`, localized `.storyboard` ->
        //    `en.lproj/*.storyboardc`, and keeps `.copy(...)` verbatim.
        let fake_ibtool = td.path().join("fake-test-ibtool.sh");
        xcloom_test_support::write_cached_stub_script(
            &fake_ibtool,
            r#"#!/bin/sh
set -eu
mode=""
out_dir=""
module=""
inp=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --compilation-directory) mode="compile"; out_dir="$2"; shift 2 ;;
    --link) mode="link"; out_dir="$2"; shift 2 ;;
    --module) module="$2"; shift 2 ;;
    --minimum-deployment-target|--target-device) shift 2 ;;
    --errors|--warnings|--notices|--auto-activate-custom-fonts) shift ;;
    *) inp="$1"; shift ;;
  esac
done
if [ "$mode" = "compile" ]; then
  case "$inp" in
    *.xib)
      base=$(basename "$inp" .xib)
      printf 'test-nib:%s' "$module" > "$out_dir/$base.nib"
      ;;
    *.storyboard)
      base=$(basename "$inp" .storyboard)
      mkdir -p "$out_dir/$base.storyboardc"
      printf 'test-sbc:%s' "$module" > "$out_dir/$base.storyboardc/Info.plist"
      ;;
  esac
elif [ "$mode" = "link" ]; then
  base=$(basename "$inp")
  cp -R "$inp" "$out_dir/$base"
fi
"#,
        );
        let mut tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
        tc.ibtool_bin = Some(fake_ibtool);
        let ctx = DirectBuildCtx {
            tc: &tc,
            ..ctx_no_ib
        };
        let staged = stage_spm_test_resource_bundle(
            &spec,
            &pkg_root,
            &work_dir,
            "17.0",
            &families,
            &cache_dir,
            &ctx,
            &mut gen_swift,
            &mut gen_objc,
            &mut gen_hdrs,
        )
        .expect("standalone test resource bundle staging with ibtool must succeed")
        .expect("expected bundle output");
        let bdir = staged.1;
        assert_eq!(
            fs::read_to_string(bdir.join("Fixture.nib")).unwrap(),
            "test-nib:solo-test-pkg_Solo-LibTests"
        );
        assert!(!bdir.join("Fixture.xib").exists());
        assert_eq!(
            fs::read_to_string(bdir.join("en.lproj/Flow.storyboardc/Info.plist")).unwrap(),
            "test-sbc:solo-test-pkg_Solo-LibTests"
        );
        assert!(!bdir.join("en.lproj/Flow.storyboard").exists());
        assert_eq!(
            fs::read_to_string(bdir.join("Raw.xib")).unwrap(),
            "<document raw='1'/>"
        );
        assert!(!bdir.join("Raw.nib").exists());

        // 3. Duplicate flattened `.xib` in standalone testTarget fails closed.
        fs::create_dir_all(test_dir.join("Sub")).unwrap();
        let dup_xib = test_dir.join("Sub/Fixture.xib");
        fs::write(&dup_xib, "<document dup='1'/>").unwrap();
        let mut dup_spec = spec.clone();
        dup_spec
            .resources
            .push(PbxResourceItem::BundleFile(dup_xib));
        let err_dup = stage_spm_test_resource_bundle(
            &dup_spec,
            &pkg_root,
            &work_dir,
            "17.0",
            &families,
            &cache_dir,
            &ctx,
            &mut gen_swift,
            &mut gen_objc,
            &mut gen_hdrs,
        )
        .unwrap_err();
        let msg_dup = format!("{err_dup:#}");
        assert!(
            msg_dup.contains("multiple resources named 'Fixture.xib' in target 'Solo-LibTests'"),
            "duplicate .xib in standalone test target must fail closed, got: {msg_dup}"
        );
    }
}
