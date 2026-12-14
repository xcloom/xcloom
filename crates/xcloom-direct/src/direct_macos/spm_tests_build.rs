//! Standalone SwiftPM `Package.swift` unit-test bundle compilation (`build_standalone_spm_direct_tests`).

use super::bundle::{
    load_bundle_state, save_bundle_state, stage_spm_resource_bundles_into_dir,
    BundleIncrementalState,
};
use super::clang_compile::{
    build_shared_c_dep_normalizer, compile_c_file_cached_direct_for_target, CCompileSpec,
};
use super::keys::{collect_dir_files_sorted, hash_bytes_hex};
use super::link::{link_target_cached_direct, BuiltDirectTarget, LinkTargetSpec};
use super::resources::{generate_momc_sources_cached, sync_bundle_info_plist_if_changed};
use super::spm_build::{
    compile_full_spm_graph_direct, fingerprint_header_dirs_memoized_with_repo_root,
    resolve_spm_target_min_os, BuiltDirectSpmTarget, CompiledSpmGraphOut, SpmGraphCompileSpec,
};
use super::spm_target::build_spm_c_source_compile_args;
use super::swift_compile::{compile_swift_target_direct, SwiftTargetCompileSpec};
use super::tests_build::{
    detect_test_frameworks, BuiltDirectTestBundle, MacosDirectTestBuildOptions,
    MacosDirectTestBuildResult,
};
use super::toolchain::{resolve_target_devices, test_framework_search_dirs, SpmBuildTuning};
use super::DirectBuildCtx;
use crate::pbxproj_build::{
    build_resolved_xctest_info_plist_with_manifest, c99_ext_identifier, LinuxProjectKind,
    PbxSourceFile, ResolvedPbxTarget, SourceLanguage,
};
use crate::spm_graph::{FullSpmGraph, ResolvedSpmTarget, SpmTargetType};
use crate::spm_macros::render_swift6_sendable_bundle_module_accessor;
use crate::xcframework::{
    stage_dynamic_xcframework_into_app, stage_xcframework_companion_bundles,
    ResolvedXcFrameworkSlice, XcFrameworkLinkage,
};
use anyhow::{bail, Result};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Instant;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_sign::{sign_app_tree_pure, SigningMaterial};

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

#[derive(Debug, Default)]
struct StagedSpmTestResources {
    own_bundle: Option<(String, PathBuf, String)>,
    extra_generated_swift: Vec<PathBuf>,
    extra_generated_objc: Vec<PbxSourceFile>,
    extra_generated_hdr_dirs: Vec<PathBuf>,
}

struct StandaloneSpmTestEnv<'a> {
    opts: &'a MacosDirectTestBuildOptions,
    pkg_root: &'a Path,
    confine_root: &'a Path,
    spm_compiled: &'a CompiledSpmGraphOut,
    min_os: &'a str,
    triple: &'a str,
    is_debug: bool,
    is_macos: bool,
    device_families: &'a [String],
    host_plugin_flags: &'a [String],
    spm_tuning: &'a SpmBuildTuning,
    products_dir: &'a Path,
    state_root: &'a Path,
    effective_cache_dir: &'a Path,
    empty_built_deps: &'a BTreeMap<String, BuiltDirectTarget>,
    spm_test_ctx: &'a DirectBuildCtx<'a>,
}

fn stage_spm_test_resource_bundle(
    spec: &ResolvedSpmTarget,
    pkg_root: &Path,
    target_work_dir: &Path,
    min_os: &str,
    device_families: &[String],
    effective_cache_dir: &Path,
    spm_test_ctx: &DirectBuildCtx<'_>,
) -> Result<StagedSpmTestResources> {
    let mut out = StagedSpmTestResources::default();
    if spec.resources.is_empty()
        && spec.copy_resources.is_empty()
        && spec.core_data_models.is_empty()
        && spec.core_data_mapping_models.is_empty()
    {
        return Ok(out);
    }
    let bname = super::spm_target::spm_resource_bundle_name(spec);
    let bdir = target_work_dir.join(&bname);
    if bdir.exists() {
        let _ = fs::remove_dir_all(&bdir);
    }
    let eff_ctx = spm_test_ctx.with_cache_dir(effective_cache_dir);
    let expected_name = Some(bname.clone());
    let (_, gen_sym) = super::spm_target::build_spm_resource_bundle(
        &super::spm_target::SpmResourceBundleSpec {
            spec,
            source_root: pkg_root,
            out_dir: target_work_dir,
            expected_resource_bundle_name: &expected_name,
            min_os,
            device_families,
            has_swift_sources: false,
        },
        &eff_ctx,
    )?;
    if let Some(sym) = gen_sym {
        out.extra_generated_swift.push(sym);
    }
    if !spec.core_data_models.is_empty() {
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
            if !out.extra_generated_swift.contains(&sf) {
                out.extra_generated_swift.push(sf);
            }
        }
        for hd in cd_gen.objc_header_dirs {
            if !out.extra_generated_hdr_dirs.contains(&hd) {
                out.extra_generated_hdr_dirs.push(hd);
            }
        }
        out.extra_generated_objc.extend(objc_srcs);
    }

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
    out.extra_generated_swift.push(accessor);
    out.own_bundle = Some((bname, bdir, bdig));
    Ok(out)
}

fn join_shell_words<'a>(words: impl IntoIterator<Item = &'a str>) -> String {
    let mut out = String::new();
    for (idx, word) in words.into_iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let needs_quote = word.is_empty()
            || word
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\'));
        if !needs_quote {
            out.push_str(word);
        } else {
            out.push('"');
            for c in word.chars() {
                if matches!(c, '"' | '\\') {
                    out.push('\\');
                }
                out.push(c);
            }
            out.push('"');
        }
    }
    out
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
    build_settings.insert(
        "OTHER_SWIFT_FLAGS".into(),
        join_shell_words(other_swift_flags.iter().map(String::as_str)),
    );
    build_settings.insert("ENABLE_TESTABILITY".into(), "YES".into());
    if !spec.c_flags.is_empty() {
        build_settings.insert(
            "OTHER_CFLAGS".into(),
            join_shell_words(spec.c_flags.iter().map(String::as_str)),
        );
    }
    if !spec.cxx_flags.is_empty() {
        // `build_clang_flags_pure` uses Xcode replacement semantics for `OTHER_CPLUSPLUSFLAGS`,
        // so combine `c_flags` followed by `cxx_flags` (matching `spm_target::clang`) to keep
        // SwiftPM C defines/flags when compiling C++ / ObjC++ sources.
        build_settings.insert(
            "OTHER_CPLUSPLUSFLAGS".into(),
            join_shell_words(
                spec.c_flags
                    .iter()
                    .chain(spec.cxx_flags.iter())
                    .map(String::as_str),
            ),
        );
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
        generate_infoplist: true,
        sources: spec.sources.clone(),
        system_frameworks: spec.linker_frameworks.clone(),
        weak_system_frameworks: Vec::new(),
        system_libraries: spec.linker_libraries.clone(),
        build_settings,
        ..Default::default()
    }
}

fn compile_and_sign_standalone_spm_test_target(
    spec: &ResolvedSpmTarget,
    env: &StandaloneSpmTestEnv<'_>,
) -> Result<BuiltDirectTestBundle> {
    let opts = env.opts;
    let pkg_root = env.pkg_root;
    let confine_root = env.confine_root;
    let spm_compiled = env.spm_compiled;
    let min_os = env.min_os;
    let triple = env.triple;
    let is_debug = env.is_debug;
    let host_plugin_flags = env.host_plugin_flags;
    let spm_tuning = env.spm_tuning;
    let effective_cache_dir = env.effective_cache_dir;
    let spm_test_ctx = env.spm_test_ctx;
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

    let StagedSpmTestResources {
        own_bundle: test_own_res_bundle,
        extra_generated_swift,
        extra_generated_objc,
        extra_generated_hdr_dirs,
    } = stage_spm_test_resource_bundle(
        spec,
        confine_root,
        &target_work_dir,
        min_os,
        env.device_families,
        effective_cache_dir,
        spm_test_ctx,
    )?;

    let spm_test_target =
        build_spm_test_pbx_target(spec, opts, min_os, is_debug, test_own_res_bundle.is_some());

    let mut dep_swiftmodules: Vec<(String, PathBuf, Option<[u8; 32]>)> = Vec::new();
    let mut dep_modulemaps: Vec<PathBuf> = Vec::new();
    let mut dep_framework_dirs: Vec<PathBuf> = Vec::new();
    let mut effective_header_dirs = spec.header_search_dirs.clone();
    for hd in &extra_generated_hdr_dirs {
        if !effective_header_dirs.contains(hd) {
            effective_header_dirs.push(hd.clone());
        }
    }
    let _ = super::pbx_compile::merge_spm_compile_search_inputs(
        &target_spm_deps,
        &[],
        &mut dep_swiftmodules,
        &mut dep_modulemaps,
        &mut dep_framework_dirs,
        &mut effective_header_dirs,
    );
    let target_macro_plugins =
        super::pbx_compile::collect_spm_macro_plugins(&target_spm_deps, true);
    let mut resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice> = Vec::new();
    for spm_art in &target_spm_deps {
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

    link_and_sign_standalone_spm_test_bundle(
        spec,
        env,
        &CompiledSpmTestTarget {
            pbx_target: &spm_test_target,
            object_files: &object_files,
            target_spm_deps: &target_spm_deps,
            resolved_xcframeworks: &resolved_xcframeworks,
            own_res_bundle: test_own_res_bundle.as_ref(),
            uses_xctest,
            uses_swift_testing,
        },
    )
}

struct CompiledSpmTestTarget<'a> {
    pbx_target: &'a ResolvedPbxTarget,
    object_files: &'a [PathBuf],
    target_spm_deps: &'a [BuiltDirectSpmTarget],
    resolved_xcframeworks: &'a [ResolvedXcFrameworkSlice],
    own_res_bundle: Option<&'a (String, PathBuf, String)>,
    uses_xctest: bool,
    uses_swift_testing: bool,
}

fn link_and_sign_standalone_spm_test_bundle(
    spec: &ResolvedSpmTarget,
    env: &StandaloneSpmTestEnv<'_>,
    compiled: &CompiledSpmTestTarget<'_>,
) -> Result<BuiltDirectTestBundle> {
    let eff_ctx = env.spm_test_ctx.with_cache_dir(env.effective_cache_dir);
    let tc = env.spm_test_ctx.tc;
    let is_macos = env.is_macos;
    let is_debug = env.is_debug;
    let min_os = env.min_os;
    let triple = env.triple;
    let confine_root = env.confine_root;
    let spm_tuning = env.spm_tuning;
    let products_dir = env.products_dir;
    let state_root = env.state_root;
    let empty_built_deps = env.empty_built_deps;
    let spm_test_target = compiled.pbx_target;
    let object_files = compiled.object_files;
    let target_spm_deps = compiled.target_spm_deps;
    let resolved_xcframeworks = compiled.resolved_xcframeworks;
    let test_own_res_bundle = compiled.own_res_bundle;
    let uses_xctest = compiled.uses_xctest;
    let uses_swift_testing = compiled.uses_swift_testing;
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
            target: spm_test_target,
            is_dylib: false,
            is_appex: false,
            is_unit_test: true,
            export_dynamic: false,
            bundle_loader: None,
            is_debug,
            install_name: None,
            triple,
            source_root: confine_root,
            object_files,
            built_deps: empty_built_deps,
            dep_graph: None,
            spm_deps: target_spm_deps,
            force_load_spm_keys: None,
            xcframeworks: resolved_xcframeworks,
            out_path: &xctest_exec_path,
            prev_link_key: Some(&prev_bstate.link_key),
            simulator_entitlements: None,
        },
        &eff_ctx,
    )?;

    let mut embedded_digests = BTreeMap::new();
    if let Some((bname, bpath, bdig)) = test_own_res_bundle {
        let dst = xctest_res_dir.join(bname);
        if prev_bstate.embedded_digests.get(bname).map(String::as_str) != Some(bdig.as_str())
            || !dst.is_dir()
        {
            clone_or_copy_entry(bpath, &dst)?;
        }
        embedded_digests.insert(bname.clone(), bdig.clone());
    }
    stage_spm_resource_bundles_into_dir(
        target_spm_deps,
        None,
        &xctest_res_dir,
        &prev_bstate.embedded_digests,
        &mut embedded_digests,
        false,
        false,
    )?;
    let xctest_fw_parent = if is_macos {
        xctest_dir.join("Contents")
    } else {
        xctest_dir.clone()
    };
    for xcf in resolved_xcframeworks {
        if xcf.linkage == XcFrameworkLinkage::DynamicFramework {
            stage_dynamic_xcframework_into_app(xcf, &xctest_fw_parent, &spm_tuning.arch)?;
        }
        stage_xcframework_companion_bundles(xcf, &xctest_res_dir)?;
    }

    let xctest_info = build_resolved_xctest_info_plist_with_manifest(
        spm_test_target,
        &spm_test_target.bundle_id,
        &spm_test_target.marketing_version,
        &spm_test_target.current_project_version,
        min_os,
        &tc.sdk_version,
        Some(&tc.sdk_manifest),
    )?;
    let info_plist_path = if is_macos {
        xctest_dir.join("Contents/Info.plist")
    } else {
        xctest_dir.join("Info.plist")
    };
    let (info_hash, _) = sync_bundle_info_plist_if_changed(
        &info_plist_path,
        &xctest_info,
        tc.platform,
        &spm_test_target.build_settings,
        &prev_bstate.info_plist_hash,
    )?;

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
    let ws = super::spm_pkg_build::prepare_standalone_spm_workspace(
        &super::spm_pkg_build::StandaloneSpmWorkspaceReq {
            resolved_project_path,
            workspace_confine_root: opts.workspace_confine_root.as_deref(),
            cloned_source_packages_dirs: &opts.cloned_source_packages_dirs,
            configuration: &opts.configuration,
            work_dir: &opts.work_dir,
            cache_dir: &opts.cache_dir,
            global_cache_dir: opts.global_cache_dir.as_deref(),
            platform: opts.platform,
            allow_untrusted_plugins: opts.allow_untrusted_plugins,
            sandbox_mode: crate::sandbox::SandboxMode::Auto,
            include_root_tests: true,
        },
        tc,
    )?;

    let selected_tests = select_standalone_spm_test_targets(
        &ws.spm_graph,
        &ws.pkg_root,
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
        &ws.spm_graph,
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
    let tc_prep = super::spm_pkg_build::prepare_standalone_spm_target_toolchain(
        tc,
        &opts.extra_build_settings,
        &selected_tests,
        &test_min_os,
        ws.is_debug,
        &ws.shared_module_cache,
    );
    let spm_tuning = SpmBuildTuning::from_build_settings(
        &opts.extra_build_settings,
        ws.is_debug,
        &tc_prep.target_arch,
    )
    .for_test_dependencies();

    let spm_test_ctx = DirectBuildCtx {
        tc,
        tc_domain: Some(&tc_prep.tc_domain),
        cache_dir: &opts.cache_dir,
        global_cache_dir: opts.global_cache_dir.as_deref(),
        shared_module_cache: &ws.shared_module_cache,
        session_file: Some(&ws.session_file),
        sandbox: Some(&ws.sandbox),
        flag_policy: Some(&ws.flag_policy),
        stat_cache,
        hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &ws.effective_source_packages_dirs,
        index_store_path: None,
        mat_dir: Some(&ws.mat_dir),
    };
    let pkg_root = ws.pkg_root;
    let confine_root = ws.confine_root;
    let is_debug = ws.is_debug;
    let triple = tc_prep.triple;
    let host_plugin_flags = tc_prep.host_plugin_flags;
    let spm_graph = ws.spm_graph;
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

    let test_env = StandaloneSpmTestEnv {
        opts,
        pkg_root: &pkg_root,
        confine_root: &confine_root,
        spm_compiled: &spm_compiled,
        min_os: &test_min_os,
        triple: &triple,
        is_debug,
        is_macos,
        device_families: &device_families,
        host_plugin_flags: &host_plugin_flags,
        spm_tuning: &spm_tuning,
        products_dir: &products_dir,
        state_root: &state_root,
        effective_cache_dir,
        empty_built_deps: &empty_built_deps,
        spm_test_ctx: &spm_test_ctx,
    };
    for spec in &selected_tests {
        let bundle = compile_and_sign_standalone_spm_test_target(spec, &test_env)?;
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
#[path = "spm_tests_build_tests.rs"]
mod tests;
