//! Single SwiftPM target compilation pipeline (plugins, cache key, resources, Clang, Swift, archive, CAS).

mod cache_key;
mod clang;
mod resources;
mod swift_two_pass;
mod swift_wmo;

use cache_key::{build_local_spm_hot_entry as build_local_spm_hot_entry_inner, SpmHotEntryInputs};
pub(super) use cache_key::{
    collect_swift_spm_xcc_flags, compute_spm_target_cache_key, spm_objc_arc_disabled,
    spm_objc_modules_disabled, spm_target_uses_appintents, spm_target_uses_testing_frameworks,
    SpmTargetKeyInputs,
};
pub(super) use clang::build_spm_c_source_compile_args;
#[cfg(test)]
pub(super) use clang::render_objc_spm_resource_bundle_accessor;
use clang::{compile_spm_c_objects, SpmClangCompileSpec};
#[cfg(test)]
pub(in crate::direct_macos) use resources::copy_spm_resource_dereferencing_symlinks;
pub(in crate::direct_macos) use resources::{
    build_spm_resource_bundle, collect_spm_xcassets, spm_resource_bundle_name,
    spm_resource_bundle_stem, SpmResourceBundleSpec,
};
use swift_two_pass::compile_spm_swift_two_pass;
#[cfg(test)]
pub(super) use swift_two_pass::{compute_spm_perfile_target_env_key, SpmPerFileEnvKeyInputs};
#[cfg(test)]
pub(super) use swift_wmo::write_swift_rsp_file;
use swift_wmo::{
    compile_spm_swift_multi_file_wmo, compile_spm_swift_single_fe_wmo,
    compile_spm_swift_single_file_wmo, prepare_spm_swift_stage, single_fe_wmo_enabled,
    SpmSwiftTargetInputs,
};

use super::action_plan::{
    build_spm_swift_common_args_pure, build_swift_action_breakdown,
    build_swift_frontend_emit_module_args_pure, compute_explicit_args_pcm_hash,
    format_tool_ver_from_tc, lower_swiftc_to_frontend_common, plan_dynamic_swift_argv_for_prepared,
    ActionCacheOutcome, ActionKind, NormalizationRootPaths, NormalizationRoots, SpmDepSearchInput,
    SpmSwiftCommonFlagsSpec, SwiftBreakdownSpec, SwiftEmitModuleArgSpec, ToolKind,
};
use super::appintents::{
    ensure_appintents_protocols_file, extract_static_library_appintents_metadata,
    StaticLibraryAppIntentsSpec,
};
use super::clang_compile::{compile_c_files_batched_direct, normalize_c_std, BatchedClangSpec};
use super::core_budget::CoreBudget;
use super::explicit_modules::{
    explicit_modules_enabled, prepare_explicit_modules, record_explicit_module_fallback,
    ExplicitModulesRequest, PreparedExplicitModules,
};
use super::hot::{
    build_hot_target_entry, DirectHotTargetBuildSpec, DirectHotTargetEntry, HotTargetKind,
};
use super::keys::{
    atomic_commit_dir_to_cas_excluding, cas_hit_dir, collect_dir_files_sorted,
    fingerprint_xcframework_slice, hash_file_len_prefixed, hash_modulemap_normalized,
    hash_swiftmodule_dir_stat_cached,
};
use super::perfile_cas::{
    collect_own_swift_path_set, collect_tracked_swiftmodule_dirs, lookup_swift_perfile_cas,
    mark_perfile_swift_env_seen, perfile_cas_enabled, perfile_swift_env_seen,
    record_swift_perfile_cas, DepPathNormalizer, SwiftPerFileEnv, SwiftPerFileMemo,
};
use super::resource_hot::{
    apply_target_resource_hot_routing, resource_hot_disabled_from_process_env,
    swift_version_at_least, ResourceHotGateInputs, TargetResourceHotRoutingArgs,
};
use super::resources::{
    build_spm_resource_bundle_info_plist_from_manifest, compile_ibtool_entries_to_cas,
    compile_mapc_cached, compile_metal_to_cas, compile_momc_cached, compile_xcassets_actool_cached,
    compile_xcstrings_cached, generate_momc_sources_cached, materialize_ibtool_cas,
    materialize_metal_cas, spm_resource_bundle_id, write_bundle_info_plist_file, ActoolRequest,
    GeneratedModelSources,
};
use super::source_transform::{
    emit_stable_vfsoverlay, ResolvedTargetSwiftSources, VfsOverlayMapping,
};
use super::spm_build::{
    fingerprint_header_dirs_memoized_with_repo_root, spm_artifact_from_dir, verify_spm_out_dir,
    BuiltDirectSpmTarget, CachedSpmTargetMeta, SpmArtifactExtras, SpmInterfaceInfo,
    SpmTargetProfile,
};
use super::swift_abi::{
    abi_pruning_enabled, compute_swift_module_abi_digest, raw_swiftmodule_digest,
    ParsedSwiftAbiDescriptor, SwiftAbiDigestResult,
};
use super::swift_batch::{
    run_swift_frontend_lpt_batches, SwiftFrontendBatchResult, SwiftFrontendBatchSpec,
};
use super::toolchain::{
    clang_unhashed_debug_prefix_flags, dedup_compiler_diagnostics, effective_jobs,
    parse_direct_compiler_warnings, perf_core_jobs, read_cached_sidecar_diagnostics,
    resolve_target_devices, run_direct_tool_ctx, run_direct_tool_ctx_capture,
    test_framework_search_dirs, testing_swift_flags, validate_direct_flags_with_policy,
    wait_pcm_ready, LlvmLtoMode, SpmBuildTuning,
};
use super::variant::{append_vfsoverlay_args, normalize_xcloom_vfsoverlay_argv, BuildVariant};
use super::DirectBuildCtx;
use crate::pbxproj_build::{
    c99_ext_identifier, display_rel, hash_swiftmodule_dir, normalize_cache_key_arg_with_roots,
    PbxResourceItem, PbxSourceFile, SourceLanguage,
};
use crate::spm_graph::StatHashCache;
use crate::spm_graph::{
    run_spm_build_tool_plugins_cached, FullSpmGraph, ResolvedSpmTarget, SpmTargetType,
};
use crate::spm_macros::{
    ensure_or_synthesize_c_modulemap_cached, render_swift6_sendable_bundle_module_accessor,
    swiftc_load_plugin_executable_args, CompiledHostMacroPlugin,
};
use crate::xcframework::ResolvedXcFrameworkSlice;
use anyhow::Result;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Condvar;
use std::sync::Mutex;
use std::time::Instant;
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::fs_clone::clone_or_copy_entry;

/// Synthesize `<objc_dir>/module.modulemap` when a Swift SwiftPM target emitted
/// `<objc_dir>/<module_name>-Swift.h` so downstream Objective-C/ObjC++ targets can
/// `@import <Module>;` cleanly (including `export *`, matching Xcode 27.2's generated
/// `<Module>.modulemap` so modules imported by `<Module>-Swift.h` such as `UIKit` remain visible).
pub(in crate::direct_macos) fn write_swift_spm_objc_modulemap(
    module_name: &str,
    objc_dir: &Path,
    objc_hdr_path: &Path,
) -> Result<Option<PathBuf>> {
    if !objc_hdr_path.is_file() {
        return Ok(None);
    }
    let mm_path = objc_dir.join("module.modulemap");
    let content = format!(
        "module {module_name} {{\n  header \"{module_name}-Swift.h\"\n  export *\n  requires objc\n}}\n"
    );
    let unchanged = fs::read_to_string(&mm_path).is_ok_and(|prev| prev == content);
    if !unchanged {
        fs::write(&mm_path, content)?;
    }
    Ok(Some(mm_path))
}

#[derive(Default)]
struct SpmSwiftCompileResult {
    obj_files: Vec<PathBuf>,
    const_values_files: Vec<PathBuf>,
    compiled_swift_sources: Vec<PathBuf>,
    has_swiftmodule: bool,
    swiftmodule_digest: Option<[u8; 32]>,
    swiftmodule_abi_pruned: bool,
    swift_objc_modulemap_rel: Option<String>,
    diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
}

struct SpmSwiftStageCtx<'a> {
    req: &'a SpmSingleTargetSpec<'a>,
    ctx: &'a DirectBuildCtx<'a>,
    tc_domain: &'a [u8; 32],
    budget: &'a CoreBudget,
    out_dir: &'a Path,
    mod_stage: PathBuf,
    objc_dir: PathBuf,
    mod_dst: &'a Path,
    abi_dst: &'a Path,
    objc_hdr_dst: &'a Path,
    package_c99: &'a str,
    enable_spm_testing: bool,
    enable_spm_hot_ready: bool,
    uses_testing_frameworks: bool,
    is_executable_with_main_swift: bool,
    has_resource_bundle: bool,
    has_cxx: bool,
    is_debug_onone: bool,
    hdr_dirs: &'a [PathBuf],
    swift_xcc_flags: &'a [String],
    target_macros: &'a [CompiledHostMacroPlugin],
    target_xcframeworks: &'a [ResolvedXcFrameworkSlice],
    published_macros: &'a [CompiledHostMacroPlugin],
    published_xcframeworks: &'a [ResolvedXcFrameworkSlice],
    linker_frameworks: &'a [String],
    linker_libraries: &'a [String],
    swift_paths: &'a [PathBuf],
    swift_shadow_map: &'a BTreeMap<PathBuf, PathBuf>,
    vfs_overlay_path: Option<&'a Path>,
    common_args: Vec<String>,
    base_fe_common_args: &'a [String],
    prepared_explicit: Option<&'a PreparedExplicitModules>,
    appintents_protocols_path: Option<PathBuf>,
}

pub(super) struct SpmSingleTargetSpec<'a> {
    pub(super) spec: &'a ResolvedSpmTarget,
    pub(super) graph: &'a FullSpmGraph,
    pub(super) dep_arts: &'a [SpmInterfaceInfo],
    pub(super) declared_dep_arts: &'a [SpmInterfaceInfo],
    pub(super) source_root: &'a Path,
    pub(super) work_root: &'a Path,
    pub(super) min_os: &'a str,
    pub(super) triple: &'a str,
    pub(super) is_debug: bool,
    pub(super) tuning: &'a SpmBuildTuning,
    pub(super) is_spm_leaf: bool,
    pub(super) is_external_pkg: bool,
    pub(super) allow_untrusted_plugins: bool,
    pub(super) host_plugin_flags: &'a [String],
    pub(super) priority_boost: bool,
    pub(super) emit_module_doc_and_source_info: bool,
}

pub(super) fn compile_single_spm_target_pipelined<F>(
    req: &SpmSingleTargetSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
    prof: &mut SpmTargetProfile,
    publish_iface: F,
) -> Result<BuiltDirectSpmTarget>
where
    F: FnOnce(SpmInterfaceInfo) + Send,
{
    let SpmSingleTargetSpec {
        spec,
        graph,
        dep_arts,
        declared_dep_arts,
        source_root,
        work_root,
        min_os,
        is_debug,
        tuning,
        is_external_pkg,
        allow_untrusted_plugins,
        ..
    } = *req;
    let hdr_dir_cache = ctx.hdr_dir_cache;
    let stat_cache = ctx.stat_cache;
    let budget = ctx
        .budget
        .expect("compile_single_spm_target_pipelined requires CoreBudget in DirectBuildCtx");
    let cache_dir = ctx.cache_dir;
    let global_cache_dir = ctx.global_cache_dir;
    let tc_domain = ctx.tc_domain()?;
    let tc = ctx.tc;
    let counters = ctx.counters;
    let mut publish_opt = Some(publish_iface);
    let safe_dir_name = format!("{}_{}", spec.package_identity, spec.module_name);
    let out_dir = work_root.join("local-spm").join(&safe_dir_name);
    fs::create_dir_all(&out_dir)?;

    let mut target_macros: Vec<CompiledHostMacroPlugin> = Vec::new();
    let mut target_xcframeworks: Vec<ResolvedXcFrameworkSlice> = Vec::new();
    let mut published_macros: Vec<CompiledHostMacroPlugin> = Vec::new();
    let mut published_xcframeworks: Vec<ResolvedXcFrameworkSlice> = Vec::new();
    let mut linker_frameworks = spec.linker_frameworks.clone();
    let mut linker_libraries = spec.linker_libraries.clone();
    let mut hdr_dirs = spec.header_search_dirs.clone();

    // Compile-time inputs (headers, macros, XCFramework module/header search paths) include
    // both declared and implicit compile-only sibling dependencies.
    for da in dep_arts {
        for mp in &da.macro_plugins {
            if !target_macros
                .iter()
                .any(|m| m.module_name == mp.module_name)
            {
                target_macros.push(mp.clone());
            }
        }
        for xcf in &da.xcframeworks {
            if !target_xcframeworks
                .iter()
                .any(|x| x.xcframework_dir == xcf.xcframework_dir)
            {
                target_xcframeworks.push(xcf.clone());
            }
        }
        if let Some(ref ph) = da.public_headers_dir
            && !hdr_dirs.contains(ph)
        {
            hdr_dirs.push(ph.clone());
        }
    }
    // Link-propagating and downstream-published metadata (`xcframeworks`, `linker_frameworks`,
    // `linker_libraries`, `macro_plugins`, `has_cxx`) come strictly from declared dependencies
    // so implicit compile-only sibling edges never alter link closure or bundle embedding.
    for da in declared_dep_arts {
        for mp in &da.macro_plugins {
            if !published_macros
                .iter()
                .any(|m| m.module_name == mp.module_name)
            {
                published_macros.push(mp.clone());
            }
        }
        for xcf in &da.xcframeworks {
            if !published_xcframeworks
                .iter()
                .any(|x| x.xcframework_dir == xcf.xcframework_dir)
            {
                published_xcframeworks.push(xcf.clone());
            }
        }
        for fw in &da.linker_frameworks {
            if !linker_frameworks.contains(fw) {
                linker_frameworks.push(fw.clone());
            }
        }
        for lib in &da.linker_libraries {
            if !linker_libraries.contains(lib) {
                linker_libraries.push(lib.clone());
            }
        }
    }

    // Run any SwiftPM BuildToolPlugins (cached in CAS; external packages share global CAS!)
    let t_plug = Instant::now();
    let plugin_cache_root = global_cache_dir.unwrap_or(cache_dir);
    let mut plugin_generated_swift = run_spm_build_tool_plugins_cached(
        spec,
        graph,
        &tc.swiftc_bin,
        &tc.developer_dir,
        &tc.swift_version,
        plugin_cache_root,
        allow_untrusted_plugins,
    )?;
    let momc_generated = if !spec.core_data_models.is_empty() {
        generate_momc_sources_cached(
            &spec.core_data_models,
            &spec.package_root,
            &spec.module_name,
            min_os,
            Some(&spec.swift_language_mode),
            ctx,
        )?
    } else {
        GeneratedModelSources::default()
    };
    for sf in &momc_generated.swift_files {
        if !plugin_generated_swift.contains(sf) {
            plugin_generated_swift.push(sf.clone());
        }
    }
    for hd in &momc_generated.objc_header_dirs {
        if !hdr_dirs.contains(hd) {
            hdr_dirs.push(hd.clone());
        }
    }
    let momc_objc_sources = momc_generated.objc_pbx_sources();
    prof.plugin_ms = t_plug.elapsed().as_millis() as u64;

    // Compute cross-worktree content hash for the entire SwiftPM target (stat-cached!).
    let has_swift_sources = spec
        .sources
        .iter()
        .any(|s| s.language == SourceLanguage::Swift)
        || !plugin_generated_swift.is_empty();
    let swift_xcc_flags = if has_swift_sources {
        collect_swift_spm_xcc_flags(spec, graph)
    } else {
        Vec::new()
    };
    let package_c99 = c99_ext_identifier(&spec.package_identity);
    let enable_spm_testing = tuning.testability.enabled(is_external_pkg);
    let enable_spm_hot_ready = tuning.hot_ready && !is_external_pkg;
    let uses_testing_frameworks =
        spm_target_uses_testing_frameworks(spec, graph, &plugin_generated_swift, ctx.stat_cache);
    let spm_ctx_val = if is_external_pkg {
        DirectBuildCtx {
            index_store_path: None,
            mat_dir: None,
            ..*ctx
        }
    } else {
        *ctx
    };
    let ctx = &spm_ctx_val;
    let device_families = resolve_target_devices(tc.platform, None);
    if has_swift_sources {
        let xcassets = collect_spm_xcassets(spec);
        if !xcassets.is_empty() {
            let act = compile_xcassets_actool_cached(
                &ActoolRequest {
                    catalogs: &xcassets,
                    source_root: &spec.package_root,
                    dest_bundle_dir: None,
                    min_os,
                    app_icon_name: None,
                    accent_color_name: None,
                    widget_bg_color_name: None,
                    device_families: &device_families,
                    dev_lang: "en",
                    generate_swift_asset_symbols: true,
                    generate_swift_asset_symbol_extensions: false,
                    asset_optimization: None,
                },
                ctx,
            )?;
            if let Some(sym_swift) = act.generated_symbols_swift
                && !plugin_generated_swift.contains(&sym_swift)
            {
                plugin_generated_swift.push(sym_swift);
            }
        }
        let spm_bundle_id = spm_resource_bundle_id(&spec.package_identity, &spec.name);
        let spm_swift_paths: Vec<PathBuf> = spec
            .sources
            .iter()
            .filter(|s| s.language == SourceLanguage::Swift)
            .map(|s| s.path.clone())
            .collect();
        let _ = apply_target_resource_hot_routing(
            &TargetResourceHotRoutingArgs {
                gate: ResourceHotGateInputs {
                    is_debug,
                    explicit_hot_ready: tuning.explicit_hot_ready,
                    generate_dsyms: tuning.generate_dsyms,
                    is_appex: false,
                    is_test_bundle: spec.target_type == SpmTargetType::Test,
                    is_external_pkg,
                    disabled_by_env: resource_hot_disabled_from_process_env(),
                    swift_at_least_6_2: swift_version_at_least(&tc.swift_version, 6, 2),
                    platform: tc.platform,
                },
                min_os,
                source_bundle_id: &spm_bundle_id,
                is_swift_package: true,
                cache_dir: ctx.cache_dir,
                target_swift_files: &spm_swift_paths,
            },
            &mut plugin_generated_swift,
        )?;
    }
    let is_executable_with_main_swift = spec.target_type == SpmTargetType::Executable
        && spec.sources.iter().any(|s| {
            s.language == SourceLanguage::Swift
                && s.path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("main.swift"))
        });
    let use_single_fe_wmo = is_external_pkg
        && !is_executable_with_main_swift
        && !tuning.use_wholemodule
        && !tuning.swift_lto.is_enabled()
        && is_debug
        && tuning.swift_opt_flag == "-Onone"
        && tc.swift_frontend_bin.is_some()
        && single_fe_wmo_enabled();
    validate_direct_flags_with_policy(
        &spec.swift_flags,
        crate::flag_policy::FlagDialect::Swift,
        &spec.package_root,
        ctx.flag_policy,
        "SPM swiftSettings",
    )?;
    validate_direct_flags_with_policy(
        &spec.c_flags,
        crate::flag_policy::FlagDialect::Clang,
        &spec.package_root,
        ctx.flag_policy,
        "SPM cSettings",
    )?;
    validate_direct_flags_with_policy(
        &spec.cxx_flags,
        crate::flag_policy::FlagDialect::Clang,
        &spec.package_root,
        ctx.flag_policy,
        "SPM cxxSettings",
    )?;
    let mut sorted_sources: Vec<(String, &PbxSourceFile)> = spec
        .sources
        .iter()
        .map(|s| (display_rel(&s.path, &spec.package_root), s))
        .collect();
    for ms in &momc_objc_sources {
        let fname = ms
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Generated.m");
        sorted_sources.push((format!("__cas_generated/{fname}"), ms));
    }
    sorted_sources.sort_by(|a, b| a.0.cmp(&b.0));

    // Resolve virtual `-vfsoverlay` views for local SwiftPM targets only (never third-party
    // external packages) BEFORE computing cache keys so Rule 2 hashes transformed bytes first.
    let local_spm_variant = if is_external_pkg {
        BuildVariant::plain()
    } else {
        ctx.variant()
    };
    let mut swift_shadow_map: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    let local_swift_resolved = if !local_spm_variant.enabled_transforms().is_empty() {
        let canon_repo_root =
            fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
        let local_swift_sorted: Vec<(String, PathBuf)> = sorted_sources
            .iter()
            .filter(|(_, s)| s.language == SourceLanguage::Swift)
            .map(|(rel, s)| (rel.clone(), s.path.clone()))
            .collect();
        let resolved = ResolvedTargetSwiftSources::resolve(
            &local_swift_sorted,
            &canon_repo_root,
            &local_spm_variant,
            cache_dir,
            stat_cache,
        )?;
        if resolved.transformed_count > 0 {
            counters
                .transformed_swift_files
                .fetch_add(resolved.transformed_count, Ordering::Relaxed);
            counters
                .source_tagged_sites
                .fetch_add(resolved.tagged_sites, Ordering::Relaxed);
        }
        for inp in &resolved.inputs {
            if let Some(sh) = inp.shadow_path() {
                swift_shadow_map.insert(inp.real_path.clone(), sh.to_path_buf());
                if let Ok(c) = fs::canonicalize(&inp.real_path) {
                    swift_shadow_map.insert(c, sh.to_path_buf());
                }
            }
        }
        Some(resolved)
    } else {
        None
    };

    let has_declared_resources = graph.targets_with_declared_resources.contains(&spec.key);
    let (mut spm_key, hdr_fp) = compute_spm_target_cache_key(
        &SpmTargetKeyInputs {
            tc_domain,
            xcode_product_build: &tc.xcode_product_build,
            spec,
            repo_root: Some(source_root),
            package_c99: &package_c99,
            is_debug,
            enable_spm_testing,
            enable_spm_hot_ready,
            uses_testing_frameworks,
            use_single_fe_wmo,
            tuning,
            swift_xcc_flags: &swift_xcc_flags,
            target_macros: &target_macros,
            target_xcframeworks: &target_xcframeworks,
            dep_arts,
            hdr_dirs: &hdr_dirs,
            sorted_sources: &sorted_sources,
            plugin_generated_swift: &plugin_generated_swift,
            has_declared_resources,
        },
        (!swift_shadow_map.is_empty()).then_some(&swift_shadow_map),
        stat_cache,
        hdr_dir_cache,
    )?;
    if req.emit_module_doc_and_source_info {
        use sha2::Digest;
        let mut h = Sha256::new();
        h.update(spm_key.as_bytes());
        h.update(b"\0emit-module-doc-srcinfo-v1");
        spm_key = hex::encode(h.finalize());
    }
    let cas_entry = cache_dir.join("spm-mod").join(&spm_key);
    let global_cas_entry = global_cache_dir.map(|g| g.join("spm-mod").join(&spm_key));
    let local_meta_path = out_dir.join("spm-meta.json");

    let build_local_spm_hot_entry = |has_res_bundle: bool| -> Option<DirectHotTargetEntry> {
        build_local_spm_hot_entry_inner(
            &SpmHotEntryInputs {
                req,
                ctx,
                package_c99: &package_c99,
                enable_spm_testing,
                enable_spm_hot_ready,
                uses_testing_frameworks,
                is_executable_with_main_swift,
                swift_xcc_flags: &swift_xcc_flags,
                target_macros: &target_macros,
                target_xcframeworks: &target_xcframeworks,
                hdr_dirs: &hdr_dirs,
                sorted_sources: &sorted_sources,
                plugin_generated_swift: &plugin_generated_swift,
            },
            has_res_bundle,
        )
    };

    let has_recompiled_abi_pruned_dep = dep_arts
        .iter()
        .any(|da| da.recompiled_this_build && da.abi_pruned);

    let finish_hit = |mut art: BuiltDirectSpmTarget, pub_fn: &mut Option<F>| {
        if !abi_pruning_enabled() && art.abi_pruned {
            art.swiftmodule_digest = art
                .swiftmodule_dir
                .as_deref()
                .map(|sm| raw_swiftmodule_digest(&art.module_name, sm));
            art.abi_pruned = false;
        }
        if has_recompiled_abi_pruned_dep && has_swift_sources {
            counters.abi_pruned_targets.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(f) = pub_fn.take() {
            f(SpmInterfaceInfo {
                module_name: art.module_name.clone(),
                swiftmodule_dir: art.swiftmodule_dir.clone(),
                swiftmodule_digest: art.swiftmodule_digest,
                abi_pruned: art.abi_pruned,
                recompiled_this_build: false,
                public_headers_dir: art.public_headers_dir.clone(),
                modulemap_path: art.modulemap_path.clone(),
                macro_plugins: art.macro_plugins.clone(),
                xcframeworks: art.xcframeworks.clone(),
                linker_frameworks: art.linker_frameworks.clone(),
                linker_libraries: art.linker_libraries.clone(),
                has_cxx: art.has_cxx,
                compile_framework_dir: None,
            });
        }
        art
    };

    let spm_swift_default_kind = if use_single_fe_wmo
        || (!tuning.use_wholemodule
            && !is_executable_with_main_swift
            && is_debug
            && tuning.swift_opt_flag == "-Onone"
            && tc.swift_frontend_bin.is_some())
    {
        ActionKind::SwiftFrontendEmitModule
    } else {
        ActionKind::SwiftCompileDriver
    };
    let record_spm_swift_breakdown =
        |has_res_bundle: bool,
         kind: ActionKind,
         pcm_hash: Option<String>,
         outcome: ActionCacheOutcome| {
            if !has_swift_sources {
                return;
            }
            let action_id = format!("swift_spm:{}:{}", spec.name, spec.module_name);
            counters.record_action_breakdown_with(&action_id, outcome, || {
                let xcf_swiftc_flags: Vec<String> = target_xcframeworks
                    .iter()
                    .flat_map(|xcf| xcf.compiler_flags_swiftc())
                    .collect();
                let macro_plugin_flags = swiftc_load_plugin_executable_args(&target_macros);
                let testing_flags = if uses_testing_frameworks {
                    testing_swift_flags(tc)
                } else {
                    Vec::new()
                };
                let dep_search_entries: Vec<SpmDepSearchInput<'_>> = dep_arts
                    .iter()
                    .map(|da| SpmDepSearchInput {
                        swiftmodule_dir: da.swiftmodule_dir.as_deref(),
                        modulemap_path: da.modulemap_path.as_deref(),
                    })
                    .collect();
                let common_args = build_spm_swift_common_args_pure(&SpmSwiftCommonFlagsSpec {
                    triple: req.triple,
                    sdk_path: &tc.sdk_path,
                    module_name: &spec.module_name,
                    swift_language_mode: &spec.swift_language_mode,
                    is_executable_with_main_swift,
                    swift_opt_flag: &tuning.swift_opt_flag,
                    shared_module_cache: ctx.shared_module_cache,
                    swift_lto: tuning.swift_lto,
                    package_access: spec.package_access,
                    package_c99: &package_c99,
                    is_debug,
                    enable_spm_testing,
                    enable_spm_hot_ready,
                    has_resource_bundle: has_res_bundle,
                    swift_flags: &spec.swift_flags,
                    hdr_dirs: &hdr_dirs,
                    swift_xcc_flags: &swift_xcc_flags,
                    xcf_swiftc_flags: &xcf_swiftc_flags,
                    host_plugin_flags: req.host_plugin_flags,
                    macro_plugin_flags: &macro_plugin_flags,
                    uses_testing_frameworks,
                    testing_swift_flags: &testing_flags,
                    dep_search_entries: &dep_search_entries,
                });
                let norm_roots = NormalizationRoots::from_roots(NormalizationRootPaths {
                    source_root: Some(&spec.package_root),
                    repo_root: Some(source_root),
                    work_root: Some(work_root),
                    cache_dir: Some(cache_dir),
                    global_cache_dir,
                    mat_dir: ctx.mat_dir,
                    shared_module_cache: Some(ctx.shared_module_cache),
                });
                let mut source_inputs = BTreeMap::new();
                for (rel, sf) in &sorted_sources {
                    if sf.language == SourceLanguage::Swift {
                        let effective = swift_shadow_map
                            .get(&sf.path)
                            .map(PathBuf::as_path)
                            .unwrap_or(sf.path.as_path());
                        if let Ok((_, dig)) = stat_cache.hash_file(effective) {
                            source_inputs.insert(rel.clone(), hex::encode(dig));
                        }
                    }
                }
                for (g_idx, gp) in plugin_generated_swift.iter().enumerate() {
                    if let Ok((_, dig)) = stat_cache.hash_file(gp) {
                        let fname = gp
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("Generated.swift");
                        source_inputs
                            .insert(format!("__generated/{g_idx}_{fname}"), hex::encode(dig));
                    }
                }
                let mut upstream_abi = BTreeMap::new();
                upstream_abi.insert("headers".to_string(), hex::encode(hdr_fp));
                for da in dep_arts {
                    if let Some(d) = da.swiftmodule_digest {
                        upstream_abi.insert(
                            format!("dep_swiftmodule:{}", da.module_name),
                            hex::encode(d),
                        );
                    } else if let Some(ref sm) = da.swiftmodule_dir {
                        let d = hash_swiftmodule_dir_stat_cached(&da.module_name, sm, stat_cache);
                        upstream_abi.insert(
                            format!("dep_swiftmodule:{}", da.module_name),
                            hex::encode(d),
                        );
                    }
                    if let Some(ref mm) = da.modulemap_path
                        && let Some(d) = hash_modulemap_normalized(mm, stat_cache)
                    {
                        let label = norm_roots.normalize_breakdown_arg(&mm.display().to_string());
                        upstream_abi.insert(format!("dep_modulemap:{label}"), hex::encode(d));
                    }
                }
                for (idx, mp) in target_macros.iter().enumerate() {
                    upstream_abi.insert(format!("macro:{idx}"), mp.sha256_hex.clone());
                }
                for xcf in &target_xcframeworks {
                    if let Ok(d) = fingerprint_xcframework_slice(xcf, stat_cache) {
                        upstream_abi
                            .insert(format!("xcf:{}", xcf.xcframework_name), hex::encode(d));
                    }
                }
                build_swift_action_breakdown(SwiftBreakdownSpec {
                    action_id: action_id.clone(),
                    target_name: &spec.name,
                    kind,
                    tool_ver: format_tool_ver_from_tc(tc, tc_domain),
                    argv_for_key: &common_args,
                    roots: &norm_roots,
                    source_inputs,
                    upstream_abi,
                    pcm_hash,
                    precomputed_digest: Some(spm_key.clone()),
                    outcome,
                })
            });
        };

    let cache_candidates: [Option<(&Path, bool, bool)>; 3] = [
        Some((&out_dir, false, false)),
        Some((&cas_entry, true, false)),
        global_cas_entry.as_deref().map(|g| (g, true, true)),
    ];
    for (cand_dir, is_cas, is_global) in cache_candidates.into_iter().flatten() {
        let meta_path = if is_cas {
            cand_dir.join("spm-meta.json")
        } else {
            local_meta_path.clone()
        };
        let Ok(raw) = fs::read_to_string(&meta_path) else {
            continue;
        };
        let Ok(meta) = serde_json::from_str::<CachedSpmTargetMeta>(&raw) else {
            continue;
        };
        if meta.key != spm_key
            || !verify_spm_out_dir(cand_dir, &meta)
            || (is_cas && !cas_hit_dir(cand_dir))
        {
            continue;
        }
        if is_cas {
            clone_or_copy_entry(cand_dir, &out_dir)?;
        }
        counters.hit();
        counters.cached_spm.fetch_add(1, Ordering::Relaxed);
        counters.record_target_completed(Some(&spec.name));
        counters.record_diagnostics(&meta.diagnostics);
        if is_global {
            counters.record_global_use("spm-mod", &spm_key);
        }
        record_spm_swift_breakdown(
            meta.resource_bundle_name.is_some(),
            spm_swift_default_kind,
            None,
            ActionCacheOutcome::Hit,
        );
        let hot_entry = build_local_spm_hot_entry(meta.resource_bundle_name.is_some());
        let art = spm_artifact_from_dir(
            &out_dir,
            cache_dir,
            &meta,
            spec,
            SpmArtifactExtras {
                macro_plugins: published_macros,
                xcframeworks: published_xcframeworks,
                linker_frameworks,
                linker_libraries,
                hot_entry,
            },
        )?;
        return Ok(finish_hit(art, &mut publish_opt));
    }

    counters.miss();
    // Wall time from this miss to its publish, sealed on the CAS entries as the producer cost.
    let t_target_miss = Instant::now();
    counters.compiled_spm.fetch_add(1, Ordering::Relaxed);
    counters.set_active_target(Some(&spec.name));
    counters.record_miss_example(format!("SwiftPM target '{}'", spec.name));
    let _ = fs::remove_dir_all(&out_dir);
    fs::create_dir_all(&out_dir)?;

    let has_resources = !spec.resources.is_empty()
        || !spec.copy_resources.is_empty()
        || !spec.core_data_models.is_empty()
        || !spec.core_data_mapping_models.is_empty()
        || has_declared_resources;
    let expected_resource_bundle_name = has_resources.then(|| spm_resource_bundle_name(spec));

    let mut c_files: Vec<&PbxSourceFile> = spec
        .sources
        .iter()
        .filter(|s| s.language != SourceLanguage::Swift)
        .collect();
    c_files.extend(momc_objc_sources.iter());
    let swift_cxx_interop = spec.swift_flags.iter().any(|f| {
        f.starts_with("-cxx-interoperability-mode")
            && !f.eq_ignore_ascii_case("-cxx-interoperability-mode=off")
    });
    let has_cxx = c_files
        .iter()
        .any(|s| matches!(s.language, SourceLanguage::Cpp | SourceLanguage::ObjCpp))
        || swift_cxx_interop
        || declared_dep_arts.iter().any(|d| d.has_cxx);
    let has_objc = c_files
        .iter()
        .any(|s| matches!(s.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp));

    let (modulemap_rel, modulemap_abs, synthesized_modulemap) = if !has_swift_sources {
        if let Some(ref pub_hdr) = spec.public_headers_dir {
            let (mm, synthesized) =
                ensure_or_synthesize_c_modulemap_cached(&spec.module_name, pub_hdr, cache_dir)?;
            let rel = if synthesized {
                None
            } else {
                mm.strip_prefix(&out_dir)
                    .ok()
                    .map(|p| p.display().to_string())
            };
            (rel, Some(mm), synthesized)
        } else {
            (None, None, false)
        }
    } else {
        (None, None, false)
    };

    // For pure-C/C++/Assembly targets, publish interface IMMEDIATELY after synthesizing
    // `module.modulemap` so downstream Swift targets start compiling right away without waiting
    // on C/C++/Assembly `.o` codegen (e.g., 400+ files in BoringSSL)!
    if !has_swift_sources && let Some(f) = publish_opt.take() {
        f(SpmInterfaceInfo {
            module_name: spec.module_name.clone(),
            swiftmodule_dir: None,
            swiftmodule_digest: None,
            abi_pruned: false,
            recompiled_this_build: true,
            public_headers_dir: spec.public_headers_dir.clone(),
            modulemap_path: modulemap_abs
                .clone()
                .or_else(|| spec.system_modulemap_path.clone()),
            macro_plugins: published_macros.clone(),
            xcframeworks: published_xcframeworks.clone(),
            linker_frameworks: linker_frameworks.clone(),
            linker_libraries: linker_libraries.clone(),
            has_cxx,
            compile_framework_dir: None,
        });
    }

    // Build resource bundle (for GeneratedAssetSymbols.swift if any) + C/C++/Assembly objects!
    // Large C/C++/Assembly targets batch up to 8 inputs per `clang -c` invocation and share
    // external objects via optional global CAS.

    let has_resource_bundle = expected_resource_bundle_name.is_some();
    let mut obj_files: Vec<PathBuf> = Vec::new();
    let mut has_swiftmodule = false;
    let mut swiftmodule_digest: Option<[u8; 32]> = None;
    let mut swiftmodule_abi_pruned = false;
    let mut swift_objc_modulemap_rel: Option<String> = None;
    let mut resource_bundle_name: Option<String> = None;
    let mut has_archive = false;
    let mut target_diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic> = Vec::new();
    let mut miss_spm_swift_breakdown_meta: Option<(ActionKind, Option<String>)> = None;

    // Run `build_spm_resource_bundle()` (reusing the CAS-cached `actool` outputs when Swift asset
    // symbols were generated above, and writing only to `<out_dir>/<pkg>_<target>.bundle`)
    // concurrently with C/ObjC compilation, Swift compilation, and `ar rcs`, joining right before
    // CAS commit.
    let res_and_build: Result<()> = std::thread::scope(|outer_s| {
        let res_handle = has_resource_bundle.then(|| {
            let res_spec = SpmResourceBundleSpec {
                spec,
                source_root: &spec.package_root,
                out_dir: &out_dir,
                expected_resource_bundle_name: &expected_resource_bundle_name,
                min_os,
                device_families: &device_families,
                has_swift_sources,
            };
            outer_s.spawn(move || {
                let tr = Instant::now();
                let r = build_spm_resource_bundle(&res_spec, ctx);
                (r, tr.elapsed().as_millis() as u64)
            })
        });

        let c_swift_ar_res: Result<()> = (|| -> Result<()> {
            let tc_t = Instant::now();
            obj_files = compile_spm_c_objects(
                &SpmClangCompileSpec {
                    req,
                    c_files: &c_files,
                    out_dir: &out_dir,
                    expected_resource_bundle_name: &expected_resource_bundle_name,
                    hdr_dirs: &hdr_dirs,
                    target_xcframeworks: &target_xcframeworks,
                    hdr_fp,
                    uses_testing_frameworks,
                    budget,
                },
                ctx,
            )?;
            for obj in &obj_files {
                target_diagnostics.extend(read_cached_sidecar_diagnostics(obj));
            }
            prof.c_ms = tc_t.elapsed().as_millis() as u64;
            prof.c_files = c_files.len();

            let mut swift_const_values_files: Vec<PathBuf> = Vec::new();
            let mut swift_compiled_sources: Vec<PathBuf> = Vec::new();
            let appintents_protocols_path = if spm_target_uses_appintents(
                spec,
                &sorted_sources,
                &plugin_generated_swift,
                (!swift_shadow_map.is_empty()).then_some(&swift_shadow_map),
                stat_cache,
            ) {
                if tc.appintents_processor_bin.is_none() {
                    return Err(crate::unsupported::DirectUnsupportedError::prefixed(format!(
                        "SwiftPM target '{}' imports AppIntents, but 'appintentsmetadataprocessor' was not found under {}",
                        spec.module_name,
                        tc.developer_dir.display()
                    ))
                    .into());
                }
                let p = out_dir.join("appintents-protocols.json");
                ensure_appintents_protocols_file(&tc.toolchain_usr_dir, &p)?;
                Some(p)
            } else {
                None
            };
            let swift_out = if let Some(prep) = prepare_spm_swift_stage(
                &SpmSwiftTargetInputs {
                    req,
                    ctx,
                    out_dir: &out_dir,
                    safe_dir_name: &safe_dir_name,
                    package_c99: &package_c99,
                    enable_spm_testing,
                    enable_spm_hot_ready,
                    uses_testing_frameworks,
                    is_executable_with_main_swift,
                    use_single_fe_wmo,
                    has_resource_bundle,
                    swift_xcc_flags: &swift_xcc_flags,
                    target_macros: &target_macros,
                    target_xcframeworks: &target_xcframeworks,
                    hdr_dirs: &hdr_dirs,
                    sorted_sources: &sorted_sources,
                    plugin_generated_swift: &plugin_generated_swift,
                    local_swift_resolved: local_swift_resolved.as_ref(),
                    swift_shadow_map: &swift_shadow_map,
                },
                prof,
            )? {
                let exec_kind = if appintents_protocols_path.is_some() {
                    ActionKind::SwiftCompileDriver
                } else if use_single_fe_wmo || prep.use_frontend_2pass {
                    ActionKind::SwiftFrontendEmitModule
                } else {
                    ActionKind::SwiftCompileDriver
                };
                let explicit_pcm_hash = prep.prepared_explicit.as_ref().map(|p| {
                    compute_explicit_args_pcm_hash(&p.frontend_args, p.bridging_pch_path.as_deref())
                });
                let uses_appintents_wmo = appintents_protocols_path.is_some();
                let stage = SpmSwiftStageCtx {
                    req,
                    ctx,
                    tc_domain,
                    budget,
                    out_dir: &out_dir,
                    mod_stage: prep.mod_stage,
                    objc_dir: prep.objc_dir,
                    mod_dst: &prep.mod_dst,
                    abi_dst: &prep.abi_dst,
                    objc_hdr_dst: &prep.objc_hdr_dst,
                    package_c99: &package_c99,
                    enable_spm_testing,
                    enable_spm_hot_ready,
                    uses_testing_frameworks,
                    is_executable_with_main_swift,
                    has_resource_bundle,
                    has_cxx,
                    is_debug_onone: prep.is_debug_onone,
                    hdr_dirs: &hdr_dirs,
                    swift_xcc_flags: &swift_xcc_flags,
                    target_macros: &target_macros,
                    target_xcframeworks: &target_xcframeworks,
                    published_macros: &published_macros,
                    published_xcframeworks: &published_xcframeworks,
                    linker_frameworks: &linker_frameworks,
                    linker_libraries: &linker_libraries,
                    swift_paths: &prep.swift_paths,
                    swift_shadow_map: &swift_shadow_map,
                    vfs_overlay_path: prep.vfs_overlay_path.as_deref(),
                    common_args: prep.common_args,
                    base_fe_common_args: &prep.base_fe_common_args,
                    prepared_explicit: prep.prepared_explicit.as_ref(),
                    appintents_protocols_path,
                };
                let sw = if uses_appintents_wmo {
                    compile_spm_swift_multi_file_wmo(stage, prof, &mut publish_opt)?
                } else if use_single_fe_wmo {
                    compile_spm_swift_single_fe_wmo(stage, prof, &mut publish_opt)?
                } else if prep.use_frontend_2pass {
                    compile_spm_swift_two_pass(stage, prof, &mut publish_opt)?
                } else if prep.swift_paths.len() > 1 {
                    compile_spm_swift_multi_file_wmo(stage, prof, &mut publish_opt)?
                } else {
                    compile_spm_swift_single_file_wmo(stage, prof, &mut publish_opt)?
                };
                miss_spm_swift_breakdown_meta = Some((exec_kind, explicit_pcm_hash));
                Some(sw)
            } else {
                None
            };
            if let Some(sw) = swift_out {
                obj_files.extend(sw.obj_files);
                swift_const_values_files = sw.const_values_files;
                swift_compiled_sources = sw.compiled_swift_sources;
                has_swiftmodule = sw.has_swiftmodule;
                swiftmodule_digest = sw.swiftmodule_digest;
                swiftmodule_abi_pruned = sw.swiftmodule_abi_pruned;
                swift_objc_modulemap_rel = sw.swift_objc_modulemap_rel;
                target_diagnostics.extend(sw.diagnostics);
            } else if let Some(f) = publish_opt.take() {
                f(SpmInterfaceInfo {
                    module_name: spec.module_name.clone(),
                    swiftmodule_dir: None,
                    swiftmodule_digest: None,
                    abi_pruned: false,
                    recompiled_this_build: true,
                    public_headers_dir: spec.public_headers_dir.clone(),
                    modulemap_path: modulemap_abs.or_else(|| spec.system_modulemap_path.clone()),
                    macro_plugins: published_macros.clone(),
                    xcframeworks: published_xcframeworks.clone(),
                    linker_frameworks: linker_frameworks.clone(),
                    linker_libraries: linker_libraries.clone(),
                    has_cxx,
                    compile_framework_dir: None,
                });
            }

            let t_ar = Instant::now();
            let archive_path = out_dir.join(format!("lib{}.a", spec.module_name));
            has_archive = if !obj_files.is_empty() {
                let mut ar_args = vec!["rcs".to_string(), archive_path.display().to_string()];
                for o in &obj_files {
                    ar_args.push(o.display().to_string());
                }
                run_direct_tool_ctx(&tc.ar_bin, &ar_args, None, ctx, "ar rcs (spm)")?;
                let _ = fs::remove_file(out_dir.join(format!("{}.swift.o", spec.module_name)));
                let _ = fs::remove_dir_all(out_dir.join("objs"));
                let _ = fs::remove_file(out_dir.join("ofm.json"));
                let _ = fs::remove_file(out_dir.join("fe_wmo.rsp"));
                let _ = fs::remove_file(out_dir.join("resource_bundle_accessor.swift"));
                let _ = fs::remove_file(out_dir.join("resource_bundle_accessor.h"));
                let _ = fs::remove_file(out_dir.join("resource_bundle_accessor.m"));
                true
            } else {
                false
            };
            prof.ar_ms = t_ar.elapsed().as_millis() as u64;
            if has_archive && !swift_const_values_files.is_empty() {
                extract_static_library_appintents_metadata(
                    &StaticLibraryAppIntentsSpec {
                        module_name: &spec.module_name,
                        min_os,
                        triple: req.triple,
                        source_root: None,
                        compile_cwd: source_root,
                        swift_sources: &swift_compiled_sources,
                        const_values_files: &swift_const_values_files,
                        archive_file: &archive_path,
                        out_dir: &out_dir,
                    },
                    ctx,
                )?;
            } else {
                let stale_meta = out_dir.join("Metadata.appintents");
                if stale_meta.exists() {
                    let _ = fs::remove_dir_all(&stale_meta);
                }
            }
            let _ = fs::remove_dir_all(out_dir.join("consts"));
            let _ = fs::remove_file(out_dir.join("appintents-protocols.json"));
            Ok(())
        })();

        if let Some(rh) = res_handle {
            let (rr, rms) = rh
                .join()
                .unwrap_or_else(|_| (Err(anyhow::anyhow!("SPM resource thread panicked")), 0));
            prof.res_ms = rms;
            let (rbn, _) = rr?;
            resource_bundle_name = rbn;
        }
        c_swift_ar_res
    });
    res_and_build?;
    if let Some((exec_kind, explicit_pcm_hash)) = miss_spm_swift_breakdown_meta {
        record_spm_swift_breakdown(
            has_resource_bundle,
            exec_kind,
            explicit_pcm_hash,
            ActionCacheOutcome::Miss,
        );
    }

    let t_cas = Instant::now();
    let archive_digest = if has_archive {
        let ap = out_dir.join(format!("lib{}.a", spec.module_name));
        hash_file_len_prefixed(&ap).ok()
    } else {
        None
    };

    let persisted_modulemap_rel = if has_swift_sources {
        swift_objc_modulemap_rel
    } else {
        modulemap_rel
    };
    dedup_compiler_diagnostics(&mut target_diagnostics);
    let meta = CachedSpmTargetMeta {
        key: spm_key,
        module_name: spec.module_name.clone(),
        has_archive,
        has_swiftmodule,
        modulemap_rel: persisted_modulemap_rel,
        synthesized_modulemap,
        resource_bundle_name,
        has_cxx,
        has_objc,
        archive_digest,
        swiftmodule_digest,
        abi_pruned: swiftmodule_abi_pruned,
        diagnostics: target_diagnostics,
    };
    fs::write(&local_meta_path, serde_json::to_string(&meta)?)?;
    // Never commit synthesized `module.modulemap` (which embeds machine-local absolute `umbrella`
    // paths) to local/global CAS; `spm_artifact_from_dir` regenerates it locally from
    // `spec.public_headers_dir` on every cache hit.
    let cas_excludes: &[&str] = if synthesized_modulemap {
        &["module.modulemap"]
    } else {
        &[]
    };
    let produced = PublishMeta::measured(t_target_miss.elapsed().as_millis() as u64, 1);
    let _ = atomic_commit_dir_to_cas_excluding(&out_dir, &cas_entry, cas_excludes, produced);
    if let Some(ref g_entry) = global_cas_entry {
        let _ = atomic_commit_dir_to_cas_excluding(&out_dir, g_entry, cas_excludes, produced);
    }
    prof.cas_ms = t_cas.elapsed().as_millis() as u64;

    let hot_entry = build_local_spm_hot_entry(meta.resource_bundle_name.is_some());
    let mut art = spm_artifact_from_dir(
        &out_dir,
        cache_dir,
        &meta,
        spec,
        SpmArtifactExtras {
            macro_plugins: published_macros,
            xcframeworks: published_xcframeworks,
            linker_frameworks,
            linker_libraries,
            hot_entry,
        },
    )?;
    art.recompiled_this_build = true;
    counters.record_target_completed(Some(&spec.name));
    Ok(art)
}
