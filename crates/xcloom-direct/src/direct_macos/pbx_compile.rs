//! Shared Xcode PBX target compilation pipeline.
//!
//! Owns the canonical pre-compile codegen (`actool`, `xcstrings`, Core Data `momc`,
//! `intentdefinition`, CoreML, custom `PBXBuildRule`s), validated C/C++ flag extraction,
//! parallel C/ObjC/C++ object compilation, unified PBX project loading, and unified
//! target object compilation shared across `app_build`, `non_app`, `tests_build`, and
//! `spm_build::pbx_overlap`.

use super::app_bundle::CompiledMainAppObjects;
use super::appintents::{
    format_strip_tag, resolve_strip_style, should_strip_installed_product,
    should_strip_swift_symbols, strip_installed_macho_in_place,
};
use super::bundle::target_asset_catalogs;
use super::bundle::{run_trusted_shell_script_phases, ScriptPhaseEnv};
use super::clang_compile::{
    build_shared_c_dep_normalizer, compile_c_file_cached_direct_for_target, CCompileSpec,
};
use super::extra_compilers::{
    compile_coreml_models_cached, compile_intentdefinitions_cached,
    run_custom_pbx_build_rules_cached,
};
use super::keys::MacosDirectPhaseTimingsMs;
use super::link::set_exec_permissions;
use super::non_app::{CompiledNonAppObjects, TargetCompileInputs};
use super::objc_fw::{
    build_c_source_compile_args, compute_c_target_hdr_fingerprints, CSourceCompileArgsSpec,
};
use super::objc_fw::{
    resolve_swift_objc_header_name, stage_framework_export, stage_framework_underlying,
    stage_own_project_headers, stage_static_library_module, target_needs_framework_module_staging,
    target_needs_static_module_staging,
};
use super::preflight::{
    explain_confine_root_error, load_or_parse_xcodeproj_cached_confined,
    load_or_parse_xcworkspace_cached_confined, resolve_trusted_project_confine_root,
    resolve_workspace_confine_root,
};
use super::resource_hot::{
    apply_pbx_resource_hot_routing, resource_hot_disabled_from_process_env, ResourceHotGateInputs,
};
use super::resource_hot::{is_pbx_test_product_type, swift_version_at_least};
use super::resources::{
    compile_target_xcassets_actool_cached, generate_momc_sources_cached,
    generate_xcstrings_swift_symbols_cached, resolve_asset_catalog_optimization,
    resolve_target_app_icon_name, target_effective_swift_version_for_codegen,
    target_generates_string_catalog_symbols, target_generates_swift_asset_symbol_extensions,
    target_generates_swift_asset_symbols, target_xcstrings_files, ActoolRequest, ActoolResult,
    GeneratedModelSources,
};
use super::spm_build::{BuiltDirectSpmTarget, CompiledSpmGraphOut, PrecompiledPbxTarget};
use super::swift_compile::{compile_swift_target_direct, SwiftTargetCompileSpec};
use super::toolchain::apply_extra_build_settings_to_targets;
use super::toolchain::validate_direct_flags_with_policy;
use super::DirectBuildCtx;
use crate::direct_profile_enabled;
use crate::flag_policy::{FlagDialect, FlagPathPolicy};
use crate::pbxproj_build::{
    debug_info_mode, parse_xcodeproj_with_subprojects_graph,
    parse_xcworkspace_project_for_platform, parse_xcworkspace_project_graph, split_shell_words,
    validate_compiler_flags, LinuxProjectKind, PbxProject, PbxScriptStage, PbxSourceFile,
    PbxSwiftPackageProductDep, ResolvedPbxTarget, SourceLanguage,
};
use crate::spm_graph::StatHashCache;
use crate::spm_macros::CompiledHostMacroPlugin;
use crate::xcframework::{resolve_xcframework_slice_for_target, ResolvedXcFrameworkSlice};
use crate::xcodegen::{
    parse_xcodegen_file, xcodegen_resolve_scheme_target_hint,
    xcodegen_resolve_scheme_testable_names,
};
use crate::xcscheme::{
    resolve_scheme_blueprint_name, resolve_scheme_testable_names, xcodeproj_scheme_file,
};
use crate::xcworkspace::ParsedXcWorkspace;
use anyhow::{bail, Result};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_core::config::{is_untrusted_pr_env, ApplePlatform, XCLoomRepoConfig};

/// Construct a direct-engine [`xcloom_core::trace::BuildTraceSpan`] with default lane and
/// empty span id (assigned when the trace is finalized).
pub(super) fn make_direct_trace_span(
    name: impl Into<String>,
    category: &str,
    target: &str,
    start_ms: f64,
    duration_ms: f64,
    cached: bool,
) -> xcloom_core::trace::BuildTraceSpan {
    xcloom_core::trace::BuildTraceSpan {
        id: String::new(),
        name: name.into(),
        category: category.to_string(),
        target: target.to_string(),
        file: None,
        start_ms,
        duration_ms,
        cached,
        lane: 0,
        max_rss_bytes: None,
        cpu_time_ms: None,
    }
}

/// Extracted and policy-validated C/C++ flags from a PBX target's build settings.
pub(super) struct ValidatedCFlags {
    pub(super) extra_c_defs: Vec<String>,
    pub(super) extra_cflags: Vec<String>,
    pub(super) extra_cxxflags: Vec<String>,
}

/// Extract `GCC_PREPROCESSOR_DEFINITIONS`, `OTHER_CFLAGS`, and `OTHER_CPLUSPLUSFLAGS` from a
/// PBX target and validate them against the flag-path policy (and optionally compiler-flag rules).
pub(super) fn extract_validated_c_flags(
    target: &ResolvedPbxTarget,
    source_root: &Path,
    flag_policy: Option<&FlagPathPolicy>,
    validate_compiler: bool,
) -> Result<ValidatedCFlags> {
    let extra_c_defs: Vec<String> = target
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
    let parse_flags = |key: &str| -> Vec<String> {
        target
            .build_settings
            .get(key)
            .map(|s| split_shell_words(s))
            .unwrap_or_default()
            .into_iter()
            .filter(|t| !t.is_empty() && t != "$(inherited)")
            .collect()
    };
    let extra_cflags = parse_flags("OTHER_CFLAGS");
    if validate_compiler {
        validate_compiler_flags(&extra_cflags)?;
    }
    validate_direct_flags_with_policy(
        &extra_cflags,
        FlagDialect::Clang,
        source_root,
        flag_policy,
        "OTHER_CFLAGS",
    )?;
    let extra_cxxflags = parse_flags("OTHER_CPLUSPLUSFLAGS");
    if validate_compiler {
        validate_compiler_flags(&extra_cxxflags)?;
    }
    validate_direct_flags_with_policy(
        &extra_cxxflags,
        FlagDialect::Clang,
        source_root,
        flag_policy,
        "OTHER_CPLUSPLUSFLAGS",
    )?;
    Ok(ValidatedCFlags {
        extra_c_defs,
        extra_cflags,
        extra_cxxflags,
    })
}

/// Inputs for PBX target pre-compile codegen (`actool`, `xcstrings`, `momc`,
/// `intentdefinition`, and CoreML models).
pub(super) struct PbxSourceCodegenSpec<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) source_root: &'a Path,
    pub(super) min_os: &'a str,
    pub(super) device_families: &'a [String],
    pub(super) dev_lang: &'a str,
    pub(super) include_asset_branding: bool,
    pub(super) include_intents_and_ml: bool,
}

/// Sources and header directories emitted by PBX target pre-compile codegen.
#[derive(Default)]
pub(super) struct PbxSourceCodegenOut {
    pub(super) swift_files: Vec<PathBuf>,
    pub(super) objc_sources: Vec<PbxSourceFile>,
    pub(super) objc_header_dirs: Vec<PathBuf>,
    pub(super) assets_ms: u64,
}

/// Run asset catalog, String Catalog, Core Data, Intents, and CoreML source generation for a
/// PBX target through the canonical target-aware CAS helpers.
pub(super) fn generate_pbx_asset_and_model_sources(
    spec: &PbxSourceCodegenSpec<'_>,
    prefetched_actool: Option<ActoolResult>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<PbxSourceCodegenOut> {
    let target = spec.target;
    let mut out = PbxSourceCodegenOut::default();

    let catalogs = target_asset_catalogs(target);
    if let Some(act) = prefetched_actool {
        if let Some(sym) = act.generated_symbols_swift {
            out.swift_files.push(sym);
        }
    } else if !catalogs.is_empty() {
        let t_assets = Instant::now();
        let app_icon = spec
            .include_asset_branding
            .then(|| resolve_target_app_icon_name(target, &catalogs))
            .flatten();
        let accent = spec
            .include_asset_branding
            .then(|| {
                target
                    .build_settings
                    .get("ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty())
            })
            .flatten();
        let widget_bg = spec
            .include_asset_branding
            .then(|| {
                target
                    .build_settings
                    .get("ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty())
            })
            .flatten();
        let asset_optimization = resolve_asset_catalog_optimization(&target.build_settings);
        let act = compile_target_xcassets_actool_cached(
            target,
            &ActoolRequest {
                catalogs: &catalogs,
                source_root: spec.source_root,
                dest_bundle_dir: None,
                min_os: spec.min_os,
                app_icon_name: app_icon.as_deref(),
                accent_color_name: accent,
                widget_bg_color_name: widget_bg,
                device_families: spec.device_families,
                dev_lang: spec.dev_lang,
                generate_swift_asset_symbols: target_generates_swift_asset_symbols(target),
                generate_swift_asset_symbol_extensions:
                    target_generates_swift_asset_symbol_extensions(target),
                asset_optimization,
            },
            ctx,
        )?;
        if let Some(sym) = act.generated_symbols_swift {
            out.swift_files.push(sym);
        }
        out.assets_ms += t_assets.elapsed().as_millis() as u64;
    }

    if target_generates_string_catalog_symbols(target) {
        let xcstrings_files = target_xcstrings_files(target);
        if !xcstrings_files.is_empty() {
            let t_xs = Instant::now();
            for sym in
                generate_xcstrings_swift_symbols_cached(&xcstrings_files, spec.source_root, ctx)?
            {
                if !out.swift_files.contains(&sym) {
                    out.swift_files.push(sym);
                }
            }
            out.assets_ms += t_xs.elapsed().as_millis() as u64;
        }
    }

    let run_models = !target.core_data_models.is_empty()
        || (spec.include_intents_and_ml
            && (!target.intent_definitions.is_empty() || !target.ml_models.is_empty()));
    if run_models {
        let t_cd = Instant::now();
        let mut model_gen = GeneratedModelSources::default();
        if !target.core_data_models.is_empty() {
            let sw_ver = target_effective_swift_version_for_codegen(target);
            model_gen.extend(generate_momc_sources_cached(
                &target.core_data_models,
                spec.source_root,
                &target.module_name,
                spec.min_os,
                sw_ver.as_deref(),
                ctx,
            )?);
        }
        if spec.include_intents_and_ml && !target.intent_definitions.is_empty() {
            model_gen.extend(compile_intentdefinitions_cached(
                target,
                spec.source_root,
                spec.min_os,
                None,
                ctx,
            )?);
        }
        if spec.include_intents_and_ml && !target.ml_models.is_empty() {
            model_gen.extend(compile_coreml_models_cached(
                target,
                spec.source_root,
                spec.min_os,
                None,
                ctx,
            )?);
        }
        let objc_srcs = model_gen.objc_pbx_sources();
        for sf in model_gen.swift_files {
            if !out.swift_files.contains(&sf) {
                out.swift_files.push(sf);
            }
        }
        for hd in model_gen.objc_header_dirs {
            if !out.objc_header_dirs.contains(&hd) {
                out.objc_header_dirs.push(hd);
            }
        }
        out.objc_sources.extend(objc_srcs);
        out.assets_ms += t_cd.elapsed().as_millis() as u64;
    }

    Ok(out)
}

/// Mutable accumulators populated by [`finalize_pbx_precompile_sources`].
pub(super) struct PbxPrecompileOutputs<'a> {
    pub(super) extra_generated_swift: &'a mut Vec<PathBuf>,
    pub(super) extra_generated_objc: &'a mut Vec<PbxSourceFile>,
    pub(super) effective_header_dirs: &'a mut Vec<PathBuf>,
    pub(super) scripts_ms: &'a mut u64,
}

/// Run trusted custom `PBXBuildRule`s (when present) and fold their outputs into `codegen`,
/// then merge all generated sources into the target compile inputs and stage own project headers.
pub(super) fn finalize_pbx_precompile_sources(
    target_work_dir: &Path,
    trusted_scripts: bool,
    script_env: &ScriptPhaseEnv<'_>,
    ctx: &DirectBuildCtx<'_>,
    mut codegen: PbxSourceCodegenOut,
    out: &mut PbxPrecompileOutputs<'_>,
) -> Result<()> {
    let target = script_env.target;
    if trusted_scripts && !target.build_rules.is_empty() {
        let t_rules = Instant::now();
        let rule_out = run_custom_pbx_build_rules_cached(script_env, ctx)?;
        *out.scripts_ms += t_rules.elapsed().as_millis() as u64;
        for sf in rule_out.swift_files {
            if !codegen.swift_files.contains(&sf) {
                codegen.swift_files.push(sf);
            }
        }
        for hd in rule_out.header_dirs {
            if !codegen.objc_header_dirs.contains(&hd) {
                codegen.objc_header_dirs.push(hd);
            }
        }
        codegen.objc_sources.extend(rule_out.c_family_sources);
    }

    for sf in codegen.swift_files {
        if !out.extra_generated_swift.contains(&sf) {
            out.extra_generated_swift.push(sf);
        }
    }
    for hd in &codegen.objc_header_dirs {
        if !out.effective_header_dirs.contains(hd) {
            out.effective_header_dirs.push(hd.clone());
        }
    }
    out.extra_generated_objc.extend(codegen.objc_sources);

    if let Some(own_proj_hdr_dir) =
        stage_own_project_headers(target, target_work_dir, &codegen.objc_header_dirs)?
        && !out.effective_header_dirs.contains(&own_proj_hdr_dir)
    {
        out.effective_header_dirs.insert(0, own_proj_hdr_dir);
    }
    Ok(())
}

/// Concurrency permit strategy for parallel C/ObjC/C++ object compilation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CCompilePermitMode {
    None,
    BudgetTier1,
    BudgetCSlot,
}

/// Inputs for parallel cached C/ObjC/C++ compilation of a PBX target.
pub(super) struct PbxCFamilyCompileSpec<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) c_family: &'a [&'a PbxSourceFile],
    pub(super) triple: &'a str,
    pub(super) is_debug: bool,
    pub(super) is_appex: bool,
    pub(super) emit_debug_info: bool,
    pub(super) source_root: &'a Path,
    pub(super) work_root: &'a Path,
    pub(super) generated_hdr_dir: Option<&'a Path>,
    pub(super) effective_header_dirs: &'a [PathBuf],
    pub(super) own_framework_export_dir: Option<&'a Path>,
    pub(super) dep_framework_dirs: &'a [PathBuf],
    pub(super) dep_modulemaps: &'a [PathBuf],
    pub(super) own_framework_module_name: Option<&'a str>,
    pub(super) resolved_xcframeworks: &'a [ResolvedXcFrameworkSlice],
    pub(super) extra_c_defs: &'a [String],
    pub(super) extra_cflags: &'a [String],
    pub(super) extra_cxxflags: &'a [String],
    pub(super) extra_pre_flags: &'a [String],
    pub(super) validate_per_file_compiler_flags: bool,
    pub(super) validate_per_file_flag_policy: bool,
    pub(super) permit_mode: CCompilePermitMode,
}

/// Compile a PBX target's C/ObjC/C++ source files in parallel using the shared per-file CAS.
pub(super) fn compile_pbx_c_family_sources(
    spec: &PbxCFamilyCompileSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<PathBuf>> {
    if spec.c_family.is_empty() {
        return Ok(Vec::new());
    }
    let tc = ctx.tc;
    let mut c_framework_dirs = Vec::new();
    if let Some(own_fw_export) = spec.own_framework_export_dir {
        c_framework_dirs.push(own_fw_export.to_path_buf());
    }
    for fw_dir in spec.dep_framework_dirs {
        if !c_framework_dirs.contains(fw_dir) {
            c_framework_dirs.push(fw_dir.clone());
        }
    }
    let hdr_fps = compute_c_target_hdr_fingerprints(
        spec.effective_header_dirs,
        spec.generated_hdr_dir,
        &c_framework_dirs,
        spec.dep_modulemaps,
        spec.resolved_xcframeworks,
        spec.target.prefix_header.as_deref(),
        spec.source_root,
        ctx.hdr_dir_cache,
        ctx.stat_cache,
    )?;
    let mut xcf_clang_flags = Vec::new();
    for xcf in spec.resolved_xcframeworks {
        xcf_clang_flags.extend(xcf.compiler_flags_clang());
    }
    let shared_c_norm = build_shared_c_dep_normalizer(spec.source_root, Some(spec.work_root), ctx);
    spec.c_family
        .par_iter()
        .map(|src| -> Result<PathBuf> {
            if !src.compiler_flags.is_empty() {
                if spec.validate_per_file_compiler_flags {
                    validate_compiler_flags(&src.compiler_flags)?;
                }
                if spec.validate_per_file_flag_policy {
                    validate_direct_flags_with_policy(
                        &src.compiler_flags,
                        FlagDialect::Clang,
                        spec.source_root,
                        ctx.flag_policy,
                        "COMPILER_FLAGS",
                    )?;
                }
            }
            let (flags, unhashed, hdr_fp) = build_c_source_compile_args(&CSourceCompileArgsSpec {
                target: spec.target,
                src,
                triple: spec.triple,
                sdk_path: &tc.sdk_path,
                developer_dir: Some(tc.developer_dir.as_path()),
                is_debug: spec.is_debug,
                is_appex: spec.is_appex,
                emit_debug_info: spec.emit_debug_info,
                source_root: spec.source_root,
                shared_module_cache: ctx.shared_module_cache,
                generated_hdr_dir: spec.generated_hdr_dir,
                effective_header_dirs: spec.effective_header_dirs,
                framework_dirs: &c_framework_dirs,
                dep_modulemaps: spec.dep_modulemaps,
                own_framework_module_name: spec.own_framework_module_name,
                extra_c_defs: spec.extra_c_defs,
                extra_cflags: spec.extra_cflags,
                extra_cxxflags: spec.extra_cxxflags,
                xcf_clang_flags: &xcf_clang_flags,
                extra_pre_flags: spec.extra_pre_flags,
                hdr_fps: &hdr_fps,
            });
            let _permit = match (spec.permit_mode, ctx.budget) {
                (CCompilePermitMode::BudgetTier1, Some(b)) => Some(b.acquire_tier(1, 1)),
                (CCompilePermitMode::BudgetCSlot, Some(b)) => Some(b.acquire_c_slot()),
                _ => None,
            };
            compile_c_file_cached_direct_for_target(
                &spec.target.name,
                &CCompileSpec {
                    src: &src.path,
                    source_root: spec.source_root,
                    work_root: Some(spec.work_root),
                    flags: &flags,
                    unhashed_flags: &unhashed,
                    hdr_fingerprint: &hdr_fp,
                    use_global_cache: false,
                    normalizer: shared_c_norm.clone(),
                },
                ctx,
            )
        })
        .collect::<Result<Vec<_>>>()
}

/// Request for compiling a single PBX target's Swift and C-family object files (used by both
/// main app targets in `app_build` and dependency/extension/watch targets in `non_app`).
pub(super) struct PbxTargetCompileRequest<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) source_root: &'a Path,
    pub(super) work_dir: &'a Path,
    pub(super) spm_compiled: &'a CompiledSpmGraphOut,
    pub(super) inputs: &'a TargetCompileInputs,
    pub(super) swift_files: &'a [&'a PbxSourceFile],
    pub(super) target_ctx: &'a DirectBuildCtx<'a>,
    pub(super) script_env: ScriptPhaseEnv<'a>,
    pub(super) min_os: &'a str,
    pub(super) triple: &'a str,
    pub(super) is_debug: bool,
    pub(super) is_appex: bool,
    pub(super) is_test_bundle: bool,
    pub(super) explicit_hot_ready: bool,
    pub(super) generate_dsyms: bool,
    pub(super) trusted_scripts: bool,
    pub(super) emit_module: bool,
    pub(super) require_precomp_swiftmodule: bool,
    pub(super) stage_module_exports: bool,
    pub(super) validate_c_per_file_flags: bool,
    pub(super) target_work_dir: &'a Path,
    pub(super) host_plugin_flags: &'a [String],
    pub(super) jobs_override: Option<usize>,
    pub(super) budget_tier: usize,
    pub(super) profile_label: Option<&'a str>,
}

/// Walk transitive Xcode target dependencies of `target` (plus optional `extra_seed_target`,
/// e.g. a unit-test target's host app) and return every SwiftPM product reference not already
/// declared directly on `target`.
pub(super) fn collect_transitive_pbx_spm_products(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    extra_seed_target: Option<&ResolvedPbxTarget>,
    skip_app_and_appex: bool,
) -> Vec<PbxSwiftPackageProductDep> {
    let targets_by_id: BTreeMap<&str, &ResolvedPbxTarget> =
        proj.targets.iter().map(|t| (t.id.as_str(), t)).collect();
    let mut transitive: Vec<PbxSwiftPackageProductDep> = Vec::new();
    let mut visited: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut stack: Vec<&str> = target
        .dependency_target_ids
        .iter()
        .map(String::as_str)
        .collect();
    if let Some(seed) = extra_seed_target {
        stack.push(seed.id.as_str());
    }
    while let Some(did) = stack.pop() {
        if !visited.insert(did) {
            continue;
        }
        if let Some(dep_t) = targets_by_id.get(did).copied() {
            if skip_app_and_appex
                && (dep_t.is_app_extension()
                    || dep_t.product_type == "com.apple.product-type.application")
            {
                continue;
            }
            for prod in &dep_t.swift_package_products {
                if !target.swift_package_products.contains(prod) && !transitive.contains(prod) {
                    transitive.push(prod.clone());
                }
            }
            for next_id in &dep_t.dependency_target_ids {
                stack.push(next_id.as_str());
            }
        }
    }
    transitive
}

/// Resolve a target's own `.xcframework` slices and deduplicate any slices carried by `spm_deps`.
pub(super) fn resolve_pbx_and_spm_xcframeworks<'a>(
    target: &ResolvedPbxTarget,
    spm_deps: impl IntoIterator<Item = &'a BuiltDirectSpmTarget>,
    sdk_target: xcloom_core::config::SdkTarget,
    arch: &str,
) -> Result<Vec<ResolvedXcFrameworkSlice>> {
    let mut out = Vec::new();
    for xcf_path in &target.xcframeworks {
        out.push(resolve_xcframework_slice_for_target(
            xcf_path, sdk_target, arch,
        )?);
    }
    for spm_art in spm_deps {
        for xcf_slice in &spm_art.xcframeworks {
            if !out
                .iter()
                .any(|x| x.xcframework_dir == xcf_slice.xcframework_dir)
            {
                out.push(xcf_slice.clone());
            }
        }
    }
    Ok(out)
}

/// Deduplicate host macro plugins across SwiftPM target artifacts, keyed by `key_fn`.
pub(super) fn collect_spm_macro_plugins<'a>(
    spm_deps: impl IntoIterator<Item = &'a BuiltDirectSpmTarget>,
    by_sha256: bool,
) -> Vec<CompiledHostMacroPlugin> {
    let mut out: Vec<CompiledHostMacroPlugin> = Vec::new();
    for spm_art in spm_deps {
        for mp in &spm_art.macro_plugins {
            let exists = if by_sha256 {
                out.iter().any(|x| x.sha256_hex == mp.sha256_hex)
            } else {
                out.iter().any(|x| x.module_name == mp.module_name)
            };
            if !exists {
                out.push(mp.clone());
            }
        }
    }
    out
}

/// Fold SwiftPM headers, `.swiftmodule` dirs, modulemaps, and implicit `.xcframework` search
/// paths into a PBX target's compile search vectors; returns true if any ABI-pruned SwiftPM
/// dependency was recompiled in this build.
pub(super) fn merge_spm_compile_search_inputs<'a>(
    all_spm: impl IntoIterator<Item = &'a BuiltDirectSpmTarget>,
    implicit_spm: &[BuiltDirectSpmTarget],
    dep_swiftmodules: &mut Vec<(String, PathBuf, Option<[u8; 32]>)>,
    dep_modulemaps: &mut Vec<PathBuf>,
    dep_framework_dirs: &mut Vec<PathBuf>,
    effective_header_dirs: &mut Vec<PathBuf>,
) -> bool {
    let mut has_recompiled_abi_pruned = false;
    for spm_art in all_spm {
        if spm_art.recompiled_this_build && spm_art.abi_pruned {
            has_recompiled_abi_pruned = true;
        }
        if let Some(ref pub_hdr) = spm_art.public_headers_dir
            && !effective_header_dirs.contains(pub_hdr)
        {
            effective_header_dirs.push(pub_hdr.clone());
        }
        if let Some(ref sm) = spm_art.swiftmodule_dir
            && !dep_swiftmodules
                .iter()
                .any(|(m, d, _)| m == &spm_art.module_name && d == sm)
        {
            dep_swiftmodules.push((
                spm_art.module_name.clone(),
                sm.clone(),
                spm_art.swiftmodule_digest,
            ));
        }
        if let Some(ref fwd) = spm_art.compile_framework_dir
            && !dep_framework_dirs.contains(fwd)
        {
            dep_framework_dirs.push(fwd.clone());
        }
        if let Some(ref mm) = spm_art.modulemap_path
            && !dep_modulemaps.contains(mm)
        {
            dep_modulemaps.push(mm.clone());
        }
    }
    for spm_art in implicit_spm {
        for xcf in &spm_art.xcframeworks {
            if xcf.framework_name.is_some() && !dep_framework_dirs.contains(&xcf.slice_dir) {
                dep_framework_dirs.push(xcf.slice_dir.clone());
            }
            if let Some(ref hd) = xcf.headers_dir
                && !effective_header_dirs.contains(hd)
            {
                effective_header_dirs.push(hd.clone());
            }
            if xcf.framework_name.is_none()
                && let Some(ref mm) = xcf.modulemap_path
                && !dep_modulemaps.contains(mm)
            {
                dep_modulemaps.push(mm.clone());
            }
        }
    }
    has_recompiled_abi_pruned
}

fn compiled_objects_from_precompiled(precomp: &PrecompiledPbxTarget) -> CompiledNonAppObjects {
    CompiledNonAppObjects {
        extra_generated_swift: precomp.extra_generated_swift.clone(),
        object_files: precomp.object_files.clone(),
        const_values_files: precomp.const_values_files.clone(),
        compiled_swift_sources: precomp.swift_source_files.clone(),
        swift_compile_cwd: precomp.swift_compile_cwd.clone(),
        swiftmodule_dir: precomp.swiftmodule_dir.clone(),
        swiftmodule_abi_digest: precomp.swiftmodule_abi_digest,
        swiftmodule_abi_pruned: precomp.swiftmodule_abi_pruned,
        swift_recompiled_this_build: precomp.swift_recompiled_this_build,
        generated_hdr_dir: precomp.generated_hdr_dir.clone(),
        compile_framework_dir: precomp.compile_framework_dir.clone(),
        modulemap_path: precomp.modulemap_path.clone(),
        swift_base_flags: precomp.swift_base_flags.clone(),
        swift_inc_dir: precomp.swift_inc_dir.clone(),
        swift_dep_search_args: precomp.swift_dep_search_args.clone(),
        swift_header_and_bridge_args: precomp.swift_header_and_bridge_args.clone(),
    }
}

fn stage_pbx_target_module_exports(
    target: &ResolvedPbxTarget,
    target_work_dir: &Path,
    stage_module_exports: bool,
    needs_fw_staging: bool,
    generated_hdr_dir: Option<&Path>,
    objc_header_name: Option<&str>,
) -> Result<(Option<PathBuf>, Option<PathBuf>, Option<String>)> {
    if needs_fw_staging {
        let st =
            stage_framework_export(target, target_work_dir, generated_hdr_dir, objc_header_name)?;
        let own_mod = st.has_modulemap.then(|| target.module_name.clone());
        return Ok((Some(st.fw_parent_dir), None, own_mod));
    }
    let modulemap_path = if stage_module_exports && target_needs_static_module_staging(target) {
        stage_static_library_module(target, target_work_dir, generated_hdr_dir, objc_header_name)?
    } else {
        None
    };
    Ok((None, modulemap_path, None))
}

/// Compile a PBX target's objects (or reuse its Phase-2 overlapped precompilation result),
/// running PreCompile/PostCompile script phases, codegen, Swift, and C/ObjC compilation.
pub(super) fn compile_pbx_target_objects(
    req: &PbxTargetCompileRequest<'_>,
    prefetched_actool: &mut Option<ActoolResult>,
    timings: &mut MacosDirectPhaseTimingsMs,
) -> Result<CompiledNonAppObjects> {
    let target = req.target;
    let tc = req.target_ctx.tc;
    let inputs = req.inputs;

    if let Some(precomp) = req
        .spm_compiled
        .precompiled_pbx
        .get(&target.id)
        .filter(|p| !req.require_precomp_swiftmodule || p.swiftmodule_dir.is_some())
    {
        if let Some(label) = req.profile_label
            && direct_profile_enabled()
        {
            eprintln!(
                "[direct-profile] {label} target={} precompiled_overlapped=true (phase2 compile={}ms assets={}ms)",
                target.module_name, precomp.compile_ms, precomp.assets_ms
            );
        }
        return Ok(compiled_objects_from_precompiled(precomp));
    }

    let mut extra_generated_swift: Vec<PathBuf> = Vec::new();
    let mut extra_generated_objc: Vec<PbxSourceFile> = Vec::new();
    let mut effective_header_dirs = inputs.effective_header_dirs.clone();
    let mut object_files: Vec<PathBuf> = Vec::new();
    let mut const_values_files: Vec<PathBuf> = Vec::new();
    let mut compiled_swift_sources: Vec<PathBuf> = Vec::new();
    let mut swift_compile_cwd: Option<PathBuf> = None;
    let mut swiftmodule_dir: Option<PathBuf> = None;
    let mut swiftmodule_abi_digest: Option<[u8; 32]> = None;
    let mut swiftmodule_abi_pruned = false;
    let mut swift_recompiled_this_build = false;
    let mut generated_hdr_dir: Option<PathBuf> = None;
    let mut swift_base_flags: Option<Vec<String>> = None;
    let mut swift_inc_dir: Option<PathBuf> = None;
    let mut swift_dep_search_args: Vec<String> = Vec::new();
    let mut swift_header_and_bridge_args: Vec<String> = Vec::new();

    if req.trusted_scripts && !target.shell_script_phases.is_empty() {
        let t_pre_scripts = Instant::now();
        let pre_out = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            PbxScriptStage::PreCompile,
            &req.script_env,
            req.target_ctx,
        )?;
        timings.scripts_ms += t_pre_scripts.elapsed().as_millis() as u64;
        for gen_sf in pre_out.output_swift_files {
            if !req.swift_files.iter().any(|s| s.path == gen_sf)
                && !extra_generated_swift.contains(&gen_sf)
            {
                extra_generated_swift.push(gen_sf);
            }
        }
    }

    let codegen = generate_pbx_asset_and_model_sources(
        &PbxSourceCodegenSpec {
            target,
            source_root: req.source_root,
            min_os: req.min_os,
            device_families: &inputs.device_families,
            dev_lang: &inputs.dev_lang,
            include_asset_branding: true,
            include_intents_and_ml: true,
        },
        prefetched_actool.take(),
        req.target_ctx,
    )?;
    timings.assets_ms += codegen.assets_ms;
    finalize_pbx_precompile_sources(
        req.target_work_dir,
        req.trusted_scripts,
        &req.script_env,
        req.target_ctx,
        codegen,
        &mut PbxPrecompileOutputs {
            extra_generated_swift: &mut extra_generated_swift,
            extra_generated_objc: &mut extra_generated_objc,
            effective_header_dirs: &mut effective_header_dirs,
            scripts_ms: &mut timings.scripts_ms,
        },
    )?;

    let (emit_debug_info, _want_dsym) = debug_info_mode(target, req.is_debug);
    let is_framework =
        req.stage_module_exports && target.product_type == "com.apple.product-type.framework";
    let objc_header_name = resolve_swift_objc_header_name(target, is_framework)?;
    let needs_fw_staging =
        req.stage_module_exports && target_needs_framework_module_staging(target);
    let staged_underlying = if needs_fw_staging {
        Some(stage_framework_underlying(target, req.target_work_dir)?)
    } else {
        None
    };
    let underlying_fw_dir = staged_underlying
        .as_ref()
        .filter(|s| s.has_modulemap)
        .map(|s| s.fw_parent_dir.as_path());

    let t_compile = Instant::now();
    if !req.swift_files.is_empty() || !extra_generated_swift.is_empty() {
        apply_pbx_resource_hot_routing(
            ResourceHotGateInputs {
                is_debug: req.is_debug,
                explicit_hot_ready: req.explicit_hot_ready,
                generate_dsyms: req.generate_dsyms,
                is_appex: req.is_appex,
                is_test_bundle: req.is_test_bundle,
                is_external_pkg: false,
                disabled_by_env: resource_hot_disabled_from_process_env(),
                swift_at_least_6_2: swift_version_at_least(&tc.swift_version, 6, 2),
                platform: tc.platform,
            },
            req.min_os,
            req.script_env.bundle_id,
            req.target_ctx.cache_dir,
            req.swift_files,
            &mut extra_generated_swift,
        )?;
        let swift_out = compile_swift_target_direct(
            &SwiftTargetCompileSpec {
                target,
                swift_files: req.swift_files,
                extra_generated_swift: &extra_generated_swift,
                source_root: req.source_root,
                target_work_dir: req.target_work_dir,
                triple: req.triple,
                is_debug: req.is_debug,
                is_appex: req.is_appex,
                emit_debug_info,
                emit_module: req.emit_module,
                objc_header_name: objc_header_name.as_deref(),
                effective_header_dirs: &effective_header_dirs,
                dep_swiftmodules: &inputs.dep_swiftmodules,
                dep_modulemaps: &inputs.dep_modulemaps,
                dep_framework_dirs: &inputs.dep_framework_dirs,
                underlying_framework_dir: underlying_fw_dir,
                resolved_xcframeworks: &inputs.resolved_xcframeworks,
                host_plugin_flags: req.host_plugin_flags,
                target_macro_plugins: &inputs.target_macro_plugins,
                extra_c_defs: &inputs.extra_c_defs,
                jobs_override: req.jobs_override,
                budget_tier: req.budget_tier,
                has_recompiled_abi_pruned_dep: inputs.has_recompiled_abi_pruned_dep,
            },
            req.target_ctx,
        )?;
        object_files.extend(swift_out.object_files);
        const_values_files = swift_out.const_values_files;
        compiled_swift_sources = swift_out.swift_source_files;
        swift_compile_cwd = Some(swift_out.compile_cwd);
        swiftmodule_dir = swift_out.swiftmodule_dir;
        swiftmodule_abi_digest = swift_out.swiftmodule_abi_digest;
        swiftmodule_abi_pruned = swift_out.swiftmodule_abi_pruned;
        swift_recompiled_this_build = swift_out.recompiled_this_build;
        generated_hdr_dir = swift_out.generated_header_dir;
        swift_base_flags = Some(swift_out.base_flags);
        swift_inc_dir = Some(swift_out.inc_dir);
        swift_dep_search_args = swift_out.dep_search_args;
        swift_header_and_bridge_args = swift_out.header_and_bridge_args;
    }

    let (compile_framework_dir, modulemap_path, own_fw_module_name) =
        stage_pbx_target_module_exports(
            target,
            req.target_work_dir,
            req.stage_module_exports,
            needs_fw_staging,
            generated_hdr_dir.as_deref(),
            objc_header_name.as_deref(),
        )?;

    let mut c_family: Vec<&PbxSourceFile> = target
        .sources
        .iter()
        .filter(|s| s.language != SourceLanguage::Swift)
        .collect();
    c_family.extend(extra_generated_objc.iter());
    if !c_family.is_empty() {
        let c_objs = compile_pbx_c_family_sources(
            &PbxCFamilyCompileSpec {
                target,
                c_family: &c_family,
                triple: req.triple,
                is_debug: req.is_debug,
                is_appex: req.is_appex,
                emit_debug_info,
                source_root: req.source_root,
                work_root: req.work_dir,
                generated_hdr_dir: generated_hdr_dir.as_deref(),
                effective_header_dirs: &effective_header_dirs,
                own_framework_export_dir: compile_framework_dir.as_deref(),
                dep_framework_dirs: &inputs.dep_framework_dirs,
                dep_modulemaps: &inputs.dep_modulemaps,
                own_framework_module_name: own_fw_module_name.as_deref(),
                resolved_xcframeworks: &inputs.resolved_xcframeworks,
                extra_c_defs: &inputs.extra_c_defs,
                extra_cflags: &inputs.extra_cflags,
                extra_cxxflags: &inputs.extra_cxxflags,
                extra_pre_flags: &[],
                validate_per_file_compiler_flags: req.validate_c_per_file_flags,
                validate_per_file_flag_policy: req.validate_c_per_file_flags,
                permit_mode: CCompilePermitMode::None,
            },
            req.target_ctx,
        )?;
        object_files.extend(c_objs);
    }

    if req.swift_files.is_empty() && extra_generated_swift.is_empty() {
        req.target_ctx
            .counters
            .record_target_completed(Some(&target.name));
    }
    timings.compile_ms += t_compile.elapsed().as_millis() as u64;
    if let Some(label) = req.profile_label
        && direct_profile_enabled()
    {
        eprintln!(
            "[direct-profile] {label} target={} compile={}ms",
            target.module_name,
            t_compile.elapsed().as_millis()
        );
    }

    if req.trusted_scripts && !target.shell_script_phases.is_empty() {
        let t_post_scripts = Instant::now();
        let _ = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            PbxScriptStage::PostCompile,
            &req.script_env,
            req.target_ctx,
        )?;
        timings.scripts_ms += t_post_scripts.elapsed().as_millis() as u64;
    }

    Ok(CompiledNonAppObjects {
        extra_generated_swift,
        object_files,
        const_values_files,
        compiled_swift_sources,
        swift_compile_cwd,
        swiftmodule_dir,
        swiftmodule_abi_digest,
        swiftmodule_abi_pruned,
        swift_recompiled_this_build,
        generated_hdr_dir,
        compile_framework_dir,
        modulemap_path,
        swift_base_flags,
        swift_inc_dir,
        swift_dep_search_args,
        swift_header_and_bridge_args,
    })
}

impl CompiledNonAppObjects {
    pub(super) fn into_main_app_objects(self) -> CompiledMainAppObjects {
        CompiledMainAppObjects {
            extra_generated_swift: self.extra_generated_swift,
            object_files: self.object_files,
            const_values_files: self.const_values_files,
            compiled_swift_sources: self.compiled_swift_sources,
            swiftmodule_dir: self.swiftmodule_dir,
            swift_compile_cwd: self.swift_compile_cwd,
            swift_base_flags: self.swift_base_flags,
            swift_inc_dir: self.swift_inc_dir,
            swift_dep_search_args: self.swift_dep_search_args,
            swift_header_and_bridge_args: self.swift_header_and_bridge_args,
        }
    }
}

/// Inputs for [`sync_and_strip_installed_macho`].
pub(super) struct MachoStripSyncSpec<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) binary_path: &'a Path,
    pub(super) unstripped_macho: &'a Path,
    pub(super) binary_changed: bool,
    pub(super) prev_strip_tag: &'a str,
    pub(super) prev_signed_digest_empty: bool,
    pub(super) is_debug: bool,
    pub(super) generate_dsyms: bool,
    pub(super) is_dylib_or_bundle: bool,
}

/// Restore an unstripped Mach-O when strip settings changed and strip `binary_path` in place
/// when `should_strip_installed_product` is active. Returns `(strip_tag, mutated)`.
pub(super) fn sync_and_strip_installed_macho(
    spec: &MachoStripSyncSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(String, bool)> {
    let strip_installed =
        should_strip_installed_product(spec.target, spec.is_debug, spec.generate_dsyms);
    let strip_style = resolve_strip_style(spec.target);
    let strip_swift_symbols = should_strip_swift_symbols(spec.target);
    let strip_tag = format_strip_tag(strip_installed, strip_style, strip_swift_symbols);
    let strip_mode_changed = spec.prev_strip_tag != strip_tag;
    let mut mutated = spec.binary_changed;
    if strip_mode_changed
        && !spec.binary_changed
        && spec.unstripped_macho != spec.binary_path
        && spec.unstripped_macho.is_file()
    {
        xcloom_core::fs_clone::clone_or_copy_entry(spec.unstripped_macho, spec.binary_path)?;
        set_exec_permissions(spec.binary_path)?;
        mutated = true;
    }
    if strip_installed && (mutated || strip_mode_changed || spec.prev_signed_digest_empty) {
        strip_installed_macho_in_place(
            spec.binary_path,
            strip_style,
            spec.is_dylib_or_bundle,
            strip_swift_symbols,
            ctx.tc,
            ctx.sandbox,
        )?;
        mutated = true;
    }
    Ok((strip_tag, mutated))
}

/// Resolve the trusted confinement root for an `.xcworkspace` or `.xcodeproj` container
/// (`None` for XcodeGen `project.yml`).
pub(super) fn resolve_trusted_container_confine_root(
    resolved_kind: LinuxProjectKind,
    resolved_path: &Path,
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
) -> Option<PathBuf> {
    match resolved_kind {
        LinuxProjectKind::XcWorkspace => {
            let ws_real =
                fs::canonicalize(resolved_path).unwrap_or_else(|_| resolved_path.to_path_buf());
            Some(resolve_trusted_project_confine_root(
                repo_real,
                &ws_real,
                vcfg,
                untrusted_pr,
            ))
        }
        LinuxProjectKind::XcodeProj => {
            let xp_dir =
                if resolved_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                    resolved_path
                        .parent()
                        .unwrap_or(resolved_path)
                        .to_path_buf()
                } else {
                    resolved_path.to_path_buf()
                };
            Some(resolve_trusted_project_confine_root(
                repo_real,
                &xp_dir,
                vcfg,
                untrusted_pr,
            ))
        }
        _ => None,
    }
}

/// Request for loading an `.xcworkspace`, `.xcodeproj`, or XcodeGen `project.yml` with
/// confinement-root resolution and optional PBX plan cache bypass.
pub(super) struct DirectProjectLoadSpec<'a> {
    pub(super) resolved_kind: LinuxProjectKind,
    pub(super) resolved_project_path: &'a Path,
    pub(super) raw_project_path: &'a Path,
    pub(super) workspace_confine_root: Option<&'a Path>,
    pub(super) scheme_or_target: Option<&'a str>,
    pub(super) configuration: &'a str,
    pub(super) platform: ApplePlatform,
    pub(super) sdk_version: &'a str,
    pub(super) extra_build_settings: &'a BTreeMap<String, String>,
    pub(super) cache: Option<(&'a Path, &'a StatHashCache)>,
    pub(super) allow_untrusted_plugins: bool,
    pub(super) allow_run_scripts: bool,
    pub(super) bypass_pbx_cache: bool,
    pub(super) for_tests: bool,
    pub(super) explain_confine_errors: bool,
    pub(super) use_trusted_workspace_confine_fallback: bool,
}

/// Loaded PBX project, scheme/target hints, optional workspace, and effective confinement root.
pub(super) struct LoadedDirectPbxProject {
    pub(super) proj: PbxProject,
    pub(super) effective_target_hint: Option<String>,
    pub(super) testable_names: Vec<String>,
    pub(super) scheme_file: Option<PathBuf>,
    pub(super) workspace: Option<ParsedXcWorkspace>,
    pub(super) confine_root: PathBuf,
}

/// Unified `.xcworkspace` / `.xcodeproj` / XcodeGen loader shared by `app_build`, `tests_build`,
/// and `preflight`.
pub(super) fn load_direct_pbx_project(
    spec: &DirectProjectLoadSpec<'_>,
) -> Result<LoadedDirectPbxProject> {
    let scheme_trimmed = spec
        .scheme_or_target
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (proj, effective_target_hint, testable_names, scheme_file, workspace, confine_root) =
        match spec.resolved_kind {
            LinuxProjectKind::XcWorkspace => {
                let confine_root =
                    spec.workspace_confine_root
                        .map(Path::to_path_buf)
                        .or_else(|| {
                            let ws_root = resolve_workspace_confine_root(
                                spec.raw_project_path,
                                spec.resolved_project_path,
                            );
                            if !spec.use_trusted_workspace_confine_fallback {
                                return ws_root;
                            }
                            let repo_base = ws_root.as_deref().unwrap_or_else(|| {
                                if spec.raw_project_path.is_dir()
                                    && spec.raw_project_path.extension().and_then(|s| s.to_str())
                                        != Some("xcworkspace")
                                {
                                    spec.raw_project_path
                                } else {
                                    spec.raw_project_path
                                        .parent()
                                        .unwrap_or(spec.raw_project_path)
                                }
                            });
                            let untrusted_pr =
                                !spec.allow_untrusted_plugins || is_untrusted_pr_env();
                            let vcfg = XCLoomRepoConfig::load_optional_with_policy(
                                repo_base,
                                untrusted_pr,
                            )
                            .ok()
                            .flatten();
                            Some(resolve_trusted_project_confine_root(
                                repo_base,
                                spec.resolved_project_path,
                                vcfg.as_ref(),
                                !spec.allow_run_scripts,
                            ))
                        });
                let ws = if let (false, Some((cache_dir, stat_cache))) =
                    (spec.bypass_pbx_cache, spec.cache)
                {
                    load_or_parse_xcworkspace_cached_confined(
                        spec.resolved_project_path,
                        confine_root.as_deref(),
                        scheme_trimmed,
                        spec.configuration,
                        spec.platform,
                        spec.sdk_version,
                        spec.extra_build_settings,
                        cache_dir,
                        stat_cache,
                    )?
                } else if spec.extra_build_settings.is_empty() && !spec.bypass_pbx_cache {
                    let ws_real = fs::canonicalize(spec.resolved_project_path)
                        .unwrap_or_else(|_| spec.resolved_project_path.to_path_buf());
                    parse_xcworkspace_project_for_platform(
                        &ws_real,
                        confine_root.as_deref(),
                        scheme_trimmed,
                        spec.configuration,
                        spec.platform,
                        Some(spec.sdk_version),
                    )?
                } else {
                    let ws_real = fs::canonicalize(spec.resolved_project_path)
                        .unwrap_or_else(|_| spec.resolved_project_path.to_path_buf());
                    let confine_canon = confine_root
                        .as_deref()
                        .map(|r| fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf()));
                    parse_xcworkspace_project_graph(
                        &ws_real,
                        confine_canon.as_deref(),
                        scheme_trimmed,
                        |xcodeproj_dir, member_confine| {
                            PbxProject::parse_xcodeproj_for_platform_confined(
                                xcodeproj_dir,
                                spec.configuration,
                                spec.platform,
                                Some(spec.sdk_version),
                                spec.extra_build_settings,
                                member_confine,
                            )
                        },
                    )?
                };
                if spec.for_tests
                    && ws.scheme_file.is_none()
                    && let Some(name) = spec.scheme_or_target
                    && ws.workspace.package_scheme_files(name).next().is_some()
                {
                    return Err(crate::unsupported::DirectUnsupportedError::prefixed(
                        format!("Swift package test scheme '{name}' in the workspace requires xcodebuild")
                    ).into());
                }
                let confine = confine_root.unwrap_or_else(|| ws.merged_project.source_root.clone());
                (
                    ws.merged_project,
                    ws.effective_target_hint,
                    ws.testable_names,
                    ws.scheme_file,
                    Some(ws.workspace),
                    confine,
                )
            }
            LinuxProjectKind::XcodeProj => {
                let xcodeproj_dir = if spec
                    .resolved_project_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    == Some("project.pbxproj")
                {
                    spec.resolved_project_path
                        .parent()
                        .unwrap_or(spec.resolved_project_path)
                        .to_path_buf()
                } else {
                    spec.resolved_project_path.to_path_buf()
                };
                let confine_root = spec
                    .workspace_confine_root
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| {
                        let repo_base = xcodeproj_dir.parent().unwrap_or(&xcodeproj_dir);
                        let untrusted_pr = !spec.allow_untrusted_plugins || is_untrusted_pr_env();
                        let vcfg =
                            XCLoomRepoConfig::load_optional_with_policy(repo_base, untrusted_pr)
                                .ok()
                                .flatten();
                        resolve_trusted_project_confine_root(
                            repo_base,
                            &xcodeproj_dir,
                            vcfg.as_ref(),
                            !spec.allow_run_scripts,
                        )
                    });
                let parsed = parse_xcodeproj_with_subprojects_graph(
                    spec.resolved_project_path,
                    Some(&confine_root),
                    |xp_dir, member_confine| {
                        if let (false, Some((cache_dir, stat_cache))) =
                            (spec.bypass_pbx_cache, spec.cache)
                        {
                            load_or_parse_xcodeproj_cached_confined(
                                xp_dir,
                                spec.configuration,
                                spec.platform,
                                spec.sdk_version,
                                spec.extra_build_settings,
                                cache_dir,
                                stat_cache,
                                Some(member_confine),
                            )
                        } else {
                            PbxProject::parse_xcodeproj_for_platform_confined(
                                xp_dir,
                                spec.configuration,
                                spec.platform,
                                Some(spec.sdk_version),
                                spec.extra_build_settings,
                                member_confine,
                            )
                        }
                    },
                );
                let proj = if spec.explain_confine_errors {
                    parsed.map_err(|e| anyhow::anyhow!(explain_confine_root_error(&e)))?
                } else {
                    parsed?
                };
                let testables = scheme_trimmed
                    .map(|s| resolve_scheme_testable_names(&xcodeproj_dir, s, Some(&confine_root)))
                    .unwrap_or_default();
                let scheme_hint = scheme_trimmed.map(|s| {
                    let matched = proj.targets.iter().any(|t| {
                        (spec.for_tests || !t.is_aggregate())
                            && (t.name == s || t.product_name == s)
                    });
                    if matched {
                        s.to_string()
                    } else {
                        resolve_scheme_blueprint_name(&xcodeproj_dir, s, Some(&confine_root))
                            .unwrap_or_else(|| s.to_string())
                    }
                });
                let scheme_file = spec
                    .scheme_or_target
                    .and_then(|s| xcodeproj_scheme_file(&xcodeproj_dir, s));
                (
                    proj,
                    scheme_hint,
                    testables,
                    scheme_file,
                    None,
                    confine_root,
                )
            }
            LinuxProjectKind::XcodeGen => {
                let mut proj = parse_xcodegen_file(
                    spec.resolved_project_path,
                    spec.configuration,
                    Some(spec.sdk_version),
                )?;
                if !spec.extra_build_settings.is_empty() {
                    apply_extra_build_settings_to_targets(&mut proj, spec.extra_build_settings)?;
                }
                let confine = proj.source_root.clone();
                let scheme_str = spec.scheme_or_target.unwrap_or("");
                let testables = xcodegen_resolve_scheme_testable_names(
                    spec.resolved_project_path,
                    &proj.source_root,
                    scheme_str,
                );
                if spec.for_tests
                    && let Some(name) = testables.iter().find(|name| !proj.has_test_target(name))
                {
                    anyhow::bail!("project.yml references unknown test target '{name}'");
                }
                let hint = spec
                    .scheme_or_target
                    .and_then(|s| {
                        xcodegen_resolve_scheme_target_hint(
                            spec.resolved_project_path,
                            &proj.source_root,
                            s,
                            &proj,
                        )
                    })
                    .or_else(|| scheme_trimmed.map(str::to_string));
                (proj, hint, testables, None, None, confine)
            }
            LinuxProjectKind::SwiftPackage => {
                bail!(
                    "internal: standalone Package.swift builds are dispatched directly to build_standalone_spm_direct"
                );
            }
            LinuxProjectKind::Auto => unreachable!(),
        };

    Ok(LoadedDirectPbxProject {
        proj,
        effective_target_hint,
        testable_names,
        scheme_file,
        workspace,
        confine_root,
    })
}

/// Whether `target` is a PBX test bundle target (`unit-test` or `ui-testing`).
pub(super) fn pbx_target_is_test_bundle(target: &ResolvedPbxTarget) -> bool {
    is_pbx_test_product_type(&target.product_type)
}
