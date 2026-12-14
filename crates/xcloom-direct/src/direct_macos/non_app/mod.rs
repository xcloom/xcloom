//! Non-app Xcode target compilation and product assembly (static libraries, resource
//! bundles, frameworks/dylibs, aggregate targets, and app extensions).

mod appex;
mod inputs;
mod products;

use appex::build_appex_product;
pub(in crate::direct_macos) use inputs::{
    collect_target_compile_inputs, dir_tree_stat_signature, dir_tree_stat_signature_excluding,
    effective_link_spm_deps, snapshot_nested_code_items, DirTreeStatSig, TargetCompileInputs,
    TargetCompileInputsRequest,
};
pub(in crate::direct_macos) use products::{
    build_framework_info_plist, module_triple_name, resolve_target_plist_bundle_id,
    stage_module_interfaces,
};
use products::{
    build_framework_or_dylib_product, build_resource_bundle_product, build_static_library_product,
};

use super::bundle::{
    load_bundle_state, run_trusted_shell_script_phases, BundleIncrementalState, ScriptPhaseEnv,
};
use super::cocoapods::{is_direct_macos_supported_dep_product_type, is_static_framework_target};
use super::extra_compilers::build_legacy_target_direct;
use super::hot::{
    build_hot_target_entry, DirectHotTargetBuildSpec, DirectHotTargetEntry, HotTargetKind,
};
use super::hybrid_delegate::delegate_target_via_xcodebuild_cached;
use super::keys::{MacosDirectBuildOptions, MacosDirectPhaseTimingsMs};
use super::link::BuiltDirectTarget;
use super::spm_build::CompiledSpmGraphOut;
use super::toolchain::{
    macos_direct_target_arch, macos_direct_target_triple_for_arch, resolve_target_min_os,
    target_application_extension_api_only, MacosDirectToolchain,
};
use super::DirectBuildCtx;
use crate::pbxproj_build::{
    c99_ext_identifier, compute_object_cache_toolchain_digest, display_rel, PbxProject,
    PbxScriptStage, PbxSourceFile, ResolvedPbxTarget, SourceLanguage, PRODUCT_TYPE_RESOURCE_BUNDLE,
};
use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_core::config::ApplePlatform;
use xcloom_sign::{ProvisioningProfileMeta, SigningMaterial};

#[derive(Clone, Copy)]
pub(in crate::direct_macos) struct NonAppTargetBuildSpec<'a> {
    pub(in crate::direct_macos) target: &'a ResolvedPbxTarget,
    pub(in crate::direct_macos) proj: &'a PbxProject,
    pub(in crate::direct_macos) resolved_project_path: &'a Path,
    pub(in crate::direct_macos) built_deps: &'a BTreeMap<String, BuiltDirectTarget>,
    pub(in crate::direct_macos) spm_compiled: &'a CompiledSpmGraphOut,
    pub(in crate::direct_macos) opts: &'a MacosDirectBuildOptions,
    pub(in crate::direct_macos) signing_material: &'a SigningMaterial,
    pub(in crate::direct_macos) effective_team_hint: &'a str,
    pub(in crate::direct_macos) candidate_profiles: &'a [ProvisioningProfileMeta],
    pub(in crate::direct_macos) repo_min_dt: Option<&'a str>,
    pub(in crate::direct_macos) is_debug: bool,
    pub(in crate::direct_macos) state_root: &'a Path,
    pub(in crate::direct_macos) host_plugin_flags: &'a [String],
    pub(in crate::direct_macos) jobs_override: Option<usize>,
}

/// Whether a dependency target of an app or test build is built by
/// [`build_dependency_target`]: a product type the engine builds, an aggregate or legacy target,
/// or a target Layer 2 delegates to `xcodebuild`.
pub(in crate::direct_macos) fn builds_as_dependency(
    target: &ResolvedPbxTarget,
    delegated_ids: &std::collections::BTreeSet<String>,
) -> bool {
    is_direct_macos_supported_dep_product_type(&target.product_type)
        || target.product_type == crate::unsupported::PRODUCT_TYPE_AGGREGATE
        || target.product_type == crate::pbxproj_build::PRODUCT_TYPE_LEGACY
        || delegated_ids.contains(&target.id)
}

/// Build one dependency target the way its kind requires: delegated to `xcodebuild`, an aggregate
/// or legacy target's scripts, or compiled by the engine. App builds (in their dependency DAG)
/// and test builds share this dispatcher.
pub(in crate::direct_macos) fn build_dependency_target(
    spec: &NonAppTargetBuildSpec<'_>,
    delegated: bool,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let t = spec.target;
    let aggregate = t.product_type == crate::unsupported::PRODUCT_TYPE_AGGREGATE;
    let legacy = t.product_type == crate::pbxproj_build::PRODUCT_TYPE_LEGACY;
    if !(delegated || aggregate || legacy) {
        return build_non_app_target_direct(spec, ctx);
    }
    ctx.counters.set_active_target(Some(&t.name));
    let out = if delegated {
        delegate_target_via_xcodebuild_cached(
            t,
            spec.proj,
            spec.built_deps,
            spec.opts,
            spec.repo_min_dt,
            ctx,
        )?
    } else if aggregate {
        build_aggregate_target_direct(t, spec.proj, spec.resolved_project_path, spec.opts, ctx)?
    } else {
        build_legacy_target_direct(t, spec.proj, spec.resolved_project_path, spec.opts, ctx)?
    };
    ctx.counters.record_target_completed(Some(&t.name));
    Ok(out)
}

/// Execute a `PBXAggregateTarget` directly (running its trusted shell script phases in stage order
/// without compiling or linking any binary).
pub(in crate::direct_macos) fn build_aggregate_target_direct(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    resolved_project_path: &Path,
    opts: &MacosDirectBuildOptions,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let tc = ctx.tc;
    let mut timings = MacosDirectPhaseTimingsMs::default();
    let config_scope = opts.platform.products_dir_name(&opts.configuration);
    let target_work_dir = opts
        .work_dir
        .join("targets")
        .join(&config_scope)
        .join(&target.module_name);
    fs::create_dir_all(&target_work_dir)?;
    let trusted_scripts = opts.allow_untrusted_plugins && opts.allow_run_scripts;
    let products_dir = opts.work_dir.join("Products").join(&config_scope);
    fs::create_dir_all(&products_dir)?;
    let script_bundle_id = target.bundle_id.trim().to_string();
    if trusted_scripts && !target.shell_script_phases.is_empty() {
        let t_scripts = Instant::now();
        let env = ScriptPhaseEnv {
            target,
            source_root: &proj.source_root,
            project_path: Some(resolved_project_path),
            target_work_dir: &target_work_dir,
            products_dir: &products_dir,
            bundle_dir: &target_work_dir,
            bundle_rel_name: "",
            bundle_id: &script_bundle_id,
            configuration: &opts.configuration,
            is_archive: opts.generate_dsyms,
            tc,
            script_env: &opts.script_env,
        };
        for stage in [
            PbxScriptStage::PreCompile,
            PbxScriptStage::PostCompile,
            PbxScriptStage::PreResources,
            PbxScriptStage::PostLink,
        ] {
            let _ = run_trusted_shell_script_phases(&target.shell_script_phases, stage, &env, ctx)?;
        }
        timings.scripts_ms += t_scripts.elapsed().as_millis() as u64;
    }
    Ok((
        BuiltDirectTarget {
            module_name: target.module_name.clone(),
            product_name: target.product_name.clone(),
            bundle_id: target.bundle_id.clone(),
            short_version: target.marketing_version.clone(),
            product_type: target.product_type.clone(),
            ..Default::default()
        },
        timings,
    ))
}

pub(in crate::direct_macos) struct CompiledNonAppObjects {
    pub(in crate::direct_macos) extra_generated_swift: Vec<PathBuf>,
    pub(in crate::direct_macos) object_files: Vec<PathBuf>,
    pub(in crate::direct_macos) const_values_files: Vec<PathBuf>,
    pub(in crate::direct_macos) compiled_swift_sources: Vec<PathBuf>,
    pub(in crate::direct_macos) swift_compile_cwd: Option<PathBuf>,
    pub(in crate::direct_macos) swiftmodule_dir: Option<PathBuf>,
    pub(in crate::direct_macos) swiftmodule_abi_digest: Option<[u8; 32]>,
    pub(in crate::direct_macos) swiftmodule_abi_pruned: bool,
    pub(in crate::direct_macos) swift_recompiled_this_build: bool,
    pub(in crate::direct_macos) generated_hdr_dir: Option<PathBuf>,
    pub(in crate::direct_macos) compile_framework_dir: Option<PathBuf>,
    pub(in crate::direct_macos) modulemap_path: Option<PathBuf>,
    pub(in crate::direct_macos) swift_base_flags: Option<Vec<String>>,
    pub(in crate::direct_macos) swift_inc_dir: Option<PathBuf>,
    pub(in crate::direct_macos) swift_dep_search_args: Vec<String>,
    pub(in crate::direct_macos) swift_header_and_bridge_args: Vec<String>,
}

pub(in crate::direct_macos) struct NonAppPhaseEnv<'a> {
    pub(in crate::direct_macos) spec: &'a NonAppTargetBuildSpec<'a>,
    pub(in crate::direct_macos) target_ctx: &'a DirectBuildCtx<'a>,
    pub(in crate::direct_macos) inputs: &'a TargetCompileInputs,
    pub(in crate::direct_macos) min_os: &'a str,
    pub(in crate::direct_macos) triple: &'a str,
    pub(in crate::direct_macos) is_appex: bool,
    pub(in crate::direct_macos) trusted_scripts: bool,
    pub(in crate::direct_macos) target_work_dir: &'a Path,
    pub(in crate::direct_macos) products_dir: &'a Path,
    pub(in crate::direct_macos) script_bundle_rel: &'a str,
    pub(in crate::direct_macos) script_bundle_dir: &'a Path,
    pub(in crate::direct_macos) script_bundle_id: &'a str,
    pub(in crate::direct_macos) bundle_state_path: &'a Path,
    pub(in crate::direct_macos) prev_bstate: &'a BundleIncrementalState,
    pub(in crate::direct_macos) swift_files: &'a [&'a PbxSourceFile],
    pub(in crate::direct_macos) target_has_cxx: bool,
}

pub(super) struct NonAppScriptRun<'a> {
    pub(super) stage: PbxScriptStage,
    pub(super) bundle_dir: &'a Path,
    pub(super) bundle_rel_name: &'a str,
    pub(super) bundle_id: &'a str,
    pub(super) ensure_writable: bool,
}

impl NonAppPhaseEnv<'_> {
    pub(super) fn run_script_stage_if_present(
        &self,
        run: &NonAppScriptRun<'_>,
        ctx: &DirectBuildCtx<'_>,
        timings: &mut MacosDirectPhaseTimingsMs,
    ) -> Result<(bool, u64)> {
        let target = self.spec.target;
        if !self.trusted_scripts
            || !target
                .shell_script_phases
                .iter()
                .any(|p| p.stage == run.stage)
        {
            return Ok((false, 0));
        }
        let t_stage = Instant::now();
        if run.ensure_writable {
            super::bundle::ensure_tree_owner_writable(run.bundle_dir);
        }
        let summary = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            run.stage,
            &ScriptPhaseEnv {
                target,
                source_root: &self.spec.proj.source_root,
                project_path: Some(self.spec.resolved_project_path),
                target_work_dir: self.target_work_dir,
                products_dir: self.products_dir,
                bundle_dir: run.bundle_dir,
                bundle_rel_name: run.bundle_rel_name,
                bundle_id: run.bundle_id,
                configuration: &self.spec.opts.configuration,
                is_archive: self.spec.opts.generate_dsyms,
                tc: self.target_ctx.tc,
                script_env: &self.spec.opts.script_env,
            },
            ctx,
        )?;
        let elapsed_ms = t_stage.elapsed().as_millis() as u64;
        timings.scripts_ms += elapsed_ms;
        Ok((summary.any_executed, elapsed_ms))
    }
}

pub(in crate::direct_macos) fn compile_non_app_target_objects(
    env: &NonAppPhaseEnv<'_>,
    timings: &mut MacosDirectPhaseTimingsMs,
) -> Result<CompiledNonAppObjects> {
    let spec = env.spec;
    let target = spec.target;
    let proj = spec.proj;
    let tc = env.target_ctx.tc;
    let is_lib = !env.is_appex
        && target.product_type != "com.apple.product-type.application"
        && !target.is_watch_app();
    let mut prefetched_actool = None;
    super::pbx_compile::compile_pbx_target_objects(
        &super::pbx_compile::PbxTargetCompileRequest {
            target,
            source_root: &proj.source_root,
            work_dir: &spec.opts.work_dir,
            spm_compiled: spec.spm_compiled,
            inputs: env.inputs,
            swift_files: env.swift_files,
            target_ctx: env.target_ctx,
            script_env: ScriptPhaseEnv {
                target,
                source_root: &proj.source_root,
                project_path: Some(spec.resolved_project_path),
                target_work_dir: env.target_work_dir,
                products_dir: env.products_dir,
                bundle_dir: env.script_bundle_dir,
                bundle_rel_name: env.script_bundle_rel,
                bundle_id: env.script_bundle_id,
                configuration: &spec.opts.configuration,
                is_archive: spec.opts.generate_dsyms,
                tc,
                script_env: &spec.opts.script_env,
            },
            min_os: env.min_os,
            triple: env.triple,
            is_debug: spec.is_debug,
            is_appex: env.is_appex,
            is_test_bundle: super::pbx_compile::pbx_target_is_test_bundle(target),
            explicit_hot_ready: spec.opts.hot_ready,
            generate_dsyms: spec.opts.generate_dsyms,
            trusted_scripts: env.trusted_scripts,
            emit_module: is_lib,
            require_precomp_swiftmodule: false,
            stage_module_exports: true,
            validate_c_per_file_flags: false,
            target_work_dir: env.target_work_dir,
            host_plugin_flags: spec.host_plugin_flags,
            jobs_override: spec.jobs_override,
            budget_tier: 1,
            profile_label: None,
        },
        &mut prefetched_actool,
        timings,
    )
}

pub(super) fn make_non_app_hot_entry(
    env: &NonAppPhaseEnv<'_>,
    compiled: &CompiledNonAppObjects,
    target_kind: HotTargetKind,
    bundle_p: PathBuf,
    exec_p: PathBuf,
) -> Option<DirectHotTargetEntry> {
    let spec = env.spec;
    if !spec.is_debug {
        return None;
    }
    let bf = compiled.swift_base_flags.clone()?;
    let target = spec.target;
    let enable_testability =
        super::swift_settings::swift_enable_testability(&target.build_settings, spec.is_debug);
    let mut src_dirs: Vec<PathBuf> = Vec::new();
    for sf in env.swift_files {
        if let Some(parent) = sf.path.parent() {
            let pb = parent.to_path_buf();
            if !src_dirs.contains(&pb) {
                src_dirs.push(pb);
            }
        }
    }
    let mut swift_rels: Vec<String> = env
        .swift_files
        .iter()
        .map(|s| display_rel(&s.path, &spec.proj.source_root))
        .collect();
    swift_rels.sort();
    Some(build_hot_target_entry(DirectHotTargetBuildSpec {
        target_name: &target.name,
        module_name: &target.module_name,
        triple: env.triple,
        tc: env.target_ctx.tc,
        min_os: env.min_os,
        is_appex: env.is_appex,
        application_extension_api_only: target_application_extension_api_only(target, env.is_appex),
        is_local_spm: false,
        target_kind,
        enable_testability,
        source_root: &spec.proj.source_root,
        target_source_dirs: src_dirs,
        swift_files_rel: swift_rels,
        extra_generated_swift: compiled.extra_generated_swift.clone(),
        base_flags: bf,
        header_dirs: env.inputs.effective_header_dirs.clone(),
        bridging_header: target.bridging_header.clone(),
        dep_swiftmodule_dirs: env
            .inputs
            .dep_swiftmodules
            .iter()
            .map(|(_, d, _)| d.clone())
            .collect(),
        dep_modulemaps: env.inputs.dep_modulemaps.clone(),
        app_bundle_path: bundle_p,
        executable_path: exec_p,
        inc_dir: compiled.swift_inc_dir.clone(),
        dep_search_args: compiled.swift_dep_search_args.clone(),
        header_and_bridge_args: compiled.swift_header_and_bridge_args.clone(),
        stat_cache: Some(env.target_ctx.stat_cache),
    }))
}

pub(in crate::direct_macos) fn build_non_app_target_direct(
    spec: &NonAppTargetBuildSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let target = spec.target;
    let proj = spec.proj;
    let tc = ctx.tc;
    if target.product_type == crate::unsupported::PRODUCT_TYPE_AGGREGATE {
        return build_aggregate_target_direct(
            target,
            proj,
            spec.resolved_project_path,
            spec.opts,
            ctx,
        );
    }
    if target.product_type == crate::pbxproj_build::PRODUCT_TYPE_LEGACY {
        return build_legacy_target_direct(
            target,
            proj,
            spec.resolved_project_path,
            spec.opts,
            ctx,
        );
    }

    let mut timings = MacosDirectPhaseTimingsMs::default();
    let target_arch = macos_direct_target_arch(tc.platform, &spec.opts.extra_build_settings);
    let min_os = resolve_target_min_os(target, tc, spec.repo_min_dt)?;
    let triple = macos_direct_target_triple_for_arch(tc.platform, &target_arch, &min_os);
    let tc_domain = compute_object_cache_toolchain_digest(
        &tc.swift_version,
        &tc.clang_version,
        &tc.sdk_version,
        &tc.sdk_build_version,
        &triple,
    );
    let target_ctx = DirectBuildCtx {
        tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &spec.opts.cache_dir,
        global_cache_dir: spec.opts.global_cache_dir.as_deref(),
        shared_module_cache: ctx.shared_module_cache,
        session_file: ctx.session_file,
        sandbox: ctx.sandbox,
        flag_policy: ctx.flag_policy,
        stat_cache: ctx.stat_cache,
        hdr_dir_cache: ctx.hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: ctx.counters,
        cocoapods_state_digest: ctx.cocoapods_state_digest,
        source_packages_dirs: ctx.source_packages_dirs,
        index_store_path: ctx.index_store_path,
        mat_dir: ctx.mat_dir,
    };

    let is_appex = target.is_app_extension();
    let is_res_bundle = target.product_type == PRODUCT_TYPE_RESOURCE_BUNDLE;
    let work_key = if is_res_bundle {
        format!("bundle_{}", c99_ext_identifier(&target.name))
    } else {
        target.module_name.clone()
    };
    let target_work_dir = spec
        .opts
        .work_dir
        .join("targets")
        .join(
            spec.opts
                .platform
                .products_dir_name(&spec.opts.configuration),
        )
        .join(&work_key);
    fs::create_dir_all(&target_work_dir)?;

    let inputs = collect_target_compile_inputs(&TargetCompileInputsRequest {
        target,
        proj,
        built_deps: spec.built_deps,
        spm_compiled: spec.spm_compiled,
        tc,
        arch: &target_arch,
        flag_policy: target_ctx.flag_policy,
        source_packages_dirs: target_ctx.source_packages_dirs,
    })?;
    let bundle_state_path = spec.state_root.join(format!("{work_key}.json"));
    let prev_bstate = load_bundle_state(&bundle_state_path);
    let target_has_cxx = target
        .sources
        .iter()
        .any(|s| matches!(s.language, SourceLanguage::Cpp | SourceLanguage::ObjCpp))
        || super::toolchain::target_enables_swift_cxx_interop(&target.build_settings)
        || inputs.target_spm_deps.iter().any(|s| s.has_cxx)
        || inputs.transitive_dep_spm_deps.iter().any(|s| s.has_cxx)
        || target
            .dependency_target_ids
            .iter()
            .any(|id| spec.built_deps.get(id).is_some_and(|d| d.has_cxx));

    let swift_files: Vec<&PbxSourceFile> = target
        .sources
        .iter()
        .filter(|s| s.language == SourceLanguage::Swift)
        .collect();
    let trusted_scripts = spec.opts.allow_untrusted_plugins && spec.opts.allow_run_scripts;
    let products_dir = spec.opts.work_dir.join("Products").join(
        spec.opts
            .platform
            .products_dir_name(&spec.opts.configuration),
    );
    fs::create_dir_all(&products_dir)?;
    let script_bundle_rel = if is_appex {
        format!("{}.appex", target.product_name)
    } else if target.product_type == "com.apple.product-type.framework" {
        format!("{}.framework", target.product_name)
    } else {
        String::new()
    };
    let script_bundle_dir = if script_bundle_rel.is_empty() {
        target_work_dir.clone()
    } else {
        target_work_dir.join(&script_bundle_rel)
    };
    let script_bundle_id = target.bundle_id.trim().to_string();

    let env = NonAppPhaseEnv {
        spec,
        target_ctx: &target_ctx,
        inputs: &inputs,
        min_os: &min_os,
        triple: &triple,
        is_appex,
        trusted_scripts,
        target_work_dir: &target_work_dir,
        products_dir: &products_dir,
        script_bundle_rel: &script_bundle_rel,
        script_bundle_dir: &script_bundle_dir,
        script_bundle_id: &script_bundle_id,
        bundle_state_path: &bundle_state_path,
        prev_bstate: &prev_bstate,
        swift_files: &swift_files,
        target_has_cxx,
    };

    if is_res_bundle {
        return build_resource_bundle_product(&env, timings);
    }

    let compiled = compile_non_app_target_objects(&env, &mut timings)?;
    let mut exported_header_dirs = inputs.effective_header_dirs.clone();
    if let Some(ref gh) = compiled.generated_hdr_dir
        && !exported_header_dirs.contains(gh)
    {
        exported_header_dirs.push(gh.clone());
    }

    if compiled.object_files.is_empty() && !product_ships_stub_binary(target, tc.platform) {
        let is_empty_pods_wrapper = (target.product_type
            == "com.apple.product-type.library.static"
            || target.product_type == "com.apple.product-type.framework")
            && (!target.dependency_target_ids.is_empty()
                || !target.xcframeworks.is_empty()
                || target.name.starts_with("Pods-")
                || target.name.starts_with("Pods_"));
        if is_empty_pods_wrapper {
            return Ok((
                BuiltDirectTarget {
                    module_name: target.module_name.clone(),
                    product_name: target.product_name.clone(),
                    bundle_id: target.bundle_id.clone(),
                    short_version: target.marketing_version.clone(),
                    product_type: target.product_type.clone(),
                    swiftmodule_dir: compiled.swiftmodule_dir,
                    swiftmodule_abi_digest: compiled.swiftmodule_abi_digest,
                    swiftmodule_abi_pruned: compiled.swiftmodule_abi_pruned,
                    swift_recompiled_this_build: compiled.swift_recompiled_this_build,
                    public_header_dirs: exported_header_dirs,
                    compile_framework_dir: compiled.compile_framework_dir,
                    modulemap_path: compiled.modulemap_path,
                    resolved_xcframeworks: env.inputs.resolved_xcframeworks.clone(),
                    has_cxx: env.target_has_cxx,
                    ..Default::default()
                },
                timings,
            ));
        }
        bail!(
            "target '{}' in {} contains zero compilable source files",
            target.name,
            proj.pbxproj_path.display()
        );
    }

    if target.product_type == "com.apple.product-type.library.static"
        || is_static_framework_target(target)
    {
        build_static_library_product(&env, compiled, exported_header_dirs, timings)
    } else if target.product_type == "com.apple.product-type.framework"
        || target.product_type == "com.apple.product-type.library.dynamic"
    {
        build_framework_or_dylib_product(&env, compiled, exported_header_dirs, timings)
    } else {
        build_appex_product(&env, compiled, timings)
    }
}

/// Stub executable a product type ships instead of compiled code (Messages apps and sticker
/// packs), from Xcode's product-type specification with `$(PLATFORM_DIR)` expanded to
/// `<DEVELOPER_DIR>/Platforms/<Platform>.platform`.
pub(in crate::direct_macos) fn resolve_product_stub_binary(
    target: &ResolvedPbxTarget,
    tc: &MacosDirectToolchain,
) -> Result<PathBuf> {
    let spec = crate::product_spec::resolve(&target.product_type, tc.platform);
    let Some(raw) = spec.as_ref().and_then(|s| s.stub_binary_source()) else {
        bail!(
            "product type {} of target '{}' has no stub binary in Xcode's product-type specifications",
            target.product_type,
            target.name
        );
    };
    let platform_dir = tc
        .platform_dev_dir
        .parent()
        .unwrap_or(&tc.platform_dev_dir)
        .display()
        .to_string();
    Ok(PathBuf::from(raw.replace("$(PLATFORM_DIR)", &platform_dir)))
}

/// Whether `target`'s product type ships a stub executable when it has no sources.
pub(in crate::direct_macos) fn product_ships_stub_binary(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> bool {
    crate::product_spec::resolve(&target.product_type, platform)
        .is_some_and(|s| s.stub_binary_source().is_some())
}
