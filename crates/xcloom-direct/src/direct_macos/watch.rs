use super::app_bundle::{
    bundle_swift_stdlib_scan_folders, collect_promoted_spm_framework_resource_bundles,
    compile_codeless_framework_stub_cached, embed_spm_dynamic_frameworks,
    embed_swift_stdlib_dylibs, should_embed_static_xcf_stub, target_always_embed_swift_stdlib,
    SpmDynFwEmbedPolicy, SpmDynFwEmbedSpec, SwiftStdlibEmbedSpec,
};
use super::appintents::{
    collect_static_appintents_metadata_files, extract_appintents_metadata_cached, format_strip_tag,
    resolve_strip_style, should_strip_installed_product, should_strip_swift_symbols,
    strip_installed_macho_in_place, AppIntentsExtractSpec,
};
use super::bundle::{
    compute_bundle_resources_digest, dsym_job_for_dynamic_spm_framework,
    ensure_tree_owner_writable, populate_direct_bundle_resources, run_trusted_shell_script_phases,
    BundleIncrementalState, ScriptPhaseEnv,
};
use super::cocoapods::is_static_framework_target;
use super::keys::{hash_bytes_hex, MacosDirectBuildOptions, MacosDirectPhaseTimingsMs};
use super::link::{
    collect_dylib_force_load_spm_keys, compute_macho_dynamic_export_digest,
    link_target_cached_direct, target_is_mergeable_library, target_merges_frameworks,
    BuiltDirectTarget, LinkTargetSpec,
};
use super::non_app::{
    build_framework_info_plist, collect_target_compile_inputs, compile_non_app_target_objects,
    resolve_target_plist_bundle_id, stage_module_interfaces, CompiledNonAppObjects, NonAppPhaseEnv,
    NonAppTargetBuildSpec, TargetCompileInputs, TargetCompileInputsRequest,
};
use super::resources::{lipo_universal_cached, sync_bundle_info_plist_if_changed, DsymJob};
use super::signing::{
    hash_entitlements_map, resolve_simulator_embedded_entitlements, sign_bundle_with_policy,
    signing_identity_digest, stage_bundle_profile_and_entitlements,
    target_embeds_simulator_entitlements, BundleProfileStageSpec, BundleSignMode,
};
use super::spm_build::{
    compile_full_spm_graph_direct, BuiltDirectSpmTarget, CompiledSpmGraphOut, SpmGraphCompileSpec,
};
use super::toolchain::{
    macos_direct_target_arch, probe_macos_direct_toolchain_for_target, resolve_target_devices,
    resolve_target_min_os, run_direct_tool_with_sandbox, target_supports_platform,
    MacosDirectToolchain, SpmBuildTuning, NEXT_STAGE_SEQ,
};
use super::DirectBuildCtx;
use crate::pbxproj_build::resolve_appex_embed_subdir_for_platform;
use crate::pbxproj_build::{
    build_resolved_app_info_plist_with_manifest, build_resolved_appex_info_plist_with_manifest,
    compute_object_cache_toolchain_digest, require_target_bundle_id, split_shell_words,
    substitute_build_variables, PbxProject, PbxScriptStage, PbxSourceFile, ResolvedPbxTarget,
    SourceLanguage,
};
use crate::spm_graph::{collect_and_reconcile_pbx_spm_seeds, load_full_spm_graph, FullSpmGraph};
use crate::spm_macros::{discover_host_swift_plugin_dirs, swiftc_host_plugin_args};
use crate::unsupported::is_supported_product_type;
use crate::xcframework::{
    stage_dynamic_xcframework_into_app, stage_static_xcframework_stub_into_app,
    ResolvedXcFrameworkSlice, XcFrameworkLinkage,
};
use anyhow::Result;
use plist::Dictionary;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_car::merge_partial_info_plist;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_sign::{ProvisioningProfileMeta, SigningMaterial};

use crate::direct_profile_enabled;

/// Collect embedded watchOS companion application targets (and their transitive watchOS target
/// IDs) for an iOS / iOS Simulator build. Shared by both `preflight.rs` and `app_build.rs` so
/// `--engine auto` preflight and direct execution evaluate the exact same target set.
pub(super) fn collect_watchos_companion_targets<'a>(
    proj: &'a PbxProject,
    app_target: &'a ResolvedPbxTarget,
    platform: ApplePlatform,
) -> (Vec<&'a ResolvedPbxTarget>, BTreeSet<&'a str>) {
    let mut watchos_companion_apps: Vec<&ResolvedPbxTarget> = Vec::new();
    let mut watchos_owned_ids: BTreeSet<&str> = BTreeSet::new();
    if matches!(platform, ApplePlatform::Ios | ApplePlatform::IosSimulator) {
        for dep_id in &app_target.dependency_target_ids {
            if let Some(dep_t) = proj.targets.iter().find(|t| &t.id == dep_id)
                && (dep_t.product_type == "com.apple.product-type.application"
                    || dep_t.is_watch_app())
                && target_supports_platform(dep_t, ApplePlatform::WatchOs)
                && !target_supports_platform(dep_t, platform)
            {
                watchos_companion_apps.push(dep_t);
                match proj.topological_build_order(&dep_t.id) {
                    Ok(w_order) => {
                        for wt in w_order {
                            if target_supports_platform(wt, ApplePlatform::WatchOs) {
                                watchos_owned_ids.insert(wt.id.as_str());
                            }
                        }
                    }
                    Err(_) => {
                        watchos_owned_ids.insert(dep_t.id.as_str());
                    }
                }
            }
        }
    }
    (watchos_companion_apps, watchos_owned_ids)
}

/// Append watchOS-owned targets to `build_order` without duplicates for unified preflight/eligibility
/// checks across `app_build.rs` and `preflight.rs`.
pub(super) fn extend_plan_targets_with_watch<'a>(
    proj: &'a PbxProject,
    build_order: &[&'a ResolvedPbxTarget],
    watchos_owned_ids: &BTreeSet<&str>,
) -> Vec<&'a ResolvedPbxTarget> {
    let mut out = build_order.to_vec();
    for &wid in watchos_owned_ids {
        if let Some(wt) = proj.targets.iter().find(|t| t.id == wid)
            && !out.iter().any(|x| x.id == wt.id)
        {
            out.push(wt);
        }
    }
    out
}

fn watch_ctx_for<'a>(
    base: &DirectBuildCtx<'a>,
    tc: &'a MacosDirectToolchain,
    tc_domain: Option<&'a [u8; 32]>,
    cache_dir: &'a Path,
) -> DirectBuildCtx<'a> {
    DirectBuildCtx {
        tc,
        tc_domain,
        cache_dir,
        budget: None,
        pcm_gate: None,
        ..*base
    }
}

#[derive(Default)]
struct WatchBuiltLinkOut {
    link_path: Option<PathBuf>,
    unstripped_macho_path: Option<PathBuf>,
    framework_bundle: Option<PathBuf>,
    dynamic_export_digest: Option<[u8; 32]>,
    is_mergeable: bool,
}

struct WatchBundleMeta<'a> {
    wt: &'a ResolvedPbxTarget,
    dir: &'a Path,
    leaf: &'a str,
    bid: &'a str,
    products_dir: &'a Path,
    twd: &'a Path,
    min_os: &'a str,
}

struct WatchAssemblyEnv<'a> {
    proj: &'a PbxProject,
    resolved_project_path: &'a Path,
    opts: &'a MacosDirectBuildOptions,
    is_debug: bool,
    trusted_scripts: bool,
    signing_platform: ApplePlatform,
    signing_material: &'a SigningMaterial,
    candidate_profiles: &'a [ProvisioningProfileMeta],
    effective_team: &'a str,
    ctx: &'a DirectBuildCtx<'a>,
}

impl<'a> WatchAssemblyEnv<'a> {
    fn script_env<'b>(&'b self, b: &'b WatchBundleMeta<'b>) -> ScriptPhaseEnv<'b> {
        ScriptPhaseEnv {
            target: b.wt,
            source_root: &self.proj.source_root,
            project_path: Some(self.resolved_project_path),
            target_work_dir: b.twd,
            products_dir: b.products_dir,
            bundle_dir: b.dir,
            bundle_rel_name: b.leaf,
            bundle_id: b.bid,
            configuration: &self.opts.configuration,
            is_archive: self.opts.generate_dsyms,
            tc: self.ctx.tc,
            script_env: &self.opts.script_env,
        }
    }

    fn assemble_bundle_core(
        &self,
        b: &WatchBundleMeta<'_>,
        slices: &[(&str, &Path)],
        kind: (bool, bool),
        dsym_jobs: &mut Vec<DsymJob>,
        post_link_ran: &mut bool,
    ) -> Result<(String, PathBuf, String, String, PathBuf, String)> {
        let (is_appex, is_framework) = kind;
        let exec_path = b.dir.join(&b.wt.product_name);
        let (lipo_key, fat_unstripped, strip_tag) = self.lipo_dsym_and_strip(
            b.wt,
            slices,
            &exec_path,
            (b.leaf, &b.wt.product_name, b.bid),
            is_framework,
            dsym_jobs,
        )?;
        let (res_key, partial) = self.stage_resources(b, post_link_ran)?;
        let (info_plist, info_hash) = self.write_info_plist(b, &partial, is_appex, is_framework)?;
        Ok((
            lipo_key,
            fat_unstripped,
            strip_tag,
            res_key,
            info_plist,
            info_hash,
        ))
    }

    fn lipo_dsym_and_strip(
        &self,
        wt: &ResolvedPbxTarget,
        slices: &[(&str, &Path)],
        dst_exec: &Path,
        dsym_meta: (&str, &str, &str),
        is_dylib: bool,
        dsym_jobs: &mut Vec<DsymJob>,
    ) -> Result<(String, PathBuf, String)> {
        let (bundle_name, exec_name, bundle_id) = dsym_meta;
        let (lipo_key, fat_unstripped) = lipo_universal_cached(slices, dst_exec, self.ctx)?;
        dsym_jobs.push(DsymJob {
            bundle_name: bundle_name.to_string(),
            exec_name: exec_name.to_string(),
            bundle_id: bundle_id.to_string(),
            short_version: wt.marketing_version.clone(),
            macho_path: fat_unstripped.clone(),
        });
        let do_strip = should_strip_installed_product(wt, self.is_debug, self.opts.generate_dsyms);
        let style = resolve_strip_style(wt);
        let strip_swift = should_strip_swift_symbols(wt);
        let strip_tag = format_strip_tag(do_strip, style, strip_swift);
        if do_strip {
            strip_installed_macho_in_place(
                dst_exec,
                style,
                is_dylib,
                strip_swift,
                self.ctx.tc,
                self.ctx.sandbox,
            )?;
        }
        Ok((lipo_key, fat_unstripped, strip_tag))
    }

    fn run_scripts(
        &self,
        b: &WatchBundleMeta<'_>,
        stage: PbxScriptStage,
        post_link_ran: &mut bool,
    ) -> Result<()> {
        if !self.trusted_scripts || !b.wt.shell_script_phases.iter().any(|p| p.stage == stage) {
            return Ok(());
        }
        fs::create_dir_all(b.twd)?;
        if stage == PbxScriptStage::PreResources {
            ensure_tree_owner_writable(b.dir);
        }
        let senv = self.script_env(b);
        if run_trusted_shell_script_phases(&b.wt.shell_script_phases, stage, &senv, self.ctx)?
            .any_executed
        {
            *post_link_ran = true;
        }
        Ok(())
    }

    fn stage_resources(
        &self,
        b: &WatchBundleMeta<'_>,
        post_link_ran: &mut bool,
    ) -> Result<(String, Dictionary)> {
        let dev_lang =
            b.wt.build_settings
                .get("DEVELOPMENT_LANGUAGE")
                .map(String::as_str)
                .unwrap_or("en");
        let fams = resolve_target_devices(
            ApplePlatform::WatchOs,
            b.wt.build_settings
                .get("TARGETED_DEVICE_FAMILY")
                .map(String::as_str),
        );
        self.run_scripts(b, PbxScriptStage::PreResources, post_link_ran)?;
        let res_key = compute_bundle_resources_digest(
            b.wt,
            &self.proj.source_root,
            b.min_os,
            self.ctx.tc,
            &fams,
            dev_lang,
        )?;
        let (partial, _) = populate_direct_bundle_resources(
            b.wt,
            &self.proj.source_root,
            b.dir,
            b.min_os,
            &fams,
            dev_lang,
            self.ctx,
        )?;
        Ok((res_key, partial))
    }

    fn extract_appintents(
        &self,
        b: &WatchBundleMeta<'_>,
        info_plist_path: Option<&Path>,
        triple: &str,
        bin: &WatchSliceBinaryOut,
        binary_file: &Path,
    ) -> Result<String> {
        let static_meta = collect_static_appintents_metadata_files(&bin.spm_deps, None);
        Ok(extract_appintents_metadata_cached(
            &AppIntentsExtractSpec {
                target_name: &b.wt.name,
                module_name: &b.wt.module_name,
                bundle_id: Some(b.bid),
                info_plist_path,
                is_debug: self.is_debug,
                min_os: b.min_os,
                triple,
                source_root: &self.proj.source_root,
                compile_cwd: bin.compile_cwd.as_deref().unwrap_or(&self.proj.source_root),
                swift_sources: &bin.swift_source_files,
                const_values_files: &bin.const_values_files,
                static_metadata_files: &static_meta,
                binary_file,
                dest_resources_dir: b.dir,
            },
            self.ctx,
        )?
        .unwrap_or_default())
    }

    fn write_info_plist(
        &self,
        b: &WatchBundleMeta<'_>,
        partial: &Dictionary,
        is_appex: bool,
        is_framework: bool,
    ) -> Result<(PathBuf, String)> {
        let mut info = if is_framework {
            build_framework_info_plist(
                b.wt,
                b.bid,
                b.min_os,
                &self.ctx.tc.sdk_version,
                Some(&self.ctx.tc.sdk_manifest),
            )?
        } else {
            let build_plist = if is_appex {
                build_resolved_appex_info_plist_with_manifest
            } else {
                build_resolved_app_info_plist_with_manifest
            };
            build_plist(
                b.wt,
                b.bid,
                &b.wt.marketing_version,
                &b.wt.current_project_version,
                b.min_os,
                &self.ctx.tc.sdk_version,
                Some(&self.ctx.tc.sdk_manifest),
            )?
        };
        merge_partial_info_plist(&mut info, partial);
        let path = b.dir.join("Info.plist");
        let (hash, _) = sync_bundle_info_plist_if_changed(
            &path,
            &info,
            ApplePlatform::WatchOs,
            &b.wt.build_settings,
            "",
        )?;
        Ok((path, hash))
    }

    fn stage_profile(
        &self,
        b: &WatchBundleMeta<'_>,
        ent_rel: PathBuf,
        insert_first: bool,
        embedded_ids: &mut Vec<String>,
        uuids: &mut BTreeMap<String, String>,
        entitlements: &mut BTreeMap<PathBuf, Dictionary>,
    ) -> Result<String> {
        let staged = stage_bundle_profile_and_entitlements(&BundleProfileStageSpec {
            target: b.wt,
            bundle_dir: b.dir,
            bundle_id: b.bid,
            platform: self.signing_platform,
            signing_material: self.signing_material,
            explicit_profile: None,
            candidate_profiles: self.candidate_profiles,
            initial_team_id: self.effective_team,
            prev_embedded_profile_digest: None,
            remove_stale_when_unmatched: false,
        })?;
        if staged.profile_matched && !embedded_ids.iter().any(|x| x == b.bid) {
            if insert_first {
                embedded_ids.insert(0, b.bid.to_string());
            } else {
                embedded_ids.push(b.bid.to_string());
            }
            uuids.insert(b.bid.to_string(), staged.profile_uuid);
        }
        if let Some(ent) = staged.entitlements {
            entitlements.insert(ent_rel, ent);
        }
        Ok(staged.profile_digest)
    }
}

fn copy_watch_spm_resource_bundles(
    spm_deps: &[BuiltDirectSpmTarget],
    dest_dir: &Path,
    digest_prefix: &str,
    digest_parts: &mut Vec<String>,
) -> Result<()> {
    for sa in spm_deps {
        if let Some(ref bpath) = sa.resource_bundle
            && let Some(fname) = bpath.file_name()
        {
            clone_or_copy_entry(bpath, &dest_dir.join(fname))?;
            digest_parts.push(format!("{digest_prefix}:{}", sa.resource_bundle_digest));
        }
    }
    Ok(())
}

fn make_watch_built_target(
    wt: &ResolvedPbxTarget,
    compiled: CompiledNonAppObjects,
    mut public_header_dirs: Vec<PathBuf>,
    link_out: WatchBuiltLinkOut,
    resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    has_cxx: bool,
) -> BuiltDirectTarget {
    if let Some(ref gh) = compiled.generated_hdr_dir
        && !public_header_dirs.contains(gh)
    {
        public_header_dirs.push(gh.clone());
    }
    BuiltDirectTarget {
        module_name: wt.module_name.clone(),
        product_name: wt.product_name.clone(),
        bundle_id: wt.bundle_id.clone(),
        short_version: wt.marketing_version.clone(),
        product_type: wt.product_type.clone(),
        link_path: link_out.link_path,
        unstripped_macho_path: link_out.unstripped_macho_path,
        swiftmodule_dir: compiled.swiftmodule_dir,
        swiftmodule_abi_digest: compiled.swiftmodule_abi_digest,
        swiftmodule_abi_pruned: compiled.swiftmodule_abi_pruned,
        swift_recompiled_this_build: compiled.swift_recompiled_this_build,
        dynamic_export_digest: link_out.dynamic_export_digest,
        is_mergeable: link_out.is_mergeable,
        public_header_dirs,
        compile_framework_dir: compiled.compile_framework_dir,
        modulemap_path: compiled.modulemap_path,
        framework_bundle: link_out.framework_bundle,
        resolved_xcframeworks,
        has_cxx,
        ..Default::default()
    }
}

pub(super) struct BuiltWatchCompanion {
    pub(super) app_bundle_dir: PathBuf,
    pub(super) bundle_name: String,
    pub(super) bundle_digest: String,
    pub(super) pre_signed: bool,
    pub(super) entitlements_by_rel_path: BTreeMap<PathBuf, Dictionary>,
    pub(super) embedded_profile_bundle_ids: Vec<String>,
    pub(super) dsym_jobs: Vec<DsymJob>,
}

pub(super) struct WatchSliceBinaryOut {
    pub(super) is_framework: bool,
    pub(super) unstripped_macho: PathBuf,
    pub(super) swiftmodule_dir: Option<PathBuf>,
    pub(super) spm_deps: Vec<BuiltDirectSpmTarget>,
    pub(super) xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(super) const_values_files: Vec<PathBuf>,
    pub(super) swift_source_files: Vec<PathBuf>,
    pub(super) compile_cwd: Option<PathBuf>,
}

impl WatchSliceBinaryOut {
    fn from_compiled(
        is_framework: bool,
        unstripped_macho: PathBuf,
        compiled: &CompiledNonAppObjects,
        spm_deps: Vec<BuiltDirectSpmTarget>,
        xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    ) -> Self {
        Self {
            is_framework,
            unstripped_macho,
            swiftmodule_dir: is_framework
                .then(|| compiled.swiftmodule_dir.clone())
                .flatten(),
            spm_deps,
            xcframeworks,
            const_values_files: compiled.const_values_files.clone(),
            swift_source_files: compiled.compiled_swift_sources.clone(),
            compile_cwd: compiled.swift_compile_cwd.clone(),
        }
    }
}

fn watch_tc_domain(tc: &MacosDirectToolchain, triple: &str) -> [u8; 32] {
    compute_object_cache_toolchain_digest(
        &tc.swift_version,
        &tc.clang_version,
        &tc.sdk_version,
        &tc.sdk_build_version,
        triple,
    )
}

pub(super) struct WatchSliceOutput {
    pub(super) arch: String,
    pub(super) app: WatchSliceBinaryOut,
    pub(super) ext_outputs: BTreeMap<String, WatchSliceBinaryOut>,
    pub(super) fw_outputs: BTreeMap<String, WatchSliceBinaryOut>,
}

/// Re-evaluate the project graph under the watchOS / watchSimulator SDK so multiplatform targets
/// embedded inside a Watch companion (such as a shared WidgetKit extension setting
/// `PRODUCT_BUNDLE_IDENTIFIER[sdk=watchsimulator*]`) receive their watch-SDK conditional build
/// settings instead of the parent iOS build's conditional settings.
fn reload_project_for_watch_sdk(
    resolved_project_path: &Path,
    ios_proj: &PbxProject,
    opts: &MacosDirectBuildOptions,
    watch_tc: &MacosDirectToolchain,
) -> Result<Option<PbxProject>> {
    let watch_sdk_canonical_name = watch_tc.sdk_manifest.canonical_name.as_str();
    let mut watch_extra = opts.extra_build_settings.clone();
    if !watch_tc.host_os_build.is_empty() && !watch_extra.contains_key("BUILD_MACHINE_OS_BUILD") {
        watch_extra.insert(
            "BUILD_MACHINE_OS_BUILD".into(),
            watch_tc.host_os_build.clone(),
        );
    }
    let is_ws = resolved_project_path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("xcworkspace"));
    let confine_root = opts.workspace_confine_root.as_deref();
    let parse_confined = |xp_dir: &Path, member_confine: &Path| {
        PbxProject::parse_xcodeproj_for_platform_confined(
            xp_dir,
            &opts.configuration,
            ApplePlatform::WatchOs,
            Some(watch_sdk_canonical_name),
            &watch_extra,
            member_confine,
        )
    };
    if is_ws && resolved_project_path.exists() {
        let ws_real = fs::canonicalize(resolved_project_path)
            .unwrap_or_else(|_| resolved_project_path.to_path_buf());
        let confine_canon =
            confine_root.map(|r| fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf()));
        let ws = crate::pbxproj_build::parse_xcworkspace_project_graph(
            &ws_real,
            confine_canon.as_deref(),
            opts.scheme_or_target.as_deref(),
            parse_confined,
        )?;
        return Ok(Some(ws.merged_project));
    }
    if ios_proj.pbxproj_path.is_file() {
        let proj = crate::pbxproj_build::parse_xcodeproj_with_subprojects_graph(
            &ios_proj.pbxproj_path,
            confine_root,
            |xp_dir, member_confine| {
                if confine_root.is_some() {
                    parse_confined(xp_dir, member_confine)
                } else {
                    PbxProject::parse_xcodeproj_for_platform_with_overrides(
                        xp_dir,
                        &opts.configuration,
                        ApplePlatform::WatchOs,
                        Some(watch_sdk_canonical_name),
                        &watch_extra,
                    )
                }
            },
        )?;
        return Ok(Some(proj));
    }
    Ok(None)
}

pub(super) struct WatchCompanionBuildSpec<'a> {
    pub(super) watch_app_target: &'a ResolvedPbxTarget,
    pub(super) proj: &'a PbxProject,
    pub(super) resolved_project_path: &'a Path,
    pub(super) opts: &'a MacosDirectBuildOptions,
    pub(super) signing_material: &'a SigningMaterial,
    pub(super) candidate_profiles: &'a [ProvisioningProfileMeta],
    pub(super) effective_team: &'a str,
    pub(super) is_debug: bool,
}

pub(super) fn build_embedded_watchos_companion_direct(
    spec: &WatchCompanionBuildSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<BuiltWatchCompanion> {
    let WatchCompanionBuildSpec {
        watch_app_target,
        proj,
        resolved_project_path,
        opts,
        signing_material,
        candidate_profiles,
        effective_team,
        is_debug,
    } = *spec;
    let counters = ctx.counters;
    let t_watch = Instant::now();
    let watch_sdk_target = if opts.platform == ApplePlatform::IosSimulator {
        xcloom_core::config::SdkTarget::watch_simulator()
    } else {
        xcloom_core::config::SdkTarget::from_platform(ApplePlatform::WatchOs)
    };
    let watch_tc = probe_macos_direct_toolchain_for_target(
        watch_sdk_target,
        opts.developer_dir.as_deref(),
        opts.global_cache_dir.as_deref().or(Some(&opts.cache_dir)),
    )?;
    let watch_proj_owned =
        reload_project_for_watch_sdk(resolved_project_path, proj, opts, &watch_tc)?;
    let proj = watch_proj_owned.as_ref().unwrap_or(proj);
    let watch_app_target = proj
        .targets
        .iter()
        .find(|t| t.id == watch_app_target.id)
        .unwrap_or(watch_app_target);
    let full_watch_order = proj.topological_build_order(&watch_app_target.id)?;
    let watch_order: Vec<&ResolvedPbxTarget> = full_watch_order
        .into_iter()
        .filter(|t| {
            t.id == watch_app_target.id || target_supports_platform(t, ApplePlatform::WatchOs)
        })
        .collect();
    let watch_min_os = resolve_target_min_os(watch_app_target, &watch_tc, None)?;

    let archs: Vec<String> = if watch_sdk_target.is_simulator() {
        vec![macos_direct_target_arch(
            ApplePlatform::IosSimulator,
            &opts.extra_build_settings,
        )]
    } else {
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
            vec!["arm64".into(), "arm64_32".into()]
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
        .join(watch_sdk_target.sdk_platform_name())
        .join(format!(
            "{}-{}",
            opts.configuration,
            watch_sdk_target.sdk_platform_name()
        ))
        .join(&watch_app_target.module_name);
    fs::create_dir_all(&watch_root_work)?;
    let watch_cas_root = opts.global_cache_dir.as_deref().unwrap_or(&opts.cache_dir);

    let slices: Vec<WatchSliceOutput> = std::thread::scope(|s| {
        let (order_ref, watch_tc_ref, watch_min_ref, watch_work_ref, host_pf_ref) = (
            &watch_order,
            &watch_tc,
            &watch_min_os,
            &watch_root_work,
            &host_plugin_flags,
        );
        let handles: Vec<_> = archs
            .iter()
            .map(|arch| {
                let graph_clone = watch_spm_graph.clone();
                s.spawn(move || -> Result<WatchSliceOutput> {
                    let slice_work = watch_work_ref.join(arch);
                    fs::create_dir_all(&slice_work)?;
                    let tuning = SpmBuildTuning::from_build_settings(
                        &opts.extra_build_settings,
                        is_debug,
                        arch,
                    );
                    let watch_spm_ctx = watch_ctx_for(ctx, watch_tc_ref, None, &opts.cache_dir);
                    let empty_delegated = BTreeSet::new();
                    let spm_compiled = if has_watch_spm {
                        compile_full_spm_graph_direct(
                            graph_clone,
                            &SpmGraphCompileSpec {
                                pbx_targets: order_ref,
                                delegated_target_ids: &empty_delegated,
                                extra_spm_roots: &[],
                                app_target_id: &watch_app_target.id,
                                project_path: Some(resolved_project_path),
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
                                phase2_origin: None,
                            },
                            &watch_spm_ctx,
                        )?
                    } else {
                        CompiledSpmGraphOut::default()
                    };

                    let trusted_scripts = opts.allow_untrusted_plugins && opts.allow_run_scripts;
                    let empty_bstate = BundleIncrementalState::default();
                    let slice_state_path = slice_work.join("state.json");
                    let compile_or_reuse_objs =
                        |t: &ResolvedPbxTarget,
                         inputs: &TargetCompileInputs,
                         built_deps: &BTreeMap<String, BuiltDirectTarget>,
                         t_min_os: &str,
                         t_triple: &str,
                         t_tc_dom: &[u8; 32],
                         is_appex: bool|
                         -> Result<CompiledNonAppObjects> {
                            let t_ctx =
                                watch_ctx_for(ctx, watch_tc_ref, Some(t_tc_dom), &opts.cache_dir);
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
                            let script_rel = match () {
                                _ if t.product_type == "com.apple.product-type.application"
                                    || t.is_watch_app() =>
                                {
                                    format!("{}.app", t.product_name)
                                }
                                _ if is_appex => format!("{}.appex", t.product_name),
                                _ if t.product_type == "com.apple.product-type.framework" => {
                                    format!("{}.framework", t.product_name)
                                }
                                _ => String::new(),
                            };
                            let spec = NonAppTargetBuildSpec {
                                target: t,
                                proj,
                                resolved_project_path,
                                built_deps,
                                spm_compiled: &spm_compiled,
                                opts,
                                signing_material,
                                effective_team_hint: effective_team,
                                candidate_profiles,
                                repo_min_dt: None,
                                is_debug,
                                state_root: &slice_work,
                                host_plugin_flags: host_pf_ref,
                                jobs_override: None,
                            };
                            let env = NonAppPhaseEnv {
                                spec: &spec,
                                target_ctx: &t_ctx,
                                inputs,
                                min_os: t_min_os,
                                triple: t_triple,
                                is_appex,
                                trusted_scripts,
                                target_work_dir: &twd,
                                products_dir: &slice_work,
                                script_bundle_rel: &script_rel,
                                script_bundle_dir: &twd,
                                script_bundle_id: t.bundle_id.trim(),
                                bundle_state_path: &slice_state_path,
                                prev_bstate: &empty_bstate,
                                swift_files: &swift_files,
                                target_has_cxx: false,
                            };
                            let mut slice_timings = MacosDirectPhaseTimingsMs::default();
                            compile_non_app_target_objects(&env, &mut slice_timings)
                        };
                    let link_slice_bin = |t: &ResolvedPbxTarget,
                                          kind: (bool, bool, Option<&str>),
                                          triple: &str,
                                          tc_dom: &[u8; 32],
                                          compiled: &CompiledNonAppObjects,
                                          built_deps: &BTreeMap<String, BuiltDirectTarget>,
                                          inputs: &TargetCompileInputs,
                                          force_load: Option<&BTreeSet<String>>,
                                          out_path: &Path|
                     -> Result<PathBuf> {
                        let (is_dylib, is_appex, install_name) = kind;
                        let lctx = watch_ctx_for(ctx, watch_tc_ref, Some(tc_dom), watch_cas_root);
                        let sim_ent = if !is_dylib
                            && watch_sdk_target.is_simulator()
                            && target_embeds_simulator_entitlements(t, opts.platform)
                        {
                            let bid = require_target_bundle_id(t, None)?;
                            resolve_simulator_embedded_entitlements(
                                t,
                                effective_team,
                                &bid,
                                ApplePlatform::IosSimulator,
                            )?
                        } else {
                            None
                        };
                        let link_spm_deps = super::non_app::effective_link_spm_deps(
                            &inputs.target_spm_deps,
                            &inputs.transitive_dep_spm_deps,
                        );
                        let (_, _, unstripped) = link_target_cached_direct(
                            &LinkTargetSpec {
                                target: t,
                                is_dylib,
                                is_appex,
                                is_unit_test: false,
                                export_dynamic: false,
                                bundle_loader: None,
                                is_debug,
                                install_name,
                                triple,
                                source_root: &proj.source_root,
                                object_files: &compiled.object_files,
                                built_deps,
                                dep_graph: Some(proj),
                                spm_deps: &link_spm_deps,
                                force_load_spm_keys: force_load,
                                xcframeworks: &inputs.resolved_xcframeworks,
                                out_path,
                                prev_link_key: None,
                                simulator_entitlements: sim_ent.as_ref(),
                            },
                            &lctx,
                        )?;
                        Ok(unstripped)
                    };

                    let linked_dir = slice_work.join("linked");
                    fs::create_dir_all(&linked_dir)?;
                    let mut slice_built: BTreeMap<String, BuiltDirectTarget> = BTreeMap::new();
                    let mut ext_outputs: BTreeMap<String, WatchSliceBinaryOut> = BTreeMap::new();
                    let mut fw_outputs: BTreeMap<String, WatchSliceBinaryOut> = BTreeMap::new();

                    for &wt in order_ref {
                        if wt.id == watch_app_target.id
                            || !is_supported_product_type(&wt.product_type)
                        {
                            continue;
                        }
                        let wt_min = resolve_target_min_os(wt, watch_tc_ref, None)?;
                        let wt_triple = watch_sdk_target.target_triple(arch, &wt_min);
                        let wt_tc_dom = watch_tc_domain(watch_tc_ref, &wt_triple);
                        let wt_inputs =
                            collect_target_compile_inputs(&TargetCompileInputsRequest {
                                target: wt,
                                proj,
                                built_deps: &slice_built,
                                spm_compiled: &spm_compiled,
                                tc: watch_tc_ref,
                                arch,
                                flag_policy: ctx.flag_policy,
                                source_packages_dirs: ctx.source_packages_dirs,
                            })?;
                        let is_appex = wt.is_app_extension();
                        let wt_compiled = compile_or_reuse_objs(
                            wt,
                            &wt_inputs,
                            &slice_built,
                            &wt_min,
                            &wt_triple,
                            &wt_tc_dom,
                            is_appex,
                        )?;
                        let wt_has_cxx = wt.sources.iter().any(|s| {
                            matches!(s.language, SourceLanguage::Cpp | SourceLanguage::ObjCpp)
                        }) || super::toolchain::target_enables_swift_cxx_interop(
                            &wt.build_settings,
                        ) || wt_inputs.target_spm_deps.iter().any(|s| s.has_cxx)
                            || wt_inputs.transitive_dep_spm_deps.iter().any(|s| s.has_cxx)
                            || wt
                                .dependency_target_ids
                                .iter()
                                .any(|id| slice_built.get(id).is_some_and(|d| d.has_cxx));

                        let is_static = wt.product_type == "com.apple.product-type.library.static"
                            || is_static_framework_target(wt);
                        let is_dyn = wt.product_type == "com.apple.product-type.framework"
                            || wt.product_type == "com.apple.product-type.library.dynamic";
                        if is_static || is_dyn {
                            let link_out = if is_static {
                                let link_path = if !wt_compiled.object_files.is_empty() {
                                    let ar_p = linked_dir.join(format!("lib{}.a", wt.product_name));
                                    if ar_p.exists() {
                                        fs::remove_file(&ar_p)?;
                                    }
                                    let mut ar_args =
                                        vec!["rcs".into(), ar_p.display().to_string()];
                                    ar_args.extend(
                                        wt_compiled
                                            .object_files
                                            .iter()
                                            .map(|o| o.display().to_string()),
                                    );
                                    run_direct_tool_with_sandbox(
                                        &watch_tc_ref.ar_bin,
                                        &ar_args,
                                        None,
                                        watch_tc_ref,
                                        ctx.sandbox,
                                        "ar rcs (watchos)",
                                    )?;
                                    Some(ar_p)
                                } else {
                                    None
                                };
                                WatchBuiltLinkOut {
                                    link_path,
                                    ..Default::default()
                                }
                            } else if wt_compiled.object_files.is_empty()
                                && (!wt.dependency_target_ids.is_empty()
                                    || !wt.xcframeworks.is_empty()
                                    || wt.name.starts_with("Pods-")
                                    || wt.name.starts_with("Pods_"))
                            {
                                WatchBuiltLinkOut::default()
                            } else {
                                let is_fw = wt.product_type == "com.apple.product-type.framework";
                                let (out_bin, slice_fw_dir, default_install) = if is_fw {
                                    let fwb =
                                        linked_dir.join(format!("{}.framework", wt.product_name));
                                    fs::create_dir_all(&fwb)?;
                                    (
                                        fwb.join(&wt.product_name),
                                        Some(fwb),
                                        format!("{0}.framework/{0}", wt.product_name),
                                    )
                                } else {
                                    (
                                        linked_dir.join(format!("lib{}.dylib", wt.product_name)),
                                        None,
                                        format!("lib{}.dylib", wt.product_name),
                                    )
                                };
                                let install_name = super::link_settings::dylib_install_name(
                                    &wt.build_settings,
                                    &default_install,
                                )
                                .map_err(|(k, v)| {
                                    anyhow::anyhow!(
                                        "{k} = {v} names a build setting the engine does not know"
                                    )
                                })?;
                                let force_load_spm_keys = collect_dylib_force_load_spm_keys(
                                    wt,
                                    proj,
                                    &wt_inputs.target_spm_deps,
                                    &spm_compiled,
                                );
                                let fw_unstripped = link_slice_bin(
                                    wt,
                                    (true, false, Some(&install_name)),
                                    &wt_triple,
                                    &wt_tc_dom,
                                    &wt_compiled,
                                    &slice_built,
                                    &wt_inputs,
                                    Some(&force_load_spm_keys),
                                    &out_bin,
                                )?;
                                let dynamic_export_digest =
                                    compute_macho_dynamic_export_digest(&fw_unstripped);
                                let is_mergeable = target_is_mergeable_library(wt);
                                fw_outputs.insert(
                                    wt.id.clone(),
                                    WatchSliceBinaryOut::from_compiled(
                                        is_fw,
                                        fw_unstripped.clone(),
                                        &wt_compiled,
                                        wt_inputs.target_spm_deps,
                                        wt_inputs.resolved_xcframeworks.clone(),
                                    ),
                                );
                                WatchBuiltLinkOut {
                                    link_path: Some(out_bin),
                                    unstripped_macho_path: Some(fw_unstripped),
                                    framework_bundle: slice_fw_dir,
                                    dynamic_export_digest,
                                    is_mergeable,
                                }
                            };
                            slice_built.insert(
                                wt.id.clone(),
                                make_watch_built_target(
                                    wt,
                                    wt_compiled,
                                    wt_inputs.effective_header_dirs,
                                    link_out,
                                    wt_inputs.resolved_xcframeworks,
                                    wt_has_cxx,
                                ),
                            );
                        } else if is_appex {
                            let out_bin = linked_dir.join(&wt.product_name);
                            let unstripped = link_slice_bin(
                                wt,
                                (false, true, None),
                                &wt_triple,
                                &wt_tc_dom,
                                &wt_compiled,
                                &slice_built,
                                &wt_inputs,
                                None,
                                &out_bin,
                            )?;
                            ext_outputs.insert(
                                wt.id.clone(),
                                WatchSliceBinaryOut::from_compiled(
                                    false,
                                    unstripped,
                                    &wt_compiled,
                                    wt_inputs.target_spm_deps,
                                    Vec::new(),
                                ),
                            );
                        }
                    }

                    // Link watchOS companion app executable for this arch slice
                    let app_triple = watch_sdk_target.target_triple(arch, watch_min_ref);
                    let app_tc_dom = watch_tc_domain(watch_tc_ref, &app_triple);
                    let app_inputs = collect_target_compile_inputs(&TargetCompileInputsRequest {
                        target: watch_app_target,
                        proj,
                        built_deps: &slice_built,
                        spm_compiled: &spm_compiled,
                        tc: watch_tc_ref,
                        arch,
                        flag_policy: ctx.flag_policy,
                        source_packages_dirs: ctx.source_packages_dirs,
                    })?;
                    let app_compiled = compile_or_reuse_objs(
                        watch_app_target,
                        &app_inputs,
                        &slice_built,
                        watch_min_ref,
                        &app_triple,
                        &app_tc_dom,
                        false,
                    )?;
                    let app_out = linked_dir.join(&watch_app_target.product_name);
                    let app_unstripped = link_slice_bin(
                        watch_app_target,
                        (false, false, None),
                        &app_triple,
                        &app_tc_dom,
                        &app_compiled,
                        &slice_built,
                        &app_inputs,
                        None,
                        &app_out,
                    )?;
                    Ok(WatchSliceOutput {
                        arch: arch.clone(),
                        app: WatchSliceBinaryOut::from_compiled(
                            false,
                            app_unstripped,
                            &app_compiled,
                            app_inputs.target_spm_deps,
                            app_inputs.resolved_xcframeworks,
                        ),
                        ext_outputs,
                        fw_outputs,
                    })
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Result<Vec<_>>>()
    })?;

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

    let watch_res_ctx = watch_ctx_for(ctx, &watch_tc, None, watch_cas_root);
    let asm = WatchAssemblyEnv {
        proj,
        resolved_project_path,
        opts,
        is_debug,
        trusted_scripts: opts.allow_untrusted_plugins && opts.allow_run_scripts,
        signing_platform: watch_sdk_target.signing_platform(),
        signing_material,
        candidate_profiles,
        effective_team,
        ctx: &watch_res_ctx,
    };

    // Lipo & assemble embedded watchOS dynamic frameworks and libraries under `Frameworks/`
    let mut watch_post_link_script_ran = false;
    let watch_merges_fws = target_merges_frameworks(watch_app_target, is_debug);
    for &wt in &watch_order {
        if wt.id == watch_app_target.id
            || wt.is_app_extension()
            || (target_is_mergeable_library(wt) && watch_merges_fws)
        {
            continue;
        }
        let fw_slices: Vec<(&str, &Path)> = slices
            .iter()
            .filter_map(|s| {
                s.fw_outputs
                    .get(&wt.id)
                    .map(|fo| (s.arch.as_str(), fo.unstripped_macho.as_path()))
            })
            .collect();
        if fw_slices.is_empty() {
            continue;
        }
        let is_framework = slices[0]
            .fw_outputs
            .get(&wt.id)
            .is_some_and(|fo| fo.is_framework);
        let frameworks_root = watch_app_dir.join("Frameworks");
        fs::create_dir_all(&frameworks_root)?;
        if !is_framework {
            let dylib_leaf = format!("lib{}.dylib", wt.product_name);
            let dst_dylib = frameworks_root.join(&dylib_leaf);
            let dylib_bid = resolve_target_plist_bundle_id(wt).unwrap_or_default();
            let (lipo_key, _, strip_fw_tag) = asm.lipo_dsym_and_strip(
                wt,
                &fw_slices,
                &dst_dylib,
                (&dylib_leaf, &dylib_leaf, &dylib_bid),
                true,
                &mut dsym_jobs,
            )?;
            digest_parts.push(format!("dylib:{}:{lipo_key}:{strip_fw_tag}", wt.name));
            continue;
        }

        let fw_leaf = format!("{}.framework", wt.product_name);
        let fw_dir = frameworks_root.join(&fw_leaf);
        fs::create_dir_all(&fw_dir)?;
        let fw_bundle_id = match resolve_target_plist_bundle_id(wt) {
            Some(bid) => bid,
            None => require_target_bundle_id(wt, None)?,
        };
        let wt_min = resolve_target_min_os(wt, &watch_tc, None)?;
        let fw_twd = watch_root_work.join("fw-scripts").join(&wt.module_name);
        let fw_meta = WatchBundleMeta {
            wt,
            dir: &fw_dir,
            leaf: &fw_leaf,
            bid: &fw_bundle_id,
            products_dir: &frameworks_root,
            twd: &fw_twd,
            min_os: &wt_min,
        };
        let (lipo_key, fat_unstripped, strip_fw_tag, wt_res_key, _, fw_info_hash) = asm
            .assemble_bundle_core(
                &fw_meta,
                &fw_slices,
                (false, true),
                &mut dsym_jobs,
                &mut watch_post_link_script_ran,
            )?;

        let mut fw_intents_key = String::new();
        if let Some(fo) = slices[0].fw_outputs.get(&wt.id) {
            copy_watch_spm_resource_bundles(
                &fo.spm_deps,
                &fw_dir,
                &format!("fw-spm:{}", wt.name),
                &mut digest_parts,
            )?;
            let wt_triple = watch_sdk_target.target_triple(&slices[0].arch, &wt_min);
            fw_intents_key =
                asm.extract_appintents(&fw_meta, None, &wt_triple, fo, &fat_unstripped)?;
        }
        asm.run_scripts(
            &fw_meta,
            PbxScriptStage::PostLink,
            &mut watch_post_link_script_ran,
        )?;
        let mut fw_iface_key = String::new();
        if super::swift_settings::swift_emit_module_interface(&wt.build_settings) {
            for sl in &slices {
                if let Some(smd) = sl
                    .fw_outputs
                    .get(&wt.id)
                    .and_then(|fo| fo.swiftmodule_dir.as_deref())
                {
                    let sl_triple = watch_sdk_target.target_triple(&sl.arch, &wt_min);
                    fw_iface_key.push_str(&stage_module_interfaces(
                        &fw_dir,
                        smd,
                        &wt.module_name,
                        &sl_triple,
                    )?);
                }
            }
        }
        digest_parts.push(format!(
            "fw:{}:{lipo_key}:{wt_res_key}:{fw_info_hash}:{fw_intents_key}:{fw_iface_key}:{strip_fw_tag}",
            wt.name
        ));
    }

    // Lipo & assemble embedded watchOS extensions (e.g. `PlugIns/<WatchWidgets>.appex`)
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
        let ext_bid = require_target_bundle_id(wt, None)?;
        let wt_min = resolve_target_min_os(wt, &watch_tc, None)?;
        let ext_twd = watch_root_work.join("ext-scripts").join(&wt.module_name);
        let ext_products_dir = watch_app_dir.parent().unwrap_or(&watch_root_work);
        let ext_meta = WatchBundleMeta {
            wt,
            dir: &ext_dir,
            leaf: &ext_leaf,
            bid: &ext_bid,
            products_dir: ext_products_dir,
            twd: &ext_twd,
            min_os: &wt_min,
        };
        let (lipo_key, fat_unstripped, strip_ext_tag, wt_res_key, ext_info_plist, ext_info_hash) =
            asm.assemble_bundle_core(
                &ext_meta,
                &ext_slices,
                (true, false),
                &mut dsym_jobs,
                &mut watch_post_link_script_ran,
            )?;

        let mut ext_intents_key = String::new();
        if let Some(eo) = slices[0].ext_outputs.get(&wt.id) {
            copy_watch_spm_resource_bundles(
                &eo.spm_deps,
                &ext_dir,
                &format!("ext-spm:{}", wt.name),
                &mut digest_parts,
            )?;
            let ext_slice_deps: Vec<(&str, &[BuiltDirectSpmTarget])> = slices
                .iter()
                .filter_map(|s| {
                    s.ext_outputs
                        .get(&wt.id)
                        .map(|o| (s.arch.as_str(), o.spm_deps.as_slice()))
                })
                .collect();
            let ext_fw_digests = embed_watch_spm_dynamic_frameworks(
                &ext_dir.join("Frameworks"),
                &ext_slice_deps,
                SpmDynFwEmbedPolicy::Listed(&wt.embedded_spm_products),
                &watch_res_ctx,
                &mut dsym_jobs,
            )?;
            for (k, v) in ext_fw_digests {
                digest_parts.push(format!("ext-spm-fw:{}:{k}:{v}", wt.name));
            }
            let wt_triple = watch_sdk_target.target_triple(&slices[0].arch, &wt_min);
            ext_intents_key = asm.extract_appintents(
                &ext_meta,
                Some(&ext_info_plist),
                &wt_triple,
                eo,
                &fat_unstripped,
            )?;
        }

        let ext_profile_digest = asm.stage_profile(
            &ext_meta,
            ext_rel,
            false,
            &mut embedded_profile_bundle_ids,
            &mut watch_profile_uuids,
            &mut entitlements_by_rel_path,
        )?;
        asm.run_scripts(
            &ext_meta,
            PbxScriptStage::PostLink,
            &mut watch_post_link_script_ran,
        )?;
        digest_parts.push(format!(
            "ext:{}:{lipo_key}:{wt_res_key}:{ext_info_hash}:{ext_profile_digest}:{ext_intents_key}:{strip_ext_tag}",
            wt.name
        ));
    }

    // Lipo & assemble watchOS companion `.app`
    let app_slices: Vec<(&str, &Path)> = slices
        .iter()
        .map(|s| (s.arch.as_str(), s.app.unstripped_macho.as_path()))
        .collect();
    let watch_app_exec = watch_app_dir.join(&watch_app_target.product_name);
    let watch_bid = require_target_bundle_id(watch_app_target, None)?;
    let app_twd = watch_root_work.join("app-scripts");
    let app_products_dir = watch_app_dir.parent().unwrap_or(&watch_root_work);
    let app_meta = WatchBundleMeta {
        wt: watch_app_target,
        dir: &watch_app_dir,
        leaf: &watch_bundle_name,
        bid: &watch_bid,
        products_dir: app_products_dir,
        twd: &app_twd,
        min_os: &watch_min_os,
    };
    let (
        app_lipo_key,
        app_fat_unstripped,
        strip_watch_tag,
        app_res_key,
        watch_app_info_plist,
        watch_info_hash,
    ) = asm.assemble_bundle_core(
        &app_meta,
        &app_slices,
        (false, false),
        &mut dsym_jobs,
        &mut watch_post_link_script_ran,
    )?;
    copy_watch_spm_resource_bundles(
        &slices[0].app.spm_deps,
        &watch_app_dir,
        "watch-spm",
        &mut digest_parts,
    )?;
    let combined_slice_spm_vecs: Vec<Vec<BuiltDirectSpmTarget>> = slices
        .iter()
        .map(|s| {
            let mut seen = BTreeSet::new();
            s.app
                .spm_deps
                .iter()
                .chain(s.fw_outputs.values().flat_map(|fo| fo.spm_deps.iter()))
                .filter(|sa| seen.insert(sa.key.clone()))
                .cloned()
                .collect()
        })
        .collect();
    let app_slice_deps: Vec<(&str, &[BuiltDirectSpmTarget])> = slices
        .iter()
        .zip(&combined_slice_spm_vecs)
        .map(|(s, deps)| (s.arch.as_str(), deps.as_slice()))
        .collect();
    for (k, v) in embed_watch_spm_dynamic_frameworks(
        &watch_app_dir.join("Frameworks"),
        &app_slice_deps,
        SpmDynFwEmbedPolicy::All,
        &watch_res_ctx,
        &mut dsym_jobs,
    )? {
        digest_parts.push(format!("watch-spm-fw:{k}:{v}"));
    }

    let mut allow_watch_static_xcf_dirs: BTreeSet<PathBuf> = watch_app_target
        .embedded_xcframeworks
        .iter()
        .cloned()
        .collect();
    allow_watch_static_xcf_dirs.extend(
        watch_order
            .iter()
            .filter(|wt| slices[0].fw_outputs.contains_key(&wt.id))
            .flat_map(|wt| wt.embedded_xcframeworks.iter().cloned()),
    );
    allow_watch_static_xcf_dirs.extend(
        combined_slice_spm_vecs[0]
            .iter()
            .flat_map(|sa| sa.xcframeworks.iter().map(|x| x.xcframework_dir.clone())),
    );
    let mut seen_xcf_dirs = BTreeSet::new();
    let all_watch_xcfs: Vec<&ResolvedXcFrameworkSlice> = slices[0]
        .app
        .xcframeworks
        .iter()
        .chain(
            slices[0]
                .fw_outputs
                .values()
                .flat_map(|fo| fo.xcframeworks.iter()),
        )
        .filter(|x| seen_xcf_dirs.insert(&x.xcframework_dir))
        .collect();
    let primary_watch_arch = archs.first().map(String::as_str).unwrap_or("arm64");
    let watch_app_triple = watch_sdk_target.target_triple(&slices[0].arch, &watch_min_os);
    for xcf in all_watch_xcfs {
        let mut embedded_as_fw = false;
        if xcf.linkage == XcFrameworkLinkage::DynamicFramework {
            stage_dynamic_xcframework_into_app(xcf, &watch_app_dir, primary_watch_arch)?;
            embedded_as_fw = true;
        } else if should_embed_static_xcf_stub(xcf, &allow_watch_static_xcf_dirs) {
            let fw_stem = xcf
                .framework_name
                .as_deref()
                .unwrap_or(&xcf.xcframework_name);
            crate::spm_graph::validate_single_path_component(
                fw_stem,
                "watchOS codeless framework stub name",
            )?;
            let slice_stubs: Vec<(&str, PathBuf)> = slices
                .iter()
                .map(|sl| {
                    let sl_triple = watch_sdk_target.target_triple(&sl.arch, &watch_min_os);
                    let (_, bin) = compile_codeless_framework_stub_cached(
                        fw_stem,
                        &sl_triple,
                        &watch_res_ctx,
                    )?;
                    Ok((sl.arch.as_str(), bin))
                })
                .collect::<Result<_>>()?;
            let (stub_key, final_stub) = if slice_stubs.len() == 1 {
                let (_, dig) = watch_res_ctx.stat_cache.hash_file(&slice_stubs[0].1)?;
                (hex::encode(dig), slice_stubs[0].1.clone())
            } else {
                let lipo_refs: Vec<(&str, &Path)> =
                    slice_stubs.iter().map(|(a, p)| (*a, p.as_path())).collect();
                let lipo_out = watch_root_work
                    .join("stub-lipo")
                    .join(format!("{fw_stem}.stub"));
                fs::create_dir_all(lipo_out.parent().unwrap_or(&watch_root_work))?;
                lipo_universal_cached(&lipo_refs, &lipo_out, &watch_res_ctx)?
            };
            stage_static_xcframework_stub_into_app(xcf, &watch_app_dir, &final_stub)?;
            digest_parts.push(format!("watch-static-xcf:{fw_stem}:{stub_key}"));
            embedded_as_fw = true;
        }
        for comp in xcf
            .companion_bundles
            .iter()
            .filter(|c| !(embedded_as_fw && c.starts_with(&xcf.library_path)))
        {
            if let Some(fname) = comp.file_name() {
                let dst = watch_app_dir.join(fname);
                let _ = fs::remove_dir_all(&dst);
                clone_or_copy_entry(comp, &dst)?;
            }
        }
    }
    fs::write(watch_app_dir.join("PkgInfo"), b"APPL????")?;

    let watch_app_intents_key = asm.extract_appintents(
        &app_meta,
        Some(&watch_app_info_plist),
        &watch_app_triple,
        &slices[0].app,
        &app_fat_unstripped,
    )?;
    let watch_profile_digest = asm.stage_profile(
        &app_meta,
        PathBuf::new(),
        true,
        &mut embedded_profile_bundle_ids,
        &mut watch_profile_uuids,
        &mut entitlements_by_rel_path,
    )?;
    asm.run_scripts(
        &app_meta,
        PbxScriptStage::PostLink,
        &mut watch_post_link_script_ran,
    )?;

    let mut watch_stdlib_digests: BTreeMap<String, String> = BTreeMap::new();
    let mut watch_stdlib_unsigned: Vec<PathBuf> = Vec::new();
    let watch_fw_dir = watch_app_dir.join("Frameworks");
    let watch_stdlib_scan = bundle_swift_stdlib_scan_folders(&watch_app_dir, &watch_fw_dir);
    embed_swift_stdlib_dylibs(
        &SwiftStdlibEmbedSpec {
            exec_path: &watch_app_exec,
            scan_folders: &watch_stdlib_scan,
            frameworks_dir: &watch_fw_dir,
            frameworks_key_prefix: "Frameworks",
            deployment_target: &watch_min_os,
            always_embed: target_always_embed_swift_stdlib(watch_app_target),
            code_sign: opts.code_sign,
            prev_signed: false,
            prev_digests: &BTreeMap::new(),
        },
        &watch_res_ctx,
        &mut watch_stdlib_digests,
        &mut watch_stdlib_unsigned,
    )?;
    for (k, v) in &watch_stdlib_digests {
        digest_parts.push(format!("watch-stdlib:{k}:{v}"));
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
        "signed-watch-v4:{}:{app_lipo_key}:{app_res_key}:{watch_info_hash}:{watch_profile_digest}:{ent_hash}:{sign_id_dig}:{watch_app_intents_key}:{strip_watch_tag}:{post_link_tag}",
        watch_sdk_target.sdk_platform_name(),
    ));
    let bundle_digest = hash_bytes_hex(digest_parts.join("|").as_bytes());

    let full_watch_emap: BTreeMap<PathBuf, Dictionary> = entitlements_by_rel_path
        .iter()
        .map(|(rel, ed)| {
            let p = if rel.as_os_str().is_empty() {
                watch_app_dir.clone()
            } else {
                watch_app_dir.join(rel)
            };
            (p, ed.clone())
        })
        .collect();
    let watch_primary_spm_refs: Vec<&BuiltDirectSpmTarget> =
        combined_slice_spm_vecs[0].iter().collect();
    let watch_nested_bundle_policy =
        xcloom_sign::NestedFrameworkResourceBundlePolicy::from_listed_bundles(
            collect_promoted_spm_framework_resource_bundles(&watch_fw_dir, &watch_primary_spm_refs),
        );
    let sign_out = sign_bundle_with_policy(
        &watch_app_dir,
        opts.code_sign,
        effective_team,
        signing_material,
        &xcloom_sign::SignSettings::default(),
        &watch_nested_bundle_policy,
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

/// Embed dynamic SwiftPM frameworks into a watchOS app or extension `Frameworks/` directory via
/// [`embed_spm_dynamic_frameworks`], lipoing binaries across all architecture slices on multi-arch
/// watchOS device builds and registering `DsymJob`s.
fn embed_watch_spm_dynamic_frameworks(
    frameworks_dir: &Path,
    slice_deps: &[(&str, &[BuiltDirectSpmTarget])],
    policy: SpmDynFwEmbedPolicy<'_>,
    ctx: &DirectBuildCtx<'_>,
    dsym_jobs: &mut Vec<DsymJob>,
) -> Result<BTreeMap<String, String>> {
    let Some((_, primary_deps)) = slice_deps.first() else {
        return Ok(BTreeMap::new());
    };
    let primary_refs: Vec<&BuiltDirectSpmTarget> = primary_deps.iter().collect();
    let mut digests = BTreeMap::new();
    embed_spm_dynamic_frameworks(
        &SpmDynFwEmbedSpec {
            frameworks_dir,
            frameworks_key_prefix: "Frameworks",
            spm_deps: &primary_refs,
            policy,
            code_sign: false,
            prev_digests: &BTreeMap::new(),
        },
        &mut digests,
        None,
    )?;

    // For multi-arch watchOS device builds (`arm64` + `arm64_32`), replace each staged thin binary
    // with the universal lipo across every slice and record a universal dSYM job.
    for (key, dig_val) in &mut digests {
        let Some(fname) = key.strip_prefix("Frameworks/") else {
            continue;
        };
        let exec_name = fname.trim_end_matches(".framework");
        let dst_fw = frameworks_dir.join(fname);
        let dst_bin = dst_fw.join(exec_name);
        let arch_bins: Vec<(&str, PathBuf)> = slice_deps
            .iter()
            .filter_map(|(arch, deps)| {
                let fw = deps
                    .iter()
                    .filter_map(|d| d.dynamic_framework_bundle.as_ref())
                    .find(|p| p.file_name().and_then(|s| s.to_str()) == Some(fname))?;
                let bin = fw.join(exec_name);
                bin.is_file().then_some((*arch, bin))
            })
            .collect();
        let dsym_macho = if arch_bins.len() > 1 {
            let lipo_refs: Vec<(&str, &Path)> =
                arch_bins.iter().map(|(a, p)| (*a, p.as_path())).collect();
            let (lipo_key, fat_unstripped) = lipo_universal_cached(&lipo_refs, &dst_bin, ctx)?;
            *dig_val = format!("{dig_val}:lipo:{lipo_key}");
            fat_unstripped
        } else {
            arch_bins
                .first()
                .map_or_else(|| dst_bin.clone(), |(_, p)| p.clone())
        };
        if !dsym_jobs.iter().any(|j| j.bundle_name == fname)
            && let Some(job) = dsym_job_for_dynamic_spm_framework(&dst_fw, dsym_macho, exec_name)
        {
            dsym_jobs.push(job);
        }
    }
    Ok(digests)
}
