//! Main application bundle assembly (nested items are embedded by `nested_embed`), dSYM/AppIntents generation,
//! PostLink script tracking, incremental signing, and debug hot-index persistence.

use super::appintents::{
    collect_static_appintents_metadata_files, extract_appintents_metadata_cached, format_strip_tag,
    resolve_strip_style, should_strip_installed_product, should_strip_swift_symbols,
    AppIntentsExtractSpec,
};
use super::bundle::{
    bundle_resource_outputs_present, compute_bundle_resources_digest_with_stat_cache,
    dir_tree_content_digest_excluding, ensure_tree_owner_writable, generate_app_dsyms,
    populate_direct_bundle_resources, run_trusted_shell_script_phases, save_bundle_state,
    target_asset_catalogs, BundleIncrementalState, ScriptPhaseEnv, TwoLayerBuildState,
};
use super::cocoapods::collect_transitive_built_dep_ids_for_embed;
use super::hot::{
    build_hot_target_entry, persist_app_hot_index, DirectHotTargetBuildSpec, HotTargetKind,
    PersistAppHotIndexSpec,
};
use super::keys::{
    atomic_commit_file_to_cas, cas_hit_file, collect_dir_files_sorted,
    fingerprint_xcframework_slice, hash_bytes_hex, MacosDirectBuildOptions,
    MacosDirectPhaseTimingsMs,
};
use super::link::{
    link_target_cached_direct, link_target_cached_direct_with_two_layer,
    linked_output_is_executable, set_exec_permissions, target_merges_frameworks, BuiltDirectTarget,
    LinkTargetSpec,
};
use super::non_app::{
    dir_tree_stat_signature, dir_tree_stat_signature_excluding, DirTreeStatSig, TargetCompileInputs,
};
use super::resources::{sync_bundle_info_plist_if_changed, DsymJob};
use super::signing::{
    hash_entitlements_map, resolve_effective_team, resolve_simulator_embedded_entitlements,
    sign_bundle_with_policy, signing_identity_digest, stage_bundle_profile_and_entitlements,
    BundleProfileStageSpec, BundleSignMode,
};
use super::spm_build::{BuiltDirectSpmTarget, CompiledSpmGraphOut};
use super::toolchain::{
    macos_direct_target_arch, run_direct_tool_ctx, target_application_extension_api_only,
    MacosDirectToolchain, NEXT_STAGE_SEQ,
};
use super::variant::DevLayout;
use super::watch::BuiltWatchCompanion;
use super::{parse_os_version_strict, two_layer, DirectBuildCtx};
use crate::direct_profile_enabled;
use crate::pbxproj_build::resolve_appex_embed_subdir_for_platform;
use crate::pbxproj_build::{
    build_resolved_app_info_plist_with_manifest, display_rel, PbxProject, PbxScriptStage,
    PbxSourceFile, ResolvedPbxTarget,
};
use crate::spm_graph::StatHashCache;
use crate::xcframework::{
    stage_dynamic_xcframework_into_app, stage_static_xcframework_stub_into_app,
    ResolvedXcFrameworkSlice, XcFrameworkLinkage,
};
use anyhow::Result;
use plist::{Dictionary, Value as PlistValue};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_car::merge_partial_info_plist;
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_sign::{
    write_entitlements_plist_file, NestedFrameworkResourceBundlePolicy, ProvisioningProfileMeta,
    SigningMaterial,
};
mod nested_embed;
#[cfg(test)]
pub(super) use nested_embed::embedded_bundle_disk_path;
pub(super) use nested_embed::{
    bundle_swift_stdlib_scan_folders, collect_promoted_spm_framework_resource_bundles,
    compile_codeless_framework_stub_cached, embed_app_nested_bundles,
    embed_conflicts_with_target_resources, embed_spm_dynamic_frameworks, embed_swift_stdlib_dylibs,
    prune_stale_embedded_bundles, should_embed_static_xcf_stub, target_always_embed_swift_stdlib,
    SpmDynFwEmbedPolicy, SpmDynFwEmbedSpec, SwiftStdlibEmbedSpec,
};

pub(super) struct CompiledMainAppObjects {
    pub(super) extra_generated_swift: Vec<PathBuf>,
    pub(super) object_files: Vec<PathBuf>,
    pub(super) const_values_files: Vec<PathBuf>,
    pub(super) compiled_swift_sources: Vec<PathBuf>,
    pub(super) swiftmodule_dir: Option<PathBuf>,
    pub(super) swift_compile_cwd: Option<PathBuf>,
    pub(super) swift_base_flags: Option<Vec<String>>,
    pub(super) swift_inc_dir: Option<PathBuf>,
    pub(super) swift_dep_search_args: Vec<String>,
    pub(super) swift_header_and_bridge_args: Vec<String>,
}

pub(super) struct AppBundleAssembleSpec<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) proj: &'a PbxProject,
    pub(super) resolved_project_path: &'a Path,
    pub(super) opts: &'a MacosDirectBuildOptions,
    pub(super) built_deps: &'a BTreeMap<String, BuiltDirectTarget>,
    pub(super) built_watch_companions: &'a [BuiltWatchCompanion],
    pub(super) inputs: &'a TargetCompileInputs,
    pub(super) compiled: &'a CompiledMainAppObjects,
    pub(super) signing_material: &'a SigningMaterial,
    pub(super) explicit_main_profile: Option<&'a ProvisioningProfileMeta>,
    pub(super) candidate_profiles: &'a [ProvisioningProfileMeta],
    pub(super) effective_team: &'a str,
    pub(super) min_os: &'a str,
    pub(super) triple: &'a str,
    pub(super) is_debug: bool,
    pub(super) trusted_scripts: bool,
    pub(super) target_work_dir: &'a Path,
    pub(super) products_dir: &'a Path,
    pub(super) state_root: &'a Path,
    pub(super) app_dir: &'a Path,
    pub(super) app_bundle_name: &'a str,
    pub(super) final_bundle_id: &'a str,
    pub(super) bundle_state_path: &'a Path,
    pub(super) prev_bstate: &'a BundleIncrementalState,
    pub(super) app_cas_ctx: &'a DirectBuildCtx<'a>,
}

pub(super) struct AppBundleAssembleOut {
    pub(super) code_image_path: PathBuf,
    pub(super) dsym_paths: Vec<PathBuf>,
    pub(super) embedded_profile_bundle_ids: Vec<String>,
    pub(super) app_entitlements: Option<Dictionary>,
    pub(super) entitlements_map: BTreeMap<PathBuf, Dictionary>,
    pub(super) sign_settings: xcloom_sign::SignSettings,
    pub(super) effective_team: String,
}

pub(super) fn staged_dynamic_xcframework_digest(
    xcf: &ResolvedXcFrameworkSlice,
    target_arch: &str,
    stat_cache: &StatHashCache,
) -> Result<String> {
    let xcf_fp = hex::encode(fingerprint_xcframework_slice(xcf, stat_cache)?);
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-staged-dyn-xcf-v2\0");
    hasher.update(xcf_fp.as_bytes());
    hasher.update(b"\0");
    hasher.update(target_arch.as_bytes());
    if xcf.library_path.is_dir() {
        let mut extra_files: Vec<(String, PathBuf)> = Vec::new();
        collect_dir_files_sorted(&xcf.library_path, "", &mut extra_files)?;
        extra_files.sort_by(|a, b| a.0.cmp(&b.0));
        for (rel, p) in extra_files {
            let top = rel.split('/').next().unwrap_or("");
            if matches!(
                top,
                "Headers" | "PrivateHeaders" | "Modules" | "BCSymbolMaps" | "_CodeSignature"
            ) || p == xcf.binary_path
            {
                continue;
            }
            let (len, d) = stat_cache.hash_file(&p)?;
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hasher.update(len.to_le_bytes());
            hasher.update(d);
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

#[derive(Clone, Copy)]
pub(super) struct HostAppSignSkipInput<'a> {
    pub(super) prev_signed_digest: &'a str,
    pub(super) bundle_digest: &'a str,
    pub(super) code_resources_exists: bool,
    pub(super) pre_res_mutated_non_exec: bool,
    pub(super) nested_changed: bool,
    pub(super) resources_changed: bool,
    pub(super) info_changed: bool,
    pub(super) binary_changed: bool,
}

pub(super) fn should_skip_host_app_signing(input: &HostAppSignSkipInput<'_>) -> bool {
    !input.bundle_digest.is_empty()
        && input.prev_signed_digest == input.bundle_digest
        && input.code_resources_exists
        && !input.pre_res_mutated_non_exec
        && !input.nested_changed
        && !input.resources_changed
        && !input.info_changed
        && !input.binary_changed
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AppBundleLayout {
    pub(super) is_macos: bool,
    pub(super) contents_root: PathBuf,
    pub(super) macos_dir: PathBuf,
    pub(super) exec_path: PathBuf,
    pub(super) resources_dir: PathBuf,
    pub(super) frameworks_dir: PathBuf,
    pub(super) frameworks_key_prefix: &'static str,
    pub(super) info_plist_path: PathBuf,
    pub(super) pkg_info_path: PathBuf,
    pub(super) code_resources_path: PathBuf,
}

impl AppBundleLayout {
    pub(super) fn new(app_dir: &Path, product_name: &str, platform: ApplePlatform) -> Self {
        if platform == ApplePlatform::MacOs {
            let contents = app_dir.join("Contents");
            let macos_dir = contents.join("MacOS");
            Self {
                is_macos: true,
                exec_path: macos_dir.join(product_name),
                macos_dir,
                resources_dir: contents.join("Resources"),
                frameworks_dir: contents.join("Frameworks"),
                frameworks_key_prefix: "Contents/Frameworks",
                info_plist_path: contents.join("Info.plist"),
                pkg_info_path: contents.join("PkgInfo"),
                code_resources_path: contents.join("_CodeSignature/CodeResources"),
                contents_root: contents,
            }
        } else {
            Self {
                is_macos: false,
                contents_root: app_dir.to_path_buf(),
                macos_dir: app_dir.to_path_buf(),
                exec_path: app_dir.join(product_name),
                resources_dir: app_dir.to_path_buf(),
                frameworks_dir: app_dir.join("Frameworks"),
                frameworks_key_prefix: "Frameworks",
                info_plist_path: app_dir.join("Info.plist"),
                pkg_info_path: app_dir.join("PkgInfo"),
                code_resources_path: app_dir.join("_CodeSignature/CodeResources"),
            }
        }
    }

    pub(super) fn ensure_dirs(&self) -> Result<()> {
        if self.is_macos {
            fs::create_dir_all(&self.macos_dir)?;
            fs::create_dir_all(&self.resources_dir)?;
        } else {
            fs::create_dir_all(&self.contents_root)?;
        }
        Ok(())
    }
}

fn build_script_skip_top<'a>(
    layout: &AppBundleLayout,
    product_name: &'a str,
    bundle_root_code_rel: Option<&'a str>,
) -> Vec<&'a str> {
    let exec_skip = if layout.is_macos {
        "MacOS"
    } else {
        product_name
    };
    let mut skip_top = vec![
        exec_skip,
        "_CodeSignature",
        "Frameworks",
        "PlugIns",
        "Extensions",
        "XPCServices",
        "Watch",
        "AppClips",
    ];
    if let Some(rel) = bundle_root_code_rel.filter(|r| !r.is_empty() && !r.contains('/')) {
        skip_top.push(rel);
    }
    skip_top
}

struct ScriptBinaryTargets<'a> {
    app_exec_path: &'a Path,
    code_image_path: &'a Path,
    bundle_root_code_rel: Option<&'a str>,
}

fn app_script_phase_env<'a>(spec: &'a AppBundleAssembleSpec<'a>) -> ScriptPhaseEnv<'a> {
    ScriptPhaseEnv {
        target: spec.target,
        source_root: &spec.proj.source_root,
        project_path: Some(spec.resolved_project_path),
        target_work_dir: spec.target_work_dir,
        products_dir: spec.products_dir,
        bundle_dir: spec.app_dir,
        bundle_rel_name: spec.app_bundle_name,
        bundle_id: spec.final_bundle_id,
        configuration: &spec.opts.configuration,
        is_archive: spec.opts.generate_dsyms,
        tc: spec.app_cas_ctx.tc,
        script_env: &spec.opts.script_env,
    }
}

type FileStatDigest = Option<(u64, [u8; 32])>;

fn snapshot_app_exec_hashes(
    bins: &ScriptBinaryTargets<'_>,
    stat_cache: &StatHashCache,
) -> (FileStatDigest, FileStatDigest) {
    let exec_before = bins
        .app_exec_path
        .is_file()
        .then(|| stat_cache.hash_file(bins.app_exec_path).ok())
        .flatten();
    let code_before = (bins.code_image_path != bins.app_exec_path
        && bins.code_image_path.is_file())
    .then(|| stat_cache.hash_file(bins.code_image_path).ok())
    .flatten();
    (exec_before, code_before)
}

fn run_app_pre_resources_scripts(
    spec: &AppBundleAssembleSpec<'_>,
    layout: &AppBundleLayout,
    bins: &ScriptBinaryTargets<'_>,
    binary_changed: &mut bool,
    code_image_changed: &mut bool,
) -> Result<(u64, bool)> {
    let target = spec.target;
    let has_pre_resources_scripts = target
        .shell_script_phases
        .iter()
        .any(|p| p.stage == PbxScriptStage::PreResources);
    if !spec.trusted_scripts || !has_pre_resources_scripts {
        return Ok((0, false));
    }

    let t_pre_res = Instant::now();
    ensure_tree_owner_writable(spec.app_dir);
    let scan_root = &layout.contents_root;
    let skip_top = build_script_skip_top(layout, &target.product_name, bins.bundle_root_code_rel);
    let non_exec_stat_before = dir_tree_stat_signature_excluding(scan_root, &skip_top);
    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let non_exec_aged =
        (non_exec_stat_before.max_ns / 1_000_000_000) < now_sec.saturating_sub(2) as u128;
    let non_exec_content_before = if non_exec_aged
        && spec.prev_bstate.post_script_tree_stat == Some(non_exec_stat_before)
        && !spec.prev_bstate.post_script_tree_digest.is_empty()
    {
        Some(spec.prev_bstate.post_script_tree_digest.clone())
    } else if !non_exec_aged {
        Some(dir_tree_content_digest_excluding(
            scan_root,
            &skip_top,
            spec.app_cas_ctx.stat_cache,
        ))
    } else {
        None
    };
    let (exec_before, code_before) = snapshot_app_exec_hashes(bins, spec.app_cas_ctx.stat_cache);
    let pr_summary = run_trusted_shell_script_phases(
        &target.shell_script_phases,
        PbxScriptStage::PreResources,
        &app_script_phase_env(spec),
        spec.app_cas_ctx,
    )?;
    let mut mutated_non_exec = false;
    if pr_summary.any_executed {
        if dir_tree_stat_signature_excluding(scan_root, &skip_top) != non_exec_stat_before {
            if let Some(before_dig) = non_exec_content_before {
                let non_exec_content_after = dir_tree_content_digest_excluding(
                    scan_root,
                    &skip_top,
                    spec.app_cas_ctx.stat_cache,
                );
                if non_exec_content_after != before_dig {
                    mutated_non_exec = true;
                }
            } else {
                mutated_non_exec = true;
            }
        }
        if let Some(eb) = exec_before {
            let ea = spec
                .app_cas_ctx
                .stat_cache
                .hash_file(bins.app_exec_path)
                .ok();
            if ea != Some(eb) {
                *binary_changed = true;
            }
        }
        if let Some(cb) = code_before {
            let ca = spec
                .app_cas_ctx
                .stat_cache
                .hash_file(bins.code_image_path)
                .ok();
            if ca != Some(cb) {
                *binary_changed = true;
                *code_image_changed = true;
            }
        }
    }
    Ok((t_pre_res.elapsed().as_millis() as u64, mutated_non_exec))
}

struct PostLinkScriptsOut {
    elapsed_ms: u64,
    presigned_appex_touched: bool,
    scripts_mutated_non_exec: bool,
    post_script_tree_stat: Option<DirTreeStatSig>,
    post_script_tree_digest: String,
}

struct PostLinkMutationState<'a> {
    presigned_appex_paths: &'a [PathBuf],
    spm_bundle_dsts: &'a [PathBuf],
    pre_res_mutated_non_exec: bool,
    resources_changed: bool,
    info_changed: bool,
    binary_changed: &'a mut bool,
    nested_changed: &'a mut bool,
    unsigned_nested_items: &'a mut Vec<PathBuf>,
    already_signed: &'a mut bool,
    bundle_digest: &'a mut String,
}

fn run_app_post_link_scripts(
    spec: &AppBundleAssembleSpec<'_>,
    layout: &AppBundleLayout,
    bins: &ScriptBinaryTargets<'_>,
    st: &mut PostLinkMutationState<'_>,
) -> Result<PostLinkScriptsOut> {
    let presigned_appex_paths = st.presigned_appex_paths;
    let spm_bundle_dsts = st.spm_bundle_dsts;
    let pre_res_mutated_non_exec = st.pre_res_mutated_non_exec;
    let resources_changed = st.resources_changed;
    let info_changed = st.info_changed;
    let binary_changed = &mut *st.binary_changed;
    let nested_changed = &mut *st.nested_changed;
    let unsigned_nested_items = &mut *st.unsigned_nested_items;
    let already_signed = &mut *st.already_signed;
    let bundle_digest = &mut *st.bundle_digest;
    let target = spec.target;
    let t_scripts = Instant::now();
    let mut presigned_appex_touched = false;
    let mut scripts_mutated_non_exec = pre_res_mutated_non_exec;
    let mut post_link_mutated_exec = false;
    let mut post_link_mutated_nested_tag = String::new();
    const NESTED_DIRS: &[&str] = &[
        "Frameworks",
        "PlugIns",
        "Extensions",
        "XPCServices",
        "Watch",
        "AppClips",
    ];
    let scan_root = &layout.contents_root;
    let skip_top = build_script_skip_top(layout, &target.product_name, bins.bundle_root_code_rel);

    let has_pre_resources_scripts = spec.trusted_scripts
        && target
            .shell_script_phases
            .iter()
            .any(|p| p.stage == PbxScriptStage::PreResources);
    let has_post_link_scripts = spec.trusted_scripts
        && target
            .shell_script_phases
            .iter()
            .any(|p| p.stage == PbxScriptStage::PostLink);

    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let stat_aged =
        |st: DirTreeStatSig| (st.max_ns / 1_000_000_000) < now_sec.saturating_sub(2) as u128;

    let mut cached_tree_after: Option<String> = None;
    let mut cached_stat_after: Option<DirTreeStatSig> = None;
    if has_post_link_scripts {
        if !*already_signed
            || *nested_changed
            || resources_changed
            || spec.prev_bstate.signed_bundle_digest.is_empty()
        {
            ensure_tree_owner_writable(spec.app_dir);
        }
        let check_non_exec = !*nested_changed
            && !resources_changed
            && !info_changed
            && !spec.prev_bstate.signed_bundle_digest.is_empty()
            && layout.code_resources_path.is_file();
        let non_exec_stat_before =
            check_non_exec.then(|| dir_tree_stat_signature_excluding(scan_root, &skip_top));
        let non_exec_content_before = non_exec_stat_before.map(|st_before| {
            if stat_aged(st_before)
                && spec.prev_bstate.post_script_tree_stat == Some(st_before)
                && !spec.prev_bstate.post_script_tree_digest.is_empty()
            {
                spec.prev_bstate.post_script_tree_digest.clone()
            } else {
                dir_tree_content_digest_excluding(scan_root, &skip_top, spec.app_cas_ctx.stat_cache)
            }
        });
        let nested_stat_before: Vec<(&str, DirTreeStatSig)> = NESTED_DIRS
            .iter()
            .map(|&d| (d, dir_tree_stat_signature(&scan_root.join(d))))
            .collect();
        let (exec_before, code_before) =
            snapshot_app_exec_hashes(bins, spec.app_cas_ctx.stat_cache);
        let appex_snaps_before: Vec<(PathBuf, DirTreeStatSig)> = presigned_appex_paths
            .iter()
            .map(|p| (p.clone(), dir_tree_stat_signature(p)))
            .collect();
        let pl_summary = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            PbxScriptStage::PostLink,
            &app_script_phase_env(spec),
            spec.app_cas_ctx,
        )?;
        if pl_summary.any_executed {
            if let Some(before) = non_exec_stat_before {
                let after = dir_tree_stat_signature_excluding(scan_root, &skip_top);
                cached_stat_after = Some(after);
                if after != before {
                    // Verify with content digest so mtime-only rewrites of identical bytes (e.g.
                    // `WriteGitBranch.sh` rewriting identical `GitBranch.txt`) do not invalidate
                    // `single-app-reuse-cr` or no-op signing skip.
                    let content_after = dir_tree_content_digest_excluding(
                        scan_root,
                        &skip_top,
                        spec.app_cas_ctx.stat_cache,
                    );
                    if non_exec_content_before.as_deref() != Some(content_after.as_str()) {
                        scripts_mutated_non_exec = true;
                        *already_signed = false;
                    }
                    cached_tree_after = Some(content_after);
                } else {
                    cached_tree_after = non_exec_content_before;
                }
            } else {
                *already_signed = false;
            }
            for (dname, before) in nested_stat_before {
                let sub_path = scan_root.join(dname);
                if dir_tree_stat_signature(&sub_path) != before {
                    *nested_changed = true;
                    *already_signed = false;
                    let sub_dig = dir_tree_content_digest_excluding(
                        &sub_path,
                        &["_CodeSignature"],
                        spec.app_cas_ctx.stat_cache,
                    );
                    post_link_mutated_nested_tag.push_str(&format!(":{dname}={sub_dig}"));
                }
            }
            if let Some(eb) = exec_before {
                let ea = spec
                    .app_cas_ctx
                    .stat_cache
                    .hash_file(bins.app_exec_path)
                    .ok();
                if ea != Some(eb) {
                    *binary_changed = true;
                    *already_signed = false;
                    post_link_mutated_exec = true;
                }
            }
            if let Some(cb) = code_before {
                let ca = spec
                    .app_cas_ctx
                    .stat_cache
                    .hash_file(bins.code_image_path)
                    .ok();
                if ca != Some(cb) {
                    *binary_changed = true;
                    *nested_changed = true;
                    *already_signed = false;
                    if !unsigned_nested_items
                        .iter()
                        .any(|p| p == bins.code_image_path)
                    {
                        unsigned_nested_items.push(bins.code_image_path.to_path_buf());
                    }
                    if let Some((len, d)) = ca {
                        post_link_mutated_nested_tag
                            .push_str(&format!(":code={len}:{}", hex::encode(d)));
                    }
                }
            }
            for (ap, before) in appex_snaps_before {
                if dir_tree_stat_signature(&ap) != before {
                    presigned_appex_touched = true;
                    *already_signed = false;
                }
            }
            if *nested_changed || spec.prev_bstate.signed_bundle_digest.is_empty() {
                for bdst in spm_bundle_dsts {
                    if !unsigned_nested_items.contains(bdst) {
                        unsigned_nested_items.push(bdst.clone());
                    }
                }
                *nested_changed = true;
            }
        } else if let (Some(st_before), Some(dig_before)) =
            (non_exec_stat_before, non_exec_content_before)
        {
            cached_stat_after = Some(st_before);
            cached_tree_after = Some(dig_before);
        }
    }

    // Whenever bundle-mutating scripts exist on the app target, fold the deterministic post-script
    // non-nested/non-executable tree content digest (and any PostLink-mutated executable or nested
    // subdir digest) into `bundle_digest` so `signed-app` CAS and no-op signing skip remain
    // invariant across in-place `LC_CODE_SIGNATURE` signing of `app_exec_path` and `Frameworks/*`.
    let mut final_tree_stat: Option<DirTreeStatSig> = None;
    let mut final_tree_digest = String::new();
    if has_pre_resources_scripts || has_post_link_scripts {
        let stat_now = cached_stat_after
            .unwrap_or_else(|| dir_tree_stat_signature_excluding(scan_root, &skip_top));
        let tree_after = cached_tree_after.unwrap_or_else(|| {
            if stat_aged(stat_now)
                && spec.prev_bstate.post_script_tree_stat == Some(stat_now)
                && !spec.prev_bstate.post_script_tree_digest.is_empty()
            {
                spec.prev_bstate.post_script_tree_digest.clone()
            } else {
                dir_tree_content_digest_excluding(scan_root, &skip_top, spec.app_cas_ctx.stat_cache)
            }
        });
        final_tree_stat = Some(stat_now);
        final_tree_digest = tree_after.clone();
        let exec_tag = if post_link_mutated_exec {
            bins.app_exec_path
                .is_file()
                .then(|| {
                    spec.app_cas_ctx
                        .stat_cache
                        .hash_file(bins.app_exec_path)
                        .ok()
                        .map(|(len, d)| format!("{len}:{}", hex::encode(d)))
                })
                .flatten()
                .unwrap_or_default()
        } else {
            String::new()
        };
        *bundle_digest = hash_bytes_hex(
            format!(
                "{bundle_digest}:script-tree:{tree_after}:{exec_tag}{post_link_mutated_nested_tag}"
            )
            .as_bytes(),
        );
        if *already_signed && spec.prev_bstate.signed_bundle_digest != *bundle_digest {
            *already_signed = false;
        }
    }

    Ok(PostLinkScriptsOut {
        elapsed_ms: t_scripts.elapsed().as_millis() as u64,
        presigned_appex_touched,
        scripts_mutated_non_exec,
        post_script_tree_stat: final_tree_stat,
        post_script_tree_digest: final_tree_digest,
    })
}

struct TwoLayerStaged {
    code_dylib_rel_path: String,
    code_dylib_path: PathBuf,
    code_key: String,
    stub_key: String,
    stub_uuid: String,
    code_changed: bool,
}

struct LinkedAppOutput {
    link_key: String,
    binary_changed: bool,
    app_unstripped_macho: PathBuf,
    code_image_path: PathBuf,
    two_layer_staged: Option<TwoLayerStaged>,
    attempted_two_layer_rel: Option<String>,
}

fn link_app_executable_or_two_layer(
    spec: &AppBundleAssembleSpec<'_>,
    app_exec_path: &Path,
    sim_embedded_ent: Option<&super::signing::SimulatorEmbeddedEntitlements>,
) -> Result<LinkedAppOutput> {
    let target = spec.target;
    let app_dir = spec.app_dir;
    let prev_bstate = spec.prev_bstate;
    let two_layer_plan =
        two_layer::resolve_app_two_layer_plan(&two_layer::ResolveAppTwoLayerSpec {
            target,
            proj: spec.proj,
            opts: spec.opts,
            is_debug: spec.is_debug,
            ctx: spec.app_cas_ctx,
        })?;
    let link_spm_deps = super::non_app::effective_link_spm_deps(
        &spec.inputs.target_spm_deps,
        &spec.inputs.transitive_dep_spm_deps,
    );
    let link_single_executable = || -> Result<(String, bool, PathBuf, PathBuf)> {
        let (lk, ch, unstripped) = link_target_cached_direct(
            &LinkTargetSpec {
                target,
                is_dylib: false,
                is_appex: false,
                is_unit_test: false,
                export_dynamic: spec.opts.emit_app_swiftmodule,
                bundle_loader: None,
                is_debug: spec.is_debug,
                install_name: None,
                triple: spec.triple,
                source_root: &spec.proj.source_root,
                object_files: &spec.compiled.object_files,
                built_deps: spec.built_deps,
                dep_graph: Some(spec.proj),
                spm_deps: &link_spm_deps,
                force_load_spm_keys: None,
                xcframeworks: &spec.inputs.resolved_xcframeworks,
                out_path: app_exec_path,
                prev_link_key: Some(&prev_bstate.link_key),
                simulator_entitlements: sim_embedded_ent,
            },
            spec.app_cas_ctx,
        )?;
        Ok((lk, ch, unstripped, app_exec_path.to_path_buf()))
    };
    let mut two_layer_staged: Option<TwoLayerStaged> = None;
    let mut attempted_two_layer_rel: Option<String> = None;
    let (link_key, binary_changed, app_unstripped_macho, code_image_path) = match two_layer_plan {
        two_layer::TwoLayerPlan::TwoLayer(code_plan) => {
            if direct_profile_enabled() {
                for note in &code_plan.notes {
                    eprintln!("[direct-profile] two-layer note: {note}");
                }
            }
            attempted_two_layer_rel = Some(code_plan.code_dylib_rel_path.clone());
            let code_dylib_path = app_dir.join(&code_plan.code_dylib_rel_path);
            let prev_tl = prev_bstate.two_layer.as_ref();
            let prev_code_key = prev_tl
                .filter(|prev| prev.rel_path == code_plan.code_dylib_rel_path)
                .map(|prev| prev.code_key.as_str());
            let code_link_res = link_target_cached_direct_with_two_layer(
                &LinkTargetSpec {
                    target,
                    is_dylib: true,
                    is_appex: false,
                    is_unit_test: false,
                    export_dynamic: spec.opts.emit_app_swiftmodule,
                    bundle_loader: None,
                    is_debug: spec.is_debug,
                    install_name: Some(&code_plan.code_dylib_install_name),
                    triple: spec.triple,
                    source_root: &spec.proj.source_root,
                    object_files: &spec.compiled.object_files,
                    built_deps: spec.built_deps,
                    dep_graph: Some(spec.proj),
                    spm_deps: &link_spm_deps,
                    force_load_spm_keys: None,
                    xcframeworks: &spec.inputs.resolved_xcframeworks,
                    out_path: &code_dylib_path,
                    prev_link_key: prev_code_key,
                    simulator_entitlements: None,
                },
                Some(&code_plan),
                spec.app_cas_ctx,
            );
            match code_link_res {
                Ok((code_key, code_changed, code_unstripped)) => {
                    let already_verified = !code_changed
                        && prev_tl.is_some_and(|prev| {
                            prev.rel_path == code_plan.code_dylib_rel_path
                                && prev.code_key == code_key
                        });
                    let verify_res = if already_verified {
                        Ok(())
                    } else {
                        two_layer::verify_two_layer_code_dylib_macho(&code_dylib_path)
                    };
                    if let Err(verify_err) = verify_res {
                        if direct_profile_enabled() {
                            eprintln!(
                                "[direct-profile] two-layer post-link verify failed; falling back to single executable: {verify_err:#}"
                            );
                        }
                        link_single_executable()?
                    } else {
                        let prev_stub_key = prev_tl.map(|prev| prev.stub_key.as_str());
                        let prev_stub_uuid = prev_tl.map(|prev| prev.stub_uuid.as_str());
                        let (stub_key, stub_uuid, stub_changed) =
                            two_layer::build_two_layer_thin_stub_cached(
                                &two_layer::TwoLayerThinStubSpec {
                                    product_name: &target.product_name,
                                    triple: spec.triple,
                                    source_root: &spec.proj.source_root,
                                    stub_ldflags: &code_plan.stub_ldflags,
                                    prev_stub_key,
                                    prev_stub_uuid,
                                    out_path: app_exec_path,
                                },
                                spec.app_cas_ctx,
                            )?;
                        let combined_key = hash_bytes_hex(
                            format!("two-layer-v2:{stub_key}:{code_key}").as_bytes(),
                        );
                        two_layer_staged = Some(TwoLayerStaged {
                            code_dylib_rel_path: code_plan.code_dylib_rel_path,
                            code_dylib_path: code_dylib_path.clone(),
                            code_key,
                            stub_key,
                            stub_uuid,
                            code_changed,
                        });
                        (
                            combined_key,
                            stub_changed || code_changed,
                            code_unstripped,
                            code_dylib_path,
                        )
                    }
                }
                Err(err) => {
                    if direct_profile_enabled() {
                        eprintln!(
                            "[direct-profile] two-layer code dylib link failed; falling back to single executable: {err:#}"
                        );
                    }
                    link_single_executable()?
                }
            }
        }
        two_layer::TwoLayerPlan::SingleExecutable { reason } => {
            if direct_profile_enabled()
                && !matches!(reason, two_layer::TwoLayerFallbackReason::PolicyDisabled)
            {
                eprintln!("[direct-profile] two-layer fallback to single executable: {reason:?}");
            }
            link_single_executable()?
        }
    };
    Ok(LinkedAppOutput {
        link_key,
        binary_changed,
        app_unstripped_macho,
        code_image_path,
        two_layer_staged,
        attempted_two_layer_rel,
    })
}

fn run_app_dsym_jobs(
    spec: &AppBundleAssembleSpec<'_>,
    short_version: String,
    unstripped_macho: PathBuf,
) -> Result<(Vec<PathBuf>, u64)> {
    let t_dsym = Instant::now();
    let main_dsym_job = DsymJob {
        bundle_name: spec.app_bundle_name.to_string(),
        exec_name: spec.target.product_name.clone(),
        bundle_id: spec.final_bundle_id.to_string(),
        short_version,
        macho_path: unstripped_macho,
    };
    let all_spm_deps: Vec<&BuiltDirectSpmTarget> = spec
        .inputs
        .target_spm_deps
        .iter()
        .chain(spec.inputs.transitive_dep_spm_deps.iter())
        .collect();
    let generated = generate_app_dsyms(
        spec.target,
        main_dsym_job,
        spec.built_deps,
        &all_spm_deps,
        spec.built_watch_companions,
        spec.products_dir,
        spec.app_cas_ctx,
    )?;
    Ok((generated, t_dsym.elapsed().as_millis() as u64))
}

fn join_dsym_thread(
    handle: std::thread::ScopedJoinHandle<'_, Result<(Vec<PathBuf>, u64)>>,
) -> Result<(Vec<PathBuf>, u64)> {
    let t_dsym_wait = Instant::now();
    let (paths, _thread_ms) = handle
        .join()
        .unwrap_or_else(|_| Err(anyhow::anyhow!("app dSYM generation thread panicked")))?;
    // Only non-overlapped join wait contributes to additive wall-clock `dsym_ms`.
    Ok((paths, t_dsym_wait.elapsed().as_millis() as u64))
}

struct StagedAppResourcesOut {
    res_key: String,
    resources_changed: bool,
    partial_assets_info: Dictionary,
    embedded: nested_embed::EmbeddedNestedOut,
    has_assets_car: bool,
    assets_ms: u64,
}

fn stage_app_resources_and_nested(
    spec: &AppBundleAssembleSpec<'_>,
    layout: &AppBundleLayout,
    code_image_path: &Path,
) -> Result<StagedAppResourcesOut> {
    let target = spec.target;
    let tc = spec.app_cas_ctx.tc;
    let prev_bstate = spec.prev_bstate;
    let t_assets = Instant::now();
    let res_key = compute_bundle_resources_digest_with_stat_cache(
        target,
        &spec.proj.source_root,
        spec.min_os,
        tc,
        &spec.inputs.device_families,
        &spec.inputs.dev_lang,
        Some(spec.app_cas_ctx.stat_cache),
    )?;
    let partial_cache_file = spec
        .state_root
        .join(format!("{}.partial.plist", target.module_name));
    let expect_assets_car = !target_asset_catalogs(target).is_empty() && prev_bstate.has_assets_car;
    let resources_changed = prev_bstate.resources_key != res_key
        || !partial_cache_file.is_file()
        || !layout.info_plist_path.is_file()
        || !bundle_resource_outputs_present(target, &layout.resources_dir, expect_assets_car);
    let populate_resources = || -> Result<Dictionary> {
        let (p, _) = populate_direct_bundle_resources(
            target,
            &spec.proj.source_root,
            &layout.resources_dir,
            spec.min_os,
            &spec.inputs.device_families,
            &spec.inputs.dev_lang,
            spec.app_cas_ctx,
        )?;
        write_entitlements_plist_file(&partial_cache_file, &p)?;
        Ok(p)
    };
    let (partial_assets_info, embedded) = if resources_changed
        && !embed_conflicts_with_target_resources(spec, layout)
    {
        let (res_out, emb_out) = std::thread::scope(|stage_s| {
            let emb_h = stage_s.spawn(|| embed_app_nested_bundles(spec, layout, code_image_path));
            let res_r = populate_resources();
            let emb_r = emb_h
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("nested bundle staging thread panicked")));
            (res_r, emb_r)
        });
        (res_out?, emb_out?)
    } else {
        let p = if resources_changed {
            populate_resources()?
        } else {
            read_plist_preserving_format(&partial_cache_file)
                .map(|(d, _)| d)
                .unwrap_or_default()
        };
        let emb = embed_app_nested_bundles(spec, layout, code_image_path)?;
        (p, emb)
    };
    let has_assets_car = layout.resources_dir.join("Assets.car").is_file();
    if !layout.pkg_info_path.is_file() {
        fs::write(&layout.pkg_info_path, b"APPL????")?;
    }
    Ok(StagedAppResourcesOut {
        res_key,
        resources_changed,
        partial_assets_info,
        embedded,
        has_assets_car,
        assets_ms: t_assets.elapsed().as_millis() as u64,
    })
}

struct PreparedAppMetadataOut {
    strip_tag: String,
    next_two_layer_state: Option<TwoLayerBuildState>,
    info_hash: String,
    info_changed: bool,
    app_intents_key: String,
    embedded_profile_bundle_ids: Vec<String>,
    effective_team: String,
    app_ent: Option<Dictionary>,
    sign_settings: xcloom_sign::SignSettings,
    bundle_digest: String,
    already_signed: bool,
    bundle_prep_ms: u64,
}

fn extract_and_record_app_intents(
    spec: &AppBundleAssembleSpec<'_>,
    layout: &AppBundleLayout,
    linked: &LinkedAppOutput,
    staged: &mut StagedAppResourcesOut,
) -> Result<String> {
    let target = spec.target;
    let static_meta = collect_static_appintents_metadata_files(
        &spec.inputs.target_spm_deps,
        Some((target, spec.built_deps)),
    );
    let key = extract_appintents_metadata_cached(
        &AppIntentsExtractSpec {
            target_name: &target.name,
            module_name: &target.module_name,
            bundle_id: Some(spec.final_bundle_id),
            info_plist_path: Some(&layout.info_plist_path),
            is_debug: spec.is_debug,
            min_os: spec.min_os,
            triple: spec.triple,
            source_root: &spec.proj.source_root,
            compile_cwd: spec
                .compiled
                .swift_compile_cwd
                .as_deref()
                .unwrap_or(&spec.proj.source_root),
            swift_sources: &spec.compiled.compiled_swift_sources,
            const_values_files: &spec.compiled.const_values_files,
            static_metadata_files: &static_meta,
            binary_file: &linked.app_unstripped_macho,
            dest_resources_dir: &layout.resources_dir,
        },
        spec.app_cas_ctx,
    )?
    .unwrap_or_default();
    if !key.is_empty() {
        if spec
            .prev_bstate
            .embedded_digests
            .get("__appintents")
            .map(String::as_str)
            != Some(key.as_str())
        {
            staged.resources_changed = true;
        }
        staged
            .embedded
            .embedded_digests
            .insert("__appintents".to_string(), key.clone());
    }
    Ok(key)
}

fn prepare_app_bundle_metadata_and_signing_state(
    spec: &AppBundleAssembleSpec<'_>,
    layout: &AppBundleLayout,
    linked: &mut LinkedAppOutput,
    staged: &mut StagedAppResourcesOut,
    pre_res_mutated_non_exec: bool,
) -> Result<PreparedAppMetadataOut> {
    let target = spec.target;
    let tc = spec.app_cas_ctx.tc;
    let app_dir = spec.app_dir;
    let prev_bstate = spec.prev_bstate;
    let t_bundle_prep = Instant::now();

    // Strip installed bundle executable in Release builds AFTER `dsymutil` extracts `.dSYM`
    // (or concurrently against the immutable CAS binary) and BEFORE `sign_bundle`.
    let strip_tag = if linked.two_layer_staged.is_some() {
        let strip_app =
            should_strip_installed_product(target, spec.is_debug, spec.opts.generate_dsyms);
        if strip_app {
            anyhow::bail!(
                "internal invariant violation: two-layer .dev is Debug-only and cannot run with strip_app=true"
            );
        }
        format_strip_tag(
            false,
            resolve_strip_style(target),
            should_strip_swift_symbols(target),
        )
    } else {
        let (tag, mutated) = super::pbx_compile::sync_and_strip_installed_macho(
            &super::pbx_compile::MachoStripSyncSpec {
                target,
                binary_path: &layout.exec_path,
                unstripped_macho: &linked.app_unstripped_macho,
                binary_changed: linked.binary_changed,
                prev_strip_tag: &prev_bstate.strip_tag,
                prev_signed_digest_empty: prev_bstate.signed_bundle_digest.is_empty(),
                is_debug: spec.is_debug,
                generate_dsyms: spec.opts.generate_dsyms,
                is_dylib_or_bundle: false,
            },
            spec.app_cas_ctx,
        )?;
        linked.binary_changed = mutated;
        tag
    };

    let mut info_dict = build_resolved_app_info_plist_with_manifest(
        target,
        spec.final_bundle_id,
        &target.marketing_version,
        &target.current_project_version,
        spec.min_os,
        &tc.sdk_version,
        Some(&tc.sdk_manifest),
    )?;
    merge_partial_info_plist(&mut info_dict, &staged.partial_assets_info);
    let next_two_layer_state = if let Some(ref tl) = linked.two_layer_staged {
        info_dict.insert(
            xcloom_core::macho::XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY.to_string(),
            PlistValue::String(tl.code_dylib_rel_path.clone()),
        );
        let prev_code_matches = prev_bstate.two_layer.as_ref().is_some_and(|prev| {
            prev.rel_path == tl.code_dylib_rel_path && prev.code_key == tl.code_key
        });
        if tl.code_changed || prev_bstate.signed_bundle_digest.is_empty() || !prev_code_matches {
            staged.embedded.nested_changed = true;
            staged
                .embedded
                .unsigned_nested_items
                .push(tl.code_dylib_path.clone());
        }
        if let Some(ref prev_tl) = prev_bstate.two_layer
            && prev_tl.rel_path != tl.code_dylib_rel_path
            && remove_stale_two_layer_dylib(app_dir, &prev_tl.rel_path)
        {
            staged.embedded.nested_changed = true;
        }
        Some(TwoLayerBuildState {
            rel_path: tl.code_dylib_rel_path.clone(),
            stub_key: tl.stub_key.clone(),
            stub_uuid: tl.stub_uuid.clone(),
            code_key: tl.code_key.clone(),
        })
    } else {
        let canonical_two_layer_rel = (spec.opts.dev_layout == DevLayout::TwoLayer)
            .then(|| two_layer::code_dylib_rel_path(&target.product_name));
        for stale_rel in prev_bstate
            .two_layer
            .as_ref()
            .map(|prev| prev.rel_path.as_str())
            .into_iter()
            .chain(linked.attempted_two_layer_rel.as_deref())
            .chain(canonical_two_layer_rel.as_deref())
        {
            if remove_stale_two_layer_dylib(app_dir, stale_rel) {
                staged.embedded.nested_changed = true;
            }
        }
        None
    };

    let (info_hash, info_changed) = sync_bundle_info_plist_if_changed(
        &layout.info_plist_path,
        &info_dict,
        tc.platform,
        &target.build_settings,
        &prev_bstate.info_plist_hash,
    )?;

    let app_intents_key = extract_and_record_app_intents(spec, layout, linked, staged)?;

    let initial_team = resolve_effective_team(
        spec.effective_team,
        spec.signing_material,
        spec.explicit_main_profile,
        target
            .build_settings
            .get("DEVELOPMENT_TEAM")
            .map(String::as_str),
    );
    let mut embedded_profile_bundle_ids: Vec<String> = Vec::new();
    for dep_id in &target.dependency_target_ids {
        if let Some(dep_art) = spec.built_deps.get(dep_id)
            && let Some(ref bid) = dep_art.embedded_profile_bundle_id
            && !embedded_profile_bundle_ids.contains(bid)
        {
            embedded_profile_bundle_ids.push(bid.clone());
        }
    }
    for bwc in spec.built_watch_companions {
        for bid in &bwc.embedded_profile_bundle_ids {
            if !embedded_profile_bundle_ids.contains(bid) {
                embedded_profile_bundle_ids.push(bid.clone());
            }
        }
    }

    let app_staged = stage_bundle_profile_and_entitlements(&BundleProfileStageSpec {
        target,
        bundle_dir: app_dir,
        bundle_id: spec.final_bundle_id,
        platform: tc.platform,
        signing_material: spec.signing_material,
        explicit_profile: spec.explicit_main_profile,
        candidate_profiles: spec.candidate_profiles,
        initial_team_id: &initial_team,
        prev_embedded_profile_digest: prev_bstate
            .embedded_digests
            .get("embedded.mobileprovision")
            .map(String::as_str),
        remove_stale_when_unmatched: true,
    })?;
    if app_staged.profile_changed {
        staged.embedded.nested_changed = true;
    }
    let mut bundle_profile_uuids = BTreeMap::new();
    if app_staged.profile_matched {
        staged.embedded.embedded_digests.insert(
            "embedded.mobileprovision".to_string(),
            app_staged.profile_digest.clone(),
        );
        bundle_profile_uuids.insert(
            spec.final_bundle_id.to_string(),
            app_staged.profile_uuid.clone(),
        );
        embedded_profile_bundle_ids.insert(0, spec.final_bundle_id.to_string());
    }
    let effective_team = app_staged.effective_team;
    let app_ent = app_staged.entitlements;
    if let Some(ref ent) = app_ent {
        staged
            .embedded
            .ent_map
            .insert(app_dir.to_path_buf(), ent.clone());
    }

    let ent_hash = hash_entitlements_map(&staged.embedded.ent_map, Some(app_dir));
    let sign_settings = super::signing::target_sign_settings(
        &target.build_settings,
        tc.platform,
        spec.signing_material,
    );
    let mut sign_id_dig = signing_identity_digest(
        spec.signing_material,
        &effective_team,
        &bundle_profile_uuids,
    );
    if sign_settings.hardened_runtime {
        sign_id_dig = hash_bytes_hex(format!("{sign_id_dig}:hardened-runtime").as_bytes());
    }
    if !prev_bstate.signed_bundle_digest.is_empty()
        && prev_bstate
            .embedded_digests
            .get("__sign_identity")
            .map(String::as_str)
            != Some(sign_id_dig.as_str())
    {
        staged.embedded.nested_changed = true;
        staged.embedded.all_appex_presigned = false;
    }
    staged
        .embedded
        .embedded_digests
        .insert("__sign_identity".to_string(), sign_id_dig.clone());
    let bundle_digest = hash_bytes_hex(
        format!(
            "signed-app-v4:{}:{}:{info_hash}:{ent_hash}:{}:{sign_id_dig}:{app_intents_key}:{strip_tag}:{:?}:{:?}",
            linked.link_key,
            staged.res_key,
            app_staged.profile_digest,
            staged.embedded.embedded_digests,
            next_two_layer_state
        )
        .as_bytes(),
    );
    let mut already_signed = should_skip_host_app_signing(&HostAppSignSkipInput {
        prev_signed_digest: &prev_bstate.signed_bundle_digest,
        bundle_digest: &bundle_digest,
        code_resources_exists: layout.code_resources_path.is_file(),
        pre_res_mutated_non_exec,
        nested_changed: staged.embedded.nested_changed,
        resources_changed: staged.resources_changed,
        info_changed,
        binary_changed: linked.binary_changed,
    });
    if !already_signed
        && spec.trusted_scripts
        && target.shell_script_phases.iter().any(|p| {
            matches!(
                p.stage,
                PbxScriptStage::PreResources | PbxScriptStage::PostLink
            )
        })
        && !prev_bstate.signed_bundle_digest.is_empty()
        && layout.code_resources_path.is_file()
        && !pre_res_mutated_non_exec
        && !staged.embedded.nested_changed
        && !staged.resources_changed
        && !info_changed
        && !linked.binary_changed
    {
        already_signed = true;
    }

    Ok(PreparedAppMetadataOut {
        strip_tag,
        next_two_layer_state,
        info_hash,
        info_changed,
        app_intents_key,
        embedded_profile_bundle_ids,
        effective_team,
        app_ent,
        sign_settings,
        bundle_digest,
        already_signed,
        bundle_prep_ms: t_bundle_prep.elapsed().as_millis() as u64,
    })
}

pub(super) fn assemble_and_sign_app_bundle(
    spec: &AppBundleAssembleSpec<'_>,
    timings: &mut MacosDirectPhaseTimingsMs,
) -> Result<AppBundleAssembleOut> {
    let target = spec.target;
    let tc = spec.app_cas_ctx.tc;
    let app_dir = spec.app_dir;
    let prev_bstate = spec.prev_bstate;
    let layout = AppBundleLayout::new(app_dir, &target.product_name, tc.platform);
    layout.ensure_dirs()?;
    // Retire old copies before the linker, scripts or embeds can reuse their names.
    let copied_app_resources =
        prev_bstate.reconcile_app_resources(app_dir, &layout.resources_dir, target)?;

    let sim_embedded_ent = resolve_simulator_embedded_entitlements(
        target,
        spec.effective_team,
        spec.final_bundle_id,
        tc.platform,
    )?;

    let t_link = Instant::now();
    let mut linked =
        link_app_executable_or_two_layer(spec, &layout.exec_path, sim_embedded_ent.as_ref())?;
    timings.link_ms += t_link.elapsed().as_millis() as u64;

    let want_app_dsym =
        spec.opts.generate_dsyms || crate::pbxproj_build::debug_info_mode(target, spec.is_debug).1;
    let has_post_link_scripts = spec.trusted_scripts
        && target
            .shell_script_phases
            .iter()
            .any(|p| p.stage == PbxScriptStage::PostLink);
    // Overlap `dsymutil` with resource staging, nested bundle embedding, strip, Info.plist, and
    // codesign whenever `app_unstripped_macho` points to the immutable CAS binary.
    let overlap_dsym = want_app_dsym && linked.app_unstripped_macho != linked.code_image_path;

    // Run any PreResources shell scripts before spawning `dsymutil` so arbitrary user scripts
    // operating in `BUILT_PRODUCTS_DIR` (`spec.products_dir`) never race with `*.dSYM` writes.
    let bundle_root_code_rel = linked
        .two_layer_staged
        .as_ref()
        .map(|s| s.code_dylib_rel_path.clone());
    let code_image_path = linked.code_image_path.clone();
    let script_bins = ScriptBinaryTargets {
        app_exec_path: &layout.exec_path,
        code_image_path: &code_image_path,
        bundle_root_code_rel: bundle_root_code_rel.as_deref(),
    };
    let mut pre_res_mutated_code = false;
    let (pre_res_scripts_ms, pre_res_mutated_non_exec) = run_app_pre_resources_scripts(
        spec,
        &layout,
        &script_bins,
        &mut linked.binary_changed,
        &mut pre_res_mutated_code,
    )?;
    if pre_res_mutated_code && let Some(ref mut staged) = linked.two_layer_staged {
        staged.code_changed = true;
    }
    timings.scripts_ms = timings.scripts_ms.saturating_add(pre_res_scripts_ms);

    let (dsym_paths, dsym_elapsed_ms, meta) = std::thread::scope(|phase5| -> Result<_> {
        let mut dsym_handle = overlap_dsym.then(|| {
            let short_ver = target.marketing_version.clone();
            let unstripped = linked.app_unstripped_macho.clone();
            phase5.spawn(move || run_app_dsym_jobs(spec, short_ver, unstripped))
        });

        let mut staged = stage_app_resources_and_nested(spec, &layout, &code_image_path)?;
        timings.assets_ms += staged.assets_ms;

        let mut dsym_paths = Vec::new();
        let mut dsym_ms = 0u64;
        if want_app_dsym && !overlap_dsym {
            let (paths, elapsed) = run_app_dsym_jobs(
                spec,
                target.marketing_version.clone(),
                linked.app_unstripped_macho.clone(),
            )?;
            dsym_paths = paths;
            dsym_ms = elapsed;
        }

        let mut meta = prepare_app_bundle_metadata_and_signing_state(
            spec,
            &layout,
            &mut linked,
            &mut staged,
            pre_res_mutated_non_exec,
        )?;
        let _ = &meta.app_intents_key;

        if has_post_link_scripts && let Some(h) = dsym_handle.take() {
            let (paths, wait_ms) = join_dsym_thread(h)?;
            dsym_paths = paths;
            dsym_ms = dsym_ms.saturating_add(wait_ms);
        }

        let PostLinkScriptsOut {
            elapsed_ms: post_link_scripts_ms,
            presigned_appex_touched,
            scripts_mutated_non_exec,
            post_script_tree_stat,
            post_script_tree_digest,
        } = run_app_post_link_scripts(
            spec,
            &layout,
            &script_bins,
            &mut PostLinkMutationState {
                presigned_appex_paths: &staged.embedded.presigned_appex_paths,
                spm_bundle_dsts: &staged.embedded.spm_bundle_dsts,
                pre_res_mutated_non_exec,
                resources_changed: staged.resources_changed,
                info_changed: meta.info_changed,
                binary_changed: &mut linked.binary_changed,
                nested_changed: &mut staged.embedded.nested_changed,
                unsigned_nested_items: &mut staged.embedded.unsigned_nested_items,
                already_signed: &mut meta.already_signed,
                bundle_digest: &mut meta.bundle_digest,
            },
        )?;
        timings.scripts_ms = timings.scripts_ms.saturating_add(post_link_scripts_ms);
        let scripts_ms = pre_res_scripts_ms.saturating_add(post_link_scripts_ms);

        let nested_bundle_policy = NestedFrameworkResourceBundlePolicy::from_listed_bundles(
            staged.embedded.nested_signed_resource_bundles,
        );
        let t_sign = Instant::now();
        let sign_out = sign_bundle_with_policy(
            app_dir,
            spec.opts.code_sign,
            &meta.effective_team,
            spec.signing_material,
            &meta.sign_settings,
            &nested_bundle_policy,
            BundleSignMode::HostAppIncremental {
                already_signed: meta.already_signed,
                nested_changed: staged.embedded.nested_changed,
                resources_changed: staged.resources_changed,
                info_changed: meta.info_changed,
                binary_changed: linked.binary_changed,
                scripts_mutated_non_exec,
                prev_signed_digest: &prev_bstate.signed_bundle_digest,
                all_appex_presigned: staged.embedded.all_appex_presigned,
                staged_dynamic_xcf: staged.embedded.staged_dynamic_xcf,
                presigned_appex_touched,
                unsigned_nested_items: staged.embedded.unsigned_nested_items,
                unsigned_copies: target
                    .copy_files
                    .iter()
                    .filter(|c| !c.code_sign_on_copy)
                    .filter_map(|c| {
                        super::copy_files_embed::bundle_rel(c).map(|rel| (c, app_dir.join(rel)))
                    })
                    .collect(),
                app_entitlements: meta.app_ent.clone(),
                entitlements_map: &staged.embedded.ent_map,
                cas_root: Some(spec.app_cas_ctx.effective_signed_cas_root()),
                bundle_digest: &meta.bundle_digest,
                bundle_leaf: spec.app_bundle_name,
                counters: Some(spec.app_cas_ctx.counters),
            },
        )?;
        let sign_ms = t_sign.elapsed().as_millis() as u64;
        if !linked_output_is_executable(&layout.exec_path) {
            anyhow::bail!(
                "application target '{}' finished signing without expected executable at {}",
                target.name,
                layout.exec_path.display()
            );
        }
        if direct_profile_enabled() {
            eprintln!(
                "[direct-profile] app_bundle_sign total_ms={} prep_ms={} scripts_ms={} sign_ms={} sign_path={} already_signed={} info_changed={} binary_changed={} res_changed={} nested_changed={} scripts_mut_ne={} presigned_touched={}",
                meta.bundle_prep_ms.saturating_add(sign_ms),
                meta.bundle_prep_ms,
                scripts_ms,
                sign_ms,
                sign_out.path_label,
                meta.already_signed,
                meta.info_changed,
                linked.binary_changed,
                staged.resources_changed,
                staged.embedded.nested_changed,
                scripts_mutated_non_exec,
                presigned_appex_touched
            );
        }

        save_bundle_state(
            spec.bundle_state_path,
            &BundleIncrementalState {
                link_key: linked.link_key.clone(),
                resources_key: staged.res_key,
                copied_app_resources,
                info_plist_hash: meta.info_hash,
                embedded_digests: staged.embedded.embedded_digests,
                signed_bundle_digest: if spec.opts.code_sign {
                    meta.bundle_digest
                } else {
                    String::new()
                },
                strip_tag: meta.strip_tag,
                has_assets_car: staged.has_assets_car,
                post_script_tree_stat,
                post_script_tree_digest,
                two_layer: meta.next_two_layer_state,
            },
        )?;
        let sign_and_save_ms = t_sign.elapsed().as_millis() as u64;
        timings.bundle_sign_ms = timings
            .bundle_sign_ms
            .saturating_add(meta.bundle_prep_ms)
            .saturating_add(sign_and_save_ms);

        if let Some(h) = dsym_handle.take() {
            let (paths, wait_ms) = join_dsym_thread(h)?;
            dsym_paths = paths;
            dsym_ms = dsym_ms.saturating_add(wait_ms);
        }
        Ok((
            dsym_paths,
            dsym_ms,
            (
                meta.embedded_profile_bundle_ids,
                meta.app_ent,
                staged.embedded.ent_map,
                meta.sign_settings,
                meta.effective_team,
            ),
        ))
    })?;
    timings.dsym_ms = timings.dsym_ms.saturating_add(dsym_elapsed_ms);

    let (
        embedded_profile_bundle_ids,
        app_entitlements,
        entitlements_map,
        sign_settings,
        effective_team,
    ) = meta;
    Ok(AppBundleAssembleOut {
        code_image_path,
        dsym_paths,
        embedded_profile_bundle_ids,
        app_entitlements,
        entitlements_map,
        sign_settings,
        effective_team,
    })
}

fn remove_stale_two_layer_dylib(app_dir: &Path, rel: &str) -> bool {
    let trimmed = rel.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || Path::new(trimmed)
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return false;
    }
    let path = app_dir.join(trimmed);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    fs::remove_file(&path).is_ok()
}

pub(super) struct DebugAppHotIndexSpec<'a> {
    pub(super) opts: &'a MacosDirectBuildOptions,
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) proj: &'a PbxProject,
    pub(super) app_ctx: &'a DirectBuildCtx<'a>,
    pub(super) swift_files: &'a [&'a PbxSourceFile],
    pub(super) inputs: TargetCompileInputs,
    pub(super) compiled: CompiledMainAppObjects,
    pub(super) built_deps: &'a BTreeMap<String, BuiltDirectTarget>,
    pub(super) spm_compiled: &'a CompiledSpmGraphOut,
    pub(super) min_os: &'a str,
    pub(super) triple: &'a str,
    pub(super) app_dir: &'a Path,
    pub(super) app_exec_path: &'a Path,
}

pub(super) fn persist_debug_app_hot_index(spec: DebugAppHotIndexSpec<'_>) {
    let DebugAppHotIndexSpec {
        opts,
        target,
        proj,
        app_ctx,
        swift_files,
        inputs,
        compiled,
        built_deps,
        spm_compiled,
        min_os,
        triple,
        app_dir,
        app_exec_path,
    } = spec;
    let enable_testability =
        super::swift_settings::swift_enable_testability(&target.build_settings, true);
    let mut app_src_dirs: Vec<PathBuf> = Vec::new();
    for sf in swift_files {
        if let Some(parent) = sf.path.parent() {
            let pb = parent.to_path_buf();
            if !app_src_dirs.contains(&pb) {
                app_src_dirs.push(pb);
            }
        }
    }
    let main_hot_entry = compiled.swift_base_flags.map(|base_flags| {
        let mut swift_rels: Vec<String> = swift_files
            .iter()
            .map(|s| display_rel(&s.path, &proj.source_root))
            .collect();
        swift_rels.sort();
        let dep_smod_dirs: Vec<PathBuf> = inputs
            .dep_swiftmodules
            .iter()
            .map(|(_, d, _)| d.clone())
            .collect();
        build_hot_target_entry(DirectHotTargetBuildSpec {
            target_name: &target.name,
            module_name: &target.module_name,
            triple,
            tc: app_ctx.tc,
            min_os,
            is_appex: false,
            application_extension_api_only: target_application_extension_api_only(target, false),
            is_local_spm: false,
            target_kind: HotTargetKind::Application,
            enable_testability,
            source_root: &proj.source_root,
            target_source_dirs: app_src_dirs,
            swift_files_rel: swift_rels,
            extra_generated_swift: compiled.extra_generated_swift,
            base_flags,
            header_dirs: inputs.effective_header_dirs,
            bridging_header: target.bridging_header.clone(),
            dep_swiftmodule_dirs: dep_smod_dirs,
            dep_modulemaps: inputs.dep_modulemaps,
            app_bundle_path: app_dir.to_path_buf(),
            executable_path: app_exec_path.to_path_buf(),
            inc_dir: compiled.swift_inc_dir,
            dep_search_args: compiled.swift_dep_search_args,
            header_and_bridge_args: compiled.swift_header_and_bridge_args,
            stat_cache: Some(app_ctx.stat_cache),
        })
    });
    persist_app_hot_index(PersistAppHotIndexSpec {
        opts,
        source_root: &proj.source_root,
        ctx: app_ctx,
        proj_and_app: Some((proj, target)),
        main_hot_entry,
        built_deps,
        spm_compiled,
        app_paths: (app_dir, app_exec_path),
    });
}

#[cfg(test)]
#[path = "app_bundle_tests.rs"]
mod macos_bundle_layout_tests;
