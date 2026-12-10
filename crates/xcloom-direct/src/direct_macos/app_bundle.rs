//! Main application bundle assembly (nested items are embedded by `nested_embed`), dSYM/AppIntents generation,
//! PostLink script tracking, incremental signing, and debug hot-index persistence.

use super::*;
use crate::direct_profile_enabled;
use crate::pbxproj_build::{
    build_resolved_app_info_plist_with_manifest, display_rel, PbxProject, PbxScriptStage,
    PbxSourceFile, ResolvedPbxTarget,
};
use crate::xcframework::{
    stage_dynamic_xcframework_into_app, stage_static_xcframework_stub_into_app,
    ResolvedXcFrameworkSlice, XcFrameworkLinkage,
};
use anyhow::Result;
use plist::{Dictionary, Value as PlistValue};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_car::merge_partial_info_plist;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_sign::{write_entitlements_plist_file, ProvisioningProfileMeta, SigningMaterial};
mod nested_embed;
#[cfg(test)]
pub(super) use nested_embed::embedded_bundle_disk_path;
pub(super) use nested_embed::{
    bundle_swift_stdlib_scan_folders, compile_codeless_framework_stub_cached,
    embed_app_nested_bundles, embed_conflicts_with_target_resources, embed_spm_dynamic_frameworks,
    embed_swift_stdlib_dylibs, prune_stale_embedded_bundles, should_embed_static_xcf_stub,
    target_always_embed_swift_stdlib, SpmDynFwEmbedPolicy, SpmDynFwEmbedSpec, SwiftStdlibEmbedSpec,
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

#[allow(clippy::too_many_arguments)]
pub(super) fn should_skip_host_app_signing(
    prev_signed_digest: &str,
    bundle_digest: &str,
    code_resources_exists: bool,
    pre_res_mutated_non_exec: bool,
    nested_changed: bool,
    resources_changed: bool,
    info_changed: bool,
    binary_changed: bool,
) -> bool {
    !bundle_digest.is_empty()
        && prev_signed_digest == bundle_digest
        && code_resources_exists
        && !pre_res_mutated_non_exec
        && !nested_changed
        && !resources_changed
        && !info_changed
        && !binary_changed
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
    let exec_before = bins
        .app_exec_path
        .is_file()
        .then(|| {
            spec.app_cas_ctx
                .stat_cache
                .hash_file(bins.app_exec_path)
                .ok()
        })
        .flatten();
    let code_before = (bins.code_image_path != bins.app_exec_path
        && bins.code_image_path.is_file())
    .then(|| {
        spec.app_cas_ctx
            .stat_cache
            .hash_file(bins.code_image_path)
            .ok()
    })
    .flatten();
    let pr_summary = run_trusted_shell_script_phases(
        &target.shell_script_phases,
        PbxScriptStage::PreResources,
        &ScriptPhaseEnv {
            target,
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
        },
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

#[allow(clippy::too_many_arguments)]
fn run_app_post_link_scripts(
    spec: &AppBundleAssembleSpec<'_>,
    layout: &AppBundleLayout,
    bins: &ScriptBinaryTargets<'_>,
    presigned_appex_paths: &[PathBuf],
    spm_bundle_dsts: &[PathBuf],
    pre_res_mutated_non_exec: bool,
    resources_changed: bool,
    info_changed: bool,
    binary_changed: &mut bool,
    nested_changed: &mut bool,
    unsigned_nested_items: &mut Vec<PathBuf>,
    already_signed: &mut bool,
    bundle_digest: &mut String,
) -> Result<PostLinkScriptsOut> {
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
        let exec_before = bins
            .app_exec_path
            .is_file()
            .then(|| {
                spec.app_cas_ctx
                    .stat_cache
                    .hash_file(bins.app_exec_path)
                    .ok()
            })
            .flatten();
        let code_before = (bins.code_image_path != bins.app_exec_path
            && bins.code_image_path.is_file())
        .then(|| {
            spec.app_cas_ctx
                .stat_cache
                .hash_file(bins.code_image_path)
                .ok()
        })
        .flatten();
        let appex_snaps_before: Vec<(PathBuf, DirTreeStatSig)> = presigned_appex_paths
            .iter()
            .map(|p| (p.clone(), dir_tree_stat_signature(p)))
            .collect();
        let pl_summary = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            PbxScriptStage::PostLink,
            &ScriptPhaseEnv {
                target,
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
            },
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
    let app_exec_path = layout.exec_path.clone();

    let sim_embedded_ent = resolve_simulator_embedded_entitlements(
        target,
        spec.effective_team,
        spec.final_bundle_id,
        tc.platform,
    )?;

    let t_link = Instant::now();
    let two_layer_plan =
        two_layer::resolve_app_two_layer_plan(&two_layer::ResolveAppTwoLayerSpec {
            target,
            proj: spec.proj,
            opts: spec.opts,
            is_debug: spec.is_debug,
            ctx: spec.app_cas_ctx,
        })?;
    struct TwoLayerStaged {
        code_dylib_rel_path: String,
        code_dylib_path: PathBuf,
        code_key: String,
        stub_key: String,
        stub_uuid: String,
        code_changed: bool,
    }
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
                spm_deps: &spec.inputs.target_spm_deps,
                force_load_spm_keys: None,
                xcframeworks: &spec.inputs.resolved_xcframeworks,
                out_path: &app_exec_path,
                prev_link_key: Some(&prev_bstate.link_key),
                simulator_entitlements: sim_embedded_ent.as_ref(),
            },
            spec.app_cas_ctx,
        )?;
        Ok((lk, ch, unstripped, app_exec_path.clone()))
    };
    let mut two_layer_staged: Option<TwoLayerStaged> = None;
    let mut attempted_two_layer_rel: Option<String> = None;
    let (link_key, mut binary_changed, app_unstripped_macho, code_image_path) = match two_layer_plan
    {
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
                    spm_deps: &spec.inputs.target_spm_deps,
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
                                    out_path: &app_exec_path,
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
    timings.link_ms += t_link.elapsed().as_millis() as u64;

    let final_short_ver = target.marketing_version.clone();
    let final_build_num = target.current_project_version.clone();
    let want_app_dsym =
        spec.opts.generate_dsyms || crate::pbxproj_build::debug_info_mode(target, spec.is_debug).1;
    let has_post_link_scripts = spec.trusted_scripts
        && target
            .shell_script_phases
            .iter()
            .any(|p| p.stage == PbxScriptStage::PostLink);
    // Overlap `dsymutil` with resource staging, nested bundle embedding, strip, Info.plist, and
    // codesign whenever `app_unstripped_macho` points to the immutable CAS binary.
    let overlap_dsym = want_app_dsym && app_unstripped_macho != code_image_path;

    // Run any PreResources shell scripts before spawning `dsymutil` so arbitrary user scripts
    // operating in `BUILT_PRODUCTS_DIR` (`spec.products_dir`) never race with `*.dSYM` writes.
    let bundle_root_code_rel = two_layer_staged
        .as_ref()
        .map(|s| s.code_dylib_rel_path.clone());
    let script_bins = ScriptBinaryTargets {
        app_exec_path: &app_exec_path,
        code_image_path: &code_image_path,
        bundle_root_code_rel: bundle_root_code_rel.as_deref(),
    };
    let mut pre_res_mutated_code = false;
    let (pre_res_scripts_ms, pre_res_mutated_non_exec) = run_app_pre_resources_scripts(
        spec,
        &layout,
        &script_bins,
        &mut binary_changed,
        &mut pre_res_mutated_code,
    )?;
    if pre_res_mutated_code && let Some(ref mut staged) = two_layer_staged {
        staged.code_changed = true;
    }
    timings.scripts_ms = timings.scripts_ms.saturating_add(pre_res_scripts_ms);

    type Phase5ScopeOut = (
        Vec<PathBuf>,
        u64,
        Vec<String>,
        Option<Dictionary>,
        BTreeMap<PathBuf, Dictionary>,
        xcloom_sign::SignSettings,
        String,
    );
    let (
        dsym_paths,
        dsym_elapsed_ms,
        embedded_profile_bundle_ids,
        app_entitlements,
        entitlements_map,
        sign_settings,
        effective_team,
    ) = std::thread::scope(|phase5| -> Result<Phase5ScopeOut> {
        let mut dsym_handle = overlap_dsym.then(|| {
            let short_ver = final_short_ver.clone();
            let unstripped = app_unstripped_macho.clone();
            let layout_exec_name = target.product_name.clone();
            phase5.spawn(move || -> Result<(Vec<PathBuf>, u64)> {
                let t_dsym = Instant::now();
                let main_dsym_job = DsymJob {
                    bundle_name: spec.app_bundle_name.to_string(),
                    exec_name: layout_exec_name,
                    bundle_id: spec.final_bundle_id.to_string(),
                    short_version: short_ver,
                    macho_path: unstripped,
                };
                let all_spm_deps: Vec<&BuiltDirectSpmTarget> = spec
                    .inputs
                    .target_spm_deps
                    .iter()
                    .chain(spec.inputs.transitive_dep_spm_deps.iter())
                    .collect();
                let generated = generate_app_dsyms(
                    target,
                    main_dsym_job,
                    spec.built_deps,
                    &all_spm_deps,
                    spec.built_watch_companions,
                    spec.products_dir,
                    spec.app_cas_ctx,
                )?;
                Ok((generated, t_dsym.elapsed().as_millis() as u64))
            })
        });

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
        let expect_assets_car =
            !target_asset_catalogs(target).is_empty() && prev_bstate.has_assets_car;
        let mut resources_changed = prev_bstate.resources_key != res_key
            || !partial_cache_file.is_file()
            || !layout.info_plist_path.is_file()
            || !bundle_resource_outputs_present(target, &layout.resources_dir, expect_assets_car);
        let (partial_assets_info, mut embedded) =
            if resources_changed && !embed_conflicts_with_target_resources(spec, &layout) {
                let (res_out, emb_out) = std::thread::scope(|stage_s| {
                    let emb_h =
                        stage_s.spawn(|| embed_app_nested_bundles(spec, &layout, &code_image_path));
                    let res_r = (|| -> Result<Dictionary> {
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
                    })();
                    let emb_r = emb_h.join().unwrap_or_else(|_| {
                        Err(anyhow::anyhow!("nested bundle staging thread panicked"))
                    });
                    (res_r, emb_r)
                });
                (res_out?, emb_out?)
            } else {
                let p = if resources_changed {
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
                    p
                } else {
                    read_plist_preserving_format(&partial_cache_file)
                        .map(|(d, _)| d)
                        .unwrap_or_default()
                };
                let emb = embed_app_nested_bundles(spec, &layout, &code_image_path)?;
                (p, emb)
            };
        let has_assets_car = layout.resources_dir.join("Assets.car").is_file();
        timings.assets_ms += t_assets.elapsed().as_millis() as u64;

        let pkg_info = &layout.pkg_info_path;
        if !pkg_info.is_file() {
            fs::write(pkg_info, b"APPL????")?;
        }

        let mut dsym_paths = Vec::new();
        let mut dsym_ms = 0u64;
        if want_app_dsym && !overlap_dsym {
            let t_dsym = Instant::now();
            let main_dsym_job = DsymJob {
                bundle_name: spec.app_bundle_name.to_string(),
                exec_name: target.product_name.clone(),
                bundle_id: spec.final_bundle_id.to_string(),
                short_version: final_short_ver.clone(),
                macho_path: app_unstripped_macho.clone(),
            };
            let all_spm_deps: Vec<&BuiltDirectSpmTarget> = spec
                .inputs
                .target_spm_deps
                .iter()
                .chain(spec.inputs.transitive_dep_spm_deps.iter())
                .collect();
            dsym_paths = generate_app_dsyms(
                target,
                main_dsym_job,
                spec.built_deps,
                &all_spm_deps,
                spec.built_watch_companions,
                spec.products_dir,
                spec.app_cas_ctx,
            )?;
            dsym_ms = t_dsym.elapsed().as_millis() as u64;
        }

        // Start non-overlapping bundle prep timing AFTER assets staging and synchronous dSYM.
        let t_bundle_prep = Instant::now();

        // Strip installed bundle executable in Release builds AFTER `dsymutil` extracts `.dSYM`
        // (or concurrently against the immutable CAS binary) and BEFORE `sign_bundle`.
        let strip_app =
            should_strip_installed_product(target, spec.is_debug, spec.opts.generate_dsyms);
        let strip_style = resolve_strip_style(target);
        let strip_swift_symbols = should_strip_swift_symbols(target);
        let strip_tag = format_strip_tag(strip_app, strip_style, strip_swift_symbols);
        let strip_mode_changed = prev_bstate.strip_tag != strip_tag;
        if two_layer_staged.is_some() {
            if strip_app {
                anyhow::bail!(
                    "internal invariant violation: two-layer .dev is Debug-only and cannot run with strip_app=true"
                );
            }
        } else {
            if strip_mode_changed
                && !binary_changed
                && app_unstripped_macho != app_exec_path
                && app_unstripped_macho.is_file()
            {
                clone_or_copy_entry(&app_unstripped_macho, &app_exec_path)?;
                set_exec_permissions(&app_exec_path)?;
                binary_changed = true;
            }
            if strip_app
                && (binary_changed
                    || strip_mode_changed
                    || prev_bstate.signed_bundle_digest.is_empty())
            {
                strip_installed_macho_in_place(
                    &app_exec_path,
                    strip_style,
                    false,
                    strip_swift_symbols,
                    tc,
                    spec.app_cas_ctx.sandbox,
                )?;
                binary_changed = true;
            }
        }

        let mut info_dict = build_resolved_app_info_plist_with_manifest(
            target,
            spec.final_bundle_id,
            &final_short_ver,
            &final_build_num,
            spec.min_os,
            &tc.sdk_version,
            Some(&tc.sdk_manifest),
        )?;
        merge_partial_info_plist(&mut info_dict, &partial_assets_info);
        let next_two_layer_state = if let Some(ref staged) = two_layer_staged {
            info_dict.insert(
                xcloom_core::macho::XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY.to_string(),
                PlistValue::String(staged.code_dylib_rel_path.clone()),
            );
            let prev_code_matches = prev_bstate.two_layer.as_ref().is_some_and(|prev| {
                prev.rel_path == staged.code_dylib_rel_path && prev.code_key == staged.code_key
            });
            if staged.code_changed
                || prev_bstate.signed_bundle_digest.is_empty()
                || !prev_code_matches
            {
                embedded.nested_changed = true;
                embedded
                    .unsigned_nested_items
                    .push(staged.code_dylib_path.clone());
            }
            if let Some(ref prev_tl) = prev_bstate.two_layer
                && prev_tl.rel_path != staged.code_dylib_rel_path
                && remove_stale_two_layer_dylib(app_dir, &prev_tl.rel_path)
            {
                embedded.nested_changed = true;
            }
            Some(TwoLayerBuildState {
                rel_path: staged.code_dylib_rel_path.clone(),
                stub_key: staged.stub_key.clone(),
                stub_uuid: staged.stub_uuid.clone(),
                code_key: staged.code_key.clone(),
            })
        } else {
            // Single canonical post-link reconcile: clean up any previous, failed-attempt, or
            // interrupted-build orphaned two-layer code dylib whenever this build resolves to a
            // single executable.
            let canonical_two_layer_rel = (spec.opts.dev_layout == DevLayout::TwoLayer)
                .then(|| two_layer::code_dylib_rel_path(&target.product_name));
            for stale_rel in prev_bstate
                .two_layer
                .as_ref()
                .map(|prev| prev.rel_path.as_str())
                .into_iter()
                .chain(attempted_two_layer_rel.as_deref())
                .chain(canonical_two_layer_rel.as_deref())
            {
                if remove_stale_two_layer_dylib(app_dir, stale_rel) {
                    embedded.nested_changed = true;
                }
            }
            None
        };
        let info_format = target
            .build_settings
            .get("INFOPLIST_OUTPUT_FORMAT")
            .map(String::as_str);
        let info_is_binary = should_write_binary_info_plist(tc.platform, info_format);
        let mut plist_buf = Vec::new();
        plist_buf.push(u8::from(info_is_binary));
        plist::to_writer_xml(&mut plist_buf, &PlistValue::Dictionary(info_dict.clone()))?;
        let info_hash = hash_bytes_hex(&plist_buf);
        let app_info_plist_path = layout.info_plist_path.clone();
        let info_changed =
            prev_bstate.info_plist_hash != info_hash || !app_info_plist_path.is_file();
        if info_changed {
            write_bundle_info_plist_file(
                &app_info_plist_path,
                &info_dict,
                tc.platform,
                info_format,
            )?;
        }

        let app_res_dest = layout.resources_dir.clone();
        let app_intents_key = extract_appintents_metadata_cached(
            &AppIntentsExtractSpec {
                target_name: &target.name,
                module_name: &target.module_name,
                bundle_id: Some(spec.final_bundle_id),
                info_plist_path: Some(&app_info_plist_path),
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
                binary_file: &app_unstripped_macho,
                dest_resources_dir: &app_res_dest,
            },
            spec.app_cas_ctx,
        )?
        .unwrap_or_default();
        if !app_intents_key.is_empty()
            && prev_bstate
                .embedded_digests
                .get("__appintents")
                .map(String::as_str)
                != Some(app_intents_key.as_str())
        {
            resources_changed = true;
        }
        if !app_intents_key.is_empty() {
            embedded
                .embedded_digests
                .insert("__appintents".to_string(), app_intents_key.clone());
        }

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
            embedded.nested_changed = true;
        }
        let mut bundle_profile_uuids = BTreeMap::new();
        if app_staged.profile_matched {
            embedded.embedded_digests.insert(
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
            embedded.ent_map.insert(app_dir.to_path_buf(), ent.clone());
        }

        let ent_hash = hash_entitlements_map(&embedded.ent_map, Some(app_dir));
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
            embedded.nested_changed = true;
            embedded.all_appex_presigned = false;
        }
        embedded
            .embedded_digests
            .insert("__sign_identity".to_string(), sign_id_dig.clone());
        let mut bundle_digest = hash_bytes_hex(
                format!(
                    "signed-app-v4:{link_key}:{res_key}:{info_hash}:{ent_hash}:{}:{sign_id_dig}:{app_intents_key}:{strip_tag}:{:?}:{:?}",
                    app_staged.profile_digest, embedded.embedded_digests, next_two_layer_state
                )
                .as_bytes(),
            );
        let mut already_signed = should_skip_host_app_signing(
            &prev_bstate.signed_bundle_digest,
            &bundle_digest,
            layout.code_resources_path.is_file(),
            pre_res_mutated_non_exec,
            embedded.nested_changed,
            resources_changed,
            info_changed,
            binary_changed,
        );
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
            && !embedded.nested_changed
            && !resources_changed
            && !info_changed
            && !binary_changed
        {
            already_signed = true;
        }

        let bundle_prep_ms = t_bundle_prep.elapsed().as_millis() as u64;

        if has_post_link_scripts && let Some(h) = dsym_handle.take() {
            let t_dsym_wait = Instant::now();
            let (paths, _thread_ms) = h
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("app dSYM generation thread panicked")))?;
            dsym_paths = paths;
            // Only non-overlapped join wait contributes to additive wall-clock `dsym_ms`.
            dsym_ms = dsym_ms.saturating_add(t_dsym_wait.elapsed().as_millis() as u64);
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
            &embedded.presigned_appex_paths,
            &embedded.spm_bundle_dsts,
            pre_res_mutated_non_exec,
            resources_changed,
            info_changed,
            &mut binary_changed,
            &mut embedded.nested_changed,
            &mut embedded.unsigned_nested_items,
            &mut already_signed,
            &mut bundle_digest,
        )?;
        timings.scripts_ms = timings.scripts_ms.saturating_add(post_link_scripts_ms);
        let scripts_ms = pre_res_scripts_ms.saturating_add(post_link_scripts_ms);

        let t_sign = Instant::now();
        let sign_out = sign_bundle(
            app_dir,
            spec.opts.code_sign,
            &effective_team,
            spec.signing_material,
            &sign_settings,
            BundleSignMode::HostAppIncremental {
                already_signed,
                nested_changed: embedded.nested_changed,
                resources_changed,
                info_changed,
                binary_changed,
                scripts_mutated_non_exec,
                prev_signed_digest: &prev_bstate.signed_bundle_digest,
                all_appex_presigned: embedded.all_appex_presigned,
                staged_dynamic_xcf: embedded.staged_dynamic_xcf,
                presigned_appex_touched,
                unsigned_nested_items: embedded.unsigned_nested_items,
                unsigned_copies: target
                    .copy_files
                    .iter()
                    .filter(|c| !c.code_sign_on_copy)
                    .filter_map(|c| {
                        super::copy_files_embed::bundle_rel(c).map(|rel| (c, app_dir.join(rel)))
                    })
                    .collect(),
                app_entitlements: app_ent.clone(),
                entitlements_map: &embedded.ent_map,
                cas_root: Some(spec.app_cas_ctx.effective_signed_cas_root()),
                bundle_digest: &bundle_digest,
                bundle_leaf: spec.app_bundle_name,
                counters: Some(spec.app_cas_ctx.counters),
            },
        )?;
        let sign_ms = t_sign.elapsed().as_millis() as u64;
        if !app_exec_path.is_file() {
            anyhow::bail!(
                "application target '{}' finished signing without expected executable at {}",
                target.name,
                app_exec_path.display()
            );
        }
        if direct_profile_enabled() {
            eprintln!(
                    "[direct-profile] app_bundle_sign total_ms={} prep_ms={} scripts_ms={} sign_ms={} sign_path={} already_signed={} info_changed={} binary_changed={} res_changed={} nested_changed={} scripts_mut_ne={} presigned_touched={}",
                    bundle_prep_ms.saturating_add(sign_ms),
                    bundle_prep_ms,
                    scripts_ms,
                    sign_ms,
                    sign_out.path_label,
                    already_signed,
                    info_changed,
                    binary_changed,
                    resources_changed,
                    embedded.nested_changed,
                    scripts_mutated_non_exec,
                    presigned_appex_touched
                );
        }

        save_bundle_state(
            spec.bundle_state_path,
            &BundleIncrementalState {
                link_key,
                resources_key: res_key,
                info_plist_hash: info_hash,
                embedded_digests: embedded.embedded_digests,
                signed_bundle_digest: if spec.opts.code_sign {
                    bundle_digest
                } else {
                    String::new()
                },
                strip_tag,
                has_assets_car,
                post_script_tree_stat,
                post_script_tree_digest,
                two_layer: next_two_layer_state,
            },
        )?;
        let sign_and_save_ms = t_sign.elapsed().as_millis() as u64;
        timings.bundle_sign_ms = timings
            .bundle_sign_ms
            .saturating_add(bundle_prep_ms)
            .saturating_add(sign_and_save_ms);

        if let Some(h) = dsym_handle.take() {
            let t_dsym_wait = Instant::now();
            let (paths, _thread_ms) = h
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("app dSYM generation thread panicked")))?;
            dsym_paths = paths;
            dsym_ms = dsym_ms.saturating_add(t_dsym_wait.elapsed().as_millis() as u64);
        }
        Ok((
            dsym_paths,
            dsym_ms,
            embedded_profile_bundle_ids,
            app_ent,
            embedded.ent_map,
            sign_settings,
            effective_team,
        ))
    })?;
    timings.dsym_ms = timings.dsym_ms.saturating_add(dsym_elapsed_ms);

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

#[allow(clippy::too_many_arguments)]
pub(super) fn persist_debug_app_hot_index(
    opts: &MacosDirectBuildOptions,
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    app_ctx: &DirectBuildCtx<'_>,
    swift_files: &[&PbxSourceFile],
    inputs: TargetCompileInputs,
    compiled: CompiledMainAppObjects,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
    spm_compiled: &CompiledSpmGraphOut,
    min_os: &str,
    triple: &str,
    app_dir: &Path,
    app_exec_path: &Path,
) {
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
mod macos_bundle_layout_tests {
    use super::*;

    #[test]
    fn macos_app_uses_standard_contents_hierarchy_and_ios_stays_flat() {
        let app = Path::new("/tmp/Demo.app");

        let mac = AppBundleLayout::new(app, "Demo", ApplePlatform::MacOs);
        assert!(mac.is_macos);
        assert_eq!(mac.contents_root, app.join("Contents"));
        assert_eq!(mac.exec_path, app.join("Contents/MacOS/Demo"));
        assert_eq!(mac.resources_dir, app.join("Contents/Resources"));
        assert_eq!(mac.frameworks_dir, app.join("Contents/Frameworks"));
        assert_eq!(mac.frameworks_key_prefix, "Contents/Frameworks");
        assert_eq!(mac.info_plist_path, app.join("Contents/Info.plist"));
        assert_eq!(mac.pkg_info_path, app.join("Contents/PkgInfo"));
        assert_eq!(
            mac.code_resources_path,
            app.join("Contents/_CodeSignature/CodeResources")
        );

        let ios = AppBundleLayout::new(app, "Demo", ApplePlatform::Ios);
        assert!(!ios.is_macos);
        assert_eq!(ios.contents_root, app);
        assert_eq!(ios.exec_path, app.join("Demo"));
        assert_eq!(ios.resources_dir, app);
        assert_eq!(ios.frameworks_dir, app.join("Frameworks"));
        assert_eq!(ios.frameworks_key_prefix, "Frameworks");
        assert_eq!(ios.info_plist_path, app.join("Info.plist"));
        assert_eq!(ios.pkg_info_path, app.join("PkgInfo"));
        assert_eq!(
            ios.code_resources_path,
            app.join("_CodeSignature/CodeResources")
        );
    }

    #[test]
    fn embedded_bundle_disk_path_and_pruning_handle_macos_contents_subdirs() {
        let td = tempfile::tempdir().unwrap();
        let app = td.path().join("MacDemo.app");
        let res = app.join("Contents/Resources");
        fs::create_dir_all(app.join("Contents/Frameworks/Old.framework")).unwrap();
        fs::create_dir_all(app.join("Contents/PlugIns/OldExt.appex")).unwrap();
        fs::create_dir_all(res.join("OldPkg_Core.bundle")).unwrap();
        fs::create_dir_all(res.join("OldCompanion.bundle")).unwrap();

        assert_eq!(
            embedded_bundle_disk_path(&app, &res, "Contents/Frameworks/Old.framework"),
            Some(app.join("Contents/Frameworks/Old.framework"))
        );
        assert_eq!(
            embedded_bundle_disk_path(&app, &res, "XCFrameworks/SDK.framework"),
            Some(app.join("Contents/Frameworks/SDK.framework"))
        );
        assert_eq!(
            embedded_bundle_disk_path(&app, &res, "XCFrameworkBundles/OldCompanion.bundle"),
            Some(res.join("OldCompanion.bundle"))
        );
        assert_eq!(
            embedded_bundle_disk_path(&app, &res, "OldPkg_Core.bundle"),
            Some(res.join("OldPkg_Core.bundle"))
        );

        let prev = BTreeMap::from([
            ("Contents/Frameworks/Old.framework".to_string(), "a".into()),
            ("Contents/PlugIns/OldExt.appex".to_string(), "b".into()),
            ("OldPkg_Core.bundle".to_string(), "c".into()),
            (
                "XCFrameworkBundles/OldCompanion.bundle".to_string(),
                "d".into(),
            ),
        ]);
        let next = BTreeMap::new();
        assert!(prune_stale_embedded_bundles(&app, &res, &prev, &next));
        assert!(!app.join("Contents/Frameworks/Old.framework").exists());
        assert!(!app.join("Contents/PlugIns/OldExt.appex").exists());
        assert!(!res.join("OldPkg_Core.bundle").exists());
        assert!(!res.join("OldCompanion.bundle").exists());
    }
}
