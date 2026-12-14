//! Layer 2 — Per-Target Hybrid Delegation (isolated `xcodebuild` via synthesized `Delegate.xcworkspace`).
//!
//! When a non-app dependency target still contains an exotic unsupported build rule after Layer 1
//! native rules have been applied, Direct Engine does not reject the entire project. Instead, on
//! trusted builds (`allow_run_scripts == true`), ONLY that single dependency target is delegated
//! to an isolated `xcodebuild -workspace <stage>/Delegate.xcworkspace -scheme <synthetic>
//! -derivedDataPath <isolated>` invocation, its
//! produced `.framework`/`.appex`/`.bundle`/`.a`/`.dylib` + `.swiftmodule` + headers are cached in
//! Direct CAS by input digest, and the main app + all other targets still build 100% natively on
//! Direct Engine. Every delegated target name is recorded honestly in
//! `MacosDirectBuildResult.delegated_targets`.

use super::keys::{
    atomic_commit_dir_to_cas, cas_hit_dir, collect_dir_files_sorted, MacosDirectBuildOptions,
    MacosDirectPhaseTimingsMs,
};
use super::link::BuiltDirectTarget;
use super::source_transform::{
    merge_vfsoverlay_into_xcodebuild_args, prepare_repo_source_tags_vfsoverlay_for_variant,
};
use super::toolchain::{macos_direct_target_arch, resolve_target_min_os};
use super::DirectBuildCtx;
use crate::pbxproj_build::{display_rel, PbxProject, ResolvedPbxTarget};
use crate::spm_graph::StatHashCache;
use crate::unsupported::UnsupportedInput;
use anyhow::{bail, Context, Result};
use quick_xml::escape::escape;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;

const HYBRID_DELEGATE_CACHE_SUBDIR: &str = "hybrid-delegate-v4";

/// Deterministic, collision-free per-target work directory name keyed by `target.id`
/// (with a sanitized `module_name` prefix for debuggability) so two targets sharing a
/// `PRODUCT_MODULE_NAME` never overwrite each other's materialized delegation outputs.
pub(super) fn delegated_target_work_dir_name(target: &ResolvedPbxTarget) -> String {
    let prefix: String = target
        .module_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    let prefix = if prefix.is_empty() {
        "target".to_string()
    } else {
        prefix
    };
    let id_hash = hex::encode(&Sha256::digest(target.id.as_bytes())[..6]);
    format!("{prefix}-{id_hash}")
}

fn hash_local_spm_package_tree(
    pkg_dir: &Path,
    source_root: &Path,
    stat_cache: &StatHashCache,
    h: &mut Sha256,
) -> Result<()> {
    fn walk(root: &Path, dir: &Path, depth: usize, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
        if depth > 16 || !dir.is_dir() {
            return Ok(());
        }
        let mut children: Vec<PathBuf> = fs::read_dir(dir)?.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.') || matches!(name, "build" | "DerivedData") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(root, &child, depth + 1, out)?;
            } else if meta.is_file() {
                let rel = child
                    .strip_prefix(root)
                    .map(|r| r.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| name.to_string());
                out.push((rel, child));
            }
        }
        Ok(())
    }

    h.update(b"LOCAL_SPM_PKG\0");
    h.update(display_rel(pkg_dir, source_root).as_bytes());
    h.update(b"\0");
    let mut files = Vec::new();
    walk(pkg_dir, pkg_dir, 0, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    for (rel, path) in files {
        h.update(rel.as_bytes());
        h.update(b"\0");
        let (len, dig) = stat_cache.hash_file(&path)?;
        h.update(len.to_le_bytes());
        h.update(dig);
    }
    Ok(())
}

/// What Layer 2 delegation makes of a build graph's unsupported inputs: the dependency targets
/// handed to isolated `xcodebuild` (synthesized `Delegate.xcworkspace` + synthetic scheme), and
/// the inputs nothing absorbs (the build falls back on the first of them). Build, archive and test
/// planning all come through [`plan_hybrid_delegation`].
#[derive(Debug, Default)]
pub(super) struct DelegationPlan {
    pub(super) delegated_ids: BTreeSet<String>,
    /// The issues that made each delegated target go to xcodebuild (empty when none was).
    pub(super) delegated_issues: Vec<UnsupportedInput>,
    pub(super) remaining: Vec<UnsupportedInput>,
}

/// Delegate every target that carries an issue when all of them are delegatable (see
/// [`find_delegatable_dep_targets`]); otherwise delegate nothing and keep every issue.
pub(super) fn plan_hybrid_delegation(
    assembled: &[&ResolvedPbxTarget],
    build_order: &[&ResolvedPbxTarget],
    issues: Vec<UnsupportedInput>,
    allow_delegation: bool,
) -> DelegationPlan {
    match find_delegatable_dep_targets(assembled, build_order, &issues, allow_delegation) {
        Some(delegated_ids) => DelegationPlan {
            delegated_ids,
            delegated_issues: issues,
            remaining: Vec::new(),
        },
        None => DelegationPlan {
            delegated_ids: BTreeSet::new(),
            delegated_issues: Vec::new(),
            remaining: issues,
        },
    }
}

/// Determine whether every remaining unsupported input in `remaining_issues` belongs exclusively
/// to delegatable dependency targets: targets of `build_order` that are not in `assembled` (the
/// app being built, or a test bundle and its host app, which the engine itself assembles).
///
/// Returns `Some(delegated_target_ids)` when Layer 2 hybrid delegation can isolate all remaining
/// issues without whole-project fallback, or `None` when a project-level / assembled-target /
/// untrusted issue still requires whole-project fallback.
pub(super) fn find_delegatable_dep_targets(
    assembled: &[&ResolvedPbxTarget],
    build_order: &[&ResolvedPbxTarget],
    remaining_issues: &[UnsupportedInput],
    allow_run_scripts: bool,
) -> Option<BTreeSet<String>> {
    if !allow_run_scripts || remaining_issues.is_empty() {
        return None;
    }

    let targets_by_name: BTreeMap<&str, &ResolvedPbxTarget> =
        build_order.iter().map(|t| (t.name.as_str(), *t)).collect();
    let mut delegated_ids: BTreeSet<String> = BTreeSet::new();

    for issue in remaining_issues {
        // Hard non-delegatable categories: derive directly from `UNSUPPORTED_CATEGORIES`
        // (`allowable == false`, such as `remote-swift-package`, `main-target`, `missing-xcconfig`,
        // or any unknown category) so delegation never masks repo-level broken inputs.
        if !crate::unsupported::category(&issue.category).is_some_and(|c| c.allowable) {
            return None;
        }
        // Project-level issues (`target: None`) cannot be isolated to a single dependency target.
        let tname = issue.target.as_deref()?;
        if assembled.iter().any(|a| a.name == tname) {
            return None;
        }
        let target = targets_by_name.get(tname).copied()?;
        if assembled.iter().any(|a| a.id == target.id) {
            return None;
        }
        // Only delegate dependency targets that live inside a real `.xcodeproj` (not XcodeGen-only).
        delegated_ids.insert(target.id.clone());
    }

    (!delegated_ids.is_empty()).then_some(delegated_ids)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DelegatedTargetCasManifest {
    target_name: String,
    module_name: String,
    product_name: String,
    product_type: String,
    bundle_digest: String,
    link_rel: Option<String>,
    swiftmodule_dir_rel: Option<String>,
    compile_framework_dir_rel: Option<String>,
    framework_bundle_rel: Option<String>,
    appex_bundle_rel: Option<String>,
    resource_bundle_rel: Option<String>,
    public_header_dir_rels: Vec<String>,
}

fn sdk_name_for_xcodebuild(platform: ApplePlatform) -> &'static str {
    match platform {
        ApplePlatform::IosSimulator => "iphonesimulator",
        ApplePlatform::Ios => "iphoneos",
        ApplePlatform::MacOs => "macosx",
        ApplePlatform::WatchOs => "watchos",
        ApplePlatform::TvOs => "appletvos",
        ApplePlatform::VisionOs => "xros",
    }
}

/// Compute a deterministic worktree-independent CAS key for a delegated dependency target.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_hybrid_delegate_cache_key(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    configuration: &str,
    arch: &str,
    min_os: &str,
    extra_build_settings: &BTreeMap<String, String>,
    script_env: &BTreeMap<String, String>,
    workspace_path: Option<&Path>,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"xcloom-hybrid-delegate-v4\0");
    h.update(ctx.tc.xcode_product_build.as_bytes());
    h.update(b"\0");
    h.update(ctx.tc.sdk_build_version.as_bytes());
    h.update(b"\0");
    h.update(ctx.tc.platform.as_str().as_bytes());
    h.update(b"\0");
    h.update(configuration.as_bytes());
    h.update(b"\0");
    h.update(arch.as_bytes());
    h.update(b"\0");
    h.update(min_os.as_bytes());
    h.update(b"\0");
    h.update(target.name.as_bytes());
    h.update(b"\0");
    h.update(target.product_type.as_bytes());
    h.update(b"\0");
    let variant_id = ctx.variant().id();
    h.update(b"VAR:");
    h.update(variant_id.as_str().as_bytes());
    h.update(b"\0");
    if let Some(cp_dig) = ctx.cocoapods_state_digest {
        h.update(b"CP\0");
        h.update(cp_dig);
    }
    if proj.pbxproj_path.is_file() {
        let (len, dig) = ctx.stat_cache.hash_file(&proj.pbxproj_path)?;
        h.update(b"PBX\0");
        h.update(len.to_le_bytes());
        h.update(dig);
    }
    if let Some(ws) = workspace_path {
        let ws_data = ws.join("contents.xcworkspacedata");
        if ws_data.is_file() {
            let (len, dig) = ctx.stat_cache.hash_file(&ws_data)?;
            h.update(b"WS\0");
            h.update(len.to_le_bytes());
            h.update(dig);
        }
    }
    h.update(b"SETTINGS\0");
    for (k, v) in &target.build_settings {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    h.update(b"EXTRA_SETTINGS\0");
    for (k, v) in extra_build_settings {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    h.update(b"SCRIPT_ENV\0");
    for (k, v) in script_env {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }

    // Hash all `.xcconfig` files under `proj.source_root`.
    let mut xcconfigs = Vec::new();
    super::preflight::collect_xcconfig_files(&proj.source_root, 0, &mut xcconfigs);
    xcconfigs.sort();
    xcconfigs.dedup();
    h.update(b"XCCONFIGS\0");
    for xc in &xcconfigs {
        if let Ok((len, dig)) = ctx.stat_cache.hash_file(xc) {
            h.update(display_rel(xc, &proj.source_root).as_bytes());
            h.update(b"\0");
            h.update(len.to_le_bytes());
            h.update(dig);
        }
    }

    // Hash header search directory contents (headers & modulemaps).
    let mut sorted_hdr_dirs = target.header_search_dirs.clone();
    sorted_hdr_dirs.sort();
    sorted_hdr_dirs.dedup();
    h.update(b"HDR_DIRS\0");
    for hd in &sorted_hdr_dirs {
        h.update(display_rel(hd, &proj.source_root).as_bytes());
        h.update(b"\0");
        if hd.is_dir() {
            let dig = {
                let mut guard = ctx.hdr_dir_cache.lock().unwrap();
                if let Some(d) = guard.get(hd) {
                    *d
                } else {
                    let d = ctx.stat_cache.hash_dir_headers(hd);
                    guard.insert(hd.clone(), d);
                    d
                }
            };
            h.update(dig);
        }
    }

    // Hash SwiftPM product dependencies (names, package hints, full local package sources,
    // and Package.resolved).
    let mut local_spm_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    h.update(b"SPM_PRODS\0");
    for sp in &target.swift_package_products {
        h.update(sp.product_name.as_bytes());
        h.update(b"\0");
        if let Some(ref ident) = sp.package_identity {
            h.update(ident.as_bytes());
        }
        h.update(b"\0");
        if let Some(ref url) = sp.remote_url {
            h.update(url.as_bytes());
        }
        h.update(b"\0");
        if let Some(ref pdir) = sp.package_dir {
            h.update(display_rel(pdir, &proj.source_root).as_bytes());
            h.update(b"\0");
            if pdir.is_dir() {
                local_spm_dirs.insert(pdir.clone());
            }
        }
    }
    if !target.swift_package_products.is_empty() {
        for lp in &proj.local_spm_packages {
            if lp.is_dir() {
                local_spm_dirs.insert(lp.clone());
            }
        }
    }
    for pdir in &local_spm_dirs {
        hash_local_spm_package_tree(pdir, &proj.source_root, ctx.stat_cache, &mut h)?;
    }
    // Always hash SwiftPM resolution and configuration metadata when present (even if this target
    // only depends on SwiftPM transitively via a static library), matching the exact single-source
    // mode used by `synthesize_delegate_workspace`: workspace mode reads `ws/xcshareddata/swiftpm`;
    // standalone `.xcodeproj` mode reads the root `.xcodeproj`'s
    // `project.xcworkspace/xcshareddata/swiftpm` (never a nested subproject's).
    let mut spm_meta_files = vec![proj.source_root.join("Package.resolved")];
    let active_spm_dir = if let Some(ws) = workspace_path {
        Some(ws.join("xcshareddata/swiftpm"))
    } else {
        resolve_root_xcodeproj(proj)
            .or_else(|| resolve_target_owning_xcodeproj(target, proj).ok())
            .map(|p| p.join("project.xcworkspace/xcshareddata/swiftpm"))
    };
    if let Some(spm_dir) = active_spm_dir {
        spm_meta_files.push(spm_dir.join("Package.resolved"));
        spm_meta_files.push(spm_dir.join("configuration/mirrors.json"));
        spm_meta_files.push(spm_dir.join("configuration/registries.json"));
    }
    for cand in spm_meta_files {
        if cand.is_file()
            && let Ok((len, dig)) = ctx.stat_cache.hash_file(&cand)
        {
            h.update(b"PKG_META\0");
            h.update(display_rel(&cand, &proj.source_root).as_bytes());
            h.update(b"\0");
            h.update(len.to_le_bytes());
            h.update(dig);
        }
    }

    let mut input_paths: Vec<PathBuf> = Vec::new();
    for s in &target.sources {
        input_paths.push(s.path.clone());
    }
    for r in &target.resources {
        let p = match r {
            crate::pbxproj_build::PbxResourceItem::XcStrings(p)
            | crate::pbxproj_build::PbxResourceItem::XcAssets(p)
            | crate::pbxproj_build::PbxResourceItem::BundleFile(p)
            | crate::pbxproj_build::PbxResourceItem::LocalizedFile { path: p, .. } => p,
        };
        input_paths.push(p.clone());
    }
    input_paths.extend(target.public_headers.iter().cloned());
    input_paths.extend(target.private_headers.iter().cloned());
    input_paths.extend(target.project_headers.iter().cloned());
    input_paths.extend(target.interface_builder_files.iter().cloned());
    input_paths.extend(target.metal_sources.iter().cloned());
    input_paths.extend(target.icon_bundles.iter().cloned());
    input_paths.extend(target.core_data_models.iter().cloned());
    input_paths.extend(target.core_data_mapping_models.iter().cloned());
    input_paths.extend(target.intent_definitions.iter().cloned());
    input_paths.extend(target.ml_models.iter().cloned());
    input_paths.extend(target.scn_assets.iter().cloned());
    input_paths.extend(target.sprite_atlases.iter().cloned());
    input_paths.extend(target.extra_build_rule_inputs.iter().cloned());
    input_paths.extend(target.xcframeworks.iter().cloned());
    if let Some(ref p) = target.infoplist_file {
        input_paths.push(p.clone());
    }
    if let Some(ref p) = target.bridging_header {
        input_paths.push(p.clone());
    }
    if let Some(ref p) = target.prefix_header {
        input_paths.push(p.clone());
    }
    if let Some(ref p) = target.modulemap_file {
        input_paths.push(p.clone());
    }
    input_paths.sort();
    input_paths.dedup();

    for p in &input_paths {
        let rel = display_rel(p, &proj.source_root);
        h.update(rel.as_bytes());
        h.update(b"\0");
        if p.is_file() {
            let (len, dig) = ctx.stat_cache.hash_file(p)?;
            h.update(len.to_le_bytes());
            h.update(dig);
        } else if p.is_dir() {
            let mut entries = Vec::new();
            collect_dir_files_sorted(p, "", &mut entries)?;
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (sub_rel, sub_p) in entries {
                h.update(sub_rel.as_bytes());
                h.update(b"\0");
                let (len, dig) = ctx.stat_cache.hash_file(&sub_p)?;
                h.update(len.to_le_bytes());
                h.update(dig);
            }
        }
    }

    for dep_id in &target.dependency_target_ids {
        if let Some(dep) = built_deps.get(dep_id) {
            h.update(b"DEP\0");
            h.update(dep.module_name.as_bytes());
            h.update(b"=");
            h.update(dep.bundle_digest.as_bytes());
            h.update(b"\0");
            if let Some(abi_dig) = dep.swiftmodule_abi_digest {
                h.update(b"ABI\0");
                h.update(abi_dig);
            } else {
                h.update(b"NOABI\0");
            }
            if let Some(ref lp) = dep.link_path
                && lp.is_file()
            {
                let (len, dig) = ctx.stat_cache.hash_file(lp)?;
                h.update(b"LINK\0");
                h.update(len.to_le_bytes());
                h.update(dig);
            }
        }
    }

    Ok(hex::encode(h.finalize()))
}

fn resolve_delegate_workspace_path(opts: &MacosDirectBuildOptions) -> Option<PathBuf> {
    if opts.project_path.extension().and_then(|s| s.to_str()) == Some("xcworkspace")
        && opts.project_path.is_dir()
    {
        return Some(opts.project_path.clone());
    }
    if let Ok((crate::pbxproj_build::LinuxProjectKind::XcWorkspace, p)) =
        crate::pbxproj_build::detect_project_kind(&opts.project_path, opts.project_kind)
    {
        return Some(p);
    }
    None
}

/// Deterministic, collision-free synthetic scheme name for `Delegate.xcworkspace`.
///
/// Using a dedicated scheme name that does not exist in any member `.xcodeproj` (or local SwiftPM
/// `.swiftpm/xcode` container) prevents `xcodebuild -workspace Delegate.xcworkspace -scheme <name>`
/// from resolving (and executing pre/post-actions of) a user's same-name shared or user scheme.
fn delegate_scheme_name(target_name: &str, scheme_containers: &[PathBuf]) -> String {
    let stem: String = target_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    let stem = if stem.is_empty() {
        "target".to_string()
    } else {
        stem
    };
    let hash = hex::encode(&Sha256::digest(target_name.as_bytes())[..4]);
    let base = format!("__XCLoomDelegate_{stem}_{hash}");
    let existing_lower: BTreeSet<String> = scheme_containers
        .iter()
        .flat_map(|c| super::preflight::collect_container_scheme_names(c, true))
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if !existing_lower.contains(&base.to_ascii_lowercase()) {
        return base;
    }
    let mut suffix = 1usize;
    loop {
        let cand = format!("{base}_{suffix}");
        if !existing_lower.contains(&cand.to_ascii_lowercase()) {
            return cand;
        }
        suffix += 1;
    }
}

/// Copy a confined, bounded SwiftPM metadata file (`Package.resolved`, `configuration/mirrors.json`,
/// `configuration/registries.json`) into the synthesized staging workspace.
///
/// Returns `Ok(false)` when `src` does not exist (`ErrorKind::NotFound`), `Ok(true)` when copied,
/// and fails closed (`Err`) if an entry exists at `src` but is a symlink, non-regular file,
/// oversized, escapes `confine_root`, or cannot be read or written.
fn copy_confined_swiftpm_file_if_present(
    src: &Path,
    confine_root: &Path,
    dst: &Path,
) -> Result<bool> {
    match fs::symlink_metadata(src) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(e).with_context(|| format!("inspecting SwiftPM file {}", src.display()));
        }
    }
    let bytes = xcloom_core::fs_safe::read_bounded_regular_bytes(
        src,
        crate::xcscheme::MAX_SCHEME_FILE_BYTES,
        Some(confine_root),
    )
    .map_err(|err| {
        anyhow::anyhow!(
            "refusing unsafe or unreadable SwiftPM file {}: {err:?}",
            src.display()
        )
    })?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(dst, bytes).with_context(|| format!("staging SwiftPM file {}", dst.display()))?;
    Ok(true)
}

fn synthesize_delegate_workspace(
    workspace_path: Option<&Path>,
    root_xcodeproj: &Path,
    owning_xcodeproj: &Path,
    target_name: &str,
    stage_dir: &Path,
    confine_root: Option<&Path>,
    local_spm_packages: &[PathBuf],
) -> Result<(PathBuf, String)> {
    let stage_ws = stage_dir.join("Delegate.xcworkspace");
    let scheme_dir = stage_ws.join("xcshareddata/xcschemes");
    fs::create_dir_all(&scheme_dir)?;
    let mut refs_xml = String::new();
    let mut seen_refs = BTreeSet::new();
    let mut scheme_containers = Vec::new();
    if let Some(ws) = workspace_path {
        let parsed_ws_opt = match confine_root {
            Some(root) => crate::xcworkspace::parse_xcworkspace_confined(ws, root).ok(),
            None => crate::xcworkspace::parse_xcworkspace(ws).ok(),
        };
        if let Some(parsed_ws) = parsed_ws_opt {
            for proj_p in parsed_ws.projects {
                let abs = fs::canonicalize(&proj_p).unwrap_or(proj_p);
                if seen_refs.insert(abs.clone()) {
                    scheme_containers.push(abs.clone());
                    let abs_esc = escape(abs.display().to_string());
                    refs_xml.push_str(&format!(
                        "   <FileRef location = \"absolute:{abs_esc}\"></FileRef>\n"
                    ));
                }
            }
            for spm_p in parsed_ws.spm_packages {
                let abs = fs::canonicalize(&spm_p).unwrap_or(spm_p);
                if seen_refs.insert(abs.clone()) {
                    let swiftpm_xcode = abs.join(".swiftpm/xcode");
                    if swiftpm_xcode.is_dir() {
                        scheme_containers.push(swiftpm_xcode);
                    }
                    let abs_esc = escape(abs.display().to_string());
                    refs_xml.push_str(&format!(
                        "   <FileRef location = \"absolute:{abs_esc}\"></FileRef>\n"
                    ));
                }
            }
        }
    }
    let own_abs =
        fs::canonicalize(owning_xcodeproj).unwrap_or_else(|_| owning_xcodeproj.to_path_buf());
    if seen_refs.insert(own_abs.clone()) {
        scheme_containers.push(own_abs.clone());
        let own_esc = escape(own_abs.display().to_string());
        refs_xml.push_str(&format!(
            "   <FileRef location = \"absolute:{own_esc}\"></FileRef>\n"
        ));
    }
    // Also check standalone `.xcodeproj` `XCLocalSwiftPackageReference` local packages for
    // `.swiftpm/xcode` schemes so synthetic names cannot collide with them either.
    for pkg_dir in local_spm_packages {
        let abs = fs::canonicalize(pkg_dir).unwrap_or_else(|_| pkg_dir.clone());
        let swiftpm_xcode = abs.join(".swiftpm/xcode");
        if swiftpm_xcode.is_dir() && !scheme_containers.contains(&swiftpm_xcode) {
            scheme_containers.push(swiftpm_xcode);
        }
    }

    // Preserve pinned SwiftPM resolution (`Package.resolved`) and SwiftPM configuration
    // (`configuration/mirrors.json`, `configuration/registries.json`) matching Xcode's single
    // active container per mode: workspace mode reads ONLY `ws/xcshareddata/swiftpm` (never
    // falling back to a member `.xcodeproj`'s `project.xcworkspace`); standalone `.xcodeproj`
    // mode reads ONLY the root `.xcodeproj`'s `project.xcworkspace/xcshareddata/swiftpm` (never a
    // nested subproject's).
    let (spm_src_dir, spm_confine) = if let Some(ws) = workspace_path {
        (ws.join("xcshareddata/swiftpm"), confine_root.unwrap_or(ws))
    } else {
        (
            root_xcodeproj.join("project.xcworkspace/xcshareddata/swiftpm"),
            confine_root.unwrap_or(root_xcodeproj),
        )
    };
    let stage_spm_dir = stage_ws.join("xcshareddata/swiftpm");
    for rel in [
        "Package.resolved",
        "configuration/mirrors.json",
        "configuration/registries.json",
    ] {
        let dst = stage_spm_dir.join(rel);
        let _ = copy_confined_swiftpm_file_if_present(&spm_src_dir.join(rel), spm_confine, &dst)?;
    }
    fs::write(
        stage_ws.join("contents.xcworkspacedata"),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Workspace version = \"1.0\">\n{refs_xml}</Workspace>\n"
        ),
    )?;
    let scheme_name = delegate_scheme_name(target_name, &scheme_containers);
    let proj_ref = escape(format!("absolute:{}", own_abs.display()));
    let target_esc = escape(target_name);
    fs::write(
        scheme_dir.join(format!("{scheme_name}.xcscheme")),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "NO" buildForRunning = "YES" buildForProfiling = "NO" buildForArchiving = "NO" buildForAnalyzing = "NO">
            <BuildableReference BuildableIdentifier = "primary" BlueprintName = "{target_esc}" ReferencedContainer = "{proj_ref}"/>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
</Scheme>
"#
        ),
    )?;
    Ok((stage_ws, scheme_name))
}

#[allow(clippy::too_many_arguments)]
fn build_xcodebuild_delegate_args(
    workspace_path: Option<&Path>,
    root_xcodeproj: &Path,
    owning_xcodeproj: &Path,
    target_name: &str,
    configuration: &str,
    sdk_name: &str,
    iso_dd: &Path,
    arch: &str,
    stage_dir: &Path,
    cloned_source_packages_dir: Option<&Path>,
    extra_build_settings: &BTreeMap<String, String>,
    confine_root: Option<&Path>,
    local_spm_packages: &[PathBuf],
) -> Result<Vec<String>> {
    // Modern `xcodebuild` rejects `-derivedDataPath` combined with `-target` (exit 64:
    // "The flag -scheme, -testProductsPath, or -xctestrun is required when specifying
    // -derivedDataPath"). Always synthesize a clean staging `Delegate.xcworkspace` and a
    // dedicated collision-free `.xcscheme` under `stage_dir` rather than reusing any user
    // shared scheme (whose pre/post-actions or custom build entries must never run silently),
    // and never mutate the source repo.
    let (stage_ws, scheme_name) = synthesize_delegate_workspace(
        workspace_path,
        root_xcodeproj,
        owning_xcodeproj,
        target_name,
        stage_dir,
        confine_root,
        local_spm_packages,
    )?;
    let mut args = vec![
        "-workspace".to_string(),
        stage_ws.display().to_string(),
        "-scheme".to_string(),
        scheme_name,
    ];
    args.extend([
        "-configuration".to_string(),
        configuration.to_string(),
        "-sdk".to_string(),
        sdk_name.to_string(),
        "-derivedDataPath".to_string(),
        iso_dd.display().to_string(),
    ]);
    if let Some(sp_dir) = cloned_source_packages_dir.filter(|p| p.is_dir()) {
        args.push("-clonedSourcePackagesDirPath".to_string());
        args.push(sp_dir.display().to_string());
    }
    for (k, v) in extra_build_settings {
        let key = k.trim();
        if key.is_empty()
            || matches!(
                key,
                "ARCHS" | "ONLY_ACTIVE_ARCH" | "CODE_SIGNING_ALLOWED" | "CODE_SIGNING_REQUIRED"
            )
        {
            continue;
        }
        args.push(format!("{key}={v}"));
    }
    args.extend([
        format!("ARCHS={arch}"),
        "ONLY_ACTIVE_ARCH=YES".to_string(),
        "CODE_SIGNING_ALLOWED=NO".to_string(),
        "CODE_SIGNING_REQUIRED=NO".to_string(),
        "build".to_string(),
    ]);
    Ok(args)
}

fn resolve_root_xcodeproj(proj: &PbxProject) -> Option<PathBuf> {
    proj.pbxproj_path
        .parent()
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("xcodeproj"))
        .map(Path::to_path_buf)
}

fn resolve_target_owning_xcodeproj(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
) -> Result<PathBuf> {
    if let Some(raw) = target
        .build_settings
        .get("PROJECT_FILE_PATH")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        let p = PathBuf::from(raw.trim());
        if p.is_dir() && p.join("project.pbxproj").is_file() {
            return Ok(p);
        }
    }
    if let Some(root) = resolve_root_xcodeproj(proj) {
        return Ok(root);
    }
    bail!(
        "unable to resolve owning .xcodeproj for delegated target '{}'",
        target.name
    )
}

fn materialize_delegated_from_cas(
    cas_dir: &Path,
    manifest: &DelegatedTargetCasManifest,
    target: &ResolvedPbxTarget,
    out_dir: &Path,
) -> Result<BuiltDirectTarget> {
    if out_dir.exists() {
        let _ = fs::remove_dir_all(out_dir);
    }
    fs::create_dir_all(out_dir)?;
    let cas_artifacts = cas_dir.join("artifacts");
    let dst_artifacts = out_dir.join("artifacts");
    if cas_hit_dir(&cas_artifacts) {
        clone_or_copy_entry(&cas_artifacts, &dst_artifacts)?;
    }

    let resolve_opt =
        |rel: &Option<String>| -> Option<PathBuf> { rel.as_ref().map(|r| dst_artifacts.join(r)) };

    Ok(BuiltDirectTarget {
        module_name: manifest.module_name.clone(),
        product_name: manifest.product_name.clone(),
        bundle_id: target.bundle_id.clone(),
        short_version: target.marketing_version.clone(),
        product_type: manifest.product_type.clone(),
        link_path: resolve_opt(&manifest.link_rel),
        unstripped_macho_path: resolve_opt(&manifest.link_rel),
        swiftmodule_dir: resolve_opt(&manifest.swiftmodule_dir_rel),
        swift_recompiled_this_build: true,
        public_header_dirs: manifest
            .public_header_dir_rels
            .iter()
            .map(|r| dst_artifacts.join(r))
            .collect(),
        compile_framework_dir: resolve_opt(&manifest.compile_framework_dir_rel),
        framework_bundle: resolve_opt(&manifest.framework_bundle_rel),
        appex_bundle: resolve_opt(&manifest.appex_bundle_rel),
        resource_bundle: resolve_opt(&manifest.resource_bundle_rel),
        bundle_digest: manifest.bundle_digest.clone(),
        ..Default::default()
    })
}

/// Delegate a single exotic non-app dependency target to an isolated `xcodebuild` invocation
/// (via a synthesized `Delegate.xcworkspace` and collision-free synthetic scheme), caching its
/// produced artifacts in Direct CAS by content digest.
pub(super) fn delegate_target_via_xcodebuild_cached(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
    opts: &MacosDirectBuildOptions,
    repo_min_dt: Option<&str>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let t0 = Instant::now();
    let mut timings = MacosDirectPhaseTimingsMs::default();
    let arch = macos_direct_target_arch(ctx.tc.platform, &opts.extra_build_settings);
    let min_os = resolve_target_min_os(target, ctx.tc, repo_min_dt)?;
    let workspace_path = resolve_delegate_workspace_path(opts);
    let key = compute_hybrid_delegate_cache_key(
        target,
        proj,
        &opts.configuration,
        &arch,
        &min_os,
        &opts.extra_build_settings,
        &opts.script_env,
        workspace_path.as_deref(),
        built_deps,
        ctx,
    )?;

    let cas_entry = ctx.cache_dir.join(HYBRID_DELEGATE_CACHE_SUBDIR).join(&key);
    let manifest_path = cas_entry.join("manifest.json");
    let target_work_dir = opts
        .work_dir
        .join("delegated")
        .join(ctx.tc.platform.products_dir_name(&opts.configuration))
        .join(delegated_target_work_dir_name(target));

    if let Ok(raw) = fs::read_to_string(&manifest_path)
        && let Ok(manifest) = serde_json::from_str::<DelegatedTargetCasManifest>(&raw)
    {
        ctx.counters.hit();
        let art = materialize_delegated_from_cas(&cas_entry, &manifest, target, &target_work_dir)?;
        timings.compile_ms += t0.elapsed().as_millis() as u64;
        return Ok((art, timings));
    }

    ctx.counters
        .miss_delegated(format!("delegated target '{}'", target.name));
    let owning_xcodeproj = resolve_target_owning_xcodeproj(target, proj)?;
    let root_xcodeproj = resolve_root_xcodeproj(proj).unwrap_or_else(|| owning_xcodeproj.clone());
    let stage = tempfile::Builder::new()
        .prefix("xcloom-hybrid-delegate-")
        .tempdir_in(ctx.cache_dir)?;
    let iso_dd = stage.path().join("dd");
    fs::create_dir_all(&iso_dd)?;

    let sdk_name = sdk_name_for_xcodebuild(ctx.tc.platform);
    let existing_sp_dir = ctx.source_packages_dirs.iter().find(|p| p.is_dir());
    let confine_root = opts
        .workspace_confine_root
        .as_deref()
        .unwrap_or(&proj.source_root);
    let mut xb_args = build_xcodebuild_delegate_args(
        workspace_path.as_deref(),
        &root_xcodeproj,
        &owning_xcodeproj,
        &target.name,
        &opts.configuration,
        sdk_name,
        &iso_dd,
        &arch,
        stage.path(),
        existing_sp_dir.map(PathBuf::as_path),
        &opts.extra_build_settings,
        Some(confine_root),
        &proj.local_spm_packages,
    )?;
    if ctx.variant().source_tags {
        let overlay = prepare_repo_source_tags_vfsoverlay_for_variant(
            &proj.source_root,
            &ctx.variant(),
            ctx.cache_dir,
        )
        .with_context(|| {
            format!(
                "preparing --source-tags -vfsoverlay for delegated target '{}'",
                target.name
            )
        })?;
        if let Some(ref ov_path) = overlay.overlay_path {
            merge_vfsoverlay_into_xcodebuild_args(&mut xb_args, ov_path);
        }
    }
    let mut cmd = Command::new("/usr/bin/xcodebuild");
    cmd.args(&xb_args)
        .env("DEVELOPER_DIR", &ctx.tc.developer_dir)
        .envs(&opts.script_env);

    let out = cmd.output().with_context(|| {
        format!(
            "running isolated xcodebuild for delegated target '{}'",
            target.name
        )
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let tail: String = stderr
            .lines()
            .chain(stdout.lines())
            .filter(|l| l.contains("error:") || l.contains("** BUILD FAILED **"))
            .take(15)
            .collect::<Vec<_>>()
            .join("\n");
        bail!(
            "delegated xcodebuild failed for target '{}' ({}):\n{}",
            target.name,
            xcloom_core::process_guard::exit_label(&out.status),
            tail
        );
    }

    let prod_dir_name = ctx.tc.platform.products_dir_name(&opts.configuration);
    let products_root = iso_dd.join("Build/Products").join(&prod_dir_name);
    let stage_artifacts = stage.path().join("artifacts");
    fs::create_dir_all(&stage_artifacts)?;

    let mut link_rel: Option<String> = None;
    let mut swiftmodule_dir_rel: Option<String> = None;
    let mut compile_framework_dir_rel: Option<String> = None;
    let mut framework_bundle_rel: Option<String> = None;
    let mut appex_bundle_rel: Option<String> = None;
    let mut resource_bundle_rel: Option<String> = None;
    let mut public_header_dir_rels: Vec<String> = Vec::new();

    let fw_leaf = format!("{}.framework", target.product_name);
    let appex_leaf = format!("{}.appex", target.product_name);
    let bundle_leaf = format!("{}.bundle", target.product_name);
    let xpc_leaf = format!("{}.xpc", target.product_name);
    let static_leaf = format!("lib{}.a", target.product_name);
    let dylib_leaf = format!("lib{}.dylib", target.product_name);
    let smod_leaf = format!("{}.swiftmodule", target.module_name);

    let fw_src = products_root.join(&fw_leaf);
    if fw_src.is_dir() {
        let dst = stage_artifacts.join(&fw_leaf);
        clone_or_copy_entry(&fw_src, &dst)?;
        framework_bundle_rel = Some(fw_leaf.clone());
        compile_framework_dir_rel = Some(".".to_string());
        let flat_bin = dst.join(&target.product_name);
        let ver_bin = dst.join("Versions/A").join(&target.product_name);
        if flat_bin.is_file() {
            link_rel = Some(format!("{fw_leaf}/{}", target.product_name));
        } else if ver_bin.is_file() {
            link_rel = Some(format!("{fw_leaf}/Versions/A/{}", target.product_name));
        }
        if dst.join("Modules").join(&smod_leaf).is_dir() {
            swiftmodule_dir_rel = Some(format!("{fw_leaf}/Modules"));
        } else if dst.join("Versions/A/Modules").join(&smod_leaf).is_dir() {
            swiftmodule_dir_rel = Some(format!("{fw_leaf}/Versions/A/Modules"));
        }
        if dst.join("Headers").is_dir() {
            public_header_dir_rels.push(format!("{fw_leaf}/Headers"));
        } else if dst.join("Versions/A/Headers").is_dir() {
            public_header_dir_rels.push(format!("{fw_leaf}/Versions/A/Headers"));
        }
    } else if products_root.join(&appex_leaf).is_dir() {
        let dst = stage_artifacts.join(&appex_leaf);
        clone_or_copy_entry(&products_root.join(&appex_leaf), &dst)?;
        appex_bundle_rel = Some(appex_leaf.clone());
        if dst.join(&target.product_name).is_file() {
            link_rel = Some(format!("{appex_leaf}/{}", target.product_name));
        } else if dst
            .join("Contents/MacOS")
            .join(&target.product_name)
            .is_file()
        {
            link_rel = Some(format!(
                "{appex_leaf}/Contents/MacOS/{}",
                target.product_name
            ));
        }
    } else if products_root.join(&xpc_leaf).is_dir() {
        let dst = stage_artifacts.join(&xpc_leaf);
        clone_or_copy_entry(&products_root.join(&xpc_leaf), &dst)?;
        appex_bundle_rel = Some(xpc_leaf.clone());
        if dst
            .join("Contents/MacOS")
            .join(&target.product_name)
            .is_file()
        {
            link_rel = Some(format!("{xpc_leaf}/Contents/MacOS/{}", target.product_name));
        }
    } else if products_root.join(&bundle_leaf).is_dir() {
        let dst = stage_artifacts.join(&bundle_leaf);
        clone_or_copy_entry(&products_root.join(&bundle_leaf), &dst)?;
        resource_bundle_rel = Some(bundle_leaf);
    } else if products_root.join(&static_leaf).is_file() {
        clone_or_copy_entry(
            &products_root.join(&static_leaf),
            &stage_artifacts.join(&static_leaf),
        )?;
        link_rel = Some(static_leaf);
    } else if products_root.join(&dylib_leaf).is_file() {
        clone_or_copy_entry(
            &products_root.join(&dylib_leaf),
            &stage_artifacts.join(&dylib_leaf),
        )?;
        link_rel = Some(dylib_leaf);
    } else if products_root.join(&target.product_name).is_file() {
        clone_or_copy_entry(
            &products_root.join(&target.product_name),
            &stage_artifacts.join(&target.product_name),
        )?;
        link_rel = Some(target.product_name.clone());
    }

    if swiftmodule_dir_rel.is_none() && products_root.join(&smod_leaf).is_dir() {
        let smod_stage = stage_artifacts.join("swiftmodules");
        fs::create_dir_all(&smod_stage)?;
        clone_or_copy_entry(
            &products_root.join(&smod_leaf),
            &smod_stage.join(&smod_leaf),
        )?;
        swiftmodule_dir_rel = Some("swiftmodules".to_string());
    }
    let inc_src = products_root.join("include");
    if inc_src.is_dir() {
        clone_or_copy_entry(&inc_src, &stage_artifacts.join("include"))?;
        public_header_dir_rels.push("include".to_string());
    }

    let manifest = DelegatedTargetCasManifest {
        target_name: target.name.clone(),
        module_name: target.module_name.clone(),
        product_name: target.product_name.clone(),
        product_type: target.product_type.clone(),
        bundle_digest: format!("delegated-{key}"),
        link_rel,
        swiftmodule_dir_rel,
        compile_framework_dir_rel,
        framework_bundle_rel,
        appex_bundle_rel,
        resource_bundle_rel,
        public_header_dir_rels,
    };

    let cas_stage = stage.path().join("cas_commit");
    fs::create_dir_all(&cas_stage)?;
    clone_or_copy_entry(&stage_artifacts, &cas_stage.join("artifacts"))?;
    fs::write(
        cas_stage.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    atomic_commit_dir_to_cas(&cas_stage, &cas_entry, PublishMeta::default())?;

    let art = materialize_delegated_from_cas(&cas_entry, &manifest, target, &target_work_dir)?;
    timings.compile_ms += t0.elapsed().as_millis() as u64;
    Ok((art, timings))
}

/// Oracle-test-only wrapper over the production [`build_xcodebuild_delegate_args`] helper so T1
/// real-`xcodebuild` tests can verify synthesized `Delegate.xcworkspace` SwiftPM pinning directly
/// without bypassing `spm_build`'s fail-closed pre-seeded package gate.
#[cfg(feature = "oracle-tests")]
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn oracle_build_xcodebuild_delegate_args(
    workspace_path: Option<&Path>,
    root_xcodeproj: &Path,
    owning_xcodeproj: &Path,
    target_name: &str,
    configuration: &str,
    sdk_name: &str,
    iso_dd: &Path,
    arch: &str,
    stage_dir: &Path,
    cloned_source_packages_dir: Option<&Path>,
    extra_build_settings: &BTreeMap<String, String>,
    confine_root: Option<&Path>,
    local_spm_packages: &[PathBuf],
) -> Result<Vec<String>> {
    build_xcodebuild_delegate_args(
        workspace_path,
        root_xcodeproj,
        owning_xcodeproj,
        target_name,
        configuration,
        sdk_name,
        iso_dd,
        arch,
        stage_dir,
        cloned_source_packages_dir,
        extra_build_settings,
        confine_root,
        local_spm_packages,
    )
}

#[cfg(test)]
#[path = "hybrid_delegate_tests.rs"]
mod tests;
