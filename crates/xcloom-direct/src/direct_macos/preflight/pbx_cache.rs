//! Disk/in-memory cached `.xcodeproj` and `.xcworkspace` plan loaders, `.xcconfig`
//! inventory helpers, and trusted monorepo confinement-root resolution.

use super::super::pbx_cache::{
    collect_xcconfig_files_cached, compute_pbx_dynamic_tree_digest_cached,
    project_paths_confined_to, rebase_pbx_project_paths,
};
use crate::pbxproj_build::{
    collect_cocoapods_cache_input_files, display_rel, parse_xcworkspace_project_graph,
    unique_cache_tmp_path, PbxProject, ResolvedWorkspaceGraph,
};
use crate::spm_graph::StatHashCache;
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};

/// Load or parse a `.xcodeproj` using a stat-hash-validated on-disk JSON snapshot under
/// `<cache_dir>/pbx-plan-v5/` keyed by `project.pbxproj`, all `.xcconfig` files under
/// `source_root`, `configuration`, `platform`, and `sdk_version`.
#[cfg(test)]
pub(in crate::direct_macos) fn load_or_parse_xcodeproj_cached(
    xcodeproj_or_pbxproj: &Path,
    configuration: &str,
    platform: ApplePlatform,
    sdk_version: &str,
    extra_build_settings: &BTreeMap<String, String>,
    cache_dir: &Path,
    stat_cache: &StatHashCache,
) -> Result<PbxProject> {
    load_or_parse_xcodeproj_cached_confined(
        xcodeproj_or_pbxproj,
        configuration,
        platform,
        sdk_version,
        extra_build_settings,
        cache_dir,
        stat_cache,
        None,
    )
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CachedPbxPlanEntry {
    schema_version: u32,
    #[serde(default)]
    confine_root: PathBuf,
    #[serde(default)]
    relocatable: bool,
    dynamic_tree_digest: String,
    project: PbxProject,
}

/// 10: plans filter EXCLUDED_SOURCE_FILE_NAMES and carry Copy Files phase files.
/// 11: files are classified once (`target_files`); unsupported inputs carry their file.
/// 12: targets record the frameworks they embed without RemoveHeadersOnCopy.
/// 13: project records `TargetAttributes.TestTargetID` for multiplatform host-app disambiguation.
/// 14: build phases record non-empty `ASSET_TAGS` on target resources as `on-demand-resources`.
/// 15: synchronized root group exception sets record `assetTagsByRelativePath` as `on-demand-resources`.
/// 16: synchronized root group exception sets resolve `/Localized/` & `/Localized: ` membership/asset-tag keys, fail closed on unmatched `assetTagsByRelativePath`, and guard `platformFiltersByRelativePath`, `attributesByRelativePath`, and unrecognized reference-ID `membershipExceptions`.
/// 17: source file filters expand genuinely unset custom macros and match trailing path-component suffixes purely from project settings (env-free cached plans).
/// 18: source-filter settings preserve undefined `$(VAR:default=...)` references and cycles through `SettingsStack::evaluate` so cached plans never collapse Xcode built-in or ambient-env defaults early.
/// 19: missing `baseConfigurationReference` `.xcconfig` fails closed (project-level parse error, target-level `UnsupportedInput`), sibling `Podfile` exclusion checks active CocoaPods references, and `Podfile` content + `Pods/Pods.xcodeproj` presence are hashed into the plan cache key.
/// 20: `PBXSourcesBuildPhase` resolves localized `PBXVariantGroup` compilables + `PROJECT_CLASS_PREFIX` and fails closed on build-output source refs unless declared by a `PreCompile` shell script output, `PBXFileSystemSynchronizedRootGroup` prunes nested `Package.swift` directories, and `HEADER_SEARCH_PATHS` supports confined `$(BUILD_DIR)/../../SourcePackages/...` tokens, confines repo-local fallbacks, and resolves relative entries against target `SRCROOT`.
/// 21: target-level missing `baseConfigurationReference` `.xcconfig` emits non-allowable `missing-xcconfig` (`app_repo_docs`) instead of `unmodeled-setting`.
/// 22: `ResolvedPbxTarget::embedded_spm_products` records SwiftPM product names explicitly listed in `Embed Frameworks` (`PBXCopyFilesBuildPhase`, `dstSubfolderSpec = 10`) phases.
/// 23: `ResolvedPbxTarget::embedded_xcframeworks` records `.xcframework` paths explicitly listed in `Embed Frameworks` (`PBXCopyFilesBuildPhase`, `dstSubfolderSpec = 10`) phases.
/// 24: `ResolvedPbxTarget::weak_system_frameworks` records `ATTRIBUTES = (Weak,)` framework links and `PBXFileSystemSynchronizedRootGroup` prunes `.docc` documentation catalogs.
/// 25: `PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet` resolves explicit build-phase memberships for synchronized root groups.
/// 26: intent definition source membership controls code generation and Swift visibility.
const CACHED_PBX_PLAN_SCHEMA_VERSION: u32 = 26;

#[allow(clippy::too_many_arguments)]
pub(in crate::direct_macos) fn load_or_parse_xcodeproj_cached_confined(
    xcodeproj_or_pbxproj: &Path,
    configuration: &str,
    platform: ApplePlatform,
    sdk_version: &str,
    extra_build_settings: &BTreeMap<String, String>,
    cache_dir: &Path,
    stat_cache: &StatHashCache,
    confine_root_override: Option<&Path>,
) -> Result<PbxProject> {
    let pbxproj_path =
        if xcodeproj_or_pbxproj.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
            xcodeproj_or_pbxproj.to_path_buf()
        } else {
            xcodeproj_or_pbxproj.join("project.pbxproj")
        };
    let source_root = pbxproj_path
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let effective_confine = confine_root_override.unwrap_or(&source_root);
    let confine_str = effective_confine.to_str().unwrap_or("");
    let relocatable = !confine_str.is_empty()
        && pbxproj_path.starts_with(effective_confine)
        && source_root.starts_with(effective_confine)
        && !extra_build_settings
            .values()
            .any(|v| v.contains(confine_str));

    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-pbx-plan-v21\0");
    hasher.update(CACHED_PBX_PLAN_SCHEMA_VERSION.to_le_bytes());
    if relocatable {
        hasher.update(b"reloc:");
        hasher.update(display_rel(&pbxproj_path, effective_confine).as_bytes());
        hasher.update(b"\0");
        hasher.update(display_rel(&source_root, effective_confine).as_bytes());
        hasher.update(b"\0");
    } else {
        hasher.update(source_root.to_string_lossy().as_bytes());
        hasher.update(b"\0");
        if confine_root_override.is_some() {
            hasher.update(b"confine:");
            hasher.update(effective_confine.to_string_lossy().as_bytes());
            hasher.update(b"\0");
        }
    }
    hasher.update(configuration.as_bytes());
    hasher.update(b"\0");
    hasher.update(platform.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(sdk_version.as_bytes());
    hasher.update(b"\0");
    for (k, v) in extra_build_settings {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(b"--xcconfigs--\0");
    let (pbx_len, pbx_d) = stat_cache.hash_file(&pbxproj_path)?;
    hasher.update(pbx_len.to_le_bytes());
    hasher.update(pbx_d);

    let mut xcconfigs: Vec<PathBuf> = collect_xcconfig_files_cached(effective_confine, cache_dir);
    collect_cocoapods_cache_input_files(effective_confine, &mut xcconfigs);
    if source_root != effective_confine {
        xcconfigs.extend(collect_xcconfig_files_cached(&source_root, cache_dir));
        collect_cocoapods_cache_input_files(&source_root, &mut xcconfigs);
    }
    xcconfigs.sort();
    xcconfigs.dedup();
    for xc in &xcconfigs {
        if let Ok((len, d)) = stat_cache.hash_file(xc) {
            hasher.update(display_rel(xc, effective_confine).as_bytes());
            hasher.update(b"\0");
            hasher.update(len.to_le_bytes());
            hasher.update(d);
        }
    }

    // Hash `Podfile` content and `Pods/Pods.xcodeproj` presence so sibling-Podfile detection and
    // CocoaPods plan checks invalidate immediately whenever `Podfile` or `Pods/` changes.
    hasher.update(b"--podfile-state--\0");
    let mut podfile_roots = vec![source_root.clone()];
    if effective_confine != source_root {
        podfile_roots.push(effective_confine.to_path_buf());
    }
    podfile_roots.sort();
    podfile_roots.dedup();
    for root in &podfile_roots {
        let pf = root.join("Podfile");
        hasher.update(display_rel(&pf, effective_confine).as_bytes());
        hasher.update(b"\0");
        if pf.is_file()
            && let Ok((len, d)) = stat_cache.hash_file(&pf)
        {
            hasher.update(b"P");
            hasher.update(len.to_le_bytes());
            hasher.update(d);
        } else {
            hasher.update(b"A");
        }
        let has_pods = root.join("Pods").join("Pods.xcodeproj").is_dir();
        hasher.update([u8::from(has_pods)]);
    }

    let plan_key = hex::encode(hasher.finalize());
    let mem_key = (effective_confine.to_path_buf(), plan_key.clone());
    type InProcPbxCache = std::sync::Mutex<BTreeMap<(PathBuf, String), (String, PbxProject)>>;
    static IN_PROCESS_PBX_CACHE: std::sync::OnceLock<InProcPbxCache> = std::sync::OnceLock::new();
    let mem_cache = IN_PROCESS_PBX_CACHE.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()));
    if let Ok(guard) = mem_cache.lock()
        && let Some((cached_tree_digest, cached_proj)) = guard.get(&mem_key)
    {
        let current_tree = compute_pbx_dynamic_tree_digest_cached(
            &cached_proj.sync_group_roots,
            &cached_proj.recursive_header_roots,
            effective_confine,
            cache_dir,
        );
        if current_tree == *cached_tree_digest {
            return Ok(cached_proj.clone());
        }
    }
    let plan_file = cache_dir
        .join("pbx-plan-v5")
        .join(format!("{plan_key}.json"));
    if let Ok(raw) = fs::read_to_string(&plan_file)
        && let Ok(mut entry) = serde_json::from_str::<CachedPbxPlanEntry>(&raw)
        && entry.schema_version == CACHED_PBX_PLAN_SCHEMA_VERSION
    {
        let old_confine = if entry.confine_root.as_os_str().is_empty() {
            entry.project.source_root.clone()
        } else {
            entry.confine_root.clone()
        };
        let rebased_ok = if old_confine == effective_confine {
            true
        } else if relocatable && entry.relocatable {
            rebase_pbx_project_paths(&mut entry.project, &old_confine, effective_confine)
        } else {
            false
        };
        if rebased_ok {
            let current_tree = compute_pbx_dynamic_tree_digest_cached(
                &entry.project.sync_group_roots,
                &entry.project.recursive_header_roots,
                effective_confine,
                cache_dir,
            );
            if current_tree == entry.dynamic_tree_digest {
                if let Ok(mut guard) = mem_cache.lock() {
                    if guard.len() > 16 {
                        guard.clear();
                    }
                    guard.insert(mem_key, (entry.dynamic_tree_digest, entry.project.clone()));
                }
                return Ok(entry.project);
            }
        }
    }

    let proj = if let Some(explicit_confine) = confine_root_override {
        PbxProject::parse_xcodeproj_for_platform_confined(
            xcodeproj_or_pbxproj,
            configuration,
            platform,
            Some(sdk_version),
            extra_build_settings,
            explicit_confine,
        )?
    } else {
        PbxProject::parse_xcodeproj_for_platform_with_overrides(
            xcodeproj_or_pbxproj,
            configuration,
            platform,
            Some(sdk_version),
            extra_build_settings,
        )?
    };
    let dynamic_tree_digest = compute_pbx_dynamic_tree_digest_cached(
        &proj.sync_group_roots,
        &proj.recursive_header_roots,
        effective_confine,
        cache_dir,
    );
    if let Ok(mut guard) = mem_cache.lock() {
        if guard.len() > 16 {
            guard.clear();
        }
        guard.insert(mem_key, (dynamic_tree_digest.clone(), proj.clone()));
    }
    if let Some(parent) = plan_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = unique_cache_tmp_path(plan_file.parent().unwrap_or(cache_dir), &plan_key, "json");
    let entry_relocatable = relocatable && project_paths_confined_to(&proj, effective_confine);
    let entry = CachedPbxPlanEntry {
        schema_version: CACHED_PBX_PLAN_SCHEMA_VERSION,
        confine_root: effective_confine.to_path_buf(),
        relocatable: entry_relocatable,
        dynamic_tree_digest,
        project: proj.clone(),
    };
    if let Ok(serialized) = serde_json::to_string(&entry)
        && fs::write(&tmp, serialized).is_ok()
        && fs::rename(&tmp, &plan_file).is_err()
    {
        let _ = fs::remove_file(&tmp);
    }
    Ok(proj)
}

/// Validate that `candidate` is a real, non-symlink ancestor directory of `child_canon` that sits
/// strictly below system/user-home roots (`/`, `/Users`, `/Volumes`, `/Volumes/<vol>`, `$HOME`,
/// `/System`, `/Library`, `/private`, `/tmp`, `/var`, etc.) so monorepo confinement can widen
/// safely without ever exposing system or home-directory trees.
pub(super) fn is_safe_monorepo_ancestor_root(child_canon: &Path, candidate: &Path) -> bool {
    let Ok(cand_canon) = fs::canonicalize(candidate) else {
        return false;
    };
    if !cand_canon.is_dir() || !child_canon.starts_with(&cand_canon) {
        return false;
    }
    if cand_canon == child_canon {
        return true;
    }
    // Reject symlinks anywhere on the chain from `child_canon` up to `cand_canon`.
    let mut walk = Some(child_canon);
    while let Some(d) = walk {
        if let Ok(meta) = fs::symlink_metadata(d)
            && meta.file_type().is_symlink()
        {
            return false;
        }
        if d == cand_canon {
            break;
        }
        walk = d.parent();
    }
    let comps: Vec<String> = cand_canon
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if comps.len() < 2 {
        return false;
    }
    // Never allow `/Volumes/<disk>`, `/Users/<user>`, `/private/tmp`, `/private/var`, etc.
    if matches!(
        comps[0].as_str(),
        "System" | "Library" | "Applications" | "etc" | "usr" | "bin" | "sbin" | "dev" | "proc"
    ) {
        return false;
    }
    if comps[0] == "Volumes" && comps.len() < 3 {
        return false;
    }
    if comps[0] == "Users" && comps.len() < 3 {
        return false;
    }
    if comps[0] == "private"
        && matches!(comps[1].as_str(), "tmp" | "var" | "etc")
        && comps.len() < 3
    {
        return false;
    }
    if let Ok(home) = std::env::var("HOME")
        && let Ok(home_canon) = fs::canonicalize(home)
        && cand_canon == home_canon
    {
        return false;
    }
    true
}

/// Scan `xcodeproj_dir/project.pbxproj` for parent-relative `XCLocalSwiftPackageReference` paths
/// (up to 4 `..` hops) that resolve to real `Package.swift` directories, returning the tightest
/// safe common ancestor of `repo_canon` and all discovered packages.
pub(super) fn infer_non_git_monorepo_root_from_pbxproj(
    repo_canon: &Path,
    xcodeproj_dir: &Path,
) -> Option<PathBuf> {
    // Callers pass the `.xcodeproj`, its `project.pbxproj`, or the directory holding the project
    // (the usual `--repo ios` case); resolve the last one to the project inside it.
    let pbx_path = if xcodeproj_dir.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj")
    {
        xcodeproj_dir.to_path_buf()
    } else if xcodeproj_dir.extension().and_then(|s| s.to_str()) == Some("xcodeproj") {
        xcodeproj_dir.join("project.pbxproj")
    } else {
        crate::pbxproj_build::find_xcodeproj_in_dir(xcodeproj_dir)
            .ok()?
            .join("project.pbxproj")
    };
    let source_root = pbx_path.parent()?.parent()?;
    let source_canon = fs::canonicalize(source_root).ok()?;
    let bytes = xcloom_core::fs_safe::read_bounded_regular_bytes(
        &pbx_path,
        crate::pbxproj_build::MAX_PBXPROJ_BYTES as u64,
        Some(&source_canon),
    )
    .ok()?;
    let raw = String::from_utf8(bytes).ok()?;
    if !raw.contains("XCLocalSwiftPackageReference") {
        return None;
    }
    let root = crate::pbxproj_build::parse_openstep_pbxproj_ref(&raw).ok()?;
    let objects = root.as_dict()?.get("objects")?.as_dict()?;

    let mut common = repo_canon.to_path_buf();
    let mut widened = false;
    for obj in objects.values() {
        if obj.get_str("isa") != Some("XCLocalSwiftPackageReference") {
            continue;
        }
        let Some(rel) = obj
            .get_str("relativePath")
            .or_else(|| obj.get_str("path"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let rel_path = Path::new(rel);
        if rel_path.is_absolute() {
            continue;
        }
        let parent_hops = rel_path
            .components()
            .filter(|c| matches!(c, std::path::Component::ParentDir))
            .count();
        if parent_hops == 0 || parent_hops > 4 {
            continue;
        }
        let joined = source_canon.join(rel_path);
        let Ok(pkg_canon) = fs::canonicalize(&joined) else {
            continue;
        };
        if !pkg_canon.is_dir() || !crate::spm_macros::dir_has_any_spm_manifest(&pkg_canon) {
            continue;
        }
        // Compute longest common ancestor of `common` and `pkg_canon`.
        let mut lca = PathBuf::new();
        for (a, b) in common.components().zip(pkg_canon.components()) {
            if a == b {
                lca.push(a.as_os_str());
            } else {
                break;
            }
        }
        if is_safe_monorepo_ancestor_root(repo_canon, &lca) && pkg_canon.starts_with(&lca) {
            common = lca;
            widened = true;
        }
    }
    widened.then_some(common)
}

/// Scan a standalone `Package.swift` (and its local `.package(path: ...)` closure) for bounded
/// parent-relative local SwiftPM packages (up to 4 `..` hops) that resolve to real SwiftPM
/// package directories, returning the tightest safe common ancestor of `repo_canon` and all
/// discovered sibling packages.
pub(super) fn infer_non_git_monorepo_root_from_package_swift(
    repo_canon: &Path,
    project_path: &Path,
) -> Option<PathBuf> {
    let pkg_dir = if project_path.is_file() {
        project_path.parent()?
    } else {
        project_path
    };
    if !crate::spm_macros::dir_has_any_spm_manifest(pkg_dir) {
        return None;
    }
    let root_canon = fs::canonicalize(pkg_dir).ok()?;
    let mut common = repo_canon.to_path_buf();
    let mut widened = false;
    let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
    let mut queue: std::collections::VecDeque<PathBuf> = std::collections::VecDeque::new();
    visited.insert(root_canon.clone());
    queue.push_back(root_canon);

    while let Some(cur_dir) = queue.pop_front() {
        if visited.len() > 64 {
            break;
        }
        let (local_deps, _) = crate::spm_graph::prescan_package_swift_dep_refs(&cur_dir);
        for dep_path in local_deps {
            let parent_hops = dep_path
                .strip_prefix(&cur_dir)
                .ok()
                .map(|rel| {
                    rel.components()
                        .filter(|c| matches!(c, std::path::Component::ParentDir))
                        .count()
                })
                .unwrap_or(0);
            if parent_hops > 4 {
                continue;
            }
            let Ok(dep_canon) = fs::canonicalize(&dep_path) else {
                continue;
            };
            if !dep_canon.is_dir() || !crate::spm_macros::dir_has_any_spm_manifest(&dep_canon) {
                continue;
            }
            let mut lca = PathBuf::new();
            for (a, b) in common.components().zip(dep_canon.components()) {
                if a == b {
                    lca.push(a.as_os_str());
                } else {
                    break;
                }
            }
            if is_safe_monorepo_ancestor_root(repo_canon, &lca) && dep_canon.starts_with(&lca) {
                if lca != common {
                    common = lca;
                    widened = true;
                }
                if visited.insert(dep_canon.clone()) {
                    queue.push_back(dep_canon);
                }
            }
        }
    }
    widened.then_some(common)
}

/// Resolve the confinement root for a standalone `Package.swift` build or test run.
///
/// Explicit `workspace_confine_root` is honored after verifying it encloses `pkg_root`.
/// Under untrusted mode (`!allow_untrusted_plugins`) with no explicit root, strictly confines to
/// `pkg_root`. In trusted mode, auto-widens to the enclosing `.git`/`.xcloom.json` root or
/// bounded non-git monorepo ancestor via [`resolve_trusted_project_confine_root`].
pub(in crate::direct_macos) fn resolve_standalone_spm_confine_root(
    pkg_root: &Path,
    workspace_confine_root: Option<&Path>,
    allow_untrusted_plugins: bool,
) -> Result<PathBuf> {
    let pkg_canon = fs::canonicalize(pkg_root).unwrap_or_else(|_| pkg_root.to_path_buf());
    if let Some(ws) = workspace_confine_root {
        let ws_canon = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
        if !pkg_canon.starts_with(&ws_canon) {
            anyhow::bail!(
                "standalone Package.swift root '{}' is outside workspace_confine_root '{}'",
                pkg_canon.display(),
                ws_canon.display()
            );
        }
        return Ok(ws_canon);
    }
    if !allow_untrusted_plugins {
        return Ok(pkg_canon);
    }
    Ok(resolve_trusted_project_confine_root(
        &pkg_canon, &pkg_canon, None, false,
    ))
}

/// Build the effective pre-seeded `SourcePackages` search list for a standalone `Package.swift`,
/// ensuring `pkg_root/.build` and `pkg_root/SourcePackages` remain visible even when `source_root`
/// is widened to an enclosing monorepo confinement root.
pub(in crate::direct_macos) fn standalone_spm_effective_source_packages_dirs(
    pkg_root: &Path,
    explicit_dirs: &[PathBuf],
) -> Vec<PathBuf> {
    let mut dirs = explicit_dirs.to_vec();
    for cand in [pkg_root.join(".build"), pkg_root.join("SourcePackages")] {
        if cand.is_dir() && !dirs.contains(&cand) {
            dirs.push(cand);
        }
    }
    dirs
}

/// Resolve the confinement root for a local `.xcodeproj`, `.xcworkspace`, or standalone
/// `Package.swift` build.
///
/// Under `untrusted_pr == true`, ALWAYS returns `repo_real` (never widens).
/// In trusted local mode, honors `.xcloom.json` `workspace_root`, enclosing `.xcloom.json` / `.git`,
/// and (for non-git monorepos) bounded parent-relative local SwiftPM sibling packages up to 4 `..`
/// hops when their common ancestor is a safe non-system directory.
pub fn resolve_trusted_project_confine_root(
    repo_real: &Path,
    project_path: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
) -> PathBuf {
    let repo_canon = fs::canonicalize(repo_real).unwrap_or_else(|_| repo_real.to_path_buf());
    if untrusted_pr {
        return repo_canon;
    }
    // 1. Explicit `.xcloom.json` `workspace_root` (relative to `repo_real`).
    if let Some(ws_root_raw) = vcfg
        .map(|c| c.workspace_root.trim())
        .filter(|s| !s.is_empty())
    {
        let p = Path::new(ws_root_raw);
        let cand = if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_canon.join(p)
        };
        if is_safe_monorepo_ancestor_root(&repo_canon, &cand)
            && let Ok(canon) = fs::canonicalize(&cand)
        {
            return canon;
        }
    }
    // 2. Enclosing `.xcloom.json` (with ancestor scope) or non-symlink `.git` root.
    let mut cur = repo_canon.parent();
    while let Some(dir) = cur {
        if let Ok(meta) = fs::symlink_metadata(dir)
            && meta.file_type().is_symlink()
        {
            break;
        }
        let has_git = fs::symlink_metadata(dir.join(".git"))
            .map(|m| !m.file_type().is_symlink())
            .unwrap_or(false);
        let has_cfg = dir.join(".xcloom.json").is_file();
        if (has_git || has_cfg) && is_safe_monorepo_ancestor_root(&repo_canon, dir) {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    // 3. Trusted non-git monorepo fallback: bounded parent-relative local SwiftPM packages.
    if let Some(inferred) = infer_non_git_monorepo_root_from_pbxproj(&repo_canon, project_path) {
        return inferred;
    }
    if let Some(inferred) =
        infer_non_git_monorepo_root_from_package_swift(&repo_canon, project_path)
    {
        return inferred;
    }
    repo_canon
}

/// Append a hint to errors about project paths that leave the confinement root.
pub fn explain_confine_root_error(err: &anyhow::Error) -> String {
    let msg = format!("{err:#}");
    if msg.contains("outside source_root") || msg.contains("escapes source_root") {
        format!(
            "{msg}; if this is a shared package in a monorepo, pass --workspace-root <monorepo root> or set \"workspace_root\" in .xcloom.json"
        )
    } else {
        msg
    }
}

/// Resolve the confinement root for parsing a `.xcworkspace` so preflight (`Some(repo_real)`) and
/// the build path always enforce the same boundary (allowing monorepo layouts like
/// `App/App.xcworkspace -> ../Shared/Shared.xcodeproj` inside a repository while still rejecting
/// escapes outside the repository root).
pub(crate) fn resolve_workspace_confine_root(
    project_path: &Path,
    workspace_path: &Path,
) -> Option<PathBuf> {
    let ws_canon =
        fs::canonicalize(workspace_path).unwrap_or_else(|_| workspace_path.to_path_buf());
    if project_path.is_dir()
        && project_path.extension().and_then(|s| s.to_str()) != Some("xcworkspace")
    {
        let proj_canon =
            fs::canonicalize(project_path).unwrap_or_else(|_| project_path.to_path_buf());
        if ws_canon.starts_with(&proj_canon) {
            return Some(proj_canon);
        }
    }
    let mut cur = ws_canon.parent();
    while let Some(dir) = cur {
        if dir.join(".xcloom.json").is_file() || dir.join(".git").exists() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(in crate::direct_macos) fn load_or_parse_xcworkspace_cached_confined(
    workspace_path: &Path,
    confine_root: Option<&Path>,
    scheme_or_target: Option<&str>,
    configuration: &str,
    platform: ApplePlatform,
    sdk_version: &str,
    extra_build_settings: &BTreeMap<String, String>,
    cache_dir: &Path,
    stat_cache: &StatHashCache,
) -> Result<ResolvedWorkspaceGraph> {
    let ws_real = fs::canonicalize(workspace_path).unwrap_or_else(|_| workspace_path.to_path_buf());
    let confine_canon =
        confine_root.map(|r| fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf()));
    parse_xcworkspace_project_graph(
        &ws_real,
        confine_canon.as_deref(),
        scheme_or_target,
        |xcodeproj_dir, member_confine_root| {
            load_or_parse_xcodeproj_cached_confined(
                xcodeproj_dir,
                configuration,
                platform,
                sdk_version,
                extra_build_settings,
                cache_dir,
                stat_cache,
                Some(member_confine_root),
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(in crate::direct_macos) fn load_or_parse_xcworkspace_cached(
    workspace_path: &Path,
    scheme_or_target: Option<&str>,
    configuration: &str,
    platform: ApplePlatform,
    sdk_version: &str,
    extra_build_settings: &BTreeMap<String, String>,
    cache_dir: &Path,
    stat_cache: &StatHashCache,
) -> Result<ResolvedWorkspaceGraph> {
    let confine_root = resolve_workspace_confine_root(workspace_path, workspace_path);
    load_or_parse_xcworkspace_cached_confined(
        workspace_path,
        confine_root.as_deref(),
        scheme_or_target,
        configuration,
        platform,
        sdk_version,
        extra_build_settings,
        cache_dir,
        stat_cache,
    )
}

pub(in crate::direct_macos) fn collect_xcconfig_files(
    dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) {
    super::super::pbx_cache::collect_xcconfig_files_inner(dir, depth, out, None);
}
