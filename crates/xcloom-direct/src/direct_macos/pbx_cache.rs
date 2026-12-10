//! Cross-worktree relocatable `PbxProject` plan caching and stat-validated directory walk
//! acceleration for `load_or_parse_xcodeproj_cached_confined`.
//!
//! Keeps large `.xcodeproj`/`.xcworkspace` graphs (such as 300+ target apps) out of the 1.2–1.8 s
//! cold OpenStep parser on new worktrees (`C`) and eliminates redundant recursive `.xcconfig` /
//! `HEADER_SEARCH_PATHS` directory walks across warm builds (`B`, `D`) while failing closed on
//! any directory or file mutation (including same-second overwrites).

use crate::pbxproj_build::{
    display_rel, unique_cache_tmp_path, PbxProject, PbxResourceItem, ResolvedPbxTarget,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct WatchedDirStamp {
    pub(super) path: PathBuf,
    pub(super) mtime_sec: i64,
    pub(super) mtime_nsec: u32,
    pub(super) ino: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct CachedXcconfigWalk {
    pub(super) schema_version: u32,
    pub(super) root: PathBuf,
    pub(super) files: Vec<PathBuf>,
    pub(super) watched_dirs: Vec<WatchedDirStamp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct CachedDynamicTreeWalk {
    pub(super) schema_version: u32,
    pub(super) digest: String,
    pub(super) watched_dirs: Vec<WatchedDirStamp>,
    #[serde(default)]
    pub(super) absent_roots: Vec<PathBuf>,
}

const PBX_WALK_STAT_SCHEMA: u32 = 2;

pub(super) fn meta_mtime_ino(meta: &fs::Metadata) -> (i64, u32, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.mtime(), meta.mtime_nsec() as u32, meta.ino())
    }
    #[cfg(not(unix))]
    {
        let (sec, nsec) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
            .unwrap_or((0, 0));
        (sec, nsec, 0u64)
    }
}

pub(super) fn stat_dir_stamp(dir: &Path) -> Option<WatchedDirStamp> {
    let meta = fs::metadata(dir).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let (mtime_sec, mtime_nsec, ino) = meta_mtime_ino(&meta);
    Some(WatchedDirStamp {
        path: dir.to_path_buf(),
        mtime_sec,
        mtime_nsec,
        ino,
    })
}

/// Validate that every watched directory still exists with the exact recorded `(mtime_sec,
/// mtime_nsec, ino)` AND was last modified at least 2 seconds ago (guarding against same-second
/// directory mutations). Returns `false` (fail-closed -> re-walk) on any mismatch.
pub(super) fn watched_dirs_still_fresh(dirs: &[WatchedDirStamp]) -> bool {
    if dirs.is_empty() {
        return true;
    }
    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let cutoff = now_sec.saturating_sub(2);
    dirs.par_iter().all(|d| {
        let Some(cur) = stat_dir_stamp(&d.path) else {
            return false;
        };
        cur.mtime_sec < cutoff
            && cur.mtime_sec == d.mtime_sec
            && cur.mtime_nsec == d.mtime_nsec
            && cur.ino == d.ino
    })
}

fn xcconfig_walk_cache_path(cache_dir: &Path, root: &Path) -> PathBuf {
    let key = hex::encode(Sha256::digest(
        format!("xcconfig-walk-v1\0{}", root.display()).as_bytes(),
    ));
    cache_dir
        .join("pbx-stat-v1")
        .join(format!("xc-{}.json", &key[..24]))
}

fn dynamic_tree_walk_cache_path(
    cache_dir: &Path,
    confine_root: &Path,
    sync_roots: &[PathBuf],
    recursive_header_roots: &[PathBuf],
) -> PathBuf {
    let mut h = Sha256::new();
    h.update(b"dyn-tree-walk-v1\0");
    h.update(confine_root.to_string_lossy().as_bytes());
    h.update(b"\0");
    for sr in sync_roots {
        h.update(b"S:");
        h.update(sr.to_string_lossy().as_bytes());
        h.update(b"\0");
    }
    for hr in recursive_header_roots {
        h.update(b"H:");
        h.update(hr.to_string_lossy().as_bytes());
        h.update(b"\0");
    }
    let key = hex::encode(h.finalize());
    cache_dir
        .join("pbx-stat-v1")
        .join(format!("dt-{}.json", &key[..24]))
}

fn collect_xcconfig_files_recording_dirs(
    dir: &Path,
    depth: usize,
    out_files: &mut Vec<PathBuf>,
    out_dirs: &mut Vec<WatchedDirStamp>,
) {
    if depth > 6 {
        return;
    }
    if let Some(st) = stat_dir_stamp(dir) {
        out_dirs.push(st);
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname.starts_with('.')
            || matches!(
                fname,
                "build" | "DerivedData" | "SourcePackages" | "Pods" | "node_modules" | "target"
            )
        {
            continue;
        }
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_dir() {
            collect_xcconfig_files_recording_dirs(&p, depth + 1, out_files, out_dirs);
        } else if sm.file_type().is_file()
            && p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("xcconfig"))
        {
            out_files.push(p);
        }
    }
}

/// Stat-validated cached `.xcconfig` discovery under `root`. When every visited directory still
/// has its exact recorded `(mtime_sec, mtime_nsec, ino)` (aged >= 2s), returns the cached file
/// list in parallel `stat()` time (~2–5 ms) instead of walking the full repository tree to depth 6.
pub(super) fn collect_xcconfig_files_cached(root: &Path, cache_dir: &Path) -> Vec<PathBuf> {
    let cache_path = xcconfig_walk_cache_path(cache_dir, root);
    if let Ok(raw) = fs::read_to_string(&cache_path)
        && let Ok(entry) = serde_json::from_str::<CachedXcconfigWalk>(&raw)
        && entry.schema_version == PBX_WALK_STAT_SCHEMA
        && entry.root == root
        && watched_dirs_still_fresh(&entry.watched_dirs)
        && entry.files.iter().all(|f| f.is_file())
    {
        return entry.files;
    }
    let mut files = Vec::new();
    let mut watched_dirs = Vec::new();
    collect_xcconfig_files_recording_dirs(root, 0, &mut files, &mut watched_dirs);
    files.sort();
    files.dedup();
    if let Some(parent) = cache_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let entry = CachedXcconfigWalk {
        schema_version: PBX_WALK_STAT_SCHEMA,
        root: root.to_path_buf(),
        files: files.clone(),
        watched_dirs,
    };
    if let Ok(json) = serde_json::to_string(&entry) {
        let tmp =
            unique_cache_tmp_path(cache_path.parent().unwrap_or(cache_dir), "xc-walk", "json");
        if fs::write(&tmp, json).is_ok() && fs::rename(&tmp, &cache_path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
    files
}

fn walk_sync_root_entries_recording(
    dir: &Path,
    prefix: &str,
    depth: usize,
    hasher: &mut Sha256,
    watched_dirs: &mut Vec<WatchedDirStamp>,
) {
    if depth > 32 || !dir.is_dir() {
        return;
    }
    if let Some(st) = stat_dir_stamp(dir) {
        watched_dirs.push(st);
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name == ".DS_Store"
            || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(name)
            || name == "Pods"
        {
            continue;
        }
        let rel = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        let kind: u8 = if meta.file_type().is_symlink() {
            b'L'
        } else if meta.is_dir() {
            b'D'
        } else {
            b'F'
        };
        hasher.update([kind]);
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        if kind == b'D' {
            walk_sync_root_entries_recording(&child, &rel, depth + 1, hasher, watched_dirs);
        }
    }
}

fn walk_recursive_header_subdirs_recording(
    dir: &Path,
    prefix: &str,
    depth: usize,
    hasher: &mut Sha256,
    watched_dirs: &mut Vec<WatchedDirStamp>,
) {
    if depth > 16 || !dir.is_dir() {
        return;
    }
    if let Some(st) = stat_dir_stamp(dir) {
        watched_dirs.push(st);
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with('.')
            || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(name)
            || matches!(name, "Pods" | "build")
            || name.ends_with(".xcassets")
            || name.ends_with(".xcodeproj")
            || name.ends_with(".xcworkspace")
            || name.ends_with(".lproj")
            || name.ends_with(".framework")
            || name.ends_with(".xcframework")
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let rel = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        hasher.update(b"D");
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        walk_recursive_header_subdirs_recording(&child, &rel, depth + 1, hasher, watched_dirs);
    }
}

/// Stat-validated cached dynamic tree digest for `PBXFileSystemSynchronizedRootGroup` and
/// recursive `HEADER_SEARCH_PATHS` (`/**`) roots. Returns the exact same SHA-256 digest as an
/// uncached walk, short-circuiting via parallel directory `stat()` validation (~2–5 ms) whenever
/// no watched directory's `(mtime_sec, mtime_nsec, ino)` has changed.
pub(super) fn compute_pbx_dynamic_tree_digest_cached(
    sync_roots: &[PathBuf],
    recursive_header_roots: &[PathBuf],
    confine_root: &Path,
    cache_dir: &Path,
) -> String {
    let mut sorted_sync: Vec<PathBuf> = sync_roots.to_vec();
    sorted_sync.sort();
    let mut sorted_hdr: Vec<PathBuf> = recursive_header_roots.to_vec();
    sorted_hdr.sort();

    let cache_path =
        dynamic_tree_walk_cache_path(cache_dir, confine_root, &sorted_sync, &sorted_hdr);
    if (!sorted_sync.is_empty() || !sorted_hdr.is_empty())
        && let Ok(raw) = fs::read_to_string(&cache_path)
        && let Ok(entry) = serde_json::from_str::<CachedDynamicTreeWalk>(&raw)
        && entry.schema_version == PBX_WALK_STAT_SCHEMA
        && watched_dirs_still_fresh(&entry.watched_dirs)
        && entry.absent_roots.iter().all(|p| !p.exists())
    {
        return entry.digest;
    }

    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-pbx-dynamic-tree-v1\0");
    let mut watched_dirs = Vec::new();
    let mut absent_roots = Vec::new();
    for sr in &sorted_sync {
        hasher.update(b"SYNC\0");
        hasher.update(display_rel(sr, confine_root).as_bytes());
        hasher.update(b"\0");
        if sr.is_dir() {
            walk_sync_root_entries_recording(sr, "", 0, &mut hasher, &mut watched_dirs);
        } else {
            absent_roots.push(sr.clone());
        }
    }
    for hr in &sorted_hdr {
        hasher.update(b"HDR_REC\0");
        hasher.update(display_rel(hr, confine_root).as_bytes());
        hasher.update(b"\0");
        if hr.is_dir() {
            walk_recursive_header_subdirs_recording(hr, "", 0, &mut hasher, &mut watched_dirs);
        } else {
            absent_roots.push(hr.clone());
        }
    }
    let digest = hex::encode(hasher.finalize());
    if !watched_dirs.is_empty() || !absent_roots.is_empty() {
        // Deduplicate watched dirs while preserving deterministic order.
        let mut seen = BTreeSet::new();
        watched_dirs.retain(|d| seen.insert(d.path.clone()));
        absent_roots.sort();
        absent_roots.dedup();
        if let Some(parent) = cache_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let entry = CachedDynamicTreeWalk {
            schema_version: PBX_WALK_STAT_SCHEMA,
            digest: digest.clone(),
            watched_dirs,
            absent_roots,
        };
        if let Ok(json) = serde_json::to_string(&entry) {
            let tmp =
                unique_cache_tmp_path(cache_path.parent().unwrap_or(cache_dir), "dt-walk", "json");
            if fs::write(&tmp, json).is_ok() && fs::rename(&tmp, &cache_path).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        }
    }
    digest
}

fn rebase_path(p: &mut PathBuf, old_root: &Path, new_root: &Path) {
    if let Ok(rel) = p.strip_prefix(old_root) {
        *p = if rel.as_os_str().is_empty() {
            new_root.to_path_buf()
        } else {
            new_root.join(rel)
        };
    }
}

fn rebase_opt_path(opt: &mut Option<PathBuf>, old_root: &Path, new_root: &Path) {
    if let Some(p) = opt.as_mut() {
        rebase_path(p, old_root, new_root);
    }
}

fn rebase_path_vec(vec: &mut [PathBuf], old_root: &Path, new_root: &Path) {
    for p in vec.iter_mut() {
        rebase_path(p, old_root, new_root);
    }
}

fn rebase_string_prefix(s: &mut String, old_str: &str, new_str: &str) {
    if old_str.is_empty() || !s.contains(old_str) {
        return;
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s.as_str();
    let old_bytes = old_str.as_bytes();
    while let Some(pos) = rest.find(old_str) {
        out.push_str(&rest[..pos]);
        let before_all = out.as_bytes();
        let left_boundary_ok = if before_all.is_empty() {
            true
        } else {
            let prev = before_all[before_all.len() - 1];
            matches!(
                prev,
                b' ' | b'\t'
                    | b'\n'
                    | b'\r'
                    | b'"'
                    | b'\''
                    | b'='
                    | b':'
                    | b','
                    | b';'
                    | b'('
                    | b'['
                    | b'{'
            ) || (before_all.len() >= 2
                && before_all[before_all.len() - 2] == b'-'
                && matches!(prev, b'I' | b'F' | b'L')
                && (before_all.len() == 2
                    || matches!(
                        before_all[before_all.len() - 3],
                        b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b'=' | b',' | b';' | b'('
                    )))
        };
        let after = &rest[pos + old_bytes.len()..];
        let right_boundary_ok = after.is_empty()
            || matches!(
                after.as_bytes()[0],
                b'/' | b' '
                    | b'"'
                    | b'\''
                    | b':'
                    | b'='
                    | b';'
                    | b')'
                    | b']'
                    | b'}'
                    | b','
                    | b'\n'
                    | b'\r'
                    | b'\t'
            );
        if left_boundary_ok && right_boundary_ok {
            out.push_str(new_str);
        } else {
            out.push_str(old_str);
        }
        rest = after;
    }
    out.push_str(rest);
    *s = out;
}

fn path_confined_for_relocation(p: &Path, confine_root: &Path) -> bool {
    if !p.is_absolute() || p.starts_with(confine_root) {
        return true;
    }
    p.starts_with("/Applications/")
        || p.starts_with("/Library/Developer/")
        || p.starts_with("/System/")
        || p.starts_with("/usr/bin/")
        || p.starts_with("/usr/lib/")
        || p.starts_with("/usr/include/")
        || p.starts_with("/usr/share/")
        || p.starts_with("/usr/libexec/")
        || crate::pbxproj_build::is_safe_derived_source_packages_path(p)
}

/// Return `true` only when every resolved non-SDK/non-toolchain absolute path inside `proj` falls
/// inside `confine_root`. If any external host path exists outside `confine_root`, the plan MUST
/// be marked non-relocatable so another worktree never builds the original worktree's files.
pub(super) fn project_paths_confined_to(proj: &PbxProject, confine_root: &Path) -> bool {
    let ok = |p: &Path| path_confined_for_relocation(p, confine_root);
    let opt_ok = |opt: &Option<PathBuf>| opt.as_deref().is_none_or(ok);
    let slice_ok = |paths: &[PathBuf]| paths.iter().all(|p| ok(p));
    if !ok(&proj.source_root)
        || !ok(&proj.pbxproj_path)
        || !slice_ok(&proj.local_spm_packages)
        || !slice_ok(&proj.sync_group_roots)
        || !slice_ok(&proj.recursive_header_roots)
        || !opt_ok(&proj.cocoapods_pods_root)
    {
        return false;
    }
    for t in &proj.targets {
        if !opt_ok(&t.infoplist_file)
            || !opt_ok(&t.code_sign_entitlements)
            || !opt_ok(&t.bridging_header)
            || !slice_ok(&t.public_headers)
            || !slice_ok(&t.private_headers)
            || !slice_ok(&t.project_headers)
            || !opt_ok(&t.prefix_header)
            || !opt_ok(&t.modulemap_file)
            || !t.sources.iter().all(|s| ok(&s.path))
            || !slice_ok(&t.header_search_dirs)
            || !t.resources.iter().all(|r| match r {
                PbxResourceItem::XcStrings(p)
                | PbxResourceItem::XcAssets(p)
                | PbxResourceItem::BundleFile(p)
                | PbxResourceItem::LocalizedFile { path: p, .. } => ok(p),
            })
            || !slice_ok(&t.interface_builder_files)
            || !slice_ok(&t.metal_sources)
            || !slice_ok(&t.icon_bundles)
            || !slice_ok(&t.core_data_models)
            || !slice_ok(&t.core_data_mapping_models)
            || !slice_ok(&t.intent_definitions)
            || !slice_ok(&t.ml_models)
            || !slice_ok(&t.scn_assets)
            || !slice_ok(&t.sprite_atlases)
            || !slice_ok(&t.extra_build_rule_inputs)
            || !t.copy_files.iter().all(|c| ok(&c.src))
            || !slice_ok(&t.xcframeworks)
            || !t
                .swift_package_products
                .iter()
                .all(|d| opt_ok(&d.package_dir))
        {
            return false;
        }
    }
    true
}

fn rebase_target_paths(
    target: &mut ResolvedPbxTarget,
    old_root: &Path,
    new_root: &Path,
    old_str: &str,
    new_str: &str,
) {
    rebase_opt_path(&mut target.infoplist_file, old_root, new_root);
    rebase_opt_path(&mut target.code_sign_entitlements, old_root, new_root);
    rebase_opt_path(&mut target.bridging_header, old_root, new_root);
    rebase_path_vec(&mut target.public_headers, old_root, new_root);
    rebase_path_vec(&mut target.private_headers, old_root, new_root);
    rebase_path_vec(&mut target.project_headers, old_root, new_root);
    rebase_opt_path(&mut target.prefix_header, old_root, new_root);
    rebase_opt_path(&mut target.modulemap_file, old_root, new_root);
    for sf in &mut target.sources {
        rebase_path(&mut sf.path, old_root, new_root);
        for fl in &mut sf.compiler_flags {
            rebase_string_prefix(fl, old_str, new_str);
        }
    }
    rebase_path_vec(&mut target.header_search_dirs, old_root, new_root);
    for res in &mut target.resources {
        match res {
            PbxResourceItem::XcStrings(p)
            | PbxResourceItem::XcAssets(p)
            | PbxResourceItem::BundleFile(p)
            | PbxResourceItem::LocalizedFile { path: p, .. } => {
                rebase_path(p, old_root, new_root);
            }
        }
    }
    rebase_path_vec(&mut target.interface_builder_files, old_root, new_root);
    rebase_path_vec(&mut target.metal_sources, old_root, new_root);
    rebase_path_vec(&mut target.icon_bundles, old_root, new_root);
    rebase_path_vec(&mut target.core_data_models, old_root, new_root);
    rebase_path_vec(&mut target.core_data_mapping_models, old_root, new_root);
    rebase_path_vec(&mut target.intent_definitions, old_root, new_root);
    rebase_path_vec(&mut target.ml_models, old_root, new_root);
    rebase_path_vec(&mut target.scn_assets, old_root, new_root);
    rebase_path_vec(&mut target.sprite_atlases, old_root, new_root);
    for rule in &mut target.build_rules {
        for p in &mut rule.input_files {
            rebase_string_prefix(p, old_str, new_str);
        }
        for p in &mut rule.output_files {
            rebase_string_prefix(p, old_str, new_str);
        }
        for fl in &mut rule.output_files_compiler_flags {
            rebase_string_prefix(fl, old_str, new_str);
        }
        rebase_string_prefix(&mut rule.script, old_str, new_str);
    }
    rebase_path_vec(&mut target.extra_build_rule_inputs, old_root, new_root);
    for c in &mut target.copy_files {
        rebase_path(&mut c.src, old_root, new_root);
    }
    if let Some(leg) = target.legacy_target.as_mut() {
        rebase_string_prefix(&mut leg.build_working_directory, old_str, new_str);
        rebase_string_prefix(&mut leg.build_arguments_string, old_str, new_str);
    }
    for sp in &mut target.shell_script_phases {
        for p in &mut sp.input_paths {
            rebase_string_prefix(p, old_str, new_str);
        }
        for p in &mut sp.output_paths {
            rebase_string_prefix(p, old_str, new_str);
        }
        for p in &mut sp.input_file_list_paths {
            rebase_string_prefix(p, old_str, new_str);
        }
        for p in &mut sp.output_file_list_paths {
            rebase_string_prefix(p, old_str, new_str);
        }
    }
    rebase_path_vec(&mut target.xcframeworks, old_root, new_root);
    for dep in &mut target.swift_package_products {
        rebase_opt_path(&mut dep.package_dir, old_root, new_root);
    }
    let mut new_bs = BTreeMap::new();
    for (k, mut v) in std::mem::take(&mut target.build_settings) {
        rebase_string_prefix(&mut v, old_str, new_str);
        new_bs.insert(k, v);
    }
    target.build_settings = new_bs;
}

/// Relocate every absolute path inside a cached [`PbxProject`] from `old_root` to `new_root` so a
/// newly created git worktree (`C`) reuses the parsed `.xcodeproj` plan in milliseconds instead of
/// re-parsing multi-megabyte OpenStep `project.pbxproj` files from scratch.
pub(super) fn rebase_pbx_project_paths(
    proj: &mut PbxProject,
    old_root: &Path,
    new_root: &Path,
) -> bool {
    if old_root == new_root {
        return true;
    }
    let Some(old_str) = old_root.to_str() else {
        return false;
    };
    let Some(new_str) = new_root.to_str() else {
        return false;
    };
    if old_str.is_empty() || new_str.is_empty() {
        return false;
    }
    rebase_path(&mut proj.source_root, old_root, new_root);
    rebase_path(&mut proj.pbxproj_path, old_root, new_root);
    rebase_path_vec(&mut proj.local_spm_packages, old_root, new_root);
    rebase_path_vec(&mut proj.sync_group_roots, old_root, new_root);
    rebase_path_vec(&mut proj.recursive_header_roots, old_root, new_root);
    rebase_opt_path(&mut proj.cocoapods_pods_root, old_root, new_root);
    for t in &mut proj.targets {
        rebase_target_paths(t, old_root, new_root, old_str, new_str);
    }
    for u in &mut proj.unsupported_inputs {
        rebase_string_prefix(&mut u.item, old_str, new_str);
        rebase_opt_path(&mut u.path, old_root, new_root);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pbxproj_build::{PbxSourceFile, SourceLanguage};
    use crate::unsupported::UnsupportedInput;

    #[test]
    fn rebase_pbx_project_paths_relocates_without_sibling_prefix_corruption() {
        let old_root = PathBuf::from("/tmp/xcloom-wt1");
        let new_root = PathBuf::from("/tmp/xcloom-wt2");
        let mut build_settings = BTreeMap::new();
        build_settings.insert(
            "OTHER_CFLAGS".into(),
            "-I/tmp/xcloom-wt1/Include -I/tmp/xcloom-wt10/Sibling".into(),
        );
        build_settings.insert("SRCROOT".into(), "/tmp/xcloom-wt1".into());
        let mut proj = PbxProject {
            source_root: old_root.clone(),
            pbxproj_path: old_root.join("App.xcodeproj/project.pbxproj"),
            local_spm_packages: vec![old_root.join("Packages/Core")],
            remote_spm_packages: Vec::new(),
            targets: vec![ResolvedPbxTarget {
                id: "T1".into(),
                name: "App".into(),
                product_name: "App".into(),
                module_name: "App".into(),
                product_type: "com.apple.product-type.application".into(),
                bundle_id: "com.example.app".into(),
                marketing_version: "1.0".into(),
                current_project_version: "1".into(),
                deployment_target: "17.0".into(),
                explicit_deployment_target: None,
                infoplist_file: Some(old_root.join("App/Info.plist")),
                info_plist_properties: plist::Dictionary::new(),
                generate_infoplist: false,
                code_sign_entitlements: None,
                inline_entitlements: None,
                bridging_header: Some(old_root.join("App/Bridge.h")),
                public_headers: vec![old_root.join("App/Pub.h")],
                private_headers: Vec::new(),
                project_headers: Vec::new(),
                prefix_header: None,
                modulemap_file: None,
                sources: vec![PbxSourceFile {
                    path: old_root.join("App/Main.swift"),
                    language: SourceLanguage::Swift,
                    compiler_flags: vec!["-I/tmp/xcloom-wt1/Flags".into()],
                }],
                header_search_dirs: vec![
                    old_root.join("App/Headers"),
                    PathBuf::from("/tmp/xcloom-wt10/ExternalHeaders"),
                ],
                resources: vec![PbxResourceItem::XcAssets(
                    old_root.join("App/Assets.xcassets"),
                )],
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
                system_frameworks: Vec::new(),
                weak_system_frameworks: Vec::new(),
                system_libraries: Vec::new(),
                dependency_target_ids: Vec::new(),
                dep_embed_subdirs: Default::default(),
                dep_keep_headers: Default::default(),
                swift_package_products: Vec::new(),
                embedded_spm_products: Vec::new(),
                embedded_xcframeworks: Vec::new(),
                build_settings,
                settings_diagnostics: Vec::new(),
            }],
            unsupported_inputs: vec![UnsupportedInput {
                category: "note".into(),
                target: Some("App".into()),
                item: "/tmp/xcloom-wt1/Item and /tmp/xcloom-wt10/Keep".into(),
                path: None,
            }],
            sync_group_roots: vec![old_root.join("App/Sync")],
            recursive_header_roots: vec![old_root.join("App/Headers")],
            cocoapods_pods_root: Some(old_root.join("Pods")),
            available_configurations: vec!["Debug".into()],
            test_target_ids: BTreeMap::new(),
        };

        assert!(rebase_pbx_project_paths(&mut proj, &old_root, &new_root));
        assert_eq!(proj.source_root, new_root);
        assert_eq!(
            proj.pbxproj_path,
            new_root.join("App.xcodeproj/project.pbxproj")
        );
        assert_eq!(
            proj.local_spm_packages,
            vec![new_root.join("Packages/Core")]
        );
        assert_eq!(proj.cocoapods_pods_root, Some(new_root.join("Pods")));
        let t = &proj.targets[0];
        assert_eq!(t.sources[0].path, new_root.join("App/Main.swift"));
        assert_eq!(
            t.sources[0].compiler_flags,
            vec!["-I/tmp/xcloom-wt2/Flags".to_string()]
        );
        assert_eq!(t.header_search_dirs[0], new_root.join("App/Headers"));
        assert_eq!(
            t.header_search_dirs[1],
            PathBuf::from("/tmp/xcloom-wt10/ExternalHeaders")
        );
        assert_eq!(
            t.build_settings["OTHER_CFLAGS"],
            "-I/tmp/xcloom-wt2/Include -I/tmp/xcloom-wt10/Sibling"
        );
        assert_eq!(t.build_settings["SRCROOT"], "/tmp/xcloom-wt2");
        assert_eq!(
            proj.unsupported_inputs[0].item,
            "/tmp/xcloom-wt2/Item and /tmp/xcloom-wt10/Keep"
        );
        // External header dir `/tmp/xcloom-wt10/ExternalHeaders` is outside `new_root`, so
        // `project_paths_confined_to` MUST mark this plan non-relocatable!
        assert!(!project_paths_confined_to(&proj, &new_root));
        proj.targets[0].header_search_dirs.pop();
        assert!(project_paths_confined_to(&proj, &new_root));
    }

    #[test]
    fn rebase_string_prefix_enforces_left_and_right_boundaries() {
        let mut s =
            "/other/tmp/wt1/file -I/tmp/wt1/Inc \"-F/tmp/wt1/Fw\" {/tmp/wt1} [/tmp/wt1] //tmp/wt1"
                .to_string();
        rebase_string_prefix(&mut s, "/tmp/wt1", "/tmp/wt2");
        assert_eq!(
            s,
            "/other/tmp/wt1/file -I/tmp/wt2/Inc \"-F/tmp/wt2/Fw\" {/tmp/wt2} [/tmp/wt2] //tmp/wt1"
        );
    }

    #[test]
    fn xcconfig_and_dynamic_tree_caches_invalidate_on_new_entries() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        let cache = td.path().join("cache");
        let cfg_dir = repo.join("Config");
        let hdr_root = repo.join("Headers");
        let absent_sync = repo.join("SyncNew");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&hdr_root).unwrap();
        fs::write(cfg_dir.join("Base.xcconfig"), "A = 1\n").unwrap();

        let xc1 = collect_xcconfig_files_cached(&repo, &cache);
        assert_eq!(xc1, vec![cfg_dir.join("Base.xcconfig")]);
        fs::write(cfg_dir.join("Extra.xcconfig"), "B = 2\n").unwrap();
        let xc2 = collect_xcconfig_files_cached(&repo, &cache);
        assert_eq!(
            xc2,
            vec![
                cfg_dir.join("Base.xcconfig"),
                cfg_dir.join("Extra.xcconfig")
            ]
        );

        let d1 = compute_pbx_dynamic_tree_digest_cached(
            std::slice::from_ref(&absent_sync),
            std::slice::from_ref(&hdr_root),
            &repo,
            &cache,
        );
        fs::create_dir_all(hdr_root.join("Sub")).unwrap();
        let d2 = compute_pbx_dynamic_tree_digest_cached(
            std::slice::from_ref(&absent_sync),
            std::slice::from_ref(&hdr_root),
            &repo,
            &cache,
        );
        assert_ne!(
            d1, d2,
            "adding a header subdir must invalidate dynamic tree digest"
        );

        fs::create_dir_all(&absent_sync).unwrap();
        fs::write(absent_sync.join("Added.swift"), "let x = 1\n").unwrap();
        let d3 = compute_pbx_dynamic_tree_digest_cached(
            std::slice::from_ref(&absent_sync),
            std::slice::from_ref(&hdr_root),
            &repo,
            &cache,
        );
        assert_ne!(
            d2, d3,
            "creating a previously absent sync root must invalidate digest"
        );
    }
}
