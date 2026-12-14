//! PBXGroup path resolution, resource classification, and enclosing-root discovery.

use super::{PbxDictRef, PbxValueRef};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Normalize lexical `.` and `..` segments while strictly preserving POSIX symlink safety:
///
/// - Never resolves symlinks (a symlink stays lexical so downstream confinement checks see it).
/// - Never collapses `<dir>/..` when `<dir>` exists on disk as a symlink! On POSIX,
///   `symlink/..` resolves the symlink target's parent (which may lie outside `source_root`),
///   whereas collapsing it lexically would silently drop the symlink traversal and either hide
///   an escape or point at the wrong directory.
/// - For relative paths, symlink checks are anchored against `anchor` (never process CWD).
/// - Collapsing a non-empty relative path down to the current directory (`"."`, `"a/.."`) returns
///   `PathBuf::from(".")` rather than an empty path.
pub(crate) fn normalize_lexical_preserving_symlinks_under(
    path: &Path,
    anchor: Option<&Path>,
) -> PathBuf {
    let mut stack: Vec<Component<'_>> = Vec::new();
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(pre) => {
                stack.push(Component::Prefix(pre));
            }
            Component::RootDir => {
                has_root = true;
                stack.retain(|c| matches!(c, Component::Prefix(_)));
                stack.push(Component::RootDir);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    let prefix_so_far = components_to_pathbuf(&stack);
                    let probe_path = if prefix_so_far.is_absolute() {
                        Some(prefix_so_far)
                    } else {
                        anchor.map(|base| base.join(&prefix_so_far))
                    };
                    let is_symlink = probe_path.is_some_and(|p| {
                        fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink())
                    });
                    if is_symlink {
                        stack.push(Component::ParentDir);
                    } else {
                        stack.pop();
                    }
                } else if matches!(
                    stack.last(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    // Preserve root without collapsing past it.
                } else if !has_root {
                    stack.push(Component::ParentDir);
                } else {
                    // Preceded by a kept `ParentDir` after a symlink under an absolute root.
                    stack.push(Component::ParentDir);
                }
            }
            Component::Normal(seg) => {
                stack.push(Component::Normal(seg));
            }
        }
    }
    if stack.is_empty() {
        if path.as_os_str().is_empty() {
            return PathBuf::new();
        }
        return PathBuf::from(".");
    }
    components_to_pathbuf(&stack)
}

pub(crate) fn normalize_lexical_preserving_symlinks(path: &Path) -> PathBuf {
    normalize_lexical_preserving_symlinks_under(path, None)
}

fn components_to_pathbuf(comps: &[Component<'_>]) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in comps {
        out.push(comp.as_os_str());
    }
    out
}

#[derive(Default)]
pub(in crate::pbxproj_build) struct PbxFileTree {
    pub(in crate::pbxproj_build) file_paths: BTreeMap<String, PathBuf>,
    pub(in crate::pbxproj_build) variant_groups: BTreeMap<String, Vec<(String, PathBuf)>>,
    pub(in crate::pbxproj_build) sync_group_dirs: BTreeMap<String, PathBuf>,
}

/// Walk `project_obj.mainGroup` (if present) and fall back to any ungrouped file references.
pub(in crate::pbxproj_build) fn collect_pbx_file_tree(
    objects: &PbxDictRef<'_>,
    project_obj: &PbxValueRef<'_>,
    source_root: &Path,
    include_ungrouped_version_groups: bool,
) -> PbxFileTree {
    let mut tree = PbxFileTree::default();
    if let Some(main_group_id) = project_obj.get_str("mainGroup") {
        let mut visited = BTreeSet::new();
        walk_pbx_group(
            objects,
            main_group_id,
            source_root,
            source_root,
            &mut visited,
            &mut tree,
        );
    }
    for (id, obj) in objects {
        if tree.file_paths.contains_key(id) {
            continue;
        }
        let isa = obj.get_str("isa");
        let is_target_isa = isa == Some("PBXFileReference")
            || (include_ungrouped_version_groups && isa == Some("XCVersionGroup"));
        if is_target_isa && let Some(p) = obj.get_str("path") {
            tree.file_paths.insert(
                id.to_string(),
                resolve_pbx_node_path(source_root, source_root, obj, p),
            );
        }
    }
    tree
}

fn walk_pbx_group(
    objects: &PbxDictRef<'_>,
    node_id: &str,
    source_root: &Path,
    parent_dir: &Path,
    visited: &mut BTreeSet<String>,
    tree: &mut PbxFileTree,
) {
    if !visited.insert(node_id.to_string()) {
        return;
    }
    let Some(obj) = objects.get(node_id) else {
        return;
    };
    let isa = obj.get_str("isa").unwrap_or("");
    let cur_dir = match obj.get_str("path") {
        Some(p) if !p.is_empty() => resolve_pbx_node_path(source_root, parent_dir, obj, p),
        _ => parent_dir.to_path_buf(),
    };

    match isa {
        "PBXFileReference" => {
            tree.file_paths.insert(node_id.to_string(), cur_dir);
        }
        "PBXFileSystemSynchronizedRootGroup" => {
            tree.sync_group_dirs.insert(node_id.to_string(), cur_dir);
        }
        "PBXVariantGroup" => {
            let mut variants = Vec::new();
            if let Some(children) = obj.get_array("children") {
                for cv in children {
                    let Some(cid) = cv.as_str() else {
                        continue;
                    };
                    let Some(cobj) = objects.get(cid) else {
                        continue;
                    };
                    if let Some(cp) = cobj.get_str("path") {
                        let resolved = resolve_pbx_node_path(source_root, &cur_dir, cobj, cp);
                        let lang = Path::new(cp)
                            .parent()
                            .and_then(|p| p.file_name())
                            .and_then(|s| s.to_str())
                            .and_then(|s| s.strip_suffix(".lproj"))
                            .map(ToString::to_string)
                            .or_else(|| {
                                cobj.get_str("name")
                                    .map(|s| s.strip_suffix(".lproj").unwrap_or(s).to_string())
                            })
                            .unwrap_or_else(|| "Base".to_string());
                        tree.file_paths.insert(cid.to_string(), resolved.clone());
                        variants.push((lang, resolved));
                    }
                }
            }
            tree.variant_groups.insert(node_id.to_string(), variants);
        }
        "XCVersionGroup" | "PBXGroup" => {
            if isa == "XCVersionGroup" {
                tree.file_paths.insert(node_id.to_string(), cur_dir.clone());
            }
            if let Some(children) = obj.get_array("children") {
                for cv in children {
                    if let Some(cid) = cv.as_str() {
                        walk_pbx_group(objects, cid, source_root, &cur_dir, visited, tree);
                    }
                }
            }
        }
        _ => {}
    }
}

pub(in crate::pbxproj_build) fn resolve_pbx_node_path(
    source_root: &Path,
    parent_dir: &Path,
    obj: &PbxValueRef<'_>,
    rel_path: &str,
) -> PathBuf {
    let p = Path::new(rel_path);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        match obj.get_str("sourceTree").unwrap_or("<group>") {
            "SOURCE_ROOT" | "PROJECT_DIR" => source_root.join(p),
            "PODS_ROOT" => {
                let nested = source_root.join("Pods");
                if nested.is_dir() {
                    nested.join(p)
                } else {
                    source_root.join(p)
                }
            }
            _ => parent_dir.join(p),
        }
    };
    normalize_lexical_preserving_symlinks(&joined)
}

pub(in crate::pbxproj_build) fn resolve_relative_to_root(source_root: &Path, p: &str) -> PathBuf {
    let path = Path::new(p);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        source_root.join(path)
    };
    normalize_lexical_preserving_symlinks(&joined)
}

/// Path of `p` relative to `root` for messages and cache keys (falls back to the normalized full
/// path). Normalizes lexical `.` / `..` segments before `strip_prefix` while preserving symlinks
/// so `root/a/b/../c.swift` yields `a/c.swift` and escaping paths like `root/../../etc/passwd` or
/// `root/symlink/../secret` never produce a misleading relative path containing `..`.
pub fn display_rel(p: &Path, root: &Path) -> String {
    let norm_root = normalize_lexical_preserving_symlinks(root);
    let norm_p = normalize_lexical_preserving_symlinks_under(p, Some(&norm_root));
    if let Ok(rel) = norm_p.strip_prefix(&norm_root)
        && !rel.components().any(|c| matches!(c, Component::ParentDir))
    {
        return rel.display().to_string();
    }
    norm_p.display().to_string()
}

pub fn is_momc_model_path(path: &Path) -> bool {
    path.extension().and_then(|s| s.to_str()).is_some_and(|e| {
        e.eq_ignore_ascii_case("xcdatamodeld") || e.eq_ignore_ascii_case("xcdatamodel")
    })
}

pub fn is_mapc_model_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("xcmappingmodel"))
}

pub fn is_xcstickers_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("xcstickers"))
}

/// Find the nearest enclosing git repository root (`.git` directory or git worktree `.git` file)
/// starting from `start`, stopping immediately if any walked directory or `.git` entry is a
/// symlink so untrusted symlink trees can never escape to an unrelated enclosing repository.
pub(crate) fn find_enclosing_git_root(start: &Path) -> Option<PathBuf> {
    find_enclosing_root_with(start, &[".git"])
}

/// Nearest directory at or above `start` holding any of `markers`, with the same symlink rules as
/// [`find_enclosing_git_root`].
pub(crate) fn find_enclosing_root_with(start: &Path, markers: &[&str]) -> Option<PathBuf> {
    let raw_abs = if start.is_absolute() {
        start.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(start)
    };
    let abs_start = normalize_lexical_preserving_symlinks(&raw_abs);
    // If `..` remained uncollapsed because an ancestor was a symlink, refuse to walk upward across
    // that symlink boundary.
    if abs_start
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    let mut cur = Some(abs_start.as_path());
    while let Some(dir) = cur {
        let meta = fs::symlink_metadata(dir).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        for marker in markers {
            if let Ok(mmeta) = fs::symlink_metadata(dir.join(marker)) {
                if mmeta.file_type().is_symlink() {
                    return None;
                }
                return Some(dir.to_path_buf());
            }
        }
        cur = dir.parent();
    }
    None
}

#[cfg(test)]
#[path = "paths_tests.rs"]
mod tests;
