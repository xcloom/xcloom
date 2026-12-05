//! PBXGroup path resolution, resource classification, and enclosing-root discovery.

use super::*;
use crate::unsupported::{unsupported_input_category, UnsupportedInput};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[allow(clippy::too_many_arguments)]
pub(in crate::pbxproj_build) fn walk_pbx_group(
    objects: &PbxDictRef<'_>,
    node_id: &str,
    source_root: &Path,
    parent_dir: &Path,
    visited: &mut BTreeSet<String>,
    file_paths: &mut BTreeMap<String, PathBuf>,
    variant_groups: &mut BTreeMap<String, Vec<(String, PathBuf)>>,
    sync_group_dirs: &mut BTreeMap<String, PathBuf>,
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
            file_paths.insert(node_id.to_string(), cur_dir);
        }
        "PBXFileSystemSynchronizedRootGroup" => {
            sync_group_dirs.insert(node_id.to_string(), cur_dir);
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
                        file_paths.insert(cid.to_string(), resolved.clone());
                        variants.push((lang, resolved));
                    }
                }
            }
            variant_groups.insert(node_id.to_string(), variants);
        }
        "XCVersionGroup" => {
            file_paths.insert(node_id.to_string(), cur_dir.clone());
            if let Some(children) = obj.get_array("children") {
                for cv in children {
                    if let Some(cid) = cv.as_str() {
                        walk_pbx_group(
                            objects,
                            cid,
                            source_root,
                            &cur_dir,
                            visited,
                            file_paths,
                            variant_groups,
                            sync_group_dirs,
                        );
                    }
                }
            }
        }
        "PBXGroup" => {
            if let Some(children) = obj.get_array("children") {
                for cv in children {
                    if let Some(cid) = cv.as_str() {
                        walk_pbx_group(
                            objects,
                            cid,
                            source_root,
                            &cur_dir,
                            visited,
                            file_paths,
                            variant_groups,
                            sync_group_dirs,
                        );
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
    if p.is_absolute() {
        return p.to_path_buf();
    }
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
}

pub(in crate::pbxproj_build) fn resolve_relative_to_root(source_root: &Path, p: &str) -> PathBuf {
    let path = Path::new(p);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        source_root.join(path)
    }
}

/// Path of `p` relative to `root` for messages (falls back to the full path).
pub fn display_rel(p: &Path, root: &Path) -> String {
    p.strip_prefix(root)
        .map(|r| r.display().to_string())
        .unwrap_or_else(|_| p.display().to_string())
}

/// Classify a resource path; inputs that need a macOS-only compiler are recorded in
/// `unsupported` (and never copied raw into the bundle).
pub fn classify_resource_path(
    rpath: &Path,
    resources: &mut Vec<PbxResourceItem>,
    unsupported: &mut Vec<UnsupportedInput>,
    target_name: &str,
    source_root: &Path,
) {
    if let Some(cat) = unsupported_input_category(rpath) {
        unsupported.push(UnsupportedInput::new(
            cat,
            Some(target_name),
            display_rel(rpath, source_root),
        ));
        return;
    }
    let ext = rpath
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "xcstrings" {
        resources.push(PbxResourceItem::XcStrings(rpath.to_path_buf()));
        return;
    }
    if ext == "xcassets" {
        resources.push(PbxResourceItem::XcAssets(rpath.to_path_buf()));
        return;
    }
    if let Some(parent_name) = rpath
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        && let Some(lang) = parent_name.strip_suffix(".lproj")
    {
        resources.push(PbxResourceItem::LocalizedFile {
            lang: lang.to_string(),
            path: rpath.to_path_buf(),
        });
        return;
    }
    resources.push(PbxResourceItem::BundleFile(rpath.to_path_buf()));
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
    let abs_start = if start.is_absolute() {
        start.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(start)
    };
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
