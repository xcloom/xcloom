//! PBXGroup path resolution, resource classification, and enclosing-root discovery.

use super::*;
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
mod tests {
    use super::*;

    #[test]
    fn lexical_normalization_collapses_safe_parent_segments_and_preserves_dot_and_escapes() {
        assert_eq!(
            normalize_lexical_preserving_symlinks(Path::new(".")),
            PathBuf::from(".")
        );
        assert_eq!(
            normalize_lexical_preserving_symlinks(Path::new("a/..")),
            PathBuf::from(".")
        );
        assert_eq!(
            normalize_lexical_preserving_symlinks(Path::new("a/b/../c.swift")),
            PathBuf::from("a/c.swift")
        );
        assert_eq!(
            normalize_lexical_preserving_symlinks(Path::new("a/./b/c/../../d.swift")),
            PathBuf::from("a/d.swift")
        );
        assert_eq!(
            normalize_lexical_preserving_symlinks(Path::new("../../escape")),
            PathBuf::from("../../escape")
        );
        assert_eq!(
            normalize_lexical_preserving_symlinks(Path::new("a/../../escape")),
            PathBuf::from("../escape")
        );
        assert_eq!(
            normalize_lexical_preserving_symlinks(Path::new("/repo/a/b/../c.swift")),
            PathBuf::from("/repo/a/c.swift")
        );
        assert_eq!(
            normalize_lexical_preserving_symlinks(Path::new("/repo/../../etc/passwd")),
            PathBuf::from("/etc/passwd")
        );
    }

    #[test]
    fn resolve_relative_and_display_rel_normalize_dotdot_and_block_escape() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("repo");
        fs::create_dir_all(root.join("a/b")).unwrap();
        let target_c = root.join("a/c.swift");
        fs::write(&target_c, "struct C {}\n").unwrap();

        let resolved = resolve_relative_to_root(&root, "a/b/../c.swift");
        assert_eq!(resolved, target_c);
        assert_eq!(display_rel(&resolved, &root), "a/c.swift");
        assert_eq!(
            display_rel(&root.join("a/b/../c.swift"), &root),
            "a/c.swift"
        );
        assert!(ensure_path_confined_to_source_root(&resolved, &root, "swift source").is_ok());

        let escaped = resolve_relative_to_root(&root, "../../escape.swift");
        assert!(
            !escaped.starts_with(&root),
            "escape path must normalize outside root: {}",
            escaped.display()
        );
        assert!(ensure_path_confined_to_source_root(&escaped, &root, "swift source").is_err());
        let rel_escaped = display_rel(&root.join("../../escape.swift"), &root);
        assert!(
            !rel_escaped.starts_with(".."),
            "display_rel must not return deceptive relative escape: {rel_escaped}"
        );
        assert!(
            Path::new(&rel_escaped).is_absolute(),
            "display_rel for escaped absolute path must fall back to full path: {rel_escaped}"
        );
    }

    #[test]
    fn resolve_pbx_node_path_normalizes_group_parent_dotdot() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("repo");
        let sub_dir = root.join("App/Feature");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::create_dir_all(root.join("App/Shared")).unwrap();
        let shared_swift = root.join("App/Shared/Util.swift");
        fs::write(&shared_swift, "enum Util {}\n").unwrap();

        let pbx_src = r#"{
            F_GROUP = { isa = PBXFileReference; path = "../Shared/Util.swift"; sourceTree = "<group>"; };
            F_ROOT = { isa = PBXFileReference; path = "App/Feature/../Shared/Util.swift"; sourceTree = SOURCE_ROOT; };
            F_ESC = { isa = PBXFileReference; path = "../../../outside.swift"; sourceTree = "<group>"; };
        }"#;
        let parsed = crate::pbxproj_build::parse_openstep_pbxproj_ref(pbx_src).unwrap();
        let dict = parsed.as_dict().unwrap();
        let g = resolve_pbx_node_path(
            &root,
            &sub_dir,
            dict.get("F_GROUP").unwrap(),
            "../Shared/Util.swift",
        );
        assert_eq!(g, shared_swift);
        let r = resolve_pbx_node_path(
            &root,
            &sub_dir,
            dict.get("F_ROOT").unwrap(),
            "App/Feature/../Shared/Util.swift",
        );
        assert_eq!(r, shared_swift);
        let esc = resolve_pbx_node_path(
            &root,
            &sub_dir,
            dict.get("F_ESC").unwrap(),
            "../../../outside.swift",
        );
        assert!(ensure_path_confined_to_source_root(&esc, &root, "PBXFileReference").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_dir_with_dotdot_preserves_symlink_safety_and_blocks_escape() {
        let td = tempfile::tempdir().unwrap();
        let outside = td.path().join("outside");
        let outside_sub = outside.join("sub");
        let repo = td.path().join("repo");
        fs::create_dir_all(&outside_sub).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(repo.join("inner/deep")).unwrap();
        fs::write(outside.join("secret.swift"), "let secret = 1\n").unwrap();
        fs::write(repo.join("inner/real.swift"), "let real = 1\n").unwrap();

        // 1. Symlink pointing outside repo: `link/../secret.swift` MUST NOT collapse to
        //    `repo/secret.swift`; it must preserve `link/..` so confinement rejects the escape.
        let link_out = repo.join("link_out");
        std::os::unix::fs::symlink(&outside_sub, &link_out).unwrap();
        let resolved_out = resolve_relative_to_root(&repo, "link_out/../secret.swift");
        assert!(
            resolved_out
                .components()
                .any(|c| matches!(c, Component::ParentDir)),
            "symlink/.. must not be collapsed away: {}",
            resolved_out.display()
        );
        assert!(
            ensure_path_confined_to_source_root(&resolved_out, &repo, "symlinked source").is_err(),
            "symlink/../secret.swift must fail confinement: {}",
            resolved_out.display()
        );
        // Relative path anchored against `repo` (independent of process CWD) preserves symlink/..
        let rel_anchored = normalize_lexical_preserving_symlinks_under(
            Path::new("link_out/../secret.swift"),
            Some(&repo),
        );
        assert_eq!(rel_anchored, PathBuf::from("link_out/../secret.swift"));
        let disp = display_rel(&resolved_out, &repo);
        assert!(
            Path::new(&disp).is_absolute(),
            "display_rel must not strip prefix over symlink/..: {disp}"
        );
        assert!(
            find_enclosing_git_root(&repo.join("link_out/..")).is_none(),
            "find_enclosing_git_root must refuse symlink/.. traversal"
        );

        // 2. Symlink pointing inside repo (`link_in -> repo/inner/deep`): `link_in/../real.swift`
        //    resolves on POSIX to `repo/inner/real.swift`, NOT `repo/real.swift`. Preserving
        //    `link_in/..` keeps POSIX target identity AND still passes confinement (inside repo).
        let link_in = repo.join("link_in");
        std::os::unix::fs::symlink(repo.join("inner/deep"), &link_in).unwrap();
        let resolved_in = resolve_relative_to_root(&repo, "link_in/../real.swift");
        assert_eq!(
            fs::canonicalize(&resolved_in).unwrap(),
            fs::canonicalize(repo.join("inner/real.swift")).unwrap()
        );
        assert!(
            ensure_path_confined_to_source_root(&resolved_in, &repo, "in-repo symlink").is_ok()
        );

        // 3. Regular non-symlink dir with `..` inside a git repo still finds the enclosing root.
        assert_eq!(
            find_enclosing_git_root(&repo.join("inner/deep/..")).unwrap(),
            repo
        );
    }
}
