use super::*;
use crate::pbxproj_build::ensure_path_confined_to_source_root;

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
    assert!(ensure_path_confined_to_source_root(&resolved_in, &repo, "in-repo symlink").is_ok());

    // 3. Regular non-symlink dir with `..` inside a git repo still finds the enclosing root.
    assert_eq!(
        find_enclosing_git_root(&repo.join("inner/deep/..")).unwrap(),
        repo
    );
}
