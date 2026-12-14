use super::*;

#[test]
fn clones_directory_tree_preserving_symlinks_and_replacing_existing_dest() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("src_bundle");
    fs::create_dir_all(src.join("Versions").join("A")).unwrap();
    fs::write(src.join("Versions").join("A").join("Lib"), b"macho-bytes").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("A", src.join("Versions").join("Current")).unwrap();

    let dst = td.path().join("dst_bundle");
    fs::create_dir_all(&dst).unwrap();
    fs::write(dst.join("stale.txt"), b"old").unwrap();

    clone_or_copy_entry(&src, &dst).unwrap();
    assert!(!dst.join("stale.txt").exists());
    assert_eq!(
        fs::read(dst.join("Versions").join("A").join("Lib")).unwrap(),
        b"macho-bytes"
    );
    #[cfg(unix)]
    assert!(fs::symlink_metadata(dst.join("Versions").join("Current"))
        .unwrap()
        .file_type()
        .is_symlink());
}

#[test]
fn clones_single_file_and_creates_missing_parent_dirs() {
    let td = tempfile::tempdir().unwrap();
    let src_file = td.path().join("input.bin");
    fs::write(&src_file, b"hello-clonefile").unwrap();
    let dst_file = td.path().join("nested").join("deep").join("output.bin");

    clone_or_copy_entry(&src_file, &dst_file).unwrap();
    assert_eq!(fs::read(&dst_file).unwrap(), b"hello-clonefile");
}

#[test]
fn self_clone_is_noop_and_missing_src_preserves_existing_dst() {
    let td = tempfile::tempdir().unwrap();
    let exec = td.path().join("WidgetExt");
    fs::write(&exec, b"macho-exec").unwrap();

    // Direct self-clone (`src == dst`) MUST NOT delete `exec`.
    clone_or_copy_entry(&exec, &exec).unwrap();
    assert_eq!(fs::read(&exec).unwrap(), b"macho-exec");

    // Self-clone through an aliased parent symlink MUST NOT delete `exec`.
    #[cfg(unix)]
    {
        let alias = td.path().join("alias_dir");
        std::os::unix::fs::symlink(td.path(), &alias).unwrap();
        let aliased_exec = alias.join("WidgetExt");
        clone_or_copy_entry(&exec, &aliased_exec).unwrap();
        assert_eq!(fs::read(&exec).unwrap(), b"macho-exec");
    }

    // Cloning a missing source MUST fail without removing an existing destination.
    let missing = td.path().join("does-not-exist");
    let err = clone_or_copy_entry(&missing, &exec).unwrap_err();
    assert!(err.to_string().contains("stat "), "err={err:#}");
    assert_eq!(fs::read(&exec).unwrap(), b"macho-exec");

    // Cloning a child into its ancestor directory MUST fail without deleting the tree.
    let dir = td.path().join("Bundle.appex");
    fs::create_dir_all(&dir).unwrap();
    let child = dir.join("WidgetExt");
    fs::write(&child, b"keep-me").unwrap();
    assert!(clone_or_copy_entry(&child, &dir).is_err());
    assert_eq!(fs::read(&child).unwrap(), b"keep-me");

    // Cloning a directory into its own descendant MUST fail without infinite recursion.
    let nested_dst = dir.join("sub").join("copy.appex");
    assert!(clone_or_copy_entry(&dir, &nested_dst).is_err());
    assert!(!nested_dst.exists());

    // Symlink `dst -> src` MUST be replaced with an independent copy (not treated as no-op).
    #[cfg(unix)]
    {
        let sym_dst = td.path().join("sym_to_exec");
        std::os::unix::fs::symlink(&exec, &sym_dst).unwrap();
        clone_or_copy_entry(&exec, &sym_dst).unwrap();
        assert!(!fs::symlink_metadata(&sym_dst)
            .unwrap()
            .file_type()
            .is_symlink());
        fs::write(&sym_dst, b"mutated-dst").unwrap();
        assert_eq!(
            fs::read(&exec).unwrap(),
            b"macho-exec",
            "mutating cloned dst after replacing symlink must not mutate CAS src"
        );
    }

    // Hardlink `dst` sharing `(dev, ino)` with `src` MUST be replaced with an independent
    // CoW clone so downstream in-place mutations (`strip`/`codesign`/`chmod`) never mutate src.
    #[cfg(unix)]
    {
        let hl_dst = td.path().join("hardlink_to_exec");
        fs::hard_link(&exec, &hl_dst).unwrap();
        clone_or_copy_entry(&exec, &hl_dst).unwrap();
        fs::write(&hl_dst, b"stripped-dst").unwrap();
        assert_eq!(
            fs::read(&exec).unwrap(),
            b"macho-exec",
            "mutating cloned dst after replacing hardlink must not mutate CAS src"
        );
    }

    // Single-segment relative destination (`Path::new("file").parent() == Some("")`) must work.
    struct RemoveOnDrop(PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let rel_src = td.path().join("rel_src.bin");
    fs::write(&rel_src, b"rel-bytes").unwrap();
    let rel_name = format!("xcloom-fs-clone-single-{}.tmp", std::process::id());
    let rel_dst = Path::new(&rel_name);
    let _cleanup = RemoveOnDrop(rel_dst.to_path_buf());
    clone_or_copy_entry(&rel_src, rel_dst).unwrap();
    assert_eq!(fs::read(rel_dst).unwrap(), b"rel-bytes");
}

#[test]
fn normalize_entry_path_nofollow_collapses_parent_dir_and_does_not_dereference_leaf_symlink() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("Src.app");
    fs::create_dir_all(&src).unwrap();

    // Lexical `nonexistent/../Src.app` collapses to `Src.app`.
    let via_parent = td.path().join("nonexistent/../Src.app");
    assert_eq!(
        normalize_entry_path_nofollow(&via_parent).unwrap(),
        normalize_entry_path_nofollow(&src).unwrap()
    );

    // A final symlink `Link.app -> Src.app` is NOT dereferenced to `Src.app`.
    #[cfg(unix)]
    {
        let link = td.path().join("Link.app");
        std::os::unix::fs::symlink(&src, &link).unwrap();
        let norm_link = normalize_entry_path_nofollow(&link).unwrap();
        let norm_src = normalize_entry_path_nofollow(&src).unwrap();
        assert_ne!(norm_link, norm_src);
        assert_eq!(
            norm_link.file_name().and_then(|s| s.to_str()),
            Some("Link.app")
        );
    }
}

#[test]
fn replace_dir_with_staged_swaps_existing_dir_atomically_from_nested_stage_dir() {
    let td = tempfile::tempdir().unwrap();
    let target = td.path().join("Target.app");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("old.txt"), b"v1").unwrap();

    let stage_wrapper = td.path().join(".stage-wrapper").join("staged");
    let staged = stage_wrapper.join("Target.app");
    fs::create_dir_all(&staged).unwrap();
    fs::write(staged.join("new.txt"), b"v2").unwrap();

    replace_dir_with_staged(&staged, &target).unwrap();
    assert!(!target.join("old.txt").exists());
    assert_eq!(fs::read(target.join("new.txt")).unwrap(), b"v2");
    assert!(!staged.exists());
}
