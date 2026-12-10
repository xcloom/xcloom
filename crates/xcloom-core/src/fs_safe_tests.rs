use super::*;
use std::time::{Duration, UNIX_EPOCH};

#[test]
fn reject_symlink_components_allows_real_and_uncreated_paths_and_blocks_symlinks() {
    let td = tempfile::tempdir().unwrap();
    let real_dir = td.path().join("a").join("b");
    fs::create_dir_all(&real_dir).unwrap();
    let real_file = real_dir.join("file.txt");
    fs::write(&real_file, b"ok").unwrap();

    reject_symlink_components(&real_file, "target").unwrap();
    reject_symlink_components(&real_dir.join("future").join("nested.bin"), "target").unwrap();

    // Parent traversal is always rejected.
    let err = reject_symlink_components(&real_dir.join("../escape"), "target").unwrap_err();
    assert!(err.to_string().contains("parent traversal"), "err={err:#}");

    #[cfg(unix)]
    {
        let link_dir = td.path().join("sym_dir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let err_dir = reject_symlink_components(&link_dir, "target").unwrap_err();
        assert!(
            err_dir.to_string().contains("symlink component"),
            "err={err_dir:#}"
        );

        let err_child =
            reject_symlink_components(&link_dir.join("file.txt"), "target").unwrap_err();
        assert!(
            err_child.to_string().contains("symlink component"),
            "err={err_child:#}"
        );

        let link_leaf = real_dir.join("leaf_link");
        std::os::unix::fs::symlink(&real_file, &link_leaf).unwrap();
        let err_leaf = reject_symlink_components(&link_leaf, "target").unwrap_err();
        assert!(
            err_leaf.to_string().contains("symlink component"),
            "err={err_leaf:#}"
        );
    }
}

#[test]
fn confined_join_enforces_normal_components_and_canonical_containment() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("sandbox");
    fs::create_dir_all(root.join("sub")).unwrap();
    let canon_root = fs::canonicalize(&root).unwrap();

    // Normal relative paths (both existing and uncreated) succeed inside canonical root.
    let ok_existing = confined_join(&root, Path::new("sub")).unwrap();
    assert_eq!(ok_existing, canon_root.join("sub"));

    let ok_future = confined_join(&root, Path::new("sub/new_dir/out.bin")).unwrap();
    assert_eq!(ok_future, canon_root.join("sub/new_dir/out.bin"));

    // Empty, `.`, `..`, and absolute paths are rejected.
    assert!(confined_join(&root, Path::new("")).is_err());
    assert!(confined_join(&root, Path::new(".")).is_err());
    assert!(confined_join(&root, Path::new("..")).is_err());
    assert!(confined_join(&root, Path::new("sub/../other")).is_err());
    assert!(confined_join(&root, Path::new("/etc/passwd")).is_err());

    #[cfg(unix)]
    {
        let outside = td.path().join("outside");
        fs::create_dir_all(&outside).unwrap();

        // Symlinked directory inside root is rejected.
        let inner_link = root.join("sub").join("escape");
        std::os::unix::fs::symlink(&outside, &inner_link).unwrap();
        assert!(confined_join(&root, Path::new("sub/escape")).is_err());
        assert!(confined_join(&root, Path::new("sub/escape/secret.txt")).is_err());

        // Symlinked root itself is rejected.
        let sym_root = td.path().join("sym_root");
        std::os::unix::fs::symlink(&root, &sym_root).unwrap();
        assert!(confined_join(&sym_root, Path::new("sub")).is_err());
    }
}

#[test]
fn resolve_canonical_prefix_handles_nonexistent_descendants_and_parent_segments() {
    let td = tempfile::tempdir().unwrap();
    let base = td.path().join("base");
    fs::create_dir_all(&base).unwrap();
    let canon_base = fs::canonicalize(&base).unwrap();

    let uncreated = base.join("a").join("b").join("..").join("c.txt");
    let resolved = resolve_canonical_prefix(&uncreated).unwrap();
    assert_eq!(resolved, canon_base.join("a").join("c.txt"));

    #[cfg(unix)]
    {
        let alias = td.path().join("alias_base");
        std::os::unix::fs::symlink(&base, &alias).unwrap();
        let via_alias = resolve_canonical_prefix(&alias.join("future/file.o")).unwrap();
        assert_eq!(via_alias, canon_base.join("future").join("file.o"));
    }
}

#[test]
fn atomic_write_bytes_replaces_atomically_refuses_symlinks_and_cleans_tmp_on_error() {
    let td = tempfile::tempdir().unwrap();
    let target = td.path().join("nested").join("data.json");

    atomic_write_bytes(&target, b"first").unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"first");

    atomic_write_bytes(&target, b"second-payload").unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"second-payload");

    // Obstructing directory causes rename failure and cleans up sibling temp file.
    let dir_target = td.path().join("obstructed");
    fs::create_dir_all(&dir_target).unwrap();
    assert!(atomic_write_bytes(&dir_target, b"blocked").is_err());
    let leftovers: Vec<_> = fs::read_dir(td.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "temp file leaked: {leftovers:?}");

    // Symlink target is refused without mutating the link destination.
    #[cfg(unix)]
    {
        let real = td.path().join("real.txt");
        fs::write(&real, b"untouched").unwrap();
        let sym = td.path().join("sym.txt");
        std::os::unix::fs::symlink(&real, &sym).unwrap();
        assert!(atomic_write_bytes(&sym, b"overwrite").is_err());
        assert_eq!(fs::read(&real).unwrap(), b"untouched");
    }
}

#[test]
fn apfs_clone_or_copy_preserves_content_and_mode_and_isolates_mutations() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("tool.sh");
    fs::write(&src, b"#!/bin/sh\necho hi\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let dst = td.path().join("tool-copy.sh");
    let used_clone = apfs_clone_or_copy(&src, &dst).unwrap();
    #[cfg(target_os = "macos")]
    let _ = used_clone;
    #[cfg(not(target_os = "macos"))]
    assert!(!used_clone);

    assert_eq!(fs::read(&dst).unwrap(), b"#!/bin/sh\necho hi\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    // Mutating dst must never mutate src (CoW or independent copy).
    fs::write(&dst, b"modified").unwrap();
    assert_eq!(fs::read(&src).unwrap(), b"#!/bin/sh\necho hi\n");
}

#[test]
fn set_mtime_owner_safe_updates_read_only_files_and_preserves_mode() {
    let td = tempfile::tempdir().unwrap();
    let ro = td.path().join("readonly.txt");
    fs::write(&ro, b"immutable-content").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o444)).unwrap();
    }

    let target_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_123);
    set_mtime_owner_safe(&ro, target_mtime).unwrap();

    let meta = fs::metadata(&ro).unwrap();
    let actual_secs = meta
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(actual_secs, 1_700_000_123);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(meta.permissions().mode() & 0o777, 0o444);
        // Make writable for clean tempdir teardown on strict platforms.
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o644)).unwrap();
    }
}

#[test]
fn lexical_normalize_collapses_root_parent_dirs_and_preserves_relative_parents() {
    assert_eq!(lexical_normalize(Path::new("/../x")), PathBuf::from("/x"));
    assert_eq!(
        lexical_normalize(Path::new("/a/../../b/./c")),
        PathBuf::from("/b/c")
    );
    assert_eq!(
        lexical_normalize(Path::new("../foo/bar/..")),
        PathBuf::from("../foo")
    );
}

#[cfg(unix)]
#[test]
fn confined_join_rejects_dangling_symlink_and_clone_and_mtime_reject_symlinks_and_existing_dst() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("root");
    fs::create_dir_all(&root).unwrap();

    // Dangling symlink under root must be rejected by confined_join.
    let dangling = root.join("dangling");
    symlink(td.path().join("does-not-exist"), &dangling).unwrap();
    assert!(confined_join(&root, Path::new("dangling")).is_err());
    assert!(confined_join(&root, Path::new("dangling/child")).is_err());

    // apfs_clone_or_copy rejects symlink src and never deletes a pre-existing dst.
    let real_src = td.path().join("real.txt");
    fs::write(&real_src, b"real-src").unwrap();
    let link_src = td.path().join("link-src.txt");
    symlink(&real_src, &link_src).unwrap();
    let existing_dst = td.path().join("existing-dst.txt");
    fs::write(&existing_dst, b"preserve-me").unwrap();

    assert!(apfs_clone_or_copy(&link_src, &td.path().join("out.txt")).is_err());
    assert!(apfs_clone_or_copy(&real_src, &existing_dst).is_err());
    assert_eq!(
        fs::read(&existing_dst).unwrap(),
        b"preserve-me",
        "failed apfs_clone_or_copy must never delete an existing destination file"
    );

    // set_mtime_owner_safe refuses symlinks instead of mutating their target.
    let orig_mtime = fs::metadata(&real_src).unwrap().modified().unwrap();
    let target_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_555);
    assert!(set_mtime_owner_safe(&link_src, target_mtime).is_err());
    assert_eq!(
        fs::metadata(&real_src).unwrap().modified().unwrap(),
        orig_mtime
    );
}

#[cfg(unix)]
#[test]
fn write_repo_backup_repairs_an_edited_backups_gitignore_and_refuses_a_symlinked_one() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let backups = repo.join(".xcloom").join("backups");
    fs::create_dir_all(&backups).unwrap();
    let target = repo.join("settings.json");
    fs::write(&target, b"{}").unwrap();
    let ignore = backups.join(".gitignore");

    // Missing, emptied, and edited files all end up exactly `*\n`.
    for prior in [None, Some(&b""[..]), Some(&b"!*.xcloom-backup-*\n"[..])] {
        match prior {
            None => {
                let _ = fs::remove_file(&ignore);
            }
            Some(bytes) => fs::write(&ignore, bytes).unwrap(),
        }
        let backup = write_repo_backup(&repo, &target, b"secret").unwrap();
        assert_eq!(fs::read(&ignore).unwrap(), b"*\n", "prior={prior:?}");
        assert_eq!(fs::read(&backup).unwrap(), b"secret");
    }

    // A symlinked .gitignore is refused and its target is left alone.
    let outside = td.path().join("outside-ignore");
    fs::write(&outside, b"keep\n").unwrap();
    fs::remove_file(&ignore).unwrap();
    symlink(&outside, &ignore).unwrap();
    let err = write_repo_backup(&repo, &target, b"secret").unwrap_err();
    assert!(err.to_string().contains("not a regular file"), "{err:#}");
    assert_eq!(fs::read(&outside).unwrap(), b"keep\n");
}

#[cfg(unix)]
#[test]
fn write_repo_backup_refuses_a_fifo_gitignore_without_blocking_and_writes_nothing_outside() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let backups = repo.join(".xcloom").join("backups");
    fs::create_dir_all(&backups).unwrap();
    let target = repo.join("settings.json");
    fs::write(&target, b"{}").unwrap();

    // A FIFO with no reader: a blocking open or read would hang here forever.
    let fifo = backups.join(".gitignore");
    let c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let (tx, rx) = std::sync::mpsc::channel();
    let (r, t) = (repo.clone(), target.clone());
    std::thread::spawn(move || {
        let _ = tx.send(write_repo_backup(&r, &t, b"secret").map_err(|e| e.to_string()));
    });
    let res = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("write_repo_backup blocked on a FIFO .gitignore");
    let err = res.unwrap_err();
    assert!(err.contains("not a regular file"), "{err}");
    let entries: Vec<_> = fs::read_dir(&backups).unwrap().flatten().collect();
    assert_eq!(
        entries.len(),
        1,
        "a backup was written next to a FIFO .gitignore"
    );

    // A backups directory that is a symlink out of the repository is refused before any
    // `.gitignore` is created at the other end.
    let outside = td.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::remove_file(&fifo).unwrap();
    fs::remove_dir(&backups).unwrap();
    symlink(&outside, &backups).unwrap();
    assert!(write_repo_backup(&repo, &target, b"secret").is_err());
    assert!(fs::read_dir(&outside).unwrap().next().is_none());
}

#[cfg(unix)]
#[test]
fn read_bounded_regular_bytes_enforces_type_size_symlink_fifo_and_root() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Regular file within limit and exactly at limit.
    let ok_file = root.join("ok.xcscheme");
    fs::write(&ok_file, b"<Scheme/>").unwrap();
    assert_eq!(
        read_bounded_regular_bytes(&ok_file, 9, Some(&root)).unwrap(),
        b"<Scheme/>"
    );
    assert_eq!(
        read_bounded_regular_bytes(&ok_file, 9, None).unwrap(),
        b"<Scheme/>"
    );

    // One byte over the limit.
    assert!(matches!(
        read_bounded_regular_bytes(&ok_file, 8, Some(&root)),
        Err(BoundedReadError::TooLarge {
            observed: Some(9),
            limit: 8
        })
    ));

    // Leaf symlink (in-root and dangling).
    let link = root.join("link.xcscheme");
    symlink(&ok_file, &link).unwrap();
    assert!(matches!(
        read_bounded_regular_bytes(&link, 1024, Some(&root)),
        Err(BoundedReadError::Symlink)
    ));
    let dangling = root.join("dangling.xcscheme");
    symlink(root.join("missing.xcscheme"), &dangling).unwrap();
    assert!(matches!(
        read_bounded_regular_bytes(&dangling, 1024, Some(&root)),
        Err(BoundedReadError::Symlink)
    ));

    // Directory.
    let dir_entry = root.join("dir.xcscheme");
    fs::create_dir_all(&dir_entry).unwrap();
    assert!(matches!(
        read_bounded_regular_bytes(&dir_entry, 1024, Some(&root)),
        Err(BoundedReadError::Directory)
    ));

    // FIFO must fail closed without blocking.
    let fifo = root.join("fifo.xcscheme");
    let c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let (tx, rx) = std::sync::mpsc::channel();
    let (fp, rp) = (fifo.clone(), root.clone());
    std::thread::spawn(move || {
        let _ = tx.send(read_bounded_regular_bytes(&fp, 1024, Some(&rp)));
    });
    let fifo_res = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("read_bounded_regular_bytes blocked on a FIFO");
    assert!(matches!(fifo_res, Err(BoundedReadError::NotRegularFile)));

    // Out-of-root regular file (direct and through a symlinked parent directory).
    let ext_file = outside.join("ext.xcscheme");
    fs::write(&ext_file, b"<Scheme/>").unwrap();
    assert!(matches!(
        read_bounded_regular_bytes(&ext_file, 1024, Some(&root)),
        Err(BoundedReadError::OutsideRoot)
    ));
    let linked_dir = root.join("linked_dir");
    symlink(&outside, &linked_dir).unwrap();
    assert!(matches!(
        read_bounded_regular_bytes(&linked_dir.join("ext.xcscheme"), 1024, Some(&root)),
        Err(BoundedReadError::OutsideRoot)
    ));

    // Out-of-root oversized file must fail with OutsideRoot (never leaking observed byte size).
    assert!(matches!(
        read_bounded_regular_bytes(&ext_file, 4, Some(&root)),
        Err(BoundedReadError::OutsideRoot)
    ));

    // Missing confine_root and file-as-confine_root both fail closed with OutsideRoot.
    assert!(matches!(
        read_bounded_regular_bytes(&ok_file, 1024, Some(&root.join("missing-root"))),
        Err(BoundedReadError::OutsideRoot)
    ));
    assert!(matches!(
        read_bounded_regular_bytes(&ok_file, 1024, Some(&ok_file)),
        Err(BoundedReadError::OutsideRoot)
    ));

    // Empty confine_root normalizes to "." (CWD), matching relative path + relative root behavior.
    let rel_manifest = Path::new("Cargo.toml");
    assert!(
        rel_manifest.is_file(),
        "Cargo.toml must exist in test working directory"
    );
    let via_empty = read_bounded_regular_bytes(rel_manifest, 1024 * 1024, Some(Path::new("")))
        .expect("empty confine_root should normalize to current directory");
    let via_dot = read_bounded_regular_bytes(rel_manifest, 1024 * 1024, Some(Path::new(".")))
        .expect("relative '.' confine_root should accept in-directory relative path");
    assert!(!via_empty.is_empty());
    assert_eq!(via_empty, via_dot);
    assert!(matches!(
        read_bounded_regular_bytes(&ext_file, 1024, Some(Path::new(""))),
        Err(BoundedReadError::OutsideRoot)
    ));
}

#[test]
fn bounded_read_error_into_anyhow_formats_outside_root_with_optional_confine_root() {
    let path = Path::new("/tmp/escape.xcscheme");
    let root = Path::new("/tmp/App.xcodeproj");

    let with_root = BoundedReadError::OutsideRoot
        .into_anyhow("runner scheme", path, Some(root), None)
        .to_string();
    assert!(
        with_root.contains("outside confined root '/tmp/App.xcodeproj'"),
        "{with_root}"
    );
    assert!(!with_root.contains("repository root"), "{with_root}");

    let without_root = BoundedReadError::OutsideRoot
        .into_anyhow(".xcscheme", path, None, Some("under policy"))
        .to_string();
    assert!(
        without_root.contains("outside confined root under policy"),
        "{without_root}"
    );
    assert!(!without_root.contains("repository root"), "{without_root}");
}

#[test]
fn create_new_file_nofollow_sets_mode_and_refuses_existing_or_symlink() {
    let td = tempfile::tempdir().unwrap();
    let script = td.path().join("Script-0.sh");
    create_new_file_nofollow(&script, b"echo ok\n", 0o700).unwrap();
    assert_eq!(fs::read(&script).unwrap(), b"echo ok\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&script).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "private file mode must be 0o700, got {mode:o}");
    }

    // Existing regular file must be refused.
    assert!(create_new_file_nofollow(&script, b"overwrite", 0o700).is_err());
    assert_eq!(fs::read(&script).unwrap(), b"echo ok\n");

    #[cfg(unix)]
    {
        // Pre-existing symlink (pointing to a real file) must be refused without touching target.
        let victim = td.path().join("victim.txt");
        fs::write(&victim, b"untouched").unwrap();
        let sym = td.path().join("sym.sh");
        std::os::unix::fs::symlink(&victim, &sym).unwrap();
        assert!(create_new_file_nofollow(&sym, b"evil", 0o700).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");

        // Dangling symlink must also be refused without creating its target.
        let missing_target = td.path().join("missing-target.txt");
        let dangling = td.path().join("dangling.sh");
        std::os::unix::fs::symlink(&missing_target, &dangling).unwrap();
        assert!(create_new_file_nofollow(&dangling, b"evil", 0o700).is_err());
        assert!(!missing_target.exists());
    }
}

#[test]
fn safe_file_lock_exclusive_contention_and_fork_window_unlock() {
    let td = tempfile::tempdir().unwrap();
    let lock_path = td.path().join("exclusive.lock");
    let open = || {
        OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap()
    };

    let holder = open();
    lock_file_exclusive(&holder).unwrap();

    // Simulate a concurrently forked child inheriting the same open file description.
    let inherited_dup = holder.try_clone().unwrap();

    let probe = open();
    assert!(
        !try_lock_file_exclusive(&probe).unwrap(),
        "exclusive lock must block competing exclusive try_lock"
    );
    assert!(
        !try_lock_file_shared(&probe).unwrap(),
        "exclusive lock must block competing shared try_lock"
    );

    // Explicit unlock must release the open-file-description lock even while `inherited_dup` is open.
    unlock_file(&holder);
    drop(holder);

    assert!(
        try_lock_file_exclusive(&probe).unwrap(),
        "explicit unlock_file must release lock despite still-open duplicated fd"
    );
    unlock_file(&probe);
    drop(inherited_dup);
}

#[test]
fn safe_file_lock_shared_coexists_and_blocks_exclusive() {
    let td = tempfile::tempdir().unwrap();
    let lock_path = td.path().join("shared.lock");
    let open = || {
        OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap()
    };

    let reader_a = open();
    let reader_b = open();
    let writer = open();

    lock_file_shared(&reader_a).unwrap();
    assert!(
        try_lock_file_shared(&reader_b).unwrap(),
        "multiple shared locks must coexist"
    );
    assert!(
        !try_lock_file_exclusive(&writer).unwrap(),
        "shared locks must block exclusive try_lock"
    );

    unlock_file(&reader_a);
    assert!(
        !try_lock_file_exclusive(&writer).unwrap(),
        "remaining shared lock must still block exclusive try_lock"
    );

    unlock_file(&reader_b);
    assert!(
        try_lock_file_exclusive(&writer).unwrap(),
        "exclusive try_lock must succeed once all shared locks unlock"
    );
    unlock_file(&writer);
}

#[test]
fn locked_file_raii_guard_blocks_contention_and_unlocks_on_drop_despite_dup_fd() {
    let td = tempfile::tempdir().unwrap();
    let lock_path = td.path().join("raii.lock");
    let open = || {
        OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap()
    };

    let guard = LockedFile::lock_exclusive(open()).unwrap();
    let inherited_dup = guard.file().try_clone().unwrap();

    assert!(
        LockedFile::try_lock_exclusive(open()).unwrap().is_none(),
        "LockedFile exclusive guard must block competing try_lock_exclusive"
    );
    assert!(
        LockedFile::try_lock_shared(open()).unwrap().is_none(),
        "LockedFile exclusive guard must block competing try_lock_shared"
    );

    drop(guard);

    let shared_a = LockedFile::try_lock_shared(open())
        .unwrap()
        .expect("LockedFile::drop must unlock even while inherited_dup remains open");
    let shared_b = LockedFile::try_lock_shared(open())
        .unwrap()
        .expect("multiple shared LockedFile guards must coexist");
    assert!(
        LockedFile::try_lock_exclusive(open()).unwrap().is_none(),
        "shared LockedFile guards must block exclusive acquisition"
    );
    drop((shared_a, shared_b));

    let reacquired = LockedFile::try_lock_exclusive(open())
        .unwrap()
        .expect("dropping shared LockedFile guards must unlock immediately");
    drop(reacquired);
    drop(inherited_dup);
}

#[cfg(target_os = "macos")]
#[test]
fn try_lock_file_propagates_io_error_instead_of_swallowing_as_would_block() {
    use std::os::fd::OwnedFd;

    let (reader, _writer) = std::io::pipe().unwrap();
    let pipe_as_file = File::from(OwnedFd::from(reader));

    let ex_err = try_lock_file_exclusive(&pipe_as_file)
        .expect_err("macOS flock on pipe fd must return Err(ENOTSUP), never Ok(false)");
    assert_eq!(
        ex_err.raw_os_error(),
        Some(libc::ENOTSUP),
        "expected ENOTSUP on pipe fd, got: {ex_err:?}"
    );

    let sh_err = try_lock_file_shared(&pipe_as_file)
        .expect_err("macOS shared flock on pipe fd must return Err(ENOTSUP), never Ok(false)");
    assert_eq!(
        sh_err.raw_os_error(),
        Some(libc::ENOTSUP),
        "expected ENOTSUP on pipe fd, got: {sh_err:?}"
    );
}
