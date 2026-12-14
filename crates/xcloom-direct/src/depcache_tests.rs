use super::*;

#[test]
fn parses_clang_and_swift_depfiles_with_continuations_and_escapes() {
    let clang = "/c/x.o: /src/helper.c /src/helper.h \\\n  /src/inc/val.h /sdk/usr/include/stdio.h \\\n  /src/with\\ space.h\n";
    let deps = parse_make_depfile(clang);
    assert_eq!(
        deps,
        vec![
            PathBuf::from("/src/helper.c"),
            PathBuf::from("/src/helper.h"),
            PathBuf::from("/src/inc/val.h"),
            PathBuf::from("/sdk/usr/include/stdio.h"),
            PathBuf::from("/src/with space.h"),
        ]
    );
    let swift = "/w/a.o : /src/a.swift /src/b.h\n/w/a.swiftmodule : /src/a.swift /src/c.h\n";
    assert_eq!(
        parse_make_depfile(swift),
        vec![
            PathBuf::from("/src/a.swift"),
            PathBuf::from("/src/b.h"),
            PathBuf::from("/src/c.h")
        ]
    );
}

#[test]
fn manifest_digest_changes_when_any_recorded_header_changes() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cache");
    fs::create_dir_all(&cache).unwrap();
    let sdk = td.path().join("sdk");
    fs::create_dir_all(&sdk).unwrap();
    let hdr = td.path().join("val.h");
    fs::write(&hdr, "#define VAL 1\n").unwrap();
    fs::write(sdk.join("stdio.h"), "x").unwrap();
    let depfile = td.path().join("x.d");
    fs::write(
        &depfile,
        format!("x.o: {} {}\n", hdr.display(), sdk.join("stdio.h").display()),
    )
    .unwrap();
    let dc = DepCache::new(&cache, vec![sdk.clone()]);
    assert!(dc.lookup("base").is_none());
    let k1 = dc.record("base", &depfile, &[]).unwrap();
    assert_eq!(dc.lookup("base").as_deref(), Some(k1.as_str()));
    let manifest = fs::read_to_string(cache.join("base.deps")).unwrap();
    assert!(
        !manifest.contains("stdio.h"),
        "SDK headers are covered by the toolchain digest"
    );
    fs::write(&hdr, "#define VAL 2\n").unwrap();
    assert_ne!(dc.lookup("base").unwrap(), k1);
}

#[test]
fn depcache_normalizes_source_root_across_worktrees_and_prevents_poisoning() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("shared-cache");
    let wt_a = td.path().join("worktree-a");
    let wt_b = td.path().join("worktree-b");
    let ext_dir = td.path().join("external");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(wt_a.join("inc")).unwrap();
    fs::create_dir_all(wt_b.join("inc")).unwrap();
    fs::create_dir_all(&ext_dir).unwrap();

    let hdr_a = wt_a.join("inc/val.h");
    let hdr_b = wt_b.join("inc/val.h");
    let ext_hdr = ext_dir.join("ext.h");
    fs::write(&hdr_a, "#define VAL 1\n").unwrap();
    fs::write(&hdr_b, "#define VAL 1\n").unwrap();
    fs::write(&ext_hdr, "#define EXT 7\n").unwrap();

    let depfile = td.path().join("a.d");
    fs::write(
        &depfile,
        format!("a.o: {} {}\n", hdr_a.display(), ext_hdr.display()),
    )
    .unwrap();

    let dc_a = DepCache::new(&cache, Vec::new()).with_source_root(&wt_a);
    let dc_b = DepCache::new(&cache, Vec::new()).with_source_root(&wt_b);

    let key_a = dc_a.record("base", &depfile, &[]).unwrap();
    let manifest = fs::read_to_string(cache.join("base.deps")).unwrap();
    assert!(
        manifest.lines().any(|l| l == "@src/inc/val.h"),
        "source_root dep must be stored as @src/..., got:\n{manifest}"
    );
    assert!(
        !manifest.contains("worktree-a"),
        "worktree-a absolute path must not leak into shared .deps:\n{manifest}"
    );

    // Identical header in worktree-b shares cache hit!
    assert_eq!(dc_b.lookup("base").as_deref(), Some(key_a.as_str()));

    // Editing header in worktree-b MUST miss (no cross-worktree poisoning from worktree-a!).
    fs::write(&hdr_b, "#define VAL 999\n").unwrap();
    let key_b = dc_b.lookup("base").unwrap();
    assert_ne!(
        key_b, key_a,
        "worktree-b edit must not hit worktree-a cached key"
    );
    // Editing worktree-a doesn't affect worktree-b's key either.
    assert_eq!(dc_a.lookup("base").as_deref(), Some(key_a.as_str()));
}
