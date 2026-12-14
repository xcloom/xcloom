use super::*;

#[test]
fn copy_png_policy_matches_xcode_platform_defaults_and_copypng_rules() {
    let empty = BTreeMap::new();
    let ios = CopyPngPolicy::resolve(&empty, ApplePlatform::IosSimulator);
    assert!(ios.compress_png_files);
    assert!(ios.strip_png_text);
    assert!(ios.runs_pngcrush());
    assert_eq!(
        ios.pngcrush_args(Path::new("in.png"), Path::new("out.png")),
        vec!["-q", "-iphone", "-f", "0", "-rem", "text", "in.png", "out.png"]
    );
    assert_eq!(
        ios.copypng_args(Path::new("in.png"), Path::new("out.png")),
        vec!["-compress", "-strip-PNG-text", "in.png", "out.png"]
    );

    let mac = CopyPngPolicy::resolve(&empty, ApplePlatform::MacOs);
    assert!(!mac.compress_png_files);
    assert!(!mac.strip_png_text);
    assert!(!mac.runs_pngcrush());
    assert_eq!(
        mac.copypng_args(Path::new("in.png"), Path::new("out.png")),
        vec!["in.png", "out.png"]
    );

    // `COMPRESS_PNG_FILES = NO` alone on iOS still leaves `STRIP_PNG_TEXT = YES`, which in
    // Xcode's `copypng` sets `$compress = 1; $stripPNGText = 1` and invokes `pngcrush`.
    let only_compress_no = BTreeMap::from([("COMPRESS_PNG_FILES".into(), "NO".into())]);
    let ios_compress_no = CopyPngPolicy::resolve(&only_compress_no, ApplePlatform::Ios);
    assert!(!ios_compress_no.compress_png_files);
    assert!(ios_compress_no.strip_png_text);
    assert!(ios_compress_no.runs_pngcrush());
    assert_eq!(
        ios_compress_no.copypng_args(Path::new("in.png"), Path::new("out.png")),
        vec!["-strip-PNG-text", "in.png", "out.png"]
    );

    // Setting BOTH `COMPRESS_PNG_FILES = NO` and `STRIP_PNG_TEXT = NO` disables `pngcrush`
    // completely so loose PNGs are copied verbatim.
    let both_no = BTreeMap::from([
        ("COMPRESS_PNG_FILES".into(), "NO".into()),
        ("STRIP_PNG_TEXT".into(), "NO".into()),
    ]);
    let ios_both_no = CopyPngPolicy::resolve(&both_no, ApplePlatform::IosSimulator);
    assert!(!ios_both_no.runs_pngcrush());

    // `COMPRESS_PNG_FILES = YES`, `STRIP_PNG_TEXT = NO` runs `pngcrush` without `-rem text`.
    let compress_only = BTreeMap::from([
        ("COMPRESS_PNG_FILES".into(), "YES".into()),
        ("STRIP_PNG_TEXT".into(), "NO".into()),
    ]);
    let ios_compress_only = CopyPngPolicy::resolve(&compress_only, ApplePlatform::IosSimulator);
    assert!(ios_compress_only.runs_pngcrush());
    assert_eq!(
        ios_compress_only.pngcrush_args(Path::new("in.png"), Path::new("out.png")),
        vec!["-q", "-iphone", "-f", "0", "in.png", "out.png"]
    );
}

#[test]
fn copy_dir_excluding_xcode_vcs_skips_vcs_entries_and_preserves_package_contents() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("SamplePkg");
    let sub = src.join("Sources/SamplePkg/Submodule");
    fs::create_dir_all(&sub).unwrap();
    fs::write(src.join("Package.swift"), "// swift-tools-version: 6.0\n").unwrap();
    fs::write(src.join(".gitignore"), ".build/\n").unwrap();
    fs::write(src.join(".DS_Store"), b"finder").unwrap();
    fs::create_dir_all(src.join(".svn")).unwrap();
    fs::write(src.join(".svn/entries"), "svn").unwrap();
    // Submodule `.git` pointer file (pattern observed in real repositories).
    fs::write(
        sub.join(".git"),
        "gitdir: ../../../../../.git/modules/Submodule\n",
    )
    .unwrap();
    fs::write(sub.join("Types.swift"), "public struct ApiType {}\n").unwrap();

    let dst = td.path().join("Out.app/SamplePkg");
    copy_dir_excluding_xcode_vcs(&src, &dst).unwrap();

    assert!(dst.join("Package.swift").is_file());
    assert!(dst.join(".gitignore").is_file());
    assert!(dst
        .join("Sources/SamplePkg/Submodule/Types.swift")
        .is_file());
    assert!(
        !dst.join(".DS_Store").exists(),
        ".DS_Store must be excluded matching Xcode builtin-copy"
    );
    assert!(
        !dst.join(".svn").exists(),
        ".svn must be excluded matching Xcode builtin-copy"
    );
    assert!(
        !dst.join("Sources/SamplePkg/Submodule/.git").exists(),
        "nested submodule .git pointer must be excluded matching Xcode builtin-copy"
    );

    // A clean folder without any excluded entries copies cleanly too (CoW fast path).
    let clean_src = td.path().join("Actions");
    fs::create_dir_all(clean_src.join("Sources/Actions")).unwrap();
    fs::write(
        clean_src.join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    fs::write(
        clean_src.join("Sources/Actions/Action.swift"),
        "public enum A {}\n",
    )
    .unwrap();
    let clean_dst = td.path().join("Out.app/Actions");
    copy_dir_excluding_xcode_vcs(&clean_src, &clean_dst).unwrap();
    assert!(clean_dst.join("Package.swift").is_file());
    assert!(clean_dst.join("Sources/Actions/Action.swift").is_file());
}

#[test]
fn copy_dir_confinement_and_digest_align_on_xcode_builtin_copy_excludes() {
    use crate::direct_macos::bundle::compute_bundle_resources_digest_with_stat_cache;
    use crate::pbxproj_build::{
        ensure_bundle_resource_confined_to_source_root, PbxResourceItem, ResolvedPbxTarget,
    };

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let outside = tempfile::tempdir().unwrap();
    let host_secret = outside.path().join("secret.txt");
    fs::write(&host_secret, b"host-secret").unwrap();

    let src = repo.join("AssetsFolder");
    fs::create_dir_all(src.join("node_modules/pkg")).unwrap();
    fs::create_dir_all(src.join(".swiftpm/xcode")).unwrap();
    fs::create_dir_all(src.join(".build/artifacts")).unwrap();
    fs::create_dir_all(src.join("DerivedData/cache")).unwrap();
    fs::write(src.join("index.txt"), b"root-v1").unwrap();
    fs::write(src.join("node_modules/pkg/index.js"), b"v1").unwrap();
    fs::write(src.join(".swiftpm/xcode/cfg.json"), b"{\"v\":1}").unwrap();
    fs::write(src.join(".build/artifacts/data.bin"), b"b1").unwrap();
    fs::write(src.join("DerivedData/cache/item.txt"), b"d1").unwrap();

    // Xcode's 5 VCS/Finder exclusions (`.DS_Store`, `CVS`, `.svn`, `.git`, `.hg`) must be excluded
    // identically across copy, bundle resource confinement, and resource digesting.
    fs::write(src.join(".DS_Store"), b"finder-v1").unwrap();
    for vcs in [".git", ".svn", ".hg", "CVS"] {
        let d = src.join(vcs);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("meta.txt"), b"vcs-v1").unwrap();
    }
    #[cfg(unix)]
    {
        // Escaping symlink inside excluded `.git` must be ignored by bundle resource confinement.
        std::os::unix::fs::symlink(&host_secret, src.join(".git/external")).unwrap();
    }

    // (a) Non-VCS folders (`node_modules`, `.swiftpm`, `.build`, `DerivedData`) ARE confined when
    //     in-repo, copied into `.app`, and hashed into the bundle resource digest (with or without
    //     StatHashCache).
    ensure_bundle_resource_confined_to_source_root(&src, &repo, "bundle folder resource")
        .expect("in-repo folder resource with node_modules/.swiftpm/.build must pass confinement");

    let dst = td.path().join("Out.app/AssetsFolder");
    copy_dir_excluding_xcode_vcs(&src, &dst).unwrap();
    assert!(dst.join("index.txt").is_file());
    assert_eq!(
        fs::read(dst.join("node_modules/pkg/index.js")).unwrap(),
        b"v1"
    );
    assert_eq!(
        fs::read(dst.join(".swiftpm/xcode/cfg.json")).unwrap(),
        b"{\"v\":1}"
    );
    assert_eq!(
        fs::read(dst.join(".build/artifacts/data.bin")).unwrap(),
        b"b1"
    );
    assert_eq!(
        fs::read(dst.join("DerivedData/cache/item.txt")).unwrap(),
        b"d1"
    );
    for vcs in [".DS_Store", ".git", ".svn", ".hg", "CVS"] {
        assert!(
            !dst.join(vcs).exists(),
            "Xcode builtin-copy exclusion '{vcs}' must not be copied into .app"
        );
    }

    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let target = ResolvedPbxTarget {
        name: "Demo".into(),
        product_name: "Demo".into(),
        module_name: "Demo".into(),
        product_type: "com.apple.product-type.application".into(),
        resources: vec![PbxResourceItem::BundleFile(src.clone())],
        ..Default::default()
    };
    let sc = crate::spm_graph::StatHashCache::in_memory();
    let d1_no_sc = compute_bundle_resources_digest_with_stat_cache(
        &target,
        &repo,
        "17.0",
        &tc,
        &["1".into()],
        "en",
        None,
    )
    .unwrap();
    let d1_sc = compute_bundle_resources_digest_with_stat_cache(
        &target,
        &repo,
        "17.0",
        &tc,
        &["1".into()],
        "en",
        Some(&sc),
    )
    .unwrap();
    assert_eq!(
        d1_no_sc, d1_sc,
        "bundle resource digest must match identically with and without StatHashCache"
    );

    // Mutating VCS/Finder entries must NOT affect the digest.
    fs::write(src.join(".DS_Store"), b"finder-v2-changed").unwrap();
    fs::write(src.join(".git/meta.txt"), b"vcs-v2-changed").unwrap();
    let d_vcs_mut = compute_bundle_resources_digest_with_stat_cache(
        &target,
        &repo,
        "17.0",
        &tc,
        &["1".into()],
        "en",
        Some(&crate::spm_graph::StatHashCache::in_memory()),
    )
    .unwrap();
    assert_eq!(
        d1_sc, d_vcs_mut,
        ".DS_Store/.git mutations must not change digest"
    );

    // Mutating a file inside `node_modules` MUST change the digest (both paths).
    fs::write(src.join("node_modules/pkg/index.js"), b"v2-updated").unwrap();
    let d_nm_no_sc = compute_bundle_resources_digest_with_stat_cache(
        &target,
        &repo,
        "17.0",
        &tc,
        &["1".into()],
        "en",
        None,
    )
    .unwrap();
    let d_nm_sc = compute_bundle_resources_digest_with_stat_cache(
        &target,
        &repo,
        "17.0",
        &tc,
        &["1".into()],
        "en",
        Some(&crate::spm_graph::StatHashCache::in_memory()),
    )
    .unwrap();
    assert_ne!(
        d1_sc, d_nm_sc,
        "node_modules mutation must invalidate bundle digest"
    );
    assert_eq!(d_nm_no_sc, d_nm_sc);

    // Mutating a file inside `.swiftpm` MUST also change the digest.
    fs::write(src.join(".swiftpm/xcode/cfg.json"), b"{\"v\":2}").unwrap();
    let d_spm_sc = compute_bundle_resources_digest_with_stat_cache(
        &target,
        &repo,
        "17.0",
        &tc,
        &["1".into()],
        "en",
        Some(&crate::spm_graph::StatHashCache::in_memory()),
    )
    .unwrap();
    assert_ne!(
        d_nm_sc, d_spm_sc,
        ".swiftpm mutation must invalidate bundle digest"
    );

    // (b) An escaping symlink inside `node_modules` or `.build` MUST fail closed.
    #[cfg(unix)]
    {
        let nm_escape = src.join("node_modules/pkg/escape.txt");
        std::os::unix::fs::symlink(&host_secret, &nm_escape).unwrap();
        let err_nm =
            ensure_bundle_resource_confined_to_source_root(&src, &repo, "bundle folder resource")
                .expect_err("escaping symlink inside node_modules must fail closed");
        assert!(
            err_nm.to_string().contains("outside source_root"),
            "unexpected error: {err_nm:#}"
        );
        fs::remove_file(&nm_escape).unwrap();

        let build_escape = src.join(".build/artifacts/escape.txt");
        std::os::unix::fs::symlink(&host_secret, &build_escape).unwrap();
        let err_build =
            ensure_bundle_resource_confined_to_source_root(&src, &repo, "bundle folder resource")
                .expect_err("escaping symlink inside .build must fail closed");
        assert!(
            err_build.to_string().contains("outside source_root"),
            "unexpected error: {err_build:#}"
        );
        fs::remove_file(&build_escape).unwrap();
    }

    // Nesting guard: copying `src` into its own descendant must fail cleanly.
    let nested_dst = src.join("node_modules/NestedOut");
    let err = copy_dir_excluding_xcode_vcs(&src, &nested_dst)
        .expect_err("copying a directory into its own descendant must be rejected");
    assert!(
        err.to_string().contains("own descendant"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn copy_bundle_resource_entry_fails_when_pngcrush_and_copypng_missing_and_preserves_png_symlink() {
    let td = tempfile::tempdir().unwrap();
    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("modcache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();
    let stat_cache = crate::spm_graph::StatHashCache::in_memory();
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = crate::direct_macos::keys::CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    let src_png = td.path().join("icon.png");
    fs::write(&src_png, b"\x89PNG\r\n\x1a\npayload").unwrap();

    // 1. iOS default policy (`runs_pngcrush() == true`) must fail explicitly when neither
    //    `pngcrush` nor `copypng` is installed under `developer_dir/usr/bin`.
    let ios_policy = CopyPngPolicy::resolve(&BTreeMap::new(), ApplePlatform::IosSimulator);
    assert!(ios_policy.runs_pngcrush());
    let dst_fail = td.path().join("Out.app/icon.png");
    let err = copy_bundle_resource_entry(&src_png, &dst_fail, ios_policy, &ctx)
        .expect_err("missing pngcrush/copypng must fail explicitly when compression is active");
    assert!(
        err.to_string().contains("pngcrush or copypng"),
        "unexpected error: {err:#}"
    );
    assert!(!dst_fail.exists());

    // 2. macOS default policy (`runs_pngcrush() == false`) raw-copies without needing pngcrush.
    let mac_policy = CopyPngPolicy::resolve(&BTreeMap::new(), ApplePlatform::MacOs);
    let dst_mac = td.path().join("Mac.app/icon.png");
    copy_bundle_resource_entry(&src_png, &dst_mac, mac_policy, &ctx).unwrap();
    assert_eq!(fs::read(&dst_mac).unwrap(), b"\x89PNG\r\n\x1a\npayload");

    // 3. Symlink to a `.png` must be copied as a symlink (never dereferenced into `pngcrush`).
    #[cfg(unix)]
    {
        let link_png = td.path().join("alias.png");
        std::os::unix::fs::symlink("icon.png", &link_png).unwrap();
        let dst_link = td.path().join("Out.app/alias.png");
        copy_bundle_resource_entry(&link_png, &dst_link, ios_policy, &ctx).unwrap();
        let meta = fs::symlink_metadata(&dst_link).unwrap();
        assert!(
            meta.file_type().is_symlink(),
            "symlinked .png resource must remain a symlink"
        );
        assert_eq!(
            fs::read_link(&dst_link).unwrap(),
            std::path::PathBuf::from("icon.png")
        );
    }
}
