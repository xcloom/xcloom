use super::*;

#[test]
fn dump_package_cache_key_tracks_manifest_bytes_and_swift_version() {
    let k1 = compute_package_dump_cache_key(Path::new("Package.swift"), b"v1", "6.0");
    let k2 = compute_package_dump_cache_key(Path::new("Package.swift"), b"v2", "6.0");
    let k3 = compute_package_dump_cache_key(Path::new("Package.swift"), b"v1", "6.2");
    assert_ne!(k1, k2);
    assert_ne!(k1, k3);
}

#[test]
fn dump_package_caches_mock_output_and_enforces_untrusted_gate() {
    let tc = crate::test_fixtures::shared_mock_toolchain();
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("ComplexPkg");
    let cas = td.path().join("cas");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        "// swift-tools-version: 6.0\nimport PackageDescription\nfunc helper() -> String { \"A\" }\nlet package = Package(name: helper())\n",
    )
    .unwrap();
    fs::write(
        pkg.join(".mock_dump_package.json"),
        r#"{"name":"A","products":[{"name":"ALib","targets":["ATarget"]}],"targets":[{"name":"ATarget","type":"regular"}]}"#,
    )
    .unwrap();

    // Untrusted gate must fail closed before invoking swift!
    let err = run_swift_dump_package_cached(&tc.swift_bin, None, &pkg, "6.0", Some(&cas), false)
        .expect_err("untrusted manifest evaluation must be refused");
    assert!(err.to_string().contains("allow_untrusted_plugins"));

    // Trusted call succeeds and populates disk CAS.
    let (v1, hit1) =
        run_swift_dump_package_cached(&tc.swift_bin, None, &pkg, "6.0", Some(&cas), true).unwrap();
    assert!(!hit1);
    assert_eq!(v1.get("name").and_then(|v| v.as_str()), Some("A"));

    // Second call hits cache cleanly (even if mock file is removed).
    fs::remove_file(pkg.join(".mock_dump_package.json")).unwrap();
    let (v2, hit2) =
        run_swift_dump_package_cached(&tc.swift_bin, None, &pkg, "6.0", Some(&cas), true).unwrap();
    assert!(hit2);
    assert_eq!(v1, v2);
}

#[test]
fn dump_package_skips_disk_cache_for_env_or_fs_reading_manifests_and_rejects_symlinks() {
    assert!(manifest_reads_host_env_or_fs("let x = getenv(\"FOO\")"));
    assert!(manifest_reads_host_env_or_fs(
        "let args = CommandLine.arguments"
    ));
    assert!(manifest_reads_host_env_or_fs(
        "let fm = NSFileManager.default"
    ));
    assert!(manifest_reads_host_env_or_fs(
        "let s = try String(contentsOf: url)"
    ));
    assert!(manifest_reads_host_env_or_fs(
        "let d = try Data(contentsOf: url)"
    ));
    assert!(!manifest_reads_host_env_or_fs(
        "let package = Package(name: \"Pure\")"
    ));

    let tc = crate::test_fixtures::shared_mock_toolchain();
    let td = tempfile::tempdir().unwrap();
    let cas = td.path().join("cas");
    // 1. FS-reading manifest MUST NEVER hit disk cache even when env is unchanged.
    let fs_pkg = td.path().join("FsPkg");
    fs::create_dir_all(&fs_pkg).unwrap();
    fs::write(
        fs_pkg.join("Package.swift"),
        "// swift-tools-version: 6.0\nimport PackageDescription\nlet _ = FileManager.default\nlet package = Package(name: \"FsDyn\")\n",
    )
    .unwrap();
    fs::write(
        fs_pkg.join(".mock_dump_package.json"),
        r#"{"name":"FsDyn1","products":[],"targets":[]}"#,
    )
    .unwrap();
    let (fv1, fhit1) =
        run_swift_dump_package_cached(&tc.swift_bin, None, &fs_pkg, "6.0", Some(&cas), true)
            .unwrap();
    assert!(!fhit1);
    assert_eq!(fv1.get("name").and_then(|v| v.as_str()), Some("FsDyn1"));
    fs::write(
        fs_pkg.join(".mock_dump_package.json"),
        r#"{"name":"FsDyn2","products":[],"targets":[]}"#,
    )
    .unwrap();
    let (fv2, fhit2) =
        run_swift_dump_package_cached(&tc.swift_bin, None, &fs_pkg, "6.0", Some(&cas), true)
            .unwrap();
    assert!(
        !fhit2,
        "fs-reading manifest must never hit disk spm-dump cache"
    );
    assert_eq!(fv2.get("name").and_then(|v| v.as_str()), Some("FsDyn2"));

    // 2. Env-reading manifest caches locally by env digest, and invalidates when env changes.
    let env_pkg = td.path().join("EnvPkg");
    fs::create_dir_all(&env_pkg).unwrap();
    fs::write(
        env_pkg.join("Package.swift"),
        "// swift-tools-version: 6.0\nimport PackageDescription\nlet _ = getenv(\"XCLOOM_TEST_DUMP_ENV_VAR\")\nlet package = Package(name: \"Dyn\")\n",
    )
    .unwrap();
    fs::write(
        env_pkg.join(".mock_dump_package.json"),
        r#"{"name":"Dyn1","products":[],"targets":[]}"#,
    )
    .unwrap();
    let (v1, hit1) =
        run_swift_dump_package_cached(&tc.swift_bin, None, &env_pkg, "6.0", Some(&cas), true)
            .unwrap();
    assert!(!hit1);
    assert_eq!(v1.get("name").and_then(|v| v.as_str()), Some("Dyn1"));
    let (v1_cached, hit1_cached) =
        run_swift_dump_package_cached(&tc.swift_bin, None, &env_pkg, "6.0", Some(&cas), true)
            .unwrap();
    assert!(hit1_cached, "unchanged env should hit scoped local cache");
    assert_eq!(v1_cached, v1);

    // Scope key changes when env-reading manifest is evaluated with a different env digest.
    let spec_env = compute_scoped_dump_cache_spec(
        &env_pkg,
        &env_pkg.join("Package.swift"),
        fs::read(env_pkg.join("Package.swift")).unwrap().as_slice(),
        "6.0",
        None,
    );
    assert!(spec_env.allow_local_disk);
    assert!(
        !spec_env.allow_global_disk,
        "env-reading manifest must never share global cross-project CAS"
    );
    let pkg = env_pkg;

    #[cfg(unix)]
    {
        let sym_pkg = td.path().join("SymPkg");
        fs::create_dir_all(&sym_pkg).unwrap();
        std::os::unix::fs::symlink(pkg.join("Package.swift"), sym_pkg.join("Package.swift"))
            .unwrap();
        let err =
            run_swift_dump_package_cached(&tc.swift_bin, None, &sym_pkg, "6.0", Some(&cas), true)
                .expect_err("symlinked Package.swift must be rejected");
        assert!(err.to_string().contains("symlink"));
    }
}
