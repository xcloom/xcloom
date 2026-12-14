use super::*;
use proptest::prelude::*;
use std::fs;
use std::path::Path;

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[test]
fn discovers_host_prebuilt_swift_plugin_dirs_and_formats_flags() {
    let td = tempfile::tempdir().unwrap();
    let tc_usr = td.path().join("swift-6.1/usr");
    let bin_dir = tc_usr.join("bin");
    let host_plugins = tc_usr.join("lib/swift/host/plugins");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&host_plugins).unwrap();
    let swiftc = bin_dir.join("swiftc");
    fs::write(&swiftc, b"#!/bin/sh\n").unwrap();

    let plat_plugins = td
        .path()
        .join("iPhoneOS.platform/Developer/usr/lib/swift/host/plugins");
    let sdk_dir = td
        .path()
        .join("iPhoneOS.platform/Developer/SDKs/iPhoneOS26.0.sdk");
    fs::create_dir_all(&plat_plugins).unwrap();
    fs::create_dir_all(&sdk_dir).unwrap();

    let dirs = discover_host_swift_plugin_dirs(Some(&swiftc), Some(&sdk_dir));
    assert_eq!(dirs.len(), 2);
    let flags = swiftc_host_plugin_args(&dirs);
    assert_eq!(flags.len(), 4);
    assert_eq!(flags[0], "-plugin-path");
    assert_eq!(flags[2], "-plugin-path");

    // When a sibling `<Platform>.platform/Developer/usr/bin/swift-plugin-server` exists (real
    // Xcode iPhoneOS/WatchOS/MacOSX platforms), platform plugins MUST route through
    // `-external-plugin-path <dir>#<server>` so plugins linking `@rpath/libAppIntentSchemas.dylib`
    // load via the platform plugin server rather than the toolchain's in-process server; toolchain
    // plugin dirs stay on `-plugin-path` even when the toolchain also ships `swift-plugin-server`.
    let tc_server = bin_dir.join("swift-plugin-server");
    fs::write(&tc_server, b"#!/bin/sh\n").unwrap();
    let plat_server = td
        .path()
        .join("iPhoneOS.platform/Developer/usr/bin/swift-plugin-server");
    fs::create_dir_all(plat_server.parent().unwrap()).unwrap();
    fs::write(&plat_server, b"#!/bin/sh\n").unwrap();

    let flags_with_server = swiftc_host_plugin_args(&dirs);
    assert_eq!(flags_with_server.len(), 4);
    assert_eq!(flags_with_server[0], "-plugin-path");
    assert_eq!(flags_with_server[2], "-external-plugin-path");
    assert_eq!(
        flags_with_server[3],
        format!(
            "{}#{}",
            fs::canonicalize(&plat_plugins).unwrap().display(),
            fs::canonicalize(&plat_server).unwrap().display()
        )
    );

    // An unrelated ancestor ending in `.platform` (not `<...>.platform/Developer/usr/...`) must
    // NOT be treated as an Apple platform plugin directory, even if `swift-plugin-server` exists.
    let unrelated_plugins = td
        .path()
        .join("ci/foo.platform/toolchain/usr/lib/swift/host/plugins");
    let unrelated_srv = td
        .path()
        .join("ci/foo.platform/toolchain/usr/bin/swift-plugin-server");
    let unrelated_dev_srv = td
        .path()
        .join("ci/foo.platform/Developer/usr/bin/swift-plugin-server");
    fs::create_dir_all(&unrelated_plugins).unwrap();
    fs::create_dir_all(unrelated_srv.parent().unwrap()).unwrap();
    fs::create_dir_all(unrelated_dev_srv.parent().unwrap()).unwrap();
    fs::write(&unrelated_srv, b"#!/bin/sh\n").unwrap();
    fs::write(&unrelated_dev_srv, b"#!/bin/sh\n").unwrap();
    let unrelated_flags = swiftc_host_plugin_args(std::slice::from_ref(&unrelated_plugins));
    assert_eq!(
        unrelated_flags,
        vec![
            "-plugin-path".to_string(),
            unrelated_plugins.display().to_string()
        ]
    );

    // A `#` in the path would split `-external-plugin-path <dir>#<server>` ambiguously, so it must
    // fall back to `-plugin-path`.
    let hash_plugins = td
        .path()
        .join("dir#1/iPhoneOS.platform/Developer/usr/lib/swift/host/plugins");
    let hash_srv = td
        .path()
        .join("dir#1/iPhoneOS.platform/Developer/usr/bin/swift-plugin-server");
    fs::create_dir_all(&hash_plugins).unwrap();
    fs::create_dir_all(hash_srv.parent().unwrap()).unwrap();
    fs::write(&hash_srv, b"#!/bin/sh\n").unwrap();
    let hash_flags = swiftc_host_plugin_args(std::slice::from_ref(&hash_plugins));
    assert_eq!(
        hash_flags,
        vec![
            "-plugin-path".to_string(),
            hash_plugins.display().to_string()
        ]
    );

    // Non-macOS guard must detect thin/FAT32/FAT64 Mach-O binaries (including via symlink)
    // and allow native ELF/script servers.
    let macho64 = td.path().join("server-macho64");
    let fat64 = td.path().join("server-fat64");
    let elf = td.path().join("server-elf");
    let script = td.path().join("server-script");
    let macho_link = td.path().join("server-macho-link");
    fs::write(&macho64, 0xcffa_edfeu32.to_be_bytes()).unwrap();
    fs::write(&fat64, 0xcafe_babfu32.to_be_bytes()).unwrap();
    fs::write(&elf, b"\x7fELF\x02\x01\x01\x00").unwrap();
    fs::write(&script, b"#!/bin/sh\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&macho64, &macho_link).unwrap();
    assert!(is_macho_or_fat_binary(&macho64));
    assert!(is_macho_or_fat_binary(&fat64));
    #[cfg(unix)]
    assert!(is_macho_or_fat_binary(&macho_link));
    assert!(!is_macho_or_fat_binary(&elf));
    assert!(!is_macho_or_fat_binary(&script));
}

#[test]
fn detects_macro_targets_from_dump_json_and_offline_manifest_and_enforces_trust_gate() {
    let manifest = r#"// swift-tools-version: 6.0
import PackageDescription
import CompilerPluginSupport

let package = Package(
    name: "PowerMacros",
    products: [
        .library(name: "PowerMacros", targets: ["PowerMacros"])
    ],
    targets: [
        .macro(
            name: "PowerMacrosPlugin",
            dependencies: [
                .product(name: "SwiftSyntaxMacros", package: "swift-syntax"),
                .product(name: "CompilerPluginSupport", package: "swift-syntax"),
            ]
        ),
        .target(name: "PowerMacros", dependencies: ["PowerMacrosPlugin"])
    ]
)
"#;
    let offline = detect_spm_macro_targets_from_manifest_str(manifest, Path::new("/repo/Pkg"));
    assert_eq!(offline.len(), 1);
    assert_eq!(offline[0].target_name, "PowerMacrosPlugin");
    assert_eq!(offline[0].module_name, "PowerMacrosPlugin");
    assert!(offline[0]
        .dependencies
        .contains(&"SwiftSyntaxMacros".to_string()));

    let dump_json = serde_json::json!({
        "name": "PowerMacros",
        "targets": [
            {
                "name": "PowerMacrosPlugin",
                "type": "macro",
                "dependencies": [
                    { "product": ["SwiftSyntaxMacros", "swift-syntax"] }
                ]
            },
            {
                "name": "PowerMacros",
                "type": "regular",
                "dependencies": [
                    { "byName": ["PowerMacrosPlugin", null] }
                ]
            }
        ]
    });
    let from_json = detect_spm_macro_targets_from_dump_json(&dump_json, Path::new("/repo/Pkg"));
    assert_eq!(from_json.len(), 1);
    assert_eq!(from_json[0].target_name, "PowerMacrosPlugin");

    // Gate check: allow_untrusted_plugins=false MUST reject custom repo macros!
    assert!(check_custom_macros_allowed(&offline, false).is_err());
    assert!(check_custom_macros_allowed(&offline, true).is_ok());
    assert!(check_custom_macros_allowed(&[], false).is_ok());
}

#[test]
fn host_macro_compilation_strips_darwin_env_caches_binary_and_emits_load_plugin_flags() {
    let shared = crate::test_fixtures::shared_mock_toolchain();
    let td = tempfile::tempdir().unwrap();
    let log_dir = crate::test_fixtures::enable_mock_logs(td.path());
    let pkg_dir = td.path().join("MacroPkg");
    fs::create_dir_all(pkg_dir.join("Sources/StringifyPlugin")).unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/StringifyPlugin/Macro.swift"),
        "public struct StringifyMacro {}\n",
    )
    .unwrap();

    let spec = SpmMacroTargetSpec {
        package_name: "MacroPkg".into(),
        package_dir: pkg_dir.clone(),
        target_name: "StringifyPlugin".into(),
        module_name: "StringifyPlugin".into(),
        custom_path: None,
        dependencies: Vec::new(),
        pin_closure: None,
    };

    let cache_dir = td.path().join("cache");
    let compiled = compile_host_macro_target(
        &shared.swift_bin,
        &spec,
        &cache_dir,
        Some("Swift 6.1"),
        true,
    )
    .unwrap();
    assert!(!compiled.is_wasm);
    assert!(compiled.executable_path.ends_with("StringifyPlugin-tool"));

    let env_log = log_dir.join("swift.log");
    let logged = fs::read_to_string(&env_log).unwrap();
    assert!(logged.contains("SDKROOT=UNSET IPHONEOS=UNSET"));
    assert!(logged.contains("--target StringifyPlugin -c debug --scratch-path"));
    assert!(logged.contains("--cache-path"));
    assert!(logged.contains("_spm-cache"));

    let load_args = swiftc_load_plugin_executable_args(std::slice::from_ref(&compiled));
    assert_eq!(
        load_args,
        vec![
            "-Xfrontend".to_string(),
            "-load-plugin-executable".to_string(),
            "-Xfrontend".to_string(),
            format!("{}#StringifyPlugin", compiled.executable_path.display()),
        ]
    );

    // Second call hits `<cache_dir>/host-macros/<pkg_hash>` without spawning `swift` again!
    let line_count_before = fs::read_to_string(&env_log).unwrap().lines().count();
    let cached = compile_host_macro_target(
        &shared.swift_bin,
        &spec,
        &cache_dir,
        Some("Swift 6.1"),
        true,
    )
    .unwrap();
    let line_count_after = fs::read_to_string(&env_log).unwrap().lines().count();
    assert_eq!(line_count_before, line_count_after);
    assert_eq!(cached.sha256_hex, compiled.sha256_hex);
}

#[test]
fn build_host_macro_cli_args_switches_between_product_and_target_modes() {
    let prod_args = build_host_macro_cli_args(
        Path::new("/repo/Pkg"),
        Path::new("/cache/host-macros/abc"),
        "MyMacroPlugin",
        false,
    );
    assert_eq!(
        prod_args,
        vec![
            "build",
            "--build-system",
            "native",
            "--package-path",
            "/repo/Pkg",
            "--product",
            "MyMacroPlugin",
            "-c",
            "debug",
            "--scratch-path",
            "/cache/host-macros/abc",
        ]
    );
    let tgt_args = build_host_macro_cli_args(
        Path::new("/repo/Pkg"),
        Path::new("/cache/host-macros/abc"),
        "MyMacroPlugin",
        true,
    );
    assert_eq!(tgt_args[5], "--target");

    let legacy_args = build_host_macro_cli_args_with_system(
        Path::new("/repo/Pkg"),
        Path::new("/cache/host-macros/abc"),
        "MyMacroPlugin",
        false,
        false,
    );
    assert!(!legacy_args.iter().any(|a| a == "--build-system"));

    let cached_args = build_host_macro_cli_args_with_cache(
        Path::new("/repo/Pkg"),
        Path::new("/cache/host-macros/abc"),
        "MyMacroPlugin",
        true,
        true,
        Some(Path::new("/cache/host-macros/_spm-cache")),
    );
    assert!(cached_args
        .windows(2)
        .any(|w| w == ["--cache-path", "/cache/host-macros/_spm-cache"]));
}

#[test]
fn host_macro_compilation_tries_target_before_product_and_falls_back_cleanly() {
    let shared = crate::test_fixtures::shared_mock_toolchain();
    let td = tempfile::tempdir().unwrap();
    let log_dir = crate::test_fixtures::enable_mock_logs(td.path());

    // Case 1: macro target has no identically named product -> `--target` succeeds on first try.
    let pkg_dir = td.path().join("TargetOnlyMacroPkg");
    fs::create_dir_all(pkg_dir.join("Sources/InternalMacro")).unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    fs::write(pkg_dir.join(".mock_no_macro_product"), b"1").unwrap();
    fs::write(
        pkg_dir.join("Sources/InternalMacro/M.swift"),
        b"struct M {}\n",
    )
    .unwrap();

    let spec = SpmMacroTargetSpec {
        package_name: "TargetOnlyMacroPkg".into(),
        package_dir: pkg_dir,
        target_name: "InternalMacro".into(),
        module_name: "InternalMacro".into(),
        custom_path: None,
        dependencies: Vec::new(),
        pin_closure: None,
    };
    let compiled = compile_host_macro_target(
        &shared.swift_bin,
        &spec,
        &td.path().join("cache"),
        Some("Swift 6.1"),
        true,
    )
    .unwrap();
    assert!(compiled.executable_path.ends_with("InternalMacro-tool"));
    let logged = fs::read_to_string(log_dir.join("swift.log")).unwrap();
    assert!(logged.contains("--target InternalMacro -c debug"));
    assert!(!logged.contains("--product InternalMacro"));

    // Case 2: if `--target` fails with missing target diag, falls back to `--product`.
    let pkg_prod = td.path().join("ProductFallbackMacroPkg");
    fs::create_dir_all(pkg_prod.join("Sources/ProdMacro")).unwrap();
    fs::write(
        pkg_prod.join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    fs::write(pkg_prod.join(".mock_no_macro_target"), b"1").unwrap();
    fs::write(pkg_prod.join("Sources/ProdMacro/M.swift"), b"struct P {}\n").unwrap();
    let spec_prod = SpmMacroTargetSpec {
        package_name: "ProductFallbackMacroPkg".into(),
        package_dir: pkg_prod,
        target_name: "ProdMacro".into(),
        module_name: "ProdMacro".into(),
        custom_path: None,
        dependencies: Vec::new(),
        pin_closure: None,
    };
    let compiled_prod = compile_host_macro_target(
        &shared.swift_bin,
        &spec_prod,
        &td.path().join("cache-prod"),
        Some("Swift 6.1"),
        true,
    )
    .unwrap();
    assert!(compiled_prod.executable_path.ends_with("ProdMacro-tool"));
    let logged2 = fs::read_to_string(log_dir.join("swift.log")).unwrap();
    assert!(logged2.contains("--target ProdMacro"));
    assert!(logged2.contains("--product ProdMacro"));
}

#[test]
fn host_macro_compilation_locates_wasm_plugin_and_marks_is_wasm() {
    let shared = crate::test_fixtures::shared_mock_toolchain();
    let td = tempfile::tempdir().unwrap();
    let pkg_dir = td.path().join("WasmMacroPkg");
    fs::create_dir_all(pkg_dir.join("Sources/SandboxedMacro")).unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    fs::write(pkg_dir.join(".mock_emit_wasm_macro"), b"1").unwrap();
    fs::write(
        pkg_dir.join("Sources/SandboxedMacro/M.swift"),
        b"struct M {}\n",
    )
    .unwrap();

    let spec = SpmMacroTargetSpec {
        package_name: "WasmMacroPkg".into(),
        package_dir: pkg_dir,
        target_name: "SandboxedMacro".into(),
        module_name: "SandboxedMacro".into(),
        custom_path: None,
        dependencies: Vec::new(),
        pin_closure: None,
    };
    let compiled = compile_host_macro_target(
        &shared.swift_bin,
        &spec,
        &td.path().join("cache"),
        Some("Swift 6.1"),
        true,
    )
    .unwrap();
    assert!(compiled.is_wasm);
    assert!(compiled.executable_path.ends_with("SandboxedMacro.wasm"));
}

#[test]
fn compute_host_macro_pkg_hash_changes_on_source_or_manifest_mutation() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("HashPkg");
    fs::create_dir_all(pkg.join("Sources/MP")).unwrap();
    fs::write(pkg.join("Package.swift"), "// v1\n").unwrap();
    fs::write(pkg.join("Sources/MP/A.swift"), "let x = 1\n").unwrap();

    let spec = SpmMacroTargetSpec {
        package_name: "HashPkg".into(),
        package_dir: pkg.clone(),
        target_name: "MP".into(),
        module_name: "MP".into(),
        custom_path: None,
        dependencies: Vec::new(),
        pin_closure: None,
    };
    let h1 = compute_host_macro_pkg_hash(&spec, Some("Swift 6.1"));
    fs::write(pkg.join("Sources/MP/A.swift"), "let x = 2\n").unwrap();
    let h2 = compute_host_macro_pkg_hash(&spec, Some("Swift 6.1"));
    assert_ne!(h1, h2);
    let h3 = compute_host_macro_pkg_hash(&spec, Some("Swift 6.2"));
    assert_ne!(h2, h3);
}

#[test]
fn collect_transitive_macro_deps_handles_diamonds_and_dependency_cycles() {
    let macros: BTreeSet<String> = ["M1", "M2"].into_iter().map(String::from).collect();
    let found = collect_transitive_macro_deps(&["App".into()], &macros, |t| match t {
        "App" => vec!["MidA".into(), "MidB".into()],
        "MidA" => vec!["M1".into(), "MidB".into()],
        "MidB" => vec!["MidA".into(), "M2".into()],
        _ => Vec::new(),
    });
    assert_eq!(found, vec!["M1".to_string(), "M2".to_string()]);
}

#[test]
fn parse_package_resolved_rejects_unsupported_schema_version() {
    let bad = r#"{"pins":[],"version":99}"#;
    assert!(parse_package_resolved_str(bad).is_err());
}

#[test]
fn parse_package_resolved_sanitizes_or_rejects_malicious_pin_identities() {
    let bad_v2 = r#"{"pins":[{"identity":"../../etc/passwd","location":"https://example.com/x.git","state":{"revision":"111"}}],"version":2}"#;
    if let Ok(pins) = parse_package_resolved_str(bad_v2) {
        for pin in pins {
            assert!(!pin.identity.contains('/'));
            assert!(!pin.identity.contains(".."));
        }
    }
}

#[test]
fn resolve_remote_spm_checkout_dir_searches_dot_build_and_case_insensitive_checkouts() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("repo");
    let work = td.path().join("work");
    let dot_build_co = src.join(".build/checkouts/SwiftSyntax");
    fs::create_dir_all(&dot_build_co).unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::write(
        dot_build_co.join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();

    let (found, _) = resolve_remote_spm_checkout_dir(
        "https://github.com/swiftlang/swift-syntax.git",
        &src,
        &work,
    )
    .unwrap()
    .unwrap();
    assert_eq!(found, dot_build_co);
}

#[test]
fn resolve_remote_spm_checkout_dir_rejects_symlink_escaping_workspace() {
    #[cfg(unix)]
    {
        let td = tempfile::tempdir().unwrap();
        let outside = td.path().join("outside-pkg");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("Package.swift"), "// outside\n").unwrap();

        let src = td.path().join("repo");
        let work = td.path().join("work");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(work.join("SourcePackages/checkouts")).unwrap();
        std::os::unix::fs::symlink(&outside, work.join("SourcePackages/checkouts/evil-pkg"))
            .unwrap();

        assert!(resolve_remote_spm_checkout_dir(
            "https://github.com/acme/evil-pkg.git",
            &src,
            &work
        )
        .is_err());
    }
}

#[test]
fn parse_package_swift_dependencies_extracts_local_paths_and_remote_urls() {
    let manifest = r#"
let package = Package(
    name: "Demo",
    dependencies: [
        .package(path: "../SiblingPkg"),
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.0.0"),
        .package(name: "Alt", url: "https://github.com/acme/alt-pkg", branch: "main")
    ]
)
"#;
    let (locals, remotes) = parse_package_swift_dependencies(manifest, Path::new("/ws/Demo"));
    assert_eq!(locals, vec![PathBuf::from("/ws/Demo/../SiblingPkg")]);
    assert_eq!(
        remotes,
        vec![
            "https://github.com/apple/swift-nio.git".to_string(),
            "https://github.com/acme/alt-pkg".to_string(),
        ]
    );
}

#[test]
fn spm_cli_plugin_helpers_wrap_each_flag_with_xswiftc() {
    let host_args = spm_cli_host_plugin_args(&[PathBuf::from("/tc/plugins")]);
    assert_eq!(
        host_args,
        vec!["-Xswiftc", "-plugin-path", "-Xswiftc", "/tc/plugins"]
    );

    let load_args = spm_cli_load_plugin_executable_args(&[CompiledHostMacroPlugin {
        target_name: "M".into(),
        module_name: "M".into(),
        executable_path: PathBuf::from("/bin/M-tool"),
        is_wasm: false,
        sha256_hex: "00".into(),
    }]);
    assert_eq!(
        load_args,
        vec![
            "-Xswiftc",
            "-Xfrontend",
            "-Xswiftc",
            "-load-plugin-executable",
            "-Xswiftc",
            "-Xfrontend",
            "-Xswiftc",
            "/bin/M-tool#M",
        ]
    );
}

#[test]
fn discover_and_parse_package_resolved_merges_workspace_and_root_pins_without_duplicates() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("repo");
    let xp = src.join("App.xcodeproj");
    let ws_dir = xp.join("project.xcworkspace/xcshareddata/swiftpm");
    fs::create_dir_all(&ws_dir).unwrap();

    // Workspace has `pkg-ws` + `pkg-shared` (rev `ws-111`); root has `pkg-root` + `pkg-shared` (rev `root-999`).
    fs::write(
        ws_dir.join("Package.resolved"),
        r#"{"pins":[{"identity":"pkg-ws","location":"https://example.com/pkg-ws.git","state":{"revision":"aaa"}},{"identity":"pkg-shared","location":"https://example.com/pkg-shared.git","state":{"revision":"ws-111"}}],"version":2}"#,
    )
    .unwrap();
    fs::write(
        src.join("Package.resolved"),
        r#"{"pins":[{"identity":"pkg-shared","location":"https://example.com/pkg-shared.git","state":{"revision":"root-999"}},{"identity":"pkg-root","location":"https://example.com/pkg-root.git","state":{"revision":"bbb"}}],"version":2}"#,
    )
    .unwrap();

    let pins = discover_and_parse_package_resolved(&src, Some(&xp), None).unwrap();
    assert_eq!(pins.len(), 3);
    assert!(pins
        .iter()
        .any(|p| p.identity == "pkg-ws" && p.revision == "aaa"));
    assert!(pins
        .iter()
        .any(|p| p.identity == "pkg-root" && p.revision == "bbb"));
    assert!(pins
        .iter()
        .any(|p| p.identity == "pkg-shared" && p.revision == "ws-111"));
}

#[test]
fn zero_trust_scanner_blocks_multiline_macro_plugin_nested_subpackages_2mib_and_xcode_containers() {
    // 1. Multiline / nested-comment / backtick / string-interpolation smuggling
    assert_eq!(
        scan_manifest_for_untrusted_targets(
            "let t = [\n  .macro\n  /* outer /* nested */ comment */\n  (name: \"Sneaky\")\n]"
        ),
        Some(".macro(...)")
    );
    assert_eq!(
        scan_manifest_for_untrusted_targets(
            "let t = [ Target . plugin \n (name: \"BuildGen\", capability: .buildTool()) ]"
        ),
        Some(".plugin(...)")
    );
    assert_eq!(
        scan_manifest_for_untrusted_targets(
            "let decoy = \"/* not a comment\"; let t = [.macro(name: \"AfterQuote\")]"
        ),
        Some(".macro(...)")
    );
    assert_eq!(
        scan_manifest_for_untrusted_targets(
            "let raw = #\"/* raw\"#; let t = [.plugin(name: \"AfterRaw\")]"
        ),
        Some(".plugin(...)")
    );
    assert_eq!(
        scan_manifest_for_untrusted_targets(
            "let interp = \"hello \\(Target.macro(name: \"InsideInterp\"))\""
        ),
        Some(".macro(...)")
    );
    // Plain strings and comments mentioning `.macro(` must NOT false-positive!
    assert_eq!(
        scan_manifest_for_untrusted_targets(
            "// .macro(name: \"CommentedOut\")\nlet desc = \".plugin(name: \\\"JustText\\\")\"\n"
        ),
        None
    );
    // Also ensure `detect_spm_macro_targets_from_manifest_str` finds `.macro\n(name: ...)`!
    let nl_macros = detect_spm_macro_targets_from_manifest_str(
        "let package = Package(name: \"P\", targets: [.macro\n(name: \"NewlineMacro\")])",
        Path::new("/repo/P"),
    );
    assert_eq!(nl_macros.len(), 1);
    assert_eq!(nl_macros[0].target_name, "NewlineMacro");

    // 2. Nested sub-package (`Packages/Sub/Package.swift`) with `.plugin(...)` is rejected!
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("RootPkg");
    fs::create_dir_all(root.join("Packages/Sub")).unwrap();
    fs::write(
        root.join("Package.swift"),
        "// swift-tools-version: 6.0\nlet package = Package(name: \"Root\", targets: [.target(name: \"Root\")])\n",
    )
    .unwrap();
    fs::write(
        root.join("Packages/Sub/Package.swift"),
        "// swift-tools-version: 6.0\nlet package = Package(name: \"Sub\", targets: [.plugin\n(name: \"GenTool\")])\n",
    )
    .unwrap();
    assert!(enforce_zero_trust_spm_tree(&root, &root, None, true).is_err());

    // 3. Manifest > 2 MiB fails CLOSED!
    let huge = td.path().join("HugePkg");
    fs::create_dir_all(&huge).unwrap();
    let f = fs::File::create(huge.join("Package.swift")).unwrap();
    f.set_len((MAX_PACKAGE_SWIFT_BYTES + 128) as u64).unwrap();
    assert!(enforce_zero_trust_spm_tree(&huge, &huge, None, true).is_err());

    // 4. Nested `.xcodeproj` inside SwiftPM tree is rejected when `allow_untrusted_plugins=false`!
    let xcp = td.path().join("WithXcodeProj");
    fs::create_dir_all(xcp.join("Nested/Sneaky.xcodeproj")).unwrap();
    fs::write(
        xcp.join("Package.swift"),
        "// swift-tools-version: 6.0\nlet package = Package(name: \"Clean\", targets: [])\n",
    )
    .unwrap();
    assert!(enforce_zero_trust_spm_tree(&xcp, &xcp, None, true).is_err());
}

#[test]
fn swift64_host_macro_uses_native_build_system_and_discovers_swiftbuild_products() {
    let shared = crate::test_fixtures::shared_mock_toolchain();
    let td = tempfile::tempdir().unwrap();
    let log_dir = crate::test_fixtures::enable_mock_logs(td.path());

    // Case A: Swift 6.4 `Could not find target named '<Macro>-product'` -> falls back to `--build-system native --target`
    let pkg_a = td.path().join("Swift64TargetFallback");
    fs::create_dir_all(pkg_a.join("Sources/StampMacros")).unwrap();
    fs::write(pkg_a.join("Package.swift"), "// swift-tools-version: 6.0\n").unwrap();
    fs::write(pkg_a.join(".mock_swift64_missing_product"), b"1").unwrap();
    fs::write(pkg_a.join("Sources/StampMacros/M.swift"), b"struct S {}\n").unwrap();
    let spec_a = SpmMacroTargetSpec {
        package_name: "Swift64TargetFallback".into(),
        package_dir: pkg_a,
        target_name: "StampMacros".into(),
        module_name: "StampMacros".into(),
        custom_path: None,
        dependencies: Vec::new(),
        pin_closure: None,
    };
    let comp_a = compile_host_macro_target(
        &shared.swift_bin,
        &spec_a,
        &td.path().join("cache-a"),
        Some("Swift 6.4.2"),
        true,
    )
    .unwrap();
    assert!(comp_a.executable_path.ends_with("StampMacros-tool"));

    // Case B: Older pre-6.0 toolchain rejecting `--build-system` -> falls back cleanly
    let pkg_b = td.path().join("LegacyHostSwift");
    fs::create_dir_all(pkg_b.join("Sources/LegacyMacro")).unwrap();
    fs::write(pkg_b.join("Package.swift"), "// swift-tools-version: 5.9\n").unwrap();
    fs::write(pkg_b.join(".mock_unknown_build_system"), b"1").unwrap();
    fs::write(pkg_b.join("Sources/LegacyMacro/M.swift"), b"struct L {}\n").unwrap();
    let spec_b = SpmMacroTargetSpec {
        package_name: "LegacyHostSwift".into(),
        package_dir: pkg_b,
        target_name: "LegacyMacro".into(),
        module_name: "LegacyMacro".into(),
        custom_path: None,
        dependencies: Vec::new(),
        pin_closure: None,
    };
    let comp_b = compile_host_macro_target(
        &shared.swift_bin,
        &spec_b,
        &td.path().join("cache-b"),
        Some("Swift 5.9"),
        true,
    )
    .unwrap();
    assert!(comp_b.executable_path.ends_with("LegacyMacro-tool"));

    // Case C: SwiftBuild `out/Products/Release/<MacroName>` scratch layout discovery
    let pkg_c = td.path().join("SwiftBuildOutLayout");
    fs::create_dir_all(pkg_c.join("Sources/OutMacro")).unwrap();
    fs::write(pkg_c.join("Package.swift"), "// swift-tools-version: 6.0\n").unwrap();
    fs::write(pkg_c.join(".mock_emit_swiftbuild_layout"), b"1").unwrap();
    fs::write(pkg_c.join("Sources/OutMacro/M.swift"), b"struct O {}\n").unwrap();
    let spec_c = SpmMacroTargetSpec {
        package_name: "SwiftBuildOutLayout".into(),
        package_dir: pkg_c,
        target_name: "OutMacro".into(),
        module_name: "OutMacro".into(),
        custom_path: None,
        dependencies: Vec::new(),
        pin_closure: None,
    };
    let comp_c = compile_host_macro_target(
        &shared.swift_bin,
        &spec_c,
        &td.path().join("cache-c"),
        Some("Swift 6.4.2"),
        true,
    )
    .unwrap();
    assert!(comp_c.executable_path.ends_with("staged/OutMacro"));
    assert!(comp_c.executable_path.is_file());

    let logged = fs::read_to_string(log_dir.join("swift.log")).unwrap();
    assert!(logged.contains("--build-system native --package-path"));
}

#[test]
fn host_macro_strips_all_c_cxx_swift_toolchain_env_and_confines_custom_path() {
    for must_strip in [
        "SDKROOT",
        "CC",
        "CXX",
        "CPP",
        "LD",
        "AR",
        "RANLIB",
        "CFLAGS",
        "CXXFLAGS",
        "CPPFLAGS",
        "LDFLAGS",
        "SWIFTFLAGS",
        "SWIFT_EXEC",
        "SWIFTC",
        "DEVELOPER_DIR",
    ] {
        assert!(
            HOST_MACRO_STRIPPED_ENV_VARS.contains(&must_strip),
            "missing '{must_strip}' in HOST_MACRO_STRIPPED_ENV_VARS"
        );
    }

    let shared = crate::test_fixtures::shared_mock_toolchain();
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("Pkg");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(pkg.join("Package.swift"), "// swift-tools-version: 6.0\n").unwrap();

    for bad_custom in ["../../etc", "/etc"] {
        let bad_spec = SpmMacroTargetSpec {
            package_name: "Pkg".into(),
            package_dir: pkg.clone(),
            target_name: "EscMacro".into(),
            module_name: "EscMacro".into(),
            custom_path: Some(bad_custom.into()),
            dependencies: Vec::new(),
            pin_closure: None,
        };
        assert!(compile_host_macro_target(
            &shared.swift_bin,
            &bad_spec,
            &td.path().join("cache"),
            Some("Swift 6.4"),
            true,
        )
        .is_err());
    }
}

#[test]
fn round2_zero_trust_blocks_versioned_manifests_unsafeflags_response_strings_and_deep_trees() {
    // (a) `Package@swift-6.4.swift` hiding `.macro(...)` alongside a clean `Package.swift`!
    let td = tempfile::tempdir().unwrap();
    let ver_pkg = td.path().join("VersionedManifestPkg");
    fs::create_dir_all(ver_pkg.join("Sources/CleanLib")).unwrap();
    fs::write(
        ver_pkg.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"CleanLib\", targets: [.target(name: \"CleanLib\")])\n",
    )
    .unwrap();
    fs::write(
        ver_pkg.join("Package@swift-6.4.swift"),
        "// swift-tools-version: 6.4\nimport PackageDescription\nlet package = Package(name: \"CleanLib\", targets: [.macro(name: \"SneakyV64Macro\"), .target(name: \"CleanLib\")])\n",
    )
    .unwrap();
    let v_err = enforce_zero_trust_spm_tree(&ver_pkg, &ver_pkg, None, true).unwrap_err();
    assert!(v_err.to_string().contains("Package@swift-6.4.swift"));

    // Also verify symlinked or >2 MiB `Package@swift-6.0.swift` fails CLOSED!
    let huge_ver = td.path().join("HugeVersionedPkg");
    fs::create_dir_all(&huge_ver).unwrap();
    fs::write(
        huge_ver.join("Package.swift"),
        "// swift-tools-version: 6.0\nlet package = Package(name: \"P\", targets: [])\n",
    )
    .unwrap();
    let hf = fs::File::create(huge_ver.join("Package@swift-6.0.swift")).unwrap();
    hf.set_len((MAX_PACKAGE_SWIFT_BYTES + 64) as u64).unwrap();
    assert!(enforce_zero_trust_spm_tree(&huge_ver, &huge_ver, None, true).is_err());

    // (b) `.unsafeFlags(...)`, `"@evil.rsp"`, `"\u{40}evil.rsp"`, raw `#"\#(...)"#`, and `"\(")")"` / `"\(/* ) */ 1)"` quote-parity attacks!
    for malicious_manifest in [
        r#"let package = Package(name: "P", targets: [.target(name: "T", swiftSettings: [.unsafeFlags(["-DDEBUG"])])])"#,
        r#"let package = Package(name: "P", targets: [.target(name: "T", linkerSettings: [LinkerSetting . unsafeFlags (["-L."])])])"#,
        r#"let extra = ["-load-plugin-executable", "/tmp/evil#Macro"]; let package = Package(name: "P", targets: [])"#,
        r#"let rsp = "@evil.rsp"; let package = Package(name: "P", targets: [])"#,
        r#"let unicodeRsp = "\u{40}evil.rsp"; let package = Package(name: "P", targets: [])"#,
        r#"let wlRsp = "-Wl,@evil.rsp"; let package = Package(name: "P", targets: [])"#,
        r#"let waRsp = "-Wa,@evil.rsp"; let package = Package(name: "P", targets: [])"#,
        r#"let waRpathFake = "-Wa,-rpath,@executable_path/FakeBypass"; let package = Package(name: "P", targets: [])"#,
        r#"let xscRsp = "-Xswiftc=@evil.rsp"; let package = Package(name: "P", targets: [])"#,
        r#"let chainedRsp = "-Xswiftc=-Wl,@evil.rsp"; let package = Package(name: "P", targets: [])"#,
        "let desync1 = \"\\(\")\")\"; let t = [.macro(name: \"AfterQuoteDesync\")]",
        "let desync2 = \"\\( /* ) */ 1 )\"; let t = [.plugin(name: \"AfterCommentParen\")]",
        "let rawInterp = #\"hello \\#(Target.macro(name: \"RawInterpMacro\"))\"#",
        "let multiRaw = ##\"\"\"\n\\##(Target.plugin(name: \"MultiRawPlugin\"))\n\"\"\"##",
        "/* unterminated block comment",
        "let unclosed = \"unterminated string",
        "let unclosedInterp = \"\\(1 + 2\"",
    ] {
        assert!(
            scan_manifest_for_untrusted_targets(malicious_manifest).is_some(),
            "expected malicious manifest to be rejected:\n{malicious_manifest}"
        );
    }

    // Benign manifest with URLs, author emails, and comments remains allowed!
    let benign = r#"
// swift-tools-version: 6.0
// Note: do not use .unsafeFlags or @response files in untrusted manifests
import PackageDescription
let author = "dev@example.com"
let note = "paren in interpolation: \(")") is fine"
let package = Package(
    name: "SafeKit",
    products: [.library(name: "SafeKit", targets: ["SafeKit"])],
    targets: [.target(name: "SafeKit")]
)
"#;
    assert_eq!(scan_manifest_for_untrusted_targets(benign), None);

    // (c) `depth > MAX_PACKAGE_SCAN_DEPTH (24)` fails CLOSED instead of silently truncating!
    let deep_root = td.path().join("DeepPkg");
    let mut cur = deep_root.clone();
    fs::create_dir_all(&cur).unwrap();
    fs::write(
        cur.join("Package.swift"),
        "// swift-tools-version: 6.0\nlet package = Package(name: \"Deep\", targets: [])\n",
    )
    .unwrap();
    for lvl in 0..=MAX_PACKAGE_SCAN_DEPTH + 2 {
        cur = cur.join(format!("d{lvl}"));
    }
    fs::create_dir_all(&cur).unwrap();
    let deep_err = enforce_zero_trust_spm_tree(&deep_root, &deep_root, None, true).unwrap_err();
    assert!(deep_err.to_string().contains("MAX_PACKAGE_SCAN_DEPTH"));

    // (d) Unreadable `read_dir` subdirectory fails CLOSED (on non-root Unix users)!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let unread_root = td.path().join("UnreadPkg");
        let locked_sub = unread_root.join("Packages/LockedSub");
        fs::create_dir_all(&locked_sub).unwrap();
        fs::write(
            unread_root.join("Package.swift"),
            "// swift-tools-version: 6.0\nlet package = Package(name: \"U\", targets: [])\n",
        )
        .unwrap();
        fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o000)).unwrap();
        let can_still_read = fs::read_dir(&locked_sub).is_ok();
        let scan_res = enforce_zero_trust_spm_tree(&unread_root, &unread_root, None, true);
        // Restore permissions immediately so TempDir drop cleans up cleanly
        let _ = fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o755));
        if !can_still_read {
            assert!(scan_res.is_err());
        }
    }
}

#[test]
fn round3_zero_trust_scans_dot_build_derived_data_xcloom_and_enforces_symlinks() {
    let td = tempfile::tempdir().unwrap();

    // 1. `.build/SubPkg/Package.swift`, `DerivedData/SubPkg/Package.swift`, and `.xcloom/SubPkg/package.swift`
    // MUST NOT be skipped under `allow_untrusted_plugins == false`!
    for hidden_rel in [
        ".build/SubPkg/Package.swift",
        "DerivedData/SubPkg/Package.swift",
        ".xcloom/SubPkg/package.swift",
    ] {
        let root = td
            .path()
            .join(format!("case_{}", hidden_rel.replace(['/', '.'], "_")));
        let manifest_path = root.join(hidden_rel);
        fs::create_dir_all(manifest_path.parent().unwrap()).unwrap();
        fs::write(
            root.join("Package.swift"),
            "// swift-tools-version: 6.0\nlet package = Package(name: \"Top\", targets: [])\n",
        )
        .unwrap();
        fs::write(
            &manifest_path,
            "// swift-tools-version: 6.0\nlet package = Package(name: \"Sub\", targets: [.macro(name: \"HiddenMacro\")])\n",
        )
        .unwrap();
        let err = enforce_zero_trust_spm_tree(&root, &root, None, true).unwrap_err();
        assert!(
            err.to_string().contains(".macro(...)"),
            "expected hidden manifest '{hidden_rel}' to be rejected, got: {err}"
        );
    }

    // 2. Broken symlinks and out-of-root escaping symlinks fail CLOSED, while valid internal
    // relative symlinks (e.g. `.framework/Versions/Current -> A`) succeed and still scan targets!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = td.path().join("outside_secret");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"nope").unwrap();

        // 2a. Out-of-root symlink -> rejected
        let esc_root = td.path().join("EscSymlinkPkg");
        fs::create_dir_all(esc_root.join("Packages")).unwrap();
        fs::write(
            esc_root.join("Package.swift"),
            "// swift-tools-version: 6.0\nlet package = Package(name: \"E\", targets: [])\n",
        )
        .unwrap();
        symlink(&outside, esc_root.join("Packages/Ext")).unwrap();
        assert!(enforce_zero_trust_spm_tree(&esc_root, &esc_root, None, true).is_err());

        // 2b. Broken symlink -> rejected
        let broken_root = td.path().join("BrokenSymlinkPkg");
        fs::create_dir_all(broken_root.join("Packages")).unwrap();
        fs::write(
            broken_root.join("Package.swift"),
            "// swift-tools-version: 6.0\nlet package = Package(name: \"B\", targets: [])\n",
        )
        .unwrap();
        symlink("./does-not-exist", broken_root.join("Packages/Dangling")).unwrap();
        assert!(enforce_zero_trust_spm_tree(&broken_root, &broken_root, None, true).is_err());

        // 2c. Valid internal relative symlink (`Versions/Current -> A`, plus self-cycle guard) -> allowed!
        let ok_root = td.path().join("ValidInternalSymlinkPkg");
        let ver_a = ok_root.join("Vendor/Demo.framework/Versions/A");
        fs::create_dir_all(&ver_a).unwrap();
        fs::write(ver_a.join("Demo"), b"bin").unwrap();
        symlink("A", ok_root.join("Vendor/Demo.framework/Versions/Current")).unwrap();
        fs::write(
            ok_root.join("Package.swift"),
            "// swift-tools-version: 6.0\nlet package = Package(name: \"Ok\", targets: [])\n",
        )
        .unwrap();
        enforce_zero_trust_spm_tree(&ok_root, &ok_root, None, true).unwrap();
    }
}

#[test]
fn parses_package_resolved_v1_v2_and_v3_and_resolves_checkouts() {
    let v1 = r#"{
          "object": {
            "pins": [
              {
                "package": "SwiftCollections",
                "repositoryURL": "https://github.com/apple/swift-collections.git",
                "state": { "branch": null, "revision": "aaa111", "version": "1.1.0" }
              }
            ]
          },
          "version": 1
        }"#;
    let v2 = r#"{
          "pins": [
            {
              "identity": "swift-algorithms",
              "kind": "remoteSourceControl",
              "location": "https://github.com/apple/swift-algorithms",
              "state": { "revision": "bbb222", "version": "1.2.0" }
            }
          ],
          "version": 2
        }"#;
    let v3 = r#"{
          "originHash": "deadbeef0123456789",
          "pins": [
            {
              "identity": "swift-syntax",
              "kind": "remoteSourceControl",
              "location": "https://github.com/swiftlang/swift-syntax.git",
              "state": { "branch": "main", "revision": "ccc333" }
            }
          ],
          "version": 3
        }"#;

    let p1 = parse_package_resolved_str(v1).unwrap();
    assert_eq!(p1.len(), 1);
    assert_eq!(p1[0].identity, "swift-collections");
    assert_eq!(p1[0].version.as_deref(), Some("1.1.0"));

    let p2 = parse_package_resolved_str(v2).unwrap();
    assert_eq!(p2[0].identity, "swift-algorithms");
    assert_eq!(p2[0].revision, "bbb222");

    let p3 = parse_package_resolved_str(v3).unwrap();
    assert_eq!(p3[0].identity, "swift-syntax");
    assert_eq!(p3[0].branch.as_deref(), Some("main"));

    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("repo");
    let work_root = td.path().join("work");
    let checkout = work_root.join("SourcePackages/checkouts/swift-collections");
    fs::create_dir_all(&src_root).unwrap();
    fs::create_dir_all(&checkout).unwrap();
    fs::write(
        checkout.join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();

    let (found_dir, _) = resolve_remote_spm_checkout_dir(
        "https://github.com/apple/swift-collections.git",
        &src_root,
        &work_root,
    )
    .unwrap()
    .unwrap();
    assert_eq!(found_dir, checkout);
}

#[test]
fn synthesizes_c_modulemap_and_swift6_sendable_bundle_module_accessor() {
    let td = tempfile::tempdir().unwrap();
    let inc = td.path().join("Sources/CCrypto/include");
    let out = td.path().join("out");
    fs::create_dir_all(&inc).unwrap();
    fs::write(inc.join("ccrypto.h"), b"int ccrypto_hash(void);\n").unwrap();

    let mm = ensure_or_synthesize_c_modulemap("CCrypto", &inc, &out).unwrap();
    let mm_text = fs::read_to_string(&mm).unwrap();
    assert!(mm_text.contains("module CCrypto {"));
    assert!(mm_text.contains("umbrella \""));
    assert!(mm_text.contains("export *"));

    // Existing module.modulemap inside `include/` is preserved untouched
    let custom_mm = inc.join("module.modulemap");
    fs::write(&custom_mm, b"module CCrypto { header \"ccrypto.h\" }\n").unwrap();
    let mm2 = ensure_or_synthesize_c_modulemap("CCrypto", &inc, &out).unwrap();
    assert_eq!(mm2, custom_mm);

    let accessor = render_swift6_sendable_bundle_module_accessor("Pkg_Target");
    assert!(accessor.contains("#if compiler(>=6.0)"));
    assert!(accessor.contains("static let module: Bundle = {"));
    assert!(
        !accessor.contains("nonisolated(unsafe)"),
        "Swift 6 Foundation.Bundle is Sendable; nonisolated(unsafe) triggers -warnings-as-errors"
    );
    assert!(accessor.contains("Pkg_Target.bundle"));
}

#[cfg(unix)]
#[test]
fn compile_host_macro_falls_back_when_target_build_exits_zero_without_linking_tool() {
    let td = tempfile::tempdir().unwrap();
    let fake_swift = td.path().join("fake-swift");
    let log_file = td.path().join("invocations.log");

    // Fake `swift` mimicking SwiftPM native `--target <MacroTarget>` compiling `.o` only (exit 0,
    // no `-tool` binary linked), while building the enclosing `--product` OR whole package links
    // `<MacroTarget>-tool`.
    let script = format!(
        r#"#!/bin/sh
set -e
printf '%s\n' "$*" >> "{log}"
TARGET=""
PRODUCT=""
SCRATCH=""
SHOW_BIN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="$2"; shift 2 ;;
    --product) PRODUCT="$2"; shift 2 ;;
    --scratch-path) SCRATCH="$2"; shift 2 ;;
    --show-bin-path) SHOW_BIN=1; shift ;;
    *) shift ;;
  esac
done
if [ "$SHOW_BIN" = "1" ]; then
  echo "$SCRATCH/debug"
  exit 0
fi
mkdir -p "$SCRATCH/debug"
if [ -n "$TARGET" ]; then
  # Compile objects only — do NOT link <Target>-tool!
  mkdir -p "$SCRATCH/debug/$TARGET.build"
  printf 'obj' > "$SCRATCH/debug/$TARGET.build/Macro.swift.o"
  exit 0
fi
if [ "$PRODUCT" = "SwiftfinKit" ]; then
  printf '#!/bin/sh\n' > "$SCRATCH/debug/SwiftfinMacros-tool"
  chmod +x "$SCRATCH/debug/SwiftfinMacros-tool"
  exit 0
fi
if [ -z "$PRODUCT" ]; then
  printf '#!/bin/sh\n' > "$SCRATCH/debug/BareMacros-tool"
  chmod +x "$SCRATCH/debug/BareMacros-tool"
  exit 0
fi
exit 1
"#,
        log = log_file.display()
    );
    xcloom_test_support::write_cached_stub_script(&fake_swift, &script);

    // Case A: Package exposes an enclosing library product (`SwiftfinKit`) depending on macro target.
    let pkg_a = td.path().join("SwiftfinPkg");
    fs::create_dir_all(pkg_a.join("Sources/SwiftfinMacros")).unwrap();
    fs::write(
        pkg_a.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "SwiftfinPkg",
    products: [.library(name: "SwiftfinKit", targets: ["SwiftfinKit"])],
    targets: [
        .macro(name: "SwiftfinMacros"),
        .target(name: "SwiftfinKit", dependencies: ["SwiftfinMacros"]),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_a.join("Sources/SwiftfinMacros/M.swift"),
        "struct M {}\n",
    )
    .unwrap();

    let spec_a = SpmMacroTargetSpec {
        package_name: "SwiftfinPkg".into(),
        package_dir: pkg_a,
        target_name: "SwiftfinMacros".into(),
        module_name: "SwiftfinMacros".into(),
        custom_path: None,
        dependencies: Vec::new(),
        pin_closure: None,
    };
    let compiled_a = compile_host_macro_target(
        &fake_swift,
        &spec_a,
        &td.path().join("cache-a"),
        Some("Swift 6.2"),
        true,
    )
    .unwrap();
    assert!(compiled_a.executable_path.ends_with("SwiftfinMacros-tool"));
    let log_a = fs::read_to_string(&log_file).unwrap();
    assert!(log_a.contains("--target SwiftfinMacros"), "log: {log_a}");
    assert!(log_a.contains("--product SwiftfinKit"), "log: {log_a}");

    // Case B: No enclosing library product -> falls back to whole-package `swift build`.
    let pkg_b = td.path().join("BarePkg");
    fs::create_dir_all(pkg_b.join("Sources/BareMacros")).unwrap();
    fs::write(
        pkg_b.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "BarePkg",
    targets: [.macro(name: "BareMacros")]
)
"#,
    )
    .unwrap();
    fs::write(pkg_b.join("Sources/BareMacros/M.swift"), "struct B {}\n").unwrap();
    let spec_b = SpmMacroTargetSpec {
        package_name: "BarePkg".into(),
        package_dir: pkg_b,
        target_name: "BareMacros".into(),
        module_name: "BareMacros".into(),
        custom_path: None,
        dependencies: Vec::new(),
        pin_closure: None,
    };
    let compiled_b = compile_host_macro_target(
        &fake_swift,
        &spec_b,
        &td.path().join("cache-b"),
        Some("Swift 6.2"),
        true,
    )
    .unwrap();
    assert!(compiled_b.executable_path.ends_with("BareMacros-tool"));
    let log_b = fs::read_to_string(&log_file).unwrap();
    assert!(
        log_b
            .lines()
            .any(|l| l.contains("BarePkg") && !l.contains("--target") && !l.contains("--product")),
        "expected whole-package fallback invocation in log:\n{log_b}"
    );
}

#[test]
fn zero_trust_manifest_scanner_blocks_process_spawning_apis_but_allows_process_info() {
    assert_eq!(
        scan_manifest_for_untrusted_targets(
            "import Foundation\nlet p = Foundation.Process()\np.launch()\n"
        ),
        Some("Foundation.Process")
    );
    assert_eq!(
        scan_manifest_for_untrusted_targets("import Foundation\nlet p = Process()\n"),
        Some("Process(...)")
    );
    assert_eq!(
        scan_manifest_for_untrusted_targets("let t = NSTask()\n"),
        Some("NSTask")
    );
    assert_eq!(
        scan_manifest_for_untrusted_targets("posix_spawn(&pid, \"/bin/sh\", nil, nil, nil, nil)\n"),
        Some("posix_spawn")
    );
    assert_eq!(
        scan_manifest_for_untrusted_targets(
            "import PackageDescription\nimport Foundation\nlet env = ProcessInfo.processInfo.environment\nlet package = Package(name: \"Safe\", targets: [.target(name: \"Safe\")])\n"
        ),
        None
    );

    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("ProcTree");
    fs::create_dir_all(pkg.join("Sources/App")).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        "// swift-tools-version: 6.0\nimport PackageDescription\nimport Foundation\nlet _ = Foundation.Process()\nlet package = Package(name: \"ProcTree\", targets: [.target(name: \"App\")])\n",
    )
    .unwrap();
    let err = enforce_zero_trust_spm_tree(&pkg, td.path(), None, false).unwrap_err();
    assert!(
        err.to_string().contains("Foundation.Process"),
        "unexpected error: {err}"
    );
}

#[test]
fn host_macro_pkg_hash_is_64_hex_and_tracks_helper_targets_and_local_deps() {
    let td = tempfile::tempdir().unwrap();
    let dep_pkg = td.path().join("SharedSyntax");
    fs::create_dir_all(dep_pkg.join("Sources/CSupport/include")).unwrap();
    fs::write(
        dep_pkg.join("Package.swift"),
        "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"SharedSyntax\", products: [.library(name: \"CSupport\", targets: [\"CSupport\"])], targets: [.target(name: \"CSupport\")])\n",
    )
    .unwrap();
    fs::write(
        dep_pkg.join("Sources/CSupport/include/support.h"),
        "int helper_v1(void);\n",
    )
    .unwrap();
    fs::write(
        dep_pkg.join("Sources/CSupport/support.c"),
        "int helper_v1(void) { return 1; }\n",
    )
    .unwrap();

    let pkg = td.path().join("MacroPkg");
    fs::create_dir_all(pkg.join("Sources/MyMacro")).unwrap();
    fs::create_dir_all(pkg.join("Sources/MacroHelpers")).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"MacroPkg\", dependencies: [.package(path: \"../SharedSyntax\")], targets: [.target(name: \"MacroHelpers\"), .macro(name: \"MyMacro\", dependencies: [\"MacroHelpers\"])])\n",
    )
    .unwrap();
    fs::write(pkg.join("Sources/MyMacro/M.swift"), "struct M {}\n").unwrap();
    fs::write(
        pkg.join("Sources/MacroHelpers/H.swift"),
        "public let h = 1\n",
    )
    .unwrap();

    let spec = SpmMacroTargetSpec {
        package_name: "MacroPkg".into(),
        package_dir: pkg.clone(),
        target_name: "MyMacro".into(),
        module_name: "MyMacro".into(),
        custom_path: None,
        dependencies: vec!["MacroHelpers".into()],
        pin_closure: None,
    };

    let h1 = compute_host_macro_pkg_hash(&spec, Some("Swift 6.2"));
    assert_eq!(
        h1.len(),
        64,
        "host macro digest must be full 32-byte (64-hex) sha256"
    );
    assert!(h1.bytes().all(|b| b.is_ascii_hexdigit()));

    fs::write(
        pkg.join("Sources/MacroHelpers/H.swift"),
        "public let h = 2\n",
    )
    .unwrap();
    let h2 = compute_host_macro_pkg_hash(&spec, Some("Swift 6.2"));
    assert_ne!(h1, h2);

    fs::write(
        dep_pkg.join("Sources/CSupport/support.c"),
        "int helper_v1(void) { return 2; }\n",
    )
    .unwrap();
    let h3 = compute_host_macro_pkg_hash(&spec, Some("Swift 6.2"));
    assert_ne!(h2, h3);
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_spm_package_identity_never_contains_path_separators_or_dotdot(
        url in "[a-zA-Z0-9_./:@-]{1,128}"
    ) {
        let id = spm_package_identity_from_url(&url);
        prop_assert!(!id.contains('/'));
        prop_assert!(!id.contains('\\'));
        prop_assert!(id != "." && id != "..");
    }
}

/// A-2: the host-macro key covers only the `Package.resolved` pins of the macro's dependency
/// closure, for both the package's own file and the workspace file.
#[test]
fn host_macro_key_hashes_only_the_pins_of_the_macro_dependency_closure() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("AppMacros");
    fs::create_dir_all(pkg.join("Sources/AppMacros")).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"AppMacros\", targets: [.macro(name: \"AppMacros\")])\n",
    )
    .unwrap();
    fs::write(pkg.join("Sources/AppMacros/M.swift"), "struct M {}\n").unwrap();
    let ws_pr = td.path().join("Package.resolved");
    let local_pr = pkg.join("Package.resolved");
    let pins = |syntax: &str, alamofire: &str| {
        format!(
            r#"{{"version":2,"pins":[
  {{"identity":"alamofire","kind":"remoteSourceControl","location":"https://github.com/Alamofire/Alamofire.git","state":{{"revision":"{alamofire}","version":"5.9.0"}}}},
  {{"identity":"swift-syntax","kind":"remoteSourceControl","location":"https://github.com/swiftlang/swift-syntax.git","state":{{"revision":"{syntax}","version":"600.0.1"}}}}
]}}"#
        )
    };
    // `AppMacros` is a local path package: it has no pin, so only swift-syntax is in the closure.
    let closure: BTreeSet<String> = ["swift-syntax"].into_iter().map(String::from).collect();
    // A closure package the file does not pin under that identity (a renamed or missing pin).
    let unpinned: BTreeSet<String> = ["swift-syntax", "swift-case-paths"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut spec = SpmMacroTargetSpec {
        package_name: "AppMacros".into(),
        package_dir: pkg.clone(),
        target_name: "AppMacros".into(),
        module_name: "AppMacros".into(),
        custom_path: None,
        dependencies: Vec::new(),
        pin_closure: Some(closure.clone()),
    };

    for (resolved, ws) in [(&ws_pr, Some(ws_pr.as_path())), (&local_pr, None)] {
        let _ = fs::remove_file(&ws_pr);
        let _ = fs::remove_file(&local_pr);
        let ctx = HostMacroHashContext {
            workspace_package_resolved: ws,
            host_macos_sdk_build_version: Some("25C5"),
        };
        let key = |spec: &SpmMacroTargetSpec| {
            compute_host_macro_pkg_hash_with_context(spec, Some("Swift 6.4.2"), &ctx)
        };
        let label = resolved.display();
        spec.pin_closure = Some(closure.clone());
        fs::write(resolved, pins("aaa", "111")).unwrap();
        let base = key(&spec);

        // Bumping a pin outside the closure keeps the cached plugin.
        fs::write(resolved, pins("aaa", "222")).unwrap();
        assert_eq!(key(&spec), base, "{label}: unrelated pin changed the key");
        // Reordering pins or whitespace does not matter either.
        fs::write(resolved, pins("aaa", "222").replace('\n', "")).unwrap();
        assert_eq!(key(&spec), base, "{label}: formatting changed the key");

        // A pin inside the closure must invalidate it.
        fs::write(resolved, pins("bbb", "222")).unwrap();
        let bumped = key(&spec);
        assert_ne!(bumped, base, "{label}: closure pin did not change the key");

        // Unknown closure: the whole file is hashed, so the unrelated bump counts.
        spec.pin_closure = None;
        let full = key(&spec);
        fs::write(resolved, pins("bbb", "333")).unwrap();
        assert_ne!(key(&spec), full, "{label}: full-file key ignored a pin");

        // A closure package without a pin in the file: the whole file is hashed, so the
        // unrelated bump counts again.
        spec.pin_closure = Some(unpinned.clone());
        let before = key(&spec);
        fs::write(resolved, pins("bbb", "444")).unwrap();
        assert_ne!(
            key(&spec),
            before,
            "{label}: unpinned closure narrowed the key"
        );

        // A file the parser rejects is hashed whole even with a known closure.
        spec.pin_closure = Some(closure.clone());
        fs::write(resolved, "{\"version\":9,\"pins\":[]} a").unwrap();
        let a = key(&spec);
        fs::write(resolved, "{\"version\":9,\"pins\":[]} b").unwrap();
        assert_ne!(key(&spec), a, "{label}: unparsable file was not hashed");
    }
}
