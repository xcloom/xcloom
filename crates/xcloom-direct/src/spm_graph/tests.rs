use super::declarative::*;
use super::graph::*;
use super::*;
use std::collections::BTreeSet;
use xcloom_core::config::ApplePlatform;

#[test]
fn normalize_spm_identity_strips_git_suffix_and_lowercases() {
    assert_eq!(
        normalize_spm_identity("https://github.com/example/Swift-Collections.git"),
        "swift-collections"
    );
    assert_eq!(
        normalize_spm_identity("/tmp/workspace/Packages/CoreKit/"),
        "corekit"
    );
    assert_eq!(normalize_spm_identity("GRDB.swift.git"), "grdb.swift");
}

#[test]
fn spm_condition_evaluates_platforms_config_and_traits() {
    let ios_cond = serde_json::json!({
        "platformNames": ["ios"],
        "config": "debug",
        "traits": ["PortableGraphics"]
    });
    let active_traits: BTreeSet<String> = ["PortableGraphics".to_string()].into_iter().collect();
    let empty_traits: BTreeSet<String> = BTreeSet::new();

    assert!(is_spm_condition_active(
        Some(&ios_cond),
        ApplePlatform::IosSimulator,
        true,
        &active_traits
    ));
    assert!(is_spm_condition_active(
        Some(&ios_cond),
        ApplePlatform::Ios,
        true,
        &active_traits
    ));
    assert!(!is_spm_condition_active(
        Some(&ios_cond),
        ApplePlatform::MacOs,
        true,
        &active_traits
    ));
    assert!(!is_spm_condition_active(
        Some(&ios_cond),
        ApplePlatform::IosSimulator,
        false,
        &active_traits
    ));
    assert!(!is_spm_condition_active(
        Some(&ios_cond),
        ApplePlatform::IosSimulator,
        true,
        &empty_traits
    ));
}

#[test]
fn preseeded_source_packages_indexes_checkouts_and_binary_artifacts() {
    let td = tempfile::tempdir().unwrap();
    let sp = td.path().join("SourcePackages");
    let chk = sp.join("checkouts/DemoCrypto");
    fs::create_dir_all(&chk).unwrap();
    fs::write(chk.join("Package.swift"), "// swift-tools-version: 6.0\n").unwrap();

    let xcf = sp.join("artifacts/demo-kit/NativeDSP/NativeDSP.xcframework");
    fs::create_dir_all(&xcf).unwrap();

    let (checkouts, artifacts) = discover_preseeded_source_packages(&[sp], td.path());
    assert_eq!(
        checkouts
            .get("democrypto")
            .map(|p| fs::canonicalize(p).unwrap()),
        Some(fs::canonicalize(&chk).unwrap())
    );
    assert!(artifacts.contains_key(&("demo-kit".to_string(), "nativedsp".to_string())));
}

#[test]
fn stat_hash_cache_roundtrips_and_invalidates_on_content_edit() {
    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("cas");
    let file = td.path().join("Sample.swift");
    fs::write(&file, b"public let version = 1\n").unwrap();

    let c1 = StatHashCache::load(&cache_dir);
    let (len1, h1) = c1.hash_file(&file).unwrap();
    assert_eq!(len1, 23);
    c1.save_if_dirty();
    assert!(cache_dir.join("stat-hash-v1.bin").is_file());

    let c2 = StatHashCache::load(&cache_dir);
    let (len2, h2) = c2.hash_file(&file).unwrap();
    assert_eq!((len2, h2), (len1, h1));

    // Edit file -> different size/content MUST produce fresh hash!
    fs::write(&file, b"public let version = 200\n").unwrap();
    let (len3, h3) = c2.hash_file(&file).unwrap();
    assert_eq!(len3, 25);
    assert_ne!(h3, h1);
}

#[test]
fn extract_resolved_package_identities_parses_v2_pins() {
    let td = tempfile::tempdir().unwrap();
    let pr = td
        .path()
        .join("Demo.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
    fs::create_dir_all(pr.parent().unwrap()).unwrap();
    fs::write(
        &pr,
        r#"{
                "pins": [
                    { "identity": "swift-nio", "location": "https://github.com/apple/swift-nio.git" },
                    { "identity": "GRDB.swift", "location": "https://github.com/groue/GRDB.swift" }
                ],
                "version": 2
            }"#,
    )
    .unwrap();
    let ids = extract_resolved_package_identities(td.path());
    assert!(ids.contains(&"swift-nio".to_string()));
    assert!(ids.contains(&"grdb.swift".to_string()));
}

#[test]
fn declarative_package_swift_parser_handles_clean_manifests_and_rejects_imperative() {
    let declarative = r#"// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "DemoKit",
    defaultLocalization: "en",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "DemoKit", targets: ["DemoCore", "DemoUI"]),
        .executable(name: "demo-cli", targets: ["DemoCLI"])
    ],
    dependencies: [
        .package(path: "../SharedKit"),
        .package(url: "https://github.com/example/swift-demo.git", from: "1.2.0")
    ],
    targets: [
        .target(
            name: "DemoCore",
            dependencies: [
                .product(name: "SharedCore", package: "SharedKit"),
                .byName(name: "SwiftDemo")
            ],
            path: "Sources/Core",
            exclude: ["README.md"],
            resources: [.process("Resources")]
        ),
        .target(
            name: "DemoUI",
            dependencies: ["DemoCore"]
        ),
        .executableTarget(
            name: "DemoCLI",
            dependencies: ["DemoCore"]
        )
    ]
)
"#;
    let td = tempfile::tempdir().unwrap();
    let parsed = try_parse_declarative_package_swift(declarative, td.path())
        .expect("declarative Package.swift should parse in pure Rust");
    assert_eq!(parsed["name"].as_str(), Some("DemoKit"));
    assert_eq!(parsed["defaultLocalization"].as_str(), Some("en"));
    assert_eq!(parsed["products"].as_array().unwrap().len(), 2);
    assert_eq!(parsed["dependencies"].as_array().unwrap().len(), 2);
    assert_eq!(parsed["targets"].as_array().unwrap().len(), 3);
    assert_eq!(parsed["targets"][0]["path"].as_str(), Some("Sources/Core"));
    assert_eq!(parsed["targets"][0]["type"].as_str(), Some("regular"));
    assert_eq!(parsed["targets"][2]["type"].as_str(), Some("executable"));

    let imperative = r#"// swift-tools-version: 6.0
import PackageDescription
func makeTargets() -> [Target] { [.target(name: "Dynamic")] }
let package = Package(name: "Dynamic", targets: makeTargets())
"#;
    assert!(
        try_parse_declarative_package_swift(imperative, td.path()).is_none(),
        "imperative Package.swift must fall back to swift package dump-package"
    );
}

#[test]
fn prescan_package_swift_dep_refs_finds_local_and_remote_deps() {
    let td = tempfile::tempdir().unwrap();
    let pkg_a = td.path().join("Packages/Alpha");
    let pkg_b = td.path().join("Packages/Beta");
    fs::create_dir_all(&pkg_a).unwrap();
    fs::create_dir_all(&pkg_b).unwrap();
    fs::write(pkg_b.join("Package.swift"), "// swift-tools-version: 6.0\n").unwrap();
    fs::write(
        pkg_a.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Alpha",
    dependencies: [
        .package(path: "../Beta"),
        .package(url: "https://github.com/example/swift-crypto.git", from: "3.0.0"),
        // .package(url: "https://github.com/example/commented-out.git", from: "1.0.0"),
    ]
)
"#,
    )
    .unwrap();
    let (locals, remotes) = prescan_package_swift_dep_refs(&pkg_a);
    assert_eq!(locals.len(), 1);
    assert_eq!(
        fs::canonicalize(&locals[0]).unwrap(),
        fs::canonicalize(&pkg_b).unwrap()
    );
    assert!(remotes.contains(&"swift-crypto".to_string()));
    assert!(!remotes.contains(&"commented-out".to_string()));
}

#[test]
fn declarative_parser_handles_settings_conditions_bindings_binary_and_versioned_fallback() {
    let td = tempfile::tempdir().unwrap();
    let manifest = r#"// swift-tools-version: 6.0
import PackageDescription

let sharedSwiftSettings: [SwiftSetting] = [
    .enableUpcomingFeature("StrictConcurrency"),
    .define("DEMO_FLAG", .when(configuration: .debug)),
]

let package = Package(
    name: "ExtendedKit",
    platforms: [.iOS(.v17)],
    products: [
        .library(name: "ExtendedKit", targets: ["ExtendedCore"]),
    ],
    dependencies: [
        .package(path: "../OtherKit"),
    ],
    targets: [
        .target(
            name: "ExtendedCore",
            dependencies: [
                .product(name: "OtherCore", package: "OtherKit", condition: .when(platforms: [.iOS])),
                "CShim",
            ],
            swiftSettings: sharedSwiftSettings + [
                .swiftLanguageMode(.v6),
            ],
            linkerSettings: [
                .linkedFramework("Accelerate", .when(platforms: [.iOS, .macOS])),
                .linkedLibrary("z"),
            ]
        ),
        .target(
            name: "CShim",
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("internal"),
                .define("CSHIM_ENABLED", to: "1"),
            ]
        ),
        .binaryTarget(
            name: "PrebuiltBlob",
            path: "Artifacts/PrebuiltBlob.xcframework"
        ),
    ],
    cLanguageStandard: .gnu11,
    cxxLanguageStandard: .gnucxx17
)
"#;
    let parsed = try_parse_declarative_package_swift(manifest, td.path())
        .expect("extended declarative Package.swift should parse in pure Rust");
    assert_eq!(parsed["name"].as_str(), Some("ExtendedKit"));
    assert_eq!(parsed["cLanguageStandard"].as_str(), Some("gnu11"));
    assert_eq!(parsed["cxxLanguageStandard"].as_str(), Some("gnu++17"));
    let targets = parsed["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 3);
    let core_settings = targets[0]["settings"].as_array().unwrap();
    assert!(
        core_settings.len() >= 5,
        "expected merged swiftSettings + linkerSettings, got {core_settings:?}"
    );
    assert_eq!(targets[1]["publicHeadersPath"].as_str(), Some("include"));
    assert_eq!(targets[2]["type"].as_str(), Some("binary"));

    // Versioned Package@swift-6.2.swift beside Package.swift must fall back cleanly to dump-package
    let ver_dir = td.path().join("VersionedPkg");
    fs::create_dir_all(&ver_dir).unwrap();
    fs::write(ver_dir.join("Package@swift-6.2.swift"), manifest).unwrap();
    assert!(
        try_parse_declarative_package_swift(manifest, &ver_dir).is_none(),
        "packages with versioned Package@swift-*.swift must fall back to swift package dump-package"
    );
    // Active manifest selector follows SwiftPM 6.4.2's empirically verified precedence
    // (probed against real `swift package dump-package` on Xcode 27.2 / Swift 6.4.2):
    // 1. Exact toolchain match: `Package@swift-<M>.<m>.<p>.swift` > `<M>.<m>` > `<M>`.
    // 2. Highest `Package@swift-<v>.swift` with filename tag `v <= current`, used iff its
    //    declared `// swift-tools-version:` is strictly greater than `Package.swift`'s.
    // 3. Otherwise `Package.swift`.
    fs::write(ver_dir.join("Package.swift"), manifest).unwrap(); // tools-version: 6.0
    fs::write(ver_dir.join("Package@swift-5.9.swift"), manifest).unwrap();
    fs::write(ver_dir.join("Package@swift-6.0.swift"), manifest).unwrap();
    fs::write(ver_dir.join("Package@swift-7.0.swift"), manifest).unwrap();
    // With Package@swift-6.2.swift still declaring tools-version 6.0 (not > base 6.0),
    // real SwiftPM 6.4.2 falls back to Package.swift.
    assert_eq!(
        select_active_package_swift_file(&ver_dir, "Apple Swift version 6.4.2 (swiftlang)")
            .file_name()
            .and_then(|s| s.to_str()),
        Some("Package.swift"),
        "Package@swift-6.2.swift with tools-version == base (6.0) must fall back to Package.swift"
    );
    // Once Package@swift-6.2.swift declares tools-version 6.2 (> base 6.0), Swift 6.4.2 selects it
    // while ignoring 7.0 (> 6.4.2).
    let manifest_62 = manifest.replacen("6.0", "6.2", 1);
    fs::write(ver_dir.join("Package@swift-6.2.swift"), &manifest_62).unwrap();
    let active_642 =
        select_active_package_swift_file(&ver_dir, "Apple Swift version 6.4.2 (swiftlang)");
    assert_eq!(
        active_642.file_name().and_then(|s| s.to_str()),
        Some("Package@swift-6.2.swift"),
        "Swift 6.4.2 must select Package@swift-6.2.swift (tools-version 6.2) over tools-version 6.0 base"
    );
    // Without 6.2, neither 5.9 nor 6.0 has a tools-version strictly newer than base 6.0.
    fs::remove_file(ver_dir.join("Package@swift-6.2.swift")).unwrap();
    assert_eq!(
        select_active_package_swift_file(&ver_dir, "Apple Swift version 6.4.2 (swiftlang)")
            .file_name()
            .and_then(|s| s.to_str()),
        Some("Package.swift"),
        "versioned manifests <= base tools-version (6.0) must fall back to Package.swift"
    );
    // Real-world Kingfisher / ZIPFoundation shape: tools-version 5.1 base + Package@swift-5.9.swift.
    let kf_dir = td.path().join("KingfisherLike");
    fs::create_dir_all(&kf_dir).unwrap();
    fs::write(
        kf_dir.join("Package.swift"),
        "// swift-tools-version: 5.1\nimport PackageDescription\nlet package = Package(name: \"KF\")\n",
    )
    .unwrap();
    fs::write(kf_dir.join("Package@swift-5.9.swift"), manifest).unwrap();
    assert_eq!(
        select_active_package_swift_file(&kf_dir, "Apple Swift version 6.4.2 (swiftlang)")
            .file_name()
            .and_then(|s| s.to_str()),
        Some("Package@swift-5.9.swift"),
        "Swift 6.4.2 must pick Package@swift-5.9.swift over tools-version 5.1 Package.swift"
    );
    // Exact minor match still wins for matching toolchain.
    let active_60 = select_active_package_swift_file(&ver_dir, "Apple Swift version 6.0.3");
    assert_eq!(
        active_60.file_name().and_then(|s| s.to_str()),
        Some("Package@swift-6.0.swift")
    );
    let active_59 = select_active_package_swift_file(&ver_dir, "Apple Swift version 5.9.2");
    assert_eq!(
        active_59.file_name().and_then(|s| s.to_str()),
        Some("Package@swift-5.9.swift")
    );
    let active_510 = select_active_package_swift_file(&ver_dir, "Apple Swift version 5.10");
    assert_eq!(
        active_510.file_name().and_then(|s| s.to_str()),
        Some("Package.swift")
    );
    // Exact precedence check: major < major.minor < major.minor.patch
    fs::write(ver_dir.join("Package@swift-6.swift"), manifest).unwrap();
    assert_eq!(
        select_active_package_swift_file(&ver_dir, "Apple Swift version 6.4.2")
            .file_name()
            .and_then(|s| s.to_str()),
        Some("Package@swift-6.swift")
    );
    fs::write(ver_dir.join("Package@swift-6.4.swift"), manifest).unwrap();
    assert_eq!(
        select_active_package_swift_file(&ver_dir, "Apple Swift version 6.4.2")
            .file_name()
            .and_then(|s| s.to_str()),
        Some("Package@swift-6.4.swift")
    );
    fs::write(ver_dir.join("Package@swift-6.4.2.swift"), manifest).unwrap();
    assert_eq!(
        select_active_package_swift_file(&ver_dir, "Apple Swift version 6.4.2")
            .file_name()
            .and_then(|s| s.to_str()),
        Some("Package@swift-6.4.2.swift")
    );
}

#[test]
fn dump_package_cached_fails_closed_when_untrusted_and_skips_global_cache_on_env_reads() {
    let shared = crate::test_fixtures::shared_mock_toolchain();
    let td = tempfile::tempdir().unwrap();
    let log_dir = crate::test_fixtures::enable_mock_logs(td.path());

    // 1. Imperative Package.swift that cannot be parsed declaratively:
    //    `allow_untrusted_plugins = false` MUST fail closed without spawning `swift`.
    let imp_pkg = td.path().join("ImperativePkg");
    fs::create_dir_all(imp_pkg.join("Sources/Imp")).unwrap();
    fs::write(
        imp_pkg.join("Package.swift"),
        "// swift-tools-version: 6.0\nimport PackageDescription\nimport Foundation\nlet extra = ProcessInfo.processInfo.environment[\"CUSTOM_MODE\"] ?? \"default\"\nlet package = Package(name: \"ImperativePkg\", targets: [.target(name: extra)])\n",
    )
    .unwrap();
    fs::write(
        imp_pkg.join(".mock_dump_package.json"),
        r#"{"name":"ImperativePkg","products":[],"targets":[{"name":"Imp","type":"regular"}]}"#,
    )
    .unwrap();

    let local_cas = td.path().join("local-cas");
    let global_cas = td.path().join("global-cas");

    let err = dump_package_cached(
        &shared.swift_bin,
        td.path(),
        &imp_pkg,
        "Apple Swift version 6.2",
        &local_cas,
        Some(&global_cas),
        false,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("allow_untrusted_plugins=false"),
        "expected fail-closed untrusted manifest error, got: {err}"
    );
    assert!(
        !log_dir.join("swift.log").exists(),
        "swift package dump-package must NEVER be spawned when allow_untrusted_plugins=false"
    );

    // 2. When trusted, dump succeeds, avoids `--disable-sandbox` on macOS, writes local CAS,
    //    and skips global CAS because the manifest reads `ProcessInfo.processInfo.environment`.
    let dumped = dump_package_cached(
        &shared.swift_bin,
        td.path(),
        &imp_pkg,
        "Apple Swift version 6.2",
        &local_cas,
        Some(&global_cas),
        true,
    )
    .unwrap();
    assert_eq!(dumped["name"].as_str(), Some("ImperativePkg"));
    let swift_log = fs::read_to_string(log_dir.join("swift.log")).unwrap();
    assert!(
        swift_log.contains("dump-package"),
        "expected dump-package invocation in swift.log, got: {swift_log}"
    );
    #[cfg(target_os = "macos")]
    assert!(
        !swift_log.contains("--disable-sandbox"),
        "macOS dump-package should avoid --disable-sandbox, got: {swift_log}"
    );
    assert!(
        !global_cas.join("spm-dump").exists(),
        "manifest reading ProcessInfo.processInfo.environment must NOT populate global spm-dump cache"
    );
    assert!(local_cas.join("spm-dump").is_dir());
}

#[test]
fn verify_pbx_spm_products_catches_missing_transitive_checkouts_and_binary_artifacts() {
    use crate::pbxproj_build::{PbxProject, PbxSwiftPackageProductDep, ResolvedPbxTarget};
    use crate::spm_graph::{
        verify_pbx_spm_products_for_platform, PbxSpmVerifyOptions, SpmProductCheckOutcome,
    };

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg_local = repo.join("Packages/LocalKit");
    fs::create_dir_all(pkg_local.join("Sources/LocalKit")).unwrap();
    fs::write(
        pkg_local.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "LocalKit",
    products: [.library(name: "LocalKit", targets: ["LocalKit"])],
    dependencies: [.package(url: "https://github.com/acme/TransitiveDep.git", from: "1.0.0")],
    targets: [.target(name: "LocalKit", dependencies: [.product(name: "TransitiveDep", package: "TransitiveDep")])]
)
"#,
    )
    .unwrap();

    let make_proj = |local_dir: PathBuf, prod: &str| -> PbxProject {
        PbxProject {
            source_root: repo.clone(),
            pbxproj_path: repo.join("App.xcodeproj/project.pbxproj"),
            local_spm_packages: vec![local_dir.clone()],
            remote_spm_packages: Vec::new(),
            targets: vec![ResolvedPbxTarget {
                id: "T1".into(),
                name: "App".into(),
                product_name: "App".into(),
                module_name: "App".into(),
                product_type: "com.apple.product-type.application".into(),
                bundle_id: "io.xcloom.app".into(),
                marketing_version: "1.0".into(),
                current_project_version: "1".into(),
                deployment_target: "17.0".into(),
                explicit_deployment_target: None,
                infoplist_file: None,
                info_plist_properties: Default::default(),
                generate_infoplist: true,
                code_sign_entitlements: None,
                inline_entitlements: None,
                bridging_header: None,
                public_headers: Vec::new(),
                private_headers: Vec::new(),
                project_headers: Vec::new(),
                prefix_header: None,
                modulemap_file: None,
                sources: Vec::new(),
                header_search_dirs: Vec::new(),
                resources: Vec::new(),
                interface_builder_files: Vec::new(),
                metal_sources: Vec::new(),
                icon_bundles: Vec::new(),
                core_data_models: Vec::new(),
                core_data_mapping_models: Vec::new(),
                intent_definitions: Vec::new(),
                ml_models: Vec::new(),
                scn_assets: Vec::new(),
                sprite_atlases: Vec::new(),
                build_rules: Vec::new(),
                extra_build_rule_inputs: Vec::new(),
                copy_files: Vec::new(),
                legacy_target: None,
                shell_script_phases: Vec::new(),
                xcframeworks: Vec::new(),
                system_frameworks: Vec::new(),
                weak_system_frameworks: Vec::new(),
                system_libraries: Vec::new(),
                dependency_target_ids: Vec::new(),
                dep_embed_subdirs: Default::default(),
                dep_keep_headers: Default::default(),
                swift_package_products: vec![PbxSwiftPackageProductDep {
                    product_name: prod.into(),
                    package_dir: Some(local_dir),
                    remote_url: None,
                    package_identity: None,
                }],
                embedded_spm_products: Vec::new(),
                embedded_xcframeworks: Vec::new(),
                build_settings: Default::default(),
                settings_diagnostics: Vec::new(),
            }],
            unsupported_inputs: Vec::new(),
            sync_group_roots: Vec::new(),
            recursive_header_roots: Vec::new(),
            cocoapods_pods_root: None,
            available_configurations: Vec::new(),
            test_target_ids: Default::default(),
        }
    };

    // 1. Missing transitive remote checkout must report MissingRemoteCheckouts.
    let proj_trans = make_proj(pkg_local.clone(), "LocalKit");
    let targets_ref: Vec<&ResolvedPbxTarget> = proj_trans.targets.iter().collect();
    let out = verify_pbx_spm_products_for_platform(
        &proj_trans,
        &targets_ref,
        &[],
        true,
        PbxSpmVerifyOptions::default(),
    );
    match out {
        SpmProductCheckOutcome::MissingRemoteCheckouts(missing) => {
            assert!(
                missing
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case("transitivedep")),
                "expected transitivedep in missing checkouts, got {missing:?}"
            );
        }
        other => panic!("expected MissingRemoteCheckouts, got {other:?}"),
    }

    // 2. Reachable remote `.binaryTarget(url: ...)` inside a local package:
    //    - Before resolution (no SourcePackages artifacts/workspace-state): MissingRemoteCheckouts
    //    - After resolution with artifact still absent: Fallback
    //    - Once `.xcframework` exists under SourcePackages/artifacts/: Ok
    let pkg_bin = repo.join("Packages/BinKit");
    fs::create_dir_all(pkg_bin.join("Sources/BinKit")).unwrap();
    fs::write(
        pkg_bin.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "BinKit",
    products: [.library(name: "BinKit", targets: ["BinKit"])],
    targets: [
        .binaryTarget(name: "MissingSDK", url: "https://example.com/MissingSDK.xcframework.zip", checksum: "deadbeef"),
        .target(name: "BinKit", dependencies: ["MissingSDK"]),
    ]
)
"#,
    )
    .unwrap();
    let proj_bin = make_proj(pkg_bin, "BinKit");
    let targets_bin: Vec<&ResolvedPbxTarget> = proj_bin.targets.iter().collect();

    let out_unresolved = verify_pbx_spm_products_for_platform(
        &proj_bin,
        &targets_bin,
        &[],
        true,
        PbxSpmVerifyOptions::default(),
    );
    match out_unresolved {
        SpmProductCheckOutcome::MissingRemoteCheckouts(missing) => {
            assert!(
                missing.iter().any(|m| m == "MissingSDK"),
                "expected MissingSDK in missing remote artifacts before resolve, got {missing:?}"
            );
        }
        other => panic!(
            "expected MissingRemoteCheckouts for unresolved remote binaryTarget, got {other:?}"
        ),
    }

    let sp_resolved = td.path().join("SourcePackages");
    fs::create_dir_all(sp_resolved.join("artifacts")).unwrap();
    let out_still_missing = verify_pbx_spm_products_for_platform(
        &proj_bin,
        &targets_bin,
        std::slice::from_ref(&sp_resolved),
        true,
        PbxSpmVerifyOptions::default(),
    );
    match out_still_missing {
        SpmProductCheckOutcome::Fallback(reason) => {
            assert!(
                reason.contains("MissingSDK"),
                "expected MissingSDK fallback reason after resolve, got: {reason}"
            );
        }
        other => {
            panic!("expected Fallback after resolve when artifact still absent, got {other:?}")
        }
    }

    let extracted_xcf = sp_resolved.join("artifacts/binkit/MissingSDK/MissingSDK.xcframework");
    fs::create_dir_all(&extracted_xcf).unwrap();
    let out_present = verify_pbx_spm_products_for_platform(
        &proj_bin,
        &targets_bin,
        std::slice::from_ref(&sp_resolved),
        true,
        PbxSpmVerifyOptions::default(),
    );
    assert_eq!(out_present, SpmProductCheckOutcome::Ok);
}

#[test]
fn verify_pbx_spm_products_skips_unreferenced_plugins_and_binary_tools() {
    use crate::pbxproj_build::{PbxProject, PbxSwiftPackageProductDep, ResolvedPbxTarget};
    use crate::spm_graph::{
        verify_pbx_spm_products_for_platform, PbxSpmVerifyOptions, SpmProductCheckOutcome,
    };

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg_sdk = repo.join("Packages/JellyfinSDK");
    fs::create_dir_all(pkg_sdk.join("Sources/JellyfinAPI")).unwrap();
    fs::write(
        pkg_sdk.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "JellyfinSDK",
    products: [
        .library(name: "JellyfinAPI", targets: ["JellyfinAPI"]),
        .plugin(name: "GenerateAPI", targets: ["GenerateAPI"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-docc-plugin.git", from: "1.3.0"),
        .package(url: "https://github.com/pointfreeco/swift-snapshot-testing.git", from: "1.17.0"),
    ],
    targets: [
        .target(name: "JellyfinAPI", dependencies: []),
        .binaryTarget(
            name: "openapi-generator",
            url: "https://example.com/openapi-generator.artifactbundle.zip",
            checksum: "cafebabe"
        ),
        .plugin(
            name: "GenerateAPI",
            capability: .command(intent: .custom(verb: "gen", description: "gen")),
            dependencies: ["openapi-generator"]
        ),
        .testTarget(
            name: "JellyfinAPITests",
            dependencies: [
                "JellyfinAPI",
                .product(name: "SnapshotTesting", package: "swift-snapshot-testing"),
            ]
        ),
    ]
)
"#,
    )
    .unwrap();

    let proj = PbxProject {
        source_root: repo.clone(),
        pbxproj_path: repo.join("App.xcodeproj/project.pbxproj"),
        local_spm_packages: vec![pkg_sdk.clone()],
        remote_spm_packages: Vec::new(),
        targets: vec![ResolvedPbxTarget {
            id: "T1".into(),
            name: "App".into(),
            product_name: "App".into(),
            module_name: "App".into(),
            product_type: "com.apple.product-type.application".into(),
            bundle_id: "io.xcloom.app".into(),
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: None,
            infoplist_file: None,
            info_plist_properties: Default::default(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header: None,
            modulemap_file: None,
            sources: Vec::new(),
            header_search_dirs: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: Vec::new(),
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            shell_script_phases: Vec::new(),
            xcframeworks: Vec::new(),
            system_frameworks: Vec::new(),
            weak_system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: vec![PbxSwiftPackageProductDep {
                product_name: "JellyfinAPI".into(),
                package_dir: Some(pkg_sdk),
                remote_url: None,
                package_identity: None,
            }],
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            build_settings: Default::default(),
            settings_diagnostics: Vec::new(),
        }],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: Vec::new(),
        test_target_ids: Default::default(),
    };

    let targets_ref: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    assert_eq!(
        verify_pbx_spm_products_for_platform(
            &proj,
            &targets_ref,
            &[],
            true,
            PbxSpmVerifyOptions::default(),
        ),
        SpmProductCheckOutcome::Ok,
        "unreferenced binaryTarget/plugin/testTarget/docc deps must not block Eligible"
    );
}

#[test]
fn verify_pbx_spm_products_local_remote_binary_target_auto_resolve_and_unreferenced_skip() {
    use crate::pbxproj_build::{PbxProject, PbxSwiftPackageProductDep, ResolvedPbxTarget};
    use crate::spm_graph::{
        verify_pbx_spm_products_for_platform, PbxSpmVerifyOptions, SpmProductCheckOutcome,
    };

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg_bin = repo.join("BinaryDependencies");
    fs::create_dir_all(pkg_bin.join("Sources/SignalFFIWrapper")).unwrap();
    fs::write(
        pkg_bin.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "BinaryDependencies",
    products: [
        .library(name: "SignalFFI", targets: ["SignalFFIWrapper"]),
    ],
    targets: [
        .target(name: "SignalFFIWrapper", dependencies: ["LibSignalFFI"]),
        .binaryTarget(
            name: "LibSignalFFI",
            url: "https://example.com/LibSignalFFI.xcframework.zip",
            checksum: "0123456789abcdef"
        ),
        .binaryTarget(
            name: "UnusedBinaryTool",
            url: "https://example.com/UnusedBinaryTool.artifactbundle.zip",
            checksum: "fedcba9876543210"
        ),
    ]
)
"#,
    )
    .unwrap();

    let proj = PbxProject {
        source_root: repo.clone(),
        pbxproj_path: repo.join("Signal.xcodeproj/project.pbxproj"),
        local_spm_packages: vec![pkg_bin.clone()],
        remote_spm_packages: Vec::new(),
        targets: vec![ResolvedPbxTarget {
            id: "T1".into(),
            name: "Signal".into(),
            product_name: "Signal".into(),
            module_name: "Signal".into(),
            product_type: "com.apple.product-type.application".into(),
            bundle_id: "io.xcloom.signal".into(),
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: None,
            infoplist_file: None,
            info_plist_properties: Default::default(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header: None,
            modulemap_file: None,
            sources: Vec::new(),
            header_search_dirs: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: Vec::new(),
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            shell_script_phases: Vec::new(),
            xcframeworks: Vec::new(),
            system_frameworks: Vec::new(),
            weak_system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: vec![PbxSwiftPackageProductDep {
                product_name: "SignalFFI".into(),
                package_dir: Some(pkg_bin),
                remote_url: None,
                package_identity: None,
            }],
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            build_settings: Default::default(),
            settings_diagnostics: Vec::new(),
        }],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: Vec::new(),
        test_target_ids: Default::default(),
    };

    let targets_ref: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();

    // 1. Before resolution: requests remote SPM resolve ONLY for reachable `LibSignalFFI`.
    match verify_pbx_spm_products_for_platform(
        &proj,
        &targets_ref,
        &[],
        true,
        PbxSpmVerifyOptions::default(),
    ) {
        SpmProductCheckOutcome::MissingRemoteCheckouts(missing) => {
            assert_eq!(missing, vec!["LibSignalFFI".to_string()]);
        }
        other => panic!("expected MissingRemoteCheckouts([LibSignalFFI]), got {other:?}"),
    }

    // 2. Once extracted under SourcePackages/artifacts/<pkg>/<target>/<name>.xcframework -> Ok
    //    even while unreferenced `UnusedBinaryTool` is absent.
    let sp = td.path().join("SourcePackages");
    fs::create_dir_all(
        sp.join("artifacts/binarydependencies/LibSignalFFI/LibSignalFFI.xcframework"),
    )
    .unwrap();
    assert_eq!(
        verify_pbx_spm_products_for_platform(
            &proj,
            &targets_ref,
            &[sp],
            true,
            PbxSpmVerifyOptions::default(),
        ),
        SpmProductCheckOutcome::Ok
    );
}

#[test]
fn structural_manifest_parser_handles_utf8_cjk_emoji_and_word_bounded_package_call_without_panicking(
) {
    let td = tempfile::tempdir().unwrap();
    let pkg_dir = td.path().join("Utf8Pkg");
    fs::create_dir_all(&pkg_dir).unwrap();

    // Imperative manifest (declined by declarative parser due to `func` + `package.targets.append`)
    // containing CJK/emoji in comments & strings AND a decoy `MyPackage(` helper call.
    let manifest = r#"// swift-tools-version: 6.0
// 中文注释 🚀 emoji comment
import PackageDescription

struct MyPackage { let name: String }
let decoy = MyPackage(name: "WrongDecoy", targets: [])
let greeting = "你好世界 🎉 — café"
let extraDeps = ["HelperTarget"]

func makeHelper() -> Target {
    .target(name: "HelperTarget")
}

let package = Package(
    name: "RealUtf8Pkg",
    products: [
        .library(name: "Utf8Lib", targets: ["Utf8Lib"]),
    ],
    targets: [
        .target(name: "Utf8Lib", dependencies: extraDeps),
    ]
)
package.targets.append(makeHelper())
"#;

    let graph = super::resolve::parse_manifest_graph_structural(manifest, &pkg_dir);
    assert_eq!(
        graph.package_name_ident.as_deref(),
        Some("realutf8pkg"),
        "word boundary must reject MyPackage( and parse real Package("
    );
    assert_eq!(
        graph.products.get("Utf8Lib"),
        Some(&vec!["Utf8Lib".to_string()])
    );
    let lib = graph
        .targets
        .get("Utf8Lib")
        .expect("Utf8Lib target must be parsed");
    assert_eq!(lib.deps.len(), 1);
}

#[test]
fn load_manifest_graph_uses_numeric_swift_version_comparison_capped_at_host_version() {
    let td = tempfile::tempdir().unwrap();
    let pkg_dir = td.path().join("VersionedPkg");
    fs::create_dir_all(&pkg_dir).unwrap();

    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "BasePkg",
    products: [.library(name: "Lib", targets: ["BaseTarget"])],
    targets: [.target(name: "BaseTarget")]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Package@swift-6.2.swift"),
        r#"// swift-tools-version: 6.2
import PackageDescription
let package = Package(
    name: "Pkg62",
    products: [.library(name: "Lib", targets: ["Target62"])],
    targets: [.target(name: "Target62")]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Package@swift-6.10.swift"),
        r#"// swift-tools-version: 6.10
import PackageDescription
let package = Package(
    name: "Pkg610",
    products: [.library(name: "Lib", targets: ["Target610"])],
    targets: [.target(name: "Target610")]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Package@swift-99.0.swift"),
        r#"// swift-tools-version: 99.0
import PackageDescription
let package = Package(
    name: "FuturePkg99",
    products: [.library(name: "Lib", targets: ["FutureTarget99"])],
    targets: [.target(name: "FutureTarget99")]
)
"#,
    )
    .unwrap();

    // On Swift 6.10: `Package@swift-6.10.swift` beats `Package@swift-6.2.swift`, and 99.0 is NOT picked.
    let g_610 = super::resolve::load_manifest_graph_for_swift_version(
        &pkg_dir,
        "Apple Swift version 6.10 (swiftlang-610)",
        false,
    )
    .expect("manifest must load");
    assert_eq!(g_610.package_name_ident.as_deref(), Some("pkg610"));
    assert!(g_610.targets.contains_key("Target610"));
    assert!(!g_610.targets.contains_key("FutureTarget99"));

    // On Swift 6.2.1: `Package@swift-6.2.swift` matches exact major.minor (6.2).
    let g_62 = super::resolve::load_manifest_graph_for_swift_version(
        &pkg_dir,
        "Apple Swift version 6.2.1 (swiftlang-621)",
        false,
    )
    .expect("manifest must load");
    assert_eq!(g_62.package_name_ident.as_deref(), Some("pkg62"));
    assert!(g_62.targets.contains_key("Target62"));
    assert!(!g_62.targets.contains_key("Target610"));
    assert!(!g_62.targets.contains_key("FutureTarget99"));

    // On Swift 6.4: no exact 6.4/6 manifest exists, so real SwiftPM 6.4.2 (`swift package
    // dump-package`) picks the highest `Package@swift-<v>.swift` with `v <= 6.4` (`6.2`) because
    // its declared `// swift-tools-version: 6.2` exceeds `Package.swift`'s `5.9` (matching real
    // packages like Kingfisher whose `Package.swift` is 5.1 and `Package@swift-5.9.swift` is 5.9).
    let g_64 = super::resolve::load_manifest_graph_for_swift_version(
        &pkg_dir,
        "Apple Swift version 6.4 (swiftlang-64)",
        false,
    )
    .expect("manifest must load");
    assert_eq!(g_64.package_name_ident.as_deref(), Some("pkg62"));
    assert!(g_64.targets.contains_key("Target62"));
    assert!(!g_64.targets.contains_key("Target610"));
    assert!(!g_64.targets.contains_key("FutureTarget99"));

    // Negative check (verified against real Swift 6.4.2): when the highest `v <= current` manifest
    // does NOT declare a strictly newer `// swift-tools-version:` than `Package.swift`, SwiftPM
    // falls back to `Package.swift` instead of selecting an older manifest.
    let same_tv_dir = td.path().join("SameToolsVerPkg");
    fs::create_dir_all(&same_tv_dir).unwrap();
    fs::write(
        same_tv_dir.join("Package.swift"),
        "// swift-tools-version: 6.2\nimport PackageDescription\nlet package = Package(name: \"BasePkg\", targets: [.target(name: \"BaseTarget\")])\n",
    )
    .unwrap();
    fs::write(
        same_tv_dir.join("Package@swift-6.2.swift"),
        "// swift-tools-version: 6.2\nimport PackageDescription\nlet package = Package(name: \"Pkg62\", targets: [.target(name: \"Target62\")])\n",
    )
    .unwrap();
    let g_same = super::resolve::load_manifest_graph_for_swift_version(
        &same_tv_dir,
        "Apple Swift version 6.4 (swiftlang-64)",
        false,
    )
    .expect("manifest must load");
    assert_eq!(g_same.package_name_ident.as_deref(), Some("basepkg"));
    assert!(g_same.targets.contains_key("BaseTarget"));
    assert!(!g_same.targets.contains_key("Target62"));
}

#[test]
fn verify_pbx_spm_products_ringrtc_static_targets_prefix_excludes_nimble_test_dep() {
    let td = tempfile::tempdir().unwrap();
    let ringrtc_dir = td.path().join("Packages/ringrtc");
    fs::create_dir_all(&ringrtc_dir).unwrap();

    // Mirrors Signal's `ringrtc/Package.swift`: `targets: [ ... ] + binaryTargets` where
    // `Nimble` is a remote dependency used ONLY by `.testTarget("SignalRingRTCTests")`.
    fs::write(
        ringrtc_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
import Foundation

let binaryTargets: [Target]
if ProcessInfo.processInfo.environment["LOCAL_RINGRTC"] != nil {
    binaryTargets = [
        .binaryTarget(name: "RingRTCFfi", path: "local/RingRTCFfi.xcframework"),
        .binaryTarget(name: "WebRTC", path: "local/WebRTC.xcframework"),
    ]
} else {
    binaryTargets = [
        .binaryTarget(
            name: "RingRTCFfi",
            url: "https://example.com/RingRTCFfi.xcframework.zip",
            checksum: "0000000000000000000000000000000000000000000000000000000000000000"
        ),
        .binaryTarget(
            name: "WebRTC",
            url: "https://example.com/WebRTC.xcframework.zip",
            checksum: "1111111111111111111111111111111111111111111111111111111111111111"
        ),
    ]
}

let package = Package(
    name: "SignalRingRTC",
    products: [
        .library(name: "SignalRingRTC", targets: ["SignalRingRTC"]),
    ],
    dependencies: [
        .package(url: "https://github.com/Quick/Nimble.git", from: "13.0.0"),
    ],
    targets: [
        .target(name: "SignalRingRTC", dependencies: ["RingRTCFfi", "WebRTC"]),
        .testTarget(
            name: "SignalRingRTCTests",
            dependencies: ["SignalRingRTC", "Nimble"]
        ),
    ] + binaryTargets
)
"#,
    )
    .unwrap();

    let sp = td.path().join("SourcePackages");
    fs::create_dir_all(sp.join("artifacts/ringrtc/RingRTCFfi/RingRTCFfi.xcframework")).unwrap();
    fs::create_dir_all(sp.join("artifacts/ringrtc/WebRTC/WebRTC.xcframework")).unwrap();

    let proj = crate::pbxproj_build::PbxProject {
        pbxproj_path: td.path().join("SignalApp.xcodeproj/project.pbxproj"),
        source_root: td.path().to_path_buf(),
        targets: vec![crate::pbxproj_build::ResolvedPbxTarget {
            id: "APP".into(),
            name: "SignalApp".into(),
            product_name: "SignalApp".into(),
            module_name: "SignalApp".into(),
            product_type: "com.apple.product-type.application".into(),
            bundle_id: "org.signal.app".into(),
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            deployment_target: "16.0".into(),
            explicit_deployment_target: None,
            infoplist_file: None,
            info_plist_properties: plist::Dictionary::new(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header: None,
            modulemap_file: None,
            sources: Vec::new(),
            header_search_dirs: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: Vec::new(),
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            shell_script_phases: Vec::new(),
            xcframeworks: Vec::new(),
            system_frameworks: Vec::new(),
            weak_system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: vec![crate::pbxproj_build::PbxSwiftPackageProductDep {
                product_name: "SignalRingRTC".into(),
                package_dir: Some(ringrtc_dir),
                remote_url: None,
                package_identity: Some("ringrtc".into()),
            }],
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            build_settings: BTreeMap::new(),
            settings_diagnostics: Vec::new(),
        }],
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: Vec::new(),
        test_target_ids: Default::default(),
    };
    let targets_ref: Vec<&crate::pbxproj_build::ResolvedPbxTarget> = proj.targets.iter().collect();

    // `Nimble` is NOT checked out anywhere, yet `SignalRingRTC` resolves cleanly -> Ok!
    assert_eq!(
        verify_pbx_spm_products_for_platform(
            &proj,
            &targets_ref,
            &[sp],
            true,
            PbxSpmVerifyOptions::default(),
        ),
        SpmProductCheckOutcome::Ok,
        "SignalRingRTC must NOT require test-only dependency Nimble"
    );
}

#[test]
fn declarative_parser_rejects_context_env_and_unresolved_target_vars_instead_of_dropping() {
    let td = tempfile::tempdir().unwrap();
    // Mirrors Signal's `BinaryDependencies/Package.swift`: `Context.environment` + `if` expression
    // target variable referenced inside `targets: [ .binaryTarget(...), ringRTCFfi ]`.
    let signal_bin_deps = r#"// swift-tools-version:6.0
import PackageDescription

let ringRTCFfi: Target = if let path = Context.environment["SIGNAL_RINGRTC_FFI_XCFRAMEWORK"] {
    .binaryTarget(name: "LibRingRTCFfi", path: path)
} else {
    .binaryTarget(
        name: "LibRingRTCFfi",
        url: "https://example.com/ringrtc.xcframework.zip",
        checksum: "deadbeef"
    )
}

let package = Package(
    name: "BinaryDependencies",
    products: [
        .library(name: "LibSignalFfi", targets: ["LibSignalFfi"]),
        .library(name: "LibRingRTCFfi", targets: ["LibRingRTCFfi"]),
    ],
    targets: [
        .binaryTarget(
            name: "LibSignalFfi",
            url: "https://example.com/libsignal.xcframework.zip",
            checksum: "cafebabe"
        ),
        ringRTCFfi,
    ]
)
"#;
    assert!(
        try_parse_declarative_package_swift(signal_bin_deps, td.path()).is_none(),
        "manifest using Context.environment and if-expression target var must delegate to dump-package"
    );

    // Even without `Context.environment`, an unknown identifier in `targets:` must NEVER be
    // silently dropped by `parse_dot_calls_strict`.
    let unknown_var_manifest = r#"// swift-tools-version:5.9
import PackageDescription
let package = Package(
    name: "Partial",
    targets: [
        .target(name: "Known"),
        dynamicTargetHelper,
    ]
)
"#;
    assert!(
        try_parse_declarative_package_swift(unknown_var_manifest, td.path()).is_none(),
        "unresolved identifier in targets array must fail declarative fast path rather than silently dropping a target"
    );

    // Plain `let` variable holding a pure `.binaryTarget(...)` resolves cleanly without dropping.
    let pure_var_manifest = r#"// swift-tools-version:5.9
import PackageDescription
let extraBin = .binaryTarget(name: "ExtraBin", path: "ExtraBin.xcframework")
let package = Package(
    name: "PureVar",
    products: [.library(name: "ExtraBin", targets: ["ExtraBin"])],
    targets: [
        .target(name: "Core"),
        extraBin,
    ]
)
"#;
    let parsed = try_parse_declarative_package_swift(pure_var_manifest, td.path())
        .expect("pure let binaryTarget variable should resolve cleanly");
    let tnames: Vec<&str> = parsed["targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(tnames, vec!["Core", "ExtraBin"]);

    // Declarative parser extracts `platforms: [.iOS(.v13), .macOS(.v10_15), .tvOS("16.4")]`.
    let plats_manifest = r#"// swift-tools-version:5.9
import PackageDescription
let package = Package(
    name: "PlatPkg",
    platforms: [.iOS(.v13), .macOS(.v10_15), .tvOS("16.4")],
    targets: [.target(name: "PlatPkg")]
)
"#;
    let plats_dump = try_parse_declarative_package_swift(plats_manifest, td.path())
        .expect("declarative platforms should parse");
    let plats = plats_dump["platforms"].as_array().unwrap();
    assert_eq!(plats.len(), 3);
    assert_eq!(plats[0]["platformName"], "ios");
    assert_eq!(plats[0]["version"], "13.0");
    assert_eq!(plats[1]["platformName"], "macos");
    assert_eq!(plats[1]["version"], "10.15");
    assert_eq!(plats[2]["platformName"], "tvos");
    assert_eq!(plats[2]["version"], "16.4");
    assert_eq!(plats_dump["targets"][0]["packageAccess"], true);

    let pre59_manifest = r#"// swift-tools-version: 5.8
import PackageDescription
let package = Package(
    name: "OldPkg",
    targets: [.target(name: "OldPkg")]
)
"#;
    let pre59_dump = try_parse_declarative_package_swift(pre59_manifest, td.path())
        .expect("5.8 manifest should parse");
    assert_eq!(pre59_dump["targets"][0]["packageAccess"], false);

    // `.docc` tutorial Swift files inside a target dir must be skipped like SwiftPM does.
    let pkg_dir = td.path().join("DoccPkg");
    fs::create_dir_all(pkg_dir.join("Sources/MyMod/Documentation.docc/Resources")).unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"DoccPkg\", products: [.library(name: \"MyMod\", targets: [\"MyMod\"])], targets: [.target(name: \"MyMod\")])\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/MyMod/Lib.swift"),
        "public let x = 1\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/MyMod/Documentation.docc/Resources/Sample.step1.swift"),
        "import NonExistentDocModule\n",
    )
    .unwrap();
    let g = load_full_spm_graph(
        Path::new("/usr/bin/swift"),
        Path::new("/Applications/Xcode.app/Contents/Developer"),
        "6.4",
        &td.path().join("cas"),
        None,
        td.path(),
        &[pkg_dir],
        &[],
        &[],
        &[],
        ApplePlatform::IosSimulator,
        true,
        false,
    )
    .unwrap();
    let tgt = g.targets.get("doccpkg::MyMod").unwrap();
    assert_eq!(tgt.sources.len(), 1);
    assert!(tgt.sources[0].path.ends_with("Lib.swift"));
}

#[test]
fn verify_pbx_spm_products_firebase_v12_helper_functions_exclude_ocmock_test_dep() {
    let td = tempfile::tempdir().unwrap();
    let sp = td.path().join("SourcePackages");
    let firebase_dir = sp.join("checkouts/firebase-ios-sdk");
    let gutilities_dir = sp.join("checkouts/GoogleUtilities");
    fs::create_dir_all(&firebase_dir).unwrap();
    fs::create_dir_all(&gutilities_dir).unwrap();

    // Minimal GoogleUtilities dependency that FirebaseCore actually uses.
    fs::write(
        gutilities_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "GoogleUtilities",
    products: [.library(name: "GULAppDelegateSwizzler", targets: ["GULAppDelegateSwizzler"])],
    targets: [.target(name: "GULAppDelegateSwizzler")]
)
"#,
    )
    .unwrap();

    // Mirrors firebase-ios-sdk v12: `products: packageProducts()`, `targets: packageTargets()`
    // with `var targets: [Target] = [...]`, `.append(...)`, `#if` directives, and `.testTarget`
    // referencing `ocmock` (which is NOT checked out anywhere).
    fs::write(
        firebase_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
import Foundation

let package = Package(
    name: "Firebase",
    products: packageProducts(),
    dependencies: packageDependencies(),
    targets: packageTargets()
)

func packageDependencies() -> [Package.Dependency] {
    return [
        .package(url: "https://github.com/google/GoogleUtilities.git", from: "8.0.0"),
        .package(url: "https://github.com/erikdoe/ocmock.git", revision: "2c0bfd373289"),
    ]
}

func packageProducts() -> [Product] {
    return [
        .library(name: "FirebaseCore", targets: ["FirebaseCore"]),
        .library(name: "FirebaseAnalytics", targets: ["FirebaseAnalytics"]),
    ]
}

func extraMessagingTargets() -> [Target] {
    [
        .target(name: "FirebaseMessaging", dependencies: ["FirebaseCore"]),
    ]
}

func packageTargets() -> [Target] {
    var targets: [Target] = [
        #if !os(Linux)
        .target(
            name: "FirebaseCore",
            dependencies: [
                "FirebaseCoreInternal",
                .product(name: "GULAppDelegateSwizzler", package: "GoogleUtilities"),
            ]
        ),
        #endif
        .target(name: "FirebaseCoreInternal"),
        .testTarget(
            name: "FirebaseCoreUnit",
            dependencies: [
                "FirebaseCore",
                .product(name: "OCMock", package: "ocmock"),
            ]
        ),
    ]
    targets.append(.target(name: "FirebaseAnalytics", dependencies: ["FirebaseCore"]))
    targets.append(contentsOf: extraMessagingTargets())
    targets += [
        .testTarget(
            name: "FirebaseMessagingTests",
            dependencies: [
                "FirebaseMessaging",
                .product(name: "OCMock", package: "ocmock"),
            ]
        ),
    ]
    return targets
}
"#,
    )
    .unwrap();

    let graph = super::resolve::parse_manifest_graph_structural(
        &fs::read_to_string(firebase_dir.join("Package.swift")).unwrap(),
        &firebase_dir,
    );
    assert_eq!(
        graph.products.get("FirebaseCore"),
        Some(&vec!["FirebaseCore".to_string()])
    );
    assert_eq!(
        graph.products.get("FirebaseAnalytics"),
        Some(&vec!["FirebaseAnalytics".to_string()])
    );
    assert!(graph.targets.contains_key("FirebaseCore"));
    assert!(graph.targets.contains_key("FirebaseCoreInternal"));
    assert!(graph.targets.contains_key("FirebaseAnalytics"));
    assert!(graph.targets.contains_key("FirebaseMessaging"));
    assert!(graph.targets.contains_key("FirebaseCoreUnit"));
    assert!(graph.targets.contains_key("FirebaseMessagingTests"));

    let proj = crate::pbxproj_build::PbxProject {
        pbxproj_path: td.path().join("HomeApp.xcodeproj/project.pbxproj"),
        source_root: td.path().to_path_buf(),
        targets: vec![crate::pbxproj_build::ResolvedPbxTarget {
            id: "APP".into(),
            name: "HomeApp".into(),
            product_name: "HomeApp".into(),
            module_name: "HomeApp".into(),
            product_type: "com.apple.product-type.application".into(),
            bundle_id: "io.xcloom.homeapp".into(),
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            deployment_target: "16.0".into(),
            explicit_deployment_target: None,
            infoplist_file: None,
            info_plist_properties: plist::Dictionary::new(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header: None,
            modulemap_file: None,
            sources: Vec::new(),
            header_search_dirs: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: Vec::new(),
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            shell_script_phases: Vec::new(),
            xcframeworks: Vec::new(),
            system_frameworks: Vec::new(),
            weak_system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: vec![crate::pbxproj_build::PbxSwiftPackageProductDep {
                product_name: "FirebaseAnalytics".into(),
                package_dir: None,
                remote_url: Some("https://github.com/firebase/firebase-ios-sdk.git".into()),
                package_identity: Some("firebase-ios-sdk".into()),
            }],
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            build_settings: BTreeMap::new(),
            settings_diagnostics: Vec::new(),
        }],
        local_spm_packages: Vec::new(),
        remote_spm_packages: vec![crate::pbxproj_build::PbxRemoteSwiftPackageRef {
            id: "REM_FB".into(),
            repository_url: "https://github.com/firebase/firebase-ios-sdk.git".into(),
            identity: "firebase-ios-sdk".into(),
        }],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: Vec::new(),
        test_target_ids: Default::default(),
    };
    let targets_ref: Vec<&crate::pbxproj_build::ResolvedPbxTarget> = proj.targets.iter().collect();

    // `ocmock` is NOT checked out anywhere, yet `FirebaseAnalytics` -> `FirebaseCore` ->
    // `GoogleUtilities` resolves cleanly without pulling in `.testTarget`-only `ocmock`!
    assert_eq!(
        verify_pbx_spm_products_for_platform(
            &proj,
            &targets_ref,
            &[sp],
            true,
            PbxSpmVerifyOptions::default(),
        ),
        SpmProductCheckOutcome::Ok,
        "firebase-ios-sdk v12 helper-function manifest must NOT require test-only ocmock"
    );
}

#[test]
fn untrusted_manifest_graph_never_invokes_swift_dump_package() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("UntrustedPkg");
    let marker = td.path().join("SHOULD_NOT_EXIST");
    let cas = td.path().join("cas");
    fs::create_dir_all(pkg.join("Sources/Lib")).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        format!(
            "// swift-tools-version: 6.0\nimport PackageDescription\nimport Foundation\nfunc sideEffect() -> String {{ try? \"rce\".write(toFile: {:?}, atomically: true, encoding: .utf8); return \"Lib\" }}\nlet package = Package(\n    name: sideEffect(),\n    products: [.library(name: \"Lib\", targets: [\"Lib\"])],\n    targets: [.target(name: \"Lib\")]\n)\n",
            marker.display().to_string()
        ),
    )
    .unwrap();

    // Direct authoritative dump helper refuses when `allow_untrusted_plugins == false`.
    assert!(super::dump_package::try_dump_package_authoritative_cached(
        &pkg,
        "6.0",
        Some(&cas),
        false
    )
    .is_none());
    assert!(!marker.exists());

    // `load_manifest_graph_for_swift_version(..., false)` parses structurally without spawning swift.
    let g = super::resolve::load_manifest_graph_for_swift_version(&pkg, "6.0", false)
        .expect("structural fallback must succeed without executing Package.swift");
    assert!(g.products.contains_key("Lib"));
    assert!(
        !marker.exists(),
        "untrusted load_manifest_graph_for_swift_version must NEVER run swift package dump-package"
    );
}

#[test]
fn declarative_parser_hardened_wire_format_vars_interpolation_and_fail_closed() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let sibling = root.join("SiblingRepo");
    let pkg_dir = root.join("MyPkg");
    fs::create_dir_all(&sibling).unwrap();
    fs::create_dir_all(&pkg_dir).unwrap();

    // Exercises every real OSS divergence fixed against `swift package dump-package`:
    // - `let` bindings + `\(ident)` interpolation in `url:` and `unsafeFlags`
    // - `.package(name: ..., path: "..")` / `url:` identity vs `nameForTargetDependencyResolutionOnly`
    // - C/C++ `.define(name, to:)` wire encoding `NAME=VAL` / `NAME=` / `NAME` (nil)
    // - `CLanguageStandard` / `CXXLanguageStandard` exact raw values (`iso9899:1999`, `gnu++20`)
    // - canonical settings order `c`, `cxx`, `swift`, `linker`
    // - `binaryTarget` / `systemLibrary` `packageAccess == false`
    // - string platform versions (`"15"`) preserved verbatim vs `.v15` -> `"15.0"`
    // - resource path trailing `/` normalization and `localization: .default` / `.base`
    // - product `type` (`automatic`, `static`, `dynamic`, `executable`)
    // - UTF-8 strings + keywords (`for`, `switch`) inside string literals
    let manifest = r#"// swift-tools-version: 6.0
import PackageDescription

let ver = "1.2.3"
let binUrl = "https://example.invalid/\(ver)/Blob.xcframework.zip"
let rustDir = "../../target/release/"

let package = Package(
    name: "Helpers for Café",
    defaultLocalization: "en",
    platforms: [.iOS("15"), .macOS(.v14)],
    products: [
        .library(name: "AutoLib", targets: ["Core"]),
        .library(name: "DynLib", type: .dynamic, targets: ["Core"]),
        .library(name: "StatLib", type: .static, targets: ["Core"]),
        .executable(name: "Cli", targets: ["Cli"]),
    ],
    dependencies: [
        .package(name: "OldAlias", path: "../SiblingRepo"),
        .package(name: "UrlAlias", url: "https://example.invalid/org/RealRepo.git", from: "1.0.0"),
    ],
    targets: [
        .target(
            name: "Core",
            exclude: ["Notes for switch.md"],
            resources: [
                .process("queries/templates/", localization: .default),
                .process("BaseRes", localization: .base),
                .copy("raw/"),
            ],
            swiftSettings: [.define("SW")],
            cSettings: [
                .define("C_ONLY"),
                .define("C_VAL", to: "2"),
                .define("C_EMPTY", to: ""),
                .define("C_NIL", to: nil),
            ],
            cxxSettings: [.define("CXX_VAL", to: "1")],
            linkerSettings: [.unsafeFlags(["-L\(rustDir)"], .when(configuration: .release))]
        ),
        .executableTarget(name: "Cli", dependencies: ["Core"]),
        .binaryTarget(name: "Blob", url: binUrl, checksum: "deadbeef"),
        .systemLibrary(name: "SysZ", pkgConfig: "z"),
    ],
    cLanguageStandard: .iso9899_1999,
    cxxLanguageStandard: .gnucxx20
)
"#;
    let parsed = try_parse_declarative_package_swift(manifest, &pkg_dir)
        .expect("hardened declarative manifest must parse cleanly");
    assert_eq!(parsed["name"].as_str(), Some("Helpers for Café"));
    assert_eq!(parsed["cLanguageStandard"].as_str(), Some("iso9899:1999"));
    assert_eq!(parsed["cxxLanguageStandard"].as_str(), Some("gnu++20"));
    assert_eq!(parsed["platforms"][0]["version"].as_str(), Some("15"));
    assert_eq!(parsed["platforms"][1]["version"].as_str(), Some("14.0"));
    assert_eq!(parsed["products"][0]["type"]["library"][0], "automatic");
    assert_eq!(parsed["products"][1]["type"]["library"][0], "dynamic");
    assert_eq!(parsed["products"][2]["type"]["library"][0], "static");
    assert!(parsed["products"][3]["type"].get("executable").is_some());

    // Local and remote identities come from resolved path / URL, NOT deprecated `name:`.
    assert_eq!(
        parsed["dependencies"][0]["fileSystem"][0]["identity"].as_str(),
        Some("siblingrepo")
    );
    assert_eq!(
        parsed["dependencies"][0]["fileSystem"][0]["nameForTargetDependencyResolutionOnly"]
            .as_str(),
        Some("OldAlias")
    );
    assert_eq!(
        parsed["dependencies"][1]["sourceControl"][0]["identity"].as_str(),
        Some("realrepo")
    );

    let tgts = parsed["targets"].as_array().unwrap();
    // Resources normalized and localization preserved.
    let res = tgts[0]["resources"].as_array().unwrap();
    assert_eq!(res[0]["path"].as_str(), Some("queries/templates"));
    assert_eq!(
        res[0]["rule"]["process"]["localization"].as_str(),
        Some("default")
    );
    assert_eq!(
        res[1]["rule"]["process"]["localization"].as_str(),
        Some("base")
    );
    assert_eq!(res[2]["path"].as_str(), Some("raw"));

    // Settings in canonical `c -> cxx -> swift -> linker` order with `NAME=VAL` define schema.
    let settings = tgts[0]["settings"].as_array().unwrap();
    assert_eq!(settings[0]["tool"], "c");
    assert_eq!(settings[0]["kind"]["define"]["_0"], "C_ONLY");
    assert_eq!(settings[1]["kind"]["define"]["_0"], "C_VAL=2");
    assert_eq!(settings[2]["kind"]["define"]["_0"], "C_EMPTY=");
    assert_eq!(settings[3]["kind"]["define"]["_0"], "C_NIL");
    assert_eq!(settings[4]["tool"], "cxx");
    assert_eq!(settings[4]["kind"]["define"]["_0"], "CXX_VAL=1");
    assert_eq!(settings[5]["tool"], "swift");
    assert_eq!(settings[6]["tool"], "linker");
    assert_eq!(
        settings[6]["kind"]["unsafeFlags"]["_0"][0].as_str(),
        Some("-L../../target/release/")
    );

    // Binary & system targets have packageAccess = false and resolved interpolated URL.
    assert_eq!(tgts[0]["packageAccess"], true);
    assert_eq!(tgts[2]["packageAccess"], false);
    assert_eq!(
        tgts[2]["url"].as_str(),
        Some("https://example.invalid/1.2.3/Blob.xcframework.zip")
    );
    assert_eq!(tgts[3]["packageAccess"], false);

    // Fail closed on unresolvable interpolation, unresolvable named string arg, moduleAliases,
    // unknown language standards, and multiline/raw string literals (NEVER silently drop!).
    for must_decline in [
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "A", targets: [.target(name: "A", swiftSettings: [.unsafeFlags(["-L\(unknownVar)"])])])"#,
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "A", targets: [.binaryTarget(name: "B", url: computeUrl(), checksum: "00")])"#,
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "A", targets: [.target(name: "A", dependencies: [.product(name: "X", package: "Y", moduleAliases: ["X": "Z"])])])"#,
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "A", targets: [.target(name: "A")], cxxLanguageStandard: .futureCxx99)"#,
        "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"\"\"\nMulti\n\"\"\", targets: [.target(name: \"A\")])\n",
    ] {
        assert!(
            try_parse_declarative_package_swift(must_decline, &pkg_dir).is_none(),
            "must fail closed instead of silently dropping:\n{must_decline}"
        );
    }
}

#[test]
fn declarative_package_swift_handles_utf8_escapes_preamble_and_unterminated_block_comment() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg_dir = tmp.path().join("Utf8Pkg");
    fs::create_dir_all(&pkg_dir).unwrap();

    // 1. Multi-byte UTF-8 and escape sequences in preamble strings must preserve 1:1 byte offsets
    //    without panicking or truncating `let package`.
    let utf8_preamble = "// swift-tools-version: 6.0\nimport PackageDescription\nlet a = \"é\"\nlet b = \"🚀\\n\\t\"\nlet package = Package(name: \"Utf8Pkg\", targets: [.target(name: \"Utf8Pkg\")])\n";
    let parsed = try_parse_declarative_package_swift(utf8_preamble, &pkg_dir)
        .expect("UTF-8 preamble strings must parse cleanly without offset drift");
    assert_eq!(parsed["name"].as_str(), Some("Utf8Pkg"));

    // 2. Backslash followed by multi-byte UTF-8 inside a string must never slice mid-codepoint.
    let utf8_escape = "// swift-tools-version: 6.0\nimport PackageDescription\nlet bad = \"\\中\"\nlet package = Package(name: \"P\", targets: [.target(name: \"P\")])\n";
    let _ = try_parse_declarative_package_swift(utf8_escape, &pkg_dir);

    // 3. Unterminated `/*` block comment ending in multi-byte UTF-8 must never panic.
    let unterminated = "// swift-tools-version: 6.0\n/* é";
    assert!(try_parse_declarative_package_swift(unterminated, &pkg_dir).is_none());

    // 4. Local path dependency detection must catch whitespace before `:`.
    assert!(super::dump_package::manifest_has_local_path_dep(
        r#"let package = Package(name: "A", dependencies: [.package(path : "../Sub")])"#
    ));
    assert!(!super::dump_package::manifest_has_local_path_dep(
        r#"let package = Package(name: "A", dependencies: [.package(url: "https://example.invalid/r", from: "1.0.0")])"#
    ));
}

#[test]
fn parse_declarative_json_to_graph_skips_inactive_trait_and_non_apple_platform_deps() {
    let tmp = tempfile::tempdir().unwrap();
    let dump = serde_json::json!({
        "name": "SQLite.swift",
        "traits": [
            { "name": "SystemSQLite", "enabledTraits": ["TransitiveEnabled"] },
            { "name": "TransitiveEnabled", "enabledTraits": [] },
            { "name": "SQLiteSwiftCSQLite", "enabledTraits": [] },
            { "name": "SQLCipher", "enabledTraits": [] },
            { "name": "default", "enabledTraits": ["SystemSQLite"] }
        ],
        "dependencies": [
            {
                "sourceControl": [{
                    "identity": "csqlite",
                    "location": { "remote": [{ "urlString": "https://github.com/stephencelis/CSQLite" }] }
                }]
            },
            {
                "sourceControl": [{
                    "identity": "linuxonly",
                    "location": { "remote": [{ "urlString": "https://example.invalid/LinuxOnly" }] }
                }]
            },
            {
                "sourceControl": [{
                    "identity": "activepkg",
                    "location": { "remote": [{ "urlString": "https://example.invalid/ActivePkg" }] }
                }]
            }
        ],
        "products": [
            { "name": "SQLite", "targets": ["SQLite"] }
        ],
        "targets": [
            {
                "name": "SQLite",
                "type": "regular",
                "dependencies": [
                    { "product": ["SQLiteSwiftCSQLite", "CSQLite", null, { "platformNames": [], "traits": ["SQLiteSwiftCSQLite"] }] },
                    { "product": ["SQLCipher", "SQLCipher.swift", null, { "platformNames": ["ios", "macos"], "traits": ["SQLCipher"] }] },
                    { "product": ["LinuxHelper", "LinuxOnly", null, { "platformNames": ["linux"], "traits": [] }] },
                    { "product": ["ActiveLib", "ActivePkg", null, { "platformNames": ["ios", "macos"], "traits": ["TransitiveEnabled"] }] }
                ]
            }
        ]
    });
    let g = super::resolve::parse_declarative_json_to_graph(&dump, tmp.path());
    let sqlite = g.targets.get("SQLite").expect("SQLite target");
    assert_eq!(
        sqlite.deps.len(),
        1,
        "only active Apple + default-trait dep should survive, got: {:?}",
        sqlite.deps
    );
}

#[test]
fn declarative_parser_parses_macro_target_with_dependencies() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg_dir = tmp.path().join("MyMacros");
    fs::create_dir_all(&pkg_dir).unwrap();
    let manifest = r#"// swift-tools-version: 5.9
import PackageDescription
import CompilerPluginSupport

let package = Package(
    name: "MyMacros",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "MyMacros", targets: ["MyMacros"]),
    ],
    dependencies: [
        .package(url: "https://example.invalid/swift-syntax.git", from: "509.0.0"),
    ],
    targets: [
        .macro(
            name: "MyMacrosPlugin",
            dependencies: [
                .product(name: "SwiftSyntaxMacros", package: "swift-syntax"),
                .product(name: "SwiftCompilerPlugin", package: "swift-syntax"),
            ]
        ),
        .target(
            name: "MyMacros",
            dependencies: ["MyMacrosPlugin"]
        ),
    ]
)
"#;
    let parsed = try_parse_declarative_package_swift(manifest, &pkg_dir)
        .expect("declarative .macro(...) manifest must parse cleanly");
    let tgts = parsed["targets"].as_array().unwrap();
    assert_eq!(tgts.len(), 2);
    assert_eq!(tgts[0]["name"].as_str(), Some("MyMacrosPlugin"));
    assert_eq!(tgts[0]["type"].as_str(), Some("macro"));
    assert_eq!(tgts[0]["dependencies"].as_array().unwrap().len(), 2);
    assert_eq!(tgts[1]["name"].as_str(), Some("MyMacros"));
    assert_eq!(tgts[1]["type"].as_str(), Some("regular"));
}

#[test]
fn spm_plugin_out_key_tracks_target_sources_target_dir_git_ref_and_sdk() {
    use super::plugins::{compute_spm_plugin_out_key, resolve_git_head_identity};
    use crate::pbxproj_build::SourceLanguage;

    let td = tempfile::tempdir().unwrap();
    let pkg_root = td.path().join("DemoPkg");
    let target_dir = pkg_root.join("Sources/AppCore");
    let ext_dir = pkg_root.join("SharedInputs");
    let plugin_dir = pkg_root.join("Plugins/GenPlugin");
    let git_refs = pkg_root.join(".git/refs/heads");
    let sdk_dir = td.path().join("MacOSX.sdk");
    for d in [&target_dir, &ext_dir, &plugin_dir, &git_refs, &sdk_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(
        pkg_root.join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    fs::write(pkg_root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        git_refs.join("main"),
        "1111111111111111111111111111111111111111\n",
    )
    .unwrap();
    fs::write(
        sdk_dir.join("SDKSettings.json"),
        r#"{"CanonicalName":"macosx15.1","Version":"15.1"}"#,
    )
    .unwrap();

    let src_in_dir = target_dir.join("Main.swift");
    let data_in_dir = target_dir.join("schema.json");
    let ext_src = ext_dir.join("Extra.swift");
    let plugin_src = plugin_dir.join("Plugin.swift");
    fs::write(&src_in_dir, "public let x = 1\n").unwrap();
    fs::write(&data_in_dir, r#"{"v":1}"#).unwrap();
    fs::write(&ext_src, "public let ext = 1\n").unwrap();
    fs::write(&plugin_src, "import PackagePlugin\n").unwrap();

    let make_target =
        |key: &str, name: &str, tdir: &Path, ttype: SpmTargetType, srcs: Vec<PathBuf>| {
            ResolvedSpmTarget {
                key: key.into(),
                package_identity: "demopkg".into(),
                package_name: "DemoPkg".into(),
                package_root: pkg_root.clone(),
                name: name.into(),
                module_name: name.into(),
                target_type: ttype,
                target_dir: tdir.to_path_buf(),
                public_headers_dir: None,
                sources: srcs
                    .into_iter()
                    .map(|p| PbxSourceFile {
                        path: p,
                        language: SourceLanguage::Swift,
                        compiler_flags: Vec::new(),
                    })
                    .collect(),
                resources: Vec::new(),
                copy_resources: Vec::new(),
                core_data_models: Vec::new(),
                core_data_mapping_models: Vec::new(),
                dependency_keys: Vec::new(),
                has_unrepresented_host_deps: false,
                plugin_usages: Vec::new(),
                swift_language_mode: "6".into(),
                deployment_target: None,
                package_access: false,
                swift_flags: Vec::new(),
                c_flags: Vec::new(),
                cxx_flags: Vec::new(),
                c_language_standard: None,
                cxx_language_standard: None,
                linker_frameworks: Vec::new(),
                linker_libraries: Vec::new(),
                binary_xcframework_path: None,
                system_modulemap_path: None,
                header_search_dirs: Vec::new(),
            }
        };

    let tgt = make_target(
        "demopkg::AppCore",
        "AppCore",
        &target_dir,
        SpmTargetType::Regular,
        vec![src_in_dir.clone(), ext_src.clone()],
    );
    let plug = make_target(
        "demopkg::GenPlugin",
        "GenPlugin",
        &plugin_dir,
        SpmTargetType::Plugin,
        vec![plugin_src],
    );
    let graph = FullSpmGraph::default();

    let k0 = compute_spm_plugin_out_key(&tgt, &plug, &graph, "GenPlugin", "6.0", &sdk_dir);

    // 1. Editing non-Swift file under target.target_dir invalidates out_key.
    fs::write(&data_in_dir, r#"{"v":2}"#).unwrap();
    let k1 = compute_spm_plugin_out_key(&tgt, &plug, &graph, "GenPlugin", "6.0", &sdk_dir);
    assert_ne!(
        k0, k1,
        "target_dir file change must invalidate plugin out_key"
    );

    // 2. Editing explicit target.sources file outside target_dir invalidates out_key.
    fs::write(&ext_src, "public let ext = 2\n").unwrap();
    let k2 = compute_spm_plugin_out_key(&tgt, &plug, &graph, "GenPlugin", "6.0", &sdk_dir);
    assert_ne!(
        k1, k2,
        "target.sources change must invalidate plugin out_key"
    );

    // 3. Advancing the commit SHA behind symbolic `.git/HEAD` (`ref: refs/heads/main`) invalidates out_key.
    assert!(
        String::from_utf8_lossy(&resolve_git_head_identity(&pkg_root))
            .contains("1111111111111111111111111111111111111111")
    );
    fs::write(
        git_refs.join("main"),
        "2222222222222222222222222222222222222222\n",
    )
    .unwrap();
    let k3 = compute_spm_plugin_out_key(&tgt, &plug, &graph, "GenPlugin", "6.0", &sdk_dir);
    assert_ne!(
        k2, k3,
        "resolved git HEAD ref SHA change must invalidate plugin out_key"
    );

    // 4. Changing host macOS SDK version invalidates out_key.
    fs::write(
        sdk_dir.join("SDKSettings.json"),
        r#"{"CanonicalName":"macosx15.2","Version":"15.2"}"#,
    )
    .unwrap();
    let k4 = compute_spm_plugin_out_key(&tgt, &plug, &graph, "GenPlugin", "6.0", &sdk_dir);
    assert_ne!(
        k3, k4,
        "host macOS SDK version change must invalidate plugin out_key"
    );
}

#[test]
fn stat_hash_cache_fresh_file_in_session_hit_and_aged_only_persistence() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime};

    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("cas");
    fs::create_dir_all(&cache_dir).unwrap();

    let fresh = td.path().join("Fresh.swift");
    let aged = td.path().join("Aged.swift");
    fs::write(&fresh, "import AppIntents\nstruct FreshIntent {}\n").unwrap();
    fs::write(&aged, "import Foundation\nstruct AgedPlain {}\n").unwrap();
    let old_ts = SystemTime::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&aged)
        .unwrap()
        .set_modified(old_ts)
        .unwrap();

    let sc = StatHashCache::load(&cache_dir);
    let detector_calls = AtomicUsize::new(0);
    let detector = |bytes: &[u8]| {
        detector_calls.fetch_add(1, Ordering::Relaxed);
        std::str::from_utf8(bytes).is_ok_and(|s| s.contains("AppIntents"))
    };

    // 1. A fresh (<2s old) file hits within a session while its stamp matches.
    assert!(sc.file_uses_appintents(&fresh, detector));
    assert_eq!(detector_calls.load(Ordering::Relaxed), 1);
    assert!(sc.file_uses_appintents(&fresh, detector));
    assert_eq!(
        detector_calls.load(Ordering::Relaxed),
        1,
        "repeat lookup on fresh file within the same build session must hit in-memory cache"
    );

    // Observe reads directly. Removing permission also changes ctime and invalidates the stamp.
    let expected_fresh = sc.hash_file(&fresh).unwrap();
    let expected_aged = sc.hash_file(&aged).unwrap();
    assert_eq!(sc.hash_file(&fresh).unwrap(), expected_fresh);
    assert_eq!(sc.read_count(&fresh), 1);
    assert_eq!(sc.read_count(&aged), 1);

    // 2. save_if_dirty() persists ONLY aged entries (never un-aged <2s files).
    sc.save_if_dirty();
    let sc2 = StatHashCache::load(&cache_dir);
    let persisted = sc2.snapshot_paths_under(&[td.path().to_path_buf()]);
    assert!(
        persisted.contains(&aged),
        "aged entry must be persisted to disk: {persisted:?}"
    );
    assert!(
        !persisted.contains(&fresh),
        "fresh (<2s) entry must NOT be persisted to disk: {persisted:?}"
    );

    // 3. The persisted digest is usable without reading bytes, until the file changes.
    assert_eq!(sc2.hash_file(&aged).unwrap(), expected_aged);
    assert_eq!(sc2.read_count(&aged), 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (cache, path, expected) in [(&sc, &fresh, expected_fresh), (&sc2, &aged, expected_aged)]
        {
            let before = cache.read_count(path);
            let mode = fs::metadata(path).unwrap().permissions().mode();
            fs::set_permissions(path, fs::Permissions::from_mode(mode ^ 0o100)).unwrap();
            assert_eq!(cache.hash_file(path).unwrap(), expected);
            assert_eq!(cache.read_count(path), before + 1);
        }
    }
}

#[test]
fn stat_hash_cache_script_output_invalidation_and_header_dir_memo() {
    use std::time::{Duration, SystemTime};

    let td = tempfile::tempdir().unwrap();
    let hdr_dir = td.path().join("include");
    fs::create_dir_all(&hdr_dir).unwrap();
    let out_file = hdr_dir.join("Generated.h");
    fs::write(&out_file, b"#define GEN_VAL 1111\n").unwrap();
    let fixed_mtime = SystemTime::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&out_file)
        .unwrap()
        .set_modified(fixed_mtime)
        .unwrap();

    let sc = StatHashCache::in_memory();
    let (len_a, hash_a) = sc.hash_file(&out_file).unwrap();
    let dir_h_a = sc.hash_dir_headers(&hdr_dir);

    // Second call hits memoized `dir_headers_memo` and `in_session` file cache.
    assert_eq!(sc.hash_dir_headers(&hdr_dir), dir_h_a);

    // Simulate a Run Script mutating `Generated.h` in-place with identical length and preserved mtime.
    fs::write(&out_file, b"#define GEN_VAL 2222\n").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&out_file)
        .unwrap()
        .set_modified(fixed_mtime)
        .unwrap();
    // Explicit Run Script invalidation hook MUST force re-read and clear header-dir memo.
    sc.invalidate_path(&out_file);
    let (len_b, hash_b) = sc.hash_file(&out_file).unwrap();
    assert_eq!(len_a, len_b);
    assert_ne!(
        hash_a, hash_b,
        "invalidate_path must evict stale in-session entry"
    );
    let dir_h_b = sc.hash_dir_headers(&hdr_dir);
    assert_ne!(
        dir_h_a, dir_h_b,
        "invalidate_path must also invalidate memoized hash_dir_headers"
    );

    // Undeclared fresh file mutated after `clear_build_memos()` must also re-hash (demoted in_session).
    let undeclared = td.path().join("Undeclared.swift");
    fs::write(&undeclared, b"let a = 1\n").unwrap();
    let mtime_u = fs::metadata(&undeclared).unwrap().modified().unwrap();
    let (_, hu1) = sc.hash_file(&undeclared).unwrap();
    fs::write(&undeclared, b"let a = 2\n").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&undeclared)
        .unwrap()
        .set_modified(mtime_u)
        .unwrap();
    sc.clear_build_memos();
    let (_, hu2) = sc.hash_file(&undeclared).unwrap();
    assert_ne!(
        hu1, hu2,
        "clear_build_memos must demote in_session entries so fresh same-second mutations re-hash"
    );
}

#[test]
fn stat_hash_cache_16_thread_sharded_contention_correctness() {
    use sha2::{Digest, Sha256};

    let td = tempfile::tempdir().unwrap();
    let hdr_dir = td.path().join("headers");
    fs::create_dir_all(&hdr_dir).unwrap();

    let mut files: Vec<(PathBuf, u64, [u8; 32])> = Vec::new();
    for i in 0..192usize {
        let p = td.path().join(format!("Mod{}/File{i}.swift", i % 12));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        let body = format!("// file {i}\npublic let v{i} = {}\n", i * 17);
        fs::write(&p, body.as_bytes()).unwrap();
        let expected: [u8; 32] = Sha256::digest(body.as_bytes()).into();
        files.push((p, body.len() as u64, expected));
    }
    for i in 0..16usize {
        let hp = hdr_dir.join(format!("H{i}.h"));
        fs::write(&hp, format!("#define H_{i} {i}\n")).unwrap();
    }

    let sc = StatHashCache::in_memory();
    let expected_hdr_dig = sc.hash_dir_headers(&hdr_dir);

    std::thread::scope(|s| {
        for tid in 0..16usize {
            let sc_ref = &sc;
            let files_ref = &files;
            let hdr_ref = &hdr_dir;
            s.spawn(move || {
                for iter in 0..8usize {
                    for (idx, (p, exp_len, exp_sha)) in files_ref.iter().enumerate() {
                        let pick = (idx + tid * 13 + iter * 7) % files_ref.len();
                        let (pp, el, es) = &files_ref[pick];
                        let (got_len, got_sha) = sc_ref.hash_file(pp).unwrap();
                        assert_eq!(got_len, *el);
                        assert_eq!(got_sha, *es);
                        if pick.is_multiple_of(19) {
                            assert!(!sc_ref.file_uses_appintents(pp, |_| false));
                        }
                        let _ = (p, exp_len, exp_sha);
                    }
                    assert_eq!(sc_ref.hash_dir_headers(hdr_ref), expected_hdr_dig);
                }
            });
        }
    });

    let touched = sc.snapshot_touched_entries();
    assert_eq!(
        touched.len(),
        files.len() + 16,
        "all 192 Swift files + 16 headers must be recorded in sharded touched maps"
    );
    assert!(!sc.saw_mid_build_toctou());
}

/// A-2: a dependency whose condition holds for the graph's own platform and configuration but not
/// for a host macOS debug build, or the other way round, or one the graph cannot resolve, marks
/// the target so host macro builds do not take this graph's closure for the host's. A condition
/// that holds or fails on both sides leaves it unmarked.
#[test]
fn graph_marks_targets_missing_a_dependency_the_host_macos_debug_build_keeps() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("HostDeps");
    let names = [
        "Core",
        "MacOnly",
        "DebugOnly",
        "IOSOnly",
        "ReleaseOnly",
        "OnMac",
        "OnDebug",
        "OnIOS",
        "OnRelease",
        "OnMissingProduct",
        "OnMissingName",
        "Plain",
    ];
    for n in names {
        let dir = pkg.join("Sources").join(n);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(format!("{n}.swift")), "public let v = 1\n").unwrap();
    }
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "HostDeps",
    targets: [
        .target(name: "Core"),
        .target(name: "MacOnly"),
        .target(name: "DebugOnly"),
        .target(name: "IOSOnly"),
        .target(name: "ReleaseOnly"),
        .target(name: "OnMac", dependencies: [.target(name: "MacOnly", condition: .when(platforms: [.macOS]))]),
        .target(name: "OnDebug", dependencies: [.target(name: "DebugOnly", condition: .when(configuration: .debug))]),
        .target(name: "OnIOS", dependencies: [.target(name: "IOSOnly", condition: .when(platforms: [.iOS]))]),
        .target(name: "OnRelease", dependencies: [.target(name: "ReleaseOnly", condition: .when(configuration: .release))]),
        .target(name: "OnMissingProduct", dependencies: [.product(name: "Gone", package: "nowhere")]),
        .target(name: "OnMissingName", dependencies: ["NoSuchTargetOrProduct"]),
        .target(name: "Plain", dependencies: ["Core"]),
    ]
)
"#,
    )
    .unwrap();
    let load = |platform, is_debug| {
        load_full_spm_graph(
            Path::new("/usr/bin/swift"),
            Path::new("/Applications/Xcode.app/Contents/Developer"),
            "6.4",
            &td.path().join("cas"),
            None,
            td.path(),
            std::slice::from_ref(&pkg),
            &[],
            &[],
            &[],
            platform,
            is_debug,
            false,
        )
        .unwrap()
    };
    let marked = |g: &FullSpmGraph| -> Vec<&str> {
        names
            .into_iter()
            .filter(|n| g.targets[&format!("hostdeps::{n}")].has_unrepresented_host_deps)
            .collect()
    };

    // Host-only edges are missing here; iOS-only and Release-only edges are here but not on the
    // host, whose `swift build` would not link them.
    let ios_release = load(ApplePlatform::Ios, false);
    assert_eq!(
        marked(&ios_release),
        [
            "OnMac",
            "OnDebug",
            "OnIOS",
            "OnRelease",
            "OnMissingProduct",
            "OnMissingName"
        ]
    );
    assert!(ios_release.targets["hostdeps::OnMac"]
        .dependency_keys
        .is_empty());
    assert_eq!(
        ios_release.targets["hostdeps::OnIOS"].dependency_keys,
        ["hostdeps::IOSOnly"]
    );
    assert_eq!(
        ios_release.targets["hostdeps::OnRelease"].dependency_keys,
        ["hostdeps::ReleaseOnly"]
    );

    // The host's own platform and configuration resolve every edge as the host does; the
    // iOS-only and Release-only edges are inactive on both sides.
    let macos_debug = load(ApplePlatform::MacOs, true);
    assert_eq!(marked(&macos_debug), ["OnMissingProduct", "OnMissingName"]);
    assert_eq!(
        macos_debug.targets["hostdeps::OnMac"].dependency_keys,
        ["hostdeps::MacOnly"]
    );
    assert!(macos_debug.targets["hostdeps::OnIOS"]
        .dependency_keys
        .is_empty());
    assert!(macos_debug.targets["hostdeps::OnRelease"]
        .dependency_keys
        .is_empty());
    // An iOS Debug graph keeps the Debug-only edge the host keeps too.
    let ios_debug = load(ApplePlatform::Ios, true);
    assert_eq!(
        marked(&ios_debug),
        ["OnMac", "OnIOS", "OnMissingProduct", "OnMissingName"]
    );
}

#[test]
fn verify_pbx_spm_products_for_platform_skips_macos_when_condition_and_checks_binary_slices() {
    use crate::pbxproj_build::{PbxProject, PbxSwiftPackageProductDep, ResolvedPbxTarget};
    use crate::spm_graph::{
        verify_pbx_spm_products_for_platform, PbxSpmVerifyOptions, SpmProductCheckOutcome,
    };

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg_dir = repo.join("Packages/UpdaterKit");
    fs::create_dir_all(pkg_dir.join("Sources/UpdaterKit")).unwrap();
    fs::write(
        pkg_dir.join("Sources/UpdaterKit/Lib.swift"),
        "public enum U {}\n",
    )
    .unwrap();

    // Real macOS-only Sparkle.xcframework (matches Sparkle's Info.plist).
    let sparkle_xcf = pkg_dir.join("Artifacts/Sparkle.xcframework");
    let sparkle_fw = sparkle_xcf.join("macos-arm64_x86_64/Sparkle.framework/Versions/B");
    fs::create_dir_all(&sparkle_fw).unwrap();
    fs::write(sparkle_fw.join("Sparkle"), b"stub").unwrap();
    fs::write(
        sparkle_xcf.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundlePackageType</key><string>XFWK</string>
<key>AvailableLibraries</key><array><dict>
  <key>BinaryPath</key><string>Sparkle.framework/Versions/B/Sparkle</string>
  <key>LibraryIdentifier</key><string>macos-arm64_x86_64</string>
  <key>LibraryPath</key><string>Sparkle.framework</string>
  <key>SupportedArchitectures</key><array><string>arm64</string><string>x86_64</string></array>
  <key>SupportedPlatform</key><string>macos</string>
</dict></array>
</dict></plist>"#,
    )
    .unwrap();

    // 1. Declarative manifest with `.when(platforms: [.macOS])`: skipped cleanly on iOS Simulator,
    //    validated cleanly on macOS.
    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "UpdaterKit",
    products: [.library(name: "UpdaterKit", targets: ["UpdaterKit"])],
    targets: [
        .binaryTarget(name: "Sparkle", path: "Artifacts/Sparkle.xcframework"),
        .target(
            name: "UpdaterKit",
            dependencies: [
                .target(name: "Sparkle", condition: .when(platforms: [.macOS]))
            ]
        ),
    ]
)
"#,
    )
    .unwrap();

    let proj = PbxProject {
        source_root: repo.clone(),
        pbxproj_path: repo.join("Demo.xcodeproj/project.pbxproj"),
        local_spm_packages: vec![pkg_dir.clone()],
        remote_spm_packages: Vec::new(),
        targets: vec![ResolvedPbxTarget {
            id: "T1".into(),
            name: "Demo".into(),
            product_name: "Demo".into(),
            module_name: "Demo".into(),
            product_type: "com.apple.product-type.application".into(),
            bundle_id: "io.xcloom.demo".into(),
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: None,
            infoplist_file: None,
            info_plist_properties: Default::default(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header: None,
            modulemap_file: None,
            sources: Vec::new(),
            header_search_dirs: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: Vec::new(),
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            shell_script_phases: Vec::new(),
            xcframeworks: Vec::new(),
            system_frameworks: Vec::new(),
            weak_system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: vec![PbxSwiftPackageProductDep {
                product_name: "UpdaterKit".into(),
                package_dir: Some(pkg_dir.clone()),
                remote_url: None,
                package_identity: None,
            }],
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            build_settings: Default::default(),
            settings_diagnostics: Vec::new(),
        }],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: Vec::new(),
        test_target_ids: Default::default(),
    };
    let targets_ref: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();

    assert_eq!(
        verify_pbx_spm_products_for_platform(
            &proj,
            &targets_ref,
            &[],
            false,
            PbxSpmVerifyOptions {
                platform: Some(ApplePlatform::IosSimulator),
                target_arch: Some("arm64"),
                ..Default::default()
            },
        ),
        SpmProductCheckOutcome::Ok,
        "macOS-only binary target gated by .when(platforms: [.macOS]) must be skipped on ios-simulator"
    );
    assert_eq!(
        verify_pbx_spm_products_for_platform(
            &proj,
            &targets_ref,
            &[],
            false,
            PbxSpmVerifyOptions {
                platform: Some(ApplePlatform::MacOs),
                target_arch: Some("arm64"),
                ..Default::default()
            },
        ),
        SpmProductCheckOutcome::Ok,
        "macOS-only Sparkle.xcframework must validate cleanly on macOS arm64"
    );

    // 2. Unconditional dependency on macOS-only Sparkle.xcframework -> Fallback on iOS Simulator
    //    with explicit `no compatible slice` reason, still Ok on macOS.
    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "UpdaterKit",
    products: [.library(name: "UpdaterKit", targets: ["UpdaterKit"])],
    targets: [
        .binaryTarget(name: "Sparkle", path: "Artifacts/Sparkle.xcframework"),
        .target(name: "UpdaterKit", dependencies: ["Sparkle"]),
    ]
)
"#,
    )
    .unwrap();

    match verify_pbx_spm_products_for_platform(
        &proj,
        &targets_ref,
        &[],
        false,
        PbxSpmVerifyOptions {
            platform: Some(ApplePlatform::IosSimulator),
            target_arch: Some("arm64"),
            ..Default::default()
        },
    ) {
        SpmProductCheckOutcome::Fallback(reason) => {
            assert!(
                reason.contains("no compatible slice") && reason.contains("Sparkle"),
                "expected no-compatible-slice fallback mentioning Sparkle, got: {reason}"
            );
        }
        other => panic!("expected Fallback for unconditional macOS-only xcframework on ios-simulator, got {other:?}"),
    }
    assert_eq!(
        verify_pbx_spm_products_for_platform(
            &proj,
            &targets_ref,
            &[],
            false,
            PbxSpmVerifyOptions {
                platform: Some(ApplePlatform::MacOs),
                target_arch: Some("arm64"),
                ..Default::default()
            },
        ),
        SpmProductCheckOutcome::Ok
    );

    // 3. Structural (non-declarative) manifest fallback with `.when(platforms: [.macOS])`
    //    still skips Sparkle on iOS Simulator under untrusted mode (no dump-package).
    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let extraDeps: [Target.Dependency] = [
    .target(name: "Sparkle", condition: .when(platforms: [.macOS]))
]
let package = Package(
    name: "UpdaterKit",
    products: [.library(name: "UpdaterKit", targets: ["UpdaterKit"])],
    targets: [
        .binaryTarget(name: "Sparkle", path: "Artifacts/Sparkle.xcframework"),
        .target(name: "UpdaterKit", dependencies: extraDeps),
    ]
)
package.targets.append(.testTarget(name: "UnusedTests", dependencies: []))
"#,
    )
    .unwrap();
    assert_eq!(
        verify_pbx_spm_products_for_platform(
            &proj,
            &targets_ref,
            &[],
            false,
            PbxSpmVerifyOptions {
                platform: Some(ApplePlatform::IosSimulator),
                target_arch: Some("arm64"),
                ..Default::default()
            },
        ),
        SpmProductCheckOutcome::Ok,
        "structural fallback parser must honor .when(platforms: [.macOS]) on ios-simulator"
    );

    // 4. Structural fallback parser does not extract Package.traits defaults, so a
    //    `.when(traits: ["Updater"])` dependency MUST fail closed (stay active -> catch
    //    incompatible macOS-only Sparkle.xcframework on iOS Simulator!).
    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 6.1
import PackageDescription
let extraDeps: [Target.Dependency] = [
    .target(name: "Sparkle", condition: .when(traits: ["Updater"]))
]
let package = Package(
    name: "UpdaterKit",
    products: [.library(name: "UpdaterKit", targets: ["UpdaterKit"])],
    targets: [
        .binaryTarget(name: "Sparkle", path: "Artifacts/Sparkle.xcframework"),
        .target(name: "UpdaterKit", dependencies: extraDeps),
    ]
)
package.targets.append(.testTarget(name: "UnusedTests", dependencies: []))
"#,
    )
    .unwrap();
    match verify_pbx_spm_products_for_platform(
        &proj,
        &targets_ref,
        &[],
        false,
        PbxSpmVerifyOptions {
            platform: Some(ApplePlatform::IosSimulator),
            target_arch: Some("arm64"),
            ..Default::default()
        },
    ) {
        SpmProductCheckOutcome::Fallback(reason) => {
            assert!(
                reason.contains("no compatible slice") && reason.contains("Sparkle"),
                "structural .when(traits:) must fail closed and catch missing slice: {reason}"
            );
        }
        other => panic!(
            "expected Fallback when structural parser encounters trait-gated incompatible xcframework, got {other:?}"
        ),
    }

    // 5. Structural `.when(platforms: [.macOS], traits: ["Updater"])` is still excluded on iOS
    //    Simulator because `platformNames` excludes iOS regardless of unknown trait defaults.
    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 6.1
import PackageDescription
let extraDeps: [Target.Dependency] = [
    .target(name: "Sparkle", condition: .when(platforms: [.macOS], traits: ["Updater"]))
]
let package = Package(
    name: "UpdaterKit",
    products: [.library(name: "UpdaterKit", targets: ["UpdaterKit"])],
    targets: [
        .binaryTarget(name: "Sparkle", path: "Artifacts/Sparkle.xcframework"),
        .target(name: "UpdaterKit", dependencies: extraDeps),
    ]
)
package.targets.append(.testTarget(name: "UnusedTests", dependencies: []))
"#,
    )
    .unwrap();
    assert_eq!(
        verify_pbx_spm_products_for_platform(
            &proj,
            &targets_ref,
            &[],
            false,
            PbxSpmVerifyOptions {
                platform: Some(ApplePlatform::IosSimulator),
                target_arch: Some("arm64"),
                ..Default::default()
            },
        ),
        SpmProductCheckOutcome::Ok,
        "structural .when(platforms: [.macOS], traits:) must still be excluded on ios-simulator by platform"
    );
}

#[test]
fn spm_target_path_dot_excludes_root_manifests_keeps_nested_and_honors_explicit_sources() {
    use super::sources::{
        collect_spm_target_files, is_package_root_manifest_file, SpmTargetFilesOut,
        SpmTargetFilesRequest,
    };
    use crate::pbxproj_build::parse_local_spm_package_manifest;

    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("BackyardData");
    fs::create_dir_all(pkg.join("Sub")).unwrap();
    fs::create_dir_all(pkg.join("Ignored")).unwrap();
    fs::create_dir_all(pkg.join("Assets.xcassets")).unwrap();

    // Root manifests use `import PackageDescription` — compiling them as iOS app sources fails.
    let manifest = r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "BackyardData",
    products: [.library(name: "BackyardData", targets: ["BackyardData"])],
    targets: [
        .target(
            name: "BackyardData",
            path: ".",
            exclude: ["Ignored"]
        ),
    ]
)
"#;
    fs::write(pkg.join("Package.swift"), manifest).unwrap();
    fs::write(pkg.join("Package@swift-5.9.swift"), manifest).unwrap();
    fs::write(pkg.join("Model.swift"), "public struct Bird {}\n").unwrap();
    fs::write(pkg.join("Sub/Package.swift"), "public struct Box {}\n").unwrap();
    fs::write(
        pkg.join("Sub/Package@swift-5.9.swift"),
        "public let nestedVersioned = 1\n",
    )
    .unwrap();
    fs::write(pkg.join("Ignored/Skip.swift"), "let skip = 1\n").unwrap();
    fs::write(
        pkg.join("Assets.xcassets/Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // 1. Direct root-manifest predicate checks (root, `.` segment, `Package@*.swift`, case-sensitive, nested).
    assert!(is_package_root_manifest_file(
        &pkg.join("Package.swift"),
        &pkg
    ));
    assert!(is_package_root_manifest_file(
        &pkg.join("./Package@swift-5.9.swift"),
        &pkg
    ));
    assert!(is_package_root_manifest_file(
        &pkg.join("Package@6.0.swift"),
        &pkg
    ));
    assert!(!is_package_root_manifest_file(
        &pkg.join("PACKAGE.SWIFT"),
        &pkg
    ));
    assert!(!is_package_root_manifest_file(
        &pkg.join("Sub/Package.swift"),
        &pkg
    ));
    assert!(!is_package_root_manifest_file(
        &pkg.join("Sub/Package@swift-5.9.swift"),
        &pkg
    ));
    assert!(!is_package_root_manifest_file(
        &pkg.join("Model.swift"),
        &pkg
    ));

    // 2. Canonical local-manifest parser (`pbxproj_build/spm_manifest.rs` -> `sources::collect_spm_target_files`).
    let parsed = parse_local_spm_package_manifest(&pkg, td.path(), None).unwrap();
    let t = parsed
        .targets
        .iter()
        .find(|t| t.name == "BackyardData")
        .expect("BackyardData target");
    let rel_sources: Vec<String> = t
        .sources
        .iter()
        .map(|s| {
            s.path
                .strip_prefix(&pkg)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert_eq!(
        rel_sources,
        vec![
            "Model.swift",
            "Sub/Package.swift",
            "Sub/Package@swift-5.9.swift",
        ],
        "path: \".\" must exclude root Package.swift / Package@swift-*.swift and exclude:, while keeping nested files"
    );
    assert!(
        t.resources
            .iter()
            .any(|r| matches!(r, crate::pbxproj_build::PbxResourceItem::XcAssets(p) if p.ends_with("Assets.xcassets"))),
        "path: \".\" must still discover implicit Assets.xcassets"
    );

    // 3. `load_full_spm_graph` untrusted/confined path reuses the exact same canonical collector.
    let graph = load_full_spm_graph(
        Path::new("/usr/bin/false"),
        Path::new("/tmp"),
        "6.0",
        &td.path().join("cache"),
        None,
        td.path(),
        std::slice::from_ref(&pkg),
        &[],
        &[(None, "BackyardData".to_string())],
        &[],
        ApplePlatform::IosSimulator,
        true,
        false,
    )
    .unwrap();
    let gt = graph
        .targets
        .values()
        .find(|gt| gt.name == "BackyardData")
        .expect("BackyardData target in FullSpmGraph");
    let canon_pkg = fs::canonicalize(&pkg).unwrap();
    let graph_rels: Vec<String> = gt
        .sources
        .iter()
        .map(|s| {
            let cp = fs::canonicalize(&s.path).unwrap_or_else(|_| s.path.clone());
            cp.strip_prefix(&canon_pkg)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert_eq!(graph_rels, rel_sources);

    // 4. Explicit `sources:` naming root `Package.swift` or `"."` still excludes root manifests
    //    (matching SwiftPM's `TargetSourcesBuilder`) while keeping valid explicit files and dirs.
    let mut exp_sources = Vec::new();
    let mut exp_resources = Vec::new();
    let mut exp_cd = Vec::new();
    let mut exp_cdm = Vec::new();
    let mut exp_hdrs = BTreeSet::new();
    collect_spm_target_files(
        &SpmTargetFilesRequest {
            package_root: &pkg,
            confine_root: td.path(),
            target_dir: &pkg,
            target_name: "BackyardData",
            exclude_paths: &[pkg.join("Ignored")],
            explicit_sources: &[
                "Package.swift".to_string(),
                "Package@swift-5.9.swift".to_string(),
                "Model.swift".to_string(),
                "Sub".to_string(),
            ],
            explicit_resources: &[],
            collect_implicit_resources: false,
        },
        &mut SpmTargetFilesOut {
            sources: &mut exp_sources,
            resources: &mut exp_resources,
            core_data_models: &mut exp_cd,
            core_data_mapping_models: &mut exp_cdm,
            header_dirs: &mut exp_hdrs,
            linux_issues: None,
        },
    )
    .unwrap();
    let exp_rels: Vec<String> = exp_sources
        .iter()
        .map(|s| {
            s.path
                .strip_prefix(&pkg)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert_eq!(
        exp_rels,
        vec![
            "Model.swift",
            "Sub/Package.swift",
            "Sub/Package@swift-5.9.swift",
        ],
        "explicit sources: must never include root manifests while keeping nested files"
    );
}

#[cfg(unix)]
#[test]
fn spm_sources_breaks_symlink_cycles_and_blocks_two_hop_escapes_and_pkg_root_escapes() {
    use super::sources::{
        collect_processed_spm_resources, collect_spm_target_files, SpmTargetFilesOut,
        SpmTargetFilesRequest,
    };
    use crate::pbxproj_build::parse_local_spm_package_manifest;
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let outside_secret = outside.join("Secret.swift");
    fs::write(&outside_secret, "public let leaked = 1\n").unwrap();

    // 1. Confined symlink cycle (`Sub/loop -> ..`) in both sources and `.process(...)` resources
    //    must terminate cleanly without stack overflow.
    let cyc_pkg = repo.join("CyclePkg");
    fs::create_dir_all(cyc_pkg.join("Sources/CyclePkg/Sub")).unwrap();
    fs::create_dir_all(cyc_pkg.join("Sources/CyclePkg/Res/Nested")).unwrap();
    fs::write(
        cyc_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "CyclePkg",
    products: [.library(name: "CyclePkg", targets: ["CyclePkg"])],
    targets: [
        .target(
            name: "CyclePkg",
            resources: [.process("Res")]
        )
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        cyc_pkg.join("Sources/CyclePkg/Sub/A.swift"),
        "public let a = 1\n",
    )
    .unwrap();
    fs::write(cyc_pkg.join("Sources/CyclePkg/Res/Nested/data.json"), "{}").unwrap();
    symlink("..", cyc_pkg.join("Sources/CyclePkg/Sub/loop")).unwrap();
    symlink("..", cyc_pkg.join("Sources/CyclePkg/Res/Nested/loop")).unwrap();

    let parsed_cyc = parse_local_spm_package_manifest(&cyc_pkg, &repo, None)
        .expect("confined symlink cycle must terminate cleanly");
    let cyc_t = parsed_cyc
        .targets
        .iter()
        .find(|t| t.name == "CyclePkg")
        .unwrap();
    assert_eq!(cyc_t.sources.len(), 1);
    assert!(cyc_t.sources[0].path.ends_with("Sub/A.swift"));

    // 2. Two-hop escaping symlink (`pkg/Sources/Foo/link -> ../../Other` where
    //    `Other/secret.swift -> /outside/Secret.swift`) MUST fail closed!
    let esc_pkg = repo.join("TwoHopPkg");
    fs::create_dir_all(esc_pkg.join("Sources/Foo")).unwrap();
    fs::create_dir_all(esc_pkg.join("Other")).unwrap();
    symlink(&outside_secret, esc_pkg.join("Other/secret.swift")).unwrap();
    symlink("../../Other", esc_pkg.join("Sources/Foo/link")).unwrap();

    let mut srcs = Vec::new();
    let mut res = Vec::new();
    let mut cd = Vec::new();
    let mut cdm = Vec::new();
    let mut hdrs = BTreeSet::new();
    let err = collect_spm_target_files(
        &SpmTargetFilesRequest {
            package_root: &esc_pkg,
            confine_root: &esc_pkg,
            target_dir: &esc_pkg.join("Sources/Foo"),
            target_name: "Foo",
            exclude_paths: &[],
            explicit_sources: &[],
            explicit_resources: &[],
            collect_implicit_resources: true,
        },
        &mut SpmTargetFilesOut {
            sources: &mut srcs,
            resources: &mut res,
            core_data_models: &mut cd,
            core_data_mapping_models: &mut cdm,
            header_dirs: &mut hdrs,
            linux_issues: None,
        },
    )
    .expect_err("two-hop symlink escaping package root must fail closed");
    assert!(
        err.to_string().contains("resolves outside package root"),
        "unexpected error: {err}"
    );

    // Same two-hop escape via `.process(...)` resource directory must fail closed too.
    let res_err = collect_processed_spm_resources(
        &esc_pkg.join("Sources/Foo/link"),
        &esc_pkg,
        &[],
        &mut res,
        &mut cd,
        &mut cdm,
        None,
    )
    .expect_err("two-hop resource symlink escape must fail closed");
    assert!(
        res_err
            .to_string()
            .contains("resolves outside package root"),
        "unexpected resource error: {res_err}"
    );

    // `.process("Resources")` must honor SwiftPM `exclude:` paths (both nested directories
    // like Stripe3DS2's `Resources/CertificateFiles` and individual files inside `.lproj`).
    let ex_pkg = repo.join("ExcludedResPkg");
    let res_dir = ex_pkg.join("Sources/Lib/Resources");
    fs::create_dir_all(res_dir.join("CertificateFiles")).unwrap();
    fs::create_dir_all(res_dir.join("en.lproj")).unwrap();
    fs::write(res_dir.join("Keep.txt"), "ok").unwrap();
    fs::write(res_dir.join("CertificateFiles/root.der"), b"\x30\x82").unwrap();
    fs::write(
        res_dir.join("en.lproj/Localizable.strings"),
        "\"a\" = \"b\";",
    )
    .unwrap();
    fs::write(res_dir.join("en.lproj/Skip.strings"), "\"x\" = \"y\";").unwrap();
    let excludes = vec![
        res_dir.join("CertificateFiles"),
        res_dir.join("en.lproj/Skip.strings"),
    ];
    let mut kept_res = Vec::new();
    let mut kept_cd = Vec::new();
    let mut kept_cdm = Vec::new();
    collect_processed_spm_resources(
        &res_dir,
        &ex_pkg,
        &excludes,
        &mut kept_res,
        &mut kept_cd,
        &mut kept_cdm,
        None,
    )
    .unwrap();
    assert!(
        kept_res.contains(&crate::pbxproj_build::PbxResourceItem::BundleFile(
            res_dir.join("Keep.txt")
        )),
        "non-excluded resource must be collected: {kept_res:?}"
    );
    assert!(
        kept_res.contains(&crate::pbxproj_build::PbxResourceItem::LocalizedFile {
            lang: "en".into(),
            path: res_dir.join("en.lproj/Localizable.strings"),
        }),
        "non-excluded localized resource must be collected: {kept_res:?}"
    );
    assert!(
        !kept_res.iter().any(|item| match item {
            crate::pbxproj_build::PbxResourceItem::BundleFile(p)
            | crate::pbxproj_build::PbxResourceItem::LocalizedFile { path: p, .. } => {
                p.ends_with("root.der") || p.ends_with("Skip.strings")
            }
            _ => false,
        }),
        "excluded paths under `.process(...)` must be skipped: {kept_res:?}"
    );

    // 3. Confinement root parity: `parse_local_spm_package_manifest` confines `sources:` and
    //    `resources:` to `pkg_dir` (matching `load_full_spm_graph`), not `source_root`.
    let sibling = repo.join("SiblingOutsidePkg");
    fs::create_dir_all(&sibling).unwrap();
    fs::write(sibling.join("Leak.swift"), "public let x = 1\n").unwrap();
    let confined_pkg = repo.join("ConfinedPkg");
    fs::create_dir_all(confined_pkg.join("Sources/ConfinedPkg")).unwrap();
    fs::write(
        confined_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "ConfinedPkg",
    products: [.library(name: "ConfinedPkg", targets: ["ConfinedPkg"])],
    targets: [
        .target(
            name: "ConfinedPkg",
            sources: ["../../../SiblingOutsidePkg/Leak.swift"]
        )
    ]
)
"#,
    )
    .unwrap();
    assert!(
        parse_local_spm_package_manifest(&confined_pkg, &repo, None).is_err(),
        "sources escaping package root into sibling repo dir must fail closed"
    );
}

#[test]
fn spm_manifest_process_resources_reports_linux_unsupported_inputs_and_respects_excludes() {
    use crate::pbxproj_build::parse_local_spm_package_manifest;

    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("ResPkg");
    fs::create_dir_all(pkg.join("Sources/ResPkg/Resources/Scene.scnassets")).unwrap();
    fs::create_dir_all(pkg.join("Sources/ResPkg/Excluded")).unwrap();
    fs::create_dir_all(pkg.join("Sources/ResPkg/Copied")).unwrap();

    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "ResPkg",
    products: [.library(name: "ResPkg", targets: ["ResPkg"])],
    targets: [
        .target(
            name: "ResPkg",
            exclude: ["Excluded"],
            resources: [
                .process("Resources"),
                .copy("Copied"),
            ]
        )
    ]
)
"#,
    )
    .unwrap();
    fs::write(pkg.join("Sources/ResPkg/Code.swift"), "public let v = 1\n").unwrap();
    fs::write(
        pkg.join("Sources/ResPkg/Resources/Main.storyboard"),
        "<document/>",
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/ResPkg/Resources/Shader.metal"),
        "kernel void f() {}",
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/ResPkg/Resources/Scene.scnassets/scene.scn"),
        "scn",
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/ResPkg/Excluded/Ignored.storyboard"),
        "<document/>",
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/ResPkg/Copied/Raw.storyboard"),
        "<document/>",
    )
    .unwrap();

    let parsed = parse_local_spm_package_manifest(&pkg, td.path(), None).unwrap();
    let t = parsed
        .targets
        .iter()
        .find(|t| t.name == "ResPkg")
        .expect("ResPkg target");
    let issue_pairs: Vec<(&str, &str)> = t
        .unsupported_inputs
        .iter()
        .map(|u| (u.category.as_str(), u.item.as_str()))
        .collect();
    assert!(
        issue_pairs
            .iter()
            .any(|(cat, item)| *cat == "interface-builder" && item.ends_with("Main.storyboard")),
        "expected interface-builder issue for .process(Resources)/Main.storyboard; got {issue_pairs:?}"
    );
    assert!(
        issue_pairs
            .iter()
            .any(|(cat, item)| *cat == "metal" && item.ends_with("Shader.metal")),
        "expected metal issue for .process(Resources)/Shader.metal; got {issue_pairs:?}"
    );
    assert!(
        issue_pairs
            .iter()
            .any(|(cat, item)| *cat == "compiled-resource" && item.ends_with("Scene.scnassets")),
        "expected compiled-resource issue for .process(Resources)/Scene.scnassets; got {issue_pairs:?}"
    );
    assert!(
        !issue_pairs
            .iter()
            .any(|(_, item)| item.contains("Ignored.storyboard")),
        "excluded directory must suppress unsupported_inputs; got {issue_pairs:?}"
    );
    assert!(
        !issue_pairs
            .iter()
            .any(|(_, item)| item.contains("Raw.storyboard")),
        ".copy(...) must not report compiler unsupported_inputs; got {issue_pairs:?}"
    );
    assert!(
        t.resources.iter().any(|r| matches!(
            r,
            crate::pbxproj_build::PbxResourceItem::BundleFile(p) if p.ends_with("Copied")
        )),
        "expected .copy(\"Copied\") resource entry; got {:?}",
        t.resources
    );
}

#[test]
fn explicit_sources_still_discovers_sibling_implicit_resources_and_honors_excludes_and_linux_issues(
) {
    use crate::pbxproj_build::parse_local_spm_package_manifest;

    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("ExplicitSourcesResPkg");
    fs::create_dir_all(pkg.join("Lib/Src")).unwrap();
    fs::create_dir_all(pkg.join("Lib/OtherSrc")).unwrap();
    fs::create_dir_all(pkg.join("Lib/UI")).unwrap();
    fs::create_dir_all(pkg.join("Lib/en.lproj")).unwrap();
    fs::create_dir_all(pkg.join("Lib/Colors.xcassets")).unwrap();
    fs::create_dir_all(pkg.join("Lib/Model.xcdatamodeld")).unwrap();
    fs::create_dir_all(pkg.join("Lib/Excluded")).unwrap();
    fs::create_dir_all(pkg.join("Lib/Copied")).unwrap();

    fs::write(pkg.join("Lib/Src/A.swift"), "public struct A {}\n").unwrap();
    fs::write(
        pkg.join("Lib/OtherSrc/Unselected.swift"),
        "public struct Unselected {}\n",
    )
    .unwrap();
    fs::write(pkg.join("Lib/UI/Card.xib"), "<document/>").unwrap();
    fs::write(pkg.join("Lib/en.lproj/Main.storyboard"), "<document/>").unwrap();
    fs::write(pkg.join("Lib/Localizable.xcstrings"), "{}").unwrap();
    fs::write(pkg.join("Lib/Colors.xcassets/Contents.json"), "{}").unwrap();
    fs::write(pkg.join("Lib/Excluded/Ignored.xib"), "<document/>").unwrap();
    fs::write(pkg.join("Lib/Copied/Raw.xib"), "<document/>").unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "ExplicitSourcesResPkg",
    defaultLocalization: "en",
    platforms: [.iOS(.v17)],
    products: [.library(name: "ExplicitSourcesResPkg", targets: ["ExplicitSourcesResPkg"])],
    targets: [
        .target(
            name: "ExplicitSourcesResPkg",
            path: "Lib",
            exclude: ["Excluded"],
            sources: ["Src/A.swift"],
            resources: [.copy("Copied")]
        )
    ]
)
"#,
    )
    .unwrap();

    let parsed = parse_local_spm_package_manifest(&pkg, td.path(), None).unwrap();
    let t = parsed
        .targets
        .iter()
        .find(|t| t.name == "ExplicitSourcesResPkg")
        .expect("target");

    // 1. Only explicit `Src/A.swift` is collected as a compiled source; sibling `OtherSrc/Unselected.swift`
    //    and root `Package.swift` are NOT collected as sources.
    let src_names: Vec<String> = t
        .sources
        .iter()
        .map(|s| s.path.file_name().unwrap().to_string_lossy().to_string())
        .collect();
    assert_eq!(src_names, vec!["A.swift".to_string()]);

    // 2. Sibling implicit resources outside `sources:` ARE discovered: `.xib`, `.lproj/.storyboard`,
    //    `.xcstrings`, `.xcassets`, `.xcdatamodeld`, while `exclude:` is ignored and `.copy(...)` stays raw.
    assert!(
        t.resources.iter().any(|r| matches!(
            r,
            crate::pbxproj_build::PbxResourceItem::BundleFile(p) if p.ends_with("Card.xib")
        )),
        "expected sibling implicit Card.xib under explicit sources:; got {:?}",
        t.resources
    );
    assert!(
        t.resources.iter().any(|r| matches!(
            r,
            crate::pbxproj_build::PbxResourceItem::LocalizedFile { lang, path }
                if lang == "en" && path.ends_with("Main.storyboard")
        )),
        "expected sibling implicit en.lproj/Main.storyboard under explicit sources:; got {:?}",
        t.resources
    );
    assert!(
        t.resources.iter().any(|r| matches!(
            r,
            crate::pbxproj_build::PbxResourceItem::XcStrings(p) if p.ends_with("Localizable.xcstrings")
        )),
        "expected sibling implicit Localizable.xcstrings under explicit sources:; got {:?}",
        t.resources
    );
    assert!(
        t.resources.iter().any(|r| matches!(
            r,
            crate::pbxproj_build::PbxResourceItem::XcAssets(p) if p.ends_with("Colors.xcassets")
        )),
        "expected sibling implicit Colors.xcassets under explicit sources:; got {:?}",
        t.resources
    );
    let mut direct_srcs = Vec::new();
    let mut direct_res = Vec::new();
    let mut direct_cd = Vec::new();
    let mut direct_cdm = Vec::new();
    let mut direct_hdrs = BTreeSet::new();
    super::sources::collect_spm_target_files(
        &super::sources::SpmTargetFilesRequest {
            package_root: &pkg,
            confine_root: &pkg,
            target_dir: &pkg.join("Lib"),
            target_name: "ExplicitSourcesResPkg",
            exclude_paths: &[pkg.join("Lib/Excluded")],
            explicit_sources: &["Src/A.swift".to_string()],
            explicit_resources: &[pkg.join("Lib/Copied")],
            collect_implicit_resources: true,
        },
        &mut super::sources::SpmTargetFilesOut {
            sources: &mut direct_srcs,
            resources: &mut direct_res,
            core_data_models: &mut direct_cd,
            core_data_mapping_models: &mut direct_cdm,
            header_dirs: &mut direct_hdrs,
            linux_issues: None,
        },
    )
    .unwrap();
    assert!(
        direct_cd.iter().any(|p| p.ends_with("Model.xcdatamodeld")),
        "expected sibling implicit Model.xcdatamodeld under explicit sources:; got {direct_cd:?}"
    );
    assert!(
        !t.resources.iter().any(|r| match r {
            crate::pbxproj_build::PbxResourceItem::BundleFile(p)
            | crate::pbxproj_build::PbxResourceItem::LocalizedFile { path: p, .. }
            | crate::pbxproj_build::PbxResourceItem::XcAssets(p)
            | crate::pbxproj_build::PbxResourceItem::XcStrings(p) => p.ends_with("Ignored.xib"),
        }),
        "excluded Ignored.xib must never be collected"
    );

    // 3. Linux cross-compile still fails closed on implicit `.xib`/`.storyboard` under explicit `sources:`.
    let issue_pairs: Vec<(&str, &str)> = t
        .unsupported_inputs
        .iter()
        .map(|u| (u.category.as_str(), u.item.as_str()))
        .collect();
    assert!(
        issue_pairs
            .iter()
            .any(|(cat, item)| *cat == "interface-builder" && item.ends_with("Card.xib")),
        "expected Linux interface-builder issue for sibling Card.xib; got {issue_pairs:?}"
    );
    assert!(
        issue_pairs
            .iter()
            .any(|(cat, item)| *cat == "interface-builder" && item.ends_with("Main.storyboard")),
        "expected Linux interface-builder issue for sibling Main.storyboard; got {issue_pairs:?}"
    );
    assert!(
        !issue_pairs
            .iter()
            .any(|(_, item)| item.contains("Ignored.xib") || item.contains("Raw.xib")),
        "excluded and .copy() .xib files must not report Linux compiler issues; got {issue_pairs:?}"
    );
}

#[test]
fn spm_pre_5_3_tools_version_skips_implicit_resource_discovery_matching_swiftpm() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("LegacyCoder");
    fs::create_dir_all(pkg.join("Lib")).unwrap();
    fs::create_dir_all(pkg.join("Example/AppA/Base.lproj")).unwrap();
    fs::create_dir_all(pkg.join("Example/AppB/Base.lproj")).unwrap();
    fs::write(pkg.join("Lib/coder.c"), "int coder(void) { return 1; }\n").unwrap();
    fs::write(
        pkg.join("Example/AppA/Base.lproj/Main.storyboard"),
        "<document/>",
    )
    .unwrap();
    fs::write(
        pkg.join("Example/AppB/Base.lproj/Main.storyboard"),
        "<document/>",
    )
    .unwrap();

    // SwiftPM SE-0271 introduced package resources in tools-version 5.3.
    // A tools-version 5.0 package with `path: ".", sources: ["Lib"]` (like SDWebImageWebPCoder)
    // must NOT discover implicit Example/ storyboards.
    let manifest_50 = r#"// swift-tools-version:5.0
import PackageDescription
let package = Package(
    name: "LegacyCoder",
    products: [.library(name: "LegacyCoder", targets: ["LegacyCoder"])],
    targets: [
        .target(name: "LegacyCoder", path: ".", sources: ["Lib"])
    ]
)
"#;
    fs::write(pkg.join("Package.swift"), manifest_50).unwrap();
    let dump_50 =
        super::declarative::try_parse_declarative_package_swift(manifest_50, &pkg).unwrap();
    assert!(!super::sources::spm_dump_supports_resources(&dump_50));
    let parsed_50 =
        crate::pbxproj_build::parse_local_spm_package_manifest(&pkg, td.path(), None).unwrap();
    let t50 = parsed_50
        .targets
        .iter()
        .find(|t| t.name == "LegacyCoder")
        .unwrap();
    assert!(
        t50.resources.is_empty(),
        "swift-tools-version:5.0 must not collect implicit resources: {:?}",
        t50.resources
    );

    // Control: bumping to tools-version 5.3 enables SE-0271 implicit resource discovery.
    let manifest_53 = manifest_50.replace("5.0", "5.3");
    fs::write(pkg.join("Package.swift"), &manifest_53).unwrap();
    let dump_53 =
        super::declarative::try_parse_declarative_package_swift(&manifest_53, &pkg).unwrap();
    assert!(super::sources::spm_dump_supports_resources(&dump_53));
    let parsed_53 =
        crate::pbxproj_build::parse_local_spm_package_manifest(&pkg, td.path(), None).unwrap();
    let t53 = parsed_53
        .targets
        .iter()
        .find(|t| t.name == "LegacyCoder")
        .unwrap();
    assert_eq!(
        t53.resources.len(),
        2,
        "swift-tools-version:5.3 control must discover the two Example storyboards: {:?}",
        t53.resources
    );

    // Unified tools-version parsing matrix: patch versions, multi-digit minors, prereleases,
    // official SwiftPM `;` trailer comments, UTF-8 BOM, missing headers, and malformed minors.
    for (ver, expected) in [
        ("5.3.0", true),
        ("5.10", true),
        ("6.0", true),
        ("5.3-beta", true),
        ("5.2", false),
        ("5.2-alpha", false),
        ("4.2", false),
        ("5.abc", true),
        ("bogus", true),
        ("", true),
    ] {
        assert_eq!(
            super::sources::spm_tools_version_supports_resources(ver),
            expected,
            "spm_tools_version_supports_resources({ver:?})"
        );
    }

    for (header, expected_ver, expected_supports) in [
        (
            "// swift-tools-version: 5.9; The swift-tools-version declares the minimum version of Swift required.\nimport PackageDescription\n",
            Some("5.9"),
            true,
        ),
        (
            "\u{FEFF}// swift-tools-version:5.0\nimport PackageDescription\n",
            Some("5.0"),
            false,
        ),
        (
            "// swift-tools-version: 5.3-beta; prerelease trailer\nimport PackageDescription\n",
            Some("5.3-beta"),
            true,
        ),
        (
            "// swift-tools-version: 5.2; legacy trailer\nimport PackageDescription\n",
            Some("5.2"),
            false,
        ),
        (
            "// swift-tools-version: 5.abc\nimport PackageDescription\n",
            Some("5.abc"),
            true,
        ),
        ("import PackageDescription\n", None, true),
    ] {
        assert_eq!(
            super::sources::extract_swift_tools_version(header).as_deref(),
            expected_ver,
            "extract_swift_tools_version({header:?})"
        );
        assert_eq!(
            super::sources::spm_manifest_raw_supports_resources(header),
            expected_supports,
            "spm_manifest_raw_supports_resources({header:?})"
        );
    }

    // Missing or malformed `toolsVersion` in dump JSON fails safe (`true`).
    assert!(super::sources::spm_dump_supports_resources(
        &serde_json::json!({})
    ));
    assert!(super::sources::spm_dump_supports_resources(
        &serde_json::json!({"toolsVersion": {"_version": "5.abc"}})
    ));
    assert!(!super::sources::spm_dump_supports_resources(
        &serde_json::json!({"toolsVersion": {"_version": "5.2.0"}})
    ));
    assert!(super::sources::spm_dump_supports_resources(
        &serde_json::json!({"toolsVersion": {"_version": "5.3-beta"}})
    ));
}

#[test]
fn plugin_artifactbundle_binary_target_passes_while_linked_missing_xcframework_fails_closed() {
    use crate::pbxproj_build::{
        PbxProject, PbxRemoteSwiftPackageRef, PbxSwiftPackageProductDep, ResolvedPbxTarget,
    };
    use crate::spm_graph::{
        verify_pbx_spm_products_for_platform, PbxSpmVerifyOptions, SpmProductCheckOutcome,
    };

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let sp_dir = td.path().join("SourcePackages");
    let chk_runner = sp_dir.join("checkouts/MyRunner");
    let chk_lint = sp_dir.join("checkouts/SwiftLintPlugins");
    let ab_dir =
        sp_dir.join("artifacts/swiftlintplugins/SwiftLintBinary/SwiftLintBinary.artifactbundle");
    fs::create_dir_all(chk_runner.join("Sources/MyRunner")).unwrap();
    fs::create_dir_all(chk_lint.join("Plugins/SwiftLintBuildToolPlugin")).unwrap();
    fs::create_dir_all(ab_dir.join("macos")).unwrap();
    fs::write(ab_dir.join("macos/swiftlint"), b"#!/bin/sh\nexit 0\n").unwrap();
    fs::write(
        ab_dir.join("info.json"),
        r#"{
            "schemaVersion": "1.0",
            "artifacts": {
                "swiftlint": {
                    "version": "0.63.3",
                    "type": "executable",
                    "variants": [
                        { "path": "macos/swiftlint", "supportedTriples": ["arm64-apple-macosx", "x86_64-apple-macosx"] }
                    ]
                }
            }
        }"#,
    )
    .unwrap();
    fs::write(
        chk_lint.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SwiftLintPlugins",
    products: [
        .plugin(name: "SwiftLintBuildToolPlugin", targets: ["SwiftLintBuildToolPlugin"]),
    ],
    targets: [
        .plugin(
            name: "SwiftLintBuildToolPlugin",
            capability: .buildTool(),
            dependencies: [.target(name: "SwiftLintBinary")]
        ),
        .binaryTarget(
            name: "SwiftLintBinary",
            url: "https://example.com/SwiftLintBinary.artifactbundle.zip",
            checksum: "deadbeef"
        ),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        chk_runner.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "MyRunner",
    products: [.library(name: "MyRunner", targets: ["MyRunner"])],
    dependencies: [
        .package(url: "https://github.com/SimplyDanny/SwiftLintPlugins", from: "0.59.1"),
    ],
    targets: [
        .target(
            name: "MyRunner",
            dependencies: [],
            plugins: [.plugin(name: "SwiftLintBuildToolPlugin", package: "SwiftLintPlugins")]
        ),
    ]
)
"#,
    )
    .unwrap();

    let make_proj = |prod_name: &str, pkg_id: &str| PbxProject {
        source_root: repo.clone(),
        pbxproj_path: repo.join("Demo.xcodeproj/project.pbxproj"),
        local_spm_packages: Vec::new(),
        remote_spm_packages: vec![PbxRemoteSwiftPackageRef {
            id: "R1".into(),
            repository_url: format!("https://github.com/example/{pkg_id}"),
            identity: pkg_id.to_string(),
        }],
        targets: vec![ResolvedPbxTarget {
            id: "T1".into(),
            name: "Demo".into(),
            product_name: "Demo".into(),
            module_name: "Demo".into(),
            product_type: "com.apple.product-type.application".into(),
            bundle_id: "com.example.demo".into(),
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: None,
            infoplist_file: None,
            info_plist_properties: Default::default(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header: None,
            modulemap_file: None,
            sources: Vec::new(),
            header_search_dirs: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: Vec::new(),
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            shell_script_phases: Vec::new(),
            xcframeworks: Vec::new(),
            system_frameworks: Vec::new(),
            weak_system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: vec![PbxSwiftPackageProductDep {
                product_name: prod_name.into(),
                package_dir: None,
                remote_url: Some(format!("https://github.com/example/{pkg_id}")),
                package_identity: Some(pkg_id.into()),
            }],
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            build_settings: Default::default(),
            settings_diagnostics: Vec::new(),
        }],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: Vec::new(),
        test_target_ids: Default::default(),
    };

    // 1. Plugin-only `.artifactbundle` binary target with valid host macOS executable passes!
    let proj_ok = make_proj("MyRunner", "myrunner");
    let trefs_ok: Vec<&ResolvedPbxTarget> = proj_ok.targets.iter().collect();
    assert_eq!(
        verify_pbx_spm_products_for_platform(
            &proj_ok,
            &trefs_ok,
            std::slice::from_ref(&sp_dir),
            true,
            PbxSpmVerifyOptions {
                platform: Some(ApplePlatform::IosSimulator),
                ..Default::default()
            },
        ),
        SpmProductCheckOutcome::Ok,
        "SE-0305 plugin .artifactbundle binary target must not be rejected as a missing .xcframework"
    );

    // 2. A linked binary target (non-plugin) that lacks an `.xcframework` STILL fails closed!
    let chk_linked = sp_dir.join("checkouts/LinkedBinPkg");
    fs::create_dir_all(chk_linked.join("Sources/Wrapper")).unwrap();
    fs::write(
        chk_linked.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "LinkedBinPkg",
    products: [.library(name: "Wrapper", targets: ["Wrapper"])],
    targets: [
        .target(name: "Wrapper", dependencies: ["MissingXcf"]),
        .binaryTarget(
            name: "MissingXcf",
            url: "https://example.com/MissingXcf.xcframework.zip",
            checksum: "123456"
        ),
    ]
)
"#,
    )
    .unwrap();
    let proj_linked = make_proj("Wrapper", "linkedbinpkg");
    let trefs_linked: Vec<&ResolvedPbxTarget> = proj_linked.targets.iter().collect();
    match verify_pbx_spm_products_for_platform(
        &proj_linked,
        &trefs_linked,
        std::slice::from_ref(&sp_dir),
        true,
        PbxSpmVerifyOptions {
            platform: Some(ApplePlatform::IosSimulator),
            ..Default::default()
        },
    ) {
        SpmProductCheckOutcome::Fallback(msg) => {
            assert!(
                msg.contains("MissingXcf") && msg.contains(".xcframework"),
                "expected linked missing .xcframework fallback, got: {msg}"
            );
        }
        other => {
            panic!("linked binary target without .xcframework must fail closed, got {other:?}")
        }
    }

    // 3. SE-0305 `parse_artifactbundle_host_tools` rejects path traversal outside the bundle.
    let bad_ab = td.path().join("Bad.artifactbundle");
    fs::create_dir_all(&bad_ab).unwrap();
    fs::write(td.path().join("outside_exe"), b"#!/bin/sh\n").unwrap();
    fs::write(
        bad_ab.join("info.json"),
        r#"{"schemaVersion":"1.0","artifacts":{"evil":{"type":"executable","variants":[{"path":"../outside_exe","supportedTriples":["arm64-apple-macosx","x86_64-apple-macosx"]}]}}}"#,
    )
    .unwrap();
    assert!(
        super::plugins::parse_artifactbundle_host_tools(&bad_ab).is_err(),
        "artifactbundle path traversal outside bundle root must fail closed"
    );
}

#[test]
fn resolve_default_spm_target_dir_supports_all_predefined_source_directories() {
    use crate::pbxproj_build::parse_local_spm_package_manifest;

    let td = tempfile::tempdir().unwrap();

    // 1. Single-target flat `Source/` layout (e.g., SwiftyJSON).
    let flat_source = td.path().join("FlatSourcePkg");
    fs::create_dir_all(flat_source.join("Source")).unwrap();
    fs::write(
        flat_source.join("Source/Swifty.swift"),
        "public struct Swifty {}\n",
    )
    .unwrap();
    fs::write(
        flat_source.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "FlatSourcePkg",
    products: [.library(name: "FlatSourcePkg", targets: ["FlatSourcePkg"])],
    targets: [.target(name: "FlatSourcePkg")]
)
"#,
    )
    .unwrap();
    assert_eq!(
        super::sources::resolve_default_spm_target_dir(
            &flat_source,
            "FlatSourcePkg",
            false,
            false,
            true
        ),
        flat_source.join("Source")
    );
    let parsed = parse_local_spm_package_manifest(&flat_source, td.path(), None).unwrap();
    let target = parsed
        .targets
        .iter()
        .find(|t| t.name == "FlatSourcePkg")
        .expect("FlatSourcePkg target");
    assert_eq!(
        target.sources.len(),
        1,
        "flat Source/ Swift file must be discovered by parse_local_spm_package_manifest"
    );
    assert!(target.sources[0].path.ends_with("Source/Swifty.swift"));

    // 2. Named target under `Source/<Target>`, `src/<Target>`, and `srcs/<Target>`.
    for dir_name in ["Source", "src", "srcs"] {
        let pkg = td.path().join(format!("Pkg_{dir_name}"));
        fs::create_dir_all(pkg.join(dir_name).join("MyLib")).unwrap();
        assert_eq!(
            super::sources::resolve_default_spm_target_dir(&pkg, "MyLib", false, false, false),
            pkg.join(dir_name).join("MyLib"),
            "predefined directory {dir_name}/<Target> must resolve"
        );
    }

    // 3. Flat `src/` only applies when the package has a single non-test target.
    let multi_src = td.path().join("MultiSrcPkg");
    fs::create_dir_all(multi_src.join("src")).unwrap();
    assert_eq!(
        super::sources::resolve_default_spm_target_dir(&multi_src, "Alpha", false, false, true),
        multi_src.join("src")
    );
    assert_eq!(
        super::sources::resolve_default_spm_target_dir(&multi_src, "Alpha", false, false, false),
        multi_src.join("Sources/Alpha"),
        "multi-target package must not collapse into flat src/"
    );
}

#[test]
fn legacy_name_for_target_dependency_resolution_only_maps_to_url_checkout_identity() {
    use crate::pbxproj_build::{PbxProject, PbxSwiftPackageProductDep, ResolvedPbxTarget};

    let td = tempfile::tempdir().unwrap();
    let sp_dir = td.path().join("SourcePackages");
    let chk = sp_dir.join("checkouts");

    // Host package uses SwiftPM 5.2-style `.package(name: "LegacyAliasSDK", url: ".../actual_repo_sdk.git", ...)`
    // which emits `nameForTargetDependencyResolutionOnly` in `swift package dump-package`.
    let host_pkg = td.path().join("HostPkg");
    fs::create_dir_all(host_pkg.join("Sources/HostLib")).unwrap();
    fs::write(
        host_pkg.join("Sources/HostLib/Host.swift"),
        "import ActualSDK\npublic let v = actualVal\n",
    )
    .unwrap();
    fs::write(
        host_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.5
import PackageDescription
let package = Package(
    name: "HostPkg",
    products: [.library(name: "HostLib", targets: ["HostLib"])],
    dependencies: [
        .package(name: "LegacyAliasSDK", url: "https://github.com/example/actual_repo_sdk.git", from: "1.0.0"),
    ],
    targets: [
        .target(
            name: "HostLib",
            dependencies: [.product(name: "ActualSDK", package: "LegacyAliasSDK")]
        )
    ]
)
"#,
    )
    .unwrap();

    // Checkout directory on disk is named after the URL repo slug (`actual_repo_sdk`), NOT `LegacyAliasSDK`.
    let dep_pkg = chk.join("actual_repo_sdk");
    fs::create_dir_all(dep_pkg.join("Sources/ActualSDK")).unwrap();
    fs::write(
        dep_pkg.join("Sources/ActualSDK/Actual.swift"),
        "public let actualVal = 42\n",
    )
    .unwrap();
    fs::write(
        dep_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.5
import PackageDescription
let package = Package(
    name: "ActualRepoSDK",
    products: [.library(name: "ActualSDK", targets: ["ActualSDK"])],
    targets: [.target(name: "ActualSDK")]
)
"#,
    )
    .unwrap();

    let proj = PbxProject {
        source_root: td.path().to_path_buf(),
        pbxproj_path: td.path().join("App.xcodeproj/project.pbxproj"),
        local_spm_packages: vec![host_pkg.clone()],
        remote_spm_packages: Vec::new(),
        targets: vec![ResolvedPbxTarget {
            id: "APP".into(),
            name: "App".into(),
            product_name: "App".into(),
            module_name: "App".into(),
            bundle_id: "io.xcloom.app".into(),
            product_type: "com.apple.product-type.application".into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: None,
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            infoplist_file: None,
            info_plist_properties: Default::default(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            prefix_header: None,
            modulemap_file: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            header_search_dirs: Vec::new(),
            sources: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: Vec::new(),
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            shell_script_phases: Vec::new(),
            xcframeworks: Vec::new(),
            system_frameworks: Vec::new(),
            weak_system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: vec![PbxSwiftPackageProductDep {
                product_name: "HostLib".into(),
                package_dir: Some(host_pkg.clone()),
                remote_url: None,
                package_identity: Some("hostpkg".into()),
            }],
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            build_settings: Default::default(),
            settings_diagnostics: Vec::new(),
        }],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: Vec::new(),
        test_target_ids: Default::default(),
    };

    let trefs: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    assert_eq!(
        verify_pbx_spm_products_for_platform(
            &proj,
            &trefs,
            std::slice::from_ref(&sp_dir),
            true,
            PbxSpmVerifyOptions {
                platform: Some(ApplePlatform::IosSimulator),
                ..Default::default()
            },
        ),
        SpmProductCheckOutcome::Ok,
        "legacy nameForTargetDependencyResolutionOnly alias must resolve to URL checkout identity"
    );

    if Path::new("/usr/bin/swift").is_file()
        && Path::new("/Applications/Xcode.app/Contents/Developer").is_dir()
    {
        let cache = td.path().join("cache");
        let graph = load_full_spm_graph(
            Path::new("/usr/bin/swift"),
            Path::new("/Applications/Xcode.app/Contents/Developer"),
            "6.4",
            &cache,
            None,
            td.path(),
            &[host_pkg],
            &[],
            &[],
            std::slice::from_ref(&sp_dir),
            ApplePlatform::IosSimulator,
            true,
            false,
        )
        .expect("load_full_spm_graph must resolve legacy nameForTargetDependencyResolutionOnly");
        let host_target = graph
            .targets
            .get("hostpkg::HostLib")
            .expect("HostLib target in graph");
        assert!(
            host_target
                .dependency_keys
                .iter()
                .any(|k| k == "actual_repo_sdk::ActualSDK"),
            "HostLib must depend on actual_repo_sdk::ActualSDK, got {:?}",
            host_target.dependency_keys
        );
    }
}

#[cfg(unix)]
#[test]
fn artifactbundle_walker_and_parser_reject_symlinks_loops_and_unconfined_roots() {
    let td = tempfile::tempdir().unwrap();
    let outside = td.path().join("outside");
    let outside_sp = outside.join("SourcePackages");
    let outside_ab = outside_sp.join("artifacts/evil/Evil.artifactbundle");
    fs::create_dir_all(&outside_ab).unwrap();
    fs::write(outside_ab.join("tool"), b"#!/bin/sh\n").unwrap();
    fs::write(
        outside_ab.join("info.json"),
        r#"{"schemaVersion":"1.0","artifacts":{"evil":{"type":"executable","variants":[{"path":"tool","supportedTriples":["arm64-apple-macosx","x86_64-apple-macosx"]}]}}}"#,
    )
    .unwrap();

    // 1. Top-level repo-local symlink `source_root/SourcePackages -> outside` must be ignored!
    let repo_link_root = td.path().join("repo_link");
    fs::create_dir_all(&repo_link_root).unwrap();
    std::os::unix::fs::symlink(&outside_sp, repo_link_root.join("SourcePackages")).unwrap();
    let discovered_from_link =
        super::plugins::discover_preseeded_artifact_bundles(&[], &repo_link_root);
    assert!(
        discovered_from_link.is_empty(),
        "top-level symlinked source_root/SourcePackages must not be traversed: {discovered_from_link:?}"
    );

    // 2. Symlink loop and symlinked .artifactbundle inside real artifacts/ must be skipped cleanly.
    let repo = td.path().join("repo_real");
    let art_pkg = repo.join("SourcePackages/artifacts/mypkg");
    fs::create_dir_all(&art_pkg).unwrap();
    std::os::unix::fs::symlink(&art_pkg, art_pkg.join("loop_dir")).unwrap();
    std::os::unix::fs::symlink(&outside_ab, art_pkg.join("Escaping.artifactbundle")).unwrap();
    // Nested .artifactbundle inside an .xcframework must also be skipped (opaque bundle boundary).
    let nested_in_xcf = art_pkg.join("Real.xcframework/Hidden.artifactbundle");
    fs::create_dir_all(&nested_in_xcf).unwrap();
    let discovered = super::plugins::discover_preseeded_artifact_bundles(&[], &repo);
    assert!(
        discovered.is_empty(),
        "symlink loop, symlinked artifactbundle, and artifactbundle inside .xcframework must be skipped: {discovered:?}"
    );

    // 3. Symlinked info.json inside an .artifactbundle must fail closed!
    let bad_info_ab = td.path().join("BadInfo.artifactbundle");
    fs::create_dir_all(&bad_info_ab).unwrap();
    let ext_info = outside.join("ext_info.json");
    fs::write(
        &ext_info,
        r#"{"schemaVersion":"1.0","artifacts":{"tool":{"type":"executable","variants":[{"path":"tool","supportedTriples":["arm64-apple-macosx","x86_64-apple-macosx"]}]}}}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink(&ext_info, bad_info_ab.join("info.json")).unwrap();
    assert!(
        super::plugins::parse_artifactbundle_host_tools(&bad_info_ab).is_err(),
        "symlinked info.json inside artifactbundle must fail closed"
    );

    // 4. Symlinked .artifactbundle dir itself passed directly to parser must fail closed!
    let sym_ab = td.path().join("SymBundle.artifactbundle");
    std::os::unix::fs::symlink(&outside_ab, &sym_ab).unwrap();
    assert!(
        super::plugins::parse_artifactbundle_host_tools(&sym_ab).is_err(),
        "symlinked artifactbundle directory must fail closed"
    );
}

#[test]
fn spm_public_headers_path_empty_string_resolves_to_target_dir() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("CLibPkg");
    let target_dir = pkg.join("Sources/VYPlayIndicator");
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(
        target_dir.join("VYPlayIndicator.h"),
        "int vy_play_indicator(void);\n",
    )
    .unwrap();
    fs::write(
        target_dir.join("VYPlayIndicator.c"),
        "#include \"VYPlayIndicator.h\"\nint vy_play_indicator(void) { return 1; }\n",
    )
    .unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "CLibPkg",
    products: [.library(name: "VYPlayIndicator", targets: ["VYPlayIndicator"])],
    targets: [
        .target(
            name: "VYPlayIndicator",
            publicHeadersPath: ""
        )
    ]
)
"#,
    )
    .unwrap();

    let graph = load_full_spm_graph(
        Path::new("/usr/bin/false"),
        Path::new("/tmp"),
        "6.0",
        &td.path().join("cache"),
        None,
        td.path(),
        std::slice::from_ref(&pkg),
        &[],
        &[],
        &[],
        ApplePlatform::IosSimulator,
        true,
        false,
    )
    .expect("load_full_spm_graph must handle publicHeadersPath: \"\"");
    let target = graph
        .targets
        .get("clibpkg::VYPlayIndicator")
        .expect("VYPlayIndicator target");
    assert_eq!(
        target
            .public_headers_dir
            .as_deref()
            .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())),
        Some(fs::canonicalize(&target_dir).unwrap()),
        "publicHeadersPath: \"\" must resolve to target_dir itself, not target_dir/include"
    );
}

#[test]
fn spm_implicit_metal_discovery_docc_skip_and_dynamic_product_metadata() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("AudioDynPkg");
    let shader_dir = pkg.join("Sources/ShaderUI/Shaders");
    let excl_dir = pkg.join("Sources/ShaderUI/Ignored");
    let docc_dir = pkg.join("Sources/DocOnly/DocOnly.docc");
    fs::create_dir_all(&shader_dir).unwrap();
    fs::create_dir_all(&excl_dir).unwrap();
    fs::create_dir_all(&docc_dir).unwrap();

    fs::write(
        pkg.join("Sources/ShaderUI/ShaderUI.swift"),
        "public struct S {}\n",
    )
    .unwrap();
    fs::write(shader_dir.join("wave.metal"), "kernel void k() {}\n").unwrap();
    fs::write(excl_dir.join("excluded.metal"), "kernel void dead() {}\n").unwrap();
    fs::write(
        pkg.join("Sources/DocOnly/DocOnly.swift"),
        "public struct D {}\n",
    )
    .unwrap();
    fs::write(docc_dir.join("DocOnly.md"), "# Doc\n").unwrap();
    fs::write(docc_dir.join("demo.png"), b"\x89PNG\r\n\x1a\n").unwrap();

    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "AudioDynPkg",
    products: [
        .library(name: "ShaderUI", type: .dynamic, targets: ["ShaderUI"]),
        .library(name: "DocOnly", targets: ["DocOnly"]),
    ],
    targets: [
        .target(
            name: "ShaderUI",
            dependencies: ["DocOnly"],
            exclude: ["Ignored"]
        ),
        .target(
            name: "DocOnly",
            resources: [.process("DocOnly.docc")]
        ),
    ]
)
"#,
    )
    .unwrap();

    let graph = load_full_spm_graph(
        Path::new("/usr/bin/false"),
        Path::new("/tmp"),
        "6.4.2",
        &td.path().join("cache"),
        None,
        td.path(),
        std::slice::from_ref(&pkg),
        &[],
        &[],
        &[],
        ApplePlatform::IosSimulator,
        true,
        false,
    )
    .expect("load_full_spm_graph must parse metal, docc, and dynamic products");

    // 1. Implicit .metal discovery includes wave.metal and excludes Ignored/excluded.metal.
    let shader_t = graph.targets.get("audiodynpkg::ShaderUI").unwrap();
    let res_names: Vec<String> = shader_t
        .resources
        .iter()
        .filter_map(|r| match r {
            PbxResourceItem::BundleFile(p) => {
                p.file_name().and_then(|s| s.to_str()).map(String::from)
            }
            _ => None,
        })
        .collect();
    assert_eq!(res_names, vec!["wave.metal"]);

    // 2. .process("DocOnly.docc") skips DocOnly.md and demo.png while keeping DocOnly in
    //    targets_with_declared_resources so an empty DocOnly_DocOnly.bundle is still emitted.
    let doc_t = graph.targets.get("audiodynpkg::DocOnly").unwrap();
    assert!(
        doc_t.resources.is_empty(),
        ".docc catalog contents must never be copied into runtime resources: {:?}",
        doc_t.resources
    );
    assert!(
        graph
            .targets_with_declared_resources
            .contains("audiodynpkg::DocOnly"),
        "declared .docc resource rule must still record target in targets_with_declared_resources"
    );
    assert!(
        !graph
            .targets_with_declared_resources
            .contains("audiodynpkg::ShaderUI"),
        "target without declared resources: [...] must not be in targets_with_declared_resources"
    );

    // 3. Explicit type: .dynamic library recorded; default/automatic DocOnly is not.
    let dyn_prod = graph
        .resolve_product("ShaderUI", Some("audiodynpkg"))
        .expect("ShaderUI product must resolve");
    assert_eq!(dyn_prod.package_identity, "audiodynpkg");
    assert_eq!(dyn_prod.name, "ShaderUI");
    assert_eq!(dyn_prod.kind, SpmProductKind::Dynamic);
    assert_eq!(dyn_prod.target_keys, vec!["audiodynpkg::ShaderUI"]);
    let auto_prod = graph
        .resolve_product("DocOnly", Some("audiodynpkg"))
        .expect("DocOnly product must resolve");
    assert_eq!(
        auto_prod.kind,
        SpmProductKind::Automatic,
        "automatic library product must not be classified as dynamic"
    );
}

#[test]
fn select_active_package_swift_file_handles_large_manifests_shadowing_malformed_and_symlinks() {
    use super::dump_package::{parse_swift_version_tuple, select_active_package_swift_file};

    // 1. Strict swift version tuple parsing rejects malformed strings.
    assert_eq!(parse_swift_version_tuple("5.9"), Some((5, 9, 0)));
    assert_eq!(parse_swift_version_tuple("6.4.2"), Some((6, 4, 2)));
    assert_eq!(parse_swift_version_tuple("5.abc"), None);
    assert_eq!(parse_swift_version_tuple("5..9"), None);
    assert_eq!(parse_swift_version_tuple("5.1.2.3"), None);
    assert_eq!(parse_swift_version_tuple(""), None);

    let td = tempfile::tempdir().unwrap();

    // 2. Manifests larger than 16 KiB (e.g., firebase-ios-sdk / swift-nio) must still select the
    //    active versioned manifest via prefix read instead of failing TooLarge.
    let large_pkg = td.path().join("LargePkg");
    fs::create_dir_all(&large_pkg).unwrap();
    let pad = "// ".to_string() + &"x".repeat(20 * 1024) + "\n";
    fs::write(
        large_pkg.join("Package.swift"),
        format!("// swift-tools-version: 5.1\n{pad}let package = Package(name: \"L\")\n"),
    )
    .unwrap();
    let large_59 = large_pkg.join("Package@swift-5.9.swift");
    fs::write(
        &large_59,
        format!("// swift-tools-version: 5.9\n{pad}let package = Package(name: \"L\")\n"),
    )
    .unwrap();
    assert_eq!(
        select_active_package_swift_file(&large_pkg, "Apple Swift version 6.4.2"),
        large_59,
        ">16 KiB Package@swift-5.9.swift must be selected over >16 KiB Package.swift"
    );

    // 3. Exact SwiftPM 6.4.2 semantics: select the SINGLE highest filename tag <= current first,
    //    then pick it whenever its `// swift-tools-version:` > base_ver (even if > current, so
    //    SwiftPM's manifest error is preserved instead of silently falling back to another file).
    let future_tv_pkg = td.path().join("FutureTvPkg");
    fs::create_dir_all(&future_tv_pkg).unwrap();
    fs::write(
        future_tv_pkg.join("Package.swift"),
        "// swift-tools-version: 5.9\nlet package = Package(name: \"F\")\n",
    )
    .unwrap();
    let cand_62 = future_tv_pkg.join("Package@swift-6.2.swift");
    fs::write(
        &cand_62,
        "// swift-tools-version: 6.2\nlet package = Package(name: \"F62\")\n",
    )
    .unwrap();
    let cand_63_future = future_tv_pkg.join("Package@swift-6.3.swift");
    fs::write(
        &cand_63_future,
        "// swift-tools-version: 6.5\nlet package = Package(name: \"F63\")\n",
    )
    .unwrap();
    assert_eq!(
        select_active_package_swift_file(&future_tv_pkg, "Apple Swift version 6.4.2"),
        cand_63_future,
        "highest tag <= current (6.3) with tools-version 6.5 > base 5.9 must be selected matching SwiftPM"
    );

    // When the single highest tag <= current has tools-version == base, SwiftPM falls back to
    // Package.swift even if a lower-tagged file has a higher tools-version.
    let same_tv_highest = td.path().join("SameTvHighest");
    fs::create_dir_all(&same_tv_highest).unwrap();
    let base_same = same_tv_highest.join("Package.swift");
    fs::write(
        &base_same,
        "// swift-tools-version: 5.9\nlet package = Package(name: \"Base\")\n",
    )
    .unwrap();
    fs::write(
        same_tv_highest.join("Package@swift-6.2.swift"),
        "// swift-tools-version: 6.2\nlet package = Package(name: \"P62\")\n",
    )
    .unwrap();
    fs::write(
        same_tv_highest.join("Package@swift-6.3.swift"),
        "// swift-tools-version: 5.9\nlet package = Package(name: \"P63\")\n",
    )
    .unwrap();
    assert_eq!(
        select_active_package_swift_file(&same_tv_highest, "Apple Swift version 6.4.2"),
        base_same,
        "highest tag 6.3 with tools-version == base (5.9) must fall back to Package.swift matching SwiftPM"
    );

    // Specificity tie-break: Package@swift-6.2.0.swift beats Package@swift-6.2.swift.
    let spec_pkg = td.path().join("SpecPkg");
    fs::create_dir_all(&spec_pkg).unwrap();
    fs::write(
        spec_pkg.join("Package.swift"),
        "// swift-tools-version: 5.9\nlet package = Package(name: \"Base\")\n",
    )
    .unwrap();
    fs::write(
        spec_pkg.join("Package@swift-6.2.swift"),
        "// swift-tools-version: 6.2\nlet package = Package(name: \"P62\")\n",
    )
    .unwrap();
    let cand_620 = spec_pkg.join("Package@swift-6.2.0.swift");
    fs::write(
        &cand_620,
        "// swift-tools-version: 6.2\nlet package = Package(name: \"P620\")\n",
    )
    .unwrap();
    assert_eq!(
        select_active_package_swift_file(&spec_pkg, "Apple Swift version 6.4.2"),
        cand_620,
        "higher specificity Package@swift-6.2.0.swift must beat Package@swift-6.2.swift"
    );

    // 3b. Leading blank lines inside the 4 KiB prefix are skipped for both base and winner.
    let blank_pkg = td.path().join("BlankLines");
    fs::create_dir_all(&blank_pkg).unwrap();
    fs::write(
        blank_pkg.join("Package.swift"),
        "\n   \n// swift-tools-version: 5.5\nlet package = Package(name: \"Base\")\n",
    )
    .unwrap();
    let blank_59 = blank_pkg.join("Package@swift-5.9.swift");
    fs::write(
        &blank_59,
        "\n\t\n// swift-tools-version: 5.9\nlet package = Package(name: \"Win\")\n",
    )
    .unwrap();
    assert_eq!(
        select_active_package_swift_file(&blank_pkg, "Apple Swift version 6.4.2"),
        blank_59,
        "leading blank lines before tools-version must be skipped"
    );

    // 3c. Omitted base `// swift-tools-version:` defaults to 3.1 (SwiftPM default).
    let no_base_tv = td.path().join("NoBaseTv");
    fs::create_dir_all(&no_base_tv).unwrap();
    fs::write(
        no_base_tv.join("Package.swift"),
        "import PackageDescription\nlet package = Package(name: \"Base\")\n",
    )
    .unwrap();
    let no_base_59 = no_base_tv.join("Package@swift-5.9.swift");
    fs::write(
        &no_base_59,
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Win\")\n",
    )
    .unwrap();
    assert_eq!(
        select_active_package_swift_file(&no_base_tv, "Apple Swift version 6.4.2"),
        no_base_59,
        "missing base tools-version defaults to 3.1 so 5.9 winner must be selected"
    );

    // 3d. Malformed or missing tools-version on winning candidate returns the winning file path
    //     so downstream fails closed (matching SwiftPM, never silently hashing Package.swift).
    let bad_win = td.path().join("MalformedWin");
    fs::create_dir_all(&bad_win).unwrap();
    fs::write(
        bad_win.join("Package.swift"),
        "// swift-tools-version: 5.9\nlet package = Package(name: \"Base\")\n",
    )
    .unwrap();
    let bad_win_60 = bad_win.join("Package@swift-6.0.swift");
    fs::write(
        &bad_win_60,
        "// swift-tools-version: nope\nlet package = Package(name: \"Bad\")\n",
    )
    .unwrap();
    assert_eq!(
        select_active_package_swift_file(&bad_win, "Apple Swift version 6.4.2"),
        bad_win_60,
        "malformed tools-version on winning candidate must return winner to fail closed"
    );

    // 3e. Swift 6.0+ leading license comments before `// swift-tools-version: >= 6.0` (H & I) vs
    //     backward-incompatible comment-preceded `< 6.0` (G):
    // H: `// Copyright` header + `// swift-tools-version: 6.0` (.dynamic) alongside `Package@swift-5.9.swift`.
    let pkg_h = td.path().join("LicenseLine60");
    fs::create_dir_all(pkg_h.join("Sources/Kit")).unwrap();
    fs::write(
        pkg_h.join("Sources/Kit/Kit.swift"),
        "public struct Kit {}\n",
    )
    .unwrap();
    let h_base = pkg_h.join("Package.swift");
    fs::write(
        &h_base,
        "// Copyright © 2026 Example\n// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"H\", products: [.library(name: \"Kit\", type: .dynamic, targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    fs::write(
        pkg_h.join("Package@swift-5.9.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"H59\", products: [.library(name: \"Kit\", targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    assert_eq!(
        select_active_package_swift_file(&pkg_h, "Apple Swift version 6.4.2"),
        h_base,
        "H: leading // Copyright before tools-version 6.0 must beat Package@swift-5.9.swift"
    );
    let h_conf = crate::pbxproj_build::parse_spm_package_manifest_confined(
        &pkg_h,
        td.path(),
        None,
        Some("Apple Swift version 6.4.2"),
    )
    .expect("H: confined parser must succeed on Swift 6.0 license-header manifest");
    assert_eq!(h_conf.products[0].kind, SpmProductKind::Dynamic);

    // I: nested `/* ... /* ... */ ... */` block comment + `// swift-tools-version: 6.0` alongside `Package@swift-5.9.swift`.
    let pkg_i = td.path().join("LicenseBlock60");
    fs::create_dir_all(pkg_i.join("Sources/Kit")).unwrap();
    fs::write(
        pkg_i.join("Sources/Kit/Kit.swift"),
        "public struct Kit {}\n",
    )
    .unwrap();
    let i_base = pkg_i.join("Package.swift");
    fs::write(
        &i_base,
        "/* Copyright © 2026 /* nested */ block */\n// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"I\", products: [.library(name: \"Kit\", type: .dynamic, targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    fs::write(
        pkg_i.join("Package@swift-5.9.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"I59\", products: [.library(name: \"Kit\", targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    assert_eq!(
        select_active_package_swift_file(&pkg_i, "Apple Swift version 6.4.2"),
        i_base,
        "I: leading nested block comment before tools-version 6.0 must beat Package@swift-5.9.swift"
    );
    let i_conf = crate::pbxproj_build::parse_spm_package_manifest_confined(
        &pkg_i,
        td.path(),
        None,
        Some("Apple Swift version 6.4.2"),
    )
    .expect("I: confined parser must succeed on Swift 6.0 nested-block-comment manifest");
    assert_eq!(i_conf.products[0].kind, SpmProductKind::Dynamic);

    // G: `// Copyright` header before `// swift-tools-version: 5.5` (< 6.0) is Malformed in SwiftPM
    //    and fails closed in select_active_package_swift_file, declarative parser, and confined parser.
    let g_src = "// Copyright 2026\n// swift-tools-version: 5.5\nimport PackageDescription\nlet package = Package(name: \"G\")\n";
    assert_eq!(
        super::sources::parse_manifest_tools_version(g_src),
        super::sources::ManifestToolsVersion::Malformed
    );
    let pkg_g = td.path().join("LicenseLine55");
    fs::create_dir_all(&pkg_g).unwrap();
    let g_base = pkg_g.join("Package.swift");
    fs::write(&g_base, g_src).unwrap();
    fs::write(
        pkg_g.join("Package@swift-5.9.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"G59\")\n",
    )
    .unwrap();
    assert_eq!(
        select_active_package_swift_file(&pkg_g, "Apple Swift version 6.4.2"),
        g_base,
        "G: comment-preceded tools-version 5.5 on base Package.swift must return Package.swift to fail closed"
    );
    assert!(
        super::try_parse_declarative_package_swift(g_src, &pkg_g).is_none(),
        "G: declarative parser must decline comment-preceded < 6.0 tools-version"
    );
    assert!(
        crate::pbxproj_build::parse_spm_package_manifest_confined(
            &pkg_g,
            td.path(),
            None,
            Some("Apple Swift version 6.4.2"),
        )
        .is_err(),
        "G: confined parser must fail closed on comment-preceded < 6.0 tools-version"
    );

    // 4. Symlinked manifest candidates are returned as-is (NEVER silently skipped to Package.swift)
    //    so `read_package_manifest_bounded` fails closed instead of poisoning CAS keys while
    //    `swift package dump-package` follows the symlink.
    #[cfg(unix)]
    {
        let sym_pkg = td.path().join("SymPkg");
        fs::create_dir_all(&sym_pkg).unwrap();
        fs::write(
            sym_pkg.join("Package.swift"),
            "// swift-tools-version: 5.9\nlet package = Package(name: \"Sym\")\n",
        )
        .unwrap();
        let outside = td.path().join("outside.swift");
        fs::write(
            &outside,
            "// swift-tools-version: 6.4.2\nlet package = Package(name: \"Evil\")\n",
        )
        .unwrap();
        let exact_sym = sym_pkg.join("Package@swift-6.4.2.swift");
        std::os::unix::fs::symlink(&outside, &exact_sym).unwrap();
        let picked = select_active_package_swift_file(&sym_pkg, "Apple Swift version 6.4.2");
        assert_eq!(
            picked, exact_sym,
            "symlinked exact-match manifest must be returned so bounded reader fails closed"
        );
        assert!(
            super::dump_package::read_package_manifest_bounded(&picked).is_err(),
            "read_package_manifest_bounded must fail closed on symlinked manifest"
        );

        let sym_pkg2 = td.path().join("SymPkgStep2");
        fs::create_dir_all(&sym_pkg2).unwrap();
        fs::write(
            sym_pkg2.join("Package.swift"),
            "// swift-tools-version: 5.9\nlet package = Package(name: \"Sym2\")\n",
        )
        .unwrap();
        let ver_sym = sym_pkg2.join("Package@swift-6.2.swift");
        std::os::unix::fs::symlink(&outside, &ver_sym).unwrap();
        let picked2 = select_active_package_swift_file(&sym_pkg2, "Apple Swift version 6.4.2");
        assert_eq!(
            picked2, ver_sym,
            "symlinked step-2 manifest must be returned so bounded reader fails closed"
        );
        assert!(
            super::dump_package::read_package_manifest_bounded(&picked2).is_err(),
            "read_package_manifest_bounded must fail closed on step-2 symlinked manifest"
        );
    }
}

/// Real host `swift package dump-package` oracle verifying `select_active_package_swift_file`
/// matches SwiftPM's exact versioned manifest selection across large (>16 KiB) manifests,
/// highest-tag-with-base-tools-version fallback, specificity tie-breaks, and >current errors.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn select_active_package_swift_file_matches_real_swift_dump_package_oracle() {
    use super::dump_package::{parse_swift_version_tuple, select_active_package_swift_file};

    let tc = crate::direct_macos::probe_macos_direct_toolchain(ApplePlatform::IosSimulator, None)
        .expect("oracle run needs a real Xcode toolchain");
    let (maj, min, patch) =
        parse_swift_version_tuple(&tc.swift_version).expect("host swift --version must parse");
    let td = tempfile::tempdir().unwrap();

    let run_dump = |pkg_dir: &Path| {
        let mut cmd = std::process::Command::new(&tc.swift_bin);
        cmd.args([
            "package",
            "--package-path",
            &pkg_dir.display().to_string(),
            "dump-package",
        ])
        .env("DEVELOPER_DIR", &tc.developer_dir);
        xcloom_core::process_guard::output_within(
            cmd,
            std::time::Duration::from_secs(30),
            true,
            "swift package dump-package",
        )
        .unwrap()
    };

    let pad = "// ".to_string() + &"a".repeat(20 * 1024) + "\n";

    // 1. >16 KiB Package@swift-5.9.swift (tv 5.9) vs >16 KiB Package.swift (tv 5.5).
    let p_large = td.path().join("Large");
    fs::create_dir_all(&p_large).unwrap();
    fs::write(
        p_large.join("Package.swift"),
        format!("// swift-tools-version: 5.5\n{pad}import PackageDescription\nlet package = Package(name: \"BaseLarge\")\n"),
    )
    .unwrap();
    let large_59 = p_large.join("Package@swift-5.9.swift");
    fs::write(
        &large_59,
        format!("// swift-tools-version: 5.9\n{pad}import PackageDescription\nlet package = Package(name: \"Ver59Large\")\n"),
    )
    .unwrap();
    let out1 = run_dump(&p_large);
    assert!(out1.status.success());
    let j1: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(j1["name"].as_str(), Some("Ver59Large"));
    assert_eq!(
        select_active_package_swift_file(&p_large, &tc.swift_version),
        large_59
    );

    // 2. Highest tag <= current with tv == base falls back to Package.swift even when lower tag > base.
    let p_fallback = td.path().join("Fallback");
    fs::create_dir_all(&p_fallback).unwrap();
    let base_fb = p_fallback.join("Package.swift");
    fs::write(
        &base_fb,
        "// swift-tools-version: 5.7\nimport PackageDescription\nlet package = Package(name: \"BaseFb\")\n",
    )
    .unwrap();
    fs::write(
        p_fallback.join("Package@swift-5.8.swift"),
        "// swift-tools-version: 5.8\nimport PackageDescription\nlet package = Package(name: \"P58\")\n",
    )
    .unwrap();
    fs::write(
        p_fallback.join("Package@swift-5.9.swift"),
        "// swift-tools-version: 5.7\nimport PackageDescription\nlet package = Package(name: \"P59\")\n",
    )
    .unwrap();
    let out2 = run_dump(&p_fallback);
    assert!(out2.status.success());
    let j2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(j2["name"].as_str(), Some("BaseFb"));
    assert_eq!(
        select_active_package_swift_file(&p_fallback, &tc.swift_version),
        base_fb
    );

    // 3. Distinct higher patch tag (5.9.1 beats 5.9).
    let p_spec = td.path().join("Spec");
    fs::create_dir_all(&p_spec).unwrap();
    fs::write(
        p_spec.join("Package.swift"),
        "// swift-tools-version: 5.7\nimport PackageDescription\nlet package = Package(name: \"BaseSpec\")\n",
    )
    .unwrap();
    fs::write(
        p_spec.join("Package@swift-5.9.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"P59\")\n",
    )
    .unwrap();
    let p591 = p_spec.join("Package@swift-5.9.1.swift");
    fs::write(
        &p591,
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"P591\")\n",
    )
    .unwrap();
    let out3 = run_dump(&p_spec);
    assert!(out3.status.success());
    let j3: serde_json::Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_eq!(j3["name"].as_str(), Some("P591"));
    assert_eq!(
        select_active_package_swift_file(&p_spec, &tc.swift_version),
        p591
    );

    // 4. Highest tag <= current declaring tools-version > current errors in SwiftPM AND is selected
    //    by `select_active_package_swift_file` (not silently skipped).
    let p_future = td.path().join("FutureTv");
    fs::create_dir_all(&p_future).unwrap();
    fs::write(
        p_future.join("Package.swift"),
        "// swift-tools-version: 5.7\nimport PackageDescription\nlet package = Package(name: \"BaseFut\")\n",
    )
    .unwrap();
    let fut_cand = p_future.join("Package@swift-5.9.swift");
    fs::write(
        &fut_cand,
        format!(
            "// swift-tools-version: {}.0\nimport PackageDescription\nlet package = Package(name: \"FutureErr\")\n",
            maj + 2
        ),
    )
    .unwrap();
    let out4 = run_dump(&p_future);
    assert!(
        !out4.status.success(),
        "real swift package dump-package must reject candidate whose tools-version exceeds host Swift"
    );
    assert_eq!(
        select_active_package_swift_file(&p_future, &tc.swift_version),
        fut_cand
    );

    // 5. Exact major.minor.patch match wins unconditionally.
    let p_exact = td.path().join("Exact");
    fs::create_dir_all(&p_exact).unwrap();
    fs::write(
        p_exact.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"BaseExact\")\n",
    )
    .unwrap();
    let exact_cand = p_exact.join(format!("Package@swift-{maj}.{min}.{patch}.swift"));
    fs::write(
        &exact_cand,
        "// swift-tools-version: 5.7\nimport PackageDescription\nlet package = Package(name: \"ExactHit\")\n",
    )
    .unwrap();
    let out5 = run_dump(&p_exact);
    assert!(out5.status.success());
    let j5: serde_json::Value = serde_json::from_slice(&out5.stdout).unwrap();
    assert_eq!(j5["name"].as_str(), Some("ExactHit"));
    assert_eq!(
        select_active_package_swift_file(&p_exact, &tc.swift_version),
        exact_cand
    );

    // 6. Leading blank lines before `// swift-tools-version:` are skipped for both base & winner.
    let p_blank = td.path().join("LeadingBlank");
    fs::create_dir_all(&p_blank).unwrap();
    fs::write(
        p_blank.join("Package.swift"),
        "\n   \n// swift-tools-version: 5.5\nimport PackageDescription\nlet package = Package(name: \"BaseBlank\")\n",
    )
    .unwrap();
    let blank_win = p_blank.join("Package@swift-5.9.swift");
    fs::write(
        &blank_win,
        "\n  \n// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"WinBlank\")\n",
    )
    .unwrap();
    let out6 = run_dump(&p_blank);
    assert!(out6.status.success());
    let j6: serde_json::Value = serde_json::from_slice(&out6.stdout).unwrap();
    assert_eq!(j6["name"].as_str(), Some("WinBlank"));
    assert_eq!(
        select_active_package_swift_file(&p_blank, &tc.swift_version),
        blank_win
    );

    // 7. Missing tools-version in base Package.swift defaults to 3.1 -> selects 5.9 winner.
    let p_nobase = td.path().join("NoBaseTv");
    fs::create_dir_all(&p_nobase).unwrap();
    fs::write(
        p_nobase.join("Package.swift"),
        "import PackageDescription\nlet package = Package(name: \"BaseNoTv\")\n",
    )
    .unwrap();
    let nobase_win = p_nobase.join("Package@swift-5.9.swift");
    fs::write(
        &nobase_win,
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"WinNoBaseTv\")\n",
    )
    .unwrap();
    let out7 = run_dump(&p_nobase);
    assert!(out7.status.success());
    let j7: serde_json::Value = serde_json::from_slice(&out7.stdout).unwrap();
    assert_eq!(j7["name"].as_str(), Some("WinNoBaseTv"));
    assert_eq!(
        select_active_package_swift_file(&p_nobase, &tc.swift_version),
        nobase_win
    );

    // 8. Malformed tools-version on winning candidate fails in SwiftPM AND is returned by
    //    `select_active_package_swift_file` (never silently falling back to Package.swift).
    let p_badwin = td.path().join("MalformedWin");
    fs::create_dir_all(&p_badwin).unwrap();
    fs::write(
        p_badwin.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"BaseOk\")\n",
    )
    .unwrap();
    let bad_win = p_badwin.join("Package@swift-6.0.swift");
    fs::write(
        &bad_win,
        "\n// swift-tools-version: nope\nimport PackageDescription\nlet package = Package(name: \"BadWin\")\n",
    )
    .unwrap();
    let out8 = run_dump(&p_badwin);
    assert!(
        !out8.status.success(),
        "real swift package dump-package must fail on malformed winning Package@swift-6.0.swift"
    );
    assert_eq!(
        select_active_package_swift_file(&p_badwin, &tc.swift_version),
        bad_win
    );

    // 9. Backward-compat Package@swift-5.7.swift (automatic) beside Package.swift (tools 5.9,
    //    type: .dynamic): BOTH real `dump-package` AND `parse_spm_package_manifest_confined`
    //    must select Package.swift and classify `Kit` as SpmProductKind::Dynamic.
    let p_compat = td.path().join("CompatDyn");
    fs::create_dir_all(p_compat.join("Sources/Kit")).unwrap();
    fs::write(
        p_compat.join("Sources/Kit/Kit.swift"),
        "public struct Kit {}\n",
    )
    .unwrap();
    let compat_base = p_compat.join("Package.swift");
    fs::write(
        &compat_base,
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"CompatDyn\", products: [.library(name: \"Kit\", type: .dynamic, targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    fs::write(
        p_compat.join("Package@swift-5.7.swift"),
        "// swift-tools-version: 5.7\nimport PackageDescription\nlet package = Package(name: \"CompatDyn57\", products: [.library(name: \"Kit\", targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    let out9 = run_dump(&p_compat);
    assert!(out9.status.success());
    let j9: serde_json::Value = serde_json::from_slice(&out9.stdout).unwrap();
    assert_eq!(j9["name"].as_str(), Some("CompatDyn"));
    assert_eq!(
        j9["products"][0]["type"]["library"][0].as_str(),
        Some("dynamic")
    );
    assert_eq!(
        select_active_package_swift_file(&p_compat, &tc.swift_version),
        compat_base
    );
    let confined = crate::pbxproj_build::parse_spm_package_manifest_confined(
        &p_compat,
        td.path(),
        None,
        Some(&tc.swift_version),
    )
    .expect("confined parser must parse CompatDyn");
    assert_eq!(confined.package_name, "CompatDyn");
    assert_eq!(confined.products[0].kind, SpmProductKind::Dynamic);

    // 10. Fixture H: leading `// Copyright` comment before `// swift-tools-version: 6.0` (.dynamic)
    //     alongside `Package@swift-5.9.swift` (automatic).
    let p_h = td.path().join("OracleH");
    fs::create_dir_all(p_h.join("Sources/Kit")).unwrap();
    fs::write(p_h.join("Sources/Kit/Kit.swift"), "public struct Kit {}\n").unwrap();
    let h_base = p_h.join("Package.swift");
    fs::write(
        &h_base,
        "// Copyright © 2026 Example\n// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"OracleH60\", products: [.library(name: \"Kit\", type: .dynamic, targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    fs::write(
        p_h.join("Package@swift-5.9.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"OracleH59\", products: [.library(name: \"Kit\", targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    let out10 = run_dump(&p_h);
    assert!(out10.status.success());
    let j10: serde_json::Value = serde_json::from_slice(&out10.stdout).unwrap();
    assert_eq!(j10["name"].as_str(), Some("OracleH60"));
    assert_eq!(
        select_active_package_swift_file(&p_h, &tc.swift_version),
        h_base
    );
    let h_conf = crate::pbxproj_build::parse_spm_package_manifest_confined(
        &p_h,
        td.path(),
        None,
        Some(&tc.swift_version),
    )
    .unwrap();
    assert_eq!(h_conf.products[0].kind, SpmProductKind::Dynamic);

    // 11. Fixture I: leading nested `/* ... /* ... */ ... */` block comment before
    //     `// swift-tools-version: 6.0` alongside `Package@swift-5.9.swift`.
    let p_i = td.path().join("OracleI");
    fs::create_dir_all(p_i.join("Sources/Kit")).unwrap();
    fs::write(p_i.join("Sources/Kit/Kit.swift"), "public struct Kit {}\n").unwrap();
    let i_base = p_i.join("Package.swift");
    fs::write(
        &i_base,
        "/* Copyright © 2026 /* nested */ comment */\n// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"OracleI60\", products: [.library(name: \"Kit\", type: .dynamic, targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    fs::write(
        p_i.join("Package@swift-5.9.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"OracleI59\", products: [.library(name: \"Kit\", targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    let out11 = run_dump(&p_i);
    assert!(out11.status.success());
    let j11: serde_json::Value = serde_json::from_slice(&out11.stdout).unwrap();
    assert_eq!(j11["name"].as_str(), Some("OracleI60"));
    assert_eq!(
        select_active_package_swift_file(&p_i, &tc.swift_version),
        i_base
    );

    // 12. Fixture G: leading `// Copyright` before `// swift-tools-version: 5.5` (< 6.0) fails
    //     in real SwiftPM AND fails closed in our selector + confined parser.
    let p_g = td.path().join("OracleG");
    fs::create_dir_all(&p_g).unwrap();
    let g_base = p_g.join("Package.swift");
    fs::write(
        &g_base,
        "// Copyright 2026\n// swift-tools-version: 5.5\nimport PackageDescription\nlet package = Package(name: \"OracleG55\")\n",
    )
    .unwrap();
    fs::write(
        p_g.join("Package@swift-5.9.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"OracleG59\")\n",
    )
    .unwrap();
    let out12 = run_dump(&p_g);
    assert!(
        !out12.status.success(),
        "real swift package dump-package must reject comment-preceded tools-version 5.5"
    );
    assert_eq!(
        select_active_package_swift_file(&p_g, &tc.swift_version),
        g_base
    );
    assert!(crate::pbxproj_build::parse_spm_package_manifest_confined(
        &p_g,
        td.path(),
        None,
        Some(&tc.swift_version),
    )
    .is_err());

    // 13. Winning `Package@swift-6.0.swift` omitting `// swift-tools-version:` fails in real
    //     SwiftPM (defaults to unsupported 3.1.0) AND is returned by our selector (not skipped).
    let p_misswin = td.path().join("OracleMissingWin");
    fs::create_dir_all(&p_misswin).unwrap();
    fs::write(
        p_misswin.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Base59\")\n",
    )
    .unwrap();
    let miss_win = p_misswin.join("Package@swift-6.0.swift");
    fs::write(
        &miss_win,
        "import PackageDescription\nlet package = Package(name: \"WinNoTv\")\n",
    )
    .unwrap();
    let out13 = run_dump(&p_misswin);
    assert!(
        !out13.status.success(),
        "real swift package dump-package must fail on winning Package@swift-6.0.swift omitting tools-version"
    );
    assert_eq!(
        select_active_package_swift_file(&p_misswin, &tc.swift_version),
        miss_win
    );
}

#[test]
fn spm_graph_rejects_path_traversal_product_name() {
    assert!(validate_single_path_component("../evil", "product").is_err());
    assert!(validate_single_path_component("a/b", "product").is_err());
    assert!(validate_single_path_component("..", "product").is_err());
    assert!(validate_single_path_component(".", "product").is_err());
    assert!(validate_single_path_component("", "product").is_err());
    assert!(validate_single_path_component("GoodKit", "product").is_ok());

    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("EvilPkg");
    fs::create_dir_all(pkg.join("Sources/Evil")).unwrap();
    fs::write(pkg.join("Sources/Evil/E.swift"), "public struct E {}\n").unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "EvilPkg",
    products: [
        .library(name: "../evil", type: .dynamic, targets: ["Evil"]),
    ],
    targets: [
        .target(name: "Evil"),
    ]
)
"#,
    )
    .unwrap();

    let err = load_full_spm_graph(
        Path::new("/usr/bin/false"),
        Path::new("/tmp"),
        "6.4.2",
        &td.path().join("cache"),
        None,
        td.path(),
        std::slice::from_ref(&pkg),
        &[],
        &[],
        &[],
        ApplePlatform::IosSimulator,
        true,
        false,
    )
    .expect_err("path-traversal SwiftPM product name must be rejected fail-closed");
    assert!(
        err.to_string().contains("../evil") || err.to_string().contains("single path component"),
        "unexpected error: {err}"
    );
}

#[test]
fn plan_spm_dynamic_promotions_promotes_automatic_and_guards_explicit_static_diamonds() {
    use crate::pbxproj_build::{PbxSwiftPackageProductDep, ResolvedPbxTarget};
    use crate::spm_graph::{
        plan_spm_dynamic_promotions, DynamicSpmUnitKey, FullSpmGraph, ResolvedSpmTarget,
        SpmProductKind, SpmPromotionPlan, SpmScopedProduct, SpmTargetType,
    };

    let mk_target =
        |id: &str, name: &str, ptype: &str, deps: &[&str], spm: &[&str]| ResolvedPbxTarget {
            id: id.into(),
            name: name.into(),
            product_name: name.into(),
            product_type: ptype.into(),
            dependency_target_ids: deps.iter().map(|s| (*s).to_string()).collect(),
            swift_package_products: spm
                .iter()
                .map(|p| PbxSwiftPackageProductDep {
                    product_name: (*p).to_string(),
                    package_identity: Some("alamofire".into()),
                    package_dir: None,
                    remote_url: None,
                })
                .collect(),
            ..Default::default()
        };
    let mk_graph = |kind: SpmProductKind| {
        let mut g = FullSpmGraph::default();
        for pname in ["Alamofire", "BonMot"] {
            let key = format!("alamofire::{pname}");
            g.targets.insert(
                key.clone(),
                ResolvedSpmTarget {
                    key: key.clone(),
                    package_identity: "alamofire".into(),
                    package_name: "Alamofire".into(),
                    package_root: PathBuf::from("/virtual/alamofire"),
                    name: pname.into(),
                    module_name: pname.into(),
                    target_type: SpmTargetType::Regular,
                    target_dir: PathBuf::from("/virtual/alamofire/Sources"),
                    public_headers_dir: None,
                    sources: Vec::new(),
                    resources: Vec::new(),
                    copy_resources: Vec::new(),
                    core_data_models: Vec::new(),
                    core_data_mapping_models: Vec::new(),
                    dependency_keys: Vec::new(),
                    has_unrepresented_host_deps: false,
                    plugin_usages: Vec::new(),
                    swift_language_mode: "5".into(),
                    deployment_target: Some("16.0".into()),
                    package_access: false,
                    swift_flags: Vec::new(),
                    c_flags: Vec::new(),
                    cxx_flags: Vec::new(),
                    c_language_standard: None,
                    cxx_language_standard: None,
                    linker_frameworks: Vec::new(),
                    linker_libraries: Vec::new(),
                    binary_xcframework_path: None,
                    system_modulemap_path: None,
                    header_search_dirs: Vec::new(),
                },
            );
            g.scoped_products.insert(
                ("alamofire".into(), pname.into()),
                SpmScopedProduct {
                    package_identity: "alamofire".into(),
                    name: pname.into(),
                    kind,
                    target_keys: vec![key],
                },
            );
        }
        g
    };

    // 1. App + embedded dynamic Framework sharing `Alamofire`:
    //    - `.automatic` -> promoted to `Alamofire_-213FC01918BCE467_PackageProduct.framework`!
    //    - explicit `.static` -> fails closed with canonical `spm-duplicate-static-product` code!
    let fw = mk_target(
        "FW",
        "AmperfyKit",
        "com.apple.product-type.framework",
        &[],
        &["Alamofire"],
    );
    let app = mk_target(
        "APP",
        "Amperfy",
        "com.apple.product-type.application",
        &["FW"],
        &["Alamofire"],
    );
    let auto_graph = mk_graph(SpmProductKind::Automatic);
    match plan_spm_dynamic_promotions(&auto_graph, &[&fw, &app], Some(ApplePlatform::IosSimulator))
    {
        SpmPromotionPlan::Planned { promoted } => {
            assert_eq!(promoted.len(), 1);
            assert_eq!(
                promoted[&DynamicSpmUnitKey::Product("alamofire".into(), "Alamofire".into())]
                    .framework_name,
                "Alamofire_-213FC01918BCE467_PackageProduct"
            );
        }
        other => panic!("automatic Alamofire diamond must promote cleanly, got {other:?}"),
    }

    let static_graph = mk_graph(SpmProductKind::Static);
    let SpmPromotionPlan::Unsupported(reason) = plan_spm_dynamic_promotions(
        &static_graph,
        &[&fw, &app],
        Some(ApplePlatform::IosSimulator),
    ) else {
        panic!("explicit .static Alamofire diamond must fail closed");
    };
    assert!(
        reason.contains("same-process duplicate static SwiftPM product 'Alamofire'")
            && reason.contains("Amperfy")
            && reason.contains("AmperfyKit"),
        "unexpected reason: {reason}"
    );
    let fb = crate::unsupported::structured_fallbacks_from_reason(&reason);
    assert_eq!(fb.len(), 1);
    assert_eq!(fb[0].code, "spm-duplicate-static-product");

    // 2. Explicit `type: .dynamic` SPM product shared by App + dynamic Framework -> 0 promotions.
    let dyn_graph = mk_graph(SpmProductKind::Dynamic);
    assert_eq!(
        plan_spm_dynamic_promotions(&dyn_graph, &[&fw, &app], Some(ApplePlatform::IosSimulator)),
        SpmPromotionPlan::Planned {
            promoted: BTreeMap::new(),
        }
    );

    // 3. App + AppEx both linking static/automatic `Alamofire` (SEPARATE processes!) -> 0 promotions, no fallback!
    let appex = mk_target(
        "EXT",
        "WidgetsExtension",
        "com.apple.product-type.app-extension",
        &[],
        &["Alamofire"],
    );
    let app_with_ext = mk_target(
        "APP2",
        "IceCubesApp",
        "com.apple.product-type.application",
        &["EXT"],
        &["Alamofire"],
    );
    assert_eq!(
        plan_spm_dynamic_promotions(
            &static_graph,
            &[&appex, &app_with_ext],
            Some(ApplePlatform::IosSimulator)
        ),
        SpmPromotionPlan::Planned {
            promoted: BTreeMap::new(),
        }
    );

    // 4. Two dynamic Frameworks linked by the same App sharing explicit `.static` `BonMot` -> CAUGHT!
    let fw_a = mk_target(
        "FWA",
        "SignalServiceKit",
        "com.apple.product-type.framework",
        &[],
        &["BonMot"],
    );
    let fw_b = mk_target(
        "FWB",
        "SignalUI",
        "com.apple.product-type.framework",
        &["FWA"],
        &["BonMot"],
    );
    let signal_app = mk_target(
        "SIG",
        "Signal",
        "com.apple.product-type.application",
        &["FWA", "FWB"],
        &[],
    );
    let SpmPromotionPlan::Unsupported(sig_reason) = plan_spm_dynamic_promotions(
        &static_graph,
        &[&fw_a, &fw_b, &signal_app],
        Some(ApplePlatform::IosSimulator),
    ) else {
        panic!("two dynamic frameworks sharing explicit .static BonMot must fail closed");
    };
    assert!(sig_reason.contains("BonMot"), "unexpected: {sig_reason}");

    // 5. Real on-disk Package.swift preflight parity: automatic diamonds promote (Ok) while
    //    explicit `type: .static` diamonds fail closed (`Fallback`).
    let td = tempfile::tempdir().unwrap();
    let pkg_dir = td.path().join("SharedPkg");
    fs::create_dir_all(pkg_dir.join("Sources/Core")).unwrap();
    fs::create_dir_all(pkg_dir.join("Sources/Extra")).unwrap();
    fs::write(
        pkg_dir.join("Sources/Core/Core.swift"),
        "public final class CoreThing {}\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/Extra/Extra.swift"),
        "import Core\npublic func makeCore() -> CoreThing { CoreThing() }\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SharedPkg",
    products: [
        .library(name: "Core", targets: ["Core"]),
        .library(name: "CoreStatic", type: .static, targets: ["Core"]),
        .library(name: "CoreDyn", type: .dynamic, targets: ["Core"]),
        .library(name: "Extra", targets: ["Extra"]),
        .library(name: "ExtraDyn", type: .dynamic, targets: ["Extra"]),
    ],
    targets: [
        .target(name: "Core"),
        .target(name: "Extra", dependencies: ["Core"]),
    ]
)
"#,
    )
    .unwrap();
    let top_pkg = td.path().join("TopPkg");
    fs::create_dir_all(top_pkg.join("Sources/Top")).unwrap();
    fs::write(
        top_pkg.join("Sources/Top/Top.swift"),
        "import Core\npublic func topCore() -> CoreThing { CoreThing() }\n",
    )
    .unwrap();
    fs::write(
        top_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "TopPkg",
    products: [
        .library(name: "TopDyn", type: .dynamic, targets: ["Top"]),
    ],
    dependencies: [.package(path: "../SharedPkg")],
    targets: [
        .target(name: "Top", dependencies: [.product(name: "Core", package: "SharedPkg")]),
    ]
)
"#,
    )
    .unwrap();
    let verify_opts = || crate::spm_graph::PbxSpmVerifyOptions {
        platform: Some(ApplePlatform::IosSimulator),
        target_arch: Some("arm64"),
        swift_version_hint: Some("6.3"),
        cache_dir: None,
        developer_dir: None,
        allow_deferred_local_packages: false,
    };
    let proj = crate::pbxproj_build::PbxProject {
        source_root: td.path().to_path_buf(),
        ..Default::default()
    };
    let mk_dep = |prod: &str, ident: &str, dir: &Path| PbxSwiftPackageProductDep {
        product_name: prod.into(),
        package_identity: Some(ident.into()),
        package_dir: Some(dir.to_path_buf()),
        remote_url: None,
    };

    // 5a. Automatic `App -> Extra (-> Core)` + `Kit -> Core` promotes `Core.framework` -> Ok!
    let kit_core = ResolvedPbxTarget {
        id: "KIT".into(),
        name: "Kit".into(),
        product_name: "Kit".into(),
        product_type: "com.apple.product-type.framework".into(),
        swift_package_products: vec![mk_dep("Core", "sharedpkg", &pkg_dir)],
        ..Default::default()
    };
    let app_extra = ResolvedPbxTarget {
        id: "HOST".into(),
        name: "DemoApp".into(),
        product_name: "DemoApp".into(),
        product_type: "com.apple.product-type.application".into(),
        dependency_target_ids: vec!["KIT".into()],
        swift_package_products: vec![mk_dep("Extra", "sharedpkg", &pkg_dir)],
        ..Default::default()
    };
    assert_eq!(
        crate::spm_graph::verify_pbx_spm_products_for_platform(
            &proj,
            &[&kit_core, &app_extra],
            &[],
            false,
            verify_opts(),
        ),
        crate::spm_graph::SpmProductCheckOutcome::Ok
    );

    // 5b. Explicit `type: .static` `CoreStatic` in App + Kit -> FAILS CLOSED at preflight!
    let kit_static = ResolvedPbxTarget {
        id: "KIT_ST".into(),
        name: "Kit".into(),
        product_name: "Kit".into(),
        product_type: "com.apple.product-type.framework".into(),
        swift_package_products: vec![mk_dep("CoreStatic", "sharedpkg", &pkg_dir)],
        ..Default::default()
    };
    let app_static = ResolvedPbxTarget {
        id: "HOST_ST".into(),
        name: "DemoApp".into(),
        product_name: "DemoApp".into(),
        product_type: "com.apple.product-type.application".into(),
        dependency_target_ids: vec!["KIT_ST".into()],
        swift_package_products: vec![mk_dep("CoreStatic", "sharedpkg", &pkg_dir)],
        ..Default::default()
    };
    match crate::spm_graph::verify_pbx_spm_products_for_platform(
        &proj,
        &[&kit_static, &app_static],
        &[],
        false,
        verify_opts(),
    ) {
        crate::spm_graph::SpmProductCheckOutcome::Fallback(msg) => {
            assert!(
                msg.contains("same-process duplicate static SwiftPM product 'CoreStatic'")
                    && msg.contains("DemoApp")
                    && msg.contains("Kit"),
                "unexpected explicit static fallback msg: {msg}"
            );
        }
        other => panic!("expected explicit .static CoreStatic Fallback, got {other:?}"),
    }

    // 5c. Explicit `type: .dynamic` `ExtraDyn` (absorbs `Core`) + explicit `.static` `CoreStatic`
    //     -> FAILS CLOSED!
    let app_extradyn_static = ResolvedPbxTarget {
        id: "HOST_EDS".into(),
        name: "DemoApp".into(),
        product_name: "DemoApp".into(),
        product_type: "com.apple.product-type.application".into(),
        dependency_target_ids: vec!["KIT_ST".into()],
        swift_package_products: vec![mk_dep("ExtraDyn", "sharedpkg", &pkg_dir)],
        ..Default::default()
    };
    match crate::spm_graph::verify_pbx_spm_products_for_platform(
        &proj,
        &[&kit_static, &app_extradyn_static],
        &[],
        false,
        verify_opts(),
    ) {
        crate::spm_graph::SpmProductCheckOutcome::Fallback(msg) => {
            assert!(
                msg.contains("sharedpkg::Core")
                    && msg.contains("ExtraDyn.framework")
                    && msg.contains("Kit"),
                "unexpected ExtraDyn + CoreStatic fallback msg: {msg}"
            );
        }
        other => panic!("expected ExtraDyn + Kit->CoreStatic Fallback, got {other:?}"),
    }

    // 5d. Cross-package: App links `.dynamic` `TopDyn` (depends on automatic `SharedPkg.Core`),
    //     `Kit` links automatic `SharedPkg.Core` -> promotes `Core_*_PackageProduct` -> Ok!
    let app_topdyn = ResolvedPbxTarget {
        id: "HOST_TD".into(),
        name: "DemoApp".into(),
        product_name: "DemoApp".into(),
        product_type: "com.apple.product-type.application".into(),
        dependency_target_ids: vec!["KIT".into()],
        swift_package_products: vec![mk_dep("TopDyn", "toppkg", &top_pkg)],
        ..Default::default()
    };
    assert_eq!(
        crate::spm_graph::verify_pbx_spm_products_for_platform(
            &proj,
            &[&kit_core, &app_topdyn],
            &[],
            false,
            verify_opts(),
        ),
        crate::spm_graph::SpmProductCheckOutcome::Ok
    );

    // 5e. Both App and Kit link the SAME `.dynamic` `CoreDyn` -> 1 shared `CoreDyn.framework` -> SAFE!
    let kit_coredyn = ResolvedPbxTarget {
        id: "KIT_CD".into(),
        name: "Kit".into(),
        product_name: "Kit".into(),
        product_type: "com.apple.product-type.framework".into(),
        swift_package_products: vec![mk_dep("CoreDyn", "sharedpkg", &pkg_dir)],
        ..Default::default()
    };
    let app_coredyn = ResolvedPbxTarget {
        id: "HOST_CD".into(),
        name: "DemoApp".into(),
        product_name: "DemoApp".into(),
        product_type: "com.apple.product-type.application".into(),
        dependency_target_ids: vec!["KIT_CD".into()],
        swift_package_products: vec![mk_dep("CoreDyn", "sharedpkg", &pkg_dir)],
        ..Default::default()
    };
    assert_eq!(
        crate::spm_graph::verify_pbx_spm_products_for_platform(
            &proj,
            &[&kit_coredyn, &app_coredyn],
            &[],
            false,
            verify_opts(),
        ),
        crate::spm_graph::SpmProductCheckOutcome::Ok
    );

    // 5f. Separate processes (App -> ExtraDyn, AppEx -> CoreStatic) -> SAFE!
    let ext_t = ResolvedPbxTarget {
        id: "EXT_TR".into(),
        name: "DemoExt".into(),
        product_name: "DemoExt".into(),
        product_type: "com.apple.product-type.app-extension".into(),
        swift_package_products: vec![mk_dep("CoreStatic", "sharedpkg", &pkg_dir)],
        ..Default::default()
    };
    let app_ext_t = ResolvedPbxTarget {
        id: "HOST_EXT".into(),
        name: "DemoApp".into(),
        product_name: "DemoApp".into(),
        product_type: "com.apple.product-type.application".into(),
        dependency_target_ids: vec!["EXT_TR".into()],
        swift_package_products: vec![mk_dep("ExtraDyn", "sharedpkg", &pkg_dir)],
        ..Default::default()
    };
    assert_eq!(
        crate::spm_graph::verify_pbx_spm_products_for_platform(
            &proj,
            &[&ext_t, &app_ext_t],
            &[],
            false,
            verify_opts(),
        ),
        crate::spm_graph::SpmProductCheckOutcome::Ok
    );
}
