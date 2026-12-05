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
    // Active manifest selector follows SwiftPM's exact version-specificity rules:
    // Package@swift-<M>.<m>.<p>.swift > Package@swift-<M>.<m>.swift > Package@swift-<M>.swift > Package.swift.
    // Older minor-version manifests (e.g. Package@swift-6.2.swift on Swift 6.4.2) must NOT be picked.
    fs::write(ver_dir.join("Package.swift"), manifest).unwrap();
    fs::write(ver_dir.join("Package@swift-5.9.swift"), manifest).unwrap();
    fs::write(ver_dir.join("Package@swift-6.0.swift"), manifest).unwrap();
    fs::write(ver_dir.join("Package@swift-7.0.swift"), manifest).unwrap();
    let active_642 =
        select_active_package_swift_file(&ver_dir, "Apple Swift version 6.4.2 (swiftlang)");
    assert_eq!(
        active_642.file_name().and_then(|s| s.to_str()),
        Some("Package.swift"),
        "Swift 6.4.2 must fall back to Package.swift rather than Package@swift-6.2.swift or 6.0.swift"
    );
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
    // Precedence check: major < major.minor < major.minor.patch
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
    use crate::spm_graph::{verify_pbx_spm_products, SpmProductCheckOutcome};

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
                build_settings: Default::default(),
                settings_diagnostics: Vec::new(),
            }],
            unsupported_inputs: Vec::new(),
            sync_group_roots: Vec::new(),
            recursive_header_roots: Vec::new(),
            cocoapods_pods_root: None,
            available_configurations: Vec::new(),
        }
    };

    // 1. Missing transitive remote checkout must report MissingRemoteCheckouts.
    let proj_trans = make_proj(pkg_local.clone(), "LocalKit");
    let targets_ref: Vec<&ResolvedPbxTarget> = proj_trans.targets.iter().collect();
    let out = verify_pbx_spm_products(&proj_trans, &targets_ref, &[], true);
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

    let out_unresolved = verify_pbx_spm_products(&proj_bin, &targets_bin, &[], true);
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
    let out_still_missing = verify_pbx_spm_products(
        &proj_bin,
        &targets_bin,
        std::slice::from_ref(&sp_resolved),
        true,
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
    let out_present = verify_pbx_spm_products(
        &proj_bin,
        &targets_bin,
        std::slice::from_ref(&sp_resolved),
        true,
    );
    assert_eq!(out_present, SpmProductCheckOutcome::Ok);
}

#[test]
fn verify_pbx_spm_products_skips_unreferenced_plugins_and_binary_tools() {
    use crate::pbxproj_build::{PbxProject, PbxSwiftPackageProductDep, ResolvedPbxTarget};
    use crate::spm_graph::{verify_pbx_spm_products, SpmProductCheckOutcome};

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
            build_settings: Default::default(),
            settings_diagnostics: Vec::new(),
        }],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: Vec::new(),
    };

    let targets_ref: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();
    assert_eq!(
        verify_pbx_spm_products(&proj, &targets_ref, &[], true),
        SpmProductCheckOutcome::Ok,
        "unreferenced binaryTarget/plugin/testTarget/docc deps must not block Eligible"
    );
}

#[test]
fn verify_pbx_spm_products_local_remote_binary_target_auto_resolve_and_unreferenced_skip() {
    use crate::pbxproj_build::{PbxProject, PbxSwiftPackageProductDep, ResolvedPbxTarget};
    use crate::spm_graph::{verify_pbx_spm_products, SpmProductCheckOutcome};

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
            build_settings: Default::default(),
            settings_diagnostics: Vec::new(),
        }],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: Vec::new(),
    };

    let targets_ref: Vec<&ResolvedPbxTarget> = proj.targets.iter().collect();

    // 1. Before resolution: requests remote SPM resolve ONLY for reachable `LibSignalFFI`.
    match verify_pbx_spm_products(&proj, &targets_ref, &[], true) {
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
        verify_pbx_spm_products(&proj, &targets_ref, &[sp], true),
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

    // On Swift 6.4: neither 6.2 (older minor) nor 6.10/99.0 matches, so SwiftPM falls back to
    // `Package.swift` (matching real SwiftPM behavior for e.g. swift-huggingface on Swift 6.4.2).
    let g_64 = super::resolve::load_manifest_graph_for_swift_version(
        &pkg_dir,
        "Apple Swift version 6.4 (swiftlang-64)",
        false,
    )
    .expect("manifest must load");
    assert_eq!(g_64.package_name_ident.as_deref(), Some("basepkg"));
    assert!(!g_64.targets.contains_key("Target62"));
    assert!(!g_64.targets.contains_key("Target610"));
    assert!(!g_64.targets.contains_key("FutureTarget99"));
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
    };
    let targets_ref: Vec<&crate::pbxproj_build::ResolvedPbxTarget> = proj.targets.iter().collect();

    // `Nimble` is NOT checked out anywhere, yet `SignalRingRTC` resolves cleanly -> Ok!
    assert_eq!(
        verify_pbx_spm_products(&proj, &targets_ref, &[sp], true),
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
    };
    let targets_ref: Vec<&crate::pbxproj_build::ResolvedPbxTarget> = proj.targets.iter().collect();

    // `ocmock` is NOT checked out anywhere, yet `FirebaseAnalytics` -> `FirebaseCore` ->
    // `GoogleUtilities` resolves cleanly without pulling in `.testTarget`-only `ocmock`!
    assert_eq!(
        verify_pbx_spm_products(&proj, &targets_ref, &[sp], true),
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

    // 1. Fresh (<2s old) file hits in-session unconditionally on repeat lookups!
    assert!(sc.file_uses_appintents(&fresh, detector));
    assert_eq!(detector_calls.load(Ordering::Relaxed), 1);
    assert!(sc.file_uses_appintents(&fresh, detector));
    assert_eq!(
        detector_calls.load(Ordering::Relaxed),
        1,
        "repeat lookup on fresh file within the same build session must hit in-memory cache"
    );

    let (len1, h1) = sc.hash_file(&fresh).unwrap();
    let (_, _) = sc.hash_file(&aged).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Strip read permission without altering (len, mtime, ino, dev): an in-session hit MUST
        // succeed without opening the file!
        fs::set_permissions(&fresh, fs::Permissions::from_mode(0o000)).unwrap();
        let res = sc.hash_file(&fresh);
        fs::set_permissions(&fresh, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            res.expect("fresh in-session hash_file must not re-read disk"),
            (len1, h1)
        );
    }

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

    // 3. Disk-loaded aged entry hits without re-reading disk.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let expected_aged = sc.hash_file(&aged).unwrap();
        fs::set_permissions(&aged, fs::Permissions::from_mode(0o000)).unwrap();
        let hit_res = sc2.hash_file(&aged);
        fs::set_permissions(&aged, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            hit_res.expect("aged disk-loaded entry must hit without re-reading disk"),
            expected_aged
        );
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
