use super::*;
use tempfile::TempDir;

#[test]
fn parses_package_resolved_v1_v2_v3_and_normalizes_urls() {
    let v1 = br#"{
          "object": {
            "pins": [
              {
                "package": "KeychainSwift",
                "repositoryURL": "git@github.com:evgenyneu/keychain-swift.git",
                "state": { "branch": null, "revision": "5E1B02B6A9DA1111111111111111111111111111", "version": "24.0.0" }
              }
            ]
          },
          "version": 1
        }"#;
    let v2 = br#"{
          "pins": [
            {
              "identity": "keychain-swift",
              "kind": "remoteSourceControl",
              "location": "https://user:secret@github.com/evgenyneu/keychain-swift.git/",
              "state": { "revision": "5e1b02b6a9da1111111111111111111111111111", "version": "24.0.0" }
            }
          ],
          "version": 2
        }"#;
    let v3 = br#"{
          "originHash": "deadbeef",
          "pins": [
            {
              "identity": "keychain-swift",
              "kind": "remoteSourceControl",
              "location": "https://github.com/evgenyneu/keychain-swift",
              "state": { "revision": "5e1b02b6a9da1111111111111111111111111111", "version": "24.0.0" }
            }
          ],
          "version": 3
        }"#;

    let p1 = parse_package_resolved_pins(v1).unwrap();
    let p2 = parse_package_resolved_pins(v2).unwrap();
    let p3 = parse_package_resolved_pins(v3).unwrap();
    assert_eq!(p1.len(), 1);
    assert_eq!(p1, p2);
    assert_eq!(p2, p3);
    assert_eq!(p1[0].identity, "keychain-swift");
    assert_eq!(p1[0].location, "github.com/evgenyneu/keychain-swift");
    assert_eq!(p1[0].revision, "5e1b02b6a9da1111111111111111111111111111");
}

#[test]
fn two_different_repos_sharing_a_pin_derive_identical_pin_scope_and_distinct_project_scopes() {
    let td = TempDir::new().unwrap();
    let repo_a = td.path().join("icecubes-clone");
    let repo_b = td.path().join("swiftfin-clone");

    let pr_a = repo_a
        .join("IceCubesApp.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
    let pr_b =
        repo_b.join("Swiftfin.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
    fs::create_dir_all(pr_a.parent().unwrap()).unwrap();
    fs::create_dir_all(pr_b.parent().unwrap()).unwrap();

    fs::write(
            &pr_a,
            r#"{
              "pins": [
                {
                  "identity": "keychain-swift",
                  "kind": "remoteSourceControl",
                  "location": "https://github.com/evgenyneu/keychain-swift.git",
                  "state": { "revision": "5e1b02b6a9da1234567890abcdef1234567890ab", "version": "24.0.0" }
                },
                {
                  "identity": "only-in-repo-a",
                  "kind": "remoteSourceControl",
                  "location": "https://github.com/example/only-a.git",
                  "state": { "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "version": "1.0.0" }
                }
              ],
              "version": 2
            }"#,
        )
        .unwrap();

    fs::write(
            &pr_b,
            r#"{
              "pins": [
                {
                  "identity": "keychain-swift",
                  "kind": "remoteSourceControl",
                  "location": "git@github.com:evgenyneu/keychain-swift.git",
                  "state": { "revision": "5e1b02b6a9da1234567890abcdef1234567890ab", "version": "24.0.0" }
                },
                {
                  "identity": "only-in-repo-b",
                  "kind": "remoteSourceControl",
                  "location": "https://github.com/example/only-b.git",
                  "state": { "revision": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "version": "2.0.0" }
                }
              ],
              "version": 3
            }"#,
        )
        .unwrap();

    let plan_a = compute_direct_cas_scope_plan(
        &repo_a,
        "fp-repo-a",
        "project",
        "16C5032a",
        "swift 6.2",
        "22C150",
        "ios-simulator",
        "Debug",
        None,
    );
    let plan_b = compute_direct_cas_scope_plan(
        &repo_b,
        "fp-repo-b",
        "project",
        "16C5032a",
        "swift 6.2",
        "22C150",
        "ios-simulator",
        "Debug",
        None,
    );

    assert_ne!(plan_a.project_scope_key, plan_b.project_scope_key);
    assert_ne!(
        plan_a.package_resolved_scope_key, plan_b.package_resolved_scope_key,
        "different total pin graphs must produce different monolithic Package.resolved scopes"
    );

    let kc_a = plan_a
        .spm_pin_scopes
        .iter()
        .find(|p| p.pin.identity == "keychain-swift")
        .unwrap();
    let kc_b = plan_b
        .spm_pin_scopes
        .iter()
        .find(|p| p.pin.identity == "keychain-swift")
        .unwrap();
    assert_eq!(
            kc_a.scope_key, kc_b.scope_key,
            "shared external pin across two distinct repos MUST derive the exact same per-pin scope key"
        );

    // Changing revision, SDK build, Xcode build, configuration, or flags MUST invalidate the scope key.
    let mut diff_rev = kc_a.pin.clone();
    diff_rev.revision = "ffffffffffffffffffffffffffffffffffffffff".into();
    assert_ne!(
        kc_a.scope_key,
        compute_spm_pin_scope_key(
            "16C5032a",
            "swift 6.2",
            "22C150",
            "ios-simulator",
            "Debug",
            &diff_rev
        )
    );
    assert_ne!(
        kc_a.scope_key,
        compute_spm_pin_scope_key(
            "16C5032a",
            "swift 6.2",
            "22D999",
            "ios-simulator",
            "Debug",
            &kc_a.pin
        )
    );
    assert_ne!(
        kc_a.scope_key,
        compute_spm_pin_scope_key(
            "16C5032a",
            "swift 6.2",
            "22C150",
            "ios-simulator",
            "Release",
            &kc_a.pin
        )
    );
    assert_ne!(
        kc_a.scope_key,
        compute_spm_pin_scope_key_with_flags(
            "16C5032a",
            "swift 6.2",
            "22C150",
            "ios-simulator",
            "Debug",
            &kc_a.pin,
            Some("custom-flags-fp"),
        )
    );
}

#[test]
fn attributor_shares_only_verified_external_spm_entries_and_blocks_local_leakage() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("repo-a");
    let sp_dir = td.path().join("DerivedData/SourcePackages");
    let cas = td.path().join("direct-cas");

    // Local SwiftPM package inside repo (MUST NOT leak).
    let local_pkg = repo.join("Packages/SecretLocalKit");
    fs::create_dir_all(&local_pkg).unwrap();
    fs::write(
        local_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SecretLocalKit",
    targets: [.target(name: "SecretLocalCore")]
)
"#,
    )
    .unwrap();

    // External checkout under SourcePackages/checkouts/keychain-swift
    let ext_checkout = sp_dir.join("checkouts/keychain-swift");
    fs::create_dir_all(&ext_checkout).unwrap();
    fs::write(
        ext_checkout.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "KeychainSwift",
    targets: [
        .target(name: "KeychainSwift"),
        .macro(name: "KeychainMacros")
    ]
)
"#,
    )
    .unwrap();

    let pin = ResolvedSpmPin {
        identity: "keychain-swift".into(),
        location: "github.com/evgenyneu/keychain-swift".into(),
        revision: "5e1b02b6a9da1234567890abcdef1234567890ab".into(),
        version: Some("24.0.0".into()),
        branch: None,
    };
    let pin_scope = compute_spm_pin_scope_key(
        "16C5032a",
        "swift 6.2",
        "22C150",
        "ios-simulator",
        "Debug",
        &pin,
    );

    // Populate CAS entries:
    // 1. External spm-mod (KeychainSwift) -> SHARED
    let k_ext_mod = "1111111111111111111111111111111111111111111111111111111111111111";
    let ext_mod_dir = cas.join("spm-mod").join(k_ext_mod);
    fs::create_dir_all(&ext_mod_dir).unwrap();
    fs::write(
        ext_mod_dir.join("spm-meta.json"),
        r#"{"key":"1111","module_name":"KeychainSwift"}"#,
    )
    .unwrap();

    // 2. Repo-local spm-mod (SecretLocalCore) -> BLOCKED
    let k_loc_mod = "2222222222222222222222222222222222222222222222222222222222222222";
    let loc_mod_dir = cas.join("spm-mod").join(k_loc_mod);
    fs::create_dir_all(&loc_mod_dir).unwrap();
    fs::write(
        loc_mod_dir.join("spm-meta.json"),
        r#"{"key":"2222","module_name":"SecretLocalCore"}"#,
    )
    .unwrap();

    // 3. External host-macro (KeychainMacros) -> SHARED
    let k_ext_macro = "3333333333333333333333333333333333333333333333333333333333333333";
    let ext_macro_dir = cas.join("host-macros").join(k_ext_macro).join("staged");
    fs::create_dir_all(&ext_macro_dir).unwrap();
    fs::write(ext_macro_dir.join("KeychainMacros"), b"macro-bin").unwrap();

    // 4. External spm-dump (KeychainSwift) -> SHARED
    let k_ext_dump = "4444444444444444444444444444444444444444444444444444444444444444.json";
    fs::create_dir_all(cas.join("spm-dump")).unwrap();
    let ext_dump_path = cas.join("spm-dump").join(k_ext_dump);
    fs::write(
        &ext_dump_path,
        r#"{"name":"KeychainSwift","dependencies":[],"targets":[{"name":"KeychainSwift"}]}"#,
    )
    .unwrap();

    // 5. Local path-dep spm-dump -> BLOCKED
    let k_loc_dump = "5555555555555555555555555555555555555555555555555555555555555555.json";
    let loc_dump_path = cas.join("spm-dump").join(k_loc_dump);
    fs::write(
            &loc_dump_path,
            r#"{"name":"KeychainSwift","dependencies":[{"fileSystem":[{"path":"/tmp/local"}]}],"targets":[]}"#,
        )
        .unwrap();

    // 6. App clang/*.o -> BLOCKED
    let k_clang = "6666666666666666666666666666666666666666666666666666666666666666.o";
    fs::create_dir_all(cas.join("clang")).unwrap();
    let clang_path = cas.join("clang").join(k_clang);
    fs::write(&clang_path, b"app-private-obj").unwrap();

    let entries = vec![
        DirectCasLocalEntry {
            bucket: "spm-mod".into(),
            key: k_ext_mod.into(),
            path: ext_mod_dir,
            size_bytes: 64,
        },
        DirectCasLocalEntry {
            bucket: "spm-mod".into(),
            key: k_loc_mod.into(),
            path: loc_mod_dir,
            size_bytes: 64,
        },
        DirectCasLocalEntry {
            bucket: "host-macros".into(),
            key: k_ext_macro.into(),
            path: cas.join("host-macros").join(k_ext_macro),
            size_bytes: 64,
        },
        DirectCasLocalEntry {
            bucket: "spm-dump".into(),
            key: k_ext_dump.into(),
            path: ext_dump_path,
            size_bytes: 64,
        },
        DirectCasLocalEntry {
            bucket: "spm-dump".into(),
            key: k_loc_dump.into(),
            path: loc_dump_path,
            size_bytes: 64,
        },
        DirectCasLocalEntry {
            bucket: "clang".into(),
            key: k_clang.into(),
            path: clang_path,
            size_bytes: 64,
        },
    ];

    let ctx = SpmAttributionContext {
        repo_root: repo,
        cloned_source_packages_dirs: vec![sp_dir],
        spm_pin_scopes: vec![SpmPinScope {
            pin,
            scope_key: pin_scope.clone(),
        }],
    };
    let attr = SpmEntryAttributor::build(&ctx, &entries);

    assert_eq!(
        attr.attribute_entry(&entries[0]).as_deref(),
        Some(pin_scope.as_str())
    );
    assert_eq!(
        attr.attribute_entry(&entries[1]),
        None,
        "local spm-mod must never leak"
    );
    assert_eq!(
        attr.attribute_entry(&entries[2]).as_deref(),
        Some(pin_scope.as_str())
    );
    assert_eq!(
        attr.attribute_entry(&entries[3]).as_deref(),
        Some(pin_scope.as_str())
    );
    assert_eq!(
        attr.attribute_entry(&entries[4]),
        None,
        "fileSystem-dep spm-dump must never leak"
    );
    assert_eq!(
        attr.attribute_entry(&entries[5]),
        None,
        "app clang/*.o must never leak"
    );
}
