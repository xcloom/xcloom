use super::*;
use std::fs;
use std::path::Path;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};

fn write_pbxproj_with_local_pkg(xp_dir: &Path, rel_pkg: &str) {
    fs::create_dir_all(xp_dir).unwrap();
    let pbx = format!(
        "// !$*UTF8*$!\n{{\nobjects = {{\n  A1 = {{ isa = XCLocalSwiftPackageReference; relativePath = \"{rel_pkg}\"; }};\n}};\n}}\n"
    );
    fs::write(xp_dir.join("project.pbxproj"), pbx).unwrap();
}

#[test]
fn trusted_confine_honors_explicit_workspace_root_and_blocks_untrusted_pr() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("workspace");
    let app_dir = root.join("apps/sample/ios");
    let pkg_dir = root.join("packages/SharedKit");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    let xp = app_dir.join("Sample.xcodeproj");
    write_pbxproj_with_local_pkg(&xp, "../../../packages/SharedKit");

    let cfg = XCLoomRepoConfig {
        workspace_root: "../../..".into(),
        ..Default::default()
    };

    let trusted = resolve_trusted_project_confine_root(&app_dir, &xp, Some(&cfg), false);
    assert_eq!(trusted, fs::canonicalize(&root).unwrap());

    let untrusted = resolve_trusted_project_confine_root(&app_dir, &xp, Some(&cfg), true);
    assert_eq!(untrusted, fs::canonicalize(&app_dir).unwrap());
}

#[test]
fn trusted_confine_infers_non_git_monorepo_parent_local_spm_without_config() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("factory");
    let app_dir = root.join("apps/sample/ios");
    let pkg_dir = root.join("packages/SharedKit");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    let xp = app_dir.join("Sample.xcodeproj");
    write_pbxproj_with_local_pkg(&xp, "../../../packages/SharedKit");

    let trusted = resolve_trusted_project_confine_root(&app_dir, &xp, None, false);
    assert_eq!(trusted, fs::canonicalize(&root).unwrap());
    // The local build passes the directory holding the project (`--repo ios`), not the
    // `.xcodeproj` itself.
    let from_dir = resolve_trusted_project_confine_root(&app_dir, &app_dir, None, false);
    assert_eq!(from_dir, fs::canonicalize(&root).unwrap());
}

#[test]
fn trusted_confine_rejects_excessive_parent_traversal_or_system_root() {
    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("a/b/c/d/e/app");
    let xp = app_dir.join("App.xcodeproj");
    write_pbxproj_with_local_pkg(&xp, "../../../../../../outside");

    let bad_cfg = XCLoomRepoConfig {
        workspace_root: "/".into(),
        ..Default::default()
    };

    let resolved = resolve_trusted_project_confine_root(&app_dir, &xp, Some(&bad_cfg), false);
    assert_eq!(resolved, fs::canonicalize(&app_dir).unwrap());
}

#[test]
fn preflight_allows_release_and_custom_configs_for_build_and_keeps_archive_fallback() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("RelApp");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/App.swift"),
        "@main struct RelApp { static func main() {} }\n",
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        "name: RelApp\noptions:\n  bundleIdPrefix: com.example\nconfigs:\n  Debug: debug\n  Release: release\n  Staging: release\ntargets:\n  RelApp:\n    type: application\n    platform: iOS\n    deploymentTarget: \"17.0\"\n    sources:\n      - path: Sources\n    settings:\n      base:\n        PRODUCT_BUNDLE_IDENTIFIER: com.example.relapp\n      configs:\n        Debug:\n          SWIFT_ACTIVE_COMPILATION_CONDITIONS: DEBUG\n        Release:\n          SWIFT_ACTIVE_COMPILATION_CONDITIONS: RELEASE_FLAG\n        Staging:\n          SWIFT_ACTIVE_COMPILATION_CONDITIONS: STAGING_FLAG\n",
    )
    .unwrap();

    for cfg in ["Debug", "Release", "Staging"] {
        assert_eq!(
            preflight_direct_macos_eligibility(
                &repo,
                None,
                "RelApp",
                ApplePlatform::IosSimulator,
                cfg,
                "build",
                false,
                false,
                false,
                &[],
            ),
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeGen,
            },
            "expected config '{cfg}' to be eligible for local direct build"
        );
    }
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "RelApp",
            ApplePlatform::IosSimulator,
            "Release",
            "archive",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Fallback { ref reason } if reason.contains("archive")
    ));
}
