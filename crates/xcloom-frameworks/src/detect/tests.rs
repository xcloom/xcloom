use super::xcode_scan::inspect_container_app_signals;
use super::*;
use proptest::prelude::*;
use tempfile::TempDir;

fn write_file(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, body).unwrap();
}

#[test]
fn native_root_container_keeps_workspace_schemes_visible() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let nested = Path::new("ios/Store.xcodeproj");
    write_file(&root, "ios/Store.xcodeproj/project.pbxproj", "{}");
    write_file(
        &root,
        "Store.xcworkspace/contents.xcworkspacedata",
        r#"<Workspace><FileRef location="group:ios/Store.xcodeproj"/></Workspace>"#,
    );

    let native = detect_project(&root).unwrap();
    assert_eq!(native.framework, FrameworkKind::NativeXcode);
    assert_eq!(
        native.workspace_or_project,
        Some(root.join("Store.xcworkspace"))
    );
    assert_eq!(native.ios_dir.as_deref(), Some(root.as_path()));

    let explicit = detect_project_for_container(&root, Some(nested)).unwrap();
    assert_eq!(explicit.workspace_or_project, Some(root.join(nested)));
    assert_eq!(explicit.ios_dir, Some(root.join("ios")));

    write_file(&root, "ios/Podfile", "platform :ios, '15.0'\n");
    let pods = detect_project(&root).unwrap();
    assert_eq!(pods.framework, FrameworkKind::CocoaPodsOnly);
    assert_eq!(pods.workspace_or_project, Some(root.join(nested)));
    assert_eq!(pods.ios_dir, Some(root.join("ios")));
    write_file(
        &root,
        "package.json",
        r#"{"dependencies":{"react-native":"0.76.0"}}"#,
    );
    let rn = detect_project(&root).unwrap();
    assert_eq!(rn.framework, FrameworkKind::ReactNative);
    assert_eq!(rn.workspace_or_project, Some(root.join(nested)));
}

#[test]
fn native_nested_ios_workspace_beats_root_xcodeproj() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().canonicalize().unwrap();
    write_file(&root, "Tools.xcodeproj/project.pbxproj", "{}");
    write_file(
        &root,
        "ios/App.xcworkspace/contents.xcworkspacedata",
        r#"<Workspace><FileRef location="group:App.xcodeproj"/></Workspace>"#,
    );
    write_file(&root, "ios/App.xcodeproj/project.pbxproj", "{}");

    let det = detect_project(&root).unwrap();
    assert_eq!(det.framework, FrameworkKind::NativeXcode);
    assert_eq!(
        det.workspace_or_project,
        Some(root.join("ios/App.xcworkspace"))
    );
    assert_eq!(det.ios_dir, Some(root.join("ios")));
}

#[test]
fn detects_react_native_with_missing_prereqs() {
    let dir = TempDir::new().unwrap();
    write_file(
        dir.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(dir.path(), "yarn.lock", "# yarn lockfile v1\n");
    write_file(dir.path(), "ios/Podfile", "platform :ios, '15.0'\n");
    write_file(dir.path(), "ios/Podfile.lock", "PODS:\n  - Hermes (1.0)\n");
    write_file(
        dir.path(),
        "ios/App.xcworkspace/contents.xcworkspacedata",
        "<Workspace version=\"1.0\"></Workspace>\n",
    );

    let det = detect_project(dir.path()).unwrap();
    assert_eq!(det.framework, FrameworkKind::ReactNative);
    assert_eq!(det.js_package_manager, Some(JsPackageManager::Yarn));
    assert!(det.js_lockfile.as_ref().unwrap().ends_with("yarn.lock"));
    assert!(det.podfile.as_ref().unwrap().ends_with("ios/Podfile"));
    assert!(det
        .workspace_or_project
        .as_ref()
        .unwrap()
        .ends_with("App.xcworkspace"));

    let codes: Vec<&str> = det
        .missing_prerequisites
        .iter()
        .map(|p| p.code.as_str())
        .collect();
    assert!(codes.contains(&"missing_node_modules"));
    assert!(codes.contains(&"missing_pods_dir"));
}

#[test]
fn detects_expo_over_react_native_when_ios_absent() {
    let dir = TempDir::new().unwrap();
    write_file(
        dir.path(),
        "package.json",
        r#"{"name":"expoapp","dependencies":{"expo":"~52.0.0","react-native":"0.76.0"}}"#,
    );
    write_file(dir.path(), "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");

    let det = detect_project(dir.path()).unwrap();
    assert_eq!(det.framework, FrameworkKind::Expo);
    assert_eq!(det.js_package_manager, Some(JsPackageManager::Pnpm));
    assert!(det.ios_dir.is_none());

    let codes: Vec<&str> = det
        .missing_prerequisites
        .iter()
        .map(|p| p.code.as_str())
        .collect();
    assert!(codes.contains(&"missing_expo_ios_dir"));
    assert!(codes.contains(&"missing_node_modules"));
}

#[test]
fn detects_flutter_and_generated_xcconfig_prerequisite() {
    let dir = TempDir::new().unwrap();
    write_file(
        dir.path(),
        "pubspec.yaml",
        "name: my_flutter\ndependencies:\n  flutter:\n    sdk: flutter\n",
    );
    fs::create_dir_all(dir.path().join("ios/Flutter")).unwrap();
    write_file(
        dir.path(),
        "ios/Runner.xcworkspace/contents.xcworkspacedata",
        "<Workspace version=\"1.0\"></Workspace>\n",
    );
    write_file(dir.path(), "ios/Podfile", "platform :ios, '14.0'\n");
    write_file(dir.path(), "ios/Podfile.lock", "PODS:\n");
    write_file(dir.path(), "ios/Pods/Manifest.lock", "PODS:\n");

    let det = detect_project(dir.path()).unwrap();
    assert_eq!(det.framework, FrameworkKind::Flutter);
    assert!(det.pubspec_yaml.is_some());
    assert!(det.flutter_generated_xcconfig.is_none());
    assert_eq!(det.missing_prerequisites.len(), 1);
    assert_eq!(
        det.missing_prerequisites[0].code,
        "missing_flutter_generated_xcconfig"
    );

    // Once Generated.xcconfig exists, prerequisites are satisfied.
    write_file(
        dir.path(),
        "ios/Flutter/Generated.xcconfig",
        "FLUTTER_ROOT=/opt/flutter\n",
    );
    let det2 = detect_project(dir.path()).unwrap();
    assert!(det2.flutter_generated_xcconfig.is_some());
    assert!(det2.missing_prerequisites.is_empty());
}

#[test]
fn detects_kmp_with_gradle_wrapper_and_ios_app() {
    let dir = TempDir::new().unwrap();
    write_file(dir.path(), "gradlew", "#!/bin/sh\n");
    write_file(
        dir.path(),
        "shared/build.gradle.kts",
        "plugins { kotlin(\"multiplatform\") }\nkotlin { iosSimulatorArm64() }\n",
    );
    write_file(
        dir.path(),
        "iosApp/iosApp.xcodeproj/project.pbxproj",
        "// !$*UTF8*$!\n",
    );

    let det = detect_project(dir.path()).unwrap();
    assert_eq!(det.framework, FrameworkKind::Kmp);
    assert!(det.gradle_wrapper.is_some());
    assert!(det.ios_dir.as_ref().unwrap().ends_with("iosApp"));
    assert!(det
        .workspace_or_project
        .as_ref()
        .unwrap()
        .ends_with("iosApp.xcodeproj"));
    assert!(det.missing_prerequisites.is_empty());
}

#[test]
fn detects_cocoapods_only_and_stale_manifest() {
    let dir = TempDir::new().unwrap();
    write_file(dir.path(), "Podfile", "target 'App' do\nend\n");
    write_file(dir.path(), "Podfile.lock", "PODS:\n  - Alamofire (5.9.1)\n");
    write_file(
        dir.path(),
        "Pods/Manifest.lock",
        "PODS:\n  - Alamofire (5.8.0)\n",
    );
    write_file(
        dir.path(),
        "App.xcworkspace/contents.xcworkspacedata",
        "<Workspace version=\"1.0\"></Workspace>\n",
    );

    let det = detect_project(dir.path()).unwrap();
    assert_eq!(det.framework, FrameworkKind::CocoaPodsOnly);
    assert!(det
        .missing_prerequisites
        .iter()
        .any(|p| p.code == "stale_pods_manifest"));
}

#[test]
fn detects_native_xcode_and_native_swiftpm() {
    let xcode_dir = TempDir::new().unwrap();
    write_file(
        xcode_dir.path(),
        "MyApp.xcodeproj/project.pbxproj",
        "// !$*UTF8*$!\n",
    );
    let det_xcode = detect_project(xcode_dir.path()).unwrap();
    assert_eq!(det_xcode.framework, FrameworkKind::NativeXcode);
    assert!(det_xcode.missing_prerequisites.is_empty());

    let spm_dir = TempDir::new().unwrap();
    write_file(
        spm_dir.path(),
        "Package.swift",
        "// swift-tools-version: 6.0\nimport PackageDescription\n",
    );
    let det_spm = detect_project(spm_dir.path()).unwrap();
    assert_eq!(det_spm.framework, FrameworkKind::NativeSwiftPm);
    assert!(det_spm.package_swift.is_some());
    assert!(det_spm.missing_prerequisites.is_empty());
}

#[test]
fn detects_all_four_js_lockfiles_with_deterministic_precedence() {
    let dir = TempDir::new().unwrap();
    write_file(
        dir.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
    );
    fs::create_dir_all(dir.path().join("node_modules")).unwrap();
    write_file(dir.path(), "package-lock.json", "{}");
    assert_eq!(
        detect_project(dir.path()).unwrap().js_package_manager,
        Some(JsPackageManager::Npm)
    );

    write_file(dir.path(), "bun.lock", "{}");
    assert_eq!(
        detect_project(dir.path()).unwrap().js_package_manager,
        Some(JsPackageManager::Bun)
    );

    write_file(dir.path(), "yarn.lock", "");
    assert_eq!(
        detect_project(dir.path()).unwrap().js_package_manager,
        Some(JsPackageManager::Yarn)
    );

    write_file(dir.path(), "pnpm-lock.yaml", "");
    assert_eq!(
        detect_project(dir.path()).unwrap().js_package_manager,
        Some(JsPackageManager::Pnpm)
    );

    // Explicit packageManager hint overrides default precedence when that lockfile exists.
    write_file(
        dir.path(),
        "package.json",
        r#"{"name":"app","packageManager":"bun@1.2.0","dependencies":{"react-native":"0.76.0"}}"#,
    );
    assert_eq!(
        detect_project(dir.path()).unwrap().js_package_manager,
        Some(JsPackageManager::Bun)
    );
}

#[cfg(unix)]
#[test]
fn rejects_symlink_escaping_repo_root() {
    use std::os::unix::fs::symlink;

    let outer = TempDir::new().unwrap();
    let outside_file = outer.path().join("secret-podfile");
    fs::write(&outside_file, "platform :ios, '16.0'\n").unwrap();

    let repo = outer.path().join("repo");
    fs::create_dir_all(repo.join("ios")).unwrap();
    symlink(&outside_file, repo.join("ios/Podfile")).unwrap();

    let err = detect_project(&repo).unwrap_err();
    assert!(
        matches!(err, DetectError::SymlinkEscape { .. }),
        "expected SymlinkEscape, got {err:?}"
    );

    // Also test dangling symlink escaping repo root.
    let repo2 = outer.path().join("repo2");
    fs::create_dir_all(&repo2).unwrap();
    symlink(
        "/nonexistent/outside/package.json",
        repo2.join("package.json"),
    )
    .unwrap();
    let err2 = detect_project(&repo2).unwrap_err();
    assert!(
        matches!(err2, DetectError::SymlinkEscape { .. }),
        "expected SymlinkEscape for dangling link, got {err2:?}"
    );
}

#[test]
fn returns_unrecognized_for_empty_directory() {
    let dir = TempDir::new().unwrap();
    let err = detect_project(dir.path()).unwrap_err();
    assert!(matches!(err, DetectError::UnrecognizedProject { .. }));
}

#[test]
fn p1_04_9_detects_bun_lockb_and_bun_lock() {
    let dir = TempDir::new().unwrap();
    write_file(
        dir.path(),
        "package.json",
        r#"{"name":"bun-rn","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(dir.path(), "bun.lockb", "binary-bun-lockfile");

    let det = detect_project(dir.path()).unwrap();
    assert_eq!(det.framework, FrameworkKind::ReactNative);
    assert_eq!(det.js_package_manager, Some(JsPackageManager::Bun));
    assert!(
        det.js_lockfile.as_ref().unwrap().ends_with("bun.lockb"),
        "expected bun.lockb, got {:?}",
        det.js_lockfile
    );

    // When both bun.lock and bun.lockb exist, bun.lock wins deterministically.
    write_file(dir.path(), "bun.lock", "{}");
    let det2 = detect_project(dir.path()).unwrap();
    assert_eq!(det2.js_package_manager, Some(JsPackageManager::Bun));
    assert!(det2.js_lockfile.as_ref().unwrap().ends_with("bun.lock"));
}

#[test]
fn p1_04_9_detects_monorepo_parent_lockfile_and_stops_at_git_root() {
    let outer = TempDir::new().unwrap();
    // Plant an unrelated lockfile outside the git repo to verify traversal stops at `.git`.
    write_file(outer.path(), "yarn.lock", "# outer\n");

    let mono = outer.path().join("monorepo");
    fs::create_dir_all(mono.join(".git")).unwrap();
    write_file(
        &mono,
        "pnpm-workspace.yaml",
        "packages:\n  - 'apps/*'\n  - 'packages/*'\n",
    );
    let pnpm_lock =
        "lockfileVersion: '9.0'\npackages:\n  react-native@0.76.0:\n    resolution: {}\n";
    write_file(&mono, "pnpm-lock.yaml", pnpm_lock);
    write_file(&mono, "node_modules/.pnpm/lock.yaml", pnpm_lock);
    write_file(&mono, "node_modules/.modules.yaml", "layoutVersion: 5\n");

    let mobile = mono.join("apps/mobile");
    write_file(
        &mobile,
        "package.json",
        r#"{"name":"mobile","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(&mobile, "ios/Podfile", "platform :ios, '16.0'\n");
    write_file(&mobile, "ios/Podfile.lock", "PODS:\n");
    write_file(&mobile, "ios/Pods/Manifest.lock", "PODS:\n");

    let det = detect_project(&mobile).unwrap();
    assert_eq!(det.framework, FrameworkKind::ReactNative);
    assert_eq!(det.js_package_manager, Some(JsPackageManager::Pnpm));
    assert_eq!(
        det.js_lockfile,
        Some(fs::canonicalize(mono.join("pnpm-lock.yaml")).unwrap())
    );
    assert_eq!(det.workspace_root, Some(fs::canonicalize(&mono).unwrap()));
    assert_eq!(
        det.node_modules_dir,
        Some(fs::canonicalize(mono.join("node_modules")).unwrap())
    );
    assert!(
        det.missing_prerequisites.is_empty(),
        "expected no missing prerequisites in synced monorepo, got {:?}",
        det.missing_prerequisites
    );

    // A separate git repo without its own lockfile must NOT walk past `.git` to `outer/yarn.lock`.
    let isolated = outer.path().join("isolated-repo");
    fs::create_dir_all(isolated.join(".git")).unwrap();
    let pkg = isolated.join("apps/app");
    write_file(
        &pkg,
        "package.json",
        r#"{"name":"isolated","dependencies":{"react-native":"0.76.0"}}"#,
    );
    let det_iso = detect_project(&pkg).unwrap();
    assert!(
        det_iso.js_lockfile.is_none(),
        "lockfile search must not escape past .git boundary: {:?}",
        det_iso.js_lockfile
    );

    // Fix C: When `canonical_root` ITSELF has `.git` and no lockfile, NEVER escape
    // to an outer directory's `package-lock.json`!
    let outer_npm = TempDir::new().unwrap();
    write_file(outer_npm.path(), "package.json", r#"{"name":"outer"}"#);
    write_file(outer_npm.path(), "package-lock.json", "{}");
    let inner_repo = outer_npm.path().join("repo");
    fs::create_dir_all(inner_repo.join(".git")).unwrap();
    write_file(
        &inner_repo,
        "package.json",
        r#"{"name":"inner-rn","dependencies":{"react-native":"0.76.0"}}"#,
    );
    let det_inner = detect_project(&inner_repo).unwrap();
    assert!(
        det_inner.js_lockfile.is_none(),
        "git repo root must never inherit outer directory's package-lock.json: {:?}",
        det_inner.js_lockfile
    );
    assert!(
        det_inner.workspace_root.is_none(),
        "git repo root must never adopt outer directory as workspace_root: {:?}",
        det_inner.workspace_root
    );
    assert!(det_inner
        .missing_prerequisites
        .iter()
        .any(|p| p.code == "missing_js_lockfile"));

    // P2 #4: Non-git unpacked tarball/archive directory (`c3/repo/` with NO `.git`)
    // MUST NOT escape into an unrelated parent `c3/package-lock.json` when `c3/` does
    // not declare a JS workspace!
    let c3 = TempDir::new().unwrap();
    write_file(c3.path(), "package.json", r#"{"name":"unrelated-outer"}"#);
    write_file(c3.path(), "package-lock.json", "{}");
    let tarball_repo = c3.path().join("repo");
    write_file(
        &tarball_repo,
        "package.json",
        r#"{"name":"tarball-rn","dependencies":{"react-native":"0.76.0"}}"#,
    );
    let det_tarball = detect_project(&tarball_repo).unwrap();
    assert!(
        det_tarball.js_lockfile.is_none(),
        "non-git archive dir must not inherit unrelated parent package-lock.json: {:?}",
        det_tarball.js_lockfile
    );
    assert!(
        det_tarball.workspace_root.is_none(),
        "non-git archive dir must not adopt non-workspace parent as workspace_root: {:?}",
        det_tarball.workspace_root
    );
}

#[test]
fn p1_04_9_detects_flutter_module_dot_ios_and_add_to_app_hybrid_host() {
    // 1. Flutter module using hidden `.ios/` directory.
    let mod_dir = TempDir::new().unwrap();
    write_file(
            mod_dir.path(),
            "pubspec.yaml",
            "name: my_mod\ndependencies:\n  flutter:\n    sdk: flutter\nflutter:\n  module:\n    iosBundleIdentifier: com.test.myMod\n",
        );
    fs::create_dir_all(mod_dir.path().join(".ios/Flutter")).unwrap();
    write_file(
        mod_dir.path(),
        ".ios/Runner.xcworkspace/contents.xcworkspacedata",
        "<Workspace version=\"1.0\"></Workspace>\n",
    );
    write_file(mod_dir.path(), ".ios/Podfile", "platform :ios, '15.0'\n");
    write_file(mod_dir.path(), ".ios/Podfile.lock", "PODS:\n");
    write_file(mod_dir.path(), ".ios/Pods/Manifest.lock", "PODS:\n");
    write_file(
        mod_dir.path(),
        ".ios/Flutter/Generated.xcconfig",
        "FLUTTER_ROOT=/opt/flutter\n",
    );

    let det_mod = detect_project(mod_dir.path()).unwrap();
    assert_eq!(det_mod.framework, FrameworkKind::Flutter);
    assert!(det_mod.is_flutter_module);
    assert!(!det_mod.is_flutter_add_to_app);
    assert!(det_mod.ios_dir.as_ref().unwrap().ends_with(".ios"));
    assert!(det_mod.podfile.as_ref().unwrap().ends_with(".ios/Podfile"));
    assert!(det_mod
        .workspace_or_project
        .as_ref()
        .unwrap()
        .ends_with("Runner.xcworkspace"));
    assert!(det_mod
        .flutter_generated_xcconfig
        .as_ref()
        .unwrap()
        .ends_with(".ios/Flutter/Generated.xcconfig"));
    assert!(det_mod.missing_prerequisites.is_empty());

    // 2. Flutter add-to-app hybrid iOS host (no root pubspec.yaml, Podfile loads podhelper.rb).
    let host_dir = TempDir::new().unwrap();
    write_file(
        host_dir.path(),
        "HostApp.xcodeproj/project.pbxproj",
        "// !$*UTF8*$!\n",
    );
    write_file(
            host_dir.path(),
            "Podfile",
            "platform :ios, '15.0'\nflutter_application_path = 'my_flutter'\nload File.join(flutter_application_path, '.ios', 'Flutter', 'podhelper.rb')\ntarget 'HostApp' do\n  install_all_flutter_pods(flutter_application_path)\nend\n",
        );
    write_file(host_dir.path(), "Podfile.lock", "PODS:\n");
    write_file(host_dir.path(), "Pods/Manifest.lock", "PODS:\n");
    write_file(
            host_dir.path(),
            "my_flutter/pubspec.yaml",
            "name: my_flutter\ndependencies:\n  flutter:\n    sdk: flutter\nflutter:\n  module:\n    iosBundleIdentifier: com.test.mod\n",
        );

    let det_host = detect_project(host_dir.path()).unwrap();
    assert_eq!(
        det_host.framework,
        FrameworkKind::Flutter,
        "add-to-app host must be classified as Flutter, not CocoaPodsOnly"
    );
    assert!(det_host.is_flutter_add_to_app);
    assert!(det_host
        .pubspec_yaml
        .as_ref()
        .unwrap()
        .ends_with("my_flutter/pubspec.yaml"));
    assert!(det_host
        .missing_prerequisites
        .iter()
        .any(|p| p.code == "missing_flutter_generated_xcconfig"));
}

#[test]
fn skips_incomplete_containers_modeling_element_ios() {
    // Models element-ios before `xcodegen generate` / `pod install`:
    // partial `Riot.xcworkspace` (no contents.xcworkspacedata) + `project.yml` + `Podfile`.
    let dir = TempDir::new().unwrap();
    write_file(
        dir.path(),
        "Riot.xcworkspace/xcshareddata/IDEWorkspaceChecks.plist",
        "<plist></plist>\n",
    );
    fs::create_dir_all(dir.path().join("Incomplete.xcodeproj")).unwrap();
    write_file(dir.path(), "project.yml", "name: Riot\n");
    write_file(dir.path(), "Podfile", "platform :ios, '15.0'\n");

    let det = detect_project(dir.path()).unwrap();
    assert_eq!(det.framework, FrameworkKind::CocoaPodsOnly);
    assert!(
        det.workspace_or_project.is_none(),
        "incomplete Riot.xcworkspace and Incomplete.xcodeproj must be skipped, got {:?}",
        det.workspace_or_project
    );
    assert!(det
        .missing_prerequisites
        .iter()
        .any(|p| p.code == "missing_pods_dir"));

    // Once `xcodegen generate` creates a complete `Riot.xcodeproj/project.pbxproj`, it resolves.
    write_file(
        dir.path(),
        "Riot.xcodeproj/project.pbxproj",
        "// !$*UTF8*$!\n",
    );
    let det_after = detect_project(dir.path()).unwrap();
    assert_eq!(
        det_after.workspace_or_project,
        Some(fs::canonicalize(dir.path().join("Riot.xcodeproj")).unwrap())
    );

    // Standalone incomplete containers without Podfile/Package.swift are unrecognized.
    let bare = TempDir::new().unwrap();
    fs::create_dir_all(bare.path().join("Partial.xcworkspace")).unwrap();
    fs::create_dir_all(bare.path().join("Partial.xcodeproj")).unwrap();
    let err = detect_project(bare.path()).unwrap_err();
    assert!(matches!(err, DetectError::UnrecognizedProject { .. }));
}

#[test]
fn explicit_pure_spm_xcodeproj_ignores_sibling_podfile_while_cocoapods_xcodeproj_requires_pods() {
    let dir = TempDir::new().unwrap();
    write_file(
            dir.path(),
            "Podfile",
            "platform :ios, '13.0'\ntarget 'FLEXample' do\n  project 'FLEXample-Cocoapods'\n  pod 'FLEX', :path => '../'\nend\n",
        );
    write_file(
            dir.path(),
            "FLEXample-SPM.xcodeproj/project.pbxproj",
            "// !$*UTF8*$!\n{\n  objects = {\n    B1 = {isa = PBXFileReference; path = \"libPods-FLEXample.a\"; sourceTree = BUILT_PRODUCTS_DIR; };\n    R = {isa = PBXProject; targets = (); };\n  };\n  rootObject = R;\n}\n",
        );
    write_file(
            dir.path(),
            "FLEXample-Cocoapods.xcodeproj/project.pbxproj",
            "// !$*UTF8*$!\n{\n  objects = {\n    F1 = {isa = PBXFileReference; name = \"Pods-FLEXample.debug.xcconfig\"; path = \"Pods/Target Support Files/Pods-FLEXample/Pods-FLEXample.debug.xcconfig\"; sourceTree = \"<group>\"; };\n    C1 = {isa = XCBuildConfiguration; baseConfigurationReference = F1; name = Debug; };\n    P1 = {isa = PBXShellScriptBuildPhase; name = \"[CP] Check Pods Manifest.lock\"; shellScript = \"echo ok\"; };\n    R = {isa = PBXProject; targets = (); };\n  };\n  rootObject = R;\n}\n",
        );

    // Explicit pure-SPM `.xcodeproj`: sibling Podfile must NOT emit `missing_pods_dir`.
    let spm_det =
        detect_project_for_container(dir.path(), Some(Path::new("FLEXample-SPM.xcodeproj")))
            .unwrap();
    assert_eq!(spm_det.framework, FrameworkKind::NativeXcode);
    assert!(spm_det.podfile.is_none());
    assert!(
        !spm_det
            .missing_prerequisites
            .iter()
            .any(|p| p.code == "missing_pods_dir"),
        "pure-SPM .xcodeproj must not be blocked by sibling Podfile: {:?}",
        spm_det.missing_prerequisites
    );

    // Explicit CocoaPods `.xcodeproj`: missing `Pods/` MUST still fail closed with `missing_pods_dir`.
    let pods_det =
        detect_project_for_container(dir.path(), Some(Path::new("FLEXample-Cocoapods.xcodeproj")))
            .unwrap();
    assert_eq!(pods_det.framework, FrameworkKind::CocoaPodsOnly);
    assert!(
        pods_det
            .missing_prerequisites
            .iter()
            .any(|p| p.code == "missing_pods_dir"),
        "CocoaPods .xcodeproj referencing Pods/ must still report missing_pods_dir: {:?}",
        pods_det.missing_prerequisites
    );

    // Escaping explicit container paths (relative `..`, relative symlink, absolute symlink,
    // and absolute outside path) MUST fail closed with DetectError::SymlinkEscape.
    let outside = TempDir::new().unwrap();
    write_file(
            outside.path(),
            "Outside.xcodeproj/project.pbxproj",
            "// !$*UTF8*$!\n{ objects = { R = { isa = PBXProject; targets = (); }; }; rootObject = R; }\n",
        );
    let rel_trav =
        detect_project_for_container(dir.path(), Some(Path::new("../Outside.xcodeproj")));
    assert!(
        matches!(rel_trav, Err(DetectError::SymlinkEscape { .. })),
        "relative traversal explicit_container must return SymlinkEscape, got: {rel_trav:?}"
    );
    let abs_out =
        detect_project_for_container(dir.path(), Some(&outside.path().join("Outside.xcodeproj")));
    assert!(
        matches!(abs_out, Err(DetectError::SymlinkEscape { .. })),
        "absolute outside explicit_container must return SymlinkEscape, got: {abs_out:?}"
    );
    #[cfg(unix)]
    {
        let link_in_repo = dir.path().join("EscapeLink.xcodeproj");
        std::os::unix::fs::symlink(outside.path().join("Outside.xcodeproj"), &link_in_repo)
            .unwrap();
        let rel_sym =
            detect_project_for_container(dir.path(), Some(Path::new("EscapeLink.xcodeproj")));
        assert!(
                matches!(rel_sym, Err(DetectError::SymlinkEscape { .. })),
                "relative escaping symlink explicit_container must return SymlinkEscape, got: {rel_sym:?}"
            );
        let abs_sym = detect_project_for_container(dir.path(), Some(&link_in_repo));
        assert!(
                matches!(abs_sym, Err(DetectError::SymlinkEscape { .. })),
                "absolute escaping symlink explicit_container must return SymlinkEscape, got: {abs_sym:?}"
            );
    }
}

#[test]
fn detects_depth2_monorepo_ignoring_root_danger_package_swift_modeling_firefox_ios() {
    let outer = TempDir::new().unwrap();
    let repo = outer.path().join("firefox-ios");
    fs::create_dir_all(&repo).unwrap();

    // Root Danger tooling manifest (models mozilla-mobile/firefox-ios root Package.swift).
    write_file(
        &repo,
        "Package.swift",
        r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "firefox-ios",
    products: [
        .library(name: "DangerDeps", type: .dynamic, targets: ["DangerDependencies"]),
    ],
    dependencies: [
        .package(url: "https://github.com/danger/swift.git", from: "3.17.1"),
    ],
    targets: [
        .target(name: "DangerDependencies", dependencies: [.product(name: "Danger", package: "swift")]),
    ]
)
"#,
    );

    // Primary depth-2 iOS app project.
    write_file(
        &repo,
        "firefox-ios/Client.xcodeproj/project.pbxproj",
        r#"// !$*UTF8*$!
{
    objects = {
        AAAA = {
            isa = PBXNativeTarget;
            name = Client;
            productType = "com.apple.product-type.application";
        };
    };
}
"#,
    );
    write_file(
        &repo,
        "firefox-ios/Client.xcodeproj/xcshareddata/xcschemes/Firefox.xcscheme",
        r#"<Scheme><BuildAction><BuildActionEntries><BuildActionEntry buildForRunning = "YES"><BuildableReference BuildableName = "Client.app"/></BuildActionEntry></BuildActionEntries></BuildAction></Scheme>"#,
    );

    // Competing secondary app and auxiliary sample app + library-only subproject.
    write_file(
        &repo,
        "focus-ios/Blockzilla.xcodeproj/project.pbxproj",
        r#"// !$*UTF8*$!
{
    objects = {
        BBBB = {
            isa = PBXNativeTarget;
            name = Blockzilla;
            productType = "com.apple.product-type.application";
        };
    };
}
"#,
    );
    write_file(
        &repo,
        "SampleComponentLibraryApp/SampleComponentLibraryApp.xcodeproj/project.pbxproj",
        r#"// !$*UTF8*$!
{
    objects = {
        CCCC = {
            isa = PBXNativeTarget;
            name = SampleComponentLibraryApp;
            productType = "com.apple.product-type.application";
        };
    };
}
"#,
    );
    write_file(
        &repo,
        "BrowserKit/BrowserKit.xcodeproj/project.pbxproj",
        r#"// !$*UTF8*$!
{
    objects = {
        DDDD = {
            isa = PBXNativeTarget;
            name = BrowserKit;
            productType = "com.apple.product-type.framework";
        };
    };
}
"#,
    );

    let det = detect_project(&repo).unwrap();
    assert_eq!(det.framework, FrameworkKind::NativeXcode);
    assert_eq!(
        det.workspace_or_project,
        Some(fs::canonicalize(repo.join("firefox-ios/Client.xcodeproj")).unwrap())
    );
    assert_eq!(
        det.ios_dir,
        Some(fs::canonicalize(repo.join("firefox-ios")).unwrap())
    );
    assert!(
        det.package_swift.is_none(),
        "tooling-only Danger Package.swift must be filtered out"
    );

    // A standalone tooling-only Package.swift (Danger/Mint/swift-format) with no Xcode project
    // must not falsely classify as NativeSwiftPm.
    let tooling_only = TempDir::new().unwrap();
    write_file(
        tooling_only.path(),
        "Package.swift",
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "Mint", dependencies: [])
"#,
    );
    assert!(matches!(
        detect_project(tooling_only.path()).unwrap_err(),
        DetectError::UnrecognizedProject { .. }
    ));

    // A real executable root Package.swift with an auxiliary Examples/Demo.xcodeproj
    // stays NativeSwiftPm.
    let real_spm = TempDir::new().unwrap();
    write_file(
        real_spm.path(),
        "Package.swift",
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "MyTool",
    targets: [.executableTarget(name: "MyTool")]
)
"#,
    );
    write_file(
        real_spm.path(),
        "Examples/ExampleApp.xcodeproj/project.pbxproj",
        r#"// !$*UTF8*$!
{
    objects = {
        EEEE = {
            isa = PBXNativeTarget;
            name = ExampleApp;
            productType = "com.apple.product-type.application";
        };
    };
}
"#,
    );
    let det_spm = detect_project(real_spm.path()).unwrap();
    assert_eq!(det_spm.framework, FrameworkKind::NativeSwiftPm);
    assert!(det_spm.workspace_or_project.is_none());
    assert!(det_spm.package_swift.is_some());
}

#[cfg(unix)]
#[test]
fn skips_unreadable_sibling_dir_and_tolerates_non_utf8_package_swift() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let locked = dir.path().join("AAA_UnreadableSibling");
    fs::create_dir_all(&locked).unwrap();
    let is_root = unsafe { libc::geteuid() == 0 };
    if !is_root {
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    }

    // Write a real Xcode app in a sibling subdirectory.
    write_file(
        dir.path(),
        "AppSub/Demo.xcodeproj/project.pbxproj",
        r#"// !$*UTF8*$!
{
    objects = {
        AAAA = {
            isa = PBXNativeTarget;
            name = Demo;
            productType = "com.apple.product-type.application";
        };
    };
}
"#,
    );
    // Non-UTF-8 Package.swift must not abort detect_project.
    fs::write(dir.path().join("Package.swift"), [0xff, 0xfe, 0x00, 0x01]).unwrap();

    let det = detect_project(dir.path());
    if !is_root {
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let det = det.expect("unreadable sibling dir and non-UTF-8 Package.swift must not abort");
    assert_eq!(det.framework, FrameworkKind::NativeXcode);
    assert!(det
        .workspace_or_project
        .as_ref()
        .is_some_and(|p| p.ends_with("AppSub/Demo.xcodeproj")));
}

#[cfg(unix)]
#[test]
fn inspect_container_app_signals_ignores_symlinked_and_oversized_schemes() {
    use std::os::unix::fs::symlink;

    let td = TempDir::new().unwrap();
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();

    write_file(
        &repo,
        "Demo.xcodeproj/project.pbxproj",
        r#"// !$*UTF8*$!
{
    objects = {
        AAAA = {
            isa = PBXNativeTarget;
            name = DemoLib;
            productType = "com.apple.product-type.framework";
        };
    };
}
"#,
    );
    let app_xml = r#"<Scheme><BuildAction><BuildActionEntries><BuildActionEntry buildForRunning = "YES"><BuildableReference BuildableName = "Demo.app"/></BuildActionEntry></BuildActionEntries></BuildAction></Scheme>"#;
    let in_repo_target = repo.join("target.xcscheme");
    fs::write(&in_repo_target, app_xml).unwrap();

    let sdir = repo.join("Demo.xcodeproj/xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    // In-repo symlinked `.xcscheme` must NOT be followed/classified as a primary app scheme.
    symlink(&in_repo_target, sdir.join("Symlinked.xcscheme")).unwrap();
    // Oversized (> MAX_SCHEME_FILE_BYTES) `.xcscheme` must NOT be classified.
    let oversized = format!(
        "{app_xml}{}",
        " ".repeat((xcloom_core::fs_safe::MAX_SCHEME_FILE_BYTES as usize) + 1)
    );
    fs::write(sdir.join("Oversized.xcscheme"), oversized).unwrap();
    // Non-UTF-8 `.xcscheme` must be ignored cleanly.
    fs::write(sdir.join("NonUtf8.xcscheme"), [0xff, 0xfe, 0x00]).unwrap();

    let canon_repo = fs::canonicalize(&repo).unwrap();
    let canon_proj = fs::canonicalize(repo.join("Demo.xcodeproj")).unwrap();
    let (has_app, schemes) = inspect_container_app_signals(&canon_repo, &canon_proj).unwrap();
    assert!(
        !has_app,
        "refused schemes must not trigger has_app: {schemes:?}"
    );
    assert!(schemes.is_empty(), "{schemes:?}");

    // Valid regular `.xcscheme` still classifies normally.
    fs::write(sdir.join("RealApp.xcscheme"), app_xml).unwrap();
    let (has_app, schemes) = inspect_container_app_signals(&canon_repo, &canon_proj).unwrap();
    assert!(has_app);
    assert_eq!(schemes, vec!["RealApp"]);

    // Escaping symlink continues to fail closed with `DetectError::SymlinkEscape`.
    let ext_scheme = outside.join("ext.xcscheme");
    fs::write(&ext_scheme, app_xml).unwrap();
    symlink(&ext_scheme, sdir.join("Escaping.xcscheme")).unwrap();
    let err = inspect_container_app_signals(&canon_repo, &canon_proj).unwrap_err();
    assert!(
        matches!(err, DetectError::SymlinkEscape { .. }),
        "expected SymlinkEscape, got {err:?}"
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn lockfile_precedence_is_deterministic_across_subsets(
        has_npm in any::<bool>(),
        has_bun in any::<bool>(),
        has_yarn in any::<bool>(),
        has_pnpm in any::<bool>(),
    ) {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "package.json",
            r#"{"name":"prop","dependencies":{"react-native":"0.76.0"}}"#,
        );
        fs::create_dir_all(dir.path().join("node_modules")).unwrap();
        if has_npm { write_file(dir.path(), "package-lock.json", "{}"); }
        if has_bun { write_file(dir.path(), "bun.lock", "{}"); }
        if has_yarn { write_file(dir.path(), "yarn.lock", ""); }
        if has_pnpm { write_file(dir.path(), "pnpm-lock.yaml", ""); }

        let d1 = detect_project(dir.path()).unwrap();
        let d2 = detect_project(dir.path()).unwrap();
        prop_assert_eq!(d1.clone(), d2);

        let expected = if has_pnpm {
            Some(JsPackageManager::Pnpm)
        } else if has_yarn {
            Some(JsPackageManager::Yarn)
        } else if has_bun {
            Some(JsPackageManager::Bun)
        } else if has_npm {
            Some(JsPackageManager::Npm)
        } else {
            None
        };
        prop_assert_eq!(d1.js_package_manager, expected);
    }
}
