//! T1 oracle: BUILD_LIBRARY_FOR_DISTRIBUTION = YES on a framework makes the Direct Engine write
//! the module's `.swiftinterface` and `.private.swiftinterface` into the framework product's
//! `Modules/Kit.swiftmodule/`, under the names xcodebuild uses; the copy embedded in the app
//! drops `Headers` and `Modules` (RemoveHeadersOnCopy), file for file like xcodebuild's.
//! Control: without the setting neither product has an interface.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{build_macos_direct, MacosDirectBuildOptions};
use xcloom_direct::LinuxProjectKind;

fn write_project(repo: &Path, distribution: bool) {
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::create_dir_all(repo.join("Kit")).unwrap();
    let blfd = if distribution {
        "        BUILD_LIBRARY_FOR_DISTRIBUTION: YES\n"
    } else {
        ""
    };
    fs::write(
        repo.join("project.yml"),
        format!(
            "name: Iface
options:
  bundleIdPrefix: dev.xcloom.fixture
  deploymentTarget:
    iOS: \"17.0\"
settings:
  base:
    SWIFT_VERSION: \"5.0\"
targets:
  Kit:
    type: framework
    platform: iOS
    sources: [Kit]
    settings:
      base:
        GENERATE_INFOPLIST_FILE: YES
        CODE_SIGNING_ALLOWED: NO
{blfd}  IfaceApp:
    type: application
    platform: iOS
    sources: [App]
    dependencies:
      - target: Kit
    settings:
      base:
        GENERATE_INFOPLIST_FILE: YES
        CODE_SIGNING_ALLOWED: NO
"
        ),
    )
    .unwrap();
    fs::write(
        repo.join("Kit/Kit.swift"),
        "public struct KitBox { public init() {} }\npublic func kitValue() -> Int { 7 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("App/App.swift"),
        "import SwiftUI\nimport Kit\n@main struct IfaceApp: App { var body: some Scene { WindowGroup { Text(\"\\(kitValue())\") } } }\n",
    )
    .unwrap();
}

/// Files of the framework embedded in `app`, without its signature.
fn embedded_files(app: &Path) -> BTreeSet<String> {
    fn walk(root: &Path, d: &Path, out: &mut BTreeSet<String>) {
        for e in fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(root).unwrap().display().to_string();
            if rel.starts_with("_CodeSignature") {
                continue;
            }
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                out.insert(rel);
            }
        }
    }
    let fw = app.join("Frameworks/Kit.framework");
    let mut out = BTreeSet::new();
    walk(&fw, &fw, &mut out);
    out
}

/// `Modules/Kit.swiftmodule/arm64-apple-ios-simulator.*swiftinterface` of the first
/// `Kit.framework` under `dir` that is not inside an app.
fn product_interfaces(dir: &Path) -> BTreeSet<String> {
    fn find(d: &Path, out: &mut Option<std::path::PathBuf>) {
        for e in fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if out.is_some() || !p.is_dir() || p.extension().is_some_and(|x| x == "app") {
                continue;
            }
            if p.file_name().is_some_and(|n| n == "Kit.framework") {
                *out = Some(p);
                return;
            }
            find(&p, out);
        }
    }
    let mut fw = None;
    find(dir, &mut fw);
    let Some(fw) = fw else {
        return BTreeSet::new();
    };
    fs::read_dir(fw.join("Modules/Kit.swiftmodule"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| n.starts_with("arm64-") && n.ends_with(".swiftinterface"))
        .collect()
}

fn direct_app(repo: &Path, work: &Path) -> std::path::PathBuf {
    let mut opts = MacosDirectBuildOptions::new(repo, work.join("work"), work.join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeGen;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("IfaceApp".into());
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    build_macos_direct(&opts).expect("direct build").app_path
}

fn xcode_app(repo: &Path, dd: &Path) -> std::path::PathBuf {
    let generated = Command::new("xcodegen")
        .arg("generate")
        .current_dir(repo)
        .output()
        .expect("xcodegen must be installed for this oracle");
    assert!(generated.status.success());
    let xb = Command::new("/usr/bin/xcodebuild")
        .args([
            "-project",
            "Iface.xcodeproj",
            "-scheme",
            "IfaceApp",
            "-configuration",
            "Debug",
            "-destination",
            "generic/platform=iOS Simulator",
            "build",
            "-derivedDataPath",
        ])
        .arg(dd)
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(
        xb.status.success(),
        "{}",
        String::from_utf8_lossy(&xb.stdout)
    );
    dd.join("Build/Products/Debug-iphonesimulator/IfaceApp.app")
}

#[test]
fn distribution_frameworks_carry_their_module_interfaces() {
    for distribution in [true, false] {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("Iface");
        write_project(&repo, distribution);
        let direct = direct_app(&repo, td.path());
        let xcode = xcode_app(&repo, &td.path().join("dd"));

        // The framework product carries the interfaces...
        let want = product_interfaces(&td.path().join("dd/Build/Products"));
        assert_eq!(!want.is_empty(), distribution, "{want:?}");
        assert_eq!(product_interfaces(&td.path().join("work")), want);
        // ...and the embedded copy drops Headers and Modules, as Xcode's embed does.
        let embedded = embedded_files(&xcode);
        assert_eq!(embedded_files(&direct), embedded);
        assert!(
            !embedded.iter().any(|f| f.starts_with("Modules")),
            "{embedded:?}"
        );
    }
}
