//! T0 parser/planner tests and T1 real-toolchain oracle tests against genuine `pod install`
//! (`CocoaPods 1.17.0`) recorded fixtures covering all 5 CocoaPods integration shapes under
//! `tests/fixtures/cocoapods-real/`:
//!
//! 1. `01-dynamic-framework` (`use_frameworks!`)
//! 2. `02-static-linkage` (`use_frameworks! :linkage => :static`)
//! 3. `03-modular-headers` (`use_modular_headers!`)
//! 4. `04-vendored-xcframework` (`vendored_frameworks = 'VendorSDK.xcframework'`)
//! 5. `05-resource-bundles-and-cp-user` (`resource_bundles` + podspec `script_phase` emitting
//!    `[CP-User] GenerateResStamp`, which runs as a normal custom script phase rather than a
//!    standard boilerplate `[CP]` phase).

use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;
use xcloom_direct::pbxproj_build::{
    collect_cocoapods_cache_input_files, parse_podfile_lock_str, verified_generated_pods_root,
    PRODUCT_TYPE_RESOURCE_BUNDLE,
};
use xcloom_direct::{
    detect_project_kind, parse_xcworkspace_project_for_platform,
    preflight_direct_macos_eligibility, resolve_xcframework_slice, DirectAutoPreflight,
    LinuxProjectKind,
};

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/cocoapods-real")
}

fn shape_dir(name: &str) -> PathBuf {
    let p = fixtures_root().join(name);
    assert!(
        p.is_dir(),
        "missing recorded CocoaPods fixture directory: {}",
        p.display()
    );
    p
}

#[test]
fn real_cocoapods_5_shapes_metadata_and_podfile_locks_parse() {
    let meta =
        fs::read_to_string(fixtures_root().join("METADATA.txt")).expect("METADATA.txt must exist");
    assert!(
        meta.contains("cocoapods_version: 1.17.0"),
        "METADATA.txt must record exact pod --version:\n{meta}"
    );

    let expected = [
        ("01-dynamic-framework", "DynKit"),
        ("02-static-linkage", "StatKit"),
        ("03-modular-headers", "ObjCModKit"),
        ("04-vendored-xcframework", "VendorPod"),
        ("05-resource-bundles-and-cp-user", "ResKit"),
    ];

    for (shape, pod_name) in expected {
        let dir = shape_dir(shape);
        let podfile_lock = fs::read_to_string(dir.join("Podfile.lock"))
            .unwrap_or_else(|e| panic!("{shape}: reading Podfile.lock: {e}"));
        let manifest_lock = fs::read_to_string(dir.join("Pods/Manifest.lock"))
            .unwrap_or_else(|e| panic!("{shape}: reading Pods/Manifest.lock: {e}"));
        assert_eq!(
            podfile_lock, manifest_lock,
            "{shape}: Podfile.lock and Pods/Manifest.lock must match"
        );

        let parsed = parse_podfile_lock_str(&podfile_lock)
            .unwrap_or_else(|e| panic!("{shape}: parse_podfile_lock_str failed: {e:#}"));
        assert_eq!(parsed.cocoapods_version.as_deref(), Some("1.17.0"));
        assert!(
            parsed
                .podfile_checksum
                .as_deref()
                .is_some_and(|s| !s.is_empty()),
            "{shape}: expected PODFILE CHECKSUM"
        );
        assert!(
            parsed.pods.iter().any(|p| p.root_pod == pod_name),
            "{shape}: expected pod {pod_name} in {:?}",
            parsed.pods
        );
        assert!(
            verified_generated_pods_root(&dir.join("Pods/Pods.xcodeproj")).is_some(),
            "{shape}: verified_generated_pods_root must accept real Pods/Pods.xcodeproj"
        );

        let mut cache_inputs = Vec::new();
        collect_cocoapods_cache_input_files(&dir, &mut cache_inputs);
        assert!(
            cache_inputs
                .iter()
                .any(|p| p.ends_with("Pods/Manifest.lock")),
            "{shape}: cache inputs must include Pods/Manifest.lock"
        );
        assert!(
            cache_inputs
                .iter()
                .any(|p| p.extension().and_then(|s| s.to_str()) == Some("xcconfig")),
            "{shape}: cache inputs must include Pods Target Support Files .xcconfig"
        );
    }
}

#[test]
fn real_cocoapods_5_shapes_parse_workspace_and_plan_targets() {
    // Shape 1: dynamic framework (`use_frameworks!`)
    {
        let dir = shape_dir("01-dynamic-framework");
        let (kind, ws_path) = detect_project_kind(&dir, LinuxProjectKind::Auto).unwrap();
        assert_eq!(kind, LinuxProjectKind::XcWorkspace);
        let proj = parse_xcworkspace_project_for_platform(
            &ws_path,
            Some(&dir),
            Some("PodApp"),
            "Debug",
            ApplePlatform::IosSimulator,
            None,
        )
        .expect("parse 01-dynamic-framework workspace")
        .merged_project;
        let dyn_kit = proj
            .targets
            .iter()
            .find(|t| t.name == "DynKit")
            .expect("DynKit target");
        assert_eq!(dyn_kit.product_type, "com.apple.product-type.framework");
        assert!(
            !dyn_kit
                .build_settings
                .get("MACH_O_TYPE")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("staticlib")),
            "DynKit under use_frameworks! must be dynamic, got MACH_O_TYPE={:?}",
            dyn_kit.build_settings.get("MACH_O_TYPE")
        );
        let app = proj
            .targets
            .iter()
            .find(|t| t.name == "PodApp")
            .expect("PodApp target");
        let phases: Vec<&str> = app
            .shell_script_phases
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert!(
            phases.contains(&"[CP] Check Pods Manifest.lock"),
            "shape 1 phases: {phases:?}"
        );
        assert!(
            phases.contains(&"[CP] Embed Pods Frameworks"),
            "shape 1 phases: {phases:?}"
        );
    }

    // Shape 2: static framework linkage (`use_frameworks! :linkage => :static`)
    {
        let dir = shape_dir("02-static-linkage");
        let (kind, ws_path) = detect_project_kind(&dir, LinuxProjectKind::Auto).unwrap();
        assert_eq!(kind, LinuxProjectKind::XcWorkspace);
        let proj = parse_xcworkspace_project_for_platform(
            &ws_path,
            Some(&dir),
            Some("PodApp"),
            "Debug",
            ApplePlatform::IosSimulator,
            None,
        )
        .expect("parse 02-static-linkage workspace")
        .merged_project;
        let stat_kit = proj
            .targets
            .iter()
            .find(|t| t.name == "StatKit")
            .expect("StatKit target");
        assert_eq!(stat_kit.product_type, "com.apple.product-type.framework");
        assert_eq!(
            stat_kit.build_settings.get("MACH_O_TYPE").map(|s| s.trim()),
            Some("staticlib"),
            "StatKit under :linkage => :static must have MACH_O_TYPE=staticlib"
        );
        let app = proj
            .targets
            .iter()
            .find(|t| t.name == "PodApp")
            .expect("PodApp target");
        assert!(
            !app.shell_script_phases
                .iter()
                .any(|p| p.name == "[CP] Embed Pods Frameworks"),
            "static linkage should not emit [CP] Embed Pods Frameworks"
        );
    }

    // Shape 3: modular headers (`use_modular_headers!`)
    {
        let dir = shape_dir("03-modular-headers");
        let (kind, ws_path) = detect_project_kind(&dir, LinuxProjectKind::Auto).unwrap();
        assert_eq!(kind, LinuxProjectKind::XcWorkspace);
        let proj = parse_xcworkspace_project_for_platform(
            &ws_path,
            Some(&dir),
            Some("PodApp"),
            "Debug",
            ApplePlatform::IosSimulator,
            None,
        )
        .expect("parse 03-modular-headers workspace")
        .merged_project;
        let objc_kit = proj
            .targets
            .iter()
            .find(|t| t.name == "ObjCModKit")
            .expect("ObjCModKit target");
        assert_eq!(
            objc_kit.product_type,
            "com.apple.product-type.library.static"
        );
        assert!(
            !objc_kit.sources.is_empty(),
            "ObjCModKit must have parsed ObjC sources"
        );
        // Real CocoaPods 1.17.0 `use_modular_headers!` exposes the static library as a Clang
        // module by symlinking `ObjCModKit.modulemap` into `Pods/Headers/Public/ObjCModKit/`
        // and forwarding `-fmodule-map-file=...` in the consumer's `OTHER_CFLAGS` and
        // `OTHER_SWIFT_FLAGS` via `Pods-PodApp.*.xcconfig`.
        assert!(
            dir.join("Pods/Headers/Public/ObjCModKit/ObjCModKit.modulemap")
                .is_file(),
            "expected CocoaPods-generated public ObjCModKit.modulemap"
        );
        let app = proj
            .targets
            .iter()
            .find(|t| t.name == "PodApp")
            .expect("PodApp target");
        let other_cflags = app
            .build_settings
            .get("OTHER_CFLAGS")
            .map(String::as_str)
            .unwrap_or("");
        let other_swiftflags = app
            .build_settings
            .get("OTHER_SWIFT_FLAGS")
            .map(String::as_str)
            .unwrap_or("");
        assert!(
            other_cflags.contains("-fmodule-map-file=")
                && other_cflags.contains("ObjCModKit.modulemap"),
            "expected -fmodule-map-file for ObjCModKit in OTHER_CFLAGS, got {other_cflags:?}"
        );
        assert!(
            other_swiftflags.contains("-fmodule-map-file=")
                && other_swiftflags.contains("ObjCModKit.modulemap"),
            "expected -fmodule-map-file for ObjCModKit in OTHER_SWIFT_FLAGS, got {other_swiftflags:?}"
        );
    }

    // Shape 4: vendored_frameworks + compiled .xcframework
    {
        let dir = shape_dir("04-vendored-xcframework");
        let (kind, ws_path) = detect_project_kind(&dir, LinuxProjectKind::Auto).unwrap();
        assert_eq!(kind, LinuxProjectKind::XcWorkspace);
        let proj = parse_xcworkspace_project_for_platform(
            &ws_path,
            Some(&dir),
            Some("PodApp"),
            "Debug",
            ApplePlatform::IosSimulator,
            None,
        )
        .expect("parse 04-vendored-xcframework workspace")
        .merged_project;
        let vendor_pod = proj
            .targets
            .iter()
            .find(|t| t.name == "VendorPod")
            .expect("VendorPod target");
        assert!(
            vendor_pod
                .shell_script_phases
                .iter()
                .any(|p| p.name == "[CP] Copy XCFrameworks"),
            "VendorPod must expose CocoaPods [CP] Copy XCFrameworks phase: {:?}",
            vendor_pod
                .shell_script_phases
                .iter()
                .map(|p| &p.name)
                .collect::<Vec<_>>()
        );
        let xcf_path = dir.join("LocalPods/VendorPod/VendorSDK.xcframework");
        let slice = resolve_xcframework_slice(&xcf_path, ApplePlatform::IosSimulator, "arm64")
            .expect("VendorSDK.xcframework must resolve ios-arm64-simulator slice");
        assert_eq!(slice.xcframework_name, "VendorSDK");
    }

    // Shape 5: resource_bundles + `[CP-User]` script phase
    {
        let dir = shape_dir("05-resource-bundles-and-cp-user");
        let (kind, ws_path) = detect_project_kind(&dir, LinuxProjectKind::Auto).unwrap();
        assert_eq!(kind, LinuxProjectKind::XcWorkspace);
        let proj = parse_xcworkspace_project_for_platform(
            &ws_path,
            Some(&dir),
            Some("PodApp"),
            "Debug",
            ApplePlatform::IosSimulator,
            None,
        )
        .expect("parse 05-resource-bundles-and-cp-user workspace")
        .merged_project;
        let res_bundle = proj
            .targets
            .iter()
            .find(|t| t.product_type == PRODUCT_TYPE_RESOURCE_BUNDLE)
            .expect("ResKit resource bundle target");
        assert!(
            res_bundle.name.contains("ResKitAssets"),
            "unexpected resource bundle target name: {}",
            res_bundle.name
        );
        let res_kit = proj
            .targets
            .iter()
            .find(|t| t.name == "ResKit")
            .expect("ResKit pod target");
        assert!(
            res_kit
                .shell_script_phases
                .iter()
                .any(|p| p.name == "[CP-User] GenerateResStamp"),
            "ResKit must contain genuine [CP-User] GenerateResStamp phase: {:?}",
            res_kit
                .shell_script_phases
                .iter()
                .map(|p| &p.name)
                .collect::<Vec<_>>()
        );
        let app = proj
            .targets
            .iter()
            .find(|t| t.name == "PodApp")
            .expect("PodApp target");
        assert!(
            app.shell_script_phases
                .iter()
                .any(|p| p.name == "[CP] Copy Pods Resources"),
            "PodApp must contain [CP] Copy Pods Resources phase"
        );

        // Explicit `[CP-User]` and `--untrusted-pr` contract:
        // Under `--untrusted-pr`, `preflight.rs` rejects ALL shell script build phases in
        // `build_order` (including both `[CP]` boilerplate and `[CP-User]` scripts); because
        // dependency targets precede the app in `build_order`, Shape 5 fails closed specifically
        // on `ResKit`'s `[CP-User] GenerateResStamp` phase with `--untrusted-pr` in the reason.
        // Under trusted local builds (`untrusted_pr = false`), Shape 5 is strictly `Eligible`
        // (`[CP]` phases run natively and `[CP-User]` runs as a custom Run Script phase).
        //
        // In non-oracle T0 runs (including Linux CI with no Xcode installed), pin active specs to
        // the committed Layer A snapshot without contaminating the macOS T1 oracle test when
        // `oracle-tests` is enabled.
        #[cfg(not(all(target_os = "macos", feature = "oracle-tests")))]
        xcloom_direct::product_spec::live::test_specs::assume_matched();

        let untrusted_pre = preflight_direct_macos_eligibility(
            &dir,
            None,
            "PodApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            true,
            false,
            false,
            &[],
        );
        match &untrusted_pre {
            DirectAutoPreflight::Fallback { reason } => {
                assert!(
                    reason.contains("--untrusted-pr"),
                    "untrusted fallback reason must mention --untrusted-pr, got: {reason:?}"
                );
                assert!(
                    reason.contains("[CP-User] GenerateResStamp"),
                    "untrusted fallback reason on Shape 5 must identify [CP-User] GenerateResStamp, got: {reason:?}"
                );
            }
            other => panic!(
                "untrusted preflight on shape 5 with [CP-User] script phase must fail closed, got {other:?}"
            ),
        }

        let trusted_pre = preflight_direct_macos_eligibility(
            &dir,
            None,
            "PodApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        );
        assert!(
            matches!(
                trusted_pre,
                DirectAutoPreflight::Eligible {
                    project_kind: LinuxProjectKind::XcWorkspace
                }
            ),
            "trusted preflight on shape 5 must be Eligible(XcWorkspace), got {trusted_pre:?}"
        );
    }
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
mod oracle {
    use super::*;
    use std::process::Command;
    use xcloom_direct::{build_macos_direct, MacosDirectBuildOptions};

    fn copy_tree_preserving_symlinks(src: &Path, dst: &Path) {
        let out = Command::new("/bin/cp")
            .args(["-a"])
            .arg(src)
            .arg(dst)
            .output()
            .expect("cp -a");
        assert!(
            out.status.success(),
            "cp -a failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn real_cocoapods_5_shapes_direct_build_oracle() {
        let shapes = [
            "01-dynamic-framework",
            "02-static-linkage",
            "03-modular-headers",
            "04-vendored-xcframework",
            "05-resource-bundles-and-cp-user",
        ];

        for shape in shapes {
            let td = tempfile::tempdir().expect("tempdir");
            let repo = td.path().join(shape);
            copy_tree_preserving_symlinks(&shape_dir(shape), &repo);
            let work = td.path().join("work");
            let cache = td.path().join("cache");

            let mut opts = MacosDirectBuildOptions::new(&repo, &work, &cache);
            opts.platform = ApplePlatform::IosSimulator;
            opts.scheme_or_target = Some("PodApp".to_string());
            opts.allow_run_scripts = true;

            let res = build_macos_direct(&opts).unwrap_or_else(|e| {
                panic!("Direct Engine build failed on real CocoaPods shape {shape}: {e:#}")
            });
            assert_eq!(res.engine, "direct", "{shape}");
            assert_eq!(res.project_kind, LinuxProjectKind::XcWorkspace, "{shape}");
            assert!(
                res.app_path.join("PodApp").is_file(),
                "{shape}: missing PodApp binary"
            );

            let cs = Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(&res.app_path)
                .output()
                .expect("codesign --verify");
            assert!(
                cs.status.success(),
                "{shape}: codesign --verify --deep --strict failed:\n{}",
                String::from_utf8_lossy(&cs.stderr)
            );

            match shape {
                "01-dynamic-framework" => {
                    assert!(
                        res.app_path
                            .join("Frameworks/DynKit.framework/DynKit")
                            .is_file(),
                        "{shape}: dynamic DynKit.framework must be embedded"
                    );
                }
                "02-static-linkage" => {
                    assert!(
                        !res.app_path.join("Frameworks/StatKit.framework").exists(),
                        "{shape}: static-linkage StatKit must NOT be embedded as dynamic framework"
                    );
                }
                "03-modular-headers" => {
                    assert!(
                        !res.app_path
                            .join("Frameworks/ObjCModKit.framework")
                            .exists(),
                        "{shape}: modular static library ObjCModKit must link statically"
                    );
                }
                "04-vendored-xcframework" => {
                    assert!(
                        res.app_path
                            .join("Frameworks/VendorSDK.framework/VendorSDK")
                            .is_file(),
                        "{shape}: vendored VendorSDK.xcframework slice must be embedded"
                    );
                }
                "05-resource-bundles-and-cp-user" => {
                    assert!(
                        res.app_path
                            .join("ResKitAssets.bundle/greeting.txt")
                            .is_file(),
                        "{shape}: ResKitAssets.bundle/greeting.txt must be copied into .app"
                    );
                    let mut stamp_paths = Vec::new();
                    let mut stack = vec![work.clone()];
                    while let Some(dir) = stack.pop() {
                        if let Ok(rd) = fs::read_dir(&dir) {
                            for entry in rd.flatten() {
                                let p = entry.path();
                                if p.is_dir() {
                                    stack.push(p);
                                } else if p.file_name().and_then(|s| s.to_str())
                                    == Some("cp_user_stamp.txt")
                                {
                                    stamp_paths.push(p);
                                }
                            }
                        }
                    }
                    assert!(
                        !stamp_paths.is_empty(),
                        "{shape}: [CP-User] GenerateResStamp must execute on trusted local builds and write cp_user_stamp.txt under {}",
                        work.display()
                    );
                    let stamp_text =
                        fs::read_to_string(&stamp_paths[0]).expect("read cp_user_stamp.txt");
                    assert_eq!(
                        stamp_text.trim(),
                        "cp-user-ran",
                        "{shape}: unexpected [CP-User] GenerateResStamp output"
                    );
                }
                _ => unreachable!(),
            }
        }
    }
}
