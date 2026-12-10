//! T1 real-toolchain oracle: an iOS app with a companion watchOS app depending on a watchOS
//! dynamic framework (`Shared`) and an identically named iOS dynamic framework (`Shared`) builds
//! end-to-end with `build_macos_direct` (with global CAS enabled), verifies `@rpath` linking,
//! `/usr/bin/codesign --verify --deep --strict`, disambiguated watchOS `.dSYM` output, local-only
//! watch compilation cache (no `swift-inc-local` leaked into `global_cache_dir`), and proves that
//! mutating the watchOS framework's `MARKETING_VERSION` invalidates the `signed-watch-app` CAS key
//! and updates the staged `Watch/<WatchApp>.app/Frameworks/Shared.framework/Info.plist`.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use xcloom_core::config::ApplePlatform;
use xcloom_core::process_guard::output_within;
use xcloom_direct::direct_macos::{build_macos_direct, MacosDirectBuildOptions};
use xcloom_direct::LinuxProjectKind;

fn write_watch_framework_project(repo: &Path, watch_fw_version: &str) {
    fs::create_dir_all(repo.join("Demo.xcodeproj")).unwrap();
    fs::write(
        repo.join("SharedIos.swift"),
        "public func sharedIosGreeting() -> String { \"ios\" }\n",
    )
    .unwrap();
    fs::write(
        repo.join("SharedWatch.swift"),
        "public func sharedWatchGreeting() -> String { \"watch\" }\n",
    )
    .unwrap();
    fs::write(
        repo.join("App.swift"),
        "import Shared\n@main struct DemoApp { static func main() { _ = sharedIosGreeting() } }\n",
    )
    .unwrap();
    fs::write(
        repo.join("WatchApp.swift"),
        "import Shared\n@main struct WatchApp { static func main() { _ = sharedWatchGreeting() } }\n",
    )
    .unwrap();

    let pbx = format!(
        r#"// !$*UTF8*$!
{{
    archiveVersion = 1;
    objectVersion = 56;
    objects = {{
        BF_APP = {{ isa = PBXBuildFile; fileRef = FR_APP; }};
        BF_IFW = {{ isa = PBXBuildFile; fileRef = FR_IFW; }};
        BF_WAPP = {{ isa = PBXBuildFile; fileRef = FR_WAPP; }};
        BF_WFW = {{ isa = PBXBuildFile; fileRef = FR_WFW; }};
        FR_APP = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; }};
        FR_IFW = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = SharedIos.swift; sourceTree = "<group>"; }};
        FR_WAPP = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = WatchApp.swift; sourceTree = "<group>"; }};
        FR_WFW = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = SharedWatch.swift; sourceTree = "<group>"; }};
        G_ROOT = {{ isa = PBXGroup; children = (FR_APP, FR_IFW, FR_WAPP, FR_WFW); sourceTree = "<group>"; }};
        PH_APP = {{ isa = PBXSourcesBuildPhase; files = (BF_APP); }};
        PH_IFW = {{ isa = PBXSourcesBuildPhase; files = (BF_IFW); }};
        PH_WAPP = {{ isa = PBXSourcesBuildPhase; files = (BF_WAPP); }};
        PH_WFW = {{ isa = PBXSourcesBuildPhase; files = (BF_WFW); }};
        PROXY_IFW = {{ isa = PBXContainerItemProxy; containerPortal = P_ROOT; proxyType = 1; remoteGlobalIDString = T_IFW; remoteInfo = "Shared-iOS"; }};
        DEP_IFW = {{ isa = PBXTargetDependency; target = T_IFW; targetProxy = PROXY_IFW; }};
        PROXY_WAPP = {{ isa = PBXContainerItemProxy; containerPortal = P_ROOT; proxyType = 1; remoteGlobalIDString = T_WAPP; remoteInfo = WatchApp; }};
        DEP_WAPP = {{ isa = PBXTargetDependency; target = T_WAPP; targetProxy = PROXY_WAPP; }};
        PROXY_WFW = {{ isa = PBXContainerItemProxy; containerPortal = P_ROOT; proxyType = 1; remoteGlobalIDString = T_WFW; remoteInfo = "Shared-watchOS"; }};
        DEP_WFW = {{ isa = PBXTargetDependency; target = T_WFW; targetProxy = PROXY_WFW; }};
        T_APP = {{ isa = PBXNativeTarget; name = DemoApp; productName = DemoApp; productType = "com.apple.product-type.application"; buildConfigurationList = CL_APP; buildPhases = (PH_APP); dependencies = (DEP_IFW, DEP_WAPP); }};
        T_IFW = {{ isa = PBXNativeTarget; name = "Shared-iOS"; productName = Shared; productType = "com.apple.product-type.framework"; buildConfigurationList = CL_IFW; buildPhases = (PH_IFW); dependencies = (); }};
        T_WAPP = {{ isa = PBXNativeTarget; name = WatchApp; productName = WatchApp; productType = "com.apple.product-type.application"; buildConfigurationList = CL_WAPP; buildPhases = (PH_WAPP); dependencies = (DEP_WFW); }};
        T_WFW = {{ isa = PBXNativeTarget; name = "Shared-watchOS"; productName = Shared; productType = "com.apple.product-type.framework"; buildConfigurationList = CL_WFW; buildPhases = (PH_WFW); dependencies = (); }};
        CL_PROJ = {{ isa = XCConfigurationList; buildConfigurations = (C_PROJ); defaultConfigurationName = Debug; }};
        CL_APP = {{ isa = XCConfigurationList; buildConfigurations = (C_APP); defaultConfigurationName = Debug; }};
        CL_IFW = {{ isa = XCConfigurationList; buildConfigurations = (C_IFW); defaultConfigurationName = Debug; }};
        CL_WAPP = {{ isa = XCConfigurationList; buildConfigurations = (C_WAPP); defaultConfigurationName = Debug; }};
        CL_WFW = {{ isa = XCConfigurationList; buildConfigurations = (C_WFW); defaultConfigurationName = Debug; }};
        C_PROJ = {{ isa = XCBuildConfiguration; name = Debug; buildSettings = {{ SWIFT_VERSION = 5.0; }}; }};
        C_APP = {{ isa = XCBuildConfiguration; name = Debug; buildSettings = {{ PRODUCT_NAME = DemoApp; PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.watchfw; SDKROOT = iphoneos; SUPPORTED_PLATFORMS = "iphoneos iphonesimulator"; IPHONEOS_DEPLOYMENT_TARGET = 17.0; GENERATE_INFOPLIST_FILE = YES; MARKETING_VERSION = 1.0; CURRENT_PROJECT_VERSION = 1; }}; }};
        C_IFW = {{ isa = XCBuildConfiguration; name = Debug; buildSettings = {{ PRODUCT_NAME = Shared; PRODUCT_MODULE_NAME = Shared; PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.watchfw.shared; SDKROOT = iphoneos; SUPPORTED_PLATFORMS = "iphoneos iphonesimulator"; IPHONEOS_DEPLOYMENT_TARGET = 17.0; GENERATE_INFOPLIST_FILE = YES; MARKETING_VERSION = 1.0; CURRENT_PROJECT_VERSION = 1; }}; }};
        C_WAPP = {{ isa = XCBuildConfiguration; name = Debug; buildSettings = {{ PRODUCT_NAME = WatchApp; PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.watchfw.watchapp; SDKROOT = watchos; SUPPORTED_PLATFORMS = "watchos watchsimulator"; WATCHOS_DEPLOYMENT_TARGET = 10.0; GENERATE_INFOPLIST_FILE = YES; MARKETING_VERSION = 1.0; CURRENT_PROJECT_VERSION = 1; ASSETCATALOG_COMPILER_COMPLICATION_NAME = Complication; }}; }};
        C_WFW = {{ isa = XCBuildConfiguration; name = Debug; buildSettings = {{ PRODUCT_NAME = Shared; PRODUCT_MODULE_NAME = Shared; PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.watchfw.shared.watch; SDKROOT = watchos; SUPPORTED_PLATFORMS = "watchos watchsimulator"; WATCHOS_DEPLOYMENT_TARGET = 10.0; GENERATE_INFOPLIST_FILE = YES; MARKETING_VERSION = {watch_fw_version}; CURRENT_PROJECT_VERSION = 1; }}; }};
        P_ROOT = {{ isa = PBXProject; buildConfigurationList = CL_PROJ; mainGroup = G_ROOT; targets = (T_APP, T_IFW, T_WAPP, T_WFW); }};
    }};
    rootObject = P_ROOT;
}}
"#
    );
    fs::write(repo.join("Demo.xcodeproj/project.pbxproj"), pbx).unwrap();
}

fn read_short_version(plist_path: &Path) -> String {
    let val = plist::Value::from_file(plist_path)
        .unwrap_or_else(|e| panic!("failed to read plist {}: {e}", plist_path.display()));
    val.as_dictionary()
        .and_then(|d| d.get("CFBundleShortVersionString"))
        .and_then(|v| v.as_string())
        .unwrap_or_else(|| {
            panic!(
                "CFBundleShortVersionString missing in {}",
                plist_path.display()
            )
        })
        .to_string()
}

#[test]
fn watch_companion_framework_links_signs_disambiguates_dsym_and_invalidates_info_plist_cas() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("WatchFwDemo");
    let global_cas = td.path().join("global-cas");
    fs::create_dir_all(&global_cas).unwrap();
    write_watch_framework_project(&repo, "1.0");

    let run_build = |work_name: &str| {
        let mut opts = MacosDirectBuildOptions::new(
            &repo,
            td.path().join(work_name),
            td.path().join("local-cache"),
        );
        opts.project_kind = LinuxProjectKind::XcodeProj;
        opts.platform = ApplePlatform::IosSimulator;
        opts.scheme_or_target = Some("DemoApp".into());
        opts.configuration = "Debug".into();
        opts.code_sign = true;
        opts.generate_dsyms = true;
        opts.global_cache_dir = Some(global_cas.clone());
        build_macos_direct(&opts).expect("build_macos_direct with watch framework must succeed")
    };

    // 1. Initial build with global CAS enabled and dSYMs enabled.
    let first = run_build("work-1");
    let watch_app = first.app_path.join("Watch/WatchApp.app");
    let watch_fw = watch_app.join("Frameworks/Shared.framework");
    let watch_fw_bin = watch_fw.join("Shared");
    let watch_exec = watch_app.join("WatchApp");
    assert!(
        watch_fw_bin.is_file(),
        "expected embedded watchOS framework binary at {}",
        watch_fw_bin.display()
    );
    assert_eq!(read_short_version(&watch_fw.join("Info.plist")), "1.0");

    // Verify WatchApp executable references `@rpath/Shared.framework/Shared`.
    let mut otool_cmd = Command::new("/usr/bin/otool");
    otool_cmd.args(["-L"]).arg(&watch_exec);
    let otool_out = output_within(otool_cmd, Duration::from_secs(30), true, "otool -L").unwrap();
    assert!(otool_out.status.success());
    let otool_text = String::from_utf8_lossy(&otool_out.stdout);
    assert!(
        otool_text.contains("@rpath/Shared.framework/Shared"),
        "WatchApp binary must link @rpath/Shared.framework/Shared, got:\n{otool_text}"
    );

    // Verify strict deep code signature across main app, iOS Shared.framework, WatchApp.app, and
    // watchOS Shared.framework.
    let mut cs_cmd = Command::new("/usr/bin/codesign");
    cs_cmd
        .args(["--verify", "--deep", "--strict"])
        .arg(&first.app_path);
    let cs_out = output_within(cs_cmd, Duration::from_secs(30), true, "codesign --verify").unwrap();
    assert!(
        cs_out.status.success(),
        "codesign --verify --deep --strict failed:\n{}",
        String::from_utf8_lossy(&cs_out.stderr)
    );

    // Verify both iOS `Shared.framework.dSYM` and disambiguated `Shared-watchos.framework.dSYM`
    // exist with their respective DWARF payloads (no watchOS dSYM dropped on collision).
    let dsym_names: Vec<String> = first
        .dsym_paths
        .iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
        .collect();
    assert!(
        dsym_names.iter().any(|n| n == "Shared.framework.dSYM"),
        "expected iOS Shared.framework.dSYM in {dsym_names:?}"
    );
    assert!(
        dsym_names
            .iter()
            .any(|n| n == "Shared-watchos.framework.dSYM"),
        "expected disambiguated Shared-watchos.framework.dSYM in {dsym_names:?}"
    );
    let watch_dsym_dwarf = first
        .dsym_paths
        .iter()
        .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("Shared-watchos.framework.dSYM"))
        .unwrap()
        .join("Contents/Resources/DWARF/Shared");
    assert!(
        watch_dsym_dwarf.is_file(),
        "disambiguated watchOS dSYM must preserve DWARF/Shared at {}",
        watch_dsym_dwarf.display()
    );

    // Verify watch compilation keeps target-local Swift compile buckets strictly inside
    // `local-cache` and never leaks them into `global_cache_dir`.
    let local_cache = td.path().join("local-cache");
    let local_only_buckets = ["swift-wmo", "swift-2pass", "swift-inc-local"];
    for bucket in local_only_buckets {
        assert!(
            !global_cas.join(bucket).exists(),
            "watch compilation must keep {bucket} in local cache_dir, not global_cache_dir"
        );
    }
    assert!(
        local_only_buckets
            .iter()
            .any(|bucket| local_cache.join(bucket).exists()),
        "positive control: expected at least one local Swift compile bucket under {}",
        local_cache.display()
    );

    // 2. Edit watchOS framework `MARKETING_VERSION` from `1.0` -> `2.5` and rebuild into a fresh
    //    work dir sharing the same `global_cache_dir` (and `signed-watch-app` CAS): the staged
    //    watchOS framework `Info.plist` MUST update to `2.5` instead of hitting a stale CAS entry.
    write_watch_framework_project(&repo, "2.5");
    let second = run_build("work-2");
    let second_fw_plist = second
        .app_path
        .join("Watch/WatchApp.app/Frameworks/Shared.framework/Info.plist");
    assert_eq!(
        read_short_version(&second_fw_plist),
        "2.5",
        "mutating watchOS framework MARKETING_VERSION must invalidate signed-watch-app CAS"
    );
}
