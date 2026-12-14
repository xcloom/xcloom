//! Real-Xcode 27.2 differential parity oracles for the final 5 corpus parity rules.
//!
//! Each test constructs a minimal self-contained iOS Simulator fixture, builds it with BOTH real
//! `xcodebuild` (`generic/platform=iOS Simulator`, no simulator boot needed) and XCLoom Direct
//! Engine, and asserts `xcloom_pack::diff_ipas(...).structurally_equivalent == true` (`0`
//! structural diffs) plus targeted semantic assertions so any future Xcode upgrade drift or
//! Direct Engine regression fails immediately:
//!
//! 1. `oracle_deployment_target_spelling_sync_group_membership_and_bundle_versions`:
//!    - Single-component `IPHONEOS_DEPLOYMENT_TARGET = 18` preserves `MinimumOSVersion = "18"`.
//!    - `PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet` includes explicitly
//!      placed files into the target build phase even when also excluded by
//!      `PBXFileSystemSynchronizedBuildFileExceptionSet`.
//!    - Source `Info.plist` literal / custom-macro `CFBundleVersion` values (`"9999"`, `"27.5.0.0"`,
//!      `"0"`) are never clobbered by `CURRENT_PROJECT_VERSION`, and unset
//!      `CURRENT_PROJECT_VERSION` under `GENERATE_INFOPLIST_FILE = YES` elides `CFBundleVersion`.
//! 2. `oracle_simulator_team_identifier_prefix_and_spm_process_exclude`:
//!    - Simulator `__TEXT,__entitlements` expands `$(TeamIdentifierPrefix)` to `""` when
//!      `DEVELOPMENT_TEAM` is unset (while `application-identifier` / `$(AppIdentifierPrefix)`
//!      keep the effective simulator team) and to `<DEVELOPMENT_TEAM>.` when explicitly set.
//!    - SwiftPM `.process("Resources")` honors target `exclude:` paths (such as
//!      `Resources/CertificateFiles`), excluding `.der` files from the resource `.bundle`.
//! 3. `oracle_static_spm_appintents_metadata_in_host_app`:
//!    - A host app whose own Swift sources do NOT `import AppIntents` links a static SwiftPM
//!      library defining `AppEntity` / `EntityQuery` / `AppIntent`, producing identical
//!      `Metadata.appintents/{extract.actionsdata,version.json}` via `--static-metadata-file-list`.
//! 4. `oracle_xib_custom_fonts_sticker_pack_extension_and_dynamic_xcf_boundary`:
//!    - `ibtool --auto-activate-custom-fonts --output-partial-info-plist` merges `UIAppFonts`
//!      arrays into existing source `Info.plist` `UIAppFonts` without overwriting.
//!    - `com.apple.product-type.app-extension.messages-sticker-pack` compiles `.stickerpack` and
//!      `.stickersiconset` inside `.xcassets` via Apple `actool` with `DarwinProductTypes.xcspec`
//!      sticker flags and thins `MessagesApplicationExtensionStub` to the single target arch via
//!      `lipo -extract`.
//!    - A dynamic `.xcframework` owned only by a dynamic `.framework` dependency does NOT
//!      propagate an extra `LC_LOAD_DYLIB` into a sibling `.appex` that links only the framework.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use plist::Dictionary;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{build_macos_direct, MacosDirectBuildOptions};
use xcloom_direct::LinuxProjectKind;
use xcloom_pack::{diff_ipas, ArchiveDiffOptions};

fn run_checked(cmd: &mut Command, label: &str) -> String {
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("spawn {label}: {e}"));
    assert!(
        out.status.success(),
        "{label} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn iphonesimulator_sdk_path() -> String {
    run_checked(
        Command::new("/usr/bin/xcrun").args(["--sdk", "iphonesimulator", "--show-sdk-path"]),
        "xcrun --show-sdk-path iphonesimulator",
    )
    .trim()
    .to_string()
}

fn run_xcodebuild_ios_sim(
    xcodeproj: &Path,
    scheme: &str,
    dd: &Path,
    extra_args: &[&str],
) -> PathBuf {
    let mut cmd = Command::new("/usr/bin/xcodebuild");
    cmd.args([
        "-project",
        &xcodeproj.display().to_string(),
        "-scheme",
        scheme,
        "-configuration",
        "Debug",
        "-destination",
        "generic/platform=iOS Simulator",
        "-derivedDataPath",
        &dd.display().to_string(),
        "ENABLE_DEBUG_DYLIB=NO",
        "ONLY_ACTIVE_ARCH=YES",
        "ARCHS=arm64",
    ]);
    cmd.args(extra_args);
    cmd.arg("build");
    run_checked(&mut cmd, &format!("xcodebuild {scheme}"));
    let app = dd
        .join("Build/Products/Debug-iphonesimulator")
        .join(format!("{scheme}.app"));
    assert!(app.is_dir(), "xcodebuild did not produce {}", app.display());
    app
}

fn read_macho_embedded_entitlements_dict(bin: &Path) -> Dictionary {
    let txt = run_checked(
        Command::new("/usr/bin/otool").args([
            "-X",
            "-s",
            "__TEXT",
            "__entitlements",
            &bin.display().to_string(),
        ]),
        "otool -X -s __TEXT __entitlements",
    );
    let mut bytes = Vec::new();
    for line in txt.lines() {
        if let Some((_, hex_part)) = line.split_once('\t') {
            for word in hex_part.split_whitespace() {
                if word.len() == 8 {
                    let v = u32::from_str_radix(word, 16)
                        .unwrap_or_else(|e| panic!("parse hex word {word:?}: {e}"));
                    bytes.extend_from_slice(&v.to_le_bytes());
                } else {
                    let v = u8::from_str_radix(word, 16)
                        .unwrap_or_else(|e| panic!("parse hex byte {word:?}: {e}"));
                    bytes.push(v);
                }
            }
        }
    }
    plist::from_bytes::<plist::Value>(&bytes)
        .unwrap_or_else(|e| panic!("parse __TEXT,__entitlements from {}: {e}", bin.display()))
        .into_dictionary()
        .expect("__TEXT,__entitlements root must be a dictionary")
}

/// Extract the simulator signing team prefix (`<TEAM>`) that `xcodebuild` used for
/// `application-identifier` (either the host login Keychain Apple Development team or
/// `FAKETEAMID`) so Direct Engine in `cargo test` (where host Keychain discovery is disabled for
/// hermeticity) receives the exact same simulator signing team without touching `DEVELOPMENT_TEAM`.
fn extract_xcode_sim_app_id_team(xb_app: &Path, exec_name: &str) -> String {
    let dict = read_macho_embedded_entitlements_dict(&xb_app.join(exec_name));
    dict.get("application-identifier")
        .and_then(|v| v.as_string())
        .and_then(|s| s.split('.').next())
        .unwrap_or("")
        .to_string()
}

fn run_direct_ios_sim(
    repo: &Path,
    scheme: &str,
    work_root: &Path,
    code_sign: bool,
    sim_team_id: &str,
    extra_settings: Vec<(String, String)>,
) -> PathBuf {
    let mut opts = MacosDirectBuildOptions::new(
        repo,
        work_root.join("direct-work"),
        work_root.join("direct-cache"),
    );
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.scheme_or_target = Some(scheme.to_string());
    opts.platform = ApplePlatform::IosSimulator;
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = code_sign;
    if !sim_team_id.is_empty() {
        opts.team_id = sim_team_id.to_string();
    }
    opts.extra_build_settings = extra_settings.into_iter().collect();
    let res = build_macos_direct(&opts)
        .unwrap_or_else(|e| panic!("Direct Engine build failed for {scheme}: {e:#}"));
    assert!(
        res.app_path.is_dir(),
        "Direct Engine did not produce {}",
        res.app_path.display()
    );
    res.app_path
}

fn assert_structurally_equivalent(xb_app: &Path, direct_app: &Path, label: &str) {
    let report = diff_ipas(xb_app, direct_app, &ArchiveDiffOptions::default())
        .unwrap_or_else(|e| panic!("diff_ipas failed for {label}: {e:#}"));
    let structural: Vec<_> = report
        .mismatches
        .iter()
        .filter(|m| {
            !matches!(
                m.category.as_str(),
                "content" | "macho_content" | "plist_resource" | "assets_car"
            )
        })
        .collect();
    assert!(
        report.structurally_equivalent && structural.is_empty(),
        "{label}: expected SE=True (0 structural diffs), got {} structural mismatch(es):\n{:#?}",
        structural.len(),
        structural
    );
}

fn read_plist_dict(path: &Path) -> Dictionary {
    plist::from_file::<_, plist::Value>(path)
        .unwrap_or_else(|e| panic!("read plist {}: {e}", path.display()))
        .into_dictionary()
        .unwrap_or_else(|| panic!("plist {} root is not a dictionary", path.display()))
}

fn extract_dylib_loads(bin: &Path) -> BTreeSet<String> {
    let txt = run_checked(
        Command::new("/usr/bin/otool").args(["-L", &bin.display().to_string()]),
        "otool -L",
    );
    txt.lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

fn write_minimal_scheme(xcodeproj: &Path, scheme: &str, target_id: &str, buildable_name: &str) {
    let schemes_dir = xcodeproj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&schemes_dir).unwrap();
    let proj_leaf = xcodeproj
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("App.xcodeproj");
    fs::write(
        schemes_dir.join(format!("{scheme}.xcscheme")),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "2700" version = "1.7">
  <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
    <BuildActionEntries>
      <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
        <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{target_id}" BuildableName = "{buildable_name}" BlueprintName = "{scheme}" ReferencedContainer = "container:{proj_leaf}"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
</Scheme>
"#
        ),
    )
    .unwrap();
}

/// Write a valid solid-color RGBA PNG (uncompressed zlib stored blocks) with exact pixel
/// dimensions so Apple `actool` compiles `.sticker` and `.stickersiconset` entries cleanly.
fn write_solid_rgba_png(path: &Path, width: u32, height: u32, rgba: [u8; 4]) {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    fn adler32(bytes: &[u8]) -> u32 {
        let mut s1 = 1u32;
        let mut s2 = 0u32;
        for &b in bytes {
            s1 = (s1 + u32::from(b)) % 65521;
            s2 = (s2 + s1) % 65521;
        }
        (s2 << 16) | s1
    }
    fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        let crc = crc32(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    let row_len = 1 + (width as usize) * 4;
    let mut row = Vec::with_capacity(row_len);
    row.push(0); // filter type None
    for _ in 0..width {
        row.extend_from_slice(&rgba);
    }
    let mut raw = Vec::with_capacity(row_len * (height as usize));
    for _ in 0..height {
        raw.extend_from_slice(&row);
    }
    let mut zlib = Vec::with_capacity(raw.len() + (raw.len() / 65535 + 1) * 5 + 6);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut off = 0usize;
    while off < raw.len() {
        let chunk_len = (raw.len() - off).min(65535);
        let is_final = u8::from(off + chunk_len == raw.len());
        zlib.push(is_final);
        let len16 = chunk_len as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[off..off + chunk_len]);
        off += chunk_len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::new();
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, png).unwrap();
}

#[test]
fn oracle_deployment_target_spelling_sync_group_membership_and_bundle_versions() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("SyncVerApp");
    let proj_dir = repo.join("SyncVerApp.xcodeproj");
    fs::create_dir_all(repo.join("AppSync/Resources")).unwrap();
    fs::create_dir_all(repo.join("ExtZero")).unwrap();
    fs::create_dir_all(repo.join("ExtGen")).unwrap();
    fs::create_dir_all(&proj_dir).unwrap();

    fs::write(
        repo.join("AppSync/App.swift"),
        "import Foundation\n@main struct SyncVerApp { static func main() { _ = Bundle.main.bundleIdentifier } }\n",
    )
    .unwrap();
    fs::write(repo.join("AppSync/Resources/payload.deb"), b"deb-bytes").unwrap();
    fs::write(repo.join("AppSync/Resources/skipped.txt"), b"skip-me").unwrap();
    let appicon_dir = repo.join("AppSync/Resources/Assets.xcassets/AppIcon.appiconset");
    fs::create_dir_all(&appicon_dir).unwrap();
    fs::write(
        repo.join("AppSync/Resources/Assets.xcassets/Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    write_solid_rgba_png(
        &appicon_dir.join("icon1024.png"),
        1024,
        1024,
        [30, 90, 200, 255],
    );
    fs::write(
        appicon_dir.join("Contents.json"),
        r#"{"images":[{"filename":"icon1024.png","idiom":"universal","platform":"ios","size":"1024x1024"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        repo.join("App-Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIcons</key><dict>
    <key>CFBundlePrimaryIcon</key><dict>
      <key>CFBundleIconFiles</key><array><string>AppIcon</string></array>
      <key>UIPrerenderedIcon</key><false/>
    </dict>
  </dict>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION_SHORT}</string>
  <key>CFBundleVersion</key><string>9999</string>
</dict></plist>
"#,
    )
    .unwrap();

    fs::write(
        repo.join("ExtZero/Ext.swift"),
        "import Foundation\npublic final class ZeroExt: NSObject {}\n",
    )
    .unwrap();
    fs::write(
        repo.join("ExtZero/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>XPC!</string>
  <key>CFBundleShortVersionString</key><string>2.0</string>
  <key>CFBundleVersion</key><string>0</string>
  <key>NSExtension</key><dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.share-services</string>
    <key>NSExtensionPrincipalClass</key><string>ZeroExt</string>
  </dict>
</dict></plist>
"#,
    )
    .unwrap();

    fs::write(
        repo.join("ExtGen/Ext.swift"),
        "import Foundation\npublic final class GenExt: NSObject {}\n",
    )
    .unwrap();
    fs::write(
        repo.join("ExtGen/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>NSExtension</key><dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.share-services</string>
    <key>NSExtensionPrincipalClass</key><string>GenExt</string>
  </dict>
</dict></plist>
"#,
    )
    .unwrap();

    fs::write(
        proj_dir.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
  archiveVersion = 1; classes = {}; objectVersion = 77;
  objects = {
    1000 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = SyncVerApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
    1001 = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = ExtZero.appex; sourceTree = BUILT_PRODUCTS_DIR; };
    1002 = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = ExtGen.appex; sourceTree = BUILT_PRODUCTS_DIR; };
    1003 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ExtZero/Ext.swift; sourceTree = "<group>"; };
    1004 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ExtGen/Ext.swift; sourceTree = "<group>"; };

    1100 = { isa = PBXFileSystemSynchronizedRootGroup; exceptions = (1101, 1102); path = AppSync; sourceTree = "<group>"; };
    1101 = { isa = PBXFileSystemSynchronizedBuildFileExceptionSet; membershipExceptions = ("Resources/payload.deb", "Resources/skipped.txt"); target = 2000; };
    1102 = { isa = PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet; buildPhase = 2002; membershipExceptions = ("Resources/payload.deb"); };

    1200 = { isa = PBXBuildFile; fileRef = 1003; };
    1201 = { isa = PBXBuildFile; fileRef = 1004; };
    1202 = { isa = PBXBuildFile; fileRef = 1001; settings = { ATTRIBUTES = (RemoveHeadersOnCopy, ); }; };
    1203 = { isa = PBXBuildFile; fileRef = 1002; settings = { ATTRIBUTES = (RemoveHeadersOnCopy, ); }; };

    1300 = { isa = PBXGroup; children = (1100, 1003, 1004, 1301); sourceTree = "<group>"; };
    1301 = { isa = PBXGroup; children = (1000, 1001, 1002); name = Products; sourceTree = "<group>"; };

    2001 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; };
    2002 = { isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; };
    2003 = { isa = PBXCopyFilesBuildPhase; buildActionMask = 2147483647; dstPath = ""; dstSubfolderSpec = 13; files = (1202, 1203); name = "Embed App Extensions"; runOnlyForDeploymentPostprocessing = 0; };
    2011 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (1200); runOnlyForDeploymentPostprocessing = 0; };
    2021 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (1201); runOnlyForDeploymentPostprocessing = 0; };

    2030 = { isa = PBXContainerItemProxy; containerPortal = 5000; proxyType = 1; remoteGlobalIDString = 2010; remoteInfo = ExtZero; };
    2031 = { isa = PBXTargetDependency; target = 2010; targetProxy = 2030; };
    2032 = { isa = PBXContainerItemProxy; containerPortal = 5000; proxyType = 1; remoteGlobalIDString = 2020; remoteInfo = ExtGen; };
    2033 = { isa = PBXTargetDependency; target = 2020; targetProxy = 2032; };

    2000 = {
      isa = PBXNativeTarget;
      buildConfigurationList = 3000;
      buildPhases = (2001, 2002, 2003);
      buildRules = ();
      dependencies = (2031, 2033);
      fileSystemSynchronizedGroups = (1100);
      name = SyncVerApp;
      productName = SyncVerApp;
      productReference = 1000;
      productType = "com.apple.product-type.application";
    };
    2010 = {
      isa = PBXNativeTarget;
      buildConfigurationList = 3010;
      buildPhases = (2011);
      buildRules = ();
      dependencies = ();
      name = ExtZero;
      productName = ExtZero;
      productReference = 1001;
      productType = "com.apple.product-type.app-extension";
    };
    2020 = {
      isa = PBXNativeTarget;
      buildConfigurationList = 3020;
      buildPhases = (2021);
      buildRules = ();
      dependencies = ();
      name = ExtGen;
      productName = ExtGen;
      productReference = 1002;
      productType = "com.apple.product-type.app-extension";
    };

    3000 = { isa = XCConfigurationList; buildConfigurations = (3001); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    3001 = { isa = XCBuildConfiguration; buildSettings = {
      CURRENT_PROJECT_VERSION = 1;
      ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
      GENERATE_INFOPLIST_FILE = NO;
      INFOPLIST_FILE = "App-Info.plist";
      IPHONEOS_DEPLOYMENT_TARGET = 18;
      LD_RUNPATH_SEARCH_PATHS = ("$(inherited)", "@executable_path/Frameworks");
      MARKETING_VERSION = 1.0;
      PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.syncver";
      PRODUCT_NAME = "$(TARGET_NAME)";
      SWIFT_VERSION = 5.0;
      TARGETED_DEVICE_FAMILY = "1,2";
      VERSION_SHORT = "27.5.0.0";
    }; name = Debug; };

    3010 = { isa = XCConfigurationList; buildConfigurations = (3011); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    3011 = { isa = XCBuildConfiguration; buildSettings = {
      GENERATE_INFOPLIST_FILE = NO;
      INFOPLIST_FILE = "ExtZero/Info.plist";
      IPHONEOS_DEPLOYMENT_TARGET = 18;
      PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.syncver.extzero";
      PRODUCT_NAME = "$(TARGET_NAME)";
      SKIP_INSTALL = YES;
      SWIFT_VERSION = 5.0;
      TARGETED_DEVICE_FAMILY = "1,2";
    }; name = Debug; };

    3020 = { isa = XCConfigurationList; buildConfigurations = (3021); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    3021 = { isa = XCBuildConfiguration; buildSettings = {
      GENERATE_INFOPLIST_FILE = YES;
      INFOPLIST_FILE = "ExtGen/Info.plist";
      IPHONEOS_DEPLOYMENT_TARGET = 18.0;
      PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.syncver.extgen";
      PRODUCT_NAME = "$(TARGET_NAME)";
      SKIP_INSTALL = YES;
      SWIFT_VERSION = 5.0;
      TARGETED_DEVICE_FAMILY = "1,2";
    }; name = Debug; };

    4000 = { isa = XCConfigurationList; buildConfigurations = (4001); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    4001 = { isa = XCBuildConfiguration; buildSettings = {
      SDKROOT = iphoneos;
      SWIFT_VERSION = 5.0;
    }; name = Debug; };

    5000 = {
      isa = PBXProject;
      buildConfigurationList = 4000;
      compatibilityVersion = "Xcode 16.0";
      developmentRegion = en;
      hasScannedForEncodings = 0;
      knownRegions = (en, Base);
      mainGroup = 1300;
      productRefGroup = 1301;
      projectDirPath = "";
      projectRoot = "";
      targets = (2000, 2010, 2020);
    };
  };
  rootObject = 5000;
}
"#,
    )
    .unwrap();
    write_minimal_scheme(&proj_dir, "SyncVerApp", "2000", "SyncVerApp.app");

    let xb_app = run_xcodebuild_ios_sim(&proj_dir, "SyncVerApp", &td.path().join("xb-dd"), &[]);
    let sim_team = extract_xcode_sim_app_id_team(&xb_app, "SyncVerApp");
    let dir_app = run_direct_ios_sim(
        &repo,
        "SyncVerApp",
        &td.path().join("dir-work"),
        true,
        &sim_team,
        vec![],
    );

    assert_structurally_equivalent(
        &xb_app,
        &dir_app,
        "deployment_target_spelling_sync_group_membership_and_bundle_versions",
    );

    // Explicit semantic checks on BOTH bundles:
    for (who, app) in [("xcodebuild", &xb_app), ("direct", &dir_app)] {
        assert!(
            app.join("payload.deb").is_file(),
            "{who}: payload.deb missing"
        );
        assert!(
            !app.join("skipped.txt").exists(),
            "{who}: skipped.txt leaked"
        );

        let app_plist = read_plist_dict(&app.join("Info.plist"));
        assert_eq!(
            app_plist
                .get("MinimumOSVersion")
                .and_then(|v| v.as_string()),
            Some("18"),
            "{who}: single-component MinimumOSVersion"
        );
        assert_eq!(
            app_plist.get("CFBundleVersion").and_then(|v| v.as_string()),
            Some("9999"),
            "{who}: literal CFBundleVersion preserved"
        );
        assert_eq!(
            app_plist
                .get("CFBundleShortVersionString")
                .and_then(|v| v.as_string()),
            Some("27.5.0.0"),
            "{who}: custom macro CFBundleShortVersionString preserved"
        );
        let primary_icon_files: Vec<&str> = app_plist
            .get("CFBundleIcons")
            .and_then(|v| v.as_dictionary())
            .and_then(|d| d.get("CFBundlePrimaryIcon"))
            .and_then(|v| v.as_dictionary())
            .and_then(|d| d.get("CFBundleIconFiles"))
            .and_then(|v| v.as_array())
            .expect("CFBundlePrimaryIcon.CFBundleIconFiles")
            .iter()
            .filter_map(|v| v.as_string())
            .collect();
        assert_eq!(
            primary_icon_files,
            vec!["AppIcon60x60"],
            "{who}: mergeCFBundleIcons must replace leaf CFBundleIconFiles array rather than appending"
        );

        let zero_plist = read_plist_dict(&app.join("PlugIns/ExtZero.appex/Info.plist"));
        assert_eq!(
            zero_plist
                .get("CFBundleVersion")
                .and_then(|v| v.as_string()),
            Some("0"),
            "{who}: ExtZero CFBundleVersion=0 preserved"
        );
        assert_eq!(
            zero_plist
                .get("MinimumOSVersion")
                .and_then(|v| v.as_string()),
            Some("18"),
            "{who}: ExtZero MinimumOSVersion=18 preserved"
        );

        let gen_plist = read_plist_dict(&app.join("PlugIns/ExtGen.appex/Info.plist"));
        assert!(
            !gen_plist.contains_key("CFBundleVersion"),
            "{who}: ExtGen with unset CURRENT_PROJECT_VERSION must elide CFBundleVersion"
        );
    }
}

#[test]
fn oracle_simulator_team_identifier_prefix_and_spm_process_exclude() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("EntExclApp");
    let proj_dir = repo.join("EntExclApp.xcodeproj");
    let pkg_dir = repo.join("LocalResPkg");
    fs::create_dir_all(pkg_dir.join("Sources/ResLib/Resources/CertificateFiles")).unwrap();
    fs::create_dir_all(&proj_dir).unwrap();

    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "LocalResPkg",
    platforms: [.iOS(.v17)],
    products: [.library(name: "ResLib", targets: ["ResLib"])],
    targets: [
        .target(
            name: "ResLib",
            exclude: ["Resources/CertificateFiles"],
            resources: [.process("Resources")]
        )
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/ResLib/ResLib.swift"),
        "import Foundation\npublic func resLibBundle() -> Bundle { .module }\n",
    )
    .unwrap();
    fs::write(pkg_dir.join("Sources/ResLib/Resources/Keep.txt"), "keep").unwrap();
    fs::write(
        pkg_dir.join("Sources/ResLib/Resources/CertificateFiles/root.der"),
        b"\x30\x82\x01\x00",
    )
    .unwrap();

    fs::write(
        repo.join("App.swift"),
        "import Foundation\nimport ResLib\n@main struct EntExclApp { static func main() { _ = resLibBundle() } }\n",
    )
    .unwrap();
    fs::write(
        repo.join("App.entitlements"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.developer.ubiquity-kvstore-identifier</key>
  <string>$(TeamIdentifierPrefix)$(CFBundleIdentifier)</string>
  <key>keychain-access-groups</key>
  <array>
    <string>$(AppIdentifierPrefix)io.xcloom.entexcl</string>
  </array>
</dict></plist>
"#,
    )
    .unwrap();

    fs::write(
        proj_dir.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
  archiveVersion = 1; classes = {}; objectVersion = 56;
  objects = {
    1000 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
    1001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = EntExclApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
    1002 = { isa = PBXBuildFile; fileRef = 1000; };
    1003 = { isa = PBXBuildFile; productRef = 1011; };
    1010 = { isa = XCLocalSwiftPackageReference; relativePath = LocalResPkg; };
    1011 = { isa = XCSwiftPackageProductDependency; package = 1010; productName = ResLib; };
    1100 = { isa = PBXGroup; children = (1000, 1101); sourceTree = "<group>"; };
    1101 = { isa = PBXGroup; children = (1001); name = Products; sourceTree = "<group>"; };
    2001 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (1002); runOnlyForDeploymentPostprocessing = 0; };
    2002 = { isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (1003); runOnlyForDeploymentPostprocessing = 0; };
    2000 = {
      isa = PBXNativeTarget;
      buildConfigurationList = 3000;
      buildPhases = (2001, 2002);
      buildRules = ();
      dependencies = ();
      name = EntExclApp;
      packageProductDependencies = (1011);
      productName = EntExclApp;
      productReference = 1001;
      productType = "com.apple.product-type.application";
    };
    3000 = { isa = XCConfigurationList; buildConfigurations = (3001); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    3001 = { isa = XCBuildConfiguration; buildSettings = {
      CODE_SIGN_ENTITLEMENTS = App.entitlements;
      GENERATE_INFOPLIST_FILE = YES;
      IPHONEOS_DEPLOYMENT_TARGET = 18.0;
      LD_RUNPATH_SEARCH_PATHS = ("$(inherited)", "@executable_path/Frameworks");
      PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.entexcl";
      PRODUCT_NAME = "$(TARGET_NAME)";
      SWIFT_VERSION = 5.0;
      TARGETED_DEVICE_FAMILY = "1,2";
    }; name = Debug; };
    4000 = { isa = XCConfigurationList; buildConfigurations = (4001); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    4001 = { isa = XCBuildConfiguration; buildSettings = {
      SDKROOT = iphoneos;
      SWIFT_VERSION = 5.0;
    }; name = Debug; };
    5000 = {
      isa = PBXProject;
      buildConfigurationList = 4000;
      compatibilityVersion = "Xcode 16.0";
      developmentRegion = en;
      hasScannedForEncodings = 0;
      knownRegions = (en, Base);
      mainGroup = 1100;
      packageReferences = (1010);
      productRefGroup = 1101;
      projectDirPath = "";
      projectRoot = "";
      targets = (2000);
    };
  };
  rootObject = 5000;
}
"#,
    )
    .unwrap();
    write_minimal_scheme(&proj_dir, "EntExclApp", "2000", "EntExclApp.app");

    // Case A: DEVELOPMENT_TEAM unset -> $(TeamIdentifierPrefix) is empty while application-identifier
    // and $(AppIdentifierPrefix) use the simulator signing team (login Keychain team or FAKETEAMID).
    let xb_unset =
        run_xcodebuild_ios_sim(&proj_dir, "EntExclApp", &td.path().join("xb-unset"), &[]);
    let unset_sim_team = extract_xcode_sim_app_id_team(&xb_unset, "EntExclApp");
    let dir_unset = run_direct_ios_sim(
        &repo,
        "EntExclApp",
        &td.path().join("dir-unset"),
        true,
        &unset_sim_team,
        vec![("DEVELOPMENT_TEAM".into(), String::new())],
    );
    assert_structurally_equivalent(
        &xb_unset,
        &dir_unset,
        "simulator_team_identifier_prefix_unset_and_spm_process_exclude",
    );
    for (who, app) in [("xcodebuild", &xb_unset), ("direct", &dir_unset)] {
        let ent = read_macho_embedded_entitlements_dict(&app.join("EntExclApp"));
        assert_eq!(
            ent.get("com.apple.developer.ubiquity-kvstore-identifier")
                .and_then(|v| v.as_string()),
            Some("io.xcloom.entexcl"),
            "{who}: unset DEVELOPMENT_TEAM must expand $(TeamIdentifierPrefix) to empty"
        );
        let bundle = app.join("LocalResPkg_ResLib.bundle");
        assert!(bundle.join("Keep.txt").is_file(), "{who}: Keep.txt missing");
        assert!(
            !bundle.join("root.der").exists() && !bundle.join("CertificateFiles/root.der").exists(),
            "{who}: excluded root.der must not be bundled"
        );
    }

    // Editing the target's signing metadata alone leaves both simulator prefixes
    // unchanged, including when the build reuses the prior work directory.
    let pbx = proj_dir.join("project.pbxproj");
    let source = fs::read_to_string(&pbx).unwrap();
    assert_eq!(source.matches("isa = PBXProject;").count(), 1);
    fs::write(
        &pbx,
        source.replace(
            "isa = PBXProject;",
            "isa = PBXProject; attributes = { TargetAttributes = { 2000 = { DevelopmentTeam = ATTR987654; }; }; };",
        ),
    )
    .unwrap();
    let xb_attr = run_xcodebuild_ios_sim(&proj_dir, "EntExclApp", &td.path().join("xb-unset"), &[]);
    let dir_attr = run_direct_ios_sim(
        &repo,
        "EntExclApp",
        &td.path().join("dir-unset"),
        true,
        &unset_sim_team,
        vec![("DEVELOPMENT_TEAM".into(), String::new())],
    );
    assert_structurally_equivalent(&xb_attr, &dir_attr, "simulator_target_team_metadata");
    for app in [&xb_attr, &dir_attr] {
        let ent = read_macho_embedded_entitlements_dict(&app.join("EntExclApp"));
        assert_eq!(
            ent.get("com.apple.developer.ubiquity-kvstore-identifier")
                .and_then(|v| v.as_string()),
            Some("io.xcloom.entexcl")
        );
        let app_id = ent
            .get("application-identifier")
            .and_then(|v| v.as_string());
        assert!(app_id.is_some_and(|id| id == format!("{unset_sim_team}.io.xcloom.entexcl")));
    }

    // Case B: explicit DEVELOPMENT_TEAM=ABCD123456 -> $(TeamIdentifierPrefix) expands to "ABCD123456.".
    let xb_set = run_xcodebuild_ios_sim(
        &proj_dir,
        "EntExclApp",
        &td.path().join("xb-set"),
        &["DEVELOPMENT_TEAM=ABCD123456"],
    );
    let set_sim_team = extract_xcode_sim_app_id_team(&xb_set, "EntExclApp");
    let dir_set = run_direct_ios_sim(
        &repo,
        "EntExclApp",
        &td.path().join("dir-set"),
        true,
        &set_sim_team,
        vec![("DEVELOPMENT_TEAM".into(), "ABCD123456".into())],
    );
    assert_structurally_equivalent(
        &xb_set,
        &dir_set,
        "simulator_team_identifier_prefix_explicit_team",
    );
    for (who, app) in [("xcodebuild", &xb_set), ("direct", &dir_set)] {
        let ent = read_macho_embedded_entitlements_dict(&app.join("EntExclApp"));
        assert_eq!(
            ent.get("com.apple.developer.ubiquity-kvstore-identifier")
                .and_then(|v| v.as_string()),
            Some("ABCD123456.io.xcloom.entexcl"),
            "{who}: explicit DEVELOPMENT_TEAM must expand $(TeamIdentifierPrefix)"
        );
    }
}

#[test]
fn oracle_static_spm_appintents_metadata_in_host_app() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("StaticIntentsHost");
    let proj_dir = repo.join("StaticIntentsHost.xcodeproj");
    let pkg_dir = repo.join("IntentsPkg");
    fs::create_dir_all(pkg_dir.join("Sources/IntentsCore")).unwrap();
    fs::create_dir_all(&proj_dir).unwrap();

    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "IntentsPkg",
    platforms: [.iOS(.v17)],
    products: [.library(name: "IntentsCore", targets: ["IntentsCore"])],
    targets: [.target(name: "IntentsCore")]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/IntentsCore/DemoIntents.swift"),
        r#"import AppIntents
import Foundation

public struct DemoSiteEntity: AppEntity {
    public static var typeDisplayRepresentation: TypeDisplayRepresentation = "Demo Site"
    public static var defaultQuery = DemoSiteQuery()
    public var id: String
    public var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(title: "\(id)")
    }
    public init(id: String) { self.id = id }
}

public struct DemoSiteQuery: EntityQuery {
    public init() {}
    public func entities(for identifiers: [String]) async throws -> [DemoSiteEntity] {
        identifiers.map(DemoSiteEntity.init(id:))
    }
}

public struct SelectDemoSiteIntent: AppIntent {
    public static var title: LocalizedStringResource = "Select Demo Site"
    @Parameter(title: "Site")
    public var site: DemoSiteEntity?
    public init() {}
    public func perform() async throws -> some IntentResult { .result() }
}
"#,
    )
    .unwrap();

    // Host app intentionally does NOT import AppIntents in its own sources.
    fs::write(
        repo.join("App.swift"),
        "import Foundation\nimport IntentsCore\n@main struct StaticIntentsHost { static func main() { _ = DemoSiteEntity(id: \"1\") } }\n",
    )
    .unwrap();

    fs::write(
        proj_dir.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
  archiveVersion = 1; classes = {}; objectVersion = 56;
  objects = {
    1000 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
    1001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = StaticIntentsHost.app; sourceTree = BUILT_PRODUCTS_DIR; };
    1002 = { isa = PBXBuildFile; fileRef = 1000; };
    1003 = { isa = PBXBuildFile; productRef = 1011; };
    1010 = { isa = XCLocalSwiftPackageReference; relativePath = IntentsPkg; };
    1011 = { isa = XCSwiftPackageProductDependency; package = 1010; productName = IntentsCore; };
    1100 = { isa = PBXGroup; children = (1000, 1101); sourceTree = "<group>"; };
    1101 = { isa = PBXGroup; children = (1001); name = Products; sourceTree = "<group>"; };
    2001 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (1002); runOnlyForDeploymentPostprocessing = 0; };
    2002 = { isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (1003); runOnlyForDeploymentPostprocessing = 0; };
    2000 = {
      isa = PBXNativeTarget;
      buildConfigurationList = 3000;
      buildPhases = (2001, 2002);
      buildRules = ();
      dependencies = ();
      name = StaticIntentsHost;
      packageProductDependencies = (1011);
      productName = StaticIntentsHost;
      productReference = 1001;
      productType = "com.apple.product-type.application";
    };
    3000 = { isa = XCConfigurationList; buildConfigurations = (3001); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    3001 = { isa = XCBuildConfiguration; buildSettings = {
      CURRENT_PROJECT_VERSION = 1;
      GENERATE_INFOPLIST_FILE = YES;
      IPHONEOS_DEPLOYMENT_TARGET = 18.0;
      LD_RUNPATH_SEARCH_PATHS = ("$(inherited)", "@executable_path/Frameworks");
      MARKETING_VERSION = 1.0;
      PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.staticintents";
      PRODUCT_NAME = "$(TARGET_NAME)";
      SWIFT_VERSION = 5.0;
      TARGETED_DEVICE_FAMILY = "1,2";
    }; name = Debug; };
    4000 = { isa = XCConfigurationList; buildConfigurations = (4001); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    4001 = { isa = XCBuildConfiguration; buildSettings = {
      SDKROOT = iphoneos;
      SWIFT_VERSION = 5.0;
    }; name = Debug; };
    5000 = {
      isa = PBXProject;
      buildConfigurationList = 4000;
      compatibilityVersion = "Xcode 16.0";
      developmentRegion = en;
      hasScannedForEncodings = 0;
      knownRegions = (en, Base);
      mainGroup = 1100;
      packageReferences = (1010);
      productRefGroup = 1101;
      projectDirPath = "";
      projectRoot = "";
      targets = (2000);
    };
  };
  rootObject = 5000;
}
"#,
    )
    .unwrap();
    write_minimal_scheme(
        &proj_dir,
        "StaticIntentsHost",
        "2000",
        "StaticIntentsHost.app",
    );

    let xb_app = run_xcodebuild_ios_sim(
        &proj_dir,
        "StaticIntentsHost",
        &td.path().join("xb-dd"),
        &[],
    );
    let sim_team = extract_xcode_sim_app_id_team(&xb_app, "StaticIntentsHost");
    let dir_app = run_direct_ios_sim(
        &repo,
        "StaticIntentsHost",
        &td.path().join("dir-work"),
        true,
        &sim_team,
        vec![],
    );

    assert_structurally_equivalent(
        &xb_app,
        &dir_app,
        "static_spm_appintents_metadata_in_host_app",
    );

    fn canonicalize_json(val: serde_json::Value) -> serde_json::Value {
        match val {
            serde_json::Value::Object(map) => {
                let mut pairs: Vec<(String, serde_json::Value)> = map
                    .into_iter()
                    .map(|(k, v)| (k, canonicalize_json(v)))
                    .collect();
                pairs.sort_by(|a, b| a.0.cmp(&b.0));
                serde_json::Value::Object(pairs.into_iter().collect())
            }
            serde_json::Value::Array(items) => {
                let mut norm: Vec<(String, serde_json::Value)> = items
                    .into_iter()
                    .map(|v| {
                        let c = canonicalize_json(v);
                        let key = serde_json::to_string(&c).unwrap_or_default();
                        (key, c)
                    })
                    .collect();
                norm.sort_by(|a, b| a.0.cmp(&b.0));
                serde_json::Value::Array(norm.into_iter().map(|(_, v)| v).collect())
            }
            other => other,
        }
    }

    let xb_meta_path = xb_app.join("Metadata.appintents/extract.actionsdata");
    let dir_meta_path = dir_app.join("Metadata.appintents/extract.actionsdata");
    assert!(
        xb_meta_path.is_file(),
        "xcodebuild: Metadata.appintents/extract.actionsdata missing"
    );
    assert!(
        dir_meta_path.is_file(),
        "direct: Metadata.appintents/extract.actionsdata missing"
    );
    let xb_parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&xb_meta_path).unwrap()).unwrap();
    let dir_parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&dir_meta_path).unwrap()).unwrap();

    for (who, parsed) in [("xcodebuild", &xb_parsed), ("direct", &dir_parsed)] {
        assert!(
            parsed
                .get("entities")
                .and_then(|v| v.as_object())
                .is_some_and(|m| m.contains_key("DemoSiteEntity")),
            "{who}: DemoSiteEntity missing in extract.actionsdata"
        );
        assert!(
            parsed
                .get("actions")
                .and_then(|v| v.as_object())
                .is_some_and(|m| m.contains_key("SelectDemoSiteIntent")),
            "{who}: SelectDemoSiteIntent missing in extract.actionsdata"
        );
    }
    assert_eq!(
        canonicalize_json(dir_parsed),
        canonicalize_json(xb_parsed),
        "Direct Engine Metadata.appintents/extract.actionsdata must match Xcode 27.2 across the full JSON document"
    );
}

fn build_dynamic_framework_xcframework(dst_root: &Path, name: &str, sdk: &str) -> PathBuf {
    let xcf = dst_root.join(format!("{name}.xcframework"));
    let slice_id = "ios-arm64-simulator";
    let fw_dir = xcf.join(slice_id).join(format!("{name}.framework"));
    let hdr_dir = fw_dir.join("Headers");
    let mod_dir = fw_dir.join("Modules");
    fs::create_dir_all(&hdr_dir).unwrap();
    fs::create_dir_all(&mod_dir).unwrap();

    fs::write(
        hdr_dir.join(format!("{name}.h")),
        format!("int {name}_version(void);\n"),
    )
    .unwrap();
    fs::write(
        mod_dir.join("module.modulemap"),
        format!("framework module {name} {{\n  umbrella header \"{name}.h\"\n  export *\n}}\n"),
    )
    .unwrap();
    let tmp_c = dst_root.join(format!("{name}.c"));
    fs::write(
        &tmp_c,
        format!("int {name}_version(void) {{ return 42; }}\n"),
    )
    .unwrap();
    run_checked(
        Command::new("/usr/bin/xcrun").args([
            "clang",
            "-isysroot",
            sdk,
            "-dynamiclib",
            "-target",
            "arm64-apple-ios17.0-simulator",
            "-install_name",
            &format!("@rpath/{name}.framework/{name}"),
            "-o",
            &fw_dir.join(name).display().to_string(),
            &tmp_c.display().to_string(),
        ]),
        &format!("clang dynamic xcf {name}"),
    );
    let _ = fs::remove_file(&tmp_c);
    fs::write(
        fw_dir.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>{name}</string>
  <key>CFBundleIdentifier</key><string>io.xcloom.xcf.{name}</string>
  <key>CFBundleName</key><string>{name}</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleSupportedPlatforms</key><array><string>iPhoneSimulator</string></array>
  <key>MinimumOSVersion</key><string>17.0</string>
</dict></plist>"#
        ),
    )
    .unwrap();
    fs::write(
        xcf.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AvailableLibraries</key>
  <array><dict>
    <key>LibraryIdentifier</key><string>{slice_id}</string>
    <key>LibraryPath</key><string>{name}.framework</string>
    <key>SupportedArchitectures</key><array><string>arm64</string></array>
    <key>SupportedPlatform</key><string>ios</string>
    <key>SupportedPlatformVariant</key><string>simulator</string>
  </dict></array>
  <key>CFBundlePackageType</key><string>XFWK</string>
  <key>XCFrameworkFormatVersion</key><string>1.0</string>
</dict></plist>"#
        ),
    )
    .unwrap();
    xcf
}

#[test]
fn oracle_xib_custom_fonts_sticker_pack_extension_and_dynamic_xcf_boundary() {
    let td = tempfile::tempdir().unwrap();
    let sdk = iphonesimulator_sdk_path();
    let repo = td.path().join("WikiParityApp");
    let proj_dir = repo.join("WikiParityApp.xcodeproj");
    let pkg_dir = repo.join("ComponentsPkg");
    fs::create_dir_all(pkg_dir.join("Sources/Components")).unwrap();
    fs::create_dir_all(repo.join("CoreKit")).unwrap();
    fs::create_dir_all(repo.join("WidgetExt")).unwrap();
    fs::create_dir_all(
        repo.join("Stickers/Stickers.xcassets/Sticker Pack.stickerpack/Globe.sticker"),
    )
    .unwrap();
    fs::create_dir_all(repo.join("Stickers/Stickers.xcassets/iMessage App Icon.stickersiconset"))
        .unwrap();
    fs::create_dir_all(&proj_dir).unwrap();

    // 1. Dynamic XCFramework wrapped by local SwiftPM package, linked by CoreKit.framework.
    let _xcf = build_dynamic_framework_xcframework(&pkg_dir, "RiveDemo", &sdk);
    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "ComponentsPkg",
    platforms: [.iOS(.v17)],
    products: [
        .library(name: "Components", targets: ["Components"]),
        .library(name: "RiveDemo", targets: ["RiveDemo"]),
    ],
    targets: [
        .binaryTarget(name: "RiveDemo", path: "RiveDemo.xcframework"),
        .target(name: "Components", dependencies: ["RiveDemo"]),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/Components/Components.swift"),
        "import RiveDemo\npublic func componentVersion() -> Int32 { RiveDemo_version() }\n",
    )
    .unwrap();

    // 2. Native dynamic framework CoreKit linking static SwiftPM Components (-> RiveDemo.xcframework).
    fs::write(
        repo.join("CoreKit/CoreKit.swift"),
        "import Components\npublic func coreVersion() -> Int32 { componentVersion() }\n",
    )
    .unwrap();

    // 3. Sibling WidgetExt.appex linking ONLY CoreKit.framework (NOT RiveDemo directly).
    fs::write(
        repo.join("WidgetExt/WidgetExt.swift"),
        "import Foundation\nimport CoreKit\npublic final class WidgetEntry: NSObject { public func v() -> Int32 { coreVersion() } }\n",
    )
    .unwrap();
    fs::write(
        repo.join("WidgetExt/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>NSExtension</key><dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.widgetkit-extension</string>
  </dict>
</dict></plist>
"#,
    )
    .unwrap();

    // 4. Sticker pack asset catalog inside `.xcassets`.
    fs::write(
        repo.join("Stickers/Stickers.xcassets/Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        repo.join("Stickers/Stickers.xcassets/Sticker Pack.stickerpack/Contents.json"),
        r#"{"info":{"author":"xcode","version":1},"properties":{"grid-size":"regular"},"stickers":[{"filename":"Globe.sticker"}]}"#,
    )
    .unwrap();
    fs::write(
        repo.join(
            "Stickers/Stickers.xcassets/Sticker Pack.stickerpack/Globe.sticker/Contents.json",
        ),
        r#"{"info":{"author":"xcode","version":1},"properties":{"filename":"globe.png"}}"#,
    )
    .unwrap();
    write_solid_rgba_png(
        &repo.join("Stickers/Stickers.xcassets/Sticker Pack.stickerpack/Globe.sticker/globe.png"),
        300,
        300,
        [20, 120, 220, 255],
    );
    fs::write(
        repo.join("Stickers/Stickers.xcassets/iMessage App Icon.stickersiconset/Contents.json"),
        r#"{
  "images": [
    {"filename":"icon-60x45@2x.png","idiom":"iphone","scale":"2x","size":"60x45"},
    {"filename":"icon-60x45@3x.png","idiom":"iphone","scale":"3x","size":"60x45"},
    {"filename":"icon-67x50@2x.png","idiom":"ipad","scale":"2x","size":"67x50"},
    {"filename":"icon-74x55@2x.png","idiom":"ipad","scale":"2x","size":"74x55"},
    {"filename":"icon-27x20@2x.png","idiom":"universal","platform":"ios","scale":"2x","size":"27x20"},
    {"filename":"icon-27x20@3x.png","idiom":"universal","platform":"ios","scale":"3x","size":"27x20"},
    {"filename":"icon-32x24@2x.png","idiom":"universal","platform":"ios","scale":"2x","size":"32x24"},
    {"filename":"icon-32x24@3x.png","idiom":"universal","platform":"ios","scale":"3x","size":"32x24"},
    {"filename":"icon-1024x768.png","idiom":"ios-marketing","platform":"ios","scale":"1x","size":"1024x768"}
  ],
  "info":{"author":"xcode","version":1}
}"#,
    )
    .unwrap();
    for (fname, w, h) in [
        ("icon-60x45@2x.png", 120, 90),
        ("icon-60x45@3x.png", 180, 135),
        ("icon-67x50@2x.png", 134, 100),
        ("icon-74x55@2x.png", 148, 110),
        ("icon-27x20@2x.png", 54, 40),
        ("icon-27x20@3x.png", 81, 60),
        ("icon-32x24@2x.png", 64, 48),
        ("icon-32x24@3x.png", 96, 72),
        ("icon-1024x768.png", 1024, 768),
    ] {
        write_solid_rgba_png(
            &repo
                .join("Stickers/Stickers.xcassets/iMessage App Icon.stickersiconset")
                .join(fname),
            w,
            h,
            [240, 240, 240, 255],
        );
    }
    fs::write(
        repo.join("Stickers/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key><string>Wiki Stickers</string>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>XPC!</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>0</string>
</dict></plist>
"#,
    )
    .unwrap();

    // 5. Host app with XIB custom font (Georgia.ttf) + source Info.plist UIAppFonts ([BrandFont.ttf]).
    fs::write(
        repo.join("App.swift"),
        "import Foundation\nimport CoreKit\n@main struct WikiParityApp { static func main() { _ = coreVersion() } }\n",
    )
    .unwrap();
    fs::write(
        repo.join("CardView.xib"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<document type="com.apple.InterfaceBuilder3.CocoaTouch.XIB" version="3.0" toolsVersion="23000" targetRuntime="iOS.CocoaTouch" propertyAccessControl="none" useAutolayout="YES">
    <customFonts key="customFonts">
        <array key="Georgia.ttf">
            <string>Georgia</string>
        </array>
    </customFonts>
    <objects>
        <placeholder placeholderIdentifier="IBFilesOwner" id="-1" userLabel="File's Owner"/>
        <placeholder placeholderIdentifier="IBFirstResponder" id="-2" customClass="UIResponder"/>
        <view contentMode="scaleToFill" id="iN0-l3-epB">
            <rect key="frame" x="0.0" y="0.0" width="320" height="200"/>
            <subviews>
                <label opaque="NO" userInteractionEnabled="NO" contentMode="left" text="Hello" textAlignment="natural" lineBreakMode="tailTruncation" baselineAdjustment="alignBaselines" adjustsFontSizeToFit="NO" id="lbl-1">
                    <rect key="frame" x="20" y="20" width="200" height="24"/>
                    <fontDescription key="fontDescription" name="Georgia" family="Georgia" pointSize="17"/>
                    <nil key="textColor"/>
                    <nil key="highlightedColor"/>
                </label>
            </subviews>
        </view>
    </objects>
</document>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App-Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>UIAppFonts</key>
  <array><string>BrandFont.ttf</string></array>
</dict></plist>
"#,
    )
    .unwrap();

    fs::write(
        proj_dir.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
  archiveVersion = 1; classes = {}; objectVersion = 56;
  objects = {
    1000 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = WikiParityApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
    1001 = { isa = PBXFileReference; explicitFileType = wrapper.framework; includeInIndex = 0; path = CoreKit.framework; sourceTree = BUILT_PRODUCTS_DIR; };
    1002 = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = WidgetExt.appex; sourceTree = BUILT_PRODUCTS_DIR; };
    1003 = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = "Wiki Stickers.appex"; sourceTree = BUILT_PRODUCTS_DIR; };
    1004 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
    1005 = { isa = PBXFileReference; lastKnownFileType = file.xib; path = CardView.xib; sourceTree = "<group>"; };
    1006 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = CoreKit/CoreKit.swift; sourceTree = "<group>"; };
    1007 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = WidgetExt/WidgetExt.swift; sourceTree = "<group>"; };
    1008 = { isa = PBXFileReference; lastKnownFileType = folder.assetcatalog; path = Stickers/Stickers.xcassets; sourceTree = "<group>"; };

    1010 = { isa = XCLocalSwiftPackageReference; relativePath = ComponentsPkg; };
    1011 = { isa = XCSwiftPackageProductDependency; package = 1010; productName = Components; };
    1012 = { isa = XCSwiftPackageProductDependency; package = 1010; productName = RiveDemo; };

    1200 = { isa = PBXBuildFile; fileRef = 1004; };
    1201 = { isa = PBXBuildFile; fileRef = 1005; };
    1202 = { isa = PBXBuildFile; fileRef = 1001; };
    1203 = { isa = PBXBuildFile; fileRef = 1001; settings = { ATTRIBUTES = (CodeSignOnCopy, RemoveHeadersOnCopy, ); }; };
    1204 = { isa = PBXBuildFile; fileRef = 1002; settings = { ATTRIBUTES = (RemoveHeadersOnCopy, ); }; };
    1205 = { isa = PBXBuildFile; fileRef = 1003; settings = { ATTRIBUTES = (RemoveHeadersOnCopy, ); }; };
    1206 = { isa = PBXBuildFile; fileRef = 1006; };
    1207 = { isa = PBXBuildFile; productRef = 1011; };
    1208 = { isa = PBXBuildFile; fileRef = 1007; };
    1209 = { isa = PBXBuildFile; fileRef = 1001; };
    1210 = { isa = PBXBuildFile; fileRef = 1008; };
    1211 = { isa = PBXBuildFile; productRef = 1012; };

    1300 = { isa = PBXGroup; children = (1004, 1005, 1006, 1007, 1008, 1301); sourceTree = "<group>"; };
    1301 = { isa = PBXGroup; children = (1000, 1001, 1002, 1003); name = Products; sourceTree = "<group>"; };

    2001 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (1200); runOnlyForDeploymentPostprocessing = 0; };
    2002 = { isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (1202, 1211); runOnlyForDeploymentPostprocessing = 0; };
    2003 = { isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = (1201); runOnlyForDeploymentPostprocessing = 0; };
    2004 = { isa = PBXCopyFilesBuildPhase; buildActionMask = 2147483647; dstPath = ""; dstSubfolderSpec = 10; files = (1203); name = "Embed Frameworks"; runOnlyForDeploymentPostprocessing = 0; };
    2005 = { isa = PBXCopyFilesBuildPhase; buildActionMask = 2147483647; dstPath = ""; dstSubfolderSpec = 13; files = (1204, 1205); name = "Embed App Extensions"; runOnlyForDeploymentPostprocessing = 0; };

    2011 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (1206); runOnlyForDeploymentPostprocessing = 0; };
    2012 = { isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (1207); runOnlyForDeploymentPostprocessing = 0; };

    2021 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (1208); runOnlyForDeploymentPostprocessing = 0; };
    2022 = { isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (1209); runOnlyForDeploymentPostprocessing = 0; };

    2031 = { isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = (1210); runOnlyForDeploymentPostprocessing = 0; };

    2100 = { isa = PBXContainerItemProxy; containerPortal = 5000; proxyType = 1; remoteGlobalIDString = 2010; remoteInfo = CoreKit; };
    2101 = { isa = PBXTargetDependency; target = 2010; targetProxy = 2100; };
    2102 = { isa = PBXContainerItemProxy; containerPortal = 5000; proxyType = 1; remoteGlobalIDString = 2020; remoteInfo = WidgetExt; };
    2103 = { isa = PBXTargetDependency; target = 2020; targetProxy = 2102; };
    2104 = { isa = PBXContainerItemProxy; containerPortal = 5000; proxyType = 1; remoteGlobalIDString = 2030; remoteInfo = "Wiki Stickers"; };
    2105 = { isa = PBXTargetDependency; target = 2030; targetProxy = 2104; };
    2106 = { isa = PBXContainerItemProxy; containerPortal = 5000; proxyType = 1; remoteGlobalIDString = 2010; remoteInfo = CoreKit; };
    2107 = { isa = PBXTargetDependency; target = 2010; targetProxy = 2106; };

    2000 = {
      isa = PBXNativeTarget;
      buildConfigurationList = 3000;
      buildPhases = (2001, 2002, 2003, 2004, 2005);
      buildRules = ();
      dependencies = (2101, 2103, 2105);
      name = WikiParityApp;
      packageProductDependencies = (1012);
      productName = WikiParityApp;
      productReference = 1000;
      productType = "com.apple.product-type.application";
    };
    2010 = {
      isa = PBXNativeTarget;
      buildConfigurationList = 3010;
      buildPhases = (2011, 2012);
      buildRules = ();
      dependencies = ();
      name = CoreKit;
      packageProductDependencies = (1011);
      productName = CoreKit;
      productReference = 1001;
      productType = "com.apple.product-type.framework";
    };
    2020 = {
      isa = PBXNativeTarget;
      buildConfigurationList = 3020;
      buildPhases = (2021, 2022);
      buildRules = ();
      dependencies = (2107);
      name = WidgetExt;
      productName = WidgetExt;
      productReference = 1002;
      productType = "com.apple.product-type.app-extension";
    };
    2030 = {
      isa = PBXNativeTarget;
      buildConfigurationList = 3030;
      buildPhases = (2031);
      buildRules = ();
      dependencies = ();
      name = "Wiki Stickers";
      productName = "Wiki Stickers";
      productReference = 1003;
      productType = "com.apple.product-type.app-extension.messages-sticker-pack";
    };

    3000 = { isa = XCConfigurationList; buildConfigurations = (3001); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    3001 = { isa = XCBuildConfiguration; buildSettings = {
      GENERATE_INFOPLIST_FILE = NO;
      INFOPLIST_FILE = "App-Info.plist";
      IPHONEOS_DEPLOYMENT_TARGET = 18.0;
      LD_RUNPATH_SEARCH_PATHS = ("$(inherited)", "@executable_path/Frameworks");
      PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.wikiparity";
      PRODUCT_NAME = "$(TARGET_NAME)";
      SWIFT_VERSION = 5.0;
      TARGETED_DEVICE_FAMILY = "1,2";
    }; name = Debug; };

    3010 = { isa = XCConfigurationList; buildConfigurations = (3011); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    3011 = { isa = XCBuildConfiguration; buildSettings = {
      DEFINES_MODULE = YES;
      DYLIB_INSTALL_NAME_BASE = "@rpath";
      GENERATE_INFOPLIST_FILE = YES;
      IPHONEOS_DEPLOYMENT_TARGET = 18.0;
      LD_RUNPATH_SEARCH_PATHS = ("$(inherited)", "@executable_path/Frameworks", "@loader_path/Frameworks");
      PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.wikiparity.corekit";
      PRODUCT_NAME = "$(TARGET_NAME)";
      SKIP_INSTALL = YES;
      SWIFT_VERSION = 5.0;
      TARGETED_DEVICE_FAMILY = "1,2";
    }; name = Debug; };

    3020 = { isa = XCConfigurationList; buildConfigurations = (3021); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    3021 = { isa = XCBuildConfiguration; buildSettings = {
      GENERATE_INFOPLIST_FILE = YES;
      INFOPLIST_FILE = "WidgetExt/Info.plist";
      IPHONEOS_DEPLOYMENT_TARGET = 18.0;
      LD_RUNPATH_SEARCH_PATHS = ("$(inherited)", "@executable_path/Frameworks", "@executable_path/../../Frameworks");
      PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.wikiparity.widgetext";
      PRODUCT_NAME = "$(TARGET_NAME)";
      SKIP_INSTALL = YES;
      SWIFT_VERSION = 5.0;
      TARGETED_DEVICE_FAMILY = "1,2";
    }; name = Debug; };

    3030 = { isa = XCConfigurationList; buildConfigurations = (3031); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    3031 = { isa = XCBuildConfiguration; buildSettings = {
      ASSETCATALOG_COMPILER_APPICON_NAME = "iMessage App Icon";
      GENERATE_INFOPLIST_FILE = NO;
      INFOPLIST_FILE = "Stickers/Info.plist";
      IPHONEOS_DEPLOYMENT_TARGET = 18.0;
      PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.wikiparity.stickers";
      PRODUCT_NAME = "$(TARGET_NAME)";
      SKIP_INSTALL = YES;
      TARGETED_DEVICE_FAMILY = "1,2";
    }; name = Debug; };

    4000 = { isa = XCConfigurationList; buildConfigurations = (4001); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    4001 = { isa = XCBuildConfiguration; buildSettings = {
      SDKROOT = iphoneos;
      SWIFT_VERSION = 5.0;
    }; name = Debug; };

    5000 = {
      isa = PBXProject;
      buildConfigurationList = 4000;
      compatibilityVersion = "Xcode 16.0";
      developmentRegion = en;
      hasScannedForEncodings = 0;
      knownRegions = (en, Base);
      mainGroup = 1300;
      packageReferences = (1010);
      productRefGroup = 1301;
      projectDirPath = "";
      projectRoot = "";
      targets = (2000, 2010, 2020, 2030);
    };
  };
  rootObject = 5000;
}
"#,
    )
    .unwrap();
    write_minimal_scheme(&proj_dir, "WikiParityApp", "2000", "WikiParityApp.app");

    let xb_app = run_xcodebuild_ios_sim(&proj_dir, "WikiParityApp", &td.path().join("xb-dd"), &[]);
    let sim_team = extract_xcode_sim_app_id_team(&xb_app, "WikiParityApp");
    let dir_app = run_direct_ios_sim(
        &repo,
        "WikiParityApp",
        &td.path().join("dir-work"),
        true,
        &sim_team,
        vec![],
    );

    assert_structurally_equivalent(
        &xb_app,
        &dir_app,
        "xib_custom_fonts_sticker_pack_extension_and_dynamic_xcf_boundary",
    );

    run_checked(
        Command::new("/usr/bin/codesign").args([
            "--verify",
            "--deep",
            "--strict",
            &dir_app.display().to_string(),
        ]),
        "codesign --verify --deep --strict WikiParityApp.app",
    );

    for (who, app) in [("xcodebuild", &xb_app), ("direct", &dir_app)] {
        // 1. UIAppFonts array merge (source BrandFont.ttf + ibtool Georgia.ttf).
        let app_plist = read_plist_dict(&app.join("Info.plist"));
        let fonts: Vec<&str> = app_plist
            .get("UIAppFonts")
            .and_then(|v| v.as_array())
            .unwrap_or_else(|| panic!("{who}: UIAppFonts missing"))
            .iter()
            .filter_map(|v| v.as_string())
            .collect();
        assert_eq!(
            fonts,
            vec!["BrandFont.ttf", "Georgia.ttf"],
            "{who}: UIAppFonts merge mismatch"
        );

        // 2. Sticker Pack compiled bundle, partial Info.plist, and single-arch thinned stub binary.
        let stickers_appex = app.join("PlugIns/Wiki Stickers.appex");
        assert!(
            stickers_appex
                .join("Sticker Pack.stickerpack/Info.plist")
                .is_file(),
            "{who}: compiled Sticker Pack.stickerpack missing"
        );
        let stickers_plist = read_plist_dict(&stickers_appex.join("Info.plist"));
        assert_eq!(
            stickers_plist
                .get("IMStickerPackPath")
                .and_then(|v| v.as_string()),
            Some("Sticker Pack.stickerpack"),
            "{who}: IMStickerPackPath missing"
        );
        assert!(
            stickers_plist.contains_key("CFBundleIcons"),
            "{who}: CFBundleIcons missing in Sticker Pack Info.plist"
        );
        let lipo_info = run_checked(
            Command::new("/usr/bin/lipo").args([
                "-info",
                &stickers_appex.join("Wiki Stickers").display().to_string(),
            ]),
            "lipo -info Wiki Stickers",
        );
        assert!(
            lipo_info.contains("arm64") && !lipo_info.contains("x86_64"),
            "{who}: stub binary must be thinned to arm64 only, got: {lipo_info}"
        );

        // 3. Dynamic XCFramework boundary: CoreKit links RiveDemo, WidgetExt does NOT.
        let core_loads = extract_dylib_loads(&app.join("Frameworks/CoreKit.framework/CoreKit"));
        assert!(
            core_loads.contains("@rpath/RiveDemo.framework/RiveDemo"),
            "{who}: CoreKit must link RiveDemo: {core_loads:?}"
        );
        let widget_loads = extract_dylib_loads(&app.join("PlugIns/WidgetExt.appex/WidgetExt"));
        assert!(
            widget_loads.contains("@rpath/CoreKit.framework/CoreKit"),
            "{who}: WidgetExt must link CoreKit: {widget_loads:?}"
        );
        assert!(
            !widget_loads.contains("@rpath/RiveDemo.framework/RiveDemo"),
            "{who}: WidgetExt must NOT transitively link RiveDemo across CoreKit.framework: {widget_loads:?}"
        );
    }
}
