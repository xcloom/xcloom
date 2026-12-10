//! T1 Real Xcode 27.2 Oracle — 6.4-A 7-Check Release Archive Parity Matrix (`B-5`).
//!
//! Builds a real multi-target iOS Release app (`ReleaseParityApp.app` + embedded
//! `ParityCore.framework` + embedded `ReleaseParityWidget.appex`) containing Swift
//! (`@inline(__always)`, `@inline(never)`, and a dead unreachable function), Objective-C/C,
//! `Assets.xcassets` (`AppIcon`, `Badge`, `BrandAccent`), Core Data `.xcdatamodeld`, Metal
//! `.metal` shader, and `en.lproj` / `fr.lproj` `.strings` resources under `-O`, WMO
//! (`wholemodule`), and `-dead_strip` using:
//!   1. Two consecutive native `xcodebuild archive` runs (`CODE_SIGNING_ALLOWED=NO`, ad-hoc signed
//!      deepest-first with Apple `/usr/bin/codesign --force --sign -`) to derive the bounded
//!      two-run nondeterminism baseline;
//!   2. `xcloom archive --local --engine direct --adhoc-inspect` on the same repository, plus a
//!      hermetic `.p12` + App Store `.mobileprovision` App Store `.ipa` export comparison against
//!      `pack_ipa_from_archive` on the native `xcodebuild` archive.
//!
//! Verifies all 7 Release archive checks:
//!   1. Recursive file list / permissions / symlinks parity (bounded by `xcodebuild` self-diff);
//!   2. `Info.plist` (modulo explicit named known gaps), `LC_BUILD_VERSION`, and final signed
//!      `Entitlements` parity across app, framework, and appex;
//!   3. `Assets.car` rendition metadata (`assetutil --info`), pure-Rust pixel decoding, and Apple
//!      CoreUI (`coreui_dump.m`) decoded RGBA8 pixel parity;
//!   4. Core Data `.momd` (`VersionInfo.plist` dict + non-empty `.mom`), Metal `default.metallib`
//!      (`MTLB` magic), and `en.lproj`/`fr.lproj` parsed `.strings` key-value map parity;
//!   5. Post-strip symbolication parity (`dwarfdump --uuid` across app/framework/appex, `strip -x`,
//!      `atos -i` `file:line` + inline frame stacks vs `xcodebuild`, zero `.dSYM` path leaks);
//!   6. `/usr/bin/codesign --verify --deep --strict` + `xcloom preflight --method app-store`
//!      (parity with xcodebuild baseline, 0 unexpected errors) + zero dynamic-replacement /
//!      `XCLoom` / `.dev` residues (`otool -L`, `Info.plist`, `nm` symbols);
//!   7. Release optimization (`-O` / WMO / `-dead_strip`): dead function stripped, live symbols
//!      present, `ENABLE_DEBUG_DYLIB=NO` (no `.debug.dylib`).
//!
//! Also exercises `xcloom verify parity --fast --json --redact-report <file>` on the fixture and
//! proves `git status --porcelain` stays completely clean and zero paths/secrets leak into the
//! redacted report. Never boots an iOS Simulator (`XCLOOM_SIM_BOOT_CMD=/usr/bin/false`).

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use plist::{Dictionary, Value as PlistValue};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_pack::{
    archive::read_archived_entitlements, compare_assets_car, compare_post_strip_symbolication,
    compute_archive_self_diff_baseline, diff_xcarchives, pack_ipa_from_archive,
    unpack_ipa_confined, ArchiveDiffOptions, PackIpaOptions, SymbolicationParityOptions,
};

fn xcloom_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_xcloom"))
}

fn make_patterned_rgba_png(w: u32, h: u32, base: [u8; 4], accent: [u8; 4]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut buf, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().unwrap();
        let mut raw = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                let px = if x >= w / 4 && x < (3 * w) / 4 && y >= h / 4 && y < (3 * h) / 4 {
                    accent
                } else {
                    base
                };
                raw.extend_from_slice(&px);
            }
        }
        writer.write_image_data(&raw).unwrap();
    }
    buf
}

fn write_appstore_mobileprovision(
    path: &Path,
    team_id: &str,
    bundle_id: &str,
    cert_der: &[u8],
    extra_app_groups: &[&str],
    extra_associated_domains: &[&str],
) {
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        PlistValue::String(format!("{team_id}.{bundle_id}")),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        PlistValue::String(team_id.to_string()),
    );
    ent.insert("get-task-allow".into(), PlistValue::Boolean(false));
    ent.insert("beta-reports-active".into(), PlistValue::Boolean(true));
    if !extra_app_groups.is_empty() {
        ent.insert(
            "com.apple.security.application-groups".into(),
            PlistValue::Array(
                extra_app_groups
                    .iter()
                    .map(|g| PlistValue::String((*g).to_string()))
                    .collect(),
            ),
        );
    }
    if !extra_associated_domains.is_empty() {
        ent.insert(
            "com.apple.developer.associated-domains".into(),
            PlistValue::Array(
                extra_associated_domains
                    .iter()
                    .map(|d| PlistValue::String((*d).to_string()))
                    .collect(),
            ),
        );
    }

    let mut root = Dictionary::new();
    root.insert(
        "Name".into(),
        PlistValue::String(format!("AppStore {bundle_id}")),
    );
    root.insert(
        "TeamIdentifier".into(),
        PlistValue::Array(vec![PlistValue::String(team_id.to_string())]),
    );
    root.insert(
        "DeveloperCertificates".into(),
        PlistValue::Array(vec![PlistValue::Data(cert_der.to_vec())]),
    );
    root.insert(
        "CreationDate".into(),
        PlistValue::Date(plist::Date::from(
            std::time::SystemTime::now() - std::time::Duration::from_secs(3600),
        )),
    );
    root.insert(
        "ExpirationDate".into(),
        PlistValue::Date(plist::Date::from(
            std::time::SystemTime::now() + std::time::Duration::from_secs(86400 * 30),
        )),
    );
    root.insert("Entitlements".into(), PlistValue::Dictionary(ent));

    let mut xml = Vec::new();
    plist::to_writer_xml(&mut xml, &PlistValue::Dictionary(root)).unwrap();
    let raw = xcloom_test_support::cms_signed_data(&xml);
    fs::write(path, raw).unwrap();
}

fn write_hermetic_dist_p12(path: &Path, password: &str, team_id: &str) -> Vec<u8> {
    let leaf_key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
    let cert_der = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
        &leaf_key,
        901,
        &format!("Apple Distribution: Parity Test ({team_id})"),
        team_id,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let p12_bytes = xcloom_sign::der_cms::export_pkcs12_bundle(
        &leaf_key,
        std::slice::from_ref(&cert_der),
        password,
        "dist",
    )
    .unwrap();
    fs::write(path, p12_bytes).unwrap();
    cert_der
}

fn init_clean_git_repo(repo: &Path) {
    let run = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .status()
            .expect("running git");
        assert!(st.success(), "git {args:?} failed");
    };
    run(&["-c", "core.fsync=none", "init", "-q", "-b", "main"]);
    run(&["-c", "core.fsync=none", "add", "."]);
    run(&[
        "-c",
        "user.email=parity@example.com",
        "-c",
        "user.name=Parity",
        "-c",
        "core.fsync=none",
        "-c",
        "gc.auto=0",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "-m",
        "initial fixture",
    ]);
}

fn git_status_porcelain(repo: &Path) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["status", "--porcelain"])
        .output()
        .expect("git status --porcelain");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn build_release_parity_fixture(repo: &Path) {
    let app_dir = repo.join("App");
    let core_dir = repo.join("Core");
    let widget_dir = repo.join("Widget");
    let iconset = app_dir.join("Assets.xcassets/AppIcon.appiconset");
    let badgeset = app_dir.join("Assets.xcassets/Badge.imageset");
    let colorset = app_dir.join("Assets.xcassets/BrandAccent.colorset");
    let model_dir = app_dir.join("ParityStore.xcdatamodeld/ParityStore.xcdatamodel");
    let en_lproj = app_dir.join("en.lproj");
    let fr_lproj = app_dir.join("fr.lproj");
    let xp_dir = repo.join("ReleaseParityApp.xcodeproj");
    let schemes_dir = xp_dir.join("xcshareddata/xcschemes");

    for d in [
        &app_dir,
        &core_dir,
        &widget_dir,
        &iconset,
        &badgeset,
        &colorset,
        &model_dir,
        &en_lproj,
        &fr_lproj,
        &schemes_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    // 1. Assets.xcassets (1024x1024 AppIcon + 64x64 patterned Badge + BrandAccent color)
    fs::write(
        app_dir.join("Assets.xcassets/Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        iconset.join("Contents.json"),
        r#"{
  "images": [
    { "filename": "AppIcon-1024.png", "idiom": "universal", "platform": "ios", "size": "1024x1024" }
  ],
  "info": { "author": "xcode", "version": 1 }
}"#,
    )
    .unwrap();
    fs::write(
        iconset.join("AppIcon-1024.png"),
        make_patterned_rgba_png(
            1024,
            1024,
            [0x14, 0x62, 0xE6, 0xFF],
            [0xF5, 0xB8, 0x2E, 0xFF],
        ),
    )
    .unwrap();
    fs::write(
        badgeset.join("Contents.json"),
        r#"{
  "images": [
    { "filename": "Badge@2x.png", "idiom": "universal", "scale": "2x" }
  ],
  "info": { "author": "xcode", "version": 1 }
}"#,
    )
    .unwrap();
    fs::write(
        badgeset.join("Badge@2x.png"),
        make_patterned_rgba_png(64, 64, [0x22, 0x99, 0x54, 0xFF], [0xFF, 0xFF, 0xFF, 0xFF]),
    )
    .unwrap();
    fs::write(
        colorset.join("Contents.json"),
        r#"{
  "colors": [
    {
      "color": {
        "color-space": "srgb",
        "components": { "alpha": "1.000", "blue": "0.850", "green": "0.420", "red": "0.120" }
      },
      "idiom": "universal"
    }
  ],
  "info": { "author": "xcode", "version": 1 }
}"#,
    )
    .unwrap();

    // 2. Core Data `.xcdatamodeld`
    fs::write(
        model_dir.join("contents"),
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<model type="com.apple.IDECoreDataModeler.DataModel" documentVersion="1.0" lastSavedToolsVersion="23605" systemVersion="24A335" minimumToolsVersion="Automatic" sourceLanguage="Swift" userDefinedModelVersionIdentifier="">
    <entity name="ParityRecord" representedClassName="ParityRecord" syncable="YES">
        <attribute name="title" optional="YES" attributeType="String"/>
    </entity>
</model>
"#,
    )
    .unwrap();
    fs::write(
        app_dir.join("ParityStore.xcdatamodeld/.xccurrentversion"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>_XCCurrentVersionName</key><string>ParityStore.xcdatamodel</string></dict></plist>
"#,
    )
    .unwrap();

    // 3. Localized `.lproj` strings
    fs::write(
        en_lproj.join("Localizable.strings"),
        "\"greeting\" = \"Hello Parity\";\n",
    )
    .unwrap();
    fs::write(
        fr_lproj.join("Localizable.strings"),
        "\"greeting\" = \"Bonjour Parity\";\n",
    )
    .unwrap();

    // 4. Metal shader (`default.metallib`)
    fs::write(
        app_dir.join("Shaders.metal"),
        r#"#include <metal_stdlib>
using namespace metal;

kernel void parity_add_kernel(
    device const float* inA [[buffer(0)]],
    device const float* inB [[buffer(1)]],
    device float* outC [[buffer(2)]],
    uint id [[thread_position_in_grid]]) {
    outC[id] = inA[id] + inB[id];
}
"#,
    )
    .unwrap();

    // 5. Embedded dynamic framework (`ParityCore.framework`)
    fs::write(
        core_dir.join("ParityCore.swift"),
        r#"import Foundation

@inline(__always)
func inlineCoreStep(_ a: Int, _ b: Int) -> Int {
    return (a &* 3) &+ (b ^ 0x5A)
}

@inline(never)
public func computeCoreDelta(_ x: Int) -> Int {
    let v = inlineCoreStep(x, x &+ 7)
    return v &+ 19
}

@inline(never)
func unusedCoreSentinel(_ x: Int) -> Int {
    return x &* 999_983 &+ 12345
}
"#,
    )
    .unwrap();

    // 6. Embedded app extension (`ReleaseParityWidget.appex`)
    fs::write(
        widget_dir.join("WidgetEntry.swift"),
        r#"import Foundation

@inline(__always)
func inlineGaugeAdjust(_ x: Int) -> Int {
    return (x &* 5) &+ 11
}

@inline(never)
public func computeGaugeSignal(_ x: Int) -> Int {
    return inlineGaugeAdjust(x) &+ 1
}

@inline(never)
func unusedGaugeSentinel(_ x: Int) -> Int {
    return x ^ 0xDEAD_BEEF
}
"#,
    )
    .unwrap();
    fs::write(
        widget_dir.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>NSExtension</key>
    <dict>
        <key>NSExtensionPointIdentifier</key>
        <string>com.apple.widgetkit-extension</string>
    </dict>
</dict>
</plist>
"#,
    )
    .unwrap();

    // 7. Main app Objective-C/C + Bridging Header + Swift with inlined + dead functions
    fs::write(
        app_dir.join("native_helper.h"),
        "#include <stdint.h>\nint32_t parity_native_mul_add(int32_t a, int32_t b, int32_t c);\n",
    )
    .unwrap();
    fs::write(
        app_dir.join("native_helper.m"),
        r#"#import <Foundation/Foundation.h>
#import "native_helper.h"

int32_t parity_native_mul_add(int32_t a, int32_t b, int32_t c) {
    return a * b + c;
}
"#,
    )
    .unwrap();
    fs::write(
        app_dir.join("Bridging-Header.h"),
        "#import \"native_helper.h\"\n",
    )
    .unwrap();
    fs::write(
        app_dir.join("App.swift"),
        r#"import Foundation
import CoreData
import ParityCore

@inline(__always)
func inlineBeaconCombine(_ a: Int, _ b: Int) -> Int {
    let mixed = Int(parity_native_mul_add(Int32(truncatingIfNeeded: a), 7, Int32(truncatingIfNeeded: b)))
    return (mixed &* 13) ^ (a &+ b)
}

@inline(never)
public func computeBeacon(_ input: Int) -> Int {
    let fromCore = computeCoreDelta(input)
    let fromObjC = Int(parity_native_mul_add(Int32(truncatingIfNeeded: input), 3, 5))
    return inlineBeaconCombine(fromCore, fromObjC)
}

@inline(never)
func unusedSentinelNeverCalled(_ input: Int) -> Int {
    return input &* 777_123 &+ 42
}

@main
struct ReleaseParityMain {
    static func main() {
        let seed = CommandLine.arguments.count
        let total = computeBeacon(seed)
        let _ = Bundle.main.url(forResource: "ParityStore", withExtension: "momd")
        let _ = NSLocalizedString("greeting", comment: "")
        if total == -999_999_999 {
            print(total)
        }
    }
}
"#,
    )
    .unwrap();

    // 7b. Main app `.entitlements` requesting a strict subset of the wider provisioning profile
    // grants (only `group.io.xcloom.releaseparity.shared`; no unused group, no associated-domains).
    fs::write(
        app_dir.join("ReleaseParityApp.entitlements"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.application-groups</key>
    <array>
        <string>group.io.xcloom.releaseparity.shared</string>
    </array>
</dict>
</plist>
"#,
    )
    .unwrap();

    // 8. Canonical multi-target `.xcodeproj/project.pbxproj` + shared `.xcscheme`
    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 56;
	objects = {

/* Begin PBXBuildFile section */
		B0000001 = {isa = PBXBuildFile; fileRef = F0000001; };
		B0000002 = {isa = PBXBuildFile; fileRef = F0000002; };
		B0000003 = {isa = PBXBuildFile; fileRef = F0000003; };
		B0000004 = {isa = PBXBuildFile; fileRef = F0000004; };
		B0000005 = {isa = PBXBuildFile; fileRef = F0000005; };
		B0000006 = {isa = PBXBuildFile; fileRef = V0000001; };
		B0000007 = {isa = PBXBuildFile; fileRef = F0000008; };
		B0000008 = {isa = PBXBuildFile; fileRef = F0000009; };
		B0000009 = {isa = PBXBuildFile; fileRef = P0000002; };
		B0000010 = {isa = PBXBuildFile; fileRef = P0000002; settings = {ATTRIBUTES = (CodeSignOnCopy, RemoveHeadersOnCopy, ); }; };
		B0000011 = {isa = PBXBuildFile; fileRef = P0000003; settings = {ATTRIBUTES = (RemoveHeadersOnCopy, ); }; };
/* End PBXBuildFile section */

/* Begin PBXContainerItemProxy section */
		C0000001 = {
			isa = PBXContainerItemProxy;
			containerPortal = A0000001;
			proxyType = 1;
			remoteGlobalIDString = T0000002;
			remoteInfo = ParityCore;
		};
		C0000002 = {
			isa = PBXContainerItemProxy;
			containerPortal = A0000001;
			proxyType = 1;
			remoteGlobalIDString = T0000003;
			remoteInfo = ReleaseParityWidget;
		};
/* End PBXContainerItemProxy section */

/* Begin PBXCopyFilesBuildPhase section */
		E0000001 = {
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "";
			dstSubfolderSpec = 10;
			files = (
				B0000010,
			);
			name = "Embed Frameworks";
			runOnlyForDeploymentPostprocessing = 0;
		};
		E0000002 = {
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "";
			dstSubfolderSpec = 13;
			files = (
				B0000011,
			);
			name = "Embed Foundation Extensions";
			runOnlyForDeploymentPostprocessing = 0;
		};
/* End PBXCopyFilesBuildPhase section */

/* Begin PBXFileReference section */
		F0000001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App/App.swift; sourceTree = SOURCE_ROOT; };
		F0000002 = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; path = App/native_helper.m; sourceTree = SOURCE_ROOT; };
		F0000003 = {isa = PBXFileReference; lastKnownFileType = folder.assetcatalog; path = App/Assets.xcassets; sourceTree = SOURCE_ROOT; };
		F0000004 = {isa = PBXFileReference; lastKnownFileType = wrapper.xcdatamodeld; path = App/ParityStore.xcdatamodeld; sourceTree = SOURCE_ROOT; };
		F0000005 = {isa = PBXFileReference; lastKnownFileType = sourcecode.metal; path = App/Shaders.metal; sourceTree = SOURCE_ROOT; };
		F0000006 = {isa = PBXFileReference; lastKnownFileType = text.plist.strings; name = en; path = App/en.lproj/Localizable.strings; sourceTree = SOURCE_ROOT; };
		F0000007 = {isa = PBXFileReference; lastKnownFileType = text.plist.strings; name = fr; path = App/fr.lproj/Localizable.strings; sourceTree = SOURCE_ROOT; };
		F0000008 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Core/ParityCore.swift; sourceTree = SOURCE_ROOT; };
		F0000009 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Widget/WidgetEntry.swift; sourceTree = SOURCE_ROOT; };
		P0000001 = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = ReleaseParityApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		P0000002 = {isa = PBXFileReference; explicitFileType = wrapper.framework; includeInIndex = 0; path = ParityCore.framework; sourceTree = BUILT_PRODUCTS_DIR; };
		P0000003 = {isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = ReleaseParityWidget.appex; sourceTree = BUILT_PRODUCTS_DIR; };
/* End PBXFileReference section */

/* Begin PBXFrameworksBuildPhase section */
		FW000001 = {
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
				B0000009,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		FW000002 = {
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		FW000003 = {
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
/* End PBXFrameworksBuildPhase section */

/* Begin PBXGroup section */
		G0000001 = {
			isa = PBXGroup;
			children = (
				F0000001,
				F0000002,
				F0000003,
				F0000004,
				F0000005,
				V0000001,
				F0000008,
				F0000009,
				G0000002,
			);
			sourceTree = "<group>";
		};
		G0000002 = {
			isa = PBXGroup;
			children = (
				P0000001,
				P0000002,
				P0000003,
			);
			name = Products;
			sourceTree = "<group>";
		};
/* End PBXGroup section */

/* Begin PBXNativeTarget section */
		T0000001 = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL000002;
			buildPhases = (
				S0000001,
				FW000001,
				R0000001,
				E0000001,
				E0000002,
			);
			buildRules = (
			);
			dependencies = (
				D0000001,
				D0000002,
			);
			name = ReleaseParityApp;
			productName = ReleaseParityApp;
			productReference = P0000001;
			productType = "com.apple.product-type.application";
		};
		T0000002 = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL000003;
			buildPhases = (
				S0000002,
				FW000002,
			);
			buildRules = (
			);
			dependencies = (
			);
			name = ParityCore;
			productName = ParityCore;
			productReference = P0000002;
			productType = "com.apple.product-type.framework";
		};
		T0000003 = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL000004;
			buildPhases = (
				S0000003,
				FW000003,
			);
			buildRules = (
			);
			dependencies = (
			);
			name = ReleaseParityWidget;
			productName = ReleaseParityWidget;
			productReference = P0000003;
			productType = "com.apple.product-type.app-extension";
		};
/* End PBXNativeTarget section */

/* Begin PBXProject section */
		A0000001 = {
			isa = PBXProject;
			buildConfigurationList = CL000001;
			compatibilityVersion = "Xcode 15.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (
				en,
				fr,
			);
			mainGroup = G0000001;
			productRefGroup = G0000002;
			projectDirPath = "";
			projectRoot = "";
			targets = (
				T0000001,
				T0000002,
				T0000003,
			);
		};
/* End PBXProject section */

/* Begin PBXResourcesBuildPhase section */
		R0000001 = {
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				B0000003,
				B0000004,
				B0000006,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
/* End PBXResourcesBuildPhase section */

/* Begin PBXSourcesBuildPhase section */
		S0000001 = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				B0000001,
				B0000002,
				B0000005,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		S0000002 = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				B0000007,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		S0000003 = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				B0000008,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
/* End PBXSourcesBuildPhase section */

/* Begin PBXTargetDependency section */
		D0000001 = {
			isa = PBXTargetDependency;
			target = T0000002;
			targetProxy = C0000001;
		};
		D0000002 = {
			isa = PBXTargetDependency;
			target = T0000003;
			targetProxy = C0000002;
		};
/* End PBXTargetDependency section */

/* Begin PBXVariantGroup section */
		V0000001 = {
			isa = PBXVariantGroup;
			children = (
				F0000006,
				F0000007,
			);
			name = Localizable.strings;
			sourceTree = "<group>";
		};
/* End PBXVariantGroup section */

/* Begin XCBuildConfiguration section */
		BC000001 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CLANG_ENABLE_MODULES = YES;
				CLANG_ENABLE_OBJC_ARC = YES;
				DEAD_CODE_STRIPPING = YES;
				DEBUG_INFORMATION_FORMAT = "dwarf-with-dsym";
				ENABLE_DEBUG_DYLIB = NO;
				GCC_OPTIMIZATION_LEVEL = 0;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				MARKETING_VERSION = 1.4.0;
				CURRENT_PROJECT_VERSION = 42;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		BC000002 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CLANG_ENABLE_MODULES = YES;
				CLANG_ENABLE_OBJC_ARC = YES;
				DEAD_CODE_STRIPPING = YES;
				DEBUG_INFORMATION_FORMAT = "dwarf-with-dsym";
				ENABLE_DEBUG_DYLIB = NO;
				GCC_OPTIMIZATION_LEVEL = s;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				MARKETING_VERSION = 1.4.0;
				CURRENT_PROJECT_VERSION = 42;
				SDKROOT = iphoneos;
				SWIFT_COMPILATION_MODE = wholemodule;
				SWIFT_OPTIMIZATION_LEVEL = "-O";
				SWIFT_VERSION = 5.0;
			};
			name = Release;
		};
		BC000003 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
				ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME = BrandAccent;
				CODE_SIGN_ENTITLEMENTS = App/ReleaseParityApp.entitlements;
				GENERATE_INFOPLIST_FILE = YES;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
				);
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.releaseparity;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SWIFT_OBJC_BRIDGING_HEADER = "$(SRCROOT)/App/Bridging-Header.h";
				TARGETED_DEVICE_FAMILY = "1,2";
			};
			name = Debug;
		};
		BC000004 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
				ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME = BrandAccent;
				CODE_SIGN_ENTITLEMENTS = App/ReleaseParityApp.entitlements;
				GENERATE_INFOPLIST_FILE = YES;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
				);
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.releaseparity;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SWIFT_OBJC_BRIDGING_HEADER = "$(SRCROOT)/App/Bridging-Header.h";
				TARGETED_DEVICE_FAMILY = "1,2";
			};
			name = Release;
		};
		BC000005 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				DEFINES_MODULE = YES;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				GENERATE_INFOPLIST_FILE = YES;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
					"@loader_path/Frameworks",
				);
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.releaseparity.core;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SKIP_INSTALL = YES;
			};
			name = Debug;
		};
		BC000006 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				DEFINES_MODULE = YES;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				GENERATE_INFOPLIST_FILE = YES;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
					"@loader_path/Frameworks",
				);
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.releaseparity.core;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SKIP_INSTALL = YES;
			};
			name = Release;
		};
		BC000007 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				INFOPLIST_FILE = Widget/Info.plist;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
					"@executable_path/../../Frameworks",
				);
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.releaseparity.widget;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SKIP_INSTALL = YES;
			};
			name = Debug;
		};
		BC000008 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				INFOPLIST_FILE = Widget/Info.plist;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
					"@executable_path/../../Frameworks",
				);
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.releaseparity.widget;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SKIP_INSTALL = YES;
			};
			name = Release;
		};
/* End XCBuildConfiguration section */

/* Begin XCConfigurationList section */
		CL000001 = {
			isa = XCConfigurationList;
			buildConfigurations = (
				BC000001,
				BC000002,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
		CL000002 = {
			isa = XCConfigurationList;
			buildConfigurations = (
				BC000003,
				BC000004,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
		CL000003 = {
			isa = XCConfigurationList;
			buildConfigurations = (
				BC000005,
				BC000006,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
		CL000004 = {
			isa = XCConfigurationList;
			buildConfigurations = (
				BC000007,
				BC000008,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
/* End XCConfigurationList section */
	};
	rootObject = A0000001;
}
"#;
    fs::write(xp_dir.join("project.pbxproj"), pbxproj).unwrap();

    let scheme_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
            <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "T0000001" BuildableName = "ReleaseParityApp.app" BlueprintName = "ReleaseParityApp" ReferencedContainer = "container:ReleaseParityApp.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <ArchiveAction buildConfiguration = "Release" revealArchiveInOrganizer = "YES">
   </ArchiveAction>
</Scheme>
"#;
    fs::write(schemes_dir.join("ReleaseParityApp.xcscheme"), scheme_xml).unwrap();
}

fn run_native_xcodebuild_archive_and_sign_adhoc(
    fake_home: &Path,
    dd_dir: &Path,
    repo: &Path,
    archive_out: &Path,
) {
    let out = Command::new("/usr/bin/xcodebuild")
        .env("HOME", fake_home)
        .env("XCLOOM_SIM_BOOT_CMD", "/usr/bin/false")
        .current_dir(repo)
        .args([
            "archive",
            "-project",
            "ReleaseParityApp.xcodeproj",
            "-scheme",
            "ReleaseParityApp",
            "-configuration",
            "Release",
            "-destination",
            "generic/platform=iOS",
            "-archivePath",
            &archive_out.to_string_lossy(),
            "-derivedDataPath",
            &dd_dir.to_string_lossy(),
            "CODE_SIGNING_ALLOWED=NO",
            "CODE_SIGNING_REQUIRED=NO",
            "CODE_SIGN_IDENTITY=",
            "CURRENT_PROJECT_VERSION=202612090101",
            "ARCHS=arm64",
            "ONLY_ACTIVE_ARCH=YES",
        ])
        .output()
        .expect("running native /usr/bin/xcodebuild archive");
    assert!(
        out.status.success(),
        "native xcodebuild archive failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Ad-hoc sign deepest-first with Apple `/usr/bin/codesign --force --sign -` so the baseline
    // uses Apple's native signer rather than `xcloom sign`, expanding the main app's compiled
    // `.entitlements` with `application-identifier` + `com.apple.developer.team-identifier`
    // (matching Xcode `ProcessProductPackaging` under `DEVELOPMENT_TEAM=PARITY9999`) so both LHS
    // and RHS preserve the exact same entitlement subset.
    let app_dir = archive_out.join("Products/Applications/ReleaseParityApp.app");
    let app_entitlements_src = repo.join("App/ReleaseParityApp.entitlements");
    let mut expanded_ent = PlistValue::from_file(&app_entitlements_src)
        .expect("read App/ReleaseParityApp.entitlements")
        .into_dictionary()
        .expect("entitlements dictionary");
    expanded_ent.insert(
        "application-identifier".into(),
        PlistValue::String("PARITY9999.io.xcloom.releaseparity".into()),
    );
    expanded_ent.insert(
        "com.apple.developer.team-identifier".into(),
        PlistValue::String("PARITY9999".into()),
    );
    let expanded_ent_path = dd_dir.join("expanded-ReleaseParityApp.xcent");
    fs::create_dir_all(dd_dir).unwrap();
    PlistValue::Dictionary(expanded_ent)
        .to_file_xml(&expanded_ent_path)
        .expect("write expanded ad-hoc entitlements");
    for (bundle, ent_opt) in [
        (app_dir.join("Frameworks/ParityCore.framework"), None),
        (app_dir.join("PlugIns/ReleaseParityWidget.appex"), None),
        (app_dir.clone(), Some(expanded_ent_path.as_path())),
    ] {
        let mut cmd = Command::new("/usr/bin/codesign");
        cmd.args(["--force", "--sign", "-"]);
        if let Some(ent) = ent_opt {
            cmd.arg("--entitlements").arg(ent);
        }
        cmd.arg(&bundle);
        let sign_out = cmd
            .output()
            .expect("signing native xcodebuild bundle ad-hoc with /usr/bin/codesign");
        assert!(
            sign_out.status.success(),
            "/usr/bin/codesign --force --sign - failed on {}:\nstdout={}\nstderr={}",
            bundle.display(),
            String::from_utf8_lossy(&sign_out.stdout),
            String::from_utf8_lossy(&sign_out.stderr)
        );
    }
}

fn parse_strings_resource_map(path: &Path) -> BTreeMap<String, String> {
    let out = Command::new("/usr/bin/plutil")
        .args(["-convert", "xml1", "-o", "-"])
        .arg(path)
        .output()
        .expect("running /usr/bin/plutil -convert xml1 on .strings");
    assert!(
        out.status.success(),
        "plutil failed on {}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    let val = PlistValue::from_reader_xml(std::io::Cursor::new(&out.stdout))
        .unwrap_or_else(|e| panic!("parsing XML plist for {}: {e}", path.display()));
    let dict = val
        .as_dictionary()
        .unwrap_or_else(|| panic!("expected dictionary in {}", path.display()));
    dict.iter()
        .map(|(k, v)| {
            (
                k.clone(),
                v.as_string()
                    .unwrap_or_else(|| {
                        panic!("expected string value for key {k} in {}", path.display())
                    })
                    .to_string(),
            )
        })
        .collect()
}

fn export_appstore_ipa_from_archive(
    archive: &Path,
    output_ipa: &Path,
    p12: &Path,
    main_prof: &Path,
    ext_prof: &Path,
) {
    let pack_opts = PackIpaOptions {
        archive_path: archive.to_path_buf(),
        output_ipa: output_ipa.to_path_buf(),
        team_id: "PARITY9999".to_string(),
        signing_identity: "Apple Distribution".to_string(),
        p12_path: Some(p12.to_path_buf()),
        p12_password: "parity-p12-pass".to_string(),
        explicit_profile: Some(main_prof.to_path_buf()),
        extension_profiles: vec![ext_prof.to_path_buf()],
        pure_rust_sign: true,
        allow_xcodebuild_fallback: false,
        ..Default::default()
    };
    pack_ipa_from_archive(&pack_opts).expect("packing App Store .ipa from xcodebuild archive");
}

struct DirectArchiveRun<'a> {
    fake_home: &'a Path,
    cache_dir: &'a Path,
    dd_dir: &'a Path,
    repo: &'a Path,
    p12: Option<&'a Path>,
    main_prof: &'a Path,
    ext_prof: &'a Path,
    archive_out: &'a Path,
    ipa_out: Option<&'a Path>,
}

fn run_direct_archive_cmd(run: &DirectArchiveRun<'_>) -> Value {
    let mut cmd = Command::new(xcloom_bin());
    cmd.env("HOME", run.fake_home)
        .env("XCLOOM_LOCAL_CACHE_DIR", run.cache_dir)
        .env("XCLOOM_LOCAL_DERIVED_DATA_DIR", run.dd_dir)
        .env("XCLOOM_NO_GLOBAL_CAS", "1")
        .env("XCLOOM_SIM_BOOT_CMD", "/usr/bin/false")
        .env("XCLOOM_P12_PASSWORD", "parity-p12-pass")
        .args([
            "archive",
            "--local",
            "--engine",
            "direct",
            "--no-warm-slots",
            "--repo",
            &run.repo.to_string_lossy(),
            "--scheme",
            "ReleaseParityApp",
            "--platform",
            "ios",
            "--configuration",
            "Release",
            "--team-id",
            "PARITY9999",
            "--build-number",
            "202612090101",
            "--profile",
            &run.main_prof.to_string_lossy(),
            "--extension-profile",
            &run.ext_prof.to_string_lossy(),
            "--archive-out",
            &run.archive_out.to_string_lossy(),
            "--overwrite",
            "--json",
        ]);
    if let Some(p12_path) = run.p12 {
        cmd.args(["--p12", &p12_path.to_string_lossy()]);
    } else {
        cmd.arg("--adhoc-inspect");
    }
    if let Some(ipa) = run.ipa_out {
        cmd.args(["--out", &ipa.to_string_lossy()]);
    }
    let out = cmd
        .output()
        .expect("running xcloom archive --engine direct");
    assert!(
        out.status.success(),
        "xcloom archive (direct) failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).expect("parse archive JSON");
    assert_eq!(doc["status"], "succeeded", "archive JSON: {doc}");
    assert_eq!(doc["engine"], "direct", "archive JSON: {doc}");
    doc
}

fn read_entitlements_dict(bundle: &Path) -> BTreeMap<String, String> {
    let out = Command::new("/usr/bin/codesign")
        .args(["-d", "--entitlements", "-", "--xml"])
        .arg(bundle)
        .output()
        .expect("running codesign -d --entitlements - --xml");
    assert!(
        out.status.success(),
        "codesign -d --entitlements failed on {}: {}",
        bundle.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    let mut map = BTreeMap::new();
    if let Some(xml_idx) = out.stdout.windows(5).position(|w| w == b"<?xml") {
        let val = PlistValue::from_reader_xml(std::io::Cursor::new(&out.stdout[xml_idx..]))
            .expect("parse entitlements plist");
        if let Some(dict) = val.as_dictionary() {
            for (k, v) in dict {
                map.insert(k.clone(), format!("{v:?}"));
            }
        }
    }
    let superblob_dict = read_archived_entitlements(bundle);
    let mut sb_map = BTreeMap::new();
    for (k, v) in &superblob_dict {
        sb_map.insert(k.clone(), format!("{v:?}"));
    }
    assert_eq!(
        map,
        sb_map,
        "codesign XML entitlements and Mach-O superblob entitlements must agree for {}",
        bundle.display()
    );
    map
}

fn nm_symbols(binary: &Path) -> String {
    let out = Command::new("/usr/bin/nm")
        .args(["-n"])
        .arg(binary)
        .output()
        .expect("running /usr/bin/nm -n");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn otool_linked_dylibs(binary: &Path) -> String {
    let out = Command::new("/usr/bin/otool")
        .args(["-L"])
        .arg(binary)
        .output()
        .expect("running /usr/bin/otool -L");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn release_archive_seven_check_parity_matrix_against_xcodebuild_baseline() {
    let td = tempfile::tempdir().unwrap();
    let fake_home = td.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();

    let repo = td.path().join("ReleaseParityRepo");
    build_release_parity_fixture(&repo);
    init_clean_git_repo(&repo);
    assert!(
        git_status_porcelain(&repo).trim().is_empty(),
        "fixture repo must start clean"
    );

    let p12 = td.path().join("dist.p12");
    let main_prof = td.path().join("ReleaseParityApp.mobileprovision");
    let ext_prof = td.path().join("ReleaseParityWidget.mobileprovision");
    let cert_der = write_hermetic_dist_p12(&p12, "parity-p12-pass", "PARITY9999");
    write_appstore_mobileprovision(
        &main_prof,
        "PARITY9999",
        "io.xcloom.releaseparity",
        &cert_der,
        &[
            "group.io.xcloom.releaseparity.shared",
            "group.io.xcloom.releaseparity.unused",
        ],
        &["applinks:unused.releaseparity.example.com"],
    );
    write_appstore_mobileprovision(
        &ext_prof,
        "PARITY9999",
        "io.xcloom.releaseparity.widget",
        &cert_der,
        &[],
        &[],
    );

    // -------------------------------------------------------------------------
    // Exercise `xcloom verify parity --fast --json --redact-report <file>` first
    // and assert clean git working tree + zero leaked host paths or bundle IDs.
    // -------------------------------------------------------------------------
    let fast_redacted_path = td.path().join("fast-redacted-report.json");
    let fast_out = Command::new(xcloom_bin())
        .env("HOME", &fake_home)
        .env("XCLOOM_CACHE_DIR", td.path().join("fast-cache"))
        .env("XCLOOM_SIM_BOOT_CMD", "/usr/bin/false")
        .args([
            "verify",
            "parity",
            "--repo",
            &repo.to_string_lossy(),
            "--scheme",
            "ReleaseParityApp",
            "--platform",
            "ios",
            "--configuration",
            "Release",
            "--archive",
            "--fast",
            "--p12",
            &p12.to_string_lossy(),
            "--profile",
            &main_prof.to_string_lossy(),
            "--extension-profile",
            &ext_prof.to_string_lossy(),
            "--team-id",
            "PARITY9999",
            "--redact-report",
            &fast_redacted_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("running xcloom verify parity --fast");
    assert!(
        fast_out.status.success(),
        "verify parity --fast failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&fast_out.stdout),
        String::from_utf8_lossy(&fast_out.stderr)
    );
    let fast_json: Value = serde_json::from_slice(&fast_out.stdout).expect("parse --fast JSON");
    assert_eq!(fast_json["parity_level"], "fast_preview");
    assert_eq!(fast_json["claims_full_equivalence"], false);
    assert_eq!(
        fast_json["compiler_settings_and_plan"]["show_build_settings_status"],
        "ok"
    );
    assert!(
        git_status_porcelain(&repo).trim().is_empty(),
        "verify parity --fast MUST leave repo git status clean"
    );
    let fast_redacted_raw = fs::read_to_string(&fast_redacted_path).unwrap();
    for forbidden in [
        "ReleaseParityApp",
        "ParityCore",
        "ReleaseParityWidget",
        "io.xcloom.releaseparity",
        "PARITY9999",
        "/Users/",
        "/Volumes/",
        "/var/folders/",
        "/tmp/",
    ] {
        assert!(
            !fast_redacted_raw.contains(forbidden),
            "redacted --fast report leaked '{forbidden}':\n{fast_redacted_raw}"
        );
    }

    // -------------------------------------------------------------------------
    // Build TWO consecutive native `xcodebuild archive` runs (same commit,
    // ad-hoc signed with `/usr/bin/codesign`) + ONE Direct Engine Release archive.
    // -------------------------------------------------------------------------
    let xb1_arch = td.path().join("xb-run1.xcarchive");
    let xb2_arch = td.path().join("xb-run2.xcarchive");
    let dir_arch = td.path().join("direct.xcarchive");

    run_native_xcodebuild_archive_and_sign_adhoc(
        &fake_home,
        &td.path().join("xb1-dd"),
        &repo,
        &xb1_arch,
    );
    run_native_xcodebuild_archive_and_sign_adhoc(
        &fake_home,
        &td.path().join("xb2-dd"),
        &repo,
        &xb2_arch,
    );
    let dir_cache = td.path().join("dir-cache");
    let dir_dd = td.path().join("dir-dd");
    let dir_doc = run_direct_archive_cmd(&DirectArchiveRun {
        fake_home: &fake_home,
        cache_dir: &dir_cache,
        dd_dir: &dir_dd,
        repo: &repo,
        p12: None,
        main_prof: &main_prof,
        ext_prof: &ext_prof,
        archive_out: &dir_arch,
        ipa_out: None,
    });
    assert!(
        dir_doc["xcodebuild_log"].is_null(),
        "Direct Engine archive must never invoke xcodebuild: {dir_doc}"
    );

    // Compute two-run native `xcodebuild archive` self-diff nondeterminism baseline.
    let base_opts = ArchiveDiffOptions {
        ignore_plist_keys: Vec::new(),
        verify_codesign: true,
        self_diff_baseline: None,
    };
    let baseline =
        compute_archive_self_diff_baseline(&xb1_arch, &xb2_arch, true, &base_opts).unwrap();
    eprintln!(
        "[6.4-A] xcodebuild two-run self-diff baseline: {} content paths, {} plist keys",
        baseline.nondeterministic_content_paths.len(),
        baseline.nondeterministic_plist_keys.len()
    );

    // =========================================================================
    // CHECK 1 & CHECK 2: Recursive file list / permissions / symlinks parity +
    // Info.plist & signed Entitlements parity across app, framework, and appex.
    // =========================================================================
    let diff_opts = ArchiveDiffOptions {
        ignore_plist_keys: Vec::new(),
        verify_codesign: true,
        self_diff_baseline: Some(baseline),
    };
    let diff_rep = diff_xcarchives(&xb1_arch, &dir_arch, &diff_opts).unwrap();
    let structural_mismatches: Vec<_> = diff_rep
        .mismatches
        .iter()
        .filter(|m| {
            matches!(
                m.category.as_str(),
                "file_tree"
                    | "file_type"
                    | "file_mode"
                    | "symlink_target"
                    | "codesign_verify"
                    | "codesign_entitlements"
                    | "provisioning_profile"
                    | "macho_arch"
                    | "macho_build_version"
                    | "dsym_uuid"
            )
        })
        .collect();
    assert!(
        structural_mismatches.is_empty(),
        "Check 1/2 structural, Mach-O build-version, or signing mismatches found:\n{:#?}",
        structural_mismatches
    );

    // Check 2 (`Info.plist`): every `info_plist` mismatch must belong to an explicit, named known
    // gap:
    //   1. `UIRequiredDeviceCapabilities` synthesis when `GENERATE_INFOPLIST_FILE=YES` on iOS
    //      targets (tracked gap; owner: direct-engine, deadline: Stage 3, XCL-REL-051).
    //   2. Root archive `ApplicationProperties.{SigningIdentity,Team}` because native
    //      `xcodebuild archive` ran `CODE_SIGNING_ALLOWED=NO` before Apple ad-hoc codesign.
    // Any other Info.plist diff fails.
    let unexpected_info_plist_mismatches: Vec<_> = diff_rep
        .mismatches
        .iter()
        .filter(|m| m.category == "info_plist")
        .filter(|m| {
            let allowed_device_caps_gap = (m.path
                == "Products/Applications/ReleaseParityApp.app/Info.plist"
                || m.path
                    == "Products/Applications/ReleaseParityApp.app/Frameworks/ParityCore.framework/Info.plist")
                && m.detail.contains("key 'UIRequiredDeviceCapabilities'");
            let allowed_root_signing_gap = m.path == "Info.plist"
                && (m.detail.contains("key 'ApplicationProperties.SigningIdentity'")
                    || m.detail.contains("key 'ApplicationProperties.Team'"));
            !(allowed_device_caps_gap || allowed_root_signing_gap)
        })
        .collect();
    assert!(
        unexpected_info_plist_mismatches.is_empty(),
        "Check 2: unexpected Info.plist mismatches outside explicit known gaps:\n{:#?}",
        unexpected_info_plist_mismatches
    );

    let xb_app = xb1_arch.join("Products/Applications/ReleaseParityApp.app");
    let dir_app = dir_arch.join("Products/Applications/ReleaseParityApp.app");
    let xb_adhoc_ent = read_entitlements_dict(&xb_app);
    let dir_adhoc_ent = read_entitlements_dict(&dir_app);
    assert_eq!(
        xb_adhoc_ent, dir_adhoc_ent,
        "Check 2: main app signed entitlements must match xcodebuild"
    );
    assert_eq!(
        dir_adhoc_ent
            .get("com.apple.security.application-groups")
            .map(String::as_str),
        Some("Array([String(\"group.io.xcloom.releaseparity.shared\")])"),
        "Check 2 (ad-hoc .xcarchive): main app must carry compiled .entitlements app group subset: {dir_adhoc_ent:?}"
    );
    assert_eq!(
        read_entitlements_dict(&xb_app.join("PlugIns/ReleaseParityWidget.appex")),
        read_entitlements_dict(&dir_app.join("PlugIns/ReleaseParityWidget.appex")),
        "Check 2: appex signed entitlements must match xcodebuild"
    );
    assert_eq!(
        read_entitlements_dict(&xb_app.join("Frameworks/ParityCore.framework")),
        read_entitlements_dict(&dir_app.join("Frameworks/ParityCore.framework")),
        "Check 2: framework signed entitlements must match xcodebuild"
    );

    // =========================================================================
    // CHECK 3: Assets.car rendition & decoded key pixel parity.
    // =========================================================================
    let xb_car = xb_app.join("Assets.car");
    let dir_car = dir_app.join("Assets.car");
    assert!(xb_car.is_file(), "xcodebuild missing Assets.car");
    assert!(dir_car.is_file(), "Direct Engine missing Assets.car");
    let car_rep = compare_assets_car(&xb_car, &dir_car).unwrap();
    assert!(
        car_rep.assetutil_checked,
        "Check 3: assetutil --info must run on macOS: {car_rep:#?}"
    );
    assert!(
        car_rep.renditions_compared > 0,
        "Check 3: expected > 0 Assets.car renditions compared"
    );
    assert!(
        car_rep.pixel_renditions_verified >= 2,
        "Check 3: expected >= 2 LZFSE/raw bitmap renditions verified pixel-for-pixel in pure Rust: {car_rep:#?}"
    );
    // Pure-Rust `compare_assets_car` fails closed on opaque codecs (`deepmap2` / `MultiSized Image`)
    // rather than promoting them to `equivalent = true`; assert ZERO non-opaque mismatches
    // (0 assetutil diffs, 0 missing/extra renditions, 0 color diffs, 0 LZFSE pixel diffs), then
    // verify every opaque rendition pixel-for-pixel via Apple CoreUI below.
    let non_opaque_car_mismatches: Vec<_> = car_rep
        .mismatches
        .iter()
        .filter(|m| {
            !(m.contains("unverified opaque")
                && (m.contains("deepmap2") || m.contains("MultiSized Image")))
        })
        .collect();
    assert!(
        non_opaque_car_mismatches.is_empty(),
        "Check 3: Assets.car had non-opaque parity mismatches: {non_opaque_car_mismatches:#?}\nfull={car_rep:#?}"
    );
    assert_eq!(
        car_rep.mismatches.len(),
        car_rep.unverified_opaque_renditions.len(),
        "Check 3: every Assets.car mismatch must correspond to an explicit unverified_opaque_renditions entry: {car_rep:#?}"
    );

    // Cross-check ALL rendered pixels (including actool `deepmap2` Badge vs Direct `lzfse` Badge
    // and BrandAccent color) through Apple CoreUI using `tests/differential/tools/coreui_dump.m`.
    let coreui_src =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/differential/tools/coreui_dump.m");
    assert!(
        coreui_src.is_file(),
        "missing CoreUI differential tool at {}",
        coreui_src.display()
    );
    let coreui_bin = td.path().join("coreui_dump");
    let cc = Command::new("/usr/bin/clang")
        .args([
            "-fobjc-arc",
            "-framework",
            "Foundation",
            "-framework",
            "CoreGraphics",
            "-framework",
            "ImageIO",
            "-o",
        ])
        .arg(&coreui_bin)
        .arg(&coreui_src)
        .output()
        .expect("compiling coreui_dump.m");
    assert!(
        cc.status.success(),
        "clang coreui_dump.m failed: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let xb_cui_dir = td.path().join("coreui-xb");
    let dir_cui_dir = td.path().join("coreui-dir");
    for (car, out_dir) in [(&xb_car, &xb_cui_dir), (&dir_car, &dir_cui_dir)] {
        let st = Command::new(&coreui_bin)
            .arg(car)
            .arg(out_dir)
            .args(["AppIcon", "Badge", "BrandAccent"])
            .output()
            .expect("running coreui_dump");
        assert!(
            st.status.success(),
            "coreui_dump failed on {}: {}",
            car.display(),
            String::from_utf8_lossy(&st.stderr)
        );
    }
    let xb_cui: Value =
        serde_json::from_slice(&fs::read(xb_cui_dir.join("coreui.json")).unwrap()).unwrap();
    let dir_cui: Value =
        serde_json::from_slice(&fs::read(dir_cui_dir.join("coreui.json")).unwrap()).unwrap();
    let xb_probes = xb_cui["probes"].as_object().expect("xb coreui probes");
    let dir_probes = dir_cui["probes"].as_object().expect("dir coreui probes");
    let mut coreui_pixel_checks = 0usize;
    for (id, xp) in xb_probes {
        let dp = dir_probes.get(id).unwrap_or_else(|| {
            panic!("Check 3 (CoreUI): probe '{id}' missing in Direct Assets.car")
        });
        assert_eq!(xp["kind"], dp["kind"], "CoreUI kind mismatch on {id}");
        assert_eq!(xp["width"], dp["width"], "CoreUI width mismatch on {id}");
        assert_eq!(xp["height"], dp["height"], "CoreUI height mismatch on {id}");
        assert_eq!(
            xp["extended_srgb"], dp["extended_srgb"],
            "CoreUI color extended_srgb mismatch on {id}"
        );
        if let (Some(xp_rel), Some(dp_rel)) = (xp["pixels"].as_str(), dp["pixels"].as_str()) {
            let xpx = fs::read(xb_cui_dir.join(xp_rel)).unwrap();
            let dpx = fs::read(dir_cui_dir.join(dp_rel)).unwrap();
            assert_eq!(
                xpx.len(),
                dpx.len(),
                "CoreUI pixel byte len mismatch on {id}"
            );
            let max_delta = xpx
                .iter()
                .zip(dpx.iter())
                .map(|(a, b)| a.abs_diff(*b))
                .max()
                .unwrap_or(0);
            assert!(
                max_delta <= 2,
                "Check 3 (CoreUI): pixel mismatch on {id} (max_channel_delta={max_delta})"
            );
            coreui_pixel_checks += 1;
        }
    }
    assert!(
        coreui_pixel_checks >= 2,
        "Check 3 (CoreUI): expected >= 2 rendered pixel probes (AppIcon + Badge), got {coreui_pixel_checks}"
    );

    // =========================================================================
    // CHECK 4: Compiled resources semantic content parity (Core Data `.momd`,
    // Metal `.metallib`, and localized `en.lproj` / `fr.lproj` `.strings`).
    // =========================================================================
    for rel in [
        "ParityStore.momd/ParityStore.mom",
        "ParityStore.momd/VersionInfo.plist",
        "default.metallib",
        "en.lproj/Localizable.strings",
        "fr.lproj/Localizable.strings",
    ] {
        assert!(
            xb_app.join(rel).is_file(),
            "Check 4: xcodebuild archive missing expected resource {rel}"
        );
        assert!(
            dir_app.join(rel).is_file(),
            "Check 4: Direct archive missing expected resource {rel}"
        );
    }
    for strings_rel in [
        "en.lproj/Localizable.strings",
        "fr.lproj/Localizable.strings",
    ] {
        let xb_map = parse_strings_resource_map(&xb_app.join(strings_rel));
        let dir_map = parse_strings_resource_map(&dir_app.join(strings_rel));
        assert!(
            !dir_map.is_empty(),
            "Check 4: parsed {strings_rel} map must be non-empty"
        );
        assert_eq!(
            xb_map, dir_map,
            "Check 4: semantic key-value map mismatch in {strings_rel}"
        );
    }
    let xb_ver_info =
        PlistValue::from_file(xb_app.join("ParityStore.momd/VersionInfo.plist")).unwrap();
    let dir_ver_info =
        PlistValue::from_file(dir_app.join("ParityStore.momd/VersionInfo.plist")).unwrap();
    assert_eq!(
        xb_ver_info, dir_ver_info,
        "Check 4: ParityStore.momd/VersionInfo.plist semantic dictionary mismatch"
    );
    let xb_mom = fs::read(xb_app.join("ParityStore.momd/ParityStore.mom")).unwrap();
    let dir_mom = fs::read(dir_app.join("ParityStore.momd/ParityStore.mom")).unwrap();
    assert!(
        !xb_mom.is_empty() && !dir_mom.is_empty(),
        "Check 4: ParityStore.mom must be non-empty on both sides"
    );
    let xb_metal = fs::read(xb_app.join("default.metallib")).unwrap();
    let dir_metal = fs::read(dir_app.join("default.metallib")).unwrap();
    assert!(
        xb_metal.starts_with(b"MTLB") && dir_metal.starts_with(b"MTLB"),
        "Check 4: default.metallib must start with MTLB magic on both sides"
    );

    // =========================================================================
    // CHECK 5: Post-strip symbolication parity (UUID across app + framework +
    // appex, `strip -x`, `atos -i` `file:line` + inline frames, zero `.dSYM`
    // DerivedData/cross-worktree path leaks, plus explicit check on CAS cache
    // paths in source/line DWARF sections).
    // =========================================================================
    let mut forbidden_dsym_paths = vec![
        dir_dd.display().to_string(),
        td.path().join("xb1-dd").display().to_string(),
        td.path().join("xb2-dd").display().to_string(),
    ];
    if let Ok(canon) = fs::canonicalize(&dir_dd) {
        let s = canon.display().to_string();
        if !forbidden_dsym_paths.contains(&s) {
            forbidden_dsym_paths.push(s);
        }
    }
    let sym_rep = compare_post_strip_symbolication(
        &xb1_arch,
        &dir_arch,
        &SymbolicationParityOptions {
            probe_symbols: vec![
                "computeBeacon".to_string(),
                "computeCoreDelta".to_string(),
                "computeGaugeSignal".to_string(),
            ],
            forbidden_dsym_path_substrings: forbidden_dsym_paths,
        },
    )
    .unwrap();
    assert!(
        sym_rep.passed,
        "Check 5: post-strip symbolication parity failed:\n{sym_rep:#?}"
    );
    assert!(
        sym_rep.binaries_checked.len() >= 3,
        "Check 5: expected app + framework + appex (>= 3 binaries) checked, got {}",
        sym_rep.binaries_checked.len()
    );
    assert!(
        sym_rep.dsym_path_leaks.is_empty(),
        "Check 5: unexpected .dSYM DerivedData path leaks: {:?}",
        sym_rep.dsym_path_leaks
    );
    // Also scan Direct `.dSYM`s for `dir_cache`: source/line DWARF attributes must have 0 leaks;
    // any remaining `dir_cache` hit must be confined strictly to Swift's `DW_AT_LLVM_include_path`
    // pointing at `direct-cas/inc-deps/` (tracked gap; owner: direct-engine, deadline: Stage 3,
    // XCL-REL-051).
    let mut cache_needles = vec![dir_cache.display().to_string()];
    if let Ok(canon) = fs::canonicalize(&dir_cache) {
        let s = canon.display().to_string();
        if !cache_needles.contains(&s) {
            cache_needles.push(s);
        }
    }
    let cache_leak_rep = compare_post_strip_symbolication(
        &xb1_arch,
        &dir_arch,
        &SymbolicationParityOptions {
            probe_symbols: vec!["computeBeacon".to_string()],
            forbidden_dsym_path_substrings: cache_needles,
        },
    )
    .unwrap();
    let unexpected_cache_leaks: Vec<_> = cache_leak_rep
        .dsym_path_leaks
        .iter()
        .filter(|l| !(l.contains("DW_AT_LLVM_include_path") && l.contains("direct-cas/inc-deps/")))
        .collect();
    assert!(
        unexpected_cache_leaks.is_empty(),
        "Check 5: unexpected dir_cache leaks outside DW_AT_LLVM_include_path: {unexpected_cache_leaks:#?}"
    );
    let app_sym_check = sym_rep
        .binaries_checked
        .iter()
        .find(|b| b.binary_name == "ReleaseParityApp")
        .expect("ReleaseParityApp symbolication check");
    assert!(
        app_sym_check
            .probes
            .iter()
            .any(|p| p.matched && p.rhs_inline_stacks.iter().any(|s| s.len() >= 2)),
        "Check 5: expected at least one matched inline frame stack (>= 2 frames) for computeBeacon -> inlineBeaconCombine: {app_sym_check:#?}"
    );
    let core_sym_check = sym_rep
        .binaries_checked
        .iter()
        .find(|b| b.binary_name == "ParityCore")
        .expect("ParityCore symbolication check");
    assert!(
        core_sym_check
            .probes
            .iter()
            .any(|p| p.symbol_query == "computeCoreDelta" && p.matched),
        "Check 5: expected computeCoreDelta symbolicated in ParityCore.framework: {core_sym_check:#?}"
    );

    // =========================================================================
    // CHECK 6: `codesign --verify --deep --strict` + `xcloom preflight --method
    // app-store` (0 errors) + zero dynamic-replacement / XCLoom / `.dev` residues.
    // =========================================================================
    let cs = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&dir_app)
        .output()
        .expect("codesign --verify --deep --strict");
    assert!(
        cs.status.success(),
        "Check 6: codesign verify failed: {}",
        String::from_utf8_lossy(&cs.stderr)
    );

    // Build hermetic `.p12` App Store distribution-signed archive + `.ipa` (reusing warm CAS),
    // export an identically signed `.ipa` from the native `xcodebuild` archive, and verify:
    // - final App Store signed Entitlements parity across app, appex, and framework;
    // - `xcloom sign --verify-only` CMS + DER entitlements validity;
    // - `xcloom preflight --method app-store` (0 errors) on the exported `.ipa`;
    // - Guideline 2.5.2 hard gates on both `.ipa` and `.xcarchive` dSYMs.
    let p12_arch = td.path().join("direct-p12.xcarchive");
    let p12_ipa = td.path().join("direct-p12.ipa");
    let xb_p12_ipa = td.path().join("xb-p12.ipa");
    let dir_p12_dd = td.path().join("dir-p12-dd");
    let _p12_doc = run_direct_archive_cmd(&DirectArchiveRun {
        fake_home: &fake_home,
        cache_dir: &dir_cache,
        dd_dir: &dir_p12_dd,
        repo: &repo,
        p12: Some(&p12),
        main_prof: &main_prof,
        ext_prof: &ext_prof,
        archive_out: &p12_arch,
        ipa_out: Some(&p12_ipa),
    });
    export_appstore_ipa_from_archive(&xb1_arch, &xb_p12_ipa, &p12, &main_prof, &ext_prof);

    let xb_ipa_unpacked = td.path().join("xb-p12-unpacked");
    let dir_ipa_unpacked = td.path().join("dir-p12-unpacked");
    unpack_ipa_confined(&xb_p12_ipa, &xb_ipa_unpacked).unwrap();
    unpack_ipa_confined(&p12_ipa, &dir_ipa_unpacked).unwrap();
    let xb_p12_app = xb_ipa_unpacked.join("Payload/ReleaseParityApp.app");
    let dir_p12_app = dir_ipa_unpacked.join("Payload/ReleaseParityApp.app");

    let xb_app_ent = read_entitlements_dict(&xb_p12_app);
    let dir_app_ent = read_entitlements_dict(&dir_p12_app);
    assert_eq!(
        xb_app_ent, dir_app_ent,
        "Check 2 (.p12 .ipa): main app App Store entitlements must match xcodebuild"
    );
    assert_eq!(
        dir_app_ent.get("application-identifier").map(String::as_str),
        Some("String(\"PARITY9999.io.xcloom.releaseparity\")"),
        "Check 2 (.p12 .ipa): main app must carry App Store application-identifier: {dir_app_ent:?}"
    );
    assert_eq!(
        dir_app_ent.get("beta-reports-active").map(String::as_str),
        Some("Boolean(true)"),
        "Check 2 (.p12 .ipa): main app must carry beta-reports-active=true: {dir_app_ent:?}"
    );
    assert_eq!(
        dir_app_ent.get("get-task-allow").map(String::as_str),
        Some("Boolean(false)"),
        "Check 2 (.p12 .ipa): main app must carry get-task-allow=false: {dir_app_ent:?}"
    );
    assert_eq!(
        dir_app_ent
            .get("com.apple.security.application-groups")
            .map(String::as_str),
        Some("Array([String(\"group.io.xcloom.releaseparity.shared\")])"),
        "Check 2 (.p12 .ipa): main app must preserve strict subset of profile app groups: {dir_app_ent:?}"
    );
    assert!(
        !dir_app_ent.contains_key("com.apple.developer.associated-domains"),
        "Check 2 (.p12 .ipa): wider profile associated-domains must not leak when omitted from .entitlements: {dir_app_ent:?}"
    );
    let xb_ext_ent = read_entitlements_dict(&xb_p12_app.join("PlugIns/ReleaseParityWidget.appex"));
    let dir_ext_ent =
        read_entitlements_dict(&dir_p12_app.join("PlugIns/ReleaseParityWidget.appex"));
    assert_eq!(
        xb_ext_ent, dir_ext_ent,
        "Check 2 (.p12 .ipa): appex App Store entitlements must match xcodebuild"
    );
    assert_eq!(
        dir_ext_ent
            .get("application-identifier")
            .map(String::as_str),
        Some("String(\"PARITY9999.io.xcloom.releaseparity.widget\")"),
        "Check 2 (.p12 .ipa): appex must carry App Store application-identifier: {dir_ext_ent:?}"
    );
    assert_eq!(
        read_entitlements_dict(&xb_p12_app.join("Frameworks/ParityCore.framework")),
        read_entitlements_dict(&dir_p12_app.join("Frameworks/ParityCore.framework")),
        "Check 2 (.p12 .ipa): framework entitlements must match xcodebuild"
    );
    let cs_p12 = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&dir_p12_app)
        .output()
        .expect("codesign --verify --deep --strict on .p12 signed .ipa app");
    assert!(
        cs_p12.status.success(),
        "Check 6 (.p12 .ipa): codesign --verify --deep --strict failed: {}",
        String::from_utf8_lossy(&cs_p12.stderr)
    );

    let verify_sig = Command::new(xcloom_bin())
        .env("HOME", &fake_home)
        .args([
            "sign",
            &dir_p12_app.to_string_lossy(),
            "--verify-only",
            "--json",
        ])
        .output()
        .expect("xcloom sign --verify-only");
    assert!(
        verify_sig.status.success(),
        "Check 6 (.p12 CMS verify-only) failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&verify_sig.stdout),
        String::from_utf8_lossy(&verify_sig.stderr)
    );

    let run_preflight = |ipa: &Path| -> Value {
        let out = Command::new(xcloom_bin())
            .env("HOME", &fake_home)
            .args([
                "preflight",
                &ipa.to_string_lossy(),
                "--method",
                "app-store",
                "--json",
            ])
            .output()
            .expect("xcloom preflight --method app-store");
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "parse preflight JSON for {} failed ({e}):\nstdout={}\nstderr={}",
                ipa.display(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        })
    };
    let dir_pre = run_preflight(&p12_ipa);
    let xb_pre = run_preflight(&xb_p12_ipa);
    let collect_preflight_errors = |doc: &Value| -> Vec<(String, String)> {
        doc["issues"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["severity"] == "error")
            .map(|i| {
                (
                    i["code"].as_str().unwrap_or("").to_string(),
                    i["message"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect()
    };
    let dir_errs = collect_preflight_errors(&dir_pre);
    let xb_errs = collect_preflight_errors(&xb_pre);
    assert_eq!(
        dir_errs, xb_errs,
        "Check 6: Direct App Store preflight errors must match xcodebuild baseline verbatim (zero Direct false positives):\ndirect={dir_pre}\nxcodebuild={xb_pre}"
    );
    // On a hermetic offline self-signed `.p12`, the only permitted App Store preflight errors are
    // `ITMS-90035` ("does not chain to an Apple root CA"); every bundle structure, Info.plist,
    // AppIcon, Assets.car, DER entitlement, profile match, extension consistency, and Guideline
    // 2.5.2 check must produce 0 errors.
    let unexpected_dir_errs: Vec<_> = dir_errs
        .iter()
        .filter(|(code, msg)| {
            !(code == "ITMS-90035" && msg.contains("does not chain to an Apple root CA"))
        })
        .collect();
    assert!(
        unexpected_dir_errs.is_empty(),
        "Check 6: unexpected app-store preflight errors on Direct .ipa: {unexpected_dir_errs:#?}\nfull={dir_pre}"
    );
    assert!(
        dir_pre["checks_passed"].as_u64().unwrap_or(0) >= 20,
        "Check 6: expected >= 20 app-store preflight checks passed, got: {dir_pre}"
    );

    xcloom_pack::enforce_appstore_252_hard_gate(&p12_ipa)
        .expect("Check 6: exported .ipa must pass Guideline 2.5.2 hard gate");
    xcloom_pack::enforce_archive_dsyms_252_hard_gate(&p12_arch)
        .expect("Check 6: archive dSYMs must pass Guideline 2.5.2 hard gate");

    let dir_app_bin = dir_app.join("ReleaseParityApp");
    let linked = otool_linked_dylibs(&dir_app_bin);
    let info_xml = fs::read_to_string(dir_app.join("Info.plist")).unwrap_or_default();
    let app_syms = nm_symbols(&dir_app_bin);
    for (surface, content) in [
        ("otool -L", linked.as_str()),
        ("Info.plist", info_xml.as_str()),
        ("nm -n", app_syms.as_str()),
    ] {
        for residue in [
            "XCLoom",
            "xcloom_hot",
            "libXCLoom",
            ".debug.dylib",
            "__preview",
            "dynamic-replacement",
            ".dev.dylib",
        ] {
            assert!(
                !content.contains(residue),
                "Check 6: found forbidden dev/hot residue '{residue}' in {surface}"
            );
        }
    }
    assert!(
        !dir_app.join("ReleaseParityApp.debug.dylib").exists(),
        "Check 6/7: ENABLE_DEBUG_DYLIB=NO must not emit .debug.dylib"
    );

    // =========================================================================
    // CHECK 7: Release optimization (`-O` / WMO / `-dead_strip`) verified on
    // compiled Mach-O binary & dSYM.
    // =========================================================================
    let app_dsym_dwarf =
        dir_arch.join("dSYMs/ReleaseParityApp.app.dSYM/Contents/Resources/DWARF/ReleaseParityApp");
    let dsym_syms = nm_symbols(&app_dsym_dwarf);
    assert!(
        !app_syms.contains("unusedSentinelNeverCalled")
            && !dsym_syms.contains("unusedSentinelNeverCalled"),
        "Check 7: unreachable dead function must be stripped under -O / WMO / -dead_strip"
    );
    assert!(
        dsym_syms.contains("computeBeacon"),
        "Check 7: live optimized Release function computeBeacon must be present in dSYM"
    );

    eprintln!(
        "[6.4-A] ALL 7 Release Archive Parity checks PASSED (equivalent={}, mismatches={}, checked_binaries={}, renditions={}, pixel_renditions_verified={}, coreui_pixel_checks={})",
        diff_rep.equivalent,
        diff_rep.mismatches.len(),
        sym_rep.binaries_checked.len(),
        car_rep.renditions_compared,
        car_rep.pixel_renditions_verified,
        coreui_pixel_checks
    );
    if !diff_rep.mismatches.is_empty() {
        eprintln!(
            "[6.4-A] non-structural diff_rep mismatches: {:#?}",
            diff_rep.mismatches
        );
    }
}
