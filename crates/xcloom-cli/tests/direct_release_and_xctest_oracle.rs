//! T1 Real End-to-End Oracles for Wave 2 Track A:
//! 1. `direct_macos_release_xcarchive_dsym_ipa_and_preflight`:
//!    Zero-`xcodebuild` Release `iphoneos` `arm64` `.xcarchive` + parallel `dSYM` + `.ipa` +
//!    CoreData `momc` + `dwarfdump --uuid` match + `xcloom preflight --method app-store` (`ok: true`, 0 errors).
//! 2. `direct_macos_xctest_and_swift_testing_simulator_oracle`:
//!    Zero-`xcodebuild` `xcloom test --local --engine direct` compiling & executing BOTH `XCTestCase`
//!    and Swift Testing `@Test` on a slim-booted iOS Simulator (booted only through `XCLOOM_SIM_BOOT_CMD` or a `sim-boot` on `PATH`),
//!    verifying cold & warm (`< 1.5s`) pass counts, structured failure diagnostics on failing tests,
//!    and shutting down the simulator cleanly (`0` simulators left booted).

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use plist::{Dictionary, Value as PlistValue};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn xcloom_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_xcloom"))
}

fn make_solid_rgba_png(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut buf, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().unwrap();
        let mut raw = Vec::with_capacity((w * h * 4) as usize);
        for _ in 0..(w * h) {
            raw.extend_from_slice(&rgba);
        }
        writer.write_image_data(&raw).unwrap();
    }
    buf
}

fn write_appstore_mobileprovision(path: &Path, team_id: &str, bundle_id: &str) {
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

fn dwarfdump_uuids(target: &Path) -> BTreeSet<String> {
    let out = Command::new("/usr/bin/dwarfdump")
        .args(["--uuid"])
        .arg(target)
        .output()
        .expect("running /usr/bin/dwarfdump --uuid");
    assert!(
        out.status.success(),
        "dwarfdump --uuid failed on {}: {}",
        target.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = String::from_utf8_lossy(&out.stdout);
    let mut uuids = BTreeSet::new();
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix("UUID: ")
            && let Some(u) = rest.split_whitespace().next()
        {
            uuids.insert(u.to_ascii_uppercase());
        }
    }
    assert!(
        !uuids.is_empty(),
        "dwarfdump --uuid emitted no UUIDs for {}:\n{txt}",
        target.display()
    );
    uuids
}

#[test]
fn direct_macos_release_xcarchive_dsym_ipa_and_preflight() {
    let td = tempfile::tempdir().unwrap();
    let fake_home = td.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();

    let repo = td.path().join("ReleaseMultiApp");
    let app_iconset = repo.join("App/Assets.xcassets/AppIcon.appiconset");
    let model_dir = repo.join("App/ReleaseStore.xcdatamodeld/ReleaseStore.xcdatamodel");
    fs::create_dir_all(&app_iconset).unwrap();
    fs::create_dir_all(&model_dir).unwrap();
    fs::create_dir_all(repo.join("Widget")).unwrap();

    // AppIcon 1024x1024 asset catalog required for real App Store preflight (`ITMS-90022`/`ITMS-90023`).
    fs::write(
        repo.join("App/Assets.xcassets/Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        app_iconset.join("Contents.json"),
        r#"{
  "images": [
    {
      "filename": "AppIcon-1024.png",
      "idiom": "universal",
      "platform": "ios",
      "size": "1024x1024"
    }
  ],
  "info": { "author": "xcode", "version": 1 }
}"#,
    )
    .unwrap();
    fs::write(
        app_iconset.join("AppIcon-1024.png"),
        make_solid_rgba_png(1024, 1024, [0x14, 0x62, 0xE6, 0xFF]),
    )
    .unwrap();

    // Core Data `.xcdatamodeld` compiled via `momc`.
    fs::write(
        model_dir.join("contents"),
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<model type="com.apple.IDECoreDataModeler.DataModel" documentVersion="1.0" lastSavedToolsVersion="23605" systemVersion="24A335" minimumToolsVersion="Automatic" sourceLanguage="Swift" userDefinedModelVersionIdentifier="">
    <entity name="Record" representedClassName="Record" syncable="YES">
        <attribute name="label" optional="YES" attributeType="String"/>
    </entity>
</model>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App/ReleaseStore.xcdatamodeld/.xccurrentversion"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>_XCCurrentVersionName</key><string>ReleaseStore.xcdatamodel</string></dict></plist>
"#,
    )
    .unwrap();

    // Swift + C sources in host app & Swift in embedded `.appex`.
    fs::write(
        repo.join("App/native_math.h"),
        "int release_mul_add(int a, int b, int c);\n",
    )
    .unwrap();
    fs::write(
        repo.join("App/native_math.c"),
        "#include \"native_math.h\"\nint release_mul_add(int a, int b, int c) { return a * b + c; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("App/App.swift"),
        r#"import Foundation
import CoreData

@main
struct ReleaseDemoMain {
    static func main() {
        let _ = Bundle.main.url(forResource: "ReleaseStore", withExtension: "momd")
    }
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("Widget/WidgetEntry.swift"),
        r#"import Foundation

public func releaseWidgetLabel() -> String {
    "release-widget-v1"
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Widget/Info.plist"),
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

    fs::write(
        repo.join("project.yml"),
        r#"name: ReleaseDemo
targets:
  ReleaseDemo:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources:
      - path: App
    dependencies:
      - target: ReleaseWidget
        embed: true
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.releasedemo
        MARKETING_VERSION: "1.2.0"
        CURRENT_PROJECT_VERSION: "1"
        GENERATE_INFOPLIST_FILE: YES
        ASSETCATALOG_COMPILER_APPICON_NAME: AppIcon
        GCC_OPTIMIZATION_LEVEL: s
        DEAD_CODE_STRIPPING: YES
        ENABLE_DEBUG_DYLIB: NO
  ReleaseWidget:
    type: app-extension
    platform: iOS
    deploymentTarget: "17.0"
    sources:
      - path: Widget
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.releasedemo.widget
        MARKETING_VERSION: "1.2.0"
        CURRENT_PROJECT_VERSION: "1"
        GENERATE_INFOPLIST_FILE: YES
        INFOPLIST_FILE: Widget/Info.plist
        DEAD_CODE_STRIPPING: YES
"#,
    )
    .unwrap();

    let main_prof = td.path().join("ReleaseDemo_AppStore.mobileprovision");
    let ext_prof = td.path().join("ReleaseWidget_AppStore.mobileprovision");
    write_appstore_mobileprovision(&main_prof, "TESTTEAM99", "io.xcloom.releasedemo");
    write_appstore_mobileprovision(&ext_prof, "TESTTEAM99", "io.xcloom.releasedemo.widget");

    // 1. Run `xcloom archive --local --engine direct` for `iphoneos` `arm64` producing `.xcarchive`
    //    with App Store entitlements + parallel `dSYM`s + `momc` `.momd` (`0` xcodebuild calls!).
    let xcarchive = td.path().join("ReleaseDemo.xcarchive");
    let arch_out = Command::new(xcloom_bin())
        .env("HOME", &fake_home)
        .env("XCLOOM_NO_GLOBAL_CAS", "1")
        .args([
            "archive",
            "--local",
            "--engine",
            "direct",
            "--repo",
            &repo.to_string_lossy(),
            "--scheme",
            "ReleaseDemo",
            "--platform",
            "ios",
            "--team-id",
            "TESTTEAM99",
            "--build-number",
            "202611201200",
            "--profile",
            &main_prof.to_string_lossy(),
            "--extension-profile",
            &ext_prof.to_string_lossy(),
            "--adhoc-inspect",
            "--archive-out",
            &xcarchive.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("running `xcloom archive --local --engine direct`");
    assert!(
        arch_out.status.success(),
        "direct archive failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&arch_out.stdout),
        String::from_utf8_lossy(&arch_out.stderr)
    );
    let arch_json: Value =
        serde_json::from_slice(&arch_out.stdout).expect("parse direct archive JSON");
    assert_eq!(arch_json["status"], "succeeded");
    assert_eq!(arch_json["engine"], "direct");
    assert!(
        arch_json["xcodebuild_log"].is_null(),
        "direct archive must never invoke xcodebuild: {arch_json}"
    );
    assert!(xcarchive.join(".xcloom-archive").is_file());
    assert!(xcarchive.join("Info.plist").is_file());

    // Verify root archive Info.plist contains ApplicationProperties + stamped build number.
    let (arch_pl, _) =
        xcloom_core::plist_ext::read_plist_preserving_format(&xcarchive.join("Info.plist"))
            .unwrap();
    let app_props = arch_pl
        .get("ApplicationProperties")
        .and_then(|v| v.as_dictionary())
        .expect("archive Info.plist missing ApplicationProperties");
    assert_eq!(
        app_props.get("CFBundleVersion").and_then(|v| v.as_string()),
        Some("202611201200")
    );

    let app_bundle = xcarchive.join("Products/Applications/ReleaseDemo.app");
    let app_bin = app_bundle.join("ReleaseDemo");
    let ext_bundle = app_bundle.join("PlugIns/ReleaseWidget.appex");
    let ext_bin = ext_bundle.join("ReleaseWidget");
    let app_dsym = xcarchive.join("dSYMs/ReleaseDemo.app.dSYM");
    let ext_dsym = xcarchive.join("dSYMs/ReleaseWidget.appex.dSYM");

    assert!(app_bin.is_file(), "missing archived main app binary");
    assert!(ext_bin.is_file(), "missing archived appex binary");
    assert!(
        app_bundle
            .join("ReleaseStore.momd/ReleaseStore.mom")
            .is_file(),
        "missing momc-compiled Core Data .momd in archived app"
    );
    assert!(app_dsym.is_dir(), "missing ReleaseDemo.app.dSYM");
    assert!(ext_dsym.is_dir(), "missing ReleaseWidget.appex.dSYM");

    // Verify `dwarfdump --uuid` matches 100% between every Mach-O and its `.dSYM`!
    let app_bin_uuids = dwarfdump_uuids(&app_bin);
    let app_dsym_uuids = dwarfdump_uuids(&app_dsym);
    assert_eq!(
        app_bin_uuids, app_dsym_uuids,
        "main app Mach-O UUID must match ReleaseDemo.app.dSYM"
    );
    let ext_bin_uuids = dwarfdump_uuids(&ext_bin);
    let ext_dsym_uuids = dwarfdump_uuids(&ext_dsym);
    assert_eq!(
        ext_bin_uuids, ext_dsym_uuids,
        "appex Mach-O UUID must match ReleaseWidget.appex.dSYM"
    );

    // Verify real `xcloom preflight --method app-store` passes (`ok: true`, `0` errors)!
    let pre_out = Command::new(xcloom_bin())
        .env("HOME", &fake_home)
        .args([
            "preflight",
            &xcarchive.to_string_lossy(),
            "--method",
            "app-store",
            "--json",
        ])
        .output()
        .expect("running `xcloom preflight --method app-store`");
    assert!(
        pre_out.status.success(),
        "xcloom preflight --method app-store failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&pre_out.stdout),
        String::from_utf8_lossy(&pre_out.stderr)
    );
    let pre_json: Value = serde_json::from_slice(&pre_out.stdout).expect("parse preflight JSON");
    assert_eq!(pre_json["ok"], true, "preflight must pass: {pre_json}");
    let err_count = pre_json["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["severity"] == "error")
        .count();
    assert_eq!(
        err_count, 0,
        "expected 0 app-store preflight errors: {pre_json}"
    );

    // 2. Also exercise full `.ipa` export via `xcloom-pack` + pure-Rust `xcloom-sign` using
    //    a hermetic `.p12` certificate + App Store profiles (and verify CAS hits on warm archive)!
    let ca_key = xcloom_sign::der_cms::CodeSignPrivateKey::test_fixture_rsa_2048(1);
    let leaf_key = xcloom_sign::der_cms::CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let wwdr =
        xcloom_sign::der_cms::extract_x509_meta(xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS[4])
            .unwrap();
    let subj = xcloom_sign::der_cms::build_x500_name_cn("Apple Distribution: Test", "US");
    let spki = leaf_key.public_key_spki_der().unwrap();
    let cert_der = xcloom_sign::der_cms::build_x509_certificate_der(
        2,
        &wwdr.subject_tlv,
        &subj,
        &spki,
        &ca_key,
        false,
    )
    .unwrap();
    let p12_bytes =
        xcloom_sign::der_cms::export_pkcs12_bundle(&leaf_key, &[cert_der], "dist-p12-pass", "dist")
            .unwrap();
    let p12_path = td.path().join("dist.p12");
    fs::write(&p12_path, p12_bytes).unwrap();

    let signed_archive = td.path().join("ReleaseDemoSigned.xcarchive");
    let out_ipa = td.path().join("ReleaseDemo.ipa");
    let ipa_out = Command::new(xcloom_bin())
        .env("HOME", &fake_home)
        .env("XCLOOM_NO_GLOBAL_CAS", "1")
        .env("XCLOOM_P12_PASSWORD", "dist-p12-pass")
        .args([
            "archive",
            "--local",
            "--engine",
            "direct",
            "--repo",
            &repo.to_string_lossy(),
            "--scheme",
            "ReleaseDemo",
            "--platform",
            "ios",
            "--team-id",
            "TESTTEAM99",
            "--build-number",
            "202611201201",
            "--p12",
            &p12_path.to_string_lossy(),
            "--profile",
            &main_prof.to_string_lossy(),
            "--extension-profile",
            &ext_prof.to_string_lossy(),
            "--archive-out",
            &signed_archive.to_string_lossy(),
            "--out",
            &out_ipa.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("running `xcloom archive --local --engine direct --p12 ... --out ...`");
    assert!(
        ipa_out.status.success(),
        "direct signed IPA archive failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ipa_out.stdout),
        String::from_utf8_lossy(&ipa_out.stderr)
    );
    let ipa_json: Value = serde_json::from_slice(&ipa_out.stdout).expect("parse signed IPA JSON");
    assert_eq!(ipa_json["status"], "succeeded");
    assert_eq!(ipa_json["engine"], "direct");
    assert!(
        out_ipa.is_file(),
        "expected packaged .ipa at {}",
        out_ipa.display()
    );
    assert!(ipa_json["ipa_bytes"].as_u64().unwrap_or(0) > 10_000);
    assert!(
        ipa_json["cas_hits"].as_u64().unwrap_or(0) > 0,
        "second Release archive should reuse CAS entries: {ipa_json}"
    );
    // Guideline 2.5.2 hard gate must pass on the exported `.ipa` AND its `.xcarchive` dSYMs!
    xcloom_pack::enforce_appstore_252_hard_gate(&out_ipa)
        .expect("direct Release IPA must have 0 Guideline 2.5.2 markers");
    xcloom_pack::enforce_archive_dsyms_252_hard_gate(&signed_archive)
        .expect("direct Release archive dSYMs must have 0 Guideline 2.5.2 markers");
}

struct TestSimGuard {
    udid: String,
    booted_by_us: bool,
}

impl Drop for TestSimGuard {
    fn drop(&mut self) {
        if self.booted_by_us && !self.udid.is_empty() {
            let _ = Command::new("/usr/bin/xcrun")
                .args(["simctl", "shutdown", &self.udid])
                .output();
        }
    }
}

fn pick_shutdown_iphone_udid() -> String {
    let out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "list", "devices", "available", "-j"])
        .output()
        .expect("listing available simulators");
    assert!(out.status.success());
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    let devices = parsed["devices"].as_object().unwrap();
    let mut runtimes: Vec<(&String, &Vec<Value>)> = devices
        .iter()
        .filter_map(|(k, v)| {
            if k.contains("SimRuntime.iOS") {
                v.as_array().map(|a| (k, a))
            } else {
                None
            }
        })
        .collect();
    runtimes.sort_by(|a, b| b.0.cmp(a.0));
    for (_, devs) in runtimes {
        for d in devs {
            if d["isAvailable"].as_bool().unwrap_or(true)
                && d["name"].as_str().unwrap_or("").contains("iPhone")
                && d["state"].as_str().unwrap_or("") == "Shutdown"
                && let Some(u) = d["udid"].as_str()
            {
                return u.to_string();
            }
        }
    }
    panic!("no available Shutdown iPhone Simulator found for direct xctest oracle");
}

fn sim_device_state(udid: &str) -> String {
    let out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "list", "devices", "available", "-j"])
        .output()
        .expect("listing simulators for state check");
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    for arr in parsed["devices"].as_object().unwrap().values() {
        if let Some(devs) = arr.as_array() {
            for d in devs {
                if d["udid"].as_str() == Some(udid) {
                    return d["state"].as_str().unwrap_or("").to_string();
                }
            }
        }
    }
    String::new()
}

#[test]
fn direct_macos_xctest_and_swift_testing_simulator_oracle() {
    let td = tempfile::tempdir().unwrap();
    let fake_home = td.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let cache_dir = td.path().join("cache");
    let work_dir = td.path().join("work");

    let repo = td.path().join("DirectUnitTestRepo");
    fs::create_dir_all(repo.join("Core")).unwrap();
    fs::create_dir_all(repo.join("Tests")).unwrap();

    fs::write(
        repo.join("Core/Calculator.swift"),
        r#"public struct Calculator {
    public static func add(_ a: Int, _ b: Int) -> Int { a + b }
    public static func mul(_ a: Int, _ b: Int) -> Int { a * b }
}
"#,
    )
    .unwrap();

    let passing_tests = r#"import XCTest
import Testing
@testable import CoreLib

final class ClassicCalculatorTests: XCTestCase {
    func testAddition() {
        XCTAssertEqual(Calculator.add(2, 3), 5)
    }
}

@Test func swiftTestingMultiplication() {
    #expect(Calculator.mul(6, 7) == 42)
}
"#;
    let test_file = repo.join("Tests/DirectUnitTests.swift");
    fs::write(&test_file, passing_tests).unwrap();

    fs::write(
        repo.join("project.yml"),
        r#"name: DirectUnitTestRepo
targets:
  CoreLib:
    type: library.static
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Core]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.corelib
  DirectUnitTests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Tests]
    dependencies:
      - target: CoreLib
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.directunittests
        GENERATE_INFOPLIST_FILE: YES
"#,
    )
    .unwrap();

    // Boot one slim simulator through the machine's boot queue (`XCLOOM_SIM_BOOT_BIN` /
    // `XCLOOM_SIM_BOOT_CMD`, else a `sim-boot` on `PATH`), with a guaranteed Drop shutdown.
    let sim_boot_template = sim_boot_queue_template();
    let sim_boot_cmd = serde_json::to_string(&sim_boot_template).unwrap();
    let udid = pick_shutdown_iphone_udid();
    let boot_argv = xcloom_sim::boot::expand_boot_cmd_template(&sim_boot_template, &udid);
    let boot_out = Command::new(&boot_argv[0])
        .args(&boot_argv[1..])
        .output()
        .expect("booting simulator through the boot queue");
    assert!(
        boot_out.status.success(),
        "{boot_argv:?} failed: {} {}",
        String::from_utf8_lossy(&boot_out.stdout),
        String::from_utf8_lossy(&boot_out.stderr)
    );
    let guard = TestSimGuard {
        udid: udid.clone(),
        booted_by_us: true,
    };

    // 1. Cold run: compiles CoreLib + DirectUnitTests.xctest (`0` xcodebuild!) and executes BOTH
    //    XCTestCase and Swift Testing `@Test`!
    let cold_out = Command::new(xcloom_bin())
        .env("HOME", &fake_home)
        .env("XCLOOM_NO_GLOBAL_CAS", "1")
        .env_remove("XCLOOM_SIM_BOOT_BIN")
        .env("XCLOOM_SIM_BOOT_CMD", &sim_boot_cmd)
        .args([
            "test",
            "--local",
            "--engine",
            "direct",
            "--repo",
            &repo.to_string_lossy(),
            "--scheme",
            "DirectUnitTests",
            "--platform",
            "ios-simulator",
            "--udid",
            &udid,
            "--cache-dir",
            &cache_dir.to_string_lossy(),
            "--work-dir",
            &work_dir.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("running cold `xcloom test --local --engine direct`");
    assert!(
        cold_out.status.success(),
        "cold direct test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&cold_out.stdout),
        String::from_utf8_lossy(&cold_out.stderr)
    );
    let cold_json: Value = serde_json::from_slice(&cold_out.stdout).expect("parse cold test JSON");
    assert_eq!(cold_json["ok"], true, "cold test json: {cold_json}");
    assert_eq!(cold_json["engine"], "direct");
    assert_eq!(cold_json["failed"], 0);
    assert!(
        cold_json["passed"].as_u64().unwrap_or(0) >= 2,
        "expected both XCTestCase and Swift Testing @Test to pass (>= 2), got: {cold_json}"
    );
    assert_eq!(
        cold_json["executed"].as_u64().unwrap_or(0),
        cold_json["passed"].as_u64().unwrap_or(0)
    );

    // 2. Warm run: CAS hits + direct execution should complete in < 1.5s!
    let warm_out = Command::new(xcloom_bin())
        .env("HOME", &fake_home)
        .env("XCLOOM_NO_GLOBAL_CAS", "1")
        .env_remove("XCLOOM_SIM_BOOT_BIN")
        .env("XCLOOM_SIM_BOOT_CMD", &sim_boot_cmd)
        .args([
            "test",
            "--local",
            "--engine",
            "direct",
            "--repo",
            &repo.to_string_lossy(),
            "--scheme",
            "DirectUnitTests",
            "--platform",
            "ios-simulator",
            "--udid",
            &udid,
            "--cache-dir",
            &cache_dir.to_string_lossy(),
            "--work-dir",
            &work_dir.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("running warm `xcloom test --local --engine direct`");
    assert!(
        warm_out.status.success(),
        "warm direct test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&warm_out.stdout),
        String::from_utf8_lossy(&warm_out.stderr)
    );
    let warm_json: Value = serde_json::from_slice(&warm_out.stdout).expect("parse warm test JSON");
    assert_eq!(warm_json["ok"], true);
    assert_eq!(warm_json["engine"], "direct");
    assert!(warm_json["passed"].as_u64().unwrap_or(0) >= 2);
    assert!(warm_json["cas_hits"].as_u64().unwrap_or(0) > 0);
    let warm_dur = warm_json["duration_seconds"].as_f64().unwrap_or(99.0);
    assert!(
        warm_dur < 1.5,
        "expected warm direct test < 1.5s, got {warm_dur:.3}s ({warm_json})"
    );

    // 3. Failing test: must exit non-zero and return structured failure diagnostic!
    fs::write(
        &test_file,
        r#"import XCTest
import Testing
@testable import CoreLib

final class ClassicCalculatorTests: XCTestCase {
    func testAdditionFailure() {
        XCTAssertEqual(Calculator.add(2, 3), 999)
    }
}

@Test func swiftTestingFailure() {
    #expect(Calculator.mul(6, 7) == 0)
}
"#,
    )
    .unwrap();

    let fail_out = Command::new(xcloom_bin())
        .env("HOME", &fake_home)
        .env("XCLOOM_NO_GLOBAL_CAS", "1")
        .env_remove("XCLOOM_SIM_BOOT_BIN")
        .env("XCLOOM_SIM_BOOT_CMD", &sim_boot_cmd)
        .args([
            "test",
            "--local",
            "--engine",
            "direct",
            "--repo",
            &repo.to_string_lossy(),
            "--scheme",
            "DirectUnitTests",
            "--platform",
            "ios-simulator",
            "--udid",
            &udid,
            "--cache-dir",
            &cache_dir.to_string_lossy(),
            "--work-dir",
            &work_dir.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("running failing `xcloom test --local --engine direct`");
    assert!(
        !fail_out.status.success(),
        "failing direct test must exit non-zero"
    );
    let fail_json: Value = serde_json::from_slice(&fail_out.stdout).expect("parse fail test JSON");
    assert_eq!(fail_json["ok"], false, "fail test json: {fail_json}");
    assert_eq!(fail_json["engine"], "direct");
    assert!(
        fail_json["failed"].as_u64().unwrap_or(0) >= 1,
        "expected >= 1 failed test in structured report: {fail_json}"
    );
    assert!(
        !fail_json["failures"].as_array().unwrap().is_empty(),
        "expected structured failure diagnostics in failures[]: {fail_json}"
    );

    // Explicitly shut down our simulator and verify it is Shutdown (`0` simulators left booted)!
    drop(guard);
    assert_eq!(
        sim_device_state(&udid),
        "Shutdown",
        "simulator {udid} must be Shutdown after direct test oracle finishes"
    );
}

/// Argv template for the machine's simulator boot queue, resolved by the canonical
/// `xcloom_sim::boot::resolve_boot_backend`. This oracle never boots with a raw `simctl boot`, so
/// it fails when no queue is configured.
fn sim_boot_queue_template() -> Vec<String> {
    use xcloom_sim::boot::BootBackend;
    match xcloom_sim::boot::resolve_boot_backend().expect("resolve simulator boot backend") {
        BootBackend::CustomSimBoot(argv) => argv,
        BootBackend::SimBoot(path) => vec![path.to_string_lossy().into_owned(), "{udid}".into()],
        BootBackend::XcrunSimctlBoot => panic!(
            "no simulator boot queue: set XCLOOM_SIM_BOOT_CMD (argv with {{udid}}) or put `sim-boot` on PATH"
        ),
    }
}
