//! 4-Group Real iOS 27.x Simulator Pixel & Text Empirical Referee for C-1 Resource Hot-Routing.
//!
//! Exercises the production host-side C-1 pipeline (`materialize_routed_generated_asset_symbols`,
//! `prepare_module_resource_routing_shim`, `build_incremental_resource_patch_for_direct_target`,
//! `read_and_verify_resource_patch_dir`) end to end against real `xcrun actool`, real
//! `xcrun --sdk iphonesimulator swiftc`, and a booted iOS 27.x Simulator via `SimLeaseGuard`,
//! paired with a minimal in-test `XCLoomRefereeRouter` stub exporting the C-ABI entrypoints
//! (`xcloom_resource_router_resolve_bundle` and `xcloom_resource_router_resolve_localized_bundle`)
//! that `B3` will replace with the production device runtime.
//!
//! Verification matrix across Gen 0 -> Gen 1A (C-ABI only, ObjC swizzling DISABLED) -> Gen 1B
//! (Gen 1 full, swizzling enabled) -> Gen 2 (SPM patch + tombstone revert + single-locale zh-Hans
//! patch):
//!
//! 1. Group 1 — `GeneratedAssetSymbols` (`Image(.heroIcon)`, `Color(.brandBg)`,
//!    `Image(.Nested.subIcon)`, `UIImage(resource:)`, `UIColor(resource:)`, `EXTENSIONS=YES`, plus
//!    untouched asset preservation) proven non-vacuously with swizzling OFF in Gen 1A.
//! 2. Group 2 — String Literal & Dynamic Name (`Image("HeroIcon")`, `Image("HeroIcon", bundle: .main)`,
//!    `Image(dynamicName)`, `Image(dynamicName, bundle: nil)`, `Color("BrandBg")`,
//!    `Color(dynamicName)` via `XCLoomResourceRoutingShim.swift`, unidentified-bundle passthrough
//!    `NoId.bundle` with `bundleIdentifier == nil`, plus UIKit `UIImage(named:)` / `UIColor(named:)`
//!    staying at Baseline in Gen 1A and shifting in Gen 1B, plus live onscreen `UIHostingController`).
//! 3. Group 3 — SPM `Bundle.module` (`RefereeKit`: `Image("SpmBadge", bundle: .module)`,
//!    `Color("SpmTint", bundle: .module)`, SPM `GeneratedAssetSymbols`, colliding `"SharedBadge"`
//!    isolation, AND SPM `Image("HeroIcon")` with `bundle: nil` resolving Host `Bundle.main` rather
//!    than `Bundle.module`).
//! 4. Group 4 — `.lproj` Strings, Plurals, Multi-Table, Single-Locale & Locale Semantics:
//!    - `NSLocalizedString` + `String(localized:)` + `Localizable.stringsdict` plurals across `en`
//!      and `zh-Hans`, plus `deleted` tombstone revert (`removable_tip`).
//!    - Non-vacuous C-ABI proof in Gen 1A (`String(localized:)` shifts while `NSLocalizedString`
//!      stays at Baseline).
//!    - Multi-table isolation (`Other.strings` `"shared_title"` shifts while `Localizable.strings`
//!      `"shared_title"` stays at Baseline).
//!    - Single-locale patch (`zh-Hans`-only `"zh_only_note"` in Gen 2 shifts `zh-Hans` with zero
//!      leakage into `en`).
//!    - `String(localized: "welcome_title", bundle: .main, locale: Locale(identifier: "fr_FR"))`
//!      preserves app UI language (`en`/`zh-Hans`) even when `fr.lproj` exists.
//!    - Explicit pin on `String(localized: LocalizedStringResource("welcome_title", bundle: .main))`
//!      documenting the iOS 27.x fallback boundary.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use serde::Deserialize;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use xcloom_core::config::ApplePlatform;
use xcloom_core::macho::resolve_app_code_uuid;
use xcloom_core::process_guard::output_within;
use xcloom_direct::{
    build_incremental_resource_patch_for_direct_target, materialize_routed_generated_asset_symbols,
    plan_and_build_direct_resource_patch, prepare_module_resource_routing_shim,
    probe_macos_direct_toolchain, render_module_resource_routing_shim,
    render_swift6_sendable_bundle_module_accessor, DirectHotIndex, DirectHotResourceTargetMeta,
    DirectHotTargetEntry, DirectIncrementalResourcePatchOptions, DirectResourceChangeFile,
    DirectResourceHotOutcome, DirectResourceHotRequest, HotTargetKind, ResourceHotRoutingConfig,
    ResourceShimOutcome, ResourceShimSkippedReason,
};
use xcloom_pack::resource_patch::{
    encode_resource_patch_bundle, read_and_verify_resource_patch_dir, LocalizedPatchScope,
    LocalizedTableFormat, ResourceEntryKind, ResourcePatchAssetChange, ResourcePatchBuildRequest,
    ResourcePatchLprojChange, ResourceTombstone, GOLDEN_BASELINE_CODE_UUID,
};
use xcloom_sim::device_agent_sources::{
    XCLOOM_CRASH_RECORDER_C, XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C, XCLOOM_HOT_KERNEL_SWIFT,
};
use xcloom_sim::{get_simulator_app_data_container, host_simulator_arch, SimLeaseGuard};

const HOST_BUNDLE_ID: &str = "dev.xcloom.resreferee";
const SPM_BUNDLE_ID: &str = "refereekit.RefereeKit.resources";
const TOOL_TIMEOUT: Duration = Duration::from_secs(90);

struct SimAppCleanupGuard {
    udid: String,
    bundle_id: String,
}

impl Drop for SimAppCleanupGuard {
    fn drop(&mut self) {
        let mut term = Command::new("/usr/bin/xcrun");
        term.args(["simctl", "terminate", &self.udid, &self.bundle_id]);
        let _ = output_within(term, Duration::from_secs(15), true, "simctl terminate");

        let mut uninst = Command::new("/usr/bin/xcrun");
        uninst.args(["simctl", "uninstall", &self.udid, &self.bundle_id]);
        let _ = output_within(uninst, Duration::from_secs(20), true, "simctl uninstall");
    }
}

fn run_checked(bin: &Path, args: &[String], label: &str) -> String {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    let out = output_within(cmd, TOOL_TIMEOUT, true, label)
        .unwrap_or_else(|e| panic!("{label} failed to run: {e:#}"));
    assert!(
        out.status.success(),
        "{label} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// Minimal pure-Rust uncompressed zlib PNG encoder (4x4 solid RGBA8, zero extra crate deps).
fn make_solid_png_4x4(rgba: [u8; 4]) -> Vec<u8> {
    const W: usize = 4;
    const H: usize = 4;
    let mut raw = Vec::with_capacity((1 + W * 4) * H);
    let mut row_bytes = Vec::with_capacity(1 + W * 4);
    row_bytes.push(0); // filter type None
    for _ in 0..W {
        row_bytes.extend_from_slice(&rgba);
    }
    for _ in 0..H {
        raw.extend_from_slice(&row_bytes);
    }

    let len = raw.len() as u16;
    let nlen = !len;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in &raw {
        s1 = (s1 + u32::from(b)) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    let adler = (s2 << 16) | s1;

    let mut zlib = Vec::with_capacity(2 + 5 + raw.len() + 4);
    zlib.extend_from_slice(&[0x78, 0x01, 0x01]);
    zlib.extend_from_slice(&len.to_le_bytes());
    zlib.extend_from_slice(&nlen.to_le_bytes());
    zlib.extend_from_slice(&raw);
    zlib.extend_from_slice(&adler.to_be_bytes());

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    fn png_chunk(tag: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        let mut crc_in = Vec::with_capacity(4 + data.len());
        crc_in.extend_from_slice(tag);
        crc_in.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_in).to_be_bytes());
        out
    }

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&(W as u32).to_be_bytes());
    ihdr.extend_from_slice(&(H as u32).to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);

    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    out.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    out.extend_from_slice(&png_chunk(b"IDAT", &zlib));
    out.extend_from_slice(&png_chunk(b"IEND", &[]));
    out
}

fn write_imageset(dir: &Path, file_stem: &str, rgba: [u8; 4]) {
    fs::create_dir_all(dir).expect("mkdir imageset");
    let png_name = format!("{file_stem}.png");
    fs::write(dir.join(&png_name), make_solid_png_4x4(rgba)).expect("write png");
    let contents = format!(
        r#"{{"images":[{{"filename":"{png_name}","idiom":"universal","scale":"1x"}}],"info":{{"author":"xcode","version":1}}}}"#
    );
    fs::write(dir.join("Contents.json"), contents).expect("write imageset Contents.json");
}

fn write_colorset(dir: &Path, r: &str, g: &str, b: &str) {
    fs::create_dir_all(dir).expect("mkdir colorset");
    let contents = format!(
        r#"{{"colors":[{{"idiom":"universal","color":{{"color-space":"srgb","components":{{"red":"{r}","green":"{g}","blue":"{b}","alpha":"1.000"}}}}}}],"info":{{"author":"xcode","version":1}}}}"#
    );
    fs::write(dir.join("Contents.json"), contents).expect("write colorset Contents.json");
}

fn write_catalog_root_json(dir: &Path, provides_namespace: bool) {
    fs::create_dir_all(dir).expect("mkdir catalog");
    let body = if provides_namespace {
        r#"{"info":{"author":"xcode","version":1},"properties":{"provides-namespace":true}}"#
    } else {
        r#"{"info":{"author":"xcode","version":1}}"#
    };
    fs::write(dir.join("Contents.json"), body).expect("write Contents.json");
}

fn make_stringsdict_xml(one: Option<&str>, other: &str) -> String {
    let one_entry = one
        .map(|v| format!("\n            <key>one</key>\n            <string>{v}</string>"))
        .unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>items_count</key>
    <dict>
        <key>NSStringLocalizedFormatKey</key>
        <string>%#@items@</string>
        <key>items</key>
        <dict>
            <key>NSStringFormatSpecTypeKey</key>
            <string>NSStringPluralRuleType</string>
            <key>NSStringFormatValueTypeKey</key>
            <string>lld</string>{one_entry}
            <key>other</key>
            <string>{other}</string>
        </dict>
    </dict>
</dict>
</plist>
"#
    )
}

struct LprojTableSpec<'a> {
    en_welcome: &'a str,
    en_tip: Option<&'a str>,
    en_main_shared: Option<&'a str>,
    en_other_shared: Option<&'a str>,
    en_zh_only_note: Option<&'a str>,
    en_one: &'a str,
    en_other: &'a str,
    zh_welcome: &'a str,
    zh_tip: Option<&'a str>,
    zh_main_shared: Option<&'a str>,
    zh_other_shared: Option<&'a str>,
    zh_zh_only_note: Option<&'a str>,
    zh_other: &'a str,
    fr_welcome: Option<&'a str>,
}

fn write_lproj_tables(root: &Path, spec: &LprojTableSpec<'_>) {
    let en = root.join("en.lproj");
    let zh = root.join("zh-Hans.lproj");
    fs::create_dir_all(&en).expect("mkdir en.lproj");
    fs::create_dir_all(&zh).expect("mkdir zh-Hans.lproj");

    let mut en_strings = format!("\"welcome_title\" = \"{}\";\n", spec.en_welcome);
    if let Some(tip) = spec.en_tip {
        en_strings.push_str(&format!("\"removable_tip\" = \"{tip}\";\n"));
    }
    if let Some(shared) = spec.en_main_shared {
        en_strings.push_str(&format!("\"shared_title\" = \"{shared}\";\n"));
    }
    if let Some(note) = spec.en_zh_only_note {
        en_strings.push_str(&format!("\"zh_only_note\" = \"{note}\";\n"));
    }
    fs::write(en.join("Localizable.strings"), en_strings).expect("write en strings");
    if let Some(other_shared) = spec.en_other_shared {
        fs::write(
            en.join("Other.strings"),
            format!("\"shared_title\" = \"{other_shared}\";\n"),
        )
        .expect("write en Other.strings");
    }
    fs::write(
        en.join("Localizable.stringsdict"),
        make_stringsdict_xml(Some(spec.en_one), spec.en_other),
    )
    .expect("write en stringsdict");

    let mut zh_strings = format!("\"welcome_title\" = \"{}\";\n", spec.zh_welcome);
    if let Some(tip) = spec.zh_tip {
        zh_strings.push_str(&format!("\"removable_tip\" = \"{tip}\";\n"));
    }
    if let Some(shared) = spec.zh_main_shared {
        zh_strings.push_str(&format!("\"shared_title\" = \"{shared}\";\n"));
    }
    if let Some(note) = spec.zh_zh_only_note {
        zh_strings.push_str(&format!("\"zh_only_note\" = \"{note}\";\n"));
    }
    fs::write(zh.join("Localizable.strings"), zh_strings).expect("write zh strings");
    if let Some(other_shared) = spec.zh_other_shared {
        fs::write(
            zh.join("Other.strings"),
            format!("\"shared_title\" = \"{other_shared}\";\n"),
        )
        .expect("write zh Other.strings");
    }
    fs::write(
        zh.join("Localizable.stringsdict"),
        make_stringsdict_xml(None, spec.zh_other),
    )
    .expect("write zh stringsdict");

    if let Some(fr_welcome) = spec.fr_welcome {
        let fr = root.join("fr.lproj");
        fs::create_dir_all(&fr).expect("mkdir fr.lproj");
        fs::write(
            fr.join("Localizable.strings"),
            format!("\"welcome_title\" = \"{fr_welcome}\";\n"),
        )
        .expect("write fr Localizable.strings");
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for entry in fs::read_dir(src).expect("read_dir src") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_recursive(&path, &target);
        } else {
            fs::copy(&path, &target).expect("copy file");
        }
    }
}

#[derive(Debug, Deserialize)]
struct PhaseSnapshot {
    phase_id: String,
    generation: u64,
    swizzling_active: bool,
    // Group 1 — GeneratedAssetSymbols
    g1_swiftui_image_symbol: String,
    g1_swiftui_color_symbol: String,
    g1_swiftui_nested_symbol: String,
    g1_uikit_image_resource: String,
    g1_uikit_color_resource: String,
    g1_ext_color_static_var: String,
    g1_ext_uikit_image_static_var: String,
    g1_ext_uikit_color_static_var: String,
    g1_unpatched_image_symbol: String,
    // Group 2 — String Literal & Dynamic Name + Unidentified Bundle + UIKit named + Onscreen
    g2_image_literal: String,
    g2_image_literal_bundle: String,
    g2_image_dynamic: String,
    g2_image_dynamic_nil_bundle: String,
    g2_image_unidentified_bundle: String,
    g2_color_literal: String,
    g2_color_dynamic: String,
    g2_color_literal_bundle: String,
    g2_uikit_image_named: String,
    g2_uikit_image_named_bundle: String,
    g2_uikit_color_named: String,
    g2_uikit_color_named_bundle: String,
    g2_onscreen_hero_pixel: String,
    g2_onscreen_brand_pixel: String,
    // Group 3 — SPM Bundle.module + bundle:nil Host Semantics + Cross-Bundle Isolation
    g3_host_shared_literal: String,
    g3_host_shared_symbol: String,
    g3_spm_shared_literal: String,
    g3_spm_shared_symbol: String,
    g3_spm_badge_literal: String,
    g3_spm_badge_symbol: String,
    g3_spm_tint_literal: String,
    g3_spm_tint_symbol: String,
    g3_spm_nil_bundle_host_hero: String,
    g3_spm_module_bundle_hero: String,
    g3_fragile_default_arg_hero: String,
    g3_fragile_inlinable_brand: String,
    // Group 4 — .lproj Strings, Plurals, Multi-Table, Single-Locale, Locale & Tombstones
    g4_ns_welcome: String,
    g4_ns_removable_tip: String,
    g4_ns_plural_1: String,
    g4_ns_plural_3: String,
    g4_ns_main_shared: String,
    g4_ns_other_shared: String,
    g4_ns_zh_only_note: String,
    g4_swift_localized_welcome: String,
    g4_swift_localized_empty_table: String,
    g4_swift_localized_welcome_fr_locale: String,
    g4_swift_localized_tip: String,
    g4_swift_localized_plural_1: String,
    g4_swift_localized_plural_3: String,
    g4_swift_localized_main_shared: String,
    g4_swift_localized_other_shared: String,
    g4_swift_localized_zh_only_note: String,
    g4_fragile_default_arg_welcome: String,
    g4_raw_localized_resource_welcome: String,
    // Unshimmed Apple stdlib/SwiftUI baseline control (compiled WITHOUT XCLoomResourceRoutingShim.swift)
    ctrl_unshimmed_nil_bundle_hero: String,
    ctrl_unshimmed_welcome: String,
    ctrl_unshimmed_welcome_fr_locale: String,
    ctrl_unshimmed_other_shared: String,
}

#[derive(Debug, Deserialize)]
struct RefereeReport {
    preferred_languages: Vec<String>,
    spm_bundle_id: String,
    unidentified_bundle_has_nil_id: bool,
    router_load_errors: Vec<String>,
    phases: Vec<PhaseSnapshot>,
}

const REFEREE_KIT_SWIFT: &str = r#"import Foundation
import SwiftUI

public enum RefereeKitViews {
    public static func spmBundleIdentifier() -> String {
        Bundle.module.bundleIdentifier ?? "<nil>"
    }

    public static func spmBadgeViaStringLiteral() -> Image {
        Image("SpmBadge", bundle: .module)
    }

    public static func spmTintViaStringLiteral() -> Color {
        Color("SpmTint", bundle: .module)
    }

    public static func spmBadgeViaGeneratedSymbol() -> Image {
        Image(.spmBadge)
    }

    public static func spmTintViaGeneratedSymbol() -> Color {
        Color(.spmTint)
    }

    public static func spmSharedBadgeViaStringLiteral() -> Image {
        Image("SharedBadge", bundle: .module)
    }

    public static func spmSharedBadgeViaGeneratedSymbol() -> Image {
        Image(.sharedBadge)
    }

    /// Apple SDK semantics: `Image("HeroIcon")` (`bundle == nil`) inside an SPM library MUST
    /// look up `Bundle.main` (Host), NEVER `Bundle.module`!
    public static func hostHeroViaNilBundle() -> Image {
        Image("HeroIcon")
    }

    /// Explicit `bundle: .module` resolves the SPM-local `HeroIcon` (Magenta `#FF00FF`).
    public static func spmHeroViaModuleBundle() -> Image {
        Image("HeroIcon", bundle: .module)
    }
}

/// Cross-module fragile Swift surface (`public init` default arguments + `@inlinable`) exercising
/// `@usableFromInline nonisolated internal init(...)` in `XCLoomResourceRoutingShim.swift` at runtime.
public struct PublicFragileCard {
    public let icon: Image
    public let title: String

    public init(
        icon: Image = Image("HeroIcon"),
        title: String = String(localized: "welcome_title", bundle: .main)
    ) {
        self.icon = icon
        self.title = title
    }

    @inlinable
    public static func inlinableBrandBg() -> Color {
        Color("BrandBg")
    }
}
"#;

/// Separate third module compiled WITHOUT `XCLoomResourceRoutingShim.swift` so baseline parity
/// (`bundle: nil` -> `Bundle.main`, `String(localized:locale:)` lookup language, and multi-table
/// lookups) is empirically verified against stock Apple stdlib/SwiftUI rather than hardcoded alone.
const UNSHIMMED_CONTROL_KIT_SWIFT: &str = r#"import Foundation
import SwiftUI

public enum UnshimmedControl {
    public static func hostHeroViaNilBundle() -> Image {
        Image("HeroIcon")
    }

    public static func welcomeViaDefault() -> String {
        String(localized: "welcome_title", bundle: .main)
    }

    public static func welcomeViaFrLocale() -> String {
        String(localized: "welcome_title", bundle: .main, locale: Locale(identifier: "fr_FR"))
    }

    public static func otherTableShared() -> String {
        String(localized: "shared_title", table: "Other", bundle: .main)
    }
}
"#;

const REFEREE_ROUTER_SWIFT: &str = r#"import Foundation
import ObjectiveC
import UIKit

private struct WireManifest: Decodable {
    let schema_version: UInt32
    let baseline_code_uuid: String
    let generation: UInt64
    let updated: [WireEntry]
    let deleted: [WireTombstone]
    let patch_car_rel_path: String?
    let bundle_patch_car_rel_paths: [String: String]?
    let lproj_rel_paths: [String]
}

private struct WireEntry: Decodable {
    let source_bundle_id: String
    let compiled_name: String
    let kind: String
    let locale: String?
    let table: String?
    let format: String?
    let scope: String?
    let artifact_rel_path: String
}

private struct WireTombstone: Decodable {
    let source_bundle_id: String
    let compiled_name: String
    let kind: String
    let locale: String?
    let table: String?
    let format: String?
    let scope: String?
}

private struct AssetRoutingKey: Hashable {
    let bundleID: String
    let name: String
    let kindTag: Int32
}

private struct LocalizedKeyRoutingKey: Hashable {
    let bundleID: String
    let table: String
    let localeLower: String
    let key: String
}

private struct LocalizedTableRoutingKey: Hashable {
    let bundleID: String
    let table: String
    let localeLower: String
}

final class XCLoomRefereeRouter: @unchecked Sendable {
    static let shared = XCLoomRefereeRouter()

    private let lock = NSLock()
    private var expectedBaselineCodeUUID: String = ""
    private var activeAssetBundles: [AssetRoutingKey: Bundle] = [:]
    private var activeLocalizedKeyBundles: [LocalizedKeyRoutingKey: Bundle] = [:]
    private var activeLocalizedTableBundles: [LocalizedTableRoutingKey: Bundle] = [:]
    private var knownPatchBundlePtrs: Set<ObjectIdentifier> = []
    private var swizzled = false
    private var swizzlingActive = false
    private(set) var loadErrors: [String] = []

    func configureExpectedBaselineUUID(_ uuid: String) {
        lock.lock()
        expectedBaselineCodeUUID = uuid
        lock.unlock()
    }

    func setSwizzlingActive(_ active: Bool) {
        lock.lock()
        swizzlingActive = active
        lock.unlock()
    }

    func isSwizzlingActive() -> Bool {
        lock.lock()
        let v = swizzlingActive
        lock.unlock()
        return v
    }

    func installSwizzlesOnce() {
        lock.lock()
        let shouldInstall = !swizzled
        swizzled = true
        lock.unlock()
        guard shouldInstall else { return }

        swizzleClassMethod(
            UIImage.self,
            NSSelectorFromString("imageNamed:inBundle:compatibleWithTraitCollection:"),
            #selector(UIImage.xcloom_imageNamed(_:in:compatibleWith:))
        )
        swizzleClassMethod(
            UIImage.self,
            NSSelectorFromString("imageNamed:inBundle:withConfiguration:"),
            #selector(UIImage.xcloom_imageNamed(_:in:with:))
        )
        swizzleClassMethod(
            UIColor.self,
            NSSelectorFromString("colorNamed:inBundle:compatibleWithTraitCollection:"),
            #selector(UIColor.xcloom_colorNamed(_:in:compatibleWith:))
        )
        swizzleInstanceMethod(
            Bundle.self,
            #selector(Bundle.localizedString(forKey:value:table:)),
            #selector(Bundle.xcloom_localizedString(forKey:value:table:))
        )
    }

    private func swizzleClassMethod(_ cls: AnyClass, _ orig: Selector, _ repl: Selector) {
        guard let m1 = class_getClassMethod(cls, orig),
              let m2 = class_getClassMethod(cls, repl)
        else {
            lock.lock()
            loadErrors.append("missing class method \(orig) on \(cls)")
            lock.unlock()
            return
        }
        method_exchangeImplementations(m1, m2)
    }

    private func swizzleInstanceMethod(_ cls: AnyClass, _ orig: Selector, _ repl: Selector) {
        guard let m1 = class_getInstanceMethod(cls, orig),
              let m2 = class_getInstanceMethod(cls, repl)
        else {
            lock.lock()
            loadErrors.append("missing instance method \(orig) on \(cls)")
            lock.unlock()
            return
        }
        method_exchangeImplementations(m1, m2)
    }

    func loadPatch(dirURL: URL) {
        let manifestURL = dirURL.appendingPathComponent("manifest.json")
        guard let data = try? Data(contentsOf: manifestURL),
              let manifest = try? JSONDecoder().decode(WireManifest.self, from: data)
        else {
            lock.lock()
            loadErrors.append("failed decoding \(manifestURL.path)")
            lock.unlock()
            return
        }
        guard manifest.schema_version == 1 else {
            lock.lock()
            loadErrors.append("unsupported schema_version \(manifest.schema_version)")
            lock.unlock()
            return
        }

        lock.lock()
        let expectedUUID = expectedBaselineCodeUUID
        lock.unlock()
        if !expectedUUID.isEmpty && manifest.baseline_code_uuid != expectedUUID {
            lock.lock()
            loadErrors.append("baseline_code_uuid mismatch: \(manifest.baseline_code_uuid) != \(expectedUUID)")
            lock.unlock()
            return
        }

        var openedByDir: [String: Bundle] = [:]
        func openBundle(forArtifactRel rel: String) -> Bundle? {
            let comps = rel.split(separator: "/")
            let bundleDirURL: URL
            if comps.count >= 2 && comps[0] == "bundles" {
                bundleDirURL = dirURL.appendingPathComponent("bundles/\(comps[1])", isDirectory: true)
            } else {
                bundleDirURL = dirURL
            }
            let key = bundleDirURL.path
            if let existing = openedByDir[key] {
                return existing
            }
            guard let b = Bundle(url: bundleDirURL) else {
                return nil
            }
            openedByDir[key] = b
            return b
        }

        lock.lock()
        defer { lock.unlock() }

        for tomb in manifest.deleted {
            if tomb.kind == "localized_strings" {
                let table = tomb.table ?? "Localizable"
                let locLower = (tomb.locale ?? "").lowercased()
                if tomb.scope == "table" {
                    activeLocalizedTableBundles.removeValue(
                        forKey: LocalizedTableRoutingKey(
                            bundleID: tomb.source_bundle_id,
                            table: table,
                            localeLower: locLower
                        )
                    )
                } else {
                    activeLocalizedKeyBundles.removeValue(
                        forKey: LocalizedKeyRoutingKey(
                            bundleID: tomb.source_bundle_id,
                            table: table,
                            localeLower: locLower,
                            key: tomb.compiled_name
                        )
                    )
                }
            } else {
                let tag = assetKindTag(tomb.kind)
                activeAssetBundles.removeValue(
                    forKey: AssetRoutingKey(
                        bundleID: tomb.source_bundle_id,
                        name: tomb.compiled_name,
                        kindTag: tag
                    )
                )
            }
        }

        for entry in manifest.updated {
            guard let patchBundle = openBundle(forArtifactRel: entry.artifact_rel_path) else {
                loadErrors.append("Bundle(url:) returned nil for \(entry.artifact_rel_path)")
                continue
            }
            knownPatchBundlePtrs.insert(ObjectIdentifier(patchBundle))
            if entry.kind == "localized_strings" {
                let table = entry.table ?? "Localizable"
                let locLower = (entry.locale ?? "").lowercased()
                if entry.scope == "table" {
                    activeLocalizedTableBundles[LocalizedTableRoutingKey(
                        bundleID: entry.source_bundle_id,
                        table: table,
                        localeLower: locLower
                    )] = patchBundle
                } else {
                    activeLocalizedKeyBundles[LocalizedKeyRoutingKey(
                        bundleID: entry.source_bundle_id,
                        table: table,
                        localeLower: locLower,
                        key: entry.compiled_name
                    )] = patchBundle
                }
            } else {
                let tag = assetKindTag(entry.kind)
                activeAssetBundles[AssetRoutingKey(
                    bundleID: entry.source_bundle_id,
                    name: entry.compiled_name,
                    kindTag: tag
                )] = patchBundle
            }
        }
    }

    private func assetKindTag(_ kind: String) -> Int32 {
        switch kind {
        case "image_asset": return 1
        case "color_asset": return 2
        default: return 0
        }
    }

    private func localeCandidates(_ locale: String) -> [String] {
        var out: [String] = []
        var cur = locale.lowercased()
        while !cur.isEmpty {
            out.append(cur)
            if let dash = cur.lastIndex(of: "-") {
                cur = String(cur[..<dash])
            } else {
                break
            }
        }
        return out
    }

    func isPatchBundle(_ bundle: Bundle?) -> Bool {
        guard let b = bundle else { return false }
        lock.lock()
        let hit = knownPatchBundlePtrs.contains(ObjectIdentifier(b))
        lock.unlock()
        return hit
    }

    func resolveAsset(bundleID: String, name: String, kindTag: Int32) -> Bundle? {
        lock.lock()
        let hit = activeAssetBundles[AssetRoutingKey(bundleID: bundleID, name: name, kindTag: kindTag)]
        lock.unlock()
        return hit
    }

    func resolveLocalized(bundleID: String, table: String, locale: String, key: String) -> Bundle? {
        let candidates = localeCandidates(locale)
        lock.lock()
        defer { lock.unlock() }
        for cand in candidates {
            if let b = activeLocalizedKeyBundles[LocalizedKeyRoutingKey(
                bundleID: bundleID,
                table: table,
                localeLower: cand,
                key: key
            )] {
                return b
            }
            if let b = activeLocalizedTableBundles[LocalizedTableRoutingKey(
                bundleID: bundleID,
                table: table,
                localeLower: cand
            )] {
                return b
            }
        }
        return nil
    }
}

@_cdecl("xcloom_resource_router_resolve_bundle")
public func xcloom_resource_router_resolve_bundle(
    _ sourceBundleID: UnsafePointer<CChar>,
    _ compiledName: UnsafePointer<CChar>,
    _ kindTag: Int32
) -> UnsafeMutableRawPointer? {
    let bid = String(cString: sourceBundleID)
    let name = String(cString: compiledName)
    guard let bundle = XCLoomRefereeRouter.shared.resolveAsset(bundleID: bid, name: name, kindTag: kindTag) else {
        return nil
    }
    return Unmanaged.passRetained(bundle).toOpaque()
}

@_cdecl("xcloom_resource_router_resolve_localized_bundle")
public func xcloom_resource_router_resolve_localized_bundle(
    _ sourceBundleID: UnsafePointer<CChar>,
    _ table: UnsafePointer<CChar>,
    _ locale: UnsafePointer<CChar>,
    _ key: UnsafePointer<CChar>
) -> UnsafeMutableRawPointer? {
    let bid = String(cString: sourceBundleID)
    let tbl = String(cString: table)
    let loc = String(cString: locale)
    let k = String(cString: key)
    guard let bundle = XCLoomRefereeRouter.shared.resolveLocalized(
        bundleID: bid,
        table: tbl,
        locale: loc,
        key: k
    ) else {
        return nil
    }
    return Unmanaged.passRetained(bundle).toOpaque()
}

extension UIImage {
    @objc class func xcloom_imageNamed(
        _ name: String,
        in bundle: Bundle?,
        compatibleWith traitCollection: UITraitCollection?
    ) -> UIImage? {
        let router = XCLoomRefereeRouter.shared
        if router.isSwizzlingActive(), !router.isPatchBundle(bundle) {
            let effectiveBid: String? = bundle == nil ? Bundle.main.bundleIdentifier : bundle?.bundleIdentifier
            if let bid = effectiveBid,
               let patchBundle = router.resolveAsset(bundleID: bid, name: name, kindTag: 1),
               let img = xcloom_imageNamed(name, in: patchBundle, compatibleWith: traitCollection)
            {
                return img
            }
        }
        return xcloom_imageNamed(name, in: bundle, compatibleWith: traitCollection)
    }

    @objc class func xcloom_imageNamed(
        _ name: String,
        in bundle: Bundle?,
        with configuration: UIImage.Configuration?
    ) -> UIImage? {
        let router = XCLoomRefereeRouter.shared
        if router.isSwizzlingActive(), !router.isPatchBundle(bundle) {
            let effectiveBid: String? = bundle == nil ? Bundle.main.bundleIdentifier : bundle?.bundleIdentifier
            if let bid = effectiveBid,
               let patchBundle = router.resolveAsset(bundleID: bid, name: name, kindTag: 1),
               let img = xcloom_imageNamed(name, in: patchBundle, with: configuration)
            {
                return img
            }
        }
        return xcloom_imageNamed(name, in: bundle, with: configuration)
    }
}

extension UIColor {
    @objc class func xcloom_colorNamed(
        _ name: String,
        in bundle: Bundle?,
        compatibleWith traitCollection: UITraitCollection?
    ) -> UIColor? {
        let router = XCLoomRefereeRouter.shared
        if router.isSwizzlingActive(), !router.isPatchBundle(bundle) {
            let effectiveBid: String? = bundle == nil ? Bundle.main.bundleIdentifier : bundle?.bundleIdentifier
            if let bid = effectiveBid,
               let patchBundle = router.resolveAsset(bundleID: bid, name: name, kindTag: 2),
               let col = xcloom_colorNamed(name, in: patchBundle, compatibleWith: traitCollection)
            {
                return col
            }
        }
        return xcloom_colorNamed(name, in: bundle, compatibleWith: traitCollection)
    }
}

extension Bundle {
    @objc func xcloom_localizedString(
        forKey key: String,
        value: String?,
        table tableName: String?
    ) -> String {
        let router = XCLoomRefereeRouter.shared
        if router.isSwizzlingActive(), !router.isPatchBundle(self), let bid = self.bundleIdentifier {
            let effectiveTable = (tableName?.isEmpty == false ? tableName! : "Localizable")
            let preferredLocale = self.preferredLocalizations.first ?? Locale.preferredLanguages.first ?? "en"
            if let patchBundle = router.resolveLocalized(
                bundleID: bid,
                table: effectiveTable,
                locale: preferredLocale,
                key: key
            ) {
                let matched = Bundle.preferredLocalizations(
                    from: patchBundle.localizations,
                    forPreferences: [preferredLocale]
                )
                if let chosen = matched.first,
                   (chosen.caseInsensitiveCompare(preferredLocale) == .orderedSame
                    || preferredLocale.lowercased().hasPrefix(chosen.lowercased() + "-")
                    || chosen.lowercased().hasPrefix(preferredLocale.lowercased() + "-")),
                   let lprojPath = patchBundle.path(forResource: chosen, ofType: "lproj"),
                   let lprojBundle = Bundle(path: lprojPath)
                {
                    let sentinel = "__XCLOOM_MISSING_KEY_SENTINEL__"
                    let patched = lprojBundle.xcloom_localizedString(forKey: key, value: sentinel, table: tableName)
                    if patched != sentinel {
                        return patched
                    }
                }
            }
        }
        return xcloom_localizedString(forKey: key, value: value, table: tableName)
    }
}
"#;

const REFEREE_APP_MAIN_SWIFT: &str = r##"import Darwin
import Foundation
import Observation
import RefereeKit
import SwiftUI
import UIKit
import UnshimmedControlKit

@MainActor
@Observable
final class RefereeViewModel {
    var viewTick: UInt64 = 0
}

struct RefereeRootView: View {
    let model: RefereeViewModel

    var body: some View {
        VStack(spacing: 0) {
            Image(.heroIcon)
                .interpolation(.none)
                .resizable()
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            Color(.brandBg)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .id(model.viewTick)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .ignoresSafeArea()
    }
}

private struct PhaseOutput: Encodable {
    let phase_id: String
    let generation: UInt64
    let swizzling_active: Bool
    let g1_swiftui_image_symbol: String
    let g1_swiftui_color_symbol: String
    let g1_swiftui_nested_symbol: String
    let g1_uikit_image_resource: String
    let g1_uikit_color_resource: String
    let g1_ext_color_static_var: String
    let g1_ext_uikit_image_static_var: String
    let g1_ext_uikit_color_static_var: String
    let g1_unpatched_image_symbol: String
    let g2_image_literal: String
    let g2_image_literal_bundle: String
    let g2_image_dynamic: String
    let g2_image_dynamic_nil_bundle: String
    let g2_image_unidentified_bundle: String
    let g2_color_literal: String
    let g2_color_dynamic: String
    let g2_color_literal_bundle: String
    let g2_uikit_image_named: String
    let g2_uikit_image_named_bundle: String
    let g2_uikit_color_named: String
    let g2_uikit_color_named_bundle: String
    let g2_onscreen_hero_pixel: String
    let g2_onscreen_brand_pixel: String
    let g3_host_shared_literal: String
    let g3_host_shared_symbol: String
    let g3_spm_shared_literal: String
    let g3_spm_shared_symbol: String
    let g3_spm_badge_literal: String
    let g3_spm_badge_symbol: String
    let g3_spm_tint_literal: String
    let g3_spm_tint_symbol: String
    let g3_spm_nil_bundle_host_hero: String
    let g3_spm_module_bundle_hero: String
    let g3_fragile_default_arg_hero: String
    let g3_fragile_inlinable_brand: String
    let g4_ns_welcome: String
    let g4_ns_removable_tip: String
    let g4_ns_plural_1: String
    let g4_ns_plural_3: String
    let g4_ns_main_shared: String
    let g4_ns_other_shared: String
    let g4_ns_zh_only_note: String
    let g4_swift_localized_welcome: String
    let g4_swift_localized_empty_table: String
    let g4_swift_localized_welcome_fr_locale: String
    let g4_swift_localized_tip: String
    let g4_swift_localized_plural_1: String
    let g4_swift_localized_plural_3: String
    let g4_swift_localized_main_shared: String
    let g4_swift_localized_other_shared: String
    let g4_swift_localized_zh_only_note: String
    let g4_fragile_default_arg_welcome: String
    let g4_raw_localized_resource_welcome: String
    let ctrl_unshimmed_nil_bundle_hero: String
    let ctrl_unshimmed_welcome: String
    let ctrl_unshimmed_welcome_fr_locale: String
    let ctrl_unshimmed_other_shared: String
}

private struct ReportOutput: Encodable {
    let preferred_languages: [String]
    let spm_bundle_id: String
    let unidentified_bundle_has_nil_id: Bool
    let router_load_errors: [String]
    let phases: [PhaseOutput]
}

@MainActor
private func sampleCGImageHex(_ cg: CGImage, x: Int? = nil, y: Int? = nil) -> String {
    let w = cg.width
    let h = cg.height
    guard w > 0, h > 0 else { return "ERR_EMPTY" }
    let px = min(max(x ?? (w / 2), 0), w - 1)
    let py = min(max(y ?? (h / 2), 0), h - 1)
    var buf = [UInt8](repeating: 0, count: w * h * 4)
    guard let cs = CGColorSpace(name: CGColorSpace.sRGB),
          let ctx = CGContext(
            data: &buf,
            width: w,
            height: h,
            bitsPerComponent: 8,
            bytesPerRow: w * 4,
            space: cs,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
          )
    else {
        return "ERR_CTX"
    }
    ctx.draw(cg, in: CGRect(x: 0, y: 0, width: w, height: h))
    let off = (py * w + px) * 4
    return String(format: "#%02X%02X%02X", buf[off], buf[off + 1], buf[off + 2])
}

@MainActor
private func sampleSwiftUIImage(_ image: Image) -> String {
    let view = image.interpolation(.none).resizable().frame(width: 16, height: 16)
    let renderer = ImageRenderer(content: view)
    renderer.scale = 1.0
    guard let cg = renderer.cgImage else { return "ERR_NIL_IMAGE" }
    return sampleCGImageHex(cg)
}

@MainActor
private func sampleSwiftUIColor(_ color: Color) -> String {
    let view = Rectangle().fill(color).frame(width: 16, height: 16)
    let renderer = ImageRenderer(content: view)
    renderer.scale = 1.0
    guard let cg = renderer.cgImage else { return "ERR_NIL_COLOR" }
    return sampleCGImageHex(cg)
}

@MainActor
private func sampleUIImage(_ img: UIImage?) -> String {
    guard let img = img else { return "ERR_NIL_UIIMAGE" }
    let fmt = UIGraphicsImageRendererFormat()
    fmt.scale = 1.0
    let rendered = UIGraphicsImageRenderer(size: CGSize(width: 16, height: 16), format: fmt).image { _ in
        img.draw(in: CGRect(x: 0, y: 0, width: 16, height: 16))
    }
    guard let cg = rendered.cgImage else { return "ERR_NIL_CG" }
    return sampleCGImageHex(cg)
}

@MainActor
private func sampleUIColor(_ col: UIColor?) -> String {
    guard let col = col else { return "ERR_NIL_UICOLOR" }
    let fmt = UIGraphicsImageRendererFormat()
    fmt.scale = 1.0
    let rendered = UIGraphicsImageRenderer(size: CGSize(width: 16, height: 16), format: fmt).image { ctx in
        col.setFill()
        ctx.fill(CGRect(x: 0, y: 0, width: 16, height: 16))
    }
    guard let cg = rendered.cgImage else { return "ERR_NIL_CG" }
    return sampleCGImageHex(cg)
}

@MainActor
private func sampleOnscreenHostView(_ view: UIView) -> (String, String) {
    view.setNeedsLayout()
    view.layoutIfNeeded()
    let bounds = view.bounds
    guard bounds.width >= 4, bounds.height >= 4 else { return ("ERR_BOUNDS", "ERR_BOUNDS") }
    let fmt = UIGraphicsImageRendererFormat()
    fmt.scale = 1.0
    let snap = UIGraphicsImageRenderer(bounds: bounds, format: fmt).image { _ in
        view.drawHierarchy(in: bounds, afterScreenUpdates: true)
    }
    guard let cg = snap.cgImage else { return ("ERR_SNAP", "ERR_SNAP") }
    let cx = Int(bounds.width * 0.5)
    let yTop = Int(bounds.height * 0.25)
    let yBot = Int(bounds.height * 0.75)
    return (sampleCGImageHex(cg, x: cx, y: yTop), sampleCGImageHex(cg, x: cx, y: yBot))
}

@MainActor
private func capturePhase(
    phaseID: String,
    generation: UInt64,
    swizzlingActive: Bool,
    hostView: UIView,
    noIdBundle: Bundle?
) -> PhaseOutput {
    let dynamicHero = ["Hero", "Icon"].joined()
    let dynamicBrand = ["Brand", "Bg"].joined()
    let (onscreenHero, onscreenBrand) = sampleOnscreenHostView(hostView)

    let nsPluralFmt = NSLocalizedString("items_count", bundle: .main, comment: "")
    let nsPlural1 = String.localizedStringWithFormat(nsPluralFmt, Int64(1))
    let nsPlural3 = String.localizedStringWithFormat(nsPluralFmt, Int64(3))

    let swiftLocWelcome = String(localized: "welcome_title", bundle: .main)
    let swiftLocEmptyTable = String(localized: "welcome_title", table: "", bundle: .main)
    let swiftLocWelcomeFrLocale = String(
        localized: "welcome_title",
        bundle: .main,
        locale: Locale(identifier: "fr_FR")
    )
    let swiftLocTip = String(localized: "removable_tip", bundle: .main)
    let swiftLocPluralFmt = String(localized: "items_count", bundle: .main)
    let swiftLocMainShared = String(localized: "shared_title", bundle: .main)
    let swiftLocOtherShared = String(localized: "shared_title", table: "Other", bundle: .main)
    let swiftLocZhOnly = String(localized: "zh_only_note", bundle: .main)
    let rawLocalizedResWelcome = String(localized: LocalizedStringResource("welcome_title", bundle: .main))
    let fragileCard = PublicFragileCard()

    return PhaseOutput(
        phase_id: phaseID,
        generation: generation,
        swizzling_active: swizzlingActive,
        g1_swiftui_image_symbol: sampleSwiftUIImage(Image(.heroIcon)),
        g1_swiftui_color_symbol: sampleSwiftUIColor(Color(.brandBg)),
        g1_swiftui_nested_symbol: sampleSwiftUIImage(Image(.Nested.subIcon)),
        g1_uikit_image_resource: sampleUIImage(UIImage(resource: .heroIcon)),
        g1_uikit_color_resource: sampleUIColor(UIColor(resource: .brandBg)),
        g1_ext_color_static_var: sampleSwiftUIColor(Color.brandBg),
        g1_ext_uikit_image_static_var: sampleUIImage(UIImage.heroIcon),
        g1_ext_uikit_color_static_var: sampleUIColor(UIColor.brandBg),
        g1_unpatched_image_symbol: sampleSwiftUIImage(Image(.unpatchedIcon)),
        g2_image_literal: sampleSwiftUIImage(Image("HeroIcon")),
        g2_image_literal_bundle: sampleSwiftUIImage(Image("HeroIcon", bundle: .main)),
        g2_image_dynamic: sampleSwiftUIImage(Image(dynamicHero)),
        g2_image_dynamic_nil_bundle: sampleSwiftUIImage(Image(dynamicHero, bundle: nil)),
        g2_image_unidentified_bundle: noIdBundle.map { sampleSwiftUIImage(Image("HeroIcon", bundle: $0)) } ?? "ERR_NO_BUNDLE",
        g2_color_literal: sampleSwiftUIColor(Color("BrandBg")),
        g2_color_dynamic: sampleSwiftUIColor(Color(dynamicBrand)),
        g2_color_literal_bundle: sampleSwiftUIColor(Color("BrandBg", bundle: .main)),
        g2_uikit_image_named: sampleUIImage(UIImage(named: "HeroIcon")),
        g2_uikit_image_named_bundle: sampleUIImage(UIImage(named: "HeroIcon", in: .main, compatibleWith: nil)),
        g2_uikit_color_named: sampleUIColor(UIColor(named: "BrandBg")),
        g2_uikit_color_named_bundle: sampleUIColor(UIColor(named: "BrandBg", in: .main, compatibleWith: nil)),
        g2_onscreen_hero_pixel: onscreenHero,
        g2_onscreen_brand_pixel: onscreenBrand,
        g3_host_shared_literal: sampleSwiftUIImage(Image("SharedBadge")),
        g3_host_shared_symbol: sampleSwiftUIImage(Image(.sharedBadge)),
        g3_spm_shared_literal: sampleSwiftUIImage(RefereeKitViews.spmSharedBadgeViaStringLiteral()),
        g3_spm_shared_symbol: sampleSwiftUIImage(RefereeKitViews.spmSharedBadgeViaGeneratedSymbol()),
        g3_spm_badge_literal: sampleSwiftUIImage(RefereeKitViews.spmBadgeViaStringLiteral()),
        g3_spm_badge_symbol: sampleSwiftUIImage(RefereeKitViews.spmBadgeViaGeneratedSymbol()),
        g3_spm_tint_literal: sampleSwiftUIColor(RefereeKitViews.spmTintViaStringLiteral()),
        g3_spm_tint_symbol: sampleSwiftUIColor(RefereeKitViews.spmTintViaGeneratedSymbol()),
        g3_spm_nil_bundle_host_hero: sampleSwiftUIImage(RefereeKitViews.hostHeroViaNilBundle()),
        g3_spm_module_bundle_hero: sampleSwiftUIImage(RefereeKitViews.spmHeroViaModuleBundle()),
        g3_fragile_default_arg_hero: sampleSwiftUIImage(fragileCard.icon),
        g3_fragile_inlinable_brand: sampleSwiftUIColor(PublicFragileCard.inlinableBrandBg()),
        g4_ns_welcome: NSLocalizedString("welcome_title", bundle: .main, comment: ""),
        g4_ns_removable_tip: NSLocalizedString("removable_tip", bundle: .main, comment: ""),
        g4_ns_plural_1: nsPlural1,
        g4_ns_plural_3: nsPlural3,
        g4_ns_main_shared: NSLocalizedString("shared_title", bundle: .main, comment: ""),
        g4_ns_other_shared: NSLocalizedString("shared_title", tableName: "Other", bundle: .main, comment: ""),
        g4_ns_zh_only_note: NSLocalizedString("zh_only_note", bundle: .main, comment: ""),
        g4_swift_localized_welcome: swiftLocWelcome,
        g4_swift_localized_empty_table: swiftLocEmptyTable,
        g4_swift_localized_welcome_fr_locale: swiftLocWelcomeFrLocale,
        g4_swift_localized_tip: swiftLocTip,
        g4_swift_localized_plural_1: String.localizedStringWithFormat(swiftLocPluralFmt, Int64(1)),
        g4_swift_localized_plural_3: String.localizedStringWithFormat(swiftLocPluralFmt, Int64(3)),
        g4_swift_localized_main_shared: swiftLocMainShared,
        g4_swift_localized_other_shared: swiftLocOtherShared,
        g4_swift_localized_zh_only_note: swiftLocZhOnly,
        g4_fragile_default_arg_welcome: fragileCard.title,
        g4_raw_localized_resource_welcome: rawLocalizedResWelcome,
        ctrl_unshimmed_nil_bundle_hero: sampleSwiftUIImage(UnshimmedControl.hostHeroViaNilBundle()),
        ctrl_unshimmed_welcome: UnshimmedControl.welcomeViaDefault(),
        ctrl_unshimmed_welcome_fr_locale: UnshimmedControl.welcomeViaFrLocale(),
        ctrl_unshimmed_other_shared: UnshimmedControl.otherTableShared()
    )
}

@main
final class RefereeAppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    private let model = RefereeViewModel()
    private var phases: [PhaseOutput] = []

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        XCLoomRefereeRouter.shared.configureExpectedBaselineUUID("__BASELINE_CODE_UUID__")
        XCLoomRefereeRouter.shared.installSwizzlesOnce()
        XCLoomRefereeRouter.shared.setSwizzlingActive(false)

        let noIdURL = Bundle.main.bundleURL.appendingPathComponent("NoId.bundle", isDirectory: true)
        let noIdBundle = Bundle(url: noIdURL)
        let noIdHasNilIdentifier = (noIdBundle != nil && noIdBundle?.bundleIdentifier == nil)

        let win = UIWindow(frame: CGRect(x: 0, y: 0, width: 320, height: 320))
        let host = UIHostingController(rootView: RefereeRootView(model: model))
        host.view.frame = CGRect(x: 0, y: 0, width: 64, height: 128)
        win.rootViewController = host
        win.makeKeyAndVisible()
        self.window = win

        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support", isDirectory: true)
        let patchRoot = appSupport.appendingPathComponent("XCLoomResourcePatch", isDirectory: true)
        let gen1Dir = patchRoot.appendingPathComponent("gen-1", isDirectory: true)
        let gen2Dir = patchRoot.appendingPathComponent("gen-2", isDirectory: true)

        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            // Phase 0: Gen 0 Baseline (swizzling OFF)
            self.phases.append(capturePhase(
                phaseID: "gen0_baseline",
                generation: 0,
                swizzlingActive: false,
                hostView: host.view,
                noIdBundle: noIdBundle
            ))

            // Phase 1A: Gen 1 loaded, ObjC swizzling DISABLED (non-vacuous C-ABI proof!)
            XCLoomRefereeRouter.shared.setSwizzlingActive(false)
            XCLoomRefereeRouter.shared.loadPatch(dirURL: gen1Dir)
            self.model.viewTick = 1
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.phases.append(capturePhase(
                    phaseID: "gen1_cabi_only",
                    generation: 1,
                    swizzlingActive: false,
                    hostView: host.view,
                    noIdBundle: noIdBundle
                ))

                // Phase 1B: Gen 1 full (ObjC swizzling ENABLED)
                XCLoomRefereeRouter.shared.setSwizzlingActive(true)
                self.model.viewTick = 2
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.phases.append(capturePhase(
                        phaseID: "gen1_full",
                        generation: 1,
                        swizzlingActive: true,
                        hostView: host.view,
                        noIdBundle: noIdBundle
                    ))

                    // Phase 2: Gen 2 full (SPM assets + tombstone revert + zh-Hans-only patch)
                    XCLoomRefereeRouter.shared.loadPatch(dirURL: gen2Dir)
                    self.model.viewTick = 3
                    DispatchQueue.main.async { [weak self] in
                        guard let self else { return }
                        self.phases.append(capturePhase(
                            phaseID: "gen2_full",
                            generation: 2,
                            swizzlingActive: true,
                            hostView: host.view,
                            noIdBundle: noIdBundle
                        ))

                        let report = ReportOutput(
                            preferred_languages: Locale.preferredLanguages,
                            spm_bundle_id: RefereeKitViews.spmBundleIdentifier(),
                            unidentified_bundle_has_nil_id: noIdHasNilIdentifier,
                            router_load_errors: XCLoomRefereeRouter.shared.loadErrors,
                            phases: self.phases
                        )
                        let enc = JSONEncoder()
                        if let data = try? enc.encode(report),
                           let jsonStr = String(data: data, encoding: .utf8)
                        {
                            if let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first {
                                try? data.write(to: docs.appendingPathComponent("referee_report.json"), options: .atomic)
                            }
                            print("REFEREE_REPORT_JSON=\(jsonStr)")
                            fflush(stdout)
                        }
                        Darwin.exit(0)
                    }
                }
            }
        }
        return true
    }
}
"##;

fn parse_referee_report(stdout: &str, data_container: &Path) -> RefereeReport {
    for line in stdout.lines() {
        if let Some(pos) = line.find("REFEREE_REPORT_JSON=") {
            let raw = line[pos + "REFEREE_REPORT_JSON=".len()..].trim();
            return serde_json::from_str(raw)
                .unwrap_or_else(|e| panic!("failed decoding REFEREE_REPORT_JSON ({e}): {raw}"));
        }
    }
    let fallback = data_container.join("Documents/referee_report.json");
    if fallback.is_file() {
        let raw = fs::read_to_string(&fallback).expect("read Documents/referee_report.json");
        return serde_json::from_str(&raw).unwrap_or_else(|e| {
            panic!("failed decoding Documents/referee_report.json ({e}): {raw}")
        });
    }
    panic!("REFEREE_REPORT_JSON missing from stdout and Documents/referee_report.json:\n{stdout}");
}

fn build_referee_app_and_patches(td: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let tc = probe_macos_direct_toolchain(ApplePlatform::IosSimulator, None)
        .expect("probe iOS Simulator toolchain");
    let arch = host_simulator_arch().expect("host simulator arch");
    let target_triple = format!("{arch}-apple-ios17.0-simulator");
    let cache_dir = td.join("cas");
    fs::create_dir_all(&cache_dir).expect("mkdir cas");

    // 1. Baseline Host, SPM, and unidentified (`NoId.bundle`) `.xcassets` catalogs.
    let host_cat = td.join("src/HostAssets.xcassets");
    write_catalog_root_json(&host_cat, false);
    write_imageset(
        &host_cat.join("HeroIcon.imageset"),
        "hero",
        [255, 0, 0, 255],
    ); // Red
    write_colorset(
        &host_cat.join("BrandBg.colorset"),
        "1.000",
        "0.000",
        "0.000",
    ); // Red
    write_imageset(
        &host_cat.join("SharedBadge.imageset"),
        "shared",
        [255, 0, 0, 255],
    ); // Red
    write_imageset(
        &host_cat.join("UnpatchedIcon.imageset"),
        "unp",
        [0, 255, 255, 255],
    ); // Cyan
    write_catalog_root_json(&host_cat.join("Nested"), true);
    write_imageset(
        &host_cat.join("Nested/SubIcon.imageset"),
        "sub",
        [255, 0, 0, 255],
    ); // Red

    let spm_cat = td.join("src/SpmAssets.xcassets");
    write_catalog_root_json(&spm_cat, false);
    write_imageset(
        &spm_cat.join("SpmBadge.imageset"),
        "badge",
        [0, 0, 255, 255],
    ); // Blue
    write_colorset(&spm_cat.join("SpmTint.colorset"), "0.502", "0.000", "0.502"); // Purple #800080
    write_imageset(
        &spm_cat.join("SharedBadge.imageset"),
        "shared",
        [0, 0, 255, 255],
    ); // Blue (colliding name!)
    write_imageset(
        &spm_cat.join("HeroIcon.imageset"),
        "spm_hero",
        [255, 0, 255, 255],
    ); // Magenta #FF00FF — proves `Image("HeroIcon")` (`bundle == nil`) inside SPM uses Bundle.main!

    let no_id_cat = td.join("src/NoIdAssets.xcassets");
    write_catalog_root_json(&no_id_cat, false);
    write_imageset(
        &no_id_cat.join("HeroIcon.imageset"),
        "noid_hero",
        [128, 128, 128, 255],
    ); // Gray #808080

    // 2. Compile baseline catalogs with real `actool` + generate `GeneratedAssetSymbols.swift`.
    let app_dir = td.join("ResourceRefereeApp.app");
    let spm_res_bundle = app_dir.join("RefereeKit_RefereeKit.bundle");
    let no_id_bundle = app_dir.join("NoId.bundle");
    fs::create_dir_all(&spm_res_bundle).expect("mkdir app & spm bundle");
    fs::create_dir_all(&no_id_bundle).expect("mkdir NoId.bundle");

    let raw_host_symbols = td.join("gen/HostGeneratedAssetSymbols.raw.swift");
    let raw_spm_symbols = td.join("gen/SpmGeneratedAssetSymbols.raw.swift");
    fs::create_dir_all(raw_host_symbols.parent().unwrap()).expect("mkdir gen");

    run_checked(
        &tc.actool_bin,
        &[
            "--compile".into(),
            app_dir.display().to_string(),
            "--platform".into(),
            "iphonesimulator".into(),
            "--minimum-deployment-target".into(),
            "17.0".into(),
            "--target-device".into(),
            "iphone".into(),
            "--development-region".into(),
            "en".into(),
            "--errors".into(),
            "--output-format".into(),
            "human-readable-text".into(),
            host_cat.display().to_string(),
        ],
        "actool host baseline Assets.car",
    );
    let sym_tmp = td.join("gen/.sym-out");
    fs::create_dir_all(&sym_tmp).expect("mkdir sym tmp");
    run_checked(
        &tc.actool_bin,
        &[
            "--compile".into(),
            sym_tmp.display().to_string(),
            "--bundle-identifier".into(),
            HOST_BUNDLE_ID.into(),
            "--platform".into(),
            "iphonesimulator".into(),
            "--minimum-deployment-target".into(),
            "17.0".into(),
            "--target-device".into(),
            "iphone".into(),
            "--generate-swift-asset-symbols".into(),
            raw_host_symbols.display().to_string(),
            "--generate-swift-asset-symbol-extensions".into(),
            "YES".into(),
            "--development-region".into(),
            "en".into(),
            "--errors".into(),
            "--output-format".into(),
            "human-readable-text".into(),
            host_cat.display().to_string(),
        ],
        "actool host GeneratedAssetSymbols.swift",
    );

    run_checked(
        &tc.actool_bin,
        &[
            "--compile".into(),
            spm_res_bundle.display().to_string(),
            "--platform".into(),
            "iphonesimulator".into(),
            "--minimum-deployment-target".into(),
            "17.0".into(),
            "--target-device".into(),
            "iphone".into(),
            "--development-region".into(),
            "en".into(),
            "--errors".into(),
            "--output-format".into(),
            "human-readable-text".into(),
            spm_cat.display().to_string(),
        ],
        "actool SPM baseline Assets.car",
    );
    run_checked(
        &tc.actool_bin,
        &[
            "--compile".into(),
            sym_tmp.display().to_string(),
            "--bundle-identifier".into(),
            SPM_BUNDLE_ID.into(),
            "--platform".into(),
            "iphonesimulator".into(),
            "--minimum-deployment-target".into(),
            "17.0".into(),
            "--target-device".into(),
            "iphone".into(),
            "--generate-swift-asset-symbols".into(),
            raw_spm_symbols.display().to_string(),
            "--generate-swift-asset-symbol-extensions".into(),
            "NO".into(),
            "--development-region".into(),
            "en".into(),
            "--errors".into(),
            "--output-format".into(),
            "human-readable-text".into(),
            spm_cat.display().to_string(),
        ],
        "actool SPM GeneratedAssetSymbols.swift",
    );

    run_checked(
        &tc.actool_bin,
        &[
            "--compile".into(),
            no_id_bundle.display().to_string(),
            "--platform".into(),
            "iphonesimulator".into(),
            "--minimum-deployment-target".into(),
            "17.0".into(),
            "--target-device".into(),
            "iphone".into(),
            "--development-region".into(),
            "en".into(),
            "--errors".into(),
            "--output-format".into(),
            "human-readable-text".into(),
            no_id_cat.display().to_string(),
        ],
        "actool NoId.bundle Assets.car",
    );

    // 3. Run production `GeneratedAssetSymbols.swift` post-processor OUTSIDE actool CAS.
    let routed_host_symbols = materialize_routed_generated_asset_symbols(
        &raw_host_symbols,
        &cache_dir,
        HOST_BUNDLE_ID,
        false,
    )
    .expect("postprocess host GeneratedAssetSymbols.swift");
    let routed_spm_symbols = materialize_routed_generated_asset_symbols(
        &raw_spm_symbols,
        &cache_dir,
        SPM_BUNDLE_ID,
        true,
    )
    .expect("postprocess SPM GeneratedAssetSymbols.swift");

    // 4. Write SPM & Host Swift sources and generate module-level shims (with CST conflict & @inlinable guards).
    let spm_src_dir = td.join("src/RefereeKit");
    fs::create_dir_all(&spm_src_dir).expect("mkdir spm src");
    let spm_kit_swift = spm_src_dir.join("RefereeKit.swift");
    let spm_bundle_accessor = spm_src_dir.join("resource_bundle_accessor.swift");
    fs::write(&spm_kit_swift, REFEREE_KIT_SWIFT).expect("write RefereeKit.swift");
    fs::write(
        &spm_bundle_accessor,
        render_swift6_sendable_bundle_module_accessor("RefereeKit_RefereeKit"),
    )
    .expect("write Bundle.module accessor");

    let spm_shim = match prepare_module_resource_routing_shim(
        &[spm_kit_swift.clone(), spm_bundle_accessor.clone()],
        &cache_dir,
        &ResourceHotRoutingConfig {
            enabled: true,
            platform: ApplePlatform::IosSimulator,
            min_os: "17.0".to_string(),
            emit_shim_without_swiftui_import: false,
        },
    )
    .expect("prepare SPM shim")
    {
        ResourceShimOutcome::Emitted { swift_path, .. } => swift_path,
        other => panic!("expected SPM shim Emitted, got {other:?}"),
    };

    let host_src_dir = td.join("src/HostApp");
    fs::create_dir_all(&host_src_dir).expect("mkdir host src");
    let host_router_swift = host_src_dir.join("ResourceRefereeRouter.swift");
    let host_main_swift = host_src_dir.join("RefereeAppMain.swift");
    fs::write(&host_router_swift, REFEREE_ROUTER_SWIFT).expect("write router swift");
    fs::write(
        &host_main_swift,
        REFEREE_APP_MAIN_SWIFT.replace("__BASELINE_CODE_UUID__", GOLDEN_BASELINE_CODE_UUID),
    )
    .expect("write main swift");

    let host_shim = match prepare_module_resource_routing_shim(
        &[host_router_swift.clone(), host_main_swift.clone()],
        &cache_dir,
        &ResourceHotRoutingConfig {
            enabled: true,
            platform: ApplePlatform::IosSimulator,
            min_os: "17.0".to_string(),
            emit_shim_without_swiftui_import: false,
        },
    )
    .expect("prepare Host shim")
    {
        ResourceShimOutcome::Emitted { swift_path, .. } => swift_path,
        other => panic!("expected Host shim Emitted, got {other:?}"),
    };

    // 5a. Compile local SPM module `RefereeKit` under Swift 6.
    let build_dir = td.join("build");
    fs::create_dir_all(&build_dir).expect("mkdir build");
    let spm_lib = build_dir.join("libRefereeKit.a");
    let spm_mod = build_dir.join("RefereeKit.swiftmodule");
    run_checked(
        &tc.swiftc_bin,
        &[
            "-sdk".into(),
            tc.sdk_path.display().to_string(),
            "-target".into(),
            target_triple.clone(),
            "-swift-version".into(),
            "6".into(),
            "-DSWIFT_PACKAGE".into(),
            "-module-name".into(),
            "RefereeKit".into(),
            "-parse-as-library".into(),
            "-emit-library".into(),
            "-static".into(),
            "-emit-module".into(),
            "-emit-module-path".into(),
            spm_mod.display().to_string(),
            "-o".into(),
            spm_lib.display().to_string(),
            spm_bundle_accessor.display().to_string(),
            routed_spm_symbols.display().to_string(),
            spm_shim.display().to_string(),
            spm_kit_swift.display().to_string(),
        ],
        "swiftc RefereeKit (Swift 6 SPM module)",
    );

    // 5b. Compile third control module `UnshimmedControlKit` WITHOUT `XCLoomResourceRoutingShim.swift`
    //     so baseline parity is measured directly against stock Apple SwiftUI / Foundation.
    let ctrl_src_dir = td.join("src/UnshimmedControlKit");
    fs::create_dir_all(&ctrl_src_dir).expect("mkdir ctrl src");
    let ctrl_swift = ctrl_src_dir.join("UnshimmedControl.swift");
    fs::write(&ctrl_swift, UNSHIMMED_CONTROL_KIT_SWIFT).expect("write UnshimmedControl.swift");
    let ctrl_lib = build_dir.join("libUnshimmedControlKit.a");
    let ctrl_mod = build_dir.join("UnshimmedControlKit.swiftmodule");
    run_checked(
        &tc.swiftc_bin,
        &[
            "-sdk".into(),
            tc.sdk_path.display().to_string(),
            "-target".into(),
            target_triple.clone(),
            "-swift-version".into(),
            "6".into(),
            "-module-name".into(),
            "UnshimmedControlKit".into(),
            "-parse-as-library".into(),
            "-emit-library".into(),
            "-static".into(),
            "-emit-module".into(),
            "-emit-module-path".into(),
            ctrl_mod.display().to_string(),
            "-o".into(),
            ctrl_lib.display().to_string(),
            ctrl_swift.display().to_string(),
        ],
        "swiftc UnshimmedControlKit (no-shim Apple baseline control)",
    );

    // 6. Compile Host App executable linking `libRefereeKit.a` and `libUnshimmedControlKit.a` under Swift 6.
    let app_exec = app_dir.join("ResourceRefereeApp");
    run_checked(
        &tc.swiftc_bin,
        &[
            "-sdk".into(),
            tc.sdk_path.display().to_string(),
            "-target".into(),
            target_triple,
            "-swift-version".into(),
            "6".into(),
            "-module-name".into(),
            "ResourceRefereeApp".into(),
            "-parse-as-library".into(),
            "-I".into(),
            build_dir.display().to_string(),
            "-L".into(),
            build_dir.display().to_string(),
            "-lRefereeKit".into(),
            "-lUnshimmedControlKit".into(),
            "-framework".into(),
            "UIKit".into(),
            "-framework".into(),
            "SwiftUI".into(),
            "-o".into(),
            app_exec.display().to_string(),
            routed_host_symbols.display().to_string(),
            host_shim.display().to_string(),
            host_router_swift.display().to_string(),
            host_main_swift.display().to_string(),
        ],
        "swiftc ResourceRefereeApp (Swift 6 Host App)",
    );

    // 7. Write baseline `.lproj` tables and Info.plists for Host App, SPM bundle, and NoId.bundle.
    write_lproj_tables(
        &app_dir,
        &LprojTableSpec {
            en_welcome: "Baseline Welcome",
            en_tip: Some("Baseline Tip"),
            en_main_shared: Some("Baseline Main Shared"),
            en_other_shared: Some("Baseline Other Shared"),
            en_zh_only_note: Some("English Baseline Note"),
            en_one: "%lld baseline item",
            en_other: "%lld baseline items",
            zh_welcome: "基线欢迎",
            zh_tip: Some("基线提示"),
            zh_main_shared: Some("基线主表标题"),
            zh_other_shared: Some("基线其他表标题"),
            zh_zh_only_note: Some("中文基线备注"),
            zh_other: "%lld 个基线项目",
            fr_welcome: Some("Bienvenue FR"),
        },
    );

    let spm_info = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{SPM_BUNDLE_ID}</string>
<key>CFBundleName</key><string>RefereeKit_RefereeKit</string>
<key>CFBundlePackageType</key><string>BNDL</string>
<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
<key>CFBundleDevelopmentRegion</key><string>en</string>
</dict></plist>
"#
    );
    fs::write(spm_res_bundle.join("Info.plist"), spm_info).expect("write SPM Info.plist");

    // Deliberately omit `CFBundleIdentifier` so `Bundle(url:)?.bundleIdentifier == nil`.
    let no_id_info = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>NoId</string>
<key>CFBundlePackageType</key><string>BNDL</string>
<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
<key>CFBundleDevelopmentRegion</key><string>en</string>
</dict></plist>
"#;
    fs::write(no_id_bundle.join("Info.plist"), no_id_info).expect("write NoId Info.plist");

    let host_info = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleDevelopmentRegion</key><string>en</string>
<key>CFBundleExecutable</key><string>ResourceRefereeApp</string>
<key>CFBundleIdentifier</key><string>{HOST_BUNDLE_ID}</string>
<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
<key>CFBundleName</key><string>ResourceRefereeApp</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSRequiresIPhoneOS</key><true/>
<key>MinimumOSVersion</key><string>17.0</string>
<key>CFBundleLocalizations</key><array><string>en</string><string>zh-Hans</string><string>fr</string></array>
</dict></plist>
"#
    );
    fs::write(app_dir.join("Info.plist"), host_info).expect("write Host Info.plist");

    run_checked(
        Path::new("/usr/bin/codesign"),
        &[
            "--force".into(),
            "--sign".into(),
            "-".into(),
            app_dir.display().to_string(),
        ],
        "codesign ad-hoc ResourceRefereeApp.app",
    );

    // 8. Build Gen 1 incremental patch (Host ONLY + `Other.strings` multi-table patch).
    let gen1_host_cat = td.join("patches_src/gen1/HostAssets.xcassets");
    write_catalog_root_json(&gen1_host_cat, false);
    write_imageset(
        &gen1_host_cat.join("HeroIcon.imageset"),
        "hero",
        [0, 255, 0, 255],
    );
    write_colorset(
        &gen1_host_cat.join("BrandBg.colorset"),
        "0.000",
        "1.000",
        "0.000",
    );
    write_imageset(
        &gen1_host_cat.join("SharedBadge.imageset"),
        "shared",
        [0, 255, 0, 255],
    );
    write_imageset(
        &gen1_host_cat.join("UnpatchedIcon.imageset"),
        "unp",
        [255, 0, 255, 255],
    ); // NOT in selected subset!
    write_catalog_root_json(&gen1_host_cat.join("Nested"), true);
    write_imageset(
        &gen1_host_cat.join("Nested/SubIcon.imageset"),
        "sub",
        [0, 255, 0, 255],
    );

    let gen1_lproj_src = td.join("patches_src/gen1/lproj");
    write_lproj_tables(
        &gen1_lproj_src,
        &LprojTableSpec {
            en_welcome: "Patched Welcome Gen1",
            en_tip: Some("Patched Tip Gen1"),
            en_main_shared: None,
            en_other_shared: Some("Patched Other Gen1"),
            en_zh_only_note: None,
            en_one: "%lld patched item",
            en_other: "%lld patched items",
            zh_welcome: "热更新欢迎 Gen1",
            zh_tip: Some("热更新提示 Gen1"),
            zh_main_shared: None,
            zh_other_shared: Some("热更新其他表 Gen1"),
            zh_zh_only_note: None,
            zh_other: "%lld 个热更新项目",
            fr_welcome: None,
        },
    );

    let gen1_out = td.join("staged_patches/gen-1");
    let dev_families = vec!["iphone".to_string()];
    let gen1_req = ResourcePatchBuildRequest {
        generation: 1,
        baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID.to_string(),
        primary_bundle_id: HOST_BUNDLE_ID.to_string(),
        development_region: "en".to_string(),
        asset_changes: vec![
            ResourcePatchAssetChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                catalog_root: gen1_host_cat.clone(),
                asset_set_dir: gen1_host_cat.join("HeroIcon.imageset"),
            },
            ResourcePatchAssetChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                catalog_root: gen1_host_cat.clone(),
                asset_set_dir: gen1_host_cat.join("BrandBg.colorset"),
            },
            ResourcePatchAssetChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                catalog_root: gen1_host_cat.clone(),
                asset_set_dir: gen1_host_cat.join("SharedBadge.imageset"),
            },
            ResourcePatchAssetChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                catalog_root: gen1_host_cat.clone(),
                asset_set_dir: gen1_host_cat.join("Nested/SubIcon.imageset"),
            },
        ],
        lproj_changes: vec![
            ResourcePatchLprojChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                file_path: gen1_lproj_src.join("en.lproj/Localizable.strings"),
                updated_keys: vec!["welcome_title".into(), "removable_tip".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                file_path: gen1_lproj_src.join("en.lproj/Localizable.stringsdict"),
                updated_keys: vec!["items_count".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                locale: "en".to_string(),
                table: "Other".to_string(),
                file_path: gen1_lproj_src.join("en.lproj/Other.strings"),
                updated_keys: vec!["shared_title".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                locale: "zh-Hans".to_string(),
                table: "Localizable".to_string(),
                file_path: gen1_lproj_src.join("zh-Hans.lproj/Localizable.strings"),
                updated_keys: vec!["welcome_title".into(), "removable_tip".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                locale: "zh-Hans".to_string(),
                table: "Localizable".to_string(),
                file_path: gen1_lproj_src.join("zh-Hans.lproj/Localizable.stringsdict"),
                updated_keys: vec!["items_count".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                locale: "zh-Hans".to_string(),
                table: "Other".to_string(),
                file_path: gen1_lproj_src.join("zh-Hans.lproj/Other.strings"),
                updated_keys: vec!["shared_title".into()],
            },
        ],
        xcstrings_changes: Vec::new(),
        deleted: Vec::new(),
    };
    build_incremental_resource_patch_for_direct_target(&DirectIncrementalResourcePatchOptions {
        toolchain: &tc,
        cache_dir: &cache_dir,
        source_root: td,
        min_os: "17.0",
        device_families: &dev_families,
        dev_lang: "en",
        request: &gen1_req,
        out_dir: &gen1_out,
    })
    .expect("build Gen 1 incremental patch via Direct resources.rs pipeline");
    let _ = read_and_verify_resource_patch_dir(&gen1_out).expect("verify Gen 1 patch manifest");

    // 9. Build Gen 2 incremental patch:
    //    - SPM Bundle.module assets patched (SharedBadge -> Orange, SpmBadge -> Yellow, SpmTint -> Cyan)
    //    - Host welcome_title & items_count updated to Gen2
    //    - `removable_tip` tombstoned (must revert to Baseline!)
    //    - Single-locale patch: `zh_only_note` patched ONLY in `zh-Hans.lproj` (must NOT leak into `en`!)
    let gen2_spm_cat = td.join("patches_src/gen2/SpmAssets.xcassets");
    write_catalog_root_json(&gen2_spm_cat, false);
    write_imageset(
        &gen2_spm_cat.join("SharedBadge.imageset"),
        "shared",
        [255, 128, 0, 255],
    );
    write_imageset(
        &gen2_spm_cat.join("SpmBadge.imageset"),
        "badge",
        [255, 255, 0, 255],
    );
    write_colorset(
        &gen2_spm_cat.join("SpmTint.colorset"),
        "0.000",
        "1.000",
        "1.000",
    );

    let gen2_lproj_src = td.join("patches_src/gen2/lproj");
    write_lproj_tables(
        &gen2_lproj_src,
        &LprojTableSpec {
            en_welcome: "Patched Welcome Gen2",
            en_tip: None,
            en_main_shared: None,
            en_other_shared: None,
            en_zh_only_note: None,
            en_one: "%lld gen2 item",
            en_other: "%lld gen2 items",
            zh_welcome: "热更新欢迎 Gen2",
            zh_tip: None,
            zh_main_shared: None,
            zh_other_shared: None,
            zh_zh_only_note: Some("中文热更新备注 Gen2"),
            zh_other: "%lld 个二期项目",
            fr_welcome: None,
        },
    );

    let gen2_out = td.join("staged_patches/gen-2");
    let gen2_req = ResourcePatchBuildRequest {
        generation: 2,
        baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID.to_string(),
        primary_bundle_id: HOST_BUNDLE_ID.to_string(),
        development_region: "en".to_string(),
        asset_changes: vec![
            ResourcePatchAssetChange {
                source_bundle_id: SPM_BUNDLE_ID.to_string(),
                catalog_root: gen2_spm_cat.clone(),
                asset_set_dir: gen2_spm_cat.join("SharedBadge.imageset"),
            },
            ResourcePatchAssetChange {
                source_bundle_id: SPM_BUNDLE_ID.to_string(),
                catalog_root: gen2_spm_cat.clone(),
                asset_set_dir: gen2_spm_cat.join("SpmBadge.imageset"),
            },
            ResourcePatchAssetChange {
                source_bundle_id: SPM_BUNDLE_ID.to_string(),
                catalog_root: gen2_spm_cat.clone(),
                asset_set_dir: gen2_spm_cat.join("SpmTint.colorset"),
            },
        ],
        lproj_changes: vec![
            ResourcePatchLprojChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                file_path: gen2_lproj_src.join("en.lproj/Localizable.strings"),
                updated_keys: vec!["welcome_title".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                file_path: gen2_lproj_src.join("en.lproj/Localizable.stringsdict"),
                updated_keys: vec!["items_count".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                locale: "zh-Hans".to_string(),
                table: "Localizable".to_string(),
                file_path: gen2_lproj_src.join("zh-Hans.lproj/Localizable.strings"),
                updated_keys: vec!["welcome_title".into(), "zh_only_note".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                locale: "zh-Hans".to_string(),
                table: "Localizable".to_string(),
                file_path: gen2_lproj_src.join("zh-Hans.lproj/Localizable.stringsdict"),
                updated_keys: vec!["items_count".into()],
            },
        ],
        xcstrings_changes: Vec::new(),
        deleted: vec![
            ResourceTombstone {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                compiled_name: "removable_tip".to_string(),
                kind: ResourceEntryKind::LocalizedStrings {
                    locale: "en".to_string(),
                    table: "Localizable".to_string(),
                    format: LocalizedTableFormat::Strings,
                    scope: LocalizedPatchScope::Key,
                },
            },
            ResourceTombstone {
                source_bundle_id: HOST_BUNDLE_ID.to_string(),
                compiled_name: "removable_tip".to_string(),
                kind: ResourceEntryKind::LocalizedStrings {
                    locale: "zh-Hans".to_string(),
                    table: "Localizable".to_string(),
                    format: LocalizedTableFormat::Strings,
                    scope: LocalizedPatchScope::Key,
                },
            },
        ],
    };
    build_incremental_resource_patch_for_direct_target(&DirectIncrementalResourcePatchOptions {
        toolchain: &tc,
        cache_dir: &cache_dir,
        source_root: td,
        min_os: "17.0",
        device_families: &dev_families,
        dev_lang: "en",
        request: &gen2_req,
        out_dir: &gen2_out,
    })
    .expect("build Gen 2 incremental patch via Direct resources.rs pipeline");
    let _ = read_and_verify_resource_patch_dir(&gen2_out).expect("verify Gen 2 patch manifest");

    (app_dir, gen1_out, gen2_out)
}

fn launch_referee_for_language(udid: &str, data_container: &Path, lang: &str) -> RefereeReport {
    let report_file = data_container.join("Documents/referee_report.json");
    if report_file.is_file() {
        fs::remove_file(&report_file).expect("clear stale referee_report.json");
    }
    let stdout = run_checked(
        Path::new("/usr/bin/xcrun"),
        &[
            "simctl".into(),
            "launch".into(),
            "--console-pty".into(),
            "--terminate-running-process".into(),
            udid.to_string(),
            HOST_BUNDLE_ID.into(),
            "-AppleLanguages".into(),
            format!("({lang})"),
        ],
        &format!("simctl launch referee ({lang})"),
    );
    parse_referee_report(&stdout, data_container)
}

/// Fast T1 compiler-truth oracle (zero simulator boot): verifies generated
/// `GeneratedAssetSymbols.swift` + `XCLoomResourceRoutingShim.swift` typecheck cleanly under
/// Swift 6, Swift 6 `-default-isolation MainActor`, and Swift 5 `-strict-concurrency=complete`,
/// for both SwiftUI and Foundation-only targets, and confirms watchOS / iOS 15 / `@inlinable`
/// targets are cleanly skipped.
#[test]
fn generated_symbols_and_shim_typecheck_across_swift_modes() {
    let td = TempDir::new().expect("tempdir");
    let tc = probe_macos_direct_toolchain(ApplePlatform::IosSimulator, None)
        .expect("probe iOS Simulator toolchain");
    let arch = host_simulator_arch().expect("host simulator arch");
    let target_triple = format!("{arch}-apple-ios17.0-simulator");
    let cache_dir = td.path().join("cas");
    fs::create_dir_all(&cache_dir).expect("mkdir cas");

    let cat = td.path().join("Assets.xcassets");
    write_catalog_root_json(&cat, false);
    write_imageset(&cat.join("HeroIcon.imageset"), "hero", [255, 0, 0, 255]);
    write_colorset(&cat.join("BrandBg.colorset"), "1.000", "0.000", "0.000");

    let sym_out = td.path().join("sym_out");
    fs::create_dir_all(&sym_out).expect("mkdir sym_out");
    let raw_sym = td.path().join("GeneratedAssetSymbols.raw.swift");
    run_checked(
        &tc.actool_bin,
        &[
            "--compile".into(),
            sym_out.display().to_string(),
            "--bundle-identifier".into(),
            HOST_BUNDLE_ID.into(),
            "--platform".into(),
            "iphonesimulator".into(),
            "--minimum-deployment-target".into(),
            "17.0".into(),
            "--target-device".into(),
            "iphone".into(),
            "--generate-swift-asset-symbols".into(),
            raw_sym.display().to_string(),
            "--generate-swift-asset-symbol-extensions".into(),
            "YES".into(),
            "--development-region".into(),
            "en".into(),
            cat.display().to_string(),
        ],
        "actool typecheck matrix GeneratedAssetSymbols.swift",
    );

    let routed_sym =
        materialize_routed_generated_asset_symbols(&raw_sym, &cache_dir, HOST_BUNDLE_ID, false)
            .expect("materialize routed symbols");
    let swiftui_shim = td.path().join("XCLoomResourceRoutingShim.swiftui.swift");
    fs::write(&swiftui_shim, render_module_resource_routing_shim(true))
        .expect("write swiftui shim");
    let foundation_shim = td.path().join("XCLoomResourceRoutingShim.foundation.swift");
    fs::write(&foundation_shim, render_module_resource_routing_shim(false))
        .expect("write foundation shim");

    let swiftui_caller = td.path().join("SwiftUICaller.swift");
    fs::write(
        &swiftui_caller,
        r#"import Foundation
public import SwiftUI
import UIKit

public struct TypecheckSurface: View {
    public init() {}
    public var body: some View {
        let dyn = "HeroIcon"
        VStack {
            Image(.heroIcon)
            Image("HeroIcon")
            Image("HeroIcon", bundle: .main)
            Image(dyn)
            Image(dyn, bundle: nil)
            Color(.brandBg)
            Color("BrandBg")
            Color(dyn)
            Color("BrandBg", bundle: .main)
            Text(String(localized: "welcome_title"))
            Text(String(localized: "welcome_title", table: "Other", bundle: .main, locale: Locale(identifier: "fr_FR")))
        }
    }
}
"#,
    )
    .expect("write SwiftUICaller.swift");

    let internal_imports_caller = td.path().join("InternalImportsCaller.swift");
    fs::write(
        &internal_imports_caller,
        r#"internal import Foundation
internal import SwiftUI

// Simulate Xcode STRING_CATALOG_GENERATE_SYMBOLS emitting `static var key` when a project
// has a localized string named "key" (observed on Dimillian/IceCubesApp).
extension Foundation.LocalizedStringResource {
    static var key: Foundation.LocalizedStringResource { .init("key") }
}

struct InternalSurface: View {
    var body: some View {
        VStack {
            Image(.heroIcon)
            Image("HeroIcon")
            Color(.brandBg)
            Color("BrandBg")
            Text(String(localized: "welcome_title"))
        }
    }
}
"#,
    )
    .expect("write InternalImportsCaller.swift");

    let foundation_caller = td.path().join("FoundationCaller.swift");
    fs::write(
        &foundation_caller,
        r#"import Foundation

public func lookupText() -> String {
    String(localized: "welcome_title", table: "Other", bundle: .main, locale: .current)
}
"#,
    )
    .expect("write FoundationCaller.swift");

    let modes: &[(&str, &[&str])] = &[
        ("swift-5", &["-swift-version", "5", "-warnings-as-errors"]),
        (
            "swift-5-strict",
            &[
                "-swift-version",
                "5",
                "-strict-concurrency=complete",
                "-warnings-as-errors",
            ],
        ),
        ("swift-6", &["-swift-version", "6", "-warnings-as-errors"]),
        (
            "swift-6-mainactor",
            &[
                "-swift-version",
                "6",
                "-default-isolation",
                "MainActor",
                "-warnings-as-errors",
            ],
        ),
        (
            "swift-6-library-evolution",
            &[
                "-swift-version",
                "6",
                "-enable-library-evolution",
                "-warnings-as-errors",
            ],
        ),
        (
            "swift-6-member-import-visibility",
            &[
                "-swift-version",
                "6",
                "-enable-upcoming-feature",
                "MemberImportVisibility",
                "-warnings-as-errors",
            ],
        ),
        (
            "swift-6-internal-imports",
            &[
                "-swift-version",
                "6",
                "-enable-upcoming-feature",
                "InternalImportsByDefault",
                "-warnings-as-errors",
            ],
        ),
        (
            "swift-6-strict-memory-safety",
            &[
                "-swift-version",
                "6",
                "-strict-memory-safety",
                "-warnings-as-errors",
            ],
        ),
        (
            "swift-6-all-combined",
            &[
                "-swift-version",
                "6",
                "-default-isolation",
                "MainActor",
                "-enable-library-evolution",
                "-enable-upcoming-feature",
                "MemberImportVisibility",
                "-enable-upcoming-feature",
                "InternalImportsByDefault",
                "-strict-memory-safety",
                "-warnings-as-errors",
            ],
        ),
    ];

    for (label, mode_flags) in modes {
        let mut args = vec![
            "-typecheck".to_string(),
            "-parse-as-library".to_string(),
            "-sdk".to_string(),
            tc.sdk_path.display().to_string(),
            "-target".to_string(),
            target_triple.clone(),
        ];
        args.extend(mode_flags.iter().map(|s| s.to_string()));
        args.push(routed_sym.display().to_string());
        args.push(swiftui_shim.display().to_string());
        args.push(swiftui_caller.display().to_string());
        args.push(internal_imports_caller.display().to_string());
        run_checked(
            &tc.swiftc_bin,
            &args,
            &format!("swiftc -typecheck SwiftUI+Symbols ({label})"),
        );

        let mut f_args = vec![
            "-typecheck".to_string(),
            "-parse-as-library".to_string(),
            "-sdk".to_string(),
            tc.sdk_path.display().to_string(),
            "-target".to_string(),
            target_triple.clone(),
        ];
        f_args.extend(mode_flags.iter().map(|s| s.to_string()));
        f_args.push(foundation_shim.display().to_string());
        f_args.push(foundation_caller.display().to_string());
        run_checked(
            &tc.swiftc_bin,
            &f_args,
            &format!("swiftc -typecheck Foundation-only shim ({label})"),
        );
    }

    // Verify clean skips for watchOS and iOS 15 modules.
    let watch_skip = prepare_module_resource_routing_shim(
        std::slice::from_ref(&swiftui_caller),
        &cache_dir,
        &ResourceHotRoutingConfig {
            enabled: true,
            platform: ApplePlatform::WatchOs,
            min_os: "11.0".into(),
            emit_shim_without_swiftui_import: false,
        },
    )
    .expect("watchOS skip");
    assert!(matches!(
        watch_skip,
        ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::UnsupportedPlatformOrMinOs {
                platform: ApplePlatform::WatchOs,
                ..
            }
        }
    ));

    let ios15_skip = prepare_module_resource_routing_shim(
        &[swiftui_caller],
        &cache_dir,
        &ResourceHotRoutingConfig {
            enabled: true,
            platform: ApplePlatform::IosSimulator,
            min_os: "15.0".into(),
            emit_shim_without_swiftui_import: false,
        },
    )
    .expect("iOS 15 skip");
    assert!(matches!(
        ios15_skip,
        ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::UnsupportedPlatformOrMinOs { .. }
        }
    ));

    // Comprehensive fragile-context + `-enable-library-evolution` + `-emit-module-interface` +
    // cross-module `-O` link proof for `@usableFromInline nonisolated internal init(...)`:
    // verifies all fragile contexts compile cleanly WITH the shim across Swift 6 / MainActor /
    // Swift 5 strict modes AND link cleanly from an external module without overload leakage.
    let fragile_kit_src = td.path().join("FragileKit.swift");
    fs::write(
        &fragile_kit_src,
        r#"import Foundation
public import SwiftUI

public struct PublicCard {
    public init(
        icon: Image = Image("DefaultIcon"),
        bg: Color = Color("BrandBg"),
        title: String = String(localized: "card_title")
    ) {
        _ = (icon, bg, title)
    }

    @inlinable
    public var computed: Image {
        get { Image("GetterHero") }
    }

    public var accessorInlinable: Color {
        @inlinable get { Color("AccessorBg") }
        @inlinable set { _ = Color("SetterBg"); _ = newValue }
    }

    public var modifiable: String {
        @inlinable get { String(localized: "mod_get") }
        @inlinable _modify {
            var tmp = String(localized: "mod_key")
            yield &tmp
        }
    }

    @inlinable
    public subscript(label: String = String(localized: "sub_key")) -> Image {
        .init("DotInitHero")
    }

    @inlinable
    public func interp() -> String {
        "Hello \(String(localized: "interp_key"))"
    }

    @inline(always)
    public func inlineAlways() -> Image { Image("InlineAlways") }

    @_transparent
    public func trans() -> Color { Color("TransBg") }

    @_alwaysEmitIntoClient
    public func emitClient() -> Image { Image("EmitHero") }

    @backDeployed(before: iOS 18.0)
    public func backDep() -> String { String(localized: "back_dep") }
}

@frozen
public struct FrozenCard {
    public var icon: Image = Image("FrozenHero")
    public var title: String = String(localized: "frozen_title")
    public init() {}
}

public enum FragileEnum {
    case item(icon: Image = Image("EnumHero"), title: String = String(localized: "enum_title"))
}

@_fixed_layout
public final class FragileClass {
    public init() {}
    @inlinable
    deinit {
        _ = String(localized: "deinit_key")
    }
}
"#,
    )
    .expect("write FragileKit.swift");

    let fragile_shim = match prepare_module_resource_routing_shim(
        std::slice::from_ref(&fragile_kit_src),
        &cache_dir,
        &ResourceHotRoutingConfig {
            enabled: true,
            platform: ApplePlatform::IosSimulator,
            min_os: "17.0".into(),
            emit_shim_without_swiftui_import: false,
        },
    )
    .expect("prepare FragileKit shim")
    {
        ResourceShimOutcome::Emitted { swift_path, .. } => swift_path,
        other => panic!("expected FragileKit shim Emitted via @usableFromInline, got {other:?}"),
    };

    for (label, mode_flags) in modes {
        let mut args = vec![
            "-typecheck".to_string(),
            "-parse-as-library".to_string(),
            "-sdk".to_string(),
            tc.sdk_path.display().to_string(),
            "-target".to_string(),
            target_triple.clone(),
        ];
        args.extend(mode_flags.iter().map(|s| s.to_string()));
        args.push(fragile_shim.display().to_string());
        args.push(fragile_kit_src.display().to_string());
        run_checked(
            &tc.swiftc_bin,
            &args,
            &format!("swiftc -typecheck FragileKit+@usableFromInline shim ({label})"),
        );
    }

    let evo_dir = td.path().join("lib_evo");
    fs::create_dir_all(&evo_dir).expect("mkdir lib_evo");
    let evo_lib = evo_dir.join("libFragileKit.a");
    let evo_mod = evo_dir.join("FragileKit.swiftmodule");
    let evo_iface = evo_dir.join("FragileKit.swiftinterface");
    run_checked(
        &tc.swiftc_bin,
        &[
            "-parse-as-library".into(),
            "-swift-version".into(),
            "6".into(),
            "-enable-library-evolution".into(),
            "-enable-upcoming-feature".into(),
            "InternalImportsByDefault".into(),
            "-strict-memory-safety".into(),
            "-warnings-as-errors".into(),
            "-verify-emitted-module-interface".into(),
            "-sdk".into(),
            tc.sdk_path.display().to_string(),
            "-target".into(),
            target_triple.clone(),
            "-module-name".into(),
            "FragileKit".into(),
            "-emit-library".into(),
            "-static".into(),
            "-emit-module".into(),
            "-emit-module-path".into(),
            evo_mod.display().to_string(),
            "-emit-module-interface-path".into(),
            evo_iface.display().to_string(),
            "-o".into(),
            evo_lib.display().to_string(),
            fragile_shim.display().to_string(),
            fragile_kit_src.display().to_string(),
        ],
        "swiftc FragileKit (-enable-library-evolution -emit-module-interface)",
    );

    let evo_app_src = td.path().join("EvoApp.swift");
    fs::write(
        &evo_app_src,
        r#"import Foundation
import SwiftUI
import FragileKit

@main
struct EvoAppMain {
    static func main() {
        var c = PublicCard()
        _ = c.computed
        _ = c.accessorInlinable
        c.accessorInlinable = Color("Other")
        _ = c.modifiable
        _ = c[]
        _ = c.interp()
        _ = c.inlineAlways()
        _ = c.trans()
        _ = c.emitClient()
        _ = c.backDep()
        _ = FrozenCard()
        _ = FragileEnum.item()
        _ = FragileClass()
        _ = Image("AppHero")
        _ = Color("AppBg")
        _ = String(localized: "app_title")
    }
}
"#,
    )
    .expect("write EvoApp.swift");

    // Link EvoApp WITHOUT shim, WITH -O + its own shim, AND purely via `.swiftinterface`!
    run_checked(
        &tc.swiftc_bin,
        &[
            "-parse-as-library".into(),
            "-swift-version".into(),
            "6".into(),
            "-sdk".into(),
            tc.sdk_path.display().to_string(),
            "-target".into(),
            target_triple.clone(),
            "-I".into(),
            evo_dir.display().to_string(),
            "-L".into(),
            evo_dir.display().to_string(),
            "-lFragileKit".into(),
            "-framework".into(),
            "SwiftUI".into(),
            "-o".into(),
            evo_dir.join("EvoAppNoShim").display().to_string(),
            evo_app_src.display().to_string(),
        ],
        "swiftc link EvoApp (no shim) importing FragileKit",
    );
    run_checked(
        &tc.swiftc_bin,
        &[
            "-O".into(),
            "-parse-as-library".into(),
            "-swift-version".into(),
            "6".into(),
            "-sdk".into(),
            tc.sdk_path.display().to_string(),
            "-target".into(),
            target_triple.clone(),
            "-I".into(),
            evo_dir.display().to_string(),
            "-L".into(),
            evo_dir.display().to_string(),
            "-lFragileKit".into(),
            "-framework".into(),
            "SwiftUI".into(),
            "-o".into(),
            evo_dir.join("EvoAppWithShim").display().to_string(),
            swiftui_shim.display().to_string(),
            evo_app_src.display().to_string(),
        ],
        "swiftc -O link EvoApp (with own shim) importing FragileKit",
    );
    fs::remove_file(&evo_mod).expect("remove .swiftmodule to force .swiftinterface consumption");
    run_checked(
        &tc.swiftc_bin,
        &[
            "-O".into(),
            "-parse-as-library".into(),
            "-swift-version".into(),
            "6".into(),
            "-sdk".into(),
            tc.sdk_path.display().to_string(),
            "-target".into(),
            target_triple,
            "-I".into(),
            evo_dir.display().to_string(),
            "-L".into(),
            evo_dir.display().to_string(),
            "-lFragileKit".into(),
            "-framework".into(),
            "SwiftUI".into(),
            "-o".into(),
            evo_dir.join("EvoAppViaInterface").display().to_string(),
            swiftui_shim.display().to_string(),
            evo_app_src.display().to_string(),
        ],
        "swiftc -O link EvoApp via FragileKit.swiftinterface",
    );
}

#[test]
fn ios_simulator_four_group_resource_hot_routing_referee() {
    let td = TempDir::new().expect("tempdir");
    let (app_dir, gen1_out, gen2_out) = build_referee_app_and_patches(td.path());

    // Acquire a clean Shutdown iOS Simulator via SimLeaseGuard (honors XCLOOM_SIM_UDID, routes
    // through `sim-boot`, refuses already-booted sims, and shuts down immediately on Drop).
    let sim_guard = SimLeaseGuard::acquire_from_env()
        .unwrap_or_else(|e| panic!("SimLeaseGuard failed to boot Shutdown simulator: {e:#}"));
    let udid = sim_guard.udid().to_string();
    let _cleanup = SimAppCleanupGuard {
        udid: udid.clone(),
        bundle_id: HOST_BUNDLE_ID.to_string(),
    };

    run_checked(
        Path::new("/usr/bin/xcrun"),
        &[
            "simctl".into(),
            "install".into(),
            udid.clone(),
            app_dir.display().to_string(),
        ],
        "simctl install ResourceRefereeApp.app",
    );

    let data_container = get_simulator_app_data_container(&udid, HOST_BUNDLE_ID)
        .expect("resolve app data container");
    let patch_dest = data_container.join("Library/Application Support/XCLoomResourcePatch");
    copy_dir_recursive(&gen1_out, &patch_dest.join("gen-1"));
    copy_dir_recursive(&gen2_out, &patch_dest.join("gen-2"));

    let report_en = launch_referee_for_language(&udid, &data_container, "en");
    let report_zh = launch_referee_for_language(&udid, &data_container, "zh-Hans");

    assert!(
        report_en.router_load_errors.is_empty(),
        "router errors (en): {:?}",
        report_en.router_load_errors
    );
    assert!(
        report_zh.router_load_errors.is_empty(),
        "router errors (zh-Hans): {:?}",
        report_zh.router_load_errors
    );
    assert_eq!(report_en.spm_bundle_id, SPM_BUNDLE_ID);
    assert!(
        report_en.unidentified_bundle_has_nil_id,
        "NoId.bundle must load with bundleIdentifier == nil"
    );
    assert_eq!(report_en.phases.len(), 4);
    assert_eq!(report_zh.phases.len(), 4);

    let [p0, p1a, p1b, p2] = [
        &report_en.phases[0],
        &report_en.phases[1],
        &report_en.phases[2],
        &report_en.phases[3],
    ];
    let [z0, z1a, z1b, z2] = [
        &report_zh.phases[0],
        &report_zh.phases[1],
        &report_zh.phases[2],
        &report_zh.phases[3],
    ];
    assert_eq!(
        (
            p0.phase_id.as_str(),
            p1a.phase_id.as_str(),
            p1b.phase_id.as_str(),
            p2.phase_id.as_str()
        ),
        ("gen0_baseline", "gen1_cabi_only", "gen1_full", "gen2_full")
    );
    assert_eq!(
        (
            p0.generation,
            p0.swizzling_active,
            p1a.generation,
            p1a.swizzling_active,
            p1b.generation,
            p1b.swizzling_active,
            p2.generation,
            p2.swizzling_active
        ),
        (0, false, 1, false, 1, true, 2, true)
    );

    eprintln!("=== EMPIRICAL 4-GROUP iOS SIMULATOR REFEREE SUMMARY (R2 NON-VACUOUS C-ABI) ===");
    eprintln!(
        "Preferred languages: en_run={:?} | zh_run={:?}",
        report_en.preferred_languages, report_zh.preferred_languages
    );
    eprintln!(
        "SPM Bundle.module ID: {} | NoId.bundle nil ID: {}",
        report_en.spm_bundle_id, report_en.unidentified_bundle_has_nil_id
    );
    eprintln!(
        "Group 1 (C-ABI ONLY in Gen1A, swizzle=OFF): Image(.heroIcon) {} -> {} -> {} | Color(.brandBg) {} -> {} -> {} | Image(.Nested.subIcon) {} -> {} | UIImage(resource:) {} -> {} | UIColor(resource:) {} -> {} | Unpatched {} -> {}",
        p0.g1_swiftui_image_symbol, p1a.g1_swiftui_image_symbol, p1b.g1_swiftui_image_symbol,
        p0.g1_swiftui_color_symbol, p1a.g1_swiftui_color_symbol, p1b.g1_swiftui_color_symbol,
        p0.g1_swiftui_nested_symbol, p1a.g1_swiftui_nested_symbol,
        p0.g1_uikit_image_resource, p1a.g1_uikit_image_resource,
        p0.g1_uikit_color_resource, p1a.g1_uikit_color_resource,
        p0.g1_unpatched_image_symbol, p1b.g1_unpatched_image_symbol,
    );
    eprintln!(
        "Group 2 (Shim C-ABI Gen1A vs UIKit Swizzle Gen1B): Image(\"HeroIcon\") {} -> {} -> {} | Color(\"BrandBg\") {} -> {} -> {} | NoId.bundle {} -> {} -> {} | UIImage(named:) {} -> {} (swizzle=OFF) -> {} (swizzle=ON) | UIColor(named:) {} -> {} -> {} | Onscreen Hero {} -> {} | Onscreen Brand {} -> {}",
        p0.g2_image_literal, p1a.g2_image_literal, p1b.g2_image_literal,
        p0.g2_color_literal, p1a.g2_color_literal, p1b.g2_color_literal,
        p0.g2_image_unidentified_bundle, p1a.g2_image_unidentified_bundle, p1b.g2_image_unidentified_bundle,
        p0.g2_uikit_image_named, p1a.g2_uikit_image_named, p1b.g2_uikit_image_named,
        p0.g2_uikit_color_named, p1a.g2_uikit_color_named, p1b.g2_uikit_color_named,
        p0.g2_onscreen_hero_pixel, p1a.g2_onscreen_hero_pixel,
        p0.g2_onscreen_brand_pixel, p1a.g2_onscreen_brand_pixel,
    );
    eprintln!(
        "Group 3 (SPM Bundle.module + nil->Main): Host SharedBadge {} -> {} -> {} | SPM SharedBadge {} -> {} -> {} | SPM SpmBadge {} -> {} -> {} | SPM nil-bundle HeroIcon {} -> {} -> {} | SPM .module HeroIcon {} -> {} -> {}",
        p0.g3_host_shared_literal, p1a.g3_host_shared_literal, p2.g3_host_shared_literal,
        p0.g3_spm_shared_literal, p1b.g3_spm_shared_literal, p2.g3_spm_shared_literal,
        p0.g3_spm_badge_literal, p1b.g3_spm_badge_literal, p2.g3_spm_badge_literal,
        p0.g3_spm_nil_bundle_host_hero, p1a.g3_spm_nil_bundle_host_hero, p2.g3_spm_nil_bundle_host_hero,
        p0.g3_spm_module_bundle_hero, p1b.g3_spm_module_bundle_hero, p2.g3_spm_module_bundle_hero,
    );
    eprintln!(
        "Group 4 (en): NS welcome {:?} -> {:?}(OFF) -> {:?}(ON) -> {:?} | Shim welcome {:?} -> {:?}(OFF) -> {:?}(ON) -> {:?} | Shim fr_FR locale {:?} -> {:?} -> {:?} | Multi-table Main {:?}/{:?} vs Other {:?}/{:?} | Single-locale zh_only_note en={:?}->{:?} | raw LocalizedStringResource={:?}->{:?}",
        p0.g4_ns_welcome, p1a.g4_ns_welcome, p1b.g4_ns_welcome, p2.g4_ns_welcome,
        p0.g4_swift_localized_welcome, p1a.g4_swift_localized_welcome, p1b.g4_swift_localized_welcome, p2.g4_swift_localized_welcome,
        p0.g4_swift_localized_welcome_fr_locale, p1a.g4_swift_localized_welcome_fr_locale, p2.g4_swift_localized_welcome_fr_locale,
        p0.g4_swift_localized_main_shared, p1a.g4_swift_localized_main_shared,
        p0.g4_swift_localized_other_shared, p1a.g4_swift_localized_other_shared,
        p0.g4_swift_localized_zh_only_note, p2.g4_swift_localized_zh_only_note,
        p0.g4_raw_localized_resource_welcome, p2.g4_raw_localized_resource_welcome,
    );
    eprintln!(
        "Group 4 (zh-Hans): NS welcome {:?} -> {:?}(OFF) -> {:?}(ON) -> {:?} | Shim welcome {:?} -> {:?}(OFF) -> {:?}(ON) -> {:?} | Shim fr_FR locale {:?} -> {:?} -> {:?} | Multi-table Main {:?}/{:?} vs Other {:?}/{:?} | Single-locale zh_only_note zh={:?}->{:?} | raw LocalizedStringResource={:?}->{:?}",
        z0.g4_ns_welcome, z1a.g4_ns_welcome, z1b.g4_ns_welcome, z2.g4_ns_welcome,
        z0.g4_swift_localized_welcome, z1a.g4_swift_localized_welcome, z1b.g4_swift_localized_welcome, z2.g4_swift_localized_welcome,
        z0.g4_swift_localized_welcome_fr_locale, z1a.g4_swift_localized_welcome_fr_locale, z2.g4_swift_localized_welcome_fr_locale,
        z0.g4_swift_localized_main_shared, z1a.g4_swift_localized_main_shared,
        z0.g4_swift_localized_other_shared, z1a.g4_swift_localized_other_shared,
        z0.g4_swift_localized_zh_only_note, z2.g4_swift_localized_zh_only_note,
        z0.g4_raw_localized_resource_welcome, z2.g4_raw_localized_resource_welcome,
    );

    // --- Group 1 Assertions: Gen 0 Red -> Gen 1A Green (PURE C-ABI, swizzle=OFF!) -> Gen 1B Green ---
    for &(b, a, full) in &[
        (
            &p0.g1_swiftui_image_symbol,
            &p1a.g1_swiftui_image_symbol,
            &p1b.g1_swiftui_image_symbol,
        ),
        (
            &p0.g1_swiftui_color_symbol,
            &p1a.g1_swiftui_color_symbol,
            &p1b.g1_swiftui_color_symbol,
        ),
        (
            &p0.g1_swiftui_nested_symbol,
            &p1a.g1_swiftui_nested_symbol,
            &p1b.g1_swiftui_nested_symbol,
        ),
        (
            &p0.g1_uikit_image_resource,
            &p1a.g1_uikit_image_resource,
            &p1b.g1_uikit_image_resource,
        ),
        (
            &p0.g1_uikit_color_resource,
            &p1a.g1_uikit_color_resource,
            &p1b.g1_uikit_color_resource,
        ),
        (
            &p0.g1_ext_color_static_var,
            &p1a.g1_ext_color_static_var,
            &p1b.g1_ext_color_static_var,
        ),
        (
            &p0.g1_ext_uikit_image_static_var,
            &p1a.g1_ext_uikit_image_static_var,
            &p1b.g1_ext_uikit_image_static_var,
        ),
        (
            &p0.g1_ext_uikit_color_static_var,
            &p1a.g1_ext_uikit_color_static_var,
            &p1b.g1_ext_uikit_color_static_var,
        ),
    ] {
        assert_eq!(b, "#FF0000");
        assert_eq!(a, "#00FF00");
        assert_eq!(full, "#00FF00");
    }
    assert_eq!(p0.g1_unpatched_image_symbol, "#00FFFF");
    assert_eq!(p1a.g1_unpatched_image_symbol, "#00FFFF");
    assert_eq!(p1b.g1_unpatched_image_symbol, "#00FFFF");
    assert_eq!(p2.g1_unpatched_image_symbol, "#00FFFF");

    // --- Group 2 Assertions: Shim shifts in Gen 1A (swizzle=OFF); UIKit stays Baseline in Gen 1A, shifts in Gen 1B! ---
    for &(b, a, full) in &[
        (
            &p0.g2_image_literal,
            &p1a.g2_image_literal,
            &p1b.g2_image_literal,
        ),
        (
            &p0.g2_image_literal_bundle,
            &p1a.g2_image_literal_bundle,
            &p1b.g2_image_literal_bundle,
        ),
        (
            &p0.g2_image_dynamic,
            &p1a.g2_image_dynamic,
            &p1b.g2_image_dynamic,
        ),
        (
            &p0.g2_image_dynamic_nil_bundle,
            &p1a.g2_image_dynamic_nil_bundle,
            &p1b.g2_image_dynamic_nil_bundle,
        ),
        (
            &p0.g2_color_literal,
            &p1a.g2_color_literal,
            &p1b.g2_color_literal,
        ),
        (
            &p0.g2_color_dynamic,
            &p1a.g2_color_dynamic,
            &p1b.g2_color_dynamic,
        ),
        (
            &p0.g2_color_literal_bundle,
            &p1a.g2_color_literal_bundle,
            &p1b.g2_color_literal_bundle,
        ),
        (
            &p0.g2_onscreen_hero_pixel,
            &p1a.g2_onscreen_hero_pixel,
            &p1b.g2_onscreen_hero_pixel,
        ),
        (
            &p0.g2_onscreen_brand_pixel,
            &p1a.g2_onscreen_brand_pixel,
            &p1b.g2_onscreen_brand_pixel,
        ),
    ] {
        assert_eq!(b, "#FF0000");
        assert_eq!(a, "#00FF00");
        assert_eq!(full, "#00FF00");
    }
    // Non-vacuous proof that ObjC swizzling is OFF in Gen 1A and ON in Gen 1B:
    for &(b, a, full) in &[
        (
            &p0.g2_uikit_image_named,
            &p1a.g2_uikit_image_named,
            &p1b.g2_uikit_image_named,
        ),
        (
            &p0.g2_uikit_image_named_bundle,
            &p1a.g2_uikit_image_named_bundle,
            &p1b.g2_uikit_image_named_bundle,
        ),
        (
            &p0.g2_uikit_color_named,
            &p1a.g2_uikit_color_named,
            &p1b.g2_uikit_color_named,
        ),
        (
            &p0.g2_uikit_color_named_bundle,
            &p1a.g2_uikit_color_named_bundle,
            &p1b.g2_uikit_color_named_bundle,
        ),
    ] {
        assert_eq!(b, "#FF0000");
        assert_eq!(
            a, "#FF0000",
            "UIKit named must stay baseline when swizzling is OFF"
        );
        assert_eq!(full, "#00FF00");
    }
    // Unidentified bundle (`bundleIdentifier == nil`) MUST bypass routing across all phases!
    assert_eq!(p0.g2_image_unidentified_bundle, "#808080");
    assert_eq!(p1a.g2_image_unidentified_bundle, "#808080");
    assert_eq!(p1b.g2_image_unidentified_bundle, "#808080");
    assert_eq!(p2.g2_image_unidentified_bundle, "#808080");

    // --- Group 3 Assertions: SPM Bundle.module + nil->Main + Cross-Bundle Isolation ---
    assert_eq!(p0.g3_host_shared_literal, "#FF0000");
    assert_eq!(p0.g3_host_shared_symbol, "#FF0000");
    assert_eq!(p0.g3_spm_shared_literal, "#0000FF");
    assert_eq!(p0.g3_spm_shared_symbol, "#0000FF");
    assert_eq!(p0.g3_spm_badge_literal, "#0000FF");
    assert_eq!(p0.g3_spm_badge_symbol, "#0000FF");
    assert_eq!(p0.g3_spm_tint_literal, "#800080");
    assert_eq!(p0.g3_spm_tint_symbol, "#800080");
    // SPM `Image("HeroIcon")` (`bundle == nil`) MUST resolve Host `Bundle.main`, NOT SPM `#FF00FF`!
    assert_eq!(p0.g3_spm_nil_bundle_host_hero, "#FF0000");
    assert_eq!(p1a.g3_spm_nil_bundle_host_hero, "#00FF00");
    assert_eq!(p1b.g3_spm_nil_bundle_host_hero, "#00FF00");
    assert_eq!(p2.g3_spm_nil_bundle_host_hero, "#00FF00");
    // Explicit `Image("HeroIcon", bundle: .module)` MUST stay SPM Magenta `#FF00FF`!
    assert_eq!(p0.g3_spm_module_bundle_hero, "#FF00FF");
    assert_eq!(p1a.g3_spm_module_bundle_hero, "#FF00FF");
    assert_eq!(p1b.g3_spm_module_bundle_hero, "#FF00FF");
    assert_eq!(p2.g3_spm_module_bundle_hero, "#FF00FF");

    // Phase 1A & 1B (Host-only patch): Host SharedBadge -> Green, SPM SharedBadge STAYS Blue!
    assert_eq!(p1a.g3_host_shared_literal, "#00FF00");
    assert_eq!(p1a.g3_host_shared_symbol, "#00FF00");
    assert_eq!(p1b.g3_spm_shared_literal, "#0000FF");
    assert_eq!(p1b.g3_spm_shared_symbol, "#0000FF");
    assert_eq!(p1b.g3_spm_badge_literal, "#0000FF");
    assert_eq!(p1b.g3_spm_badge_symbol, "#0000FF");
    assert_eq!(p1b.g3_spm_tint_literal, "#800080");
    assert_eq!(p1b.g3_spm_tint_symbol, "#800080");
    // Phase 2 (SPM patched): Host stays Green, SPM shifts cleanly!
    assert_eq!(p2.g3_host_shared_literal, "#00FF00");
    assert_eq!(p2.g3_host_shared_symbol, "#00FF00");
    assert_eq!(p2.g3_spm_shared_literal, "#FF8000");
    assert_eq!(p2.g3_spm_shared_symbol, "#FF8000");
    assert_eq!(p2.g3_spm_badge_literal, "#FFFF00");
    assert_eq!(p2.g3_spm_badge_symbol, "#FFFF00");
    assert_eq!(p2.g3_spm_tint_literal, "#00FFFF");
    assert_eq!(p2.g3_spm_tint_symbol, "#00FFFF");

    // --- Group 4 Assertions: .lproj Strings, Plurals, Multi-Table, Single-Locale, Locale & Tombstones ---
    // `NSLocalizedString`: stays Baseline in Gen 1A (swizzle OFF), shifts in Gen 1B (swizzle ON), reverts on Gen 2 tombstone!
    assert_eq!(p0.g4_ns_welcome, "Baseline Welcome");
    assert_eq!(p1a.g4_ns_welcome, "Baseline Welcome");
    assert_eq!(p1b.g4_ns_welcome, "Patched Welcome Gen1");
    assert_eq!(p2.g4_ns_welcome, "Patched Welcome Gen2");
    assert_eq!(p0.g4_ns_removable_tip, "Baseline Tip");
    assert_eq!(p1a.g4_ns_removable_tip, "Baseline Tip");
    assert_eq!(p1b.g4_ns_removable_tip, "Patched Tip Gen1");
    assert_eq!(p2.g4_ns_removable_tip, "Baseline Tip");
    assert_eq!(p0.g4_ns_plural_1, "1 baseline item");
    assert_eq!(p1a.g4_ns_plural_1, "1 baseline item");
    assert_eq!(p1b.g4_ns_plural_1, "1 patched item");
    assert_eq!(p2.g4_ns_plural_1, "1 gen2 item");
    assert_eq!(p0.g4_ns_plural_3, "3 baseline items");
    assert_eq!(p1a.g4_ns_plural_3, "3 baseline items");
    assert_eq!(p1b.g4_ns_plural_3, "3 patched items");
    assert_eq!(p2.g4_ns_plural_3, "3 gen2 items");
    // Multi-table isolation (NSLocalizedString, en)
    assert_eq!(p0.g4_ns_main_shared, "Baseline Main Shared");
    assert_eq!(p1a.g4_ns_main_shared, "Baseline Main Shared");
    assert_eq!(p1b.g4_ns_main_shared, "Baseline Main Shared");
    assert_eq!(p2.g4_ns_main_shared, "Baseline Main Shared");
    assert_eq!(p0.g4_ns_other_shared, "Baseline Other Shared");
    assert_eq!(p1a.g4_ns_other_shared, "Baseline Other Shared");
    assert_eq!(p1b.g4_ns_other_shared, "Patched Other Gen1");
    assert_eq!(p2.g4_ns_other_shared, "Patched Other Gen1");
    // Single-locale patch (`zh-Hans` only in Gen 2): `en` MUST stay untouched!
    assert_eq!(p0.g4_ns_zh_only_note, "English Baseline Note");
    assert_eq!(p1b.g4_ns_zh_only_note, "English Baseline Note");
    assert_eq!(p2.g4_ns_zh_only_note, "English Baseline Note");

    // `NSLocalizedString` (zh-Hans)
    assert_eq!(z0.g4_ns_welcome, "基线欢迎");
    assert_eq!(z1a.g4_ns_welcome, "基线欢迎");
    assert_eq!(z1b.g4_ns_welcome, "热更新欢迎 Gen1");
    assert_eq!(z2.g4_ns_welcome, "热更新欢迎 Gen2");
    assert_eq!(z0.g4_ns_removable_tip, "基线提示");
    assert_eq!(z1a.g4_ns_removable_tip, "基线提示");
    assert_eq!(z1b.g4_ns_removable_tip, "热更新提示 Gen1");
    assert_eq!(z2.g4_ns_removable_tip, "基线提示");
    assert_eq!(z0.g4_ns_plural_3, "3 个基线项目");
    assert_eq!(z1a.g4_ns_plural_3, "3 个基线项目");
    assert_eq!(z1b.g4_ns_plural_3, "3 个热更新项目");
    assert_eq!(z2.g4_ns_plural_3, "3 个二期项目");
    assert_eq!(z0.g4_ns_main_shared, "基线主表标题");
    assert_eq!(z1b.g4_ns_main_shared, "基线主表标题");
    assert_eq!(z2.g4_ns_main_shared, "基线主表标题");
    assert_eq!(z0.g4_ns_other_shared, "基线其他表标题");
    assert_eq!(z1a.g4_ns_other_shared, "基线其他表标题");
    assert_eq!(z1b.g4_ns_other_shared, "热更新其他表 Gen1");
    assert_eq!(z2.g4_ns_other_shared, "热更新其他表 Gen1");
    assert_eq!(z0.g4_ns_zh_only_note, "中文基线备注");
    assert_eq!(z1b.g4_ns_zh_only_note, "中文基线备注");
    assert_eq!(z2.g4_ns_zh_only_note, "中文热更新备注 Gen2");

    // Shimmed `String(localized:)`: ALREADY shifts in Gen 1A (PURE C-ABI, swizzle OFF!)
    assert_eq!(p0.g4_swift_localized_welcome, "Baseline Welcome");
    assert_eq!(p1a.g4_swift_localized_welcome, "Patched Welcome Gen1");
    assert_eq!(p1b.g4_swift_localized_welcome, "Patched Welcome Gen1");
    assert_eq!(p2.g4_swift_localized_welcome, "Patched Welcome Gen2");
    // Explicit `locale: Locale(identifier: "fr_FR")` MUST NOT flip lookup language to `fr.lproj`!
    assert_eq!(p0.g4_swift_localized_welcome_fr_locale, "Baseline Welcome");
    assert_eq!(
        p1a.g4_swift_localized_welcome_fr_locale,
        "Patched Welcome Gen1"
    );
    assert_eq!(
        p2.g4_swift_localized_welcome_fr_locale,
        "Patched Welcome Gen2"
    );
    assert_eq!(p0.g4_swift_localized_tip, "Baseline Tip");
    assert_eq!(p1a.g4_swift_localized_tip, "Patched Tip Gen1");
    assert_eq!(p1b.g4_swift_localized_tip, "Patched Tip Gen1");
    assert_eq!(p2.g4_swift_localized_tip, "Baseline Tip");
    assert_eq!(p0.g4_swift_localized_plural_1, "1 baseline item");
    assert_eq!(p1a.g4_swift_localized_plural_1, "1 patched item");
    assert_eq!(p2.g4_swift_localized_plural_1, "1 gen2 item");
    assert_eq!(p0.g4_swift_localized_plural_3, "3 baseline items");
    assert_eq!(p1a.g4_swift_localized_plural_3, "3 patched items");
    assert_eq!(p2.g4_swift_localized_plural_3, "3 gen2 items");
    // Multi-table isolation (shimmed String(localized:), en)
    assert_eq!(p0.g4_swift_localized_main_shared, "Baseline Main Shared");
    assert_eq!(p1a.g4_swift_localized_main_shared, "Baseline Main Shared");
    assert_eq!(p2.g4_swift_localized_main_shared, "Baseline Main Shared");
    assert_eq!(p0.g4_swift_localized_other_shared, "Baseline Other Shared");
    assert_eq!(p1a.g4_swift_localized_other_shared, "Patched Other Gen1");
    assert_eq!(p2.g4_swift_localized_other_shared, "Patched Other Gen1");
    // Single-locale isolation (shimmed String(localized:), en)
    assert_eq!(p0.g4_swift_localized_zh_only_note, "English Baseline Note");
    assert_eq!(p1a.g4_swift_localized_zh_only_note, "English Baseline Note");
    assert_eq!(p2.g4_swift_localized_zh_only_note, "English Baseline Note");

    // Shimmed `String(localized:)` (zh-Hans)
    assert_eq!(z0.g4_swift_localized_welcome, "基线欢迎");
    assert_eq!(z1a.g4_swift_localized_welcome, "热更新欢迎 Gen1");
    assert_eq!(z1b.g4_swift_localized_welcome, "热更新欢迎 Gen1");
    assert_eq!(z2.g4_swift_localized_welcome, "热更新欢迎 Gen2");
    assert_eq!(z0.g4_swift_localized_welcome_fr_locale, "基线欢迎");
    assert_eq!(z1a.g4_swift_localized_welcome_fr_locale, "热更新欢迎 Gen1");
    assert_eq!(z2.g4_swift_localized_welcome_fr_locale, "热更新欢迎 Gen2");
    assert_eq!(z0.g4_swift_localized_tip, "基线提示");
    assert_eq!(z1a.g4_swift_localized_tip, "热更新提示 Gen1");
    assert_eq!(z2.g4_swift_localized_tip, "基线提示");
    assert_eq!(z0.g4_swift_localized_plural_3, "3 个基线项目");
    assert_eq!(z1a.g4_swift_localized_plural_3, "3 个热更新项目");
    assert_eq!(z2.g4_swift_localized_plural_3, "3 个二期项目");
    assert_eq!(z0.g4_swift_localized_main_shared, "基线主表标题");
    assert_eq!(z1a.g4_swift_localized_main_shared, "基线主表标题");
    assert_eq!(z2.g4_swift_localized_main_shared, "基线主表标题");
    assert_eq!(z0.g4_swift_localized_other_shared, "基线其他表标题");
    assert_eq!(z1a.g4_swift_localized_other_shared, "热更新其他表 Gen1");
    assert_eq!(z2.g4_swift_localized_other_shared, "热更新其他表 Gen1");
    assert_eq!(z0.g4_swift_localized_zh_only_note, "中文基线备注");
    assert_eq!(z1a.g4_swift_localized_zh_only_note, "中文基线备注");
    assert_eq!(z2.g4_swift_localized_zh_only_note, "中文热更新备注 Gen2");

    // Empty `table: ""` normalization matches default `Localizable` across all phases:
    assert_eq!(
        p0.g4_swift_localized_empty_table,
        p0.g4_swift_localized_welcome
    );
    assert_eq!(
        p1a.g4_swift_localized_empty_table,
        p1a.g4_swift_localized_welcome
    );
    assert_eq!(
        p1b.g4_swift_localized_empty_table,
        p1b.g4_swift_localized_welcome
    );
    assert_eq!(
        p2.g4_swift_localized_empty_table,
        p2.g4_swift_localized_welcome
    );
    assert_eq!(
        z0.g4_swift_localized_empty_table,
        z0.g4_swift_localized_welcome
    );
    assert_eq!(
        z1a.g4_swift_localized_empty_table,
        z1a.g4_swift_localized_welcome
    );
    assert_eq!(
        z2.g4_swift_localized_empty_table,
        z2.g4_swift_localized_welcome
    );

    // Dynamic parity against stock Apple stdlib/SwiftUI (`UnshimmedControlKit`, compiled WITHOUT
    // `XCLoomResourceRoutingShim.swift`) at Gen 0 baseline across both languages:
    assert_eq!(p0.g2_image_literal, p0.ctrl_unshimmed_nil_bundle_hero);
    assert_eq!(
        p0.g3_spm_nil_bundle_host_hero,
        p0.ctrl_unshimmed_nil_bundle_hero
    );
    assert_eq!(p0.g4_swift_localized_welcome, p0.ctrl_unshimmed_welcome);
    assert_eq!(
        p0.g4_swift_localized_welcome_fr_locale,
        p0.ctrl_unshimmed_welcome_fr_locale
    );
    assert_eq!(
        p0.g4_swift_localized_other_shared,
        p0.ctrl_unshimmed_other_shared
    );
    assert_eq!(z0.g4_swift_localized_welcome, z0.ctrl_unshimmed_welcome);
    assert_eq!(
        z0.g4_swift_localized_welcome_fr_locale,
        z0.ctrl_unshimmed_welcome_fr_locale
    );
    assert_eq!(
        z0.g4_swift_localized_other_shared,
        z0.ctrl_unshimmed_other_shared
    );

    // Non-vacuous control check in Gen 1A (swizzle OFF): `UnshimmedControlKit` MUST remain at
    // baseline while shimmed modules (`ResourceRefereeApp` + `RefereeKit`) switch to Gen 1A!
    assert_eq!(p1a.ctrl_unshimmed_nil_bundle_hero, "#FF0000");
    assert_eq!(p1a.ctrl_unshimmed_welcome, "Baseline Welcome");
    assert_eq!(p1a.ctrl_unshimmed_welcome_fr_locale, "Baseline Welcome");
    assert_eq!(p1a.ctrl_unshimmed_other_shared, "Baseline Other Shared");
    assert_eq!(z1a.ctrl_unshimmed_welcome, "基线欢迎");
    assert_eq!(z1a.ctrl_unshimmed_welcome_fr_locale, "基线欢迎");
    assert_eq!(z1a.ctrl_unshimmed_other_shared, "基线其他表标题");

    // Runtime `@usableFromInline` proof across module boundary (`RefereeKit.PublicFragileCard`
    // `public init` default arguments + `@inlinable` static func) in Gen 1A (swizzle OFF):
    assert_eq!(p0.g3_fragile_default_arg_hero, "#FF0000");
    assert_eq!(p1a.g3_fragile_default_arg_hero, "#00FF00");
    assert_eq!(p2.g3_fragile_default_arg_hero, "#00FF00");
    assert_eq!(p0.g3_fragile_inlinable_brand, "#FF0000");
    assert_eq!(p1a.g3_fragile_inlinable_brand, "#00FF00");
    assert_eq!(p2.g3_fragile_inlinable_brand, "#00FF00");
    assert_eq!(p0.g4_fragile_default_arg_welcome, "Baseline Welcome");
    assert_eq!(p1a.g4_fragile_default_arg_welcome, "Patched Welcome Gen1");
    assert_eq!(p2.g4_fragile_default_arg_welcome, "Patched Welcome Gen2");
    assert_eq!(z0.g4_fragile_default_arg_welcome, "基线欢迎");
    assert_eq!(z1a.g4_fragile_default_arg_welcome, "热更新欢迎 Gen1");
    assert_eq!(z2.g4_fragile_default_arg_welcome, "热更新欢迎 Gen2");

    // Explicit pin of iOS 27.x fallback boundary: pre-constructed
    // `String(localized: LocalizedStringResource("welcome_title", bundle: .main))` bypasses ObjC
    // `NSBundle` and the `String(localized:)` shim and stays at Baseline across all phases.
    assert_eq!(p0.g4_raw_localized_resource_welcome, "Baseline Welcome");
    assert_eq!(p1a.g4_raw_localized_resource_welcome, "Baseline Welcome");
    assert_eq!(p1b.g4_raw_localized_resource_welcome, "Baseline Welcome");
    assert_eq!(p2.g4_raw_localized_resource_welcome, "Baseline Welcome");
    assert_eq!(z0.g4_raw_localized_resource_welcome, "基线欢迎");
    assert_eq!(z1a.g4_raw_localized_resource_welcome, "基线欢迎");
    assert_eq!(z1b.g4_raw_localized_resource_welcome, "基线欢迎");
    assert_eq!(z2.g4_raw_localized_resource_welcome, "基线欢迎");
}

// ---------------------------------------------------------------------------
// Production `libXCLoomHotKernel.dylib` End-to-End Simulator Oracle (`B3` / `C-1`)
// ---------------------------------------------------------------------------

const KERNEL_E2E_BUNDLE_ID: &str = "dev.xcloom.reskernele2e";

#[derive(Debug, Deserialize)]
struct LiveKernelSnapshot {
    pid: i32,
    seq: u64,
    phase: PhaseSnapshot,
}

const KERNEL_E2E_APP_DELEGATE_SWIFT: &str = r##"
private struct LiveSnapshotOutput: Encodable {
    let pid: Int32
    let seq: UInt64
    let phase: PhaseOutput
}

@main
final class KernelE2EAppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    private let model = RefereeViewModel()
    private var noIdBundle: Bundle?
    private var hostView: UIView?
    private var snapshotSeq: UInt64 = 0
    private var observer: NSObjectProtocol?

    private func probeNilObjCHooksSafe() {
        let imgSel1 = NSSelectorFromString("imageNamed:inBundle:compatibleWithTraitCollection:")
        if let imp = UIImage.method(for: imgSel1) {
            typealias Fn = @convention(c) (AnyObject, Selector, NSString?, Bundle?, UITraitCollection?) -> Unmanaged<UIImage>?
            let got = unsafeBitCast(imp, to: Fn.self)(UIImage.self, imgSel1, nil, Bundle.main, nil)?.takeUnretainedValue()
            precondition(got == nil, "UIImage(named: nil, in:compatibleWith:) must return nil safely")
        }
        let imgSel2 = NSSelectorFromString("imageNamed:inBundle:withConfiguration:")
        if let imp = UIImage.method(for: imgSel2) {
            typealias Fn = @convention(c) (AnyObject, Selector, NSString?, Bundle?, UIImage.Configuration?) -> Unmanaged<UIImage>?
            let got = unsafeBitCast(imp, to: Fn.self)(UIImage.self, imgSel2, nil, Bundle.main, nil)?.takeUnretainedValue()
            precondition(got == nil, "UIImage(named: nil, in:with:) must return nil safely")
        }
        let colSel = NSSelectorFromString("colorNamed:inBundle:compatibleWithTraitCollection:")
        if let imp = UIColor.method(for: colSel) {
            typealias Fn = @convention(c) (AnyObject, Selector, NSString?, Bundle?, UITraitCollection?) -> Unmanaged<UIColor>?
            let got = unsafeBitCast(imp, to: Fn.self)(UIColor.self, colSel, nil, Bundle.main, nil)?.takeUnretainedValue()
            precondition(got == nil, "UIColor(named: nil, in:compatibleWith:) must return nil safely")
        }
        let locSel = NSSelectorFromString("localizedStringForKey:value:table:")
        if let imp = Bundle.main.method(for: locSel) {
            typealias Fn = @convention(c) (AnyObject, Selector, NSString?, NSString?, NSString?) -> Unmanaged<NSString>?
            let got = unsafeBitCast(imp, to: Fn.self)(Bundle.main, locSel, nil, "NIL_FALLBACK" as NSString, nil)?.takeUnretainedValue() as String?
            precondition(got == "" || got == "NIL_FALLBACK", "NSBundle localizedString(forKey: nil) returned unexpected value: \(got ?? "nil")")
        }
    }

    private func writeSnapshot(tag: String, gen: UInt64) {
        guard let hv = hostView else { return }
        if gen > 0 {
            probeNilObjCHooksSafe()
        }
        let phase = capturePhase(
            phaseID: tag,
            generation: gen,
            swizzlingActive: true,
            hostView: hv,
            noIdBundle: noIdBundle
        )
        let seq = snapshotSeq
        snapshotSeq += 1
        let pid = Int32(getpid())
        let out = LiveSnapshotOutput(pid: pid, seq: seq, phase: phase)
        if let data = try? JSONEncoder().encode(out),
           let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        {
            let tmp = docs.appendingPathComponent(".live_snap_\(pid)_\(seq).tmp")
            let dst = docs.appendingPathComponent("live_snap_\(pid)_\(seq).json")
            try? data.write(to: tmp, options: .atomic)
            try? FileManager.default.removeItem(at: dst)
            try? FileManager.default.moveItem(at: tmp, to: dst)
        }
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        let noIdURL = Bundle.main.bundleURL.appendingPathComponent("NoId.bundle", isDirectory: true)
        self.noIdBundle = Bundle(url: noIdURL)

        let win = UIWindow(frame: CGRect(x: 0, y: 0, width: 320, height: 320))
        let host = UIHostingController(rootView: RefereeRootView(model: model))
        host.view.frame = CGRect(x: 0, y: 0, width: 64, height: 128)
        win.rootViewController = host
        win.makeKeyAndVisible()
        self.window = win
        self.hostView = host.view

        self.observer = NotificationCenter.default.addObserver(
            forName: Notification.Name("XCLoomDidHotReloadResources"),
            object: nil,
            queue: .main
        ) { [weak self] note in
            let gen = (note.userInfo?["resource_generation"] as? UInt64) ?? 0
            MainActor.assumeIsolated {
                guard let self else { return }
                self.model.viewTick &+= 1
                DispatchQueue.main.async {
                    self.writeSnapshot(tag: "live_gen_\(gen)", gen: gen)
                }
            }
        }

        // Wait briefly so `xcloom_device_hot_agent_autostart()` completes A2 cold-launch replay
        // and binds the loopback HTTP listener before capturing snapshot #0.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.45) { [weak self] in
            guard let self else { return }
            self.model.viewTick &+= 1
            DispatchQueue.main.async {
                self.writeSnapshot(tag: "startup", gen: 0)
            }
        }
        return true
    }
}
"##;

fn allocate_ephemeral_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

fn http_request_loopback(
    port: u16,
    method: &str,
    path: &str,
    token: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<(u16, serde_json::Value), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("connect 127.0.0.1:{port}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n"
    );
    if let Some(ct) = content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    stream
        .write_all(head.as_bytes())
        .map_err(|e| format!("write head: {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("write body: {e}"))?;
    }
    stream.flush().map_err(|e| format!("flush: {e}"))?;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("read resp: {e}"))?;
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let end = pos + 4;
            header_end = Some(end);
            let head_str = String::from_utf8_lossy(&resp[..pos]);
            for line in head_str.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                    && let Ok(len) = v.trim().parse::<usize>()
                {
                    content_length = Some(len);
                }
            }
        }
        if let (Some(end), Some(len)) = (header_end, content_length)
            && resp.len() >= end + len
        {
            break;
        }
    }
    let Some(end) = header_end else {
        return Err(format!(
            "malformed HTTP response: {:?}",
            String::from_utf8_lossy(&resp)
        ));
    };
    let resp_head = String::from_utf8_lossy(&resp[..end - 4]);
    let resp_body = String::from_utf8_lossy(&resp[end..]);
    let status = resp_head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("missing status code in {resp_head:?}"))?;
    let json: serde_json::Value = serde_json::from_str(resp_body.trim())
        .map_err(|e| format!("invalid JSON body ({e}): {resp_body:?}"))?;
    Ok((status, json))
}

fn wait_for_agent_status(port: u16, token: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok((200, v)) = http_request_loopback(port, "GET", "/status", token, None, &[])
            && v.pointer("/value/ready").and_then(|x| x.as_bool()) == Some(true)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    panic!("XCLoomHotAgent on 127.0.0.1:{port} did not become ready within {timeout:?}");
}

fn wait_for_live_snapshot(
    docs_dir: &Path,
    pid_filter: Option<i32>,
    expected_seq: u64,
    timeout: Duration,
) -> LiveKernelSnapshot {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(rd) = fs::read_dir(docs_dir) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !name.starts_with("live_snap_") || !name.ends_with(".json") {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(ent.path()) else {
                    continue;
                };
                let Ok(snap) = serde_json::from_str::<LiveKernelSnapshot>(&raw) else {
                    continue;
                };
                if snap.seq == expected_seq && pid_filter.is_none_or(|wanted| snap.pid == wanted) {
                    return snap;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!(
        "timed out waiting for live snapshot (pid={pid_filter:?}, seq={expected_seq}) in {}",
        docs_dir.display()
    );
}

fn launch_kernel_e2e_app(udid: &str, port: u16, token: &str, language: &str) -> i32 {
    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.args([
        "simctl",
        "launch",
        "--terminate-running-process",
        udid,
        KERNEL_E2E_BUNDLE_ID,
        "-AppleLanguages",
        &format!("(\"{language}\")"),
    ])
    .env("SIMCTL_CHILD_XCLOOM_HOT_PORT", port.to_string())
    .env("SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN", token);
    let out = output_within(
        cmd,
        Duration::from_secs(30),
        true,
        "simctl launch kernel e2e",
    )
    .expect("simctl launch kernel e2e");
    assert!(
        out.status.success(),
        "simctl launch failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Output format: `dev.xcloom.reskernele2e: <PID>`
    stdout
        .split(':')
        .next_back()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or_else(|| panic!("could not parse launched PID from simctl output: {stdout:?}"))
}

#[test]
fn c1_production_hot_kernel_resource_router_e2e_on_ios_simulator() {
    let td = TempDir::new().expect("tempdir");
    let root = td.path();
    let tc = probe_macos_direct_toolchain(ApplePlatform::IosSimulator, None)
        .expect("probe iOS Simulator toolchain");
    let arch = host_simulator_arch().expect("host simulator arch");
    let target_triple = format!("{arch}-apple-ios17.0-simulator");
    let cache_dir = root.join("cas");
    fs::create_dir_all(&cache_dir).expect("mkdir cas");

    // 1. Compile REAL production `libXCLoomHotKernel.dylib` for `iphonesimulator` (zero stubs!).
    let app_dir = root.join("KernelResourceE2EApp.app");
    let frameworks_dir = app_dir.join("Frameworks");
    let spm_res_bundle = app_dir.join("RefereeKit_RefereeKit.bundle");
    let no_id_bundle = app_dir.join("NoId.bundle");
    fs::create_dir_all(&frameworks_dir).expect("mkdir Frameworks");
    fs::create_dir_all(&spm_res_bundle).expect("mkdir spm bundle");
    fs::create_dir_all(&no_id_bundle).expect("mkdir NoId.bundle");

    let kernel_src_dir = root.join("kernel_src");
    fs::create_dir_all(&kernel_src_dir).expect("mkdir kernel_src");
    let kernel_swift = kernel_src_dir.join("HotKernel.swift");
    let bootstrap_c = kernel_src_dir.join("bootstrap.c");
    let crash_c = kernel_src_dir.join("crash.c");
    let bootstrap_o = kernel_src_dir.join("bootstrap.o");
    let crash_o = kernel_src_dir.join("crash.o");
    let kernel_dylib = frameworks_dir.join("libXCLoomHotKernel.dylib");

    fs::write(&kernel_swift, XCLOOM_HOT_KERNEL_SWIFT).expect("write HotKernel.swift");
    fs::write(&bootstrap_c, XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C).expect("write bootstrap.c");
    fs::write(&crash_c, XCLOOM_CRASH_RECORDER_C).expect("write crash.c");

    run_checked(
        &tc.clang_bin,
        &[
            "-target".into(),
            target_triple.clone(),
            "-isysroot".into(),
            tc.sdk_path.display().to_string(),
            "-c".into(),
            bootstrap_c.display().to_string(),
            "-o".into(),
            bootstrap_o.display().to_string(),
        ],
        "clang bootstrap.c (iphonesimulator)",
    );
    run_checked(
        &tc.clang_bin,
        &[
            "-target".into(),
            target_triple.clone(),
            "-isysroot".into(),
            tc.sdk_path.display().to_string(),
            "-c".into(),
            crash_c.display().to_string(),
            "-o".into(),
            crash_o.display().to_string(),
        ],
        "clang crash.c (iphonesimulator)",
    );
    run_checked(
        &tc.swiftc_bin,
        &[
            "-sdk".into(),
            tc.sdk_path.display().to_string(),
            "-target".into(),
            target_triple.clone(),
            "-swift-version".into(),
            "6".into(),
            "-DDEBUG".into(),
            "-emit-library".into(),
            "-module-name".into(),
            "XCLoomHotKernel".into(),
            "-Xlinker".into(),
            "-install_name".into(),
            "-Xlinker".into(),
            "@rpath/libXCLoomHotKernel.dylib".into(),
            kernel_swift.display().to_string(),
            bootstrap_o.display().to_string(),
            crash_o.display().to_string(),
            "-o".into(),
            kernel_dylib.display().to_string(),
        ],
        "swiftc REAL libXCLoomHotKernel.dylib (iphonesimulator)",
    );

    // 2. Compile baseline catalogs (Host, SPM, NoId.bundle) with real `actool` + B2 symbol routing.
    let host_cat = root.join("src/HostAssets.xcassets");
    write_catalog_root_json(&host_cat, false);
    write_imageset(
        &host_cat.join("HeroIcon.imageset"),
        "hero",
        [255, 0, 0, 255],
    );
    write_colorset(
        &host_cat.join("BrandBg.colorset"),
        "1.000",
        "0.000",
        "0.000",
    );
    write_imageset(
        &host_cat.join("SharedBadge.imageset"),
        "shared",
        [255, 0, 0, 255],
    );
    write_imageset(
        &host_cat.join("UnpatchedIcon.imageset"),
        "unp",
        [0, 255, 255, 255],
    );
    write_catalog_root_json(&host_cat.join("Nested"), true);
    write_imageset(
        &host_cat.join("Nested/SubIcon.imageset"),
        "sub",
        [255, 0, 0, 255],
    );

    let spm_cat = root.join("src/SpmAssets.xcassets");
    write_catalog_root_json(&spm_cat, false);
    write_imageset(
        &spm_cat.join("SpmBadge.imageset"),
        "badge",
        [0, 0, 255, 255],
    );
    write_colorset(&spm_cat.join("SpmTint.colorset"), "0.502", "0.000", "0.502");
    write_imageset(
        &spm_cat.join("SharedBadge.imageset"),
        "shared",
        [0, 0, 255, 255],
    );
    write_imageset(
        &spm_cat.join("HeroIcon.imageset"),
        "spm_hero",
        [255, 0, 255, 255],
    );

    let no_id_cat = root.join("src/NoIdAssets.xcassets");
    write_catalog_root_json(&no_id_cat, false);
    write_imageset(
        &no_id_cat.join("HeroIcon.imageset"),
        "noid_hero",
        [128, 128, 128, 255],
    );

    let raw_host_symbols = root.join("gen/HostGeneratedAssetSymbols.raw.swift");
    let raw_spm_symbols = root.join("gen/SpmGeneratedAssetSymbols.raw.swift");
    let sym_tmp = root.join("gen/.sym-out");
    fs::create_dir_all(&sym_tmp).expect("mkdir sym_tmp");

    for (cat, dst, gen_sym, bid, exts) in [
        (
            &host_cat,
            &app_dir,
            Some(&raw_host_symbols),
            KERNEL_E2E_BUNDLE_ID,
            "YES",
        ),
        (
            &spm_cat,
            &spm_res_bundle,
            Some(&raw_spm_symbols),
            SPM_BUNDLE_ID,
            "NO",
        ),
        (&no_id_cat, &no_id_bundle, None, "", "NO"),
    ] {
        run_checked(
            &tc.actool_bin,
            &[
                "--compile".into(),
                dst.display().to_string(),
                "--platform".into(),
                "iphonesimulator".into(),
                "--minimum-deployment-target".into(),
                "17.0".into(),
                "--target-device".into(),
                "iphone".into(),
                "--development-region".into(),
                "en".into(),
                "--errors".into(),
                "--output-format".into(),
                "human-readable-text".into(),
                cat.display().to_string(),
            ],
            "actool baseline catalog",
        );
        if let Some(sym_out) = gen_sym {
            run_checked(
                &tc.actool_bin,
                &[
                    "--compile".into(),
                    sym_tmp.display().to_string(),
                    "--bundle-identifier".into(),
                    bid.into(),
                    "--platform".into(),
                    "iphonesimulator".into(),
                    "--minimum-deployment-target".into(),
                    "17.0".into(),
                    "--target-device".into(),
                    "iphone".into(),
                    "--generate-swift-asset-symbols".into(),
                    sym_out.display().to_string(),
                    "--generate-swift-asset-symbol-extensions".into(),
                    exts.into(),
                    "--development-region".into(),
                    "en".into(),
                    "--errors".into(),
                    "--output-format".into(),
                    "human-readable-text".into(),
                    cat.display().to_string(),
                ],
                "actool baseline GeneratedAssetSymbols",
            );
        }
    }

    let routed_host_symbols = materialize_routed_generated_asset_symbols(
        &raw_host_symbols,
        &cache_dir,
        KERNEL_E2E_BUNDLE_ID,
        false,
    )
    .expect("postprocess host symbols");
    let routed_spm_symbols = materialize_routed_generated_asset_symbols(
        &raw_spm_symbols,
        &cache_dir,
        SPM_BUNDLE_ID,
        true,
    )
    .expect("postprocess SPM symbols");

    // 3. Compile `RefereeKit` (with `@usableFromInline PublicFragileCard` + B2 shim) & `UnshimmedControlKit`.
    let spm_src_dir = root.join("src/RefereeKit");
    fs::create_dir_all(&spm_src_dir).expect("mkdir spm src");
    let spm_kit_swift = spm_src_dir.join("RefereeKit.swift");
    let spm_bundle_accessor = spm_src_dir.join("resource_bundle_accessor.swift");
    fs::write(&spm_kit_swift, REFEREE_KIT_SWIFT).expect("write RefereeKit.swift");
    fs::write(
        &spm_bundle_accessor,
        render_swift6_sendable_bundle_module_accessor("RefereeKit_RefereeKit"),
    )
    .expect("write accessor");
    let spm_shim = match prepare_module_resource_routing_shim(
        std::slice::from_ref(&spm_kit_swift),
        &cache_dir,
        &ResourceHotRoutingConfig {
            enabled: true,
            platform: ApplePlatform::IosSimulator,
            min_os: "17.0".to_string(),
            emit_shim_without_swiftui_import: false,
        },
    )
    .expect("prepare SPM shim")
    {
        ResourceShimOutcome::Emitted { swift_path, .. } => swift_path,
        other => panic!("expected SPM shim Emitted, got {other:?}"),
    };

    let host_src_dir = root.join("src/HostApp");
    fs::create_dir_all(&host_src_dir).expect("mkdir host src");
    let shared_body = REFEREE_APP_MAIN_SWIFT
        .split_once("@main\n")
        .expect("split REFEREE_APP_MAIN_SWIFT")
        .0;
    let host_main_swift = host_src_dir.join("KernelE2EAppMain.swift");
    fs::write(
        &host_main_swift,
        format!("{shared_body}\n{KERNEL_E2E_APP_DELEGATE_SWIFT}"),
    )
    .expect("write KernelE2EAppMain.swift");

    let host_shim = match prepare_module_resource_routing_shim(
        std::slice::from_ref(&host_main_swift),
        &cache_dir,
        &ResourceHotRoutingConfig {
            enabled: true,
            platform: ApplePlatform::IosSimulator,
            min_os: "17.0".to_string(),
            emit_shim_without_swiftui_import: false,
        },
    )
    .expect("prepare Host shim")
    {
        ResourceShimOutcome::Emitted { swift_path, .. } => swift_path,
        other => panic!("expected Host shim Emitted, got {other:?}"),
    };

    let build_dir = root.join("build");
    fs::create_dir_all(&build_dir).expect("mkdir build");
    let spm_lib = build_dir.join("libRefereeKit.a");
    let spm_mod = build_dir.join("RefereeKit.swiftmodule");
    run_checked(
        &tc.swiftc_bin,
        &[
            "-sdk".into(),
            tc.sdk_path.display().to_string(),
            "-target".into(),
            target_triple.clone(),
            "-swift-version".into(),
            "6".into(),
            "-DSWIFT_PACKAGE".into(),
            "-module-name".into(),
            "RefereeKit".into(),
            "-parse-as-library".into(),
            "-emit-library".into(),
            "-static".into(),
            "-emit-module".into(),
            "-emit-module-path".into(),
            spm_mod.display().to_string(),
            "-o".into(),
            spm_lib.display().to_string(),
            spm_bundle_accessor.display().to_string(),
            routed_spm_symbols.display().to_string(),
            spm_shim.display().to_string(),
            spm_kit_swift.display().to_string(),
        ],
        "swiftc RefereeKit",
    );

    let ctrl_src_dir = root.join("src/UnshimmedControlKit");
    fs::create_dir_all(&ctrl_src_dir).expect("mkdir ctrl");
    let ctrl_swift = ctrl_src_dir.join("UnshimmedControl.swift");
    fs::write(&ctrl_swift, UNSHIMMED_CONTROL_KIT_SWIFT).expect("write UnshimmedControl");
    let ctrl_lib = build_dir.join("libUnshimmedControlKit.a");
    let ctrl_mod = build_dir.join("UnshimmedControlKit.swiftmodule");
    run_checked(
        &tc.swiftc_bin,
        &[
            "-sdk".into(),
            tc.sdk_path.display().to_string(),
            "-target".into(),
            target_triple.clone(),
            "-swift-version".into(),
            "6".into(),
            "-module-name".into(),
            "UnshimmedControlKit".into(),
            "-parse-as-library".into(),
            "-emit-library".into(),
            "-static".into(),
            "-emit-module".into(),
            "-emit-module-path".into(),
            ctrl_mod.display().to_string(),
            "-o".into(),
            ctrl_lib.display().to_string(),
            ctrl_swift.display().to_string(),
        ],
        "swiftc UnshimmedControlKit",
    );

    // 4. Link Host App directly against REAL `libXCLoomHotKernel.dylib` (ZERO mock/stub router!).
    let app_exec = app_dir.join("KernelResourceE2EApp");
    run_checked(
        &tc.swiftc_bin,
        &[
            "-sdk".into(),
            tc.sdk_path.display().to_string(),
            "-target".into(),
            target_triple,
            "-swift-version".into(),
            "6".into(),
            "-module-name".into(),
            "KernelResourceE2EApp".into(),
            "-parse-as-library".into(),
            "-I".into(),
            build_dir.display().to_string(),
            "-L".into(),
            build_dir.display().to_string(),
            "-L".into(),
            frameworks_dir.display().to_string(),
            "-lRefereeKit".into(),
            "-lUnshimmedControlKit".into(),
            "-Xlinker".into(),
            "-needed-lXCLoomHotKernel".into(),
            "-Xlinker".into(),
            "-rpath".into(),
            "-Xlinker".into(),
            "@executable_path/Frameworks".into(),
            "-framework".into(),
            "UIKit".into(),
            "-framework".into(),
            "SwiftUI".into(),
            "-o".into(),
            app_exec.display().to_string(),
            routed_host_symbols.display().to_string(),
            host_shim.display().to_string(),
            host_main_swift.display().to_string(),
        ],
        "swiftc KernelResourceE2EApp linked with REAL libXCLoomHotKernel.dylib",
    );
    let otool_l = run_checked(
        Path::new("/usr/bin/otool"),
        &["-L".into(), app_exec.display().to_string()],
        "otool -L KernelResourceE2EApp",
    );
    assert!(
        otool_l.contains("@rpath/libXCLoomHotKernel.dylib"),
        "app executable must load @rpath/libXCLoomHotKernel.dylib:\n{otool_l}"
    );

    write_lproj_tables(
        &app_dir,
        &LprojTableSpec {
            en_welcome: "Baseline Welcome",
            en_tip: Some("Baseline Tip"),
            en_main_shared: Some("Baseline Main Shared"),
            en_other_shared: Some("Baseline Other Shared"),
            en_zh_only_note: Some("English Baseline Note"),
            en_one: "%lld baseline item",
            en_other: "%lld baseline items",
            zh_welcome: "基线欢迎",
            zh_tip: Some("基线提示"),
            zh_main_shared: Some("基线主表标题"),
            zh_other_shared: Some("基线其他表标题"),
            zh_zh_only_note: Some("中文基线备注"),
            zh_other: "%lld 个基线项目",
            fr_welcome: Some("Bienvenue FR"),
        },
    );
    // Add `es` and `es-419` regional baseline `.lproj` tables so Gen 3 `.xcstrings` proves exact
    // regional routing without prefix misrouting (`es-419` must never hit `es`).
    fs::create_dir_all(app_dir.join("es.lproj")).expect("mkdir es.lproj");
    fs::write(
        app_dir.join("es.lproj/Localizable.strings"),
        "\"welcome_title\" = \"Baseline ES Generic\";\n",
    )
    .expect("write es Localizable.strings");
    fs::create_dir_all(app_dir.join("es-419.lproj")).expect("mkdir es-419.lproj");
    fs::write(
        app_dir.join("es-419.lproj/Localizable.strings"),
        "\"welcome_title\" = \"Baseline ES-419 Regional\";\n",
    )
    .expect("write es-419 Localizable.strings");
    fs::write(
        spm_res_bundle.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>{SPM_BUNDLE_ID}</string><key>CFBundleName</key><string>RefereeKit_RefereeKit</string><key>CFBundlePackageType</key><string>BNDL</string><key>CFBundleInfoDictionaryVersion</key><string>6.0</string><key>CFBundleDevelopmentRegion</key><string>en</string></dict></plist>"#
        ),
    )
    .expect("write spm plist");
    fs::write(
        no_id_bundle.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>CFBundleName</key><string>NoId</string><key>CFBundlePackageType</key><string>BNDL</string><key>CFBundleInfoDictionaryVersion</key><string>6.0</string><key>CFBundleDevelopmentRegion</key><string>en</string></dict></plist>"#,
    )
    .expect("write noid plist");
    fs::write(
        app_dir.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>CFBundleDevelopmentRegion</key><string>en</string><key>CFBundleExecutable</key><string>KernelResourceE2EApp</string><key>CFBundleIdentifier</key><string>{KERNEL_E2E_BUNDLE_ID}</string><key>CFBundleInfoDictionaryVersion</key><string>6.0</string><key>CFBundleName</key><string>KernelResourceE2EApp</string><key>CFBundlePackageType</key><string>APPL</string><key>CFBundleShortVersionString</key><string>1.0</string><key>CFBundleVersion</key><string>1</string><key>LSRequiresIPhoneOS</key><true/><key>MinimumOSVersion</key><string>17.0</string><key>CFBundleLocalizations</key><array><string>en</string><string>zh-Hans</string><string>fr</string><string>es</string><string>es-419</string></array></dict></plist>"#
        ),
    )
    .expect("write host plist");

    run_checked(
        Path::new("/usr/bin/codesign"),
        &[
            "--force".into(),
            "--sign".into(),
            "-".into(),
            kernel_dylib.display().to_string(),
        ],
        "codesign libXCLoomHotKernel.dylib",
    );
    run_checked(
        Path::new("/usr/bin/codesign"),
        &[
            "--force".into(),
            "--sign".into(),
            "-".into(),
            app_dir.display().to_string(),
        ],
        "codesign KernelResourceE2EApp.app",
    );

    // 5. Read the REAL compiled Mach-O LC_UUID from the built app binary!
    let real_baseline_uuid = resolve_app_code_uuid(&app_dir)
        .expect("resolve real app Mach-O LC_UUID")
        .code_uuid
        .to_ascii_uppercase();
    let wrong_uuid = if real_baseline_uuid == "99999999-8888-7777-6666-555555555555" {
        "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
    } else {
        "99999999-8888-7777-6666-555555555555"
    };

    // 6. Build Gen 1, Gen 2 (with HeroIcon & removable_tip tombstones!), and Gen 3 (wrong UUID) `XCLRP1` bundles.
    let dev_families = vec!["iphone".to_string()];
    let gen1_cat = root.join("patches/gen1/HostAssets.xcassets");
    write_catalog_root_json(&gen1_cat, false);
    write_imageset(
        &gen1_cat.join("HeroIcon.imageset"),
        "hero",
        [0, 255, 0, 255],
    );
    write_colorset(
        &gen1_cat.join("BrandBg.colorset"),
        "0.000",
        "1.000",
        "0.000",
    );
    write_imageset(
        &gen1_cat.join("SharedBadge.imageset"),
        "shared",
        [0, 255, 0, 255],
    );
    write_catalog_root_json(&gen1_cat.join("Nested"), true);
    write_imageset(
        &gen1_cat.join("Nested/SubIcon.imageset"),
        "sub",
        [0, 255, 0, 255],
    );

    let gen1_lproj = root.join("patches/gen1/lproj");
    write_lproj_tables(
        &gen1_lproj,
        &LprojTableSpec {
            en_welcome: "Patched Welcome Gen1",
            en_tip: Some("Patched Tip Gen1"),
            en_main_shared: None,
            en_other_shared: Some("Patched Other Gen1"),
            en_zh_only_note: None,
            en_one: "%lld patched item",
            en_other: "%lld patched items",
            zh_welcome: "热更新欢迎 Gen1",
            zh_tip: Some("热更新提示 Gen1"),
            zh_main_shared: None,
            zh_other_shared: Some("热更新其他表 Gen1"),
            zh_zh_only_note: None,
            zh_other: "%lld 个热更新项目",
            fr_welcome: None,
        },
    );
    let gen1_dir = root.join("staged/gen-1");
    let gen1_req = ResourcePatchBuildRequest {
        generation: 1,
        baseline_code_uuid: real_baseline_uuid.clone(),
        primary_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
        development_region: "en".to_string(),
        asset_changes: vec![
            ResourcePatchAssetChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                catalog_root: gen1_cat.clone(),
                asset_set_dir: gen1_cat.join("HeroIcon.imageset"),
            },
            ResourcePatchAssetChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                catalog_root: gen1_cat.clone(),
                asset_set_dir: gen1_cat.join("BrandBg.colorset"),
            },
            ResourcePatchAssetChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                catalog_root: gen1_cat.clone(),
                asset_set_dir: gen1_cat.join("SharedBadge.imageset"),
            },
            ResourcePatchAssetChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                catalog_root: gen1_cat.clone(),
                asset_set_dir: gen1_cat.join("Nested/SubIcon.imageset"),
            },
        ],
        lproj_changes: vec![
            ResourcePatchLprojChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                file_path: gen1_lproj.join("en.lproj/Localizable.strings"),
                updated_keys: vec!["welcome_title".into(), "removable_tip".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                file_path: gen1_lproj.join("en.lproj/Localizable.stringsdict"),
                updated_keys: vec!["items_count".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                locale: "en".to_string(),
                table: "Other".to_string(),
                file_path: gen1_lproj.join("en.lproj/Other.strings"),
                updated_keys: vec!["shared_title".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                locale: "zh-Hans".to_string(),
                table: "Localizable".to_string(),
                file_path: gen1_lproj.join("zh-Hans.lproj/Localizable.strings"),
                updated_keys: vec!["welcome_title".into(), "removable_tip".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                locale: "zh-Hans".to_string(),
                table: "Localizable".to_string(),
                file_path: gen1_lproj.join("zh-Hans.lproj/Localizable.stringsdict"),
                updated_keys: vec!["items_count".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                locale: "zh-Hans".to_string(),
                table: "Other".to_string(),
                file_path: gen1_lproj.join("zh-Hans.lproj/Other.strings"),
                updated_keys: vec!["shared_title".into()],
            },
        ],
        xcstrings_changes: vec![],
        deleted: vec![],
    };
    build_incremental_resource_patch_for_direct_target(&DirectIncrementalResourcePatchOptions {
        toolchain: &tc,
        cache_dir: &cache_dir,
        source_root: root,
        min_os: "17.0",
        device_families: &dev_families,
        dev_lang: "en",
        request: &gen1_req,
        out_dir: &gen1_dir,
    })
    .expect("build Gen 1 patch");
    let gen1_wire = encode_resource_patch_bundle(&gen1_dir).expect("encode Gen 1 XCLRP1");

    // Gen 2: updates SPM SpmBadge/SpmTint, updates welcome_title/items_count/zh_only_note,
    // and TOMBSTONE-DELETES `HeroIcon` (image_asset) + `"removable_tip"` (`en` + `zh-Hans`).
    let gen2_spm_cat = root.join("patches/gen2/SpmAssets.xcassets");
    write_catalog_root_json(&gen2_spm_cat, false);
    write_imageset(
        &gen2_spm_cat.join("SpmBadge.imageset"),
        "badge",
        [255, 255, 0, 255],
    ); // Yellow
    write_colorset(
        &gen2_spm_cat.join("SpmTint.colorset"),
        "1.000",
        "0.647",
        "0.000",
    ); // Orange #FFA500

    let gen2_lproj = root.join("patches/gen2/lproj");
    write_lproj_tables(
        &gen2_lproj,
        &LprojTableSpec {
            en_welcome: "Patched Welcome Gen2",
            en_tip: None,
            en_main_shared: None,
            en_other_shared: None,
            en_zh_only_note: None,
            en_one: "%lld gen2 item",
            en_other: "%lld gen2 items",
            zh_welcome: "热更新欢迎 Gen2",
            zh_tip: None,
            zh_main_shared: None,
            zh_other_shared: None,
            zh_zh_only_note: Some("中文热更新备注 Gen2"),
            zh_other: "%lld 个二期项目",
            fr_welcome: None,
        },
    );
    let gen2_dir = root.join("staged/gen-2");
    let gen2_req = ResourcePatchBuildRequest {
        generation: 2,
        baseline_code_uuid: real_baseline_uuid.clone(),
        primary_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
        development_region: "en".to_string(),
        asset_changes: vec![
            ResourcePatchAssetChange {
                source_bundle_id: SPM_BUNDLE_ID.to_string(),
                catalog_root: gen2_spm_cat.clone(),
                asset_set_dir: gen2_spm_cat.join("SpmBadge.imageset"),
            },
            ResourcePatchAssetChange {
                source_bundle_id: SPM_BUNDLE_ID.to_string(),
                catalog_root: gen2_spm_cat.clone(),
                asset_set_dir: gen2_spm_cat.join("SpmTint.imageset"),
            },
        ],
        lproj_changes: vec![
            ResourcePatchLprojChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                file_path: gen2_lproj.join("en.lproj/Localizable.strings"),
                updated_keys: vec!["welcome_title".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                file_path: gen2_lproj.join("en.lproj/Localizable.stringsdict"),
                updated_keys: vec!["items_count".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                locale: "zh-Hans".to_string(),
                table: "Localizable".to_string(),
                file_path: gen2_lproj.join("zh-Hans.lproj/Localizable.strings"),
                updated_keys: vec!["welcome_title".into(), "zh_only_note".into()],
            },
            ResourcePatchLprojChange {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                locale: "zh-Hans".to_string(),
                table: "Localizable".to_string(),
                file_path: gen2_lproj.join("zh-Hans.lproj/Localizable.stringsdict"),
                updated_keys: vec!["items_count".into()],
            },
        ],
        xcstrings_changes: vec![],
        deleted: vec![
            ResourceTombstone {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                compiled_name: "HeroIcon".to_string(),
                kind: ResourceEntryKind::ImageAsset,
            },
            ResourceTombstone {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                compiled_name: "removable_tip".to_string(),
                kind: ResourceEntryKind::LocalizedStrings {
                    locale: "en".to_string(),
                    table: "Localizable".to_string(),
                    format: LocalizedTableFormat::Strings,
                    scope: LocalizedPatchScope::Key,
                },
            },
            ResourceTombstone {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                compiled_name: "removable_tip".to_string(),
                kind: ResourceEntryKind::LocalizedStrings {
                    locale: "zh-Hans".to_string(),
                    table: "Localizable".to_string(),
                    format: LocalizedTableFormat::Strings,
                    scope: LocalizedPatchScope::Key,
                },
            },
        ],
    };
    // Fix SpmTint.colorset path cleanly:
    let mut gen2_req = gen2_req;
    gen2_req.asset_changes[1].asset_set_dir = gen2_spm_cat.join("SpmTint.colorset");
    build_incremental_resource_patch_for_direct_target(&DirectIncrementalResourcePatchOptions {
        toolchain: &tc,
        cache_dir: &cache_dir,
        source_root: root,
        min_os: "17.0",
        device_families: &dev_families,
        dev_lang: "en",
        request: &gen2_req,
        out_dir: &gen2_dir,
    })
    .expect("build Gen 2 patch");
    let gen2_wire = encode_resource_patch_bundle(&gen2_dir).expect("encode Gen 2 XCLRP1");

    // Gen 3: built strictly through the REAL production `plan_and_build_direct_resource_patch`
    // entrypoint (Table-scope!) with:
    //  (a) a real `.xcstrings` edit covering `en`, `zh-Hans`, `es`, and `es-419` (proving Table-scope
    //      supersedes older Key-scope Gen 2 AND proving exact regional `es-419` vs `es` routing), AND
    //  (b) a real deleted `en.lproj/Other.strings` (Table-scope tombstone reverting Gen 1's `Other.strings`).
    let gen3_xcstrings = root.join("src/Localizable.xcstrings");
    fs::write(
        &gen3_xcstrings,
        r#"{
  "sourceLanguage": "en",
  "version": "1.0",
  "strings": {
    "welcome_title": {
      "localizations": {
        "en": { "stringUnit": { "state": "translated", "value": "Patched Welcome TableGen3" } },
        "zh-Hans": { "stringUnit": { "state": "translated", "value": "热更新表级欢迎 Gen3" } },
        "es": { "stringUnit": { "state": "translated", "value": "Patched ES Generic" } },
        "es-419": { "stringUnit": { "state": "translated", "value": "Patched ES-419 Regional" } }
      }
    },
    "zh_only_note": {
      "localizations": {
        "zh-Hans": { "stringUnit": { "state": "translated", "value": "中文热更新备注 Gen3" } }
      }
    }
  }
}
"#,
    )
    .expect("write Localizable.xcstrings");
    let deleted_en_other = root.join("src/en.lproj/Other.strings");
    let hot_index = DirectHotIndex {
        version: 1,
        source_root: root.to_path_buf(),
        developer_dir: tc.developer_dir.clone(),
        sdk_path: tc.sdk_path.clone(),
        sdk_version: tc.sdk_version.clone(),
        default_platform: "iphonesimulator".to_string(),
        shared_module_cache: cache_dir.clone(),
        targets: vec![DirectHotTargetEntry {
            target_name: "KernelResourceE2EApp".to_string(),
            module_name: "KernelResourceE2EApp".to_string(),
            platform: "iphonesimulator".to_string(),
            min_os: "17.0".to_string(),
            app_bundle_path: app_dir.clone(),
            target_kind: Some(HotTargetKind::Application),
            target_source_dirs: vec![root.join("src")],
            resource_meta: Some(DirectHotResourceTargetMeta {
                source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
                asset_catalogs: vec![host_cat.clone()],
                xcstrings_files: vec![gen3_xcstrings.clone()],
                string_catalog_generate_symbols: false,
                development_region: "en".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let gen3_dir = root.join("staged/gen-3-prod-table");
    let gen3_outcome = plan_and_build_direct_resource_patch(&DirectResourceHotRequest {
        hot_index: &hot_index,
        toolchain: &tc,
        cache_dir: &cache_dir,
        generation: 3,
        baseline_code_uuid: &real_baseline_uuid,
        changes: &[
            DirectResourceChangeFile {
                path: gen3_xcstrings.clone(),
                is_deletion: false,
                previous_xcstrings_json: None,
            },
            DirectResourceChangeFile {
                path: deleted_en_other,
                is_deletion: true,
                previous_xcstrings_json: None,
            },
        ],
        out_dir: &gen3_dir,
    })
    .expect("plan_and_build_direct_resource_patch Gen 3");
    let gen3_wire = match gen3_outcome {
        DirectResourceHotOutcome::PatchReady {
            output,
            wire_bundle_bytes,
            ..
        } => {
            assert!(
                output.manifest.updated.iter().any(|u| matches!(
                    &u.kind,
                    ResourceEntryKind::LocalizedStrings {
                        locale,
                        table,
                        format: LocalizedTableFormat::Strings,
                        scope: LocalizedPatchScope::Table,
                    } if locale == "es-419" && table == "Localizable"
                )),
                "Gen 3 manifest must include Table-scope es-419 Localizable.strings: {:?}",
                output.manifest.updated
            );
            assert!(
                output.manifest.deleted.iter().any(|d| matches!(
                    &d.kind,
                    ResourceEntryKind::LocalizedStrings {
                        locale,
                        table,
                        format: LocalizedTableFormat::Strings,
                        scope: LocalizedPatchScope::Table,
                    } if locale == "en" && table == "Other"
                )),
                "Gen 3 manifest must include Table-scope en Other.strings tombstone: {:?}",
                output.manifest.deleted
            );
            wire_bundle_bytes
        }
        DirectResourceHotOutcome::RequiresFullRebuild { blocking } => {
            panic!("expected Gen 3 PatchReady, got RequiresFullRebuild: {blocking:?}");
        }
    };

    // Gen 4 with MISMATCHED baseline_code_uuid (must be rejected with HTTP 422!).
    let gen4_dir = root.join("staged/gen-4-bad-uuid");
    let gen4_req = ResourcePatchBuildRequest {
        generation: 4,
        baseline_code_uuid: wrong_uuid.to_string(),
        primary_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
        development_region: "en".to_string(),
        asset_changes: vec![],
        lproj_changes: vec![ResourcePatchLprojChange {
            source_bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
            locale: "en".to_string(),
            table: "Localizable".to_string(),
            file_path: gen2_lproj.join("en.lproj/Localizable.strings"),
            updated_keys: vec!["welcome_title".into()],
        }],
        xcstrings_changes: vec![],
        deleted: vec![],
    };
    build_incremental_resource_patch_for_direct_target(&DirectIncrementalResourcePatchOptions {
        toolchain: &tc,
        cache_dir: &cache_dir,
        source_root: root,
        min_os: "17.0",
        device_families: &dev_families,
        dev_lang: "en",
        request: &gen4_req,
        out_dir: &gen4_dir,
    })
    .expect("build Gen 4 wrong-uuid patch");
    let gen4_bad_wire = encode_resource_patch_bundle(&gen4_dir).expect("encode Gen 4 XCLRP1");

    // 7. Boot Simulator via `SimLeaseGuard` (`sim-boot` + guaranteed shutdown on `Drop`!).
    let sim_guard = SimLeaseGuard::acquire_from_env()
        .unwrap_or_else(|e| panic!("SimLeaseGuard failed to boot Shutdown simulator: {e:#}"));
    let udid = sim_guard.udid().to_string();
    let _cleanup = SimAppCleanupGuard {
        udid: udid.clone(),
        bundle_id: KERNEL_E2E_BUNDLE_ID.to_string(),
    };

    run_checked(
        Path::new("/usr/bin/xcrun"),
        &[
            "simctl".into(),
            "install".into(),
            udid.clone(),
            app_dir.display().to_string(),
        ],
        "simctl install KernelResourceE2EApp.app",
    );

    let data_container = get_simulator_app_data_container(&udid, KERNEL_E2E_BUNDLE_ID)
        .expect("resolve app data container");
    let docs_dir = data_container.join("Documents");
    let token = "xcloom-c1-kernel-e2e-token";

    // Phase 1: Launch in `en` — verify Gen 0 baseline.
    let port1 = allocate_ephemeral_port();
    let pid1 = launch_kernel_e2e_app(&udid, port1, token, "en");
    wait_for_agent_status(port1, token, Duration::from_secs(20));
    let snap0 = wait_for_live_snapshot(&docs_dir, Some(pid1), 0, Duration::from_secs(15));
    assert_eq!(snap0.pid, pid1);
    assert_eq!(snap0.phase.g1_swiftui_image_symbol, "#FF0000");
    assert_eq!(snap0.phase.g1_swiftui_color_symbol, "#FF0000");
    assert_eq!(snap0.phase.g2_uikit_image_named, "#FF0000");
    assert_eq!(snap0.phase.g2_uikit_color_named, "#FF0000");
    assert_eq!(snap0.phase.g2_image_literal, "#FF0000");
    assert_eq!(snap0.phase.g2_image_unidentified_bundle, "#808080");
    assert_eq!(snap0.phase.g3_spm_badge_literal, "#0000FF");
    assert_eq!(snap0.phase.g3_fragile_default_arg_hero, "#FF0000");
    assert_eq!(snap0.phase.g4_ns_welcome, "Baseline Welcome");
    assert_eq!(snap0.phase.g4_swift_localized_welcome, "Baseline Welcome");
    assert_eq!(snap0.phase.g4_ns_removable_tip, "Baseline Tip");
    assert_eq!(snap0.phase.g4_ns_other_shared, "Baseline Other Shared");

    // Phase 2: Live in-process Gen 1 apply via HTTP `POST /reload_resources` — PID MUST NOT CHANGE!
    let (st1, body1) = http_request_loopback(
        port1,
        "POST",
        "/reload_resources",
        token,
        Some("application/octet-stream"),
        &gen1_wire,
    )
    .expect("POST /reload_resources gen 1");
    assert_eq!(st1, 200, "Gen 1 apply failed: {body1}");
    assert_eq!(body1["ok"].as_bool(), Some(true));
    assert_eq!(body1["generation"].as_u64(), Some(1));
    assert_eq!(body1["persisted"].as_bool(), Some(true));
    assert_eq!(body1["pid"].as_i64(), Some(i64::from(pid1)));

    let snap1 = wait_for_live_snapshot(&docs_dir, Some(pid1), 1, Duration::from_secs(15));
    assert_eq!(
        snap1.pid, pid1,
        "Gen 1 must apply in-process with unchanged PID"
    );
    assert_eq!(snap1.phase.g1_swiftui_image_symbol, "#00FF00");
    assert_eq!(snap1.phase.g1_swiftui_color_symbol, "#00FF00");
    assert_eq!(snap1.phase.g1_swiftui_nested_symbol, "#00FF00");
    assert_eq!(snap1.phase.g1_uikit_image_resource, "#00FF00");
    assert_eq!(snap1.phase.g1_uikit_color_resource, "#00FF00");
    assert_eq!(snap1.phase.g1_unpatched_image_symbol, "#00FFFF");
    assert_eq!(snap1.phase.g2_image_literal, "#00FF00");
    assert_eq!(snap1.phase.g2_color_literal, "#00FF00");
    assert_eq!(snap1.phase.g2_uikit_image_named, "#00FF00");
    assert_eq!(snap1.phase.g2_uikit_color_named, "#00FF00");
    assert_eq!(snap1.phase.g2_onscreen_hero_pixel, "#00FF00");
    assert_eq!(snap1.phase.g2_onscreen_brand_pixel, "#00FF00");
    assert_eq!(snap1.phase.g2_image_unidentified_bundle, "#808080");
    assert_eq!(snap1.phase.g3_fragile_default_arg_hero, "#00FF00");
    assert_eq!(snap1.phase.g3_fragile_inlinable_brand, "#00FF00");
    assert_eq!(snap1.phase.g4_ns_welcome, "Patched Welcome Gen1");
    assert_eq!(
        snap1.phase.g4_swift_localized_welcome,
        "Patched Welcome Gen1"
    );
    assert_eq!(snap1.phase.g4_ns_removable_tip, "Patched Tip Gen1");
    assert_eq!(snap1.phase.g4_swift_localized_tip, "Patched Tip Gen1");
    assert_eq!(snap1.phase.g4_ns_main_shared, "Baseline Main Shared");
    assert_eq!(snap1.phase.g4_ns_other_shared, "Patched Other Gen1");
    assert_eq!(
        snap1.phase.g4_swift_localized_other_shared,
        "Patched Other Gen1"
    );
    assert_eq!(snap1.phase.g4_ns_plural_1, "1 patched item");
    assert_eq!(snap1.phase.g4_ns_plural_3, "3 patched items");

    // Phase 3: Live in-process Gen 2 apply with TOMBSTONE deletion (HeroIcon + removable_tip) — PID UNCHANGED!
    let (st2, body2) = http_request_loopback(
        port1,
        "POST",
        "/reload_resources",
        token,
        Some("application/octet-stream"),
        &gen2_wire,
    )
    .expect("POST /reload_resources gen 2");
    assert_eq!(st2, 200, "Gen 2 apply failed: {body2}");
    assert_eq!(body2["ok"].as_bool(), Some(true));
    assert_eq!(body2["generation"].as_u64(), Some(2));
    assert_eq!(body2["persisted"].as_bool(), Some(true));
    assert_eq!(body2["pid"].as_i64(), Some(i64::from(pid1)));

    let snap2 = wait_for_live_snapshot(&docs_dir, Some(pid1), 2, Duration::from_secs(15));
    assert_eq!(
        snap2.pid, pid1,
        "Gen 2 must apply in-process with unchanged PID"
    );
    // Tombstoned HeroIcon & removable_tip MUST revert cleanly to Gen 0 baseline!
    assert_eq!(snap2.phase.g1_swiftui_image_symbol, "#FF0000");
    assert_eq!(snap2.phase.g2_image_literal, "#FF0000");
    assert_eq!(snap2.phase.g2_uikit_image_named, "#FF0000");
    assert_eq!(snap2.phase.g3_fragile_default_arg_hero, "#FF0000");
    assert_eq!(snap2.phase.g4_ns_removable_tip, "Baseline Tip");
    assert_eq!(snap2.phase.g4_swift_localized_tip, "Baseline Tip");
    // Non-tombstoned assets & Gen 2 updates MUST stay active!
    assert_eq!(snap2.phase.g1_swiftui_color_symbol, "#00FF00");
    assert_eq!(snap2.phase.g2_uikit_color_named, "#00FF00");
    assert_eq!(snap2.phase.g3_spm_badge_literal, "#FFFF00");
    assert_eq!(snap2.phase.g3_spm_badge_symbol, "#FFFF00");
    assert_eq!(snap2.phase.g3_spm_tint_literal, "#FFA500");
    assert_eq!(snap2.phase.g4_ns_welcome, "Patched Welcome Gen2");
    assert_eq!(
        snap2.phase.g4_swift_localized_welcome,
        "Patched Welcome Gen2"
    );
    assert_eq!(
        snap2.phase.g4_fragile_default_arg_welcome,
        "Patched Welcome Gen2"
    );

    // Phase 4: Live in-process Gen 3 apply (REAL `plan_and_build_direct_resource_patch`, Table-scope!) — PID UNCHANGED!
    let (st3, body3) = http_request_loopback(
        port1,
        "POST",
        "/reload_resources",
        token,
        Some("application/octet-stream"),
        &gen3_wire,
    )
    .expect("POST /reload_resources gen 3");
    assert_eq!(st3, 200, "Gen 3 apply failed: {body3}");
    assert_eq!(body3["ok"].as_bool(), Some(true));
    assert_eq!(body3["generation"].as_u64(), Some(3));
    assert_eq!(body3["persisted"].as_bool(), Some(true));
    assert_eq!(body3["pid"].as_i64(), Some(i64::from(pid1)));

    let snap3 = wait_for_live_snapshot(&docs_dir, Some(pid1), 3, Duration::from_secs(15));
    assert_eq!(
        snap3.pid, pid1,
        "Gen 3 must apply in-process with unchanged PID"
    );
    // Table-scope `.xcstrings` Gen 3 MUST supersede older Key-scope Gen 2 `"Patched Welcome Gen2"`!
    assert_eq!(snap3.phase.g4_ns_welcome, "Patched Welcome TableGen3");
    assert_eq!(
        snap3.phase.g4_swift_localized_welcome,
        "Patched Welcome TableGen3"
    );
    assert_eq!(
        snap3.phase.g4_fragile_default_arg_welcome,
        "Patched Welcome TableGen3"
    );
    // Table-scope `.strings` tombstone MUST revert `en` `Other.strings` back to baseline!
    assert_eq!(snap3.phase.g4_ns_other_shared, "Baseline Other Shared");
    assert_eq!(
        snap3.phase.g4_swift_localized_other_shared,
        "Baseline Other Shared"
    );
    // Unpatched keys and `.stringsdict` plurals remain cleanly resolved!
    assert_eq!(snap3.phase.g4_ns_removable_tip, "Baseline Tip");
    assert_eq!(snap3.phase.g4_ns_main_shared, "Baseline Main Shared");
    assert_eq!(snap3.phase.g4_ns_plural_1, "1 gen2 item");
    assert_eq!(snap3.phase.g4_ns_plural_3, "3 gen2 items");
    // Prior active assets remain intact!
    assert_eq!(snap3.phase.g1_swiftui_color_symbol, "#00FF00");
    assert_eq!(snap3.phase.g3_spm_badge_literal, "#FFFF00");

    // Phase 5: Mismatched `baseline_code_uuid` (Gen 4) MUST be rejected with HTTP 422 `invalid_baseline_code_uuid`!
    let (st4, body4) = http_request_loopback(
        port1,
        "POST",
        "/reload_resources",
        token,
        Some("application/octet-stream"),
        &gen4_bad_wire,
    )
    .expect("POST /reload_resources gen 4 bad uuid");
    assert_eq!(
        st4, 422,
        "mismatched baseline_code_uuid must return 422: {body4}"
    );
    assert_eq!(body4["ok"].as_bool(), Some(false));
    assert_eq!(
        body4["error_kind"].as_str(),
        Some("invalid_baseline_code_uuid")
    );

    // Phase 6: Cold relaunch persistence (terminate + relaunch with NEW PID, zero push -> A2 store auto-replays Gen 3!)
    run_checked(
        Path::new("/usr/bin/xcrun"),
        &[
            "simctl".into(),
            "terminate".into(),
            udid.clone(),
            KERNEL_E2E_BUNDLE_ID.into(),
        ],
        "simctl terminate before cold relaunch",
    );
    let port2 = allocate_ephemeral_port();
    let pid2 = launch_kernel_e2e_app(&udid, port2, token, "en");
    assert_ne!(pid2, pid1, "cold relaunch must spawn a brand new PID");
    wait_for_agent_status(port2, token, Duration::from_secs(20));
    let snap_relaunch_en =
        wait_for_live_snapshot(&docs_dir, Some(pid2), 0, Duration::from_secs(15));
    assert_eq!(snap_relaunch_en.pid, pid2);
    assert_eq!(snap_relaunch_en.phase.g1_swiftui_image_symbol, "#FF0000");
    assert_eq!(snap_relaunch_en.phase.g1_swiftui_color_symbol, "#00FF00");
    assert_eq!(snap_relaunch_en.phase.g2_uikit_color_named, "#00FF00");
    assert_eq!(snap_relaunch_en.phase.g3_spm_badge_literal, "#FFFF00");
    assert_eq!(
        snap_relaunch_en.phase.g4_ns_welcome,
        "Patched Welcome TableGen3"
    );
    assert_eq!(
        snap_relaunch_en.phase.g4_swift_localized_welcome,
        "Patched Welcome TableGen3"
    );
    assert_eq!(snap_relaunch_en.phase.g4_ns_removable_tip, "Baseline Tip");
    assert_eq!(
        snap_relaunch_en.phase.g4_ns_other_shared,
        "Baseline Other Shared"
    );
    assert_eq!(
        snap_relaunch_en.phase.g4_swift_localized_other_shared,
        "Baseline Other Shared"
    );

    let store_root = data_container.join("Library/Application Support/XCLoomHotKernel/store");
    let res_layers_dir = store_root.join("res_layers");
    let list_layer_dirs = || -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&res_layers_dir)
            .unwrap_or_else(|e| panic!("read {}: {e}", res_layers_dir.display()))
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let layers_after_en = list_layer_dirs();
    assert!(
        !layers_after_en.is_empty(),
        "A2 store/res_layers must contain CAS materialized layers"
    );

    // Phase 7: Cold relaunch in `zh-Hans` verifying Gen 3 Table-scope + preserved `zh-Hans` `Other.strings`!
    run_checked(
        Path::new("/usr/bin/xcrun"),
        &[
            "simctl".into(),
            "terminate".into(),
            udid.clone(),
            KERNEL_E2E_BUNDLE_ID.into(),
        ],
        "simctl terminate before zh-Hans cold relaunch",
    );
    let port3 = allocate_ephemeral_port();
    let pid3 = launch_kernel_e2e_app(&udid, port3, token, "zh-Hans");
    assert_ne!(pid3, pid2);
    wait_for_agent_status(port3, token, Duration::from_secs(20));
    let snap_relaunch_zh =
        wait_for_live_snapshot(&docs_dir, Some(pid3), 0, Duration::from_secs(15));
    assert_eq!(snap_relaunch_zh.pid, pid3);
    assert_eq!(snap_relaunch_zh.phase.g4_ns_welcome, "热更新表级欢迎 Gen3");
    assert_eq!(
        snap_relaunch_zh.phase.g4_swift_localized_welcome,
        "热更新表级欢迎 Gen3"
    );
    assert_eq!(
        snap_relaunch_zh.phase.g4_ns_zh_only_note,
        "中文热更新备注 Gen3"
    );
    assert_eq!(
        snap_relaunch_zh.phase.g4_swift_localized_zh_only_note,
        "中文热更新备注 Gen3"
    );
    assert_eq!(snap_relaunch_zh.phase.g4_ns_removable_tip, "基线提示");
    assert_eq!(snap_relaunch_zh.phase.g4_swift_localized_tip, "基线提示");
    assert_eq!(snap_relaunch_zh.phase.g4_ns_plural_3, "3 个二期项目");
    assert_eq!(snap_relaunch_zh.phase.g4_ns_main_shared, "基线主表标题");
    assert_eq!(
        snap_relaunch_zh.phase.g4_ns_other_shared,
        "热更新其他表 Gen1"
    );

    // Phase 8: Cold relaunch in `es-419` verifying exact regional `.lproj` routing (NO `es` prefix misrouting!).
    run_checked(
        Path::new("/usr/bin/xcrun"),
        &[
            "simctl".into(),
            "terminate".into(),
            udid.clone(),
            KERNEL_E2E_BUNDLE_ID.into(),
        ],
        "simctl terminate before es-419 cold relaunch",
    );
    let port4 = allocate_ephemeral_port();
    let pid4 = launch_kernel_e2e_app(&udid, port4, token, "es-419");
    assert_ne!(pid4, pid3);
    wait_for_agent_status(port4, token, Duration::from_secs(20));
    let snap_relaunch_es419 =
        wait_for_live_snapshot(&docs_dir, Some(pid4), 0, Duration::from_secs(15));
    assert_eq!(snap_relaunch_es419.pid, pid4);
    assert_eq!(
        snap_relaunch_es419.phase.g4_ns_welcome,
        "Patched ES-419 Regional"
    );
    assert_eq!(
        snap_relaunch_es419.phase.g4_swift_localized_welcome,
        "Patched ES-419 Regional"
    );

    // Verify repeated cold launches NEVER duplicate `store/res_layers/` or create `res_replay_*` dirs.
    let layers_after_es419 = list_layer_dirs();
    assert_eq!(
        layers_after_es419, layers_after_en,
        "cold relaunches must reuse CAS store/res_layers without creating new dirs"
    );
    let gens_dir = store_root.join("generations");
    assert!(
        gens_dir.is_dir(),
        "expected A2 store generations directory at {}",
        gens_dir.display()
    );
    let rd = fs::read_dir(&gens_dir)
        .unwrap_or_else(|e| panic!("reading generations dir {}: {e}", gens_dir.display()));
    let mut gen_count = 0usize;
    for gen_ent in rd {
        let gen_ent = gen_ent.expect("generations dir entry");
        if gen_ent.path().is_dir() {
            gen_count += 1;
            let sub_rd = fs::read_dir(gen_ent.path()).unwrap_or_else(|e| {
                panic!("reading generation dir {}: {e}", gen_ent.path().display())
            });
            for child in sub_rd {
                let child = child.expect("generation child entry");
                let name = child.file_name().to_string_lossy().into_owned();
                assert!(
                    !name.starts_with("res_"),
                    "unexpected legacy/replay dir under generations: {}",
                    child.path().display()
                );
            }
        }
    }
    assert!(
        gen_count >= 1,
        "expected at least one persisted A2 generation directory under {}",
        gens_dir.display()
    );

    eprintln!(
        "=== PRODUCTION libXCLoomHotKernel.dylib E2E SIMULATOR ORACLE PASS ===\n\
         UUID={real_baseline_uuid} | live PID={pid1} (Gen0->Gen1->Gen2->Gen3-Table->Gen4-422) | relaunch en PID={pid2} | zh-Hans PID={pid3} | es-419 PID={pid4} | res_layers={}",
        layers_after_es419.len()
    );
}
