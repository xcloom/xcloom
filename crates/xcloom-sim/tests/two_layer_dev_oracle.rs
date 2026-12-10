//! T1 compiled end-to-end carrier oracle for opt-in two-layer `.dev`:
//! 1. Builds a real mixed Swift + ObjC two-layer `.app` bundle (thin launcher stub with zero
//!    Gen-0 `LC_LOAD_DYLIB` + `-dynamiclib -Wl,-alias,_main,_xcloom_app_main -Wl,-dead_strip` +
//!    `EXPORTED_SYMBOLS_FILE` preserving `_xcloom_app_main` + embedded third-party framework
//!    `ThirdParty.framework`), signs all binaries, and verifies `otool -L` and
//!    `xcloom_core::macho::resolve_app_code_uuid`.
//! 2. Without stamping `XCLoomBundleBuildId` in `Info.plist`, executes real launches across
//!    Gen-0 -> Gen-1 (staged in `Application Support/XCLoomHotKernel/store/`) -> 3-crash rollback
//!    (Gen-2 -> Gen-1 and Gen-3 -> Gen-0, calling `beginColdLaunchReplay` on every boot to prove
//!    single-shot crash accounting via `pendingTwoLayerLaunchPlan`) -> corrupt/missing staged
//!    dylib fallback -> loaded staged dylib missing `_xcloom_app_main` (`_exit(1)` + clean next
//!    launch on Gen-0). Verifies `XCLoomColdLaunchBranchConfig.currentHostMachOUUID()` matches
//!    the active code dylib's exact `LC_UUID` and exact `Bundle(for:) == Bundle.main` object
//!    identity for pure Swift, generic Swift `GenericModel<Int>`, Swift `@objc`, and ObjC classes
//!    while keeping `NSString`, `ThirdPartySwift`, and `ThirdPartyObjc` != `Bundle.main`.
//! 3. Exercises a kernel-free thin stub (zero `libswiftCore` in `otool -L`) proving
//!    `xcloom_post_get_image_name_hook` sits above `libswiftCore` loaded during `dlopen`.
//! 4. Compiles `XCLOOM_TWO_LAYER_STUB_C` (`-Wall -Wextra -Werror`) and a mixed Swift + ObjC
//!    aliased code dylib against the real `iphonesimulator` arm64 SDK.
#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;
use xcloom_core::macho::{
    parse_macho_uuids, resolve_app_code_uuid, scan_macho_archive_or_object_symbols_file,
    select_primary_macho_uuid, ObservedAppLayout, XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY,
};
use xcloom_core::process_guard::output_within;
use xcloom_pack::generation_store::{GenerationManifest, HeadState, RollbackStage};
use xcloom_sim::device_agent_sources::{
    XCLOOM_CRASH_RECORDER_C, XCLOOM_HOT_KERNEL_SWIFT, XCLOOM_TWO_LAYER_STUB_C,
};

const TOOL_TIMEOUT: Duration = Duration::from_secs(120);
const RUN_TIMEOUT: Duration = Duration::from_secs(30);

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn run_checked(cmd: Command, label: &str) -> Output {
    let out = output_within(cmd, TOOL_TIMEOUT, true, label)
        .unwrap_or_else(|e| panic!("{label}: failed to execute: {e:#}"));
    assert!(
        out.status.success(),
        "{label} failed ({}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn sdk_path(sdk: &str) -> String {
    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.args(["--sdk", sdk, "--show-sdk-path"]);
    let out = run_checked(cmd, &format!("xcrun --sdk {sdk} --show-sdk-path"));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn adhoc_sign(path: &Path) {
    let mut cmd = Command::new("/usr/bin/codesign");
    cmd.args(["--force", "--sign", "-"]).arg(path);
    let _ = run_checked(cmd, &format!("codesign {}", path.display()));
}

fn otool_linked_dylibs(path: &Path) -> Vec<String> {
    let mut cmd = Command::new("/usr/bin/otool");
    cmd.arg("-L").arg(path);
    let out = run_checked(cmd, &format!("otool -L {}", path.display()));
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next().map(str::to_string))
        .collect()
}

struct BuiltFramework {
    binary_path: PathBuf,
    swiftmodule_dir: PathBuf,
}

fn compile_macos_third_party_framework(work: &Path, frameworks_dir: &Path) -> BuiltFramework {
    let fw_root = frameworks_dir.join("ThirdParty.framework");
    let ver_a = fw_root.join("Versions/A");
    let res_dir = ver_a.join("Resources");
    fs::create_dir_all(&res_dir).unwrap();
    let info_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>ThirdParty</string>
    <key>CFBundleIdentifier</key>
    <string>dev.xcloom.thirdparty</string>
    <key>CFBundlePackageType</key>
    <string>FMWK</string>
</dict>
</plist>
"#;
    fs::write(res_dir.join("Info.plist"), info_plist).unwrap();

    let src = work.join("ThirdParty.swift");
    fs::write(
        &src,
        r#"import Foundation

public final class ThirdPartySwift {
    public init() {}
}

@objc public final class ThirdPartyObjc: NSObject {}
"#,
    )
    .unwrap();

    let mod_dir = work.join("third_party_mod");
    fs::create_dir_all(&mod_dir).unwrap();
    let bin = ver_a.join("ThirdParty");

    let mut swiftc = Command::new("/usr/bin/xcrun");
    swiftc
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-swift-version",
            "6",
            "-target",
            "arm64-apple-macos14.0",
            "-emit-library",
            "-emit-module",
            "-emit-module-path",
        ])
        .arg(mod_dir.join("ThirdParty.swiftmodule"))
        .args([
            "-parse-as-library",
            "-module-name",
            "ThirdParty",
            "-Xlinker",
            "-install_name",
            "-Xlinker",
            "@rpath/ThirdParty.framework/Versions/A/ThirdParty",
            "-framework",
            "Foundation",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&bin);
    let _ = run_checked(swiftc, "swiftc compile ThirdParty.framework");
    adhoc_sign(&bin);

    symlink("A", fw_root.join("Versions/Current")).unwrap();
    symlink("Versions/Current/ThirdParty", fw_root.join("ThirdParty")).unwrap();
    symlink("Versions/Current/Resources", fw_root.join("Resources")).unwrap();
    adhoc_sign(&fw_root);

    BuiltFramework {
        binary_path: bin,
        swiftmodule_dir: mod_dir,
    }
}

fn compile_macos_hot_kernel_dylib(work: &Path, out_dylib: &Path) -> PathBuf {
    let crash_c = work.join("xcloom_crash_recorder.c");
    let crash_o = work.join("xcloom_crash_recorder.o");
    fs::write(&crash_c, XCLOOM_CRASH_RECORDER_C.as_bytes()).unwrap();

    let mut cc = Command::new("/usr/bin/xcrun");
    cc.args([
        "--sdk",
        "macosx",
        "clang",
        "-target",
        "arm64-apple-macos14.0",
        "-O2",
        "-fblocks",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-c",
    ])
    .arg(&crash_c)
    .arg("-o")
    .arg(&crash_o);
    let _ = run_checked(cc, "clang compile xcloom_crash_recorder.c (macos)");

    let kernel_swift = work.join("XCLoomHotKernel.swift");
    fs::write(&kernel_swift, XCLOOM_HOT_KERNEL_SWIFT.as_bytes()).unwrap();
    let mod_dir = work.join("hot_kernel_mod");
    fs::create_dir_all(&mod_dir).unwrap();

    let mut swiftc = Command::new("/usr/bin/xcrun");
    swiftc
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-swift-version",
            "6",
            "-target",
            "arm64-apple-macos14.0",
            "-DDEBUG",
            "-Onone",
            "-emit-library",
            "-emit-module",
            "-emit-module-path",
        ])
        .arg(mod_dir.join("XCLoomHotKernel.swiftmodule"))
        .args([
            "-parse-as-library",
            "-module-name",
            "XCLoomHotKernel",
            "-Xlinker",
            "-install_name",
            "-Xlinker",
            "@executable_path/../Frameworks/libXCLoomHotKernel.dylib",
            "-lobjc",
            "-framework",
            "CoreFoundation",
            "-framework",
            "Foundation",
        ])
        .arg(&kernel_swift)
        .arg(&crash_o)
        .arg("-o")
        .arg(out_dylib);
    let _ = run_checked(swiftc, "swiftc compile libXCLoomHotKernel.dylib (macos)");
    adhoc_sign(out_dylib);
    mod_dir
}

#[derive(Clone, Copy)]
enum CarrierVariant {
    Normal(&'static str),
    EarlyExit { banner: &'static str, code: i32 },
}

struct KernelLinkRef<'a> {
    dylib_path: &'a Path,
    swiftmodule_dir: &'a Path,
}

fn compile_macos_code_dylib(
    work: &Path,
    tag: &str,
    variant: CarrierVariant,
    third_party: &BuiltFramework,
    kernel_ref: Option<KernelLinkRef<'_>>,
    out_dylib: &Path,
) -> Vec<u8> {
    let dir = work.join(format!("code_{tag}"));
    fs::create_dir_all(&dir).unwrap();
    let mac_sdk = sdk_path("macosx");

    // ObjC helper class + bridging header asserting exact NSBundle identity.
    let objc_h = dir.join("ObjcHelper.h");
    fs::write(
        &objc_h,
        r#"#import <Foundation/Foundation.h>
@interface ObjcHelper : NSObject
+ (BOOL)bundleIdentityMatchesMain;
+ (BOOL)nsStringBundleMatchesMain;
@end
"#,
    )
    .unwrap();

    let objc_m = dir.join("ObjcHelper.m");
    fs::write(
        &objc_m,
        r#"#import "ObjcHelper.h"
@implementation ObjcHelper
+ (BOOL)bundleIdentityMatchesMain {
    NSBundle *clsBundle = [NSBundle bundleForClass:[self class]];
    NSBundle *mainBundle = [NSBundle mainBundle];
    return clsBundle == mainBundle && [clsBundle isEqual:mainBundle];
}
+ (BOOL)nsStringBundleMatchesMain {
    NSBundle *strBundle = [NSBundle bundleForClass:[NSString class]];
    NSBundle *mainBundle = [NSBundle mainBundle];
    return strBundle == mainBundle || [strBundle isEqual:mainBundle];
}
@end
"#,
    )
    .unwrap();

    let objc_o = dir.join("ObjcHelper.o");
    let mut cc = Command::new("/usr/bin/xcrun");
    cc.args([
        "--sdk",
        "macosx",
        "clang",
        "-target",
        "arm64-apple-macos14.0",
        "-fobjc-arc",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-c",
    ])
    .arg(&objc_m)
    .arg("-o")
    .arg(&objc_o);
    let _ = run_checked(cc, &format!("clang compile ObjcHelper.m ({tag})"));

    // Pure Swift class, generic Swift class, and @objc NSObject subclass.
    let model_swift = dir.join("AppModel.swift");
    fs::write(
        &model_swift,
        r#"import Foundation

public final class PureSwiftModel {}

public final class GenericModel<T> {
    public let value: T
    public init(_ value: T) { self.value = value }
}

@objc public final class ObjcSwiftModel: NSObject {}

@_cdecl("xcloom_carrier_kept_export")
public func xcloomCarrierKeptExport() -> Int32 { 7 }
"#,
    )
    .unwrap();

    let with_kernel = kernel_ref.is_some();
    let kernel_import = if with_kernel {
        "import XCLoomHotKernel\n"
    } else {
        ""
    };
    let kernel_normal_probe = if with_kernel {
        r#"
        let hostMachOUuid = XCLoomColdLaunchBranchConfig.currentHostMachOUUID() ?? ""
        let activeBuildId = XCLoomHotPatchChainStore.shared.activeTwoLayerBundleBuildId ?? ""
        let replay = XCLoomHotPatchChainStore.shared.beginColdLaunchReplay(
            baselineUuid: hostMachOUuid,
            bundleBuildId: activeBuildId
        )
"#
    } else {
        r#"
        let hostMachOUuid = ""
        let activeBuildId = ""
        let replayActiveGenId: UInt64 = 0
        let replayCrashCount = 0
"#
    };
    let kernel_normal_fields = if with_kernel {
        r#"
            "host_macho_uuid": hostMachOUuid,
            "active_two_layer_build_id": activeBuildId,
            "replay_active_gen_id": replay.activeGenId,
            "replay_crash_count": replay.crashCount,
            "replay_rolled_back": replay.rolledBackDueToCrashes,
"#
    } else {
        r#"
            "host_macho_uuid": hostMachOUuid,
            "active_two_layer_build_id": activeBuildId,
            "replay_active_gen_id": replayActiveGenId,
            "replay_crash_count": replayCrashCount,
            "replay_rolled_back": false,
"#
    };
    let kernel_crash_probe = if with_kernel {
        r#"
        let hostMachOUuid = XCLoomColdLaunchBranchConfig.currentHostMachOUUID() ?? ""
        let activeBuildId = XCLoomHotPatchChainStore.shared.activeTwoLayerBundleBuildId ?? ""
        _ = XCLoomHotPatchChainStore.shared.beginColdLaunchReplay(
            baselineUuid: hostMachOUuid,
            bundleBuildId: activeBuildId
        )
"#
    } else {
        ""
    };

    let main_body = match variant {
        CarrierVariant::Normal(banner) => format!(
            r#"import Foundation
import Darwin
import ThirdParty
{kernel_import}
@main
struct CarrierApp {{
    static func main() {{
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        typealias ActiveGenFn = @convention(c) () -> UInt64
        typealias ActivePathFn = @convention(c) () -> UnsafePointer<CChar>?
        typealias MarkHealthyFn = @convention(c) (UInt64) -> Int32

        let activeGen: UInt64 = {{
            guard let sym = dlsym(rtldDefault, "xcloom_two_layer_active_gen_id") else {{ return 0 }}
            return unsafeBitCast(sym, to: ActiveGenFn.self)()
        }}()
        let activePath: String = {{
            guard let sym = dlsym(rtldDefault, "xcloom_two_layer_active_code_path"),
                  let ptr = unsafeBitCast(sym, to: ActivePathFn.self)() else {{ return "" }}
            return String(cString: ptr)
        }}()
        {kernel_normal_probe}
        var markedHealthy = false
        if activeGen > 0, let sym = dlsym(rtldDefault, "xcloom_two_layer_mark_healthy") {{
            markedHealthy = unsafeBitCast(sym, to: MarkHealthyFn.self)(activeGen) == 1
        }}

        let genInstance = GenericModel<Int>(42)
        _ = genInstance.value
        let pureEq = Bundle(for: PureSwiftModel.self) == Bundle.main
        let genericEq = Bundle(for: GenericModel<Int>.self) == Bundle.main
        let objcSwiftEq = Bundle(for: ObjcSwiftModel.self) == Bundle.main
        let objcHelperEq = ObjcHelper.bundleIdentityMatchesMain()
        let nsStringEq = Bundle(for: NSString.self) == Bundle.main
        let objcNsStringEq = ObjcHelper.nsStringBundleMatchesMain()
        let thirdPartySwiftEq = Bundle(for: ThirdPartySwift.self) == Bundle.main
        let thirdPartyObjcEq = Bundle(for: ThirdPartyObjc.self) == Bundle.main

        let report: [String: Any] = [
            "banner": "{banner}",
            "active_gen_id": activeGen,
            "active_code_path": activePath,
            "marked_healthy": markedHealthy,
            "main_bundle_path": Bundle.main.bundlePath,
            "pure_swift_bundle_eq_main": pureEq,
            "generic_swift_bundle_eq_main": genericEq,
            "objc_swift_bundle_eq_main": objcSwiftEq,
            "objc_helper_bundle_eq_main": objcHelperEq,
            "nsstring_bundle_eq_main": nsStringEq,
            "objc_nsstring_bundle_eq_main": objcNsStringEq,
            "third_party_swift_bundle_eq_main": thirdPartySwiftEq,
            "third_party_objc_bundle_eq_main": thirdPartyObjcEq,
            {kernel_normal_fields}
        ]
        let data = try! JSONSerialization.data(withJSONObject: report, options: [.sortedKeys])
        print(String(data: data, encoding: .utf8)!)
    }}
}}
"#
        ),
        CarrierVariant::EarlyExit { banner, code } => format!(
            r#"import Foundation
import Darwin
import ThirdParty
{kernel_import}
@main
struct CarrierApp {{
    static func main() {{
        _ = ThirdPartySwift()
        {kernel_crash_probe}
        let msg = "{banner}\n"
        _ = msg.withCString {{ ptr in Darwin.write(STDOUT_FILENO, ptr, strlen(ptr)) }}
        Darwin._exit({code})
    }}
}}
"#
        ),
    };
    let main_swift = dir.join("Main.swift");
    fs::write(&main_swift, main_body).unwrap();

    // Compile per-file `.o` via swiftc -frontend (matching Direct Engine without
    // `-entry-point-function-name` or forced `-parse-as-library`).
    let model_o = dir.join("AppModel.o");
    let main_o = dir.join("Main.o");
    for (primary, out_o) in [(&model_swift, &model_o), (&main_swift, &main_o)] {
        let mut sc = Command::new("/usr/bin/xcrun");
        sc.args([
            "swiftc",
            "-frontend",
            "-c",
            "-sdk",
            &mac_sdk,
            "-target",
            "arm64-apple-macos14.0",
            "-module-name",
            "Carrier",
            "-I",
        ])
        .arg(&third_party.swiftmodule_dir);
        if let Some(ref kref) = kernel_ref {
            sc.arg("-I").arg(kref.swiftmodule_dir);
        }
        sc.arg("-import-objc-header")
            .arg(&objc_h)
            .arg("-primary-file")
            .arg(primary)
            .arg(if primary == &model_swift {
                &main_swift
            } else {
                &model_swift
            })
            .arg("-o")
            .arg(out_o);
        let _ = run_checked(sc, &format!("swiftc -frontend compile {tag}"));
    }

    // Exercise EXPORTED_SYMBOLS_FILE + `-Wl,-exported_symbol,_xcloom_app_main` + `-Wl,-dead_strip`.
    let exports_txt = dir.join("exports.txt");
    fs::write(&exports_txt, "_xcloom_carrier_kept_export\n").unwrap();

    let mut link = Command::new("/usr/bin/xcrun");
    link.args([
        "--sdk",
        "macosx",
        "clang",
        "-target",
        "arm64-apple-macos14.0",
        "-dynamiclib",
        "-L",
        &format!("{mac_sdk}/usr/lib/swift"),
        "-Wl,-install_name,@executable_path/Carrier.xcloom.dylib",
        "-Wl,-rpath,@loader_path/../Frameworks",
        "-Wl,-alias,_main,_xcloom_app_main",
        "-Wl,-dead_strip",
        "-Wl,-exported_symbols_list",
    ])
    .arg(&exports_txt)
    .args([
        "-Wl,-exported_symbol,_xcloom_app_main",
        "-framework",
        "Foundation",
        "-lobjc",
    ])
    .arg(&third_party.binary_path);
    if let Some(ref kref) = kernel_ref {
        link.arg(kref.dylib_path);
    }
    link.arg(&objc_o)
        .arg(&model_o)
        .arg(&main_o)
        .arg("-o")
        .arg(out_dylib);
    let _ = run_checked(link, &format!("clang link code dylib ({tag})"));
    adhoc_sign(out_dylib);
    fs::read(out_dylib).unwrap()
}

fn compile_macos_dylib_missing_entry(work: &Path, out_dylib: &Path) -> Vec<u8> {
    let src = work.join("no_entry.c");
    fs::write(&src, "int xcloom_dummy_no_entry(void) { return 1; }\n").unwrap();
    let mut cc = Command::new("/usr/bin/xcrun");
    cc.args([
        "--sdk",
        "macosx",
        "clang",
        "-target",
        "arm64-apple-macos14.0",
        "-dynamiclib",
        "-Wl,-install_name,@rpath/Carrier.xcloom.dylib",
    ])
    .arg(&src)
    .arg("-o")
    .arg(out_dylib);
    let _ = run_checked(cc, "clang link dylib missing xcloom_app_main");
    adhoc_sign(out_dylib);
    fs::read(out_dylib).unwrap()
}

fn write_store_object(store_dir: &Path, bytes: &[u8]) -> String {
    let sha = sha256_hex(bytes);
    let obj_dir = store_dir.join("objects");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::write(obj_dir.join(&sha), bytes).unwrap();
    sha
}

fn install_store_generation(
    store_dir: &Path,
    bundle_build_id: &str,
    gen_id: u64,
    parent_gen_id: Option<u64>,
    last_healthy_gen: u64,
    code_object_sha: &str,
    code_uuid: Option<String>,
) {
    let gen_dir = store_dir.join("generations").join(gen_id.to_string());
    fs::create_dir_all(&gen_dir).unwrap();
    let manifest = GenerationManifest {
        schema_version: 1,
        gen_id,
        parent_gen_id,
        bundle_build_id: bundle_build_id.to_string(),
        code_object_sha: Some(code_object_sha.to_string()),
        code_uuid,
        resource_object_sha: None,
        patch_shas: Vec::new(),
        patch_links: Vec::new(),
    };
    fs::write(
        gen_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let head = HeadState {
        schema_version: 1,
        bundle_build_id: bundle_build_id.to_string(),
        current_gen: gen_id,
        last_healthy_gen,
        launch_crash_count: 0,
        rollback_stage: RollbackStage::None,
        max_crashes_before_rollback: 3,
        boot_in_progress: false,
        next_gen_id: gen_id + 1,
    };
    fs::write(
        store_dir.join("HEAD.json"),
        serde_json::to_vec_pretty(&head).unwrap(),
    )
    .unwrap();
}

fn read_store_head(store_dir: &Path) -> HeadState {
    let raw = fs::read(store_dir.join("HEAD.json")).expect("read HEAD.json");
    serde_json::from_slice(&raw).expect("parse HEAD.json")
}

fn launch_carrier(stub_exec: &Path, state_dir: Option<&Path>) -> Output {
    let mut cmd = Command::new(stub_exec);
    if let Some(dir) = state_dir {
        cmd.env("XCLOOM_HOT_KERNEL_STATE_DIR", dir);
    }
    output_within(cmd, RUN_TIMEOUT, true, "two-layer carrier").expect("execute two-layer carrier")
}

fn parse_carrier_json(out: &Output, label: &str) -> Value {
    assert!(
        out.status.success(),
        "{label} failed ({}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .unwrap_or_else(|| panic!("{label}: expected JSON line in stdout, got:\n{stdout}"));
    serde_json::from_str(line).unwrap_or_else(|e| panic!("{label}: invalid JSON '{line}': {e}"))
}

fn assert_bundle_identity_checks(report: &Value, label: &str) {
    assert_eq!(
        report["pure_swift_bundle_eq_main"], true,
        "{label}: {report}"
    );
    assert_eq!(
        report["generic_swift_bundle_eq_main"], true,
        "{label}: {report}"
    );
    assert_eq!(
        report["objc_swift_bundle_eq_main"], true,
        "{label}: {report}"
    );
    assert_eq!(
        report["objc_helper_bundle_eq_main"], true,
        "{label}: {report}"
    );
    assert_eq!(
        report["nsstring_bundle_eq_main"], false,
        "{label}: {report}"
    );
    assert_eq!(
        report["objc_nsstring_bundle_eq_main"], false,
        "{label}: {report}"
    );
    assert_eq!(
        report["third_party_swift_bundle_eq_main"], false,
        "{label}: {report}"
    );
    assert_eq!(
        report["third_party_objc_bundle_eq_main"], false,
        "{label}: {report}"
    );
}

#[test]
fn two_layer_carrier_gen0_gen1_rollback_and_corrupt_fallback() {
    assert!(
        Path::new("/usr/bin/xcrun").is_file(),
        "oracle run requires /usr/bin/xcrun"
    );
    let td = tempfile::tempdir().unwrap();
    let work = td.path();
    let app_dir = work.join("Carrier.app");
    let macos_dir = app_dir.join("Contents/MacOS");
    let fw_dir = app_dir.join("Contents/Frameworks");
    fs::create_dir_all(&macos_dir).unwrap();
    fs::create_dir_all(&fw_dir).unwrap();

    // Intentionally omit `XCLoomBundleBuildId` from Info.plist so A2's `readMachOFileUUID`
    // drives `bundleBuildId == gen0_uuid` end-to-end!
    let code_rel = "Contents/MacOS/Carrier.xcloom.dylib";
    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>Carrier</string>
    <key>CFBundleIdentifier</key>
    <string>dev.xcloom.two-layer-carrier</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>{XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY}</key>
    <string>{code_rel}</string>
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Contents/Info.plist"), info_plist).unwrap();

    // 1. Build embedded ThirdParty.framework and libXCLoomHotKernel.dylib (+ .swiftmodule).
    let third_party = compile_macos_third_party_framework(work, &fw_dir);
    let kernel_dylib = fw_dir.join("libXCLoomHotKernel.dylib");
    let kernel_mod_dir = compile_macos_hot_kernel_dylib(work, &kernel_dylib);
    let kref = KernelLinkRef {
        dylib_path: &kernel_dylib,
        swiftmodule_dir: &kernel_mod_dir,
    };

    // 2. Build real mixed Swift + ObjC Gen-0 code dylib.
    let gen0_path = app_dir.join(code_rel);
    let _gen0_bytes = compile_macos_code_dylib(
        work,
        "gen0",
        CarrierVariant::Normal("GEN0"),
        &third_party,
        Some(KernelLinkRef {
            dylib_path: kref.dylib_path,
            swiftmodule_dir: kref.swiftmodule_dir,
        }),
        &gen0_path,
    );

    // 3. Build thin launcher stub linking ONLY libobjc + CoreFoundation + libXCLoomHotKernel.dylib.
    let stub_c = work.join("xcloom_two_layer_stub.c");
    fs::write(&stub_c, XCLOOM_TWO_LAYER_STUB_C.as_bytes()).unwrap();
    let stub_exec = macos_dir.join("Carrier");
    let mut stub_cc = Command::new("/usr/bin/xcrun");
    stub_cc
        .args([
            "--sdk",
            "macosx",
            "clang",
            "-target",
            "arm64-apple-macos14.0",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
        ])
        .arg(&stub_c)
        .arg(&kernel_dylib)
        .args([
            "-lobjc",
            "-framework",
            "CoreFoundation",
            "-Xlinker",
            "-headerpad_max_install_names",
            "-Xlinker",
            "-rpath",
            "-Xlinker",
            "@executable_path/../Frameworks",
            "-o",
        ])
        .arg(&stub_exec);
    let _ = run_checked(stub_cc, "clang compile thin launcher stub");
    adhoc_sign(&stub_exec);

    // Static check A: `otool -L` on thin stub has ZERO reference to Carrier.xcloom.dylib.
    let stub_loads = otool_linked_dylibs(&stub_exec);
    assert!(
        !stub_loads
            .iter()
            .any(|l| l.contains("Carrier.xcloom.dylib")),
        "thin stub must have ZERO LC_LOAD_DYLIB to Gen-0 code dylib, got: {stub_loads:?}"
    );

    // Static check B: `resolve_app_code_uuid` classifies XcloomTwoLayer and returns Gen-0's LC_UUID.
    let gen0_uuids = parse_macho_uuids(&gen0_path).unwrap();
    let stub_uuids = parse_macho_uuids(&stub_exec).unwrap();
    let gen0_uuid = select_primary_macho_uuid(&gen0_uuids).unwrap().uuid.clone();
    let stub_uuid = select_primary_macho_uuid(&stub_uuids).unwrap().uuid.clone();
    assert_ne!(
        gen0_uuid, stub_uuid,
        "stub and Gen-0 code dylib must have distinct LC_UUIDs"
    );

    let resolved = resolve_app_code_uuid(&app_dir).unwrap();
    assert_eq!(
        resolved.layout,
        ObservedAppLayout::XcloomTwoLayer {
            code_dylib_rel_path: code_rel.to_string(),
        }
    );
    assert_eq!(resolved.code_uuid, gen0_uuid);
    assert_eq!(resolved.code_image_path, gen0_path);

    let state_dir = work.join("ApplicationSupport/XCLoomHotKernel");
    let store_dir = state_dir.join("store");
    let stub_sha_before = sha256_hex(&fs::read(&stub_exec).unwrap());
    let gen0_sha_before = sha256_hex(&fs::read(&gen0_path).unwrap());

    // Boot 1 (Gen-0): verifies `readMachOFileUUID` bundleBuildId == gen0_uuid,
    // `currentHostMachOUUID()` == gen0_uuid, `beginColdLaunchReplay` single-shot consumption,
    // and exact `Bundle(for:) == Bundle.main` identity.
    let boot1 = parse_carrier_json(
        &launch_carrier(&stub_exec, Some(&state_dir)),
        "Boot 1 (Gen-0)",
    );
    assert_eq!(boot1["banner"], "GEN0");
    assert_eq!(boot1["active_gen_id"], 0);
    assert_eq!(boot1["active_two_layer_build_id"], gen0_uuid);
    assert_eq!(boot1["host_macho_uuid"], gen0_uuid);
    assert_eq!(boot1["replay_active_gen_id"], 0);
    assert_eq!(boot1["replay_crash_count"], 0);
    assert_bundle_identity_checks(&boot1, "Boot 1 (Gen-0)");

    // Boot 2 (Gen-1 in Application Support store keyed by Gen-0's LC_UUID):
    // same untouched .app bundle boots Gen-1 and reports Gen-1's LC_UUID!
    let gen1_stage = work.join("Carrier.gen1.xcloom.dylib");
    let gen1_bytes = compile_macos_code_dylib(
        work,
        "gen1",
        CarrierVariant::Normal("GEN1"),
        &third_party,
        Some(KernelLinkRef {
            dylib_path: kref.dylib_path,
            swiftmodule_dir: kref.swiftmodule_dir,
        }),
        &gen1_stage,
    );
    let gen1_uuids = parse_macho_uuids(&gen1_stage).unwrap();
    let gen1_uuid = select_primary_macho_uuid(&gen1_uuids).unwrap().uuid.clone();
    assert_ne!(gen1_uuid, gen0_uuid);
    assert_ne!(gen1_uuid, stub_uuid);
    let gen1_sha = write_store_object(&store_dir, &gen1_bytes);
    install_store_generation(
        &store_dir,
        &gen0_uuid,
        1,
        None,
        0,
        &gen1_sha,
        Some(gen1_uuid.clone()),
    );

    let boot2 = parse_carrier_json(
        &launch_carrier(&stub_exec, Some(&state_dir)),
        "Boot 2 (Gen-1)",
    );
    assert_eq!(boot2["banner"], "GEN1");
    assert_eq!(boot2["active_gen_id"], 1);
    assert_eq!(boot2["marked_healthy"], true);
    assert_eq!(boot2["active_two_layer_build_id"], gen0_uuid);
    assert_eq!(boot2["host_macho_uuid"], gen1_uuid);
    assert_eq!(boot2["replay_active_gen_id"], 1);
    assert_eq!(boot2["replay_crash_count"], 0);
    assert!(
        boot2["active_code_path"]
            .as_str()
            .unwrap()
            .contains("store/generations/1/code.dylib"),
        "expected Gen-1 to load from Application Support store, got: {}",
        boot2["active_code_path"]
    );
    assert_bundle_identity_checks(&boot2, "Boot 2 (Gen-1)");
    // Confirm `.app` binaries stayed completely untouched.
    assert_eq!(sha256_hex(&fs::read(&stub_exec).unwrap()), stub_sha_before);
    assert_eq!(sha256_hex(&fs::read(&gen0_path).unwrap()), gen0_sha_before);
    let head_after_gen1 = read_store_head(&store_dir);
    assert_eq!(head_after_gen1.current_gen, 1);
    assert_eq!(head_after_gen1.last_healthy_gen, 1);
    assert!(!head_after_gen1.boot_in_progress);

    // Boots 3-6 (3-crash rollback): Gen-2 calls `beginColdLaunchReplay` AND exits early 3 times.
    // Because `pendingTwoLayerLaunchPlan` is consumed single-shot, crashes are NEVER double-counted:
    // all 3 launches run Gen-2 (`launch_crash_count` reaches 0 -> 1 -> 2), and Boot 6 rolls back to Gen-1!
    let gen2_stage = work.join("Carrier.gen2.xcloom.dylib");
    let gen2_bytes = compile_macos_code_dylib(
        work,
        "gen2",
        CarrierVariant::EarlyExit {
            banner: "GEN2_CRASH",
            code: 42,
        },
        &third_party,
        Some(KernelLinkRef {
            dylib_path: kref.dylib_path,
            swiftmodule_dir: kref.swiftmodule_dir,
        }),
        &gen2_stage,
    );
    let gen2_sha = write_store_object(&store_dir, &gen2_bytes);
    install_store_generation(&store_dir, &gen0_uuid, 2, Some(1), 1, &gen2_sha, None);

    for attempt in 1..=3 {
        let out = launch_carrier(&stub_exec, Some(&state_dir));
        assert_eq!(
            out.status.code(),
            Some(42),
            "Gen-2 crash attempt {attempt} should exit with 42 (single-shot boot counting)"
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("GEN2_CRASH"),
            "Gen-2 crash attempt {attempt} should run Gen-2"
        );
        let head = read_store_head(&store_dir);
        assert_eq!(
            head.launch_crash_count,
            attempt - 1,
            "attempt {attempt} must not double-count launch_crash_count in HEAD.json"
        );
        assert!(head.boot_in_progress);
    }

    let boot6 = parse_carrier_json(
        &launch_carrier(&stub_exec, Some(&state_dir)),
        "Boot 6 (rollback Gen-2 -> Gen-1)",
    );
    assert_eq!(boot6["banner"], "GEN1");
    assert_eq!(boot6["active_gen_id"], 1);
    assert_eq!(boot6["marked_healthy"], true);
    assert_eq!(boot6["host_macho_uuid"], gen1_uuid);
    assert_eq!(boot6["replay_rolled_back"], true);
    assert_bundle_identity_checks(&boot6, "Boot 6 (rollback Gen-2 -> Gen-1)");
    let head_after_rb1 = read_store_head(&store_dir);
    assert_eq!(head_after_rb1.current_gen, 1);
    assert_eq!(head_after_rb1.last_healthy_gen, 1);
    assert!(!head_after_rb1.boot_in_progress);

    // Boots 7-10: 3 consecutive crashes with `last_healthy_gen == 0` roll back cleanly to Gen-0.
    install_store_generation(&store_dir, &gen0_uuid, 3, None, 0, &gen2_sha, None);
    for attempt in 1..=3 {
        let out = launch_carrier(&stub_exec, Some(&state_dir));
        assert_eq!(
            out.status.code(),
            Some(42),
            "Gen-3 crash attempt {attempt} should exit with 42"
        );
    }
    let boot10 = parse_carrier_json(
        &launch_carrier(&stub_exec, Some(&state_dir)),
        "Boot 10 (rollback Gen-3 -> Gen-0)",
    );
    assert_eq!(boot10["banner"], "GEN0");
    assert_eq!(boot10["active_gen_id"], 0);
    assert_eq!(boot10["host_macho_uuid"], gen0_uuid);
    assert_bundle_identity_checks(&boot10, "Boot 10 (rollback Gen-3 -> Gen-0)");
    let head_after_rb0 = read_store_head(&store_dir);
    assert_eq!(head_after_rb0.current_gen, 0);
    assert_eq!(
        head_after_rb0.rollback_stage,
        RollbackStage::RolledBackToGen0
    );

    // Boot 11: Corrupt (non-Mach-O) staged dylib fails `dlopen` before registering any classes,
    // so stub falls back in-process cleanly to Gen-0.
    let corrupt_sha = write_store_object(&store_dir, b"CORRUPT_NON_MACHO_PAYLOAD_FOR_FALLBACK");
    install_store_generation(&store_dir, &gen0_uuid, 4, None, 0, &corrupt_sha, None);
    let corrupt_out = launch_carrier(&stub_exec, Some(&state_dir));
    let boot11 = parse_carrier_json(&corrupt_out, "Boot 11 (corrupt staged dylib -> Gen-0)");
    assert_eq!(boot11["banner"], "GEN0");
    assert_eq!(boot11["active_gen_id"], 0);
    assert_eq!(boot11["host_macho_uuid"], gen0_uuid);
    assert!(
        String::from_utf8_lossy(&corrupt_out.stderr).contains("falling back to Gen-0"),
        "expected stderr fallback diagnostic, got: {}",
        String::from_utf8_lossy(&corrupt_out.stderr)
    );
    let head_after_corrupt = read_store_head(&store_dir);
    assert_eq!(head_after_corrupt.current_gen, 0);
    assert_eq!(
        head_after_corrupt.rollback_stage,
        RollbackStage::RolledBackToGen0
    );

    // Boot 12: Missing staged object file falls back cleanly to Gen-0.
    let missing_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    install_store_generation(&store_dir, &gen0_uuid, 5, None, 0, missing_sha, None);
    let boot12 = parse_carrier_json(
        &launch_carrier(&stub_exec, Some(&state_dir)),
        "Boot 12 (missing object -> Gen-0)",
    );
    assert_eq!(boot12["banner"], "GEN0");
    assert_eq!(boot12["active_gen_id"], 0);
    assert_eq!(read_store_head(&store_dir).current_gen, 0);

    // Boot 13-14: Staged Mach-O dylib that `dlopen`s cleanly but lacks `_xcloom_app_main` MUST
    // roll back HEAD.json to Gen-0 and `_exit(1)` cleanly (no unsafe post-dlopen in-process
    // reload), and the immediately following Boot 14 boots Gen-0 cleanly.
    let no_entry_stage = work.join("Carrier.noentry.xcloom.dylib");
    let no_entry_bytes = compile_macos_dylib_missing_entry(work, &no_entry_stage);
    let no_entry_sha = write_store_object(&store_dir, &no_entry_bytes);
    install_store_generation(&store_dir, &gen0_uuid, 6, None, 0, &no_entry_sha, None);

    let boot13_out = launch_carrier(&stub_exec, Some(&state_dir));
    assert!(
        !boot13_out.status.success(),
        "loaded staged dylib missing xcloom_app_main must exit non-zero for clean relaunch"
    );
    assert!(
        String::from_utf8_lossy(&boot13_out.stderr).contains("missing xcloom_app_main")
            || String::from_utf8_lossy(&boot13_out.stderr).contains("without xcloom_app_main"),
        "expected stderr missing-entry diagnostic, got: {}",
        String::from_utf8_lossy(&boot13_out.stderr)
    );
    let head_after_no_entry = read_store_head(&store_dir);
    assert_eq!(head_after_no_entry.current_gen, 0);
    assert_eq!(
        head_after_no_entry.rollback_stage,
        RollbackStage::RolledBackToGen0
    );

    let boot14 = parse_carrier_json(
        &launch_carrier(&stub_exec, Some(&state_dir)),
        "Boot 14 (clean Gen-0 relaunch after missing-entry rollback)",
    );
    assert_eq!(boot14["banner"], "GEN0");
    assert_eq!(boot14["active_gen_id"], 0);
    assert_eq!(boot14["host_macho_uuid"], gen0_uuid);
    assert_bundle_identity_checks(&boot14, "Boot 14 (clean Gen-0 relaunch)");
}

#[test]
fn two_layer_direct_no_kernel_loads_libswiftcore_during_dlopen_and_rewrites_bundles() {
    assert!(
        Path::new("/usr/bin/xcrun").is_file(),
        "oracle run requires /usr/bin/xcrun"
    );
    let td = tempfile::tempdir().unwrap();
    let work = td.path();
    let app_dir = work.join("DirectCarrier.app");
    let macos_dir = app_dir.join("Contents/MacOS");
    let fw_dir = app_dir.join("Contents/Frameworks");
    fs::create_dir_all(&macos_dir).unwrap();
    fs::create_dir_all(&fw_dir).unwrap();

    let code_rel = "Contents/MacOS/DirectCarrier.xcloom.dylib";
    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>DirectCarrier</string>
    <key>CFBundleIdentifier</key>
    <string>dev.xcloom.two-layer-direct-carrier</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>{XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY}</key>
    <string>{code_rel}</string>
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Contents/Info.plist"), info_plist).unwrap();

    let third_party = compile_macos_third_party_framework(work, &fw_dir);
    let gen0_path = app_dir.join(code_rel);
    let _ = compile_macos_code_dylib(
        work,
        "direct_gen0",
        CarrierVariant::Normal("DIRECT_GEN0"),
        &third_party,
        None,
        &gen0_path,
    );

    // Thin stub WITHOUT libXCLoomHotKernel.dylib, WITHOUT any Swift runtime linkage, and WITHOUT
    // `-rpath @executable_path/../Frameworks`, proving BOTH:
    // 1. `Contents/MacOS/DirectCarrier.xcloom.dylib` resolves `ThirdParty.framework` purely via
    //    its own `-rpath @loader_path/../Frameworks` (bundle-root placement), AND
    // 2. `libswiftCore.dylib` loads during `dlopen` and `xcloom_post_get_image_name_hook` sits
    //    above it for pure Swift, generic Swift `GenericModel<Int>`, `@objc`, and ObjC classes.
    let stub_c = work.join("xcloom_two_layer_stub.c");
    fs::write(&stub_c, XCLOOM_TWO_LAYER_STUB_C.as_bytes()).unwrap();
    let stub_exec = macos_dir.join("DirectCarrier");
    let mut stub_cc = Command::new("/usr/bin/xcrun");
    stub_cc
        .args([
            "--sdk",
            "macosx",
            "clang",
            "-target",
            "arm64-apple-macos14.0",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
        ])
        .arg(&stub_c)
        .args([
            "-lobjc",
            "-framework",
            "CoreFoundation",
            "-Xlinker",
            "-headerpad_max_install_names",
            "-o",
        ])
        .arg(&stub_exec);
    let _ = run_checked(stub_cc, "clang compile kernel-free thin stub");
    adhoc_sign(&stub_exec);

    let stub_loads = otool_linked_dylibs(&stub_exec);
    assert!(
        !stub_loads.iter().any(|l| l.contains("libswiftCore")
            || l.contains("libXCLoomHotKernel")
            || l.contains(".xcloom.dylib")),
        "kernel-free stub must not link libswiftCore, hot kernel, or code dylib: {stub_loads:?}"
    );

    let report = parse_carrier_json(
        &launch_carrier(&stub_exec, None),
        "Direct kernel-free boot (libswiftCore loaded during dlopen)",
    );
    assert_eq!(report["banner"], "DIRECT_GEN0");
    assert_eq!(report["active_gen_id"], 0);
    assert_bundle_identity_checks(&report, "Direct kernel-free boot");
}

#[test]
fn two_layer_ios_simulator_sdk_compile_and_alias_smoke() {
    assert!(
        Path::new("/usr/bin/xcrun").is_file(),
        "oracle run requires /usr/bin/xcrun"
    );
    let td = tempfile::tempdir().unwrap();
    let dir = td.path();
    let sim_sdk = sdk_path("iphonesimulator");

    // 1. Compile XCLOOM_TWO_LAYER_STUB_C against real `iphonesimulator` arm64 SDK with -Werror.
    let stub_c = dir.join("xcloom_two_layer_stub.c");
    fs::write(&stub_c, XCLOOM_TWO_LAYER_STUB_C.as_bytes()).unwrap();
    let stub_bin = dir.join("IosCarrier");
    let mut stub_cc = Command::new("/usr/bin/xcrun");
    stub_cc
        .args([
            "--sdk",
            "iphonesimulator",
            "clang",
            "-target",
            "arm64-apple-ios17.0-simulator",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
        ])
        .arg(&stub_c)
        .args([
            "-lobjc",
            "-framework",
            "CoreFoundation",
            "-Xlinker",
            "-headerpad_max_install_names",
            "-Xlinker",
            "-reproducible",
            "-Xlinker",
            "-rpath",
            "-Xlinker",
            "@executable_path/Frameworks",
            "-o",
        ])
        .arg(&stub_bin);
    let _ = run_checked(stub_cc, "clang compile stub for iphonesimulator arm64");

    let stub_loads = otool_linked_dylibs(&stub_bin);
    assert!(
        !stub_loads.iter().any(|l| l.contains(".xcloom.dylib")),
        "iOS thin stub must not statically link any .xcloom.dylib: {stub_loads:?}"
    );

    // 2. Compile mixed Swift + ObjC code dylib against real `iphonesimulator` arm64 SDK with
    //    `-Wl,-alias,_main,_xcloom_app_main`, `-Wl,-dead_strip`, and `EXPORTED_SYMBOLS_FILE`.
    let objc_h = dir.join("IosHelper.h");
    fs::write(
        &objc_h,
        "#import <Foundation/Foundation.h>\n@interface IosHelper : NSObject\n+ (NSInteger)tag;\n@end\n",
    )
    .unwrap();
    let objc_m = dir.join("IosHelper.m");
    fs::write(
        &objc_m,
        "#import \"IosHelper.h\"\n@implementation IosHelper\n+ (NSInteger)tag { return 1; }\n@end\n",
    )
    .unwrap();
    let objc_o = dir.join("IosHelper.o");
    let mut objc_cc = Command::new("/usr/bin/xcrun");
    objc_cc
        .args([
            "--sdk",
            "iphonesimulator",
            "clang",
            "-target",
            "arm64-apple-ios17.0-simulator",
            "-fobjc-arc",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
        ])
        .arg(&objc_m)
        .arg("-o")
        .arg(&objc_o);
    let _ = run_checked(objc_cc, "clang compile IosHelper.m (iphonesimulator)");

    let swift_model = dir.join("IosModel.swift");
    fs::write(
        &swift_model,
        r#"import Foundation
public final class IosAppModel {}
@_cdecl("xcloom_ios_kept")
public func xcloomIosKept() -> Int32 { 1 }
"#,
    )
    .unwrap();
    let swift_file = dir.join("IosMain.swift");
    fs::write(
        &swift_file,
        r#"import Foundation
@main
struct IosCarrierMain {
    static func main() {
        _ = IosAppModel()
        _ = IosHelper.tag()
    }
}
"#,
    )
    .unwrap();
    let swift_model_o = dir.join("IosModel.o");
    let swift_o = dir.join("IosMain.o");
    for (primary, other, out_o) in [
        (&swift_model, &swift_file, &swift_model_o),
        (&swift_file, &swift_model, &swift_o),
    ] {
        let mut sc = Command::new("/usr/bin/xcrun");
        sc.args([
            "swiftc",
            "-frontend",
            "-c",
            "-sdk",
            &sim_sdk,
            "-target",
            "arm64-apple-ios17.0-simulator",
            "-module-name",
            "IosCarrier",
            "-import-objc-header",
        ])
        .arg(&objc_h)
        .arg("-primary-file")
        .arg(primary)
        .arg(other)
        .arg("-o")
        .arg(out_o);
        let _ = run_checked(sc, "swiftc compile iOS Swift object (iphonesimulator)");
    }

    let exports_txt = dir.join("ios_exports.txt");
    fs::write(&exports_txt, "_xcloom_ios_kept\n").unwrap();
    let code_dylib = dir.join("IosCarrier.xcloom.dylib");
    let mut link = Command::new("/usr/bin/xcrun");
    link.args([
        "--sdk",
        "iphonesimulator",
        "clang",
        "-target",
        "arm64-apple-ios17.0-simulator",
        "-dynamiclib",
        "-L",
        &format!("{sim_sdk}/usr/lib/swift"),
        "-Wl,-install_name,@executable_path/IosCarrier.xcloom.dylib",
        "-Wl,-alias,_main,_xcloom_app_main",
        "-Wl,-dead_strip",
        "-Wl,-exported_symbols_list",
    ])
    .arg(&exports_txt)
    .args([
        "-Wl,-exported_symbol,_xcloom_app_main",
        "-framework",
        "Foundation",
        "-lobjc",
    ])
    .arg(&objc_o)
    .arg(&swift_model_o)
    .arg(&swift_o)
    .arg("-o")
    .arg(&code_dylib);
    let _ = run_checked(link, "clang link IosCarrier.xcloom.dylib (iphonesimulator)");

    let sym_scan = scan_macho_archive_or_object_symbols_file(
        &code_dylib,
        Some(&["_xcloom_app_main", "_xcloom_ios_kept"]),
        None,
    )
    .unwrap();
    assert!(
        sym_scan.exported_external.contains("_xcloom_app_main"),
        "expected exported _xcloom_app_main in iphonesimulator code dylib: {:?}",
        sym_scan.exported_external
    );
    assert!(
        sym_scan.exported_external.contains("_xcloom_ios_kept"),
        "expected exported _xcloom_ios_kept in iphonesimulator code dylib: {:?}",
        sym_scan.exported_external
    );
}
