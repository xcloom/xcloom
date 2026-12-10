//! T1 production Direct Engine oracle for default-off opt-in two-layer `.dev`:
//! Runs real `build_macos_direct` for `ApplePlatform::Ios` with `DevLayout::TwoLayer` on an iOS
//! fixture containing a local pure-Swift SPM package (`PureKit`), an embedded dynamic framework
//! (`DepKit.framework`) resolved via `-Wl,-rpath,@loader_path/Frameworks`, and
//! `EXPORTED_SYMBOLS_FILE`, verifying:
//! 1. Default `DevLayout::SingleBinary` stays single-executable (default-off invariant).
//! 2. `DevLayout::TwoLayer` Build 1 places `<App>.xcloom.dylib` at the `.app/` bundle root beside
//!    the thin stub (install name `@executable_path/<App>.xcloom.dylib`), preserves
//!    `LC_RPATH @loader_path/Frameworks` + `@rpath/DepKit.framework/DepKit` on the code dylib,
//!    keeps zero `.xcloom.dylib` / `DepKit.framework` `LC_LOAD_DYLIB` on the thin stub
//!    (`MH_EXECUTE`), exports `_xcloom_app_main`, `_xcloom_app_kept_export`, AND
//!    `_xcloom_purekit_force_loaded_sym` (proving `-force_load` stays enabled for pure-Swift SPM
//!    archives), and passes `/usr/bin/codesign --verify --deep --strict`.
//! 3. Zero-change warm rebuild (with `direct-receipt.json` deleted so `app_bundle.rs` runs
//!    directly against `prev_bstate`) leaves thin stub, code dylib, and `CodeResources` untouched.
//! 4. Incremental Swift edit (`AppModel.swift`) preserves thin stub `LC_UUID` and `stub_key`
//!    (and mtime/bytes in unsigned mode) while updating `<App>.xcloom.dylib` and passing
//!    `codesign --verify --deep --strict`.
//! 5. Non-vacuous unsigned (`code_sign = false`) -> signed (`code_sign = true`) rebuild in a
//!    fresh CAS directory (no cached signed-app hit) signs `<App>.xcloom.dylib` in place and
//!    passes `codesign --verify --deep --strict`.
//! 6. Same-work-dir TwoLayer -> SingleExecutable fallback (`no_runtime = true`) deletes the
//!    stale `<App>.xcloom.dylib` via the single reconcile path and passes `codesign --verify --deep --strict`.
//! 7. `-Wl,-no_exported_symbols` + `-Wl,-dyld_env,DYLD_X=y` partition cleanly so `_xcloom_app_main`
//!    and `_xcloom_two_layer_active_code_path` remain exported and `codesign` passes.
#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use xcloom_core::config::ApplePlatform;
use xcloom_core::macho::{
    parse_macho_uuids, resolve_app_code_uuid, scan_macho_archive_or_object_symbols_file,
    select_primary_macho_uuid, ObservedAppLayout,
};
use xcloom_core::process_guard::output_within;
use xcloom_direct::direct_macos::{build_macos_direct, DevLayout, MacosDirectBuildOptions};
use xcloom_direct::LinuxProjectKind;

const TOOL_TIMEOUT: Duration = Duration::from_secs(60);

fn run_checked(cmd: Command, label: &str) -> String {
    let out = output_within(cmd, TOOL_TIMEOUT, true, label)
        .unwrap_or_else(|e| panic!("{label}: failed to execute: {e:#}"));
    assert!(
        out.status.success(),
        "{label} failed ({}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn otool_linked_dylibs(path: &Path) -> Vec<String> {
    let mut cmd = Command::new("/usr/bin/otool");
    cmd.arg("-L").arg(path);
    run_checked(cmd, &format!("otool -L {}", path.display()))
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next().map(str::to_string))
        .collect()
}

fn otool_load_commands(path: &Path) -> String {
    let mut cmd = Command::new("/usr/bin/otool");
    cmd.arg("-l").arg(path);
    run_checked(cmd, &format!("otool -l {}", path.display()))
}

fn macho_filetype(path: &Path) -> u32 {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    assert!(bytes.len() >= 16, "mach-o too short: {}", path.display());
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    assert_eq!(
        magic,
        0xfeed_facf,
        "expected MH_MAGIC_64 in {}",
        path.display()
    );
    u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]])
}

fn verify_codesign_deep_strict(path: &Path, label: &str) {
    let mut cmd = Command::new("/usr/bin/codesign");
    cmd.args(["--verify", "--deep", "--strict"]).arg(path);
    let _ = run_checked(cmd, label);
}

fn read_bundle_state_json(work_dir: &Path) -> serde_json::Value {
    let files = walk_find_matching(work_dir, "TwoLayerApp.json");
    let state_path = files.into_iter().next().unwrap_or_else(|| {
        panic!(
            "expected TwoLayerApp.json bundle state under {}",
            work_dir.display()
        )
    });
    let raw = fs::read(&state_path).expect("read TwoLayerApp.json");
    serde_json::from_slice(&raw).expect("parse TwoLayerApp.json")
}

fn write_ios_two_layer_fixture(repo: &Path) {
    let pkg_src = repo.join("PureKit/Sources/PureKit");
    fs::create_dir_all(&pkg_src).unwrap();
    fs::write(
        repo.join("PureKit/Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "PureKit",
    platforms: [.iOS(.v17)],
    products: [.library(name: "PureKit", targets: ["PureKit"])],
    targets: [.target(name: "PureKit")]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_src.join("PureKit.swift"),
        r#"public func pureKitAnswer() -> Int32 { 41 }
"#,
    )
    .unwrap();
    // Separate object inside `libPureKit.a` never referenced directly by `Main.swift`: ONLY
    // preserved in the linked app code dylib when `-force_load` remains enabled for pure-Swift
    // SPM archives in two-layer mode!
    fs::write(
        pkg_src.join("ForceLoaded.swift"),
        r#"@_cdecl("xcloom_purekit_force_loaded_sym")
public func pureKitForceLoadedSym() -> Int32 { 99 }
"#,
    )
    .unwrap();

    // Embedded dynamic framework (`DepKit.framework`) loaded via `@rpath/DepKit.framework/DepKit`
    // and `-rpath @loader_path/Frameworks`, proving bundle-root `<App>.xcloom.dylib` keeps
    // `@loader_path/Frameworks` valid!
    fs::create_dir_all(repo.join("DepKit")).unwrap();
    fs::write(
        repo.join("DepKit/DepKit.swift"),
        r#"public func depKitMagic() -> Int32 { 13 }
"#,
    )
    .unwrap();

    fs::create_dir_all(repo.join("App")).unwrap();
    fs::write(
        repo.join("App/AppModel.swift"),
        r#"import Foundation

public final class TwoLayerModel {
    public static func tag() -> Int32 { 1 }
}

@_cdecl("xcloom_app_kept_export")
public func xcloomAppKeptExport() -> Int32 { TwoLayerModel.tag() + 6 }
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App/Main.swift"),
        r#"import UIKit
import PureKit
import DepKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func touch() -> Int32 {
        _ = TwoLayerModel()
        return pureKitAnswer() + depKitMagic()
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("exports.txt"),
        "_xcloom_app_kept_export\n_xcloom_purekit_force_loaded_sym\n",
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: TwoLayerApp
options:
  bundleIdPrefix: dev.xcloom.oracle
  deploymentTarget:
    iOS: "17.0"
packages:
  PureKit:
    path: PureKit
targets:
  DepKit:
    type: framework
    platform: iOS
    sources: [DepKit]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: dev.xcloom.oracle.depkit
        GENERATE_INFOPLIST_FILE: YES
        CODE_SIGN_IDENTITY: "-"
        CODE_SIGN_STYLE: Manual
  TwoLayerApp:
    type: application
    platform: iOS
    sources: [App]
    dependencies:
      - target: DepKit
      - package: PureKit
        product: PureKit
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: dev.xcloom.oracle.twolayer
        GENERATE_INFOPLIST_FILE: YES
        CODE_SIGN_IDENTITY: "-"
        CODE_SIGN_STYLE: Manual
        EXPORTED_SYMBOLS_FILE: exports.txt
        LD_RUNPATH_SEARCH_PATHS: "$(inherited) @loader_path/Frameworks"
    postBuildScripts:
      - name: StampBuildMarker
        script: |
          printf "two-layer-stamp\n" > "${TARGET_BUILD_DIR}/${UNLOCALIZED_RESOURCES_FOLDER_PATH}/BuildStamp.txt"
"#,
    )
    .unwrap();
}

#[test]
fn direct_engine_two_layer_bundle_root_rpath_incremental_unsigned_fallback_and_flags() {
    assert!(
        Path::new("/usr/bin/xcrun").is_file(),
        "oracle run requires /usr/bin/xcrun"
    );
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("TwoLayerApp");
    let cache_dir = td.path().join("direct-cache");
    write_ios_two_layer_fixture(&repo);

    // 0. Default-off invariant: `DevLayout::SingleBinary` (default) produces `SingleBinary`.
    let mut default_opts =
        MacosDirectBuildOptions::new(&repo, td.path().join("work-default"), &cache_dir);
    default_opts.project_kind = LinuxProjectKind::XcodeGen;
    default_opts.platform = ApplePlatform::Ios;
    default_opts.configuration = "Debug".into();
    default_opts.global_cache_dir = None;
    default_opts.code_sign = true;
    default_opts.adhoc_inspect = true;
    default_opts.allow_run_scripts = true;
    assert_eq!(default_opts.dev_layout, DevLayout::SingleBinary);
    let default_res = build_macos_direct(&default_opts).expect("default SingleBinary build");
    let default_resolved = resolve_app_code_uuid(&default_res.app_path).unwrap();
    assert_eq!(default_resolved.layout, ObservedAppLayout::SingleBinary);
    assert!(!default_res
        .app_path
        .join("TwoLayerApp.xcloom.dylib")
        .exists());

    // 1. Build 1 (`DevLayout::TwoLayer`, signed): bundle-root placement, `@loader_path/Frameworks`
    //    rpath + embedded `DepKit.framework`, stub isolation, exports, `-force_load`, codesign.
    let work_two = td.path().join("work-two-layer");
    let mut opts = MacosDirectBuildOptions::new(&repo, &work_two, &cache_dir);
    opts.project_kind = LinuxProjectKind::XcodeGen;
    opts.platform = ApplePlatform::Ios;
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    opts.adhoc_inspect = true;
    opts.allow_run_scripts = true;
    opts.dev_layout = DevLayout::TwoLayer;

    let res1 = build_macos_direct(&opts).expect("two-layer Build 1");
    let app_dir = &res1.app_path;
    let stub_exec = app_dir.join("TwoLayerApp");
    let code_dylib = app_dir.join("TwoLayerApp.xcloom.dylib");
    let dep_fw = app_dir.join("Frameworks/DepKit.framework/DepKit");
    assert!(
        stub_exec.is_file(),
        "missing thin stub {}",
        stub_exec.display()
    );
    assert!(
        code_dylib.is_file(),
        "expected bundle-root code dylib at {}",
        code_dylib.display()
    );
    assert!(
        !app_dir.join("Frameworks/TwoLayerApp.xcloom.dylib").exists(),
        "code dylib must live at .app root, not inside Frameworks/"
    );
    assert!(dep_fw.is_file(), "missing embedded DepKit.framework");

    assert_eq!(
        macho_filetype(&stub_exec),
        2,
        "thin stub must be MH_EXECUTE"
    );
    assert_eq!(
        macho_filetype(&code_dylib),
        6,
        "code image must be MH_DYLIB"
    );

    let stub_loads = otool_linked_dylibs(&stub_exec);
    assert!(
        !stub_loads
            .iter()
            .any(|l| l.contains(".xcloom.dylib") || l.contains("DepKit.framework")),
        "thin stub must have ZERO LC_LOAD_DYLIB to Gen-0 code dylib or DepKit: {stub_loads:?}"
    );
    let code_loads = otool_linked_dylibs(&code_dylib);
    assert!(
        code_loads
            .iter()
            .any(|l| l == "@executable_path/TwoLayerApp.xcloom.dylib"),
        "expected @executable_path/TwoLayerApp.xcloom.dylib install name: {code_loads:?}"
    );
    assert!(
        code_loads
            .iter()
            .any(|l| l.contains("DepKit.framework/DepKit")),
        "expected code dylib to link DepKit.framework: {code_loads:?}"
    );
    let code_lcmds = otool_load_commands(&code_dylib);
    assert!(
        code_lcmds.contains("@loader_path/Frameworks"),
        "expected @loader_path/Frameworks LC_RPATH on bundle-root code dylib:\n{code_lcmds}"
    );

    let resolved1 = resolve_app_code_uuid(app_dir).unwrap();
    assert_eq!(
        resolved1.layout,
        ObservedAppLayout::XcloomTwoLayer {
            code_dylib_rel_path: "TwoLayerApp.xcloom.dylib".to_string(),
        }
    );
    let code_uuid_1 = select_primary_macho_uuid(&parse_macho_uuids(&code_dylib).unwrap())
        .unwrap()
        .uuid
        .clone();
    let stub_uuid_1 = select_primary_macho_uuid(&parse_macho_uuids(&stub_exec).unwrap())
        .unwrap()
        .uuid
        .clone();
    assert_ne!(code_uuid_1, stub_uuid_1);
    assert_eq!(resolved1.code_uuid, code_uuid_1);

    let sym_scan = scan_macho_archive_or_object_symbols_file(
        &code_dylib,
        Some(&[
            "_xcloom_app_main",
            "_xcloom_app_kept_export",
            "_xcloom_purekit_force_loaded_sym",
        ]),
        Some(&["__mh_execute_header", "__NSGetMachExecuteHeader"]),
    )
    .unwrap();
    assert!(sym_scan.undefined_external.is_empty(), "{sym_scan:?}");
    assert!(sym_scan.exported_external.contains("_xcloom_app_main"));
    assert!(sym_scan
        .exported_external
        .contains("_xcloom_app_kept_export"));
    assert!(sym_scan
        .exported_external
        .contains("_xcloom_purekit_force_loaded_sym"));
    assert!(
        app_dir.join("BuildStamp.txt").is_file(),
        "PostLink script must write BuildStamp.txt"
    );
    verify_codesign_deep_strict(app_dir, "codesign verify Build 1");

    // Verify explicit `two_layer` state (no synthetic `embedded_digests["__two_layer_*"]`).
    let bstate_1 = read_bundle_state_json(&work_two);
    assert_eq!(
        bstate_1["two_layer"]["rel_path"],
        "TwoLayerApp.xcloom.dylib"
    );
    let stub_key_1 = bstate_1["two_layer"]["stub_key"]
        .as_str()
        .unwrap()
        .to_string();
    let stub_uuid_state_1 = bstate_1["two_layer"]["stub_uuid"]
        .as_str()
        .unwrap()
        .to_string();
    let code_key_1 = bstate_1["two_layer"]["code_key"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!stub_key_1.is_empty() && !code_key_1.is_empty());
    assert_eq!(stub_uuid_state_1, stub_uuid_1);
    assert!(bstate_1["embedded_digests"]["__two_layer_stub"].is_null());
    assert!(bstate_1["embedded_digests"]["__two_layer_code_dylib"].is_null());

    // 2. Zero-change warm rebuild (receipt deleted so `app_bundle.rs` runs directly against
    //    `prev_bstate`): stub, code dylib, and `CodeResources` remain completely untouched.
    let stub_mtime_1 = fs::metadata(&stub_exec).unwrap().modified().unwrap();
    let code_mtime_1 = fs::metadata(&code_dylib).unwrap().modified().unwrap();
    let code_res_path = app_dir.join("_CodeSignature/CodeResources");
    let code_res_mtime_1 = fs::metadata(&code_res_path).unwrap().modified().unwrap();
    let stub_bytes_1 = fs::read(&stub_exec).unwrap();
    let code_bytes_1 = fs::read(&code_dylib).unwrap();

    for entry in walk_find_matching(&work_two, "receipt.json") {
        fs::remove_file(&entry).unwrap();
    }
    let _res2 = build_macos_direct(&opts).expect("two-layer Build 2 (warm rebuild)");
    assert_eq!(
        fs::metadata(&stub_exec).unwrap().modified().unwrap(),
        stub_mtime_1,
        "warm rebuild must not overwrite signed thin stub"
    );
    assert_eq!(
        fs::metadata(&code_dylib).unwrap().modified().unwrap(),
        code_mtime_1,
        "warm rebuild must not overwrite signed code dylib"
    );
    assert_eq!(
        fs::metadata(&code_res_path).unwrap().modified().unwrap(),
        code_res_mtime_1,
        "warm rebuild must skip re-signing when stub and code keys match"
    );
    assert_eq!(fs::read(&stub_exec).unwrap(), stub_bytes_1);
    assert_eq!(fs::read(&code_dylib).unwrap(), code_bytes_1);
    verify_codesign_deep_strict(app_dir, "codesign verify Build 2 (warm)");

    // 3. Incremental Swift edit (`AppModel.swift`): thin stub `LC_UUID` & `stub_key` stay
    //    identical while `TwoLayerApp.xcloom.dylib` updates and bundle stays validly signed.
    fs::write(
        repo.join("App/AppModel.swift"),
        r#"import Foundation

public final class TwoLayerModel {
    public static func tag() -> Int32 { 2 }
}

@_cdecl("xcloom_app_kept_export")
public func xcloomAppKeptExport() -> Int32 { TwoLayerModel.tag() + 6 }
"#,
    )
    .unwrap();
    let _res_edit = build_macos_direct(&opts).expect("two-layer incremental Swift edit rebuild");
    let bstate_edit = read_bundle_state_json(&work_two);
    assert_eq!(
        bstate_edit["two_layer"]["stub_key"].as_str(),
        Some(stub_key_1.as_str()),
        "incremental Swift edit must keep thin stub_key unchanged"
    );
    assert_ne!(
        bstate_edit["two_layer"]["code_key"].as_str(),
        Some(code_key_1.as_str()),
        "incremental Swift edit must update code_key"
    );
    let stub_uuid_edit = select_primary_macho_uuid(&parse_macho_uuids(&stub_exec).unwrap())
        .unwrap()
        .uuid
        .clone();
    let code_uuid_edit = select_primary_macho_uuid(&parse_macho_uuids(&code_dylib).unwrap())
        .unwrap()
        .uuid
        .clone();
    assert_eq!(
        stub_uuid_edit, stub_uuid_1,
        "incremental Swift edit must not relink thin stub"
    );
    assert_ne!(
        code_uuid_edit, code_uuid_1,
        "incremental Swift edit must produce new code dylib LC_UUID"
    );
    verify_codesign_deep_strict(app_dir, "codesign verify after incremental Swift edit");

    // 4. Same-work-dir TwoLayer -> SingleExecutable fallback (`no_runtime = true`):
    //    canonical reconcile deletes stale `TwoLayerApp.xcloom.dylib` and re-signs cleanly.
    let mut fallback_opts = opts.clone();
    fallback_opts.no_runtime = true;
    let res_fallback =
        build_macos_direct(&fallback_opts).expect("same-work-dir fallback to SingleExecutable");
    assert!(
        !res_fallback
            .app_path
            .join("TwoLayerApp.xcloom.dylib")
            .exists(),
        "fallback to SingleExecutable must delete stale bundle-root TwoLayerApp.xcloom.dylib"
    );
    assert_eq!(
        resolve_app_code_uuid(&res_fallback.app_path)
            .unwrap()
            .layout,
        ObservedAppLayout::SingleBinary
    );
    let bstate_fb = read_bundle_state_json(&work_two);
    assert!(
        bstate_fb["two_layer"].is_null(),
        "fallback must clear BundleIncrementalState::two_layer"
    );
    verify_codesign_deep_strict(&res_fallback.app_path, "codesign verify after fallback");

    // 5. Non-vacuous unsigned -> signed rebuild in a FRESH cache dir (no prior signed-app CAS
    //    entry!), plus unsigned incremental edit verifying thin stub mtime/bytes stay identical.
    let fresh_cache_dir = td.path().join("direct-cache-unsign");
    let work_unsign = td.path().join("work-unsigned-to-signed");
    let mut unsign_opts = MacosDirectBuildOptions::new(&repo, &work_unsign, &fresh_cache_dir);
    unsign_opts.project_kind = LinuxProjectKind::XcodeGen;
    unsign_opts.platform = ApplePlatform::Ios;
    unsign_opts.configuration = "Debug".into();
    unsign_opts.global_cache_dir = None;
    unsign_opts.dev_layout = DevLayout::TwoLayer;
    unsign_opts.code_sign = false;
    unsign_opts.adhoc_inspect = true;
    unsign_opts.allow_run_scripts = true;
    let res_unsigned = build_macos_direct(&unsign_opts).expect("unsigned two-layer build");
    let unsign_stub = res_unsigned.app_path.join("TwoLayerApp");
    let unsign_code = res_unsigned.app_path.join("TwoLayerApp.xcloom.dylib");
    assert!(unsign_code.is_file());
    let unsign_stub_mtime = fs::metadata(&unsign_stub).unwrap().modified().unwrap();
    let unsign_stub_bytes = fs::read(&unsign_stub).unwrap();

    // Unsigned incremental edit: thin stub mtime and bytes stay byte-for-byte identical.
    fs::write(
        repo.join("App/AppModel.swift"),
        r#"import Foundation

public final class TwoLayerModel {
    public static func tag() -> Int32 { 3 }
}

@_cdecl("xcloom_app_kept_export")
public func xcloomAppKeptExport() -> Int32 { TwoLayerModel.tag() + 6 }
"#,
    )
    .unwrap();
    let _res_unsign_edit =
        build_macos_direct(&unsign_opts).expect("unsigned incremental edit rebuild");
    assert_eq!(
        fs::metadata(&unsign_stub).unwrap().modified().unwrap(),
        unsign_stub_mtime,
        "unsigned incremental Swift edit must not touch thin stub mtime"
    );
    assert_eq!(
        fs::read(&unsign_stub).unwrap(),
        unsign_stub_bytes,
        "unsigned incremental Swift edit must not touch thin stub bytes"
    );

    let mut check_unsigned = Command::new("/usr/bin/codesign");
    check_unsigned
        .args(["--verify", "--strict"])
        .arg(&unsign_code);
    let unsigned_out = output_within(
        check_unsigned,
        TOOL_TIMEOUT,
        true,
        "codesign check unsigned",
    )
    .expect("run codesign check on unsigned dylib");
    assert!(
        !unsigned_out.status.success(),
        "expected unsigned code dylib to fail codesign verify before signed rebuild"
    );

    unsign_opts.code_sign = true;
    let res_signed =
        build_macos_direct(&unsign_opts).expect("fresh-cache unsigned->signed two-layer rebuild");
    verify_codesign_deep_strict(
        &res_signed.app_path.join("TwoLayerApp.xcloom.dylib"),
        "codesign verify code dylib after fresh-cache unsigned->signed rebuild",
    );
    verify_codesign_deep_strict(
        &res_signed.app_path,
        "codesign verify bundle after fresh-cache unsigned->signed rebuild",
    );

    // 6. Target-level `-Wl,-no_exported_symbols` + `-Wl,-dyld_env,DYLD_X=y` on the app target:
    //    `-no_exported_symbols` is stripped so `_xcloom_app_main` and stub runtime accessors stay
    //    exported, and `-dyld_env` routes to the thin stub without breaking code dylib linking.
    fs::write(
        repo.join("project.yml"),
        r#"name: TwoLayerApp
options:
  bundleIdPrefix: dev.xcloom.oracle
  deploymentTarget:
    iOS: "17.0"
packages:
  PureKit:
    path: PureKit
targets:
  DepKit:
    type: framework
    platform: iOS
    sources: [DepKit]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: dev.xcloom.oracle.depkit
        GENERATE_INFOPLIST_FILE: YES
        CODE_SIGN_IDENTITY: "-"
        CODE_SIGN_STYLE: Manual
  TwoLayerApp:
    type: application
    platform: iOS
    sources: [App]
    dependencies:
      - target: DepKit
      - package: PureKit
        product: PureKit
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: dev.xcloom.oracle.twolayer
        GENERATE_INFOPLIST_FILE: YES
        CODE_SIGN_IDENTITY: "-"
        CODE_SIGN_STYLE: Manual
        LD_RUNPATH_SEARCH_PATHS: "$(inherited) @loader_path/Frameworks"
        OTHER_LDFLAGS: "$(inherited) -Wl,-no_exported_symbols -Wl,-dyld_env,DYLD_X=y"
"#,
    )
    .unwrap();
    let work_flags = td.path().join("work-no-exported-and-dyld-env");
    let mut flag_opts = MacosDirectBuildOptions::new(&repo, &work_flags, &cache_dir);
    flag_opts.project_kind = LinuxProjectKind::XcodeGen;
    flag_opts.platform = ApplePlatform::Ios;
    flag_opts.configuration = "Debug".into();
    flag_opts.global_cache_dir = None;
    flag_opts.code_sign = true;
    flag_opts.adhoc_inspect = true;
    flag_opts.dev_layout = DevLayout::TwoLayer;
    let res_flags = build_macos_direct(&flag_opts)
        .expect("two-layer build with -no_exported_symbols and -dyld_env");
    let flag_code = res_flags.app_path.join("TwoLayerApp.xcloom.dylib");
    let flag_stub = res_flags.app_path.join("TwoLayerApp");
    assert!(
        flag_code.is_file(),
        "expected two-layer code dylib with -dyld_env"
    );
    let flag_code_syms =
        scan_macho_archive_or_object_symbols_file(&flag_code, Some(&["_xcloom_app_main"]), None)
            .unwrap();
    assert!(flag_code_syms
        .exported_external
        .contains("_xcloom_app_main"));
    let flag_stub_syms = scan_macho_archive_or_object_symbols_file(
        &flag_stub,
        Some(&["_xcloom_two_layer_active_code_path"]),
        None,
    )
    .unwrap();
    assert!(flag_stub_syms
        .exported_external
        .contains("_xcloom_two_layer_active_code_path"));
    let stub_lcmds = otool_load_commands(&flag_stub);
    assert!(
        stub_lcmds.contains("DYLD_X=y"),
        "expected LC_DYLD_ENVIRONMENT DYLD_X=y on thin stub:\n{stub_lcmds}"
    );
    verify_codesign_deep_strict(
        &res_flags.app_path,
        "codesign verify -no_exported_symbols + -dyld_env",
    );
}

fn walk_find_matching(root: &Path, suffix: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(root) else {
        return out;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            out.extend(walk_find_matching(&p, suffix));
        } else if p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(suffix))
        {
            out.push(p);
        }
    }
    out
}
