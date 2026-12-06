#![cfg(target_os = "macos")]

use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use xcloom_branches::{
    compile_branch_runtime_dylib, open_branch_bundle, rewrite_swiftui_opaque_bodies,
    seal_branch_bundle, sha256_hex, BeforeAfterPreviewHashes, BranchManifest, SwitchGear,
    XcbrChunkStore, XcbrExpectation, XcbrKey,
};

struct CompiledOracleFixture {
    _runtime_dylib: PathBuf,
    host_executable: PathBuf,
    branch1_dylib: PathBuf,
    branch1b_dylib: PathBuf,
    branch2_dylib: PathBuf,
    hot_base_dylib: PathBuf,
    zero_symbol_dylib: PathBuf,
}

static ORACLE_FIXTURE: OnceLock<CompiledOracleFixture> = OnceLock::new();

fn resolve_xcrun_tool(tool: &str) -> PathBuf {
    let out = Command::new("/usr/bin/xcrun")
        .args(["--find", tool])
        .output()
        .unwrap_or_else(|e| panic!("failed invoking /usr/bin/xcrun --find {tool}: {e}"));
    assert!(
        out.status.success(),
        "required Apple toolchain binary '{tool}' missing (xcrun failed: {})",
        String::from_utf8_lossy(&out.stderr)
    );
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    assert!(
        p.is_file(),
        "required Apple toolchain binary '{tool}' does not exist at {}",
        p.display()
    );
    p
}

fn run_ok(cmd: &mut Command, what: &str) {
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("invoking {what}: {e}"));
    assert!(
        out.status.success(),
        "{what} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn swiftc_patch_dylib(build_root: &Path, module: &str, sources: &[(&str, &str)], out: &Path) {
    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.args(["swiftc", "-emit-library", "-module-name", module, "-I"])
        .arg(build_root)
        .args(["-Xlinker", "-undefined", "-Xlinker", "dynamic_lookup"]);
    for (name, src) in sources {
        let p = build_root.join(name);
        fs::write(&p, src).unwrap_or_else(|e| panic!("write {name}: {e}"));
        cmd.arg(p);
    }
    cmd.arg("-o").arg(out);
    run_ok(&mut cmd, &format!("swiftc {module}"));
}

fn clang_dylib(src_path: &Path, objc: bool, out: &Path) {
    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.args(["clang", "-dynamiclib", "-Wall", "-Werror"]);
    if objc {
        cmd.args([
            "-fobjc-arc",
            "-framework",
            "Foundation",
            "-undefined",
            "dynamic_lookup",
        ]);
    }
    cmd.arg(src_path).arg("-o").arg(out);
    run_ok(&mut cmd, &format!("clang {}", src_path.display()));
}

/// `LC_UUID` of a thin 64-bit Mach-O, formatted like the runtime's `xcloom_branch_host_uuid()`.
fn macho_uuid(path: &Path) -> String {
    let bytes = fs::read(path).expect("read Mach-O");
    assert_eq!(
        &bytes[0..4],
        &0xfeed_facfu32.to_le_bytes(),
        "thin 64-bit Mach-O"
    );
    let ncmds = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        let size = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0x1b {
            let u = &bytes[off + 8..off + 24];
            return format!(
                "{}-{}-{}-{}-{}",
                hex::encode_upper(&u[0..4]),
                hex::encode_upper(&u[4..6]),
                hex::encode_upper(&u[6..8]),
                hex::encode_upper(&u[8..10]),
                hex::encode_upper(&u[10..16])
            );
        }
        off += size;
    }
    panic!("no LC_UUID in {}", path.display());
}

const HOST_LOGIC_SWIFT: &str = r#"import Foundation
import SwiftUI

public dynamic func titleA() -> String { "base-A" }
public dynamic func titleB() -> String { "base-B" }

@objc(LegacyBadge)
public class LegacyBadge: NSObject {
    @objc public dynamic func badgeLabel() -> String { "objc-base" }
}

@objc(LegacyBase)
public class LegacyBase: NSObject {
    @objc public dynamic func tag() -> String { "base-tag" }
}

@objc(LegacyChild)
public class LegacyChild: LegacyBase {}

@_silgen_name("xcloom_branch_snapshot_baseline")
func c_snapshot_baseline() -> Int32

@_silgen_name("xcloom_register_teardown_hook")
func c_register_teardown_hook(
    _ fn: @convention(c) (UnsafeMutableRawPointer?) -> Void,
    _ context: UnsafeMutableRawPointer?
) -> Int32

@_silgen_name("xcloom_branch_switch_to")
func c_branch_switch_to(
    _ branchId: UnsafePointer<CChar>?,
    _ dylibPath: UnsafePointer<CChar>?,
    _ apiBaseUrl: UnsafePointer<CChar>?
) -> Int32

@_silgen_name("xcloom_branch_switch")
func c_branch_switch_legacy(
    _ dylibPath: UnsafePointer<CChar>?,
    _ sandboxDir: UnsafePointer<CChar>?,
    _ apiBaseUrl: UnsafePointer<CChar>?
) -> Int32

@_silgen_name("xcloom_branch_apply_hot_patch")
func c_apply_hot_patch(_ dylibPath: UnsafePointer<CChar>?) -> Int32

@_silgen_name("xcloom_branch_teardown_count")
func c_teardown_count() -> Int

@_silgen_name("xcloom_branch_baseline_tx_count")
func c_baseline_tx_count() -> Int

@_silgen_name("xcloom_branch_loaded_count")
func c_loaded_count() -> Int

@_silgen_name("xcloom_branch_last_commit_writes")
func c_last_commit_writes() -> Int

@_silgen_name("xcloom_active_branch_id")
func c_active_branch_id() -> UnsafePointer<CChar>

@_silgen_name("xcloom_active_api_base_url")
func c_active_api_base_url() -> UnsafePointer<CChar>

@_silgen_name("xcloom_branch_last_error")
func c_branch_last_error() -> UnsafePointer<CChar>

final class TeardownState {
    var callbackCount: Int = 0
}

let teardownHookFn: @convention(c) (UnsafeMutableRawPointer?) -> Void = { rawCtx in
    guard let rawCtx else { return }
    let box = Unmanaged<TeardownState>.fromOpaque(rawCtx).takeUnretainedValue()
    box.callbackCount += 1
}

struct StageSnapshot: Codable {
    let stage: String
    let rc: Int32
    let error: String
    let title_a: String
    let title_b: String
    let objc_badge: String
    let child_tag: String
    let base_tag: String
    let body_storage_type: String
    let teardown_callback_count: Int
    let active_branch_id: String
    let active_api_base_url: String
    let env_api_base_url: String
    let env_sandbox_dir: String
    let loaded_count: Int
    let commit_writes: Int
    let baseline_tx_count: Int
}

func inspectAnyViewStorageType(_ view: AnyView) -> String {
    let mirror = Mirror(reflecting: view)
    for child in mirror.children where child.label == "storage" {
        return String(reflecting: type(of: child.value))
    }
    return String(reflecting: type(of: view))
}

func withOptCString<T>(_ s: String?, _ body: (UnsafePointer<CChar>?) -> T) -> T {
    if let s { return s.withCString { body($0) } }
    return body(nil)
}

func switchTo(_ id: String, _ dylib: String?, _ api: String?) -> Int32 {
    withOptCString(id) { i in withOptCString(dylib) { d in withOptCString(api) { a in c_branch_switch_to(i, d, a) } } }
}

func capture(_ name: String, rc: Int32, teardown: TeardownState) -> StageSnapshot {
    let env = ProcessInfo.processInfo.environment
    let body: AnyView = DemoCard().body
    return StageSnapshot(
        stage: name,
        rc: rc,
        error: String(cString: c_branch_last_error()),
        title_a: titleA(),
        title_b: titleB(),
        objc_badge: LegacyBadge().badgeLabel(),
        child_tag: LegacyChild().tag(),
        base_tag: LegacyBase().tag(),
        body_storage_type: inspectAnyViewStorageType(body),
        teardown_callback_count: teardown.callbackCount,
        active_branch_id: String(cString: c_active_branch_id()),
        active_api_base_url: String(cString: c_active_api_base_url()),
        env_api_base_url: env["XCLOOM_API_BASE_URL"] ?? "",
        env_sandbox_dir: env["XCLOOM_ACTIVE_SANDBOX_DIR"] ?? "",
        loaded_count: c_loaded_count(),
        commit_writes: c_last_commit_writes(),
        baseline_tx_count: c_baseline_tx_count()
    )
}

@main
struct BranchHostOracleMain {
    static func main() {
        let a = CommandLine.arguments
        guard a.count == 8 else {
            fputs("usage: host <b1> <b1_copy> <b1b> <b2> <hot_base> <zero_symbols> <not_a_dylib>\n", stderr)
            exit(2)
        }
        let (b1, b1Copy, b1b, b2, hotBase, zero, garbage) = (a[1], a[2], a[3], a[4], a[5], a[6], a[7])

        let teardown = TeardownState()
        guard c_snapshot_baseline() > 0 else { fputs("no baseline TX slots\n", stderr); exit(3) }
        guard c_register_teardown_hook(teardownHookFn, Unmanaged.passUnretained(teardown).toOpaque()) == 0 else {
            exit(4)
        }

        var s: [StageSnapshot] = []
        s.append(capture("baseline_initial", rc: 0, teardown: teardown))
        s.append(capture("branch_1", rc: switchTo("branch-1", b1, "https://pr-1.preview.example"), teardown: teardown))
        // Same bytes at another path: same loaded image, and nothing changes, so nothing is written.
        s.append(capture("branch_1_copy", rc: switchTo("branch-1", b1Copy, "https://pr-1.preview.example"), teardown: teardown))
        s.append(capture("branch_2", rc: switchTo("branch-2", b2, "https://pr-2.preview.example"), teardown: teardown))
        s.append(capture("baseline_restored", rc: switchTo("baseline", nil, nil), teardown: teardown))
        s.append(capture("hot_patched_superclass", rc: withOptCString(hotBase) { c_apply_hot_patch($0) }, teardown: teardown))
        s.append(capture("branch_1_reenter", rc: switchTo("branch-1", b1, "https://pr-1.preview.example"), teardown: teardown))
        s.append(capture("branch_1b", rc: switchTo("branch-1b", b1b, nil), teardown: teardown))
        s.append(capture("zero_symbols", rc: switchTo("zero", zero, nil), teardown: teardown))
        s.append(capture("not_a_dylib", rc: switchTo("garbage", garbage, nil), teardown: teardown))
        s.append(capture("missing_dylib", rc: switchTo("missing", "/nonexistent/xcloom/missing.dylib", nil), teardown: teardown))
        s.append(capture("legacy_sandbox", rc: withOptCString("/tmp/xcloom-sandbox") { c_branch_switch_legacy(nil, $0, nil) }, teardown: teardown))
        s.append(capture("legacy_baseline", rc: c_branch_switch_legacy(nil, nil, nil), teardown: teardown))

        let data = try! JSONEncoder().encode(s)
        print(String(data: data, encoding: .utf8)!)
    }
}
"#;

const BRANCH1_VIEW_SWIFT: &str = r#"import Foundation
import SwiftUI
import BranchHostOracle

private struct Branch1CardBodyView: View {
    var body: some View {
        VStack {
            Text("1")
            Divider()
            Button("Book") {}
        }
    }
}

extension DemoCard {
    @_dynamicReplacement(for: body)
    public var _b1_body: AnyView {
        Branch1CardBodyView().body
    }
}

@objc(XCLoomBranchPatch_LegacyBadge)
public class XCLoomBranchPatch_LegacyBadge: NSObject {
    @objc public dynamic func badgeLabel() -> String { "objc-branch1" }
}

@objc(XCLoomBranchPatch_LegacyChild)
public class XCLoomBranchPatch_LegacyChild: NSObject {
    @objc public dynamic func tag() -> String { "child-b1" }
}
"#;

fn oracle_fixture() -> &'static CompiledOracleFixture {
    ORACLE_FIXTURE.get_or_init(|| {
        // Explicit fail-fast check: never skip when clang or xcrun swiftc is missing.
        let _clang = resolve_xcrun_tool("clang");
        let _swiftc = resolve_xcrun_tool("swiftc");

        let build_root = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("xcloom-branches-t1-oracle-{}", std::process::id()));
        let _ = fs::remove_dir_all(&build_root);
        fs::create_dir_all(&build_root).expect("create oracle build root");

        // 1. Compile real Darwin libXCLoomBranchRuntime.dylib via clang (-Wall -Wextra -Werror).
        let runtime_dylib = build_root.join("libXCLoomBranchRuntime.dylib");
        compile_branch_runtime_dylib(&runtime_dylib)
            .expect("compiling libXCLoomBranchRuntime.dylib");

        // 2. Host executable; its `var body: some View` is erased to `AnyView` first.
        let raw_host_view = r#"import SwiftUI

public struct DemoCard: View {
    public init() {}
    public var body: some View {
        Text(titleA())
    }
}
"#;
        let rewritten_host =
            rewrite_swiftui_opaque_bodies(raw_host_view).expect("rewriting host SwiftUI body");
        assert_eq!(rewritten_host.rewritten_count, 1);
        let host_view_path = build_root.join("DemoCard.swift");
        let host_logic_path = build_root.join("HostMain.swift");
        let host_exe = build_root.join("BranchHostOracle");
        fs::write(&host_view_path, &rewritten_host.rewritten_source).unwrap();
        fs::write(&host_logic_path, HOST_LOGIC_SWIFT).unwrap();
        run_ok(
            Command::new("/usr/bin/xcrun")
                .args([
                    "swiftc",
                    "-parse-as-library",
                    "-emit-module",
                    "-emit-executable",
                    "-module-name",
                    "BranchHostOracle",
                    "-Xfrontend",
                    "-enable-implicit-dynamic",
                    "-Xfrontend",
                    "-enable-private-imports",
                    "-Xlinker",
                    "-export_dynamic",
                    "-L",
                ])
                .arg(&build_root)
                .args(["-lXCLoomBranchRuntime", "-Xlinker", "-rpath", "-Xlinker"])
                .arg(&build_root)
                .arg(&host_view_path)
                .arg(&host_logic_path)
                .arg("-o")
                .arg(&host_exe),
            "swiftc host executable",
        );

        // 3. Branch 1: titleA, DemoCard.body, LegacyBadge and a method LegacyChild only inherits.
        let rewritten_b1_view =
            rewrite_swiftui_opaque_bodies(BRANCH1_VIEW_SWIFT).expect("rewriting branch-1 body");
        assert_eq!(rewritten_b1_view.rewritten_count, 1);
        let b1_dylib = build_root.join("libBranch1.dylib");
        swiftc_patch_dylib(
            &build_root,
            "Branch1Patch",
            &[
                (
                    "Branch1Logic.swift",
                    "import BranchHostOracle\n@_dynamicReplacement(for: titleA())\npublic func _b1_titleA() -> String { \"branch1-A\" }\n",
                ),
                ("Branch1View.swift", &rewritten_b1_view.rewritten_source),
            ],
            &b1_dylib,
        );

        // 4. Branch 1b: a second XCLoomBranchPatch_LegacyBadge class with the same name.
        let b1b_dylib = build_root.join("libBranch1b.dylib");
        swiftc_patch_dylib(
            &build_root,
            "Branch1bPatch",
            &[(
                "Branch1bBadge.swift",
                "import Foundation\n@objc(XCLoomBranchPatch_LegacyBadge)\npublic class XCLoomBranchPatch_LegacyBadge: NSObject {\n    @objc public dynamic func badgeLabel() -> String { \"objc-branch1b\" }\n}\n",
            )],
            &b1b_dylib,
        );

        // 5. Branch 2 overrides only titleB().
        let b2_dylib = build_root.join("libBranch2.dylib");
        swiftc_patch_dylib(
            &build_root,
            "Branch2Patch",
            &[
                (
                    "Branch2Helper.swift",
                    "internal func branch2TitleValue() -> String { \"branch2-B\" }\n",
                ),
                (
                    "Branch2Logic.swift",
                    "import BranchHostOracle\n@_dynamicReplacement(for: titleB())\npublic func _b2_titleB() -> String { branch2TitleValue() }\n",
                ),
            ],
            &b2_dylib,
        );

        // 6. Additive hot patch of the superclass LegacyBase.tag (Objective-C).
        let hot_m = build_root.join("HotBase.m");
        fs::write(
            &hot_m,
            "#import <Foundation/Foundation.h>\n@interface XCLoomHotPatch_LegacyBase : NSObject\n@end\n@implementation XCLoomHotPatch_LegacyBase\n- (NSString *)tag { return @\"base-hot\"; }\n@end\n",
        )
        .unwrap();
        let hot_base_dylib = build_root.join("libHotBase.dylib");
        clang_dylib(&hot_m, true, &hot_base_dylib);

        // 7. A valid dylib that rebinds nothing.
        let zero_c = build_root.join("zero.c");
        fs::write(&zero_c, "int xcloom_branch_marker(void) { return 1; }\n").unwrap();
        let zero_symbol_dylib = build_root.join("libZero.dylib");
        clang_dylib(&zero_c, false, &zero_symbol_dylib);

        CompiledOracleFixture {
            _runtime_dylib: runtime_dylib,
            host_executable: host_exe,
            branch1_dylib: b1_dylib,
            branch1b_dylib: b1b_dylib,
            branch2_dylib: b2_dylib,
            hot_base_dylib,
            zero_symbol_dylib,
        }
    })
}

#[derive(Debug, Deserialize)]
struct StageSnapshot {
    stage: String,
    rc: i32,
    error: String,
    title_a: String,
    title_b: String,
    objc_badge: String,
    child_tag: String,
    base_tag: String,
    body_storage_type: String,
    teardown_callback_count: usize,
    active_branch_id: String,
    active_api_base_url: String,
    env_api_base_url: String,
    env_sandbox_dir: String,
    loaded_count: usize,
    commit_writes: usize,
    baseline_tx_count: usize,
}

fn find_stage<'a>(stages: &'a [StageSnapshot], name: &str) -> &'a StageSnapshot {
    stages
        .iter()
        .find(|s| s.stage == name)
        .unwrap_or_else(|| panic!("missing oracle stage '{name}' in {stages:?}"))
}

fn roundtrip_dylib_through_xcbr(
    dylib_path: &Path,
    branch_name: &str,
    head_commit: &str,
    key: &XcbrKey,
    store: &mut XcbrChunkStore,
    out_path: &Path,
) {
    let raw_bytes = fs::read(dylib_path).expect("read compiled branch dylib");
    let manifest = BranchManifest {
        branch_name: branch_name.to_string(),
        base_commit: "0000000000000000000000000000000000000000".to_string(),
        head_commit: head_commit.to_string(),
        switch_gear: SwitchGear::InProcessDylib,
        api_base_override: None,
        agent_session_id: Some("sess-oracle-1".to_string()),
        dylib_bytes: raw_bytes.clone(),
        assets_car_bytes: None,
        before_after_preview_hashes: BeforeAfterPreviewHashes {
            before_sha256: sha256_hex(b"before"),
            after_sha256: sha256_hex(branch_name.as_bytes()),
            route_previews: BTreeMap::new(),
        },
    };
    let sealed =
        seal_branch_bundle(&manifest, &[], key, 1, store).expect("seal XCBR branch bundle");
    let expect = XcbrExpectation {
        branch_name: branch_name.to_string(),
        head_commit: head_commit.to_string(),
        after_sequence: 0,
    };
    let opened = open_branch_bundle(&sealed.envelope_bytes, key, store, &expect)
        .expect("open XCBR branch bundle");
    assert_eq!(opened.manifest.dylib_bytes, raw_bytes);
    fs::write(out_path, &opened.manifest.dylib_bytes).expect("write unpacked branch dylib");
}

#[test]
fn darwin_live_multibranch_switch_diff_writes_dedup_rollback_and_failures() {
    let fx = oracle_fixture();
    let td = tempfile::tempdir().expect("create oracle test tempdir");

    // Branch dylibs travel through XCBR bundles; branch-1 is also staged at a second path.
    let key = XcbrKey::generate();
    let mut chunk_store = XcbrChunkStore::new();
    let b1 = td.path().join("libBranch1.dylib");
    let b2 = td.path().join("libBranch2.dylib");
    roundtrip_dylib_through_xcbr(
        &fx.branch1_dylib,
        "branch-1",
        "1111111",
        &key,
        &mut chunk_store,
        &b1,
    );
    roundtrip_dylib_through_xcbr(
        &fx.branch2_dylib,
        "branch-2",
        "2222222",
        &key,
        &mut chunk_store,
        &b2,
    );
    let b1_copy = td.path().join("staged-again").join("patch_7.dylib");
    fs::create_dir_all(b1_copy.parent().unwrap()).unwrap();
    fs::copy(&b1, &b1_copy).unwrap();
    let garbage = td.path().join("not_a_dylib.dylib");
    fs::write(&garbage, b"this is not a Mach-O image").unwrap();

    let run = Command::new(&fx.host_executable)
        .arg(&b1)
        .arg(&b1_copy)
        .arg(&fx.branch1b_dylib)
        .arg(&b2)
        .arg(&fx.hot_base_dylib)
        .arg(&fx.zero_symbol_dylib)
        .arg(&garbage)
        .env_remove("XCLOOM_API_BASE_URL")
        .env_remove("XCLOOM_ACTIVE_SANDBOX_DIR")
        .output()
        .expect("running BranchHostOracle live process");
    assert!(
        run.status.success(),
        "BranchHostOracle exited with {:?}\nstdout:\n{}\nstderr:\n{}",
        run.status.code(),
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stages: Vec<StageSnapshot> = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("parsing BranchHostOracle JSON failed ({e}):\n{stdout}"));
    let is_text_body = |s: &StageSnapshot| {
        s.body_storage_type.contains("Text") && !s.body_storage_type.contains("VStack")
    };
    let is_b1_body = |s: &StageSnapshot| {
        s.body_storage_type.contains("VStack")
            && s.body_storage_type.contains("Divider")
            && s.body_storage_type.contains("Button")
    };

    let s0 = find_stage(&stages, "baseline_initial");
    assert_eq!(
        (s0.title_a.as_str(), s0.title_b.as_str()),
        ("base-A", "base-B")
    );
    assert_eq!(s0.objc_badge, "objc-base");
    assert_eq!(s0.child_tag, "base-tag");
    assert!(is_text_body(s0), "{}", s0.body_storage_type);
    assert!(s0.baseline_tx_count >= 3, "{}", s0.baseline_tx_count);
    assert_eq!(s0.active_branch_id, "");

    // Branch 1 is live and the runtime reports its id.
    let s1 = find_stage(&stages, "branch_1");
    assert_eq!(s1.rc, 0, "{}", s1.error);
    assert_eq!(s1.title_a, "branch1-A");
    assert_eq!(s1.title_b, "base-B");
    assert_eq!(s1.objc_badge, "objc-branch1");
    assert_eq!(s1.child_tag, "child-b1");
    assert!(is_b1_body(s1), "{}", s1.body_storage_type);
    assert_eq!(s1.teardown_callback_count, 1);
    assert_eq!(s1.active_branch_id, "branch-1");
    assert_eq!(s1.active_api_base_url, "https://pr-1.preview.example");
    // Live multi-threaded switches must NOT mutate POSIX `environ` via setenv/unsetenv (UB/SIGSEGV
    // with concurrent CFNetwork/Foundation readers); routing is read from xcloom_active_api_base_url().
    assert_eq!(
        s1.env_api_base_url, "",
        "live runtime switch must not mutate process environ via setenv/unsetenv"
    );
    assert_eq!(
        s1.env_sandbox_dir, "",
        "no environment variable pretends to sandbox data"
    );
    assert_eq!(s1.loaded_count, 1);
    assert!(s1.commit_writes >= 4, "writes={}", s1.commit_writes);

    // B-5 / B-7: the same bytes from another path reuse the loaded image and write nothing.
    let s1c = find_stage(&stages, "branch_1_copy");
    assert_eq!(s1c.rc, 0, "{}", s1c.error);
    assert_eq!(s1c.loaded_count, 1, "dylibs are deduplicated by SHA-256");
    assert_eq!(
        s1c.commit_writes, 0,
        "a switch writes only slots that change"
    );
    assert_eq!(s1c.title_a, "branch1-A");

    // Branch 1 -> 2: branch-1 overrides are gone, the inherited method follows its superclass.
    let s2 = find_stage(&stages, "branch_2");
    assert_eq!(s2.rc, 0, "{}", s2.error);
    assert_eq!(s2.title_a, "base-A", "branch-1 leaked titleA into branch-2");
    assert_eq!(s2.title_b, "branch2-B");
    assert_eq!(s2.objc_badge, "objc-base");
    assert_eq!(s2.child_tag, "base-tag");
    assert!(is_text_body(s2), "{}", s2.body_storage_type);
    assert_eq!(s2.active_branch_id, "branch-2");
    assert_eq!(s2.loaded_count, 2);

    let s3 = find_stage(&stages, "baseline_restored");
    assert_eq!(s3.rc, 0, "{}", s3.error);
    assert_eq!(
        (s3.title_a.as_str(), s3.title_b.as_str()),
        ("base-A", "base-B")
    );
    assert_eq!(s3.objc_badge, "objc-base");
    assert_eq!(s3.active_branch_id, "baseline");
    assert_eq!(s3.active_api_base_url, "");
    assert_eq!(s3.env_api_base_url, "");

    // B-12: LegacyChild only inherits tag at baseline. After the rollback it must follow a later
    // change of LegacyBase.tag instead of running an IMP pinned at rollback time.
    let sh = find_stage(&stages, "hot_patched_superclass");
    assert_eq!(sh.rc, 0, "{}", sh.error);
    assert_eq!(sh.base_tag, "base-hot");
    assert_eq!(sh.child_tag, "base-hot");

    let s4 = find_stage(&stages, "branch_1_reenter");
    assert_eq!(s4.rc, 0, "{}", s4.error);
    assert_eq!(s4.title_a, "branch1-A");
    assert_eq!(s4.objc_badge, "objc-branch1");
    assert_eq!(s4.child_tag, "child-b1");
    assert_eq!(
        s4.base_tag, "base-tag",
        "a branch switch drops additive hot patches"
    );
    assert!(is_b1_body(s4), "{}", s4.body_storage_type);
    assert_eq!(s4.loaded_count, 2);

    // B-6: a second class named XCLoomBranchPatch_LegacyBadge is found by its own address.
    let s5 = find_stage(&stages, "branch_1b");
    assert_eq!(s5.rc, 0, "{}", s5.error);
    assert_eq!(s5.objc_badge, "objc-branch1b");
    assert_eq!(s5.title_a, "base-A");
    assert_eq!(s5.child_tag, "base-tag");
    assert_eq!(s5.active_branch_id, "branch-1b");

    // B-9: a dylib that rebinds nothing is an error and the previous branch stays live.
    let sz = find_stage(&stages, "zero_symbols");
    assert_eq!(sz.rc, -1);
    assert!(sz.error.contains("rebinds 0 Swift"), "{}", sz.error);
    assert_eq!(sz.objc_badge, "objc-branch1b");
    assert_eq!(sz.active_branch_id, "branch-1b");

    // P2: an image dyld would refuse is rejected before any teardown hook runs.
    let sg = find_stage(&stages, "not_a_dylib");
    assert_eq!(sg.rc, -1);
    assert!(sg.error.contains("preflight"), "{}", sg.error);
    assert_eq!(sg.teardown_callback_count, sz.teardown_callback_count);
    assert_eq!(sg.active_branch_id, "branch-1b");

    let sm = find_stage(&stages, "missing_dylib");
    assert_eq!(sm.rc, -1);
    assert!(!sm.error.is_empty());
    assert_eq!(sm.teardown_callback_count, sz.teardown_callback_count);

    // B-8: the device agent still passes sandbox_dir to the old entry point; it is accepted and
    // ignored, and no environment variable pretends to isolate branch data.
    let sl = find_stage(&stages, "legacy_sandbox");
    assert_eq!(sl.rc, 0, "{}", sl.error);
    assert_eq!(sl.env_sandbox_dir, "");
    assert_eq!(sl.active_branch_id, "");
    assert_eq!(sl.objc_badge, "objc-base");

    // The old entry point does not know the branch id, so it reports none.
    let sb = find_stage(&stages, "legacy_baseline");
    assert_eq!(sb.rc, 0, "{}", sb.error);
    assert_eq!(sb.active_branch_id, "");
    assert_eq!(sb.objc_badge, "objc-base");
}

#[derive(Debug, Deserialize)]
struct ColdProbeReport {
    cold_branch: String,
    cold_api: String,
    cap_value: i64,
    env_branch_id: String,
    env_backend_url: String,
    env_api_base_url: String,
}

/// Run the cold-launch probe with `HOME` set to `home` and return what the runtime restored.
fn run_cold_probe(probe: &Path, home: &Path) -> ColdProbeReport {
    run_cold_probe_env(probe, home, &[])
}

fn run_cold_probe_env(probe: &Path, home: &Path, env: &[(&str, &str)]) -> ColdProbeReport {
    let mut cmd = Command::new(probe);
    cmd.arg("--cold-only")
        .env("HOME", home)
        .env_remove("XCLOOM_API_BASE_URL")
        .env_remove("XCLOOM_BRANCH_ID")
        .env_remove("XCLOOM_BRANCH_BUNDLE_DYLIB")
        .env_remove("XCLOOM_BRANCH_BACKEND_URL")
        .env_remove("XCLOOM_ACTIVE_BRANCH_ID");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let run = cmd.output().expect("run ColdAndCapProbe --cold-only");
    assert!(
        run.status.success(),
        "cold probe failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    serde_json::from_slice(&run.stdout).expect("cold probe JSON")
}

fn write_state(home: &Path, state: serde_json::Value) -> PathBuf {
    let dir = home.join("Library").join("XCLoomBranches");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("active_state.json");
    fs::write(&path, state.to_string()).unwrap();
    path
}

const COLD_AND_CAP_PROBE_SWIFT: &str = r#"import Foundation
import Darwin

@objc(CapTarget)
public class CapTarget: NSObject {
    @objc public dynamic func val() -> Int { 0 }
}

@_silgen_name("xcloom_branch_snapshot_baseline")
func c_snapshot_baseline() -> Int32

@_silgen_name("xcloom_register_teardown_hook")
func c_register_teardown_hook(
    _ fn: @convention(c) (UnsafeMutableRawPointer?) -> Void,
    _ context: UnsafeMutableRawPointer?
) -> Int32

@_silgen_name("xcloom_branch_switch_to")
func c_branch_switch_to(
    _ branchId: UnsafePointer<CChar>?,
    _ dylibPath: UnsafePointer<CChar>?,
    _ apiBaseUrl: UnsafePointer<CChar>?
) -> Int32

@_silgen_name("xcloom_active_branch_id")
func c_active_branch_id() -> UnsafePointer<CChar>

@_silgen_name("xcloom_active_api_base_url")
func c_active_api_base_url() -> UnsafePointer<CChar>

@_silgen_name("xcloom_branch_loaded_count")
func c_loaded_branch_count() -> Int

@_silgen_name("xcloom_branch_last_error")
func c_branch_last_error() -> UnsafePointer<CChar>

final class MainThreadBox {
    var hookCalledCount: Int = 0
    var allRanOnMain: Bool = true
}

let mainCheckHook: @convention(c) (UnsafeMutableRawPointer?) -> Void = { raw in
    guard let raw else { return }
    let box = Unmanaged<MainThreadBox>.fromOpaque(raw).takeUnretainedValue()
    box.hookCalledCount += 1
    if pthread_main_np() == 0 {
        box.allRanOnMain = false
    }
}

func emit(_ report: [String: Any]) {
    let out = try! JSONSerialization.data(withJSONObject: report, options: [.sortedKeys])
    FileHandle.standardOutput.write(out)
}

@main
struct ColdAndCapProbe {
    static func main() {
        let coldBranch = String(cString: c_active_branch_id())
        let coldApi = String(cString: c_active_api_base_url())
        if CommandLine.arguments.count > 1 && CommandLine.arguments[1] == "--cold-only" {
            let env = ProcessInfo.processInfo.environment
            emit([
                "cold_branch": coldBranch,
                "cold_api": coldApi,
                "cap_value": CapTarget().val(),
                "env_branch_id": env["XCLOOM_ACTIVE_BRANCH_ID"] ?? "",
                "env_backend_url": env["XCLOOM_BRANCH_BACKEND_URL"] ?? "",
                "env_api_base_url": env["XCLOOM_API_BASE_URL"] ?? ""
            ])
            return
        }
        let dylibDir = CommandLine.arguments[1]
        _ = c_snapshot_baseline()

        // A real URLSession request to https://api.prod.invalid must be rewritten onto coldApi.
        let session = URLSession(configuration: .default)
        let reqSem = DispatchSemaphore(value: 0)
        var httpStatus = -1
        var httpBody = ""
        let task = session.dataTask(with: URL(string: "https://api.prod.invalid/v1/orders?page=1")!) { data, resp, _ in
            if let http = resp as? HTTPURLResponse { httpStatus = http.statusCode }
            if let data = data { httpBody = String(data: data, encoding: .utf8) ?? "" }
            reqSem.signal()
        }
        task.resume()
        reqSem.wait()
        session.invalidateAndCancel()

        // A failed open never runs teardown hooks.
        let box = MainThreadBox()
        _ = c_register_teardown_hook(mainCheckHook, Unmanaged.passUnretained(box).toOpaque())
        let failedOpenRc = c_branch_switch_to("bad", "/nonexistent/xcloom_bad_patch.dylib", nil)
        let hooksAfterFailedOpen = box.hookCalledCount

        // Switch from a background queue while the main run loop runs: hooks run on main.
        var bgDone = false
        var bgRc: Int32 = -99
        let firstDylib = (dylibDir as NSString).appendingPathComponent("libCap0.dylib")
        DispatchQueue.global(qos: .userInitiated).async {
            bgRc = c_branch_switch_to("cap-0", firstDylib, nil)
            bgDone = true
            CFRunLoopStop(CFRunLoopGetMain())
        }
        while !bgDone {
            CFRunLoopRunInMode(CFRunLoopMode.defaultMode, 0.05, true)
        }
        let hooksAfterBgSwitch = box.hookCalledCount

        // 24 distinct dylibs, all defining XCLoomBranchPatch_CapTarget: each switch must run its
        // own class (found by symbol address), and the 25th distinct dylib needs a cold relaunch.
        var all24Succeeded = (bgRc == 0) && CapTarget().val() == 100
        for idx in 1..<24 {
            let p = (dylibDir as NSString).appendingPathComponent("libCap\(idx).dylib")
            let rc = c_branch_switch_to("cap-\(idx)", p, nil)
            if rc != 0 || CapTarget().val() != 100 + idx { all24Succeeded = false }
        }
        let overCapPath = (dylibDir as NSString).appendingPathComponent("libCap24.dylib")
        let overCapRc = c_branch_switch_to("cap-24", overCapPath, nil)
        let overCapErr = String(cString: c_branch_last_error())

        emit([
            "cold_branch": coldBranch,
            "cold_api": coldApi,
            "cap_value": CapTarget().val(),
            "http_status": httpStatus,
            "http_body": httpBody,
            "failed_open_rc": failedOpenRc,
            "hooks_after_failed_open": hooksAfterFailedOpen,
            "hooks_after_bg_switch": hooksAfterBgSwitch,
            "hooks_total": box.hookCalledCount,
            "hook_ran_on_main": box.allRanOnMain,
            "all_24_succeeded": all24Succeeded,
            "loaded_count": c_loaded_branch_count(),
            "active_after_cap": String(cString: c_active_branch_id()),
            "over_cap_rc": overCapRc,
            "over_cap_err": overCapErr
        ])
    }
}
"#;

#[test]
fn darwin_branch_runtime_main_thread_teardown_cap_and_cold_launch_oracle() {
    let fx = oracle_fixture();
    let td = tempfile::tempdir().expect("create tempdir");

    // Loopback HTTP server that receives the request XCLoomBranchApiRewriteProtocol rewrote.
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral HTTP listener");
    let port = listener.local_addr().unwrap().port();
    let server_handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut stream, _) = listener
            .accept()
            .expect("accept rewritten URLSession request");
        let mut buf = [0u8; 4096];
        let mut req_bytes = Vec::new();
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            req_bytes.extend_from_slice(&buf[..n]);
            if req_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let req_str = String::from_utf8_lossy(&req_bytes).to_string();
        let body = r#"{"rewritten":true,"branch":"feat-unplugged"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        stream
            .write_all(resp.as_bytes())
            .expect("write HTTP response");
        req_str
    });

    // 25 distinct Objective-C patch dylibs; patch N makes CapTarget.val return 100 + N.
    let dylib_dir = td.path().join("cap_dylibs");
    fs::create_dir_all(&dylib_dir).unwrap();
    for i in 0..25 {
        let src = dylib_dir.join(format!("cap{i}.m"));
        fs::write(
            &src,
            format!(
                "#import <Foundation/Foundation.h>\n@interface XCLoomBranchPatch_CapTarget : NSObject\n@end\n@implementation XCLoomBranchPatch_CapTarget\n- (NSInteger)val {{ return {}; }}\n@end\n",
                100 + i
            ),
        )
        .unwrap();
        clang_dylib(&src, true, &dylib_dir.join(format!("libCap{i}.dylib")));
    }

    let runtime_dir = fx._runtime_dylib.parent().unwrap();
    let probe_swift = td.path().join("ColdAndCapProbe.swift");
    let probe_bin = td.path().join("ColdAndCapProbe");
    fs::write(&probe_swift, COLD_AND_CAP_PROBE_SWIFT).unwrap();
    run_ok(
        Command::new("/usr/bin/xcrun")
            .args(["swiftc", "-parse-as-library", "-L"])
            .arg(runtime_dir)
            .args(["-lXCLoomBranchRuntime", "-Xlinker", "-rpath", "-Xlinker"])
            .arg(runtime_dir)
            .arg(&probe_swift)
            .arg("-o")
            .arg(&probe_bin),
        "swiftc ColdAndCapProbe",
    );
    let host_uuid = macho_uuid(&probe_bin);

    // 1. Cold launch without XCLOOM_* env: active_state.json for this binary is restored and the
    //    branch backend receives the rewritten request.
    let home = td.path().join("unplugged_home");
    write_state(
        &home,
        serde_json::json!({
            "branch_id": "feat-unplugged",
            "host_uuid": host_uuid,
            "code": "none",
            "api_base_url": format!("http://127.0.0.1:{port}/preview-b2"),
        }),
    );
    let run = Command::new(&probe_bin)
        .arg(&dylib_dir)
        .env("HOME", &home)
        .env("XCLOOM_API_REWRITE_HOSTS", "api.prod.invalid")
        .env_remove("XCLOOM_API_BASE_URL")
        .env_remove("XCLOOM_BRANCH_ID")
        .output()
        .expect("run ColdAndCapProbe");
    assert!(
        run.status.success(),
        "ColdAndCapProbe failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let received_req = server_handle.join().expect("join loopback server");
    assert!(
        received_req.starts_with("GET /preview-b2/v1/orders?page=1 HTTP/1.1"),
        "expected rewritten request path on loopback server, got:\n{received_req}"
    );
    assert!(
        received_req
            .to_ascii_lowercase()
            .contains("x-xcloom-original-origin: https://api.prod.invalid"),
        "expected X-XCLoom-Original-Origin header in:\n{received_req}"
    );
    let doc: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(doc["cold_branch"], "feat-unplugged");
    assert_eq!(
        doc["cold_api"],
        format!("http://127.0.0.1:{port}/preview-b2")
    );
    assert_eq!(doc["http_status"], 200);
    assert!(doc["http_body"]
        .as_str()
        .unwrap_or("")
        .contains("\"rewritten\":true"));
    assert_eq!(doc["failed_open_rc"], -1);
    assert_eq!(doc["hooks_after_failed_open"], 0);
    assert_eq!(doc["hooks_after_bg_switch"], 1);
    assert_eq!(doc["hooks_total"], 24);
    assert_eq!(
        doc["hook_ran_on_main"], true,
        "C teardown hook must execute on the main thread even when the switch runs off-main"
    );
    assert_eq!(
        doc["all_24_succeeded"], true,
        "each same-named XCLoomBranchPatch_CapTarget must run its own code: {doc}"
    );
    assert_eq!(doc["loaded_count"], 24);
    assert_eq!(doc["active_after_cap"], "cap-23");
    assert_eq!(doc["over_cap_rc"], -1);
    assert!(
        doc["over_cap_err"]
            .as_str()
            .unwrap_or("")
            .contains("needs_cold_relaunch"),
        "expected needs_cold_relaunch error on 25th distinct branch dylib, got: {doc}"
    );

    // 2. A state without host_uuid cannot prove it belongs to this binary: discarded.
    let no_uuid_home = td.path().join("no_uuid_home");
    let state = write_state(
        &no_uuid_home,
        serde_json::json!({"branch_id": "feat-old", "api_base_url": "https://old.example"}),
    );
    let r = run_cold_probe(&probe_bin, &no_uuid_home);
    assert_eq!((r.cold_branch.as_str(), r.cold_api.as_str()), ("", ""));
    assert!(!state.exists(), "stale active_state.json must be deleted");

    // 3. B-2: the agent's branch store (`Library/XCLoomBranches/<id>/patch.dylib` + `meta.json`,
    //    `code: "dylib"` and no dylib_sha256 in active_state.json) is loaded again on a cold
    //    launch with its branch id and API base URL.
    let persisted_home = td.path().join("persisted_home");
    let store = persisted_home.join("Library/XCLoomBranches/feat-persisted");
    fs::create_dir_all(&store).unwrap();
    let cap3 = fs::read(dylib_dir.join("libCap3.dylib")).unwrap();
    let cap3_sha = sha256_hex(&cap3);
    fs::write(store.join("patch.dylib"), &cap3).unwrap();
    let write_meta = |sha: &str| {
        fs::write(
            store.join("meta.json"),
            serde_json::json!({
                "branch_id": "feat-persisted", "display_name": "feat-persisted",
                "saved_at": "2026-11-28T00:00:00Z", "dylib_sha256": sha,
            })
            .to_string(),
        )
        .unwrap();
    };
    write_meta(&cap3_sha);
    let ok_state = serde_json::json!({
        "branch_id": "feat-persisted",
        "host_uuid": host_uuid,
        "code": "dylib",
        "api_base_url": "https://pr-3.preview.example",
        "dylib_path": "Library/XCLoomBranches/feat-persisted/patch.dylib",
    });
    // JSONSerialization (which writes active_state.json) escapes '/' as "\\/".
    let ok_state_text = ok_state.to_string().replace('/', "\\/");
    let write_ok_state = || {
        let dir = persisted_home.join("Library/XCLoomBranches");
        fs::write(dir.join("active_state.json"), &ok_state_text).unwrap();
    };
    write_ok_state();
    let r = run_cold_probe(&probe_bin, &persisted_home);
    assert_eq!(r.cold_branch, "feat-persisted");
    assert_eq!(r.cold_api, "https://pr-3.preview.example");
    assert_eq!(
        r.cap_value, 103,
        "the persisted branch code must run after relaunch"
    );

    // 4. B-2: when the stored dylib cannot be used, neither the label nor the API is applied.
    let state_path = persisted_home.join("Library/XCLoomBranches/active_state.json");
    let check_baseline = |label: &str| {
        let r = run_cold_probe(&probe_bin, &persisted_home);
        assert_eq!(
            (r.cold_branch.as_str(), r.cold_api.as_str(), r.cap_value),
            ("", "", 0),
            "{label}: baseline code must not carry the branch label or backend"
        );
        assert!(
            !state_path.exists(),
            "{label}: unusable state must be deleted"
        );
    };
    write_meta(&sha256_hex(b"other"));
    write_ok_state();
    check_baseline("meta.json sha mismatch");
    fs::remove_file(store.join("meta.json")).unwrap();
    write_ok_state();
    check_baseline("meta.json missing");
    write_meta(&cap3_sha);
    for (label, bad_state) in [
        ("outside Library/XCLoomBranches", {
            let mut s = ok_state.clone();
            s["dylib_path"] = serde_json::json!(dylib_dir.join("libCap3.dylib"));
            s["dylib_sha256"] = serde_json::json!(cap3_sha);
            s
        }),
        ("missing file", {
            let mut s = ok_state.clone();
            s["dylib_path"] = serde_json::json!("Library/XCLoomBranches/feat-persisted/gone.dylib");
            s
        }),
        ("code dylib without dylib_path", {
            let mut s = ok_state.clone();
            s.as_object_mut().unwrap().remove("dylib_path");
            s
        }),
        ("no code and no dylib_path", {
            let mut s = ok_state.clone();
            let o = s.as_object_mut().unwrap();
            o.remove("dylib_path");
            o.remove("code");
            s
        }),
    ] {
        write_state(&persisted_home, bad_state);
        check_baseline(label);
    }

    // `code: "binary"` (an OTA-installed branch binary) keeps the label without any dylib.
    let mut binary_state = ok_state.clone();
    binary_state["code"] = serde_json::json!("binary");
    binary_state.as_object_mut().unwrap().remove("dylib_path");
    write_state(&persisted_home, binary_state);
    let r = run_cold_probe(&probe_bin, &persisted_home);
    assert_eq!((r.cold_branch.as_str(), r.cap_value), ("feat-persisted", 0));
    assert_eq!(r.env_branch_id, "feat-persisted");

    // A launcher-provided branch whose dylib fails to load also drops the environment it passed.
    let missing = td.path().join("missing.dylib");
    let r = run_cold_probe_env(
        &probe_bin,
        &td.path().join("env_home"),
        &[
            ("XCLOOM_BRANCH_ID", "feat-env"),
            ("XCLOOM_BRANCH_BUNDLE_DYLIB", missing.to_str().unwrap()),
            ("XCLOOM_BRANCH_BACKEND_URL", "https://env.preview.example"),
        ],
    );
    assert_eq!(r.cold_branch, "");
    assert_eq!(r.env_branch_id, "");
    assert_eq!(r.env_backend_url, "");
    assert_eq!(r.env_api_base_url, "");

    // 5. P2: after XCLOOM_MAX_FAILED_BRANCH_LAUNCHES launches that never reached the run loop,
    //    the runtime falls back to the baseline.
    write_ok_state();
    let attempts = persisted_home.join("Library/XCLoomBranches/launch_attempts");
    fs::write(&attempts, "3\n").unwrap();
    let r = run_cold_probe(&probe_bin, &persisted_home);
    assert_eq!((r.cold_branch.as_str(), r.cap_value), ("", 0));
    assert!(!attempts.exists());
}

fn read_macho64_build_version_platform(bytes: &[u8]) -> u32 {
    assert!(bytes.len() >= 32, "Mach-O too short: {} bytes", bytes.len());
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    assert_eq!(magic, 0xfeed_facf, "expected MH_MAGIC_64");
    let filetype = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    assert_eq!(filetype, 6, "expected MH_DYLIB (6)");
    let ncmds = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0x32 {
            // LC_BUILD_VERSION: cmd (4), cmdsize (4), platform (4)
            return u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap());
        }
        off += cmdsize;
    }
    panic!("missing LC_BUILD_VERSION load command in Mach-O dylib");
}

#[test]
fn darwin_compile_branch_runtime_dylib_for_macos_simulator_and_iphoneos_platforms() {
    let _clang = resolve_xcrun_tool("clang");
    let td = tempfile::tempdir().expect("create tempdir");

    let mac_dylib = td.path().join("libXCLoomBranchRuntime_macos.dylib");
    xcloom_branches::compile_branch_runtime_dylib_for_platform(&mac_dylib, "macos")
        .expect("compile branch runtime for macos");
    assert_eq!(
        read_macho64_build_version_platform(&fs::read(&mac_dylib).unwrap()),
        1,
        "macos dylib must carry LC_BUILD_VERSION platform == 1 (PLATFORM_MACOS)"
    );

    let sim_dylib = td.path().join("libXCLoomBranchRuntime_iossim.dylib");
    xcloom_branches::compile_branch_runtime_dylib_for_platform(&sim_dylib, "ios-simulator")
        .expect("compile branch runtime for ios-simulator");
    assert_eq!(
        read_macho64_build_version_platform(&fs::read(&sim_dylib).unwrap()),
        7,
        "ios-simulator dylib must carry LC_BUILD_VERSION platform == 7 (PLATFORM_IOSSIMULATOR)"
    );

    let ios_dylib = td.path().join("libXCLoomBranchRuntime_iphoneos.dylib");
    xcloom_branches::compile_branch_runtime_dylib_for_platform(&ios_dylib, "ios")
        .expect("compile branch runtime for iphoneos");
    assert_eq!(
        read_macho64_build_version_platform(&fs::read(&ios_dylib).unwrap()),
        2,
        "iphoneos dylib must carry LC_BUILD_VERSION platform == 2 (PLATFORM_IOS)"
    );
}

#[test]
fn darwin_swiftui_dev_source_tags_compile_cleanly_under_swiftc() {
    let _swiftc = resolve_xcrun_tool("swiftc");
    let raw = r#"import SwiftUI

public struct CheckoutSummaryCard: View {
    public init() {}
    public var body: some View {
        VStack {
            Text("Total: $42")
            Divider()
        }
    }
}
"#;
    let tagged = xcloom_branches::rewrite_swiftui_opaque_bodies_with_source_tags(
        raw,
        Some("Features/Checkout/CheckoutSummaryCard.swift"),
    )
    .expect("rewrite with source tags");
    assert_eq!(tagged.rewritten_count, 1);
    assert_eq!(tagged.tagged_sites.len(), 1);
    assert_eq!(tagged.tagged_sites[0].view_type, "CheckoutSummaryCard");
    assert_eq!(tagged.tagged_sites[0].line, 5);

    let td = tempfile::tempdir().unwrap();
    let swift_file = td.path().join("CheckoutSummaryCard.swift");
    fs::write(&swift_file, &tagged.rewritten_source).unwrap();
    let tc = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-typecheck",
            "-parse-as-library",
        ])
        .arg(&swift_file)
        .output()
        .expect("swiftc -typecheck source-tagged SwiftUI view");
    assert!(
        tc.status.success(),
        "source-tagged SwiftUI view failed swiftc -typecheck:\n{}",
        String::from_utf8_lossy(&tc.stderr)
    );
}

// Hot-patch chains: a patch image compiled with `-enable-implicit-dynamic` defines its own `TX`
// slot for every function it contains, and its code calls its own functions through those slots,
// not the main executable's. A later patch that recompiles only some of those functions must be
// reached from the earlier patch's code too.

const CHAIN_CHILD_SWIFT: &str = r#"import Foundation

struct Child {
    var body: String { "@CHILD@" }
}

/// Entry point into this image's own code: `Child.body` through this image's `TX` slot.
@_cdecl("chain_child_body")
func chainChildBody() -> UnsafeMutablePointer<CChar>? { strdup(Child().body) }
"#;

const CHAIN_PARENT_SWIFT: &str = r#"import Foundation

struct Parent {
    var body: String { "@PARENT@/" + Child().body }
}

/// Entry point into this image's own code: `Parent.body` through this image's `TX` slot.
@_cdecl("chain_parent_body")
func chainParentBody() -> UnsafeMutablePointer<CChar>? { strdup(Parent().body) }
"#;

/// Host for the chain oracle. Arguments are steps: `apply:NAME=PATH` (additive hot patch),
/// `switch:NAME=PATH` (branch switch), `baseline`, or `dlopen:NAME=PATH` (plain dlopen, so the
/// patch's own `hot_rebind.c` constructor does the rebinding). After each step it prints one JSON
/// line with what the main executable and each loaded patch image's own entry points return.
const CHAIN_HOST_SWIFT: &str = r#"import Foundation

#if XCLOOM_BRANCH_RUNTIME
@_silgen_name("xcloom_branch_apply_hot_patch")
func c_apply_hot_patch(_ path: UnsafePointer<CChar>?) -> Int32

@_silgen_name("xcloom_branch_switch_to")
func c_branch_switch_to(
    _ branchId: UnsafePointer<CChar>?,
    _ dylibPath: UnsafePointer<CChar>?,
    _ apiBaseUrl: UnsafePointer<CChar>?
) -> Int32

@_silgen_name("xcloom_branch_last_error")
func c_branch_last_error() -> UnsafePointer<CChar>
#endif

typealias BodyFn = @convention(c) () -> UnsafeMutablePointer<CChar>?
typealias CountFn = @convention(c) () -> Int

let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)

struct ChainStep: Codable {
    let op: String
    let rc: Int32
    let error: String
    let parent: String
    let images: [String: String]
    let commit_writes: Int
    let patch_slot_writes: Int
}

/// What a loaded image's own copy of `sym` returns, or nil when the image is not loaded.
func imageBody(_ path: String, _ sym: String) -> String? {
    guard let h = dlopen(path, RTLD_NOW | RTLD_NOLOAD) else { return nil }
    defer { dlclose(h) }
    guard let p = dlsym(h, sym), let s = unsafeBitCast(p, to: BodyFn.self)() else { return nil }
    defer { free(s) }
    return String(cString: s)
}

/// A branch runtime counter looked up at run time, -1 when the runtime does not export it.
func runtimeCount(_ sym: String) -> Int {
    guard let p = dlsym(rtldDefault, sym) else { return -1 }
    return unsafeBitCast(p, to: CountFn.self)()
}

func runStep(_ op: String, _ images: inout [(String, String)]) -> (Int32, String) {
    if op == "baseline" {
        #if XCLOOM_BRANCH_RUNTIME
        let rc = c_branch_switch_to("baseline", nil, nil)
        return (rc, String(cString: c_branch_last_error()))
        #else
        return (-1, "no branch runtime")
        #endif
    }
    guard let colon = op.firstIndex(of: ":"), let eq = op.firstIndex(of: "=") else {
        return (-1, "bad step \(op)")
    }
    let kind = String(op[..<colon])
    let name = String(op[op.index(after: colon)..<eq])
    let path = String(op[op.index(after: eq)...])
    if !images.contains(where: { $0.0 == name }) { images.append((name, path)) }
    switch kind {
    case "dlopen":
        return dlopen(path, RTLD_NOW) == nil ? (-1, String(cString: dlerror())) : (0, "")
    #if XCLOOM_BRANCH_RUNTIME
    case "apply":
        let rc = c_apply_hot_patch(path)
        return (rc, String(cString: c_branch_last_error()))
    case "switch":
        let rc = c_branch_switch_to(name, path, nil)
        return (rc, String(cString: c_branch_last_error()))
    #endif
    default:
        return (-1, "unsupported step \(op)")
    }
}

@main
struct ChainHostMain {
    static func main() {
        var images: [(String, String)] = []
        for op in CommandLine.arguments.dropFirst() {
            let (rc, err) = runStep(op, &images)
            var seen: [String: String] = [:]
            for (name, path) in images {
                if let v = imageBody(path, "chain_parent_body") { seen["\(name).parent"] = v }
                if let v = imageBody(path, "chain_child_body") { seen["\(name).child"] = v }
            }
            let step = ChainStep(
                op: op.components(separatedBy: "=").first ?? op,
                rc: rc,
                error: err,
                parent: Parent().body,
                images: seen,
                commit_writes: runtimeCount("xcloom_branch_last_commit_writes"),
                patch_slot_writes: runtimeCount("xcloom_branch_last_patch_slot_writes")
            )
            let data = try! JSONEncoder().encode(step)
            print(String(data: data, encoding: .utf8)!)
            fflush(stdout)
        }
    }
}
"#;

struct ChainFixture {
    runtime_host: PathBuf,
    plain_host: PathBuf,
    /// Patch images in load order: A = Parent "v1" + Child "c1", B = Child "c2",
    /// C = Child "c3", D = Child "c4". Named like the canvas/direct patches (`xcloom_patch_v<N>`).
    patches: [PathBuf; 4],
}

static CHAIN_FIXTURE: OnceLock<ChainFixture> = OnceLock::new();

fn chain_swift(template: &str, value: &str) -> String {
    template
        .replace("@CHILD@", value)
        .replace("@PARENT@", value)
}

fn chain_fixture() -> &'static ChainFixture {
    CHAIN_FIXTURE.get_or_init(|| {
        let _clang = resolve_xcrun_tool("clang");
        let _swiftc = resolve_xcrun_tool("swiftc");
        let root = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("xcloom-branches-t1-chain-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create chain oracle build root");

        compile_branch_runtime_dylib(&root.join("libXCLoomBranchRuntime.dylib"))
            .expect("compiling libXCLoomBranchRuntime.dylib");

        // Every device and canvas hot patch links the hot_rebind.c constructor; it steps aside
        // when the branch runtime is loaded and rebinds on its own when it is not.
        let rebind_c = root.join("xcloom_hot_rebind.c");
        fs::write(&rebind_c, xcloom_core::macho::XCLOOM_HOT_REBIND_C).unwrap();
        let rebind_o = root.join("xcloom_hot_rebind.o");
        run_ok(
            Command::new("/usr/bin/xcrun")
                .args(["clang", "-c", "-O2", "-Wall", "-Werror"])
                .arg(&rebind_c)
                .arg("-o")
                .arg(&rebind_o),
            "clang xcloom_hot_rebind.c",
        );

        let write_src = |dir: &str, name: &str, src: String| -> PathBuf {
            let d = root.join(dir);
            fs::create_dir_all(&d).unwrap();
            let p = d.join(name);
            fs::write(&p, src).unwrap();
            p
        };
        let swiftc_base = |cmd: &mut Command| {
            cmd.args([
                "swiftc",
                "-Onone",
                "-module-name",
                "ChainApp",
                "-Xfrontend",
                "-enable-implicit-dynamic",
                "-Xlinker",
                "-interposable",
            ]);
        };

        // Main executable: Parent "v0" calls Child "c0".
        let host_child = write_src("host", "Child.swift", chain_swift(CHAIN_CHILD_SWIFT, "c0"));
        let host_parent = write_src(
            "host",
            "Parent.swift",
            chain_swift(CHAIN_PARENT_SWIFT, "v0"),
        );
        let host_main = write_src("host", "ChainHost.swift", CHAIN_HOST_SWIFT.to_string());
        let build_host = |out: &Path, with_runtime: bool| {
            let mut cmd = Command::new("/usr/bin/xcrun");
            swiftc_base(&mut cmd);
            cmd.arg("-parse-as-library");
            if with_runtime {
                cmd.args(["-D", "XCLOOM_BRANCH_RUNTIME", "-L"])
                    .arg(&root)
                    .args(["-lXCLoomBranchRuntime", "-Xlinker", "-rpath", "-Xlinker"])
                    .arg(&root);
            }
            cmd.arg(&host_child)
                .arg(&host_parent)
                .arg(&host_main)
                .arg("-o")
                .arg(out);
            run_ok(&mut cmd, &format!("swiftc chain host {}", out.display()));
        };
        let runtime_host = root.join("ChainHostRuntime");
        build_host(&runtime_host, true);
        let plain_host = root.join("ChainHostPlain");
        build_host(&plain_host, false);

        // Patches are compiled as the app module, the way device and canvas hot patches are.
        let build_patch = |n: usize, srcs: &[PathBuf]| -> PathBuf {
            let out = root.join(format!("xcloom_patch_v{n}.dylib"));
            let mut cmd = Command::new("/usr/bin/xcrun");
            swiftc_base(&mut cmd);
            cmd.args([
                "-emit-library",
                "-Xfrontend",
                "-enable-private-imports",
                "-Xlinker",
                "-undefined",
                "-Xlinker",
                "dynamic_lookup",
            ]);
            cmd.args(srcs).arg(&rebind_o).arg("-o").arg(&out);
            run_ok(&mut cmd, &format!("swiftc chain patch v{n}"));
            out
        };
        let child =
            |dir: &str, v: &str| write_src(dir, "Child.swift", chain_swift(CHAIN_CHILD_SWIFT, v));
        let a = build_patch(
            1,
            &[
                child("a", "c1"),
                write_src("a", "Parent.swift", chain_swift(CHAIN_PARENT_SWIFT, "v1")),
            ],
        );
        let b = build_patch(2, &[child("b", "c2")]);
        let c = build_patch(3, &[child("c", "c3")]);
        let d = build_patch(4, &[child("d", "c4")]);

        ChainFixture {
            runtime_host,
            plain_host,
            patches: [a, b, c, d],
        }
    })
}

#[derive(Debug, Deserialize)]
struct ChainStep {
    op: String,
    rc: i32,
    error: String,
    parent: String,
    images: BTreeMap<String, String>,
    commit_writes: i64,
    patch_slot_writes: i64,
}

impl ChainStep {
    fn image(&self, key: &str) -> &str {
        self.images
            .get(key)
            .map(String::as_str)
            .unwrap_or_else(|| panic!("step {} has no {key}: {:?}", self.op, self.images))
    }
}

/// Run the chain host and return one parsed step per argument. A crash (for example unbounded
/// recursion through a slot that points back at its own image) fails with the steps it finished.
fn run_chain_host(host: &Path, steps: &[String]) -> Vec<ChainStep> {
    // XCLOOM_HOT_REBIND_SKIP=1 would turn off the constructor the plain-host steps measure.
    let run = Command::new(host)
        .args(steps)
        .env_remove("XCLOOM_HOT_REBIND_SKIP")
        .output()
        .expect("running chain host");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success(),
        "chain host exited with {:?} after these steps:\n{stdout}\nstderr:\n{}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    let parsed: Vec<ChainStep> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("chain step JSON ({e}): {l}")))
        .collect();
    assert_eq!(parsed.len(), steps.len(), "{stdout}");
    parsed
}

fn chain_step(kind: &str, name: &str, path: &Path) -> String {
    format!("{kind}:{name}={}", path.display())
}

#[test]
fn darwin_hot_patch_chain_retargets_slots_inside_loaded_patch_images() {
    let fx = chain_fixture();
    let [a, b, c, d] = &fx.patches;
    let steps = vec![
        chain_step("apply", "A", a),
        chain_step("apply", "B", b),
        chain_step("apply", "C", c),
        chain_step("apply", "A", a),
        "baseline".to_string(),
        chain_step("apply", "B", b),
        chain_step("switch", "D", d),
        "baseline".to_string(),
    ];
    let s = run_chain_host(&fx.runtime_host, &steps);
    for st in &s {
        assert_eq!(st.rc, 0, "{}: {}", st.op, st.error);
    }

    // Patch A recompiles Parent and Child; A's Parent calls A's own Child.
    assert_eq!(s[0].parent, "v1/c1");
    assert_eq!(s[0].image("A.parent"), "v1/c1");

    // Patch B recompiles only Child. A's Parent still runs, and must reach B's Child through the
    // Child slot inside patch A, not only through the main executable's slot.
    assert_eq!(
        s[1].parent, "v1/c2",
        "patch A's Parent still calls patch A's Child"
    );
    assert_eq!(s[1].image("A.parent"), "v1/c2");
    assert_eq!(s[1].image("A.child"), "c2");
    assert_eq!(s[1].image("B.child"), "c2");
    assert!(s[1].patch_slot_writes > 0, "{s:?}");

    // Patch C on top: every older patch image follows.
    assert_eq!(s[2].parent, "v1/c3");
    assert_eq!(s[2].image("A.parent"), "v1/c3");
    assert_eq!(s[2].image("B.child"), "c3");
    assert_eq!(s[2].image("C.child"), "c3");

    // Re-applying A: A's own slots go back to A's code (never to themselves through another
    // image), and B and C follow A.
    assert_eq!(s[3].parent, "v1/c1");
    assert_eq!(s[3].image("A.child"), "c1");
    assert_eq!(s[3].image("B.child"), "c1");
    assert_eq!(s[3].image("C.child"), "c1");

    // Baseline: the main executable runs its own code and every patch image is back to the slots
    // it was loaded with, so none points at another patch's code.
    assert_eq!(s[4].parent, "v0/c0");
    assert_eq!(s[4].image("A.parent"), "v1/c1");
    assert_eq!(s[4].image("B.child"), "c2");
    assert_eq!(s[4].image("C.child"), "c3");
    assert!(s[4].patch_slot_writes > 0, "{s:?}");

    // A hot patch after the baseline: the main executable's Parent is the baseline one.
    assert_eq!(s[5].parent, "v0/c2");
    assert_eq!(s[5].image("A.parent"), "v1/c2");
    assert_eq!(s[5].image("C.child"), "c2");

    // A branch switch to D drops the hot patch and points every image's Child slot at D.
    assert_eq!(s[6].parent, "v0/c4");
    assert_eq!(s[6].image("A.parent"), "v1/c4");
    assert_eq!(s[6].image("B.child"), "c4");
    assert_eq!(s[6].image("D.child"), "c4");

    assert_eq!(s[7].parent, "v0/c0");
    assert_eq!(s[7].image("A.parent"), "v1/c1");
    assert_eq!(s[7].image("B.child"), "c2");
    assert_eq!(s[7].image("D.child"), "c4");
    assert!(s[7].commit_writes > 0, "{s:?}");
}

#[test]
fn darwin_hot_rebind_constructor_retargets_slots_inside_older_patch_images() {
    let fx = chain_fixture();
    let [a, b, c, _] = &fx.patches;
    let steps = vec![
        chain_step("dlopen", "A", a),
        chain_step("dlopen", "B", b),
        chain_step("dlopen", "C", c),
    ];
    let s = run_chain_host(&fx.plain_host, &steps);
    for st in &s {
        assert_eq!(st.rc, 0, "{}: {}", st.op, st.error);
        assert_eq!(st.commit_writes, -1, "this host has no branch runtime");
    }
    assert_eq!(s[0].parent, "v1/c1");
    assert_eq!(
        s[1].parent, "v1/c2",
        "patch A's Parent still calls patch A's Child"
    );
    assert_eq!(s[1].image("A.child"), "c2");
    assert_eq!(s[2].parent, "v1/c3");
    assert_eq!(s[2].image("A.parent"), "v1/c3");
    assert_eq!(s[2].image("B.child"), "c3");
    assert_eq!(s[2].image("C.child"), "c3");
}
