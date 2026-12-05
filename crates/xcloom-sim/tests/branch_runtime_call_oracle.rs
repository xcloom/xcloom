//! T1 oracle for the agent's call into the reversible branch runtime: the real
//! `XCLoomBranchRuntimeCall`, compiled with `swiftc` for macOS against stand-in C entry points.
//! The agent must prefer `xcloom_branch_switch_to` (so the runtime knows the branch id), fall back
//! to `xcloom_branch_switch` on older runtimes, and fail plainly when no runtime is linked.
#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_sim::XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT;

const DRIVER: &str = include_str!("branch_runtime_call_driver.swift");
const LIVE_DRIVER: &str = include_str!("branch_runtime_live_driver.swift");
const BRANCH_RUNTIME_C: &str = include_str!("../../xcloom-branches/runtime/branch_runtime.c");

/// The agent and driver compiled with `define` (cached by source hash under the target dir).
fn run_driver(define: Option<&str>) -> Value {
    assert!(
        Path::new("/usr/bin/xcrun").is_file(),
        "oracle run requires /usr/bin/xcrun (Xcode command line tools)"
    );
    let mut h = Sha256::new();
    h.update(XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT.as_bytes());
    h.update(DRIVER.as_bytes());
    h.update(define.unwrap_or("none").as_bytes());
    let key = &hex::encode(h.finalize())[..16];
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("branch-runtime-call-oracle");
    std::fs::create_dir_all(&dir).unwrap();
    let bin = dir.join(format!("driver_{key}"));
    if !bin.is_file() {
        let agent = dir.join(format!("agent_{key}.swift"));
        let driver = dir.join(format!("driver_{key}.swift"));
        std::fs::write(&agent, XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT).unwrap();
        std::fs::write(&driver, DRIVER).unwrap();
        let tmp_bin = dir.join(format!(".driver_{key}.{}", std::process::id()));
        let mut cmd = Command::new("/usr/bin/xcrun");
        cmd.args([
            "--sdk",
            "macosx",
            "swiftc",
            "-Onone",
            "-DDEBUG",
            "-parse-as-library",
        ]);
        // dlsym(RTLD_DEFAULT) must see the driver's stand-in C symbols.
        cmd.args(["-Xlinker", "-export_dynamic"]);
        if let Some(d) = define {
            cmd.arg(format!("-D{d}"));
        }
        let out = cmd
            .arg(&agent)
            .arg(&driver)
            .arg("-o")
            .arg(&tmp_bin)
            .output()
            .expect("invoke swiftc");
        assert!(
            out.status.success(),
            "compiling the branch runtime call driver failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::rename(&tmp_bin, &bin).unwrap();
    }
    let out = Command::new(&bin).output().expect("run driver");
    assert!(
        out.status.success(),
        "driver failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("driver prints JSON")
}

#[test]
fn the_agent_switches_through_switch_to_and_falls_back_only_on_older_runtimes() {
    let current = run_driver(Some("WITH_SWITCH_TO"));
    assert_eq!(current["available"], true, "{current}");
    assert!(current["ok_error"].is_null(), "{current}");
    assert!(current["baseline_error"].is_null(), "{current}");
    assert_eq!(
        current["calls"],
        serde_json::json!([
            "switch_to:checkout-pill:/tmp/p.dylib",
            "switch_to:baseline:<nil>",
            "switch_to:bad:/tmp/b.dylib"
        ]),
        "the branch id must reach the runtime: {current}"
    );
    assert_eq!(
        current["bad_error"], "xcloom_branch_switch_to failed (rc=-1): boom",
        "{current}"
    );

    let older = run_driver(Some("WITH_LEGACY_ONLY"));
    assert_eq!(older["available"], true, "{older}");
    assert_eq!(
        older["calls"],
        serde_json::json!(["switch:/tmp/p.dylib", "switch:<nil>", "switch:/tmp/b.dylib"]),
        "{older}"
    );

    let none = run_driver(None);
    assert_eq!(none["available"], false, "{none}");
    assert_eq!(
        none["ok_error"], "this build has no reversible branch runtime",
        "{none}"
    );
    assert_eq!(none["calls"], serde_json::json!([]), "{none}");
}

struct LiveRuntimeFixture {
    bin: PathBuf,
    hot_dylib: PathBuf,
    v1_dylib: PathBuf,
    v2_dylib: PathBuf,
}

fn compile_live_runtime_fixture() -> LiveRuntimeFixture {
    assert!(
        Path::new("/usr/bin/xcrun").is_file(),
        "oracle run requires /usr/bin/xcrun (Xcode command line tools)"
    );
    let mut h = Sha256::new();
    h.update(XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT.as_bytes());
    h.update(b"|");
    h.update(LIVE_DRIVER.as_bytes());
    h.update(b"|");
    h.update(BRANCH_RUNTIME_C.as_bytes());
    let key = &hex::encode(h.finalize())[..16];
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("branch-runtime-live-oracle")
        .join(key);
    std::fs::create_dir_all(&dir).unwrap();

    let runtime_dylib = dir.join("libXCLoomBranchRuntime.dylib");
    if !runtime_dylib.is_file() {
        let c_src = dir.join("branch_runtime.c");
        std::fs::write(&c_src, BRANCH_RUNTIME_C).unwrap();
        let tmp = dir.join(format!(
            ".libXCLoomBranchRuntime.{}.dylib",
            std::process::id()
        ));
        let out = Command::new("/usr/bin/xcrun")
            .args([
                "clang",
                "-dynamiclib",
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-install_name",
                "@rpath/libXCLoomBranchRuntime.dylib",
                "-framework",
                "CoreFoundation",
                "-framework",
                "Foundation",
                "-lobjc",
            ])
            .arg(&c_src)
            .arg("-o")
            .arg(&tmp)
            .output()
            .expect("compile branch_runtime.c");
        assert!(
            out.status.success(),
            "compiling branch_runtime.c failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::rename(&tmp, &runtime_dylib).unwrap();
    }

    let bin = dir.join("live_driver");
    if !bin.is_file() {
        let agent = dir.join("agent.swift");
        let driver = dir.join("driver.swift");
        std::fs::write(&agent, XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT).unwrap();
        std::fs::write(&driver, LIVE_DRIVER).unwrap();
        let tmp_bin = dir.join(format!(".live_driver.{}", std::process::id()));
        let out = Command::new("/usr/bin/xcrun")
            .args([
                "--sdk",
                "macosx",
                "swiftc",
                "-Onone",
                "-DDEBUG",
                "-parse-as-library",
                "-Xlinker",
                "-export_dynamic",
                "-L",
            ])
            .arg(&dir)
            .args(["-lXCLoomBranchRuntime", "-Xlinker", "-rpath", "-Xlinker"])
            .arg(&dir)
            .arg(&agent)
            .arg(&driver)
            .arg("-o")
            .arg(&tmp_bin)
            .output()
            .expect("compile live branch runtime driver");
        assert!(
            out.status.success(),
            "compiling live branch runtime driver failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::rename(&tmp_bin, &bin).unwrap();
    }

    let compile_patch = |name: &str, swift_src: &str| -> PathBuf {
        let out_dylib = dir.join(format!("{name}.dylib"));
        if !out_dylib.is_file() {
            let src_path = dir.join(format!("{name}.swift"));
            std::fs::write(&src_path, swift_src).unwrap();
            let tmp = dir.join(format!(".{name}.{}.dylib", std::process::id()));
            let out = Command::new("/usr/bin/xcrun")
                .args([
                    "--sdk",
                    "macosx",
                    "swiftc",
                    "-emit-library",
                    "-module-name",
                    name,
                    "-Xlinker",
                    "-undefined",
                    "-Xlinker",
                    "dynamic_lookup",
                ])
                .arg(&src_path)
                .arg("-o")
                .arg(&tmp)
                .output()
                .expect("compile patch dylib");
            assert!(
                out.status.success(),
                "compiling {name} failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            std::fs::rename(&tmp, &out_dylib).unwrap();
        }
        out_dylib
    };

    let hot_dylib = compile_patch(
        "PatchHot",
        r#"import Foundation
@objc(XCLoomBranchPatch_OracleTarget)
public class XCLoomBranchPatch_OracleTarget: NSObject {
    @objc public dynamic func label() -> String { "hot-label" }
}
"#,
    );
    let v1_dylib = compile_patch(
        "PatchV1",
        r#"import Foundation
@objc(XCLoomBranchPatch_OracleTarget)
public class XCLoomBranchPatch_OracleTarget: NSObject {
    @objc public dynamic func label() -> String { "v1-label" }
    @objc public dynamic func extra() -> String { "v1-extra" }
}
"#,
    );
    let v2_dylib = compile_patch(
        "PatchV2",
        r#"import Foundation
@objc(XCLoomBranchPatch_OracleTarget)
public class XCLoomBranchPatch_OracleTarget: NSObject {
    @objc public dynamic func label() -> String { "v2-label" }
}
"#,
    );

    LiveRuntimeFixture {
        bin,
        hot_dylib,
        v1_dylib,
        v2_dylib,
    }
}

fn run_live(bin: &Path, home: &Path, args: &[&str]) -> Value {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env("HOME", home)
        .env("XCLOOM_AGENT_STATE_DIR", home.join("agent-state"))
        .env(
            "XCLOOM_BRANCHES_STATE_DIR",
            home.join("Library/XCLoomBranches"),
        )
        .env("XCLOOM_LAN_DISABLE", "1")
        .env_remove("XCLOOM_ACTIVE_BRANCH_ID")
        .env_remove("XCLOOM_API_BASE_URL")
        .env_remove("XCLOOM_BRANCH_BACKEND_URL")
        .env_remove("XCLOOM_BRANCH_ID")
        .env_remove("XCLOOM_BRANCH_BUNDLE_DYLIB");
    let out = cmd.output().expect("run live branch runtime driver");
    assert!(
        out.status.success(),
        "live driver {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("live driver JSON")
}

/// P1-4 + P2-4 real macOS runtime oracle against real `branch_runtime.c` and real patch dylibs:
/// - Baseline revert after a hot patch actually calls `xcloom_branch_switch_to`, unloads hot IMPs,
///   persists `active_state.json`, and honestly reports `used_branch_runtime: true`.
/// - Same-branch `switch_branch` enforces `switch_gear=in_process_dylib`, unloads removed v1
///   overrides via `xcloom_branch_switch_to` instead of layering via `hot_patch`, and updates
///   persisted `patch.dylib` + `meta.json`.
/// - First cold launch after `incremental_ota` (`pending_branch.json` confirmed) publishes
///   `xcloom_active_branch_id()`, `xcloom_active_api_base_url()`, `XCLOOM_ACTIVE_BRANCH_ID`, and
///   `XCLOOM_BRANCH_BACKEND_URL` immediately on launch #1 (matching launch #2).
#[test]
fn real_branch_runtime_same_branch_baseline_revert_and_ota_first_launch_oracle() {
    let fx = compile_live_runtime_fixture();

    // --- Part 1: P1-4 baseline-revert-after-hot-patch & same-branch switch_branch ---
    let home_p14 = tempfile::tempdir().unwrap();
    let p14 = run_live(
        &fx.bin,
        home_p14.path(),
        &[
            "p1-4",
            fx.hot_dylib.to_str().unwrap(),
            fx.v1_dylib.to_str().unwrap(),
            fx.v2_dylib.to_str().unwrap(),
        ],
    );
    assert_eq!(p14["initial_label"], "baseline-label", "{p14}");
    assert_eq!(p14["initial_extra"], "baseline-extra", "{p14}");

    assert_eq!(p14["hot_ack"]["ok"], true, "{p14}");
    assert_eq!(p14["hot_ack"]["used_branch_runtime"], true, "{p14}");
    assert_eq!(p14["hot_ack"]["persisted"], false, "{p14}");
    assert_eq!(p14["after_hot_label"], "hot-label", "{p14}");
    assert_eq!(p14["after_hot_branch"], "baseline", "{p14}");

    // Baseline revert after hot patch MUST unload the hot patch and persist baseline.
    assert_eq!(p14["revert_ack"]["ok"], true, "{p14}");
    assert_eq!(p14["revert_ack"]["used_branch_runtime"], true, "{p14}");
    assert_eq!(p14["revert_ack"]["persisted"], true, "{p14}");
    assert_eq!(
        p14["after_revert_label"], "baseline-label",
        "baseline revert must unload hot-patched IMPs: {p14}"
    );
    assert_eq!(p14["after_revert_c_branch"], "baseline", "{p14}");

    // Switch to feat-checkout v1.
    assert_eq!(p14["v1_ack"]["ok"], true, "{p14}");
    assert_eq!(p14["v1_ack"]["used_branch_runtime"], true, "{p14}");
    assert_eq!(p14["v1_ack"]["persisted"], true, "{p14}");
    assert_eq!(p14["after_v1_label"], "v1-label", "{p14}");
    assert_eq!(p14["after_v1_extra"], "v1-extra", "{p14}");
    assert_eq!(p14["after_v1_c_branch"], "feat-checkout", "{p14}");

    // Same-branch switch without switch_gear=in_process_dylib must be refused.
    assert_eq!(p14["refused_ack"]["ok"], false, "{p14}");
    assert_eq!(p14["refused_ack"]["error"], "switch_gear_refused", "{p14}");
    assert_eq!(p14["after_refused_label"], "v1-label", "{p14}");
    assert_eq!(p14["after_refused_extra"], "v1-extra", "{p14}");

    // Same-branch switch to v2 must unload v1's extra() override and persist v2.dylib.
    assert_eq!(p14["v2_ack"]["ok"], true, "{p14}");
    assert_eq!(p14["v2_ack"]["used_branch_runtime"], true, "{p14}");
    assert_eq!(p14["v2_ack"]["persisted"], true, "{p14}");
    assert_eq!(p14["after_v2_label"], "v2-label", "{p14}");
    assert_eq!(
        p14["after_v2_extra"], "baseline-extra",
        "deleted symbol from v1 must revert to baseline on same-branch v2 switch: {p14}"
    );
    assert_eq!(p14["after_v2_c_branch"], "feat-checkout", "{p14}");

    let branches_dir = home_p14.path().join("Library/XCLoomBranches");
    let stored_v2 = std::fs::read(branches_dir.join("feat-checkout/patch.dylib")).unwrap();
    let expected_v2 = std::fs::read(&fx.v2_dylib).unwrap();
    assert_eq!(
        stored_v2, expected_v2,
        "same-branch v2 switch must update persisted patch.dylib"
    );
    let meta: Value = serde_json::from_slice(
        &std::fs::read(branches_dir.join("feat-checkout/meta.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        meta["dylib_sha256"],
        hex::encode(Sha256::digest(&expected_v2)),
        "{meta}"
    );

    // --- Part 2: P2-4 first cold launch after incremental_ota ---
    let home_ota = tempfile::tempdir().unwrap();
    let uuid_resp = run_live(&fx.bin, home_ota.path(), &["host-uuid"]);
    let host_uuid = uuid_resp["host_uuid"].as_str().unwrap();
    assert!(!host_uuid.is_empty(), "{uuid_resp}");

    let ota_branches_dir = home_ota.path().join("Library/XCLoomBranches");
    std::fs::create_dir_all(&ota_branches_dir).unwrap();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let pending = serde_json::json!({
        "branch_id": "feat-ota",
        "api_base_url": "https://pr-42.preview.example.test",
        "expected_host_uuid": host_uuid,
        "written_by_host_uuid": "00000000-0000-0000-0000-000000000001",
        "saved_at_unix_ms": now_ms,
    });
    std::fs::write(
        ota_branches_dir.join("pending_branch.json"),
        serde_json::to_vec(&pending).unwrap(),
    )
    .unwrap();
    assert!(!ota_branches_dir.join("active_state.json").exists());

    // Launch #1: pending_branch.json confirmed -> C xcloom_active_branch_id() must be populated immediately!
    let launch1 = run_live(&fx.bin, home_ota.path(), &["ota-cold-launch"]);
    assert_eq!(launch1["pre_start_c_branch"], "", "{launch1}");
    assert_eq!(
        launch1["c_active_branch_id"], "feat-ota",
        "xcloom_active_branch_id() must be populated on launch #1: {launch1}"
    );
    assert_eq!(
        launch1["c_active_api_base_url"], "https://pr-42.preview.example.test",
        "{launch1}"
    );
    assert_eq!(launch1["swift_branch_id"], "feat-ota", "{launch1}");
    assert_eq!(launch1["env_active_branch_id"], "feat-ota", "{launch1}");
    assert_eq!(
        launch1["env_api_base_url"], "https://pr-42.preview.example.test",
        "{launch1}"
    );
    assert_eq!(
        launch1["env_backend_url"], "https://pr-42.preview.example.test",
        "{launch1}"
    );
    assert!(!ota_branches_dir.join("pending_branch.json").exists());
    assert!(ota_branches_dir.join("active_state.json").exists());

    // Launch #2: active_state.json read by C constructor -> must match launch #1 identically.
    let launch2 = run_live(&fx.bin, home_ota.path(), &["ota-cold-launch"]);
    assert_eq!(launch2["pre_start_c_branch"], "feat-ota", "{launch2}");
    assert_eq!(launch2["c_active_branch_id"], "feat-ota", "{launch2}");
    assert_eq!(
        launch2["c_active_api_base_url"], "https://pr-42.preview.example.test",
        "{launch2}"
    );
    assert_eq!(launch2["swift_branch_id"], "feat-ota", "{launch2}");
    assert_eq!(launch2["env_active_branch_id"], "feat-ota", "{launch2}");
    assert_eq!(
        launch2["env_api_base_url"], "https://pr-42.preview.example.test",
        "{launch2}"
    );
    assert_eq!(
        launch2["env_backend_url"], "https://pr-42.preview.example.test",
        "{launch2}"
    );
}
