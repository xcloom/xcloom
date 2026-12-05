//! T1 oracle test for `xcloom cache-why` across two real git worktrees of a real
//! multi-target Swift + C Xcode project.
//!
//! Runs with `cargo test -p xcloom-cli --features oracle-tests --test cache_why_oracle`.
//! Fails explicitly when required macOS oracle tools (`xcodebuild`, `xcodegen`, `git`) are missing.

#![cfg(target_os = "macos")]

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn xcloom_bin() -> &'static str {
    env!("CARGO_BIN_EXE_xcloom")
}

fn require_tool(name: &str) {
    let status = Command::new("which")
        .arg(name)
        .output()
        .unwrap_or_else(|e| panic!("failed probing oracle tool `{name}`: {e}"));
    assert!(
        status.status.success(),
        "required oracle tool `{name}` not found in PATH (oracle-tests fails when oracle is missing)"
    );
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("running git {args:?}: {e}"));
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write_xcloom_config(wt: &Path, extra_swift_conditions: Option<&str>) {
    let settings = match extra_swift_conditions {
        Some(conds) => format!(r#"{{"SWIFT_ACTIVE_COMPILATION_CONDITIONS": "{conds}"}}"#),
        None => "{}".to_string(),
    };
    let body = format!(
        r#"{{
  "name": "CacheWhyOracleApp",
  "project": "CacheWhyOracleApp.xcodeproj",
  "scheme": "CacheWhyOracleApp",
  "platform": "ios-simulator",
  "build_settings": {settings},
  "build_only_settings": {{
    "CODE_SIGNING_ALLOWED": "NO",
    "ARCHS": "arm64",
    "ONLY_ACTIVE_ARCH": "YES"
  }}
}}
"#
    );
    fs::write(wt.join(".xcloom.json"), body).unwrap();
}

fn run_local_build(wt: &Path, cache_dir: &Path) -> Value {
    let out = Command::new(xcloom_bin())
        .env("XCLOOM_LOCAL_CACHE_DIR", cache_dir)
        .args([
            "build",
            "--local",
            "--repo",
            &wt.to_string_lossy(),
            "--scheme",
            "CacheWhyOracleApp",
            "--platform",
            "ios-simulator",
            "--json",
        ])
        .output()
        .expect("running xcloom build --local");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "xcloom build --local failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("parsing build JSON failed ({e}):\n{stdout}"))
}

fn run_cache_why(wt: &Path, cache_dir: &Path, target: Option<&str>) -> Value {
    let mut cmd = Command::new(xcloom_bin());
    cmd.env("XCLOOM_LOCAL_CACHE_DIR", cache_dir)
        .arg("cache-why");
    if let Some(tg) = target {
        cmd.arg(tg);
    }
    cmd.args(["--repo", &wt.to_string_lossy(), "--json"]);
    let out = cmd.output().expect("running xcloom cache-why");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "xcloom cache-why failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("parsing cache-why JSON failed ({e}):\n{stdout}"))
}

#[test]
fn cache_why_attributes_cross_worktree_flag_source_and_header_deltas() {
    require_tool("git");
    require_tool("xcodegen");
    require_tool("xcodebuild");

    let td = TempDir::new().unwrap();
    let root = fs::canonicalize(td.path()).unwrap();
    let origin = root.join("origin");
    let wt_a = root.join("wt-a");
    let wt_b = root.join("wt-b");
    let cache_dir = root.join("cache");
    fs::create_dir_all(origin.join("CoreKit")).unwrap();
    fs::create_dir_all(origin.join("CacheWhyOracleApp")).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    fs::write(
        origin.join("project.yml"),
        r#"name: CacheWhyOracleApp
options:
  bundleIdPrefix: com.xcloom.oracle
  deploymentTarget:
    iOS: "18.0"
settings:
  base:
    SWIFT_VERSION: "5.10"
    CODE_SIGNING_ALLOWED: "NO"
    ARCHS: arm64
    ONLY_ACTIVE_ARCH: "YES"
targets:
  CoreKit:
    type: framework
    platform: iOS
    sources:
      - path: CoreKit
        excludes:
          - "*.h"
      - path: CoreKit/CoreKit.h
        buildPhase: headers
        headerVisibility: public
      - path: CoreKit/CoreBridge.h
        buildPhase: headers
        headerVisibility: public
    settings:
      base:
        DEFINES_MODULE: "YES"
        PRODUCT_BUNDLE_IDENTIFIER: com.xcloom.oracle.corekit
        INFOPLIST_FILE: CoreKit/Info.plist
        CLANG_ENABLE_MODULES: "YES"
  CacheWhyOracleApp:
    type: application
    platform: iOS
    sources:
      - path: CacheWhyOracleApp
    dependencies:
      - target: CoreKit
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.xcloom.oracle.app
        INFOPLIST_FILE: CacheWhyOracleApp/Info.plist
schemes:
  CacheWhyOracleApp:
    build:
      targets:
        CoreKit: all
        CacheWhyOracleApp: all
"#,
    )
    .unwrap();

    let plist = |name: &str, pkg: &str| {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key>
  <string>{name}</string>
  <key>CFBundlePackageType</key>
  <string>{pkg}</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
</dict>
</plist>
"#
        )
    };
    fs::write(origin.join("CoreKit/Info.plist"), plist("CoreKit", "FMWK")).unwrap();
    fs::write(
        origin.join("CacheWhyOracleApp/Info.plist"),
        plist("CacheWhyOracleApp", "APPL"),
    )
    .unwrap();
    fs::write(
        origin.join("CoreKit/CoreKit.h"),
        "#import <CoreKit/CoreBridge.h>\n",
    )
    .unwrap();
    fs::write(
        origin.join("CoreKit/CoreBridge.h"),
        "#ifndef CORE_BRIDGE_H\n#define CORE_BRIDGE_H\n#define CORE_BRIDGE_MAGIC 42\nint core_bridge_value(int input);\n#endif\n",
    )
    .unwrap();
    fs::write(
        origin.join("CoreKit/CoreBridge.c"),
        "#include \"CoreBridge.h\"\nint core_bridge_value(int input) { return input + CORE_BRIDGE_MAGIC; }\n",
    )
    .unwrap();
    fs::write(
        origin.join("CoreKit/CoreLogic.swift"),
        "import Foundation\npublic struct CoreLogic {\n    public init() {}\n    public func compute(_ x: Int) -> Int {\n        let base = Int(core_bridge_value(Int32(x)))\n        #if CACHE_WHY_ORACLE_FLAG\n        return base * 2\n        #else\n        return base + 1\n        #endif\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        origin.join("CacheWhyOracleApp/AppMain.swift"),
        "import Foundation\nimport CoreKit\n@main\nstruct Entry {\n    static func main() { _ = CoreLogic().compute(7) }\n}\n",
    )
    .unwrap();
    write_xcloom_config(&origin, None);

    let xg = Command::new("xcodegen")
        .current_dir(&origin)
        .args(["generate", "--spec", "project.yml"])
        .output()
        .expect("running xcodegen");
    assert!(
        xg.status.success(),
        "xcodegen failed: {}",
        String::from_utf8_lossy(&xg.stderr)
    );

    run_git(&origin, &["init", "-q", "-b", "main"]);
    run_git(&origin, &["add", "-A"]);
    run_git(
        &origin,
        &[
            "-c",
            "user.name=Oracle",
            "-c",
            "user.email=oracle@example.invalid",
            "commit",
            "-q",
            "-m",
            "fixture",
        ],
    );
    run_git(
        &origin,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            &wt_a.to_string_lossy(),
            "HEAD",
        ],
    );
    run_git(
        &origin,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            &wt_b.to_string_lossy(),
            "HEAD",
        ],
    );

    // 1. Baseline build in wt-a (no prior ledger -> misses are honestly `unknown`, never `first_seen`).
    let _ = run_local_build(&wt_a, &cache_dir);
    let why_a = run_cache_why(&wt_a, &cache_dir, None);
    assert_eq!(why_a["ok"], true);
    assert!(
        why_a["cache_report"]["misses_by_reason"]["unknown"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert_eq!(why_a["cache_report"]["unknown_share"], 1.0);
    assert!(why_a["cache_report"]["misses_by_reason"]
        .get("first_seen")
        .is_none());

    // 2. Clean build in wt-b hits 100% of wt-a's cached tasks.
    let _ = run_local_build(&wt_b, &cache_dir);
    let why_b_clean = run_cache_why(&wt_b, &cache_dir, None);
    assert_eq!(why_b_clean["ok"], true);
    assert!(why_b_clean["cache_report"]["hits"].as_u64().unwrap_or(0) > 0);
    assert_eq!(why_b_clean["cache_report"]["misses"], 0);

    // 3. Build-flag delta in wt-b -> `settings_changed` naming CACHE_WHY_ORACLE_FLAG.
    write_xcloom_config(&wt_b, Some("DEBUG CACHE_WHY_ORACLE_FLAG"));
    let _ = run_local_build(&wt_b, &cache_dir);
    let why_b_flag = run_cache_why(&wt_b, &cache_dir, None);
    let rep_flag = &why_b_flag["cache_report"];
    assert!(
        rep_flag["misses_by_reason"]["settings_changed"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "expected settings_changed, got {rep_flag}"
    );
    assert_eq!(rep_flag["unknown_share"], 0.0, "{rep_flag}");
    let flag_examples: Vec<&str> = rep_flag["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["reason"] == "settings_changed")
        .flat_map(|r| r["examples"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .collect();
    assert!(
        flag_examples
            .iter()
            .any(|e| e.contains("CACHE_WHY_ORACLE_FLAG")),
        "expected CACHE_WHY_ORACLE_FLAG in {flag_examples:?}"
    );

    // Target-scoped `xcloom cache-why CoreKit` returns CoreKit's settings_changed misses.
    let why_corekit = run_cache_why(&wt_b, &cache_dir, Some("CoreKit"));
    assert_eq!(why_corekit["target"], "CoreKit");
    assert!(
        why_corekit["cache_report"]["misses_by_reason"]["settings_changed"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // Restore clean flags in wt-b before source & header deltas.
    write_xcloom_config(&wt_b, None);
    let _ = run_local_build(&wt_b, &cache_dir);

    // 4. Swift source delta in wt-b -> `input_changed` naming CoreLogic.swift.
    let swift_path = wt_b.join("CoreKit/CoreLogic.swift");
    let orig_swift = fs::read_to_string(&swift_path).unwrap();
    fs::write(
        &swift_path,
        orig_swift.replace("return base + 1", "return base + 9"),
    )
    .unwrap();
    let _ = run_local_build(&wt_b, &cache_dir);
    let why_swift = run_cache_why(&wt_b, &cache_dir, None);
    let rep_swift = &why_swift["cache_report"];
    assert!(
        rep_swift["misses_by_reason"]["input_changed"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "expected input_changed, got {rep_swift}"
    );
    assert_eq!(rep_swift["unknown_share"], 0.0, "{rep_swift}");
    let swift_examples: Vec<&str> = rep_swift["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["reason"] == "input_changed")
        .flat_map(|r| r["examples"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .collect();
    assert!(
        swift_examples.iter().any(|e| e.contains("CoreLogic.swift")),
        "expected CoreLogic.swift in {swift_examples:?}"
    );

    // 5. C header delta in wt-b -> `upstream_changed`, ZERO false `settings_changed`, ZERO `unknown`.
    let hdr_path = wt_b.join("CoreKit/CoreBridge.h");
    let orig_hdr = fs::read_to_string(&hdr_path).unwrap();
    fs::write(&hdr_path, orig_hdr.replace("42", "99")).unwrap();
    let _ = run_local_build(&wt_b, &cache_dir);
    let why_hdr = run_cache_why(&wt_b, &cache_dir, None);
    let rep_hdr = &why_hdr["cache_report"];
    assert!(
        rep_hdr["misses_by_reason"]["upstream_changed"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "expected upstream_changed for header edit, got {rep_hdr}"
    );
    assert_eq!(
        rep_hdr["misses_by_reason"]
            .get("settings_changed")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        0,
        "header edit must not falsely attribute settings_changed: {rep_hdr}"
    );
    assert_eq!(rep_hdr["unknown_share"], 0.0, "{rep_hdr}");

    // 6. Read-only `--log` on the saved header log matches pre-build ledger (`upstream_changed`,
    // never `evicted_or_not_stored`, zero fake `removed` env vars).
    let saved_log = why_hdr["xcodebuild_log"]
        .as_str()
        .expect("xcodebuild_log path");
    let copied_log = root.join("header-copy.log");
    fs::copy(saved_log, &copied_log).unwrap();
    let out_log = Command::new(xcloom_bin())
        .env("XCLOOM_LOCAL_CACHE_DIR", &cache_dir)
        .args([
            "cache-why",
            "--repo",
            &wt_b.to_string_lossy(),
            "--log",
            &copied_log.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("running xcloom cache-why --log");
    assert!(
        out_log.status.success(),
        "cache-why --log failed: {}",
        String::from_utf8_lossy(&out_log.stderr)
    );
    let why_log: Value = serde_json::from_slice(&out_log.stdout).unwrap();
    assert_eq!(why_log["source"], "log_read_only");
    assert_eq!(
        why_log["cache_report"]["misses_by_reason"]["upstream_changed"],
        rep_hdr["misses_by_reason"]["upstream_changed"]
    );
    assert_eq!(
        why_log["cache_report"]["misses_by_reason"]
            .get("evicted_or_not_stored")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        0
    );

    // 7. Empty log MUST report `status: "unavailable"` and exit non-zero.
    let empty_log = root.join("empty.log");
    fs::write(&empty_log, "").unwrap();
    let out_empty = Command::new(xcloom_bin())
        .env("XCLOOM_LOCAL_CACHE_DIR", &cache_dir)
        .args([
            "cache-why",
            "--repo",
            &wt_b.to_string_lossy(),
            "--log",
            &empty_log.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("running xcloom cache-why --log empty");
    assert!(!out_empty.status.success(), "empty log must exit non-zero");
    let empty_json: Value = serde_json::from_slice(&out_empty.stdout).unwrap();
    assert_eq!(empty_json["ok"], false);
    assert_eq!(empty_json["status"], "unavailable");
}
