//! T1 Clean-Room Empty-HOME Day-1 Diagnostic Golden Suite + 7-Commit `xcloom bisect` Oracle.
//!
//! Runs the real `xcloom` binary with `.env_clear()`, a blank temporary `HOME`, minimal
//! `PATH=/usr/bin:/bin`, and zero `XCLOOM_*` variables across 10 Day-1 failure/doctor scenarios
//! plus a real 7-commit `xcloom bisect` regression hunt.

#![cfg(feature = "oracle-tests")]

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use xcloom_pack::zip_parallel::pack_directory_to_ipa_zip;
use xcloom_sign::{sign_app_tree_pure, SigningMaterial};

struct CleanRoom {
    _td: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    tmp: PathBuf,
    empty_dir: PathBuf,
}

impl CleanRoom {
    fn new() -> Self {
        let td = tempfile::tempdir().expect("create clean-room tempdir");
        let root = fs::canonicalize(td.path()).expect("canonicalize tempdir");
        let home = root.join("home");
        let tmp = root.join("tmp");
        let empty_dir = root.join("empty_workspace");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&tmp).unwrap();
        fs::create_dir_all(&empty_dir).unwrap();
        Self {
            _td: td,
            root,
            home,
            tmp,
            empty_dir,
        }
    }

    fn run_in(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_xcloom"))
            .args(args)
            .current_dir(cwd)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", &self.tmp)
            .output()
            .unwrap_or_else(|e| panic!("failed spawning xcloom {args:?}: {e}"))
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in(&self.empty_dir, args)
    }
}

fn stdout_str(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr_str(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn parse_single_json_stdout(label: &str, o: &Output) -> Value {
    let text = stdout_str(o);
    let docs: Vec<Value> = serde_json::Deserializer::from_str(&text)
        .into_iter::<Value>()
        .collect::<Result<_, _>>()
        .unwrap_or_else(|e| {
            panic!(
                "[{label}] stdout is not valid JSON ({e}):\n--- stdout ---\n{text}\n--- stderr ---\n{}",
                stderr_str(o)
            )
        });
    assert_eq!(
        docs.len(),
        1,
        "[{label}] expected exactly 1 JSON document on stdout, got {}:\n{text}",
        docs.len()
    );
    docs.into_iter().next().unwrap()
}

/// Build a valid minimal arm64 iOS Mach-O executable (with `LC_UUID` and `LC_BUILD_VERSION`),
/// ad-hoc sign it in pure Rust, and pack it into `Payload/CleanRoomDemo.app` inside an `.ipa`.
fn build_synthetic_adhoc_ipa(root: &Path) -> PathBuf {
    let stage = root.join("ipa_stage");
    let app = stage.join("Payload/CleanRoomDemo.app");
    fs::create_dir_all(&app).unwrap();

    fs::write(
        app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>io.xcloom.cleanroom</string>
  <key>CFBundleExecutable</key><string>CleanRoomDemo</string>
  <key>CFBundleName</key><string>CleanRoomDemo</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
</dict></plist>
"#,
    )
    .unwrap();

    let mut bin = vec![0u8; 0x8000];
    let ncmds: u32 = 4; // __TEXT + __LINKEDIT + LC_UUID + LC_BUILD_VERSION
    let sizeofcmds: u32 = 152 + 72 + 24 + 24;
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
    bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    bin[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    bin[16..20].copy_from_slice(&ncmds.to_le_bytes());
    bin[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    let c0 = 32usize;
    bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
    bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());

    let s0 = c0 + 72;
    bin[s0..s0 + 6].copy_from_slice(b"__text");
    bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
    bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
    bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
    bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes()); // arm64 `ret`

    let c1 = 184usize;
    bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

    let c2 = 256usize;
    bin[c2..c2 + 4].copy_from_slice(&0x1bu32.to_le_bytes()); // LC_UUID
    bin[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
    bin[c2 + 8..c2 + 24].copy_from_slice(&[0x11u8; 16]);

    let c3 = 280usize;
    bin[c3..c3 + 4].copy_from_slice(&0x32u32.to_le_bytes()); // LC_BUILD_VERSION
    bin[c3 + 4..c3 + 8].copy_from_slice(&24u32.to_le_bytes());
    bin[c3 + 8..c3 + 12].copy_from_slice(&2u32.to_le_bytes()); // PLATFORM_IOS
    bin[c3 + 12..c3 + 16].copy_from_slice(&0x0011_0000u32.to_le_bytes()); // iOS 17.0
    bin[c3 + 16..c3 + 20].copy_from_slice(&0x0012_0000u32.to_le_bytes());

    let exec_path = app.join("CleanRoomDemo");
    fs::write(&exec_path, &bin).unwrap();
    fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o755)).unwrap();

    let ent_map = BTreeMap::new();
    sign_app_tree_pure(&app, "", &ent_map, &SigningMaterial::AdHoc)
        .expect("ad-hoc sign synthetic app");

    let ipa = root.join("CleanRoomDemo-adhoc.ipa");
    pack_directory_to_ipa_zip(&stage, &["Payload"], &ipa).expect("pack synthetic IPA");
    ipa
}

fn run_git(repo: &Path, home: &Path, args: &[&str]) -> String {
    let out = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_AUTHOR_NAME", "CleanRoom Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.invalid")
        .env("GIT_COMMITTER_NAME", "CleanRoom Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.invalid")
        .output()
        .unwrap_or_else(|e| panic!("spawning git {args:?}: {e}"));
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout={}\nstderr={}",
        stdout_str(&out),
        stderr_str(&out)
    );
    stdout_str(&out).trim().to_string()
}

#[test]
fn clean_room_empty_home_day1_diagnostics_golden_suite() {
    let cr = CleanRoom::new();
    let adhoc_ipa = build_synthetic_adhoc_ipa(&cr.root);

    let git_repo = cr.root.join("tiny_git_repo");
    fs::create_dir_all(&git_repo).unwrap();
    run_git(&git_repo, &cr.home, &["init", "-q", "-b", "main"]);
    fs::write(git_repo.join("README.md"), "init\n").unwrap();
    run_git(&git_repo, &cr.home, &["add", "."]);
    run_git(
        &git_repo,
        &cr.home,
        &["commit", "-q", "-m", "initial commit"],
    );

    // 1. Empty dir `xcloom build --local --json` -> exit != 0, ok: false, `code: "project_not_found"`,
    //    clear next-step hint, and zero misleading `falling back to xcodebuild` / Keychain stderr.
    //    Also verify `xcloom init --json` in empty dir emits structured `code: "project_not_found"`.
    let out1_init = cr.run(&["init", "--json"]);
    assert!(
        !out1_init.status.success(),
        "[1-init] init in empty dir must fail"
    );
    let j1_init = parse_single_json_stdout("1_init_empty", &out1_init);
    assert_eq!(j1_init["ok"], Value::Bool(false), "[1-init] {j1_init}");
    assert_eq!(
        j1_init["error"]["code"], "project_not_found",
        "[1-init] {j1_init}"
    );

    let out1 = cr.run(&["build", "--local", "--json"]);
    assert!(
        !out1.status.success(),
        "[1] build --local in empty dir must fail"
    );
    let j1 = parse_single_json_stdout("1_build_empty", &out1);
    assert_eq!(j1["ok"], Value::Bool(false), "[1] {j1}");
    assert_eq!(
        j1["error"]["code"], "project_not_found",
        "[1] expected code `project_not_found` for empty dir `xcloom build --local --json`, got: {j1}"
    );
    let msg1 = j1["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg1.contains(".xcodeproj")
            && msg1.contains(".xcworkspace")
            && msg1.contains("Package.swift")
            && msg1.contains("--repo")
            && msg1.contains("xcloom init"),
        "[1] expected clear missing-project message with next-step hint, got: {j1}"
    );
    let err1 = stderr_str(&out1);
    assert!(
        !err1.contains("falling back to xcodebuild") && !err1.contains("Keychain"),
        "[1] empty-dir build --local must not emit misleading engine/Keychain fallback stderr: {err1}"
    );

    // 2. `xcloom preview --relay-url http://127.0.0.1:8080 --json` -> refused (never serves loopback).
    let out2 = cr.run(&["preview", "--relay-url", "http://127.0.0.1:8080", "--json"]);
    assert!(!out2.status.success(), "[2] preview loopback must fail");
    let j2 = parse_single_json_stdout("2_preview_loopback", &out2);
    assert_eq!(j2["ok"], Value::Bool(false), "[2] {j2}");
    let msg2 = j2["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg2.contains("XCLOOM-PREVIEW-PUBLIC-HTTPS-REQUIRED") && msg2.contains("127.0.0.1"),
        "[2] expected explicit loopback refusal, got: {j2}"
    );

    // 3. `xcloom preview --relay-url http://example.com --json` -> refused (HTTPS required).
    let out3 = cr.run(&["preview", "--relay-url", "http://example.com", "--json"]);
    assert!(!out3.status.success(), "[3] preview plain HTTP must fail");
    let j3 = parse_single_json_stdout("3_preview_http", &out3);
    assert_eq!(j3["ok"], Value::Bool(false), "[3] {j3}");
    let msg3 = j3["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg3.contains("XCLOOM-PREVIEW-PUBLIC-HTTPS-REQUIRED") && msg3.contains("HTTPS"),
        "[3] expected explicit HTTPS requirement, got: {j3}"
    );

    // 4. `xcloom sign /nonexistent/App.app --json` -> exit != 0, clear diagnostic.
    let out4 = cr.run(&["sign", "/nonexistent/App.app", "--json"]);
    assert!(
        !out4.status.success(),
        "[4] sign nonexistent path must fail"
    );
    let j4 = parse_single_json_stdout("4_sign_nonexistent", &out4);
    assert_eq!(j4["ok"], Value::Bool(false), "[4] {j4}");
    let msg4 = j4["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg4.contains("/nonexistent/App.app") && msg4.contains("does not exist"),
        "[4] expected clear missing target diagnostic, got: {j4}"
    );

    // 5. `xcloom preflight <synthetic-adhoc-ipa> --method app-store --json` -> exit 1, structured ITMS-* errors.
    let out5 = cr.run(&[
        "preflight",
        adhoc_ipa.to_str().unwrap(),
        "--method",
        "app-store",
        "--json",
    ]);
    assert_eq!(
        out5.status.code(),
        Some(1),
        "[5] expected exit 1: {}",
        stderr_str(&out5)
    );
    let j5 = parse_single_json_stdout("5_preflight_adhoc_ipa", &out5);
    assert_eq!(j5["ok"], Value::Bool(false), "[5] {j5}");
    let issues5 = j5["issues"].as_array().expect("[5] issues must be array");
    let itms_errors: Vec<&str> = issues5
        .iter()
        .filter(|i| i["severity"] == "error")
        .filter_map(|i| i["code"].as_str())
        .filter(|c| c.starts_with("ITMS-"))
        .collect();
    assert!(
        !itms_errors.is_empty(),
        "[5] expected structured ITMS-* errors for synthetic ad-hoc IPA, got: {j5}"
    );

    // 6. `xcloom ota <synthetic-adhoc-ipa> --side-by-side --json` -> exit != 0, explicit device-installability error.
    let out6 = cr.run(&[
        "ota",
        adhoc_ipa.to_str().unwrap(),
        "--side-by-side",
        "--json",
    ]);
    assert!(
        !out6.status.success(),
        "[6] ota --side-by-side without identity must fail"
    );
    let j6 = parse_single_json_stdout("6_ota_adhoc_ipa", &out6);
    assert_eq!(j6["ok"], Value::Bool(false), "[6] {j6}");
    let msg6 = j6["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg6.contains("--side-by-side")
            && msg6.contains("ad-hoc")
            && msg6.contains("Device install prerequisites"),
        "[6] expected explicit device-installability error, got: {j6}"
    );

    // 7. `xcloom bisect --repo <temp-git-repo> --good nonexistent_ref --bad HEAD --json` -> exit != 0, clear git ref error.
    let out7 = cr.run(&[
        "bisect",
        "--repo",
        git_repo.to_str().unwrap(),
        "--good",
        "nonexistent_ref",
        "--bad",
        "HEAD",
        "--json",
    ]);
    assert!(
        !out7.status.success(),
        "[7] bisect nonexistent ref must fail"
    );
    let j7 = parse_single_json_stdout("7_bisect_badref", &out7);
    assert_eq!(j7["ok"], Value::Bool(false), "[7] {j7}");
    let msg7 = j7["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg7.contains("nonexistent_ref") && msg7.contains("git rev-parse"),
        "[7] expected clear git ref error, got: {j7}"
    );

    // 8. `xcloom sim lease --device-type "__NO_SUCH_DEVICE_999__" --json` -> exit != 0, clear message.
    let out8 = cr.run(&[
        "sim",
        "lease",
        "--device-type",
        "__NO_SUCH_DEVICE_999__",
        "--json",
    ]);
    assert!(
        !out8.status.success(),
        "[8] sim lease unknown device type must fail"
    );
    let j8 = parse_single_json_stdout("8_sim_lease_unknown", &out8);
    assert_eq!(j8["ok"], Value::Bool(false), "[8] {j8}");
    let msg8 = j8["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg8.contains("__NO_SUCH_DEVICE_999__"),
        "[8] expected clear message naming requested device type, got: {j8}"
    );

    // 9. `xcloom sim launch-instrumented --udid booted ... --json` -> exit != 0, explicit refusal of implicit "booted".
    let out9 = cr.run(&[
        "sim",
        "launch-instrumented",
        "--udid",
        "booted",
        "--bundle-id",
        "com.example.a",
        "--dylib",
        "/tmp/x.dylib",
        "--json",
    ]);
    assert!(
        !out9.status.success(),
        "[9] sim launch-instrumented --udid booted must fail"
    );
    let j9 = parse_single_json_stdout("9_sim_launch_booted", &out9);
    assert_eq!(j9["ok"], Value::Bool(false), "[9] {j9}");
    let msg9 = j9["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg9.contains("booted") && msg9.contains("--udid"),
        "[9] expected explicit refusal of implicit 'booted', got: {j9}"
    );

    // 10. `xcloom doctor --json` in empty HOME -> exit 0, valid JSON, 0 panics, 0 host workstation leaks.
    let out10 = cr.run(&["doctor", "--json"]);
    assert_eq!(
        out10.status.code(),
        Some(0),
        "[10] doctor --json must exit 0: stderr={}",
        stderr_str(&out10)
    );
    let err10 = stderr_str(&out10);
    assert!(
        !err10.contains("panicked at"),
        "[10] doctor panicked in empty HOME: {err10}"
    );
    let j10 = parse_single_json_stdout("10_doctor_empty_home", &out10);
    assert_eq!(j10["asc_api_key_ready"], Value::Bool(false), "[10] {j10}");
    assert_eq!(
        j10["remote_cluster_configured"],
        Value::Bool(false),
        "[10] {j10}"
    );
    assert_eq!(j10["cached_provisioning_profiles"], 0, "[10] {j10}");
    let prov_dir = j10["provisioning_cache_dir"].as_str().unwrap_or("");
    assert!(
        prov_dir.starts_with(cr.home.to_str().unwrap()),
        "[10] provisioning_cache_dir leaked outside clean-room HOME: {prov_dir}"
    );
    let raw10 = stdout_str(&out10);
    if let Ok(real_home) = std::env::var("HOME")
        && !real_home.is_empty()
        && real_home != cr.home.to_string_lossy()
    {
        assert!(
            !raw10.contains(&real_home),
            "[10] doctor --json leaked host workstation HOME ({real_home}):\n{raw10}"
        );
    }
    assert!(
        !raw10.contains("/Volumes/"),
        "[10] doctor --json leaked host volume path:\n{raw10}"
    );
}

#[test]
fn bisect_seven_commit_regression_finds_exact_commit_four_without_dirtying_repo() {
    let cr = CleanRoom::new();
    let repo = cr.root.join("bisect_fixture_repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    run_git(&repo, &cr.home, &["init", "-q", "-b", "main"]);

    let mut shas = Vec::with_capacity(7);
    for idx in 1..=7 {
        let status_line = if idx < 4 {
            format!("commit={idx} status=OK\n")
        } else {
            format!("commit={idx} status=REGRESSION_INTRODUCED\n")
        };
        fs::write(repo.join("Sources/AppState.swift"), &status_line).unwrap();
        run_git(&repo, &cr.home, &["add", "Sources/AppState.swift"]);
        let msg = if idx == 4 {
            "feat: commit 4 introduces regression"
        } else {
            "chore: step update"
        };
        run_git(&repo, &cr.home, &["commit", "-q", "-m", msg]);
        let sha = run_git(&repo, &cr.home, &["rev-parse", "HEAD"]);
        shas.push(sha);
    }

    let c1 = &shas[0];
    let c4 = &shas[3];
    let c7 = &shas[6];

    let head_before = run_git(&repo, &cr.home, &["rev-parse", "HEAD"]);
    assert_eq!(&head_before, c7);

    let out = cr.run(&[
        "bisect",
        "--repo",
        repo.to_str().unwrap(),
        "--good",
        c1,
        "--bad",
        c7,
        "--cmd",
        "! /usr/bin/grep -q REGRESSION_INTRODUCED Sources/AppState.swift",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "xcloom bisect failed:\nstdout={}\nstderr={}",
        stdout_str(&out),
        stderr_str(&out)
    );

    let rep = parse_single_json_stdout("bisect_7_commits", &out);
    assert_eq!(rep["ok"], Value::Bool(true), "{rep}");
    assert_eq!(
        rep["first_bad_commit"].as_str(),
        Some(c4.as_str()),
        "expected exact commit #4 ({c4}), got: {rep}"
    );
    let steps_exec = rep["steps_executed"].as_u64().unwrap_or(99);
    assert!(
        steps_exec <= 4,
        "7-commit bisect must finish in <= 4 steps, ran {steps_exec}: {rep}"
    );
    assert_eq!(rep["commits_in_range"], 6, "{rep}");

    // Original checkout must be completely untouched: same HEAD, clean working tree,
    // and zero leftover detached worktrees.
    assert_eq!(run_git(&repo, &cr.home, &["rev-parse", "HEAD"]), *c7);
    assert_eq!(
        run_git(&repo, &cr.home, &["status", "--porcelain"]),
        "",
        "xcloom bisect dirtied the repository"
    );
    let wt_list = run_git(&repo, &cr.home, &["worktree", "list", "--porcelain"]);
    let wt_count = wt_list
        .lines()
        .filter(|l| l.starts_with("worktree "))
        .count();
    assert_eq!(
        wt_count, 1,
        "xcloom bisect leaked a detached worktree:\n{wt_list}"
    );
}
