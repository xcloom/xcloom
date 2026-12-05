//! T1 oracle test: `xcloom bench --rounds 1` on the repository's own XcodeGen fixture
//! (`tests/fixtures/bench-showcase`), committed to git with its generated `.xcodeproj` ignored,
//! the way XcodeGen projects are usually kept. Runs the real `xcodegen`, `xcodebuild` and the
//! built `xcloom` binary; takes about a minute.
//!
//! Runs with `cargo test -p xcloom-cli --features oracle-tests --test bench_oracle`, and in
//! `scripts/test-tier.sh T1 --oracle-only`. Fails when `git`, `xcodegen` or `xcodebuild` is
//! missing.

#![cfg(target_os = "macos")]

use serde_json::Value;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn require_tool(name: &str) {
    let out = Command::new("which")
        .arg(name)
        .output()
        .unwrap_or_else(|e| panic!("failed probing oracle tool `{name}`: {e}"));
    assert!(
        out.status.success(),
        "required oracle tool `{name}` not found in PATH (oracle-tests fails when oracle is missing)"
    );
}

fn run(dir: &Path, program: &str, args: &[&str]) {
    let out = Command::new(program)
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("running {program} {args:?}: {e}"));
    assert!(
        out.status.success(),
        "{program} {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn bench_runs_on_the_xcodegen_showcase_with_an_ignored_xcodeproj() {
    require_tool("git");
    require_tool("xcodegen");
    require_tool("xcodebuild");

    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bench-showcase");
    let td = TempDir::new().unwrap();
    let repo = td.path().join("showcase");
    run(
        td.path(),
        "/bin/cp",
        &["-R", &fixture.to_string_lossy(), &repo.to_string_lossy()],
    );
    let ignore = std::fs::read_to_string(repo.join(".gitignore")).unwrap();
    assert!(
        ignore
            .lines()
            .any(|l| l.trim() == "BenchShowcase.xcodeproj/"),
        "the fixture must keep its generated project out of git: {ignore}"
    );
    assert!(!repo.join("BenchShowcase.xcodeproj").exists());
    run(&repo, "git", &["init", "-q"]);
    run(&repo, "git", &["add", "-A"]);
    run(
        &repo,
        "git",
        &[
            "-c",
            "user.name=bench-oracle",
            "-c",
            "user.email=bench-oracle@example.com",
            "commit",
            "-qm",
            "fixture",
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_xcloom"))
        .env("DO_NOT_TRACK", "1")
        .args(["bench", "--rounds", "1", "--json", "--repo"])
        .arg(&repo)
        .output()
        .expect("running xcloom bench");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "xcloom bench failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    let report: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("bench JSON ({e}):\n{stdout}\nstderr: {stderr}"));
    assert_eq!(report["ok"], Value::Bool(true), "{report}");
    assert_eq!(report["scheme"], "BenchShowcase", "{report}");
    let scenarios = report["scenarios"].as_array().expect("scenarios");
    for id in [
        "cold_wt1",
        "no_change_wt1",
        "new_worktree_wt2",
        "one_line_edit_wt2",
    ] {
        let row = scenarios
            .iter()
            .find(|s| s["id"] == id)
            .unwrap_or_else(|| panic!("scenario {id} missing: {report}"));
        for side in ["native", "xcloom"] {
            let secs = row[side]["median_secs"].as_f64().unwrap_or(0.0);
            assert!(secs > 0.0, "{id} {side} has no timing: {report}");
        }
    }
    // The benchmark never writes into the repository it measures.
    assert!(!repo.join("BenchShowcase.xcodeproj").exists());
    run(&repo, "git", &["diff", "--quiet"]);
}
