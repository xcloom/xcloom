//! T1 oracle test: the first one-line Swift edit in a new worktree, whose targets were all
//! restored from the cache its first worktree filled, costs about what a steady-state edit costs.
//!
//! Before the fix the implicit Clang module cache lived in each worktree's own build folder, so
//! that first edit rebuilt every SDK `.pcm` (on an M3 Ultra: 3.85 s against 1.04 s for the next
//! edit, `xcloom bench` 0.86x against xcodebuild). Two checks, on a copy of
//! `tests/fixtures/bench-showcase` with the real `xcloom` binary and Xcode toolchain:
//!
//! - deterministic: the first edit in the new worktree creates no `.pcm` file;
//! - timing: that edit takes at most 1.5x the median of three later edits. The ratio compares
//!   xcloom with itself on the same machine at the same moment, which is steadier than the
//!   `bench` speedup over xcodebuild (xcodebuild alone varied from 2.4 s to 4.1 s between rounds
//!   in the measurement above). The first edit is measured in two new worktrees and the faster
//!   one is used, so one scheduler stall does not fail the test.
//!
//! Runs with `cargo test -p xcloom-cli --features oracle-tests --test
//! first_edit_after_restore_oracle`, and in `scripts/test-tier.sh T1 --oracle-only`. Fails when
//! `git` or the Xcode `swift-frontend` is missing.

#![cfg(target_os = "macos")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use tempfile::TempDir;

const EDIT_FILE: &str = "App/AnimatedShaderView.swift";

fn require_tool(program: &str, args: &[&str]) {
    let out = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed probing oracle tool `{program} {args:?}`: {e}"));
    assert!(
        out.status.success(),
        "required oracle tool `{program} {args:?}` failed (oracle-tests fails when an oracle is missing): {}",
        String::from_utf8_lossy(&out.stderr)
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

struct Bench {
    td: TempDir,
}

impl Bench {
    /// A git checkout of the fixture named `name`.
    fn checkout(&self, name: &str) -> PathBuf {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bench-showcase");
        let repo = self.td.path().join(name);
        run(
            self.td.path(),
            "/bin/cp",
            &["-R", &fixture.to_string_lossy(), &repo.to_string_lossy()],
        );
        run(&repo, "git", &["init", "-q"]);
        run(&repo, "git", &["add", "-A"]);
        run(
            &repo,
            "git",
            &[
                "-c",
                "user.name=first-edit-oracle",
                "-c",
                "user.email=first-edit-oracle@example.com",
                "commit",
                "-qm",
                "fixture",
            ],
        );
        repo
    }

    /// `xcloom build` of `repo` against the shared private cache; returns wall seconds and the
    /// JSON report.
    fn build(&self, repo: &Path) -> (f64, Value) {
        let home = self.td.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let t0 = Instant::now();
        let out = Command::new(env!("CARGO_BIN_EXE_xcloom"))
            .env("HOME", &home)
            .env("DO_NOT_TRACK", "1")
            .env("XCLOOM_NO_GLOBAL_CAS", "1")
            .env("XCLOOM_LOCAL_CACHE_DIR", self.cache_dir())
            .env_remove("XCLOOM_SHARED_MODULE_CACHE_PATH")
            .args(["build", "--local", "--engine", "direct", "--json", "--repo"])
            .arg(repo)
            .output()
            .expect("running xcloom build");
        let secs = t0.elapsed().as_secs_f64();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "xcloom build failed:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|e| panic!("build JSON ({e}):\n{stdout}"));
        assert_eq!(report["ok"], Value::Bool(true), "{report}");
        assert_eq!(report["engine"], "direct", "{report}");
        (secs, report)
    }

    fn cache_dir(&self) -> PathBuf {
        self.td.path().join("cache")
    }

    /// Every `.pcm` file under the cache root, wherever a build put its module cache.
    fn pcm_files(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![self.cache_dir()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let Ok(ft) = ent.file_type() else { continue };
                if ft.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|e| e == "pcm") {
                    out.push(p);
                }
            }
        }
        out.sort();
        out
    }
}

/// The edit `xcloom bench` makes: a new private function at the end of the file.
fn edit(repo: &Path, marker: &str) {
    let path = repo.join(EDIT_FILE);
    let mut src = std::fs::read_to_string(&path).unwrap();
    src.push_str(&format!(
        "\nprivate func __firstEditOracle_{marker}() -> String {{ \"{marker}\" }}\n"
    ));
    std::fs::write(&path, src).unwrap();
}

#[test]
fn first_edit_in_a_restored_worktree_costs_a_steady_state_edit() {
    require_tool("git", &["--version"]);
    require_tool("xcrun", &["--find", "swift-frontend"]);
    let bench = Bench {
        td: TempDir::new().unwrap(),
    };

    let wt1 = bench.checkout("wt1");
    bench.build(&wt1);
    let pcms_after_cold = bench.pcm_files();
    assert!(
        !pcms_after_cold.is_empty(),
        "the cold build must populate a module cache under {}",
        bench.cache_dir().display()
    );

    let mut first_edits = Vec::new();
    let mut last = None;
    for name in ["wt2", "wt3"] {
        let wt = bench.checkout(name);
        let (_, restored) = bench.build(&wt);
        assert_eq!(
            restored["compiled_swift_targets"],
            Value::from(0),
            "{name} restores every Swift target from the cache: {restored}"
        );
        let pcms_before = bench.pcm_files();
        edit(&wt, &format!("{name}_first"));
        let (secs, report) = bench.build(&wt);
        assert_eq!(
            report["perf_audit"]["swift"]["perfile_o_misses"],
            Value::from(1),
            "{name}: the first edit compiles only the edited file: {report}"
        );
        let pcms_after = bench.pcm_files();
        let new: Vec<&PathBuf> = pcms_after
            .iter()
            .filter(|p| !pcms_before.contains(p))
            .collect();
        assert!(
            new.is_empty(),
            "{name}: the first edit after a restore rebuilt {} module(s), e.g. {}",
            new.len(),
            new[0].display()
        );
        first_edits.push(secs);
        last = Some(wt);
    }

    let wt = last.unwrap();
    let mut steady: Vec<f64> = (0..3)
        .map(|i| {
            edit(&wt, &format!("steady_{i}"));
            bench.build(&wt).0
        })
        .collect();
    steady.sort_by(|a, b| a.total_cmp(b));
    let steady_median = steady[1];
    let first = first_edits.iter().copied().fold(f64::INFINITY, f64::min);
    assert!(
        first <= 1.5 * steady_median,
        "first edit after a restore took {first:.2}s (runs: {first_edits:?}), steady-state edits {steady:?} (median {steady_median:.2}s); limit 1.5x"
    );
}
