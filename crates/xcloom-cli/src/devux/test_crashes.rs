//! Crash-report baseline snapshotting for `xcloom test` (both Direct Engine and `xcodebuild`).
//!
//! Snapshots the start timestamp and pre-existing `.ips` / `.crash` report filenames inside
//! `DiagnosticReports` BEFORE running tests so pre-existing crashes from earlier runs within the
//! lookback window never falsely fail a passing test run.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use xcloom_sim::{sim_recent_crashes, SymbolicatedCrashSummary};

fn default_diagnostic_reports_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join("Library/Logs/DiagnosticReports"))
}

/// Snapshot of `DiagnosticReports` taken immediately before executing tests.
#[derive(Debug, Clone)]
pub(crate) struct TestCrashBaseline {
    started_at: SystemTime,
    existing_paths: BTreeSet<PathBuf>,
    existing_names: BTreeSet<OsString>,
}

impl TestCrashBaseline {
    /// Capture the current timestamp and pre-existing crash report files in the host's
    /// `DiagnosticReports` directory.
    pub(crate) fn capture() -> Self {
        if std::env::consts::OS != "macos" {
            return Self {
                started_at: SystemTime::now(),
                existing_paths: BTreeSet::new(),
                existing_names: BTreeSet::new(),
            };
        }
        match default_diagnostic_reports_dir() {
            Some(dir) => Self::capture_in(&dir),
            None => Self {
                started_at: SystemTime::now(),
                existing_paths: BTreeSet::new(),
                existing_names: BTreeSet::new(),
            },
        }
    }

    /// Deterministic testable variant capturing pre-existing `.ips`/`.crash` files in `dir`.
    pub(crate) fn capture_in(dir: &Path) -> Self {
        let started_at = SystemTime::now();
        let mut existing_paths = BTreeSet::new();
        let mut existing_names = BTreeSet::new();
        if let Ok(entries) = fs::read_dir(dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                let is_report = matches!(
                    p.extension().and_then(|s| s.to_str()),
                    Some("ips" | "crash")
                );
                if !is_report {
                    continue;
                }
                if let Some(name) = p.file_name() {
                    existing_names.insert(name.to_os_string());
                }
                if let Ok(canon) = fs::canonicalize(&p) {
                    existing_paths.insert(canon);
                }
                existing_paths.insert(p);
            }
        }
        Self {
            started_at,
            existing_paths,
            existing_names,
        }
    }

    /// Return `true` only when `crash` refers to a report created after this baseline was captured.
    pub(crate) fn is_new_crash(&self, crash: &SymbolicatedCrashSummary) -> bool {
        if self.existing_paths.contains(&crash.ips_path) {
            return false;
        }
        if let Ok(canon) = fs::canonicalize(&crash.ips_path)
            && self.existing_paths.contains(&canon)
        {
            return false;
        }
        if let Some(name) = crash.ips_path.file_name()
            && self.existing_names.contains(name)
        {
            return false;
        }
        if let Ok(mtime) = fs::metadata(&crash.ips_path).and_then(|m| m.modified()) {
            // Allow 1s coarse filesystem timestamp granularity for brand-new files not in baseline,
            // while still rejecting stale pre-existing reports copied or moved in from earlier runs.
            let floor = self
                .started_at
                .checked_sub(Duration::from_secs(1))
                .unwrap_or(SystemTime::UNIX_EPOCH);
            if mtime < floor {
                return false;
            }
        }
        true
    }

    pub(crate) fn filter_new_crashes(
        &self,
        crashes: Vec<SymbolicatedCrashSummary>,
    ) -> Vec<SymbolicatedCrashSummary> {
        crashes
            .into_iter()
            .filter(|c| self.is_new_crash(c))
            .collect()
    }
}

pub(crate) fn collect_direct_test_crashes(
    built: &xcloom_direct::MacosDirectTestBuildResult,
    scheme: &str,
    run_seconds: f64,
    baseline: &TestCrashBaseline,
) -> Vec<SymbolicatedCrashSummary> {
    if std::env::consts::OS != "macos" {
        return Vec::new();
    }
    let lookback = (run_seconds.ceil() as u64).saturating_add(5).clamp(15, 120);
    let mut app_names: BTreeSet<String> = BTreeSet::new();
    if !scheme.trim().is_empty() {
        app_names.insert(scheme.trim().to_string());
    }
    for b in &built.bundles {
        if let Some(stem) = b.xctest_bundle_path.file_stem().and_then(|s| s.to_str())
            && !stem.trim().is_empty()
        {
            app_names.insert(stem.trim().to_string());
        }
        if let Some(ref host_app) = b.test_host_app_path
            && let Some(stem) = host_app.file_stem().and_then(|s| s.to_str())
            && !stem.trim().is_empty()
        {
            app_names.insert(stem.trim().to_string());
        }
    }
    let dsym_dir = built
        .products_dir
        .is_dir()
        .then_some(built.products_dir.as_path());
    let mut found: Vec<SymbolicatedCrashSummary> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for name in app_names {
        if let Ok(list) = sim_recent_crashes(Some(&name), dsym_dir, lookback) {
            for crash in baseline.filter_new_crashes(list) {
                let key = format!(
                    "{}:{}:{}",
                    crash.ips_path.display(),
                    crash.app_name,
                    crash.exception_summary
                );
                if seen.insert(key) {
                    found.push(crash);
                }
            }
        }
    }
    found
}

pub(crate) fn collect_xcodebuild_test_crashes(
    scheme: &str,
    run_seconds: f64,
    baseline: &TestCrashBaseline,
) -> Vec<SymbolicatedCrashSummary> {
    if std::env::consts::OS != "macos" {
        return Vec::new();
    }
    let lookback = (run_seconds.ceil() as u64).saturating_add(5).clamp(30, 120);
    let raw = sim_recent_crashes(Some(scheme), None, lookback).unwrap_or_default();
    baseline.filter_new_crashes(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_crash(path: PathBuf) -> SymbolicatedCrashSummary {
        SymbolicatedCrashSummary {
            ips_path: path,
            app_name: "DemoApp".into(),
            exception_summary: "EXC_BAD_ACCESS".into(),
            faulting_thread: Some(0),
            symbolicated_with_dsym: false,
            top_frames: vec!["0x1000 main".into()],
            full_report: None,
        }
    }

    #[test]
    fn crash_baseline_excludes_preexisting_reports_and_keeps_new_reports() {
        let td = tempfile::tempdir().unwrap();
        let old_ips = td.path().join("DemoApp-2026-11-27-100000.ips");
        fs::write(&old_ips, b"{}").unwrap();

        let baseline = TestCrashBaseline::capture_in(td.path());

        let new_ips = td.path().join("DemoApp-2026-11-27-100005.ips");
        fs::write(&new_ips, b"{}").unwrap();

        let filtered =
            baseline.filter_new_crashes(vec![mk_crash(old_ips.clone()), mk_crash(new_ips.clone())]);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].ips_path, new_ips);
    }
}
