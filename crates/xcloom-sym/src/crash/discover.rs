//! DiagnosticReports directory scanning and chronological crash report discovery.

use super::header::{
    extract_crash_header, is_crash_report_extension, mtime_unix_secs, read_bounded_utf8,
};
use super::model::{CrashDiscoveryOptions, CrashReportHeader, MAX_CRASH_DIR_ENTRIES};
use anyhow::Result;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use xcloom_core::config::home_dir;

/// Default directories scanned for macOS/iOS Simulator crash reports.
///
/// Respects `XCLOOM_DIAGNOSTIC_REPORTS_DIR` when set; otherwise defaults to
/// `~/Library/Logs/DiagnosticReports` on macOS.
pub fn default_diagnostic_reports_dirs() -> Vec<PathBuf> {
    if let Ok(custom) = std::env::var("XCLOOM_DIAGNOSTIC_REPORTS_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return vec![PathBuf::from(trimmed)];
        }
    }
    #[cfg(target_os = "macos")]
    {
        vec![home_dir()
            .join("Library")
            .join("Logs")
            .join("DiagnosticReports")]
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

fn collect_crash_files_in_dir(dir: &Path, out: &mut Vec<(PathBuf, u64)>) {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.take(MAX_CRASH_DIR_ENTRIES).flatten() {
        let p = entry.path();
        if !is_crash_report_extension(&p) {
            continue;
        }
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_symlink() || !sm.file_type().is_file() {
            continue;
        }
        out.push((p, mtime_unix_secs(&sm)));
    }
}

/// Scan diagnostic report directories for `.ips` and `.crash` files, returning lightweight headers
/// filtered by app / bundle ID / timestamp and sorted newest first by
/// [`CrashReportHeader::sort_time`] (the report's own timestamp, else the file mtime).
pub fn discover_crash_reports(opts: &CrashDiscoveryOptions) -> Result<Vec<CrashReportHeader>> {
    let dirs = if opts.search_dirs.is_empty() {
        default_diagnostic_reports_dirs()
    } else {
        opts.search_dirs.clone()
    };

    let mut candidates: Vec<(PathBuf, u64)> = Vec::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    for dir in dirs {
        if !visited_dirs.insert(dir.clone()) {
            continue;
        }
        collect_crash_files_in_dir(&dir, &mut candidates);
        if opts.include_retired {
            let retired = dir.join("Retired");
            if visited_dirs.insert(retired.clone()) {
                collect_crash_files_in_dir(&retired, &mut candidates);
            }
        }
    }

    if let Some(since) = opts.since_unix {
        candidates.retain(|(_, mtime)| *mtime >= since);
    }

    // Sort newest first before reading so bounded limits inspect the freshest reports first.
    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));

    let app_flt = opts
        .app_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let bid_flt = opts
        .bundle_id_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let mut headers = Vec::new();
    for (path, mtime) in candidates {
        let Ok((raw, size_bytes)) = read_bounded_utf8(&path, opts.max_read_bytes) else {
            continue;
        };
        let Some(hdr) = extract_crash_header(&raw, &path, size_bytes, mtime) else {
            continue;
        };

        if let Some(ref flt) = app_flt {
            let app_low = hdr.app_name.to_ascii_lowercase();
            let fname_low = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let bid_match = hdr
                .bundle_id
                .as_deref()
                .is_some_and(|b| b.to_ascii_lowercase().contains(flt));
            if !app_low.contains(flt) && !fname_low.contains(flt) && !bid_match {
                continue;
            }
        }
        if opts.apps_only && !hdr.is_third_party_app() {
            continue;
        }
        if let (Some(since), Some(captured)) = (opts.since_unix, hdr.captured_unix())
            && captured < since
        {
            continue;
        }
        if let Some(want) = opts
            .simulator_udid_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !hdr
                .simulator_udid
                .as_deref()
                .is_some_and(|u| u.eq_ignore_ascii_case(want))
        {
            continue;
        }
        if let Some(ref bflt) = bid_flt {
            let matches_bid = hdr
                .bundle_id
                .as_deref()
                .is_some_and(|b| b.to_ascii_lowercase().contains(bflt));
            if !matches_bid {
                continue;
            }
        }

        headers.push(hdr);
    }

    headers.sort_by(|a, b| {
        b.sort_time()
            .0
            .cmp(&a.sort_time().0)
            .then_with(|| b.modified_unix.cmp(&a.modified_unix))
            .then_with(|| b.file_path.cmp(&a.file_path))
    });

    if let Some(limit) = opts.limit {
        headers.truncate(limit);
    }
    Ok(headers)
}
