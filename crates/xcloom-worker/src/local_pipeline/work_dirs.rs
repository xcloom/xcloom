//! Local pipeline cache, DerivedData, and work directory layout.

use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};

/// Resolve `(l1_dir, dd_dir, work_dir, build_lock_path)` for `run_local_pipeline`.
///
/// When `untrusted_pr` is true, every cache, DerivedData, and work directory is placed under a
/// dedicated `untrusted/` namespace (even when `XCLOOM_LOCAL_CAS_DIR` or
/// `XCLOOM_LOCAL_DERIVED_DATA_DIR` is overridden) so local `--untrusted-pr` runs never read from
/// or write into the user's trusted caches.
#[cfg(test)]
pub(crate) fn resolve_local_pipeline_dirs(
    cache_base: &Path,
    repo_id: &str,
    untrusted_pr: bool,
    cas_override: Option<PathBuf>,
    dd_override: Option<PathBuf>,
) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    resolve_local_pipeline_dirs_with_overrides(
        cache_base,
        repo_id,
        untrusted_pr,
        cas_override,
        dd_override,
        None,
    )
}

/// Work directory of a local run of the repository at `repo_real` (canonical path) without
/// overrides: where an xcodebuild archive without `--out` leaves `<scheme>.ipa`.
pub fn default_local_work_dir(cache_base: &Path, repo_real: &Path, untrusted_pr: bool) -> PathBuf {
    let repo_id = xcloom_core::config::repo_id_for_dir(repo_real);
    resolve_local_pipeline_dirs_with_overrides(cache_base, &repo_id, untrusted_pr, None, None, None)
        .2
}

/// DerivedData directory of a local run of `repo_real`, honoring `XCLOOM_LOCAL_DERIVED_DATA_DIR`.
pub fn default_local_derived_data_dir(
    cache_base: &Path,
    repo_real: &Path,
    untrusted_pr: bool,
) -> PathBuf {
    let repo_id = xcloom_core::config::repo_id_for_dir(repo_real);
    let dd_override = std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    resolve_local_pipeline_dirs_with_overrides(
        cache_base,
        &repo_id,
        untrusted_pr,
        None,
        dd_override,
        None,
    )
    .1
}

pub(crate) fn resolve_local_pipeline_dirs_with_overrides(
    cache_base: &Path,
    repo_id: &str,
    untrusted_pr: bool,
    cas_override: Option<PathBuf>,
    dd_override: Option<PathBuf>,
    work_override: Option<PathBuf>,
) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    if untrusted_pr {
        let untrusted_root = cache_base.join("untrusted");
        let l1_dir = cas_override
            .map(|p| p.join("untrusted"))
            .unwrap_or_else(|| untrusted_root.join("cas-l1"));
        let dd_dir = dd_override
            .map(|p| p.join("untrusted"))
            .unwrap_or_else(|| untrusted_root.join("derived-data").join(repo_id));
        let (work_dir, build_lock_path) = match work_override {
            Some(w) => (w.join("untrusted"), w.join("untrusted.lock")),
            None => (
                untrusted_root.join("local-work").join(repo_id),
                untrusted_root
                    .join("local-work")
                    .join(format!("{repo_id}.lock")),
            ),
        };
        (l1_dir, dd_dir, work_dir, build_lock_path)
    } else {
        let l1_dir = cas_override.unwrap_or_else(|| cache_base.join("cas-l1"));
        let dd_dir = dd_override.unwrap_or_else(|| cache_base.join("derived-data").join(repo_id));
        let (work_dir, build_lock_path) = match work_override {
            Some(w) => {
                let lock_name = w
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .map(|n| format!("{n}.lock"))
                    .unwrap_or_else(|| format!("{repo_id}.lock"));
                let lock_parent = w
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(cache_base);
                (w.clone(), lock_parent.join(lock_name))
            }
            None => (
                cache_base.join("local-work").join(repo_id),
                cache_base
                    .join("local-work")
                    .join(format!("{repo_id}.lock")),
            ),
        };
        (l1_dir, dd_dir, work_dir, build_lock_path)
    }
}

/// Prepare `<cache_base>/local-work/<repo_id>` for a new local build while preserving durable
/// attribution and diagnostic files (`cache-why.json`, `cache-why-prior-ledger.json`, and
/// `xcodebuild.log`) so switching between Direct and xcodebuild never wipes prior cache reports
/// or logs referenced by previous JSON outputs.
pub(crate) fn prepare_local_work_dir(work_dir: &Path) -> Result<()> {
    const PRESERVED: &[&str] = &[
        crate::cache_explain::CACHE_WHY_FILENAME,
        crate::cache_explain::CACHE_WHY_PRIOR_LEDGER_FILENAME,
        "xcodebuild.log",
    ];
    fs::create_dir_all(work_dir)?;
    if let Ok(rd) = fs::read_dir(work_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            if name.to_str().is_some_and(|n| PRESERVED.contains(&n)) {
                continue;
            }
            let p = entry.path();
            if p.is_dir() {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
    Ok(())
}
