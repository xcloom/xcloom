use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Generate a strictly monotonic 12-digit build number (UTC `YYYYMMDDHHMM`, or `prev + 1` on rapid
/// retries / when the clock or a previous local-time sequence is ahead) in `< 1 ms` using advisory
/// `flock` without ever sleeping 60+ seconds.
///
/// This is monotonic per machine only. In a multi-worker cluster the control plane allocates the
/// build number instead.
pub fn next_monotonic_build_number(scope_key: &str, archive_store_dir: Option<&Path>) -> String {
    let cache_root = crate::cache_root::local_state_dir();
    next_monotonic_build_number_in_cache(scope_key, archive_store_dir, &cache_root)
}

/// Hermetic implementation of [`next_monotonic_build_number`] rooted at an explicit `cache_root`.
pub fn next_monotonic_build_number_in_cache(
    scope_key: &str,
    archive_store_dir: Option<&Path>,
    cache_root: &Path,
) -> String {
    next_monotonic_build_number_in_cache_at(scope_key, archive_store_dir, cache_root, Utc::now())
}

fn compute_floor_num(archive_store_dir: Option<&Path>, now_utc: DateTime<Utc>) -> u64 {
    let now_num: u64 = now_utc
        .format("%Y%m%d%H%M")
        .to_string()
        .parse()
        .unwrap_or(202601010000);

    let mut floor_num = now_num;
    if let Some(dir) = archive_store_dir.filter(|d| !d.as_os_str().is_empty() && d.is_dir())
        && let Ok(entries) = fs::read_dir(dir)
    {
        for e in entries.flatten() {
            if let Ok(name) = e.file_name().into_string()
                && name.len() >= 12
                && name.chars().all(|c| c.is_ascii_digit())
                && let Ok(n) = name.parse::<u64>()
                && n >= floor_num
            {
                floor_num = n + 1;
            }
        }
    }
    floor_num
}

/// Fallible variant of [`next_monotonic_build_number_in_cache_at`] that propagates directory,
/// file, and `flock(2)` errors instead of proceeding unlocked.
pub fn try_next_monotonic_build_number_in_cache_at(
    scope_key: &str,
    archive_store_dir: Option<&Path>,
    cache_root: &Path,
    now_utc: DateTime<Utc>,
) -> Result<String> {
    let floor_num = compute_floor_num(archive_store_dir, now_utc);

    let safe_key: String = scope_key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    let seq_dir = cache_root.join("build-seq");
    fs::create_dir_all(&seq_dir)
        .with_context(|| format!("creating build-seq dir {}", seq_dir.display()))?;
    let seq_path = seq_dir.join(format!(
        "{}.seq",
        if safe_key.is_empty() {
            "default"
        } else {
            &safe_key
        }
    ));

    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&seq_path)
        .with_context(|| format!("opening build-seq file {}", seq_path.display()))?;

    let mut lock = crate::fs_safe::LockedFile::lock_exclusive(f)
        .with_context(|| format!("locking build-seq file {}", seq_path.display()))?;
    let f = lock.file_mut();

    let mut prev_txt = String::new();
    f.read_to_string(&mut prev_txt)
        .with_context(|| format!("reading build-seq file {}", seq_path.display()))?;
    let prev_num = prev_txt.trim().parse::<u64>().unwrap_or(0);
    let chosen = floor_num.max(prev_num.saturating_add(1));

    f.seek(SeekFrom::Start(0))
        .with_context(|| format!("seeking build-seq file {}", seq_path.display()))?;
    f.set_len(0)
        .with_context(|| format!("truncating build-seq file {}", seq_path.display()))?;
    writeln!(f, "{chosen}")
        .with_context(|| format!("writing build-seq file {}", seq_path.display()))?;
    f.flush()
        .with_context(|| format!("flushing build-seq file {}", seq_path.display()))?;

    Ok(chosen.to_string())
}

/// [`next_monotonic_build_number_in_cache`] with an injected UTC clock. The result is never lower
/// than `prev + 1` of the persisted sequence, so a clock (or timezone) moving backwards, or a
/// sequence file written by older local-time versions, never makes the number decrease.
pub fn next_monotonic_build_number_in_cache_at(
    scope_key: &str,
    archive_store_dir: Option<&Path>,
    cache_root: &Path,
    now_utc: DateTime<Utc>,
) -> String {
    try_next_monotonic_build_number_in_cache_at(scope_key, archive_store_dir, cache_root, now_utc)
        .unwrap_or_else(|_| compute_floor_num(archive_store_dir, now_utc).to_string())
}

#[cfg(test)]
#[path = "build_num_tests.rs"]
mod tests;
