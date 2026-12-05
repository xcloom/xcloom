use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

#[cfg(unix)]
fn flock_retry(fd: std::os::unix::io::RawFd, op: libc::c_int) -> std::io::Result<()> {
    loop {
        let rc = unsafe { libc::flock(fd, op) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(unix)]
struct FlockGuard(fs::File);

#[cfg(unix)]
impl FlockGuard {
    fn lock_exclusive(file: fs::File) -> std::io::Result<Self> {
        use std::os::unix::io::AsRawFd;
        flock_retry(file.as_raw_fd(), libc::LOCK_EX)?;
        Ok(Self(file))
    }

    fn file_mut(&mut self) -> &mut fs::File {
        &mut self.0
    }
}

#[cfg(unix)]
impl Drop for FlockGuard {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        let _ = flock_retry(self.0.as_raw_fd(), libc::LOCK_UN);
    }
}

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

    #[cfg(unix)]
    let mut lock = FlockGuard::lock_exclusive(f)
        .with_context(|| format!("locking build-seq file {}", seq_path.display()))?;
    #[cfg(unix)]
    let f = lock.file_mut();
    #[cfg(not(unix))]
    let mut f = f;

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
mod tests {
    use super::*;

    #[test]
    fn rapid_same_minute_calls_never_collide() {
        let td = tempfile::tempdir().unwrap();
        let b1 = next_monotonic_build_number_in_cache("unit-test-app", None, td.path());
        let b2 = next_monotonic_build_number_in_cache("unit-test-app", None, td.path());
        let b3 = next_monotonic_build_number_in_cache("unit-test-app", None, td.path());
        let n1: u64 = b1.parse().unwrap();
        let n2: u64 = b2.parse().unwrap();
        let n3: u64 = b3.parse().unwrap();
        assert!(
            n2 == n1 + 1 && n3 == n2 + 1,
            "expected strictly monotonic numbers: {n1}, {n2}, {n3}"
        );
    }

    #[test]
    fn respects_archive_store_dir_existing_high_watermark() {
        let td = tempfile::tempdir().unwrap();
        let archives = td.path().join("archives");
        fs::create_dir_all(archives.join("209912312359")).unwrap();
        fs::create_dir_all(archives.join("not-a-build-num")).unwrap();

        let next =
            next_monotonic_build_number_in_cache("watermark-app", Some(&archives), td.path());
        let n: u64 = next.parse().unwrap();
        assert_eq!(n, 209912312360);
    }

    #[test]
    fn isolates_independent_scope_keys_and_sanitizes_special_chars() {
        let td = tempfile::tempdir().unwrap();
        let a1 = next_monotonic_build_number_in_cache("com.acme/ios:prod", None, td.path());
        let _a2 = next_monotonic_build_number_in_cache("com.acme/ios:prod", None, td.path());
        let b1 = next_monotonic_build_number_in_cache("com.acme/macos:prod", None, td.path());
        let na1: u64 = a1.parse().unwrap();
        let nb1: u64 = b1.parse().unwrap();
        assert!(nb1 <= na1 + 1);
        assert!(td
            .path()
            .join("build-seq")
            .join("com_acme_ios_prod.seq")
            .is_file());
    }

    #[test]
    fn default_entry_point_stamps_utc_minutes_not_local_time() {
        let td = tempfile::tempdir().unwrap();
        let utc_stamp = |t: chrono::DateTime<chrono::Utc>| -> u64 {
            t.format("%Y%m%d%H%M").to_string().parse().unwrap()
        };
        let before = utc_stamp(chrono::Utc::now());
        let got: u64 = next_monotonic_build_number_in_cache("utc-app", None, td.path())
            .parse()
            .unwrap();
        let after = utc_stamp(chrono::Utc::now());
        assert!(
            (before..=after).contains(&got),
            "fresh build number {got} must be the UTC minute stamp in [{before}, {after}]"
        );
    }

    #[test]
    fn uses_utc_not_local_time() {
        use chrono::TimeZone;
        let td = tempfile::tempdir().unwrap();
        let t = Utc.with_ymd_and_hms(2030, 1, 2, 3, 4, 59).unwrap();
        assert_eq!(
            next_monotonic_build_number_in_cache_at("utc", None, td.path(), t),
            "203001020304"
        );
    }

    #[test]
    fn utc_clock_moving_backwards_never_decreases_build_number() {
        use chrono::TimeZone;
        let td = tempfile::tempdir().unwrap();
        // A sequence file written by an older local-time (UTC+8) build, ahead of the UTC clock.
        let seq_dir = td.path().join("build-seq");
        fs::create_dir_all(&seq_dir).unwrap();
        fs::write(seq_dir.join("tz-app.seq"), "203001021800\n").unwrap();

        let utc_now = Utc.with_ymd_and_hms(2030, 1, 2, 10, 0, 0).unwrap();
        let a: u64 = next_monotonic_build_number_in_cache_at("tz-app", None, td.path(), utc_now)
            .parse()
            .unwrap();
        assert_eq!(a, 203001021801);

        // Clock stepping back an hour (NTP correction) still increases.
        let earlier = Utc.with_ymd_and_hms(2030, 1, 2, 9, 0, 0).unwrap();
        let b: u64 = next_monotonic_build_number_in_cache_at("tz-app", None, td.path(), earlier)
            .parse()
            .unwrap();
        assert_eq!(b, a + 1);

        // Once real UTC time passes the stored high-water mark, the timestamp takes over again.
        let later = Utc.with_ymd_and_hms(2030, 1, 3, 0, 0, 0).unwrap();
        let c: u64 = next_monotonic_build_number_in_cache_at("tz-app", None, td.path(), later)
            .parse()
            .unwrap();
        assert_eq!(c, 203001030000);
    }

    #[test]
    fn empty_scope_key_uses_default_sequence_file() {
        let td = tempfile::tempdir().unwrap();
        let v = next_monotonic_build_number_in_cache("", None, td.path());
        assert!(v.len() >= 12);
        assert!(td.path().join("build-seq").join("default.seq").is_file());
    }

    #[test]
    fn concurrent_threads_produce_unique_strictly_increasing_numbers() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().to_path_buf();
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let r = root.clone();
                std::thread::spawn(move || {
                    let mut out = Vec::with_capacity(5);
                    for _ in 0..5 {
                        let s = next_monotonic_build_number_in_cache("parallel-app", None, &r);
                        out.push(s.parse::<u64>().unwrap());
                    }
                    out
                })
            })
            .collect();

        let mut all = Vec::new();
        for h in handles {
            all.extend(h.join().unwrap());
        }
        all.sort_unstable();
        let total = all.len();
        all.dedup();
        assert_eq!(
            all.len(),
            total,
            "flock sequence produced duplicate build numbers"
        );
    }

    #[cfg(unix)]
    #[test]
    fn flock_retry_propagates_bad_fd_error() {
        let err = flock_retry(-1, libc::LOCK_EX).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn try_build_number_propagates_unwritable_cache_root_error() {
        let td = tempfile::tempdir().unwrap();
        let file_as_dir = td.path().join("not-a-dir");
        fs::write(&file_as_dir, b"x").unwrap();
        let err =
            try_next_monotonic_build_number_in_cache_at("app", None, &file_as_dir, Utc::now())
                .unwrap_err();
        assert!(err.to_string().contains("build-seq"), "{err:#}");
    }
}
