//! A record of app processes this host terminated on physical devices, so a `.dev` app's next
//! launch does not report a process the host ended itself as a crash.
//!
//! The ledger is `<local state dir>/device-kills.jsonl`, owner-only, one JSON object per line:
//! `{"schema_version":1,"udid":"...","bundle_id":"...","at_ms":...}` with `at_ms` in Unix ms,
//! taken when the host asked for the kill. Any xcloom process that terminates an app (`device
//! terminate`, a `devicectl` launch with `--terminate-existing`, the device runner's app launch)
//! appends a line; the live preview session reads it when a crash report arrives.
//!
//! Writers serialize on an `flock` of `device-kills.jsonl.lock` (the data file itself is replaced
//! when it is trimmed, so it cannot carry the lock). A write appends one line with one `write`
//! on an `O_APPEND` descriptor, unless entries older than [`MAX_AGE_MS`], entries past
//! [`MAX_ENTRIES`], or unreadable lines have to go: then the whole file is rewritten to a temp
//! file and renamed over the old one. Readers take no lock: they see the old file or the new
//! one, and skip a line they cannot parse.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The file name under the local state dir.
pub const FILE_NAME: &str = "device-kills.jsonl";
/// The only line format this module writes and reads.
pub const SCHEMA_VERSION: u32 = 1;
/// Entries older than this are dropped on the next write.
pub const MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// At most this many entries are kept (the newest).
pub const MAX_ENTRIES: usize = 500;
/// Hard ceiling on bytes read from the ledger (500 entries take ~50 KiB).
pub const MAX_LEDGER_BYTES: usize = 1024 * 1024;

/// One kill: the app `bundle_id` on device `udid`, asked for at `at_ms` (Unix ms).
///
/// `udid` is the device identifier as the killing command knew it: a hardware UDID, a
/// CoreDevice identifier, an ECID, or whatever the user passed. It may be empty when the
/// command did not know the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillEntry {
    pub udid: String,
    pub bundle_id: String,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct Line {
    schema_version: u32,
    udid: String,
    bundle_id: String,
    at_ms: u64,
}

/// `<local state dir>/device-kills.jsonl`.
pub fn default_path() -> PathBuf {
    crate::cache_root::local_state_dir().join(FILE_NAME)
}

/// Default ledger path for production processes; `None` inside `cargo test` unless
/// `XCLOOM_LOCAL_CACHE_DIR` points tests at an isolated directory.
pub fn default_path_if_enabled() -> Option<PathBuf> {
    if crate::config::is_cargo_test_process() && crate::cache_root::local_cache_override().is_none()
    {
        return None;
    }
    Some(default_path())
}

/// The current time in Unix ms (0 if the clock is before 1970).
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// One line of the ledger, or `None` for a torn, malformed or other-version line.
pub fn parse_line(line: &str) -> Option<KillEntry> {
    let l: Line = serde_json::from_str(line.trim()).ok()?;
    let bundle_id = l.bundle_id.trim();
    if l.schema_version != SCHEMA_VERSION || bundle_id.is_empty() {
        return None;
    }
    Some(KillEntry {
        udid: l.udid.trim().to_string(),
        bundle_id: bundle_id.to_string(),
        at_ms: l.at_ms,
    })
}

fn encode_line(e: &KillEntry) -> String {
    let line = Line {
        schema_version: SCHEMA_VERSION,
        udid: e.udid.trim().to_string(),
        bundle_id: e.bundle_id.trim().to_string(),
        at_ms: e.at_ms,
    };
    // Serializing a struct of strings and integers cannot fail.
    let mut s = serde_json::to_string(&line).unwrap_or_default();
    s.push('\n');
    s
}

/// What a write does to the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WritePlan {
    /// Append this line.
    Append(String),
    /// Replace the whole file with this content.
    Rewrite(String),
}

/// How adding `new` to a ledger holding `existing` is written at `now_ms`: an append when every
/// existing line is readable and kept, else a rewrite holding the kept entries and `new`, oldest
/// first.
pub fn plan_write(existing: &str, new: &KillEntry, now_ms: u64) -> WritePlan {
    let cutoff = now_ms.saturating_sub(MAX_AGE_MS);
    let mut lines = 0usize;
    let mut kept: Vec<KillEntry> = Vec::new();
    for raw in existing.lines() {
        lines += 1;
        if let Some(e) = parse_line(raw)
            && e.at_ms >= cutoff
        {
            kept.push(e);
        }
    }
    // A last line without its newline was torn by a crashed writer; appending would glue the new
    // line to it.
    let torn_tail = !existing.is_empty() && !existing.ends_with('\n');
    if kept.len() == lines && lines < MAX_ENTRIES && !torn_tail {
        return WritePlan::Append(encode_line(new));
    }
    kept.push(KillEntry {
        udid: new.udid.trim().to_string(),
        bundle_id: new.bundle_id.trim().to_string(),
        at_ms: new.at_ms,
    });
    kept.sort_by_key(|e| e.at_ms);
    let drop = kept.len().saturating_sub(MAX_ENTRIES);
    WritePlan::Rewrite(kept[drop..].iter().map(encode_line).collect())
}

/// What a device identifier looks like; two identifiers of the same known kind name the same
/// device only when they are equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceIdKind {
    /// `00008110-001A2B3C4D5E801E` or 40 hex digits.
    HardwareUdid,
    /// A CoreDevice identifier, `8-4-4-4-12` hex digits.
    CoreDeviceUuid,
    /// Decimal digits only.
    Ecid,
    /// Empty, a device name, or anything else.
    Unknown,
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn device_id_kind(id: &str) -> DeviceIdKind {
    let id = id.trim();
    let parts: Vec<&str> = id.split('-').collect();
    match parts.as_slice() {
        [a, b] if is_hex(a, 8) && is_hex(b, 16) => DeviceIdKind::HardwareUdid,
        [a] if is_hex(a, 40) => DeviceIdKind::HardwareUdid,
        [a, b, c, d, e]
            if is_hex(a, 8) && is_hex(b, 4) && is_hex(c, 4) && is_hex(d, 4) && is_hex(e, 12) =>
        {
            DeviceIdKind::CoreDeviceUuid
        }
        [a] if !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()) => DeviceIdKind::Ecid,
        _ => DeviceIdKind::Unknown,
    }
}

/// Whether `a` and `b` may name the same device. Identifiers of different forms (a hardware UDID
/// and a CoreDevice identifier, or a device name) cannot be compared without asking `devicectl`,
/// so they count as a possible match; only two identifiers of the same known form that differ
/// name different devices.
pub fn may_be_same_device(a: &str, b: &str) -> bool {
    if a.trim().eq_ignore_ascii_case(b.trim()) {
        return true;
    }
    let (ka, kb) = (device_id_kind(a), device_id_kind(b));
    ka != kb || ka == DeviceIdKind::Unknown
}

/// Kill times (sorted) in `text` for `bundle_id` (ASCII case-insensitive) at or after
/// `since_ms`, on a device that may be `udid` (see [`may_be_same_device`]); `None` matches any
/// device. Unreadable lines are skipped.
pub fn matching_kills(text: &str, bundle_id: &str, udid: Option<&str>, since_ms: u64) -> Vec<u64> {
    let bundle_id = bundle_id.trim();
    if bundle_id.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<u64> = text
        .lines()
        .filter_map(parse_line)
        .filter(|e| e.bundle_id.eq_ignore_ascii_case(bundle_id) && e.at_ms >= since_ms)
        .filter(|e| udid.is_none_or(|u| may_be_same_device(&e.udid, u)))
        .map(|e| e.at_ms)
        .collect();
    out.sort_unstable();
    out
}

fn read_bounded(file: &mut fs::File, path: &Path) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    Read::take(file, MAX_LEDGER_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {}", path.display()))?;
    if buf.len() > MAX_LEDGER_BYTES {
        bail!(
            "{} exceeds the {} byte ledger limit",
            path.display(),
            MAX_LEDGER_BYTES
        );
    }
    Ok(buf)
}

/// [`matching_kills`] over the ledger at `path`; a missing, unreadable, non-regular, or oversized
/// file has none.
pub fn kills_for(path: &Path, bundle_id: &str, udid: Option<&str>, since_ms: u64) -> Vec<u64> {
    crate::config::guard_no_real_host_user_path_in_tests(path, "device_kill_ledger");
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let Ok(mut file) = opts.open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if !meta.file_type().is_file() {
        return Vec::new();
    }
    let Ok(raw) = read_bounded(&mut file, path) else {
        return Vec::new();
    };
    matching_kills(&String::from_utf8_lossy(&raw), bundle_id, udid, since_ms)
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".lock");
    path.with_file_name(name)
}

fn open_private(path: &Path, append: bool) -> Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    if append {
        opts.append(true);
    } else {
        opts.write(true);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("inspecting {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("refusing non-regular file {}", path.display());
    }
    Ok(file)
}

/// Add `entry` to the ledger at `path`, creating it (and its directory) when missing.
pub fn record(path: &Path, entry: &KillEntry) -> Result<()> {
    record_at(path, entry, now_ms())
}

/// [`record`] with an explicit clock for the retention window.
pub fn record_at(path: &Path, entry: &KillEntry, now_ms: u64) -> Result<()> {
    crate::config::guard_no_real_host_user_path_in_tests(path, "device_kill_ledger");
    let bundle_id = entry.bundle_id.trim();
    if bundle_id.is_empty() {
        bail!("a device kill needs a bundle id");
    }
    let normalized = KillEntry {
        udid: entry.udid.trim().to_string(),
        bundle_id: bundle_id.to_string(),
        at_ms: entry.at_ms,
    };
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let lock = open_private(&lock_path(path), false)?;
    lock.lock()
        .with_context(|| format!("locking {}", lock_path(path).display()))?;

    let mut file = open_private(path, true)?;
    let existing = read_bounded(&mut file, path)?;
    match plan_write(&String::from_utf8_lossy(&existing), &normalized, now_ms) {
        WritePlan::Append(line) => file
            .write_all(line.as_bytes())
            .with_context(|| format!("appending to {}", path.display()))?,
        WritePlan::Rewrite(content) => {
            let mut tmp = tempfile::NamedTempFile::new_in(dir)
                .with_context(|| format!("creating a temp file in {}", dir.display()))?;
            tmp.write_all(content.as_bytes())?;
            crate::fs_safe::sync_to_disk(tmp.as_file())?;
            tmp.persist(path)
                .with_context(|| format!("replacing {}", path.display()))?;
        }
    }
    // Dropping `lock` releases the flock.
    drop(lock);
    Ok(())
}

/// [`record`] for a kill asked for at `at_ms`; a failure is printed to stderr as a warning and
/// never fails the caller's command.
pub fn record_or_warn(path: &Path, udid: &str, bundle_id: &str, at_ms: u64) {
    let entry = KillEntry {
        udid: udid.to_string(),
        bundle_id: bundle_id.to_string(),
        at_ms,
    };
    if let Err(e) = record(path, &entry) {
        eprintln!(
            "xcloom: warning: could not record the termination of {bundle_id} in {}: {e:#}; \
             a .dev app may report it as a crash",
            path.display()
        );
    }
}

#[cfg(test)]
#[path = "device_kill_ledger_tests.rs"]
mod tests;
