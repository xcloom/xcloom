//! Built-in iOS Simulator daemon slimming: pre-boot `disabled.plist` writes recorded key by key,
//! their undo, and the post-boot `launchctl list` + `launchctl bootout` runtime sweep.
//!
//! Pre-boot slim sets keys in `/private/var/tmp/com.apple.CoreSimulator.SimDevice.<UDID>/disabled.plist`
//! and records each key it wrote (with its earlier value) plus the file's SHA-256 in
//! `.xcloom-slim-ledger.json` beside it. Other writers use the same file outside XCLoom's lock
//! (`launchd_sim` itself at boot, a host boot queue and its slimming tool), so the record covers XCLoom's keys only:
//! on shutdown, lease release, reap, failed-boot rollback and `--stock` boot, XCLoom undoes every
//! key when the file is unchanged since its write, and otherwise only the keys that still hold
//! the value XCLoom wrote.

use super::backend::{simctl_args, CmdOutput, CommandRunner, XCRUN};
use super::slim_profiles::{is_always_protected_daemon, SLIM_CATEGORIES, SLIM_DISABLED_DAEMONS};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use xcloom_core::config::home_dir;
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format, PlistFormat};

/// One daemon the built-in slimmer could not stop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimFailure {
    pub label: String,
    pub detail: String,
}

/// Outcome of the built-in runtime slimmer: each `launchctl bootout` is classified, never silently
/// ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimReport {
    /// Services that were running and are now booted out for this boot session.
    pub stopped: Vec<String>,
    /// Services that were not loaded in this runtime (nothing to stop).
    pub not_running: Vec<String>,
    /// Services `launchctl bootout` failed on, with its error output.
    pub failed: Vec<SlimFailure>,
}

fn is_not_loaded_bootout_error(out: &CmdOutput) -> bool {
    let text = format!(
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .to_ascii_lowercase();
    // launchctl: `Boot-out failed: 3: No such process` / `113: Could not find specified service`
    matches!(out.code, Some(3) | Some(113))
        || text.contains("no such process")
        || text.contains("could not find")
        || text.contains("not loaded")
}

/// Stop any loaded daemons in `disabled_daemons` via `launchctl bootout` (affecting the running
/// boot session only), unconditionally skipping [`super::slim_profiles::ALWAYS_PROTECTED_DAEMONS`].
///
/// Always queries `launchctl list` once first so unloaded daemons are skipped in O(1) subprocesses
/// instead of running sequential `bootout` invocations. Falls back to individual `bootout` calls
/// only if `launchctl list` itself fails.
pub fn apply_builtin_runtime_slim_with_daemons<S: AsRef<str>>(
    runner: &mut dyn CommandRunner,
    udid: &str,
    disabled_daemons: &[S],
) -> SlimReport {
    let mut report = SlimReport::default();
    let list_args = simctl_args(&["spawn", udid, "launchctl", "list"]);
    let loaded_set: Option<HashSet<String>> = match runner.run(XCRUN, &list_args) {
        Ok(out) if out.success => {
            let txt = String::from_utf8_lossy(&out.stdout);
            let mut set = HashSet::new();
            for line in txt.lines() {
                let mut cols = line.split_whitespace();
                let Some(first) = cols.next() else { continue };
                if first == "PID" {
                    continue;
                }
                let _status = cols.next();
                if let Some(label) = cols.next() {
                    set.insert(label.to_string());
                }
            }
            Some(set)
        }
        _ => None,
    };

    for raw_label in disabled_daemons {
        let label = raw_label.as_ref().trim();
        if label.is_empty() || is_always_protected_daemon(label) {
            continue;
        }
        if let Some(ref loaded) = loaded_set
            && !loaded.contains(label)
        {
            report.not_running.push(label.to_string());
            continue;
        }
        let svc = format!("system/{label}");
        let args = simctl_args(&["spawn", udid, "launchctl", "bootout", &svc]);
        match runner.run(XCRUN, &args) {
            Ok(out) if out.success => report.stopped.push(label.to_string()),
            Ok(out) if is_not_loaded_bootout_error(&out) => {
                report.not_running.push(label.to_string())
            }
            Ok(out) => report.failed.push(SlimFailure {
                label: label.to_string(),
                detail: if out.stderr_text().is_empty() {
                    format!("launchctl bootout exited with {:?}", out.code)
                } else {
                    out.stderr_text()
                },
            }),
            Err(e) => report.failed.push(SlimFailure {
                label: label.to_string(),
                detail: format!("{e:#}"),
            }),
        }
    }
    report
}

/// Stop any loaded non-essential daemons in [`SLIM_DISABLED_DAEMONS`] via `launchctl bootout`
/// (affecting the running boot session only).
pub fn apply_builtin_runtime_slim(runner: &mut dyn CommandRunner, udid: &str) -> SlimReport {
    apply_builtin_runtime_slim_with_daemons(runner, udid, SLIM_DISABLED_DAEMONS)
}

/// Default CoreSimulator `Devices` root (`~/Library/Developer/CoreSimulator/Devices`).
pub fn default_sim_devices_root() -> PathBuf {
    home_dir()
        .join("Library")
        .join("Developer")
        .join("CoreSimulator")
        .join("Devices")
}

/// Default `launchd_sim` temporary state root (`/private/var/tmp`), where Apple's `launchd_sim`
/// reads `/private/var/tmp/com.apple.CoreSimulator.SimDevice.<UDID>/disabled.plist`.
pub fn default_sim_launchd_tmp_root() -> PathBuf {
    PathBuf::from("/private/var/tmp")
}

fn validate_udid_path_component(udid: &str) -> Result<&str> {
    let trimmed = udid.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        bail!("invalid simulator UDID path component '{udid}'");
    }
    Ok(trimmed)
}

/// Path to a simulator's real `launchd_sim` `disabled.plist`:
/// `<launchd_tmp_root>/com.apple.CoreSimulator.SimDevice.<UDID>/disabled.plist`
/// (in production: `/private/var/tmp/com.apple.CoreSimulator.SimDevice.<UDID>/disabled.plist`).
pub fn sim_disabled_plist_path(launchd_tmp_root: &Path, udid: &str) -> Result<PathBuf> {
    let udid = validate_udid_path_component(udid)?;
    Ok(launchd_tmp_root
        .join(format!("com.apple.CoreSimulator.SimDevice.{udid}"))
        .join("disabled.plist"))
}

/// Path to a simulator's data-volume `disabled.plist`:
/// `<devices_root>/<UDID>/data/var/db/com.apple.xpc.launchd/disabled.plist`. XCLoom does not
/// write it; it is read to report what disables a daemon.
pub(crate) fn sim_data_disabled_plist_path(devices_root: &Path, udid: &str) -> PathBuf {
    devices_root
        .join(udid.trim())
        .join("data")
        .join("var")
        .join("db")
        .join("com.apple.xpc.launchd")
        .join("disabled.plist")
}

/// Whole-file backup and absence marker that XCLoom 0.10.0 and earlier wrote next to
/// `disabled.plist`. They are read once, turned into a per-key record, and removed.
const LEGACY_BACKUP_NAME: &str = "disabled.plist.xcloom-orig";
const LEGACY_NO_ORIG_MARKER: &str = ".xcloom-no-orig";
pub(crate) const PREBOOT_SLIM_LOCK_NAME: &str = ".xcloom-plist.lock";
/// Per-key record of what XCLoom wrote in the `disabled.plist` of the same directory.
pub(crate) const SLIM_LEDGER_NAME: &str = ".xcloom-slim-ledger.json";

/// Exclusive `flock(LOCK_EX)` on a lock file, released on drop. Serializes slim apply/restore on
/// one simulator and updates of one device state ledger.
pub(crate) struct FileLock {
    #[cfg(unix)]
    file: fs::File,
}

impl FileLock {
    pub(crate) fn acquire(lock_path: &Path) -> Result<Self> {
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = opts
            .open(lock_path)
            .with_context(|| format!("opening lock file {}", lock_path.display()))?;
        #[cfg(unix)]
        {
            loop {
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err)
                    .with_context(|| format!("flock(LOCK_EX) on {}", lock_path.display()));
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Ok(Self {})
        }
    }
}

#[cfg(unix)]
impl Drop for FileLock {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let base_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let mut tmp_path: Option<PathBuf> = None;
    let mut tmp_file = None;
    for _ in 0..16 {
        let mut nonce = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        let cand = parent.join(format!(".{base_name}.tmp.{}", hex::encode(nonce)));
        match OpenOptions::new().write(true).create_new(true).open(&cand) {
            Ok(f) => {
                tmp_path = Some(cand);
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("creating atomic temp file in {}", parent.display()));
            }
        }
    }
    let tmp = tmp_path.ok_or_else(|| {
        anyhow::anyhow!("failed allocating unique temp file in {}", parent.display())
    })?;
    let mut f = tmp_file.expect("tmp_file initialized with tmp_path");
    if let Err(e) = f.write_all(bytes).and_then(|()| f.flush()) {
        drop(f);
        fs::remove_file(&tmp).ok();
        return Err(e).with_context(|| format!("writing temp file {}", tmp.display()));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        fs::remove_file(&tmp).ok();
        return Err(e).with_context(|| format!("persisting atomic file {}", path.display()));
    }
    Ok(())
}

/// One key XCLoom set in a `disabled.plist`: its value before (`None` = absent) and the value
/// XCLoom wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimKeyWrite {
    pub key: String,
    #[serde(default)]
    pub before: Option<bool>,
    pub written: bool,
}

/// What XCLoom wrote in one `disabled.plist`, and the SHA-256 of the file right after.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimKeyLedger {
    pub writes: Vec<SlimKeyWrite>,
    pub sha256_after_write: String,
    /// XCLoom created the file, so it is removed once nothing else is left in it.
    #[serde(default)]
    pub created_file: bool,
}

/// What undoing XCLoom's writes did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimUndoReport {
    /// Keys set back to their value before XCLoom wrote them.
    pub undone: Vec<String>,
    /// Keys someone else changed after XCLoom wrote them; left as they are.
    pub left_changed: Vec<String>,
    /// The file differed from what XCLoom wrote (`launchd_sim` or another tool wrote it since), so only keys still holding XCLoom's value were undone.
    pub file_changed_since_write: bool,
}

fn read_disabled_dict(path: &Path) -> Result<(plist::Dictionary, PlistFormat, bool)> {
    match fs::metadata(path) {
        Ok(m) if m.is_file() && m.len() > 0 => {
            let (d, f) = read_plist_preserving_format(path)?;
            Ok((d, f, true))
        }
        Ok(m) if m.is_file() => Ok((plist::Dictionary::new(), PlistFormat::Xml, true)),
        _ => Ok((plist::Dictionary::new(), PlistFormat::Xml, false)),
    }
}

fn sha256_of_file(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    fs::read(path)
        .map(|b| hex::encode(Sha256::digest(&b)))
        .unwrap_or_default()
}

fn load_slim_ledger(dir: &Path) -> Result<Option<SlimKeyLedger>> {
    let path = dir.join(SLIM_LEDGER_NAME);
    match fs::read(&path) {
        Ok(raw) => serde_json::from_slice(&raw)
            .map(Some)
            .with_context(|| format!("parsing {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
    }
}

/// Turn a backup left by an older XCLoom into a per-key record and remove the backup. Keys the
/// backup already disabled were not written by XCLoom (whoever wrote them, possibly a slimming
/// tool), so they are never recorded and never written back.
fn convert_legacy_backup(dir: &Path, plist_path: &Path) -> Result<Option<SlimKeyLedger>> {
    let orig = dir.join(LEGACY_BACKUP_NAME);
    let marker = dir.join(LEGACY_NO_ORIG_MARKER);
    let has_orig = orig.is_file();
    if !has_orig && !marker.exists() {
        return Ok(None);
    }
    let orig_dict = if has_orig {
        read_disabled_dict(&orig)
            .map(|(d, _, _)| d)
            .unwrap_or_default()
    } else {
        plist::Dictionary::new()
    };
    let cur = read_disabled_dict(plist_path)
        .map(|(d, _, _)| d)
        .unwrap_or_default();
    let writes = cur
        .iter()
        .filter(|(k, v)| {
            v.as_boolean() == Some(true)
                && orig_dict.get(k.as_str()).and_then(plist::Value::as_boolean) != Some(true)
        })
        .map(|(k, _)| SlimKeyWrite {
            key: k.clone(),
            before: orig_dict.get(k.as_str()).and_then(plist::Value::as_boolean),
            written: true,
        })
        .collect();
    remove_if_present(&orig)?;
    remove_if_present(&marker)?;
    Ok(Some(SlimKeyLedger {
        writes,
        sha256_after_write: sha256_of_file(plist_path),
        created_file: !has_orig,
    }))
}

/// The per-key record for the `disabled.plist` in `dir`, converting an older backup if that is
/// all there is.
fn take_slim_ledger(dir: &Path, plist_path: &Path) -> Result<Option<SlimKeyLedger>> {
    if let Some(l) = load_slim_ledger(dir)? {
        remove_if_present(&dir.join(LEGACY_BACKUP_NAME))?;
        remove_if_present(&dir.join(LEGACY_NO_ORIG_MARKER))?;
        return Ok(Some(l));
    }
    convert_legacy_backup(dir, plist_path)
}

/// Undo `ledger` in `plist_path`. When the file still has the bytes XCLoom wrote, every key goes
/// back; otherwise only the keys that still hold XCLoom's value do.
pub(crate) fn undo_slim_writes(
    plist_path: &Path,
    ledger: &SlimKeyLedger,
) -> Result<SlimUndoReport> {
    let (mut dict, fmt, exists) = read_disabled_dict(plist_path)?;
    let intact = exists && sha256_of_file(plist_path) == ledger.sha256_after_write;
    let mut report = SlimUndoReport {
        file_changed_since_write: !intact,
        ..SlimUndoReport::default()
    };
    for w in &ledger.writes {
        let cur = dict.get(&w.key).and_then(plist::Value::as_boolean);
        if !intact && cur != Some(w.written) {
            report.left_changed.push(w.key.clone());
            continue;
        }
        match w.before {
            Some(b) => {
                dict.insert(w.key.clone(), plist::Value::Boolean(b));
            }
            None => {
                dict.remove(&w.key);
            }
        }
        report.undone.push(w.key.clone());
    }
    if report.undone.is_empty() {
        return Ok(report);
    }
    if dict.is_empty() && ledger.created_file {
        remove_if_present(plist_path)?;
    } else {
        write_plist_with_format(plist_path, &dict, fmt)?;
    }
    Ok(report)
}

/// Undo what older XCLoom versions wrote in the data-volume `disabled.plist` (current versions
/// never write there).
fn undo_legacy_data_volume_writes(devices_root: &Path, udid: &str) -> Result<()> {
    let plist = sim_data_disabled_plist_path(devices_root, udid);
    let Some(dir) = plist.parent() else {
        return Ok(());
    };
    if !dir.is_dir() {
        return Ok(());
    }
    if let Some(l) = convert_legacy_backup(dir, &plist)? {
        undo_slim_writes(&plist, &l)?;
    }
    Ok(())
}

/// Lock the `launchd_sim` state directory of `udid`, undo the data-volume writes of older
/// versions, and hand back the plist path, its directory and the lock. `None` when the
/// simulator does not exist under `devices_root`.
fn lock_launchd_dir(
    devices_root: &Path,
    launchd_tmp_root: &Path,
    udid: &str,
    create: bool,
) -> Result<Option<(PathBuf, PathBuf, FileLock)>> {
    let udid = validate_udid_path_component(udid)?;
    if !devices_root.join(udid).is_dir() {
        return Ok(None);
    }
    let plist_path = sim_disabled_plist_path(launchd_tmp_root, udid)?;
    let dir = plist_path
        .parent()
        .expect("disabled.plist path always has a parent directory")
        .to_path_buf();
    if !dir.is_dir() {
        if !create {
            undo_legacy_data_volume_writes(devices_root, udid)?;
            return Ok(None);
        }
        fs::create_dir_all(&dir)
            .with_context(|| format!("creating simulator launchd state dir {}", dir.display()))?;
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).with_context(|| {
            format!(
                "setting 0700 permissions on simulator launchd state dir {}",
                dir.display()
            )
        })?;
    }
    let lock = FileLock::acquire(&dir.join(PREBOOT_SLIM_LOCK_NAME))?;
    undo_legacy_data_volume_writes(devices_root, udid)?;
    Ok(Some((plist_path, dir, lock)))
}

/// Apply built-in pre-boot slimming: set `disabled_daemons` (minus
/// [`super::slim_profiles::ALWAYS_PROTECTED_DAEMONS`]) to `true` in
/// `<launchd_tmp_root>/com.apple.CoreSimulator.SimDevice.<UDID>/disabled.plist` before
/// `xcrun simctl boot` starts `launchd_sim`, and record each key XCLoom wrote with its earlier
/// value and the file's SHA-256 after the write.
///
/// A record left from an earlier slim boot is undone first, so switching plans never leaks keys
/// of the earlier plan. Apple daemons disabled by anyone else that the requested plan keeps
/// running (and every always-protected daemon) are removed so the plan's capabilities start;
/// that removal is not recorded and never undone, so restoring never writes another tool's
/// disables back.
pub fn apply_preboot_slim_plist_with_daemons_at<S: AsRef<str>>(
    devices_root: &Path,
    launchd_tmp_root: &Path,
    udid: &str,
    disabled_daemons: &[S],
) -> Result<bool> {
    let Some((plist_path, dir, _lock)) =
        lock_launchd_dir(devices_root, launchd_tmp_root, udid, true)?
    else {
        return Ok(false);
    };
    if let Some(prev) = take_slim_ledger(&dir, &plist_path)? {
        undo_slim_writes(&plist_path, &prev)?;
        remove_if_present(&dir.join(SLIM_LEDGER_NAME))?;
    }
    let (mut dict, fmt, existed) = read_disabled_dict(&plist_path)?;

    let requested: BTreeSet<&str> = disabled_daemons
        .iter()
        .map(|s| s.as_ref().trim())
        .filter(|s| !s.is_empty() && !is_always_protected_daemon(s))
        .collect();
    let stale: Vec<String> = dict
        .iter()
        .filter(|(k, v)| {
            is_always_protected_daemon(k)
                || (k.starts_with("com.apple.")
                    && v.as_boolean() == Some(true)
                    && !requested.contains(k.as_str()))
        })
        .map(|(k, _)| k.clone())
        .collect();
    for key in &stale {
        dict.remove(key);
    }
    let mut writes = Vec::new();
    for label in requested {
        let before = dict.get(label).and_then(plist::Value::as_boolean);
        if before != Some(true) {
            writes.push(SlimKeyWrite {
                key: label.to_string(),
                before,
                written: true,
            });
            dict.insert(label.to_string(), plist::Value::Boolean(true));
        }
    }
    if writes.is_empty() && stale.is_empty() {
        return Ok(true);
    }
    write_plist_with_format(&plist_path, &dict, fmt)?;
    if !writes.is_empty() {
        let ledger = SlimKeyLedger {
            writes,
            sha256_after_write: sha256_of_file(&plist_path),
            created_file: !existed,
        };
        write_bytes_atomic(
            &dir.join(SLIM_LEDGER_NAME),
            &serde_json::to_vec_pretty(&ledger)?,
        )?;
    }
    Ok(true)
}

/// Apply built-in pre-boot simulator slimming using the default conservative
/// [`SLIM_DISABLED_DAEMONS`] list.
pub fn apply_preboot_slim_plist_at(
    devices_root: &Path,
    launchd_tmp_root: &Path,
    udid: &str,
) -> Result<bool> {
    apply_preboot_slim_plist_with_daemons_at(
        devices_root,
        launchd_tmp_root,
        udid,
        SLIM_DISABLED_DAEMONS,
    )
}

/// Undo XCLoom's pre-boot slimming of `udid` key by key ([`undo_slim_writes`]) after a shutdown,
/// lease release, reap, failed-boot rollback, or before a `--stock` boot. `Ok(None)` when XCLoom
/// had not slimmed this simulator.
pub fn restore_preboot_slim_report_at(
    devices_root: &Path,
    launchd_tmp_root: &Path,
    udid: &str,
) -> Result<Option<SlimUndoReport>> {
    let Some((plist_path, dir, _lock)) =
        lock_launchd_dir(devices_root, launchd_tmp_root, udid, false)?
    else {
        return Ok(None);
    };
    let Some(ledger) = take_slim_ledger(&dir, &plist_path)? else {
        return Ok(None);
    };
    let report = undo_slim_writes(&plist_path, &ledger)?;
    remove_if_present(&dir.join(SLIM_LEDGER_NAME))?;
    Ok(Some(report))
}

/// [`restore_preboot_slim_report_at`]: `Ok(true)` when XCLoom had slimmed this simulator and
/// its writes were undone.
pub fn restore_preboot_slim_plist_at(
    devices_root: &Path,
    launchd_tmp_root: &Path,
    udid: &str,
) -> Result<bool> {
    Ok(restore_preboot_slim_report_at(devices_root, launchd_tmp_root, udid)?.is_some())
}

/// Prepare a `Shutdown` simulator for a `--stock` boot: undo XCLoom's own writes, then remove
/// the `com.apple.* => true` keys anyone else left in either `disabled.plist` layer (a stock boot
/// was asked for explicitly). Returns those other keys with their layer, for the boot report;
/// `false` and non-Apple entries are kept.
pub fn clear_persistent_slim_overrides_for_stock_at(
    devices_root: &Path,
    launchd_tmp_root: &Path,
    udid: &str,
) -> Result<Vec<crate::device_state::DisabledEntry>> {
    use crate::device_state::{DisabledEntry, DisabledLayer};
    restore_preboot_slim_report_at(devices_root, launchd_tmp_root, udid)?;
    let Some((tmp_plist, _dir, _lock)) =
        lock_launchd_dir(devices_root, launchd_tmp_root, udid, false)?
    else {
        return Ok(Vec::new());
    };
    let mut cleared = Vec::new();
    for (path, layer) in [
        (tmp_plist, DisabledLayer::LaunchdTmp),
        (
            sim_data_disabled_plist_path(devices_root, udid),
            DisabledLayer::DataVolume,
        ),
    ] {
        let Ok((mut dict, fmt, true)) = read_disabled_dict(&path) else {
            continue;
        };
        let keys: Vec<String> = dict
            .iter()
            .filter(|(k, v)| k.starts_with("com.apple.") && v.as_boolean() == Some(true))
            .map(|(k, _)| k.clone())
            .collect();
        if keys.is_empty() {
            continue;
        }
        for k in &keys {
            dict.remove(k);
        }
        write_plist_with_format(&path, &dict, fmt)?;
        cleared.extend(keys.into_iter().map(|label| DisabledEntry { label, layer }));
    }
    cleared.sort();
    Ok(cleared)
}

/// Apple daemons disabled on `udid` that XCLoom did not disable, with the layer of each: the
/// `drift.foreign_disabled` list of `sim lease --json`.
pub fn foreign_disabled_daemons_at(
    devices_root: &Path,
    launchd_tmp_root: &Path,
    udid: &str,
) -> Vec<crate::device_state::DisabledEntry> {
    let ours: BTreeSet<String> = sim_disabled_plist_path(launchd_tmp_root, udid)
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .and_then(|dir| load_slim_ledger(&dir).ok().flatten())
        .map(|l| {
            l.writes
                .into_iter()
                .filter(|w| w.written)
                .map(|w| w.key)
                .collect()
        })
        .unwrap_or_default();
    crate::device_state::disabled::plist_disabled_entries(devices_root, launchd_tmp_root, udid)
        .into_iter()
        .filter(|e| {
            !(e.layer == crate::device_state::DisabledLayer::LaunchdTmp && ours.contains(&e.label))
        })
        .collect()
}

/// [`foreign_disabled_daemons_at`] for the standard roots.
pub fn foreign_disabled_daemons(udid: &str) -> Vec<crate::device_state::DisabledEntry> {
    foreign_disabled_daemons_at(
        &default_sim_devices_root(),
        &default_sim_launchd_tmp_root(),
        udid,
    )
}

/// Restore `disabled.plist` for `udid` using the standard macOS CoreSimulator `Devices` root and
/// `/private/var/tmp` `launchd_sim` state root. No-op (`Ok(false)`) when XCLoom never modified
/// this simulator.
pub fn restore_default_preboot_slim_plist(udid: &str) -> Result<bool> {
    restore_preboot_slim_plist_at(
        &default_sim_devices_root(),
        &default_sim_launchd_tmp_root(),
        udid,
    )
}

/// Slim categories (`widgets`, `store`, ...) with at least one daemon disabled in `udid`'s
/// `launchd_sim` `disabled.plist`, whoever wrote it (XCLoom or a host boot hook such as `sim-boot`). This is
/// what the simulator will actually run without, read from the file rather than from the plan a
/// lease asked for. An absent or unreadable file yields an empty list.
pub fn sim_disabled_slim_categories_at(launchd_tmp_root: &Path, udid: &str) -> Vec<String> {
    let Ok(path) = sim_disabled_plist_path(launchd_tmp_root, udid) else {
        return Vec::new();
    };
    let Ok((dict, _)) = read_plist_preserving_format(&path) else {
        return Vec::new();
    };
    let disabled: HashSet<&str> = dict
        .iter()
        .filter(|(_, v)| v.as_boolean() == Some(true))
        .map(|(k, _)| k.as_str())
        .collect();
    SLIM_CATEGORIES
        .iter()
        .filter(|c| c.daemons.iter().any(|d| disabled.contains(d)))
        .map(|c| c.id.to_string())
        .collect()
}

/// [`sim_disabled_slim_categories_at`] for the standard `/private/var/tmp` root.
pub fn sim_disabled_slim_categories(udid: &str) -> Vec<String> {
    sim_disabled_slim_categories_at(&default_sim_launchd_tmp_root(), udid)
}
