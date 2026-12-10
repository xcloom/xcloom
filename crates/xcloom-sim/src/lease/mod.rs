//! Simulator leases on a Mac whose simulators are shared with other projects.
//!
//! Safety rules (see `skills/xcloom/references/build-and-cluster.md`):
//! - A lease records whether XCLoom itself booted the device (`booted_by_xcloom`).
//! - A device that is already `Booted` without an XCLoom lease belongs to someone else: it is
//!   never selected unless the caller passes `adopt_booted` (`--adopt`), and an adopted device is
//!   never shut down by XCLoom.
//! - Reaping (and its `simctl shutdown`) only happens in explicit reaper actions
//!   (`--reap-once`, `reap-daemon`, the per-lease watchdog); listing leases is read-only.
//! - The default owner is the caller's parent process, not the short-lived CLI process.

#[cfg(target_os = "macos")]
#[path = "sys_macos.rs"]
mod sys;
#[cfg(not(target_os = "macos"))]
#[path = "sys_stub.rs"]
mod sys;

mod guard;
mod handover;
mod helper_cli;
mod pool;
#[cfg(test)]
mod pool_safety_tests;
mod store;
mod token;
#[cfg(test)]
mod unify_tests;

pub use crate::udid::validate_lease_udid;
pub use guard::*;
pub use handover::*;
pub use helper_cli::*;
pub use pool::*;
pub use store::{
    lease_dir, list_active_leases, list_lease_views, list_lease_views_in_dir, list_leases_in_dir,
    read_lease_for_udid, read_lease_for_udid_in_dir, write_lease_atomic, SimLeaseFileLock,
    SimLeaseLockAttempt,
};
pub use sys::query_host_memory_bytes;
pub(crate) use sys::{is_pid_running, parent_pid_of, wait_for_pid_exit};
pub use token::*;

/// Parse `MemTotal` from Linux `/proc/meminfo` text into total physical bytes.
#[cfg_attr(all(target_os = "macos", not(test)), allow(dead_code))]
pub(crate) fn parse_proc_meminfo_total_bytes(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let val = parts.next()?.parse::<u64>().ok()?;
        if val == 0 {
            return None;
        }
        let multiplier: u64 = match parts.next().map(str::to_ascii_lowercase).as_deref() {
            Some("kb" | "kib") => 1024,
            Some("mb" | "mib") => 1024 * 1024,
            Some("gb" | "gib") => 1024 * 1024 * 1024,
            Some("b") | None => 1,
            _ => return None,
        };
        return val.checked_mul(multiplier);
    }
    None
}

use crate::boot::{
    parse_sim_boot_instance_token_line, query_sim_boot_instance_info, query_sim_device_state,
    SimBootInstanceInfo,
};
use anyhow::{bail, Context, Result};
use rand::TryRng;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use xcloom_core::process_guard::process_start_time;

static LEASE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Current UNIX epoch timestamp in whole seconds.
pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
pub(crate) use now_epoch_secs as current_unix_sec;

/// Generate a unique 128-bit random hex lease identifier.
pub fn generate_lease_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::SysRng
        .try_fill_bytes(&mut bytes)
        .expect("OS CSPRNG failed");
    hex::encode(bytes)
}

pub(crate) fn resolve_cache_lease_dir(default_subdir: &str) -> PathBuf {
    if let Ok(custom) = std::env::var("XCLOOM_SIM_LEASE_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    xcloom_core::cache_root::home_state_dir().join(default_subdir)
}

/// POSIX process liveness probe via `kill(pid, 0)`.
/// Returns `true` if the process exists (even if owned by another user -> `EPERM`), `false` on `ESRCH`.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

pub(crate) fn is_pgid_alive(pgid: libc::pid_t) -> bool {
    if pgid <= 1 {
        return false;
    }
    let rc = unsafe { libc::kill(-pgid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

pub(crate) fn is_recorded_process_dead(pid: u32, recorded_start_time: Option<(u64, u64)>) -> bool {
    if pid == 0 || !is_pid_running(pid) {
        return true;
    }
    if let Some(expected_start) = recorded_start_time {
        return process_start_time(pid) != Some(expected_start);
    }
    false
}

/// Result of resolving the default lease owner PID by walking past ephemeral `-c` subshells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDefaultLeaseOwner {
    /// Resolved long-lived ancestor PID, or `None` if no suitable ancestor exists.
    pub owner_pid: Option<u32>,
    /// Ephemeral `-c` subshell PIDs skipped while walking up the process tree.
    pub skipped_ephemeral_shells: Vec<u32>,
    /// Diagnostic hint when falling back to TTL-only (`owner_pid == None`).
    pub warning: Option<String>,
}

/// Return `true` when `argv` represents a short-lived `-c` / `--command` subshell invocation
/// (e.g. `zsh -c`, `bash -lc`, `/bin/sh -ec`) spawned by an agent tool or wrapper.
pub(crate) fn is_ephemeral_command_subshell_argv(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let basename = first
        .rsplit('/')
        .next()
        .unwrap_or(first.as_str())
        .trim_start_matches('-')
        .to_ascii_lowercase();
    if !matches!(
        basename.as_str(),
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "ash" | "csh" | "tcsh" | "mksh"
    ) {
        return false;
    }

    let args = &argv[1..];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" || arg == "-" || (!arg.starts_with('-') && !arg.starts_with('+')) {
            break;
        }
        if arg == "-c" || arg == "--command" || arg.starts_with("--command=") {
            return true;
        }
        if arg == "-o" || arg == "+o" {
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        if let Some(flags) = arg.strip_prefix('-') {
            if flags.chars().any(|ch| ch == 'c') {
                return true;
            }
            if flags.ends_with('o') {
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    false
}

/// Parse macOS `KERN_PROCARGS2` raw buffer into `argv`.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn parse_macos_procargs2(buf: &[u8]) -> Option<Vec<String>> {
    if buf.len() < 4 {
        return None;
    }
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if argc <= 0 || argc > 4096 {
        return None;
    }
    let mut i = 4usize;
    while i < buf.len() && buf[i] != 0 {
        i += 1;
    }
    while i < buf.len() && buf[i] == 0 {
        i += 1;
    }
    let mut out = Vec::with_capacity(argc as usize);
    for _ in 0..argc {
        if i >= buf.len() {
            break;
        }
        let end = buf[i..]
            .iter()
            .position(|&b| b == 0)
            .map(|rel| i + rel)
            .unwrap_or(buf.len());
        out.push(String::from_utf8_lossy(&buf[i..end]).into_owned());
        i = end.saturating_add(1);
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(target_os = "macos")]
pub(crate) fn process_argv_of(pid: u32) -> Option<Vec<String>> {
    if pid <= 1 || pid > i32::MAX as u32 {
        return None;
    }
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as libc::c_int];
    let mut size: usize = 0;
    let probe_rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if probe_rc != 0 || size < 4 {
        return None;
    }
    let cap = size.saturating_add(256).min(1024 * 1024);
    let mut buf = vec![0u8; cap];
    let mut actual = cap;
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut actual,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || actual < 4 {
        return None;
    }
    buf.truncate(actual);
    parse_macos_procargs2(&buf)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn process_argv_of(pid: u32) -> Option<Vec<String>> {
    if pid <= 1 {
        return None;
    }
    let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if raw.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = raw
        .split(|&b| b == 0)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    while parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    (!parts.is_empty()).then_some(parts)
}

pub(crate) fn resolve_default_lease_owner_with<FParent, FAlive, FArgv>(
    immediate_ppid: u32,
    mut parent_of: FParent,
    mut is_alive: FAlive,
    mut argv_of: FArgv,
) -> ResolvedDefaultLeaseOwner
where
    FParent: FnMut(u32) -> Option<u32>,
    FAlive: FnMut(u32) -> bool,
    FArgv: FnMut(u32) -> Option<Vec<String>>,
{
    if immediate_ppid <= 1 {
        return ResolvedDefaultLeaseOwner {
            owner_pid: None,
            skipped_ephemeral_shells: Vec::new(),
            warning: Some(
                "no long-lived parent process found; falling back to TTL-only lease (pass `--ttl-only` explicitly or `--owner-pid <pid>`)"
                    .to_string(),
            ),
        };
    }

    let mut cur = immediate_ppid;
    let mut skipped = Vec::new();
    for _ in 0..16 {
        if cur <= 1 || !is_alive(cur) {
            break;
        }
        let is_ephemeral = argv_of(cur)
            .as_deref()
            .is_some_and(is_ephemeral_command_subshell_argv);
        if is_ephemeral {
            skipped.push(cur);
            let Some(next) = parent_of(cur) else {
                break;
            };
            if next == cur {
                break;
            }
            cur = next;
            continue;
        }
        return ResolvedDefaultLeaseOwner {
            owner_pid: Some(cur),
            skipped_ephemeral_shells: skipped,
            warning: None,
        };
    }

    ResolvedDefaultLeaseOwner {
        owner_pid: None,
        skipped_ephemeral_shells: skipped,
        warning: Some(
            "only ephemeral `-c` subshells found in parent chain; falling back to TTL-only lease (pass `--ttl-only` explicitly or `--owner-pid <pid>`)"
                .to_string(),
        ),
    }
}

/// Resolve the default lease owner PID by walking past ephemeral `-c` subshells (`sh -c`,
/// `zsh -c`, `bash -lc`, ...) until reaching a long-lived ancestor process (e.g. an agent host,
/// interactive shell, or build runner).
pub fn resolve_default_lease_owner() -> ResolvedDefaultLeaseOwner {
    let raw_ppid = unsafe { libc::getppid() };
    let ppid = u32::try_from(raw_ppid).unwrap_or(0);
    resolve_default_lease_owner_with(ppid, parent_pid_of, is_pid_running, process_argv_of)
}

/// Default lease owner for CLI callers: the nearest long-lived ancestor of the current process
/// (skipping ephemeral `-c` subshells), because the CLI process and one-shot `-c` shells exit
/// immediately after running. Returns `None` (TTL-only lease) when no long-lived ancestor exists.
pub fn default_lease_owner_pid() -> Option<u32> {
    resolve_default_lease_owner().owner_pid
}

/// Returns `true` when `target_pid` is the current process or one of its ancestors within 16
/// parent hops.
pub fn is_pid_self_or_ancestor(target_pid: u32) -> bool {
    is_pid_self_or_ancestor_of(target_pid, std::process::id())
}

pub(crate) fn wait_briefly(dur: Duration) {
    let mu = Mutex::new(());
    let cv = Condvar::new();
    let g = mu.lock().unwrap_or_else(|e| e.into_inner());
    let _ = cv.wait_timeout(g, dur);
}

/// Ensure `dir` exists as a real non-symlink directory owned by the current effective UID with
/// `0700` permissions.
pub(crate) fn ensure_secure_lease_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating parent dir {}", parent.display()))?;
        }
        let mut b = fs::DirBuilder::new();
        b.mode(0o700);
        if let Err(err) = b.create(dir)
            && err.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(err).with_context(|| format!("creating sim-lease dir {}", dir.display()));
        }
    }
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("stat sim-lease dir {}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        bail!(
            "sim-lease directory '{}' must be a real directory, not a symlink or file",
            dir.display()
        );
    }
    let uid = unsafe { libc::geteuid() };
    if meta.uid() != uid {
        bail!(
            "sim-lease directory '{}' is owned by uid {} (expected {})",
            dir.display(),
            meta.uid(),
            uid
        );
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 0700 {}", dir.display()))?;
    }
    Ok(())
}

/// Atomically write `payload` to a regular `0600` file via `O_NOFOLLOW | O_CLOEXEC` staging + rename.
pub(crate) fn write_atomic_regular_file(path: &Path, payload: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("atomic file path {} has no parent", path.display()))?;
    ensure_secure_lease_dir(dir)?;
    let seq = LEASE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".sim-lease-tmp-{}-{seq}.tmp", std::process::id()));
    {
        use std::io::Write;
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .with_context(|| format!("creating temp file {}", tmp.display()))?;
        f.write_all(payload)?;
        let _ = xcloom_core::fs_safe::sync_data_to_disk(&f);
    }
    fs::rename(&tmp, path).with_context(|| {
        format!(
            "atomically renaming {} -> {}",
            tmp.display(),
            path.display()
        )
    })?;
    Ok(())
}

/// Canonical `xcrun simctl shutdown` invocation (treating already-`Shutdown` as idempotent success):
/// puts back the device state XCLoom changed first, then undoes XCLoom's pre-boot
/// `disabled.plist` writes on macOS. Both the restore ([`LEASE_RESTORE_TIMEOUT`]) and the
/// shutdown ([`LEASE_SHUTDOWN_TIMEOUT`]) are bounded, so a wedged CoreSimulator fails the call
/// instead of hanging it.
pub(crate) fn run_lease_shutdown_cmd(
    udid: &str,
    shutdown_override_bin: Option<&Path>,
) -> Result<()> {
    if shutdown_override_bin.is_none() {
        // CoreSimulator keeps appearance, text size and contrast across the reboot.
        restore_device_state_bounded(udid, LEASE_RESTORE_TIMEOUT);
    }
    sys::run_platform_simctl_shutdown(udid, shutdown_override_bin, LEASE_SHUTDOWN_TIMEOUT)?;
    if shutdown_override_bin.is_none() {
        let _ = crate::boot::restore_default_preboot_slim_plist(udid);
    }
    Ok(())
}

/// [`crate::device_state::restore_all_before_release`] on a worker thread, waiting at most
/// `timeout`. A restore stuck in CoreSimulator is left behind with a warning; the shutdown that
/// follows resets the per-boot fields anyway.
pub(crate) fn restore_device_state_bounded(udid: &str, timeout: Duration) {
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_udid = udid.to_string();
    let spawned = std::thread::Builder::new()
        .name("xcloom-lease-restore".to_string())
        .spawn(move || {
            crate::device_state::restore_all_before_release(&worker_udid);
            let _ = tx.send(());
        });
    if spawned.is_err() {
        crate::device_state::restore_all_before_release(udid);
        return;
    }
    if rx.recv_timeout(timeout).is_err() {
        eprintln!(
            "xcloom: warning: {udid}: putting back device state did not finish within {}s; going on without it",
            timeout.as_secs()
        );
    }
}

pub(crate) fn query_device_state_with_override(
    udid: &str,
    state_probe_bin: Option<&Path>,
) -> Option<String> {
    if let Some(bin) = state_probe_bin {
        let out = Command::new(bin).arg(udid).output().ok()?;
        return String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(str::to_string);
    }
    query_sim_device_state(udid)
}

pub(crate) fn query_boot_instance_info_with_override(
    udid: &str,
    token_probe_bin: Option<&Path>,
) -> Option<SimBootInstanceInfo> {
    if let Some(bin) = token_probe_bin {
        let out = Command::new(bin).arg(udid).output().ok()?;
        let line = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(str::to_string)?;
        return parse_sim_boot_instance_token_line(&line);
    }
    query_sim_boot_instance_info(udid)
}

#[cfg(test)]
mod owner_walk_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn classifies_ephemeral_command_subshells_accurately() {
        assert!(is_ephemeral_command_subshell_argv(&sv(&[
            "/bin/sh",
            "-c",
            "xcloom sim lease"
        ])));
        assert!(is_ephemeral_command_subshell_argv(&sv(&[
            "/bin/zsh",
            "-lc",
            "xcloom sim lease"
        ])));
        assert!(is_ephemeral_command_subshell_argv(&sv(&[
            "bash",
            "-euo",
            "pipefail",
            "-c",
            "xcloom sim lease"
        ])));
        assert!(is_ephemeral_command_subshell_argv(&sv(&[
            "fish",
            "--command",
            "xcloom sim lease"
        ])));
        assert!(is_ephemeral_command_subshell_argv(&sv(&[
            "-zsh",
            "-ic",
            "xcloom sim lease"
        ])));

        // Interactive shells, scripts, and non-shell hosts must NOT be skipped.
        assert!(!is_ephemeral_command_subshell_argv(&sv(&["-zsh"])));
        assert!(!is_ephemeral_command_subshell_argv(&sv(&[
            "/bin/bash",
            "-l"
        ])));
        assert!(!is_ephemeral_command_subshell_argv(&sv(&[
            "/bin/bash",
            "deploy.sh",
            "-c",
            "Release"
        ])));
        assert!(!is_ephemeral_command_subshell_argv(&sv(&[
            "/usr/local/bin/node",
            "-c",
            "index.js"
        ])));
        assert!(!is_ephemeral_command_subshell_argv(&sv(&[
            "cargo", "test", "-c"
        ])));
    }

    #[test]
    fn walks_past_chained_ephemeral_subshells_to_agent_ancestor() {
        let parents: BTreeMap<u32, u32> = BTreeMap::from([(300, 200), (200, 100), (100, 1)]);
        let argvs: BTreeMap<u32, Vec<String>> = BTreeMap::from([
            (300, sv(&["/bin/sh", "-c", "zsh -lc 'xcloom sim lease'"])),
            (200, sv(&["/bin/zsh", "-lc", "xcloom sim lease"])),
            (
                100,
                sv(&["/usr/local/bin/claude-agent", "--session", "abc"]),
            ),
        ]);
        let resolved = resolve_default_lease_owner_with(
            300,
            |p| parents.get(&p).copied(),
            |p| argvs.contains_key(&p),
            |p| argvs.get(&p).cloned(),
        );
        assert_eq!(resolved.owner_pid, Some(100));
        assert_eq!(resolved.skipped_ephemeral_shells, vec![300, 200]);
        assert!(resolved.warning.is_none());
    }

    #[test]
    fn falls_back_with_ttl_only_warning_when_no_long_lived_ancestor_exists() {
        let parents: BTreeMap<u32, u32> = BTreeMap::from([(300, 200), (200, 1)]);
        let argvs: BTreeMap<u32, Vec<String>> = BTreeMap::from([
            (300, sv(&["/bin/sh", "-c", "xcloom sim lease"])),
            (200, sv(&["/bin/zsh", "-c", "sh -c ..."])),
        ]);
        let resolved = resolve_default_lease_owner_with(
            300,
            |p| parents.get(&p).copied(),
            |p| argvs.contains_key(&p),
            |p| argvs.get(&p).cloned(),
        );
        assert_eq!(resolved.owner_pid, None);
        assert_eq!(resolved.skipped_ephemeral_shells, vec![300, 200]);
        let warn = resolved.warning.expect("should suggest --ttl-only");
        assert!(warn.contains("--ttl-only"), "unexpected warning: {warn}");
    }

    #[test]
    fn parses_macos_procargs2_buffer_layout() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&3i32.to_ne_bytes());
        buf.extend_from_slice(b"/bin/zsh\0\0\0");
        buf.extend_from_slice(b"zsh\0-lc\0xcloom sim lease\0PATH=/usr/bin\0");
        let parsed = parse_macos_procargs2(&buf).unwrap();
        assert_eq!(parsed, sv(&["zsh", "-lc", "xcloom sim lease"]));
        assert!(is_ephemeral_command_subshell_argv(&parsed));
    }

    #[test]
    fn probes_real_current_process_argv() {
        let argv = process_argv_of(std::process::id()).expect("should read own argv");
        assert!(!argv.is_empty());
        assert!(!is_ephemeral_command_subshell_argv(&argv));
    }
}
