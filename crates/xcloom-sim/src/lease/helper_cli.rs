//! Pure-Rust watchdog invocation builder and `__sim-lease-helper` CLI dispatcher.

use super::guard::{
    default_boot_wait_timeout_secs, default_watchdog_poll_ms, is_raced_boot_error_text,
    release_external_sim_lease, run_sim_lease_cleanup, sim_lease_lock_dir, SimLeaseCleanupArgs,
    SimLeaseGuard,
};
use super::{
    ensure_secure_lease_dir, is_pid_running, validate_lease_udid, wait_briefly, wait_for_pid_exit,
    write_atomic_regular_file,
};
use crate::boot::BootOptions;
use anyhow::{bail, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use xcloom_core::process_guard::{
    ParentDeathWatchdog, ParentDeathWatchdogSpec, WatchdogAction, WatchdogLockBusy,
};

pub(crate) fn is_executable_regular_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

#[derive(Debug, Clone)]
pub(crate) enum HelperInvocation {
    Subcommand {
        bin: PathBuf,
        sub: Option<&'static str>,
    },
    #[cfg(test)]
    SelfTestEntrypoint(PathBuf),
}

/// Wire protocol version required by `xcloom __sim-lease-helper` and `xcloom-sim-lease-helper`.
pub const SIM_LEASE_HELPER_PROTOCOL: u32 = 1;

/// Minimum extra headroom above `boot_wait_timeout_secs` granted to the watchdog `Exec` action.
pub const SIM_LEASE_WATCHDOG_EXEC_HEADROOM_SECS: u64 = 30;

pub(crate) fn resolve_sim_lease_helper_invocation() -> Result<HelperInvocation> {
    let explicit = std::env::var("XCLOOM_SIM_LEASE_HELPER_BIN").ok();
    resolve_sim_lease_helper_invocation_with(explicit.as_deref())
}

pub(crate) fn resolve_sim_lease_helper_invocation_with(
    explicit_env: Option<&str>,
) -> Result<HelperInvocation> {
    if let Some(explicit) = explicit_env {
        let trimmed = explicit.trim();
        let p = PathBuf::from(trimmed);
        if trimmed.is_empty() || !is_executable_regular_file(&p) {
            bail!(
                "XCLOOM_SIM_LEASE_HELPER_BIN='{explicit}' is not an executable file; refusing to fall back"
            );
        }
        let sub = if p.file_stem().and_then(|s| s.to_str()) == Some("xcloom") {
            Some("__sim-lease-helper")
        } else {
            None
        };
        return Ok(HelperInvocation::Subcommand { bin: p, sub });
    }

    if let Ok(exe) = std::env::current_exe() {
        let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem == "xcloom" && is_executable_regular_file(&exe) {
            return Ok(HelperInvocation::Subcommand {
                bin: exe,
                sub: Some("__sim-lease-helper"),
            });
        }
        if stem == "xcloom-sim-lease-helper" && is_executable_regular_file(&exe) {
            return Ok(HelperInvocation::Subcommand {
                bin: exe,
                sub: None,
            });
        }
        if let Some(dir) = exe.parent() {
            for d in [Some(dir), dir.parent()].into_iter().flatten() {
                let helper_bin = d.join("xcloom-sim-lease-helper");
                if is_executable_regular_file(&helper_bin) {
                    return Ok(HelperInvocation::Subcommand {
                        bin: helper_bin,
                        sub: None,
                    });
                }
                let xcloom_bin = d.join("xcloom");
                if is_executable_regular_file(&xcloom_bin) {
                    return Ok(HelperInvocation::Subcommand {
                        bin: xcloom_bin,
                        sub: Some("__sim-lease-helper"),
                    });
                }
            }
        }
    }

    for env_key in [
        "CARGO_BIN_EXE_xcloom-sim-lease-helper",
        "CARGO_BIN_EXE_xcloom",
    ] {
        if let Ok(raw) = std::env::var(env_key) {
            let p = PathBuf::from(raw.trim());
            if !raw.trim().is_empty() && is_executable_regular_file(&p) {
                let sub = if p.file_stem().and_then(|s| s.to_str()) == Some("xcloom") {
                    Some("__sim-lease-helper")
                } else {
                    None
                };
                return Ok(HelperInvocation::Subcommand { bin: p, sub });
            }
        }
    }

    #[cfg(test)]
    if let Ok(exe) = std::env::current_exe() {
        return Ok(HelperInvocation::SelfTestEntrypoint(exe));
    }

    bail!(
        "could not locate pure-Rust xcloom sim-lease helper binary (build `xcloom` or `xcloom-sim-lease-helper`, or set XCLOOM_SIM_LEASE_HELPER_BIN)"
    )
}

/// Build the pure-Rust `on_death` `WatchdogAction::Exec` argv executed by
/// [`xcloom_core::process_guard::ParentDeathWatchdog`] when a lease owner dies.
pub fn sim_lease_cleanup_argv(args: &SimLeaseCleanupArgs) -> Result<Vec<String>> {
    match resolve_sim_lease_helper_invocation()? {
        HelperInvocation::Subcommand { bin, sub } => {
            let mut argv = vec![bin.to_string_lossy().into_owned()];
            if let Some(s) = sub {
                argv.push(s.to_string());
            }
            argv.extend([
                "cleanup".to_string(),
                "--protocol".to_string(),
                SIM_LEASE_HELPER_PROTOCOL.to_string(),
                "--owner-pid".to_string(),
                args.owner_pid.to_string(),
                "--udid".to_string(),
                args.udid.clone(),
                "--lease-id".to_string(),
                args.lease_id.clone(),
                "--state-file".to_string(),
                args.state_file.to_string_lossy().into_owned(),
                "--poll-ms".to_string(),
                args.poll_ms.to_string(),
                "--boot-wait-timeout-secs".to_string(),
                args.boot_wait_timeout_secs.to_string(),
            ]);
            if let Some(ref p) = args.token_probe_bin {
                argv.push("--token-probe-bin".to_string());
                argv.push(p.to_string_lossy().into_owned());
            }
            if let Some(ref p) = args.state_probe_bin {
                argv.push("--state-probe-bin".to_string());
                argv.push(p.to_string_lossy().into_owned());
            }
            if let Some(ref p) = args.shutdown_override_bin {
                argv.push("--shutdown-override-bin".to_string());
                argv.push(p.to_string_lossy().into_owned());
            }
            Ok(argv)
        }
        #[cfg(test)]
        HelperInvocation::SelfTestEntrypoint(exe) => {
            let payload = serde_json::to_string(args)?;
            Ok(vec![
                "/usr/bin/env".to_string(),
                format!("XCLOOM_SIM_LEASE_TEST_CLEANUP_ARGS_JSON={payload}"),
                exe.to_string_lossy().into_owned(),
                "--exact".to_string(),
                "lease_tests::sim_lease_helper_test_entrypoint".to_string(),
                "--nocapture".to_string(),
            ])
        }
    }
}

pub(crate) fn build_sim_lease_watchdog_spec(
    args: &SimLeaseCleanupArgs,
) -> Result<ParentDeathWatchdogSpec> {
    let timeout_ms = args
        .boot_wait_timeout_secs
        .saturating_add(SIM_LEASE_WATCHDOG_EXEC_HEADROOM_SECS)
        .saturating_mul(1000);
    Ok(ParentDeathWatchdogSpec {
        target_pgid: 0,
        on_death: vec![WatchdogAction::Exec {
            argv: sim_lease_cleanup_argv(args)?,
            remove_file_on_success: None,
            timeout_ms: Some(timeout_ms),
        }],
        ..Default::default()
    })
}

#[derive(Debug)]
pub(crate) enum LeaseWatchdogHandle {
    Attached(ParentDeathWatchdog),
    Detached(u32),
}

impl LeaseWatchdogHandle {
    pub(crate) fn spawn_for_owner(
        args: &SimLeaseCleanupArgs,
        lock_dir: &Path,
        external_owner: bool,
    ) -> Result<Option<Self>> {
        #[cfg(test)]
        xcloom_core::process_guard::register_test_watchdog_entrypoint(
            "lease_tests::xcloom_sim_watchdog_test_entrypoint",
        );
        let canonical_udid = validate_lease_udid(&args.udid)?;
        ensure_secure_lease_dir(lock_dir)?;
        let lock_file = lock_dir.join(format!("{canonical_udid}.lock"));
        let spec = build_sim_lease_watchdog_spec(args)?;
        let res = if external_owner {
            ParentDeathWatchdog::spawn_detached_for_owner(&spec, args.owner_pid, Some(&lock_file))
                .map(Self::Detached)
        } else {
            ParentDeathWatchdog::spawn_locked(&spec, &lock_file).map(Self::Attached)
        };
        match res {
            Ok(h) => Ok(Some(h)),
            Err(err) if err.downcast_ref::<WatchdogLockBusy>().is_some() => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub(crate) fn pid(&self) -> u32 {
        match self {
            Self::Attached(wd) => wd.pid(),
            Self::Detached(pid) => *pid,
        }
    }

    pub(crate) fn into_detached_pid(self) -> u32 {
        match self {
            Self::Attached(wd) => wd.into_detached_pid(),
            Self::Detached(pid) => pid,
        }
    }

    pub(crate) fn check_watchdog_alive(&mut self) -> bool {
        match self {
            Self::Attached(wd) => wd.check_watchdog_alive(),
            Self::Detached(pid) => *pid > 1 && is_pid_running(*pid),
        }
    }

    pub(crate) fn disarm(&mut self) {
        match self {
            Self::Attached(wd) => wd.disarm(),
            Self::Detached(pid) => {
                if *pid > 1 {
                    let target = *pid;
                    *pid = 0;
                    unsafe {
                        let _ = libc::kill(target as libc::pid_t, libc::SIGTERM);
                    }
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while Instant::now() < deadline && is_pid_running(target) {
                        wait_briefly(Duration::from_millis(15));
                    }
                }
            }
        }
    }
}

static HOLD_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn hold_stop_signal_handler(_sig: libc::c_int) {
    HOLD_STOP_REQUESTED.store(true, Ordering::Release);
}

pub(crate) fn install_hold_stop_signal_handlers() {
    HOLD_STOP_REQUESTED.store(false, Ordering::Release);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = hold_stop_signal_handler as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            let _ = libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

pub(crate) fn spawn_hold_owner_watcher(owner_pid: u32, boot_finished: std::sync::Arc<AtomicBool>) {
    if owner_pid <= 1 || owner_pid == std::process::id() {
        return;
    }
    let _ = thread::Builder::new()
        .name("sim-lease-owner-watch".to_string())
        .spawn(move || {
            wait_for_pid_exit(owner_pid, &HOLD_STOP_REQUESTED);
            if HOLD_STOP_REQUESTED.load(Ordering::Acquire) {
                return;
            }
            if !boot_finished.load(Ordering::Acquire) {
                unsafe {
                    libc::_exit(1);
                }
            }
            HOLD_STOP_REQUESTED.store(true, Ordering::Release);
        });
}

pub(crate) fn hold_sim_lease_until_release(
    guard: SimLeaseGuard,
    owner_pid: u32,
    ready_file: Option<&Path>,
) -> Result<()> {
    let payload = format!(
        "UDID={}\nBACKEND={}\nTOKEN={}\nLEASE_ID={}\nWATCHDOG_PID={}\nHOLDER_PID={}\nSTATE_FILE={}\n",
        guard.udid(),
        guard.boot_backend(),
        guard.boot_token().unwrap_or(""),
        guard.lease_id(),
        guard.watchdog_pid().unwrap_or(0),
        std::process::id(),
        guard.state_file.display(),
    );
    if let Some(rf) = ready_file {
        write_atomic_regular_file(rf, payload.as_bytes())?;
    } else {
        use std::io::Write;
        print!("{payload}");
        let _ = std::io::stdout().flush();
    }
    while !HOLD_STOP_REQUESTED.load(Ordering::Acquire)
        && (owner_pid <= 1 || owner_pid == std::process::id() || is_pid_running(owner_pid))
    {
        wait_briefly(Duration::from_millis(20));
    }
    guard.release()
}

fn next_flag_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))
}

/// Minimal argv dispatcher shared by both `xcloom __sim-lease-helper` and the standalone
/// `xcloom-sim-lease-helper` binary (zero `python3`).
pub fn run_sim_lease_helper_argv(args: &[String]) -> i32 {
    match run_sim_lease_helper_argv_inner(args) {
        Ok(code) => code,
        Err((code, msg)) => {
            eprintln!("{msg}");
            code
        }
    }
}

fn run_sim_lease_helper_argv_inner(args: &[String]) -> std::result::Result<i32, (i32, String)> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err((
            2,
            "usage: xcloom __sim-lease-helper <cleanup|acquire|release> ...".to_string(),
        ));
    };
    let rest = &args[1..];
    match sub {
        "cleanup" => run_cleanup_subcommand(rest),
        "acquire" => run_acquire_subcommand(rest),
        "release" => run_release_subcommand(rest),
        other => Err((2, format!("unknown __sim-lease-helper action: {other}"))),
    }
}

fn run_cleanup_subcommand(rest: &[String]) -> std::result::Result<i32, (i32, String)> {
    let mut protocol: Option<u32> = None;
    let mut owner_pid: Option<u32> = None;
    let mut udid: Option<String> = None;
    let mut lease_id: Option<String> = None;
    let mut state_file: Option<PathBuf> = None;
    let mut token_probe_bin: Option<PathBuf> = None;
    let mut state_probe_bin: Option<PathBuf> = None;
    let mut shutdown_override_bin: Option<PathBuf> = None;
    let mut poll_ms = default_watchdog_poll_ms();
    let mut boot_wait_timeout_secs = default_boot_wait_timeout_secs();

    let parse = (|| -> Result<()> {
        let mut i = 0;
        while i < rest.len() {
            let flag = rest[i].as_str();
            match flag {
                "--protocol" => protocol = Some(next_flag_value(rest, &mut i, flag)?.parse()?),
                "--owner-pid" => owner_pid = Some(next_flag_value(rest, &mut i, flag)?.parse()?),
                "--udid" => udid = Some(next_flag_value(rest, &mut i, flag)?),
                "--lease-id" => lease_id = Some(next_flag_value(rest, &mut i, flag)?),
                "--state-file" => {
                    state_file = Some(PathBuf::from(next_flag_value(rest, &mut i, flag)?))
                }
                "--token-probe-bin" => {
                    token_probe_bin = Some(PathBuf::from(next_flag_value(rest, &mut i, flag)?))
                }
                "--state-probe-bin" => {
                    state_probe_bin = Some(PathBuf::from(next_flag_value(rest, &mut i, flag)?))
                }
                "--shutdown-override-bin" => {
                    shutdown_override_bin =
                        Some(PathBuf::from(next_flag_value(rest, &mut i, flag)?))
                }
                "--poll-ms" => poll_ms = next_flag_value(rest, &mut i, flag)?.parse()?,
                "--boot-wait-timeout-secs" => {
                    boot_wait_timeout_secs = next_flag_value(rest, &mut i, flag)?.parse()?
                }
                other => bail!("unknown cleanup flag: {other}"),
            }
            i += 1;
        }
        Ok(())
    })();
    if let Err(err) = parse {
        return Err((2, format!("xcloom __sim-lease-helper cleanup: {err:#}")));
    }
    if protocol != Some(SIM_LEASE_HELPER_PROTOCOL) {
        return Err((
            2,
            format!(
                "xcloom __sim-lease-helper cleanup: missing or unsupported --protocol {protocol:?} (expected {SIM_LEASE_HELPER_PROTOCOL})"
            ),
        ));
    }
    let (Some(owner_pid), Some(udid), Some(lease_id), Some(state_file)) =
        (owner_pid, udid, lease_id, state_file)
    else {
        return Err((
            2,
            "xcloom __sim-lease-helper cleanup: missing required flags".to_string(),
        ));
    };
    let cleanup_args = SimLeaseCleanupArgs {
        owner_pid,
        udid,
        lease_id,
        state_file,
        token_probe_bin,
        state_probe_bin,
        shutdown_override_bin,
        poll_ms,
        boot_wait_timeout_secs,
    };
    run_sim_lease_cleanup(&cleanup_args)
        .map_err(|err| (1, format!("xcloom __sim-lease-helper cleanup: {err:#}")))
}

fn run_acquire_subcommand(rest: &[String]) -> std::result::Result<i32, (i32, String)> {
    let mut protocol: Option<u32> = None;
    let mut owner_pid: Option<u32> = None;
    let mut udid: Option<String> = None;
    let mut lock_dir: Option<PathBuf> = None;
    let mut hold = false;
    let mut ready_file: Option<PathBuf> = None;

    let parse = (|| -> Result<()> {
        let mut i = 0;
        while i < rest.len() {
            let flag = rest[i].as_str();
            match flag {
                "--protocol" => protocol = Some(next_flag_value(rest, &mut i, flag)?.parse()?),
                "--owner-pid" => owner_pid = Some(next_flag_value(rest, &mut i, flag)?.parse()?),
                "--udid" => {
                    let v = next_flag_value(rest, &mut i, flag)?;
                    if !v.trim().is_empty() {
                        udid = Some(v);
                    }
                }
                "--lock-dir" => {
                    let v = next_flag_value(rest, &mut i, flag)?;
                    if !v.trim().is_empty() {
                        lock_dir = Some(PathBuf::from(v));
                    }
                }
                "--hold" => hold = true,
                "--ready-file" => {
                    let v = next_flag_value(rest, &mut i, flag)?;
                    if !v.trim().is_empty() {
                        ready_file = Some(PathBuf::from(v));
                    }
                }
                other => bail!("unknown acquire flag: {other}"),
            }
            i += 1;
        }
        Ok(())
    })();
    if let Err(err) = parse {
        return Err((2, format!("xcloom __sim-lease-helper acquire: {err:#}")));
    }
    if protocol != Some(SIM_LEASE_HELPER_PROTOCOL) {
        return Err((
            2,
            format!(
                "xcloom __sim-lease-helper acquire: missing or unsupported --protocol {protocol:?} (expected {SIM_LEASE_HELPER_PROTOCOL})"
            ),
        ));
    }
    let owner_pid = owner_pid.unwrap_or_else(|| unsafe { libc::getppid() as u32 });
    let mut opts =
        BootOptions::from_env(true, false).map_err(|err| (1, format!("sim-lease: {err:#}")))?;
    opts.reject_already_booted = true;
    let lock_dir = lock_dir.unwrap_or_else(sim_lease_lock_dir);

    let map_acquire_err = |err: anyhow::Error| -> (i32, String) {
        let msg = format!("{err:#}");
        let code =
            if msg.to_ascii_lowercase().contains("flock busy") || is_raced_boot_error_text(&msg) {
                4
            } else {
                1
            };
        (code, format!("sim-lease: {msg}"))
    };

    if hold {
        install_hold_stop_signal_handlers();
        let boot_finished = std::sync::Arc::new(AtomicBool::new(false));
        spawn_hold_owner_watcher(owner_pid, std::sync::Arc::clone(&boot_finished));
        match SimLeaseGuard::acquire_with_options(udid.as_deref(), &opts, &lock_dir) {
            Ok(guard) => {
                boot_finished.store(true, Ordering::Release);
                hold_sim_lease_until_release(guard, owner_pid, ready_file.as_deref())
                    .map(|()| 0)
                    .map_err(|err| (1, format!("sim-lease release: {err:#}")))
            }
            Err(err) => {
                boot_finished.store(true, Ordering::Release);
                Err(map_acquire_err(err))
            }
        }
    } else {
        let ext =
            SimLeaseGuard::acquire_for_external_owner(owner_pid, udid.as_deref(), &opts, &lock_dir)
                .map_err(map_acquire_err)?;
        println!("UDID={}", ext.udid);
        println!("BACKEND={}", ext.boot_backend);
        println!("TOKEN={}", ext.boot_token);
        println!("LEASE_ID={}", ext.lease_id);
        println!("WATCHDOG_PID={}", ext.watchdog_pid);
        println!("STATE_FILE={}", ext.state_file.display());
        Ok(0)
    }
}

fn run_release_subcommand(rest: &[String]) -> std::result::Result<i32, (i32, String)> {
    let mut protocol: Option<u32> = None;
    let mut udid: Option<String> = None;
    let mut lease_id: Option<String> = None;
    let mut state_file: Option<PathBuf> = None;
    let mut boot_token: Option<String> = None;
    let mut watchdog_pid: u32 = 0;

    let parse = (|| -> Result<()> {
        let mut i = 0;
        while i < rest.len() {
            let flag = rest[i].as_str();
            match flag {
                "--protocol" => protocol = Some(next_flag_value(rest, &mut i, flag)?.parse()?),
                "--udid" => udid = Some(next_flag_value(rest, &mut i, flag)?),
                "--lease-id" => lease_id = Some(next_flag_value(rest, &mut i, flag)?),
                "--state-file" => {
                    state_file = Some(PathBuf::from(next_flag_value(rest, &mut i, flag)?))
                }
                "--boot-token" => boot_token = Some(next_flag_value(rest, &mut i, flag)?),
                "--watchdog-pid" => watchdog_pid = next_flag_value(rest, &mut i, flag)?.parse()?,
                other => bail!("unknown release flag: {other}"),
            }
            i += 1;
        }
        Ok(())
    })();
    if let Err(err) = parse {
        return Err((2, format!("xcloom __sim-lease-helper release: {err:#}")));
    }
    if protocol != Some(SIM_LEASE_HELPER_PROTOCOL) {
        return Err((
            2,
            format!(
                "xcloom __sim-lease-helper release: missing or unsupported --protocol {protocol:?} (expected {SIM_LEASE_HELPER_PROTOCOL})"
            ),
        ));
    }
    let (Some(udid), Some(lease_id), Some(state_file)) = (udid, lease_id, state_file) else {
        return Err((
            2,
            "xcloom __sim-lease-helper release: missing required flags".to_string(),
        ));
    };
    release_external_sim_lease(
        &udid,
        &lease_id,
        &state_file,
        boot_token.as_deref(),
        watchdog_pid,
    )
    .map(|()| 0)
    .map_err(|err| (1, format!("sim-lease release: {err:#}")))
}
