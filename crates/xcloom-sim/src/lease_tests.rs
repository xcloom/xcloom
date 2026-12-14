use crate::boot::{BootOptions, CmdOutput, CommandRunner, SimPlatformFamily, SimulatorDevice};
use crate::lease::*;
use anyhow::Result;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use xcloom_core::process_guard::{process_start_time, WatchdogAction};

/// Guard-record fields as tests write them directly (watchdog, reclaim, and release paths).
#[derive(Debug, Clone)]
struct StateRec {
    pid: u32,
    lease_id: String,
    udid: String,
    phase: SimLeaseStatePhase,
    lease_started_at_unix_sec: u64,
    boot_cmd_pid: Option<u32>,
    boot_cmd_start_time: Option<(u64, u64)>,
    boot_token: Option<String>,
    owner_start_time: Option<(u64, u64)>,
    watchdog_pid: Option<u32>,
    watchdog_start_time: Option<(u64, u64)>,
}

fn write_state(path: &Path, r: &StateRec) -> Result<()> {
    let lease = SimLease {
        udid: r.udid.clone(),
        owner_pid: r.pid,
        owner_start_time: r.owner_start_time,
        acquired_at_epoch_secs: r.lease_started_at_unix_sec,
        heartbeat_at_epoch_secs: r.lease_started_at_unix_sec,
        expires_at_epoch_secs: r.lease_started_at_unix_sec,
        booted_by_xcloom: true,
        token: LeaseToken::parse(&r.lease_id)?,
        boot_token: r.boot_token.clone(),
        guard: Some(GuardedLease {
            phase: r.phase,
            lease_started_at_unix_sec: r.lease_started_at_unix_sec,
            boot_cmd_pid: r.boot_cmd_pid,
            boot_cmd_start_time: r.boot_cmd_start_time,
            watchdog_pid: r.watchdog_pid,
            watchdog_start_time: r.watchdog_start_time,
        }),
        ..SimLease::default()
    };
    fs::write(path, serde_json::to_vec_pretty(&lease)?)?;
    Ok(())
}

/// Release `udid` the way its holder would: with the record's token, or for token-less test
/// records, as the owner process.
fn release_as_holder(dir: &Path, udid: &str) -> bool {
    let Some(l) = read_lease_for_udid_in_dir(dir, udid).unwrap() else {
        return false;
    };
    let caller = if l.token.is_empty() {
        Caller::Pid(l.owner_pid)
    } else {
        Caller::Token(l.token.clone())
    };
    release_lease_with(
        &mut FakeHost::default(),
        dir,
        udid,
        false,
        &caller,
        now_epoch_secs(),
    )
    .unwrap()
    .released
}

fn read_state(path: &Path) -> Option<StateRec> {
    let raw = fs::read(path).ok()?;
    let l: SimLease = serde_json::from_slice(&raw).ok()?;
    let g = l.guard?;
    Some(StateRec {
        pid: l.owner_pid,
        lease_id: l.token.to_string(),
        udid: l.udid,
        phase: g.phase,
        lease_started_at_unix_sec: g.lease_started_at_unix_sec,
        boot_cmd_pid: g.boot_cmd_pid,
        boot_cmd_start_time: g.boot_cmd_start_time,
        boot_token: l.boot_token,
        owner_start_time: l.owner_start_time,
        watchdog_pid: g.watchdog_pid,
        watchdog_start_time: g.watchdog_start_time,
    })
}

#[test]
fn reaps_dead_pid_and_expired_ttl_while_preserving_live_leases() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let now = now_epoch_secs();
    let my_pid = std::process::id();
    assert!(is_pid_alive(my_pid));

    // 1. Live owner PID + valid future TTL -> must stay active
    let live_lease = SimLease {
        udid: "AAAA-LIVE-1111".into(),
        device_name: "iPhone 17 Pro".into(),
        runtime: "iOS.26.0".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: my_pid,
        owner_start_time: process_start_time(my_pid),
        acquired_at_epoch_secs: now,
        heartbeat_at_epoch_secs: now,
        expires_at_epoch_secs: now + 300,
        ttl_secs: 300,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };
    write_lease_atomic(dir, &live_lease).unwrap();

    // 2. Dead owner PID -> must be reaped immediately even if TTL is in the future!
    let mut child = Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .spawn()
        .unwrap();
    let dead_pid = child.id();
    let _ = child.wait();
    assert!(!is_pid_alive(dead_pid));

    let orphan_lease = SimLease {
        udid: "BBBB-ORPHAN-2222".into(),
        device_name: "Apple TV 4K".into(),
        runtime: "tvOS.26.0".into(),
        platform_family: SimPlatformFamily::TvOs,
        owner_pid: dead_pid,
        owner_start_time: None,
        acquired_at_epoch_secs: now,
        heartbeat_at_epoch_secs: now,
        expires_at_epoch_secs: now + 300,
        ttl_secs: 300,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        boot_token: Some("42001:1800000000".into()),
        ..SimLease::default()
    };
    write_lease_atomic(dir, &orphan_lease).unwrap();

    // 3. Live owner PID, but expired TTL -> must also be reaped!
    let expired_lease = SimLease {
        udid: "CCCC-EXPIRED-3333".into(),
        device_name: "Apple Watch Ultra".into(),
        runtime: "watchOS.26.0".into(),
        platform_family: SimPlatformFamily::WatchOs,
        owner_pid: my_pid,
        owner_start_time: process_start_time(my_pid),
        acquired_at_epoch_secs: now - 120,
        heartbeat_at_epoch_secs: now - 120,
        expires_at_epoch_secs: now - 1,
        ttl_secs: 60,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        boot_token: Some("42002:1800000000".into()),
        ..SimLease::default()
    };
    write_lease_atomic(dir, &expired_lease).unwrap();

    let mut shut_down = Vec::new();
    let reaped = reap_expired_leases_in_dir_with_probes(
        dir,
        now,
        |u| match u {
            "BBBB-ORPHAN-2222" => Some("42001:1800000000".into()),
            "CCCC-EXPIRED-3333" => Some("42002:1800000000".into()),
            _ => None,
        },
        |_| DeviceStateProbe::State("Booted".into()),
        |u| {
            shut_down.push(u.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(reaped.len(), 2);
    assert!(shut_down.contains(&"BBBB-ORPHAN-2222".to_string()));
    assert!(shut_down.contains(&"CCCC-EXPIRED-3333".to_string()));
    assert!(!shut_down.contains(&"AAAA-LIVE-1111".to_string()));

    let remaining = list_leases_in_dir(dir).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].udid, "AAAA-LIVE-1111");

    // Renewing heartbeat extends expiry
    let renewed = renew_lease_in_dir(
        dir,
        "AAAA-LIVE-1111",
        Some(600),
        &Caller::Pid(my_pid),
        now_epoch_secs(),
    )
    .unwrap();
    assert!(renewed.expires_at_epoch_secs >= now_epoch_secs() + 595);

    // Releasing deletes lease cleanly
    assert!(release_as_holder(dir, "AAAA-LIVE-1111"));
    assert!(list_leases_in_dir(dir).unwrap().is_empty());
}

/// Records every host action; never touches a real simulator.
#[derive(Default)]
struct FakeHost {
    devices: Vec<SimulatorDevice>,
    booted: Vec<String>,
    shut_down: Vec<String>,
    watchdogs: usize,
    /// Slim categories the fake reports as disabled on every booted device.
    disabled: Vec<String>,
    /// UDIDs reset to the clean-room baseline, in order.
    resets: Vec<String>,
    /// Optional pre-existing `launchd_sim` instance simulating a foreign concurrent boot.
    pre_boot_instance: Option<crate::boot::SimBootInstanceInfo>,
    /// Simulated live `launchd_sim` boot tokens populated on `boot()` and cleared on `shutdown()`.
    live_tokens: std::collections::BTreeMap<String, crate::boot::SimBootInstanceInfo>,
}

impl SimHost for FakeHost {
    fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>> {
        Ok(self.devices.clone())
    }
    fn boot(&mut self, dev: &SimulatorDevice, _slim: bool) -> Result<()> {
        self.booted.push(dev.udid.clone());
        let pid = 45_000 + self.booted.len() as u32;
        self.live_tokens.insert(
            dev.udid.clone(),
            crate::boot::SimBootInstanceInfo {
                token: format!("{pid}:{NOW}"),
                pid,
                start_unix_sec: Some(NOW),
            },
        );
        Ok(())
    }
    fn shutdown(&mut self, udid: &str) -> Result<()> {
        self.shut_down.push(udid.to_string());
        self.live_tokens.remove(udid);
        Ok(())
    }
    fn spawn_watchdog(&mut self, _lease_path: &Path, _lease: &SimLease) -> Option<u32> {
        self.watchdogs += 1;
        None
    }
    fn disabled_slim_categories(&mut self, _udid: &str) -> Vec<String> {
        self.disabled.clone()
    }
    fn reset_to_clean_baseline(&mut self, udid: &str) -> crate::device_state::ResetReport {
        self.resets.push(udid.to_string());
        crate::device_state::ResetReport::default()
    }
    fn sim_boot_instance_info(&mut self, udid: &str) -> Option<crate::boot::SimBootInstanceInfo> {
        self.pre_boot_instance
            .clone()
            .or_else(|| self.live_tokens.get(udid).cloned())
    }
}

fn iphone(udid: &str, name: &str, state: &str) -> SimulatorDevice {
    SimulatorDevice {
        udid: udid.into(),
        name: name.into(),
        runtime: "iOS.26.0".into(),
        state: state.into(),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".into(),
    }
}

fn dead_pid() -> u32 {
    static DEAD: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    let pid = *DEAD.get_or_init(|| {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let pid = child.id();
        let _ = child.wait();
        pid
    });
    assert!(!is_pid_alive(pid));
    pid
}

const NOW: u64 = 1_700_000_000;

#[test]
fn lease_never_adopts_a_device_someone_else_booted_unless_asked() {
    let tmp = TempDir::new().unwrap();
    let mut host = FakeHost {
        devices: vec![
            iphone("OTHER-PROJECT", "iPhone 17 Pro", "Booted"),
            iphone("FREE-1", "iPhone 17", "Shutdown"),
        ],
        ..FakeHost::default()
    };
    let me = Some(std::process::id());

    // Generic query: skips the foreign Booted device, boots the free one.
    let l = lease_simulator_with(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("iPhone", me, 60),
        NOW,
    )
    .unwrap();
    assert_eq!(l.udid, "FREE-1");
    assert!(l.booted_by_xcloom && !l.adopted);
    assert_eq!(host.booted, vec!["FREE-1"]);

    // Exact query for the foreign device fails with an actionable `--adopt` hint.
    let err = lease_simulator_with(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("iPhone 17 Pro", me, 60),
        NOW,
    )
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("--adopt") && msg.contains("OTHER-PROJECT"),
        "{msg}"
    );

    // Explicit adopt: no boot, recorded as adopted / not booted by XCLoom.
    let mut req = LeaseRequest::new("OTHER-PROJECT", me, 60);
    req.adopt_booted = true;
    let adopted = lease_simulator_with(&mut host, tmp.path(), &req, NOW).unwrap();
    assert!(adopted.adopted && !adopted.booted_by_xcloom);
    assert_eq!(host.booted, vec!["FREE-1"], "adopt must not boot");

    // Releasing with shutdown never stops the adopted device, only the one XCLoom booted.
    let mine = Caller::Pid(std::process::id());
    let r =
        release_lease_with(&mut host, tmp.path(), "OTHER-PROJECT", true, &mine, NOW + 1).unwrap();
    assert!(r.released && !r.shut_down && r.kept_running_reason.is_some());
    let r = release_lease_with(&mut host, tmp.path(), "FREE-1", true, &mine, NOW + 1).unwrap();
    assert!(r.shut_down);
    // No lease record at all: never shut down.
    let r = release_lease_with(&mut host, tmp.path(), "UNKNOWN-1", true, &mine, NOW + 1).unwrap();
    assert!(!r.released && !r.shut_down);
    assert_eq!(host.shut_down, vec!["FREE-1"]);
}

#[test]
fn reaper_never_shuts_down_devices_xcloom_did_not_boot() {
    let tmp = TempDir::new().unwrap();
    let dead = dead_pid();
    let base = SimLease {
        udid: String::new(),
        device_name: "iPhone 17".into(),
        runtime: "iOS.26.0".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: dead,
        owner_start_time: None,
        acquired_at_epoch_secs: NOW,
        heartbeat_at_epoch_secs: NOW,
        expires_at_epoch_secs: NOW + 300,
        ttl_secs: 300,
        reaper_pid: None,
        booted_by_xcloom: false,
        adopted: true,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };
    write_lease_atomic(
        tmp.path(),
        &SimLease {
            udid: "ADOPTED-DEAD".into(),
            ..base.clone()
        },
    )
    .unwrap();
    write_lease_atomic(
        tmp.path(),
        &SimLease {
            udid: "OURS-DEAD".into(),
            booted_by_xcloom: true,
            adopted: false,
            boot_token: Some("42003:1800000000".into()),
            ..base.clone()
        },
    )
    .unwrap();
    // Legacy record without the field (written by an older XCLoom): treated as foreign.
    fs::write(
        tmp.path().join("LEGACY-EXPIRED.json"),
        r#"{"udid":"LEGACY-EXPIRED","device_name":"iPhone","runtime":"iOS.26.0","platform_family":"ios","owner_pid":0,"acquired_at_epoch_secs":1,"heartbeat_at_epoch_secs":1,"expires_at_epoch_secs":2,"ttl_secs":5}"#,
    )
    .unwrap();

    let mut shut = Vec::new();
    let reaped = reap_expired_leases_in_dir_with_probes(
        tmp.path(),
        NOW,
        |u| (u == "OURS-DEAD").then(|| "42003:1800000000".into()),
        |_| DeviceStateProbe::State("Booted".into()),
        |u| {
            shut.push(u.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(reaped, vec!["ADOPTED-DEAD", "LEGACY-EXPIRED", "OURS-DEAD"]);
    assert_eq!(
        shut,
        vec!["OURS-DEAD"],
        "shutdown issued for a foreign device"
    );
    assert!(list_leases_in_dir(tmp.path()).unwrap().is_empty());
}

#[test]
fn listing_leases_is_read_only() {
    let tmp = TempDir::new().unwrap();
    let lease = SimLease {
        udid: "EXPIRED-OURS".into(),
        device_name: "iPhone 17".into(),
        runtime: "iOS.26.0".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: dead_pid(),
        owner_start_time: None,
        acquired_at_epoch_secs: 1,
        heartbeat_at_epoch_secs: 1,
        expires_at_epoch_secs: 2,
        ttl_secs: 5,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };
    write_lease_atomic(tmp.path(), &lease).unwrap();
    let views = list_lease_views_in_dir(tmp.path(), NOW).unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].state, LeaseState::OwnerExited);
    let json = serde_json::to_value(&views[0]).unwrap();
    assert_eq!(json["state"], "owner-exited");
    assert_eq!(json["booted_by_xcloom"], true);
    // Still on disk after listing twice.
    assert_eq!(list_leases_in_dir(tmp.path()).unwrap(), vec![lease]);
}

#[test]
fn ttl_only_lease_lives_until_expiry_and_blocks_other_callers() {
    let tmp = TempDir::new().unwrap();
    let mut host = FakeHost {
        devices: vec![iphone("ONLY-1", "iPhone 17", "Shutdown")],
        ..FakeHost::default()
    };
    let l = lease_simulator_with(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("any", None, 120),
        NOW,
    )
    .unwrap();
    assert_eq!(l.owner_pid, 0);
    assert_eq!(l.state_at(NOW + 1), LeaseState::Active);
    assert_eq!(l.state_at(NOW + 120), LeaseState::Expired);

    // XCLoom booted it, so the device now shows as Booted; another caller must not get it.
    host.devices[0].state = "Booted".into();
    let err = lease_simulator_with(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("any", Some(std::process::id()), 60),
        NOW + 1,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("leased"));

    let mut shut: Vec<String> = Vec::new();
    let tok = l.boot_token.clone();
    assert!(reap_expired_leases_in_dir_with_probes(
        tmp.path(),
        NOW + 1,
        |_| tok.clone(),
        |_| DeviceStateProbe::State("Booted".into()),
        |u| {
            shut.push(u.into());
            Ok(())
        }
    )
    .unwrap()
    .is_empty());
    // After expiry an explicit reap shuts it down because XCLoom booted it.
    let reaped = reap_expired_leases_in_dir_with_probes(
        tmp.path(),
        NOW + 500,
        |_| tok.clone(),
        |_| DeviceStateProbe::State("Booted".into()),
        |u| {
            shut.push(u.into());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(reaped, vec!["ONLY-1"]);
    assert_eq!(shut, vec!["ONLY-1".to_string()]);
}

#[test]
fn lapsed_xcloom_booted_device_is_reused_without_reboot_and_keeps_shutdown_right() {
    let tmp = TempDir::new().unwrap();
    let stale_tok = "42004:1800000000";
    let stale = SimLease {
        udid: "STALE-1".into(),
        device_name: "iPhone 17".into(),
        runtime: "iOS.26.0".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: dead_pid(),
        owner_start_time: None,
        acquired_at_epoch_secs: NOW,
        heartbeat_at_epoch_secs: NOW,
        expires_at_epoch_secs: NOW + 300,
        ttl_secs: 300,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        boot_token: Some(stale_tok.into()),
        ..SimLease::default()
    };
    write_lease_atomic(tmp.path(), &stale).unwrap();
    let mut host = FakeHost {
        devices: vec![
            iphone("STALE-1", "iPhone 17", "Booted"),
            iphone("FRESH-1", "iPhone 17", "Shutdown"),
        ],
        ..FakeHost::default()
    };
    host.live_tokens.insert(
        "STALE-1".into(),
        crate::boot::SimBootInstanceInfo {
            token: stale_tok.into(),
            pid: 42_004,
            start_unix_sec: Some(NOW),
        },
    );
    let l = lease_simulator_with(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("iPhone", Some(std::process::id()), 60),
        NOW,
    )
    .unwrap();
    assert_eq!(l.udid, "STALE-1");
    assert!(l.booted_by_xcloom);
    assert!(host.booted.is_empty());
    assert_eq!(host.watchdogs, 1);
}

#[test]
fn default_owner_is_the_parent_process_not_the_cli_itself() {
    let owner = default_lease_owner_pid();
    let ppid = unsafe { libc::getppid() } as u32;
    if ppid > 1 {
        assert_eq!(owner, Some(ppid));
        assert_ne!(owner, Some(std::process::id()));
    } else {
        assert_eq!(owner, None);
    }
}

#[test]
fn watchdog_script_only_shuts_down_xcloom_booted_devices() {
    // The detached POSIX shell watchdog never issues raw unverified `simctl shutdown`: it
    // preserves `booted_by_xcloom` records for the boot_token-verifying Rust reaper and delegates
    // outside `.boot-gate.lock` via `$XCLOOM_BIN sim lease --reap-once` when available.
    assert!(WATCHDOG_SH.contains("field booted_by_xcloom"));
    assert!(WATCHDOG_SH.contains(r#"[ "$(field booted_by_xcloom)" = "true" ]"#));
    assert!(WATCHDOG_SH.contains(r#"[ "$OWNER_PID" != "0" ]"#));
    let raw_shutdown_lines = WATCHDOG_SH
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.contains("simctl shutdown")
        })
        .count();
    assert_eq!(
        raw_shutdown_lines, 0,
        "lease_watchdog.sh must never invoke raw unverified simctl shutdown"
    );
    assert!(WATCHDOG_SH.contains("sim lease --reap-once"));
    assert!(!WATCHDOG_SH.contains("XCLOOM_WATCHDOG_SHUTDOWN_BIN"));
}

#[test]
fn sim_lease_file_lock_enforces_exclusive_nonblocking_flock() {
    let td = TempDir::new().expect("tempdir");
    let lock_dir = td.path().join("sim-lease");
    let udid = "DEAD0000-0000-4000-8000-000000000001";

    assert!(validate_lease_udid("booted").is_err());
    assert!(validate_lease_udid("").is_err());
    assert!(validate_lease_udid("../bad").is_err());
    assert_eq!(validate_lease_udid(udid).unwrap(), udid);

    let lock_a =
        match SimLeaseFileLock::try_acquire_in_dir(&lock_dir, udid).expect("first flock attempt") {
            SimLeaseLockAttempt::Acquired(l) => l,
            SimLeaseLockAttempt::Busy => panic!("first lock must succeed"),
        };
    assert!(lock_a.path().is_file());
    assert!(matches!(
        SimLeaseFileLock::try_acquire_in_dir(&lock_dir, udid).expect("second flock attempt"),
        SimLeaseLockAttempt::Busy
    ));
    drop(lock_a);
    assert!(matches!(
        SimLeaseFileLock::try_acquire_in_dir(&lock_dir, udid).expect("flock after drop"),
        SimLeaseLockAttempt::Acquired(_)
    ));
}

#[cfg(unix)]
struct LeaseTestChildGuard(Option<Child>);

#[cfg(unix)]
impl LeaseTestChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().expect("child present").id()
    }

    fn wait_bounded(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let child = self.0.as_mut()?;
        let deadline = std::time::Instant::now() + timeout;
        let mu = std::sync::Mutex::new(());
        let cv = std::sync::Condvar::new();
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    self.0 = None;
                    return Some(st);
                }
                Ok(None) => {}
                Err(_) => return None,
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return None;
            }
            let g = mu.lock().unwrap();
            let _ = cv.wait_timeout(
                g,
                deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(3)),
            );
        }
    }
}

#[cfg(unix)]
impl Drop for LeaseTestChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let pid = child.id() as libc::pid_t;
            unsafe {
                let _ = libc::kill(-pid, libc::SIGKILL);
                let _ = libc::kill(pid, libc::SIGKILL);
            }
            let _ = child.wait();
        }
    }
}

#[cfg(unix)]
fn wait_for_non_empty_file(path: &Path, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    let mu = std::sync::Mutex::new(());
    let cv = std::sync::Condvar::new();
    while std::time::Instant::now() < deadline {
        if let Ok(s) = fs::read_to_string(path)
            && !s.trim().is_empty()
        {
            return true;
        }
        let g = mu.lock().unwrap();
        let _ = cv.wait_timeout(g, Duration::from_millis(3));
    }
    false
}

#[cfg(unix)]
fn write_cached_lease_test_script(path: &Path, body: &str) {
    xcloom_test_support::write_cached_stub_script(path, body);
}

#[cfg(unix)]
fn wait_until_file_absent(path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !path.exists() {
            return true;
        }
        wait_briefly(Duration::from_millis(3));
    }
    !path.exists()
}

#[cfg(unix)]
#[test]
fn sim_lease_sigkill_watchdog_subprocess_helper() {
    let Ok(dir_str) = std::env::var("XCLOOM_SIM_LEASE_TEST_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir_str);
    let udid = std::env::var("XCLOOM_SIM_LEASE_TEST_UDID").expect("udid");
    let phase = match std::env::var("XCLOOM_SIM_LEASE_TEST_PHASE")
        .expect("phase")
        .as_str()
    {
        "booting" => SimLeaseStatePhase::Booting,
        "booted" => SimLeaseStatePhase::Booted,
        other => panic!("unexpected phase {other}"),
    };
    let lease_started_at: u64 = std::env::var("XCLOOM_SIM_LEASE_TEST_STARTED_AT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(current_unix_sec);
    let boot_cmd_pid: Option<u32> = std::env::var("XCLOOM_SIM_LEASE_TEST_BOOT_CMD_PID")
        .ok()
        .and_then(|s| s.parse().ok());
    let token = std::env::var("XCLOOM_SIM_LEASE_TEST_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    let token_probe = std::env::var("XCLOOM_SIM_LEASE_TEST_TOKEN_PROBE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let state_probe = std::env::var("XCLOOM_SIM_LEASE_TEST_STATE_PROBE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let shutdown_bin =
        PathBuf::from(std::env::var("XCLOOM_SIM_LEASE_TEST_SHUTDOWN_BIN").expect("shutdown"));

    let _guard = SimLeaseGuard::for_test_watchdog(
        &udid,
        &dir,
        phase,
        lease_started_at,
        boot_cmd_pid,
        token,
        token_probe,
        state_probe,
        shutdown_bin,
    )
    .expect("arm test SimLeaseGuard");
    fs::write(dir.join("ready.marker"), b"ready").expect("write ready");

    wait_briefly(Duration::from_secs(15));
}

#[cfg(unix)]
#[test]
fn sim_lease_watchdog_handles_preboot_sigkill_and_postboot_token_verification() {
    use std::os::unix::process::ExitStatusExt;

    let exe = std::env::current_exe().expect("current test exe");
    let udid = "DEAD0000-0000-4000-8000-000000000001";
    let lease_started_at = 1_795_120_000u64;

    let run_case = |phase: &str,
                    started_at: u64,
                    boot_cmd_pid: Option<u32>,
                    expected_token: &str,
                    live_token: &str,
                    state_script_body: Option<&str>,
                    custom_shutdown_body: Option<&str>,
                    expect_shutdown: bool|
     -> (TempDir, bool, Option<String>) {
        let td = TempDir::new().expect("tempdir");
        let log_file = td.path().join("shutdown.log");
        let probed_file = td.path().join("probed.marker");
        let token_probe_bin = td.path().join("probe_token.sh");
        let state_probe_bin = td.path().join("probe_state.sh");
        let shutdown_bin = td.path().join("fake_shutdown.sh");
        let state_file = td.path().join(format!("{udid}.json"));

        write_cached_lease_test_script(
            &token_probe_bin,
            &format!(
                "#!/bin/sh\necho PROBED > '{}'\necho '{live_token}'\n",
                probed_file.display()
            ),
        );
        if let Some(body) = state_script_body {
            write_cached_lease_test_script(&state_probe_bin, body);
        }
        if let Some(body) = custom_shutdown_body {
            write_cached_lease_test_script(&shutdown_bin, body);
        } else {
            write_cached_lease_test_script(
                &shutdown_bin,
                &format!(
                    "#!/bin/sh\necho \"SHUTDOWN:$1\" > '{}'\n",
                    log_file.display()
                ),
            );
        }

        let mut cmd = Command::new(&exe);
        cmd.args([
            "--exact",
            "lease_tests::sim_lease_sigkill_watchdog_subprocess_helper",
            "--nocapture",
        ])
        .env("XCLOOM_SIM_LEASE_TEST_DIR", td.path())
        .env("XCLOOM_SIM_LEASE_TEST_UDID", udid)
        .env("XCLOOM_SIM_LEASE_TEST_PHASE", phase)
        .env("XCLOOM_SIM_LEASE_TEST_STARTED_AT", started_at.to_string())
        .env(
            "XCLOOM_SIM_LEASE_TEST_BOOT_CMD_PID",
            boot_cmd_pid.map(|p| p.to_string()).unwrap_or_default(),
        )
        .env("XCLOOM_SIM_LEASE_TEST_TOKEN", expected_token)
        .env("XCLOOM_SIM_LEASE_TEST_TOKEN_PROBE", &token_probe_bin)
        .env(
            "XCLOOM_SIM_LEASE_TEST_STATE_PROBE",
            if state_script_body.is_some() {
                state_probe_bin.to_string_lossy().into_owned()
            } else {
                String::new()
            },
        )
        .env("XCLOOM_SIM_LEASE_TEST_SHUTDOWN_BIN", &shutdown_bin)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = LeaseTestChildGuard::new(cmd.spawn().expect("spawn watchdog helper"));
        let pid = child.id() as libc::pid_t;
        assert!(
            // These waits return as soon as their condition holds; the limits only matter on a
            // heavily loaded machine.
            wait_for_non_empty_file(&td.path().join("ready.marker"), Duration::from_secs(30)),
            "SimLeaseGuard SIGKILL helper did not become ready"
        );

        unsafe {
            assert_eq!(libc::kill(-pid, libc::SIGKILL), 0);
        }
        let st = child
            .wait_bounded(Duration::from_secs(30))
            .expect("SIGKILL helper did not exit within 30s");
        assert_eq!(st.signal(), Some(libc::SIGKILL));

        assert!(
            wait_until_file_absent(&state_file, Duration::from_secs(30)),
            "watchdog must finish cleanup and delete state file for phase={phase}"
        );
        let shutdown_out = fs::read_to_string(&log_file)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if expect_shutdown {
            assert!(
                shutdown_out.is_some(),
                "watchdog must shut down simulator for phase={phase}"
            );
        }
        (td, probed_file.is_file(), shutdown_out)
    };

    // Run all 7 isolated TempDir SIGKILL scenarios in parallel so the entire watchdog test
    // finishes well under 0.5s (no sequential subprocess stalls).
    thread::scope(|s| {
        // 1. Pre-boot SIGKILL with a quiet boot child that ignores SIGTERM briefly, stays
        //    Shutdown while running, then flips to Booted (>= lease_started_at) and exits:
        //    watchdog MUST wait for boot_cmd_pid to finish (never exit early on Shutdown!) and
        //    then shut down the freshly booted simulator!
        let h1 = s.spawn(|| {
            let boot_td = TempDir::new().unwrap();
            let sim_state_file = boot_td.path().join("sim.state");
            fs::write(&sim_state_file, "Shutdown\n").unwrap();
            let boot_script = boot_td.path().join("quiet_boot_cmd.sh");
            write_cached_lease_test_script(
                &boot_script,
                &format!(
                    "#!/bin/sh\ntrap '' TERM\nsleep 0.03\necho Booted > '{}'\n",
                    sim_state_file.display()
                ),
            );
            let mut boot_cmd = Command::new(&boot_script);
            boot_cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let mut boot_child =
                LeaseTestChildGuard::new(boot_cmd.spawn().expect("spawn boot cmd"));
            let boot_pid = boot_child.id();
            let state_script = format!("#!/bin/sh\ncat '{}'\n", sim_state_file.display());
            let (_td, _, preboot_res) = run_case(
                "booting",
                lease_started_at,
                Some(boot_pid),
                "",
                &format!("91208:Fri Nov 20 04:21:30 2026|{}", lease_started_at + 1),
                Some(&state_script),
                None,
                true,
            );
            let _ = boot_child.wait_bounded(Duration::from_secs(2));
            assert_eq!(
                preboot_res.as_deref(),
                Some("SHUTDOWN:DEAD0000-0000-4000-8000-000000000001"),
                "pre-boot SIGKILL must wait for boot_cmd_pid and shut down once Booted"
            );
        });

        // 2. Pre-boot SIGKILL with a quiet boot child in its own pgid sleeping 10s while state
        //    stays Shutdown (also guards M10: watchdog MUST NOT shut down when state is Shutdown!):
        let h2 = s.spawn(|| {
            let boot_td = TempDir::new().unwrap();
            let quiet_script = boot_td.path().join("quiet_sleep.sh");
            write_cached_lease_test_script(&quiet_script, "#!/bin/sh\nexec /bin/sleep 10\n");
            let mut boot_cmd = Command::new(&quiet_script);
            boot_cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            unsafe {
                boot_cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut boot_child =
                LeaseTestChildGuard::new(boot_cmd.spawn().expect("spawn quiet sleep"));
            let boot_pid = boot_child.id();
            let (_td, _, shutdown_res) = run_case(
                "booting",
                lease_started_at,
                Some(boot_pid),
                "",
                &format!("91208:Fri Nov 20 04:21:30 2026|{}", lease_started_at + 1),
                Some("#!/bin/sh\necho Shutdown\n"),
                None,
                false,
            );
            assert!(
                boot_child.wait_bounded(Duration::from_secs(2)).is_some(),
                "watchdog must terminate boot_cmd_pid pgid promptly"
            );
            assert!(
                shutdown_res.is_none(),
                "watchdog must NEVER shut down unconditionally when state is Shutdown: {shutdown_res:?}"
            );
        });

        // 3. Pre-boot SIGKILL where simulator is Booted by a FOREIGN process (launchd_sim started
        //    BEFORE lease_started_at) -> MUST NOT shut down!
        let h3 = s.spawn(|| {
            let (_td, _, foreign_res) = run_case(
                "booting",
                lease_started_at,
                None,
                "",
                &format!("88888:Fri Nov 20 04:00:00 2026|{}", lease_started_at - 60),
                Some("#!/bin/sh\necho Booted\n"),
                None,
                false,
            );
            assert!(
                foreign_res.is_none(),
                "pre-boot watchdog must NOT shut down simulator booted before lease started: {foreign_res:?}"
            );
        });

        // 4. Post-boot SIGKILL with matching boot token -> shuts down!
        let h4 = s.spawn(|| {
            let (_td, probed_match, match_res) = run_case(
                "booted",
                lease_started_at,
                None,
                "91208:Fri Nov 20 00:59:12 2026",
                "91208:Fri Nov 20 00:59:12 2026",
                None,
                None,
                true,
            );
            assert!(probed_match, "post-boot watchdog must probe live token");
            assert_eq!(
                match_res.as_deref(),
                Some("SHUTDOWN:DEAD0000-0000-4000-8000-000000000001")
            );
        });

        // 5. Post-boot SIGKILL with mismatched boot token (rebooted by someone else) -> MUST skip!
        let h5 = s.spawn(|| {
            let (_td, probed_mismatch, mismatch_res) = run_case(
                "booted",
                lease_started_at,
                None,
                "91208:Fri Nov 20 00:59:12 2026",
                "99999:Fri Nov 20 01:05:00 2026",
                None,
                None,
                false,
            );
            assert!(
                probed_mismatch,
                "post-boot watchdog must probe live token on mismatch"
            );
            assert!(
                mismatch_res.is_none(),
                "post-boot watchdog must NOT shut down simulator with mismatched token: {mismatch_res:?}"
            );
        });

        // 6. Post-boot SIGKILL with MISSING boot_token -> MUST refuse unconditional shutdown!
        let h6 = s.spawn(|| {
            let (_td, _, empty_tok_res) = run_case(
                "booted",
                lease_started_at,
                None,
                "",
                "91208:Fri Nov 20 00:59:12 2026",
                None,
                None,
                false,
            );
            assert!(
                empty_tok_res.is_none(),
                "post-boot watchdog must NEVER shut down unconditionally when boot_token is missing: {empty_tok_res:?}"
            );
        });

        // 7. Watchdog MUST hold per-UDID flock THROUGH cleanup (zero lock gap on SIGKILL)!
        let h7 = s.spawn(|| {
            struct GateDropGuard(PathBuf);
            impl Drop for GateDropGuard {
                fn drop(&mut self) {
                    let _ = fs::write(&self.0, b"go");
                }
            }

            let td = TempDir::new().expect("tempdir");
            let started_marker = td.path().join("shutdown_started.marker");
            let release_gate = td.path().join("allow_finish.marker");
            let _gate_guard = GateDropGuard(release_gate.clone());
            let log_file = td.path().join("shutdown.log");
            let token_probe_bin = td.path().join("probe_token.sh");
            let shutdown_bin = td.path().join("gated_shutdown.sh");
            let state_file = td.path().join(format!("{udid}.json"));

            write_cached_lease_test_script(
                &token_probe_bin,
                "#!/bin/sh\necho '91208:Fri Nov 20 00:59:12 2026'\n",
            );
            write_cached_lease_test_script(
                &shutdown_bin,
                &format!(
                    "#!/bin/sh\necho STARTED > '{}'\ni=0\nwhile [ ! -f '{}' ] && [ \"$i\" -lt 500 ]; do /bin/sleep 0.01; i=$((i + 1)); done\necho \"SHUTDOWN:$1\" > '{}'\n",
                    started_marker.display(),
                    release_gate.display(),
                    log_file.display()
                ),
            );

            let mut cmd = Command::new(&exe);
            cmd.args([
                "--exact",
                "lease_tests::sim_lease_sigkill_watchdog_subprocess_helper",
                "--nocapture",
            ])
            .env("XCLOOM_SIM_LEASE_TEST_DIR", td.path())
            .env("XCLOOM_SIM_LEASE_TEST_UDID", udid)
            .env("XCLOOM_SIM_LEASE_TEST_PHASE", "booted")
            .env("XCLOOM_SIM_LEASE_TEST_STARTED_AT", lease_started_at.to_string())
            .env("XCLOOM_SIM_LEASE_TEST_TOKEN", "91208:Fri Nov 20 00:59:12 2026")
            .env("XCLOOM_SIM_LEASE_TEST_TOKEN_PROBE", &token_probe_bin)
            .env("XCLOOM_SIM_LEASE_TEST_SHUTDOWN_BIN", &shutdown_bin)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child =
                LeaseTestChildGuard::new(cmd.spawn().expect("spawn flock watchdog"));
            let pid = child.id() as libc::pid_t;
            assert!(wait_for_non_empty_file(
                &td.path().join("ready.marker"),
                Duration::from_secs(10)
            ));
            unsafe {
                assert_eq!(libc::kill(-pid, libc::SIGKILL), 0);
            }
            let _ = child.wait_bounded(Duration::from_secs(15));

            assert!(
                wait_for_non_empty_file(&started_marker, Duration::from_secs(20)),
                "watchdog must start shutdown after SIGKILL"
            );
            // While cleanup is actively running, per-UDID flock MUST still be held!
            assert!(
                matches!(
                    SimLeaseFileLock::try_acquire_in_dir(td.path(), udid).expect("flock probe"),
                    SimLeaseLockAttempt::Busy
                ),
                "watchdog MUST hold per-UDID flock throughout post-SIGKILL cleanup"
            );
            fs::write(&release_gate, b"go").unwrap();
            assert!(wait_until_file_absent(&state_file, Duration::from_secs(15)));
            // Once watchdog exits after cleanup, flock MUST be released!
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut reacquired = false;
            while Instant::now() < deadline {
                if matches!(
                    SimLeaseFileLock::try_acquire_in_dir(td.path(), udid)
                        .expect("flock after"),
                    SimLeaseLockAttempt::Acquired(_)
                ) {
                    reacquired = true;
                    break;
                }
                wait_briefly(Duration::from_millis(3));
            }
            assert!(
                reacquired,
                "per-UDID flock must release once watchdog exits"
            );
        });

        h1.join().unwrap();
        h2.join().unwrap();
        h3.join().unwrap();
        h4.join().unwrap();
        h5.join().unwrap();
        h6.join().unwrap();
        h7.join().unwrap();
    });
}

#[cfg(unix)]
#[test]
fn sim_lease_boot_phase_ordering_drop_token_verification_and_boot_failure_safety() {
    let udid = "DEAD0000-0000-4000-8000-000000000002";
    let lease_started_at = 1_795_120_000u64;
    let dev = SimulatorDevice {
        udid: udid.to_string(),
        name: "iPhone 17".to_string(),
        runtime: "iOS 26.1".to_string(),
        state: "Shutdown".to_string(),
        is_available: true,
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".to_string(),
        platform_family: SimPlatformFamily::Ios,
    };

    struct InspectingBootRunner {
        state_file: PathBuf,
        observed_phase: Option<SimLeaseStatePhase>,
        observed_lease_id: Option<String>,
        fail_stderr: Option<String>,
    }

    impl CommandRunner for InspectingBootRunner {
        fn run(&mut self, program: &str, args: &[String]) -> Result<CmdOutput> {
            if program == "/fake/sim-boot" {
                if let Some(rec) = read_state(&self.state_file) {
                    self.observed_phase = Some(rec.phase);
                    self.observed_lease_id = Some(rec.lease_id);
                }
                if let Some(ref err) = self.fail_stderr {
                    return Ok(CmdOutput {
                        success: false,
                        code: Some(1),
                        stdout: Vec::new(),
                        stderr: err.as_bytes().to_vec(),
                    });
                }
                return Ok(CmdOutput {
                    success: true,
                    code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                });
            }
            if args.iter().any(|a| a == "print-disabled") {
                return Ok(crate::boot::fake::print_disabled(&[]));
            }
            // `xcrun simctl list devices available -j` / `bootstatus` for custom hook wait
            if args.iter().any(|a| a == "list") {
                let json = format!(
                    r#"{{"devices":{{"com.apple.CoreSimulator.SimRuntime.iOS-26-1":[{{"udid":"{}","name":"iPhone 17","state":"Booted","isAvailable":true,"deviceTypeIdentifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-17"}}]}}}}"#,
                    "DEAD0000-0000-4000-8000-000000000002"
                );
                return Ok(CmdOutput {
                    success: true,
                    code: Some(0),
                    stdout: json.into_bytes(),
                    stderr: Vec::new(),
                });
            }
            Ok(CmdOutput {
                success: true,
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        }

        fn pause(&mut self, _d: Duration) {}
    }

    let boot_opts = BootOptions {
        slim: false,
        deterministic_status_bar: false,
        boot_cmd: Some(vec!["/fake/sim-boot".to_string(), "{udid}".to_string()]),
        legacy_queue_bin: None,
        lock_dir: None,
        devices_root: None,
        reject_already_booted: true,
        ..BootOptions::default()
    };

    // 1. M9 guard + Fix #2 (release & Drop token verification):
    //    Verify `phase: "booting"` is written BEFORE boot command runs, and verify `release()`
    //    and `Drop` shut down ONLY when live boot_token matches!
    {
        let td = TempDir::new().unwrap();
        let state_file = td.path().join(format!("{udid}.json"));
        let tok_file = td.path().join("live_token.txt");
        let shutdown_log = td.path().join("shutdown.log");
        let token_probe = td.path().join("probe_token.sh");
        let shutdown_bin = td.path().join("fake_shutdown.sh");
        fs::write(
            &tok_file,
            format!("91208:Fri Nov 20 04:21:30 2026|{}\n", lease_started_at + 2),
        )
        .unwrap();
        write_cached_lease_test_script(
            &token_probe,
            &format!("#!/bin/sh\ncat '{}'\n", tok_file.display()),
        );
        write_cached_lease_test_script(
            &shutdown_bin,
            &format!("#!/bin/sh\necho \"$1\" >> '{}'\n", shutdown_log.display()),
        );

        let lease_id = LeaseToken::generate();
        let mut runner = InspectingBootRunner {
            state_file: state_file.clone(),
            observed_phase: None,
            observed_lease_id: None,
            fail_stderr: None,
        };
        let guard = SimLeaseGuard::boot_locked_candidate_with_hooks(
            std::process::id(),
            &dev,
            lease_id.clone(),
            lease_started_at,
            state_file.clone(),
            None,
            Some(&mut runner),
            &boot_opts,
            &[],
            None,
            Some(&token_probe),
            Some(&shutdown_bin),
            1,
        )
        .expect("boot_locked_candidate_with_hooks succeeds");

        // M9: phase MUST already be Booting while boot command runs!
        assert_eq!(
            runner.observed_phase,
            Some(SimLeaseStatePhase::Booting),
            "state_file MUST record phase=booting BEFORE boot command runs"
        );
        assert_eq!(runner.observed_lease_id.as_deref(), Some(lease_id.as_str()));

        // After boot succeeds, state_file MUST be updated to phase=booted + boot_token!
        let rec_after = read_state(&state_file).expect("state file present");
        assert_eq!(rec_after.phase, SimLeaseStatePhase::Booted);
        assert_eq!(
            rec_after.boot_token.as_deref(),
            Some("91208:Fri Nov 20 04:21:30 2026")
        );

        // Fix #2 (Drop with MISMATCHED live token): simulate another agent rebooting simulator!
        fs::write(
            &tok_file,
            format!(
                "99999:Fri Nov 20 04:25:00 2026|{}\n",
                lease_started_at + 200
            ),
        )
        .unwrap();
        drop(guard);
        assert!(
            !shutdown_log.exists(),
            "Drop MUST NOT shut down simulator when live boot_token does not match"
        );

        // Fix #2 (release() with MATCHING live token): MUST shut down!
        let lease_id2 = LeaseToken::generate();
        fs::write(
            &tok_file,
            format!("91209:Fri Nov 20 04:22:00 2026|{}\n", lease_started_at + 3),
        )
        .unwrap();
        let mut runner2 = InspectingBootRunner {
            state_file: state_file.clone(),
            observed_phase: None,
            observed_lease_id: None,
            fail_stderr: None,
        };
        let guard2 = SimLeaseGuard::boot_locked_candidate_with_hooks(
            std::process::id(),
            &dev,
            lease_id2,
            lease_started_at,
            state_file.clone(),
            None,
            Some(&mut runner2),
            &boot_opts,
            &[],
            None,
            Some(&token_probe),
            Some(&shutdown_bin),
            1,
        )
        .expect("second boot succeeds");
        guard2.release().expect("release with matching token");
        assert_eq!(
            fs::read_to_string(&shutdown_log).unwrap().trim(),
            udid,
            "release() MUST shut down simulator when live boot_token matches"
        );
    }

    // 2. Fix #3 (Boot failure safety): NEVER shut down unconditionally on "current state:
    //    Booting" or when simulator is still Shutdown or booted by foreign process; DO shut
    //    down if our own boot started launchd_sim (>= lease_started_at)!
    {
        let td = TempDir::new().unwrap();
        let state_file = td.path().join(format!("{udid}.json"));
        let shutdown_log = td.path().join("shutdown.log");
        let state_probe = td.path().join("probe_state.sh");
        let token_probe = td.path().join("probe_token.sh");
        let shutdown_bin = td.path().join("fake_shutdown.sh");
        write_cached_lease_test_script(
            &shutdown_bin,
            &format!("#!/bin/sh\necho \"$1\" >> '{}'\n", shutdown_log.display()),
        );

        // Case 2a: raced "Unable to boot device in current state: Booting" -> MUST NOT shut down!
        write_cached_lease_test_script(&state_probe, "#!/bin/sh\necho Booted\n");
        write_cached_lease_test_script(
            &token_probe,
            &format!(
                "#!/bin/sh\necho '91210:Fri Nov 20 04:21:30 2026|{}'\n",
                lease_started_at + 1
            ),
        );
        let mut race_runner = InspectingBootRunner {
            state_file: state_file.clone(),
            observed_phase: None,
            observed_lease_id: None,
            fail_stderr: Some("Unable to boot device in current state: Booting".to_string()),
        };
        let res = SimLeaseGuard::boot_locked_candidate_with_hooks(
            std::process::id(),
            &dev,
            LeaseToken::generate(),
            lease_started_at,
            state_file.clone(),
            None,
            Some(&mut race_runner),
            &boot_opts,
            &[],
            Some(&state_probe),
            Some(&token_probe),
            Some(&shutdown_bin),
            1,
        );
        assert!(res.is_err());
        assert!(
            !shutdown_log.exists(),
            "MUST NOT shut down simulator when boot failed with 'current state: Booting'"
        );

        // Case 2b: generic boot failure while state is Shutdown -> MUST NOT shut down!
        write_cached_lease_test_script(&state_probe, "#!/bin/sh\necho Shutdown\n");
        let mut fail_shutdown_runner = InspectingBootRunner {
            state_file: state_file.clone(),
            observed_phase: None,
            observed_lease_id: None,
            fail_stderr: Some("sim-boot queue timed out".to_string()),
        };
        let res = SimLeaseGuard::boot_locked_candidate_with_hooks(
            std::process::id(),
            &dev,
            LeaseToken::generate(),
            lease_started_at,
            state_file.clone(),
            None,
            Some(&mut fail_shutdown_runner),
            &boot_opts,
            &[],
            Some(&state_probe),
            Some(&token_probe),
            Some(&shutdown_bin),
            1,
        );
        assert!(res.is_err());
        assert!(
            !shutdown_log.exists(),
            "MUST NOT shut down simulator when boot failed while device stayed Shutdown"
        );

        // Case 2c: generic boot failure while Booted by OUR lease (>= lease_started_at) -> MUST shut down!
        write_cached_lease_test_script(&state_probe, "#!/bin/sh\necho Booted\n");
        let mut post_boot_fail_runner = InspectingBootRunner {
            state_file: state_file.clone(),
            observed_phase: None,
            observed_lease_id: None,
            fail_stderr: Some("bootstatus timed out after boot".to_string()),
        };
        let res = SimLeaseGuard::boot_locked_candidate_with_hooks(
            std::process::id(),
            &dev,
            LeaseToken::generate(),
            lease_started_at,
            state_file.clone(),
            None,
            Some(&mut post_boot_fail_runner),
            &boot_opts,
            &[],
            Some(&state_probe),
            Some(&token_probe),
            Some(&shutdown_bin),
            1,
        );
        assert!(res.is_err());
        assert_eq!(
            fs::read_to_string(&shutdown_log).unwrap().trim(),
            udid,
            "post-boot failure with our own launchd_sim (>= lease_started_at) MUST shut down"
        );
    }

    // 3. Fix #4: `remove_lease_state_if_matching` deletes ONLY matching `lease_id`!
    {
        let td = TempDir::new().unwrap();
        let state_file = td.path().join(format!("{udid}.json"));
        write_state(
            &state_file,
            &StateRec {
                pid: std::process::id(),
                lease_id: "lease-owner-B".to_string(),
                udid: udid.to_string(),
                phase: SimLeaseStatePhase::Booted,
                lease_started_at_unix_sec: lease_started_at,
                boot_cmd_pid: None,
                boot_cmd_start_time: None,
                boot_token: Some("91208:Fri Nov 20 04:21:30 2026".to_string()),
                owner_start_time: None,
                watchdog_pid: None,
                watchdog_start_time: None,
            },
        )
        .unwrap();
        assert!(!remove_guard_record_if_matching(
            &state_file,
            "lease-owner-A"
        ));
        assert!(
            state_file.exists(),
            "mismatched lease_id MUST NOT delete another lease's state file"
        );
        assert!(remove_guard_record_if_matching(
            &state_file,
            "lease-owner-B"
        ));
        assert!(!state_file.exists());
    }
}

#[cfg(unix)]
#[test]
fn sim_lease_guard_boot_slim_then_release_and_drop_restore_disabled_plist_byte_for_byte() {
    let udid = "DEAD0000-0000-4000-8000-000000000077";
    let dev = SimulatorDevice {
        udid: udid.to_string(),
        name: "iPhone 17".to_string(),
        runtime: "iOS.26.4".to_string(),
        state: "Shutdown".to_string(),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".to_string(),
    };
    let lease_started_at = current_unix_sec();
    let td = TempDir::new().unwrap();
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    fs::create_dir_all(devices_root.join(udid)).unwrap();
    fs::create_dir_all(&tmp_root).unwrap();

    let plist_path = crate::boot::sim_disabled_plist_path(&tmp_root, udid).unwrap();
    fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
    let orig_bytes = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- preserve exact pre-lease bytes -->
<plist version="1.0"><dict><key>com.acme.before</key><false/></dict></plist>
"#;
    fs::write(&plist_path, orig_bytes).unwrap();

    let state_file = td.path().join(format!("{udid}.json"));
    let tok_file = td.path().join("live_token.txt");
    let shutdown_log = td.path().join("shutdown.log");
    let token_probe = td.path().join("probe_token.sh");
    let shutdown_bin = td.path().join("fake_shutdown.sh");
    fs::write(
        &tok_file,
        format!("91300:Fri Nov 20 04:21:30 2026|{}\n", lease_started_at + 1),
    )
    .unwrap();
    write_cached_lease_test_script(
        &token_probe,
        &format!("#!/bin/sh\ncat '{}'\n", tok_file.display()),
    );
    write_cached_lease_test_script(
        &shutdown_bin,
        &format!("#!/bin/sh\necho \"$1\" >> '{}'\n", shutdown_log.display()),
    );

    let boot_opts = BootOptions {
        slim: true,
        devices_root: Some(devices_root.clone()),
        launchd_tmp_root: Some(tmp_root.clone()),
        reject_already_booted: true,
        ..BootOptions::default()
    };

    // 1. Boot slim -> plist mutated -> explicit `release()` restores exact original bytes!
    let mut runner1 = crate::boot::fake::FakeRunner::new(|_, _| crate::boot::fake::ok(""));
    let guard1 = SimLeaseGuard::boot_locked_candidate_with_hooks(
        std::process::id(),
        &dev,
        LeaseToken::generate(),
        lease_started_at,
        state_file.clone(),
        None,
        Some(&mut runner1),
        &boot_opts,
        &[],
        None,
        Some(&token_probe),
        Some(&shutdown_bin),
        1,
    )
    .expect("boot slim under SimLeaseGuard");
    assert_ne!(
        fs::read(&plist_path).unwrap(),
        orig_bytes,
        "pre-boot slim must have updated disabled.plist during boot"
    );
    guard1.release().expect("release guard");
    assert_eq!(
        plist_keys(&plist_path),
        plist_keys_of(orig_bytes),
        "SimLeaseGuard::release() MUST restore disabled.plist (every key XCLoom wrote is undone)"
    );

    // 2. Boot slim -> `Drop` also restores exact original bytes!
    let mut runner2 = crate::boot::fake::FakeRunner::new(|_, _| crate::boot::fake::ok(""));
    {
        let _guard2 = SimLeaseGuard::boot_locked_candidate_with_hooks(
            std::process::id(),
            &dev,
            LeaseToken::generate(),
            lease_started_at,
            state_file.clone(),
            None,
            Some(&mut runner2),
            &boot_opts,
            &[],
            None,
            Some(&token_probe),
            Some(&shutdown_bin),
            1,
        )
        .expect("second boot slim under SimLeaseGuard");
        assert_ne!(fs::read(&plist_path).unwrap(), orig_bytes);
    }
    assert_eq!(
        plist_keys(&plist_path),
        plist_keys_of(orig_bytes),
        "SimLeaseGuard::drop() MUST restore disabled.plist (every key XCLoom wrote is undone)"
    );
}

#[cfg(unix)]
#[test]
fn sim_lease_guard_restores_disabled_plist_even_when_already_shutdown_externally() {
    let udid = "DEAD0000-0000-4000-8000-000000000088";
    let dev = SimulatorDevice {
        udid: udid.to_string(),
        name: "iPhone 17".to_string(),
        runtime: "iOS.26.4".to_string(),
        state: "Shutdown".to_string(),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".to_string(),
    };
    let lease_started_at = current_unix_sec();
    let td = TempDir::new().unwrap();
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    fs::create_dir_all(devices_root.join(udid)).unwrap();
    fs::create_dir_all(&tmp_root).unwrap();

    let plist_path = crate::boot::sim_disabled_plist_path(&tmp_root, udid).unwrap();
    fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
    let orig_bytes = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.acme.before.external.shutdown</key><false/></dict></plist>
"#;
    fs::write(&plist_path, orig_bytes).unwrap();

    let state_file = td.path().join(format!("{udid}.json"));
    let tok_file = td.path().join("live_token.txt");
    let shutdown_log = td.path().join("shutdown.log");
    let token_probe = td.path().join("probe_token.sh");
    let shutdown_bin = td.path().join("fake_shutdown.sh");
    write_cached_lease_test_script(
        &token_probe,
        &format!("#!/bin/sh\ncat '{}'\n", tok_file.display()),
    );
    write_cached_lease_test_script(
        &shutdown_bin,
        &format!("#!/bin/sh\necho \"$1\" >> '{}'\n", shutdown_log.display()),
    );

    let boot_opts = BootOptions {
        slim: true,
        devices_root: Some(devices_root.clone()),
        launchd_tmp_root: Some(tmp_root.clone()),
        reject_already_booted: true,
        ..BootOptions::default()
    };

    // 1. Boot slim, then simulate external shutdown (empty live token probe so
    //    `shutdown_only_if_token_matches` returns Ok(false)). `release()` MUST still restore.
    fs::write(
        &tok_file,
        format!("91301:Fri Nov 20 04:22:00 2026|{}\n", lease_started_at + 1),
    )
    .unwrap();
    let mut runner1 = crate::boot::fake::FakeRunner::new(|_, _| crate::boot::fake::ok(""));
    let guard1 = SimLeaseGuard::boot_locked_candidate_with_hooks(
        std::process::id(),
        &dev,
        LeaseToken::generate(),
        lease_started_at,
        state_file.clone(),
        None,
        Some(&mut runner1),
        &boot_opts,
        &[],
        None,
        Some(&token_probe),
        Some(&shutdown_bin),
        1,
    )
    .expect("boot slim under SimLeaseGuard");
    assert_ne!(fs::read(&plist_path).unwrap(), orig_bytes);

    // Another caller shut the simulator down: token probe now outputs nothing.
    fs::write(&tok_file, "").unwrap();
    guard1
        .release()
        .expect("release guard after external shutdown");
    assert!(
        !shutdown_log.exists(),
        "guard must not invoke shutdown when device is already Shutdown"
    );
    assert_eq!(
        plist_keys(&plist_path),
        plist_keys_of(orig_bytes),
        "SimLeaseGuard::release() MUST restore disabled.plist even when device was already Shutdown (every key XCLoom wrote is undone)"
    );

    // 2. Same scenario via `Drop` (no explicit release call).
    fs::write(
        &tok_file,
        format!("91302:Fri Nov 20 04:22:05 2026|{}\n", lease_started_at + 2),
    )
    .unwrap();
    let mut runner2 = crate::boot::fake::FakeRunner::new(|_, _| crate::boot::fake::ok(""));
    {
        let _guard2 = SimLeaseGuard::boot_locked_candidate_with_hooks(
            std::process::id(),
            &dev,
            LeaseToken::generate(),
            lease_started_at,
            state_file,
            None,
            Some(&mut runner2),
            &boot_opts,
            &[],
            None,
            Some(&token_probe),
            Some(&shutdown_bin),
            1,
        )
        .expect("second boot slim under SimLeaseGuard");
        assert_ne!(fs::read(&plist_path).unwrap(), orig_bytes);
        fs::write(&tok_file, "").unwrap();
    }
    assert!(!shutdown_log.exists());
    assert_eq!(
        plist_keys(&plist_path),
        plist_keys_of(orig_bytes),
        "SimLeaseGuard::drop() MUST restore disabled.plist even when device was already Shutdown (every key XCLoom wrote is undone)"
    );
}

#[cfg(unix)]
#[test]
fn sim_lease_watchdog_killed_subprocess_helper() {
    let Ok(dir_str) = std::env::var("XCLOOM_SIM_LEASE_WDKILL_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir_str);
    let udid = std::env::var("XCLOOM_SIM_LEASE_WDKILL_UDID").expect("udid");
    let token = std::env::var("XCLOOM_SIM_LEASE_WDKILL_TOKEN").expect("token");
    let token_probe =
        PathBuf::from(std::env::var("XCLOOM_SIM_LEASE_WDKILL_TOKEN_PROBE").expect("token_probe"));
    let shutdown_bin =
        PathBuf::from(std::env::var("XCLOOM_SIM_LEASE_WDKILL_SHUTDOWN_BIN").expect("shutdown_bin"));
    let drop_gate = dir.join("drop_now.marker");

    let guard = SimLeaseGuard::for_test_watchdog(
        &udid,
        &dir,
        SimLeaseStatePhase::Booted,
        current_unix_sec(),
        None,
        Some(token),
        Some(token_probe),
        None,
        shutdown_bin,
    )
    .expect("arm SimLeaseGuard for watchdog-kill test");
    let wd_pid = guard.watchdog_pid().expect("watchdog_pid");
    fs::write(dir.join("ready.marker"), format!("{wd_pid}\n")).expect("write ready.marker");

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !drop_gate.exists() {
        wait_briefly(Duration::from_millis(3));
    }
    drop(guard);
}

#[cfg(unix)]
#[test]
fn sim_lease_watchdog_killed_keeps_shared_flock_and_drop_runs_local_cleanup() {
    struct GateDropGuard(PathBuf);
    impl Drop for GateDropGuard {
        fn drop(&mut self) {
            let _ = fs::write(&self.0, b"drop");
        }
    }

    let td = TempDir::new().expect("tempdir");
    let udid = "DEAD0000-0000-4000-8000-000000000003";
    let token = "91208:Fri Nov 20 00:59:12 2026";
    let token_probe = td.path().join("probe_token.sh");
    let shutdown_bin = td.path().join("fake_shutdown.sh");
    let shutdown_log = td.path().join("shutdown.log");
    let state_file = td.path().join(format!("{udid}.json"));
    let ready_file = td.path().join("ready.marker");
    let drop_gate = td.path().join("drop_now.marker");
    let _gate_guard = GateDropGuard(drop_gate.clone());

    write_cached_lease_test_script(&token_probe, &format!("#!/bin/sh\necho '{token}'\n"));
    write_cached_lease_test_script(
        &shutdown_bin,
        &format!(
            "#!/bin/sh\necho \"SHUTDOWN:$1\" > '{}'\n",
            shutdown_log.display()
        ),
    );

    let exe = std::env::current_exe().expect("current test exe");
    let mut cmd = Command::new(&exe);
    cmd.args([
        "--exact",
        "lease_tests::sim_lease_watchdog_killed_subprocess_helper",
        "--nocapture",
    ])
    .env("XCLOOM_SIM_LEASE_WDKILL_DIR", td.path())
    .env("XCLOOM_SIM_LEASE_WDKILL_UDID", udid)
    .env("XCLOOM_SIM_LEASE_WDKILL_TOKEN", token)
    .env("XCLOOM_SIM_LEASE_WDKILL_TOKEN_PROBE", &token_probe)
    .env("XCLOOM_SIM_LEASE_WDKILL_SHUTDOWN_BIN", &shutdown_bin)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("spawn watchdog-kill subprocess");
    let stderr_pipe = child.stderr.take().expect("stderr piped");
    let mut child_guard = LeaseTestChildGuard::new(child);

    assert!(
        wait_for_non_empty_file(&ready_file, Duration::from_secs(10)),
        "watchdog-kill subprocess did not become ready"
    );
    let wd_pid: u32 = fs::read_to_string(&ready_file)
        .expect("read ready")
        .trim()
        .parse()
        .expect("parse wd_pid");
    assert!(wd_pid > 1);

    // Before killing watchdog, flock must be Busy.
    assert!(matches!(
        SimLeaseFileLock::try_acquire_in_dir(td.path(), udid).expect("flock before kill"),
        SimLeaseLockAttempt::Busy
    ));

    // Kill ONLY the watchdog with SIGKILL while parent SimLeaseGuard stays alive!
    unsafe {
        assert_eq!(libc::kill(wd_pid as libc::pid_t, libc::SIGKILL), 0);
    }
    // Hang guard for the kernel to reap the SIGKILLed watchdog, not a speed bound.
    let wd_deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < wd_deadline && is_pid_running(wd_pid) {
        wait_briefly(Duration::from_millis(3));
    }
    assert!(
        !is_pid_running(wd_pid),
        "watchdog should be dead after SIGKILL"
    );

    // Shared open-file-description flock MUST remain held by the still-alive parent!
    // Probe across multiple ticks so XNU finishes async fd-table teardown of the killed watchdog
    // (proving the lock stays held by the parent, not a transient teardown race).
    for _ in 0..3 {
        assert!(
            matches!(
                SimLeaseFileLock::try_acquire_in_dir(td.path(), udid).expect("flock after wd kill"),
                SimLeaseLockAttempt::Busy
            ),
            "killing watchdog MUST NOT release per-UDID flock while SimLeaseGuard parent is alive"
        );
        wait_briefly(Duration::from_millis(5));
    }
    assert!(
        !shutdown_log.exists(),
        "shutdown must not have run before parent drops SimLeaseGuard"
    );

    // Now let parent drop SimLeaseGuard cleanly -> must emit stderr diagnostic, run local
    // token-checked shutdown, delete state file, and release shared flock!
    fs::write(&drop_gate, b"drop").expect("write drop gate");
    let status = child_guard
        .wait_bounded(Duration::from_secs(20))
        .expect("subprocess did not exit after drop gate");
    assert!(status.success(), "subprocess failed: {status}");

    let mut stderr_text = String::new();
    std::io::Read::read_to_string(&mut std::io::BufReader::new(stderr_pipe), &mut stderr_text)
        .expect("read stderr");
    assert!(
        stderr_text.contains("watchdog") && stderr_text.contains("exited unexpectedly"),
        "expected unexpected watchdog exit diagnostic on stderr, got: {stderr_text:?}"
    );
    assert_eq!(
        fs::read_to_string(&shutdown_log)
            .expect("local shutdown log")
            .trim(),
        format!("SHUTDOWN:{udid}"),
        "Drop must run local token-checked shutdown when watchdog died"
    );
    assert!(
        !state_file.exists(),
        "Drop must remove state_file after local cleanup"
    );
    assert!(
        matches!(
            SimLeaseFileLock::try_acquire_in_dir(td.path(), udid).expect("flock after drop"),
            SimLeaseLockAttempt::Acquired(_)
        ),
        "shared flock must be released once parent Drop finishes local cleanup"
    );
}

#[cfg(unix)]
#[test]
fn sim_lease_helper_enforces_protocol_version_and_strict_env_override() {
    let missing_cleanup = vec![
        "cleanup".to_string(),
        "--owner-pid".to_string(),
        "1".to_string(),
        "--udid".to_string(),
        "DEAD0000-0000-4000-8000-000000000001".to_string(),
        "--lease-id".to_string(),
        "lease-1".to_string(),
        "--state-file".to_string(),
        "/tmp/nonexistent.state.json".to_string(),
    ];
    assert_eq!(
        run_sim_lease_helper_argv(&missing_cleanup),
        2,
        "cleanup without --protocol must fail with exit 2"
    );

    let mut wrong_cleanup = missing_cleanup;
    wrong_cleanup.extend(["--protocol".to_string(), "99".to_string()]);
    assert_eq!(
        run_sim_lease_helper_argv(&wrong_cleanup),
        2,
        "cleanup with --protocol 99 must fail with exit 2"
    );

    assert_eq!(
        run_sim_lease_helper_argv(&["acquire".to_string()]),
        2,
        "acquire without --protocol must fail with exit 2"
    );
    assert_eq!(
        run_sim_lease_helper_argv(&[
            "acquire".to_string(),
            "--protocol".to_string(),
            "99".to_string(),
        ]),
        2,
        "acquire with --protocol 99 must fail with exit 2"
    );

    assert_eq!(
        run_sim_lease_helper_argv(&[
            "release".to_string(),
            "--udid".to_string(),
            "DEAD0000-0000-4000-8000-000000000001".to_string(),
            "--lease-id".to_string(),
            "lease-1".to_string(),
            "--state-file".to_string(),
            "/tmp/nonexistent.state.json".to_string(),
        ]),
        2,
        "release without --protocol must fail with exit 2"
    );
    assert_eq!(
        run_sim_lease_helper_argv(&[
            "release".to_string(),
            "--protocol".to_string(),
            "2".to_string(),
            "--udid".to_string(),
            "DEAD0000-0000-4000-8000-000000000001".to_string(),
            "--lease-id".to_string(),
            "lease-1".to_string(),
            "--state-file".to_string(),
            "/tmp/nonexistent.state.json".to_string(),
        ]),
        2,
        "release with --protocol 2 must fail with exit 2"
    );

    let err =
        resolve_sim_lease_helper_invocation_with(Some("/nonexistent/xcloom-sim-lease-helper"))
            .expect_err("explicit nonexistent XCLOOM_SIM_LEASE_HELPER_BIN must fail closed");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("XCLOOM_SIM_LEASE_HELPER_BIN") && msg.contains("refusing to fall back"),
        "unexpected strict env error: {msg}"
    );
    assert!(
        resolve_sim_lease_helper_invocation_with(Some("")).is_err(),
        "empty XCLOOM_SIM_LEASE_HELPER_BIN must fail closed"
    );
}

#[cfg(unix)]
#[test]
fn xcloom_sim_watchdog_test_entrypoint() {
    if std::env::var_os("XCLOOM_PROCESS_WATCHDOG_SPEC_JSON").is_none() {
        return;
    }
    let code = xcloom_core::process_guard::run_process_watchdog_from_env();
    std::process::exit(code);
}

#[cfg(unix)]
#[test]
fn sim_lease_helper_test_entrypoint() {
    let Ok(raw) = std::env::var("XCLOOM_SIM_LEASE_TEST_CLEANUP_ARGS_JSON") else {
        return;
    };
    let args: SimLeaseCleanupArgs =
        serde_json::from_str(&raw).expect("valid SimLeaseCleanupArgs JSON");
    let code = match run_sim_lease_cleanup(&args) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("sim_lease_helper_test_entrypoint failed: {err:#}");
            1
        }
    };
    std::process::exit(code);
}

#[cfg(unix)]
#[test]
fn sim_lease_watchdog_exec_timeout_exceeds_boot_wait_cap_by_at_least_30s() {
    for boot_wait_secs in [45u64, default_boot_wait_timeout_secs(), 240u64] {
        let args = SimLeaseCleanupArgs {
            owner_pid: std::process::id(),
            udid: "DEAD0000-0000-4000-8000-000000000004".to_string(),
            lease_id: "lease-timeout-check".to_string(),
            state_file: PathBuf::from("/tmp/unused.state.json"),
            token_probe_bin: None,
            state_probe_bin: None,
            shutdown_override_bin: None,
            poll_ms: 200,
            boot_wait_timeout_secs: boot_wait_secs,
        };
        let spec = build_sim_lease_watchdog_spec(&args).expect("build watchdog spec");
        assert_eq!(spec.on_death.len(), 1);
        match &spec.on_death[0] {
            WatchdogAction::Exec { timeout_ms, .. } => {
                let configured = timeout_ms.expect(
                    "SimLease watchdog Exec MUST set explicit timeout_ms (never 60s default)",
                );
                let min_required = (boot_wait_secs + 30) * 1000;
                assert!(
                    configured >= min_required,
                    "SimLease Exec timeout_ms ({configured}) must be >= boot_wait_timeout_secs+30s ({min_required})"
                );
            }
            other => panic!("expected WatchdogAction::Exec, got {other:?}"),
        }
    }
}

#[cfg(unix)]
#[test]
fn sim_lease_reclaim_stale_subprocess_helper() {
    let Ok(dir_str) = std::env::var("XCLOOM_SIM_LEASE_RECLAIM_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir_str);
    let state_probe = std::env::var("XCLOOM_SIM_LEASE_RECLAIM_STATE_PROBE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let token_probe =
        PathBuf::from(std::env::var("XCLOOM_SIM_LEASE_RECLAIM_TOKEN_PROBE").expect("token_probe"));
    let shutdown_bin = PathBuf::from(
        std::env::var("XCLOOM_SIM_LEASE_RECLAIM_SHUTDOWN_BIN").expect("shutdown_bin"),
    );
    let count = reclaim_stale_leases_in_dir(
        &dir,
        state_probe.as_deref(),
        Some(&token_probe),
        Some(&shutdown_bin),
    );
    fs::write(dir.join("reclaimed.count"), format!("{count}\n")).expect("write count");
}

#[cfg(unix)]
#[test]
fn sim_lease_reclaims_stale_lease_when_owner_and_watchdog_both_dead() {
    let td = TempDir::new().expect("tempdir");
    let dir = td.path();
    let dead_owner = dead_pid();
    let dead_wd = dead_pid();

    // Spawn two bounded live helper processes (reaped by LeaseTestChildGuard on drop) to act
    // as a live watchdog and a live boot_cmd_pid.
    let live_wd_child = LeaseTestChildGuard::new(
        Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn live watchdog stand-in"),
    );
    let live_wd_pid = live_wd_child.id();

    let live_boot_child = LeaseTestChildGuard::new(
        Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn live boot_cmd stand-in"),
    );
    let live_boot_pid = live_boot_child.id();

    let udid_match = "DEAD0000-0000-4000-8000-000000000011";
    let udid_mismatch = "DEAD0000-0000-4000-8000-000000000012";
    let udid_live_owner = "DEAD0000-0000-4000-8000-000000000013";
    let udid_live_wd = "DEAD0000-0000-4000-8000-000000000014";
    let udid_booting_foreign = "DEAD0000-0000-4000-8000-000000000015";
    let udid_booting_shutdown = "DEAD0000-0000-4000-8000-000000000016";
    let udid_booting_cmd_alive = "DEAD0000-0000-4000-8000-000000000017";
    let udid_filename_wrong = "DEAD0000-0000-4000-8000-000000000018";
    let udid_filename_target = "DEAD0000-0000-4000-8000-000000000019";
    let udid_symlink = "DEAD0000-0000-4000-8000-00000000001A";
    let udid_no_token = "DEAD0000-0000-4000-8000-00000000001C";
    let udid_booted_shutdown = "DEAD0000-0000-4000-8000-00000000001D";
    let udid_token_unavail = "DEAD0000-0000-4000-8000-00000000001E";
    let udid_flock_busy = "DEAD0000-0000-4000-8000-00000000001F";
    let udid_boot_cmd_reused = "DEAD0000-0000-4000-8000-000000000020";

    let shutdown_log = dir.join("shutdown.log");
    let state_probe = dir.join("probe_state.sh");
    let token_probe = dir.join("probe_token.sh");
    let shutdown_bin = dir.join("fake_shutdown.sh");
    write_cached_lease_test_script(
        &state_probe,
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n  '{udid_booting_shutdown}'|'{udid_booted_shutdown}'|'{udid_boot_cmd_reused}') echo 'Shutdown' ;;\n  *) echo 'Booted' ;;\nesac\n"
        ),
    );
    write_cached_lease_test_script(
        &token_probe,
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n  '{udid_match}') echo '11111:Fri Nov 20 07:00:00 2026' ;;\n  '{udid_live_wd}') echo '44444:Fri Nov 20 07:02:00 2026' ;;\n  '{udid_filename_target}') echo '88888:Fri Nov 20 07:03:00 2026' ;;\n  '{udid_booted_shutdown}'|'{udid_token_unavail}') exit 0 ;;\n  *) echo '99999:Fri Nov 20 07:05:00 2026|9999999999' ;;\nesac\n"
        ),
    );
    write_cached_lease_test_script(
        &shutdown_bin,
        &format!("#!/bin/sh\necho \"$1\" >> '{}'\n", shutdown_log.display()),
    );

    // 1. Booted + dead owner + dead watchdog + exact matching token -> MUST shut down, delete, log `reclaimed_stale_lease`.
    let state_match = dir.join(format!("{udid_match}.json"));
    write_state(
        &state_match,
        &StateRec {
            pid: dead_owner,
            lease_id: "stale-match-1".to_string(),
            udid: udid_match.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: current_unix_sec().saturating_sub(60),
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some("11111:Fri Nov 20 07:00:00 2026".to_string()),
            owner_start_time: Some((1_700_000_000, 1)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 2)),
        },
    )
    .unwrap();

    // 2. Booted + dead owner + dead watchdog + MISMATCHED token -> 0 shutdown, delete file, log `token_mismatch` (NOT `reclaimed_stale_lease`!).
    let state_mismatch = dir.join(format!("{udid_mismatch}.json"));
    write_state(
        &state_mismatch,
        &StateRec {
            pid: dead_owner,
            lease_id: "stale-mismatch-2".to_string(),
            udid: udid_mismatch.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: current_unix_sec().saturating_sub(60),
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some("22222:Fri Nov 20 06:50:00 2026".to_string()),
            owner_start_time: Some((1_700_000_000, 3)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 4)),
        },
    )
    .unwrap();

    // 3. Live owner -> MUST skip (`owner_alive`), keep state file, 0 shutdown.
    let state_live_owner = dir.join(format!("{udid_live_owner}.json"));
    write_state(
        &state_live_owner,
        &StateRec {
            pid: std::process::id(),
            lease_id: "live-owner-3".to_string(),
            udid: udid_live_owner.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: current_unix_sec(),
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some("99999:Fri Nov 20 07:05:00 2026".to_string()),
            owner_start_time: process_start_time(std::process::id()),
            watchdog_pid: None,
            watchdog_start_time: None,
        },
    )
    .unwrap();

    // 4. Dead owner + LIVE watchdog + matching token -> MUST skip (`watchdog_alive`), keep state file, 0 shutdown!
    let state_live_wd = dir.join(format!("{udid_live_wd}.json"));
    write_state(
        &state_live_wd,
        &StateRec {
            pid: dead_owner,
            lease_id: "live-wd-4".to_string(),
            udid: udid_live_wd.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: current_unix_sec().saturating_sub(60),
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some("44444:Fri Nov 20 07:02:00 2026".to_string()),
            owner_start_time: Some((1_700_000_000, 5)),
            watchdog_pid: Some(live_wd_pid),
            watchdog_start_time: process_start_time(live_wd_pid),
        },
    )
    .unwrap();

    // 5. Booting + dead owner/watchdog + foreign Booted device -> MUST NEVER shut down, keep state file, log `stale_booting_lease`!
    let state_booting_foreign = dir.join(format!("{udid_booting_foreign}.json"));
    write_state(
        &state_booting_foreign,
        &StateRec {
            pid: dead_owner,
            lease_id: "booting-foreign-5".to_string(),
            udid: udid_booting_foreign.to_string(),
            phase: SimLeaseStatePhase::Booting,
            lease_started_at_unix_sec: 1,
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: None,
            owner_start_time: Some((1_700_000_000, 6)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 7)),
        },
    )
    .unwrap();

    // 6. Booting + dead owner/watchdog + already Shutdown device -> 0 shutdown, remove state file, log `cleaned_shutdown_booting_lease`.
    let state_booting_shutdown = dir.join(format!("{udid_booting_shutdown}.json"));
    write_state(
        &state_booting_shutdown,
        &StateRec {
            pid: dead_owner,
            lease_id: "booting-shutdown-6".to_string(),
            udid: udid_booting_shutdown.to_string(),
            phase: SimLeaseStatePhase::Booting,
            lease_started_at_unix_sec: 1,
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: None,
            owner_start_time: Some((1_700_000_000, 8)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 9)),
        },
    )
    .unwrap();

    // 7. Booting + dead owner/watchdog + LIVE boot_cmd_pid -> MUST keep state file untouched and log `boot_cmd_alive`!
    let state_booting_cmd_alive = dir.join(format!("{udid_booting_cmd_alive}.json"));
    write_state(
        &state_booting_cmd_alive,
        &StateRec {
            pid: dead_owner,
            lease_id: "booting-cmd-alive-7".to_string(),
            udid: udid_booting_cmd_alive.to_string(),
            phase: SimLeaseStatePhase::Booting,
            lease_started_at_unix_sec: 1,
            boot_cmd_pid: Some(live_boot_pid),
            boot_cmd_start_time: process_start_time(live_boot_pid),
            boot_token: None,
            owner_start_time: Some((1_700_000_000, 10)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 11)),
        },
    )
    .unwrap();

    // 8. Filename UDID != record.udid (even with matching live token!) -> MUST skip (`skipped_invalid_lease_record`), keep file, 0 shutdown!
    let state_filename_wrong = dir.join(format!("{udid_filename_wrong}.json"));
    write_state(
        &state_filename_wrong,
        &StateRec {
            pid: dead_owner,
            lease_id: "filename-mismatch-8".to_string(),
            udid: udid_filename_target.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: current_unix_sec().saturating_sub(60),
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some("88888:Fri Nov 20 07:03:00 2026".to_string()),
            owner_start_time: Some((1_700_000_000, 12)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 13)),
        },
    )
    .unwrap();

    // 9. Symlink state file pointing outside lock_dir -> MUST skip (`symlink`), keep symlink & target, 0 shutdown!
    let outside_td = TempDir::new().expect("outside tempdir");
    let outside_target = outside_td.path().join("outside.state.json");
    write_state(
        &outside_target,
        &StateRec {
            pid: dead_owner,
            lease_id: "symlink-9".to_string(),
            udid: udid_symlink.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: 1,
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some("99999:Fri Nov 20 07:05:00 2026|9999999999".to_string()),
            owner_start_time: Some((1_700_000_000, 14)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 15)),
        },
    )
    .unwrap();
    let state_symlink = dir.join(format!("{udid_symlink}.json"));
    std::os::unix::fs::symlink(&outside_target, &state_symlink).unwrap();

    // 10. Booted with NO boot_token -> 0 shutdown, delete stale file, log `reason=no_token`.
    let state_no_token = dir.join(format!("{udid_no_token}.json"));
    write_state(
        &state_no_token,
        &StateRec {
            pid: dead_owner,
            lease_id: "booted-no-token-10".to_string(),
            udid: udid_no_token.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: 1,
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: None,
            owner_start_time: Some((1_700_000_000, 16)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 17)),
        },
    )
    .unwrap();

    // 11. Booted with token, token probe empty + state=Shutdown -> 0 shutdown, delete file, log `reason=already_shutdown`.
    let state_booted_shutdown = dir.join(format!("{udid_booted_shutdown}.json"));
    write_state(
        &state_booted_shutdown,
        &StateRec {
            pid: dead_owner,
            lease_id: "booted-shutdown-11".to_string(),
            udid: udid_booted_shutdown.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: 1,
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some("77777:Fri Nov 20 07:04:00 2026".to_string()),
            owner_start_time: Some((1_700_000_000, 18)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 19)),
        },
    )
    .unwrap();

    // 12. Booted with token, token probe returns empty (`None`) while device is Booted -> 0 shutdown, KEEP state file, log `reason=token_unavailable`!
    let state_token_unavail = dir.join(format!("{udid_token_unavail}.json"));
    write_state(
        &state_token_unavail,
        &StateRec {
            pid: dead_owner,
            lease_id: "booted-token-unavail-12".to_string(),
            udid: udid_token_unavail.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: 1,
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some("77778:Fri Nov 20 07:04:10 2026".to_string()),
            owner_start_time: Some((1_700_000_000, 20)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 21)),
        },
    )
    .unwrap();

    // 13. Stale record whose per-UDID flock is currently held -> 0 shutdown, KEEP state file, log `reason=flock_busy`.
    let _held_busy_lock = match SimLeaseFileLock::try_acquire_in_dir(dir, udid_flock_busy)
        .expect("acquire busy flock")
    {
        SimLeaseLockAttempt::Acquired(l) => l,
        SimLeaseLockAttempt::Busy => panic!("busy lock fixture should acquire"),
    };
    let state_flock_busy = dir.join(format!("{udid_flock_busy}.json"));
    write_state(
        &state_flock_busy,
        &StateRec {
            pid: dead_owner,
            lease_id: "flock-busy-13".to_string(),
            udid: udid_flock_busy.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: 1,
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some("99999:Fri Nov 20 07:05:00 2026|9999999999".to_string()),
            owner_start_time: Some((1_700_000_000, 22)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 23)),
        },
    )
    .unwrap();

    // 14. Booting record whose `boot_cmd_pid` matches a live PID BUT `boot_cmd_start_time` mismatches (PID reuse) + device is Shutdown -> cleaned as `cleaned_shutdown_booting_lease`, NOT `boot_cmd_alive`.
    let state_boot_cmd_reused = dir.join(format!("{udid_boot_cmd_reused}.json"));
    write_state(
        &state_boot_cmd_reused,
        &StateRec {
            pid: dead_owner,
            lease_id: "boot-cmd-reused-14".to_string(),
            udid: udid_boot_cmd_reused.to_string(),
            phase: SimLeaseStatePhase::Booting,
            lease_started_at_unix_sec: 1,
            boot_cmd_pid: Some(live_boot_pid),
            boot_cmd_start_time: Some((1, 1)),
            boot_token: None,
            owner_start_time: Some((1_700_000_000, 24)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 25)),
        },
    )
    .unwrap();

    let exe = std::env::current_exe().expect("current exe");
    let out = Command::new(&exe)
        .args([
            "--exact",
            "lease_tests::sim_lease_reclaim_stale_subprocess_helper",
            "--nocapture",
        ])
        .env("XCLOOM_SIM_LEASE_RECLAIM_DIR", dir)
        .env("XCLOOM_SIM_LEASE_RECLAIM_STATE_PROBE", &state_probe)
        .env("XCLOOM_SIM_LEASE_RECLAIM_TOKEN_PROBE", &token_probe)
        .env("XCLOOM_SIM_LEASE_RECLAIM_SHUTDOWN_BIN", &shutdown_bin)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run stale reclaim subprocess");
    assert!(
        out.status.success(),
        "reclaim subprocess failed: {:?}",
        out.status
    );
    let stderr = String::from_utf8_lossy(&out.stderr);

    // ONLY `udid_match` was actually shut down & counted as reclaimed!
    assert_eq!(
        fs::read_to_string(dir.join("reclaimed.count"))
            .unwrap()
            .trim(),
        "1",
        "ONLY real token-matched shutdown may increment reclaimed count (stderr={stderr:?})"
    );
    assert_eq!(
        fs::read_to_string(&shutdown_log).unwrap().trim(),
        udid_match,
        "ONLY matching-token Booted stale lease may be shut down"
    );

    // Honest diagnostic reason tokens on stderr:
    assert!(
        stderr
            .lines()
            .any(|l| l.contains("reclaimed_stale_lease") && l.contains(udid_match)),
        "expected reclaimed_stale_lease for {udid_match}: {stderr:?}"
    );
    assert!(
        !stderr
            .lines()
            .any(|l| l.contains("reclaimed_stale_lease") && l.contains(udid_mismatch)),
        "mismatched token MUST NOT log reclaimed_stale_lease: {stderr:?}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(udid_mismatch) && l.contains("token_mismatch")),
        "expected token_mismatch for {udid_mismatch}: {stderr:?}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(udid_live_owner) && l.contains("owner_alive")),
        "expected owner_alive for {udid_live_owner}: {stderr:?}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(udid_live_wd) && l.contains("watchdog_alive")),
        "expected watchdog_alive for {udid_live_wd}: {stderr:?}"
    );
    assert!(
        stderr.lines().any(|l| l.contains("stale_booting_lease")
            && l.contains(udid_booting_foreign)
            && l.contains("xcrun simctl shutdown")),
        "expected stale_booting_lease + recovery hint for {udid_booting_foreign}: {stderr:?}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains("cleaned_shutdown_booting_lease")
                && l.contains(udid_booting_shutdown)),
        "expected cleaned_shutdown_booting_lease for {udid_booting_shutdown}: {stderr:?}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(udid_booting_cmd_alive) && l.contains("boot_cmd_alive")),
        "expected boot_cmd_alive for {udid_booting_cmd_alive}: {stderr:?}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains("skipped_invalid_lease_record") && l.contains(udid_filename_wrong)),
        "expected skipped_invalid_lease_record for {udid_filename_wrong}: {stderr:?}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains("skipped_invalid_lease_record") && l.contains("reason=symlink")),
        "expected reason=symlink for symlink state file: {stderr:?}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(udid_no_token) && l.contains("reason=no_token")),
        "expected reason=no_token for {udid_no_token}: {stderr:?}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(udid_booted_shutdown) && l.contains("reason=already_shutdown")),
        "expected reason=already_shutdown for {udid_booted_shutdown}: {stderr:?}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(udid_token_unavail) && l.contains("reason=token_unavailable")),
        "expected reason=token_unavailable for {udid_token_unavail}: {stderr:?}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(udid_flock_busy) && l.contains("reason=flock_busy")),
        "expected reason=flock_busy for {udid_flock_busy}: {stderr:?}"
    );
    assert!(
        stderr.lines().any(|l| l.contains("cleaned_shutdown_booting_lease") && l.contains(udid_boot_cmd_reused)),
        "reused boot_cmd_pid (mismatched boot_cmd_start_time) must not block Shutdown cleanup: {stderr:?}"
    );

    // File preservation / deletion invariants:
    assert!(
        !state_match.exists(),
        "reclaimed Booted state file must be deleted"
    );
    assert!(
        !state_mismatch.exists(),
        "mismatched Booted state file must be deleted"
    );
    assert!(
        !state_booting_shutdown.exists(),
        "already-Shutdown Booting state file must be deleted"
    );
    assert!(
        !state_no_token.exists(),
        "no-token Booted state file must be deleted"
    );
    assert!(
        !state_booted_shutdown.exists(),
        "already-Shutdown Booted state file must be deleted"
    );
    assert!(
        !state_boot_cmd_reused.exists(),
        "reused boot_cmd_pid Shutdown state file must be deleted"
    );
    assert!(
        state_token_unavail.exists(),
        "token_unavailable Booted state file MUST be preserved for retry"
    );
    assert!(state_flock_busy.exists(), "flock_busy state file must stay");
    assert!(state_live_owner.exists(), "live-owner state file must stay");
    assert!(state_live_wd.exists(), "live-watchdog state file must stay");
    assert!(
        state_booting_foreign.exists(),
        "foreign Booted Booting-phase state file must stay"
    );
    assert!(
        state_booting_cmd_alive.exists(),
        "live boot_cmd_pid state file must stay"
    );
    assert!(
        state_filename_wrong.exists(),
        "filename-mismatched state file must stay"
    );
    assert!(
        fs::symlink_metadata(&state_symlink).is_ok(),
        "symlink state file must stay untouched"
    );
    assert!(
        outside_target.exists(),
        "symlink target outside lock_dir must stay untouched"
    );

    // 15. Symlink lock_dir -> `try_acquire_in_dir` returns Err -> MUST log `reason=lock_error`
    //     (NOT `flock_busy`), 0 shutdowns, and keep state file intact!
    let sym_wrap = TempDir::new().expect("symlink wrapper tempdir");
    let real_ld = sym_wrap.path().join("real-ld");
    fs::create_dir_all(&real_ld).unwrap();
    let sym_ld = sym_wrap.path().join("sym-ld");
    std::os::unix::fs::symlink(&real_ld, &sym_ld).unwrap();
    let udid_sym_ld = "DEAD0000-0000-4000-8000-000000000021";
    let state_sym_ld = real_ld.join(format!("{udid_sym_ld}.json"));
    write_state(
        &state_sym_ld,
        &StateRec {
            pid: dead_owner,
            lease_id: "sym-lock-dir-15".to_string(),
            udid: udid_sym_ld.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: 1,
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some("11111:Fri Nov 20 07:00:00 2026".to_string()),
            owner_start_time: Some((1_700_000_000, 26)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 27)),
        },
    )
    .unwrap();
    let out_sym = Command::new(&exe)
        .args([
            "--exact",
            "lease_tests::sim_lease_reclaim_stale_subprocess_helper",
            "--nocapture",
        ])
        .env("XCLOOM_SIM_LEASE_RECLAIM_DIR", &sym_ld)
        .env("XCLOOM_SIM_LEASE_RECLAIM_STATE_PROBE", &state_probe)
        .env("XCLOOM_SIM_LEASE_RECLAIM_TOKEN_PROBE", &token_probe)
        .env("XCLOOM_SIM_LEASE_RECLAIM_SHUTDOWN_BIN", &shutdown_bin)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run symlink lock_dir reclaim subprocess");
    assert!(out_sym.status.success());
    let stderr_sym = String::from_utf8_lossy(&out_sym.stderr);
    assert!(
        stderr_sym
            .lines()
            .any(|l| l.contains(udid_sym_ld) && l.contains("reason=lock_error")),
        "symlink lock_dir must log reason=lock_error (not flock_busy): {stderr_sym:?}"
    );
    assert!(
        state_sym_ld.exists(),
        "symlink lock_dir record must stay untouched"
    );
    assert_eq!(
        fs::read_to_string(&shutdown_log).unwrap().trim(),
        udid_match,
        "symlink lock_dir must never trigger shutdown"
    );
}

#[cfg(unix)]
#[test]
fn release_external_sim_lease_verifies_watchdog_start_time_before_sigterm() {
    let td = TempDir::new().expect("tempdir");
    let udid = "DEAD0000-0000-4000-8000-00000000001B";
    let state_file = td.path().join(format!("{udid}.json"));
    let token_probe = td.path().join("probe_token.sh");
    let shutdown_bin = td.path().join("fake_shutdown.sh");
    write_cached_lease_test_script(&token_probe, "#!/bin/sh\necho '0:none'\n");
    write_cached_lease_test_script(&shutdown_bin, "#!/bin/sh\nexit 0\n");

    // Spawn an unrelated live process simulating OS PID reuse after the old watchdog died.
    let bystander = LeaseTestChildGuard::new(
        Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn bystander sleep"),
    );
    let bystander_pid = bystander.id();
    assert!(is_pid_running(bystander_pid));

    // Record `bystander_pid` as `watchdog_pid` with a MISMATCHED `watchdog_start_time`.
    write_state(
        &state_file,
        &StateRec {
            pid: dead_pid(),
            lease_id: "release-start-check-1".to_string(),
            udid: udid.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: current_unix_sec().saturating_sub(60),
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some("11111:old".to_string()),
            owner_start_time: Some((1_700_000_000, 1)),
            watchdog_pid: Some(bystander_pid),
            watchdog_start_time: Some((1, 1)),
        },
    )
    .unwrap();

    release_external_sim_lease_with(
        udid,
        "release-start-check-1",
        &state_file,
        Some("11111:old"),
        bystander_pid,
        Some(&token_probe),
        Some(&shutdown_bin),
    )
    .expect("release_external_sim_lease_with succeeds");

    // Give any accidental SIGTERM time to take effect, then assert bystander is STILL alive!
    wait_briefly(Duration::from_millis(20));
    assert!(
        is_pid_running(bystander_pid),
        "release_external_sim_lease MUST NOT send SIGTERM when watchdog_start_time mismatches (reused PID {bystander_pid})"
    );
    assert!(
        !state_file.exists(),
        "matching state_file must still be removed"
    );
}

#[cfg(unix)]
#[test]
fn sim_lease_hold_mode_subprocess_helper() {
    let Ok(dir_str) = std::env::var("XCLOOM_SIM_LEASE_HOLD_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir_str);
    let udid = std::env::var("XCLOOM_SIM_LEASE_HOLD_UDID").expect("udid");
    let token = std::env::var("XCLOOM_SIM_LEASE_HOLD_TOKEN").expect("token");
    let token_probe =
        PathBuf::from(std::env::var("XCLOOM_SIM_LEASE_HOLD_TOKEN_PROBE").expect("token_probe"));
    let shutdown_bin =
        PathBuf::from(std::env::var("XCLOOM_SIM_LEASE_HOLD_SHUTDOWN_BIN").expect("shutdown_bin"));
    let ready_file =
        PathBuf::from(std::env::var("XCLOOM_SIM_LEASE_HOLD_READY_FILE").expect("ready_file"));
    let owner_pid: u32 = std::env::var("XCLOOM_SIM_LEASE_HOLD_OWNER_PID")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| unsafe { libc::getppid() as u32 });

    install_hold_stop_signal_handlers();
    let guard = SimLeaseGuard::for_test_watchdog(
        &udid,
        &dir,
        SimLeaseStatePhase::Booted,
        current_unix_sec(),
        None,
        Some(token),
        Some(token_probe),
        None,
        shutdown_bin,
    )
    .expect("arm test hold SimLeaseGuard");
    hold_sim_lease_until_release(guard, owner_pid, Some(&ready_file))
        .expect("hold release succeeds");
}

#[cfg(unix)]
#[test]
fn sim_lease_hold_mode_keeps_shared_flock_when_watchdog_killed_and_releases_on_sigterm() {
    let td = TempDir::new().expect("tempdir");
    let udid = "DEAD0000-0000-4000-8000-000000000014";
    let token = "55555:Fri Nov 20 07:10:00 2026";
    let token_probe = td.path().join("probe_token.sh");
    let shutdown_bin = td.path().join("fake_shutdown.sh");
    let shutdown_log = td.path().join("shutdown.log");
    let ready_file = td.path().join("hold.ready");
    let state_file = td.path().join(format!("{udid}.json"));

    write_cached_lease_test_script(&token_probe, &format!("#!/bin/sh\necho '{token}'\n"));
    write_cached_lease_test_script(
        &shutdown_bin,
        &format!(
            "#!/bin/sh\necho \"SHUTDOWN:$1\" > '{}'\n",
            shutdown_log.display()
        ),
    );

    let exe = std::env::current_exe().expect("current exe");
    let mut cmd = Command::new(&exe);
    cmd.args([
        "--exact",
        "lease_tests::sim_lease_hold_mode_subprocess_helper",
        "--nocapture",
    ])
    .env("XCLOOM_SIM_LEASE_HOLD_DIR", td.path())
    .env("XCLOOM_SIM_LEASE_HOLD_UDID", udid)
    .env("XCLOOM_SIM_LEASE_HOLD_TOKEN", token)
    .env("XCLOOM_SIM_LEASE_HOLD_TOKEN_PROBE", &token_probe)
    .env("XCLOOM_SIM_LEASE_HOLD_SHUTDOWN_BIN", &shutdown_bin)
    .env("XCLOOM_SIM_LEASE_HOLD_READY_FILE", &ready_file)
    .env(
        "XCLOOM_SIM_LEASE_HOLD_OWNER_PID",
        std::process::id().to_string(),
    )
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("spawn hold subprocess");
    let stderr_pipe = child.stderr.take().expect("stderr piped");
    let mut holder_guard = LeaseTestChildGuard::new(child);
    let holder_pid = holder_guard.id();

    // The waits below return as soon as their condition holds; the limits only matter on a
    // loaded machine, where the helper's SIGTERM path (two shell scripts) can take seconds.
    assert!(
        wait_for_non_empty_file(&ready_file, Duration::from_secs(30)),
        "hold subprocess did not write ready_file"
    );
    let ready_text = fs::read_to_string(&ready_file).unwrap();
    let wd_pid: u32 = ready_text
        .lines()
        .find_map(|l| l.strip_prefix("WATCHDOG_PID="))
        .expect("WATCHDOG_PID in ready_file")
        .trim()
        .parse()
        .expect("parse wd_pid");
    assert!(wd_pid > 1);

    // Kill ONLY the watchdog while holder stays alive -> shared flock MUST stay Busy!
    unsafe {
        assert_eq!(libc::kill(wd_pid as libc::pid_t, libc::SIGKILL), 0);
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && is_pid_running(wd_pid) {
        wait_briefly(Duration::from_millis(3));
    }
    assert!(!is_pid_running(wd_pid));

    for _ in 0..3 {
        assert!(
            matches!(
                SimLeaseFileLock::try_acquire_in_dir(td.path(), udid)
                    .expect("flock while holder alive"),
                SimLeaseLockAttempt::Busy
            ),
            "killing watchdog MUST NOT drop flock while --hold helper is alive"
        );
        wait_briefly(Duration::from_millis(5));
    }

    // Send SIGTERM to holder (what sim_lease_release does) -> logs stderr diagnostic, runs
    // local token-checked shutdown, deletes state file, and releases shared flock!
    unsafe {
        assert_eq!(libc::kill(holder_pid as libc::pid_t, libc::SIGTERM), 0);
    }
    let status = holder_guard
        .wait_bounded(Duration::from_secs(30))
        .expect("hold helper must exit on SIGTERM");
    assert!(status.success(), "hold helper exited with {status}");

    let mut stderr_text = String::new();
    std::io::Read::read_to_string(&mut std::io::BufReader::new(stderr_pipe), &mut stderr_text)
        .expect("read hold stderr");
    assert!(
        stderr_text.contains("watchdog") && stderr_text.contains("exited unexpectedly"),
        "hold helper must warn on stderr when watchdog died: {stderr_text:?}"
    );
    assert_eq!(
        fs::read_to_string(&shutdown_log).unwrap().trim(),
        format!("SHUTDOWN:{udid}")
    );
    assert!(!state_file.exists());
    assert!(matches!(
        SimLeaseFileLock::try_acquire_in_dir(td.path(), udid).expect("flock after release"),
        SimLeaseLockAttempt::Acquired(_)
    ));
}

#[test]
fn concurrent_sim_budget_defaults_to_two_and_rejects_excess_fanout_boots() {
    let tmp = tempfile::tempdir().unwrap();
    let me = Some(std::process::id());
    let mut host = FakeHost {
        devices: (1..=6)
            .map(|i| {
                iphone(
                    &format!("FANOUT-{i:04}"),
                    &format!("iPhone 17 #{i}"),
                    "Shutdown",
                )
            })
            .collect(),
        booted: vec![],
        shut_down: vec![],
        watchdogs: 0,
        ..FakeHost::default()
    };

    // Default cap = 2: first two fanout nodes boot cleanly (each TTL-only or targeting its own node).
    let l1 = lease_simulator_with_cap(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("FANOUT-0001", me, 120),
        NOW,
        DEFAULT_MAX_CONCURRENT_SIMS,
    )
    .unwrap();
    assert!(l1.booted_by_xcloom);
    // Mark booted in fake host state to mirror real CoreSimulator.
    host.devices
        .iter_mut()
        .find(|d| d.udid == l1.udid)
        .unwrap()
        .state = "Booted".into();

    let l2 = lease_simulator_with_cap(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("FANOUT-0002", me, 120),
        NOW,
        DEFAULT_MAX_CONCURRENT_SIMS,
    )
    .unwrap();
    assert!(l2.booted_by_xcloom);
    assert_ne!(l1.udid, l2.udid);
    host.devices
        .iter_mut()
        .find(|d| d.udid == l2.udid)
        .unwrap()
        .state = "Booted".into();

    // Nodes 3..=6 must be cleanly rejected WITHOUT booting a 3rd simulator.
    for i in 3..=6 {
        let err = lease_simulator_with_cap(
            &mut host,
            tmp.path(),
            &LeaseRequest::new(&format!("FANOUT-{i:04}"), me, 120),
            NOW,
            DEFAULT_MAX_CONCURRENT_SIMS,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("2/2 active"), "unexpected error: {msg}");
        assert!(
            msg.contains(ENV_MAX_CONCURRENT_SIMS),
            "unexpected error: {msg}"
        );
    }
    assert_eq!(host.booted.len(), 2, "must never boot more than cap");

    // Releasing one lease frees a slot so a new simulator can boot.
    let rel = release_lease_with(
        &mut host,
        tmp.path(),
        &l1.udid,
        true,
        &Caller::Token(l1.token.clone()),
        NOW + 1,
    )
    .unwrap();
    assert!(rel.shut_down);
    host.devices
        .iter_mut()
        .find(|d| d.udid == l1.udid)
        .unwrap()
        .state = "Shutdown".into();

    let l3 = lease_simulator_with_cap(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("FANOUT-0003", me, 120),
        NOW,
        DEFAULT_MAX_CONCURRENT_SIMS,
    )
    .unwrap();
    assert!(l3.booted_by_xcloom);
    assert_eq!(host.booted.len(), 3);
}

#[test]
fn concurrent_sim_budget_still_allows_renew_takeover_and_adopt_at_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let me = Some(std::process::id());
    let mut host = FakeHost {
        devices: vec![
            iphone("CAP-BOOT-1", "iPhone 17 Pro", "Booted"),
            iphone("CAP-SHUT-2", "iPhone 17", "Shutdown"),
            iphone("CAP-EXT-3", "iPhone 16 Pro", "Booted"),
        ],
        booted: vec![],
        shut_down: vec![],
        watchdogs: 0,
        ..FakeHost::default()
    };

    // Active XCLoom-booted lease fills cap=1.
    write_lease_atomic(
        tmp.path(),
        &SimLease {
            udid: "CAP-BOOT-1".into(),
            device_name: "iPhone 17 Pro".into(),
            runtime: "com.apple.CoreSimulator.SimRuntime.iOS-26-0".into(),
            platform_family: SimPlatformFamily::Ios,
            owner_pid: std::process::id(),
            owner_start_time: None,
            acquired_at_epoch_secs: NOW - 10,
            heartbeat_at_epoch_secs: NOW - 10,
            expires_at_epoch_secs: NOW + 100,
            ttl_secs: 110,
            reaper_pid: None,
            booted_by_xcloom: true,
            adopted: false,
            slim: true,
            slim_plan: None,
            ..SimLease::default()
        },
    )
    .unwrap();

    // Booting Shutdown CAP-SHUT-2 must fail at cap=1.
    let boot_err = lease_simulator_with_cap(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("CAP-SHUT-2", me, 60),
        NOW,
        1,
    )
    .unwrap_err();
    assert!(format!("{boot_err:#}").contains("1/1 active"));
    assert!(host.booted.is_empty());

    // Renewing CAP-BOOT-1 by the same owner still succeeds at cap=1.
    let renewed = lease_simulator_with_cap(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("CAP-BOOT-1", me, 120),
        NOW,
        1,
    )
    .unwrap();
    assert_eq!(renewed.udid, "CAP-BOOT-1");
    assert!(host.booted.is_empty());

    // Adopting externally booted CAP-EXT-3 still succeeds at cap=1 (does not boot).
    let mut adopt_req = LeaseRequest::new("CAP-EXT-3", me, 60);
    adopt_req.adopt_booted = true;
    let adopted = lease_simulator_with_cap(&mut host, tmp.path(), &adopt_req, NOW, 1).unwrap();
    assert!(adopted.adopted);
    assert!(!adopted.booted_by_xcloom);
    assert!(host.booted.is_empty());
}

#[test]
fn parse_max_concurrent_sims_handles_valid_and_invalid_values() {
    assert_eq!(parse_max_concurrent_sims(None), DEFAULT_MAX_CONCURRENT_SIMS);
    assert_eq!(
        parse_max_concurrent_sims(Some("")),
        DEFAULT_MAX_CONCURRENT_SIMS
    );
    assert_eq!(
        parse_max_concurrent_sims(Some("0")),
        DEFAULT_MAX_CONCURRENT_SIMS
    );
    assert_eq!(
        parse_max_concurrent_sims(Some("abc")),
        DEFAULT_MAX_CONCURRENT_SIMS
    );
    assert_eq!(parse_max_concurrent_sims(Some("1")), 1);
    assert_eq!(parse_max_concurrent_sims(Some(" 4 ")), 4);
}

#[test]
fn hardware_adaptive_ram_tiers_env_overrides_and_meminfo_parser() {
    const GIB: u64 = 1024 * 1024 * 1024;

    let expected_tiers: &[(u64, usize)] = &[
        (0, 2),
        (8, 2),
        (16, 2),
        (17, 3),
        (24, 3),
        (25, 4),
        (32, 4),
        (36, 4),
        (37, 6),
        (48, 6),
        (49, 8),
        (64, 8),
        (65, 10),
        (96, 10),
        (97, 12),
        (128, 12),
        (192, 12),
        (512, 12),
    ];
    for &(ram_gb, want_cap) in expected_tiers {
        assert_eq!(
            hardware_adaptive_slim_cap_for_ram_gb(ram_gb),
            want_cap,
            "RAM tier mismatch for {ram_gb} GB"
        );
    }

    for &(ram_gb, want_cap) in &[
        (16u64, 2usize),
        (24, 3),
        (32, 4),
        (48, 6),
        (64, 8),
        (96, 10),
        (128, 12),
        (192, 12),
    ] {
        let b = resolve_sim_pool_budget_from_inputs(Some(ram_gb * GIB), None, None);
        assert_eq!(b.max_slim_slots, want_cap);
        assert_eq!(b.max_concurrent_boots, DEFAULT_MAX_CONCURRENT_BOOTS);
        assert_eq!(b.host_ram_gb, Some(ram_gb));
        assert_eq!(b.source, SimPoolBudgetSource::HardwareAdaptive);
    }

    // Env overrides take precedence over hardware RAM while retaining detected host_ram_gb.
    let env_b = resolve_sim_pool_budget_from_inputs(Some(192 * GIB), Some("5"), Some("3"));
    assert_eq!(env_b.max_slim_slots, 5);
    assert_eq!(env_b.max_concurrent_boots, 3);
    assert_eq!(env_b.host_ram_gb, Some(192));
    assert_eq!(env_b.source, SimPoolBudgetSource::Env);

    // Invalid env values fall through cleanly to hardware-adaptive / default boot cap.
    let invalid_env = resolve_sim_pool_budget_from_inputs(Some(64 * GIB), Some("0"), Some("nope"));
    assert_eq!(invalid_env.max_slim_slots, 8);
    assert_eq!(
        invalid_env.max_concurrent_boots,
        DEFAULT_MAX_CONCURRENT_BOOTS
    );
    assert_eq!(invalid_env.source, SimPoolBudgetSource::HardwareAdaptive);

    // Unknown host memory falls back conservatively to DEFAULT_MAX_CONCURRENT_SIMS.
    let fallback = resolve_sim_pool_budget_from_inputs(None, None, None);
    assert_eq!(fallback.max_slim_slots, DEFAULT_MAX_CONCURRENT_SIMS);
    assert_eq!(fallback.max_concurrent_boots, DEFAULT_MAX_CONCURRENT_BOOTS);
    assert_eq!(fallback.host_ram_gb, None);
    assert_eq!(fallback.source, SimPoolBudgetSource::DefaultFallback);

    // Linux `/proc/meminfo` parser handles real `MemTotal: <N> kB` lines.
    let meminfo = "MemTotal:       67108864 kB\nMemFree:        1000000 kB\n";
    assert_eq!(parse_proc_meminfo_total_bytes(meminfo), Some(64 * GIB));
    assert_eq!(parse_proc_meminfo_total_bytes("MemFree: 123 kB\n"), None);
    assert_eq!(parse_proc_meminfo_total_bytes("MemTotal: 0 kB\n"), None);

    // On macOS/Linux hosts, live memory probe succeeds with positive physical memory.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let mem = query_host_memory_bytes().expect("host physical memory must be readable");
        assert!(mem >= GIB, "unexpectedly small host memory: {mem}");
    }
}

#[test]
fn slim_and_stock_one_to_three_weighting_and_legacy_lease_compat() {
    assert_eq!(SLIM_SLOT_WEIGHT_THIRDS, 1);
    assert_eq!(STOCK_SLOT_WEIGHT_THIRDS, 3);
    assert_eq!(sim_slot_weight_thirds(true), 1);
    assert_eq!(sim_slot_weight_thirds(false), 3);

    // Legacy JSON without `slim` deserializes with `slim = true`.
    let legacy_json = r#"{"udid":"LEG-1","device_name":"iPhone","runtime":"iOS.26.0","platform_family":"ios","owner_pid":0,"acquired_at_epoch_secs":1,"heartbeat_at_epoch_secs":1,"expires_at_epoch_secs":99,"ttl_secs":98,"booted_by_xcloom":true,"adopted":false}"#;
    let parsed_legacy: SimLease = serde_json::from_str(legacy_json).unwrap();
    assert!(parsed_legacy.slim);

    let me = Some(std::process::id());
    let budget_192 = SimPoolBudget {
        max_slim_slots: 12,
        max_concurrent_boots: 2,
        host_ram_gb: Some(192),
        source: SimPoolBudgetSource::HardwareAdaptive,
    };

    std::thread::scope(|s| {
        // 1. 192 GB host runs 4 stock simulators (4 * 3 = 12) and rejects a 5th (stock or slim).
        s.spawn(|| {
            let tmp = TempDir::new().unwrap();
            let mut host = FakeHost {
                devices: (1..=6)
                    .map(|i| {
                        iphone(
                            &format!("STOCK-{i:04}"),
                            &format!("iPhone 17 #{i}"),
                            "Shutdown",
                        )
                    })
                    .collect(),
                ..FakeHost::default()
            };
            for i in 1..=4 {
                let mut req = LeaseRequest::new(&format!("STOCK-{i:04}"), me, 120);
                req.slim = false;
                let lease =
                    lease_simulator_with_budget(&mut host, tmp.path(), &req, NOW, budget_192)
                        .unwrap();
                assert!(!lease.slim);
                host.devices
                    .iter_mut()
                    .find(|d| d.udid == lease.udid)
                    .unwrap()
                    .state = "Booted".into();
            }
            let leases = list_leases_in_dir(tmp.path()).unwrap();
            assert_eq!(
                weighted_active_xcloom_slots_thirds(&leases, &host.devices, NOW),
                12
            );

            let mut req5_stock = LeaseRequest::new("STOCK-0005", me, 120);
            req5_stock.slim = false;
            let err_stock =
                lease_simulator_with_budget(&mut host, tmp.path(), &req5_stock, NOW, budget_192)
                    .unwrap_err();
            assert!(format!("{err_stock:#}").contains("12/12 active"));

            let err_slim = lease_simulator_with_budget(
                &mut host,
                tmp.path(),
                &LeaseRequest::new("STOCK-0006", me, 120),
                NOW,
                budget_192,
            )
            .unwrap_err();
            assert!(format!("{err_slim:#}").contains("12/12 active"));
        });

        // 2. Mixed slim + stock on 32 GB budget (cap = 4): 1 stock (3) + 1 slim (1) = 4 OK, next slim fails.
        s.spawn(|| {
            let tmp = TempDir::new().unwrap();
            let budget_32 = SimPoolBudget {
                max_slim_slots: 4,
                max_concurrent_boots: 2,
                host_ram_gb: Some(32),
                source: SimPoolBudgetSource::HardwareAdaptive,
            };
            let mut host = FakeHost {
                devices: (1..=4)
                    .map(|i| {
                        iphone(
                            &format!("MIX-{i:04}"),
                            &format!("iPhone 17 #{i}"),
                            "Shutdown",
                        )
                    })
                    .collect(),
                ..FakeHost::default()
            };
            let mut req_stock = LeaseRequest::new("MIX-0001", me, 120);
            req_stock.slim = false;
            let l1 = lease_simulator_with_budget(&mut host, tmp.path(), &req_stock, NOW, budget_32)
                .unwrap();
            assert!(!l1.slim);
            host.devices[0].state = "Booted".into();

            // 3 + 1 = 4 -> allowed
            let l2 = lease_simulator_with_budget(
                &mut host,
                tmp.path(),
                &LeaseRequest::new("MIX-0002", me, 120),
                NOW,
                budget_32,
            )
            .unwrap();
            assert!(l2.slim);
            host.devices[1].state = "Booted".into();

            // 4 + 1 = 5 > 4 -> rejected
            let err = lease_simulator_with_budget(
                &mut host,
                tmp.path(),
                &LeaseRequest::new("MIX-0003", me, 120),
                NOW,
                budget_32,
            )
            .unwrap_err();
            assert!(format!("{err:#}").contains("4/4 active"));
        });

        // 3. 192 GB host runs 12 slim simulators cleanly and rejects the 13th.
        s.spawn(|| {
            let tmp = TempDir::new().unwrap();
            let mut host = FakeHost {
                devices: (1..=13)
                    .map(|i| {
                        iphone(
                            &format!("SLIM-{i:04}"),
                            &format!("iPhone 17 #{i}"),
                            "Shutdown",
                        )
                    })
                    .collect(),
                ..FakeHost::default()
            };
            for i in 1..=12 {
                let l = lease_simulator_with_budget(
                    &mut host,
                    tmp.path(),
                    &LeaseRequest::new(&format!("SLIM-{i:04}"), me, 120),
                    NOW,
                    budget_192,
                )
                .unwrap();
                assert!(l.slim);
                host.devices
                    .iter_mut()
                    .find(|d| d.udid == l.udid)
                    .unwrap()
                    .state = "Booted".into();
            }
            let err13 = lease_simulator_with_budget(
                &mut host,
                tmp.path(),
                &LeaseRequest::new("SLIM-0013", me, 120),
                NOW,
                budget_192,
            )
            .unwrap_err();
            assert!(format!("{err13:#}").contains("12/12 active"));
        });
    });
}

#[test]
fn boot_storm_gate_throttles_slim_and_stock_and_auto_reaps_dead_pid_slots() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();

    // 1. Two concurrent slim boots succeed; 3rd slim boot AND any stock boot are rejected.
    let g1 = try_acquire_boot_slot_in_dir(dir, "BOOT-0001", true, 2, NOW).unwrap();
    let g2 = try_acquire_boot_slot_in_dir(dir, "BOOT-0002", true, 2, NOW).unwrap();
    assert_eq!(list_active_boot_slots_in_dir(dir).unwrap().len(), 2);

    let err_3rd_slim = try_acquire_boot_slot_in_dir(dir, "BOOT-0003", true, 2, NOW).unwrap_err();
    let msg = format!("{err_3rd_slim:#}");
    assert!(
        msg.contains("cold-boot storm gate") && msg.contains("2/2"),
        "{msg}"
    );

    // Through `lease_simulator_with_budget`, steady-state cap = 12 still honors boot-storm gate = 2!
    let mut host = FakeHost {
        devices: vec![
            iphone("BOOT-0001", "iPhone 17 #1", "Shutdown"),
            iphone("BOOT-0002", "iPhone 17 #2", "Shutdown"),
            iphone("BOOT-0003", "iPhone 17 #3", "Shutdown"),
        ],
        ..FakeHost::default()
    };
    let budget = SimPoolBudget {
        max_slim_slots: 12,
        max_concurrent_boots: 2,
        host_ram_gb: Some(192),
        source: SimPoolBudgetSource::HardwareAdaptive,
    };
    let lease_err = lease_simulator_with_budget(
        &mut host,
        dir,
        &LeaseRequest::new("iPhone", Some(std::process::id()), 60),
        NOW,
        budget,
    )
    .unwrap_err();
    assert!(
        format!("{lease_err:#}").contains("cold-boot storm gate"),
        "expected boot-storm gate rejection: {lease_err:#}"
    );
    assert!(host.booted.is_empty());

    // Dropping one slim boot slot lets a 3rd slim boot proceed AND skips BOOT-0001 (still booting).
    drop(g2);
    let leased = lease_simulator_with_budget(
        &mut host,
        dir,
        &LeaseRequest::new("iPhone", Some(std::process::id()), 60),
        NOW,
        budget,
    )
    .unwrap();
    assert_ne!(
        leased.udid, "BOOT-0001",
        "must skip UDID with active boot slot"
    );
    assert_eq!(host.booted, vec![leased.udid.clone()]);

    // While 1 slim boot (g1) is active, a stock boot (needs 2 permits) is rejected (`1 + 2 > 2`).
    let err_stock_with_slim =
        try_acquire_boot_slot_in_dir(dir, "BOOT-STOCK", false, 2, NOW).unwrap_err();
    assert!(format!("{err_stock_with_slim:#}").contains("cold-boot storm gate"));
    drop(g1);

    // 2. One stock boot succeeds; 2nd stock AND 2nd slim are BOTH rejected.
    let stock_g = try_acquire_boot_slot_in_dir(dir, "BOOT-STOCK-1", false, 2, NOW).unwrap();
    assert!(try_acquire_boot_slot_in_dir(dir, "BOOT-STOCK-2", false, 2, NOW).is_err());
    assert!(try_acquire_boot_slot_in_dir(dir, "BOOT-SLIM-2", true, 2, NOW).is_err());
    drop(stock_g);
    assert!(list_active_boot_slots_in_dir(dir).unwrap().is_empty());

    // 3. Dead-PID boot slot files and corrupt boot slot files are auto-reaped and never deadlock.
    let dead = dead_pid();
    let stale_slot = ActiveBootSlot {
        slot_id: "stale-dead-slot".into(),
        udid: "DEAD-BOOT-1".into(),
        pid: dead,
        pid_start_time: None,
        slim: false,
        boot_permits: STOCK_BOOT_WEIGHT,
        started_at_epoch_secs: NOW,
    };
    let stale_path = dir.join(".boot-slot.stale-dead-slot.json");
    fs::write(&stale_path, serde_json::to_vec(&stale_slot).unwrap()).unwrap();
    let corrupt_slot_path = dir.join(".boot-slot.corrupt-slot.json");
    fs::write(&corrupt_slot_path, b"{truncated").unwrap();

    let recovered = try_acquire_boot_slot_in_dir(dir, "FRESH-BOOT", false, 2, NOW).unwrap();
    assert!(
        !stale_path.exists(),
        "dead-PID boot slot must be auto-reaped"
    );
    assert!(
        !corrupt_slot_path.exists(),
        "corrupt boot slot must be auto-reaped"
    );
    drop(recovered);
}

#[test]
fn corrupt_and_truncated_lease_json_recovery_preserves_read_only_listing() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let my_pid = std::process::id();

    let good = SimLease {
        udid: "GOOD-0001".into(),
        device_name: "iPhone 17 Pro".into(),
        runtime: "iOS.26.4".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: my_pid,
        owner_start_time: None,
        acquired_at_epoch_secs: NOW,
        heartbeat_at_epoch_secs: NOW,
        expires_at_epoch_secs: NOW + 300,
        ttl_secs: 300,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };
    write_lease_atomic(dir, &good).unwrap();
    let corrupt_path = dir.join("CORRUPT-0001.json");
    fs::write(&corrupt_path, b"{\"udid\":\"CORRUPT-0001\",\"owner_pid\":").unwrap();

    // Read-only listing ignores corrupt JSON without deleting it or failing.
    let listed = list_leases_in_dir(dir).unwrap();
    assert_eq!(listed, vec![good.clone()]);
    assert!(
        corrupt_path.exists(),
        "read-only listing must not mutate corrupt lease file"
    );

    // Mutating acquisition cleans up the corrupt JSON cleanly (zero shutdowns) and leases it.
    let mut host = FakeHost {
        devices: vec![
            iphone("GOOD-0001", "iPhone 17 Pro", "Booted"),
            iphone("CORRUPT-0001", "iPhone 17", "Shutdown"),
        ],
        ..FakeHost::default()
    };
    let budget = SimPoolBudget {
        max_slim_slots: 4,
        max_concurrent_boots: 2,
        host_ram_gb: Some(32),
        source: SimPoolBudgetSource::HardwareAdaptive,
    };
    let leased = lease_simulator_with_budget(
        &mut host,
        dir,
        &LeaseRequest::new("CORRUPT-0001", Some(my_pid), 120),
        NOW,
        budget,
    )
    .unwrap();
    assert_eq!(leased.udid, "CORRUPT-0001");
    assert!(host.shut_down.is_empty());
    assert_eq!(list_leases_in_dir(dir).unwrap().len(), 2);

    // Explicit reaper also deletes truncated lease JSON without issuing shutdown.
    let junk_path = dir.join("TRUNCATED-9999.json");
    fs::write(&junk_path, b"not valid json").unwrap();
    let mut reaped_shutdowns = Vec::new();
    let reaped = reap_expired_leases_in_dir(dir, NOW, |u| {
        reaped_shutdowns.push(u.to_string());
        Ok(())
    })
    .unwrap();
    assert!(reaped.is_empty());
    assert!(reaped_shutdowns.is_empty());
    assert!(!junk_path.exists(), "reaper must delete corrupt JSON");
}

struct ManualWaitClock<F> {
    now_secs: u64,
    elapsed: Duration,
    waits: Vec<Duration>,
    reports: Vec<String>,
    on_wait: F,
}

impl<F> ManualWaitClock<F>
where
    F: FnMut(usize, Duration, &mut u64),
{
    fn new(now_secs: u64, on_wait: F) -> Self {
        Self {
            now_secs,
            elapsed: Duration::ZERO,
            waits: Vec::new(),
            reports: Vec::new(),
            on_wait,
        }
    }
}

impl<F> LeaseWaitClock for ManualWaitClock<F>
where
    F: FnMut(usize, Duration, &mut u64),
{
    fn now_epoch_secs(&mut self) -> u64 {
        self.now_secs
    }

    fn elapsed(&mut self) -> Duration {
        self.elapsed
    }

    fn wait(&mut self, dur: Duration) {
        let attempt = self.waits.len() + 1;
        self.waits.push(dur);
        self.elapsed += dur;
        (self.on_wait)(attempt, self.elapsed, &mut self.now_secs);
    }

    fn report_wait(&mut self, line: &str) {
        self.reports.push(line.to_string());
    }
}

#[test]
fn wait_secs_queue_uses_bounded_backoff_with_injected_clock_and_zero_sleep() {
    let me = Some(std::process::id());
    let budget_cap1 = SimPoolBudget {
        max_slim_slots: 1,
        max_concurrent_boots: 2,
        host_ram_gb: Some(16),
        source: SimPoolBudgetSource::Env,
    };

    // 1. wait_secs = 0 fails immediately without calling clock.wait().
    {
        let tmp = TempDir::new().unwrap();
        write_lease_atomic(
            tmp.path(),
            &SimLease {
                udid: "HELD-1".into(),
                device_name: "iPhone 17 #1".into(),
                runtime: "iOS.26.4".into(),
                platform_family: SimPlatformFamily::Ios,
                owner_pid: 0,
                owner_start_time: None,
                acquired_at_epoch_secs: NOW,
                heartbeat_at_epoch_secs: NOW,
                expires_at_epoch_secs: NOW + 60,
                ttl_secs: 60,
                reaper_pid: None,
                booted_by_xcloom: true,
                adopted: false,
                slim: true,
                slim_plan: None,
                ..SimLease::default()
            },
        )
        .unwrap();
        let mut host = FakeHost {
            devices: vec![
                iphone("HELD-1", "iPhone 17 #1", "Booted"),
                iphone("FREE-2", "iPhone 17 #2", "Shutdown"),
            ],
            ..FakeHost::default()
        };
        let mut clock = ManualWaitClock::new(NOW, |_, _, _| {});
        let err = lease_simulator_with_budget_and_clock(
            &mut host,
            tmp.path(),
            &LeaseRequest::new("FREE-2", me, 60),
            budget_cap1,
            &mut clock,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("1/1 active"));
        assert!(clock.waits.is_empty(), "wait_secs=0 must never wait");
    }

    // 2. wait_secs = 5 queues with bounded backoff until existing lease releases/expires.
    {
        let tmp = TempDir::new().unwrap();
        let dir_path = tmp.path().to_path_buf();
        write_lease_atomic(
            tmp.path(),
            &SimLease {
                udid: "HELD-1".into(),
                device_name: "iPhone 17 #1".into(),
                runtime: "iOS.26.4".into(),
                platform_family: SimPlatformFamily::Ios,
                owner_pid: 0,
                owner_start_time: None,
                acquired_at_epoch_secs: NOW,
                heartbeat_at_epoch_secs: NOW,
                expires_at_epoch_secs: NOW + 60,
                ttl_secs: 60,
                reaper_pid: None,
                booted_by_xcloom: true,
                adopted: false,
                slim: true,
                slim_plan: None,
                ..SimLease::default()
            },
        )
        .unwrap();
        let mut host = FakeHost {
            devices: vec![
                iphone("HELD-1", "iPhone 17 #1", "Shutdown"),
                iphone("FREE-2", "iPhone 17 #2", "Shutdown"),
            ],
            ..FakeHost::default()
        };
        let mut clock = ManualWaitClock::new(NOW, move |attempt, elapsed, now| {
            *now = NOW + elapsed.as_secs();
            if attempt == 3 {
                let _ = release_as_holder(&dir_path, "HELD-1");
            }
        });
        let mut req = LeaseRequest::new("FREE-2", me, 60);
        req.wait_secs = 5;
        let leased = lease_simulator_with_budget_and_clock(
            &mut host,
            tmp.path(),
            &req,
            budget_cap1,
            &mut clock,
        )
        .unwrap();
        assert_eq!(leased.udid, "FREE-2");
        assert_eq!(
            clock.waits,
            vec![
                Duration::from_millis(50),
                Duration::from_millis(100),
                Duration::from_millis(200),
            ]
        );
    }

    // 3. wait_secs = 3 waits on a busy boot-storm gate and acquires once the slot clears.
    {
        let tmp = TempDir::new().unwrap();
        let gate_slot_a =
            try_acquire_boot_slot_in_dir(tmp.path(), "OTHER-A", true, 2, NOW).unwrap();
        let gate_slot_b =
            try_acquire_boot_slot_in_dir(tmp.path(), "OTHER-B", true, 2, NOW).unwrap();
        let mut slot_b_opt = Some(gate_slot_b);
        let mut host = FakeHost {
            devices: vec![iphone("QUEUE-SIM", "iPhone 17", "Shutdown")],
            ..FakeHost::default()
        };
        let budget = SimPoolBudget {
            max_slim_slots: 12,
            max_concurrent_boots: 2,
            host_ram_gb: Some(192),
            source: SimPoolBudgetSource::HardwareAdaptive,
        };
        let mut clock = ManualWaitClock::new(NOW, move |attempt, elapsed, now| {
            *now = NOW + elapsed.as_secs();
            if attempt == 2 {
                slot_b_opt.take();
            }
        });
        let mut req = LeaseRequest::new("QUEUE-SIM", me, 60);
        req.wait_secs = 3;
        let leased =
            lease_simulator_with_budget_and_clock(&mut host, tmp.path(), &req, budget, &mut clock)
                .unwrap();
        assert_eq!(leased.udid, "QUEUE-SIM");
        assert_eq!(
            clock.waits,
            vec![Duration::from_millis(50), Duration::from_millis(100)]
        );
        drop(gate_slot_a);
    }

    // 4. wait_secs = 2 expires cleanly with exact capped exponential backoff summing to 2000ms.
    {
        let tmp = TempDir::new().unwrap();
        write_lease_atomic(
            tmp.path(),
            &SimLease {
                udid: "HELD-FOREVER".into(),
                device_name: "iPhone 17 #1".into(),
                runtime: "iOS.26.4".into(),
                platform_family: SimPlatformFamily::Ios,
                owner_pid: 0,
                owner_start_time: None,
                acquired_at_epoch_secs: NOW,
                heartbeat_at_epoch_secs: NOW,
                expires_at_epoch_secs: NOW + 9999,
                ttl_secs: 9999,
                reaper_pid: None,
                booted_by_xcloom: true,
                adopted: false,
                slim: true,
                slim_plan: None,
                ..SimLease::default()
            },
        )
        .unwrap();
        let mut host = FakeHost {
            devices: vec![
                iphone("HELD-FOREVER", "iPhone 17 #1", "Booted"),
                iphone("WAITING-2", "iPhone 17 #2", "Shutdown"),
            ],
            ..FakeHost::default()
        };
        let mut clock = ManualWaitClock::new(NOW, |_, elapsed, now| {
            *now = NOW + elapsed.as_secs();
        });
        let mut req = LeaseRequest::new("WAITING-2", me, 60);
        req.wait_secs = 2;
        let err = lease_simulator_with_budget_and_clock(
            &mut host,
            tmp.path(),
            &req,
            budget_cap1,
            &mut clock,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("timed out after waiting 2s"), "{msg}");
        assert_eq!(
            clock.waits,
            vec![
                Duration::from_millis(50),
                Duration::from_millis(100),
                Duration::from_millis(200),
                Duration::from_millis(400),
                Duration::from_millis(800),
                Duration::from_millis(450),
            ]
        );
        assert_eq!(clock.elapsed, Duration::from_secs(2));
    }

    // 5. Non-retryable foreign device without `--adopt` fails fast without burning wait_secs.
    {
        let tmp = TempDir::new().unwrap();
        let mut host = FakeHost {
            devices: vec![iphone("FOREIGN-ONLY", "iPhone 17 Pro", "Booted")],
            ..FakeHost::default()
        };
        let mut clock = ManualWaitClock::new(NOW, |_, _, _| {});
        let mut req = LeaseRequest::new("FOREIGN-ONLY", me, 60);
        req.wait_secs = 10;
        let err = lease_simulator_with_budget_and_clock(
            &mut host,
            tmp.path(),
            &req,
            budget_cap1,
            &mut clock,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("--adopt"));
        assert!(
            clock.waits.is_empty(),
            "foreign device without --adopt must fail fast"
        );
    }
}

#[test]
fn reaper_locks_boot_gate_and_never_deletes_or_shuts_down_takeover_lease() {
    use std::fs::OpenOptions;
    use std::sync::mpsc;

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().to_path_buf();
    let udid = "RACE-TAKEOVER-0001";

    // Write an expired XCLoom-booted lease A.
    let expired_a = SimLease {
        udid: udid.into(),
        device_name: "iPhone 17".into(),
        runtime: "iOS.26.4".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: dead_pid(),
        owner_start_time: None,
        acquired_at_epoch_secs: NOW - 100,
        heartbeat_at_epoch_secs: NOW - 100,
        expires_at_epoch_secs: NOW - 10,
        ttl_secs: 90,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };
    write_lease_atomic(&dir, &expired_a).unwrap();

    // Acquire `.boot-gate.lock` from the main thread to simulate an acquirer mid-takeover.
    let lock_path = dir.join(".boot-gate.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    xcloom_core::fs_safe::lock_file_exclusive(&lock_file).unwrap();

    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let dir_bg = dir.clone();
    let reaper_thread = thread::spawn(move || {
        started_tx.send(()).unwrap();
        let mut shutdowns = Vec::new();
        let reaped = reap_expired_leases_in_dir(&dir_bg, NOW, |u| {
            shutdowns.push(u.to_string());
            Ok(())
        })
        .unwrap();
        done_tx.send((reaped, shutdowns)).unwrap();
    });

    started_rx.recv().unwrap();
    // While holding `.boot-gate.lock`, commit active takeover lease B to the same path.
    let my_pid = std::process::id();
    let takeover_b = SimLease {
        udid: udid.into(),
        device_name: "iPhone 17".into(),
        runtime: "iOS.26.4".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: my_pid,
        owner_start_time: process_start_time(my_pid),
        acquired_at_epoch_secs: NOW,
        heartbeat_at_epoch_secs: NOW,
        expires_at_epoch_secs: NOW + 600,
        ttl_secs: 600,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };
    write_lease_atomic(&dir, &takeover_b).unwrap();

    // Release `.boot-gate.lock` so the reaper proceeds.
    xcloom_core::fs_safe::unlock_file(&lock_file);
    drop(lock_file);

    let (reaped, shutdowns) = done_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    reaper_thread.join().unwrap();
    assert!(
        reaped.is_empty(),
        "reaper must not reap active takeover lease B: {reaped:?}"
    );
    assert!(
        shutdowns.is_empty(),
        "reaper must not shut down device taken over by lease B: {shutdowns:?}"
    );
    let on_disk = list_leases_in_dir(&dir).unwrap();
    assert_eq!(on_disk, vec![takeover_b]);
}

#[test]
fn renew_checks_state_owner_identity_and_preserves_existing_ttl_when_omitted() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let my_pid = std::process::id();
    let now = NOW;

    // 1. Active lease with 3600s TTL renewed with `ttl_secs = None` preserves 3600s TTL (B9).
    let long_lease = SimLease {
        udid: "RENEW-LONG-1".into(),
        device_name: "iPhone 17 Pro".into(),
        runtime: "iOS.26.4".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: my_pid,
        owner_start_time: process_start_time(my_pid),
        acquired_at_epoch_secs: now,
        heartbeat_at_epoch_secs: now,
        expires_at_epoch_secs: now + 3600,
        ttl_secs: 3600,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };
    write_lease_atomic(dir, &long_lease).unwrap();
    let me = Caller::Pid(my_pid);
    let renewed = renew_lease_in_dir(dir, "RENEW-LONG-1", None, &me, now + 100).unwrap();
    assert_eq!(
        renewed.ttl_secs, 3600,
        "omitted --ttl-secs must preserve 3600s TTL"
    );
    assert_eq!(renewed.expires_at_epoch_secs, now + 100 + 3600);

    // 2. Expired lease renewal must be rejected (B2).
    let exp_err = renew_lease_in_dir(dir, "RENEW-LONG-1", None, &me, now + 4000).unwrap_err();
    assert!(
        format!("{exp_err:#}").contains("already expired"),
        "{exp_err:#}"
    );

    // 3. A token that is not this lease's (another holder, or a lease that was replaced since)
    //    must be refused (B2).
    let wrong_token_err = renew_lease_in_dir(
        dir,
        "RENEW-LONG-1",
        None,
        &Caller::Token(LeaseToken::generate()),
        now + 120,
    )
    .unwrap_err();
    assert!(
        format!("{wrong_token_err:#}").contains("refusing to renew"),
        "{wrong_token_err:#}"
    );

    // 4. Dead owner lease renewal must be rejected.
    let dead_lease = SimLease {
        udid: "RENEW-DEAD-1".into(),
        owner_pid: dead_pid(),
        owner_start_time: None,
        ..long_lease
    };
    write_lease_atomic(dir, &dead_lease).unwrap();
    let dead_err = renew_lease_in_dir(dir, "RENEW-DEAD-1", Some(600), &me, now + 10).unwrap_err();
    assert!(
        format!("{dead_err:#}").contains("has exited"),
        "{dead_err:#}"
    );
}

#[test]
fn failed_boot_records_provisional_lease_and_never_leaks_untracked_foreign_simulator() {
    struct BootFailHost {
        devices: Vec<SimulatorDevice>,
        lease_dir: PathBuf,
        saw_provisional_lease_during_boot: bool,
        fail_shutdown: bool,
        shut_down: Vec<String>,
        live_tokens: std::collections::BTreeMap<String, crate::boot::SimBootInstanceInfo>,
    }

    impl SimHost for BootFailHost {
        fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>> {
            Ok(self.devices.clone())
        }
        fn boot(&mut self, dev: &SimulatorDevice, _slim: bool) -> Result<()> {
            let leases = list_leases_in_dir(&self.lease_dir)?;
            self.saw_provisional_lease_during_boot = leases
                .iter()
                .any(|l| l.udid == dev.udid && l.booted_by_xcloom && l.provisional_boot);
            // Simulate `simctl boot` starting the device before `bootstatus` times out.
            if let Some(d) = self.devices.iter_mut().find(|d| d.udid == dev.udid) {
                d.state = "Booted".into();
            }
            self.live_tokens.insert(
                dev.udid.clone(),
                crate::boot::SimBootInstanceInfo {
                    token: format!("46001:{NOW}"),
                    pid: 46_001,
                    start_unix_sec: Some(NOW),
                },
            );
            anyhow::bail!("simctl bootstatus failed on {}: timed out", dev.udid)
        }
        fn shutdown(&mut self, udid: &str) -> Result<()> {
            self.shut_down.push(udid.to_string());
            if self.fail_shutdown {
                anyhow::bail!("shutdown failed");
            }
            if let Some(d) = self.devices.iter_mut().find(|d| d.udid == udid) {
                d.state = "Shutdown".into();
            }
            self.live_tokens.remove(udid);
            Ok(())
        }
        fn spawn_watchdog(&mut self, _lease_path: &Path, _lease: &SimLease) -> Option<u32> {
            None
        }
        fn disabled_slim_categories(&mut self, _udid: &str) -> Vec<String> {
            Vec::new()
        }
        fn reset_to_clean_baseline(&mut self, _udid: &str) -> crate::device_state::ResetReport {
            crate::device_state::ResetReport::default()
        }
        fn sim_boot_instance_info(
            &mut self,
            udid: &str,
        ) -> Option<crate::boot::SimBootInstanceInfo> {
            self.live_tokens.get(udid).cloned()
        }
    }

    let me = Some(std::process::id());
    let budget = SimPoolBudget {
        max_slim_slots: 4,
        max_concurrent_boots: 2,
        host_ram_gb: Some(32),
        source: SimPoolBudgetSource::Env,
    };

    // Subcase 1: boot fails after simctl boot; best-effort shutdown succeeds -> device is Shutdown,
    // no boot slot left behind, no untracked foreign booted simulator.
    {
        let tmp = TempDir::new().unwrap();
        let mut host = BootFailHost {
            devices: vec![iphone("FAIL-BOOT-1", "iPhone 17", "Shutdown")],
            lease_dir: tmp.path().to_path_buf(),
            saw_provisional_lease_during_boot: false,
            fail_shutdown: false,
            shut_down: Vec::new(),
            live_tokens: std::collections::BTreeMap::new(),
        };
        let err = lease_simulator_with_budget(
            &mut host,
            tmp.path(),
            &LeaseRequest::new("FAIL-BOOT-1", me, 300),
            NOW,
            budget,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("bootstatus failed"));
        assert!(
            host.saw_provisional_lease_during_boot,
            "provisional booted_by_xcloom lease must exist BEFORE host.boot() runs"
        );
        assert_eq!(host.shut_down, vec!["FAIL-BOOT-1"]);
        assert_eq!(host.devices[0].state, "Shutdown");
        assert!(list_active_boot_slots_in_dir(tmp.path())
            .unwrap()
            .is_empty());
        assert!(list_leases_in_dir(tmp.path()).unwrap().is_empty());
    }

    // Subcase 2: boot fails AND immediate shutdown fails -> expired `booted_by_xcloom` lease with
    // captured `boot_token` remains so the device stays tracked (NOT Foreign) and reaper shuts it down.
    {
        let tmp = TempDir::new().unwrap();
        let mut host = BootFailHost {
            devices: vec![iphone("FAIL-SHUT-2", "iPhone 17", "Shutdown")],
            lease_dir: tmp.path().to_path_buf(),
            saw_provisional_lease_during_boot: false,
            fail_shutdown: true,
            shut_down: Vec::new(),
            live_tokens: std::collections::BTreeMap::new(),
        };
        let _ = lease_simulator_with_budget(
            &mut host,
            tmp.path(),
            &LeaseRequest::new("FAIL-SHUT-2", me, 300),
            NOW,
            budget,
        )
        .unwrap_err();
        let leases = list_leases_in_dir(tmp.path()).unwrap();
        assert_eq!(leases.len(), 1);
        assert!(leases[0].booted_by_xcloom);
        assert!(leases[0].boot_token.is_some());
        assert_eq!(leases[0].state_at(NOW), LeaseState::Expired);
        let live_tok = host.live_tokens.get("FAIL-SHUT-2").map(|i| i.token.clone());
        let mut reaped_shut = Vec::new();
        let reaped = reap_expired_leases_in_dir_with_probes(
            tmp.path(),
            NOW,
            |_| live_tok.clone(),
            |_| DeviceStateProbe::State("Booted".into()),
            |u| {
                reaped_shut.push(u.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(reaped, vec!["FAIL-SHUT-2"]);
        assert_eq!(reaped_shut, vec!["FAIL-SHUT-2"]);
    }
}

#[test]
fn boot_gate_lock_contention_respects_wait_secs_deadline() {
    use std::fs::OpenOptions;
    let tmp = TempDir::new().unwrap();
    let lock_path = tmp.path().join(".boot-gate.lock");
    let hold_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    assert!(xcloom_core::fs_safe::try_lock_file_exclusive(&hold_file).unwrap());

    let budget = SimPoolBudget {
        max_slim_slots: 4,
        max_concurrent_boots: 2,
        host_ram_gb: Some(32),
        source: SimPoolBudgetSource::Env,
    };
    let me = Some(std::process::id());

    // 1. The lock only guards bookkeeping, so even wait_secs = 0 waits for it, up to
    //    BOOT_GATE_LOCK_MIN_WAIT_SECS, with a progress line every 10s, then names the holder.
    let mut host = FakeHost {
        devices: vec![iphone("LOCKED-1", "iPhone 17", "Shutdown")],
        ..FakeHost::default()
    };
    let mut clock0 = ManualWaitClock::new(NOW, |_, _, _| {});
    let err0 = lease_simulator_with_budget_and_clock(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("LOCKED-1", me, 60),
        budget,
        &mut clock0,
    )
    .unwrap_err();
    let msg0 = format!("{err0:#}");
    assert!(
        msg0.contains("boot-gate lock") && msg0.contains("stayed busy for 120s"),
        "{msg0}"
    );
    assert!(msg0.contains("left no record"), "{msg0}");
    assert_eq!(
        clock0.elapsed,
        Duration::from_secs(BOOT_GATE_LOCK_MIN_WAIT_SECS)
    );
    assert_eq!(clock0.reports.len(), 11, "{:?}", clock0.reports);
    assert!(clock0.reports[0].starts_with("waiting for the simulator boot-gate lock"));
    assert!(clock0.reports[0].contains("10s of up to 120s"));

    // 2. A longer wait_secs bounds lock polling to that deadline via the injected clock.
    let mut clock2 = ManualWaitClock::new(NOW, |_, elapsed, now| {
        *now = NOW + elapsed.as_secs();
    });
    let mut req2 = LeaseRequest::new("LOCKED-1", me, 60);
    req2.wait_secs = 200;
    let err2 =
        lease_simulator_with_budget_and_clock(&mut host, tmp.path(), &req2, budget, &mut clock2)
            .unwrap_err();
    assert!(
        format!("{err2:#}").contains("timed out after waiting 200s"),
        "{err2:#}"
    );
    assert_eq!(clock2.elapsed, Duration::from_secs(200));

    // 3. When the lock is released during backoff, acquisition succeeds cleanly.
    let mut holder_opt = Some(hold_file);
    let mut clock3 = ManualWaitClock::new(NOW, move |attempt, elapsed, now| {
        *now = NOW + elapsed.as_secs();
        if attempt == 2
            && let Some(f) = holder_opt.take()
        {
            xcloom_core::fs_safe::unlock_file(&f);
        }
    });
    let mut req3 = LeaseRequest::new("LOCKED-1", me, 60);
    req3.wait_secs = 3;
    let leased =
        lease_simulator_with_budget_and_clock(&mut host, tmp.path(), &req3, budget, &mut clock3)
            .unwrap();
    assert_eq!(leased.udid, "LOCKED-1");
    assert_eq!(
        clock3.waits,
        vec![Duration::from_millis(50), Duration::from_millis(100)]
    );
}

#[test]
fn boot_gate_holder_record_names_a_live_holder_only() {
    let raw = "4242 xcloom test --engine xcodebuild\n";
    assert_eq!(
        describe_boot_gate_record(raw, |pid| pid == 4242),
        "held by pid 4242: xcloom test --engine xcodebuild"
    );
    let gone = describe_boot_gate_record(raw, |_| false);
    assert!(gone.contains("left no record"), "{gone}");
    assert!(describe_boot_gate_record("", |_| true).contains("left no record"));
}

#[test]
fn lease_owner_start_time_detects_pid_reuse_and_zombie_processes() {
    let my_pid = std::process::id();
    let real_start = process_start_time(my_pid);
    assert!(
        real_start.is_some(),
        "current process must report a kernel start time"
    );

    let active_lease = SimLease {
        udid: "START-TIME-1".into(),
        device_name: "iPhone 17".into(),
        runtime: "iOS.26.4".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: my_pid,
        owner_start_time: real_start,
        acquired_at_epoch_secs: NOW,
        heartbeat_at_epoch_secs: NOW,
        expires_at_epoch_secs: NOW + 600,
        ttl_secs: 600,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };
    assert_eq!(active_lease.state_at(NOW + 10), LeaseState::Active);

    // Simulated PID reuse: PID is still live (`my_pid`), but recorded start time differs.
    let reused_pid_lease = SimLease {
        owner_start_time: Some((1, 2)),
        ..active_lease.clone()
    };
    assert_eq!(
        reused_pid_lease.state_at(NOW + 10),
        LeaseState::OwnerExited,
        "mismatched owner_start_time must flag PID reuse as OwnerExited"
    );

    // Unreaped zombie child: exit without waiting, observe `OwnerExited` while still unreaped.
    let mut zombie = Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .spawn()
        .unwrap();
    let zpid = zombie.id();
    let zlease = SimLease {
        owner_pid: zpid,
        owner_start_time: None,
        ..active_lease
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_exited = false;
    while Instant::now() < deadline {
        if zlease.state_at(NOW + 10) == LeaseState::OwnerExited {
            saw_exited = true;
            break;
        }
        wait_briefly(Duration::from_millis(3));
    }
    let _ = zombie.wait();
    assert!(
        saw_exited,
        "unreaped zombie child must be detected as OwnerExited"
    );
}

#[test]
fn lease_watchdog_shell_locks_boot_gate_and_verifies_lease_identity() {
    use std::fs::OpenOptions;

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();

    let expired_a = SimLease {
        udid: "WD-RACE-0001".into(),
        device_name: "iPhone 17".into(),
        runtime: "iOS.26.4".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: 0,
        owner_start_time: None,
        acquired_at_epoch_secs: 100,
        heartbeat_at_epoch_secs: 100,
        expires_at_epoch_secs: 101,
        ttl_secs: 1,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        boot_token: Some("47001:1800000000".into()),
        ..SimLease::default()
    };

    std::thread::scope(|s| {
        // 1. Hold `.boot-gate.lock`, spawn watchdog for expired lease A, replace with active lease B,
        //    release lock -> watchdog must exit without invoking `$XCLOOM_BIN` or deleting lease B.
        s.spawn(|| {
            let dir1 = dir.join("case1");
            fs::create_dir_all(&dir1).unwrap();
            let reap_log1 = dir1.join("reap.log");
            let fake_xcloom1 = dir1.join("fake-xcloom.sh");
            xcloom_test_support::write_cached_stub_script(
                &fake_xcloom1,
                &format!("#!/bin/sh\necho \"$*\" >> \"{}\"\n", reap_log1.display()),
            );
            let udid_race = "WD-RACE-0001";
            let lease_path = write_lease_atomic(&dir1, &expired_a).unwrap();
            let lock_file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(dir1.join(".boot-gate.lock"))
                .unwrap();
            xcloom_core::fs_safe::lock_file_exclusive(&lock_file).unwrap();

            let mut wd = Command::new("/bin/sh")
                .args([
                    "-c",
                    WATCHDOG_SH,
                    "xcloom-sim-lease-watchdog",
                    &lease_path.to_string_lossy(),
                    udid_race,
                    "100",
                    "0",
                ])
                .env("XCLOOM_BIN", &fake_xcloom1)
                .env("XCLOOM_WATCHDOG_POLL_SECS", "0.02")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();

            let now = now_epoch_secs();
            let takeover_b = SimLease {
                acquired_at_epoch_secs: now,
                heartbeat_at_epoch_secs: now,
                expires_at_epoch_secs: now + 3600,
                ttl_secs: 3600,
                ..expired_a.clone()
            };
            write_lease_atomic(&dir1, &takeover_b).unwrap();
            xcloom_core::fs_safe::unlock_file(&lock_file);
            drop(lock_file);

            let status = wd.wait().unwrap();
            assert!(status.success());
            assert!(
                !reap_log1.exists(),
                "watchdog must not invoke reaper for a taken-over simulator"
            );
            assert_eq!(list_leases_in_dir(&dir1).unwrap(), vec![takeover_b]);
        });

        // 2. Expired `booted_by_xcloom: true` lease WITHOUT `$XCLOOM_BIN` MUST remain on disk
        //    for the token-verifying Rust reaper (never unverified raw `simctl shutdown`!).
        s.spawn(|| {
            let dir2 = dir.join("case2");
            fs::create_dir_all(&dir2).unwrap();
            let udid_exp = "WD-EXP-0002";
            let expired_own = SimLease {
                udid: udid_exp.into(),
                ..expired_a.clone()
            };
            let exp_path = write_lease_atomic(&dir2, &expired_own).unwrap();
            let status2 = Command::new("/bin/sh")
                .args([
                    "-c",
                    WATCHDOG_SH,
                    "xcloom-sim-lease-watchdog",
                    &exp_path.to_string_lossy(),
                    udid_exp,
                    "100",
                    "0",
                ])
                .env_remove("XCLOOM_BIN")
                .env("XCLOOM_WATCHDOG_POLL_SECS", "0.02")
                .status()
                .unwrap();
            assert!(status2.success());
            assert!(
                exp_path.is_file(),
                "booted_by_xcloom record must stay on disk for token-verified Rust reaper"
            );
        });

        // 3. Expired `booted_by_xcloom: true` lease WITH `$XCLOOM_BIN` invokes
        //    `$XCLOOM_BIN sim lease --reap-once` strictly OUTSIDE `.boot-gate.lock` with
        //    `XCLOOM_SIM_LEASE_DIR` set to the lease directory.
        s.spawn(|| {
            let dir3 = dir.join("case3");
            fs::create_dir_all(&dir3).unwrap();
            let udid_del = "WD-EXP-0003";
            let expired_own = SimLease {
                udid: udid_del.into(),
                ..expired_a.clone()
            };
            let exp_path = write_lease_atomic(&dir3, &expired_own).unwrap();
            let reap_log3 = dir3.join("reap.log");
            let fake_xcloom3 = dir3.join("fake-xcloom.sh");
            xcloom_test_support::write_cached_stub_script(
                &fake_xcloom3,
                &format!(
                    r#"#!/bin/sh
LOCK_FREE="no"
if /usr/bin/perl -e 'use Fcntl qw(:flock); open(my $fh, "+>>", $ARGV[0]) or exit 1; exit(flock($fh, LOCK_EX | LOCK_NB) ? 0 : 1);' "$XCLOOM_SIM_LEASE_DIR/.boot-gate.lock"; then
    LOCK_FREE="yes"
fi
echo "DIR=$XCLOOM_SIM_LEASE_DIR LOCK_FREE=$LOCK_FREE ARGS=$*" >> "{}"
"#,
                    reap_log3.display()
                ),
            );
            let status3 = Command::new("/bin/sh")
                .args([
                    "-c",
                    WATCHDOG_SH,
                    "xcloom-sim-lease-watchdog",
                    &exp_path.to_string_lossy(),
                    udid_del,
                    "100",
                    "0",
                ])
                .env("XCLOOM_BIN", &fake_xcloom3)
                .env("XCLOOM_WATCHDOG_POLL_SECS", "0.02")
                .status()
                .unwrap();
            assert!(status3.success());
            let logged = fs::read_to_string(&reap_log3).expect("reap delegation log");
            assert!(
                logged.contains("LOCK_FREE=yes") && logged.contains("ARGS=sim lease --reap-once"),
                "expected unlocked delegation to `sim lease --reap-once`, got: {logged}"
            );
            assert!(
                logged.contains(&format!("DIR={}", dir3.display())),
                "expected XCLOOM_SIM_LEASE_DIR to match lease dir, got: {logged}"
            );
        });

        // 4. Expired adopted lease (`booted_by_xcloom: false`) is unlinked cleanly without
        //    invoking `$XCLOOM_BIN`.
        s.spawn(|| {
            let dir4 = dir.join("case4");
            fs::create_dir_all(&dir4).unwrap();
            let udid_ad = "WD-ADOPT-0004";
            let adopted = SimLease {
                udid: udid_ad.into(),
                booted_by_xcloom: false,
                adopted: true,
                boot_token: None,
                ..expired_a.clone()
            };
            let ad_path = write_lease_atomic(&dir4, &adopted).unwrap();
            let reap_log4 = dir4.join("reap.log");
            let fake_xcloom4 = dir4.join("fake-xcloom.sh");
            xcloom_test_support::write_cached_stub_script(
                &fake_xcloom4,
                &format!("#!/bin/sh\necho \"$*\" >> \"{}\"\n", reap_log4.display()),
            );
            let status4 = Command::new("/bin/sh")
                .args([
                    "-c",
                    WATCHDOG_SH,
                    "xcloom-sim-lease-watchdog",
                    &ad_path.to_string_lossy(),
                    udid_ad,
                    "100",
                    "0",
                ])
                .env("XCLOOM_BIN", &fake_xcloom4)
                .env("XCLOOM_WATCHDOG_POLL_SECS", "0.02")
                .status()
                .unwrap();
            assert!(status4.success());
            assert!(!ad_path.exists(), "expired adopted lease must be unlinked");
            assert!(
                !reap_log4.exists(),
                "adopted lease cleanup must not invoke reaper"
            );
        });
    });
}

#[test]
fn smart_lease_prefers_latest_runtime_stock_iphone_and_honors_runtime_and_family_filters() {
    let mk = |udid: &str, name: &str, runtime: &str, dt: &str| SimulatorDevice {
        udid: udid.into(),
        name: name.into(),
        runtime: runtime.into(),
        state: "Shutdown".into(),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
        device_type_id: format!("com.apple.CoreSimulator.SimDeviceType.{dt}"),
    };
    let tmp = TempDir::new().unwrap();
    let mut host = FakeHost {
        devices: vec![
            mk(
                "CUSTOM-17P",
                "Halves Verify 17 Pro",
                "iOS.27.3",
                "iPhone-17-Pro",
            ),
            mk(
                "MATRIX-18P",
                "xcloom-matrix-sim 18 Pro",
                "iOS.27.3",
                "iPhone-18-Pro",
            ),
            mk(
                "OLD-17PM",
                "iPhone 17 Pro Max",
                "iOS.26.1",
                "iPhone-17-Pro-Max",
            ),
            mk(
                "DUO-27-2",
                "iPhone Duo",
                "iOS.27.2.iPhone19.4",
                "iPhone-Duo",
            ),
            mk("DUO-27-3", "iPhone Duo", "iOS.27.3", "iPhone-Duo"),
            mk("STOCK-17", "iPhone 17", "iOS.27.3", "iPhone-17"),
            mk("STOCK-18P", "iPhone 18 Pro", "iOS.27.3", "iPhone-18-Pro"),
        ],
        ..FakeHost::default()
    };

    // 1. Default `"iPhone"` prefers stock non-foldable latest-runtime flagship (`iPhone 18 Pro`, iOS 27.3)
    //    over custom-named devices, older runtimes, base models, and foldable Duo.
    let l1 = lease_simulator_with_cap(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("iPhone", None, 120),
        NOW,
        6,
    )
    .unwrap();
    assert_eq!(l1.udid, "STOCK-18P");

    // 2. Family alias `"iphone-duo"` prefers latest iOS 27.3 `iPhone Duo` over iOS 27.2.
    let l2 = lease_simulator_with_cap(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("iphone-duo", None, 120),
        NOW,
        6,
    )
    .unwrap();
    assert_eq!(l2.udid, "DUO-27-3");

    // 3. Explicit `--runtime 26.1` picks the matching iOS 26.1 simulator.
    let mut req_26 = LeaseRequest::new("iPhone", None, 120);
    req_26.runtime_filter = Some("26.1".into());
    let l3 = lease_simulator_with_cap(&mut host, tmp.path(), &req_26, NOW, 6).unwrap();
    assert_eq!(l3.udid, "OLD-17PM");

    // 4. `--min-os 27.3` + `"iPhone"` skips already-leased STOCK-18P and picks STOCK-17 (standard Apple)
    //    before custom-named simulators on iOS 27.3.
    let mut req_min = LeaseRequest::new("iPhone", None, 120);
    req_min.min_os = Some("27.3".into());
    let l4 = lease_simulator_with_cap(&mut host, tmp.path(), &req_min, NOW, 6).unwrap();
    assert_eq!(l4.udid, "STOCK-17");

    // 5. Unmatched `--runtime` returns an actionable fatal error listing installed runtimes.
    let mut req_miss = LeaseRequest::new("iPhone", None, 120);
    req_miss.runtime_filter = Some("99.0".into());
    let err = lease_simulator_with_cap(&mut host, tmp.path(), &req_miss, NOW, 6).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("--runtime 99.0") && msg.contains("iOS.27.3"),
        "{msg}"
    );
}

#[test]
fn device_type_exact_match_always_beats_longer_substring_even_when_booted_or_listed_first() {
    let tmp = TempDir::new().unwrap();
    let me = Some(std::process::id());
    let mk_sim = |udid: &str, name: &str, state: &str| SimulatorDevice {
        udid: udid.into(),
        name: name.into(),
        state: state.into(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
        device_type_id: format!(
            "com.apple.CoreSimulator.SimDeviceType.{}",
            name.replace(' ', "-")
        ),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
    };

    // `iPhone 18 Pro Max` appears FIRST AND is already booted/reusable, while `iPhone 18 Pro` is Shutdown.
    let mut host = FakeHost {
        devices: vec![
            mk_sim("MAX-18", "iPhone 18 Pro Max", "Shutdown"),
            mk_sim("PRO-18", "iPhone 18 Pro", "Shutdown"),
        ],
        ..FakeHost::default()
    };

    // Even if `iPhone 18 Pro Max` is already leased AND Booted (higher reuse rank), exact
    // `--device-type "iPhone 18 Pro"` MUST pick `PRO-18`, NEVER `MAX-18`!
    let leased_max = lease_simulator_with_cap(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("iPhone 18 Pro Max", me, 300),
        NOW,
        4,
    )
    .unwrap();
    assert_eq!(leased_max.udid, "MAX-18");
    host.devices[0].state = "Booted".into();

    let leased_pro = lease_simulator_with_cap(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("iPhone 18 Pro", me, 300),
        NOW,
        4,
    )
    .unwrap();
    assert_eq!(
        leased_pro.udid, "PRO-18",
        "exact match 'iPhone 18 Pro' must ALWAYS beat 'iPhone 18 Pro Max'"
    );
    assert_eq!(leased_pro.device_name, "iPhone 18 Pro");

    // If `iPhone 18 Pro` is leased by ANOTHER live PID (busy), requesting `"iPhone 18 Pro"` must
    // NOT silently fall back to `"iPhone 18 Pro Max"` — it must wait/fail with queue/TTL diagnostics!
    let tmp2 = TempDir::new().unwrap();
    let mut host2 = FakeHost {
        devices: vec![
            mk_sim("MAX-FREE", "iPhone 18 Pro Max", "Shutdown"),
            mk_sim("PRO-BUSY", "iPhone 18 Pro", "Booted"),
        ],
        ..FakeHost::default()
    };
    let busy_lease = SimLease {
        udid: "PRO-BUSY".into(),
        device_name: "iPhone 18 Pro".into(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: 1,
        owner_start_time: None,
        acquired_at_epoch_secs: NOW,
        heartbeat_at_epoch_secs: NOW,
        expires_at_epoch_secs: NOW + 120,
        ttl_secs: 120,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };
    std::fs::write(
        tmp2.path().join("PRO-BUSY.json"),
        serde_json::to_vec(&busy_lease).unwrap(),
    )
    .unwrap();
    let mut req_busy = LeaseRequest::new("iPhone 18 Pro", me, 60);
    req_busy.wait_secs = 0;
    let err = lease_simulator_with(&mut host2, tmp2.path(), &req_busy, NOW).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("active_leases=1") && msg.contains("nearest_lease_ttl=120s"),
        "expected queue/TTL diagnostics in busy error, got: {msg}"
    );
    assert!(
        host2.booted.is_empty(),
        "must NEVER silently boot 'iPhone 18 Pro Max' when exact 'iPhone 18 Pro' exists and is busy"
    );

    // Fallback when zero devices match exact: shortest matching device name wins even if longer name appears first.
    let tmp3 = TempDir::new().unwrap();
    let mut host3 = FakeHost {
        devices: vec![
            mk_sim("MAX-18", "iPhone 18 Pro Max", "Shutdown"),
            mk_sim("PRO-18", "iPhone 18 Pro", "Shutdown"),
        ],
        ..FakeHost::default()
    };
    let leased_sub = lease_simulator_with(
        &mut host3,
        tmp3.path(),
        &LeaseRequest::new("18 Pro", me, 60),
        NOW,
    )
    .unwrap();
    assert_eq!(
        leased_sub.udid, "PRO-18",
        "shortest matching name must win in non-exact fallback tier"
    );
}

#[test]
fn lease_timeout_reports_active_leases_nearest_ttl_and_wait_reason() {
    let tmp = TempDir::new().unwrap();
    let mut host = FakeHost {
        devices: vec![
            iphone("BUSY-1", "iPhone 17 #1", "Booted"),
            iphone("FREE-2", "iPhone 17 #2", "Shutdown"),
        ],
        ..FakeHost::default()
    };
    let active = SimLease {
        udid: "BUSY-1".into(),
        device_name: "iPhone 17 #1".into(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-26-1".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: 1,
        owner_start_time: None,
        acquired_at_epoch_secs: NOW,
        heartbeat_at_epoch_secs: NOW,
        expires_at_epoch_secs: NOW + 75,
        ttl_secs: 75,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };
    std::fs::write(
        tmp.path().join("BUSY-1.json"),
        serde_json::to_vec(&active).unwrap(),
    )
    .unwrap();

    // 1) Pool capacity cap (1 slim slot) exhausted -> reports `pool capacity`, `active_leases=1`, `nearest_lease_ttl=75s`.
    let mut req = LeaseRequest::new("iPhone", Some(std::process::id()), 60);
    req.wait_secs = 2;
    let budget = SimPoolBudget {
        max_slim_slots: 1,
        max_concurrent_boots: 2,
        host_ram_gb: Some(16),
        source: SimPoolBudgetSource::Env,
    };
    let mut fake_clock = ManualWaitClock::new(NOW, |_, _, _| {});
    let err =
        lease_simulator_with_budget_and_clock(&mut host, tmp.path(), &req, budget, &mut fake_clock)
            .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("timed out after waiting 2s")
            && msg.contains("waiting on pool capacity")
            && msg.contains("active_leases=1")
            && msg.contains("nearest_lease_ttl=75s"),
        "missing pool capacity / TTL diagnostics: {msg}"
    );

    // 2) Boot gate saturated by a stock boot (2 boot permits) -> reports `boot gate` AND
    //    `active_boot_permits=2/2` (summing boot_permits, not counting 1 slot as 1/2!), while
    //    ignoring unrelated adopted leases in pool-capacity `active_leases` / `nearest_lease_ttl`.
    let adopted_other = SimLease {
        udid: "ADOPTED-9".into(),
        device_name: "iPhone 17 #9".into(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-26-1".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: 1,
        owner_start_time: None,
        acquired_at_epoch_secs: NOW,
        heartbeat_at_epoch_secs: NOW,
        expires_at_epoch_secs: NOW + 10,
        ttl_secs: 10,
        reaper_pid: None,
        booted_by_xcloom: false,
        adopted: true,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };
    std::fs::write(
        tmp.path().join("ADOPTED-9.json"),
        serde_json::to_vec(&adopted_other).unwrap(),
    )
    .unwrap();
    let _boot_slot = try_acquire_boot_slot_in_dir(tmp.path(), "INFLIGHT-BOOT", false, 2, NOW)
        .expect("acquire stock boot slot (2 permits)");
    let boot_budget = SimPoolBudget {
        max_slim_slots: 6,
        max_concurrent_boots: 2,
        host_ram_gb: Some(16),
        source: SimPoolBudgetSource::Env,
    };
    let mut fake_clock2 = ManualWaitClock::new(NOW, |_, _, _| {});
    let boot_err = lease_simulator_with_budget_and_clock(
        &mut host,
        tmp.path(),
        &req,
        boot_budget,
        &mut fake_clock2,
    )
    .unwrap_err();
    let boot_msg = format!("{boot_err:#}");
    assert!(
        boot_msg.contains("waiting on boot gate")
            && boot_msg.contains("active_boot_permits=2/2")
            && boot_msg.contains("active_leases=1")
            && boot_msg.contains("nearest_lease_ttl=75s"),
        "missing boot_permits sum / slot-consuming lease filtering: {boot_msg}"
    );
}

#[test]
fn exact_device_type_with_mismatched_runtime_fails_instead_of_leaking_longer_sibling() {
    let tmp = TempDir::new().unwrap();
    let me = Some(std::process::id());
    let mk_rt = |udid: &str, name: &str, rt: &str, state: &str| SimulatorDevice {
        udid: udid.into(),
        name: name.into(),
        state: state.into(),
        runtime: rt.into(),
        device_type_id: format!(
            "com.apple.CoreSimulator.SimDeviceType.{}",
            name.replace(' ', "-")
        ),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
    };
    let mut host = FakeHost {
        devices: vec![
            mk_rt("PRO-26", "iPhone 18 Pro", "iOS.26.2", "Shutdown"),
            mk_rt("MAX-27", "iPhone 18 Pro Max", "iOS.27.3", "Shutdown"),
        ],
        ..FakeHost::default()
    };

    // Exact `"iPhone 18 Pro"` exists only on iOS 26.2; asking for `--runtime 27.3` MUST fail
    // clearly rather than silently leasing `"iPhone 18 Pro Max"`!
    let mut req = LeaseRequest::new("iPhone 18 Pro", me, 60);
    req.runtime_filter = Some("27.3".into());
    let err = lease_simulator_with(&mut host, tmp.path(), &req, NOW).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("iPhone 18 Pro") && msg.contains("--runtime 27.3") && msg.contains("iOS.26.2"),
        "expected clear exact-model runtime mismatch error, got: {msg}"
    );
    assert!(host.booted.is_empty());

    // In non-exact fallback (`"18 Pro"`), a newer runtime beats cold-booting a shorter older device.
    let mut req_sub = LeaseRequest::new("18 Pro", me, 60);
    req_sub.wait_secs = 0;
    let leased = lease_simulator_with(&mut host, tmp.path(), &req_sub, NOW).unwrap();
    assert_eq!(
        leased.udid, "MAX-27",
        "newer runtime (iOS 27.3) should beat older runtime (iOS 26.2) in non-exact fallback"
    );

    // Release refuses a caller that does not hold the lease and keeps the record.
    let refused = release_lease_with(
        &mut host,
        tmp.path(),
        "MAX-27",
        true,
        &Caller::Token(LeaseToken::generate()),
        NOW + 1,
    )
    .unwrap_err();
    assert!(
        format!("{refused:#}").contains("refusing to release"),
        "{refused:#}"
    );
    assert!(read_lease_for_udid_in_dir(tmp.path(), "MAX-27")
        .unwrap()
        .is_some());
    let allowed = release_lease_with(
        &mut host,
        tmp.path(),
        "MAX-27",
        true,
        &Caller::Token(leased.token.clone()),
        NOW + 1,
    )
    .unwrap();
    assert!(allowed.released && allowed.shut_down);
}

#[test]
fn keep_sim_detach_and_owner_transfer_survive_reap_after_transient_owner_exits() {
    let tmp = TempDir::new().unwrap();
    let mk_rt = |udid: &str, name: &str, rt: &str, state: &str| SimulatorDevice {
        udid: udid.into(),
        name: name.into(),
        state: state.into(),
        runtime: rt.into(),
        device_type_id: format!(
            "com.apple.CoreSimulator.SimDeviceType.{}",
            name.replace(' ', "-")
        ),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
    };
    let mut host = FakeHost {
        devices: vec![
            mk_rt("KEEP-1", "iPhone 18 Pro", "iOS.27.3", "Shutdown"),
            mk_rt("KEEP-2", "iPhone 18 Pro", "iOS.27.3", "Shutdown"),
        ],
        ..FakeHost::default()
    };

    // 1. Acquire a lease as a transient owner (`owner_pid = 999_999` dead PID simulating exited shell).
    let req1 = LeaseRequest::new("KEEP-1", Some(999_999), 900);
    let lease1 = lease_simulator_with(&mut host, tmp.path(), &req1, NOW).unwrap();
    assert!(lease1.booted_by_xcloom);
    let id1 = Caller::Token(lease1.token.clone());

    // Detaching with `shutdown = false` (`xcloom run --keep-sim` default) removes the lease file
    // without shutting down the simulator, so subsequent `reap` leaves it running!
    let detached =
        release_lease_with(&mut host, tmp.path(), "KEEP-1", false, &id1, NOW + 1).unwrap();
    assert!(detached.released);
    assert!(!detached.shut_down);
    assert!(host.shut_down.is_empty());

    let mut reaped_shutdowns: Vec<String> = Vec::new();
    let reap_after_detach = reap_expired_leases_in_dir(tmp.path(), NOW + 10, |u| {
        reaped_shutdowns.push(u.to_string());
        Ok(())
    })
    .unwrap();
    assert!(
        reap_after_detach.is_empty() && reaped_shutdowns.is_empty(),
        "reaper must not kill a detached --keep-sim simulator: {reap_after_detach:?}"
    );

    // 2. Acquire a second lease (owned by this live run, like `xcloom run`) and rebind it via
    //    `--keep-sim --owner-pid <live_pid>`; the token stays valid after the transfer.
    let req2 = LeaseRequest::new("KEEP-2", Some(std::process::id()), 900);
    let lease2 = lease_simulator_with(&mut host, tmp.path(), &req2, NOW).unwrap();
    let id2 = Caller::Token(lease2.token.clone());
    let live_pid = std::process::id();
    let rebound = transfer_lease_owner_with(
        &mut host,
        tmp.path(),
        "KEEP-2",
        &id2,
        live_pid,
        Some(900),
        NOW + 1,
    )
    .unwrap();
    assert_eq!(rebound.owner_pid, live_pid);

    // Invalid owner PIDs (0, 1, > i32::MAX, dead) must all be rejected cleanly.
    assert_eq!(rebound.token, lease2.token);
    let new_id2 = Caller::Token(rebound.token.clone());
    for bad_pid in [0u32, 1u32, (i32::MAX as u32) + 1, 999_997u32] {
        assert!(
            transfer_lease_owner_with(
                &mut host,
                tmp.path(),
                "KEEP-2",
                &new_id2,
                bad_pid,
                Some(900),
                NOW + 2,
            )
            .is_err(),
            "expected rejection for bad_pid={bad_pid}"
        );
    }

    // Reaper sees active live owner -> simulator stays running!
    let reap_after_transfer = reap_expired_leases_in_dir(tmp.path(), NOW + 10, |u| {
        reaped_shutdowns.push(u.to_string());
        Ok(())
    })
    .unwrap();
    assert!(
        reap_after_transfer.is_empty() && reaped_shutdowns.is_empty(),
        "reaper must not kill a --keep-sim simulator rebound to a live --owner-pid: {reap_after_transfer:?}"
    );
}

/// Keys of a `disabled.plist` on disk.
fn plist_keys(path: &Path) -> plist::Dictionary {
    xcloom_core::plist_ext::read_plist_preserving_format(path)
        .unwrap()
        .0
}

/// Keys of `disabled.plist` bytes.
fn plist_keys_of(bytes: &[u8]) -> plist::Dictionary {
    plist::Value::from_reader(std::io::Cursor::new(bytes))
        .unwrap()
        .into_dictionary()
        .unwrap()
}

/// `xcloom run` keeps its simulator for `hot --reload` with a TTL-only lease: it outlives the
/// `run` process, each renewal (a reload) moves the deadline, and once idle past the TTL the
/// reaper shuts the device down, so the simulator is never orphaned.
#[test]
fn kept_run_simulator_lease_lives_by_idle_ttl_and_is_reaped_after_it() {
    let tmp = TempDir::new().unwrap();
    let mut host = FakeHost {
        devices: vec![iphone("KEEP-TTL", "iPhone 17", "Shutdown")],
        ..FakeHost::default()
    };
    // Leased by the running command, as `xcloom run` does.
    let lease = lease_simulator_with(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("KEEP-TTL", Some(std::process::id()), 900),
        NOW,
    )
    .unwrap();
    assert!(lease.booted_by_xcloom);
    let me = Caller::Token(lease.token.clone());
    let watchdogs_before = host.watchdogs;

    let kept =
        detach_lease_to_ttl_with(&mut host, tmp.path(), "KEEP-TTL", &me, 1800, NOW + 1).unwrap();
    assert_eq!(
        kept.owner_pid, 0,
        "a kept lease must not depend on the exited run"
    );
    assert_eq!(kept.token, lease.token);
    assert_eq!(kept.ttl_secs, 1800);
    assert_eq!(kept.expires_at_epoch_secs, NOW + 1 + 1800);
    assert_eq!(
        host.watchdogs,
        watchdogs_before + 1,
        "a reaper must track the kept lease"
    );

    // Without the token nobody else can take it over.
    assert!(detach_lease_to_ttl_with(
        &mut host,
        tmp.path(),
        "KEEP-TTL",
        &Caller::Pid(1),
        60,
        NOW + 2
    )
    .is_err());

    let mut shut: Vec<String> = Vec::new();
    let keep_tok = lease.boot_token.clone();
    let reap = |now: u64, shut: &mut Vec<String>| {
        reap_expired_leases_in_dir_with_probes(
            tmp.path(),
            now,
            |_| keep_tok.clone(),
            |_| DeviceStateProbe::State("Booted".into()),
            |u| {
                shut.push(u.to_string());
                Ok(())
            },
        )
        .unwrap()
    };
    assert!(reap(NOW + 1000, &mut shut).is_empty());

    // A reload renews it: the idle clock restarts.
    let renewed = renew_lease_in_dir(tmp.path(), "KEEP-TTL", None, &me, NOW + 1500).unwrap();
    assert_eq!(renewed.expires_at_epoch_secs, NOW + 1500 + 1800);
    assert!(reap(NOW + 1500 + 1799, &mut shut).is_empty() && shut.is_empty());

    // Idle past the TTL: the reaper shuts the simulator down and removes the lease.
    assert_eq!(
        reap(NOW + 1500 + 1800, &mut shut),
        vec!["KEEP-TTL".to_string()]
    );
    assert_eq!(shut, vec!["KEEP-TTL".to_string()]);
    assert!(list_leases_in_dir(tmp.path()).unwrap().is_empty());
}

#[test]
fn lease_pool_never_shuts_down_foreign_simulator_when_preboot_launchd_sim_raced_in() {
    let tmp = TempDir::new().unwrap();
    let mut host = FakeHost {
        devices: vec![iphone("FOREIGN-RACE", "iPhone 17", "Shutdown")],
        pre_boot_instance: Some(crate::boot::SimBootInstanceInfo {
            pid: 99999,
            token: "99999:Mon Dec  7 12:00:00 2026".into(),
            start_unix_sec: Some(1_796_644_800),
        }),
        ..FakeHost::default()
    };
    let err = lease_simulator_with(
        &mut host,
        tmp.path(),
        &LeaseRequest::new("FOREIGN-RACE", Some(std::process::id()), 900),
        NOW,
    )
    .expect_err("foreign launchd_sim race must fail lease acquisition");
    assert!(format!("{err:#}").contains("was already booted"), "{err:#}");
    assert!(
        host.booted.is_empty(),
        "must not invoke boot when launchd_sim is already running"
    );
    assert!(
        host.shut_down.is_empty(),
        "must never shut down a simulator booted by another process"
    );
    assert!(
        list_leases_in_dir(tmp.path()).unwrap().is_empty(),
        "provisional lease must be cleaned up"
    );
}

#[test]
fn pool_lease_captures_boot_token_and_reaper_skips_rebooted_foreign_simulator() {
    use crate::boot::SimBootInstanceInfo;
    use std::collections::BTreeMap;

    struct BootTokenHost {
        devices: Vec<SimulatorDevice>,
        live_tokens: BTreeMap<String, SimBootInstanceInfo>,
        next_pid: u32,
        booted: Vec<String>,
        shut_down: Vec<String>,
        resets: Vec<String>,
    }

    impl BootTokenHost {
        fn new(devices: Vec<SimulatorDevice>) -> Self {
            Self {
                devices,
                live_tokens: BTreeMap::new(),
                next_pid: 41_000,
                booted: Vec::new(),
                shut_down: Vec::new(),
                resets: Vec::new(),
            }
        }

        fn mint_instance(&mut self, sec_offset: u32) -> SimBootInstanceInfo {
            let pid = self.next_pid;
            self.next_pid += 1;
            SimBootInstanceInfo {
                token: format!("{pid}:Fri Dec 11 05:00:{sec_offset:02} 2026"),
                pid,
                start_unix_sec: Some(NOW + u64::from(sec_offset)),
            }
        }
    }

    impl SimHost for BootTokenHost {
        fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>> {
            Ok(self.devices.clone())
        }
        fn boot(&mut self, dev: &SimulatorDevice, _slim: bool) -> Result<()> {
            self.booted.push(dev.udid.clone());
            if let Some(d) = self.devices.iter_mut().find(|d| d.udid == dev.udid) {
                d.state = "Booted".into();
            }
            let info = self.mint_instance(self.booted.len() as u32);
            self.live_tokens.insert(dev.udid.clone(), info);
            Ok(())
        }
        fn shutdown(&mut self, udid: &str) -> Result<()> {
            self.shut_down.push(udid.to_string());
            if let Some(d) = self.devices.iter_mut().find(|d| d.udid == udid) {
                d.state = "Shutdown".into();
            }
            self.live_tokens.remove(udid);
            Ok(())
        }
        fn spawn_watchdog(&mut self, _lease_path: &Path, _lease: &SimLease) -> Option<u32> {
            None
        }
        fn disabled_slim_categories(&mut self, _udid: &str) -> Vec<String> {
            Vec::new()
        }
        fn reset_to_clean_baseline(&mut self, udid: &str) -> crate::device_state::ResetReport {
            self.resets.push(udid.to_string());
            crate::device_state::ResetReport::default()
        }
        fn sim_boot_instance_info(&mut self, udid: &str) -> Option<SimBootInstanceInfo> {
            self.live_tokens.get(udid).cloned()
        }
    }

    // 0. Pure canonical decision matrix matches the TLA+ model.
    assert_eq!(
        decide_boot_token_shutdown(false, Some("1:t1"), Some("1:t1"), true),
        BootTokenShutdownDecision::SkipMismatchOrForeign
    );
    assert_eq!(
        decide_boot_token_shutdown(true, Some("1:t1"), Some("1:t1"), false),
        BootTokenShutdownDecision::Shutdown
    );
    assert_eq!(
        decide_boot_token_shutdown(true, Some("1:t1"), Some("2:t2"), true),
        BootTokenShutdownDecision::SkipMismatchOrForeign
    );
    assert_eq!(
        decide_boot_token_shutdown(true, Some("1:t1"), None, true),
        BootTokenShutdownDecision::SkipTokenUnavailable
    );
    assert_eq!(
        decide_boot_token_shutdown(true, None, None, false),
        BootTokenShutdownDecision::SkipMismatchOrForeign
    );
    assert_eq!(
        decide_boot_token_shutdown(true, None, None, true),
        BootTokenShutdownDecision::Shutdown
    );

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let me = Some(std::process::id());
    let mut host = BootTokenHost::new(vec![
        iphone("REBOOT-REAP-1", "iPhone 18 A", "Shutdown"),
        iphone("REBOOT-TAKEOVER-2", "iPhone 18 B", "Shutdown"),
        iphone("REBOOT-RELEASE-3", "iPhone 18 C", "Shutdown"),
        iphone("UNAVAIL-REAP-4", "iPhone 18 D", "Shutdown"),
        iphone("MATCH-REAP-5", "iPhone 18 E", "Shutdown"),
    ]);

    // 1. Pool cold boot MUST capture and persist the post-boot launchd_sim `boot_token`.
    let l1 = lease_simulator_with_cap(
        &mut host,
        dir,
        &LeaseRequest::new("REBOOT-REAP-1", me, 60),
        NOW,
        8,
    )
    .unwrap();
    let tok1 = host
        .live_tokens
        .get("REBOOT-REAP-1")
        .expect("boot minted token")
        .token
        .clone();
    assert!(l1.booted_by_xcloom);
    assert_eq!(
        l1.boot_token.as_deref(),
        Some(tok1.as_str()),
        "pool cold boot must persist post-boot launchd_sim boot_token"
    );
    let persisted1 = read_lease_for_udid_in_dir(dir, "REBOOT-REAP-1")
        .unwrap()
        .expect("lease on disk");
    assert_eq!(persisted1.boot_token.as_deref(), Some(tok1.as_str()));

    // Foreign user shuts down REBOOT-REAP-1 and reboots it -> live launchd_sim token changes.
    let foreign_tok = SimBootInstanceInfo {
        token: "88888:Fri Dec 11 05:09:00 2026".into(),
        pid: 88_888,
        start_unix_sec: Some(NOW + 200),
    };
    host.live_tokens.insert("REBOOT-REAP-1".into(), foreign_tok);

    // 2. Expired pool reaper MUST NOT shut down the foreign/rebooted simulator; cleans stale record.
    let mut reaped_shutdowns = Vec::new();
    let live_snapshot = host.live_tokens.clone();
    let reaped = reap_expired_leases_in_dir_with_token_probe(
        dir,
        NOW + 300,
        |u| live_snapshot.get(u).map(|i| i.token.clone()),
        |u| {
            reaped_shutdowns.push(u.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(reaped, vec!["REBOOT-REAP-1"]);
    assert!(
        reaped_shutdowns.is_empty(),
        "reaper must NEVER shut down a simulator whose live boot_token changed: {reaped_shutdowns:?}"
    );
    assert!(list_leases_in_dir(dir).unwrap().is_empty());

    // 3. Pool takeover MUST NOT hijack a lapsed lease whose simulator was rebooted by someone else.
    let l2 = lease_simulator_with_cap(
        &mut host,
        dir,
        &LeaseRequest::new("REBOOT-TAKEOVER-2", me, 60),
        NOW,
        8,
    )
    .unwrap();
    assert!(l2.boot_token.is_some());
    let resets_before = host.resets.len();
    host.live_tokens.insert(
        "REBOOT-TAKEOVER-2".into(),
        SimBootInstanceInfo {
            token: "88889:Fri Dec 11 05:10:00 2026".into(),
            pid: 88_889,
            start_unix_sec: Some(NOW + 210),
        },
    );
    let err = lease_simulator_with_cap(
        &mut host,
        dir,
        &LeaseRequest::new("REBOOT-TAKEOVER-2", me, 60),
        NOW + 300,
        8,
    )
    .expect_err("rebooted foreign simulator must not be taken over without --adopt");
    assert!(
        format!("{err:#}").contains("--adopt"),
        "expected foreign --adopt refusal, got: {err:#}"
    );
    assert_eq!(
        host.resets.len(),
        resets_before,
        "must not reset a foreign rebooted simulator"
    );
    let _ = fs::remove_file(dir.join("REBOOT-TAKEOVER-2.json"));

    // 4. Pool release with `--shutdown` MUST NOT shut down a simulator rebooted by someone else.
    let l3 = lease_simulator_with_cap(
        &mut host,
        dir,
        &LeaseRequest::new("REBOOT-RELEASE-3", me, 60),
        NOW,
        8,
    )
    .unwrap();
    assert!(l3.boot_token.is_some());
    host.live_tokens.insert(
        "REBOOT-RELEASE-3".into(),
        SimBootInstanceInfo {
            token: "88890:Fri Dec 11 05:11:00 2026".into(),
            pid: 88_890,
            start_unix_sec: Some(NOW + 220),
        },
    );
    let rel = release_lease_with(
        &mut host,
        dir,
        "REBOOT-RELEASE-3",
        true,
        &Caller::Token(l3.token.clone()),
        NOW + 5,
    )
    .unwrap();
    assert!(rel.released);
    assert!(
        !rel.shut_down,
        "release --shutdown must skip shutdown when live boot_token changed"
    );
    assert!(rel.kept_running_reason.is_some());
    assert!(
        host.shut_down.is_empty(),
        "host.shutdown must not be called on rebooted simulator: {:?}",
        host.shut_down
    );

    // 5. Unavailable live token fails closed (0 shutdowns) AND preserves the lease record while
    //    the simulator is still `Booted` (transient `ps` failure); once confirmed `Shutdown`,
    //    the stale record is removed with 0 shutdowns, while exact matching token DOES shut down.
    let l4 = lease_simulator_with_cap(
        &mut host,
        dir,
        &LeaseRequest::new("UNAVAIL-REAP-4", me, 60),
        NOW,
        8,
    )
    .unwrap();
    let l5 = lease_simulator_with_cap(
        &mut host,
        dir,
        &LeaseRequest::new("MATCH-REAP-5", me, 60),
        NOW,
        8,
    )
    .unwrap();
    assert!(l4.boot_token.is_some() && l5.boot_token.is_some());
    host.live_tokens.remove("UNAVAIL-REAP-4");

    let live_snapshot2 = host.live_tokens.clone();
    let mut shut2 = Vec::new();
    let reaped2 = reap_expired_leases_in_dir_with_probes(
        dir,
        NOW + 300,
        |u| live_snapshot2.get(u).map(|i| i.token.clone()),
        |_| DeviceStateProbe::State("Booted".into()),
        |u| {
            shut2.push(u.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        reaped2,
        vec!["MATCH-REAP-5"],
        "transient probe failure on still-Booted UNAVAIL-REAP-4 must preserve its lease record"
    );
    assert_eq!(
        shut2,
        vec!["MATCH-REAP-5"],
        "only the token-verified XCLoom boot instance may be shut down"
    );
    let kept_unavail = read_lease_for_udid_in_dir(dir, "UNAVAIL-REAP-4")
        .unwrap()
        .expect("UNAVAIL-REAP-4 lease record must be preserved while simulator is Booted");
    assert!(
        kept_unavail.shutting_down.is_none(),
        "preserved record must have shutting_down cleared so the next sweep retries"
    );

    // Once CoreSimulator confirms UNAVAIL-REAP-4 is Shutdown, the stale record is removed cleanly.
    let mut shut3 = Vec::new();
    let reaped3 = reap_expired_leases_in_dir_with_probes(
        dir,
        NOW + 305,
        |u| live_snapshot2.get(u).map(|i| i.token.clone()),
        |_| DeviceStateProbe::State("Shutdown".into()),
        |u| {
            shut3.push(u.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(reaped3, vec!["UNAVAIL-REAP-4"]);
    assert!(
        shut3.is_empty(),
        "already-Shutdown device needs 0 shutdowns"
    );
    assert!(list_leases_in_dir(dir).unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn guard_cleanup_marks_shutting_down_and_pool_never_takes_over_dying_guard_lease() {
    use std::fs::OpenOptions;

    struct GateDropGuard(PathBuf);
    impl Drop for GateDropGuard {
        fn drop(&mut self) {
            let _ = fs::write(&self.0, b"go");
        }
    }

    let td = TempDir::new().expect("tempdir");
    let dir = td.path();
    let udid = "DEAD0000-0000-4000-8000-0000000000F1";
    let tok = "31001:Fri Dec 11 05:15:00 2026";
    let state_file = dir.join(format!("{udid}.json"));
    let dead_owner = dead_pid();
    let dead_wd = dead_pid();

    write_state(
        &state_file,
        &StateRec {
            pid: dead_owner,
            lease_id: "guard-takeover-race-1".to_string(),
            udid: udid.to_string(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: NOW - 30,
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some(tok.to_string()),
            owner_start_time: Some((1_700_000_000, 1)),
            watchdog_pid: Some(dead_wd),
            watchdog_start_time: Some((1_700_000_000, 2)),
        },
    )
    .unwrap();

    // 1. Even before guard cleanup marks `shutting_down` (with live launchd_sim matching `tok`
    //    and `<UDID>.lock` still held by the dying guard's cleanup actor), a pool request MUST NOT
    //    take over a lapsed guard lease's booted simulator (would race with watchdog or
    //    `reclaim_stale_leases_in_dir`).
    let held_guard_flock = match SimLeaseFileLock::try_acquire_in_dir(dir, udid).unwrap() {
        SimLeaseLockAttempt::Acquired(l) => l,
        SimLeaseLockAttempt::Busy => panic!("expected free per-UDID flock before guard cleanup"),
    };
    let mut host = FakeHost {
        devices: vec![iphone(udid, "iPhone 18 Pro", "Booted")],
        pre_boot_instance: Some(crate::boot::SimBootInstanceInfo {
            token: tok.to_string(),
            pid: 31_001,
            start_unix_sec: Some(NOW - 20),
        }),
        ..FakeHost::default()
    };
    let err_before = lease_simulator_with_cap(
        &mut host,
        dir,
        &LeaseRequest::new(udid, Some(std::process::id()), 120),
        NOW,
        8,
    )
    .expect_err("pool must never TakeOverXcloomBooted a lapsed guard lease");
    assert!(
        format!("{err_before:#}").contains("leased or booting"),
        "expected transitioning/busy refusal, got: {err_before:#}"
    );
    assert!(
        read_lease_for_udid_in_dir(dir, udid)
            .unwrap()
            .is_some_and(|l| l.guard.is_some()),
        "guard record must stay intact on disk"
    );
    drop(held_guard_flock);

    // 2. Concurrent mid-shutdown race: pause `reclaim_stale_leases_in_dir` inside its gated
    //    shutdown script and assert `shutting_down` is persisted, `.boot-gate.lock` is free,
    //    and a concurrent pool lease attempt cannot steal the simulator mid-shutdown.
    let started_marker = dir.join("shutdown_started.marker");
    let release_gate = dir.join("allow_finish.marker");
    let _gate_guard = GateDropGuard(release_gate.clone());
    let shutdown_log = dir.join("shutdown.log");
    let token_probe = dir.join("probe_token.sh");
    let gated_shutdown = dir.join("gated_shutdown.sh");

    write_cached_lease_test_script(&token_probe, &format!("#!/bin/sh\necho '{tok}'\n"));
    write_cached_lease_test_script(
        &gated_shutdown,
        &format!(
            "#!/bin/sh\necho STARTED > '{}'\ni=0\nwhile [ ! -f '{}' ] && [ \"$i\" -lt 500 ]; do /bin/sleep 0.01; i=$((i + 1)); done\necho \"$1\" >> '{}'\n",
            started_marker.display(),
            release_gate.display(),
            shutdown_log.display()
        ),
    );

    let dir_bg = dir.to_path_buf();
    let tp_bg = token_probe.clone();
    let sd_bg = gated_shutdown.clone();
    let handle = thread::spawn(move || {
        reclaim_stale_leases_in_dir(&dir_bg, None, Some(&tp_bg), Some(&sd_bg))
    });

    assert!(
        wait_for_non_empty_file(&started_marker, Duration::from_secs(15)),
        "reclaim_stale_leases_in_dir must start shutdown"
    );

    // During shutdown: record MUST be marked `shutting_down`, and `.boot-gate.lock` MUST be free.
    let mid_rec = read_lease_for_udid_in_dir(dir, udid)
        .unwrap()
        .expect("guard record kept while shutdown is in progress");
    assert!(
        mid_rec.shutting_down.is_some() && mid_rec.shutdown_in_progress(),
        "guard cleanup must mark shutting_down under .boot-gate.lock before running shutdown"
    );
    let gate_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".boot-gate.lock"))
        .unwrap();
    assert!(
        xcloom_core::fs_safe::try_lock_file_exclusive(&gate_file).unwrap(),
        "guard cleanup must release .boot-gate.lock before running shutdown"
    );
    xcloom_core::fs_safe::unlock_file(&gate_file);
    drop(gate_file);

    // Concurrent pool acquisition MUST fail while guard cleanup holds `shutting_down`.
    let err_mid = lease_simulator_with_cap(
        &mut host,
        dir,
        &LeaseRequest::new(udid, Some(std::process::id()), 120),
        NOW,
        8,
    )
    .expect_err("pool must never take over simulator while guard cleanup is shutting it down");
    assert!(
        format!("{err_mid:#}").contains("leased or booting"),
        "expected transitioning refusal during shutdown, got: {err_mid:#}"
    );

    // Unblock shutdown and confirm clean completion.
    fs::write(&release_gate, b"go").unwrap();
    let reclaimed = handle.join().expect("reclaim thread panicked");
    assert_eq!(reclaimed, 1, "reclaim must finish and count 1 shutdown");
    assert_eq!(fs::read_to_string(&shutdown_log).unwrap().trim(), udid);
    assert!(
        !state_file.exists(),
        "guard record must be unlinked after shutdown succeeds"
    );
}

#[test]
fn pool_cold_boot_polls_boot_token_and_schema_v3_fails_closed_without_token() {
    use crate::boot::SimBootInstanceInfo;

    struct DelayedTokenHost {
        devices: Vec<SimulatorDevice>,
        /// Number of post-boot `sim_boot_instance_info` calls that return `None` before returning
        /// `Some(token)` (`None` means never return a token).
        post_boot_misses_before_hit: Option<usize>,
        post_boot_probes: usize,
        booted_flag: bool,
        shut_down: Vec<String>,
        resets: Vec<String>,
        minted_token: String,
    }

    impl SimHost for DelayedTokenHost {
        fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>> {
            Ok(self.devices.clone())
        }
        fn boot(&mut self, dev: &SimulatorDevice, _slim: bool) -> Result<()> {
            self.booted_flag = true;
            if let Some(d) = self.devices.iter_mut().find(|d| d.udid == dev.udid) {
                d.state = "Booted".into();
            }
            Ok(())
        }
        fn shutdown(&mut self, udid: &str) -> Result<()> {
            self.shut_down.push(udid.to_string());
            self.booted_flag = false;
            if let Some(d) = self.devices.iter_mut().find(|d| d.udid == udid) {
                d.state = "Shutdown".into();
            }
            Ok(())
        }
        fn spawn_watchdog(&mut self, _lease_path: &Path, _lease: &SimLease) -> Option<u32> {
            None
        }
        fn disabled_slim_categories(&mut self, _udid: &str) -> Vec<String> {
            Vec::new()
        }
        fn reset_to_clean_baseline(&mut self, udid: &str) -> crate::device_state::ResetReport {
            self.resets.push(udid.to_string());
            crate::device_state::ResetReport::default()
        }
        fn sim_boot_instance_info(&mut self, _udid: &str) -> Option<SimBootInstanceInfo> {
            if !self.booted_flag {
                return None;
            }
            let idx = self.post_boot_probes;
            self.post_boot_probes += 1;
            match self.post_boot_misses_before_hit {
                Some(misses) if idx >= misses => Some(SimBootInstanceInfo {
                    token: self.minted_token.clone(),
                    pid: 61_001,
                    start_unix_sec: Some(NOW),
                }),
                _ => None,
            }
        }
    }

    let budget = SimPoolBudget {
        max_slim_slots: 4,
        max_concurrent_boots: 2,
        host_ram_gb: Some(32),
        source: SimPoolBudgetSource::Env,
    };
    let me = Some(std::process::id());

    // (a) Bounded polling succeeds when launchd_sim appears on attempt 4 (zero wall-clock sleep).
    {
        let tmp = TempDir::new().unwrap();
        let mut host = DelayedTokenHost {
            devices: vec![iphone("POLL-OK-1", "iPhone 18 Pro", "Shutdown")],
            post_boot_misses_before_hit: Some(3),
            post_boot_probes: 0,
            booted_flag: false,
            shut_down: Vec::new(),
            resets: Vec::new(),
            minted_token: format!("61001:{NOW}"),
        };
        let mut clock = ManualWaitClock::new(NOW, |_, _, _| {});
        let lease = lease_simulator_with_budget_and_clock(
            &mut host,
            tmp.path(),
            &LeaseRequest::new("POLL-OK-1", me, 120),
            budget,
            &mut clock,
        )
        .expect("bounded polling must succeed once boot_token appears");
        assert_eq!(lease.schema, LEASE_RECORD_SCHEMA);
        assert_eq!(LEASE_RECORD_SCHEMA, 3);
        assert_eq!(
            lease.boot_token.as_deref(),
            Some(host.minted_token.as_str())
        );
        assert!(!lease.provisional_boot);
        assert_eq!(host.post_boot_probes, 4);
        assert_eq!(clock.waits.len(), 3, "expected 3 bounded poll waits");
        assert!(host.shut_down.is_empty());
    }

    // (b) Exhausted polling shuts down the simulator we just booted and returns Err (zero sleep).
    {
        let tmp = TempDir::new().unwrap();
        let mut host = DelayedTokenHost {
            devices: vec![iphone("POLL-FAIL-2", "iPhone 18 Pro", "Shutdown")],
            post_boot_misses_before_hit: None,
            post_boot_probes: 0,
            booted_flag: false,
            shut_down: Vec::new(),
            resets: Vec::new(),
            minted_token: String::new(),
        };
        let mut clock = ManualWaitClock::new(NOW, |_, _, _| {});
        let err = lease_simulator_with_budget_and_clock(
            &mut host,
            tmp.path(),
            &LeaseRequest::new("POLL-FAIL-2", me, 120),
            budget,
            &mut clock,
        )
        .expect_err("persistent missing boot_token must fail closed");
        assert!(
            format!("{err:#}").contains("boot-instance token"),
            "unexpected error: {err:#}"
        );
        assert_eq!(host.post_boot_probes, 20);
        assert_eq!(clock.waits.len(), 19);
        assert_eq!(
            host.shut_down,
            vec!["POLL-FAIL-2"],
            "must shut down the simulator we just booted so it never leaks"
        );
        assert!(list_leases_in_dir(tmp.path()).unwrap().is_empty());
        assert!(list_active_boot_slots_in_dir(tmp.path())
            .unwrap()
            .is_empty());
    }

    // (c) Schema v3 tokenless record (`schema: 3, booted_by_xcloom: true, boot_token: None`) MUST
    //     fail closed at ALL THREE consumers: reaper, release --shutdown, and pool takeover.
    {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        let v3_tokenless = SimLease {
            udid: "V3-NOTOK-1".into(),
            device_name: "iPhone 18 Pro".into(),
            runtime: "iOS.27.3".into(),
            platform_family: SimPlatformFamily::Ios,
            owner_pid: dead_pid(),
            owner_start_time: None,
            acquired_at_epoch_secs: NOW - 100,
            heartbeat_at_epoch_secs: NOW - 100,
            expires_at_epoch_secs: NOW - 10,
            ttl_secs: 90,
            booted_by_xcloom: true,
            schema: 3,
            boot_token: None,
            token: LeaseToken::generate(),
            ..SimLease::default()
        };

        // 1. Takeover refuses hijack/reset (treats as Foreign requiring --adopt).
        write_lease_atomic(dir, &v3_tokenless).unwrap();
        let mut host = FakeHost {
            devices: vec![iphone("V3-NOTOK-1", "iPhone 18 Pro", "Booted")],
            ..FakeHost::default()
        };
        let err = lease_simulator_with_cap(
            &mut host,
            dir,
            &LeaseRequest::new("V3-NOTOK-1", me, 60),
            NOW,
            8,
        )
        .expect_err("schema v3 tokenless record must never qualify for TakeOverXcloomBooted");
        assert!(format!("{err:#}").contains("--adopt"), "{err:#}");
        assert!(host.resets.is_empty());

        // 2. Release --shutdown refuses shutdown (0 shutdowns, removes invalid record).
        let rel = release_lease_with(
            &mut host,
            dir,
            "V3-NOTOK-1",
            true,
            &Caller::Token(v3_tokenless.token.clone()),
            NOW,
        )
        .unwrap();
        assert!(rel.released && !rel.shut_down);
        assert!(host.shut_down.is_empty());

        // 3. Reaper refuses shutdown (0 shutdowns, removes stale invalid record).
        write_lease_atomic(dir, &v3_tokenless).unwrap();
        let mut reaped_shut = Vec::new();
        let reaped = reap_expired_leases_in_dir_with_probes(
            dir,
            NOW,
            |_| Some("99999:1800000100".into()),
            |_| DeviceStateProbe::State("Booted".into()),
            |u| {
                reaped_shut.push(u.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(reaped, vec!["V3-NOTOK-1"]);
        assert!(
            reaped_shut.is_empty(),
            "schema v3 tokenless record must NEVER trigger shutdown"
        );
    }

    // (d) Legacy pre-v3 record (`schema: 2, booted_by_xcloom: true, boot_token: None`) retains
    //     backward compatibility.
    {
        let tmp = TempDir::new().unwrap();
        let legacy_v2 = SimLease {
            udid: "V2-LEGACY-1".into(),
            device_name: "iPhone 18 Pro".into(),
            runtime: "iOS.27.3".into(),
            platform_family: SimPlatformFamily::Ios,
            owner_pid: dead_pid(),
            acquired_at_epoch_secs: NOW - 100,
            heartbeat_at_epoch_secs: NOW - 100,
            expires_at_epoch_secs: NOW - 10,
            ttl_secs: 90,
            booted_by_xcloom: true,
            schema: 2,
            boot_token: None,
            token: LeaseToken::generate(),
            ..SimLease::default()
        };
        write_lease_atomic(tmp.path(), &legacy_v2).unwrap();
        let mut shut = Vec::new();
        let reaped = reap_expired_leases_in_dir_with_probes(
            tmp.path(),
            NOW,
            |_| None,
            |_| DeviceStateProbe::State("Booted".into()),
            |u| {
                shut.push(u.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(reaped, vec!["V2-LEGACY-1"]);
        assert_eq!(shut, vec!["V2-LEGACY-1"]);
    }

    // (e) Mid-boot SIGKILL provisional record (`provisional_boot: true`) follows guard `Booting`
    //     semantics: never shut down or hijacked while Booted, cleaned up once Shutdown.
    {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        let prov = SimLease {
            udid: "PROV-KILL-1".into(),
            device_name: "iPhone 18 Pro".into(),
            runtime: "iOS.27.3".into(),
            platform_family: SimPlatformFamily::Ios,
            owner_pid: dead_pid(),
            acquired_at_epoch_secs: NOW - 100,
            heartbeat_at_epoch_secs: NOW - 100,
            expires_at_epoch_secs: NOW - 10,
            ttl_secs: 90,
            booted_by_xcloom: true,
            provisional_boot: true,
            schema: 3,
            boot_token: None,
            token: LeaseToken::generate(),
            ..SimLease::default()
        };
        write_lease_atomic(dir, &prov).unwrap();

        // While Booted: pool refuses takeover, reaper refuses shutdown AND preserves record.
        let mut host = FakeHost {
            devices: vec![iphone("PROV-KILL-1", "iPhone 18 Pro", "Booted")],
            ..FakeHost::default()
        };
        let err = lease_simulator_with_cap(
            &mut host,
            dir,
            &LeaseRequest::new("PROV-KILL-1", me, 60),
            NOW,
            8,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("--adopt"), "{err:#}");

        let mut shut = Vec::new();
        let reaped_booted = reap_expired_leases_in_dir_with_probes(
            dir,
            NOW,
            |_| None,
            |_| DeviceStateProbe::State("Booted".into()),
            |u| {
                shut.push(u.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert!(reaped_booted.is_empty() && shut.is_empty());
        let kept = read_lease_for_udid_in_dir(dir, "PROV-KILL-1")
            .unwrap()
            .expect("provisional_boot record preserved while Booted");
        assert!(kept.provisional_boot && kept.shutting_down.is_none());

        // Once Shutdown: reaper cleans stale provisional record with 0 shutdowns.
        let reaped_sd = reap_expired_leases_in_dir_with_probes(
            dir,
            NOW + 5,
            |_| None,
            |_| DeviceStateProbe::State("Shutdown".into()),
            |u| {
                shut.push(u.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(reaped_sd, vec!["PROV-KILL-1"]);
        assert!(shut.is_empty());
        assert!(list_leases_in_dir(dir).unwrap().is_empty());
    }
}

#[cfg(unix)]
#[test]
fn dead_guard_lease_is_reclaimed_by_pool_acquisition_without_waiting() {
    use crate::boot::SimBootInstanceInfo;

    struct ReclaimableHost {
        devices: Vec<SimulatorDevice>,
        live_tokens: std::collections::BTreeMap<String, SimBootInstanceInfo>,
        booted: Vec<String>,
        shut_down: Vec<String>,
    }

    impl SimHost for ReclaimableHost {
        fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>> {
            Ok(self.devices.clone())
        }
        fn boot(&mut self, dev: &SimulatorDevice, _slim: bool) -> Result<()> {
            self.booted.push(dev.udid.clone());
            if let Some(d) = self.devices.iter_mut().find(|d| d.udid == dev.udid) {
                d.state = "Booted".into();
            }
            let pid = 62_000 + self.booted.len() as u32;
            self.live_tokens.insert(
                dev.udid.clone(),
                SimBootInstanceInfo {
                    token: format!("{pid}:{NOW}"),
                    pid,
                    start_unix_sec: Some(NOW),
                },
            );
            Ok(())
        }
        fn shutdown(&mut self, udid: &str) -> Result<()> {
            self.shut_down.push(udid.to_string());
            if let Some(d) = self.devices.iter_mut().find(|d| d.udid == udid) {
                d.state = "Shutdown".into();
            }
            self.live_tokens.remove(udid);
            Ok(())
        }
        fn spawn_watchdog(&mut self, _lease_path: &Path, _lease: &SimLease) -> Option<u32> {
            None
        }
        fn disabled_slim_categories(&mut self, _udid: &str) -> Vec<String> {
            Vec::new()
        }
        fn reset_to_clean_baseline(&mut self, _udid: &str) -> crate::device_state::ResetReport {
            crate::device_state::ResetReport::default()
        }
        fn sim_boot_instance_info(&mut self, udid: &str) -> Option<SimBootInstanceInfo> {
            self.live_tokens.get(udid).cloned()
        }
    }

    let td = TempDir::new().unwrap();
    let dir = td.path();
    let udid = "DEAD0000-0000-4000-8000-0000000000A9";
    let old_tok = format!("61999:{}", NOW - 60);

    // Dead guard owner AND dead watchdog (both SIGKILLed), per-UDID flock free, simulator Booted.
    write_state(
        &dir.join(format!("{udid}.json")),
        &StateRec {
            pid: dead_pid(),
            lease_id: "dead-guard-liveness-1".into(),
            udid: udid.into(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: NOW - 60,
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            boot_token: Some(old_tok.clone()),
            owner_start_time: Some((1_700_000_000, 1)),
            watchdog_pid: Some(dead_pid()),
            watchdog_start_time: Some((1_700_000_000, 2)),
        },
    )
    .unwrap();

    let mut host = ReclaimableHost {
        devices: vec![iphone(udid, "iPhone 18 Pro", "Booted")],
        live_tokens: std::collections::BTreeMap::from([(
            udid.to_string(),
            SimBootInstanceInfo {
                token: old_tok.clone(),
                pid: 61_999,
                start_unix_sec: Some(NOW - 60),
            },
        )]),
        booted: Vec::new(),
        shut_down: Vec::new(),
    };

    // With `wait_secs = 0`, `try_lease_once` MUST reclaim the dead guard lease (shutting down the
    // old instance cleanly) and acquire a fresh pool lease immediately without timing out.
    let mut req = LeaseRequest::new(udid, Some(std::process::id()), 120);
    req.wait_secs = 0;
    let lease = lease_simulator_with_cap(&mut host, dir, &req, NOW, 8)
        .expect("dead guard lease must be reclaimed so pool acquisition succeeds with wait_secs=0");
    assert_eq!(lease.udid, udid);
    assert!(lease.guard.is_none());
    assert!(lease.booted_by_xcloom);
    assert_eq!(lease.schema, 3);
    assert_ne!(lease.boot_token.as_deref(), Some(old_tok.as_str()));
    assert_eq!(host.shut_down, vec![udid]);
    assert_eq!(host.booted, vec![udid]);
}

#[cfg(unix)]
#[test]
fn skip_token_unavailable_preserves_booted_lease_and_cleans_shutdown_or_absent_across_all_paths() {
    // 1. Canonical pure helper decision table.
    assert_eq!(
        decide_unavailable_token_record_action(&DeviceStateProbe::State("Shutdown".into())),
        UnavailableTokenRecordAction::RemoveRecord
    );
    assert_eq!(
        decide_unavailable_token_record_action(&DeviceStateProbe::State("  shutdown ".into())),
        UnavailableTokenRecordAction::RemoveRecord
    );
    assert_eq!(
        decide_unavailable_token_record_action(&DeviceStateProbe::Absent),
        UnavailableTokenRecordAction::RemoveRecord
    );
    assert_eq!(
        decide_unavailable_token_record_action(&DeviceStateProbe::State("Booted".into())),
        UnavailableTokenRecordAction::PreserveRecord
    );
    assert_eq!(
        decide_unavailable_token_record_action(&DeviceStateProbe::State("Booting".into())),
        UnavailableTokenRecordAction::PreserveRecord
    );
    assert_eq!(
        decide_unavailable_token_record_action(&DeviceStateProbe::Unknown),
        UnavailableTokenRecordAction::PreserveRecord
    );

    // 2. Pool release --shutdown on transient probe failure (sim still Booted -> preserve record;
    //    sim Shutdown or Absent -> remove record with 0 shutdowns).
    {
        let td = TempDir::new().unwrap();
        let dir = td.path();
        let me = std::process::id();
        let lease = SimLease {
            udid: "REL-UNAVAIL-1".into(),
            device_name: "iPhone 18 Pro".into(),
            runtime: "iOS.27.3".into(),
            owner_pid: me,
            owner_start_time: process_start_time(me),
            acquired_at_epoch_secs: NOW,
            heartbeat_at_epoch_secs: NOW,
            expires_at_epoch_secs: NOW + 300,
            ttl_secs: 300,
            booted_by_xcloom: true,
            boot_token: Some(format!("63001:{NOW}")),
            token: LeaseToken::generate(),
            ..SimLease::default()
        };
        write_lease_atomic(dir, &lease).unwrap();
        let mut host = FakeHost {
            devices: vec![iphone("REL-UNAVAIL-1", "iPhone 18 Pro", "Booted")],
            ..FakeHost::default()
        };
        // Transient ps failure: `host.live_tokens` is empty while device is still Booted.
        let err = release_lease_with(
            &mut host,
            dir,
            "REL-UNAVAIL-1",
            true,
            &Caller::Token(lease.token.clone()),
            NOW + 5,
        )
        .expect_err("transient probe failure on Booted sim must preserve lease and error");
        assert!(
            format!("{err:#}").contains("preserving lease record"),
            "{err:#}"
        );
        assert!(host.shut_down.is_empty());
        let kept = read_lease_for_udid_in_dir(dir, "REL-UNAVAIL-1")
            .unwrap()
            .expect("record must be preserved when simulator is still Booted");
        assert!(kept.shutting_down.is_none());

        // Once device is confirmed Shutdown: release removes the record with 0 shutdowns.
        host.devices[0].state = "Shutdown".into();
        let rel = release_lease_with(
            &mut host,
            dir,
            "REL-UNAVAIL-1",
            true,
            &Caller::Token(lease.token.clone()),
            NOW + 6,
        )
        .unwrap();
        assert!(rel.released && !rel.shut_down);
        assert!(host.shut_down.is_empty());
        assert!(read_lease_for_udid_in_dir(dir, "REL-UNAVAIL-1")
            .unwrap()
            .is_none());

        // Confirmed Absent (deleted device): release also removes the record cleanly.
        write_lease_atomic(dir, &lease).unwrap();
        host.devices.clear();
        let rel_abs = release_lease_with(
            &mut host,
            dir,
            "REL-UNAVAIL-1",
            true,
            &Caller::Token(lease.token.clone()),
            NOW + 7,
        )
        .unwrap();
        assert!(rel_abs.released && !rel_abs.shut_down);
        assert!(list_leases_in_dir(dir).unwrap().is_empty());
    }

    // 3. Guard watchdog `run_sim_lease_cleanup` (`Booted` phase): transient probe failure while
    //    simulator is still `Booted` MUST preserve the guard record; `Shutdown` removes it.
    {
        let td = TempDir::new().unwrap();
        let dir = td.path();
        let udid = "DEAD0000-0000-4000-8000-0000000000B2";
        let state_file = dir.join(format!("{udid}.json"));
        let lease_id = "wd-unavail-preserve-1".to_string();
        write_state(
            &state_file,
            &StateRec {
                pid: dead_pid(),
                lease_id: lease_id.clone(),
                udid: udid.into(),
                phase: SimLeaseStatePhase::Booted,
                lease_started_at_unix_sec: NOW - 20,
                boot_cmd_pid: None,
                boot_cmd_start_time: None,
                boot_token: Some(format!("63002:{NOW}")),
                owner_start_time: Some((1_700_000_000, 1)),
                watchdog_pid: Some(dead_pid()),
                watchdog_start_time: Some((1_700_000_000, 2)),
            },
        )
        .unwrap();

        let empty_token_probe = dir.join("empty_token.sh");
        let booted_state_probe = dir.join("booted_state.sh");
        let shutdown_state_probe = dir.join("shutdown_state.sh");
        let shutdown_log = dir.join("wd_shut.log");
        let shutdown_stub = dir.join("wd_shut.sh");
        write_cached_lease_test_script(&empty_token_probe, "#!/bin/sh\nexit 0\n");
        write_cached_lease_test_script(&booted_state_probe, "#!/bin/sh\necho Booted\n");
        write_cached_lease_test_script(&shutdown_state_probe, "#!/bin/sh\necho Shutdown\n");
        write_cached_lease_test_script(
            &shutdown_stub,
            &format!("#!/bin/sh\necho \"$1\" >> '{}'\n", shutdown_log.display()),
        );

        let args_booted = SimLeaseCleanupArgs {
            owner_pid: read_guard_record(&state_file).unwrap().owner_pid,
            udid: udid.into(),
            lease_id: lease_id.clone(),
            state_file: state_file.clone(),
            token_probe_bin: Some(empty_token_probe.clone()),
            state_probe_bin: Some(booted_state_probe),
            shutdown_override_bin: Some(shutdown_stub.clone()),
            poll_ms: 10,
            boot_wait_timeout_secs: 5,
        };
        run_sim_lease_cleanup(&args_booted).unwrap();
        assert!(
            state_file.is_file(),
            "watchdog must preserve guard record on SkipTokenUnavailable when device is Booted"
        );
        assert!(!shutdown_log.exists());

        let args_shutdown = SimLeaseCleanupArgs {
            state_probe_bin: Some(shutdown_state_probe),
            ..args_booted
        };
        run_sim_lease_cleanup(&args_shutdown).unwrap();
        assert!(
            !state_file.exists(),
            "watchdog must remove guard record once device is confirmed Shutdown"
        );
        assert!(!shutdown_log.exists());
    }
}

#[cfg(unix)]
#[test]
fn guard_cleanup_and_select_mutations_m7_through_m11_are_caught() {
    let td = TempDir::new().unwrap();
    let dir = td.path();
    let me = std::process::id();

    // M7: `shutdown_guard_record_marked` MUST re-check `cur.shutdown_in_progress()` under
    // `.boot-gate.lock` and skip without calling shutdown or deleting the record.
    {
        let sub = dir.join("m7");
        fs::create_dir_all(&sub).unwrap();
        let udid = "DEAD0000-0000-4000-8000-0000000000C7";
        let tok = format!("64007:{NOW}");
        let state_file = sub.join(format!("{udid}.json"));
        let mut rec = test_guard_record(GuardRecordSpec {
            udid,
            owner_pid: dead_pid(),
            token: &LeaseToken::generate(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: NOW - 20,
            boot_cmd_pid: None,
            boot_token: Some(tok.clone()),
            watchdog_pid: Some(dead_pid()),
        });
        let expected = rec.clone();
        rec.shutting_down = Some(ShutdownMark {
            pid: me,
            pid_start_time: process_start_time(me),
            since_epoch_secs: NOW,
        });
        write_guard_record(&state_file, &rec).unwrap();

        let tok_probe = sub.join("tok.sh");
        let shut_log = sub.join("shut.log");
        let shut_stub = sub.join("shut.sh");
        write_cached_lease_test_script(&tok_probe, &format!("#!/bin/sh\necho '{tok}'\n"));
        write_cached_lease_test_script(
            &shut_stub,
            &format!("#!/bin/sh\necho \"$1\" >> '{}'\n", shut_log.display()),
        );

        let res = shutdown_guard_record_marked(
            &sub,
            &state_file,
            &expected,
            None,
            Some(&tok_probe),
            Some(&shut_stub),
        )
        .unwrap();
        assert_eq!(
            res,
            GuardMarkedShutdown::SkippedChanged,
            "M7: shutdown_guard_record_marked must skip when shutdown_in_progress() is true"
        );
        assert!(!shut_log.exists(), "M7: shutdown must not run twice");
        assert!(state_file.is_file(), "M7: record must stay intact");
    }

    // M8: `select.rs` MUST treat a lapsed guard lease with a live watchdog as `Transitioning`
    // even when the simulator is `Shutdown` (never `Claim::Boot` over a live watchdog).
    {
        let sub = dir.join("m8");
        fs::create_dir_all(&sub).unwrap();
        let udid = "DEAD0000-0000-4000-8000-0000000000C8";
        let state_file = sub.join(format!("{udid}.json"));
        let rec = test_guard_record(GuardRecordSpec {
            udid,
            owner_pid: dead_pid(),
            token: &LeaseToken::generate(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: NOW - 20,
            boot_cmd_pid: None,
            boot_token: Some(format!("64008:{NOW}")),
            watchdog_pid: Some(me), // live watchdog!
        });
        write_guard_record(&state_file, &rec).unwrap();
        let mut host = FakeHost {
            devices: vec![iphone(udid, "iPhone 18 Pro", "Shutdown")],
            ..FakeHost::default()
        };
        let err = lease_simulator_with_cap(
            &mut host,
            &sub,
            &LeaseRequest::new(udid, Some(me), 60),
            NOW,
            8,
        )
        .expect_err("M8: must not boot over a lapsed guard lease whose watchdog is alive");
        assert!(format!("{err:#}").contains("leased or booting"), "{err:#}");
        assert!(
            host.booted.is_empty(),
            "M8: must not boot while watchdog alive"
        );
    }

    // M9: `reclaim_stale_leases_in_dir` MUST skip a record with `fresh.shutdown_in_progress()`
    // BEFORE invoking `token_probe_bin` or modifying the record.
    {
        let sub = dir.join("m9");
        fs::create_dir_all(&sub).unwrap();
        let udid = "DEAD0000-0000-4000-8000-0000000000C9";
        let state_file = sub.join(format!("{udid}.json"));
        let mut rec = test_guard_record(GuardRecordSpec {
            udid,
            owner_pid: dead_pid(),
            token: &LeaseToken::generate(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: NOW - 20,
            boot_cmd_pid: None,
            boot_token: Some(format!("64009:{NOW}")),
            watchdog_pid: Some(dead_pid()),
        });
        rec.shutting_down = Some(ShutdownMark {
            pid: me,
            pid_start_time: process_start_time(me),
            since_epoch_secs: NOW,
        });
        write_guard_record(&state_file, &rec).unwrap();

        let probe_log = sub.join("probe.log");
        let tok_probe = sub.join("tok_mismatch.sh");
        let shut_stub = sub.join("shut.sh");
        // Return a mismatched token if called: M9 would invoke this and delete `state_file`!
        write_cached_lease_test_script(
            &tok_probe,
            &format!(
                "#!/bin/sh\necho CALLED >> '{}'\necho '99999:{}'\n",
                probe_log.display(),
                NOW + 10
            ),
        );
        write_cached_lease_test_script(&shut_stub, "#!/bin/sh\nexit 0\n");

        let n = reclaim_stale_leases_in_dir(&sub, None, Some(&tok_probe), Some(&shut_stub));
        assert_eq!(n, 0);
        assert!(
            !probe_log.exists(),
            "M9: reclaim must skip shutdown_in_progress BEFORE probing token"
        );
        assert!(
            state_file.is_file(),
            "M9: record marked shutting_down must stay intact"
        );
    }

    // M10: `run_sim_lease_cleanup` (`Booted` phase) MUST mark `shutting_down` under
    // `.boot-gate.lock` and release the lock BEFORE running `shutdown_override_bin` (zero sleep).
    {
        let sub = dir.join("m10");
        fs::create_dir_all(&sub).unwrap();
        let udid = "DEAD0000-0000-4000-8000-0000000000CA";
        let tok = format!("64010:{NOW}");
        let state_file = sub.join(format!("{udid}.json"));
        let lease_tok = LeaseToken::generate();
        let owner = dead_pid();
        let rec = test_guard_record(GuardRecordSpec {
            udid,
            owner_pid: owner,
            token: &lease_tok,
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: NOW - 20,
            boot_cmd_pid: None,
            boot_token: Some(tok.clone()),
            watchdog_pid: Some(dead_pid()),
        });
        write_guard_record(&state_file, &rec).unwrap();

        let tok_probe = sub.join("tok.sh");
        let obs_file = sub.join("obs.txt");
        let shut_stub = sub.join("observe_shut.sh");
        write_cached_lease_test_script(&tok_probe, &format!("#!/bin/sh\necho '{tok}'\n"));
        write_cached_lease_test_script(
            &shut_stub,
            &format!(
                r#"#!/bin/sh
MARK="no"
if grep -q '"shutting_down"' '{}'; then MARK="yes"; fi
GATE="busy"
if /usr/bin/perl -e 'use Fcntl qw(:flock); open(my $fh, "+>>", $ARGV[0]) or exit 1; exit(flock($fh, LOCK_EX | LOCK_NB) ? 0 : 1);' '{}'; then GATE="free"; fi
echo "MARK=$MARK GATE=$GATE" > '{}'
"#,
                state_file.display(),
                sub.join(".boot-gate.lock").display(),
                obs_file.display(),
            ),
        );

        let args = SimLeaseCleanupArgs {
            owner_pid: owner,
            udid: udid.into(),
            lease_id: lease_tok.to_string(),
            state_file: state_file.clone(),
            token_probe_bin: Some(tok_probe),
            state_probe_bin: None,
            shutdown_override_bin: Some(shut_stub),
            poll_ms: 10,
            boot_wait_timeout_secs: 5,
        };
        run_sim_lease_cleanup(&args).unwrap();
        let obs = fs::read_to_string(&obs_file).expect("shutdown script must run");
        assert_eq!(
            obs.trim(),
            "MARK=yes GATE=free",
            "M10: watchdog cleanup must persist shutting_down and release .boot-gate.lock before shutdown"
        );
        assert!(!state_file.exists(), "M10: record removed after shutdown");
    }

    // M11: `shutdown_guard_record_marked` MUST re-probe `boot_token` AFTER marking `shutting_down`;
    // if a foreign reboot happened between probe 1 and post-mark probe 2, 0 shutdowns may run.
    {
        let sub = dir.join("m11");
        fs::create_dir_all(&sub).unwrap();
        let udid = "DEAD0000-0000-4000-8000-0000000000CB";
        let orig_tok = format!("64011:{NOW}");
        let foreign_tok = format!("99011:{}", NOW + 30);
        let state_file = sub.join(format!("{udid}.json"));
        let rec = test_guard_record(GuardRecordSpec {
            udid,
            owner_pid: dead_pid(),
            token: &LeaseToken::generate(),
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: NOW - 20,
            boot_cmd_pid: None,
            boot_token: Some(orig_tok.clone()),
            watchdog_pid: Some(dead_pid()),
        });
        write_guard_record(&state_file, &rec).unwrap();

        let count_file = sub.join("probe_count.txt");
        let tok_probe = sub.join("flip_tok.sh");
        let shut_log = sub.join("shut.log");
        let shut_stub = sub.join("shut.sh");
        // Call 1 (initial check in reclaim): returns matching `orig_tok`.
        // Call 2 (post-mark re-probe in shutdown_guard_record_marked): returns `foreign_tok`.
        write_cached_lease_test_script(
            &tok_probe,
            &format!(
                r#"#!/bin/sh
if [ ! -f '{}' ]; then
    echo 1 > '{}'
    echo '{}'
else
    echo 2 > '{}'
    echo '{}'
fi
"#,
                count_file.display(),
                count_file.display(),
                orig_tok,
                count_file.display(),
                foreign_tok,
            ),
        );
        write_cached_lease_test_script(
            &shut_stub,
            &format!("#!/bin/sh\necho \"$1\" >> '{}'\n", shut_log.display()),
        );

        let n = reclaim_stale_leases_in_dir(&sub, None, Some(&tok_probe), Some(&shut_stub));
        assert_eq!(
            n, 0,
            "M11: rebooted simulator must not be counted as shut down"
        );
        assert!(
            !shut_log.exists(),
            "M11: post-mark token re-probe must abort shutdown when simulator rebooted"
        );
        assert_eq!(
            fs::read_to_string(&count_file).unwrap().trim(),
            "2",
            "M11: token probe must have been invoked twice (pre-mark and post-mark)"
        );
        assert!(
            !state_file.exists(),
            "M11: stale record cleaned after foreign reboot detected"
        );
    }
}

#[cfg(unix)]
#[test]
fn boot_token_legacy_lstart_upgrade_compat_and_mismatch_rejection() {
    // 1. Exact matches (canonical and synthetic).
    assert!(boot_tokens_match("4242:1795136352", "4242:1795136352"));
    assert!(boot_tokens_match("1:t1", "1:t1"));

    // 2. Legacy `<pid>:<lstart>` (UTC) matches canonical `<pid>:<epoch>` with ±1s rounding.
    assert!(boot_tokens_match(
        "4242:Fri Nov 20 00:59:12 2026",
        "4242:1795136352"
    ));
    assert!(boot_tokens_match(
        "4242:Fri Nov 20 00:59:12 2026",
        "4242:1795136353"
    ));
    assert!(boot_tokens_match(
        "4242:Fri Nov 20 00:59:12 2026",
        "4242:1795136351"
    ));
    // Symmetric direction (canonical recorded vs legacy live fallback).
    assert!(boot_tokens_match(
        "4242:1795136352",
        "4242:Fri Nov 20 00:59:12 2026"
    ));

    // 3. Host-local legacy `/bin/ps` lstart (as written by pre-upgrade binaries without `TZ=UTC`)
    //    matches the live canonical `<pid>:<epoch>` token even on non-UTC hosts.
    let self_pid = std::process::id();
    let ps_local = std::process::Command::new("/bin/ps")
        .env("LC_ALL", "C")
        .args(["-p", &self_pid.to_string(), "-o", "lstart="])
        .output()
        .expect("ps local lstart");
    let ps_utc = std::process::Command::new("/bin/ps")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .args(["-p", &self_pid.to_string(), "-o", "lstart="])
        .output()
        .expect("ps utc lstart");
    assert!(ps_local.status.success() && ps_utc.status.success());
    let local_lstart = String::from_utf8_lossy(&ps_local.stdout).trim().to_string();
    let utc_lstart = String::from_utf8_lossy(&ps_utc.stdout).trim().to_string();
    let live_epoch = crate::boot::process_start_unix_sec(self_pid)
        .or_else(|| crate::boot::parse_lstart_to_unix_sec(&utc_lstart))
        .expect("self process epoch");
    let legacy_local_tok = format!("{self_pid}:{local_lstart}");
    let live_canonical_tok = format!("{self_pid}:{live_epoch}");
    assert!(
        boot_tokens_match(&legacy_local_tok, &live_canonical_tok),
        "legacy local token {legacy_local_tok:?} must match live canonical {live_canonical_tok:?}"
    );
    assert_eq!(
        decide_boot_token_shutdown(
            true,
            Some(&legacy_local_tok),
            Some(&live_canonical_tok),
            false
        ),
        BootTokenShutdownDecision::Shutdown
    );

    // 4. Rejections: mismatched PID, timestamp outside ±1s, canonical-vs-canonical drift,
    //    invalid calendar date, and unparseable synthetic strings.
    assert!(!boot_tokens_match(
        "4242:Fri Nov 20 00:59:12 2026",
        "4243:1795136352"
    ));
    assert!(!boot_tokens_match(
        "4242:Fri Nov 20 00:59:12 2026",
        "4242:1795136354"
    ));
    assert!(!boot_tokens_match(
        "4242:Fri Nov 20 00:59:12 2026",
        "4242:1795136350"
    ));
    assert!(!boot_tokens_match(
        "4242:Fri Nov 20 00:59:12 2026",
        "4242:1795136412"
    ));
    assert!(!boot_tokens_match("4242:1795136352", "4242:1795136353"));
    assert!(!boot_tokens_match(
        "4242:Sun Feb 29 12:00:00 2026",
        "4242:1772366400"
    ));
    assert!(!boot_tokens_match("4242:t1", "4242:1795136352"));
    assert!(!boot_tokens_match("4242:t1", "4242:t2"));

    // 5. End-to-end reaper check: expired pre-upgrade lease with legacy lstart shuts down when
    //    live canonical token matches, and skips shutdown when PID or start time differs.
    const NOW: u64 = 1_800_000_000;
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let make_legacy_lease = |udid: &str| SimLease {
        udid: udid.into(),
        device_name: "iPhone 18 Pro".into(),
        runtime: "iOS.27.3".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: dead_pid(),
        acquired_at_epoch_secs: NOW - 100,
        heartbeat_at_epoch_secs: NOW - 100,
        expires_at_epoch_secs: NOW - 10,
        ttl_secs: 90,
        booted_by_xcloom: true,
        schema: 2,
        boot_token: Some("4242:Fri Nov 20 00:59:12 2026".into()),
        token: LeaseToken::generate(),
        ..SimLease::default()
    };
    write_lease_atomic(dir, &make_legacy_lease("LEG-MATCH")).unwrap();
    write_lease_atomic(dir, &make_legacy_lease("LEG-PID-DIFF")).unwrap();
    write_lease_atomic(dir, &make_legacy_lease("LEG-TIME-DIFF")).unwrap();

    let mut shut = Vec::new();
    let reaped = reap_expired_leases_in_dir_with_probes(
        dir,
        NOW,
        |udid| match udid {
            "LEG-MATCH" => Some("4242:1795136352".into()),
            "LEG-PID-DIFF" => Some("9999:1795136352".into()),
            "LEG-TIME-DIFF" => Some("4242:1795136400".into()),
            _ => None,
        },
        |_| DeviceStateProbe::State("Booted".into()),
        |u| {
            shut.push(u.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(reaped, vec!["LEG-MATCH", "LEG-PID-DIFF", "LEG-TIME-DIFF"]);
    assert_eq!(
        shut,
        vec!["LEG-MATCH"],
        "only the matching pre-upgrade legacy token may be shut down"
    );
}

#[cfg(unix)]
#[test]
fn reap_daemon_exits_with_stuck_provisional_boot_and_watchdog_passes_xcloom_bin() {
    const NOW: u64 = 1_800_000_000;

    // 1. Stuck lapsed `provisional_boot` record while Booted: daemon must not spin forever at 1 Hz;
    //    it exits cleanly after 2 sweeps while keeping the fail-closed record intact.
    {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        let prov = SimLease {
            udid: "PROV-STUCK-DAEMON".into(),
            device_name: "iPhone 18 Pro".into(),
            runtime: "iOS.27.3".into(),
            platform_family: SimPlatformFamily::Ios,
            owner_pid: dead_pid(),
            acquired_at_epoch_secs: NOW - 100,
            heartbeat_at_epoch_secs: NOW - 100,
            expires_at_epoch_secs: NOW - 10,
            ttl_secs: 90,
            booted_by_xcloom: true,
            provisional_boot: true,
            schema: 3,
            boot_token: None,
            token: LeaseToken::generate(),
            ..SimLease::default()
        };
        write_lease_atomic(dir, &prov).unwrap();
        assert!(
            !has_daemon_monitored_leases(dir, std::slice::from_ref(&prov), NOW).unwrap(),
            "lapsed provisional_boot record without live boot slot must not pin reap-daemon"
        );

        let mut sweeps = 0usize;
        let mut sleeps = 0usize;
        let mut shut = Vec::new();
        let total = run_reap_daemon_in_dir_with(
            dir,
            || {
                sweeps += 1;
                assert!(sweeps <= 4, "reap-daemon spun past 4 sweeps");
                reap_expired_leases_in_dir_with_probes(
                    dir,
                    NOW,
                    |_| None,
                    |_| DeviceStateProbe::State("Booted".into()),
                    |u| {
                        shut.push(u.to_string());
                        Ok(())
                    },
                )
            },
            || NOW,
            || sleeps += 1,
        )
        .unwrap();
        assert_eq!(total, 0);
        assert_eq!(sweeps, 2, "daemon exits after 2 consecutive idle sweeps");
        assert_eq!(sleeps, 1);
        assert!(shut.is_empty());
        let kept = read_lease_for_udid_in_dir(dir, "PROV-STUCK-DAEMON")
            .unwrap()
            .expect("stuck provisional_boot record must stay preserved fail-closed");
        assert!(kept.provisional_boot && kept.shutting_down.is_none());
    }

    // 2. Stuck `provisional_boot` record alongside a real active lease: daemon stays alive while
    //    the active lease is live, reaps it once expired, and then exits cleanly.
    {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        let prov = SimLease {
            udid: "PROV-STUCK-COEXIST".into(),
            device_name: "iPhone 18 Pro".into(),
            runtime: "iOS.27.3".into(),
            platform_family: SimPlatformFamily::Ios,
            owner_pid: dead_pid(),
            acquired_at_epoch_secs: NOW - 100,
            heartbeat_at_epoch_secs: NOW - 100,
            expires_at_epoch_secs: NOW - 10,
            ttl_secs: 90,
            booted_by_xcloom: true,
            provisional_boot: true,
            schema: 3,
            boot_token: None,
            token: LeaseToken::generate(),
            ..SimLease::default()
        };
        let active = SimLease {
            udid: "ACTIVE-COEXIST".into(),
            device_name: "iPhone 18".into(),
            runtime: "iOS.27.3".into(),
            platform_family: SimPlatformFamily::Ios,
            owner_pid: std::process::id(),
            acquired_at_epoch_secs: NOW - 10,
            heartbeat_at_epoch_secs: NOW - 10,
            expires_at_epoch_secs: NOW + 15,
            ttl_secs: 25,
            booted_by_xcloom: true,
            schema: 3,
            boot_token: Some("7777:1795136352".into()),
            token: LeaseToken::generate(),
            ..SimLease::default()
        };
        write_lease_atomic(dir, &prov).unwrap();
        write_lease_atomic(dir, &active).unwrap();

        let tick = std::cell::Cell::new(0u64);
        let mut shut = Vec::new();
        let total = run_reap_daemon_in_dir_with(
            dir,
            || {
                let now = NOW + tick.get() * 20;
                reap_expired_leases_in_dir_with_probes(
                    dir,
                    now,
                    |u| (u == "ACTIVE-COEXIST").then(|| "7777:1795136352".into()),
                    |_| DeviceStateProbe::State("Booted".into()),
                    |u| {
                        shut.push(u.to_string());
                        Ok(())
                    },
                )
            },
            || NOW + tick.get() * 20,
            || {
                let next = tick.get() + 1;
                tick.set(next);
                assert!(next <= 5, "daemon spun past 5 ticks");
            },
        )
        .unwrap();
        assert_eq!(total, 1);
        assert_eq!(shut, vec!["ACTIVE-COEXIST"]);
        assert!(read_lease_for_udid_in_dir(dir, "ACTIVE-COEXIST")
            .unwrap()
            .is_none());
        assert!(read_lease_for_udid_in_dir(dir, "PROV-STUCK-COEXIST")
            .unwrap()
            .is_some());
    }

    // 3. Fallback shell watchdog injects `XCLOOM_BIN` when current_exe is `xcloom`, and omits it
    //    for non-`xcloom` executables (e.g. test binaries).
    let sample_lease = SimLease {
        udid: "WD-ENV-1".into(),
        acquired_at_epoch_secs: NOW,
        owner_pid: std::process::id(),
        ..SimLease::default()
    };
    let lease_path = Path::new("/tmp/xcloom-wd-test/WD-ENV-1.json");
    let cmd_with_xcloom = build_shell_watchdog_command(
        lease_path,
        &sample_lease,
        Some(Path::new("/usr/local/bin/xcloom")),
    );
    let xcloom_bin_env = cmd_with_xcloom
        .get_envs()
        .find(|(k, _)| *k == "XCLOOM_BIN")
        .and_then(|(_, v)| v)
        .map(|v| v.to_string_lossy().into_owned());
    assert_eq!(xcloom_bin_env.as_deref(), Some("/usr/local/bin/xcloom"));

    let cmd_with_test_bin = build_shell_watchdog_command(
        lease_path,
        &sample_lease,
        Some(Path::new("/tmp/target/deps/xcloom_sim-abc123")),
    );
    assert!(
        !cmd_with_test_bin.get_envs().any(|(k, _)| k == "XCLOOM_BIN"),
        "non-xcloom executable must not be passed as XCLOOM_BIN"
    );

    // 4. `SystemCommandRunner` uses a bounded timeout and runs real commands via `output_with_timeout`.
    use crate::boot::{CommandRunner, SystemCommandRunner};
    let out = SystemCommandRunner
        .run("/bin/echo", &["bounded-ok".to_string()])
        .expect("SystemCommandRunner runs /bin/echo");
    assert!(out.success);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "bounded-ok");
}
