//! T1 multi-process SIGKILL & cold-boot storm gate lease chaos oracle (`oracle-tests`).
//!
//! Spawns 6 real child worker processes competing concurrently for simulator leases under a fake
//! `XCLOOM_SIM_BOOT_CMD` script (touching ZERO real host simulators!), `SIGKILL`s 3 workers
//! mid-hold (plus verifies a mid-boot `SIGKILL` boot-slot auto-reap), and asserts:
//! 1. Zero JSON corruption across all lease files under concurrent `flock` contention.
//! 2. Concurrent cold-boot storm gate throttles parallel `XCLOOM_SIM_BOOT_CMD` runs to `<= 2`.
//! 3. Exact reaping of the 3 killed XCLoom-booted leases while preserving the 3 live leases.
//! 4. Zero touches (0 boots, 0 leases, 0 shutdowns) to simulated foreign `Booted` devices.

#![cfg(unix)]

use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use xcloom_sim::boot::{
    expand_boot_cmd_template, resolve_boot_backend, BootBackend, SimBootInstanceInfo,
    SimPlatformFamily, SimulatorDevice, SIM_BOOT_CMD_ENV,
};
use xcloom_sim::lease::{
    lease_simulator_with_budget_and_clock, list_active_boot_slots_in_dir, list_lease_views_in_dir,
    list_leases_in_dir, now_epoch_secs, reap_dead_boot_slots_in_dir,
    reap_expired_leases_in_dir_with_probes, release_lease_with, try_acquire_boot_slot_in_dir,
    DeviceStateProbe, LeaseRequest, LeaseState, SimHost, SimLease, SimPoolBudget,
    SimPoolBudgetSource, SystemLeaseClock,
};
use xcloom_test_support::write_cached_stub_script;

const ENV_CHAOS_ROLE: &str = "XCLOOM_LEASE_CHAOS_ROLE";
const ENV_CHAOS_LEASE_DIR: &str = "XCLOOM_LEASE_CHAOS_LEASE_DIR";
const ENV_CHAOS_STATE_DIR: &str = "XCLOOM_LEASE_CHAOS_STATE_DIR";
const ENV_CHAOS_READY_FILE: &str = "XCLOOM_LEASE_CHAOS_READY_FILE";
const ENV_CHAOS_SHUTDOWN_BIN: &str = "XCLOOM_LEASE_CHAOS_SHUTDOWN_BIN";
const ENV_CHAOS_UDID: &str = "XCLOOM_LEASE_CHAOS_UDID";

const POOL_UDIDS: [&str; 6] = [
    "CHAOS000-0000-4000-8000-000000000001",
    "CHAOS000-0000-4000-8000-000000000002",
    "CHAOS000-0000-4000-8000-000000000003",
    "CHAOS000-0000-4000-8000-000000000004",
    "CHAOS000-0000-4000-8000-000000000005",
    "CHAOS000-0000-4000-8000-000000000006",
];

const FOREIGN_UDIDS: [&str; 2] = [
    "F0RE1GN0-0000-4000-8000-000000000001",
    "F0RE1GN0-0000-4000-8000-000000000002",
];

fn wait_pause(dur: Duration) {
    let mu = Mutex::new(());
    let cv = Condvar::new();
    let g = mu.lock().unwrap_or_else(|e| e.into_inner());
    let _ = cv.wait_timeout(g, dur);
}

fn wait_for_non_empty_file(path: &Path, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(path) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        wait_pause(Duration::from_millis(15));
    }
    None
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().expect("child present").id()
    }

    fn take_stdin(&mut self) -> Option<std::process::ChildStdin> {
        self.0.as_mut().and_then(|c| c.stdin.take())
    }

    fn wait_bounded(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let child = self.0.as_mut()?;
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    self.0 = None;
                    return Some(st);
                }
                Ok(None) => {}
                Err(_) => return None,
            }
            if Instant::now() >= deadline {
                return None;
            }
            wait_pause(Duration::from_millis(15));
        }
    }
}

impl Drop for ChildGuard {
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

/// File-backed simulated CoreSimulator host driven by `XCLOOM_SIM_BOOT_CMD` and a fake shutdown
/// script; touches ZERO real host simulators (`xcrun simctl` is never invoked).
struct ChaosSimHost {
    state_dir: PathBuf,
    shutdown_bin: PathBuf,
}

impl ChaosSimHost {
    fn read_state(&self, udid: &str) -> String {
        fs::read_to_string(self.state_dir.join(format!("{udid}.state")))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Shutdown".to_string())
    }
}

impl SimHost for ChaosSimHost {
    fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>> {
        let mut devs = Vec::with_capacity(POOL_UDIDS.len() + FOREIGN_UDIDS.len());
        for (idx, udid) in FOREIGN_UDIDS.iter().enumerate() {
            devs.push(SimulatorDevice {
                udid: (*udid).to_string(),
                name: format!("iPhone 17 Pro Foreign #{}", idx + 1),
                runtime: "iOS.26.4".to_string(),
                state: self.read_state(udid),
                is_available: true,
                platform_family: SimPlatformFamily::Ios,
                device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro".to_string(),
            });
        }
        for (idx, udid) in POOL_UDIDS.iter().enumerate() {
            devs.push(SimulatorDevice {
                udid: (*udid).to_string(),
                name: format!("iPhone 17 Pool #{}", idx + 1),
                runtime: "iOS.26.4".to_string(),
                state: self.read_state(udid),
                is_available: true,
                platform_family: SimPlatformFamily::Ios,
                device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".to_string(),
            });
        }
        Ok(devs)
    }

    fn boot(&mut self, dev: &SimulatorDevice, _slim: bool) -> Result<()> {
        let BootBackend::CustomSimBoot(template) = resolve_boot_backend()? else {
            bail!("chaos oracle requires {SIM_BOOT_CMD_ENV} to resolve to CustomSimBoot");
        };
        let argv = expand_boot_cmd_template(&template, &dev.udid);
        let out = Command::new(&argv[0])
            .args(&argv[1..])
            .output()
            .with_context(|| format!("running fake boot script {}", argv[0]))?;
        if !out.status.success() {
            bail!(
                "fake boot script failed for {}: {}",
                dev.udid,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    fn shutdown(&mut self, udid: &str) -> Result<()> {
        let out = Command::new(&self.shutdown_bin)
            .arg(udid)
            .output()
            .with_context(|| {
                format!(
                    "running fake shutdown script {}",
                    self.shutdown_bin.display()
                )
            })?;
        if !out.status.success() {
            bail!(
                "fake shutdown script failed for {udid}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    fn spawn_watchdog(&mut self, _lease_path: &Path, _lease: &SimLease) -> Option<u32> {
        None
    }

    fn disabled_slim_categories(&mut self, _udid: &str) -> Vec<String> {
        Vec::new()
    }

    fn reset_to_clean_baseline(&mut self, _udid: &str) -> xcloom_sim::device_state::ResetReport {
        xcloom_sim::device_state::ResetReport::default()
    }

    fn sim_boot_instance_info(&mut self, udid: &str) -> Option<SimBootInstanceInfo> {
        if !self.read_state(udid).eq_ignore_ascii_case("Booted") {
            return None;
        }
        let raw = fs::read_to_string(self.state_dir.join(format!("{udid}.token"))).ok()?;
        xcloom_sim::boot::parse_sim_boot_instance_token_line(raw.trim())
    }
}

#[test]
fn chaos_worker_subprocess_entry() {
    let Ok(role) = std::env::var(ENV_CHAOS_ROLE) else {
        return;
    };
    let lease_dir = PathBuf::from(std::env::var(ENV_CHAOS_LEASE_DIR).expect("lease dir"));
    let ready_file = PathBuf::from(std::env::var(ENV_CHAOS_READY_FILE).expect("ready file"));

    if role == "hold-boot-slot" {
        let udid = std::env::var(ENV_CHAOS_UDID).expect("udid");
        let _guard = try_acquire_boot_slot_in_dir(&lease_dir, &udid, true, 2, now_epoch_secs())
            .expect("acquire boot slot in chaos subprocess");
        fs::write(
            &ready_file,
            format!("PID={}\nUDID={udid}\n", std::process::id()),
        )
        .expect("write boot-slot ready");
        let mut buf = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut buf);
        return;
    }

    assert_eq!(role, "lease-worker");
    let state_dir = PathBuf::from(std::env::var(ENV_CHAOS_STATE_DIR).expect("state dir"));
    let shutdown_bin = PathBuf::from(std::env::var(ENV_CHAOS_SHUTDOWN_BIN).expect("shutdown bin"));
    let mut host = ChaosSimHost {
        state_dir,
        shutdown_bin,
    };

    let mut req = LeaseRequest::new("iPhone", Some(std::process::id()), 300);
    req.wait_secs = 20;
    let budget = SimPoolBudget {
        max_slim_slots: 6,
        max_concurrent_boots: 2,
        host_ram_gb: Some(48),
        source: SimPoolBudgetSource::HardwareAdaptive,
    };
    let mut clock = SystemLeaseClock::new();
    let lease =
        lease_simulator_with_budget_and_clock(&mut host, &lease_dir, &req, budget, &mut clock)
            .expect("chaos worker lease acquisition");

    let ready_payload = format!("PID={}\nUDID={}\n", std::process::id(), lease.udid);
    let tmp_ready = ready_file.with_extension("tmp");
    fs::write(&tmp_ready, &ready_payload).expect("write tmp ready");
    fs::rename(&tmp_ready, &ready_file).expect("rename ready");

    // Hold lease until parent either SIGKILLs us or closes stdin to request clean release.
    let mut buf = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut buf);

    let outcome = release_lease_with(
        &mut host,
        &lease_dir,
        &lease.udid,
        true,
        &xcloom_sim::lease::Caller::Token(lease.token.clone()),
        now_epoch_secs(),
    )
    .expect("clean release on surviving worker");
    assert!(outcome.released && outcome.shut_down);
}

#[test]
fn six_competing_processes_sigkill_mid_hold_reaps_exact_killed_leases_and_never_touches_foreign() {
    let td = TempDir::new().expect("tempdir");
    let lease_dir = td.path().join("leases");
    let state_dir = td.path().join("sim-states");
    let ready_dir = td.path().join("ready");
    let inflight_dir = td.path().join("inflight-boots");
    fs::create_dir_all(&lease_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&ready_dir).unwrap();
    fs::create_dir_all(&inflight_dir).unwrap();

    for udid in POOL_UDIDS {
        fs::write(state_dir.join(format!("{udid}.state")), "Shutdown\n").unwrap();
    }
    for udid in FOREIGN_UDIDS {
        fs::write(state_dir.join(format!("{udid}.state")), "Booted\n").unwrap();
        fs::write(
            state_dir.join(format!("{udid}.token")),
            format!("99001:{}\n", now_epoch_secs()),
        )
        .unwrap();
    }

    let boot_log = td.path().join("boot.log");
    let shutdown_log = td.path().join("shutdown.log");
    let foreign_violation = td.path().join("foreign.violation");
    let peak_log = td.path().join("concurrency.log");

    let boot_script = td.path().join("fake_sim_boot.sh");
    write_cached_stub_script(
        &boot_script,
        &format!(
            r#"#!/bin/sh
set -eu
UDID="$1"
case "$UDID" in
  F0RE1GN0-*)
    echo "BOOT_FOREIGN:$UDID" >> '{}'
    exit 99
    ;;
esac
MARKER="{}/${{UDID}}.$$"
: > "$MARKER"
COUNT=$(ls -1 '{}' 2>/dev/null | wc -l | tr -d ' ')
echo "$COUNT" >> '{}'
echo "BOOT:$UDID:$$" >> '{}'
/bin/sleep 0.08
TOK_TMP="{}/${{UDID}}.token.tmp.$$"
echo "$$:$(date +%s)" > "$TOK_TMP"
mv "$TOK_TMP" "{}/${{UDID}}.token"
TMP="{}/${{UDID}}.state.tmp.$$"
echo "Booted" > "$TMP"
mv "$TMP" "{}/${{UDID}}.state"
rm -f "$MARKER"
"#,
            foreign_violation.display(),
            inflight_dir.display(),
            inflight_dir.display(),
            peak_log.display(),
            boot_log.display(),
            state_dir.display(),
            state_dir.display(),
            state_dir.display(),
            state_dir.display(),
        ),
    );

    let shutdown_script = td.path().join("fake_sim_shutdown.sh");
    write_cached_stub_script(
        &shutdown_script,
        &format!(
            r#"#!/bin/sh
set -eu
UDID="$1"
case "$UDID" in
  F0RE1GN0-*)
    echo "SHUTDOWN_FOREIGN:$UDID" >> '{}'
    exit 99
    ;;
esac
echo "SHUTDOWN:$UDID" >> '{}'
rm -f "{}/${{UDID}}.token"
TMP="{}/${{UDID}}.state.tmp.$$"
echo "Shutdown" > "$TMP"
mv "$TMP" "{}/${{UDID}}.state"
"#,
            foreign_violation.display(),
            shutdown_log.display(),
            state_dir.display(),
            state_dir.display(),
            state_dir.display(),
        ),
    );

    let exe = std::env::current_exe().expect("current test exe");
    let boot_cmd_template = format!("{} {{udid}}", boot_script.display());

    // First verify mid-boot SIGKILL auto-reaping: kill a subprocess holding a live boot-slot,
    // then confirm the dead-PID boot slot is reaped automatically before the 6 workers run.
    let dead_boot_ready = ready_dir.join("boot-slot-victim.ready");
    let mut victim_cmd = Command::new(&exe);
    victim_cmd
        .args(["--exact", "chaos_worker_subprocess_entry", "--nocapture"])
        .env(ENV_CHAOS_ROLE, "hold-boot-slot")
        .env(ENV_CHAOS_LEASE_DIR, &lease_dir)
        .env(ENV_CHAOS_READY_FILE, &dead_boot_ready)
        .env(ENV_CHAOS_UDID, POOL_UDIDS[0])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    unsafe {
        victim_cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut victim = ChildGuard::new(victim_cmd.spawn().expect("spawn boot-slot victim"));
    assert!(
        wait_for_non_empty_file(&dead_boot_ready, Duration::from_secs(10)).is_some(),
        "boot-slot victim did not become ready"
    );
    assert_eq!(list_active_boot_slots_in_dir(&lease_dir).unwrap().len(), 1);
    let victim_pid = victim.id() as libc::pid_t;
    unsafe {
        assert_eq!(libc::kill(-victim_pid, libc::SIGKILL), 0);
    }
    let victim_st = victim
        .wait_bounded(Duration::from_secs(5))
        .expect("boot-slot victim must exit on SIGKILL");
    assert_eq!(victim_st.signal(), Some(libc::SIGKILL));
    // Reaping dead boot slots (and worker boot-gate entry) must recover cleanly without deadlock.
    assert!(reap_dead_boot_slots_in_dir(&lease_dir).unwrap().is_empty());

    // Spawn 6 real child worker processes simultaneously competing for leases through the
    // `max_concurrent_boots = 2` boot-storm gate + `--wait-secs` queue.
    let mut workers: Vec<(ChildGuard, Option<std::process::ChildStdin>, PathBuf)> = Vec::new();
    for idx in 0..6 {
        let ready_file = ready_dir.join(format!("worker-{idx}.ready"));
        let mut cmd = Command::new(&exe);
        cmd.args(["--exact", "chaos_worker_subprocess_entry", "--nocapture"])
            .env(ENV_CHAOS_ROLE, "lease-worker")
            .env(ENV_CHAOS_LEASE_DIR, &lease_dir)
            .env(ENV_CHAOS_STATE_DIR, &state_dir)
            .env(ENV_CHAOS_READY_FILE, &ready_file)
            .env(ENV_CHAOS_SHUTDOWN_BIN, &shutdown_script)
            .env(SIM_BOOT_CMD_ENV, &boot_cmd_template)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut guard = ChildGuard::new(cmd.spawn().expect("spawn chaos worker"));
        let stdin = guard.take_stdin();
        workers.push((guard, stdin, ready_file));
    }

    let mut acquired_udids = Vec::with_capacity(6);
    for (idx, (_, _, ready_file)) in workers.iter().enumerate() {
        let text = wait_for_non_empty_file(ready_file, Duration::from_secs(20))
            .unwrap_or_else(|| panic!("worker {idx} failed to acquire lease within 20s"));
        let udid = text
            .lines()
            .find_map(|l| l.strip_prefix("UDID="))
            .expect("UDID line in ready file")
            .trim()
            .to_string();
        acquired_udids.push(udid);
    }

    // 1. All 6 workers acquired 6 distinct pool UDIDs, zero foreign UDIDs, zero JSON corruption.
    let unique_udids: BTreeSet<String> = acquired_udids.iter().cloned().collect();
    assert_eq!(
        unique_udids.len(),
        6,
        "all 6 competing processes must lease distinct UDIDs, got: {acquired_udids:?}"
    );
    for u in &unique_udids {
        assert!(
            POOL_UDIDS.contains(&u.as_str()),
            "unexpected non-pool UDID leased: {u}"
        );
        assert!(
            !FOREIGN_UDIDS.contains(&u.as_str()),
            "foreign booted device must never be leased: {u}"
        );
    }

    // Verify every `.json` file on disk parses cleanly as valid `SimLease` (zero corruption) and
    // zero lingering `.boot-slot.*.json` files remain.
    let mut json_files_seen = 0usize;
    for entry in fs::read_dir(&lease_dir).unwrap() {
        let p = entry.unwrap().path();
        let fname = p.file_name().unwrap().to_str().unwrap();
        if fname.starts_with('.') || !fname.ends_with(".json") {
            continue;
        }
        json_files_seen += 1;
        let raw = fs::read(&p).unwrap();
        let parsed: SimLease = serde_json::from_slice(&raw)
            .unwrap_or_else(|e| panic!("corrupt lease JSON {}: {e}", p.display()));
        assert!(parsed.booted_by_xcloom && !parsed.adopted && parsed.slim);
    }
    assert_eq!(json_files_seen, 6);
    assert!(list_active_boot_slots_in_dir(&lease_dir)
        .unwrap()
        .is_empty());

    // Verify peak concurrent cold boots never exceeded `max_concurrent_boots = 2`.
    let peak_boots = fs::read_to_string(&peak_log)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse::<usize>().ok())
        .max()
        .unwrap_or(0);
    assert!(
        (1..=2).contains(&peak_boots),
        "boot-storm gate must bound concurrent fake boots to 1..=2, observed peak={peak_boots}"
    );

    // 2. SIGKILL 3 workers mid-hold (indices 0, 2, 4).
    let killed_indices = [0usize, 2, 4];
    let mut expected_killed_udids: Vec<String> = killed_indices
        .iter()
        .map(|&i| acquired_udids[i].clone())
        .collect();
    expected_killed_udids.sort();

    let mut expected_surviving_udids: Vec<String> = [1usize, 3, 5]
        .iter()
        .map(|&i| acquired_udids[i].clone())
        .collect();
    expected_surviving_udids.sort();

    for &idx in &killed_indices {
        let pid = workers[idx].0.id() as libc::pid_t;
        unsafe {
            assert_eq!(libc::kill(-pid, libc::SIGKILL), 0);
        }
        let st = workers[idx]
            .0
            .wait_bounded(Duration::from_secs(5))
            .expect("SIGKILLed worker must exit");
        assert_eq!(st.signal(), Some(libc::SIGKILL));
    }

    // 3. Inspect read-only views before reaping: exact 3 OwnerExited + 3 Active, 0 JSON corruption.
    let views = list_lease_views_in_dir(&lease_dir, now_epoch_secs()).unwrap();
    assert_eq!(views.len(), 6);
    let mut exited_udids: Vec<String> = views
        .iter()
        .filter(|v| v.state == LeaseState::OwnerExited)
        .map(|v| v.lease.udid.clone())
        .collect();
    exited_udids.sort();
    assert_eq!(exited_udids, expected_killed_udids);

    let mut active_udids: Vec<String> = views
        .iter()
        .filter(|v| v.state == LeaseState::Active)
        .map(|v| v.lease.udid.clone())
        .collect();
    active_udids.sort();
    assert_eq!(active_udids, expected_surviving_udids);

    // 4. Reap expired/orphaned leases -> exact 3 killed XCLoom-booted devices shut down!
    let mut shut_down_by_reaper = Vec::new();
    let reaped = reap_expired_leases_in_dir_with_probes(
        &lease_dir,
        now_epoch_secs(),
        |udid| {
            let st = fs::read_to_string(state_dir.join(format!("{udid}.state"))).ok()?;
            if !st.trim().eq_ignore_ascii_case("Booted") {
                return None;
            }
            fs::read_to_string(state_dir.join(format!("{udid}.token")))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        },
        |udid| match fs::read_to_string(state_dir.join(format!("{udid}.state"))) {
            Ok(st) if !st.trim().is_empty() => DeviceStateProbe::State(st.trim().to_string()),
            _ => DeviceStateProbe::Absent,
        },
        |udid| {
            shut_down_by_reaper.push(udid.to_string());
            let st = Command::new(&shutdown_script)
                .arg(udid)
                .status()
                .expect("run fake shutdown script");
            assert!(st.success(), "fake shutdown script failed for {udid}");
            Ok(())
        },
    )
    .unwrap();
    shut_down_by_reaper.sort();
    assert_eq!(reaped, expected_killed_udids);
    assert_eq!(shut_down_by_reaper, expected_killed_udids);

    // Remaining leases on disk must be the exact 3 surviving workers.
    let remaining: Vec<String> = list_leases_in_dir(&lease_dir)
        .unwrap()
        .into_iter()
        .map(|l| l.udid)
        .collect();
    assert_eq!(remaining, expected_surviving_udids);

    // 5. Release the 3 surviving workers cleanly by closing their stdin pipes.
    for idx in [1usize, 3, 5] {
        drop(workers[idx].1.take());
        let st = workers[idx]
            .0
            .wait_bounded(Duration::from_secs(10))
            .unwrap_or_else(|| panic!("surviving worker {idx} did not exit cleanly"));
        assert!(st.success(), "surviving worker {idx} exited with {st}");
    }

    assert!(list_leases_in_dir(&lease_dir).unwrap().is_empty());
    assert!(list_active_boot_slots_in_dir(&lease_dir)
        .unwrap()
        .is_empty());

    // 6. All 6 pool sims are back to Shutdown; both foreign sims are untouched & still Booted!
    for udid in POOL_UDIDS {
        let st = fs::read_to_string(state_dir.join(format!("{udid}.state"))).unwrap();
        assert_eq!(st.trim(), "Shutdown", "pool sim {udid} should be Shutdown");
    }
    for udid in FOREIGN_UDIDS {
        let st = fs::read_to_string(state_dir.join(format!("{udid}.state"))).unwrap();
        assert_eq!(
            st.trim(),
            "Booted",
            "foreign sim {udid} must remain Booted untouched"
        );
    }
    assert!(
        !foreign_violation.exists(),
        "foreign device was touched: {:?}",
        fs::read_to_string(&foreign_violation)
    );
    let boot_lines: Vec<String> = fs::read_to_string(&boot_log)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        boot_lines.len(),
        6,
        "expected exactly 6 pool boots: {boot_lines:?}"
    );
    let shutdown_lines: Vec<String> = fs::read_to_string(&shutdown_log)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        shutdown_lines.len(),
        6,
        "expected exactly 6 pool shutdowns (3 reaped + 3 cleanly released): {shutdown_lines:?}"
    );
}
