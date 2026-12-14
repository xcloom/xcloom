//! Lease sharing and shutdown safety: token-only renewal (one owner process shared by several
//! agents), `--stock` never served by a slim device, shutdowns outside `.boot-gate.lock` with the
//! record kept until they succeed, the reaper sparing cold boots, the baseline reset on every
//! lease, and `sim shutdown` honoring leases.

use super::*;
use crate::boot::{SimPlatformFamily, SimulatorDevice};
use crate::device_state::ResetReport;
use anyhow::Result;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::TempDir;

const NOW: u64 = 1_800_000_000;

fn dev(udid: &str, state: &str) -> SimulatorDevice {
    SimulatorDevice {
        udid: udid.into(),
        name: format!("iPhone 18 {udid}"),
        runtime: "iOS.27.1".into(),
        state: state.into(),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-18".into(),
    }
}

/// `true` when nobody holds `<dir>/.boot-gate.lock` right now.
fn gate_is_free(dir: &Path) -> bool {
    let Ok(f) = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".boot-gate.lock"))
    else {
        return false;
    };
    match xcloom_core::fs_safe::try_lock_file_exclusive(&f) {
        Ok(true) => {
            xcloom_core::fs_safe::unlock_file(&f);
            true
        }
        Ok(false) | Err(_) => false,
    }
}

/// What the host saw at the moment it was asked to shut a device down.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ShutdownSeen {
    udid: String,
    gate_free: bool,
    record_marked: Option<bool>,
}

/// Records every host action and what the lease store looked like during each shutdown.
#[derive(Default)]
struct Host {
    dir: PathBuf,
    devices: Vec<SimulatorDevice>,
    booted: Vec<String>,
    shutdowns: Vec<ShutdownSeen>,
    fail_shutdown: bool,
    disabled: Vec<String>,
    resets: Vec<String>,
    live_tokens: std::collections::BTreeMap<String, crate::boot::SimBootInstanceInfo>,
}

const DEFAULT_TEST_BOOT_TOKEN: &str = "40001:1800000000";

impl Host {
    fn new(dir: &Path, devices: Vec<SimulatorDevice>) -> Self {
        let mut live_tokens = std::collections::BTreeMap::new();
        for d in &devices {
            if d.state.eq_ignore_ascii_case("Booted") {
                live_tokens.insert(
                    d.udid.clone(),
                    crate::boot::SimBootInstanceInfo {
                        token: DEFAULT_TEST_BOOT_TOKEN.to_string(),
                        pid: 40_001,
                        start_unix_sec: Some(NOW),
                    },
                );
            }
        }
        Self {
            dir: dir.to_path_buf(),
            devices,
            live_tokens,
            ..Self::default()
        }
    }
}

impl SimHost for Host {
    fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>> {
        Ok(self.devices.clone())
    }
    fn boot(&mut self, d: &SimulatorDevice, _slim: bool) -> Result<()> {
        self.booted.push(d.udid.clone());
        if let Some(x) = self.devices.iter_mut().find(|x| x.udid == d.udid) {
            x.state = "Booted".into();
        }
        let pid = 40_100 + self.booted.len() as u32;
        self.live_tokens.insert(
            d.udid.clone(),
            crate::boot::SimBootInstanceInfo {
                token: format!("{pid}:{NOW}"),
                pid,
                start_unix_sec: Some(NOW),
            },
        );
        Ok(())
    }
    fn shutdown(&mut self, udid: &str) -> Result<()> {
        let record = read_lease_for_udid_in_dir(&self.dir, udid).ok().flatten();
        self.shutdowns.push(ShutdownSeen {
            udid: udid.to_string(),
            gate_free: gate_is_free(&self.dir),
            record_marked: record.map(|l| l.shutting_down.is_some()),
        });
        if self.fail_shutdown {
            anyhow::bail!("simctl shutdown timed out");
        }
        self.live_tokens.remove(udid);
        Ok(())
    }
    fn spawn_watchdog(&mut self, _lease_path: &Path, _lease: &SimLease) -> Option<u32> {
        None
    }
    fn disabled_slim_categories(&mut self, _udid: &str) -> Vec<String> {
        self.disabled.clone()
    }
    fn reset_to_clean_baseline(&mut self, udid: &str) -> ResetReport {
        self.resets.push(udid.to_string());
        ResetReport::default()
    }
    fn sim_boot_instance_info(&mut self, udid: &str) -> Option<crate::boot::SimBootInstanceInfo> {
        self.live_tokens.get(udid).cloned()
    }
}

fn me() -> u32 {
    std::process::id()
}

/// An active, XCLoom-booted lease on `udid` owned by this process, written straight to the store.
fn active_lease(dir: &Path, udid: &str, token: Option<&str>, slim: bool) -> SimLease {
    let lease = SimLease {
        udid: udid.into(),
        device_name: format!("iPhone 18 {udid}"),
        runtime: "iOS.27.1".into(),
        owner_pid: me(),
        owner_start_time: xcloom_core::process_guard::process_start_time(me()),
        acquired_at_epoch_secs: NOW,
        heartbeat_at_epoch_secs: NOW,
        expires_at_epoch_secs: NOW + 900,
        ttl_secs: 900,
        booted_by_xcloom: true,
        slim,
        boot_token: Some(DEFAULT_TEST_BOOT_TOKEN.to_string()),
        token: token
            .map(|t| LeaseToken::parse(t).unwrap())
            .unwrap_or_default(),
        ..SimLease::default()
    };
    write_lease_atomic(dir, &lease).unwrap();
    lease
}

/// Lease with room for every device in these tests, whatever this Mac's RAM allows.
fn lease_cap(host: &mut Host, dir: &Path, r: &LeaseRequest, now: u64) -> Result<SimLease> {
    lease_simulator_with_cap(host, dir, r, now, 8)
}

fn req(query: &str) -> LeaseRequest {
    LeaseRequest::new(query, Some(me()), 900)
}

#[test]
fn a_second_tokenless_lease_from_the_same_owner_gets_another_device() {
    let td = TempDir::new().unwrap();
    let mut host = Host::new(
        td.path(),
        vec![dev("SHARE-A", "Shutdown"), dev("SHARE-B", "Shutdown")],
    );
    // Two agents behind one `xcloom mcp` process: same owner pid, neither passes a token.
    let first = lease_cap(&mut host, td.path(), &req("iPhone"), NOW).unwrap();
    let second = lease_cap(&mut host, td.path(), &req("iPhone"), NOW + 1).unwrap();
    assert_ne!(
        first.udid, second.udid,
        "second agent got the first one's device"
    );
    assert_ne!(first.token, second.token);
    // A third finds both taken and is told so instead of sharing one.
    let err = lease_cap(&mut host, td.path(), &req("iPhone"), NOW + 2).unwrap_err();
    assert!(format!("{err:#}").contains("leased"), "{err:#}");

    // The holder still renews in place with its token.
    let mut renew = req("iPhone");
    renew.token = Some(first.token.clone());
    let renewed = lease_cap(&mut host, td.path(), &renew, NOW + 3).unwrap();
    assert_eq!((renewed.udid, renewed.token), (first.udid, first.token));
}

#[test]
fn a_record_without_a_token_is_still_renewed_by_its_owner_process() {
    let td = TempDir::new().unwrap();
    active_lease(td.path(), "LEGACY-1", None, true);
    let mut host = Host::new(td.path(), vec![dev("LEGACY-1", "Booted")]);
    let l = lease_cap(&mut host, td.path(), &req("LEGACY-1"), NOW + 5).unwrap();
    assert_eq!(l.udid, "LEGACY-1");
    assert!(host.booted.is_empty());
}

#[test]
fn stock_requests_never_renew_or_take_over_a_slim_device() {
    let td = TempDir::new().unwrap();
    let held = active_lease(td.path(), "SLIM-HELD", Some("aaaa1111"), true);
    // A lapsed slim lease XCLoom booted, still running.
    let lapsed = SimLease {
        udid: "SLIM-LAPSED".into(),
        expires_at_epoch_secs: NOW - 1,
        token: LeaseToken::parse("bbbb2222").unwrap(),
        ..held.clone()
    };
    write_lease_atomic(td.path(), &lapsed).unwrap();
    let mut host = Host::new(
        td.path(),
        vec![
            dev("SLIM-HELD", "Booted"),
            dev("SLIM-LAPSED", "Booted"),
            dev("FREE-1", "Shutdown"),
        ],
    );
    let mut stock = req("iPhone");
    stock.slim = false;
    stock.token = Some(held.token.clone());
    let l = lease_cap(&mut host, td.path(), &stock, NOW + 1).unwrap();
    assert_eq!(l.udid, "FREE-1");
    assert!(!l.slim && l.booted_by_xcloom);
    assert_eq!(host.booted, vec!["FREE-1"]);

    // With no shut-down device left, the refusal names the slim ones.
    let mut stock = req("iPhone");
    stock.slim = false;
    let err = lease_cap(&mut host, td.path(), &stock, NOW + 2).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("SLIM-LAPSED") && msg.contains("booted slim"),
        "{msg}"
    );
}

#[test]
fn stock_adopt_refuses_a_device_booted_slim_by_someone_else() {
    let td = TempDir::new().unwrap();
    let mut host = Host::new(td.path(), vec![dev("FOREIGN-1", "Booted")]);
    host.disabled = vec!["widgets".into()];
    let mut r = req("FOREIGN-1");
    r.adopt_booted = true;
    r.slim = false;
    let err = lease_cap(&mut host, td.path(), &r, NOW).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("cannot adopt") && msg.contains("widgets"),
        "{msg}"
    );
    assert!(list_leases_in_dir(td.path()).unwrap().is_empty());

    host.disabled.clear();
    let l = lease_cap(&mut host, td.path(), &r, NOW).unwrap();
    assert!(l.adopted && !l.slim);
}

#[test]
fn release_shuts_down_outside_the_gate_and_deletes_the_record_afterwards() {
    let td = TempDir::new().unwrap();
    let lease = active_lease(td.path(), "REL-1", Some("cccc3333"), true);
    let mut host = Host::new(td.path(), vec![dev("REL-1", "Booted")]);
    let caller = Caller::Token(lease.token.clone());
    let out = release_lease_with(&mut host, td.path(), "REL-1", true, &caller, NOW + 1).unwrap();
    assert!(out.released && out.shut_down);
    assert_eq!(
        host.shutdowns,
        vec![ShutdownSeen {
            udid: "REL-1".into(),
            gate_free: true,
            record_marked: Some(true),
        }]
    );
    assert!(list_leases_in_dir(td.path()).unwrap().is_empty());
}

#[test]
fn a_failed_release_shutdown_keeps_a_lapsed_record_for_the_reaper() {
    let td = TempDir::new().unwrap();
    let lease = active_lease(td.path(), "REL-FAIL", Some("dddd4444"), true);
    let mut host = Host::new(td.path(), vec![dev("REL-FAIL", "Booted")]);
    host.fail_shutdown = true;
    let caller = Caller::Token(lease.token.clone());
    let err =
        release_lease_with(&mut host, td.path(), "REL-FAIL", true, &caller, NOW + 1).unwrap_err();
    assert!(format!("{err:#}").contains("reaper"), "{err:#}");

    let kept = read_lease_for_udid_in_dir(td.path(), "REL-FAIL")
        .unwrap()
        .expect("record kept after a failed shutdown");
    assert!(kept.matches_identity(&lease) && kept.shutting_down.is_none());
    assert_ne!(kept.state_at(NOW + 1), LeaseState::Active);
    // Nobody can take over a device whose shutdown failed as if it were held.
    assert_eq!(
        may_use(Some(&kept), &Caller::Pid(me()), NOW + 1),
        Decision::Free
    );

    let mut seen = Vec::new();
    let reaped = reap_expired_leases_in_dir_with_probes(
        td.path(),
        NOW + 2,
        |_| Some(DEFAULT_TEST_BOOT_TOKEN.to_string()),
        |_| DeviceStateProbe::State("Booted".into()),
        |u| {
            seen.push((u.to_string(), gate_is_free(td.path())));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(reaped, vec!["REL-FAIL"]);
    assert_eq!(seen, vec![("REL-FAIL".to_string(), true)]);
    assert!(list_leases_in_dir(td.path()).unwrap().is_empty());
}

#[test]
fn the_reaper_marks_the_record_and_keeps_it_when_its_shutdown_fails() {
    let td = TempDir::new().unwrap();
    let lease = active_lease(td.path(), "REAP-1", Some("eeee5555"), true);
    let expired = SimLease {
        expires_at_epoch_secs: NOW,
        ..lease
    };
    write_lease_atomic(td.path(), &expired).unwrap();
    let dir = td.path().to_path_buf();
    let mut marked_during = Vec::new();
    let reaped = reap_expired_leases_in_dir_with_probes(
        &dir,
        NOW + 1,
        |_| Some(DEFAULT_TEST_BOOT_TOKEN.to_string()),
        |_| DeviceStateProbe::State("Booted".into()),
        |u| {
            let rec = read_lease_for_udid_in_dir(&dir, u).unwrap().unwrap();
            marked_during.push((rec.shutting_down.is_some(), gate_is_free(&dir)));
            anyhow::bail!("CoreSimulator is not responding")
        },
    )
    .unwrap();
    assert!(reaped.is_empty());
    assert_eq!(marked_during, vec![(true, true)]);
    let kept = read_lease_for_udid_in_dir(&dir, "REAP-1").unwrap().unwrap();
    assert!(kept.shutting_down.is_none());
}

#[test]
fn a_device_being_shut_down_is_busy_for_new_leases() {
    let td = TempDir::new().unwrap();
    let lease = active_lease(td.path(), "MARKED-1", Some("ffff6666"), true);
    let marked = lease.marked_shutting_down(NOW + 1);
    write_lease_atomic(td.path(), &marked).unwrap();
    let mut host = Host::new(td.path(), vec![dev("MARKED-1", "Booted")]);
    let err = lease_cap(&mut host, td.path(), &req("MARKED-1"), NOW + 2).unwrap_err();
    assert!(format!("{err:#}").contains("leased or booting"), "{err:#}");
    let reaped = reap_expired_leases_in_dir_with_probes(
        td.path(),
        NOW + 2,
        |_| Some(DEFAULT_TEST_BOOT_TOKEN.to_string()),
        |_| DeviceStateProbe::State("Booted".into()),
        |_| Ok(()),
    )
    .unwrap();
    assert!(reaped.is_empty(), "reaper raced a running shutdown");
}

#[test]
fn the_reaper_spares_a_device_whose_cold_boot_is_still_running() {
    let td = TempDir::new().unwrap();
    // The provisional lease a booter writes before `simctl boot`, now past its short TTL.
    let lease = active_lease(td.path(), "COLD-1", Some("abab7777"), true);
    let provisional = SimLease {
        expires_at_epoch_secs: NOW + 30,
        ..lease
    };
    write_lease_atomic(td.path(), &provisional).unwrap();
    let slot = create_boot_slot_locked(td.path(), "COLD-1", true, NOW).unwrap();
    let mut shut = Vec::new();
    let reaped = reap_expired_leases_in_dir_with_probes(
        td.path(),
        NOW + 200,
        |_| Some(DEFAULT_TEST_BOOT_TOKEN.to_string()),
        |_| DeviceStateProbe::State("Booted".into()),
        |u| {
            shut.push(u.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert!(reaped.is_empty() && shut.is_empty(), "shut down mid-boot");

    slot.release();
    let reaped = reap_expired_leases_in_dir_with_probes(
        td.path(),
        NOW + 200,
        |_| Some(DEFAULT_TEST_BOOT_TOKEN.to_string()),
        |_| DeviceStateProbe::State("Booted".into()),
        |u| {
            shut.push(u.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(reaped, vec!["COLD-1"]);
    assert_eq!(shut, vec!["COLD-1"]);
}

#[test]
fn every_pool_lease_resets_the_device_to_the_clean_baseline() {
    let td = TempDir::new().unwrap();
    let mut host = Host::new(td.path(), vec![dev("RESET-1", "Shutdown")]);
    let l = lease_cap(&mut host, td.path(), &req("RESET-1"), NOW).unwrap();
    assert_eq!(host.resets, vec![l.udid]);
}

#[test]
fn a_busy_boot_gate_fails_with_its_holder_instead_of_blocking() {
    let td = TempDir::new().unwrap();
    let dir = td.path().to_path_buf();
    let held = BootGateFileLock::acquire(&dir).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_dir = dir.clone();
    std::thread::spawn(move || {
        TEST_BOOT_GATE_MIN_WAIT.with(|c| c.set(Some(Duration::from_millis(40))));
        let res = renew_lease_in_dir(&worker_dir, "GATE-1", None, &Caller::Pid(me()), NOW);
        let _ = tx.send(res.map(|_| ()).map_err(|e| format!("{e:#}")));
    });
    let res = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("renew blocked on the boot-gate lock");
    let msg = res.unwrap_err();
    assert!(
        msg.contains("stayed busy") && msg.contains(&format!("pid {}", me())),
        "{msg}"
    );
    drop(held);
}

#[test]
fn sim_shutdown_refuses_a_device_someone_else_leased() {
    let td = TempDir::new().unwrap();
    active_lease(td.path(), "OTHERS-1", Some("1234abcd"), true);
    let mut host = Host::new(td.path(), vec![dev("OTHERS-1", "Booted")]);
    let stranger = Caller::Token(LeaseToken::parse("99999999").unwrap());
    let err =
        shutdown_leased_with(&mut host, td.path(), "OTHERS-1", &stranger, NOW + 1).unwrap_err();
    let foreign = err
        .downcast_ref::<ForeignLeaseError>()
        .expect("simulator_leased error");
    assert_eq!(foreign.action, "stop");
    assert!(host.shutdowns.is_empty());
    assert!(read_lease_for_udid_in_dir(td.path(), "OTHERS-1")
        .unwrap()
        .is_some());
}

#[test]
fn sim_shutdown_of_your_own_lease_releases_it() {
    let td = TempDir::new().unwrap();
    let lease = active_lease(td.path(), "MINE-1", Some("5678abcd"), false);
    let mut host = Host::new(td.path(), vec![dev("MINE-1", "Booted")]);
    let out = shutdown_leased_with(
        &mut host,
        td.path(),
        "MINE-1",
        &Caller::Token(lease.token.clone()),
        NOW + 1,
    )
    .unwrap();
    assert!(out.lease_released);
    assert_eq!(
        host.shutdowns,
        vec![ShutdownSeen {
            udid: "MINE-1".into(),
            gate_free: true,
            record_marked: Some(true),
        }]
    );
    assert!(list_leases_in_dir(td.path()).unwrap().is_empty());

    // No lease at all: shut down as asked.
    let out =
        shutdown_leased_with(&mut host, td.path(), "NOBODY-1", &Caller::Pid(me()), NOW).unwrap();
    assert!(!out.lease_released);
    assert_eq!(host.shutdowns.len(), 2);
}

#[test]
fn bounded_commands_return_output_or_stop_at_the_timeout() {
    let mut ok = std::process::Command::new("/bin/echo");
    ok.arg("hi");
    let out = crate::boot::output_with_timeout(ok, Duration::from_secs(10)).unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hi");

    // `cat` waits on a pipe nobody writes to, like a `simctl` stuck in CoreSimulator. It never
    // ends on its own, so without the timeout the guard fails the test instead of hanging it,
    // and the stand-in, which records its pid before it becomes `cat`, is killed while the test
    // unwinds.
    let fifo = TempDir::new().unwrap();
    let never_written = fifo.path().join("never-written");
    let _reap = xcloom_test_support::KillPidFileOnDrop::on_failure(fifo.path().join("cat.pid"));
    let err = xcloom_test_support::hang_guard(
        Duration::from_secs(60),
        "simctl stand-in past its 50 ms timeout",
        move || {
            let mut hang = std::process::Command::new("/bin/sh");
            hang.args([
                "-c",
                "echo $$ > \"${0%/*}/cat.pid\" && mkfifo \"$0\" && exec cat \"$0\"",
            ]);
            hang.arg(never_written);
            crate::boot::output_with_timeout(hang, Duration::from_millis(50)).unwrap_err()
        },
    );
    assert!(
        xcloom_core::process_guard::CommandTimedOut::find(&err).is_some(),
        "{err:#}"
    );
}

#[test]
fn renewing_your_own_lease_keeps_the_state_you_set() {
    let td = TempDir::new().unwrap();
    let mut host = Host::new(td.path(), vec![dev("RESET-2", "Shutdown")]);
    let first = lease_cap(&mut host, td.path(), &req("RESET-2"), NOW).unwrap();
    assert_eq!(host.resets, vec![first.udid.clone()]);
    // The holder leases again with its token (renew in place): its settings stay.
    let mut again = req("RESET-2");
    again.token = Some(first.token.clone());
    let second = lease_cap(&mut host, td.path(), &again, NOW + 1).unwrap();
    assert_eq!(second.token, first.token);
    assert_eq!(
        host.resets,
        vec![first.udid],
        "a renewal must not reset the device"
    );
}

/// The TTL-only lease `xcloom run --keep-sim` leaves: no owner process, a token, 30 min TTL.
fn kept_run_lease(dir: &Path, udid: &str, written_at: u64, booted_by_xcloom: bool) -> SimLease {
    let lease = SimLease {
        udid: udid.into(),
        device_name: format!("iPhone 18 {udid}"),
        runtime: "iOS.27.1".into(),
        owner_pid: 0,
        acquired_at_epoch_secs: written_at,
        heartbeat_at_epoch_secs: written_at,
        expires_at_epoch_secs: written_at + 1800,
        ttl_secs: 1800,
        booted_by_xcloom,
        adopted: !booted_by_xcloom,
        token: LeaseToken::parse("aaaa1111bbbb2222").unwrap(),
        ..SimLease::default()
    };
    write_lease_atomic(dir, &lease).unwrap();
    lease
}

#[test]
fn only_a_ttl_only_lease_on_a_shut_down_simulator_listed_after_it_outlived_it() {
    let td = TempDir::new().unwrap();
    let kept = kept_run_lease(td.path(), "KEPT-0", NOW, false);
    let owned = SimLease {
        owner_pid: me(),
        ..kept.clone()
    };
    let guarded = SimLease {
        guard: Some(GuardedLease {
            phase: SimLeaseStatePhase::Booted,
            lease_started_at_unix_sec: NOW,
            boot_cmd_pid: None,
            boot_cmd_start_time: None,
            watchdog_pid: None,
            watchdog_start_time: None,
        }),
        ..kept.clone()
    };
    let rows: [(&str, &SimLease, &str, u64, bool); 8] = [
        ("shut down, listed later", &kept, "Shutdown", NOW + 1, true),
        (
            "state compared without case",
            &kept,
            "shutdown",
            NOW + 1,
            true,
        ),
        ("still booted", &kept, "Booted", NOW + 1, false),
        ("booting", &kept, "Booting", NOW + 1, false),
        ("shutting down", &kept, "Shutting Down", NOW + 1, false),
        (
            "listed in the second it was written",
            &kept,
            "Shutdown",
            NOW,
            false,
        ),
        (
            "owned by a live process",
            &owned,
            "Shutdown",
            NOW + 1,
            false,
        ),
        ("guard lease", &guarded, "Shutdown", NOW + 1, false),
    ];
    for (label, lease, state, inventory_at, want) in rows {
        assert_eq!(
            lease_outlived_its_simulator(lease, state, inventory_at),
            want,
            "{label}"
        );
    }
}

#[test]
fn a_run_kept_lease_on_a_shut_down_simulator_is_taken_over_without_waiting() {
    let td = TempDir::new().unwrap();
    let old = kept_run_lease(td.path(), "KEPT-1", NOW, false);
    let mut host = Host::new(td.path(), vec![dev("KEPT-1", "Shutdown")]);
    // Another project asks for that exact device a minute later, without the old token.
    let l = lease_cap(&mut host, td.path(), &req("KEPT-1"), NOW + 60).unwrap();
    assert_eq!(l.udid, "KEPT-1");
    assert_ne!(
        l.token, old.token,
        "the new holder must not get the old token"
    );
    assert!(l.booted_by_xcloom && !l.adopted);
    assert_eq!(host.booted, vec!["KEPT-1"]);
    // The old token no longer holds anything.
    let err = renew_lease_in_dir(
        td.path(),
        "KEPT-1",
        None,
        &Caller::Token(old.token.clone()),
        NOW + 61,
    )
    .unwrap_err();
    assert!(!format!("{err:#}").is_empty());
}

#[test]
fn a_run_kept_lease_on_a_running_or_just_booted_simulator_stays_protected() {
    let td = TempDir::new().unwrap();
    // Still booted: the holder may reload into it at any moment.
    let booted = kept_run_lease(td.path(), "KEPT-2", NOW, false);
    // Shut down, but the record was written in the same second the device list was taken: the
    // list may predate a boot that has finished since.
    let fresh = kept_run_lease(td.path(), "KEPT-3", NOW + 60, true);
    // Shut down, but bound to a live owner process (`--keep-sim --owner-pid`).
    let owned = SimLease {
        owner_pid: me(),
        owner_start_time: xcloom_core::process_guard::process_start_time(me()),
        ..kept_run_lease(td.path(), "KEPT-4", NOW, false)
    };
    write_lease_atomic(td.path(), &owned).unwrap();
    let mut host = Host::new(
        td.path(),
        vec![
            dev("KEPT-2", "Booted"),
            dev("KEPT-3", "Shutdown"),
            dev("KEPT-4", "Shutdown"),
        ],
    );
    for udid in ["KEPT-2", "KEPT-3", "KEPT-4"] {
        let err = lease_cap(&mut host, td.path(), &req(udid), NOW + 60).unwrap_err();
        assert!(format!("{err:#}").contains("leased"), "{udid}: {err:#}");
    }
    assert!(host.booted.is_empty() && host.shutdowns.is_empty());
    let left = list_leases_in_dir(td.path()).unwrap();
    for want in [&booted, &fresh, &owned] {
        let rec = left.iter().find(|l| l.udid == want.udid).unwrap();
        assert_eq!(rec.token, want.token, "{} was rewritten", want.udid);
    }
}

#[test]
fn a_taken_over_lease_does_not_count_against_the_pool() {
    let td = TempDir::new().unwrap();
    // XCLoom booted it for the kept run, so the active record would hold the only slot.
    kept_run_lease(td.path(), "KEPT-5", NOW, true);
    let mut host = Host::new(td.path(), vec![dev("KEPT-5", "Shutdown")]);
    let l = lease_simulator_with_cap(&mut host, td.path(), &req("KEPT-5"), NOW + 60, 1).unwrap();
    assert_eq!(l.udid, "KEPT-5");
    assert_eq!(host.booted, vec!["KEPT-5"]);
}

#[test]
fn a_free_device_is_preferred_over_taking_over_a_shut_down_kept_lease() {
    let td = TempDir::new().unwrap();
    let kept = kept_run_lease(td.path(), "KEPT-6", NOW, false);
    // Same model and runtime; the kept device is listed first, so only the claim rank decides.
    let mut host = Host::new(
        td.path(),
        vec![dev("KEPT-6", "Shutdown"), dev("FREE-6", "Shutdown")],
    );
    let first = lease_cap(&mut host, td.path(), &req("iPhone"), NOW + 60).unwrap();
    assert_eq!(
        first.udid, "FREE-6",
        "a generic request took the kept device"
    );
    let still_kept = list_leases_in_dir(td.path())
        .unwrap()
        .into_iter()
        .find(|l| l.udid == "KEPT-6")
        .unwrap();
    assert_eq!(still_kept.token, kept.token);
    // With the free device taken, the next generic request may take the kept one over.
    let mut second_req = req("iPhone");
    second_req.owner_pid = None;
    let second = lease_cap(&mut host, td.path(), &second_req, NOW + 61).unwrap();
    assert_eq!(second.udid, "KEPT-6");
    assert_ne!(second.token, kept.token);
    assert_eq!(host.booted, vec!["FREE-6", "KEPT-6"]);
}
