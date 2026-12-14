//! One lease store for pool leases and guard leases, tokens, and records from older releases.

use super::*;
use crate::boot::{BootOptions, CmdOutput, CommandRunner, SimPlatformFamily, SimulatorDevice};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const NOW: u64 = 1_800_000_000;
const GUARD_UDID: &str = "DEAD0000-0000-4000-8000-0000000000A1";

#[derive(Default)]
struct Host {
    devices: Vec<SimulatorDevice>,
    booted: Vec<String>,
    shut_down: Vec<String>,
    live_tokens: std::collections::BTreeMap<String, crate::boot::SimBootInstanceInfo>,
}

impl SimHost for Host {
    fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>> {
        Ok(self.devices.clone())
    }
    fn boot(&mut self, dev: &SimulatorDevice, _slim: bool) -> Result<()> {
        self.booted.push(dev.udid.clone());
        let pid = 41_000 + self.booted.len() as u32;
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
        None
    }
    fn disabled_slim_categories(&mut self, _udid: &str) -> Vec<String> {
        Vec::new()
    }
    fn reset_to_clean_baseline(&mut self, _udid: &str) -> crate::device_state::ResetReport {
        crate::device_state::ResetReport::default()
    }
    fn sim_boot_instance_info(&mut self, udid: &str) -> Option<crate::boot::SimBootInstanceInfo> {
        self.live_tokens.get(udid).cloned()
    }
}

fn dev(udid: &str, name: &str, state: &str) -> SimulatorDevice {
    SimulatorDevice {
        udid: udid.into(),
        name: name.into(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-1".into(),
        state: state.into(),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".into(),
    }
}

fn request(query: &str) -> LeaseRequest {
    LeaseRequest::new(query, Some(std::process::id()), 600)
}

fn lease_at(host: &mut Host, dir: &Path, req: &LeaseRequest) -> Result<SimLease> {
    lease_simulator_with(host, dir, req, NOW)
}

/// A guard record exactly as releases before the merge wrote it (`<UDID>.state.json`).
fn write_legacy_guard_state(dir: &Path, udid: &str, owner_pid: u32, lease_id: &str) {
    let rec = serde_json::json!({
        "pid": owner_pid,
        "lease_id": lease_id,
        "udid": udid,
        "phase": "booted",
        "lease_started_at_unix_sec": NOW - 30,
        "boot_token": "91208:Fri Nov 20 04:21:30 2026",
        "watchdog_pid": owner_pid,
    });
    fs::write(
        dir.join(format!("{udid}.state.json")),
        serde_json::to_vec(&rec).unwrap(),
    )
    .unwrap();
}

#[test]
fn pool_record_from_before_tokens_still_blocks_the_device() {
    let td = TempDir::new().unwrap();
    // Written by an older release: no `schema`, no `token`.
    let raw = serde_json::json!({
        "udid": "OLD-POOL-1",
        "device_name": "iPhone 18 Pro",
        "runtime": "iOS 27.1",
        "platform_family": "ios",
        "owner_pid": 1,
        "acquired_at_epoch_secs": NOW - 10,
        "heartbeat_at_epoch_secs": NOW - 10,
        "expires_at_epoch_secs": NOW + 600,
        "ttl_secs": 610,
        "booted_by_xcloom": true
    });
    fs::write(
        td.path().join("OLD-POOL-1.json"),
        serde_json::to_vec(&raw).unwrap(),
    )
    .unwrap();
    let old = read_lease_for_udid_in_dir(td.path(), "OLD-POOL-1")
        .unwrap()
        .expect("old record readable");
    assert_eq!(old.schema, 0);
    assert!(old.token.is_empty());
    assert_eq!(old.state_at(NOW), LeaseState::Active);

    let mut host = Host {
        devices: vec![dev("OLD-POOL-1", "iPhone 18 Pro", "Booted")],
        ..Host::default()
    };
    let mut req = request("OLD-POOL-1");
    req.adopt_booted = true;
    let err = lease_at(&mut host, td.path(), &req).unwrap_err();
    assert!(
        format!("{err:#}").contains("leased or booting"),
        "an existing old lease must not look free: {err:#}"
    );
}

#[test]
fn legacy_guard_state_is_visible_then_moved_into_the_store() {
    let td = TempDir::new().unwrap();
    let dir = td.path();
    let owner = std::process::id();
    write_legacy_guard_state(dir, GUARD_UDID, owner, "0123456789abcdef0123456789abcdef");

    // Readers see the old guard lease before anything migrates it.
    let seen = read_lease_for_udid_in_dir(dir, GUARD_UDID)
        .unwrap()
        .expect("legacy guard lease readable");
    assert_eq!(seen.owner_pid, owner);
    assert_eq!(seen.token.as_str(), "0123456789abcdef0123456789abcdef");
    assert_eq!(
        seen.guard.as_ref().map(|g| g.phase),
        Some(SimLeaseStatePhase::Booted)
    );
    assert_eq!(seen.state_at(NOW), LeaseState::Active);
    let listed = list_leases_in_dir(dir).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].udid, GUARD_UDID);

    // The pool treats the device as taken even though its record is still in the old format.
    let mut host = Host {
        devices: vec![
            dev(GUARD_UDID, "iPhone 18 Pro", "Booted"),
            dev("FREE-1", "iPhone 18 Pro", "Shutdown"),
        ],
        ..Host::default()
    };
    let mut held = request(GUARD_UDID);
    held.adopt_booted = true;
    assert!(lease_at(&mut host, dir, &held).is_err());

    // Any mutating call moves the record into `<UDID>.json` and removes the old file.
    let other = lease_at(&mut host, dir, &request("FREE-1")).unwrap();
    assert_eq!(other.udid, "FREE-1");
    assert!(!dir.join(format!("{GUARD_UDID}.state.json")).exists());
    let moved: SimLease =
        serde_json::from_slice(&fs::read(dir.join(format!("{GUARD_UDID}.json"))).unwrap()).unwrap();
    assert_eq!(moved.token.as_str(), "0123456789abcdef0123456789abcdef");
    assert_eq!(
        moved.boot_token.as_deref(),
        Some("91208:Fri Nov 20 04:21:30 2026")
    );
    assert!(moved.guard.is_some());
}

#[test]
fn ttl_only_lease_renews_and_releases_only_with_its_token() {
    let td = TempDir::new().unwrap();
    let mut host = Host {
        devices: vec![dev("TTL-1", "iPhone 18 Pro", "Shutdown")],
        ..Host::default()
    };
    let req = LeaseRequest::new("TTL-1", None, 600);
    let lease = lease_at(&mut host, td.path(), &req).unwrap();
    assert_eq!(lease.owner_pid, 0);
    assert!(!lease.token.is_empty());
    assert_eq!(lease.schema, LEASE_RECORD_SCHEMA);

    let no_token = Caller::Pid(std::process::id());
    let err = renew_lease_in_dir(td.path(), "TTL-1", None, &no_token, NOW + 1).unwrap_err();
    assert!(format!("{err:#}").contains("--lease-token"), "{err:#}");
    let err =
        release_lease_with(&mut host, td.path(), "TTL-1", true, &no_token, NOW + 1).unwrap_err();
    assert!(
        format!("{err:#}").contains("refusing to release"),
        "{err:#}"
    );
    assert!(
        host.shut_down.is_empty(),
        "a refused release must not shut down"
    );

    let holder = Caller::Token(lease.token.clone());
    let renewed = renew_lease_in_dir(td.path(), "TTL-1", Some(900), &holder, NOW + 2).unwrap();
    assert_eq!(renewed.token, lease.token);
    assert_eq!(renewed.expires_at_epoch_secs, NOW + 2 + 900);
    let out = release_lease_with(&mut host, td.path(), "TTL-1", true, &holder, NOW + 3).unwrap();
    assert!(out.released && out.shut_down);
}

#[test]
fn lease_request_with_token_renews_in_place_and_without_it_waits() {
    let td = TempDir::new().unwrap();
    let mut host = Host {
        devices: vec![dev("HELD-1", "iPhone 18 Pro", "Shutdown")],
        ..Host::default()
    };
    let first = lease_at(
        &mut host,
        td.path(),
        &LeaseRequest::new("HELD-1", None, 600),
    )
    .unwrap();
    host.devices[0].state = "Booted".into();

    let mut stranger = LeaseRequest::new("HELD-1", None, 600);
    stranger.adopt_booted = true;
    assert!(lease_at(&mut host, td.path(), &stranger).is_err());

    let mut holder = LeaseRequest::new("HELD-1", None, 600);
    holder.token = Some(first.token.clone());
    let again = lease_at(&mut host, td.path(), &holder).unwrap();
    assert_eq!(again.token, first.token, "renewal keeps the holder's token");
    assert_eq!(host.booted, vec!["HELD-1"], "renewal must not boot again");
}

#[test]
fn substring_match_is_marked_and_exact_match_wins() {
    let td = TempDir::new().unwrap();
    let mut host = Host {
        devices: vec![
            dev("MAX-1", "iPhone 18 Pro Max", "Shutdown"),
            dev("PRO-1", "iPhone 18 Pro", "Shutdown"),
        ],
        ..Host::default()
    };
    let exact = lease_at(&mut host, td.path(), &request("iPhone 18 Pro")).unwrap();
    assert_eq!(exact.udid, "PRO-1");
    assert_eq!(exact.matched_by, None);

    let sub = lease_at(&mut host, td.path(), &request("18 Pro Max")).unwrap();
    let td2 = TempDir::new().unwrap();
    let mut host2 = Host {
        devices: vec![
            dev("MAX-1", "iPhone 18 Pro Max", "Shutdown"),
            dev("PRO-1", "iPhone 18 Pro", "Shutdown"),
        ],
        ..Host::default()
    };
    let only_sub = lease_at(&mut host2, td2.path(), &request("Pro Max")).unwrap();
    assert_eq!(sub.udid, "MAX-1");
    assert_eq!(only_sub.matched_by.as_deref(), Some("substring"));
    let json = serde_json::to_value(&only_sub).unwrap();
    assert_eq!(json["matched_by"], "substring");
}

#[test]
fn listings_never_hand_out_tokens() {
    let td = TempDir::new().unwrap();
    let mut host = Host {
        devices: vec![dev("LIST-1", "iPhone 18 Pro", "Shutdown")],
        ..Host::default()
    };
    let lease = lease_at(&mut host, td.path(), &request("LIST-1")).unwrap();
    assert!(!lease.token.is_empty());
    let views = list_lease_views_in_dir(td.path(), NOW).unwrap();
    assert_eq!(views.len(), 1);
    assert!(views[0].lease.token.is_empty());
    assert!(serde_json::to_value(&views[0])
        .unwrap()
        .get("token")
        .is_none());
}

struct OkBoot;

impl CommandRunner for OkBoot {
    fn run(&mut self, _program: &str, _args: &[String]) -> Result<CmdOutput> {
        Ok(CmdOutput {
            success: true,
            code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }
    fn pause(&mut self, _d: std::time::Duration) {}
}

fn guard_boot_opts() -> BootOptions {
    BootOptions {
        slim: false,
        boot_cmd: Some(vec!["/fake/sim-boot".to_string(), "{udid}".to_string()]),
        reject_already_booted: true,
        ..BootOptions::default()
    }
}

#[test]
fn guard_lease_refuses_a_device_with_an_active_pool_lease() {
    let td = TempDir::new().unwrap();
    let mut host = Host {
        devices: vec![dev(GUARD_UDID, "iPhone 18 Pro", "Shutdown")],
        ..Host::default()
    };
    // `sim lease --ttl-only` holds the device (it is Shutdown again, e.g. shut down externally).
    let pool = LeaseRequest::new(GUARD_UDID, None, 600);
    lease_simulator_with(&mut host, td.path(), &pool, now_epoch_secs()).unwrap();

    let state_file = td.path().join(format!("{GUARD_UDID}.json"));
    let mut runner = OkBoot;
    let err = SimLeaseGuard::boot_locked_candidate_with_hooks(
        std::process::id(),
        &dev(GUARD_UDID, "iPhone 18 Pro", "Shutdown"),
        LeaseToken::generate(),
        now_epoch_secs(),
        state_file.clone(),
        None,
        Some(&mut runner),
        &guard_boot_opts(),
        &[],
        None,
        None,
        None,
        1,
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("currently leased by"),
        "guard must see the pool lease: {err:#}"
    );
    let kept: SimLease = serde_json::from_slice(&fs::read(&state_file).unwrap()).unwrap();
    assert!(
        kept.guard.is_none(),
        "the pool record must be left as it was"
    );
}

#[test]
fn pool_lease_waits_for_a_device_held_by_a_guard_lease() {
    let td = TempDir::new().unwrap();
    let state_file = td.path().join(format!("{GUARD_UDID}.json"));
    let token = LeaseToken::generate();
    let rec = test_guard_record(GuardRecordSpec {
        udid: GUARD_UDID,
        owner_pid: std::process::id(),
        token: &token,
        phase: SimLeaseStatePhase::Booted,
        lease_started_at_unix_sec: NOW - 5,
        boot_cmd_pid: None,
        boot_token: Some("1:Fri Nov 20 04:21:30 2026".into()),
        watchdog_pid: None,
    });
    fs::write(&state_file, serde_json::to_vec(&rec).unwrap()).unwrap();
    // A guard lease has no TTL: it stays active as long as its owner runs.
    assert_eq!(rec.state_at(NOW + 86_400), LeaseState::Active);

    let mut host = Host {
        devices: vec![dev(GUARD_UDID, "iPhone 18 Pro", "Booted")],
        ..Host::default()
    };
    let mut req = request(GUARD_UDID);
    req.adopt_booted = true;
    let err = lease_at(&mut host, td.path(), &req).unwrap_err();
    assert!(format!("{err:#}").contains("leased or booting"), "{err:#}");

    // The reaper leaves guard records to the guard's watchdog, even long past any TTL.
    let reaped = reap_expired_leases_in_dir(td.path(), NOW + 86_400, |_| Ok(())).unwrap();
    assert!(reaped.is_empty());
    assert!(state_file.exists());
}

#[test]
fn a_lease_on_a_shut_down_simulator_can_be_reclaimed_but_never_a_running_one() {
    let td = TempDir::new().unwrap();
    let mut host = Host {
        devices: vec![dev("GHOST-1", "iPhone 18 Pro", "Shutdown")],
        ..Host::default()
    };
    let lease = lease_at(
        &mut host,
        td.path(),
        &LeaseRequest::new("GHOST-1", None, 600),
    )
    .unwrap();
    let stranger = Caller::Pid(std::process::id());

    // Running: refused even with --force.
    host.devices = vec![dev("GHOST-1", "iPhone 18 Pro", "Booted")];
    let err = release_lease_forced_with(
        &mut host,
        td.path(),
        "GHOST-1",
        true,
        &stranger,
        NOW + 1,
        true,
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("refusing to release"),
        "{err:#}"
    );
    assert!(
        !format!("{err:#}").contains("--force"),
        "no --force hint while it runs: {err:#}"
    );

    // Shut down, token-holding lease: needs --force, and the refusal says so.
    host.devices = vec![dev("GHOST-1", "iPhone 18 Pro", "Shutdown")];
    host.live_tokens.remove("GHOST-1");
    let err =
        release_lease_with(&mut host, td.path(), "GHOST-1", true, &stranger, NOW + 2).unwrap_err();
    assert!(
        format!("{err:#}").contains("`--force` removes the lease"),
        "{err:#}"
    );
    let out = release_lease_forced_with(
        &mut host,
        td.path(),
        "GHOST-1",
        true,
        &stranger,
        NOW + 3,
        true,
    )
    .unwrap();
    assert!(out.released && !out.shut_down);
    assert!(out.reclaimed_from.is_some());
    assert!(host.shut_down.is_empty(), "nothing to shut down");
    assert!(read_lease_for_udid_in_dir(td.path(), "GHOST-1")
        .unwrap()
        .is_none());

    // A TTL-only record from before tokens existed: nobody can prove holding it, so a shut-down
    // one is removed without --force.
    let mut legacy = lease_at(
        &mut host,
        td.path(),
        &LeaseRequest::new("GHOST-1", None, 600),
    )
    .unwrap();
    legacy.token = LeaseToken::default();
    write_lease_atomic(td.path(), &legacy).unwrap();
    let out =
        release_lease_with(&mut host, td.path(), "GHOST-1", true, &stranger, NOW + 4).unwrap();
    assert!(out.released);
    let _ = lease;
}
