use super::*;
use tempfile::TempDir;
use xcloom_core::process_guard::{is_process_alive, CommandTimedOut};

const DEVICES_JSON: &str = r#"{"result":{"devices":[{"identifier":"CD-1","hardwareProperties":{"udid":"UDID-STUB","reality":"physical"},"deviceProperties":{"name":"Stub Phone","osVersionNumber":"27.1"},"connectionProperties":{"transportType":"wired","pairingState":"paired"}}]}}"#;

/// Installs a stand-in `xcrun` whose `devicectl` subcommands are answered by `cases`
/// (shell `case` arms over "$2 $3 $4").
fn stub_xcrun(dir: &Path, cases: &str) -> PathBuf {
    let path = dir.join("xcrun");
    let body = format!(
        "#!/bin/sh\ncase \"$2 $3 $4\" in\n  \"list devices \"*) echo '{DEVICES_JSON}' ;;\n{cases}\n  *) echo \"unexpected: $*\" >&2; exit 64 ;;\nesac\n"
    );
    xcloom_test_support::write_cached_stub_script(&path, &body);
    path
}

#[test]
fn a_devicectl_call_that_hangs_is_killed_at_its_limit() {
    let tmp = TempDir::new().unwrap();
    let xcrun = tmp.path().join("xcrun");
    // The stand-in records its pid next to itself (`$0` may be the stub's cached body, a sibling
    // file), then becomes `tail -f /dev/null`, which never ends on its own.
    xcloom_test_support::write_cached_stub_script(
        &xcrun,
        "#!/bin/sh\necho $$ > \"${0%/*}/stand-in.pid\"\nexec /usr/bin/tail -f /dev/null\n",
    );
    // If the limit fails, the guard fails the test and the stand-in is killed while it unwinds.
    let _reap = xcloom_test_support::KillPidFileOnDrop::on_failure(tmp.path().join("stand-in.pid"));
    let err = xcloom_test_support::hang_guard(
        Duration::from_secs(60),
        "devicectl past its 50 ms limit",
        move || {
            Devicectl::with_program(&xcrun, Duration::from_millis(50))
                .list_devices()
                .unwrap_err()
        },
    );
    let timed_out = CommandTimedOut::find(&err).expect("a timeout error");
    assert!(
        !is_process_alive(timed_out.pid as libc::pid_t),
        "devicectl process {} still running",
        timed_out.pid
    );
}

#[test]
fn a_failed_crash_report_copy_fails_the_pull_instead_of_reporting_zero_files() {
    let tmp = TempDir::new().unwrap();
    let xcrun = stub_xcrun(
        tmp.path(),
        r#"  "device info files") echo '{"result":{"files":[{"relativePath":"App-2026-11-28.ips"}]}}' ;;
  "device copy from") echo '{"error":{"localizedDescription":"copy denied by device"}}'; exit 1 ;;"#,
    );
    let dc = Devicectl::with_program(&xcrun, Duration::from_secs(20));
    let err = pull_crashes_with(&dc, "auto", &tmp.path().join("out")).unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("copy denied by device"), "{text}");
    assert!(text.contains("App-2026-11-28.ips"), "{text}");
}

#[test]
fn a_failed_crash_report_listing_is_an_error() {
    let tmp = TempDir::new().unwrap();
    let xcrun = stub_xcrun(
        tmp.path(),
        r#"  "device info files") echo 'device locked' >&2; exit 1 ;;"#,
    );
    let dc = Devicectl::with_program(&xcrun, Duration::from_secs(20));
    let err = pull_crashes_with(&dc, "auto", &tmp.path().join("out")).unwrap_err();
    assert!(format!("{err:#}").contains("device locked"), "{err:#}");
}

#[test]
fn terminate_stops_only_the_app_with_that_exact_bundle_identifier() {
    let tmp = TempDir::new().unwrap();
    let killed = tmp.path().join("killed");
    let xcrun = stub_xcrun(
        tmp.path(),
        &format!(
            r#"  "device info processes") echo '{{"result":{{"runningProcesses":[{{"processIdentifier":11,"executable":"file:///private/var/containers/Bundle/Application/U1/Demo.app/Demo"}},{{"processIdentifier":22,"executable":"file:///private/var/containers/Bundle/Application/U2/Other.app/Demo"}},{{"processIdentifier":33,"executable":"file:///usr/libexec/Demo"}}]}}}}' ;;
  "device info apps") echo '{{"result":{{"apps":[{{"bundleIdentifier":"com.acme.Demo","name":"Demo","url":"file:///private/var/containers/Bundle/Application/U1/Demo.app/"}},{{"bundleIdentifier":"com.other.Demo","name":"Demo","url":"file:///private/var/containers/Bundle/Application/U2/Other.app/"}}]}}}}' ;;
  "device process terminate") echo "$*" >> '{}'; echo '{{"result":{{}}}}' ;;"#,
            killed.display()
        ),
    );
    let dc = Devicectl::with_program(&xcrun, Duration::from_secs(20));
    let msg = terminate_with(&dc, "auto", "com.acme.Demo").unwrap();
    assert!(msg.contains("[11]"), "{msg}");
    let log = fs::read_to_string(&killed).unwrap();
    assert_eq!(log.lines().count(), 1, "{log}");
    assert!(log.contains("--pid 11"), "{log}");
}

#[test]
fn terminate_fails_when_installed_apps_cannot_be_listed() {
    let tmp = TempDir::new().unwrap();
    let xcrun = stub_xcrun(
        tmp.path(),
        r#"  "device info processes") echo '{"result":{"runningProcesses":[{"processIdentifier":44,"executable":"file:///x/Demo.app/Demo"}]}}' ;;
  "device info apps") echo 'apps unavailable' >&2; exit 1 ;;
  "device process terminate") echo 'must not be called' >&2; exit 1 ;;"#,
    );
    let dc = Devicectl::with_program(&xcrun, Duration::from_secs(20));
    let err = terminate_with(&dc, "auto", "com.acme.Demo").unwrap_err();
    assert!(format!("{err:#}").contains("apps unavailable"), "{err:#}");
}

#[test]
fn process_match_ignores_other_apps_with_the_same_executable_name() {
    let apps = r#"{"result":{"apps":[{"bundleIdentifier":"com.acme.Demo","url":"file:///b/U1/Demo.app/"}]}}"#;
    let procs = r#"{"result":{"runningProcesses":[
        {"processIdentifier":1,"executable":"file:///b/U1/Demo.app/Demo"},
        {"processIdentifier":2,"executable":"file:///b/U9/Demo.app/Demo"},
        {"processIdentifier":3,"executable":"file:///b/U1/Demo.app2/Demo"},
        {"processIdentifier":4,"executable":"file:///usr/bin/Demo","bundleIdentifier":"com.acme.Demo"}
    ]}}"#;
    assert_eq!(
        find_matching_device_pids(procs, Some(apps), "com.acme.Demo"),
        vec![1, 4]
    );
    assert!(find_matching_device_pids(procs, None, "com.acme.Demo") == vec![4]);
}

const PROCS_AND_APPS: &str = r#"  "device info processes") echo '{"result":{"runningProcesses":[{"processIdentifier":11,"executable":"file:///b/U1/Demo.app/Demo"},{"processIdentifier":33,"executable":"file:///usr/libexec/Demo"}]}}' ;;
  "device info apps") echo '{"result":{"apps":[{"bundleIdentifier":"com.acme.Demo","url":"file:///b/U1/Demo.app/"}]}}' ;;"#;

fn ledger_kills(ledger: &Path, bundle_id: &str) -> Vec<u64> {
    xcloom_core::device_kill_ledger::kills_for(ledger, bundle_id, None, 0)
}

#[test]
fn terminations_are_recorded_in_the_kill_ledger() {
    let tmp = TempDir::new().unwrap();
    let ledger = tmp.path().join("device-kills.jsonl");
    let xcrun = stub_xcrun(
        tmp.path(),
        &format!("{PROCS_AND_APPS}\n  \"device process terminate\") echo '{{\"result\":{{}}}}' ;;"),
    );
    let dc = Devicectl::with_program(&xcrun, Duration::from_secs(20)).with_kill_ledger(&ledger);
    let before = xcloom_core::device_kill_ledger::now_ms();

    terminate_with(&dc, "auto", "com.acme.Demo").unwrap();
    let kills = ledger_kills(&ledger, "com.acme.Demo");
    assert_eq!(kills.len(), 1);
    assert!(kills[0] >= before);
    let line = fs::read_to_string(&ledger).unwrap();
    assert!(line.contains(r#""udid":"UDID-STUB""#), "{line}");

    // By PID: the bundle is named from the process and app listings before the kill.
    terminate_with(&dc, "auto", "11").unwrap();
    assert_eq!(ledger_kills(&ledger, "com.acme.Demo").len(), 2);

    // A PID that belongs to no installed app is terminated but not recorded.
    terminate_with(&dc, "auto", "33").unwrap();
    assert_eq!(fs::read_to_string(&ledger).unwrap().lines().count(), 2);
}

#[test]
fn a_failed_termination_and_a_test_devicectl_record_nothing() {
    let tmp = TempDir::new().unwrap();
    let ledger = tmp.path().join("device-kills.jsonl");
    let xcrun = stub_xcrun(
        tmp.path(),
        &format!("{PROCS_AND_APPS}\n  \"device process terminate\") echo 'denied' >&2; exit 1 ;;"),
    );
    let dc = Devicectl::with_program(&xcrun, Duration::from_secs(20)).with_kill_ledger(&ledger);
    assert!(terminate_with(&dc, "auto", "com.acme.Demo").is_err());
    assert!(terminate_with(&dc, "auto", "11").is_err());
    assert!(!ledger.exists());
    assert!(Devicectl::with_program(&xcrun, Duration::from_secs(20))
        .kill_ledger
        .is_none());
}

#[test]
fn a_terminate_existing_launch_is_recorded_before_it_runs() {
    let tmp = TempDir::new().unwrap();
    let ledger = tmp.path().join("device-kills.jsonl");
    let seen = tmp.path().join("seen");
    // The stub copies the ledger when the launch runs, to show the entry was already there.
    let xcrun = stub_xcrun(
        tmp.path(),
        &format!(
            r#"  "device process launch") cp '{}' '{}'; echo '{{"result":{{"process":{{"processIdentifier":77}}}}}}' ;;"#,
            ledger.display(),
            seen.display()
        ),
    );
    let dc = Devicectl::with_program(&xcrun, Duration::from_secs(20)).with_kill_ledger(&ledger);
    let rec = launch_with(&dc, "auto", "com.acme.Demo", &[], &[]).unwrap();
    assert_eq!(rec.pid, Some(77));
    assert_eq!(ledger_kills(&seen, "com.acme.Demo").len(), 1);
}

#[test]
fn a_pid_is_named_by_its_reported_bundle_or_its_bundle_directory() {
    let apps = r#"{"result":{"apps":[
        {"bundleIdentifier":"com.acme.Demo","url":"file:///b/U1/Demo.app/"},
        {"bundleIdentifier":"com.acme.Demo.Widget","url":"file:///b/U1/Demo.app/PlugIns/Widget.appex/"}
    ]}}"#;
    let procs = r#"{"result":{"runningProcesses":[
        {"processIdentifier":1,"executable":"file:///b/U1/Demo.app/Demo"},
        {"processIdentifier":2,"executable":"file:///usr/bin/x","bundleIdentifier":"com.acme.Other"},
        {"processIdentifier":3,"executable":"file:///b/U9/Demo.app/Demo"},
        {"processIdentifier":5,"executable":"file:///b/U1/Demo.app/PlugIns/Widget.appex/Widget"},
        {"processIdentifier":6,"executable":"file:///b/U1/Demo.app/Demo","bundleIdentifier":"   "}
    ]}}"#;
    let cases: [(u32, Option<&str>, Option<&str>); 7] = [
        (1, Some(apps), Some("com.acme.Demo")),
        (2, Some(apps), Some("com.acme.Other")),
        (3, Some(apps), None),
        (4, Some(apps), None),
        (1, None, None),
        (5, Some(apps), Some("com.acme.Demo.Widget")),
        (6, Some(apps), Some("com.acme.Demo")),
    ];
    for (pid, apps_json, want) in cases {
        assert_eq!(
            device_pid_bundle_id(procs, apps_json, pid).as_deref(),
            want,
            "pid {pid}"
        );
    }
    assert_eq!(device_pid_bundle_id("not json", Some(apps), 1), None);
}

#[test]
fn pid_termination_uses_process_bundle_id_without_needing_apps_list() {
    let tmp = TempDir::new().unwrap();
    let ledger = tmp.path().join("device-kills.jsonl");
    // `device info apps` fails, yet PID 22 already carries `bundleIdentifier` in processes output.
    let xcrun = stub_xcrun(
        tmp.path(),
        r#"  "device info processes") echo '{"result":{"runningProcesses":[{"processIdentifier":22,"executable":"file:///usr/bin/x","bundleIdentifier":"com.acme.Direct"}]}}' ;;
  "device info apps") echo 'apps-list-should-not-be-required' >&2; exit 1 ;;
  "device process terminate") echo '{"result":{}}' ;;"#,
    );
    let dc = Devicectl::with_program(&xcrun, Duration::from_secs(20)).with_kill_ledger(&ledger);
    let before = xcloom_core::device_kill_ledger::now_ms();
    terminate_with(&dc, "auto", "22").unwrap();
    let kills = ledger_kills(&ledger, "com.acme.Direct");
    assert_eq!(kills.len(), 1);
    assert!(kills[0] >= before);
}
