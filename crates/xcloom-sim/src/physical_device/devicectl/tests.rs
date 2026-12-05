use super::*;
use std::time::Instant;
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
    xcloom_test_support::write_cached_stub_script(
        &xcrun,
        "#!/bin/sh\nexec /usr/bin/tail -f /dev/null\n",
    );
    let dc = Devicectl::with_program(&xcrun, Duration::from_millis(50));
    let t0 = Instant::now();
    let err = dc.list_devices().unwrap_err();
    let timed_out = CommandTimedOut::find(&err).expect("a timeout error");
    assert!(t0.elapsed() < Duration::from_secs(20));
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
