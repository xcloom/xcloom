use super::*;
use std::path::PathBuf;

fn argv_strs(cmd: &SimctlCommand) -> Vec<String> {
    cmd.argv()
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

#[test]
fn typed_constructors_build_exact_non_lifecycle_argv_and_timeouts() {
    let list = SimctlCommand::list_devices();
    assert_eq!(argv_strs(&list), ["simctl", "list", "devices", "-j"]);
    assert_eq!(list.configured_timeout(), DEFAULT_PROBE_TIMEOUT);

    let previews = SimctlCommand::list_devices_in_set("previews");
    assert_eq!(
        argv_strs(&previews),
        ["simctl", "--set", "previews", "list", "devices", "-j"]
    );
    assert_eq!(previews.configured_timeout(), DEFAULT_PROBE_TIMEOUT);

    let runtimes = SimctlCommand::list_runtimes();
    assert_eq!(argv_strs(&runtimes), ["simctl", "list", "runtimes", "-j"]);

    let inst = SimctlCommand::install("UDID-1", Path::new("/tmp/Demo.app"));
    assert_eq!(
        argv_strs(&inst),
        ["simctl", "install", "UDID-1", "/tmp/Demo.app"]
    );
    assert_eq!(inst.configured_timeout(), DEFAULT_INSTALL_TIMEOUT);
    assert_eq!(DEFAULT_INSTALL_TIMEOUT, Duration::from_secs(600));

    let launch = SimctlCommand::launch("UDID-1", "com.example.demo");
    assert_eq!(
        argv_strs(&launch),
        ["simctl", "launch", "UDID-1", "com.example.demo"]
    );
    assert_eq!(launch.configured_timeout(), DEFAULT_LAUNCH_TIMEOUT);
    assert_eq!(DEFAULT_LAUNCH_TIMEOUT, Duration::from_secs(120));

    let relaunch = SimctlCommand::launch_terminating("UDID-1", "com.example.demo");
    assert_eq!(
        argv_strs(&relaunch),
        [
            "simctl",
            "launch",
            "--terminate-running-process",
            "UDID-1",
            "com.example.demo"
        ]
    );

    let console_launch = SimctlCommand::launch_console_terminating("UDID-1", "com.example.demo");
    assert_eq!(
        argv_strs(&console_launch),
        [
            "simctl",
            "launch",
            "--console",
            "--terminate-running-process",
            "UDID-1",
            "com.example.demo"
        ]
    );
    assert_eq!(console_launch.configured_timeout(), DEFAULT_SPAWN_TIMEOUT);

    let term = SimctlCommand::terminate("UDID-1", "com.example.demo");
    assert_eq!(
        argv_strs(&term),
        ["simctl", "terminate", "UDID-1", "com.example.demo"]
    );
    assert_eq!(term.configured_timeout(), DEFAULT_CONTROL_TIMEOUT);

    let cont = SimctlCommand::get_app_container("UDID-1", "com.example.demo", "app");
    assert_eq!(
        argv_strs(&cont),
        [
            "simctl",
            "get_app_container",
            "UDID-1",
            "com.example.demo",
            "app"
        ]
    );

    let url = SimctlCommand::openurl("UDID-1", "demo://open");
    assert_eq!(
        argv_strs(&url),
        ["simctl", "openurl", "UDID-1", "demo://open"]
    );

    let shot = SimctlCommand::io_screenshot("UDID-1", Path::new("/tmp/frame.png"));
    assert_eq!(
        argv_strs(&shot),
        ["simctl", "io", "UDID-1", "screenshot", "/tmp/frame.png"]
    );
    assert_eq!(shot.configured_timeout(), DEFAULT_SCREENSHOT_TIMEOUT);
    assert_eq!(DEFAULT_SCREENSHOT_TIMEOUT, Duration::from_secs(30));
    assert_ne!(shot.configured_timeout(), DEFAULT_LAUNCH_TIMEOUT);

    let rec = SimctlCommand::io_record_video("UDID-1", "h264", true, Path::new("/tmp/a.mp4"));
    assert_eq!(
        argv_strs(&rec),
        [
            "simctl",
            "io",
            "UDID-1",
            "recordVideo",
            "--codec=h264",
            "--force",
            "/tmp/a.mp4"
        ]
    );

    let mut sp = SimctlCommand::spawn("UDID-1", PathBuf::from("launchctl"));
    sp.arg("list");
    assert_eq!(
        argv_strs(&sp),
        ["simctl", "spawn", "UDID-1", "launchctl", "list"]
    );
    assert_eq!(sp.configured_timeout(), DEFAULT_SPAWN_TIMEOUT);
}

#[test]
fn non_lifecycle_auxiliary_constructors_build_exact_argv_and_timeouts() {
    let devtypes = SimctlCommand::list_devicetypes();
    assert_eq!(
        argv_strs(&devtypes),
        ["simctl", "list", "devicetypes", "-j"]
    );
    assert_eq!(devtypes.configured_timeout(), DEFAULT_PROBE_TIMEOUT);

    let help = SimctlCommand::help();
    assert_eq!(argv_strs(&help), ["simctl", "help"]);
    assert_eq!(help.configured_timeout(), DEFAULT_PROBE_TIMEOUT);

    let find = SimctlCommand::find_simctl();
    assert_eq!(find.to_command().get_program(), XCRUN_BIN);
    assert_eq!(argv_strs(&find), ["--find", "simctl"]);
    assert_eq!(find.configured_timeout(), DEFAULT_PROBE_TIMEOUT);

    let uninstall = SimctlCommand::uninstall("UDID-1", "com.example.demo");
    assert_eq!(
        argv_strs(&uninstall),
        ["simctl", "uninstall", "UDID-1", "com.example.demo"]
    );
    assert_eq!(uninstall.configured_timeout(), DEFAULT_CONTROL_TIMEOUT);

    let launch_console = SimctlCommand::launch_console("UDID-1", "com.example.demo");
    assert_eq!(
        argv_strs(&launch_console),
        [
            "simctl",
            "launch",
            "--console",
            "UDID-1",
            "com.example.demo"
        ]
    );
    assert_eq!(launch_console.configured_timeout(), DEFAULT_LAUNCH_TIMEOUT);

    let io_enum = SimctlCommand::io_enumerate("UDID-1");
    assert_eq!(argv_strs(&io_enum), ["simctl", "io", "UDID-1", "enumerate"]);
    assert_eq!(io_enum.configured_timeout(), DEFAULT_PROBE_TIMEOUT);

    let pbcopy = SimctlCommand::pbcopy("UDID-1");
    assert_eq!(argv_strs(&pbcopy), ["simctl", "pbcopy", "UDID-1"]);
    assert_eq!(pbcopy.configured_timeout(), DEFAULT_CONTROL_TIMEOUT);

    let ui = SimctlCommand::ui("UDID-1", &["appearance", "dark"]);
    assert_eq!(
        argv_strs(&ui),
        ["simctl", "ui", "UDID-1", "appearance", "dark"]
    );
    assert_eq!(ui.configured_timeout(), DEFAULT_CONTROL_TIMEOUT);

    let push = SimctlCommand::push("UDID-1", "com.example.demo", Path::new("/tmp/apns.json"));
    assert_eq!(
        argv_strs(&push),
        [
            "simctl",
            "push",
            "UDID-1",
            "com.example.demo",
            "/tmp/apns.json"
        ]
    );
    assert_eq!(push.configured_timeout(), DEFAULT_CONTROL_TIMEOUT);

    let loc_set = SimctlCommand::location_set("UDID-1", "37.3349,-122.0090");
    assert_eq!(
        argv_strs(&loc_set),
        ["simctl", "location", "UDID-1", "set", "37.3349,-122.0090"]
    );
    assert_eq!(loc_set.configured_timeout(), DEFAULT_CONTROL_TIMEOUT);

    let loc_clear = SimctlCommand::location_clear("UDID-1");
    assert_eq!(
        argv_strs(&loc_clear),
        ["simctl", "location", "UDID-1", "clear"]
    );
    assert_eq!(loc_clear.configured_timeout(), DEFAULT_CONTROL_TIMEOUT);

    let privacy = SimctlCommand::privacy("UDID-1", "grant", "photos");
    assert_eq!(
        argv_strs(&privacy),
        ["simctl", "privacy", "UDID-1", "grant", "photos"]
    );
    assert_eq!(privacy.configured_timeout(), DEFAULT_CONTROL_TIMEOUT);

    let status_bar = SimctlCommand::status_bar_list("UDID-1");
    assert_eq!(
        status_bar.argv_strings(),
        ["simctl", "status_bar", "UDID-1", "list"]
    );
    assert_eq!(status_bar.configured_timeout(), DEFAULT_CONTROL_TIMEOUT);
    assert_eq!(
        SimctlCommand::terminate("UDID-1", "com.example.demo").exec_argv(),
        [
            XCRUN_BIN,
            "simctl",
            "terminate",
            "UDID-1",
            "com.example.demo"
        ]
    );
}

#[cfg(unix)]
#[test]
fn output_enforces_monotonic_timeout_and_kills_hung_child() {
    let mut cmd = SimctlCommand::with_program(
        "/bin/sh",
        "test hung simctl",
        Duration::from_millis(120),
        &["-c", "exec /bin/sleep 30"],
    );
    cmd.timeout(Duration::from_millis(120));
    let err = cmd
        .output()
        .expect_err("hung child must fail with CommandTimedOut");
    assert!(
        crate::process_guard::CommandTimedOut::find(&err).is_some(),
        "expected CommandTimedOut in chain, got: {err:#}"
    );
}

#[cfg(unix)]
#[test]
fn output_drains_large_stdout_and_stderr_without_pipe_deadlock() {
    // Produce >128 KiB on stdout and >128 KiB on stderr concurrently so a naive wait-before-read
    // implementation would deadlock on the 64 KiB OS pipe buffer.
    let script = concat!(
        "yes 0123456789abcdef | head -n 9000; ",
        "yes fedcba9876543210 | head -n 9000 >&2"
    );
    let cmd = SimctlCommand::with_program(
        "/bin/sh",
        "test large pipes",
        Duration::from_secs(5),
        &["-c", script],
    );
    let out = cmd.output().expect("pipe-drained command must complete");
    assert!(out.status.success());
    assert!(out.stdout.len() > 128 * 1024);
    assert!(out.stderr.len() > 128 * 1024);
}

#[cfg(unix)]
#[test]
fn clean_env_clears_inherited_vars_and_preserves_minimal_path() {
    let mut env_map = HashMap::new();
    env_map.insert("XCLOOM_TEST_MARK".to_string(), "present".to_string());
    let mut cmd = SimctlCommand::with_program(
        "/bin/sh",
        "test clean_env",
        Duration::from_secs(5),
        &[
            "-c",
            "printf '%s|%s|%s' \"$PATH\" \"$XCLOOM_TEST_MARK\" \"${HOME:-}\"",
        ],
    );
    cmd.clean_env(&env_map);
    let out = cmd.output().expect("clean_env command succeeds");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{MINIMAL_SYSTEM_PATH}|present|")
    );
}
