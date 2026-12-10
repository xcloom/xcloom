use super::group::group_alive;
use super::*;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::os::unix::fs::MetadataExt;
use tempfile::TempDir;

fn state(udid: &str, pid: u32, local_port: u16) -> ManagedRunnerState {
    ManagedRunnerState {
        udid: udid.into(),
        pid,
        pid_started: process_start_time(pid),
        device_port: 8100,
        local_port,
        token: "runner-token-abc".into(),
        xctestrun: PathBuf::from("/tmp/XCLoomDeviceRunnerUITests_iphoneos.xctestrun"),
        log_path: PathBuf::from("/tmp/runner.log"),
    }
}

/// A launcher that must never run: these tests cover reuse and shutdown only.
fn unusable_launcher() -> SupervisorLauncher {
    SupervisorLauncher {
        program: PathBuf::from("/nonexistent/xcloom"),
        args: vec![],
    }
}

/// Answers `/status` requests until the client disconnects, recording the request headers.
fn serve_ready_status() -> (u16, std::sync::mpsc::Receiver<HashMap<String, String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { return };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let mut headers = HashMap::new();
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let _ = tx.send(headers);
                let body = r#"{"sessionId":"xcloom-1","value":{"ready":true,"runner":"xcloom-device-runner","os":{"name":"iOS","version":"27.1"}}}"#;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                if stream.write_all(reply.as_bytes()).is_err() {
                    break;
                }
            }
        }
    });
    (port, rx)
}

#[test]
fn state_file_is_private_and_round_trips() {
    let tmp = TempDir::new().unwrap();
    let store = RunnerStore::at(tmp.path().join("device-runner"));
    let st = state("00008110-000A1B2C3D4E5F60", std::process::id(), 49152);
    store.save(&st).unwrap();
    let path = store.state_path(&st.udid);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
        0o700
    );
    assert_eq!(store.load(&st.udid).unwrap(), Some(st.clone()));
    // Saving again replaces the file and keeps it private.
    store.save(&st).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(store.recorded().unwrap(), vec![st]);
}

#[test]
fn status_is_unavailable_when_no_runner_is_recorded() {
    let tmp = TempDir::new().unwrap();
    let store = RunnerStore::at(tmp.path());
    let report = runner_status(&store, "auto").unwrap();
    assert_eq!(report.state, "unavailable");
    assert!(report.reason.unwrap().contains("no managed runner"));
}

#[test]
fn status_is_unavailable_when_the_recorded_process_exited() {
    let tmp = TempDir::new().unwrap();
    let store = RunnerStore::at(tmp.path());
    let mut child = Command::new("/usr/bin/true").spawn().unwrap();
    let pid = child.id();
    let mut st = state("UDID-EXITED", pid, 1);
    child.wait().unwrap();
    st.pid_started = Some((1, 1));
    store.save(&st).unwrap();
    let report = runner_status(&store, "auto").unwrap();
    assert_eq!(report.state, "unavailable");
    assert!(
        report.reason.as_deref().unwrap().contains("has exited"),
        "reason"
    );
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("runner-token-abc"), "token leaked: {json}");
}

#[test]
fn status_and_ensure_reuse_a_live_runner_with_its_token_and_device_host() {
    let tmp = TempDir::new().unwrap();
    let store = RunnerStore::at(tmp.path());
    let (port, seen) = serve_ready_status();
    let st = state("UDID-LIVE", std::process::id(), port);
    store.save(&st).unwrap();

    let report = runner_status(&store, "auto").unwrap();
    assert_eq!(report.state, "running", "{report:?}");
    assert!(report.runner.unwrap().ready);
    let headers = seen.recv().unwrap();
    assert_eq!(
        headers["host"], "127.0.0.1:8100",
        "runner checks the device port"
    );
    assert_eq!(headers["x-xcloom-token"], "runner-token-abc");

    let opts = RunnerStartOptions {
        device: "UDID-LIVE".into(),
        ..Default::default()
    };
    let started = start_runner(&store, &opts, &unusable_launcher()).unwrap();
    assert!(started.reused && started.is_running());
    let client = ensure_runner_client(&store, &opts, &unusable_launcher()).unwrap();
    assert!(client.status().unwrap().ready);
}

#[test]
fn several_live_runners_need_an_explicit_device() {
    let tmp = TempDir::new().unwrap();
    let store = RunnerStore::at(tmp.path());
    let mut c1 = Command::new("/usr/bin/tail")
        .args(["-f", "/dev/null"])
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut c2 = Command::new("/usr/bin/tail")
        .args(["-f", "/dev/null"])
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    store.save(&state("UDID-A", c1.id(), 1)).unwrap();
    store.save(&state("UDID-B", c2.id(), 2)).unwrap();

    let err = runner_status(&store, "auto").unwrap_err().to_string();
    assert!(err.contains("--device"), "{err}");
    assert!(err.contains("UDID-A") && err.contains("UDID-B"), "{err}");
    let report = runner_status(&store, "udid-b").unwrap();
    assert_eq!(report.udid.as_deref(), Some("UDID-B"));

    let _ = c1.kill();
    let _ = c2.kill();
    let _ = c1.wait();
    let _ = c2.wait();
}

#[test]
fn auto_ignores_dead_state_files_and_never_wedges_on_stale_records() {
    let tmp = TempDir::new().unwrap();
    let store = RunnerStore::at(tmp.path());
    let (port, _seen) = serve_ready_status();

    // Dead state file for iPhone A + live runner for iPhone B.
    let mut dead = Command::new("/usr/bin/true").spawn().unwrap();
    let dead_pid = dead.id();
    dead.wait().unwrap();
    let mut st_dead = state("UDID-DEAD-A", dead_pid, 1);
    st_dead.pid_started = Some((1, 1));
    store.save(&st_dead).unwrap();

    let mut live_child = Command::new("/usr/bin/tail")
        .args(["-f", "/dev/null"])
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let st_live = state("UDID-LIVE-B", live_child.id(), port);
    store.save(&st_live).unwrap();

    let report = runner_status(&store, "auto").unwrap();
    assert_eq!(report.state, "running", "{report:?}");
    assert_eq!(report.udid.as_deref(), Some("UDID-LIVE-B"));

    let opts = RunnerStartOptions {
        device: "auto".into(),
        ..Default::default()
    };
    let reused = start_runner(&store, &opts, &unusable_launcher()).unwrap();
    assert!(reused.reused && reused.is_running());
    assert_eq!(reused.udid.as_deref(), Some("UDID-LIVE-B"));

    let stopped = stop_runner(&store, "auto").unwrap();
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.udid.as_deref(), Some("UDID-LIVE-B"));
    let _ = live_child.wait();

    // Two dead state files and zero live runners must not wedge `--device auto`.
    let mut st_dead_b = state("UDID-DEAD-B", dead_pid, 2);
    st_dead_b.pid_started = Some((1, 1));
    store.save(&st_dead_b).unwrap();
    assert_eq!(select_recorded(&store, "auto").unwrap(), None);
    let status = runner_status(&store, "auto").unwrap();
    assert_eq!(status.state, "unavailable", "{status:?}");
    let explicit = runner_status(&store, "udid-dead-b").unwrap();
    assert_eq!(explicit.udid.as_deref(), Some("UDID-DEAD-B"));

    // Stopping with `auto` prunes leftover stale state files cleanly.
    let stop_stale = stop_runner(&store, "auto").unwrap();
    assert_eq!(stop_stale.state, "unavailable", "{stop_stale:?}");
    assert!(
        store.recorded().unwrap().is_empty(),
        "stale state files should be pruned"
    );
}

#[test]
fn stop_kills_orphaned_process_group_after_supervisor_exits_and_guards_pid_reuse() {
    let tmp = TempDir::new().unwrap();
    let store = RunnerStore::at(tmp.path());

    // Leader forks a child in its own process group, prints child PID, and exits immediately.
    let mut leader = Command::new("/bin/sh")
        .args([
            "-c",
            "/usr/bin/tail -f /dev/null </dev/null >/dev/null 2>&1 & echo $!; exit 0",
        ])
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pgid = leader.id();
    let started = process_start_time(pgid);
    let mut out = String::new();
    leader
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert!(
        out.trim().parse::<u32>().is_ok(),
        "expected child pid from leader, got {out:?}"
    );
    leader.wait().unwrap();

    let mut st = state("UDID-ORPHAN", pgid, 1);
    st.pid_started = started;
    assert!(!st.is_alive(), "leader pid must already have exited");
    assert!(group_alive(pgid), "orphan child must still live in pgid");
    assert!(st.has_live_group());
    store.save(&st).unwrap();

    let report = stop_runner(&store, "auto").unwrap();
    assert_eq!(report.state, "stopped", "{report:?}");
    assert!(
        report.reason.as_deref().unwrap_or("").contains("orphaned"),
        "{report:?}"
    );
    assert!(
        !group_alive(pgid),
        "orphaned member of group {pgid} survived stop_runner"
    );
    assert_eq!(store.load("UDID-ORPHAN").unwrap(), None);

    // PID-reuse guard: a state referencing our own PID with a mismatched start time must never
    // be treated as a live group or signaled.
    let mut reused_pid_state = state("UDID-REUSED", std::process::id(), 1);
    reused_pid_state.pid_started = Some((1, 1));
    assert!(!reused_pid_state.is_alive());
    assert!(reused_pid_state.pid_was_reused());
    assert!(!reused_pid_state.has_live_group());
    store.save(&reused_pid_state).unwrap();
    let report = stop_runner(&store, "UDID-REUSED").unwrap();
    assert_eq!(report.state, "stopped");
    assert_eq!(store.load("UDID-REUSED").unwrap(), None);
}

#[test]
fn xctestrun_cache_key_and_exported_project_track_team_prefix_and_source() {
    let tmp = TempDir::new().unwrap();
    let store = RunnerStore::at(tmp.path());

    let opts_a = RunnerStartOptions {
        team_id: Some("TEAM11111".into()),
        bundle_id_prefix: Some("com.acme.one".into()),
        ..Default::default()
    };
    let res_a = resolve_runner_project(&store, &opts_a).unwrap();
    let key_a = xctestrun_cache_key(&res_a, true).unwrap();
    let pbx_a = fs::read_to_string(res_a.xcodeproj.join("project.pbxproj")).unwrap();
    assert!(pbx_a.contains("DEVELOPMENT_TEAM = TEAM11111;"));
    assert!(pbx_a.contains("com.acme.one.XCLoomDeviceRunnerUITests"));

    // Repeat invocation with omitted flags reuses the exact same exported project and cache key.
    let res_repeat = resolve_runner_project(&store, &RunnerStartOptions::default()).unwrap();
    let key_repeat = xctestrun_cache_key(&res_repeat, true).unwrap();
    assert_eq!(key_repeat, key_a);

    // Changing --team-id re-exports the project and produces a different cache key.
    let opts_b = RunnerStartOptions {
        team_id: Some("TEAM22222".into()),
        ..Default::default()
    };
    let res_b = resolve_runner_project(&store, &opts_b).unwrap();
    let key_b = xctestrun_cache_key(&res_b, true).unwrap();
    assert_ne!(key_b, key_a, "changing signing team must bust cache key");
    let pbx_b = fs::read_to_string(res_b.xcodeproj.join("project.pbxproj")).unwrap();
    assert!(pbx_b.contains("DEVELOPMENT_TEAM = TEAM22222;"));
    assert!(pbx_b.contains("com.acme.one.XCLoomDeviceRunnerUITests"));

    // Changing --bundle-id-prefix re-exports and busts the cache key.
    let opts_c = RunnerStartOptions {
        bundle_id_prefix: Some("com.acme.two".into()),
        ..Default::default()
    };
    let res_c = resolve_runner_project(&store, &opts_c).unwrap();
    let key_c = xctestrun_cache_key(&res_c, true).unwrap();
    assert_ne!(
        key_c, key_b,
        "changing bundle_id_prefix must bust cache key"
    );
    let pbx_c = fs::read_to_string(res_c.xcodeproj.join("project.pbxproj")).unwrap();
    assert!(pbx_c.contains("DEVELOPMENT_TEAM = TEAM22222;"));
    assert!(pbx_c.contains("com.acme.two.XCLoomDeviceRunnerUITests"));

    // Simulating an xcloom upgrade (stale source hash in stamp + older swift file on disk)
    // forces re-export while preserving team and prefix.
    let runner_swift = store
        .dir()
        .join("project/XCLoomDeviceRunnerUITests/XCLoomDeviceRunnerTests.swift");
    fs::write(&runner_swift, "// stale runner source\n").unwrap();
    let key_stale_disk = xctestrun_cache_key(&res_c, true).unwrap();
    assert_ne!(
        key_stale_disk, key_c,
        "modifying runner Swift source must bust cache key"
    );
    write_export_stamp(
        &store.dir().join("project"),
        &ExportedProjectStamp {
            team_id: "TEAM22222".into(),
            bundle_id_prefix: "com.acme.two".into(),
            runner_source_sha256: "0000stale".into(),
        },
    )
    .unwrap();
    let res_upgraded = resolve_runner_project(&store, &RunnerStartOptions::default()).unwrap();
    let key_upgraded = xctestrun_cache_key(&res_upgraded, true).unwrap();
    assert_eq!(key_upgraded, key_c);
    let refreshed_swift = fs::read_to_string(&runner_swift).unwrap();
    assert_eq!(refreshed_swift, XCLOOM_XCTEST_RUNNER_SWIFT);

    // Custom --project also hashes its own source files and --team-id.
    let custom_dir = tmp.path().join("custom");
    export_xctest_runner_project(&custom_dir, "com.custom.app", "TEAM99999").unwrap();
    let custom_opts_1 = RunnerStartOptions {
        project: Some(custom_dir.clone()),
        team_id: Some("TEAM99999".into()),
        ..Default::default()
    };
    let custom_res_1 = resolve_runner_project(&store, &custom_opts_1).unwrap();
    let custom_key_1 = xctestrun_cache_key(&custom_res_1, false).unwrap();
    let custom_opts_2 = RunnerStartOptions {
        project: Some(custom_dir.clone()),
        team_id: Some("TEAM88888".into()),
        ..Default::default()
    };
    let custom_res_2 = resolve_runner_project(&store, &custom_opts_2).unwrap();
    let custom_key_2 = xctestrun_cache_key(&custom_res_2, false).unwrap();
    assert_ne!(custom_key_1, custom_key_2);
    fs::write(
        custom_dir.join("XCLoomDeviceRunnerUITests/XCLoomDeviceRunnerTests.swift"),
        "// edited custom runner\n",
    )
    .unwrap();
    let custom_key_3 = xctestrun_cache_key(&custom_res_1, false).unwrap();
    assert_ne!(custom_key_3, custom_key_1);
}

#[cfg(unix)]
#[test]
fn xctestrun_cache_key_refuses_symlinked_oversized_and_escaped_runner_scheme() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let custom_dir = tmp.path().join("custom");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    export_xctest_runner_project(&custom_dir, "com.custom.app", "TEAM99999").unwrap();

    let store = RunnerStore::at(tmp.path().join("store"));
    let resolved = resolve_runner_project(
        &store,
        &RunnerStartOptions {
            project: Some(custom_dir.clone()),
            team_id: Some("TEAM99999".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let scheme_path = resolved
        .xcodeproj
        .join("xcshareddata")
        .join("xcschemes")
        .join(format!("{RUNNER_SCHEME}.xcscheme"));

    // Valid regular scheme hashes cleanly.
    let valid_key = xctestrun_cache_key(&resolved, false).unwrap();
    assert!(!valid_key.is_empty());

    // Symlinked scheme (even to an in-project regular file) is refused.
    let copy_path = resolved.xcodeproj.join("copy.xcscheme");
    fs::copy(&scheme_path, &copy_path).unwrap();
    fs::remove_file(&scheme_path).unwrap();
    symlink(&copy_path, &scheme_path).unwrap();
    let sym_err = xctestrun_cache_key(&resolved, false)
        .unwrap_err()
        .to_string();
    assert!(sym_err.contains("symlinked runner scheme"), "{sym_err}");
    fs::remove_file(&scheme_path).unwrap();

    // Oversized (> MAX_SCHEME_FILE_BYTES) scheme is refused.
    let big = fs::File::create(&scheme_path).unwrap();
    big.set_len(xcloom_core::fs_safe::MAX_SCHEME_FILE_BYTES + 1)
        .unwrap();
    let big_err = xctestrun_cache_key(&resolved, false)
        .unwrap_err()
        .to_string();
    assert!(big_err.contains("oversized runner scheme"), "{big_err}");
    fs::remove_file(&scheme_path).unwrap();

    // Missing scheme file still hashes cleanly (matching prior optional scheme behavior).
    let missing_key = xctestrun_cache_key(&resolved, false).unwrap();
    assert_ne!(missing_key, valid_key);

    // Escaping symlinked `xcshareddata` directory is refused.
    let ext_sdir = outside.join("xcshareddata/xcschemes");
    fs::create_dir_all(&ext_sdir).unwrap();
    fs::copy(
        &copy_path,
        ext_sdir.join(format!("{RUNNER_SCHEME}.xcscheme")),
    )
    .unwrap();
    fs::remove_dir_all(resolved.xcodeproj.join("xcshareddata")).unwrap();
    symlink(
        outside.join("xcshareddata"),
        resolved.xcodeproj.join("xcshareddata"),
    )
    .unwrap();
    let esc_err = xctestrun_cache_key(&resolved, false)
        .unwrap_err()
        .to_string();
    assert!(esc_err.contains("outside confined root"), "{esc_err}");
    assert!(
        esc_err.contains(&resolved.xcodeproj.display().to_string()),
        "{esc_err}"
    );
}

#[test]
fn stop_kills_the_whole_process_group_and_leaves_no_zombie() {
    let tmp = TempDir::new().unwrap();
    let store = RunnerStore::at(tmp.path());
    // A supervisor stand-in that leads its own group and has a child of its own, like the
    // real supervisor and its xcodebuild.
    let child = Command::new("/bin/sh")
        .args(["-c", "/usr/bin/tail -f /dev/null & wait"])
        .process_group(0)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    store.save(&state("UDID-STOP", pid, 1)).unwrap();
    assert!(group_alive(pid));

    let report = stop_runner(&store, "UDID-STOP").unwrap();
    assert_eq!(report.state, "stopped");
    assert!(report.reason.is_none(), "{report:?}");
    assert!(!group_alive(pid), "a member of group {pid} survived");
    let mut status = 0;
    // SAFETY: waitpid(2) on our own former child without blocking.
    let rc = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    assert_eq!(
        rc, -1,
        "the supervisor must already be reaped, not a zombie"
    );
    assert_eq!(store.load("UDID-STOP").unwrap(), None, "state removed");
    drop(child);
}

#[test]
fn stop_without_a_recorded_runner_says_so() {
    let tmp = TempDir::new().unwrap();
    let report = stop_runner(&RunnerStore::at(tmp.path()), "auto").unwrap();
    assert_eq!(report.state, "unavailable");
}

#[test]
fn test_without_building_hands_the_token_and_port_to_the_runner_only_through_env() {
    let st = state("UDID-CMD", 0, 1);
    let cmd = test_without_building_command(&st);
    let argv: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(argv[0..2], ["xcodebuild", "test-without-building"]);
    assert!(argv.windows(2).any(
        |w| w[0] == "-xctestrun" && w[1] == "/tmp/XCLoomDeviceRunnerUITests_iphoneos.xctestrun"
    ));
    assert!(argv
        .windows(2)
        .any(|w| w[0] == "-destination" && w[1] == "id=UDID-CMD"));
    assert!(argv.contains(&format!("-only-testing:{RUNNER_TEST_ID}")));
    assert!(!argv.iter().any(|a| a.contains("runner-token-abc")));
    let envs: HashMap<String, String> = cmd
        .get_envs()
        .filter_map(|(k, v)| {
            Some((
                k.to_string_lossy().into_owned(),
                v?.to_string_lossy().into_owned(),
            ))
        })
        .collect();
    assert_eq!(envs["TEST_RUNNER_XCLOOM_RUNNER_TOKEN"], "runner-token-abc");
    assert_eq!(envs["TEST_RUNNER_XCLOOM_RUNNER_PORT"], "8100");
}

#[test]
fn build_for_testing_uses_the_runner_scheme_device_and_team() {
    let cmd = build_for_testing_command(
        Path::new("/p/XCLoomDeviceRunner.xcodeproj"),
        "UDID-9",
        Path::new("/dd"),
        Some("TEAM12345"),
    );
    let argv: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    for pair in [
        ["-scheme", RUNNER_SCHEME],
        ["-configuration", "Debug"],
        ["-destination", "id=UDID-9"],
        ["-derivedDataPath", "/dd"],
    ] {
        assert!(
            argv.windows(2).any(|w| w == pair),
            "missing {pair:?} in {argv:?}"
        );
    }
    assert!(argv.contains(&"DEVELOPMENT_TEAM=TEAM12345".to_string()));
}

#[test]
fn starting_without_a_project_or_team_explains_what_is_missing() {
    let tmp = TempDir::new().unwrap();
    let store = RunnerStore::at(tmp.path());
    let err = project_path(&store, &RunnerStartOptions::default())
        .unwrap_err()
        .to_string();
    assert!(err.contains("--team-id"), "{err}");
    let exported = project_path(
        &store,
        &RunnerStartOptions {
            team_id: Some("TEAM12345".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(exported.join("project.pbxproj").is_file());
    let mut pbx = String::new();
    fs::File::open(exported.join("project.pbxproj"))
        .unwrap()
        .read_to_string(&mut pbx)
        .unwrap();
    assert!(pbx.contains("DEVELOPMENT_TEAM = TEAM12345;"));
}

#[test]
fn start_runner_ensure_client_and_running_client_attach_target_bundle_id() {
    use std::sync::{Arc, Mutex};

    let tmp = TempDir::new().unwrap();
    let ledger = tmp.path().join("state").join("device-kills.jsonl");
    let store = RunnerStore::at(tmp.path().join("device-runner")).with_kill_ledger(&ledger);
    assert!(running_runner_client(&store, "auto").unwrap().is_none());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let active_bundle = Arc::new(Mutex::new("com.apple.springboard".to_string()));
    let launches = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let ledger_counts_at_launch = Arc::new(Mutex::new(Vec::<(String, usize)>::new()));
    let active_srv = Arc::clone(&active_bundle);
    let launches_srv = Arc::clone(&launches);
    let counts_srv = Arc::clone(&ledger_counts_at_launch);
    let ledger_srv = ledger.clone();

    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { return };
            let active_conn = Arc::clone(&active_srv);
            let launches_conn = Arc::clone(&launches_srv);
            let counts_conn = Arc::clone(&counts_srv);
            let ledger_conn = ledger_srv.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let mut parts = line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let mut cl = 0usize;
                    loop {
                        let mut h = String::new();
                        reader.read_line(&mut h).unwrap();
                        if h == "\r\n" || h.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            cl = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut req_body = vec![0u8; cl];
                    if cl > 0 {
                        reader.read_exact(&mut req_body).unwrap();
                    }
                    let body = match (method, path) {
                        ("GET", "/status") => {
                            let cur = active_conn.lock().unwrap().clone();
                            serde_json::json!({
                                "sessionId": "xcloom-1",
                                "value": {
                                    "ready": true,
                                    "runner": "xcloom-device-runner",
                                    "activeBundleId": cur,
                                    "os": {"name": "iOS", "version": "27.1"}
                                }
                            })
                            .to_string()
                        }
                        ("POST", "/wda/apps/launch") => {
                            let v: serde_json::Value = serde_json::from_slice(&req_body).unwrap();
                            let bid = v["bundleId"].as_str().unwrap().to_string();
                            // The kill must already be recorded before the request blocks waiting
                            // for the relaunched app to settle.
                            let seen_before_reply = xcloom_core::device_kill_ledger::kills_for(
                                &ledger_conn,
                                &bid,
                                Some("UDID-ATTACH"),
                                0,
                            )
                            .len();
                            counts_conn
                                .lock()
                                .unwrap()
                                .push((bid.clone(), seen_before_reply));
                            *active_conn.lock().unwrap() = bid.clone();
                            launches_conn.lock().unwrap().push(v);
                            serde_json::json!({"sessionId": "xcloom-1", "value": {"bundleId": bid}})
                                .to_string()
                        }
                        _ => r#"{"error":"not_found"}"#.to_string(),
                    };
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if stream.write_all(reply.as_bytes()).is_err() {
                        break;
                    }
                }
            });
        }
    });

    let st = state("UDID-ATTACH", std::process::id(), port);
    store.save(&st).unwrap();

    // `running_runner_client` discovers the live runner without starting anything.
    let live_client = running_runner_client(&store, "UDID-ATTACH")
        .unwrap()
        .expect("live managed runner should be found");
    assert_eq!(
        live_client.status().unwrap().active_bundle_id.as_deref(),
        Some("com.apple.springboard")
    );

    // `start_runner` with `bundle_id` attaches the reused runner to `com.acme.Shop`.
    let started = start_runner(
        &store,
        &RunnerStartOptions {
            device: "UDID-ATTACH".into(),
            bundle_id: Some("com.acme.Shop".into()),
            ..Default::default()
        },
        &unusable_launcher(),
    )
    .unwrap();
    assert!(started.reused && started.is_running());
    assert_eq!(
        started
            .runner
            .as_ref()
            .and_then(|r| r.active_bundle_id.as_deref()),
        Some("com.acme.Shop")
    );

    // `ensure_runner_client` with the SAME bundle ID must NOT re-launch it.
    let _ = ensure_runner_client(
        &store,
        &RunnerStartOptions {
            device: "UDID-ATTACH".into(),
            bundle_id: Some("com.acme.Shop".into()),
            ..Default::default()
        },
        &unusable_launcher(),
    )
    .unwrap();

    // `ensure_runner_client` with a DIFFERENT bundle ID switches via POST /wda/apps/launch.
    let _ = ensure_runner_client(
        &store,
        &RunnerStartOptions {
            device: "UDID-ATTACH".into(),
            bundle_id: Some("com.acme.Settings".into()),
            ..Default::default()
        },
        &unusable_launcher(),
    )
    .unwrap();

    // Empty bundle_id is rejected before touching the runner.
    let err = ensure_runner_client(
        &store,
        &RunnerStartOptions {
            device: "UDID-ATTACH".into(),
            bundle_id: Some("   ".into()),
            ..Default::default()
        },
        &unusable_launcher(),
    )
    .err()
    .expect("empty --bundle-id must be rejected");
    assert!(err.to_string().contains("--bundle-id"), "{err:#}");

    let recorded = launches.lock().unwrap();
    assert_eq!(recorded.len(), 2, "expected 2 launches, got: {recorded:?}");
    assert_eq!(recorded[0]["bundleId"], "com.acme.Shop");
    assert_eq!(recorded[1]["bundleId"], "com.acme.Settings");

    // `XCUIApplication.launch()` ends a running instance, so each launch is recorded BEFORE the
    // blocking HTTP request reaches the runner.
    let seen_counts = ledger_counts_at_launch.lock().unwrap().clone();
    assert_eq!(
        seen_counts,
        vec![
            ("com.acme.Shop".to_string(), 1),
            ("com.acme.Settings".to_string(), 1),
        ],
        "kill ledger must already hold the entry when POST /wda/apps/launch arrives"
    );
    use xcloom_core::device_kill_ledger::kills_for;
    for bid in ["com.acme.Shop", "com.acme.Settings"] {
        assert_eq!(
            kills_for(&ledger, bid, Some("UDID-ATTACH"), 0).len(),
            1,
            "{bid}"
        );
    }
    let raw = fs::read_to_string(&ledger).unwrap();
    assert!(
        raw.lines().all(|l| l.contains(r#""udid":"UDID-ATTACH""#)),
        "{raw}"
    );
}
