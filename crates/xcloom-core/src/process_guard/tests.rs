use super::*;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::sync::Mutex;

#[test]
fn exit_label_reads_like_a_sentence() {
    let ok = std::process::Command::new("/usr/bin/false")
        .status()
        .unwrap();
    assert_eq!(super::exit_label(&ok), "exit 1");
}
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::sync::Condvar;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
struct TestPgidChildGuard(Option<Child>);

#[cfg(unix)]
impl TestPgidChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().expect("child present").id()
    }

    fn wait_bounded(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let child = self.0.as_mut()?;
        let deadline = Instant::now() + timeout;
        let mu = Mutex::new(());
        let cv = Condvar::new();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.0 = None;
                    return Some(status);
                }
                Ok(None) => {}
                Err(_) => return None,
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let g = mu.lock().unwrap();
            let _ = cv.wait_timeout(
                g,
                deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(15)),
            );
        }
    }
}

#[cfg(unix)]
impl Drop for TestPgidChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let pid = child.id() as libc::pid_t;
            signal_process_group_and_pid(pid, libc::SIGKILL);
            let deadline = Instant::now() + Duration::from_secs(2);
            let mu = Mutex::new(());
            let cv = Condvar::new();
            while Instant::now() < deadline {
                if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                    return;
                }
                let g = mu.lock().unwrap();
                let _ = cv.wait_timeout(g, Duration::from_millis(10));
            }
            let _ = child.kill();
            let _ = child.try_wait();
        }
    }
}

#[cfg(unix)]
fn wait_for_marker(path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mu = Mutex::new(());
    let cv = Condvar::new();
    while Instant::now() < deadline {
        if let Ok(s) = fs::read_to_string(path)
            && !s.trim().is_empty()
        {
            return true;
        }
        let g = mu.lock().unwrap();
        let _ = cv.wait_timeout(g, Duration::from_millis(10));
    }
    false
}

#[test]
fn unix_signal_names_cover_common_signals() {
    assert_eq!(unix_signal_name(1), "SIGHUP");
    assert_eq!(unix_signal_name(2), "SIGINT");
    assert_eq!(unix_signal_name(6), "SIGABRT");
    assert_eq!(unix_signal_name(8), "SIGFPE");
    assert_eq!(unix_signal_name(9), "SIGKILL");
    assert_eq!(unix_signal_name(11), "SIGSEGV");
    assert_eq!(unix_signal_name(15), "SIGTERM");
    assert_eq!(unix_signal_name(999), "UNKNOWN_SIGNAL");

    assert_eq!(unix_signal_from_name("SIGABRT"), Some(6));
    assert_eq!(unix_signal_from_name("SIGSEGV"), Some(11));
    assert_eq!(unix_signal_from_name("SIGTRAP"), Some(5));
    assert_eq!(unix_signal_from_name("UNKNOWN"), None);
}

#[cfg(unix)]
#[test]
fn parent_death_watchdog_disarm_exits_cleanly_and_drop_reaps_pgid() {
    let td = tempfile::tempdir().expect("tempdir");
    let sidecar_base = td.path().join("clip.mp4");
    let sidecar = td.path().join("clip.mp4.sb-test");
    fs::write(&sidecar_base, b"partial").expect("write base");
    fs::write(&sidecar, b"sidecar").expect("write sidecar");

    // 1. Spawning and immediately disarming leaves target & sidecars untouched and reaps watchdog.
    let mut target_cmd = Command::new("/bin/sh");
    target_cmd
        .args(["-c", "exec tail -f /dev/null"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        target_cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = TestPgidChildGuard::new(target_cmd.spawn().expect("spawn target"));
    let pid = child.id();

    let spec = ParentDeathWatchdogSpec {
        target_pgid: pid,
        signal_steps: vec![
            (libc::SIGTERM, Duration::from_secs(1)),
            (libc::SIGKILL, Duration::ZERO),
        ],
        on_death: vec![
            WatchdogAction::RemoveFile {
                path: sidecar_base.clone(),
            },
            WatchdogAction::RemoveGlob {
                dir: td.path().to_path_buf(),
                prefix: "clip.mp4.".to_string(),
            },
        ],
        ..Default::default()
    };
    let mut wd = ParentDeathWatchdog::spawn(&spec).expect("spawn watchdog");
    wd.disarm();
    assert!(is_process_alive(pid as libc::pid_t));
    assert!(sidecar_base.is_file());
    assert!(sidecar.is_file());

    // 2. Dropping an undisarmed watchdog triggers EOF cleanup: kills target pgid & removes sidecars.
    // Bounded wait guarantees the test fails fast (never hangs) and TestPgidChildGuard::drop
    // guarantees zero leaked `tail -f` processes even if the watchdog is broken.
    {
        let _wd_fire = ParentDeathWatchdog::spawn(&spec).expect("spawn watchdog");
    }
    let exited = child.wait_bounded(Duration::from_secs(5));
    assert!(
        exited.is_some(),
        "parent-death watchdog failed to terminate target pid {pid} within 5s"
    );
    assert!(!is_process_alive(pid as libc::pid_t));
    assert!(!sidecar_base.exists());
    assert!(!sidecar.exists());
}

#[cfg(unix)]
#[test]
fn parent_death_watchdog_wait_for_file_before_signal_and_unclean_stop() {
    let td = tempfile::tempdir().expect("tempdir");
    let root = td.path();

    std::thread::scope(|s| {
        // (a1) Marker appears in time -> waits before sending SIGINT, clean exit ->
        //      on_unclean_stop MUST NOT run!
        s.spawn(|| {
            let sig_file = root.join("seen_sig.txt");
            let ready_file = root.join("ready.flag");
            let unclean_file = root.join("unclean_clean_case.json");
            let mut cmd1 = Command::new("perl");
            cmd1.args([
                "-e",
                "my ($sf,$mk)=@ARGV; $|=1; select(undef,undef,undef,0.06); \
                 $SIG{INT}=sub{ open my $f,'>',$sf; print $f 'INT'; close $f; exit 0; }; \
                 open my $mf,'>',$mk; print $mf 'ok'; close $mf; select(undef,undef,undef,30);",
                sig_file.to_str().unwrap(),
                ready_file.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
            unsafe {
                cmd1.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child1 = TestPgidChildGuard::new(cmd1.spawn().expect("spawn child1"));
            let pid1 = child1.id();

            let spec1 = ParentDeathWatchdogSpec {
                target_pgid: pid1,
                signal_steps: vec![
                    (libc::SIGINT, Duration::from_secs(1)),
                    (libc::SIGINT, Duration::from_secs(1)),
                    (libc::SIGTERM, Duration::from_millis(200)),
                    (libc::SIGKILL, Duration::ZERO),
                ],
                wait_for_file_before_signal: Some((ready_file.clone(), Duration::from_secs(2))),
                on_unclean_stop: vec![WatchdogAction::WriteFile {
                    path: unclean_file.clone(),
                    content: b"should-not-write".to_vec(),
                }],
                on_death: vec![WatchdogAction::RemoveFile {
                    path: ready_file.clone(),
                }],
            };
            let mut wd1 = ParentDeathWatchdog::spawn(&spec1).expect("spawn wd1");
            wd1.close_keepalive();
            let st1 = child1
                .wait_bounded(Duration::from_secs(5))
                .expect("child1 exit");
            assert!(
                st1.success(),
                "child1 must exit 0 after marker wait + SIGINT: {st1:?}"
            );
            drop(wd1);
            assert_eq!(fs::read_to_string(&sig_file).unwrap_or_default(), "INT");
            assert!(!ready_file.exists(), "on_death must remove ready marker");
            assert!(
                !unclean_file.exists(),
                "on_unclean_stop MUST NOT fire when marker appeared and target exited cleanly on SIGINT"
            );
        });

        // (a2) Marker never arrives while target stays alive past max_wait -> on_unclean_stop
        //      MUST run and WriteFile preserves exact bytes including quotes/backslashes/newlines!
        s.spawn(|| {
            let missing_marker = root.join("never_created.flag");
            let unclean_payload_path = root.join("unclean_payload.json");
            let tricky_bytes =
                b"{\"msg\":\"quote\\\"slash\\\\dollar$tick`percent%\",\"lines\":\"a\\nb\"}\n"
                    .to_vec();
            let mut cmd2 = Command::new("perl");
            cmd2.args(["-e", "select(undef,undef,undef,30);"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            unsafe {
                cmd2.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child2 = TestPgidChildGuard::new(cmd2.spawn().expect("spawn child2"));
            let pid2 = child2.id();
            let spec2 = ParentDeathWatchdogSpec {
                target_pgid: pid2,
                signal_steps: vec![
                    (libc::SIGINT, Duration::from_millis(80)),
                    (libc::SIGTERM, Duration::from_millis(80)),
                    (libc::SIGKILL, Duration::ZERO),
                ],
                wait_for_file_before_signal: Some((missing_marker, Duration::from_millis(70))),
                on_unclean_stop: vec![WatchdogAction::WriteFile {
                    path: unclean_payload_path.clone(),
                    content: tricky_bytes.clone(),
                }],
                on_death: Vec::new(),
            };
            let mut wd2 = ParentDeathWatchdog::spawn(&spec2).expect("spawn wd2");
            wd2.close_keepalive();
            let _ = child2
                .wait_bounded(Duration::from_secs(5))
                .expect("child2 exit");
            drop(wd2);
            assert_eq!(
                fs::read(&unclean_payload_path).expect("unclean payload written"),
                tricky_bytes,
                "WriteFile must preserve exact bytes including quotes/backslashes/newlines"
            );
        });

        // (c) Child exits cleanly on its own BEFORE wait_for_file_before_signal expires ->
        //     on_unclean_stop MUST NOT fire!
        s.spawn(|| {
            let missing_marker3 = root.join("never3.flag");
            let unclean_early = root.join("unclean_early.json");
            let mut cmd3 = Command::new("perl");
            cmd3.args(["-e", "select(undef,undef,undef,0.03); exit 0;"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            unsafe {
                cmd3.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child3 = TestPgidChildGuard::new(cmd3.spawn().expect("spawn child3"));
            let pid3 = child3.id();
            let spec3 = ParentDeathWatchdogSpec {
                target_pgid: pid3,
                signal_steps: vec![
                    (libc::SIGINT, Duration::from_millis(200)),
                    (libc::SIGTERM, Duration::from_millis(200)),
                    (libc::SIGKILL, Duration::ZERO),
                ],
                wait_for_file_before_signal: Some((missing_marker3, Duration::from_secs(2))),
                on_unclean_stop: vec![WatchdogAction::WriteFile {
                    path: unclean_early.clone(),
                    content: b"false-alarm".to_vec(),
                }],
                on_death: Vec::new(),
            };
            let mut wd3 = ParentDeathWatchdog::spawn(&spec3).expect("spawn wd3");
            wd3.close_keepalive();
            let st3 = child3
                .wait_bounded(Duration::from_secs(5))
                .expect("child3 exit");
            assert!(st3.success());
            drop(wd3);
            assert!(
                !unclean_early.exists(),
                "on_unclean_stop MUST NOT fire when child exited cleanly before wait timeout"
            );
        });
    });
}

#[cfg(unix)]
#[test]
fn parent_death_watchdog_retries_second_sigint_and_escalates_unclean_on_sigterm() {
    let td = tempfile::tempdir().expect("tempdir");
    let root = td.path();

    std::thread::scope(|s| {
        // (b) Target ignores 1st SIGINT, exits 0 on 2nd SIGINT, fails if SIGTERM arrives.
        s.spawn(|| {
            let sig_log = root.join("sig_seq.log");
            let ready_retry = root.join("retry_ready.flag");
            let clean_unclean_flag = root.join("no_escalation.flag");
            let mut cmd = Command::new("perl");
            cmd.args([
                "-e",
                "my ($log,$rf)=@ARGV; $|=1; my $n=0; \
                 $SIG{INT}=sub{ $n++; open my $f,'>>',$log; print $f \"INT\\n\"; close $f; exit 0 if $n>=2; }; \
                 $SIG{TERM}=sub{ open my $f,'>>',$log; print $f \"TERM\\n\"; close $f; exit 1; }; \
                 open my $r,'>',$rf; print $r 'ready'; close $r; \
                 while (1) { select(undef,undef,undef,1); }",
                sig_log.to_str().unwrap(),
                ready_retry.to_str().unwrap(),
            ])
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
            let mut child = TestPgidChildGuard::new(cmd.spawn().expect("spawn retry child"));
            let pid = child.id();
            assert!(
                wait_for_marker(&ready_retry, Duration::from_secs(5)),
                "retry child did not install signal handlers"
            );
            let spec = ParentDeathWatchdogSpec {
                target_pgid: pid,
                signal_steps: vec![
                    (libc::SIGINT, Duration::from_millis(40)),
                    (libc::SIGINT, Duration::from_millis(200)),
                    (libc::SIGTERM, Duration::from_millis(100)),
                    (libc::SIGKILL, Duration::ZERO),
                ],
                on_unclean_stop: vec![WatchdogAction::WriteFile {
                    path: clean_unclean_flag.clone(),
                    content: b"unexpected".to_vec(),
                }],
                ..Default::default()
            };
            let mut wd = ParentDeathWatchdog::spawn(&spec).expect("spawn retry wd");
            wd.close_keepalive();
            let st = child
                .wait_bounded(Duration::from_secs(5))
                .expect("retry child exit");
            assert!(
                st.success(),
                "target must exit 0 on 2nd SIGINT (never SIGTERM): {st:?}"
            );
            drop(wd);
            assert_eq!(
                fs::read_to_string(&sig_log).unwrap_or_default().trim(),
                "INT\nINT"
            );
            assert!(
                !clean_unclean_flag.exists(),
                "on_unclean_stop MUST NOT fire when 2nd SIGINT stopped child cleanly"
            );
        });

        // (c2) Target ignores all SIGINTs -> escalates to SIGTERM -> on_unclean_stop MUST fire!
        s.spawn(|| {
            let esc_flag = root.join("escalated.flag");
            let ready_esc = root.join("esc_ready.flag");
            let mut cmd_esc = Command::new("perl");
            cmd_esc
                .args([
                    "-e",
                    "my ($rf)=@ARGV; $|=1; $SIG{INT}='IGNORE'; \
                     open my $r,'>',$rf; print $r 'ready'; close $r; \
                     while (1) { select(undef,undef,undef,1); }",
                    ready_esc.to_str().unwrap(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            unsafe {
                cmd_esc.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child_esc = TestPgidChildGuard::new(cmd_esc.spawn().expect("spawn esc child"));
            let pid_esc = child_esc.id();
            assert!(
                wait_for_marker(&ready_esc, Duration::from_secs(5)),
                "esc child did not install SIGINT=IGNORE"
            );
            let spec_esc = ParentDeathWatchdogSpec {
                target_pgid: pid_esc,
                signal_steps: vec![
                    (libc::SIGINT, Duration::from_millis(30)),
                    (libc::SIGTERM, Duration::from_millis(100)),
                    (libc::SIGKILL, Duration::ZERO),
                ],
                on_unclean_stop: vec![WatchdogAction::WriteFile {
                    path: esc_flag.clone(),
                    content: b"escalated".to_vec(),
                }],
                ..Default::default()
            };
            let mut wd_esc = ParentDeathWatchdog::spawn(&spec_esc).expect("spawn esc wd");
            wd_esc.close_keepalive();
            let _ = child_esc
                .wait_bounded(Duration::from_secs(5))
                .expect("esc child exit");
            drop(wd_esc);
            assert_eq!(
                fs::read(&esc_flag).expect("on_unclean_stop must fire on SIGTERM escalation"),
                b"escalated"
            );
        });
    });
}

#[cfg(unix)]
#[test]
fn parent_death_watchdog_exec_remove_file_on_success_and_preserves_on_failure() {
    let td = tempfile::tempdir().expect("tempdir");
    let log_path = td.path().join("exec.log");
    let ok_stub = td.path().join("stub_ok.sh");
    xcloom_test_support::write_cached_stub_script(
        &ok_stub,
        &format!(
            "#!/bin/sh\necho \"$*\" >> \"{}\"\nexit 0\n",
            log_path.display()
        ),
    );

    let fail_stub = td.path().join("stub_fail.sh");
    xcloom_test_support::write_cached_stub_script(
        &fail_stub,
        &format!(
            "#!/bin/sh\necho \"FAIL:$*\" >> \"{}\"\nexit 1\n",
            log_path.display()
        ),
    );

    let marker = td.path().join("state.dirty");
    fs::write(&marker, b"state").unwrap();

    // Disarming does not run Exec and preserves marker.
    let spec_ok = ParentDeathWatchdogSpec {
        target_pgid: 0,
        on_death: vec![WatchdogAction::Exec {
            argv: vec![
                ok_stub.to_string_lossy().into_owned(),
                "clean-arg".to_string(),
                "with spaces".to_string(),
            ],
            remove_file_on_success: Some(marker.clone()),
            timeout_ms: None,
        }],
        ..Default::default()
    };
    let mut wd = ParentDeathWatchdog::spawn(&spec_ok).expect("spawn ok wd");
    wd.disarm();
    assert!(marker.is_file());
    assert!(!log_path.exists());

    // Undisarmed drop runs Exec (rc=0) and deletes marker.
    {
        let _wd_fire = ParentDeathWatchdog::spawn(&spec_ok).expect("spawn ok wd fire");
    }
    assert!(
        !marker.exists(),
        "remove_file_on_success must delete file when Exec exits 0"
    );
    let logged = fs::read_to_string(&log_path).expect("exec log");
    assert!(logged.contains("clean-arg with spaces"), "got: {logged}");

    // Failing Exec (rc=1) preserves marker on disk.
    fs::write(&marker, b"state").unwrap();
    let spec_fail = ParentDeathWatchdogSpec {
        target_pgid: 0,
        on_death: vec![WatchdogAction::Exec {
            argv: vec![
                fail_stub.to_string_lossy().into_owned(),
                "fail-arg".to_string(),
            ],
            remove_file_on_success: Some(marker.clone()),
            timeout_ms: None,
        }],
        ..Default::default()
    };
    {
        let _wd_fail = ParentDeathWatchdog::spawn(&spec_fail).expect("spawn fail wd");
    }
    assert!(
        marker.is_file(),
        "remove_file_on_success MUST preserve file when Exec exits non-zero"
    );
}

#[test]
fn process_start_time_returns_stable_timestamp_for_current_process() {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let pid = std::process::id();
        let t1 = process_start_time(pid).expect("start time for current process");
        let t2 = process_start_time(pid).expect("repeat start time for current process");
        assert_eq!(t1, t2);
        assert!(t1.0 > 0);
    }
    assert_eq!(process_start_time(0), None);
}

#[cfg(unix)]
#[test]
fn parent_death_watchdog_rejects_unsafe_remove_glob_prefix_and_symlink_dir() {
    let td = tempfile::tempdir().expect("tempdir");
    let outside_dir = td.path().join("outside");
    let work_dir = td.path().join("work");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    let outside_file = outside_dir.join("escape_target.txt");
    fs::write(&outside_file, b"keep-me").unwrap();

    // 1. Traversing / multi-segment / empty prefixes MUST be rejected before spawn.
    for bad_prefix in ["../outside/escape", "../escape", "sub/prefix", "a\\b", ""] {
        let spec = ParentDeathWatchdogSpec {
            target_pgid: 0,
            on_death: vec![WatchdogAction::RemoveGlob {
                dir: work_dir.clone(),
                prefix: bad_prefix.to_string(),
            }],
            ..Default::default()
        };
        let err = ParentDeathWatchdog::spawn(&spec)
            .expect_err(&format!("prefix '{bad_prefix}' must be rejected"));
        assert!(
            err.to_string().contains("RemoveGlob"),
            "expected RemoveGlob validation error, got: {err}"
        );
    }
    assert!(
        outside_file.is_file(),
        "outside file must remain untouched after rejected prefixes"
    );

    // 2. Symlinked directory MUST be rejected before spawn.
    let sym_dir = td.path().join("sym_dir");
    std::os::unix::fs::symlink(&outside_dir, &sym_dir).unwrap();
    let sym_spec = ParentDeathWatchdogSpec {
        target_pgid: 0,
        on_death: vec![WatchdogAction::RemoveGlob {
            dir: sym_dir,
            prefix: "escape_".to_string(),
        }],
        ..Default::default()
    };
    let sym_err = ParentDeathWatchdog::spawn(&sym_spec)
        .expect_err("symlinked dir in RemoveGlob must be rejected");
    assert!(
        sym_err.to_string().contains("symlink"),
        "expected symlink error, got: {sym_err}"
    );
    assert!(
        outside_file.is_file(),
        "outside file must remain untouched after rejected symlink dir"
    );
}

#[cfg(unix)]
#[test]
fn sig_ign_preservation_subprocess_helper() {
    let Ok(dir_str) = std::env::var("XCLOOM_PG_SIG_IGN_HELPER_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir_str);
    let ready_file = dir.join("ready.marker");
    let go_file = dir.join("sent_sighup.marker");
    let survived_file = dir.join("survived.marker");

    let guard = TerminationSignalGuard::install();
    fs::write(&ready_file, b"ready").expect("write ready marker");
    assert!(
        wait_for_marker(&go_file, Duration::from_secs(5)),
        "parent did not signal sent_sighup.marker"
    );
    // Brief condvar settle so any delivered SIGHUP would have hit the signal handler.
    let mu = Mutex::new(());
    let cv = Condvar::new();
    let g = mu.lock().unwrap();
    let _ = cv.wait_timeout(g, Duration::from_millis(30));

    assert_eq!(
        guard.caught_signal(),
        None,
        "TerminationSignalGuard must NOT catch SIGHUP when inherited disposition was SIG_IGN"
    );
    drop(guard);
    fs::write(&survived_file, b"SURVIVED_SIGHUP").expect("write survived marker");
}

#[cfg(unix)]
#[test]
fn sigint_kills_wait_limited_group_subprocess_helper() {
    let Ok(dir_str) = std::env::var("XCLOOM_PG_SIGINT_CHILD_HELPER_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir_str);
    let ready_file = dir.join("ready.pid");

    let guard = TerminationSignalGuard::install();
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        &format!(
            "sleep 60 & child=$!; echo $child > '{}'; wait",
            ready_file.display()
        ),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    let limits = super::WaitLimits {
        cancel: Some(guard.cancel_token()),
        own_process_group: true,
        ..Default::default()
    };
    let res = super::status_within(cmd, &limits, "sh-grandchild");
    assert!(
        res.is_err(),
        "status_within must return Canceled when TerminationSignalGuard catches SIGINT"
    );
    // Cleanup commands without the guard's cancel token (e.g. `simctl terminate`) must still
    // run cleanly after SIGINT is caught instead of being rejected globally.
    let mut cleanup_cmd = Command::new("/usr/bin/true");
    cleanup_cmd.stdin(Stdio::null());
    let cleanup_status = super::status_within(
        cleanup_cmd,
        &super::WaitLimits::default(),
        "post-sigint-cleanup",
    )
    .expect("cleanup command without guard cancel token must not be rejected after SIGINT");
    assert!(cleanup_status.success());

    let sig = guard
        .caught_signal()
        .expect("TerminationSignalGuard must record caught SIGINT");
    assert_eq!(sig, libc::SIGINT);
    guard.restore_and_reraise(sig);
}

#[cfg(unix)]
#[test]
fn termination_signal_guard_kills_child_process_group_on_single_pid_sigint() {
    use std::os::unix::process::ExitStatusExt;

    let exe = std::env::current_exe().expect("current test binary");
    let td = tempfile::tempdir().expect("tempdir");
    let ready_file = td.path().join("ready.pid");

    let mut cmd = Command::new(&exe);
    cmd.args([
        "--exact",
        "process_guard::tests::sigint_kills_wait_limited_group_subprocess_helper",
        "--nocapture",
    ])
    .env("XCLOOM_PG_SIGINT_CHILD_HELPER_DIR", td.path())
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    let mut child = TestPgidChildGuard::new(cmd.spawn().expect("spawn SIGINT child helper"));
    let child_pid = child.id() as libc::pid_t;
    assert!(
        wait_for_marker(&ready_file, Duration::from_secs(5)),
        "helper did not spawn grandchild sleep"
    );
    let grandchild_pid: libc::pid_t = fs::read_to_string(&ready_file)
        .expect("read grandchild pid")
        .trim()
        .parse()
        .expect("parse grandchild pid");
    assert!(
        is_process_alive(grandchild_pid),
        "grandchild {grandchild_pid} should be alive before SIGINT"
    );

    // Send single-PID SIGINT (not process-group SIGINT) to the helper process.
    let rc = unsafe { libc::kill(child_pid, libc::SIGINT) };
    assert_eq!(rc, 0, "sending SIGINT to helper failed");

    let status = child
        .wait_bounded(Duration::from_secs(5))
        .expect("helper did not exit promptly after SIGINT");
    assert_eq!(
        status.signal(),
        Some(libc::SIGINT),
        "helper must re-raise SIGINT after cleanup (status={status:?})"
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && is_process_alive(grandchild_pid) {
        let mu = Mutex::new(());
        let cv = Condvar::new();
        let g = mu.lock().unwrap();
        let _ = cv.wait_timeout(g, Duration::from_millis(15));
    }
    assert!(
        !is_process_alive(grandchild_pid),
        "grandchild {grandchild_pid} leaked after single-PID SIGINT to parent"
    );
}

#[cfg(unix)]
#[test]
fn termination_signal_guard_preserves_sig_ign_under_nohup() {
    let exe = std::env::current_exe().expect("current test binary");
    let td = tempfile::tempdir().expect("tempdir");

    let mut cmd = Command::new(&exe);
    cmd.args([
        "--exact",
        "process_guard::tests::sig_ign_preservation_subprocess_helper",
        "--nocapture",
    ])
    .env("XCLOOM_PG_SIG_IGN_HELPER_DIR", td.path())
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Simulate `nohup`: parent ignores SIGHUP before exec.
            let mut ign: libc::sigaction = std::mem::zeroed();
            ign.sa_sigaction = libc::SIG_IGN;
            libc::sigemptyset(&mut ign.sa_mask);
            ign.sa_flags = 0;
            if libc::sigaction(libc::SIGHUP, &ign, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = TestPgidChildGuard::new(cmd.spawn().expect("spawn SIG_IGN helper"));
    let child_pid = child.id() as libc::pid_t;
    assert!(
        wait_for_marker(&td.path().join("ready.marker"), Duration::from_secs(5)),
        "SIG_IGN helper did not become ready"
    );

    unsafe {
        assert_eq!(libc::kill(child_pid, libc::SIGHUP), 0);
    }
    fs::write(td.path().join("sent_sighup.marker"), b"sent").expect("write sent marker");

    let status = child
        .wait_bounded(Duration::from_secs(5))
        .expect("SIG_IGN helper did not exit within 5s");
    assert!(
        status.success(),
        "child running with SIGHUP=SIG_IGN (nohup) must survive SIGHUP and exit 0, got: {status:?}"
    );
    assert_eq!(
        fs::read_to_string(td.path().join("survived.marker")).expect("survived marker"),
        "SURVIVED_SIGHUP"
    );
}

#[cfg(unix)]
#[test]
fn process_watchdog_test_entrypoint() {
    if std::env::var_os(WATCHDOG_SPEC_ENV).is_none() {
        return;
    }
    std::process::exit(run_process_watchdog_from_env());
}

#[cfg(unix)]
#[test]
fn parent_death_watchdog_write_file_preserves_all_256_byte_values() {
    let td = tempfile::tempdir().expect("tempdir");
    let out_path = td.path().join("all_256.bin");
    let payload: Vec<u8> = (0u8..=255u8).collect();
    let spec = ParentDeathWatchdogSpec {
        target_pgid: 0,
        on_death: vec![WatchdogAction::WriteFile {
            path: out_path.clone(),
            content: payload.clone(),
        }],
        ..Default::default()
    };
    {
        let _wd = ParentDeathWatchdog::spawn(&spec).expect("spawn watchdog");
    }
    assert_eq!(
        fs::read(&out_path).expect("read all_256.bin"),
        payload,
        "WriteFile must preserve all 256 byte values verbatim"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn kqueue_note_exit_fd_leak_subprocess_helper() {
    let Ok(dir_str) = std::env::var("XCLOOM_PG_KQUEUE_TEST_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir_str);
    let marker = dir.join("note_exit_fired.marker");
    let lock_path = dir.join("resource.lock");
    let ready = dir.join("ready.marker");
    let sleeper_pid_file = dir.join("sleeper.pid");

    let spec = ParentDeathWatchdogSpec {
        target_pgid: 0,
        on_death: vec![WatchdogAction::WriteFile {
            path: marker,
            content: b"NOTE_EXIT_OK".to_vec(),
        }],
        ..Default::default()
    };
    let wd =
        ParentDeathWatchdog::spawn_locked(&spec, &lock_path).expect("spawn_locked kqueue watchdog");

    // Deliberately dup the watchdog's control pipe write FD WITHOUT FD_CLOEXEC and spawn a
    // long-running child inheriting it: a pipe-EOF-only watchdog would not wake until the sleeper
    // exits 120 s later, whereas macOS kqueue(EVFILT_PROC, NOTE_EXIT) wakes on the parent's exit.
    let leaked_fd = wd
        .keepalive_write
        .as_ref()
        .map(|f| unsafe { libc::dup(f.as_raw_fd()) })
        .expect("control pipe write fd");
    assert!(leaked_fd >= 0);
    unsafe {
        // Ensure FD_CLOEXEC is cleared on `leaked_fd` so `/bin/sleep 120` inherits it!
        let _ = libc::fcntl(leaked_fd, libc::F_SETFD, 0);
    }
    let mut sleep_cmd = Command::new("/bin/sleep");
    sleep_cmd
        .arg("120")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut sleeper = sleep_cmd.spawn().expect("spawn fd-inheriting sleeper");
    fs::write(&sleeper_pid_file, sleeper.id().to_string()).unwrap();
    fs::write(&ready, b"ready").unwrap();

    wait_briefly(Duration::from_secs(120));
    let _ = sleeper.wait();
    let _ = wd;
}

#[cfg(target_os = "macos")]
#[test]
fn parent_death_watchdog_macos_kqueue_note_exit_fires_despite_inherited_pipe_fd() {
    let exe = std::env::current_exe().expect("current test exe");
    let td = tempfile::tempdir().expect("tempdir");
    let ready = td.path().join("ready.marker");
    let marker = td.path().join("note_exit_fired.marker");
    let lock_path = td.path().join("resource.lock");
    let sleeper_pid_file = td.path().join("sleeper.pid");

    let mut cmd = Command::new(&exe);
    cmd.args([
        "--exact",
        "process_guard::tests::kqueue_note_exit_fd_leak_subprocess_helper",
        "--nocapture",
    ])
    .env("XCLOOM_PG_KQUEUE_TEST_DIR", td.path())
    // Push the safety poll to its 120 s ceiling: within the marker window below only kqueue
    // EVFILT_PROC/NOTE_EXIT can wake the watchdog.
    .env(WATCHDOG_POLL_MS_ENV, "120000")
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
    let mut holder = TestPgidChildGuard::new(cmd.spawn().expect("spawn holder"));
    let holder_pid = holder.id() as libc::pid_t;
    assert!(
        wait_for_marker(&ready, Duration::from_secs(30)),
        "kqueue test helper did not become ready"
    );
    // While holder is alive, watchdog holds lock_path exclusively -> second spawn_locked fails Busy!
    let busy_err =
        ParentDeathWatchdog::spawn_locked(&ParentDeathWatchdogSpec::default(), &lock_path)
            .expect_err("concurrent spawn_locked on held lockfile must fail Busy");
    assert!(
        busy_err.downcast_ref::<WatchdogLockBusy>().is_some(),
        "expected WatchdogLockBusy, got: {busy_err:#}"
    );

    let sleeper_pid: libc::pid_t = fs::read_to_string(&sleeper_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(is_process_alive(sleeper_pid));

    // SIGKILL ONLY the holder process (NOT sleeper_pid, which still holds the leaked pipe FD!).
    unsafe {
        assert_eq!(libc::kill(holder_pid, libc::SIGKILL), 0);
    }
    let _ = holder.wait_bounded(Duration::from_secs(3));

    // The watchdog armed and the sleeper started before `ready`, at most 30 s before the kill.
    // Without NOTE_EXIT it would wake only on pipe EOF, when the sleeper exits 120 s after it
    // started, or on its liveness poll 120 s after it armed. A marker seen within 30 s of the
    // kill, while the sleeper still holds the pipe open, therefore came from NOTE_EXIT.
    let fired = wait_for_marker(&marker, Duration::from_secs(30));
    let sleeper_still_alive = is_process_alive(sleeper_pid);
    unsafe {
        let _ = libc::kill(sleeper_pid, libc::SIGKILL);
    }
    assert!(
        fired,
        "macOS kqueue EVFILT_PROC/NOTE_EXIT MUST fire on parent SIGKILL even while child holds leaked pipe FD (poll=120s)"
    );
    assert!(
        sleeper_still_alive,
        "FD-inheriting sleeper was expected to still be alive when NOTE_EXIT fired"
    );
    assert_eq!(fs::read_to_string(&marker).unwrap(), "NOTE_EXIT_OK");
}

#[cfg(target_os = "macos")]
#[test]
fn parent_death_watchdog_macos_esrch_dead_owner_triggers_cleanup() {
    let td = tempfile::tempdir().expect("tempdir");
    let marker = td.path().join("esrch_fired.marker");

    // Spawn and completely reap a short-lived process so its PID returns ESRCH in kevent().
    let mut short = Command::new("/usr/bin/true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /usr/bin/true");
    let dead_pid = short.id();
    let _ = short.wait();
    assert!(!is_process_alive(dead_pid as libc::pid_t));

    let spec = ParentDeathWatchdogSpec {
        target_pgid: 0,
        on_death: vec![WatchdogAction::WriteFile {
            path: marker.clone(),
            content: b"ESRCH_OK".to_vec(),
        }],
        ..Default::default()
    };
    let _wd_pid = ParentDeathWatchdog::spawn_detached_for_owner(&spec, dead_pid, None)
        .expect("ESRCH on dead owner PID must succeed handshake and trigger cleanup");
    assert!(
        wait_for_marker(&marker, Duration::from_secs(3)),
        "ESRCH branch must immediately execute on_death cleanup"
    );
    assert_eq!(fs::read_to_string(&marker).unwrap(), "ESRCH_OK");
}

/// Exec and handshake timeouts the pgid-sweep tests try in turn. What they prove needs the
/// `/usr/bin/perl` stub to have forked its grandchild before the timeout fires, and on a loaded
/// host perl can take longer than 70 ms just to start. An attempt in which the stub never
/// recorded the grandchild proves nothing about it, so it is repeated with twice the budget; an
/// attempt in which it did must show the grandchild killed. The last budget is 1.12 s.
#[cfg(unix)]
const FORK_RACE_TIMEOUTS_MS: [u64; 5] = [70, 140, 280, 560, 1120];

/// Runs `attempt(timeout_ms, dir)` with each of [`FORK_RACE_TIMEOUTS_MS`] and a fresh directory
/// until it returns `true` (the stub recorded its grandchild and every assertion held). An
/// attempt asserts what must hold whether or not the stub forked; it panics on a failure.
#[cfg(unix)]
fn until_grandchild_recorded(mut attempt: impl FnMut(u64, &Path) -> bool) {
    for ms in FORK_RACE_TIMEOUTS_MS {
        let td = tempfile::tempdir().expect("tempdir");
        if attempt(ms, td.path()) {
            return;
        }
    }
    panic!(
        "the stub never recorded its grandchild before the timeout (tried {FORK_RACE_TIMEOUTS_MS:?} ms)"
    );
}

/// The grandchild pid the stub published at `pid_file`, if it got that far. A stub killed
/// between `fork` and `rename` leaves only `<pid_file>.tmp`; that grandchild must be dead too.
#[cfg(unix)]
fn recorded_grandchild(pid_file: &Path) -> Option<u32> {
    let parse = |p: &Path| -> Option<u32> { fs::read_to_string(p).ok()?.trim().parse().ok() };
    let tmp = PathBuf::from(format!("{}.tmp", pid_file.display()));
    if let Some(orphan) = parse(&tmp) {
        assert_grandchild_dies(orphan, "half-published grandchild");
    }
    parse(pid_file)
}

#[cfg(unix)]
fn assert_grandchild_dies(pid: u32, label: &str) {
    // Generous for a loaded host, yet far below the grandchild's own `sleep 30`, so one that was
    // never killed cannot pass by exiting on its own. Zombies count as gone.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && is_pgid_or_pid_running(pid) {
        wait_briefly(Duration::from_millis(10));
    }
    assert!(
        !is_pgid_or_pid_running(pid),
        "{label}: grandchild pid {pid} must be killed with the stub's process group"
    );
}

#[cfg(unix)]
#[test]
fn parent_death_watchdog_exec_timeout_kills_pgid_and_runs_next_action() {
    // Invoke `/usr/bin/perl` directly (avoiding an extra `/bin/sh` exec hop) and reset SIGTERM
    // to DEFAULT (watchdog ignores SIGTERM for itself) so the timed-out Exec pgid terminates
    // immediately on SIGTERM instead of waiting 500ms for SIGKILL escalation; write the pidfile
    // atomically before waiting. Only a `sleep 30` that ran to its end (not killed by a signal)
    // lets the stub write `<pidfile>.done`.
    let perl_script = "$SIG{TERM} = 'DEFAULT'; my $p = fork(); die $! unless defined $p; if ($p == 0) { exec('/bin/sleep', '30') or die $!; } my $tmp = \"$ARGV[0].tmp\"; open my $f, '>', $tmp or die $!; print $f \"$p\\n\"; close $f or die $!; rename($tmp, $ARGV[0]) or die $!; waitpid($p, 0); exit 1 if $?; open my $d, '>', \"$ARGV[0].done\" or die $!; close $d;";
    until_grandchild_recorded(|timeout_ms, dir| {
        let sleep_pid_file = dir.join("hang_sleep.pid");
        let next_marker = dir.join("after_timeout.marker");
        let spec = ParentDeathWatchdogSpec {
            target_pgid: 0,
            on_death: vec![
                WatchdogAction::Exec {
                    argv: vec![
                        "/usr/bin/perl".to_string(),
                        "-e".to_string(),
                        perl_script.to_string(),
                        sleep_pid_file.to_string_lossy().into_owned(),
                    ],
                    remove_file_on_success: None,
                    timeout_ms: Some(timeout_ms),
                },
                WatchdogAction::WriteFile {
                    path: next_marker.clone(),
                    content: b"CONTINUED".to_vec(),
                },
            ],
            ..Default::default()
        };

        // Dropping the handle waits for the watchdog to run every action and exit.
        let wd = ParentDeathWatchdog::spawn(&spec).expect("spawn timeout watchdog");
        drop(wd);
        let done = PathBuf::from(format!("{}.done", sleep_pid_file.display()));
        assert!(
            !done.exists(),
            "the watchdog waited for the Exec action's 30 s child instead of killing it at the {timeout_ms} ms timeout"
        );
        assert_eq!(
            fs::read_to_string(&next_marker).expect("next action must run after Exec timeout"),
            "CONTINUED"
        );
        let Some(spid) = recorded_grandchild(&sleep_pid_file) else {
            return false;
        };
        assert_grandchild_dies(spid, "timed-out Exec");
        true
    });
}

#[cfg(unix)]
#[test]
fn parent_death_watchdog_exec_always_kills_term_ignoring_child_in_pgid() {
    // Subcase A: Exec leader exits immediately (normal exit) after spawning a TERM-ignoring child.
    // Invoke Apple's platform `/usr/bin/perl` directly so macOS `syspolicyd` never stalls an
    // unsigned script inode on cold test binaries, and publish pidfiles atomically via rename.
    let perl_a = "my $p = fork(); die $! unless defined $p; if ($p == 0) { $SIG{TERM} = 'IGNORE'; exec('/bin/sleep', '30') or die $!; } my $tmp = \"$ARGV[0].tmp\"; open my $f, '>', $tmp or die $!; print $f \"$p\\n\"; close $f or die $!; rename($tmp, $ARGV[0]) or die $!; exit 0;";

    // Subcase B (Report 67 hang-b2): Exec leader catches TERM and exits immediately (< 5ms)
    // on timeout while its forked child ignores TERM; watchdog MUST still SIGKILL `-exec_pgid`!
    let perl_b = "$SIG{TERM} = sub { exit 0 }; my $p = fork(); die $! unless defined $p; if ($p == 0) { $SIG{TERM} = 'IGNORE'; exec('/bin/sleep', '30') or die $!; } my $tmp = \"$ARGV[0].tmp\"; open my $f, '>', $tmp or die $!; print $f \"$p\\n\"; close $f or die $!; rename($tmp, $ARGV[0]) or die $!; select(undef, undef, undef, 30);";

    until_grandchild_recorded(|timeout_ms, dir| {
        let pid_a_file = dir.join("child_a.pid");
        let pid_b_file = dir.join("child_b.pid");
        let next_marker = dir.join("after_both.marker");
        let exec = |script: &str, pid_file: &Path, timeout_ms: u64| WatchdogAction::Exec {
            argv: vec![
                "/usr/bin/perl".to_string(),
                "-e".to_string(),
                script.to_string(),
                pid_file.to_string_lossy().into_owned(),
            ],
            remove_file_on_success: None,
            timeout_ms: Some(timeout_ms),
        };
        let spec = ParentDeathWatchdogSpec {
            target_pgid: 0,
            on_death: vec![
                exec(perl_a, &pid_a_file, 2000),
                exec(perl_b, &pid_b_file, timeout_ms),
                WatchdogAction::WriteFile {
                    path: next_marker.clone(),
                    content: b"BOTH_SWEPT".to_vec(),
                },
            ],
            ..Default::default()
        };

        {
            let _wd = ParentDeathWatchdog::spawn(&spec).expect("spawn pgid sweep watchdog");
        }
        assert_eq!(
            fs::read_to_string(&next_marker).expect("final WriteFile must execute"),
            "BOTH_SWEPT"
        );
        // Subcase A has 2 s and exits on its own after forking, so it always records its child.
        let gpid_a =
            recorded_grandchild(&pid_a_file).expect("normal-exit must record grandchild pid");
        assert_grandchild_dies(gpid_a, "normal-exit -exec_pgid sweep");
        let Some(gpid_b) = recorded_grandchild(&pid_b_file) else {
            return false;
        };
        assert_grandchild_dies(gpid_b, "timeout-term-exit -exec_pgid sweep");
        true
    });
}

#[cfg(unix)]
#[test]
fn parent_death_watchdog_handshake_timeout_kills_pgid_and_releases_lock() {
    // Fork a grandchild that inherits the lock FD and sleeps 30s without writing READY.
    // Run `/usr/bin/perl` directly (avoiding an unsigned script trampoline that can stall in
    // macOS `syspolicyd` under parallel test bursts) and publish the grandchild PID atomically.
    let perl_hang = "my $p = fork(); die $! unless defined $p; if ($p == 0) { exec('/bin/sleep', '30') or die $!; } my $tmp = \"$ARGV[0].tmp\"; open my $f, '>', $tmp or die $!; print $f \"$p\\n\"; close $f or die $!; rename($tmp, $ARGV[0]) or die $!; waitpid($p, 0);";

    until_grandchild_recorded(|timeout_ms, dir| {
        let lock_path = dir.join("handshake.lock");
        let grandchild_pid_file = dir.join("grandchild.pid");
        let err = ParentDeathWatchdog::spawn_locked_with_program_and_timeout(
            Path::new("/usr/bin/perl"),
            &[
                "-e".to_string(),
                perl_hang.to_string(),
                "--".to_string(),
                grandchild_pid_file.to_string_lossy().into_owned(),
            ],
            &ParentDeathWatchdogSpec::default(),
            &lock_path,
            Duration::from_millis(timeout_ms),
        )
        .expect_err("hanging watchdog must fail with handshake timeout");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("timed out waiting"),
            "expected handshake timeout error, got: {msg}"
        );
        let recorded = recorded_grandchild(&grandchild_pid_file);
        if let Some(gpid) = recorded {
            assert_grandchild_dies(gpid, "handshake timeout -watchdog_pgid");
        }

        // Nothing that holds the inherited lock fd survived, so the lock MUST be free now.
        let mut acquired = false;
        let lock_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < lock_deadline {
            if acquire_watchdog_flock(&lock_path)
                .expect("flock probe after timeout")
                .is_some()
            {
                acquired = true;
                break;
            }
            wait_briefly(Duration::from_millis(10));
        }
        assert!(
            acquired,
            "lockfile MUST be released once handshake-timeout kills -watchdog_pgid"
        );
        recorded.is_some()
    });
}

#[cfg(unix)]
#[test]
fn parent_death_watchdog_cli_protocol_subprocess_helper() {
    let Ok(mode) = std::env::var("XCLOOM_PG_PROTO_SUB_MODE") else {
        return;
    };
    let args: Vec<String> = match mode.as_str() {
        "missing" => Vec::new(),
        "wrong" => vec!["--protocol".to_string(), "999".to_string()],
        other => panic!("unexpected mode {other}"),
    };
    let code = run_process_watchdog_cli(&args);
    std::process::exit(code);
}

#[cfg(unix)]
#[test]
fn parent_death_watchdog_cli_rejects_missing_and_mismatched_protocol_flag() {
    // Provide valid XCLOOM_WATCHDOG_PROTOCOL=1 + valid SPEC JSON + ready pipe so ONLY the CLI
    // `--protocol` check in `run_process_watchdog_cli` can reject these invocations!
    let exe = std::env::current_exe().expect("current exe");
    let envelope = WatchdogEnvelope {
        protocol: WATCHDOG_PROTOCOL_VERSION,
        spec: ParentDeathWatchdogSpec::default(),
        watch_pid: std::process::id(),
        attached_pipe: true,
        poll_timeout_ms: 250,
    };
    let env_json = serde_json::to_string(&envelope).unwrap();

    for (mode, expected_substr) in [
        ("missing", "missing required --protocol"),
        ("wrong", "unsupported watchdog protocol 999"),
    ] {
        let (ready_r, ready_w) = create_cloexec_pipe().expect("ready pipe");
        let ready_w_raw = ready_w.as_raw_fd();
        let mut cmd = Command::new(&exe);
        cmd.args([
            "--exact",
            "process_guard::tests::parent_death_watchdog_cli_protocol_subprocess_helper",
            "--nocapture",
        ])
        .env("XCLOOM_PG_PROTO_SUB_MODE", mode)
        .env(WATCHDOG_PROTOCOL_ENV, WATCHDOG_PROTOCOL_VERSION.to_string())
        .env(WATCHDOG_SPEC_ENV, &env_json)
        .env(WATCHDOG_READY_FD_ENV, ready_w_raw.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(ready_w_raw, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().expect("spawn protocol check child");
        drop(ready_w);
        let ready_res =
            read_handshake_line_bounded(&ready_r, Duration::from_secs(3)).expect("read ready pipe");
        drop(ready_r);
        let out = child.wait_with_output().expect("wait child");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "mode={mode} must exit 2 (stderr={stderr:?}, ready={ready_res:?})"
        );
        assert!(
            stderr.contains(expected_substr),
            "mode={mode} stderr must mention '{expected_substr}', got: {stderr:?}"
        );
        assert!(
            !matches!(ready_res, HandshakeReadResult::Line(ref s) if s == "READY"),
            "mode={mode} must NOT emit READY handshake"
        );
    }
}

#[cfg(unix)]
#[test]
fn parent_death_watchdog_enforces_protocol_version_and_strict_env_override() {
    // 1. Direct CLI protocol parser checks.
    assert_eq!(
        parse_required_protocol_flag(&["--protocol".to_string(), "1".to_string()]).unwrap(),
        1
    );
    assert!(parse_required_protocol_flag(&[]).is_err());
    assert!(parse_required_protocol_flag(&["--protocol=bad".to_string()]).is_err());

    // 2. XCLOOM_PROCESS_WATCHDOG_BIN pointing to a missing binary MUST fail closed (never fall through).
    let exe = std::env::current_exe().expect("current exe");
    if std::env::var_os("XCLOOM_PG_STRICT_ENV_CHILD").is_some() {
        let err = resolve_process_watchdog_binary()
            .expect_err("missing XCLOOM_PROCESS_WATCHDOG_BIN must fail closed");
        assert!(
            err.to_string().contains("XCLOOM_PROCESS_WATCHDOG_BIN"),
            "unexpected error: {err:#}"
        );
        return;
    }
    let st = Command::new(&exe)
        .args([
            "--exact",
            "process_guard::tests::parent_death_watchdog_enforces_protocol_version_and_strict_env_override",
            "--nocapture",
        ])
        .env("XCLOOM_PG_STRICT_ENV_CHILD", "1")
        .env("XCLOOM_PROCESS_WATCHDOG_BIN", "/nonexistent/xcloom-missing-watchdog")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run strict env child");
    assert!(
        st.success(),
        "strict XCLOOM_PROCESS_WATCHDOG_BIN check failed"
    );
}
