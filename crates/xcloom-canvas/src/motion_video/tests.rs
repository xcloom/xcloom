#[cfg(unix)]
use super::capture::{build_motion_recording_watchdog_spec, MotionWatchdogConfig};
use super::capture::{
    format_prior_lock_warning_notice, record_sim_motion_clip_orchestrated,
    run_pgid_recording_command, PgidRecordingConfig, RecordClipRuntime,
};
use super::store::TempFileGuard;
use super::test_helpers::*;
use super::*;
use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;
#[cfg(unix)]
use xcloom_core::process_guard::ParentDeathWatchdog;

#[test]
fn validate_mp4_parses_mdhd_mvhd_frame_count_and_static_1_frame_honestly() {
    // Normal multi-frame MP4
    let mp4 = build_minimal_valid_mp4(600, 1500, 1179, 2556);
    let meta = validate_mp4_bytes(&mp4).expect("valid MP4");
    assert_eq!(meta.duration_ms, Some(2500));
    assert_eq!(meta.media_duration_ms, Some(2500));
    assert_eq!(meta.mvhd_duration_ms, Some(2500));
    assert_eq!(meta.width, Some(1179));
    assert_eq!(meta.height, Some(2556));
    assert_eq!(meta.codec, "h264");
    assert_eq!(meta.frame_count, Some(60));
    assert!(!meta.is_static_frame);

    // Static 1-frame capture: mvhd inflated by edit list to 1748ms, mdhd real media is 67ms!
    let static_mp4 = build_valid_mp4_with_track(
        1000,
        1748,
        Some((600, 40)), // 40/600 = 66.67ms -> 67ms
        Some(1),
        1170,
        2532,
        64,
    );
    let static_meta = validate_mp4_bytes(&static_mp4).expect("valid 1-frame MP4");
    assert_eq!(static_meta.mvhd_duration_ms, Some(1748));
    assert_eq!(static_meta.media_duration_ms, Some(67));
    assert_eq!(
        static_meta.duration_ms,
        Some(67),
        "must report honest mdhd media duration, never edit-list-inflated mvhd"
    );
    assert_eq!(static_meta.frame_count, Some(1));
    assert!(static_meta.is_static_frame);

    // Completeness guard:
    // - 1-frame static capture with real >= 500ms mvhd span is allowed (flagged)
    // - 1-frame instant-abort (e.g. mvhd = 3ms) is REJECTED for >= 2s request!
    // - 0-frame fails
    // - "move-then-static" (8s requested: mvhd=8100ms, mdhd=2965ms, frame_count=60) ACCEPTED!
    // - truncated multi-frame (mvhd=2000ms for 8s requested) REJECTED!
    validate_recorded_clip_completeness(&static_meta, 4).expect("1-frame static allowed");

    let mut instant_static = static_meta.clone();
    instant_static.mvhd_duration_ms = Some(3);
    assert!(
        validate_recorded_clip_completeness(&instant_static, 2).is_err(),
        "static 1-frame clip with mvhd=3ms for 2s request must fail completeness check"
    );

    let move_then_static_mp4 =
        build_valid_mp4_with_track(1000, 8100, Some((1000, 2965)), Some(60), 1170, 2532, 64);
    let mts_meta = validate_mp4_bytes(&move_then_static_mp4).expect("valid move-then-static");
    assert_eq!(mts_meta.mvhd_duration_ms, Some(8100));
    assert_eq!(mts_meta.media_duration_ms, Some(2965));
    assert_eq!(mts_meta.duration_ms, Some(2965));
    assert!(!mts_meta.is_static_frame);
    validate_recorded_clip_completeness(&mts_meta, 8)
        .expect("healthy move-then-static clip (mvhd=8.1s, mdhd=2.965s) must be accepted");

    let truncated_mp4 =
        build_valid_mp4_with_track(1000, 2000, Some((1000, 2000)), Some(45), 1170, 2532, 64);
    let truncated_meta = validate_mp4_bytes(&truncated_mp4).expect("valid truncated mp4");
    assert!(
        validate_recorded_clip_completeness(&truncated_meta, 8).is_err(),
        "truncated 2.0s mvhd clip for 8s request must fail completeness check"
    );

    let mut zero_frames = static_meta;
    zero_frames.frame_count = Some(0);
    zero_frames.is_static_frame = false;
    assert!(validate_recorded_clip_completeness(&zero_frames, 2).is_err());
}

#[test]
fn validate_mp4_parses_mvhd_v1_and_handles_missing_mvhd_honestly() {
    let mut ftyp_payload = Vec::new();
    ftyp_payload.extend_from_slice(b"mp42");
    ftyp_payload.extend_from_slice(&0u32.to_be_bytes());
    let ftyp = make_box(b"ftyp", &ftyp_payload);

    let moov_v1 = make_box(b"moov", &make_mvhd_v1(90_000, 405_000));
    let mut mp4_v1 = Vec::new();
    mp4_v1.extend_from_slice(&ftyp);
    mp4_v1.extend_from_slice(&moov_v1);
    let meta_v1 = validate_mp4_bytes(&mp4_v1).expect("valid v1 MP4");
    assert_eq!(meta_v1.duration_ms, Some(4500));
    assert_eq!(meta_v1.codec, "unknown");

    let moov_no_mvhd = make_box(b"moov", &make_box(b"free", &[0u8; 8]));
    let mut mp4_no_mvhd = Vec::new();
    mp4_no_mvhd.extend_from_slice(&ftyp);
    mp4_no_mvhd.extend_from_slice(&moov_no_mvhd);
    let meta_none = validate_mp4_bytes(&mp4_no_mvhd).expect("valid MP4 without mvhd");
    assert_eq!(meta_none.duration_ms, None);
    assert_eq!(meta_none.width, None);
    assert_eq!(meta_none.height, None);
}

#[test]
fn validate_mp4_rejects_png_text_garbage_truncated_missing_moov_and_oversized() {
    let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01";
    assert!(matches!(
        validate_mp4_bytes(png),
        Err(MotionVideoError::BadRequest(_))
    ));

    assert!(matches!(
        validate_mp4_bytes(b"hello world not an mp4"),
        Err(MotionVideoError::BadRequest(_))
    ));

    assert!(matches!(
        validate_mp4_bytes(&[]),
        Err(MotionVideoError::BadRequest(_))
    ));

    let mut only_ftyp = make_box(b"ftyp", b"isom\x00\x00\x02\x00");
    only_ftyp.extend_from_slice(&make_box(b"mdat", &[1, 2, 3, 4]));
    assert!(matches!(
        validate_mp4_bytes(&only_ftyp),
        Err(MotionVideoError::BadRequest(_))
    ));

    let valid = build_minimal_valid_mp4(1000, 2000, 393, 852);
    assert!(matches!(
        validate_mp4_bytes(&valid[..valid.len() - 5]),
        Err(MotionVideoError::BadRequest(_))
    ));

    let oversized = vec![0u8; (MAX_MOTION_VIDEO_BYTES as usize) + 1];
    assert!(matches!(
        validate_mp4_bytes(&oversized),
        Err(MotionVideoError::PayloadTooLarge(_))
    ));
}

#[test]
fn range_evaluator_follows_rfc9110_unknown_unit_multirange_partial_and_416() {
    assert_eq!(
        evaluate_range_header("bytes=0-15", 100).unwrap(),
        Some((0, 15))
    );
    assert_eq!(
        evaluate_range_header("bytes=0-", 100).unwrap(),
        Some((0, 99))
    );
    assert_eq!(
        evaluate_range_header("bytes=50-500", 100).unwrap(),
        Some((50, 99))
    );
    assert_eq!(
        evaluate_range_header("bytes=-10", 100).unwrap(),
        Some((90, 99))
    );
    // RFC 9110 §14.2: unknown unit & multi-range return None (ignore Range -> 200 OK).
    assert_eq!(evaluate_range_header("items=0-5", 100).unwrap(), None);
    assert_eq!(
        evaluate_range_header("bytes=0-5, 10-15", 100).unwrap(),
        None
    );
    // Unsatisfiable single byte range -> 416.
    assert!(matches!(
        evaluate_range_header("bytes=100-120", 100),
        Err(MotionVideoError::RangeNotSatisfiable { total_len: 100, .. })
    ));
    assert!(matches!(
        evaluate_range_header("bytes=20-10", 100),
        Err(MotionVideoError::RangeNotSatisfiable { total_len: 100, .. })
    ));
}

#[test]
fn udid_and_duration_validation_enforce_strict_bounds() {
    assert!(matches!(
        validate_explicit_simulator_udid("booted"),
        Err(MotionVideoError::BadRequest(_))
    ));
    assert!(matches!(
        validate_explicit_simulator_udid("BOOTED"),
        Err(MotionVideoError::BadRequest(_))
    ));
    assert!(matches!(
        validate_explicit_simulator_udid(""),
        Err(MotionVideoError::BadRequest(_))
    ));
    assert!(matches!(
        validate_explicit_simulator_udid("not-a-uuid"),
        Err(MotionVideoError::BadRequest(_))
    ));
    let ok = validate_explicit_simulator_udid("550e8400-e29b-41d4-a716-446655440000").unwrap();
    assert_eq!(ok, "550E8400-E29B-41D4-A716-446655440000");

    assert!(validate_record_duration_secs(0).is_err());
    assert_eq!(validate_record_duration_secs(1).unwrap(), 1);
    assert_eq!(validate_record_duration_secs(15).unwrap(), 15);
    assert!(validate_record_duration_secs(16).is_err());
}

#[cfg(unix)]
#[test]
fn nofollow_readers_and_writers_reject_symlinks_and_fifos() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let real_mp4 = tmp.path().join("real.mp4");
    let valid = build_minimal_valid_mp4(1000, 1500, 393, 852);
    fs::write(&real_mp4, &valid).unwrap();

    let link_mp4 = tmp.path().join("link.mp4");
    symlink(&real_mp4, &link_mp4).unwrap();
    assert!(matches!(
        read_regular_file_nofollow_bounded(&link_mp4, MAX_MOTION_VIDEO_BYTES),
        Err(MotionVideoError::Forbidden(_))
    ));

    let fifo_path = tmp.path().join("pipe.mp4");
    let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");
    let (tx, rx) = std::sync::mpsc::channel();
    let fifo_clone = fifo_path.clone();
    std::thread::spawn(move || {
        let res = read_regular_file_nofollow_bounded(&fifo_clone, MAX_MOTION_VIDEO_BYTES);
        let _ = tx.send(res);
    });
    let res = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("FIFO read hung instead of rejecting immediately");
    assert!(matches!(res, Err(MotionVideoError::Forbidden(_))));

    let out_dir = tmp.path().join("node_out");
    fs::create_dir_all(&out_dir).unwrap();
    symlink(&real_mp4, out_dir.join("motion.mp4")).unwrap();
    assert!(matches!(
        write_file_atomically_nofollow(&out_dir, "motion.mp4", &valid),
        Err(MotionVideoError::Forbidden(_))
    ));

    let link_dir = tmp.path().join("link_dir");
    symlink(&out_dir, &link_dir).unwrap();
    assert!(matches!(
        write_file_atomically_nofollow(&link_dir, "motion.mp4", &valid),
        Err(MotionVideoError::Forbidden(_))
    ));
}

#[cfg(unix)]
fn pid_is_gone(pid: i32) -> bool {
    let rc = unsafe { libc::kill(pid, 0) };
    rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(unix)]
fn wait_pid_gone(pid: i32, timeout: Duration) -> bool {
    let gate = (Mutex::new(false), Condvar::new());
    let deadline = Instant::now() + timeout;
    while !pid_is_gone(pid) && Instant::now() < deadline {
        let g = gate.0.lock().unwrap();
        let _ = gate.1.wait_timeout(g, Duration::from_millis(5));
    }
    pid_is_gone(pid)
}

#[cfg(unix)]
#[test]
fn pgid_recorder_cancel_sends_sigint_first_cleans_sidecars_and_watchdog_reaps_on_eof() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    xcloom_core::process_guard::register_test_watchdog_entrypoint(
        "motion_video::tests::xcloom_canvas_watchdog_test_entrypoint",
    );
    let bad_spec = build_motion_recording_watchdog_spec(&MotionWatchdogConfig {
        target_pgid: 12345,
        start_wait: Duration::from_secs(1),
        sigint_grace: Duration::from_secs(1),
        term_grace: Duration::from_millis(60),
        started_marker_path: None,
        cleanup_target: None,
        warning_state_path: None,
        sim_udid_for_hint: None,
    });
    assert!(
        ParentDeathWatchdog::spawn_with_program("/nonexistent/xcloom-missing-sh", &bad_spec)
            .is_err(),
        "watchdog spawn failure must return Err rather than silently succeeding"
    );
    let udid_str = "550E8400-E29B-41D4-A716-446655440001";

    std::thread::scope(|s| {
        // 1. Cancellation MUST send ONLY SIGINT (NEVER SIGTERM first or at all during clean
        //    cancel) AND clean `.sb-*` sidecars.
        s.spawn(|| {
            let cancel = MotionRecordCancel::new();
            let cancel_worker = cancel.clone();
            let pid_file = root.join("cancel_sigint.pid");
            let trap_log = root.join("cancel_sigint.traps");
            let record_tmp = root.join(".simctl-record-test-1.mp4");
            let sidecar_tmp = root.join(".simctl-record-test-1.mp4.sb-deadbeef");
            fs::write(&record_tmp, b"partial").unwrap();
            fs::write(&sidecar_tmp, b"sandbox-sidecar").unwrap();

            let pf_clone = pid_file.clone();
            let tl_clone = trap_log.clone();
            let rec_clone = record_tmp.clone();
            let worker = std::thread::spawn(move || {
                let _temp_guard = TempFileGuard::with_sidecars(rec_clone.clone());
                let mut cmd = Command::new("perl");
                cmd.args([
                    "-e",
                    "my ($pf,$tl)=@ARGV; $|=1; sub lg { my $s=shift; open my $f,'>>',$tl; print $f \"$s\\n\"; close $f; } $SIG{TERM}=sub{ lg('TERM'); }; $SIG{INT}=sub{ lg('INT'); exit 0; }; open my $fh,'>',$pf; print $fh $$; close $fh; print STDERR \"Recording started\\n\"; select(undef,undef,undef,30);",
                    pf_clone.to_str().unwrap(),
                    tl_clone.to_str().unwrap(),
                ]);
                run_pgid_recording_command(
                    cmd,
                    &PgidRecordingConfig {
                        duration: Duration::from_secs(10),
                        start_timeout: Duration::from_secs(2),
                        sigint_grace: Duration::from_secs(2),
                        cancel_sigint_grace: Duration::from_secs(2),
                        term_grace: Duration::from_millis(200),
                        cleanup_target: Some(&rec_clone),
                        sim_udid_for_hint: Some("550E8400-E29B-41D4-A716-446655440000"),
                    },
                    &cancel_worker,
                )
            });

            let gate = (Mutex::new(false), Condvar::new());
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut child_pid: Option<i32> = None;
            while Instant::now() < deadline {
                if let Ok(raw) = fs::read_to_string(&pid_file)
                    && let Ok(p) = raw.trim().parse::<i32>() {
                        child_pid = Some(p);
                        break;
                    }
                let g = gate.0.lock().unwrap();
                let _ = gate.1.wait_timeout(g, Duration::from_millis(5));
            }
            let child_pid = child_pid.expect("cancel stub wrote its pid");
            {
                let _drop_guard = CancelOnDrop::new(cancel);
            }
            let res = worker.join().expect("worker joined");
            assert!(res.is_err(), "cancelled recording must return Err");
            assert!(wait_pid_gone(child_pid, Duration::from_secs(2)));
            let traps: Vec<String> = fs::read_to_string(&trap_log)
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect();
            assert_eq!(
                traps,
                vec!["INT".to_string()],
                "cancellation MUST send ONLY SIGINT (never SIGTERM first or alongside)"
            );
            assert!(
                !record_tmp.exists() && !sidecar_tmp.exists(),
                "both temp MP4 and .sb-* sidecar must be cleaned up on cancel"
            );
        });

        // 2. Early-startup cancel BEFORE "Recording started".
        s.spawn(|| {
            let early_cancel = MotionRecordCancel::new();
            let early_cancel_worker = early_cancel.clone();
            let early_pid_file = root.join("early.pid");
            let early_clean_file = root.join("early.clean");
            let epf_clone = early_pid_file.clone();
            let ecf_clone = early_clean_file.clone();
            let early_worker = std::thread::spawn(move || {
                let mut cmd = Command::new("perl");
                cmd.args([
                    "-e",
                    "my ($pf,$cf)=@ARGV; $|=1; open my $fh,'>',$pf; print $fh $$; close $fh; select(undef,undef,undef,0.03); $SIG{INT}=sub{ open my $f,'>',$cf; print $f 'clean_after_started'; close $f; exit 0; }; print STDERR \"Recording started\\n\"; select(undef,undef,undef,30);",
                    epf_clone.to_str().unwrap(),
                    ecf_clone.to_str().unwrap(),
                ]);
                run_pgid_recording_command(
                    cmd,
                    &PgidRecordingConfig {
                        duration: Duration::from_secs(10),
                        start_timeout: Duration::from_secs(3),
                        sigint_grace: Duration::from_secs(2),
                        cancel_sigint_grace: Duration::from_secs(2),
                        term_grace: Duration::from_millis(60),
                        cleanup_target: None,
                        sim_udid_for_hint: Some("550E8400-E29B-41D4-A716-446655440000"),
                    },
                    &early_cancel_worker,
                )
            });
            let gate = (Mutex::new(false), Condvar::new());
            let early_deadline = Instant::now() + Duration::from_secs(3);
            let mut early_pid: Option<i32> = None;
            while Instant::now() < early_deadline {
                if let Ok(raw) = fs::read_to_string(&early_pid_file)
                    && let Ok(p) = raw.trim().parse::<i32>() {
                        early_pid = Some(p);
                        break;
                    }
                let g = gate.0.lock().unwrap();
                let _ = gate.1.wait_timeout(g, Duration::from_millis(5));
            }
            let early_pid = early_pid.expect("early stub wrote its pid");
            early_cancel.cancel();
            let early_res = early_worker.join().expect("early worker joined");
            assert!(early_res.is_err());
            assert!(wait_pid_gone(early_pid, Duration::from_secs(2)));
            assert_eq!(
                fs::read_to_string(&early_clean_file).unwrap_or_default(),
                "clean_after_started",
                "early cancel MUST wait for 'Recording started' before sending SIGINT"
            );
        });

        // 2b. Early-startup cancel where start_timeout expires without "Recording started".
        s.spawn(|| {
            let never_start_cancel = MotionRecordCancel::new();
            let never_start_worker_cancel = never_start_cancel.clone();
            let ns_pid_file = root.join("ns.pid");
            let nspf = ns_pid_file.clone();
            let ns_worker = std::thread::spawn(move || {
                let mut cmd = Command::new("perl");
                cmd.args([
                    "-e",
                    "my $pf=shift; $|=1; open my $fh,'>',$pf; print $fh $$; close $fh; select(undef,undef,undef,30);",
                    nspf.to_str().unwrap(),
                ]);
                run_pgid_recording_command(
                    cmd,
                    &PgidRecordingConfig {
                        duration: Duration::from_secs(10),
                        start_timeout: Duration::from_millis(40),
                        sigint_grace: Duration::from_millis(40),
                        cancel_sigint_grace: Duration::from_millis(40),
                        term_grace: Duration::from_millis(40),
                        cleanup_target: None,
                        sim_udid_for_hint: Some("550E8400-E29B-41D4-A716-446655440000"),
                    },
                    &never_start_worker_cancel,
                )
            });
            let gate = (Mutex::new(false), Condvar::new());
            let ns_deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < ns_deadline && !ns_pid_file.exists() {
                let g = gate.0.lock().unwrap();
                let _ = gate.1.wait_timeout(g, Duration::from_millis(5));
            }
            never_start_cancel.cancel();
            let ns_err = ns_worker
                .join()
                .expect("ns worker joined")
                .expect_err("timed-out early cancel must error");
            let ns_msg = format!("{ns_err:#}");
            assert!(
                ns_msg.contains("xcrun simctl shutdown 550E8400-E29B-41D4-A716-446655440000 && xcloom sim boot 550E8400-E29B-41D4-A716-446655440000"),
                "error must include portable simulator lock recovery command, got: {ns_msg}"
            );
        });

        // 3. Stubborn child ignoring SIGINT & SIGTERM escalates cleanly to SIGKILL (incl. grandchild).
        s.spawn(|| {
            let cancel_none = MotionRecordCancel::new();
            let grandchild_pid_file = root.join("grandchild.pid");
            let mut stubborn = Command::new("perl");
            stubborn.args([
                "-e",
                "my $pf=shift; $|=1; $SIG{INT}='IGNORE'; $SIG{TERM}='IGNORE'; my $c=fork(); if($c==0){ $SIG{INT}='IGNORE'; $SIG{TERM}='IGNORE'; select(undef,undef,undef,30); exit 0; } open my $fh,'>',$pf; print $fh $c; close $fh; print STDERR \"Recording started\\n\"; select(undef,undef,undef,30);",
                grandchild_pid_file.to_str().unwrap(),
            ]);
            let esc = run_pgid_recording_command(
                stubborn,
                &PgidRecordingConfig {
                    duration: Duration::from_millis(15),
                    start_timeout: Duration::from_secs(2),
                    sigint_grace: Duration::from_millis(40),
                    cancel_sigint_grace: Duration::from_millis(40),
                    term_grace: Duration::from_millis(40),
                    cleanup_target: None,
                    sim_udid_for_hint: None,
                },
                &cancel_none,
            )
            .expect("escalation reaps stubborn child");
            assert!(esc.escalated_after_sigint);
            assert!(wait_pid_gone(esc.pid as i32, Duration::from_secs(2)));
            if let Ok(raw) = fs::read_to_string(&grandchild_pid_file)
                && let Ok(gpid) = raw.trim().parse::<i32>() {
                    assert!(
                        wait_pid_gone(gpid, Duration::from_secs(2)),
                        "grandchild pid {gpid} must be reaped via pgid"
                    );
                }
        });

        // 4. Shared xcloom-core ParentDeathWatchdog (SIGKILL defense): waits for started marker,
        //    sends SIGINT first to target_pgid and cleans sidecars.
        s.spawn(|| {
            let wd_sig_file = root.join("wd.sig");
            let wd_rec = root.join(".simctl-record-wd.mp4");
            let wd_sidecar = root.join(".simctl-record-wd.mp4.sb-abc");
            let wd_marker = root.join(".xcloom-record-started-wd.flag");
            fs::write(&wd_rec, b"wd-mp4").unwrap();
            fs::write(&wd_sidecar, b"wd-sb").unwrap();
            let mut target_cmd = Command::new("perl");
            target_cmd
                .args([
                    "-e",
                    "my ($sf,$mk)=@ARGV; $|=1; select(undef,undef,undef,0.03); $SIG{INT}=sub{ open my $f,'>',$sf; print $f 'wd_sigint'; close $f; exit 0; }; $SIG{TERM}=sub{ open my $f,'>',$sf; print $f 'wd_sigterm'; close $f; exit 1; }; open my $mf,'>',$mk; print $mf 'started'; close $mf; select(undef,undef,undef,30);",
                    wd_sig_file.to_str().unwrap(),
                    wd_marker.to_str().unwrap(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            {
                use std::os::unix::process::CommandExt;
                unsafe {
                    target_cmd.pre_exec(|| {
                        if libc::setpgid(0, 0) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }
            let mut target_child = target_cmd.spawn().expect("spawn watchdog target");
            let target_pid = target_child.id();
            let wd_warn_path = root.join("wd-should-not-exist-warn.json");
            let wd_spec = build_motion_recording_watchdog_spec(&MotionWatchdogConfig {
                target_pgid: target_pid,
                start_wait: Duration::from_secs(2),
                sigint_grace: Duration::from_secs(2),
                term_grace: Duration::from_millis(60),
                started_marker_path: Some(wd_marker.clone()),
                cleanup_target: Some(&wd_rec),
                warning_state_path: Some(wd_warn_path.clone()),
                sim_udid_for_hint: Some(udid_str),
            });
            let mut wd = ParentDeathWatchdog::spawn(&wd_spec).expect("spawn watchdog");
            wd.close_keepalive();
            let target_status = target_child.wait().expect("reap target_child");
            assert!(
                target_status.success(),
                "watchdog MUST wait for started marker before sending SIGINT (got {target_status:?})"
            );
            drop(wd);
            assert_eq!(
                fs::read_to_string(&wd_sig_file).unwrap_or_default(),
                "wd_sigint",
                "parent-death watchdog MUST wait for marker and send SIGINT first"
            );
            assert!(
                !wd_rec.exists() && !wd_sidecar.exists() && !wd_marker.exists(),
                "parent-death watchdog must clean temp MP4, .sb-* sidecars, and started marker"
            );
            assert!(
                !wd_warn_path.exists(),
                "no lock warning file should be written when marker appeared cleanly"
            );
        });

        // 4b. Started marker never arrives and target stays alive past start_wait.
        s.spawn(|| {
            let wd2_rec = root.join(".simctl-record-wd2.mp4");
            let wd2_sidecar = root.join(".simctl-record-wd2.mp4.sb-xyz");
            let wd2_marker = root.join(".xcloom-record-started-wd2.flag");
            let wd2_warn_path = root.join(RECORD_LOCK_WARNING_FILENAME);
            fs::write(&wd2_rec, b"wd2-mp4").unwrap();
            fs::write(&wd2_sidecar, b"wd2-sb").unwrap();
            let mut target2_cmd = Command::new("perl");
            target2_cmd
                .args(["-e", "select(undef,undef,undef,30);"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            {
                use std::os::unix::process::CommandExt;
                unsafe {
                    target2_cmd.pre_exec(|| {
                        if libc::setpgid(0, 0) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }
            let mut target2_child = target2_cmd
                .spawn()
                .expect("spawn never-started watchdog target");
            let target2_pid = target2_child.id();
            let wd2_spec = build_motion_recording_watchdog_spec(&MotionWatchdogConfig {
                target_pgid: target2_pid,
                start_wait: Duration::from_millis(40),
                sigint_grace: Duration::from_millis(60),
                term_grace: Duration::from_millis(40),
                started_marker_path: Some(wd2_marker.clone()),
                cleanup_target: Some(&wd2_rec),
                warning_state_path: Some(wd2_warn_path.clone()),
                sim_udid_for_hint: Some(udid_str),
            });
            let mut wd2 = ParentDeathWatchdog::spawn(&wd2_spec).expect("spawn wd2");
            wd2.close_keepalive();
            let _ = target2_child.wait();
            drop(wd2);
            assert!(
                !wd2_rec.exists() && !wd2_sidecar.exists(),
                "watchdog must clean .simctl-record-*.mp4 and .sb-* when marker never arrived"
            );
            let warn_raw = fs::read_to_string(&wd2_warn_path)
                .expect("watchdog must persist .xcloom-record-lock-warning.json when target stayed alive past start_wait");
            let parsed_warn: RecordLockWarning =
                serde_json::from_str(&warn_raw).expect("valid RecordLockWarning JSON");
            assert_eq!(parsed_warn.udid, udid_str);
            assert!(
                parsed_warn.recovery_cmd.contains(
                    "xcrun simctl shutdown 550E8400-E29B-41D4-A716-446655440001 && xcloom sim boot 550E8400-E29B-41D4-A716-446655440001"
                ),
                "watchdog lock warning must use portable recovery command, got: {}",
                parsed_warn.recovery_cmd
            );
        });

        // 4c. No false lock warning when child exits cleanly on its own BEFORE start_wait expires.
        s.spawn(|| {
            let wd3_rec = root.join(".simctl-record-wd3.mp4");
            let wd3_sidecar = root.join(".simctl-record-wd3.mp4.sb-clean");
            let wd3_marker = root.join(".xcloom-record-started-wd3.flag");
            let wd3_warn_path = root.join("wd3-no-false-warn.json");
            fs::write(&wd3_rec, b"wd3-mp4").unwrap();
            fs::write(&wd3_sidecar, b"wd3-sb").unwrap();
            let mut target3_cmd = Command::new("perl");
            target3_cmd
                .args(["-e", "select(undef,undef,undef,0.02); exit 0;"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            {
                use std::os::unix::process::CommandExt;
                unsafe {
                    target3_cmd.pre_exec(|| {
                        if libc::setpgid(0, 0) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }
            let mut target3_child = target3_cmd
                .spawn()
                .expect("spawn clean-exit pre-marker target");
            let target3_pid = target3_child.id();
            let wd3_spec = build_motion_recording_watchdog_spec(&MotionWatchdogConfig {
                target_pgid: target3_pid,
                start_wait: Duration::from_secs(2),
                sigint_grace: Duration::from_millis(60),
                term_grace: Duration::from_millis(40),
                started_marker_path: Some(wd3_marker.clone()),
                cleanup_target: Some(&wd3_rec),
                warning_state_path: Some(wd3_warn_path.clone()),
                sim_udid_for_hint: Some(udid_str),
            });
            let mut wd3 = ParentDeathWatchdog::spawn(&wd3_spec).expect("spawn wd3");
            wd3.close_keepalive();
            let st3 = target3_child.wait().expect("reap clean-exit target");
            assert!(st3.success());
            drop(wd3);
            assert!(
                !wd3_rec.exists() && !wd3_sidecar.exists(),
                "watchdog must still clean sidecars after clean early exit"
            );
            assert!(
                !wd3_warn_path.exists(),
                "watchdog MUST NOT write a false lock-warning JSON when child exited cleanly before start_wait"
            );
        });
    });
}

/// Mutation-verified test proving mid-grace retry sends a SECOND `SIGINT` (NEVER `SIGTERM`) in
/// BOTH Rust `ChildProcessGroupGuard::graceful_stop_and_reap` AND `ParentDeathWatchdog` script!
#[cfg(unix)]
#[test]
fn mid_grace_retry_sends_second_sigint_never_sigterm_in_rust_and_watchdog() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    xcloom_core::process_guard::register_test_watchdog_entrypoint(
        "motion_video::tests::xcloom_canvas_watchdog_test_entrypoint",
    );

    std::thread::scope(|s| {
        // Part A: Rust `graceful_stop_and_reap` via `run_pgid_recording_command`.
        s.spawn(|| {
            let rust_traps = root.join("rust_mid_grace.traps");
            let mut cmd = Command::new("perl");
            cmd.args([
                "-e",
                "my $tl=shift; $|=1; my $ints=0; sub lg{ my $s=shift; open my $f,'>>',$tl; print $f \"$s\\n\"; close $f; } $SIG{INT}=sub{ lg('INT'); $ints++; exit 0 if $ints >= 2; }; $SIG{TERM}=sub{ lg('TERM'); exit 1; }; print STDERR \"Recording started\\n\"; while(1){ select(undef,undef,undef,1); }",
                rust_traps.to_str().unwrap(),
            ]);
            let cancel = MotionRecordCancel::new();
            let outcome = run_pgid_recording_command(
                cmd,
                &PgidRecordingConfig {
                    duration: Duration::from_millis(10),
                    start_timeout: Duration::from_secs(5),
                    sigint_grace: Duration::from_millis(140),
                    cancel_sigint_grace: Duration::from_millis(50),
                    term_grace: Duration::from_millis(60),
                    cleanup_target: None,
                    sim_udid_for_hint: None,
                },
                &cancel,
            )
            .expect("2nd SIGINT retry must cleanly stop child");
            assert!(
                !outcome.escalated_after_sigint,
                "child must exit cleanly on 2nd SIGINT without SIGTERM escalation"
            );
            let traps_a: Vec<String> = fs::read_to_string(&rust_traps)
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect();
            assert_eq!(
                traps_a,
                vec!["INT".to_string(), "INT".to_string()],
                "graceful_stop_and_reap mid-grace retry MUST send SIGINT (never SIGTERM)"
            );
        });

        // Part B: Watchdog script mid-grace retry.
        s.spawn(|| {
            let wd_traps = root.join("wd_mid_grace.traps");
            let wd_ready = root.join("wd_mid_grace.ready");
            let wd_marker = root.join("wd_mid_grace.flag");
            fs::write(&wd_marker, b"started").unwrap();
            let mut target_cmd = Command::new("perl");
            target_cmd
                .args([
                    "-e",
                    "my ($tl,$rf)=@ARGV; $|=1; my $ints=0; sub lg{ my $s=shift; open my $f,'>>',$tl; print $f \"$s\\n\"; close $f; } $SIG{INT}=sub{ lg('INT'); $ints++; exit 0 if $ints >= 2; }; $SIG{TERM}=sub{ lg('TERM'); exit 1; }; open my $r,'>',$rf; print $r '1'; close $r; while(1){ select(undef,undef,undef,1); }",
                    wd_traps.to_str().unwrap(),
                    wd_ready.to_str().unwrap(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            {
                use std::os::unix::process::CommandExt;
                unsafe {
                    target_cmd.pre_exec(|| {
                        if libc::setpgid(0, 0) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }
            let mut target_child = target_cmd.spawn().expect("spawn wd mid-grace stub");
            let gate = (Mutex::new(false), Condvar::new());
            let ready_deadline = Instant::now() + Duration::from_secs(3);
            while !wd_ready.exists() && Instant::now() < ready_deadline {
                let g = gate.0.lock().unwrap();
                let _ = gate.1.wait_timeout(g, Duration::from_millis(5));
            }
            assert!(
                wd_ready.exists(),
                "wd mid-grace stub must install handlers before EOF"
            );
            let target_pid = target_child.id();
            let wd_spec = build_motion_recording_watchdog_spec(&MotionWatchdogConfig {
                target_pgid: target_pid,
                start_wait: Duration::from_secs(2),
                sigint_grace: Duration::from_millis(140),
                term_grace: Duration::from_millis(50),
                started_marker_path: Some(wd_marker),
                cleanup_target: None,
                warning_state_path: None,
                sim_udid_for_hint: None,
            });
            let mut wd =
                ParentDeathWatchdog::spawn(&wd_spec).expect("spawn wd for mid-grace test");
            wd.close_keepalive();
            let st = target_child.wait().expect("reap wd mid-grace stub");
            drop(wd);
            assert!(
                st.success(),
                "watchdog must stop child cleanly on 2nd SIGINT"
            );
            let traps_b: Vec<String> = fs::read_to_string(&wd_traps)
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect();
            assert_eq!(
                traps_b,
                vec!["INT".to_string(), "INT".to_string()],
                "watchdog mid-grace retry MUST send SIGINT (never SIGTERM)"
            );
        });
    });
}

/// Mutation-verified production-orchestration tests covering:
/// - (3a) Production path actually installs `ParentDeathWatchdog` for the live recorder PID
/// - (3c) Post-recording `Booted` re-check fails & preserves existing `motion.mp4` byte-for-byte
/// - (3d) `validate_recorded_clip_completeness` in production path rejects truncated `mvhd`
///   preserving existing `motion.mp4`, while accepting healthy move-then-static (`mvhd` OK)
#[cfg(unix)]
#[test]
fn orchestrated_production_path_enforces_watchdog_post_booted_and_mvhd_completeness() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let orig_mp4 = build_minimal_valid_mp4(1000, 3000, 393, 852);
    let udid = "550E8400-E29B-41D4-A716-446655440002";

    let fixture_good_mts = root.join("good_mts.mp4");
    let mts_bytes =
        build_valid_mp4_with_track(1000, 8100, Some((1000, 2965)), Some(60), 1170, 2532, 64);
    fs::write(&fixture_good_mts, &mts_bytes).unwrap();

    let fixture_trunc = root.join("trunc.mp4");
    let trunc_bytes =
        build_valid_mp4_with_track(1000, 2000, Some((1000, 2000)), Some(40), 1170, 2532, 64);
    fs::write(&fixture_trunc, &trunc_bytes).unwrap();

    let init_ws = |sub: &str| {
        let dir = root.join(sub);
        fs::create_dir_all(&dir).unwrap();
        let mut ws = CanvasWorkspace::init_or_load(&dir, Some("ProdPath")).unwrap();
        ws.attach_motion_video_bytes("root", &orig_mp4, "baseline")
            .unwrap();
        let node_mp4_path = ws.node_motion_video_path("root").unwrap();
        (ws, node_mp4_path)
    };

    // Helper stub that copies a fixture MP4 to the recorder tmp path on SIGINT, and optionally
    // verifies BOTH that a live `xcloom-parent-watchdog <$$>` process exists in `ps` AND that
    // the production path wrote `.xcloom-record-started-<$$>.flag` upon "Recording started"!
    let make_copy_stub = |src: PathBuf, wd_marker: Option<PathBuf>| {
        move |_u: &str, out_tmp: &Path| {
            let mut cmd = Command::new("perl");
            let marker_str = wd_marker
                .as_ref()
                .map(|p| p.to_str().unwrap().to_string())
                .unwrap_or_default();
            let node_dir_str = out_tmp
                .parent()
                .and_then(Path::to_str)
                .unwrap_or("")
                .to_string();
            cmd.args([
                "-e",
                concat!(
                    "my ($src,$dst,$mk,$ndir)=@ARGV; $|=1; ",
                    "my $pid=$$; ",
                    "my $found_wd=0; ",
                    "my $found_flag=0; ",
                    "my $wrote_mk=0; ",
                    "my $flag_path=\"$ndir/.xcloom-record-started-$pid.flag\"; ",
                    "my $write_mk=sub{ ",
                    "  return if !length($mk) || $wrote_mk; ",
                    "  if (!$found_flag && -f $flag_path && !-l $flag_path) { $found_flag=1; } ",
                    "  open my $mf,'>',$mk; ",
                    "  print $mf ($found_wd ? 'watchdog_seen' : 'watchdog_missing'), ',', ",
                    "            ($found_flag ? 'started_marker_seen' : 'started_marker_missing'), ',', $pid; ",
                    "  close $mf; ",
                    "  $wrote_mk=1; ",
                    "}; ",
                    "$SIG{INT}=sub{ ",
                    "  $write_mk->(); ",
                    "  open my $in,'<',$src or die $!; binmode $in; local $/; my $d=<$in>; close $in; ",
                    "  open my $out,'>',$dst or die $!; binmode $out; print $out $d; close $out; ",
                    "  exit 0; ",
                    "}; ",
                    "if (length($mk)) { ",
                    "  for (1..1000) { ",
                    "    my $ps=`ps -ax -o args=`; ",
                    "    if ($ps =~ /xcloom-parent-watchdog\\s+$pid\\b/) { $found_wd=1; last; } ",
                    "    select(undef,undef,undef,0.005); ",
                    "  } ",
                    "} ",
                    "print STDERR \"Recording started\\n\"; ",
                    "if (length($mk)) { ",
                    "  for (1..1000) { ",
                    "    if (-f $flag_path && !-l $flag_path) { $found_flag=1; last; } ",
                    "    select(undef,undef,undef,0.005); ",
                    "  } ",
                    "  $write_mk->(); ",
                    "} ",
                    "select(undef,undef,undef,30);"
                ),
                src.to_str().unwrap(),
                out_tmp.to_str().unwrap(),
                &marker_str,
                &node_dir_str,
            ]);
            cmd
        }
    };

    std::thread::scope(|s| {
        // (3c) Post-recording Booted re-check fails when simulator shuts down mid-recording,
        //      leaving existing motion.mp4 untouched byte-for-byte!
        s.spawn(|| {
            let (mut ws, node_mp4_path) = init_ws("ws_3c");
            let mut boot_calls = 0usize;
            let mut check_booted = |_u: &str| -> Result<()> {
                boot_calls += 1;
                if boot_calls == 1 {
                    Ok(())
                } else {
                    bail!("unavailable: simulator is in state 'Shutdown'")
                }
            };
            let mut build_cmd = make_copy_stub(fixture_good_mts.clone(), None);
            let mut rt = RecordClipRuntime {
                check_booted: &mut check_booted,
                build_recorder_cmd: &mut build_cmd,
                duration: Duration::from_millis(15),
                start_timeout: Duration::from_secs(2),
                sigint_grace: Duration::from_secs(2),
                cancel_sigint_grace: Duration::from_secs(2),
                term_grace: Duration::from_millis(120),
            };
            let cancel = MotionRecordCancel::new();
            let err = record_sim_motion_clip_orchestrated(
                &mut ws, "root", udid, 4, None, &cancel, &mut rt,
            )
            .expect_err("mid-recording shutdown must fail");
            assert!(
                format!("{err:#}").contains("did not remain Booted"),
                "unexpected error: {err:#}"
            );
            assert_eq!(
                boot_calls, 2,
                "must call check_booted both before and after recording"
            );
            assert_eq!(
                fs::read(&node_mp4_path).unwrap(),
                orig_mp4,
                "existing motion.mp4 must remain byte-for-byte intact on mid-recording shutdown"
            );
        });

        // (3d-reject) Production path invokes validate_recorded_clip_completeness and rejects
        //             truncated mvhd (2.0s for 8s requested), preserving existing motion.mp4!
        s.spawn(|| {
            let (mut ws, node_mp4_path) = init_ws("ws_3d");
            let mut check_booted = |_u: &str| -> Result<()> { Ok(()) };
            let mut build_cmd = make_copy_stub(fixture_trunc.clone(), None);
            let mut rt = RecordClipRuntime {
                check_booted: &mut check_booted,
                build_recorder_cmd: &mut build_cmd,
                duration: Duration::from_millis(15),
                start_timeout: Duration::from_secs(2),
                sigint_grace: Duration::from_secs(2),
                cancel_sigint_grace: Duration::from_secs(2),
                term_grace: Duration::from_millis(120),
            };
            let cancel = MotionRecordCancel::new();
            let err = record_sim_motion_clip_orchestrated(
                &mut ws, "root", udid, 8, None, &cancel, &mut rt,
            )
            .expect_err("truncated mvhd clip must be rejected in production path");
            assert!(
                format!("{err:#}").contains("ended early"),
                "unexpected error: {err:#}"
            );
            assert_eq!(
                fs::read(&node_mp4_path).unwrap(),
                orig_mp4,
                "existing motion.mp4 must remain byte-for-byte intact when truncated clip rejected"
            );
        });

        // (3a + 3d-accept) Production path installs live ParentDeathWatchdog for the recorder PID,
        //                  cleans stale dead-PID sidecars, clears prior lock-warning on success,
        //                  AND accepts healthy move-then-static clip (mvhd=8.1s, mdhd=2.965s)!
        s.spawn(|| {
            let (mut ws, node_mp4_path) = init_ws("ws_3a");
            let node_dir = node_mp4_path.parent().unwrap();
            let stale_sb = node_dir.join(".simctl-record-999999-stale.mp4.sb-old");
            fs::write(&stale_sb, b"stale sidecar").unwrap();
            let warn_file = node_dir.join(RECORD_LOCK_WARNING_FILENAME);
            fs::write(
                &warn_file,
                serde_json::to_vec(&RecordLockWarning {
                    udid: udid.to_string(),
                    recorded_at: "2026-11-19T00:00:00Z".to_string(),
                    warning: format_lock_recovery_hint(Some(udid)),
                    recovery_cmd: format_portable_recovery_cmd(Some(udid)),
                })
                .unwrap(),
            )
            .unwrap();
            assert!(read_node_record_lock_warning(&ws, "root").is_some());

            let wd_marker = root.join("wd_seen.txt");
            let mut check_booted = |_u: &str| -> Result<()> { Ok(()) };
            let mut build_cmd =
                make_copy_stub(fixture_good_mts.clone(), Some(wd_marker.clone()));
            let mut rt = RecordClipRuntime {
                check_booted: &mut check_booted,
                build_recorder_cmd: &mut build_cmd,
                duration: Duration::from_millis(80),
                start_timeout: Duration::from_secs(10),
                sigint_grace: Duration::from_secs(10),
                cancel_sigint_grace: Duration::from_secs(10),
                term_grace: Duration::from_millis(250),
            };
            let cancel = MotionRecordCancel::new();
            let meta = record_sim_motion_clip_orchestrated(
                &mut ws, "root", udid, 8, None, &cancel, &mut rt,
            )
            .expect("healthy move-then-static clip must succeed in production path");
            let obs = fs::read_to_string(&wd_marker).unwrap_or_default();
            let obs_parts: Vec<&str> = obs.trim().split(',').collect();
            assert_eq!(
                obs_parts.first().copied(),
                Some("watchdog_seen"),
                "production recorder path MUST spawn live xcloom-core ParentDeathWatchdog for child pid (obs={obs:?})"
            );
            assert_eq!(
                obs_parts.get(1).copied(),
                Some("started_marker_seen"),
                "production recorder path MUST write .xcloom-record-started-<pid>.flag upon Recording started (obs={obs:?})"
            );
            let child_pid_str = obs_parts.get(2).copied().unwrap_or("");
            assert!(
                !child_pid_str.is_empty()
                    && !node_dir
                        .join(format!(".xcloom-record-started-{child_pid_str}.flag"))
                        .exists(),
                "production recorder path MUST clean .xcloom-record-started-<pid>.flag after exit"
            );
            assert!(
                !stale_sb.exists(),
                "stale dead-PID .sb-* sidecar must be cleaned at recording start"
            );
            assert!(
                !warn_file.exists(),
                "prior lock warning file must be cleared once recording succeeds"
            );
            assert_eq!(meta.duration_ms, Some(2965));
            assert_eq!(meta.frame_count, Some(60));
            assert!(!meta.is_static_frame);
            assert_eq!(fs::read(&node_mp4_path).unwrap(), mts_bytes);
        });

        // (Report 58 #3) Prior lock warning for a DIFFERENT simulator UDID prints recovery cmd
        // ONCE, explicitly identifies the other device, and MUST NOT be deleted when recording
        // succeeds on `udid`!
        s.spawn(|| {
            let (mut ws, node_mp4_path) = init_ws("ws_58");
            let other_udid = "660E8400-E29B-41D4-A716-446655449999";
            let other_rec = format_portable_recovery_cmd(Some(other_udid));
            let other_warn = RecordLockWarning {
                udid: other_udid.to_string(),
                recorded_at: "2026-11-19T00:00:00Z".to_string(),
                warning: format_lock_recovery_hint(Some(other_udid)),
                recovery_cmd: other_rec.clone(),
            };
            let (other_msg, other_may_clear) =
                format_prior_lock_warning_notice("root", udid, &other_warn);
            assert!(!other_may_clear, "must not clear another device's warning");
            assert!(
                other_msg.contains("another device") && other_msg.contains(other_udid),
                "different-UDID warning must identify the other device: {other_msg}"
            );
            assert_eq!(
                other_msg.matches(&other_rec).count(),
                1,
                "recovery command must appear exactly once, got: {other_msg}"
            );

            let same_rec = format_portable_recovery_cmd(Some(udid));
            let same_warn = RecordLockWarning {
                udid: udid.to_string(),
                recorded_at: "2026-11-19T00:00:00Z".to_string(),
                warning: format_lock_recovery_hint(Some(udid)),
                recovery_cmd: same_rec.clone(),
            };
            let (same_msg, same_may_clear) =
                format_prior_lock_warning_notice("root", udid, &same_warn);
            assert!(
                same_may_clear,
                "same-UDID warning may be cleared on success"
            );
            assert_eq!(
                same_msg.matches(&same_rec).count(),
                1,
                "same-UDID recovery command must appear exactly once, got: {same_msg}"
            );

            let node_dir = node_mp4_path.parent().unwrap();
            let warn_file = node_dir.join(RECORD_LOCK_WARNING_FILENAME);
            fs::write(&warn_file, serde_json::to_vec(&other_warn).unwrap()).unwrap();

            let mut check_booted = |_u: &str| -> Result<()> { Ok(()) };
            let mut build_cmd = make_copy_stub(fixture_good_mts.clone(), None);
            let mut rt = RecordClipRuntime {
                check_booted: &mut check_booted,
                build_recorder_cmd: &mut build_cmd,
                duration: Duration::from_millis(15),
                start_timeout: Duration::from_secs(2),
                sigint_grace: Duration::from_secs(2),
                cancel_sigint_grace: Duration::from_secs(2),
                term_grace: Duration::from_millis(120),
            };
            let cancel = MotionRecordCancel::new();
            let _meta = record_sim_motion_clip_orchestrated(
                &mut ws, "root", udid, 8, None, &cancel, &mut rt,
            )
            .expect("recording on target udid succeeds");
            let preserved = read_node_record_lock_warning(&ws, "root")
                .expect("recording on udid MUST NOT delete another device's lock warning");
            assert_eq!(preserved.udid, other_udid);
        });
    });
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn oracle_state_file_path() -> PathBuf {
    std::env::temp_dir().join("xcloom-canvas-motion-oracle-sims.txt")
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn query_sim_state(udid: &str) -> Option<String> {
    let out = Command::new("xcrun")
        .args(["simctl", "list", "devices", "-j"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    for list in parsed["devices"].as_object()?.values() {
        if let Some(arr) = list.as_array() {
            for dev in arr {
                if dev["udid"]
                    .as_str()
                    .is_some_and(|u| u.eq_ignore_ascii_case(udid))
                {
                    return dev["state"].as_str().map(str::to_string);
                }
            }
        }
    }
    None
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn cleanup_stale_oracle_sims_from_state_file() {
    let path = oracle_state_file_path();
    let Ok(raw) = fs::read_to_string(&path) else {
        return;
    };
    let mut remaining = Vec::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut parts = line.split_whitespace();
        let Some(udid) = parts.next() else {
            continue;
        };
        if validate_explicit_simulator_udid(udid).is_err() {
            continue;
        }
        // If an owner PID was recorded and is still alive, never delete its in-flight sim.
        if let Some(pid_str) = parts.next()
            && let Ok(owner_pid) = pid_str.parse::<i32>()
            && owner_pid > 0
            && !pid_is_gone(owner_pid)
        {
            remaining.push(line.to_string());
            continue;
        }
        match query_sim_state(udid).as_deref() {
            Some("Shutdown") => {
                let del = Command::new("xcrun")
                    .args(["simctl", "delete", udid])
                    .stdin(Stdio::null())
                    .output();
                if !del.as_ref().is_ok_and(|o| o.status.success()) {
                    remaining.push(line.to_string());
                }
            }
            None => {
                // Already deleted; prune from state file.
            }
            Some(_) => {
                // Currently Booted (e.g., concurrent run); leave alone and keep tracking.
                remaining.push(line.to_string());
            }
        }
    }
    let _ = fs::write(&path, remaining.join("\n"));
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn record_oracle_sim_in_state_file(udid: &str) {
    let path = oracle_state_file_path();
    let mut lines: Vec<String> = fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l
                    .split_whitespace()
                    .next()
                    .is_some_and(|u| u.eq_ignore_ascii_case(udid))
        })
        .map(str::to_string)
        .collect();
    lines.push(format!("{udid} {}", std::process::id()));
    let _ = fs::write(&path, lines.join("\n"));
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn remove_oracle_sim_from_state_file(udid: &str) {
    let path = oracle_state_file_path();
    let Ok(raw) = fs::read_to_string(&path) else {
        return;
    };
    let remaining: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l
                    .split_whitespace()
                    .next()
                    .is_some_and(|u| u.eq_ignore_ascii_case(udid))
        })
        .map(str::to_string)
        .collect();
    let _ = fs::write(&path, remaining.join("\n"));
}

/// T1 real booted iOS Simulator oracle test:
/// - Explicit `XCLOOM_ORACLE_SIM_UDID`: checks Shutdown BEFORE boot AND enables
///   `reject_already_booted = true` on `xcloom_sim::boot::boot_device_with`; NEVER shuts down a
///   simulator it did not boot!
/// - Default ephemeral simulator: cleans any stale Shutdown UDIDs tracked in our own state
///   file (`xcloom-canvas-motion-oracle-sims.txt`, NEVER searching by name), creates a fresh
///   simulator, boots via `xcloom_sim::boot::boot_device_with` (`BootOptions::from_env(true, false)`
///   with `reject_already_booted = true`), records a real 2s H.264 MP4, serves 200+206 over live
///   HTTP, and shuts down + deletes + unregisters it on Drop.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn oracle_record_real_simulator_h264_clip_and_serve_http_range() {
    use crate::server::{build_canvas_router, CanvasServerState};
    use xcloom_sim::boot::{
        boot_device_with, resolve_target_device, BootOptions, SystemCommandRunner,
    };

    struct DedicatedSimGuard {
        udid: String,
        shutdown_on_drop: bool,
        delete_on_drop: bool,
    }
    impl Drop for DedicatedSimGuard {
        fn drop(&mut self) {
            if self.shutdown_on_drop {
                let _ = Command::new("xcrun")
                    .args(["simctl", "shutdown", &self.udid])
                    .stdin(Stdio::null())
                    .output();
            }
            if self.delete_on_drop {
                let del = Command::new("xcrun")
                    .args(["simctl", "delete", &self.udid])
                    .stdin(Stdio::null())
                    .output();
                if del.as_ref().is_ok_and(|o| o.status.success()) {
                    remove_oracle_sim_from_state_file(&self.udid);
                }
            }
        }
    }

    let (udid, delete_on_drop) = if let Ok(explicit) = std::env::var("XCLOOM_ORACLE_SIM_UDID") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let canonical = validate_explicit_simulator_udid(trimmed)
                .expect("XCLOOM_ORACLE_SIM_UDID must be a valid UUID");
            let state = query_sim_state(&canonical).expect("XCLOOM_ORACLE_SIM_UDID not found");
            assert_eq!(
                state, "Shutdown",
                "XCLOOM_ORACLE_SIM_UDID {canonical} is '{state}', not Shutdown; refusing to adopt"
            );
            (canonical, false)
        } else {
            cleanup_stale_oracle_sims_from_state_file();
            create_dedicated_oracle_simulator()
        }
    } else {
        cleanup_stale_oracle_sims_from_state_file();
        create_dedicated_oracle_simulator()
    };

    // Guard starts with shutdown_on_drop = false until boot_device_with confirms THIS test booted it!
    let mut sim_guard = DedicatedSimGuard {
        udid: udid.clone(),
        shutdown_on_drop: false,
        delete_on_drop,
    };

    let dev = resolve_target_device(&udid, false)
        .unwrap_or_else(|e| panic!("resolve_target_device({udid}) failed: {e:#}"));
    let mut boot_opts =
        BootOptions::from_env(true, false).expect("resolve simulator boot options from env");
    boot_opts.reject_already_booted = true;
    let boot_report = boot_device_with(&mut SystemCommandRunner, &dev, &boot_opts)
        .unwrap_or_else(|e| panic!("boot_device_with({udid}) failed: {e:#}"));
    assert!(
        !boot_report.already_booted,
        "simulator {udid} was already booted (race with another agent); aborting without shutting it down"
    );
    // Only now that we confirmed boot_device_with newly booted this simulator do we arm shutdown.
    sim_guard.shutdown_on_drop = true;

    let repo_tmp = TempDir::new().unwrap();
    let mut ws = CanvasWorkspace::init_or_load(repo_tmp.path(), Some("OracleRoot")).unwrap();
    let exported_mp4 = repo_tmp.path().join("exported.mp4");

    let meta = record_sim_motion_clip(&mut ws, "root", &udid, 2, Some(&exported_mp4))
        .expect("record_sim_motion_clip must succeed on booted simulator");
    assert!(
        meta.bytes > 1024,
        "recorded MP4 should be > 1 KiB, got {}",
        meta.bytes
    );
    assert_eq!(meta.codec, "h264");
    assert_eq!(meta.source, "simctl_record");
    assert_eq!(meta.path_rel, "nodes/root/motion.mp4");
    assert!(
        meta.frame_count.is_some_and(|c| c >= 1),
        "expected parsed video frame_count >= 1, got {:?}",
        meta.frame_count
    );
    let recorded_bytes = fs::read(&exported_mp4).expect("read exported MP4");
    let parsed_mp4 = validate_mp4_bytes(&recorded_bytes).expect("parse exported MP4");
    assert!(
        parsed_mp4.mvhd_duration_ms.is_some_and(|ms| ms >= 500),
        "2s simulator clip must report honest mvhd_duration_ms >= 500 regardless of static/move-then-static display, got {:?}",
        parsed_mp4.mvhd_duration_ms
    );
    if meta.is_static_frame {
        assert_eq!(meta.frame_count, Some(1));
    } else {
        assert!(
            meta.frame_count.is_some_and(|c| c >= 2),
            "non-static clip must have frame_count >= 2, got {:?}",
            meta.frame_count
        );
        assert!(
            meta.duration_ms.is_some(),
            "non-static clip must report honest parsed mdhd duration_ms, got {:?}",
            meta.duration_ms
        );
    }
    assert!(exported_mp4.is_file(), "exported --out MP4 must exist");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let state = CanvasServerState::new(ws);
        let token = state.session_token().to_string();
        let router = build_canvas_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        static TEST_HTTP: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        let client = TEST_HTTP
            .get_or_init(xcloom_core::http_client::loopback_client)
            .clone();
        let url = format!("http://{addr}/api/canvas/nodes/root/motion.mp4?token={token}");

        let full = client.get(&url).send().await.unwrap();
        assert_eq!(full.status(), reqwest::StatusCode::OK);
        assert_eq!(
            full.headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("video/mp4")
        );
        assert_eq!(
            full.headers()
                .get(reqwest::header::ACCEPT_RANGES)
                .and_then(|v| v.to_str().ok()),
            Some("bytes")
        );
        let full_bytes = full.bytes().await.unwrap();
        assert_eq!(full_bytes.len() as u64, meta.bytes);

        let partial = client
            .get(&url)
            .header(reqwest::header::RANGE, "bytes=0-15")
            .send()
            .await
            .unwrap();
        assert_eq!(partial.status(), reqwest::StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            partial
                .headers()
                .get(reqwest::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()),
            Some(format!("bytes 0-15/{}", meta.bytes).as_str())
        );
        let partial_bytes = partial.bytes().await.unwrap();
        assert_eq!(partial_bytes.len(), 16);
        assert_eq!(&partial_bytes[..], &full_bytes[..16]);

        srv.abort();
    });
    drop(sim_guard);
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn create_dedicated_oracle_simulator() -> (String, bool) {
    let rt_out = Command::new("xcrun")
        .args(["simctl", "list", "runtimes", "available", "-j"])
        .stdin(Stdio::null())
        .output()
        .expect("simctl list runtimes");
    assert!(rt_out.status.success());
    let rt_json: serde_json::Value = serde_json::from_slice(&rt_out.stdout).unwrap();
    let runtime_id = rt_json["runtimes"]
        .as_array()
        .expect("runtimes array")
        .iter()
        .find(|r| {
            r["isAvailable"].as_bool().unwrap_or(false)
                && r["identifier"]
                    .as_str()
                    .is_some_and(|id| id.contains("iOS"))
        })
        .and_then(|r| r["identifier"].as_str())
        .expect("at least one available iOS Simulator runtime")
        .to_string();

    let dt_out = Command::new("xcrun")
        .args(["simctl", "list", "devicetypes", "-j"])
        .stdin(Stdio::null())
        .output()
        .expect("simctl list devicetypes");
    assert!(dt_out.status.success());
    let dt_json: serde_json::Value = serde_json::from_slice(&dt_out.stdout).unwrap();
    let device_type = dt_json["devicetypes"]
        .as_array()
        .expect("devicetypes array")
        .iter()
        .find(|d| {
            d["identifier"]
                .as_str()
                .is_some_and(|id| id.contains("iPhone-16e") || id.contains("iPhone-16"))
        })
        .or_else(|| {
            dt_json["devicetypes"].as_array().unwrap().iter().find(|d| {
                d["identifier"]
                    .as_str()
                    .is_some_and(|id| id.contains("iPhone"))
            })
        })
        .and_then(|d| d["identifier"].as_str())
        .expect("at least one iPhone Simulator device type")
        .to_string();

    let create_out = Command::new("xcrun")
        .args([
            "simctl",
            "create",
            "XCLoom-Canvas-Motion-Oracle",
            &device_type,
            &runtime_id,
        ])
        .stdin(Stdio::null())
        .output()
        .expect("simctl create dedicated oracle simulator");
    assert!(
        create_out.status.success(),
        "simctl create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let udid = String::from_utf8_lossy(&create_out.stdout)
        .trim()
        .to_string();
    assert!(
        validate_explicit_simulator_udid(&udid).is_ok(),
        "simctl create returned unexpected UDID: {udid}"
    );
    record_oracle_sim_in_state_file(&udid);
    (udid, true)
}

#[cfg(unix)]
#[test]
fn xcloom_canvas_watchdog_test_entrypoint() {
    if std::env::var_os("XCLOOM_PROCESS_WATCHDOG_SPEC_JSON").is_none() {
        return;
    }
    let code = xcloom_core::process_guard::run_process_watchdog_from_env();
    std::process::exit(code);
}
