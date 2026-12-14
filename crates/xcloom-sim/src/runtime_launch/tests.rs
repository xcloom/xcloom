use super::*;
use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::os::unix::process::{CommandExt, ExitStatusExt};
#[cfg(target_os = "macos")]
use std::process::{Command, ExitStatus, Stdio};
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use std::sync::{Arc, Condvar, Mutex};
#[cfg(target_os = "macos")]
use std::thread;
#[cfg(target_os = "macos")]
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::time::Instant;
#[cfg(target_os = "macos")]
use xcloom_core::process_guard::signal_process_group_and_pid;

#[test]
fn build_simctl_launch_env_prefixes_all_fields_and_joins_dylibs() {
    let mut extra = BTreeMap::new();
    extra.insert("CUSTOM_FLAG".to_string(), "enabled".to_string());
    extra.insert(
        "SIMCTL_CHILD_ALREADY_PREFIXED".to_string(),
        "value".to_string(),
    );

    let spec = SimInstrumentedLaunchSpec {
        dylib_paths: vec![
            PathBuf::from("/opt/xcloom/libXCLoomReproShim.dylib"),
            PathBuf::from("/opt/xcloom/libXCLoomFeelProbe.dylib"),
        ],
        feel_report_path: Some(PathBuf::from("/tmp/feel-report.jsonl")),
        feel_hitch_ms: Some(12.5),
        virtual_epoch_ms: Some(1_700_000_000_000),
        virtual_clock_frozen: true,
        replay_url: Some("http://127.0.0.1:45123".to_string()),
        vp_config_path: Some(PathBuf::from("/tmp/vp.json")),
        chaos_proxy_url: Some("http://127.0.0.1:45999".to_string()),
        api_base_url: Some("http://127.0.0.1:45080/v1".to_string()),
        extra_env: extra,
    };

    let env = build_simctl_launch_env(&spec).expect("valid launch spec");
    assert_eq!(
        env.get("SIMCTL_CHILD_DYLD_INSERT_LIBRARIES")
            .map(String::as_str),
        Some("/opt/xcloom/libXCLoomReproShim.dylib:/opt/xcloom/libXCLoomFeelProbe.dylib")
    );
    assert_eq!(
        env.get("SIMCTL_CHILD_XCLOOM_FEEL_REPORT_PATH")
            .map(String::as_str),
        Some("/tmp/feel-report.jsonl")
    );
    assert_eq!(
        env.get("SIMCTL_CHILD_XCLOOM_FEEL_HITCH_MS")
            .map(String::as_str),
        Some("12.50")
    );
    assert_eq!(
        env.get("SIMCTL_CHILD_XCLOOM_HITCH_BUDGET_MS")
            .map(String::as_str),
        Some("12.50")
    );
    assert_eq!(
        env.get("SIMCTL_CHILD_XCLOOM_VIRTUAL_EPOCH_MS")
            .map(String::as_str),
        Some("1700000000000")
    );
    assert_eq!(
        env.get("SIMCTL_CHILD_XCLOOM_VIRTUAL_CLOCK_FROZEN")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        env.get("SIMCTL_CHILD_XCLOOM_REPLAY_URL")
            .map(String::as_str),
        Some("http://127.0.0.1:45123")
    );
    assert_eq!(
        env.get("SIMCTL_CHILD_XCLOOM_VP_CONFIG_PATH")
            .map(String::as_str),
        Some("/tmp/vp.json")
    );
    assert_eq!(
        env.get("SIMCTL_CHILD_XCLOOM_CHAOS_PROXY_URL")
            .map(String::as_str),
        Some("http://127.0.0.1:45999")
    );
    assert_eq!(
        env.get("SIMCTL_CHILD_XCLOOM_API_BASE_URL")
            .map(String::as_str),
        Some("http://127.0.0.1:45080/v1")
    );
    assert_eq!(
        env.get("SIMCTL_CHILD_CUSTOM_FLAG").map(String::as_str),
        Some("enabled")
    );
    assert_eq!(
        env.get("SIMCTL_CHILD_ALREADY_PREFIXED").map(String::as_str),
        Some("value")
    );
    let tok = env
        .get("SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN")
        .expect("fresh CSPRNG XCLOOM_RUNNER_TOKEN must be auto-provisioned");
    assert_eq!(tok.len(), 64);
    assert!(tok.bytes().all(|b| b.is_ascii_hexdigit()));
    let env2 = build_simctl_launch_env(&spec).expect("second valid launch spec");
    assert_ne!(
        env2.get("SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN"),
        Some(tok),
        "each launch must receive a fresh CSPRNG runner token"
    );
    assert!(env.keys().all(|k| k.starts_with("SIMCTL_CHILD_")));
}

#[test]
fn build_simctl_launch_env_preserves_explicit_runner_token_and_rejects_empty() {
    let mut spec = SimInstrumentedLaunchSpec::default();
    spec.extra_env.insert(
        "XCLOOM_RUNNER_TOKEN".to_string(),
        "explicit-tok-abc".to_string(),
    );
    let env = build_simctl_launch_env(&spec).unwrap();
    assert_eq!(
        env.get("SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN")
            .map(String::as_str),
        Some("explicit-tok-abc")
    );

    let mut bad = SimInstrumentedLaunchSpec::default();
    bad.extra_env
        .insert("XCLOOM_RUNNER_TOKEN".to_string(), "   ".to_string());
    assert!(build_simctl_launch_env(&bad).is_err());
}

#[test]
fn build_simctl_launch_env_rejects_colon_newline_relative_and_bypass_injections() {
    let bad_cases = [
        SimInstrumentedLaunchSpec {
            dylib_paths: vec![PathBuf::from("relative/libProbe.dylib")],
            ..Default::default()
        },
        SimInstrumentedLaunchSpec {
            dylib_paths: vec![PathBuf::from("/tmp/a:b/libProbe.dylib")],
            ..Default::default()
        },
        SimInstrumentedLaunchSpec {
            dylib_paths: vec![PathBuf::from("/tmp/libProbe.dylib\n/tmp/evil.dylib")],
            ..Default::default()
        },
        SimInstrumentedLaunchSpec {
            dylib_paths: vec![PathBuf::from("/tmp/../etc/libProbe.dylib")],
            ..Default::default()
        },
        SimInstrumentedLaunchSpec {
            dylib_paths: vec![PathBuf::from("/tmp/not_a_dylib.so")],
            ..Default::default()
        },
        SimInstrumentedLaunchSpec {
            replay_url: Some("http://127.0.0.1:8080\nINJECT=1".to_string()),
            ..Default::default()
        },
        SimInstrumentedLaunchSpec {
            feel_hitch_ms: Some(f64::NAN),
            ..Default::default()
        },
        SimInstrumentedLaunchSpec {
            extra_env: BTreeMap::from([(
                "DYLD_INSERT_LIBRARIES".to_string(),
                "/tmp/bypass.dylib".to_string(),
            )]),
            ..Default::default()
        },
    ];

    for (idx, case) in bad_cases.iter().enumerate() {
        assert!(
            build_simctl_launch_env(case).is_err(),
            "expected invalid launch spec case #{idx} to be rejected"
        );
    }
}

#[test]
fn otool_build_version_parser_accepts_iossimulator_and_rejects_macos() {
    let sim_numeric = r#"
Load command 8
  cmd LC_BUILD_VERSION
  cmdsize 32
 platform 7
minos 17.0
  sdk 27.1
   ntools 1
 tool 3
  version 1230.1
"#;
    let parsed_num = verify_otool_ios_simulator_platform(sim_numeric)
        .expect("platform 7 should be accepted as IOSSIMULATOR");
    assert_eq!(parsed_num.platform, MachOBuildPlatform::IosSimulator);
    assert_eq!(parsed_num.platform.platform_id(), Some(7));
    assert_eq!(parsed_num.minos.as_deref(), Some("17.0"));
    assert_eq!(parsed_num.sdk.as_deref(), Some("27.1"));

    let sim_symbolic = r#"
Load command 9
  cmd LC_BUILD_VERSION
  cmdsize 32
 platform IOSSIMULATOR
minos 17.0
  sdk 18.2
"#;
    let parsed_sym = verify_otool_ios_simulator_platform(sim_symbolic)
        .expect("platform IOSSIMULATOR should be accepted");
    assert_eq!(parsed_sym.platform, MachOBuildPlatform::IosSimulator);

    let macos_numeric = r#"
Load command 8
  cmd LC_BUILD_VERSION
  cmdsize 32
 platform 1
minos 15.0
  sdk 15.2
"#;
    let macos_err = verify_otool_ios_simulator_platform(macos_numeric)
        .expect_err("platform 1 (MACOS) must be rejected");
    assert!(macos_err.to_string().contains("MacOs"));

    let macos_symbolic = r#"
Load command 8
  cmd LC_BUILD_VERSION
  cmdsize 32
 platform MACOS
minos 15.0
  sdk 15.2
"#;
    assert!(verify_otool_ios_simulator_platform(macos_symbolic).is_err());

    let ios_device = r#"
Load command 8
  cmd LC_BUILD_VERSION
  cmdsize 32
 platform 2
minos 17.0
  sdk 27.1
"#;
    assert!(verify_otool_ios_simulator_platform(ios_device).is_err());
}

#[test]
fn simulator_data_container_confinement_accepts_valid_and_rejects_escapes() {
    let udid = "DEAD0000-0000-4000-8000-000000000001";
    let valid = Path::new(
        "/var/simroot/Library/Developer/CoreSimulator/Devices/DEAD0000-0000-4000-8000-000000000001/data/Containers/Data/Application/11111111-2222-3333-4444-555555555555",
    );
    assert!(validate_simulator_data_container_path(udid, valid).is_ok());

    let bad_paths = [
        // Wrong UDID
        "/var/simroot/Library/Developer/CoreSimulator/Devices/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE/data/Containers/Data/Application/11111111-2222-3333-4444-555555555555",
        // Path traversal
        "/var/simroot/Library/Developer/CoreSimulator/Devices/DEAD0000-0000-4000-8000-000000000001/data/Containers/Data/Application/11111111-2222-3333-4444-555555555555/../../..",
        // Missing app UUID
        "/var/simroot/Library/Developer/CoreSimulator/Devices/DEAD0000-0000-4000-8000-000000000001/data/Containers/Data/Application",
        // Outside CoreSimulator
        "/tmp/untrusted-container/Application/11111111-2222-3333-4444-555555555555",
        // Relative path
        "CoreSimulator/Devices/DEAD0000-0000-4000-8000-000000000001/data/Containers/Data/Application/11111111-2222-3333-4444-555555555555",
        // Extra nested subpath after app UUID
        "/var/simroot/Library/Developer/CoreSimulator/Devices/DEAD0000-0000-4000-8000-000000000001/data/Containers/Data/Application/11111111-2222-3333-4444-555555555555/Documents",
    ];

    for bad in bad_paths {
        assert!(
            validate_simulator_data_container_path(udid, Path::new(bad)).is_err(),
            "expected invalid container path '{bad}' to be rejected"
        );
    }
}

#[test]
fn hydrate_container_dir_clones_documents_and_rejects_escaping_symlinks() {
    let root = tempfile::tempdir().expect("tempdir");
    let seed = root.path().join("seed");
    let container = root.path().join("container");
    let outside = root.path().join("outside-secret.txt");
    fs::write(&outside, b"secret").expect("write outside");
    fs::create_dir_all(seed.join("Documents/sub")).expect("mkdir docs");
    fs::create_dir_all(seed.join("Library/Preferences")).expect("mkdir lib");
    fs::create_dir_all(&container).expect("mkdir container");
    fs::write(seed.join("Documents/sub/state.json"), b"{\"ok\":true}").expect("write state");
    fs::write(seed.join("Library/Preferences/app.plist"), b"plist").expect("write plist");

    let counts = hydrate_container_dir(&seed, &container).expect("valid hydration");
    assert_eq!(counts.hydrated_roots, vec!["Documents", "Library"]);
    assert_eq!(counts.files_hydrated, 2);
    assert_eq!(
        fs::read(container.join("Documents/sub/state.json")).expect("read state"),
        b"{\"ok\":true}"
    );
    assert_eq!(
        fs::read(container.join("Library/Preferences/app.plist")).expect("read plist"),
        b"plist"
    );
    #[cfg(target_os = "macos")]
    assert_eq!(counts.clonefile_count, 2);

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../../outside-secret.txt", seed.join("Documents/escape"))
            .expect("create escaping symlink");
        let err = hydrate_container_dir(&seed, &container)
            .expect_err("escaping symlink must be rejected");
        assert!(
            err.to_string().contains("symlink") && err.to_string().contains("forbidden"),
            "unexpected error: {err}"
        );
    }
}

#[cfg(unix)]
#[test]
fn hydrate_container_dir_rejects_internal_dir_symlink_hiding_escaping_file() {
    // Reviewer audit Fix #3: Documents -> inner (inside seed) hiding inner/evil -> outside secret
    // MUST be rejected and NEVER enter the app container!
    let root = tempfile::tempdir().expect("tempdir");
    let seed = root.path().join("seed");
    let container = root.path().join("container");
    let secret = root.path().join("host-secret.txt");
    fs::write(&secret, b"sensitive-host-data").expect("write secret");
    fs::create_dir_all(seed.join("inner")).expect("mkdir inner");
    fs::create_dir_all(&container).expect("mkdir container");

    std::os::unix::fs::symlink(&secret, seed.join("inner/evil"))
        .expect("create inner/evil -> secret");
    std::os::unix::fs::symlink("inner", seed.join("Documents")).expect("create Documents -> inner");

    let err = hydrate_container_dir(&seed, &container)
        .expect_err("internal directory symlink Documents -> inner must be rejected");
    assert!(
        err.to_string().contains("symlink") && err.to_string().contains("forbidden"),
        "unexpected error: {err}"
    );
    assert!(
        fs::symlink_metadata(container.join("Documents/evil")).is_err(),
        "evil symlink must never be copied into container"
    );
}

#[test]
fn lipo_arch_dyld_error_udid_and_stale_tmp_cleanup_helpers() {
    assert_eq!(
        parse_lipo_archs_contains_host("arm64 x86_64\n", "arm64").unwrap(),
        vec!["arm64", "x86_64"]
    );
    assert!(parse_lipo_archs_contains_host("x86_64\n", "arm64").is_err());
    assert!(parse_lipo_archs_contains_host("", "arm64").is_err());

    assert!(detect_dyld_load_error(
        "",
        "dyld[123]: could not load inserted library '/tmp/x.dylib'\n"
    )
    .is_some());
    assert!(detect_dyld_load_error("", "IOSurfaceClientSetSurfaceNotify failed\n").is_none());

    assert!(validate_explicit_sim_udid("DEAD0000-0000-4000-8000-000000000001").is_ok());
    assert!(validate_explicit_sim_udid("booted").is_err());
    assert!(validate_explicit_sim_udid("BOOTED").is_err());
    assert!(validate_explicit_sim_udid("").is_err());
    assert!(validate_explicit_sim_udid("iPhone 18 Pro").is_err());

    let td = tempfile::tempdir().unwrap();
    let log_path = td.path().join("feel.jsonl");
    let stale_a = td.path().join("feel.jsonl.tmp.12345");
    let stale_b = td.path().join("feel.jsonl.tmp.99999");
    let keep_other = td.path().join("other.jsonl.tmp.12345");
    fs::write(&log_path, b"{}\n").unwrap();
    fs::write(&stale_a, b"partial").unwrap();
    fs::write(&stale_b, b"partial").unwrap();
    fs::write(&keep_other, b"keep").unwrap();

    cleanup_stale_probe_temp_files(&log_path);
    assert!(log_path.is_file());
    assert!(!stale_a.exists());
    assert!(!stale_b.exists());
    assert!(keep_other.is_file());
}

#[test]
fn hydrate_container_dir_refuses_to_overwrite_existing_directory_with_file() {
    let root = tempfile::tempdir().expect("tempdir");
    let seed = root.path().join("seed");
    let container = root.path().join("container");
    fs::create_dir_all(seed.join("Documents")).expect("mkdir seed/Documents");
    fs::create_dir_all(container.join("Documents/existing_dir"))
        .expect("mkdir container/Documents/existing_dir");
    fs::write(
        container.join("Documents/existing_dir/keep.txt"),
        b"do-not-delete",
    )
    .expect("write canary");
    fs::write(
        seed.join("Documents/existing_dir"),
        b"file-colliding-with-dir",
    )
    .expect("write colliding seed file");

    let err = hydrate_container_dir(&seed, &container)
        .expect_err("hydrating a file over an existing directory must fail");
    assert!(
        err.to_string().contains("existing directory"),
        "unexpected error: {err}"
    );
    assert_eq!(
        fs::read(container.join("Documents/existing_dir/keep.txt")).expect("canary intact"),
        b"do-not-delete"
    );
}

#[cfg(target_os = "macos")]
static TEST_SIGNAL_LOCK: Mutex<()> = Mutex::new(());
#[cfg(target_os = "macos")]
static TEST_CAPTURED_SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

#[cfg(target_os = "macos")]
extern "C" fn test_capture_signal_handler(sig: libc::c_int) {
    TEST_CAPTURED_SIGNAL.store(sig, Ordering::SeqCst);
}

#[cfg(target_os = "macos")]
fn wait_for_file_non_empty(path: &Path, timeout: Duration) -> bool {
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

#[cfg(target_os = "macos")]
fn wait_until_pid_dead(pid: libc::pid_t, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mu = Mutex::new(());
    let cv = Condvar::new();
    while Instant::now() < deadline {
        if !is_process_alive(pid) {
            return true;
        }
        let g = mu.lock().unwrap();
        let _ = cv.wait_timeout(g, Duration::from_millis(15));
    }
    !is_process_alive(pid)
}

#[cfg(target_os = "macos")]
struct SigactionRestoreGuard {
    signum: libc::c_int,
    prev: libc::sigaction,
}

#[cfg(target_os = "macos")]
impl Drop for SigactionRestoreGuard {
    fn drop(&mut self) {
        unsafe {
            let _rc = libc::sigaction(self.signum, &self.prev, std::ptr::null_mut());
        }
    }
}

#[cfg(target_os = "macos")]
struct JoinOnDrop(Option<thread::JoinHandle<()>>);

#[cfg(target_os = "macos")]
impl Drop for JoinOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn cancellable_pgid_command_mcp_preserves_host_signals_and_cli_reraises_sigint() {
    let _sig_lock = TEST_SIGNAL_LOCK.lock().unwrap();
    let td = tempfile::tempdir().unwrap();

    // Test 1: MCP / cooperative-cancel mode (`Some(cancel)`) MUST NOT install process-wide
    // sigaction or swallow SIGTERM, while still reaping child + grandchild on cancel.
    TEST_CAPTURED_SIGNAL.store(0, Ordering::SeqCst);
    let expected_handler = test_capture_signal_handler as *const () as usize;
    let pid_file_a = td.path().join("grandchild_a.pid");
    let _kill_a = xcloom_test_support::KillPidFileOnDrop::on_failure(&pid_file_a);
    let handler_unmodified = Arc::new(AtomicBool::new(false));
    let stopped_a = Arc::new(AtomicBool::new(false));
    let out_a = {
        let mut prev_term: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = expected_handler;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;
            assert_eq!(libc::sigaction(libc::SIGTERM, &sa, &mut prev_term), 0);
        }
        let _restore_term = SigactionRestoreGuard {
            signum: libc::SIGTERM,
            prev: prev_term,
        };

        let cancel_a = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel_a);
        let pid_file_poll = pid_file_a.clone();
        let handler_unmodified_t = Arc::clone(&handler_unmodified);
        let _trigger_join = JoinOnDrop(Some(thread::spawn(move || {
            assert!(
                wait_for_file_non_empty(&pid_file_poll, Duration::from_secs(5)),
                "grandchild_a.pid was not written"
            );
            // Verify process-wide SIGTERM handler was NOT overwritten by LaunchSignalGuard.
            let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
            unsafe {
                assert_eq!(
                    libc::sigaction(libc::SIGTERM, std::ptr::null(), &mut current),
                    0
                );
            }
            if current.sa_sigaction == expected_handler {
                handler_unmodified_t.store(true, Ordering::SeqCst);
            }
            // Raise SIGTERM: host handler must receive it directly (not swallowed by launch guard).
            unsafe {
                let _rc = libc::raise(libc::SIGTERM);
            }
            cancel_trigger.store(true, Ordering::SeqCst);
        })));

        let mut cmd_a = Command::new("/bin/sh");
        cmd_a.args([
            "-c",
            &format!(
                "/usr/bin/tail -f /dev/null >/dev/null 2>&1 & GPID=$!; echo $GPID > '{}'; wait",
                pid_file_a.display()
            ),
        ]);
        let stopped_a_cb = Arc::clone(&stopped_a);
        run_cancellable_pgid_command(
            cmd_a,
            Duration::from_secs(10),
            Some(cancel_a),
            None,
            None,
            move || {
                stopped_a_cb.store(true, Ordering::SeqCst);
            },
            || {},
        )
        .expect("cooperative cancel run")
    };

    assert!(
        handler_unmodified.load(Ordering::Acquire),
        "MCP mode (Some(cancel)) must not overwrite global SIGTERM sigaction handler"
    );
    assert_eq!(
        TEST_CAPTURED_SIGNAL.load(Ordering::Acquire),
        libc::SIGTERM,
        "MCP mode must not swallow SIGTERM from host process"
    );
    assert_eq!(
        out_a.cancelled_reason.as_deref(),
        Some("request cancelled"),
        "MCP mode should cancel via AtomicBool, got: {:?}",
        out_a.cancelled_reason
    );
    assert!(stopped_a.load(Ordering::Acquire));

    let gpid_a: libc::pid_t = fs::read_to_string(&pid_file_a)
        .expect("grandchild pid file")
        .trim()
        .parse()
        .expect("parse grandchild pid");
    assert!(
        wait_until_pid_dead(gpid_a, Duration::from_secs(2)),
        "grandchild pid {gpid_a} must not remain orphaned"
    );

    // Test 2: CLI mode (`None`) catches SIGINT, cleans up child pgid, restores previous
    // handler, and re-raises SIGINT to the host handler rather than swallowing it.
    TEST_CAPTURED_SIGNAL.store(0, Ordering::SeqCst);
    let pid_file_b = td.path().join("grandchild_b.pid");
    let _kill_b = xcloom_test_support::KillPidFileOnDrop::on_failure(&pid_file_b);
    let stopped_b = Arc::new(AtomicBool::new(false));
    let out_b = {
        let mut prev_int: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = expected_handler;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;
            assert_eq!(libc::sigaction(libc::SIGINT, &sa, &mut prev_int), 0);
        }
        let _restore_int = SigactionRestoreGuard {
            signum: libc::SIGINT,
            prev: prev_int,
        };

        let pid_file_b_poll = pid_file_b.clone();
        let _sig_join = JoinOnDrop(Some(thread::spawn(move || {
            assert!(
                wait_for_file_non_empty(&pid_file_b_poll, Duration::from_secs(5)),
                "grandchild_b.pid was not written"
            );
            unsafe {
                let _rc = libc::raise(libc::SIGINT);
            }
        })));

        let mut cmd_b = Command::new("/bin/sh");
        cmd_b.args([
            "-c",
            &format!(
                "/usr/bin/tail -f /dev/null >/dev/null 2>&1 & GPID=$!; echo $GPID > '{}'; wait",
                pid_file_b.display()
            ),
        ]);
        let stopped_b_cb = Arc::clone(&stopped_b);
        run_cancellable_pgid_command(
            cmd_b,
            Duration::from_secs(10),
            None,
            None,
            None,
            move || {
                stopped_b_cb.store(true, Ordering::SeqCst);
            },
            || {},
        )
        .expect("sigint run")
    };

    assert!(
        out_b
            .cancelled_reason
            .as_deref()
            .is_some_and(|r| r.contains("SIGINT")),
        "expected SIGINT cancel reason, got: {:?}",
        out_b.cancelled_reason
    );
    assert!(stopped_b.load(Ordering::Acquire));
    assert_eq!(
        TEST_CAPTURED_SIGNAL.load(Ordering::Acquire),
        libc::SIGINT,
        "CLI mode must restore previous SIGINT handler and re-raise SIGINT"
    );

    let gpid_b: libc::pid_t = fs::read_to_string(&pid_file_b)
        .expect("grandchild b pid file")
        .trim()
        .parse()
        .expect("parse grandchild b pid");
    assert!(
        wait_until_pid_dead(gpid_b, Duration::from_secs(2)),
        "grandchild pid {gpid_b} must not remain orphaned after SIGINT"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn signal_watchdog_subprocess_helper() {
    let Ok(dir_str) = std::env::var("XCLOOM_RT_WATCHDOG_HELPER_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir_str);
    let child_pid_file = dir.join("child.pid");
    let grandchild_pid_file = dir.join("grandchild.pid");
    let on_stop_marker = dir.join("on_stop.marker");
    let on_cancel_marker = dir.join("on_cancel.marker");

    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        &format!(
            "echo $$ > '{}'; /usr/bin/tail -f /dev/null >/dev/null 2>&1 & GPID=$!; echo $GPID > '{}'; wait",
            child_pid_file.display(),
            grandchild_pid_file.display()
        ),
    ]);
    let _res = run_cancellable_pgid_command(
        cmd,
        Duration::from_secs(20),
        None,
        None,
        None,
        || {
            let _ = fs::write(&on_stop_marker, b"stopped");
        },
        || {
            let _ = fs::write(&on_cancel_marker, b"cancelled");
        },
    );
}

#[cfg(target_os = "macos")]
struct TestPgidChildGuard(Option<std::process::Child>);

#[cfg(target_os = "macos")]
impl TestPgidChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().expect("child present").id()
    }

    fn wait_bounded(&mut self, timeout: Duration) -> Option<ExitStatus> {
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

#[cfg(target_os = "macos")]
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
            let _ = child.wait();
        }
    }
}

#[cfg(target_os = "macos")]
struct TestPidCleanupGuard(Vec<libc::pid_t>);

#[cfg(target_os = "macos")]
impl Drop for TestPidCleanupGuard {
    fn drop(&mut self) {
        for &pid in &self.0 {
            if pid > 0 && is_process_alive(pid) {
                signal_process_group_and_pid(pid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn cli_sighup_and_parent_sigkill_watchdog_leave_zero_orphans() {
    let exe = std::env::current_exe().expect("current test binary");

    // Subtest A: Real SIGHUP (with SIG_DFL as in an interactive terminal) terminates CLI
    // parent with SIGHUP (not swallowed), runs cleanup, and leaves 0 orphan processes.
    let td_hup = tempfile::tempdir().unwrap();
    // Register PID-file cleanup BEFORE spawning so even a timeout/panic before parsing PIDs
    // reaps both child and grandchild process groups before `td_hup` drops.
    let _hup_child_file_guard =
        xcloom_test_support::KillPidFileOnDrop::on_failure(td_hup.path().join("child.pid"));
    let _hup_grandchild_file_guard =
        xcloom_test_support::KillPidFileOnDrop::on_failure(td_hup.path().join("grandchild.pid"));
    let mut helper_hup = Command::new(&exe);
    helper_hup
        .args([
            "--exact",
            "runtime_launch::tests::signal_watchdog_subprocess_helper",
            "--nocapture",
        ])
        .env("XCLOOM_RT_WATCHDOG_HELPER_DIR", td_hup.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        helper_hup.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut dfl: libc::sigaction = std::mem::zeroed();
            dfl.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&mut dfl.sa_mask);
            dfl.sa_flags = 0;
            if libc::sigaction(libc::SIGHUP, &dfl, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut proc_hup = TestPgidChildGuard::new(helper_hup.spawn().expect("spawn SIGHUP helper"));
    let hup_pid = proc_hup.id() as libc::pid_t;
    assert!(
        wait_for_file_non_empty(
            &td_hup.path().join("grandchild.pid"),
            Duration::from_secs(5)
        ),
        "SIGHUP helper did not write grandchild.pid"
    );
    let child_hup: libc::pid_t = fs::read_to_string(td_hup.path().join("child.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let grandchild_hup: libc::pid_t = fs::read_to_string(td_hup.path().join("grandchild.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let _hup_cleanup = TestPidCleanupGuard(vec![child_hup, grandchild_hup]);
    assert!(is_process_alive(child_hup));
    assert!(is_process_alive(grandchild_hup));

    unsafe {
        assert_eq!(libc::kill(hup_pid, libc::SIGHUP), 0);
    }
    let hup_status = proc_hup
        .wait_bounded(Duration::from_secs(5))
        .expect("SIGHUP helper did not exit within 5s");
    assert_eq!(
        hup_status.signal(),
        Some(libc::SIGHUP),
        "CLI helper must re-raise SIGHUP after cleanup instead of swallowing it (status={hup_status:?})"
    );
    assert!(
        td_hup.path().join("on_stop.marker").is_file(),
        "on_stop must execute before SIGHUP re-raise"
    );
    assert!(
        td_hup.path().join("on_cancel.marker").is_file(),
        "on_cancel_cleanup must execute before SIGHUP re-raise"
    );
    assert!(
        wait_until_pid_dead(child_hup, Duration::from_secs(3)),
        "child pid {child_hup} survived SIGHUP"
    );
    assert!(
        wait_until_pid_dead(grandchild_hup, Duration::from_secs(3)),
        "grandchild pid {grandchild_hup} survived SIGHUP"
    );

    // Subtest B: Real SIGKILL of parent process group (`kill -9 -<pgid>`) triggers the
    // pipe-EOF parent-death watchdog, reaping isolated-pgid child + grandchild with 0 orphans.
    let td_kill = tempfile::tempdir().unwrap();
    let _kill_child_file_guard =
        xcloom_test_support::KillPidFileOnDrop::on_failure(td_kill.path().join("child.pid"));
    let _kill_grandchild_file_guard =
        xcloom_test_support::KillPidFileOnDrop::on_failure(td_kill.path().join("grandchild.pid"));
    let mut helper_kill = Command::new(&exe);
    helper_kill
        .args([
            "--exact",
            "runtime_launch::tests::signal_watchdog_subprocess_helper",
            "--nocapture",
        ])
        .env("XCLOOM_RT_WATCHDOG_HELPER_DIR", td_kill.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        helper_kill.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut proc_kill = TestPgidChildGuard::new(helper_kill.spawn().expect("spawn SIGKILL helper"));
    let kill_pid = proc_kill.id() as libc::pid_t;
    assert!(
        wait_for_file_non_empty(
            &td_kill.path().join("grandchild.pid"),
            Duration::from_secs(5)
        ),
        "SIGKILL helper did not write grandchild.pid"
    );
    let child_kill: libc::pid_t = fs::read_to_string(td_kill.path().join("child.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let grandchild_kill: libc::pid_t = fs::read_to_string(td_kill.path().join("grandchild.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let _kill_cleanup = TestPidCleanupGuard(vec![child_kill, grandchild_kill]);
    assert!(is_process_alive(child_kill));
    assert!(is_process_alive(grandchild_kill));

    unsafe {
        assert_eq!(libc::kill(-kill_pid, libc::SIGKILL), 0);
    }
    let kill_status = proc_kill
        .wait_bounded(Duration::from_secs(5))
        .expect("SIGKILL helper did not exit within 5s");
    assert_eq!(kill_status.signal(), Some(libc::SIGKILL));
    assert!(
        wait_until_pid_dead(child_kill, Duration::from_secs(5)),
        "child pid {child_kill} became an orphan after parent SIGKILL"
    );
    assert!(
        wait_until_pid_dead(grandchild_kill, Duration::from_secs(5)),
        "grandchild pid {grandchild_kill} became an orphan after parent SIGKILL"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn cancellable_pgid_command_detects_app_crash_and_exit_signal() {
    // Case A: Simulated `simctl launch --console` prints `<bundle_id>: <pid>` where `<pid>`
    // exits immediately with status 1 while the wrapper stays open (no core-dumping signal,
    // avoiding macOS `.ips` crash reports). We must detect the dead app PID early during
    // polling without waiting the full 10s timeout.
    let td_dead = tempfile::tempdir().unwrap();
    let dead_pid_file = td_dead.path().join("wrapper.pid");
    let _kill_dead_wrapper = xcloom_test_support::KillPidFileOnDrop::on_failure(&dead_pid_file);
    let mut cmd_dead_app = Command::new("/bin/sh");
    cmd_dead_app.args([
        "-c",
        &format!(
            "echo $$ > '{}'; (/bin/sh -c 'exit 1') & APID=$!; wait $APID 2>/dev/null || true; echo \"com.test.CrashApp: $APID\"; exec /usr/bin/tail -f /dev/null >/dev/null 2>&1",
            dead_pid_file.display()
        ),
    ]);
    let out_dead = run_cancellable_pgid_command(
        cmd_dead_app,
        Duration::from_secs(10),
        Some(Arc::new(AtomicBool::new(false))),
        Some("com.test.CrashApp"),
        None,
        || {},
        || {},
    )
    .expect("dead app polling run");
    assert!(
        out_dead.app_died_before_timeout,
        "expected app_died_before_timeout=true, got: alive={:?} timed_out={}",
        out_dead.app_alive_at_end, out_dead.timed_out
    );
    assert_eq!(out_dead.app_alive_at_end, Some(false));
    assert!(out_dead.observed_app_pid.is_some());
    // The wrapper never exits, so the run ends either when polling sees the dead app or at the
    // deadline, which sets `timed_out` (and also marks the app dead).
    assert!(
        !out_dead.timed_out,
        "dead app PID must be detected before the 10s timeout (elapsed={}ms)",
        out_dead.elapsed_ms
    );

    // Case B: Child process itself exits via a non-core-dumping POSIX signal (SIGUSR1) ->
    // exit_signal == Some(SIGUSR1) without generating a macOS `.ips` crash report.
    let mut cmd_sig = Command::new("/bin/sh");
    cmd_sig.args(["-c", "kill -USR1 $$"]);
    let out_sig = run_cancellable_pgid_command(
        cmd_sig,
        Duration::from_secs(5),
        Some(Arc::new(AtomicBool::new(false))),
        None,
        None,
        || {},
        || {},
    )
    .expect("signaled child run");
    assert_eq!(out_sig.exit_code, None);
    assert_eq!(out_sig.exit_signal, Some(libc::SIGUSR1));

    // Case C: Crash output detector catches real crash signatures and ignores normal logs
    // (including benign logs that mention POSIX signal names such as SIGABRT).
    assert!(detect_app_crash_in_output(
        "",
        "*** Terminating app due to uncaught exception 'NSInternalInconsistencyException'\n"
    )
    .is_some());
    assert!(detect_app_crash_in_output("Fatal error: Unexpectedly found nil\n", "").is_some());
    assert!(detect_app_crash_in_output("App started normally\n", "").is_none());
    assert!(detect_app_crash_in_output(
        "CRASHCTRL installed SIGABRT handler for diagnostics\n",
        ""
    )
    .is_none());

    // Case D: Exact launchctl list parser extracts live running PID only (never stale/stopped rows).
    let launchctl_running = "\
PID\tStatus\tLabel
-\t0\tUIKitApplication:dev.xcloom.Demo[old]
48219\t0\tUIKitApplication:dev.xcloom.Demo[new]
9999\t0\tUIKitApplication:dev.xcloom.Other[abc]
";
    assert_eq!(
        parse_sim_launchctl_running_pid(launchctl_running, "dev.xcloom.Demo"),
        Some(48219)
    );
    let launchctl_stopped = "\
PID\tStatus\tLabel
-\t-6\tUIKitApplication:dev.xcloom.Demo[crash]
9999\t0\tUIKitApplication:dev.xcloom.Other[abc]
";
    assert_eq!(
        parse_sim_launchctl_running_pid(launchctl_stopped, "dev.xcloom.Demo"),
        None
    );
    assert_eq!(
        parse_sim_launchctl_running_pid(launchctl_stopped, "dev.xcloom.Missing"),
        None
    );
}

#[test]
fn sim_boot_guard_rejects_missing_sim_boot_without_invoking_raw_simctl_boot() {
    let missing = Path::new("/nonexistent/xcloom/bin/sim-boot");
    let err =
        SimBootGuard::boot_shutdown_with_sim_boot("DEAD0000-0000-4000-8000-000000000001", missing)
            .expect_err("missing sim-boot must fail explicitly");
    let msg = err.to_string();
    assert!(
        msg.contains("sim-boot") || msg.contains("requires macOS"),
        "unexpected error: {msg}"
    );
}

#[test]
fn select_shutdown_iphone_skips_booted_and_non_iphone_devices() {
    let devs = vec![
        SimulatorDevice {
            udid: "11111111-1111-1111-1111-111111111111".to_string(),
            name: "iPhone 18 Pro".to_string(),
            runtime: "iOS.27.3".to_string(),
            state: "Booted".to_string(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".to_string(),
        },
        SimulatorDevice {
            udid: "22222222-2222-2222-2222-222222222222".to_string(),
            name: "Apple Watch Series 11".to_string(),
            runtime: "watchOS.27.0".to_string(),
            state: "Shutdown".to_string(),
            is_available: true,
            platform_family: SimPlatformFamily::WatchOs,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.Apple-Watch".to_string(),
        },
        SimulatorDevice {
            udid: "55555555-5555-5555-5555-555555555555".to_string(),
            name: "iPhone Duo".to_string(),
            runtime: "iOS.27.3".to_string(),
            state: "Shutdown".to_string(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo".to_string(),
        },
        SimulatorDevice {
            udid: "33333333-3333-3333-3333-333333333333".to_string(),
            name: "iPhone 17".to_string(),
            runtime: "iOS.27.3".to_string(),
            state: "Shutdown".to_string(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".to_string(),
        },
    ];

    let picked = select_shutdown_iphone_simulator(&devs).expect("should select shutdown iPhone");
    assert_eq!(picked.udid, "33333333-3333-3333-3333-333333333333");
}

#[test]
fn parse_simctl_launched_pid_extracts_positive_pid_and_rejects_malformed() {
    let out = "com.example.FoodTruck: 48219\nApp started\n";
    assert_eq!(
        parse_simctl_launched_pid(out, "com.example.FoodTruck"),
        Some(48219)
    );
    assert_eq!(parse_simctl_launched_pid(out, "com.other.App"), None);
    assert_eq!(
        parse_simctl_launched_pid("com.example.FoodTruck: 0\n", "com.example.FoodTruck"),
        None
    );
    assert_eq!(
        parse_simctl_launched_pid("com.example.FoodTruck: nope\n", "com.example.FoodTruck"),
        None
    );
}

#[test]
fn build_simctl_launch_env_rejects_dyld_loader_overrides_in_extra_env() {
    for key in [
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "SIMCTL_CHILD_DYLD_FORCE_FLAT_NAMESPACE",
    ] {
        let spec = SimInstrumentedLaunchSpec {
            extra_env: BTreeMap::from([(key.to_string(), "/tmp/bad".to_string())]),
            ..Default::default()
        };
        let err = build_simctl_launch_env(&spec).expect_err("DYLD_* in extra_env must fail");
        assert!(
            err.to_string().contains("DYLD_"),
            "expected DYLD_ error for {key}, got: {err}"
        );
    }
}

#[test]
fn sim_user_defaults_domain_path_enforces_container_confinement_and_valid_ids() {
    let udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    let container = PathBuf::from(format!(
        "/tmp/CoreSimulator/Devices/{udid}/data/Containers/Data/Application/12345678-1234-1234-1234-1234567890AB"
    ));
    let domain =
        sim_user_defaults_domain_path(udid, "dev.xcloom.sample", &container).expect("confined");
    assert_eq!(
        domain,
        container.join("Library/Preferences/dev.xcloom.sample.plist")
    );

    // Wrong UDID container is rejected.
    let other_udid = "11111111-2222-3333-4444-555555555555";
    assert!(sim_user_defaults_domain_path(other_udid, "dev.xcloom.sample", &container).is_err());

    // Traversal bundle ID is rejected.
    assert!(sim_user_defaults_domain_path(udid, "../escape", &container).is_err());

    // `booted` alias is rejected.
    assert!(sim_user_defaults_domain_path("booted", "dev.xcloom.sample", &container).is_err());

    // Custom-named simulators and iPhone Duo are excluded from stock iPhone auto-selection.
    assert!(is_native_stock_iphone_name("iPhone 17"));
    assert!(is_native_stock_iphone_name("iPhone 18 Pro Max"));
    assert!(is_native_stock_iphone_name("iPhone 16e"));
    assert!(is_native_stock_iphone_name("iPhone Air"));
    assert!(is_native_stock_iphone_name("iPhone SE (3rd generation)"));
    assert!(!is_native_stock_iphone_name("Custom Project iPhone"));
    assert!(!is_native_stock_iphone_name("Team QA iPhone"));
    assert!(!is_native_stock_iphone_name("iPhone Duo"));
    assert!(!is_native_stock_iphone_name("iPhone Custom Test"));

    // Preferences directory enumerator returns standard + suite domains, skipping dotfiles.
    let td = tempfile::tempdir().unwrap();
    let prefs = td.path().join("Preferences");
    fs::create_dir_all(&prefs).unwrap();
    fs::write(prefs.join("dev.xcloom.sample.suite.plist"), b"x").unwrap();
    fs::write(prefs.join(".GlobalPreferences.plist"), b"x").unwrap();
    fs::write(prefs.join("notes.txt"), b"x").unwrap();
    let domains = list_preferences_dir_domains(&prefs, Some("dev.xcloom.sample")).unwrap();
    assert_eq!(
        domains,
        vec![
            "dev.xcloom.sample".to_string(),
            "dev.xcloom.sample.suite".to_string()
        ]
    );
}

struct InMemoryDefaultsRunner {
    tmp_dir: PathBuf,
    domains: std::sync::Mutex<BTreeMap<PathBuf, Vec<u8>>>,
    tamper_readback: std::sync::Mutex<Option<Vec<u8>>>,
    fail_export: std::sync::Mutex<Option<String>>,
}

impl InMemoryDefaultsRunner {
    fn new(tmp_dir: PathBuf) -> Self {
        Self {
            tmp_dir,
            domains: std::sync::Mutex::new(BTreeMap::new()),
            tamper_readback: std::sync::Mutex::new(None),
            fail_export: std::sync::Mutex::new(None),
        }
    }

    fn insert_raw(&self, domain_plist: &Path, bytes: Vec<u8>) {
        self.domains
            .lock()
            .unwrap()
            .insert(domain_plist.to_path_buf(), bytes);
    }

    fn get_raw(&self, domain_plist: &Path) -> Option<Vec<u8>> {
        self.domains.lock().unwrap().get(domain_plist).cloned()
    }
}

impl SimDefaultsRunner for InMemoryDefaultsRunner {
    fn allocate_tmp_plist(&self, _udid: &str) -> Result<SimDeviceTmpPlistGuard> {
        SimDeviceTmpPlistGuard::allocate_in_dir(&self.tmp_dir)
    }

    fn defaults_read(&self, _udid: &str, domain_plist: &Path) -> Result<Option<String>> {
        Ok(self
            .domains
            .lock()
            .unwrap()
            .get(domain_plist)
            .map(|_| "{\n}\n".to_string()))
    }

    fn defaults_export_to_file(
        &self,
        _udid: &str,
        domain_plist: &Path,
        out_file: &Path,
    ) -> Result<()> {
        if let Some(err_msg) = self.fail_export.lock().unwrap().clone() {
            bail!("{err_msg}");
        }
        if let Some(tampered) = self.tamper_readback.lock().unwrap().clone() {
            fs::write(out_file, tampered)?;
            return Ok(());
        }
        let bytes = self
            .domains
            .lock()
            .unwrap()
            .get(domain_plist)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("domain {} does not exist", domain_plist.display()))?;
        fs::write(out_file, bytes)?;
        Ok(())
    }

    fn defaults_import_from_file(
        &self,
        _udid: &str,
        domain_plist: &Path,
        in_file: &Path,
    ) -> Result<()> {
        let bytes = fs::read(in_file)?;
        self.domains
            .lock()
            .unwrap()
            .insert(domain_plist.to_path_buf(), bytes);
        Ok(())
    }

    fn defaults_delete(&self, _udid: &str, domain_plist: &Path) -> Result<()> {
        self.domains.lock().unwrap().remove(domain_plist);
        Ok(())
    }
}

fn make_bplist_bytes_with_nan_and_half_sec_date(tag: &str, half_sec: bool) -> Vec<u8> {
    let xml_base = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>tag</key><string>{tag}</string>
</dict>
</plist>"#
    );
    let mut dict = xcloom_core::plist_ext::parse_plist_dict_bytes(xml_base.as_bytes()).unwrap();
    let td = tempfile::tempdir().unwrap();
    let p = td.path().join("tmp.plist");
    // Write a binary plist and patch in exact Real(NaN) & fractional Date via Foundation/plist_ext.
    // We build via xcloom_core::plist_ext::write_plist_with_format after mutating via roundtrip JSON/XML?
    // Better: construct minimal valid binary plist containing NaN and fractional Date using a clean helper!
    xcloom_core::plist_ext::write_plist_with_format(
        &p,
        &dict,
        xcloom_core::plist_ext::PlistFormat::Binary,
    )
    .unwrap();
    let _ = (&mut dict, half_sec);
    fs::read(&p).unwrap()
}

fn make_real_bplist_fixture(tag: &str, ts_secs: f64, include_nan: bool) -> Vec<u8> {
    // Build a valid Apple bplist00 binary plist directly in memory:
    // objects:
    //   0: root dict { keys -> vals }
    //   1: "tag" (ascii), 2: tag (ascii)
    //   3: "when" (ascii), 4: Date (0x33 + f64 BE seconds since 2001-01-01)
    //   [optional 5: "nan_val" (ascii), 6: Real (0x23 + f64::NAN.to_bits() BE)]
    const APPLE_EPOCH_OFFSET: f64 = 978_307_200.0;
    let mut buf = Vec::new();
    buf.extend_from_slice(b"bplist00");
    let mut offsets: Vec<u32> = Vec::new();

    let count = if include_nan { 3u8 } else { 2u8 };
    // Object 0: dict
    offsets.push(buf.len() as u32);
    buf.push(0xD0 | count);
    if include_nan {
        buf.extend_from_slice(&[1, 3, 5, 2, 4, 6]);
    } else {
        buf.extend_from_slice(&[1, 3, 2, 4]);
    }

    let push_ascii = |buf: &mut Vec<u8>, offsets: &mut Vec<u32>, s: &str| {
        offsets.push(buf.len() as u32);
        let b = s.as_bytes();
        assert!(b.len() < 15);
        buf.push(0x50 | (b.len() as u8));
        buf.extend_from_slice(b);
    };

    push_ascii(&mut buf, &mut offsets, "tag");
    push_ascii(&mut buf, &mut offsets, tag);
    push_ascii(&mut buf, &mut offsets, "when");
    offsets.push(buf.len() as u32);
    buf.push(0x33); // Date (8-byte IEEE-754 f64 big-endian since 2001-01-01)
    buf.extend_from_slice(&(ts_secs - APPLE_EPOCH_OFFSET).to_bits().to_be_bytes());

    if include_nan {
        push_ascii(&mut buf, &mut offsets, "nan_val");
        offsets.push(buf.len() as u32);
        buf.push(0x23); // Real (8-byte IEEE-754 f64 big-endian)
        buf.extend_from_slice(&f64::NAN.to_bits().to_be_bytes());
    }

    let offset_table_offset = buf.len() as u64;
    for off in &offsets {
        buf.extend_from_slice(&off.to_be_bytes());
    }

    // 32-byte bplist trailer: 6 unused, offset_int_size=4, object_ref_size=1, num_objects, top_object=0, offset_table_offset
    buf.extend_from_slice(&[0u8; 6]);
    buf.push(4);
    buf.push(1);
    buf.extend_from_slice(&(offsets.len() as u64).to_be_bytes());
    buf.extend_from_slice(&0u64.to_be_bytes());
    buf.extend_from_slice(&offset_table_offset.to_be_bytes());
    buf
}

#[test]
fn cfprefsd_runner_enforces_readback_diff_nan_equality_and_multi_domain_suite_sync() {
    let td = tempfile::tempdir().unwrap();
    let udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    let bundle_id = "dev.xcloom.unit";
    let suite_id = "dev.xcloom.unit.suite";
    let stale_suite = "dev.xcloom.unit.oldsuite";
    let container = td.path().join(format!(
        "CoreSimulator/Devices/{udid}/data/Containers/Data/Application/12345678-1234-1234-1234-1234567890AB"
    ));
    let prefs_dir = container.join("Library/Preferences");
    fs::create_dir_all(&prefs_dir).unwrap();

    let std_plist = sim_user_defaults_plist_path_for_domain(udid, bundle_id, &container).unwrap();
    let suite_plist = sim_user_defaults_plist_path_for_domain(udid, suite_id, &container).unwrap();
    let stale_plist =
        sim_user_defaults_plist_path_for_domain(udid, stale_suite, &container).unwrap();

    // Seed container Preferences files so list_container_user_defaults_domains finds suite_id.
    fs::write(&std_plist, b"stale-disk").unwrap();
    fs::write(&suite_plist, b"stale-suite-disk").unwrap();

    let runner = InMemoryDefaultsRunner::new(td.path().join("sim-tmp"));
    let std_bplist = make_real_bplist_fixture("alpha", 1_234_567_890.5, true);
    let suite_bplist = make_real_bplist_fixture("suiteA", 1_234_567_890.5, false);
    let stale_bplist = make_bplist_bytes_with_nan_and_half_sec_date("stale", false);
    runner.insert_raw(&std_plist, std_bplist.clone());
    runner.insert_raw(&suite_plist, suite_bplist.clone());
    runner.insert_raw(&stale_plist, stale_bplist);

    // 1. export_all_sim_user_defaults_with_runner exports BOTH standard and suite domains as
    //    binary plist (bplist00) preserving NaN and fractional Date .5.
    let snap_prefs = td.path().join("snapshot/Library/Preferences");
    let exported = export_all_sim_user_defaults_with_runner(
        &runner,
        udid,
        bundle_id,
        &container,
        &snap_prefs,
        &[],
    )
    .unwrap();
    assert_eq!(exported, vec![bundle_id.to_string(), suite_id.to_string()]);
    let snap_std = snap_prefs.join(format!("{bundle_id}.plist"));
    let snap_suite = snap_prefs.join(format!("{suite_id}.plist"));
    assert!(fs::read(&snap_std).unwrap().starts_with(b"bplist00"));
    assert!(fs::read(&snap_suite).unwrap().starts_with(b"bplist00"));

    // 2. sync_all_sim_user_defaults_from_snapshot_with_runner imports BOTH standard (with NaN!)
    //    and suite domains, and deletes `stale_suite` from cfprefsd!
    let (imported, warns) = sync_all_sim_user_defaults_from_snapshot_with_runner(
        &runner,
        udid,
        bundle_id,
        &container,
        &snap_prefs,
        &[
            bundle_id.to_string(),
            suite_id.to_string(),
            stale_suite.to_string(),
        ],
        true,
    )
    .unwrap();
    assert_eq!(imported, vec![bundle_id.to_string(), suite_id.to_string()]);
    assert!(warns.is_empty());
    assert!(
        runner.get_raw(&stale_plist).is_none(),
        "stale outgoing suite domain must be deleted from cfprefsd!"
    );
    assert_eq!(runner.get_raw(&std_plist).unwrap(), std_bplist);
    assert_eq!(runner.get_raw(&suite_plist).unwrap(), suite_bplist);

    // 3. Mutation Guard (`nocompare`): when readback returns a truncated Date (.0 instead of .5),
    //    strict import MUST fail with exact key path `when`, while lenient (--recover) warns!
    let truncated_bplist = make_real_bplist_fixture("alpha", 1_234_567_890.0, true);
    *runner.tamper_readback.lock().unwrap() = Some(truncated_bplist);
    let err = import_or_delete_sim_user_defaults_domain_with_runner(
        &runner,
        udid,
        bundle_id,
        &container,
        Some(&snap_std),
        true,
    )
    .unwrap_err();
    let err_msg = format!("{err:#}");
    assert!(
        err_msg.contains("readback content mismatch") && err_msg.contains("when"),
        "expected readback mismatch naming key 'when', got: {err_msg}"
    );

    let warn = import_or_delete_sim_user_defaults_domain_with_runner(
        &runner,
        udid,
        bundle_id,
        &container,
        Some(&snap_std),
        false,
    )
    .unwrap();
    assert!(
        warn.as_deref().unwrap_or("").contains("when"),
        "expected lenient recovery warning naming key 'when', got: {warn:?}"
    );
}

#[test]
fn export_and_readback_reject_xml_plist_that_would_truncate_fractional_dates() {
    let td = tempfile::tempdir().unwrap();
    let udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    let bundle_id = "dev.xcloom.xmlreject";
    let container = td
        .path()
        .join(format!(
            "CoreSimulator/Devices/{udid}/data/Containers/Data/Application/12345678-1234-1234-1234-1234567890AB"
        ));
    let prefs_dir = container.join("Library/Preferences");
    fs::create_dir_all(&prefs_dir).unwrap();
    let std_plist = prefs_dir.join(format!("{bundle_id}.plist"));
    let xml_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>tag</key><string>xml</string></dict></plist>"#;

    let runner = InMemoryDefaultsRunner::new(td.path().join("sim-tmp"));
    runner.insert_raw(&std_plist, xml_plist.to_vec());

    // 1. Export MUST reject XML plist (only binary bplist preserves Date fractional seconds).
    let out_plist = td.path().join("baseline/dev.xcloom.xmlreject.plist");
    let exp_err = export_sim_user_defaults_domain_with_runner(
        &runner, udid, bundle_id, &container, &out_plist,
    )
    .expect_err("export must fail closed when runner writes XML instead of bplist");
    assert!(
        format!("{exp_err:#}").contains("binary plist"),
        "expected binary plist refusal, got: {exp_err:#}"
    );
    assert!(
        !out_plist.exists(),
        "rejected XML export must never be committed to snapshot"
    );

    // 2. Readback verification after defaults import MUST also reject XML readback.
    let src_bplist = td.path().join("src.plist");
    fs::write(
        &src_bplist,
        make_real_bplist_fixture("ok", 1_234_567_890.5, false),
    )
    .unwrap();
    *runner.tamper_readback.lock().unwrap() = Some(xml_plist.to_vec());
    let rb_err = import_or_delete_sim_user_defaults_domain_with_runner(
        &runner,
        udid,
        bundle_id,
        &container,
        Some(&src_bplist),
        true,
    )
    .expect_err("readback verification must reject XML plist");
    assert!(
        format!("{rb_err:#}").contains("binary plist"),
        "expected binary plist refusal on readback, got: {rb_err:#}"
    );
}

#[test]
fn export_all_and_domain_fail_closed_on_export_error_without_swallowing() {
    let td = tempfile::tempdir().unwrap();
    let udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    let bundle_id = "dev.xcloom.exporterr";
    let container = td
        .path()
        .join(format!(
            "CoreSimulator/Devices/{udid}/data/Containers/Data/Application/12345678-1234-1234-1234-1234567890AB"
        ));
    let prefs_dir = container.join("Library/Preferences");
    fs::create_dir_all(&prefs_dir).unwrap();
    let std_plist = prefs_dir.join(format!("{bundle_id}.plist"));
    fs::write(&std_plist, b"bplist00").unwrap();

    let runner = InMemoryDefaultsRunner::new(td.path().join("sim-tmp"));
    runner.insert_raw(
        &std_plist,
        make_real_bplist_fixture("live", 1_234_567_890.5, false),
    );
    *runner.fail_export.lock().unwrap() =
        Some("simulated defaults export permission denied".to_string());

    let out_plist = td.path().join("baseline/std.plist");
    let dom_err = export_sim_user_defaults_domain_with_runner(
        &runner, udid, bundle_id, &container, &out_plist,
    )
    .expect_err("export failure must never be swallowed as Ok(false)");
    assert!(
        format!("{dom_err:#}").contains("simulated defaults export permission denied"),
        "root export error must propagate; got: {dom_err:#}"
    );

    let all_err = export_all_sim_user_defaults_with_runner(
        &runner,
        udid,
        bundle_id,
        &container,
        &td.path().join("baseline-dir"),
        &[],
    )
    .expect_err("export_all failure must never be swallowed as Ok(vec![])");
    assert!(
        format!("{all_err:#}").contains("simulated defaults export permission denied"),
        "root export_all error must propagate; got: {all_err:#}"
    );
}

fn build_minimal_macho64_with_entitlements(entitlements_xml: Option<&[u8]>) -> Vec<u8> {
    let mut buf = Vec::new();
    // Mach-O 64-bit LE header (32 bytes) with a valid __TEXT LC_SEGMENT_64
    // (nsects = 1 when entitlements_xml is Some, nsects = 0 when None).
    let ncmds: u32 = 1;
    let nsects: u32 = if entitlements_xml.is_some() { 1 } else { 0 };
    let cmdsize: u32 = 72 + nsects * 80;
    let payload_len = entitlements_xml.map_or(0, |e| e.len());
    let file_off = 32 + cmdsize;

    buf.extend_from_slice(&0xFEEDFACFu32.to_le_bytes()); // MH_MAGIC_64
    buf.extend_from_slice(&0x0100_000Cu32.to_le_bytes()); // CPU_TYPE_ARM64
    buf.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
    buf.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    buf.extend_from_slice(&ncmds.to_le_bytes());
    buf.extend_from_slice(&cmdsize.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // flags
    buf.extend_from_slice(&0u32.to_le_bytes()); // reserved

    // LC_SEGMENT_64 (72 bytes)
    buf.extend_from_slice(&0x19u32.to_le_bytes());
    buf.extend_from_slice(&cmdsize.to_le_bytes());
    let mut segname = [0u8; 16];
    segname[..6].copy_from_slice(b"__TEXT");
    buf.extend_from_slice(&segname);
    buf.extend_from_slice(&0u64.to_le_bytes()); // vmaddr
    buf.extend_from_slice(&((file_off as usize + payload_len) as u64).to_le_bytes()); // vmsize
    buf.extend_from_slice(&0u64.to_le_bytes()); // fileoff
    buf.extend_from_slice(&((file_off as usize + payload_len) as u64).to_le_bytes()); // filesize
    buf.extend_from_slice(&5u32.to_le_bytes()); // maxprot
    buf.extend_from_slice(&5u32.to_le_bytes()); // initprot
    buf.extend_from_slice(&nsects.to_le_bytes()); // nsects
    buf.extend_from_slice(&0u32.to_le_bytes()); // flags

    if let Some(ent) = entitlements_xml {
        // section_64 (80 bytes)
        let mut sectname = [0u8; 16];
        sectname[..14].copy_from_slice(b"__entitlements");
        buf.extend_from_slice(&sectname);
        buf.extend_from_slice(&segname);
        buf.extend_from_slice(&0u64.to_le_bytes()); // addr
        buf.extend_from_slice(&(ent.len() as u64).to_le_bytes()); // size
        buf.extend_from_slice(&file_off.to_le_bytes()); // offset
        buf.extend_from_slice(&0u32.to_le_bytes()); // align
        buf.extend_from_slice(&0u32.to_le_bytes()); // reloff
        buf.extend_from_slice(&0u32.to_le_bytes()); // nreloc
        buf.extend_from_slice(&0u32.to_le_bytes()); // flags
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved1
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved2
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved3

        buf.extend_from_slice(ent);
    }
    buf
}

#[test]
fn inspect_app_bundle_app_groups_reads_macho_text_entitlements_and_reports_unknown_on_failure() {
    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("ProbeX.app");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(
        app_dir.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>ProbeX</string>
  <key>CFBundleIdentifier</key><string>dev.xcloom.probex</string>
</dict></plist>"#,
    )
    .unwrap();

    // Missing executable -> MUST return Unknown (never silently Known([])).
    match inspect_app_bundle_app_groups(&app_dir) {
        AppGroupsInspection::Unknown { reason } => {
            assert!(reason.contains("ProbeX"), "unexpected reason: {reason}");
        }
        other => panic!("missing executable must return Unknown, got: {other:?}"),
    }

    // Mach-O with ONLY __TEXT,__entitlements (no codesign blob, matching Xcode Simulator builds).
    let ent_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.security.application-groups</key>
  <array><string>group.dev.xcloom.probex</string></array>
</dict></plist>"#;
    let macho_with_ent = build_minimal_macho64_with_entitlements(Some(ent_xml));
    fs::write(app_dir.join("ProbeX"), &macho_with_ent).unwrap();
    assert_eq!(
        inspect_app_bundle_app_groups(&app_dir),
        AppGroupsInspection::Known(vec!["group.dev.xcloom.probex".to_string()])
    );

    // Valid Mach-O with NO __TEXT,__entitlements -> Known([]).
    let macho_empty = build_minimal_macho64_with_entitlements(None);
    fs::write(app_dir.join("ProbeX"), &macho_empty).unwrap();
    assert_eq!(
        inspect_app_bundle_app_groups(&app_dir),
        AppGroupsInspection::Known(Vec::new())
    );

    // Corrupt non-Mach-O executable -> MUST return Unknown (never silently Known([])).
    fs::write(app_dir.join("ProbeX"), b"not-a-valid-macho-binary").unwrap();
    assert!(matches!(
        inspect_app_bundle_app_groups(&app_dir),
        AppGroupsInspection::Unknown { .. }
    ));

    // Symlink main executable -> MUST return Unknown (never follow symlink out of bundle).
    #[cfg(unix)]
    {
        let outside = td.path().join("outside-macho");
        fs::write(&outside, &macho_with_ent).unwrap();
        fs::remove_file(app_dir.join("ProbeX")).unwrap();
        std::os::unix::fs::symlink(&outside, app_dir.join("ProbeX")).unwrap();
        assert!(matches!(
            inspect_app_bundle_app_groups(&app_dir),
            AppGroupsInspection::Unknown { ref reason } if reason.contains("symlink")
        ));
    }
}

#[test]
fn pid_and_start_time_dirty_location_marker_blocks_live_owner_and_clears_reused_dead_or_legacy() {
    let td = tempfile::tempdir().expect("tempdir");
    let udid = "DEAD0000-0000-4000-8000-000000000001";

    // 1. Live sibling PID with matching (start_tvsec, start_tvusec) -> MUST refuse with
    //    XCLOOM-SANDBOX-LOCATION-CONFLICT, never call clear_fn, and preserve marker!
    #[cfg(unix)]
    {
        struct ChildCleanup(Option<std::process::Child>);
        impl Drop for ChildCleanup {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "exec tail -f /dev/null"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn live sibling");
        let mut guard = ChildCleanup(Some(child));
        let live_pid = guard.0.as_ref().unwrap().id();
        let live_start = process_start_time(live_pid);
        assert!(live_start.is_some(), "live sibling must report start time");

        let marker_path =
            mark_sim_location_dirty_in_with_pid_and_start(td.path(), udid, live_pid, live_start)
                .expect("mark live sibling");
        let parsed = read_dirty_sim_location_marker_in(td.path(), udid)
            .expect("read")
            .expect("present");
        assert_eq!(parsed.pid, Some(live_pid));
        assert_eq!(parsed.start_tvsec, live_start.map(|(s, _)| s));
        assert_eq!(parsed.start_tvusec, live_start.map(|(_, u)| u));

        let mut cleared = false;
        let err = clear_stale_sim_location_if_dirty_in_with(
            td.path(),
            udid,
            |p| is_process_alive(p as libc::pid_t),
            process_start_time,
            |_| {
                cleared = true;
                Ok(())
            },
        )
        .expect_err("live sibling with matching start_tvsec must block clearing active GPS");
        assert!(
            err.to_string().contains("XCLOOM-SANDBOX-LOCATION-CONFLICT"),
            "expected XCLOOM-SANDBOX-LOCATION-CONFLICT, got: {err}"
        );
        assert!(!cleared);
        assert!(marker_path.is_file());

        // Kill & reap sibling -> dead PID clears cleanly and removes marker!
        let mut c = guard.0.take().unwrap();
        let _ = c.kill();
        let _ = c.wait();
        let mut cleared_dead = false;
        let did_clear = clear_stale_sim_location_if_dirty_in_with(
            td.path(),
            udid,
            |p| is_process_alive(p as libc::pid_t),
            process_start_time,
            |u| {
                assert_eq!(u, udid);
                cleared_dead = true;
                Ok(())
            },
        )
        .expect("dead PID marker clears cleanly");
        assert!(did_clear && cleared_dead);
        assert!(!marker_path.exists());
    }

    // 2. PID REUSE: live current process PID paired with MISMATCHED start_tvsec MUST clear
    //    cleanly instead of reporting a false XCLOOM-SANDBOX-LOCATION-CONFLICT!
    let cur_pid = std::process::id();
    let actual_start = process_start_time(cur_pid).unwrap_or((1_700_000_000, 123));
    let stale_start = (actual_start.0.saturating_sub(120).max(1), actual_start.1);
    assert_ne!(stale_start, actual_start);
    let reuse_path =
        mark_sim_location_dirty_in_with_pid_and_start(td.path(), udid, cur_pid, Some(stale_start))
            .expect("mark reused PID");
    let mut cleared_reuse = false;
    let did_clear_reuse = clear_stale_sim_location_if_dirty_in_with(
        td.path(),
        udid,
        |_| true,
        |_| Some(actual_start),
        |u| {
            assert_eq!(u, udid);
            cleared_reuse = true;
            Ok(())
        },
    )
    .expect("reused PID with mismatched start_tvsec MUST clear cleanly without CONFLICT");
    assert!(did_clear_reuse && cleared_reuse);
    assert!(!reuse_path.exists());

    // 3. Legacy raw-UDID marker (no JSON/PID) -> clears cleanly and deletes marker.
    let legacy_path = sim_dirty_location_marker_path_in(td.path(), udid).unwrap();
    fs::write(&legacy_path, format!("{udid}\n")).unwrap();
    let mut cleared_legacy = false;
    let did_clear_legacy = clear_stale_sim_location_if_dirty_in_with(
        td.path(),
        udid,
        |_| true,
        |_| Some(actual_start),
        |_| {
            cleared_legacy = true;
            Ok(())
        },
    )
    .expect("legacy marker clears");
    assert!(did_clear_legacy && cleared_legacy);
    assert!(!legacy_path.exists());
}

#[test]
fn location_watchdog_spec_builds_generic_exec_location_clear_with_remove_on_success() {
    let udid = "DEAD0000-0000-4000-8000-000000000001";
    let marker = PathBuf::from("/tmp/DEAD0000.dirty");
    let spec = build_location_watchdog_spec(udid, &marker);
    assert_eq!(spec.target_pgid, 0);
    assert_eq!(
        spec.on_death,
        vec![WatchdogAction::Exec {
            argv: vec![
                "/usr/bin/xcrun".to_string(),
                "simctl".to_string(),
                "location".to_string(),
                udid.to_string(),
                "clear".to_string(),
            ],
            remove_file_on_success: Some(marker),
            timeout_ms: None,
        }]
    );
}

#[test]
fn in_process_self_pid_dirty_marker_recovers_when_idle_and_conflicts_when_active() {
    struct InProcGuard(String);
    impl Drop for InProcGuard {
        fn drop(&mut self) {
            unregister_in_process_location(&self.0);
        }
    }

    let td = tempfile::tempdir().expect("tempdir");
    let udid = "DEAD0000-0000-4000-8000-000000000099";
    let self_pid = std::process::id();
    let self_start = process_start_time(self_pid).unwrap_or((1_700_000_000, 42));

    // (a) Prior call in this same long-lived MCP server left a dirty marker after failing to
    //     clear (no active SimLocationGuard registered -> count == 0). Next call MUST recover
    //     instead of getting permanently stuck in XCLOOM-SANDBOX-LOCATION-CONFLICT!
    let stale_path =
        mark_sim_location_dirty_in_with_pid_and_start(td.path(), udid, self_pid, Some(self_start))
            .expect("write self-pid stale marker");
    let mut cleared_idle = false;
    let recovered = clear_stale_sim_location_if_dirty_in_with(
        td.path(),
        udid,
        |_| true,
        |_| Some(self_start),
        |u| {
            assert_eq!(u, udid);
            cleared_idle = true;
            Ok(())
        },
    )
    .expect("self-PID marker with no active in-process guard MUST recover cleanly");
    assert!(recovered && cleared_idle);
    assert!(!stale_path.exists());

    // (b) While an active in-process SimLocationGuard holds `udid` (count > 0), a concurrent
    //     in-process call MUST fail closed with XCLOOM-SANDBOX-LOCATION-CONFLICT!
    let active_path =
        mark_sim_location_dirty_in_with_pid_and_start(td.path(), udid, self_pid, Some(self_start))
            .expect("write self-pid active marker");
    register_in_process_location(udid);
    let active_guard = InProcGuard(udid.to_string());
    let mut cleared_active = false;
    let conflict_err = clear_stale_sim_location_if_dirty_in_with(
        td.path(),
        udid,
        |_| true,
        |_| Some(self_start),
        |_| {
            cleared_active = true;
            Ok(())
        },
    )
    .expect_err("active in-process guard MUST trigger XCLOOM-SANDBOX-LOCATION-CONFLICT");
    assert!(
        conflict_err
            .to_string()
            .contains("XCLOOM-SANDBOX-LOCATION-CONFLICT"),
        "expected XCLOOM-SANDBOX-LOCATION-CONFLICT, got: {conflict_err}"
    );
    assert!(!cleared_active);
    assert!(active_path.is_file());

    // Dropping the active guard decrements count back to 0 so a subsequent recovery succeeds.
    drop(active_guard);
    let mut cleared_after_drop = false;
    let recovered_after = clear_stale_sim_location_if_dirty_in_with(
        td.path(),
        udid,
        |_| true,
        |_| Some(self_start),
        |_| {
            cleared_after_drop = true;
            Ok(())
        },
    )
    .expect("recovery after active guard drops must succeed");
    assert!(recovered_after && cleared_after_drop);
    assert!(!active_path.exists());
}

#[cfg(unix)]
#[test]
fn clear_app_data_container_unlinks_escaping_and_dangling_symlinks_without_following() {
    use std::fs;
    let td = tempfile::tempdir().unwrap();
    let udid = "11111111-2222-4333-8444-555555555555";
    let container = td
        .path()
        .join("CoreSimulator/Devices")
        .join(udid)
        .join("data/Containers/Data/Application/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE");
    let docs = container.join("Documents");
    let caches = container.join("Library/Caches");
    let cookies = container.join("Library/Cookies");
    let webkit = container.join("Library/WebKit");
    let http = container.join("Library/HTTPStorages");
    let saved = container.join("Library/Saved Application State");
    for d in [&docs, &caches, &cookies, &webkit, &http, &saved] {
        fs::create_dir_all(d).unwrap();
    }
    fs::create_dir_all(docs.join("nested")).unwrap();
    fs::write(cookies.join("Cookies.binarycookies"), b"c").unwrap();
    fs::write(webkit.join("LocalStorage.sqlite"), b"w").unwrap();
    fs::write(http.join("httpstorages.sqlite"), b"h").unwrap();
    fs::write(saved.join("window.state"), b"s").unwrap();

    let outside = td.path().join("outside");
    fs::create_dir_all(outside.join("dir")).unwrap();
    fs::write(outside.join("keep.txt"), b"safe").unwrap();
    fs::write(outside.join("dir/inner.txt"), b"safe").unwrap();

    // Escaping file link, escaping directory link (nested), and a dangling link.
    std::os::unix::fs::symlink(outside.join("keep.txt"), docs.join("escape.txt")).unwrap();
    std::os::unix::fs::symlink(outside.join("dir"), docs.join("nested/escape_dir")).unwrap();
    std::os::unix::fs::symlink(outside.join("dir"), caches.join("escape_dir")).unwrap();
    std::os::unix::fs::symlink(td.path().join("missing"), caches.join("dangling")).unwrap();

    let report = clear_app_data_container_contents(udid, &container)
        .expect("symlinks inside wiped subdirectories must be unlinked, not rejected");
    assert_eq!(
        report.cleared_subdirs,
        vec![
            "Documents",
            "Library/Caches",
            "Library/Cookies",
            "Library/WebKit",
            "Library/HTTPStorages",
            "Library/Saved Application State",
        ]
    );
    for d in [&docs, &caches, &cookies, &webkit, &http, &saved] {
        assert!(d.is_dir(), "{} must be preserved", d.display());
        assert_eq!(
            fs::read_dir(d).unwrap().count(),
            0,
            "{} must be empty",
            d.display()
        );
    }
    // Link targets outside the container are untouched.
    assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"safe");
    assert_eq!(fs::read(outside.join("dir/inner.txt")).unwrap(), b"safe");

    // A wiped subdirectory that is itself a symlink still fails closed before any deletion.
    fs::write(caches.join("blob.cache"), b"cache").unwrap();
    fs::remove_dir(&docs).unwrap();
    std::os::unix::fs::symlink(&outside, &docs).unwrap();
    let err = clear_app_data_container_contents(udid, &container).unwrap_err();
    assert!(format!("{err:#}").contains("symlink"), "{err:#}");
    assert!(caches.join("blob.cache").is_file());
    assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"safe");
}
