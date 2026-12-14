use super::*;

#[test]
fn parse_launchctl_app_status_detects_running_exited_and_missing() {
    let sample = "\
PID\tStatus\tLabel\n\
-\t0\tcom.apple.mobile.installd\n\
42119\t0\tUIKitApplication:dev.xcloom.healthy[abc1][rb-legacy]\n\
-\t-5\tUIKitApplication:dev.xcloom.crashy[def2][rb-legacy]\n\
-\t2\tapplication.dev.xcloom.exited.9912.9913\n";

    assert_eq!(
        parse_launchctl_app_status(sample, "dev.xcloom.healthy"),
        LaunchctlAppStatus::Running { pid: 42119 }
    );
    assert_eq!(
        parse_launchctl_app_status(sample, "dev.xcloom.crashy"),
        LaunchctlAppStatus::Exited { status: -5 }
    );
    assert_eq!(
        parse_launchctl_app_status(sample, "dev.xcloom.exited"),
        LaunchctlAppStatus::Exited { status: 2 }
    );
    assert_eq!(
        parse_launchctl_app_status(sample, "dev.xcloom.other"),
        LaunchctlAppStatus::NotListed
    );
}

#[test]
fn discover_matching_dsym_and_snapshot_ips_diff() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("SmokeApp.app");
    let dsym = td.path().join("SmokeApp.app.dSYM");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&dsym).unwrap();
    assert_eq!(discover_matching_dsym(&app, "SmokeApp"), Some(dsym));

    let diag = td.path().join("diag");
    fs::create_dir_all(&diag).unwrap();
    let old_ips = diag.join("SmokeApp-2026-01-01.ips");
    fs::write(&old_ips, "{}\n{}").unwrap();
    let before = snapshot_ips_files(&diag);

    assert!(find_new_matching_ips(&diag, &before, "SmokeApp", "dev.xcloom.smoke").is_none());

    let new_ips = diag.join("SmokeApp-2026-11-21.ips");
    fs::write(&new_ips, "{\"app_name\":\"SmokeApp\"}\n{}").unwrap();
    assert_eq!(
        find_new_matching_ips(&diag, &before, "SmokeApp", "dev.xcloom.smoke"),
        Some(new_ips)
    );

    // Unrelated crash whose filename contains a generic bundle-ID suffix ("app") must NOT match!
    let diag2 = td.path().join("diag2");
    fs::create_dir_all(&diag2).unwrap();
    let before2 = snapshot_ips_files(&diag2);
    let unrelated = diag2.join("OtherHelperApp-2026-11-21.ips");
    fs::write(
            &unrelated,
            "{\"app_name\":\"OtherHelperApp\"}\n{\"procName\":\"OtherHelperApp\",\"bundleID\":\"com.other.helper\"}\n",
        )
        .unwrap();
    assert!(
        find_new_matching_ips(&diag2, &before2, "RealTarget", "com.acme.app").is_none(),
        "generic bid_short substring 'app' must never match unrelated crash reports"
    );

    // Matching by parsed JSON bundleID or procName works even with a different filename prefix.
    let by_bid = diag2.join("Crash-0001.ips");
    fs::write(
        &by_bid,
        "{\"bug_type\":\"309\"}\n{\"procName\":\"Helper\",\"bundleID\":\"com.acme.app\"}\n",
    )
    .unwrap();
    assert_eq!(
        find_new_matching_ips(&diag2, &before2, "RealTarget", "com.acme.app"),
        Some(by_bid.clone())
    );
    fs::remove_file(&by_bid).unwrap();

    let by_proc = diag2.join("Crash-0002.ips");
    fs::write(
        &by_proc,
        "{\"bug_type\":\"309\"}\n{\"procName\":\"RealTarget\",\"bundleID\":\"com.other.id\"}\n",
    )
    .unwrap();
    assert_eq!(
        find_new_matching_ips(&diag2, &before2, "RealTarget", "com.acme.app"),
        Some(by_proc)
    );
}

#[test]
fn symbolicate_smoke_crash_demangles_swift_frames_and_extracts_exception() {
    let td = tempfile::tempdir().unwrap();
    let ips_path = td.path().join("CrashApp-2026-11-21.ips");
    let ips_v2 = concat!(
        r#"{"app_name":"CrashApp","timestamp":"2026-11-21 10:00:00 +0000"}"#,
        "\n",
        r#"{
              "procName": "CrashApp",
              "faultingThread": 0,
              "exception": {
                "type": "EXC_BREAKPOINT",
                "signal": "SIGTRAP",
                "subtype": "Swift runtime failure: xcloom_smoke_boom"
              },
              "usedImages": [
                {
                  "base": 4294967296,
                  "size": 65536,
                  "uuid": "11111111-2222-3333-4444-555555555555",
                  "name": "CrashApp"
                }
              ],
              "threads": [
                {
                  "triggered": true,
                  "queue": "com.apple.main-thread",
                  "frames": [
                    {
                      "imageIndex": 0,
                      "imageOffset": 4096,
                      "symbol": "$s8CrashApp14triggerBoomNowyyF",
                      "symbolLocation": 12,
                      "sourceFile": "AppDelegate.swift",
                      "sourceLine": 42
                    }
                  ]
                }
              ]
            }"#
    );
    fs::write(&ips_path, ips_v2).unwrap();

    let sym = symbolicate_smoke_crash(&ips_path, None, None).unwrap();
    assert_eq!(sym.app_name, "CrashApp");
    assert!(sym.exception_type.contains("EXC_BREAKPOINT"));
    assert!(sym.exception_type.contains("SIGTRAP"));
    assert_eq!(sym.faulting_thread, Some(0));
    assert_eq!(sym.frames.len(), 1);
    assert!(
        sym.frames[0].symbol.contains("triggerBoomNow"),
        "expected demangled Swift symbol, got: {:?}",
        sym.frames[0]
    );
    assert_eq!(sym.frames[0].file.as_deref(), Some("AppDelegate.swift"));
    assert_eq!(sym.frames[0].line, Some(42));
}

#[test]
fn format_smoke_human_summary_includes_verdict_and_frames() {
    let rep = SmokeRunReport {
        ok: false,
        launched: true,
        crashed: true,
        content_drawn: true,
        exit_status: Some(-5),
        first_frame_png: Some(PathBuf::from("/tmp/frame.png")),
        logs: vec!["Fatal error: xcloom_smoke_boom".into()],
        crash_report_path: Some(PathBuf::from("/tmp/App.ips")),
        exception_type: Some("EXC_BREAKPOINT — SIGTRAP".into()),
        symbolicated_frames: vec![SmokeCrashFrame {
            index: 0,
            image: "App".into(),
            symbol: "App.triggerBoomNow() -> ()".into(),
            offset: 12,
            file: Some("App.swift".into()),
            line: Some(19),
            resolved: true,
            formatted: "#0  App App.triggerBoomNow() -> () + 12 (App.swift:19)".into(),
        }],
        elapsed_ms: 1420,
        simulator: SmokeSimulatorInfo {
            udid: "550E8400-E29B-41D4-A716-446655440000".into(),
            boot_backend: "xcrun_simctl_boot".into(),
            slim_plan: None,
            slim_source: None,
        },
        bundle_id: "dev.xcloom.app".into(),
        app_path: PathBuf::from("/tmp/App.app"),
        dsym_path: None,
        engine: "direct".into(),
        engine_fallback_reason: None,
    };
    let text = format_smoke_human_summary(&rep);
    assert!(text.contains("CRASHED"));
    let blank = SmokeRunReport {
        crashed: false,
        content_drawn: false,
        ..rep.clone()
    };
    assert!(format_smoke_human_summary(&blank).contains("[NO CONTENT]"));
    assert!(text.contains("EXC_BREAKPOINT"));
    assert!(text.contains("App.swift:19"));

    // External `sim-boot` leaves `slim_plan` as `None` (never emitting unapplied XCLoom counts).
    let sim_boot_info = SmokeSimulatorInfo {
        udid: "550E8400-E29B-41D4-A716-446655440000".into(),
        boot_backend: "sim-boot".into(),
        slim_plan: None,
        slim_source: None,
    };
    let json = serde_json::to_string(&sim_boot_info).unwrap();
    assert!(!json.contains("slim_plan"));
    assert!(!json.contains("slim_source"));
}

/// The smoke simulator reports where its slim plan came from; an app the analyzer cannot
/// read leases with the default profile (reported as `default`) instead of failing the run.
#[test]
fn smoke_reports_the_slim_source_and_survives_an_unreadable_app() {
    let td = tempfile::tempdir().unwrap();
    let gone = td.path().join("Gone.app");
    let resolved = xcloom_sim::resolve_slim_plan(xcloom_sim::SlimPlanInputs::for_app(&gone, false));
    assert_eq!(resolved.source, xcloom_sim::SlimPlanSource::Default);
    assert!(resolved.plan.is_none() && resolved.warnings.len() == 1);
    let info = SmokeSimulatorInfo {
        udid: "550E8400-E29B-41D4-A716-446655440000".into(),
        boot_backend: "sim-boot".into(),
        slim_plan: None,
        slim_source: Some(resolved.source),
    };
    let doc = serde_json::to_value(&info).unwrap();
    assert_eq!(doc["slim_source"]["source"], "default");
    let stock = xcloom_sim::resolve_slim_plan(xcloom_sim::SlimPlanInputs::for_app(&gone, true));
    assert_eq!(stock.source, xcloom_sim::SlimPlanSource::Flags);
    assert!(stock.warnings.is_empty(), "--stock reads nothing");
}

#[test]
fn resolve_smoke_sim_lease_target_honors_cli_and_repo_sim_defaults() {
    use clap::Parser;
    use xcloom_core::config::{SimRepoConfig, XCLoomRepoConfig};

    let cli = crate::Cli::try_parse_from([
        "xcloom",
        "run",
        "--smoke",
        "--device-type",
        "iphone-duo",
        "--runtime",
        "27.3",
        "--min-os",
        "27.0",
        "--stock",
    ])
    .unwrap();
    let crate::Commands::Run(args) = cli.cmd else {
        panic!("expected Run command");
    };
    let target = resolve_smoke_sim_lease_target(&args, None).unwrap();
    assert_eq!(target.udid, None);
    assert_eq!(target.device_type.as_deref(), Some("iphone-duo"));
    assert_eq!(target.runtime.as_deref(), Some("27.3"));
    assert_eq!(target.min_os.as_deref(), Some("27.0"));
    assert!(target.stock);

    // Unset CLI flags inherit `.xcloom.json` `sim` defaults.
    let cli_def = crate::Cli::try_parse_from(["xcloom", "run", "--smoke"]).unwrap();
    let crate::Commands::Run(def_args) = cli_def.cmd else {
        panic!("expected Run command");
    };
    let cfg = XCLoomRepoConfig {
        sim: SimRepoConfig {
            device_type: Some("ipad".into()),
            runtime: Some("27.1".into()),
            min_os: Some("26.0".into()),
            stock: true,
        },
        ..Default::default()
    };
    let merged = resolve_smoke_sim_lease_target(&def_args, Some(&cfg)).unwrap();
    assert_eq!(merged.device_type.as_deref(), Some("ipad"));
    assert_eq!(merged.runtime.as_deref(), Some("27.1"));
    assert_eq!(merged.min_os.as_deref(), Some("26.0"));
    assert!(merged.stock);

    // Non-smoke `--app` is rejected by clap `requires = "smoke"`.
    assert!(crate::Cli::try_parse_from(["xcloom", "run", "--app", "/tmp/Demo.app"]).is_err());
    assert!(crate::Cli::try_parse_from(["xcloom", "run", "--screenshot", "/tmp/out.png"]).is_err());
    assert!(crate::Cli::try_parse_from(["xcloom", "run", "--smoke-timeout-secs", "15"]).is_err());
}
