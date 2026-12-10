use super::*;
use tempfile::TempDir;
use xcloom_test_support::PlistWriteNoSyncExt;

fn sample_report(
    content_drawn: bool,
    installed: Option<PathBuf>,
    launched: Option<&str>,
    settle_ms: u64,
) -> SimScreenshotReport {
    SimScreenshotReport {
        udid: "00000000-0000-4000-8000-0000000000A1".into(),
        path: PathBuf::from("/tmp/out.png"),
        bytes: 1234,
        display: Some(SimDisplayTarget::Primary),
        duo_both: false,
        auto_unfold: false,
        settle_ms,
        inner_path: None,
        inner_bytes: None,
        installed,
        launched: launched.map(str::to_string),
        status_bar_overridden: false,
        ui: None,
        ui_restored: None,
        status_bar_restored: false,
        warnings: Vec::new(),
        ui_ready_ms: Some(250),
        settled_ms: 400,
        settled: content_drawn,
        content_drawn,
        settle_mode: None,
        inner_settle_mode: None,
    }
}

#[test]
fn quoted_locale_launch_args_handles_standard_and_icu_suffixes() {
    let args =
        build_quoted_locale_launch_args(Some("zh_CN"), &["-tab".into(), "home".into()]).unwrap();
    assert_eq!(
        args,
        vec![
            "-AppleLanguages",
            "(\"zh-CN\")",
            "-AppleLocale",
            "zh_CN",
            "-tab",
            "home"
        ]
    );

    let icu = build_quoted_locale_launch_args(Some("en_US@rg=gbzzzz"), &[]).unwrap();
    assert_eq!(
        icu,
        vec![
            "-AppleLanguages",
            "(\"en-US\")",
            "-AppleLocale",
            "en_US@rg=gbzzzz"
        ]
    );

    assert!(build_quoted_locale_launch_args(Some("en US;bad"), &[]).is_err());
}

#[test]
fn resolve_launch_plan_validates_flags_and_handles_explicit_launch_without_info_plist() {
    let td = TempDir::new().unwrap();
    let app = td.path().join("Sample.app");
    fs::create_dir_all(&app).unwrap();
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("dev.xcloom.sample".into()),
    );
    dict.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("Sample".into()),
    );
    plist::Value::Dictionary(dict)
        .write_binary_nosync(app.join("Info.plist"))
        .unwrap();

    // --clean-install without --install is rejected
    let err = resolve_screenshot_launch_plan(None, None, true, false, &[], None).unwrap_err();
    assert!(format!("{err:#}").contains("--clean-install requires --install"));

    // --launch auto without --install is rejected
    let err =
        resolve_screenshot_launch_plan(None, Some("auto"), false, false, &[], None).unwrap_err();
    assert!(format!("{err:#}").contains("--launch auto requires --install"));

    // --install + --clean-install + --launch auto resolves bundle ID and enables uninstall & terminate
    let plan =
        resolve_screenshot_launch_plan(Some(&app), Some("auto"), true, false, &[], None).unwrap();
    assert_eq!(plan.effective_launch.as_deref(), Some("dev.xcloom.sample"));
    assert_eq!(
        plan.uninstall_bundle_id.as_deref(),
        Some("dev.xcloom.sample")
    );
    assert_eq!(plan.executable_hint.as_deref(), Some("Sample"));
    assert!(plan.terminate_before_launch);

    // Explicit --launch with --install (no --clean-install) does not fail if Info.plist is absent
    let no_plist_app = td.path().join("NoPlist.app");
    fs::create_dir_all(&no_plist_app).unwrap();
    let explicit_plan = resolve_screenshot_launch_plan(
        Some(&no_plist_app),
        Some("dev.xcloom.override"),
        false,
        false,
        &[],
        None,
    )
    .unwrap();
    assert_eq!(
        explicit_plan.effective_launch.as_deref(),
        Some("dev.xcloom.override")
    );
    assert!(explicit_plan.uninstall_bundle_id.is_none());
}

#[test]
fn duo_display_resolution_handles_secondary_alias_hinge_and_unknown_fallback_flag() {
    // Bare iPhone Duo screenshot when unknown -> cover (`primary`) + unknown_hinge=true
    let unknown =
        resolve_duo_display_target(None, false, None, None, false, true, None, None).unwrap();
    assert_eq!(unknown.display, Some(SimDisplayTarget::Primary));
    assert!(unknown.auto_selected_duo_display);
    assert!(unknown.auto_selected_unknown_hinge);

    // Bare iPhone Duo screenshot when unfolded -> inner (`primary-1`) + unknown_hinge=false
    let unfolded =
        resolve_duo_display_target(None, false, None, None, false, true, Some(180.0), None)
            .unwrap();
    assert_eq!(unfolded.display, Some(SimDisplayTarget::Primary1));
    assert!(unfolded.auto_selected_duo_display);
    assert!(!unfolded.auto_selected_unknown_hinge);

    // `--display secondary` normalizes to `primary-1` and permits `--auto-unfold`
    let sec = resolve_duo_display_target(
        Some(SimDisplayTarget::Primary1),
        false,
        None,
        None,
        true,
        true,
        None,
        None,
    )
    .unwrap();
    assert_eq!(sec.display, Some(SimDisplayTarget::Primary1));
    assert!(sec.requires_duo_device);

    // `--duo-display both --inner-out` harmonizes cleanly
    let both = resolve_duo_display_target(
        None,
        false,
        Some("both"),
        Some(Path::new("inner.png")),
        true,
        true,
        None,
        None,
    )
    .unwrap();
    assert!(both.duo_both);
    assert_eq!(both.display, None);
    assert!(both.requires_duo_device);
}

#[test]
fn ips_crash_matching_requires_exact_bundle_id_and_respects_pre_launch_snapshot_and_pid() {
    let td = TempDir::new().unwrap();
    let udid = "00000000-0000-4000-8000-0000000000A1";
    let old_ips = td.path().join("OldApp-2026.ips");
    let new_other_ips = td.path().join("OtherApp-2026.ips");
    let new_match_ips = td.path().join("TargetApp-2026.ips");

    let mk_ips = |bundle: &str, app_name: &str, pid: u32| {
        format!(
            "{{\"bundleID\":\"{bundle}\",\"app_name\":\"{app_name}\"}}\n{{\"pid\":{pid},\"procPath\":\"/Users/test/CoreSimulator/Devices/{udid}/data/Containers/Bundle/{app_name}.app/{app_name}\",\"exception\":{{\"type\":\"EXC_CRASH\",\"signal\":\"SIGABRT\"}}}}\n"
        )
    };

    // Pre-existing crash before launch must be ignored even if same bundle ID!
    fs::write(&old_ips, mk_ips("com.acme.app", "AcmeApp", 1001)).unwrap();
    let pre_snap = snapshot_ips_files_in_dir(td.path());

    // Different app sharing generic suffix `"app"` must NEVER match `com.acme.app`!
    fs::write(&new_other_ips, mk_ips("com.other.myapp", "MyApp", 2002)).unwrap();
    assert!(find_new_matching_ips_crash_in_dir(
        td.path(),
        &pre_snap,
        udid,
        "com.acme.app",
        Some("AcmeApp")
    )
    .is_none());

    // Exact matching new `.ips` IS matched with PID.
    fs::write(&new_match_ips, mk_ips("com.acme.app", "AcmeApp", 3003)).unwrap();
    let matched = find_new_matching_ips_crash_in_dir(
        td.path(),
        &pre_snap,
        udid,
        "com.acme.app",
        Some("AcmeApp"),
    )
    .expect("exact bundleID crash must match");
    assert_eq!(matched.path, new_match_ips);
    assert_eq!(matched.pid, Some(3003));

    // If launchctl proves a DIFFERENT PID (4004) is alive, ignore stale PID 3003 crash!
    let alive_other_pid = evaluate_launched_app_health(
        "com.acme.app",
        udid,
        Ok(LaunchctlAppState::Alive { pid: 4004 }),
        Some(matched.clone()),
    );
    assert!(alive_other_pid.alive);
    assert!(!alive_other_pid.app_crashed);

    // Clean exit (status 0) with NO `.ips` crash reports `app_exited = true, app_crashed = false`!
    let clean_exit = evaluate_launched_app_health(
        "com.acme.app",
        udid,
        Ok(LaunchctlAppState::Exited { status: Some(0) }),
        None,
    );
    assert!(!clean_exit.alive);
    assert!(clean_exit.app_exited);
    assert!(!clean_exit.app_crashed);
    assert_eq!(clean_exit.failure_code, Some("screenshot_app_exited"));

    // `launchctl` error records explicit `liveness_warning` instead of silent success.
    let warn_health = evaluate_launched_app_health(
        "com.acme.app",
        udid,
        Err(anyhow::anyhow!("simctl spawn failed")),
        None,
    );
    assert!(warn_health
        .liveness_warning
        .as_deref()
        .is_some_and(|w| w.contains("launchctl liveness check unavailable")));
}

#[test]
fn adaptive_retry_preserves_installed_and_respects_large_and_small_settle_ms() {
    assert_eq!(adaptive_retry_settle_ms(10_000, 1), 15_000);
    assert_eq!(adaptive_retry_settle_ms(10_000, 2), 20_000);
    // Never clamps large user `--settle-ms 60000` downward!
    assert_eq!(adaptive_retry_settle_ms(60_000, 1), 70_000);
    assert_eq!(adaptive_retry_settle_ms(60_000, 2), 80_000);
    // Bounded small increment for small explicit budgets
    assert_eq!(adaptive_retry_settle_ms(2_000, 1), 4_000);
    assert_eq!(adaptive_retry_settle_ms(2_000, 2), 6_000);

    let installed_path = PathBuf::from("/tmp/Demo.app");
    let base_req = SimScreenshotRequest {
        udid: "00000000-0000-4000-8000-0000000000A1".into(),
        out: PathBuf::from("/tmp/out.png"),
        install: Some(installed_path.clone()),
        launch: Some("dev.xcloom.demo".into()),
        settle_ms: Some(60_000),
        ..Default::default()
    };

    let mut seen_settles = Vec::new();
    let outcome = execute_screenshot_loop_with(
        &base_req,
        MAX_CONTENT_DRAWN_RETRIES,
        false,
        |req| {
            let ms = req.settle_ms.unwrap_or(10_000);
            seen_settles.push(ms);
            Ok(sample_report(
                seen_settles.len() >= 2,
                req.install.clone(),
                req.launch.as_deref(),
                ms,
            ))
        },
        |udid, bid| {
            evaluate_launched_app_health(
                bid,
                udid,
                Ok(LaunchctlAppState::Alive { pid: 12345 }),
                None,
            )
        },
    )
    .unwrap();
    assert!(outcome.is_ok());
    assert_eq!(outcome.retry_count, 1);
    assert_eq!(seen_settles, vec![60_000, 70_000]);
    assert_eq!(
        outcome.report.installed,
        Some(installed_path),
        "installed path must be preserved across adaptive retries"
    );
    let doc = build_screenshot_json_document(&outcome).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["retry_count"], 1);
}

#[test]
fn uninstall_error_classifier_distinguishes_not_installed_from_real_failures() {
    assert!(is_uninstall_not_installed_error(
        "An error was encountered processing the command: application is not installed"
    ));
    assert!(!is_uninstall_not_installed_error(
        "Invalid device: 00000000-0000-0000-0000-000000000000"
    ));
    assert!(!is_uninstall_not_installed_error(
        "Unable to lookup in current state: Shutdown"
    ));
}

#[test]
fn absolutizes_screenshot_request_paths_and_emits_driver_in_json_document() {
    let base = SimScreenshotRequest {
        udid: "550e8400-e29b-41d4-a716-446655440000".into(),
        out: PathBuf::from("shots/cover.png"),
        inner_out: Some(PathBuf::from("shots/inner.png")),
        install: Some(PathBuf::from("build/App.app")),
        ..Default::default()
    };
    let abs = absolutize_screenshot_request(&base, Path::new("/work/project"));
    assert_eq!(abs.out, PathBuf::from("/work/project/shots/cover.png"));
    assert_eq!(
        abs.inner_out,
        Some(PathBuf::from("/work/project/shots/inner.png"))
    );
    assert_eq!(
        abs.install,
        Some(PathBuf::from("/work/project/build/App.app"))
    );

    let mut outcome = HardenedScreenshotOutcome {
        report: sample_report(true, None, None, 1500),
        driver: Some("simulator_daemon"),
        retry_count: 0,
        app_crashed: false,
        app_exited: false,
        crash_path: None,
        liveness_warning: None,
        failure_code: None,
        failure_message: None,
    };
    let doc = build_screenshot_json_document(&outcome).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["driver"], "simulator_daemon");

    outcome.driver = Some("native_in_process");
    let doc2 = build_screenshot_json_document(&outcome).unwrap();
    assert_eq!(doc2["driver"], "native_in_process");
}
