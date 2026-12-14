use super::*;
use std::cell::Cell;
use xcloom_sim::{KeptCategory, SlimPlanSummary};

#[test]
fn run_lease_request_carries_the_app_plan_unless_stock() {
    let plan = xcloom_sim::AppSlimPlan {
        mode: "app_bundle".into(),
        kept_categories: vec![KeptCategory {
            id: "widgets".into(),
            reasons: vec!["Demo.app: links WidgetKit.framework".into()],
        }],
        disabled_categories: vec!["icloud".into()],
        ..Default::default()
    };
    let req = build_run_lease_request(
        "sim",
        Some("27.1"),
        None,
        true,
        Some(plan.clone()),
        900,
        None,
    );
    assert_eq!(req.device_query, "iPhone");
    assert_eq!(req.runtime_filter.as_deref(), Some("27.1"));
    assert_eq!(req.slim_plan.as_ref(), Some(&plan));
    assert!(req.slim);
    // `--stock` drops the plan; the old entry point still leases with the default profile.
    let stock = build_run_lease_request("sim", None, None, false, Some(plan), 900, None);
    assert!(!stock.slim && stock.slim_plan.is_none());
    let default = build_run_lease_request("iPhone 17", None, None, true, None, 900, None);
    assert!(default.slim && default.slim_plan.is_none());
    assert_eq!(default.device_query, "iPhone 17");
}

#[test]
fn a_slim_mismatch_names_the_command_that_fixes_it() {
    let mut lease = sample_lease("SIM-HELD-1", 0, true, None);
    lease.token = xcloom_sim::lease::LeaseToken::parse("tok123").unwrap();
    // Stock wanted: release with the token, lease the same device stock with the same token.
    let cmd = release_command(&lease, false, &[]);
    assert_eq!(
        cmd,
        "xcloom sim lease --release SIM-HELD-1 --lease-token tok123 && xcloom sim lease --device-type SIM-HELD-1 --stock --ttl-only --ttl-secs 1000 --lease-token tok123"
    );
    // Slim, but keeping what the app needs; an owner-process lease has no --ttl-only.
    let mut owned = lease.clone();
    owned.owner_pid = 4242;
    assert_eq!(
        release_command(&owned, true, &["maps_bg", "widgets"]),
        "xcloom sim lease --release SIM-HELD-1 --lease-token tok123 && xcloom sim lease --device-type SIM-HELD-1 --keep-category maps_bg,widgets --lease-token tok123"
    );
    // Every flag in it parses.
    for part in cmd.split(" && ") {
        let argv: Vec<&str> = part.split_whitespace().collect();
        <crate::Cli as clap::Parser>::try_parse_from(argv).unwrap();
    }
}

fn sample_lease(
    udid: &str,
    owner_pid: u32,
    slim: bool,
    slim_plan: Option<SlimPlanSummary>,
) -> SimLease {
    SimLease {
        udid: udid.to_string(),
        device_name: "iPhone 17 Pro".to_string(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-26-0".to_string(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid,
        owner_start_time: None,
        acquired_at_epoch_secs: 1000,
        heartbeat_at_epoch_secs: 1000,
        expires_at_epoch_secs: 2000,
        ttl_secs: 1000,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim,
        slim_plan,
        ..SimLease::default()
    }
}

fn sample_booted_device(udid: &str) -> SimulatorDevice {
    SimulatorDevice {
        udid: udid.to_string(),
        name: "iPhone 17 Pro".to_string(),
        state: "Booted".to_string(),
        is_available: true,
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-26-0".to_string(),
        platform_family: SimPlatformFamily::Ios,
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro".to_string(),
    }
}

#[test]
fn finish_with_keep_shuts_down_booted_sim_when_lease_transfer_fails() {
    let lease = sample_lease("SIM-BOOTED-1", std::process::id(), true, None);
    let id = Caller::Token(xcloom_sim::LeaseToken::generate());
    let sess = TestSimSession {
        udid: lease.udid.clone(),
        device_name: Some(lease.device_name.clone()),
        runtime: Some(lease.runtime.clone()),
        booted_by_us: true,
        boot_backend: "sim-boot".to_string(),
        slim_plan: None,
        slim: true,
        ownership: Ownership::Lease(id),
    };
    let released_with_shutdown = Cell::new(None);
    let err = sess
        .finish_with_keep_with(
            false,
            true,
            || Some(4242),
            |_, _, _, _| bail!("mock lease transfer failure"),
            |_, shutdown, _| {
                released_with_shutdown.set(Some(shutdown));
                Ok(ReleaseOutcome {
                    udid: "SIM-BOOTED-1".into(),
                    released: true,
                    shut_down: shutdown,
                    kept_running_reason: None,
                    ..Default::default()
                })
            },
            |_, _, _| unreachable!(),
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap_err();
    assert_eq!(
        released_with_shutdown.get(),
        Some(true),
        "booted simulator must be shut down before returning transfer error"
    );
    assert!(format!("{err:#}").contains("mock lease transfer failure"));
    assert!(format!("{err:#}").contains("shut down simulator"));

    // Non-booted simulator (already booted before our run) must NOT be shut down on failure.
    let non_booted = TestSimSession {
        udid: "SIM-EXISTING-2".into(),
        device_name: Some("iPhone 17 Pro".into()),
        runtime: Some("iOS.27.3".into()),
        booted_by_us: false,
        boot_backend: "already-booted".to_string(),
        slim_plan: None,
        slim: false,
        ownership: Ownership::Lease(Caller::Pid(lease.owner_pid)),
    };
    let released_existing = Cell::new(None);
    let err2 = non_booted
        .finish_with_keep_with(
            false,
            true,
            || None,
            |_, _, _, _| unreachable!(),
            |_, shutdown, _| {
                released_existing.set(Some(shutdown));
                Ok(ReleaseOutcome {
                    udid: "SIM-EXISTING-2".into(),
                    released: true,
                    shut_down: false,
                    kept_running_reason: None,
                    ..Default::default()
                })
            },
            |_, _, _| unreachable!(),
            |_| panic!("must not shut down simulator not booted by us"),
            |_| Ok(()),
        )
        .unwrap_err();
    assert_eq!(released_existing.get(), Some(false));
    assert!(format!("{err2:#}").contains("no long-lived parent process"));
}

#[test]
fn warm_caller_owned_sim_checks_slim_and_slim_plan_compatibility() {
    let dev = sample_booted_device("SIM-WARM-1");
    let warm_slim_plan = SlimPlanSummary {
        mode: "app_bundle".into(),
        target_path: None,
        kept_categories: vec![KeptCategory {
            id: "storekit".into(),
            reasons: vec!["StoreKit".into()],
        }],
        disabled_categories: vec!["push".into(), "mapkit".into()],
        disabled_daemon_count: 10,
        analysis_ms: 5,
    };
    let live_pid = std::process::id();
    let slim_lease = sample_lease("SIM-WARM-1", live_pid, true, Some(warm_slim_plan));

    // 1. `--stock` (requested_slim = false) must NOT adopt a warm slim simulator.
    let for_stock = find_warm_caller_owned_sim_with_slim(
        None,
        None,
        false,
        None,
        1100,
        &Caller::Pid(live_pid),
        || Ok(vec![dev.clone()]),
        |_| Ok(Some(slim_lease.clone())),
    )
    .unwrap();
    assert!(for_stock.is_none(), "--stock must reject a warm slim sim");

    // 2. App needing `push` (disabled on warm slim sim) must NOT reuse it.
    let push_plan = AppSlimPlan {
        mode: "app_bundle".into(),
        kept_categories: vec![KeptCategory {
            id: "push".into(),
            reasons: vec!["aps-environment".into()],
        }],
        disabled_categories: vec!["mapkit".into()],
        ..Default::default()
    };
    let mismatched = find_warm_caller_owned_sim_with_slim(
        None,
        None,
        true,
        Some(&push_plan),
        1100,
        &Caller::Pid(live_pid),
        || Ok(vec![dev.clone()]),
        |_| Ok(Some(slim_lease.clone())),
    )
    .unwrap();
    assert!(
        mismatched.is_none(),
        "warm sim that disabled a required category must be rejected"
    );

    // 3. App needing only `storekit` (kept by warm slim sim) reuses it cleanly.
    let compat_plan = AppSlimPlan {
        mode: "app_bundle".into(),
        kept_categories: vec![KeptCategory {
            id: "storekit".into(),
            reasons: vec!["StoreKit".into()],
        }],
        disabled_categories: vec!["push".into(), "mapkit".into()],
        ..Default::default()
    };
    let mut matched = find_warm_caller_owned_sim_with_slim(
        None,
        None,
        true,
        Some(&compat_plan),
        1100,
        &Caller::Pid(live_pid),
        || Ok(vec![dev]),
        |_| Ok(Some(slim_lease.clone())),
    )
    .unwrap()
    .expect("compatible warm slim sim should be reused");
    assert_eq!(matched.udid, "SIM-WARM-1");
    matched.disarm();
}

#[test]
fn skip_warm_caller_lease_isolates_stock_rerun_from_preexisting_warm_stock_sim() {
    let live_pid = std::process::id();
    let warm_stock_dev = sample_booted_device("SIM-CALLER-WARM-STOCK");
    let warm_stock_lease = sample_lease("SIM-CALLER-WARM-STOCK", live_pid, false, None);
    let fresh_stock_lease = sample_lease("SIM-FRESH-STOCK-PASS2", live_pid, false, None);

    // 1. Default (`skip_warm_caller_lease = false`) reuses caller's warm stock simulator.
    let mut reused = lease_sim_for_test_with(
        TestSimLeaseParams {
            explicit_udid: "",
            device_type: Some("iPhone 17 Pro"),
            runtime_filter: Some("iOS.26.0"),
            min_os: None,
            effective_slim: false,
            slim_plan: None,
            skip_warm_caller_lease: false,
        },
        1100,
        &Caller::Pid(live_pid),
        || Ok(vec![warm_stock_dev.clone()]),
        |_| Ok(Some(warm_stock_lease.clone())),
        |_| panic!("should have reused warm stock lease when skip_warm_caller_lease=false"),
    )
    .unwrap();
    assert_eq!(reused.udid, "SIM-CALLER-WARM-STOCK");
    assert!(reused.is_caller_owned());
    reused.disarm();

    // 2. Pass-2 stock rerun (`skip_warm_caller_lease = true`) bypasses caller's warm stock
    //    simulator and leases a fresh Shutdown simulator from the pool, clearing slim_plan.
    let mut captured_req: Option<LeaseRequest> = None;
    let fresh = lease_sim_for_test_with(
        TestSimLeaseParams {
            explicit_udid: "",
            device_type: Some("iPhone 17 Pro"),
            runtime_filter: Some("iOS.26.0"),
            min_os: None,
            effective_slim: false,
            slim_plan: Some(AppSlimPlan::default()),
            skip_warm_caller_lease: true,
        },
        1100,
        &Caller::Pid(live_pid),
        || Ok(vec![warm_stock_dev.clone()]),
        |_| Ok(Some(warm_stock_lease.clone())),
        |req| {
            captured_req = Some(req.clone());
            Ok(fresh_stock_lease.clone())
        },
    )
    .unwrap();
    let req = captured_req.expect("pool_lease must be called when skipping warm caller lease");
    assert!(!req.slim);
    assert!(req.slim_plan.is_none());
    assert!(!req.adopt_booted);
    assert_eq!(req.device_query, "iPhone 17 Pro");
    assert_eq!(req.runtime_filter.as_deref(), Some("iOS.26.0"));
    assert_eq!(fresh.udid, "SIM-FRESH-STOCK-PASS2");
    assert!(!fresh.is_caller_owned());

    // Shutting down pass 2 (`strict = true`) releases only the fresh temporary lease and never
    // touches `SIM-CALLER-WARM-STOCK`.
    let released_udid = std::cell::RefCell::new(String::new());
    let rep = fresh
        .finish_with_keep_with(
            true,
            false,
            || None,
            |_, _, _, _| unreachable!(),
            |u, shutdown, _| {
                *released_udid.borrow_mut() = u.to_string();
                assert!(shutdown);
                Ok(ReleaseOutcome {
                    udid: u.to_string(),
                    released: true,
                    shut_down: true,
                    kept_running_reason: None,
                    ..Default::default()
                })
            },
            |_, _, _| panic!("must never release caller-owned warm simulator"),
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(released_udid.borrow().as_str(), "SIM-FRESH-STOCK-PASS2");
    assert_eq!(rep.device_name.as_deref(), Some("iPhone 17 Pro"));
    assert_eq!(
        rep.runtime.as_deref(),
        Some("com.apple.CoreSimulator.SimRuntime.iOS-26-0")
    );
    assert!(!rep.slim);
}

#[test]
fn from_boot_counts_preboot_slim_when_slim_plan_is_none() {
    let dev = sample_booted_device("SIM-PREBOOT-1");
    let rep = BootReport {
        udid: dev.udid.clone(),
        already_booted: false,
        boot_backend: "xcrun_simctl_boot".into(),
        preboot_slim_applied: true,
        slim_plan: None,
        slim: None,
        ..Default::default()
    };
    let mut sess = TestSimSession::from_boot(&dev, &rep);
    assert!(
        sess.slim,
        "preboot_slim_applied=true with slim_plan=None must mark session as slim"
    );
    assert_eq!(sess.device_name.as_deref(), Some("iPhone 17 Pro"));
    assert_eq!(
        sess.runtime.as_deref(),
        Some("com.apple.CoreSimulator.SimRuntime.iOS-26-0")
    );
    sess.disarm();
}

#[test]
fn resolve_effective_test_slim_honors_no_slim_even_with_malformed_boot_cmd() {
    let mut env = xcloom_test_support::EnvGuard::new();
    env.set("XCLOOM_SIM_NO_SLIM", "1");
    env.set(
        "XCLOOM_SIM_BOOT_CMD",
        "[\"/nonexistent/missing-placeholder\"]",
    );
    assert!(
        !resolve_effective_test_slim(true),
        "XCLOOM_SIM_NO_SLIM=1 must force stock even when XCLOOM_SIM_BOOT_CMD is invalid"
    );
    env.remove("XCLOOM_SIM_NO_SLIM");
    assert!(resolve_effective_test_slim(true));
    assert!(!resolve_effective_test_slim(false));
}
