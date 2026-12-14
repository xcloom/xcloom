use super::*;

const TOKEN_A: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
const TOKEN_B: &str = "0f9e8d7c6b5a49382716f5e4d3c2b1a0";

fn token(raw: &str) -> Caller {
    Caller::Token(xcloom_sim::lease::LeaseToken::parse(raw).unwrap())
}

/// `(explicit token, XCLOOM_SIM_LEASE_TOKEN, hot-session token, callers tried)`.
type WarmCallerRow = (
    Option<&'static str>,
    Option<&'static str>,
    Option<&'static str>,
    Vec<Caller>,
);

#[test]
fn warm_callers_try_explicit_env_then_hot_session_then_this_process() {
    let pid = 4242;
    let rows: Vec<WarmCallerRow> = vec![
        // An explicit or environment token is the only caller, as for `xcloom test`.
        (
            Some(TOKEN_A),
            Some(TOKEN_B),
            Some(TOKEN_B),
            vec![token(TOKEN_A)],
        ),
        (None, Some(TOKEN_A), Some(TOKEN_B), vec![token(TOKEN_A)]),
        // Without one, the token `xcloom run` kept, then this process and its ancestors.
        (
            None,
            None,
            Some(TOKEN_B),
            vec![token(TOKEN_B), Caller::Pid(pid)],
        ),
        (None, None, None, vec![Caller::Pid(pid)]),
        // An unreadable hot-session token is skipped, not an error.
        (None, None, Some("not a token!"), vec![Caller::Pid(pid)]),
        (None, None, Some("  "), vec![Caller::Pid(pid)]),
    ];
    for (explicit, env, hot, want) in rows {
        assert_eq!(
            warm_callers(explicit, env, hot, pid).unwrap(),
            want,
            "explicit={explicit:?} env={env:?} hot={hot:?}"
        );
    }
    // A malformed explicit token fails closed like `xcloom test --lease-token`.
    assert!(warm_callers(Some("bad token!"), None, None, pid).is_err());
}

#[test]
fn main_sim_source_looks_for_a_warm_simulator_unless_udid_names_one() {
    for (udid, want) in [
        (None, MainSimSource::WarmThenLease),
        (Some(""), MainSimSource::WarmThenLease),
        (Some("  "), MainSimSource::WarmThenLease),
        (
            Some("5D5E0C47-1B1B-4C2B-9C46-3F0A5E2E7A10"),
            MainSimSource::Explicit,
        ),
        (Some("iPhone 17"), MainSimSource::Explicit),
    ] {
        assert_eq!(main_sim_source(udid), want, "{udid:?}");
    }
}

#[test]
fn compact_sim_target_reuses_an_se_model_or_the_named_simulator() {
    let opts = MatrixOptions {
        runtime: Some("27.0".into()),
        min_os: Some("26.0".into()),
        ..Default::default()
    };
    let t = compact_sim_target(&opts);
    assert_eq!(t.device_type.as_deref(), Some("iphone-se"));
    assert_eq!(t.udid, None);
    assert_eq!(t.runtime.as_deref(), Some("27.0"));
    assert_eq!(t.min_os.as_deref(), Some("26.0"));
    assert!(!t.stock);

    let named = MatrixOptions {
        compact_udid: Some("5D5E0C47-1B1B-4C2B-9C46-3F0A5E2E7A10".into()),
        runtime: Some("27.0".into()),
        stock: true,
        ..Default::default()
    };
    let t = compact_sim_target(&named);
    assert_eq!(
        t.udid.as_deref(),
        Some("5D5E0C47-1B1B-4C2B-9C46-3F0A5E2E7A10")
    );
    assert_eq!((t.device_type, t.runtime), (None, None));
    assert!(t.stock);
}

#[test]
fn keep_sim_is_refused_for_sweeps_over_several_simulators() {
    let base = MatrixOptions {
        keep_sim: true,
        ..Default::default()
    };
    assert!(validate_keep_sim(&base).is_ok());
    let parallel = MatrixOptions {
        parallel: 2,
        ..base.clone()
    };
    let err = validate_keep_sim(&parallel).unwrap_err().to_string();
    assert!(err.contains("--parallel 2"), "{err}");
    let devices = MatrixOptions {
        devices: vec!["iphone-se".into(), "ipad".into()],
        ..base.clone()
    };
    assert!(validate_keep_sim(&devices).is_err());
    // Without --keep-sim nothing is checked.
    let plain = MatrixOptions {
        keep_sim: false,
        ..parallel
    };
    assert!(validate_keep_sim(&plain).is_ok());
}

#[test]
fn keep_sim_holds_only_after_a_completed_capture() {
    let done: Result<()> = Ok(());
    let failed: Result<()> = Err(anyhow::anyhow!("probe timed out"));
    assert!(keep_after_capture(true, &done));
    assert!(
        !keep_after_capture(true, &failed),
        "a failed or canceled capture"
    );
    assert!(!keep_after_capture(false, &done));
    assert!(!keep_after_capture(false, &failed));
}

#[test]
fn capture_and_release_errors_are_both_reported() {
    let kept = Ok(Some("kept warm".to_string()));
    assert_eq!(
        capture_with_release(Ok(3), kept).unwrap(),
        (3, Some("kept warm".to_string()))
    );
    let err = capture_with_release(Ok(3), Err(anyhow::anyhow!("shutdown failed")))
        .unwrap_err()
        .to_string();
    assert!(err.contains("shutdown failed"), "{err}");
    let err =
        capture_with_release::<()>(Err(anyhow::anyhow!("probe timed out")), Ok(None)).unwrap_err();
    assert!(format!("{err:#}").contains("probe timed out"));
    let both = capture_with_release::<()>(
        Err(anyhow::anyhow!("probe timed out")),
        Err(anyhow::anyhow!("shutdown failed")),
    )
    .unwrap_err();
    let text = format!("{both:#}");
    assert!(
        text.contains("probe timed out") && text.contains("shutdown failed"),
        "{text}"
    );
}

/// The status bar goes back before the session ends (and may shut the simulator down).
#[test]
fn session_hold_restores_before_it_ends() {
    use std::cell::RefCell;
    use std::rc::Rc;
    struct Noted(&'static str, Rc<RefCell<Vec<&'static str>>>);
    impl Drop for Noted {
        fn drop(&mut self) {
            self.1.borrow_mut().push(self.0);
        }
    }
    let log = Rc::new(RefCell::new(Vec::new()));
    drop(SessionHold {
        scope: Noted("scope restored", log.clone()),
        session: Noted("session ended", log.clone()),
    });
    assert_eq!(*log.borrow(), ["scope restored", "session ended"]);
}

fn ttl_lease(udid: &str, token: &str) -> SimLease {
    SimLease {
        udid: udid.into(),
        token: xcloom_sim::lease::LeaseToken::parse(token).unwrap(),
        owner_pid: 0,
        acquired_at_epoch_secs: 1000,
        heartbeat_at_epoch_secs: 1000,
        expires_at_epoch_secs: 2000,
        ttl_secs: 1000,
        booted_by_xcloom: true,
        ..SimLease::default()
    }
}

const UDID: &str = "5D5E0C47-1B1B-4C2B-9C46-3F0A5E2E7A10";

#[test]
fn an_explicit_udid_under_a_live_lease_goes_through_the_holder_check() {
    let lease = ttl_lease(UDID, TOKEN_A);
    // Held by the caller, or by someone else: both are checked, neither is leased afresh.
    assert!(explicit_udid_is_held(Some(&lease), &token(TOKEN_A), 1500));
    assert!(explicit_udid_is_held(Some(&lease), &token(TOKEN_B), 1500));
    // No lease, or an expired one: a fresh lease for this run.
    assert!(!explicit_udid_is_held(None, &token(TOKEN_A), 1500));
    assert!(!explicit_udid_is_held(Some(&lease), &token(TOKEN_A), 2500));
}

fn booted(udid: &str) -> xcloom_sim::SimulatorDevice {
    xcloom_sim::SimulatorDevice {
        udid: udid.into(),
        name: "iPhone 17".into(),
        state: "Booted".into(),
        is_available: true,
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
        platform_family: xcloom_sim::SimPlatformFamily::Ios,
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".into(),
    }
}

#[test]
fn an_explicit_udid_held_by_the_caller_is_reused_and_another_token_fails_closed() {
    let lease = ttl_lease(UDID, TOKEN_A);
    let no_pool = |_: &xcloom_sim::LeaseRequest| -> Result<SimLease> {
        panic!("a held simulator is never leased again")
    };
    let mine = acquire_sim_for_xcodebuild_test_with(
        UDID,
        true,
        None,
        1500,
        &token(TOKEN_A),
        || Ok(vec![booted(UDID)]),
        |_| Ok(Some(lease.clone())),
        no_pool,
    )
    .unwrap();
    assert!(mine.is_caller_owned());
    assert!(session_reused_warm(
        mine.boot_backend(),
        mine.is_caller_owned()
    ));
    let mut mine = mine;
    mine.disarm();

    let err = acquire_sim_for_xcodebuild_test_with(
        UDID,
        true,
        None,
        1500,
        &token(TOKEN_B),
        || Ok(vec![booted(UDID)]),
        |_| Ok(Some(lease.clone())),
        no_pool,
    )
    .err()
    .expect("another holder's simulator is refused");
    assert!(format!("{err:#}").contains(UDID), "{err:#}");
}

#[test]
fn reused_warm_follows_the_session() {
    for (backend, caller_owned, want) in [
        ("already-booted", false, true),
        ("already-booted", true, true),
        ("sim-boot", true, true),
        ("sim-boot", false, false),
        ("xcrun_simctl_boot", false, false),
    ] {
        assert_eq!(
            session_reused_warm(backend, caller_owned),
            want,
            "{backend} caller_owned={caller_owned}"
        );
    }
}

#[test]
fn keep_sim_without_a_main_simulator_is_an_error() {
    let err = validate_keep_sim_cells(true, 0).unwrap_err().to_string();
    assert!(
        err.contains("--keep-sim") && err.contains("compact"),
        "{err}"
    );
    assert!(validate_keep_sim_cells(true, 1).is_ok());
    assert!(validate_keep_sim_cells(false, 0).is_ok());
}
