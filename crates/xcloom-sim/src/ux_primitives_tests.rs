use super::*;
use crate::boot::SimPlatformFamily;
use crate::device_state::fake::FakeDeviceOps;
use std::collections::HashMap;
use tempfile::TempDir;

#[test]
fn parse_lat_lon_and_route_gpx_json_and_interpolation() {
    let wp = parse_lat_lon("37.7749, -122.4194").unwrap();
    assert!((wp.lat - 37.7749).abs() < 1e-6);
    assert!((wp.lon + 122.4194).abs() < 1e-6);
    assert!(parse_lat_lon("95.0,0.0").is_err());
    assert!(parse_lat_lon("0.0,181.0").is_err());
    assert!(parse_lat_lon("not-coords").is_err());

    let gpx = r#"<?xml version="1.0" encoding="UTF-8"?>
<gpx version="1.1"><trk><trkseg>
  <trkpt lat="37.7749" lon="-122.4194"><ele>10</ele></trkpt>
  <trkpt lat="37.7759" lon="-122.4194"><ele>12</ele></trkpt>
</trkseg></trk></gpx>"#;
    let gpx_pts = parse_route_str(gpx, Some("gpx")).unwrap();
    assert_eq!(gpx_pts.len(), 2);
    let dist = haversine_meters(gpx_pts[0], gpx_pts[1]);
    assert!(
        (100.0..=120.0).contains(&dist),
        "expected ~111m distance, got {dist}"
    );

    // At 10 m/s and 1000 ms interval (~10m/step), ~111m expands to ~12 steps + start = 13 waypoints.
    let interp = interpolate_route_steps(&gpx_pts, Some(10.0), 1000).unwrap();
    assert!(
        interp.len() >= 12 && interp.len() <= 14,
        "got {}",
        interp.len()
    );
    assert!((interp.last().unwrap().lat - 37.7759).abs() < 1e-6);

    // JSON formats: array of objects, object with points, array of [lat, lon] pairs.
    let j1 = parse_route_str(
        r#"[{"lat": 1.0, "lon": 2.0}, {"latitude": 1.5, "longitude": 2.5}]"#,
        Some("json"),
    )
    .unwrap();
    assert_eq!(j1.len(), 2);
    let j2 = parse_route_str(r#"{"points": [[35.6812, 139.7671]]}"#, Some("json")).unwrap();
    assert_eq!(j2.len(), 1);
    assert!(parse_route_str("[]", Some("json")).is_err());
    assert!(interpolate_route_steps(&gpx_pts, Some(-1.0), 1000).is_err());
}

#[test]
fn privacy_validation_and_locale_normalization() {
    assert_eq!(validate_privacy_action("GRANT").unwrap(), "grant");
    assert_eq!(validate_privacy_action("revoke").unwrap(), "revoke");
    assert_eq!(validate_privacy_action("reset").unwrap(), "reset");
    assert!(validate_privacy_action("deny").is_err());

    assert_eq!(
        validate_privacy_service("location-always").unwrap(),
        "location-always"
    );
    assert_eq!(validate_privacy_service("Photos").unwrap(), "photos");
    assert_eq!(validate_privacy_service("all").unwrap(), "all");
    let bad = validate_privacy_service("notifications").unwrap_err();
    assert!(bad.to_string().contains("location-always"), "{bad}");

    assert_eq!(
        normalize_locale_and_region("en_US", None).unwrap(),
        ("en_US".into(), "en-US".into(), Some("US".into()))
    );
    assert_eq!(
        normalize_locale_and_region("en", Some("gb")).unwrap(),
        ("en_GB".into(), "en-GB".into(), Some("GB".into()))
    );
    assert_eq!(
        normalize_locale_and_region("en_US", Some("GB")).unwrap(),
        ("en_GB".into(), "en-GB".into(), Some("GB".into()))
    );
    assert_eq!(
        normalize_locale_and_region("zh-Hans-CN", None).unwrap(),
        ("zh_Hans_CN".into(), "zh-Hans-CN".into(), Some("CN".into()))
    );
    assert!(normalize_locale_and_region("en;rm -rf /", None).is_err());
    assert!(normalize_locale_and_region("en", Some("INVALID")).is_err());
}

#[test]
fn apns_payload_validation_enforces_regular_file_size_and_aps_key() {
    let td = TempDir::new().unwrap();
    let ok_path = td.path().join("push.json");
    fs::write(
        &ok_path,
        r#"{"aps":{"alert":"Dinner is ready","sound":"default"}}"#,
    )
    .unwrap();
    assert!(validate_apns_payload_file(&ok_path).unwrap() > 10);

    let missing_aps = td.path().join("no_aps.json");
    fs::write(&missing_aps, r#"{"message":"hi"}"#).unwrap();
    assert!(validate_apns_payload_file(&missing_aps)
        .unwrap_err()
        .to_string()
        .contains("aps"));

    let big = td.path().join("big.json");
    let big_body = format!(
        r#"{{"aps":{{"alert":"{}"}}}}"#,
        "a".repeat(MAX_APNS_PAYLOAD_BYTES)
    );
    fs::write(&big, big_body).unwrap();
    assert!(validate_apns_payload_file(&big).is_err());

    #[cfg(unix)]
    {
        let link = td.path().join("link.json");
        std::os::unix::fs::symlink(&ok_path, &link).unwrap();
        assert!(validate_apns_payload_file(&link)
            .unwrap_err()
            .to_string()
            .contains("symlinks"));
    }
}

#[test]
fn capture_manifest_parsing_and_filtered_sim_list() {
    let td = TempDir::new().unwrap();
    let mf_path = td.path().join("shots.json");
    fs::write(
        &mf_path,
        r#"{
  "bundle_id": "com.example.demo",
  "device_type": "iPhone",
  "runtime": "27.3",
  "out_dir": "shots",
  "shots": [
    {"name": "home_light", "out": "home_light.png", "appearance": "light", "locale": "en_US"},
    {"name": "home_dark_ja", "out": "/tmp/abs.png", "appearance": "dark", "locale": "ja_JP", "launch_args": ["-tab", "home"]}
  ]
}"#,
    )
    .unwrap();
    let mf = parse_capture_manifest_file(&mf_path).unwrap();
    assert_eq!(mf.shots.len(), 2);
    assert!(mf.status_bar);
    assert_eq!(
        resolve_capture_shot_path(mf.out_dir.as_deref(), &mf.shots[0].out),
        PathBuf::from("shots/home_light.png")
    );
    assert_eq!(
        resolve_capture_shot_path(mf.out_dir.as_deref(), &mf.shots[1].out),
        PathBuf::from("/tmp/abs.png")
    );

    let mk = |udid: &str, name: &str, rt: &str, state: &str| SimulatorDevice {
        udid: udid.into(),
        name: name.into(),
        runtime: rt.into(),
        state: state.into(),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
        device_type_id: format!(
            "com.apple.CoreSimulator.SimDeviceType.{}",
            name.replace(' ', "-")
        ),
    };
    let devs = vec![
        mk("AAAA-1", "iPhone 18 Pro", "iOS.27.3", "Booted"),
        mk("BBBB-2", "iPhone Duo", "iOS.27.3", "Shutdown"),
        mk("CCCC-3", "iPhone 17", "iOS.26.1", "Shutdown"),
    ];
    let mut leases = HashMap::new();
    leases.insert("AAAA-1".to_string(), 4242);

    let rep = filter_and_enrich_sim_list(
        devs.clone(),
        &SimListFilter {
            shutdown_only: true,
            runtime: Some("27.3".into()),
            ..SimListFilter::default()
        },
        &leases,
        None,
    );
    assert!(rep.ok);
    assert_eq!(rep.count, 1);
    assert_eq!(rep.devices[0].device.udid, "BBBB-2");
    assert!(!rep.devices[0].leased);

    let rep_all = filter_and_enrich_sim_list(
        devs,
        &SimListFilter {
            device_type: Some("18 Pro".into()),
            ..SimListFilter::default()
        },
        &leases,
        None,
    );
    assert_eq!(rep_all.count, 1);
    assert!(rep_all.devices[0].leased);
    assert_eq!(rep_all.devices[0].lease_owner_pid, Some(4242));
}

#[test]
fn capture_manifest_rejects_unknown_keys_isolates_and_restores_appearance_and_fails_unsettled() {
    let td = TempDir::new().unwrap();

    // 1. Strict `deny_unknown_fields` rejects typos on both manifest root and shot entries.
    let bad_root = td.path().join("bad_root.json");
    fs::write(
        &bad_root,
        r#"{"bundle_id":"com.example.demo","bogus_root":1,"shots":[{"out":"a.png"}]}"#,
    )
    .unwrap();
    assert!(parse_capture_manifest_file(&bad_root).is_err());

    let bad_shot = td.path().join("bad_shot.json");
    fs::write(
        &bad_shot,
        r#"{"bundle_id":"com.example.demo","shots":[{"out":"a.png","dark_mode":true}]}"#,
    )
    .unwrap();
    assert!(parse_capture_manifest_file(&bad_shot).is_err());

    // 2. Shot 1 sets `appearance: "dark"`, Shot 2 omits `appearance` -> Shot 2 MUST explicitly
    //    reset back to baseline `"light"` (no leak!).
    //    Shot 3 fails while requesting `appearance: "dark"` -> MUST NOT poison `cur_appearance`
    //    so Shot 4 (omitting `appearance`) sends `None`.
    //    Shot 5 finishes with `settled: false` -> MUST fail closed (`ok: false`)!
    //    Shot 6 finishes with `settled: false` and `settle_ms: Some(0)` -> passes!
    //    Shot 7 finishes with `settled: false` and `allow_unsettled: Some(true)` -> passes!
    //    The scope puts back the trait once on exit.
    let mf = SimCaptureManifest {
        bundle_id: Some("com.example.demo".to_string()),
        allow_unsettled: false,
        shots: vec![
            SimCaptureShotSpec {
                name: Some("dark_shot".to_string()),
                out: PathBuf::from("dark.png"),
                appearance: Some("dark".to_string()),
                ..Default::default()
            },
            SimCaptureShotSpec {
                name: Some("default_after_dark".to_string()),
                out: PathBuf::from("light.png"),
                appearance: None,
                ..Default::default()
            },
            SimCaptureShotSpec {
                name: Some("failing_dark_shot".to_string()),
                out: PathBuf::from("fail_dark.png"),
                appearance: Some("dark".to_string()),
                ..Default::default()
            },
            SimCaptureShotSpec {
                name: Some("after_failed_dark".to_string()),
                out: PathBuf::from("after_fail.png"),
                appearance: None,
                ..Default::default()
            },
            SimCaptureShotSpec {
                name: Some("unsettled_shot".to_string()),
                out: PathBuf::from("unsettled.png"),
                ..Default::default()
            },
            SimCaptureShotSpec {
                name: Some("zero_settle_shot".to_string()),
                out: PathBuf::from("zero_settle.png"),
                settle_ms: Some(0),
                ..Default::default()
            },
            SimCaptureShotSpec {
                name: Some("allowed_unsettled".to_string()),
                out: PathBuf::from("allowed_unsettled.png"),
                allow_unsettled: Some(true),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let known = || DeviceUiState {
        appearance: Some("light".to_string()),
        content_size: Some("large".to_string()),
        increase_contrast: Some(false),
        status_bar_overridden: Some(false),
        ..DeviceUiState::default()
    };
    let mut seen_appearances: Vec<Option<String>> = Vec::new();
    let ops = FakeDeviceOps::with_state(known());
    let mut scope = ScopedDeviceState::with_ops(UDID, false, ops.clone());
    let (shots, succeeded, failed) = run_sim_capture_shots_with(
        UDID,
        &mf,
        Some(td.path()),
        Some("com.example.demo"),
        &mut scope,
        |req| {
            seen_appearances.push(req.ui.appearance.clone());
            assert!(req.persist_ui, "shots leave UI to the manifest-level scope");
            let fname = req
                .out
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if fname == "fail_dark.png" {
                anyhow::bail!("simulated capture error before UI mutation");
            }
            let is_unsettled = matches!(
                fname,
                "unsettled.png" | "zero_settle.png" | "allowed_unsettled.png"
            );
            Ok(shot_report(req, !is_unsettled))
        },
    );
    drop(scope);

    assert_eq!(
        seen_appearances,
        vec![
            Some("dark".to_string()),
            Some("light".to_string()),
            Some("dark".to_string()),
            None,
            None,
            None,
            None,
        ],
        "Shot 2 must reset to baseline 'light', and failed Shot 3 must not poison state for Shot 4"
    );
    let restores: Vec<String> = ops
        .events()
        .into_iter()
        .filter(|e| e.starts_with("set "))
        .collect();
    assert_eq!(
        restores,
        vec!["set appearance=light".to_string()],
        "RAII restore must run once on exit"
    );

    assert_eq!(shots.len(), 7);
    assert!(shots[0].ok);
    assert!(shots[1].ok);
    assert!(!shots[2].ok);
    assert!(shots[3].ok);
    assert!(
        !shots[4].ok,
        "shot with settled=false must fail closed by default"
    );
    let err_msg = shots[4].error.as_deref().unwrap_or("");
    assert!(err_msg.contains("did not settle"));
    assert_eq!(
        err_msg.matches(" ms").count(),
        1,
        "unsettled error should not repeat settle_ms twice: {err_msg}"
    );
    assert!(
        shots[5].ok,
        "shot with settle_ms: 0 must be allowed to skip settling"
    );
    assert!(
        shots[6].ok,
        "shot with explicit allow_unsettled=true should pass"
    );
    assert_eq!(succeeded, 5);
    assert_eq!(failed, 2);

    // 3. Unreadable baseline (all None) never fabricates "light"; the 9:41 override this
    //    capture applied is still cleared on exit.
    let small_mf = SimCaptureManifest {
        bundle_id: Some("com.example.demo".to_string()),
        status_bar: true,
        shots: vec![
            SimCaptureShotSpec {
                name: Some("dark".to_string()),
                out: PathBuf::from("u_dark.png"),
                appearance: Some("dark".to_string()),
                ..Default::default()
            },
            SimCaptureShotSpec {
                name: Some("next".to_string()),
                out: PathBuf::from("u_next.png"),
                appearance: None,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let mut unseen_baseline_reqs = Vec::new();
    let unreadable = FakeDeviceOps::default();
    let mut scope = ScopedDeviceState::with_ops(UDID, false, unreadable.clone());
    let (_, ok_u, fail_u) = run_sim_capture_shots_with(
        UDID,
        &small_mf,
        Some(td.path()),
        Some("com.example.demo"),
        &mut scope,
        |req| {
            unseen_baseline_reqs.push(req.ui.appearance.clone());
            Ok(shot_report(req, true))
        },
    );
    drop(scope);
    assert_eq!(ok_u, 2);
    assert_eq!(fail_u, 0);
    assert_eq!(unseen_baseline_reqs, vec![Some("dark".to_string()), None]);
    let sets: Vec<String> = unreadable
        .events()
        .into_iter()
        .filter(|e| e.starts_with("set "))
        .collect();
    assert_eq!(
        sets,
        vec!["set status_bar_overridden=false".to_string()],
        "must not fabricate a baseline appearance when baseline readback returned None, and must clear the 9:41 override it applied"
    );

    // 4. Capture with status_bar=false must NOT call status_bar clear.
    let mut no_sb_mf = small_mf.clone();
    no_sb_mf.status_bar = false;
    let no_sb = FakeDeviceOps::with_state(known());
    let mut scope = ScopedDeviceState::with_ops(UDID, false, no_sb.clone());
    let (_, ok_nosb, fail_nosb) = run_sim_capture_shots_with(
        UDID,
        &no_sb_mf,
        Some(td.path()),
        Some("com.example.demo"),
        &mut scope,
        |req| Ok(shot_report(req, true)),
    );
    drop(scope);
    assert_eq!(ok_nosb, 2);
    assert_eq!(fail_nosb, 0);
    assert!(
        !no_sb.events().iter().any(|e| e.contains("status_bar")),
        "must not clear status bar when manifest never overrode it: {:?}",
        no_sb.events()
    );

    // 4b. Cross-shot isolation: Shot 1 overrides status_bar (`true`), Shot 2 requests `false` ->
    //     clear runs BETWEEN Shot 1 and Shot 2 so `9:41` does not leak into Shot 2!
    let cross_sb_mf = SimCaptureManifest {
        bundle_id: Some("com.example.demo".to_string()),
        status_bar: false,
        shots: vec![
            SimCaptureShotSpec {
                name: Some("sb_on".to_string()),
                out: PathBuf::from("sb_on.png"),
                status_bar: Some(true),
                ..Default::default()
            },
            SimCaptureShotSpec {
                name: Some("sb_off".to_string()),
                out: PathBuf::from("sb_off.png"),
                status_bar: Some(false),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let cross = FakeDeviceOps::with_state(known());
    let log = cross.log.clone();
    let mut scope = ScopedDeviceState::with_ops(UDID, false, cross.clone());
    let (_, ok_csb, fail_csb) = run_sim_capture_shots_with(
        UDID,
        &cross_sb_mf,
        Some(td.path()),
        Some("com.example.demo"),
        &mut scope,
        |req| {
            log.borrow_mut().push(format!(
                "cap:{}:sb={}",
                req.out.file_name().unwrap().to_str().unwrap(),
                req.status_bar
            ));
            Ok(shot_report(req, true))
        },
    );
    drop(scope);
    assert_eq!(ok_csb, 2);
    assert_eq!(fail_csb, 0);
    let order: Vec<String> = cross
        .events()
        .into_iter()
        .filter(|e| e.starts_with("cap:") || e.starts_with("set "))
        .collect();
    assert_eq!(
        order,
        vec![
            "cap:sb_on.png:sb=true".to_string(),
            "set status_bar_overridden=false".to_string(),
            "cap:sb_off.png:sb=false".to_string(),
        ],
        "9:41 override from Shot 1 must be cleared before Shot 2 (status_bar=false) runs"
    );

    // 4c. Failed shot that requested `status_bar: true` still clears on Drop (and handles clear
    //     Err cleanly without panicking).
    let fail_sb_mf = SimCaptureManifest {
        bundle_id: Some("com.example.demo".to_string()),
        status_bar: true,
        shots: vec![SimCaptureShotSpec {
            name: Some("boom".to_string()),
            out: PathBuf::from("boom.png"),
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut failing = FakeDeviceOps::with_state(known());
    failing.fail_on = Some(DeviceField::StatusBarOverridden);
    let mut scope = ScopedDeviceState::with_ops(UDID, false, failing.clone());
    let (_, ok_fsb, fail_fsb) = run_sim_capture_shots_with(
        UDID,
        &fail_sb_mf,
        Some(td.path()),
        Some("com.example.demo"),
        &mut scope,
        |_req| anyhow::bail!("simulated launch failure after status_bar override"),
    );
    drop(scope);
    assert_eq!(ok_fsb, 0);
    assert_eq!(fail_fsb, 1);
    assert_eq!(
        failing
            .events()
            .iter()
            .filter(|e| e.as_str() == "fail status_bar_overridden=false")
            .count(),
        1,
        "failed shot that requested status_bar=true must still attempt clear on Drop"
    );

    // 5. A simulator `sim capture` leased is put back BEFORE the lease releases and shuts it
    //    down: CoreSimulator keeps appearance, text size and contrast across the reboot.
    let leased = FakeDeviceOps::with_state(known());
    let release_log = leased.log.clone();
    let mut session = CaptureSession {
        scope: ScopedDeviceState::with_ops(UDID, false, leased.clone()),
        lease: Some(CaptureLeaseGuard::with_release(
            UDID,
            Box::new(move |u| {
                release_log
                    .borrow_mut()
                    .push(format!("release+shutdown {u}"));
                true
            }),
        )),
    };
    let (_, ok_l, fail_l) = run_sim_capture_shots_with(
        UDID,
        &small_mf,
        Some(td.path()),
        Some("com.example.demo"),
        &mut session.scope,
        |req| Ok(shot_report(req, true)),
    );
    let (restored, shut_down) = session.finish();
    assert!(shut_down);
    assert_eq!(ok_l, 2);
    assert_eq!(fail_l, 0);
    assert_eq!(
        restored.unwrap(),
        vec![
            FieldValue::StatusBarOverridden(false),
            FieldValue::Appearance("light".into())
        ]
    );
    let tail: Vec<String> = leased
        .events()
        .into_iter()
        .filter(|e| !e.starts_with("read "))
        .collect();
    assert_eq!(
        tail,
        vec![
            "set status_bar_overridden=false".to_string(),
            "set appearance=light".to_string(),
            format!("release+shutdown {UDID}"),
        ],
        "a capture-leased simulator is put back before it is released and shut down"
    );
    drop(session);
    assert_eq!(
        leased.events().len(),
        tail.len() + 2,
        "nothing runs twice after finish()"
    );

    // 5b. The same order holds when the capture returns early with an error: the session
    //     drops the scope (restore) before the lease (release + shutdown).
    let early = FakeDeviceOps::with_state(known());
    let early_log = early.log.clone();
    {
        let mut session = CaptureSession {
            scope: ScopedDeviceState::with_ops(UDID, false, early.clone()),
            lease: Some(CaptureLeaseGuard::with_release(
                UDID,
                Box::new(move |_| {
                    early_log.borrow_mut().push("release+shutdown".into());
                    true
                }),
            )),
        };
        session
            .scope
            .apply(&[FieldValue::ContentSize("ax-xxxl".into())])
            .unwrap();
    }
    let early_tail: Vec<String> = early
        .events()
        .into_iter()
        .filter(|e| !e.starts_with("read "))
        .collect();
    assert_eq!(
        early_tail,
        vec![
            "set content_size=ax-xxxl".to_string(),
            "set content_size=large".to_string(),
            "release+shutdown".to_string(),
        ]
    );
}

const UDID: &str = "11111111-2222-3333-4444-555555555555";

fn shot_report(req: &SimScreenshotRequest, settled: bool) -> crate::SimScreenshotReport {
    let settle_ms = req.settle_ms.unwrap_or(1500);
    crate::SimScreenshotReport {
        udid: req.udid.clone(),
        path: req.out.clone(),
        bytes: 64,
        display: None,
        duo_both: false,
        auto_unfold: false,
        settle_ms,
        inner_path: None,
        inner_bytes: None,
        installed: None,
        launched: req.launch.clone(),
        status_bar_overridden: req.status_bar,
        ui: None,
        ui_restored: None,
        status_bar_restored: false,
        warnings: Vec::new(),
        ui_ready_ms: Some(10),
        settled_ms: settle_ms,
        settled,
        content_drawn: true,
        settle_mode: None,
        inner_settle_mode: None,
    }
}
