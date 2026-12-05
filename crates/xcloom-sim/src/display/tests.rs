use super::*;

const DUO_CAPS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>capabilities</key><dict><key>displays</key><array>
<dict><key>deviceName</key><string>primary</string><key>screenID</key><integer>1</integer>
<key>width</key><integer>1398</integer><key>height</key><integer>2034</integer>
<key>scale</key><integer>3</integer><key>nativeRotation</key><integer>0</integer>
<key>hasDigitizer</key><true/></dict>
<dict><key>deviceName</key><string>primary-1</string><key>screenID</key><integer>3</integer>
<key>width</key><integer>2007</integer><key>height</key><integer>2853</integer>
<key>scale</key><integer>3</integer><key>nativeRotation</key><integer>270</integer>
<key>hasDigitizer</key><true/></dict>
<dict><key>deviceName</key><string>external-0</string><key>screenID</key><integer>2</integer>
<key>width</key><integer>720</integer><key>height</key><integer>480</integer>
<key>scale</key><integer>1</integer><key>hasDigitizer</key><false/></dict>
</array></dict></dict></plist>"#;

const PHONE_CAPS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>displays</key><array>
<dict><key>deviceName</key><string>primary</string><key>screenID</key><integer>1</integer>
<key>width</key><integer>1206</integer><key>height</key><integer>2622</integer>
<key>scale</key><integer>3</integer><key>nativeRotation</key><integer>0</integer>
<key>hasDigitizer</key><true/></dict>
</array></dict></plist>"#;

fn duo() -> DeviceDisplaySpecs {
    DeviceDisplaySpecs::from_capabilities(
        "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo",
        DUO_CAPS.as_bytes(),
    )
    .unwrap()
}

fn phone() -> DeviceDisplaySpecs {
    DeviceDisplaySpecs::from_capabilities(
        "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro",
        PHONE_CAPS.as_bytes(),
    )
    .unwrap()
}

#[test]
fn every_alias_parses_to_one_target() {
    for s in ["primary", "cover", "outer", "folded", " COVER "] {
        assert_eq!(
            s.parse::<SimDisplayTarget>().unwrap(),
            SimDisplayTarget::Primary,
            "{s}"
        );
    }
    for s in [
        "inner",
        "unfolded",
        "main",
        "secondary",
        "primary-1",
        "primary_1",
        "primary1",
        "Inner",
        "unfolded_portrait",
        "tent",
    ] {
        assert_eq!(
            s.parse::<SimDisplayTarget>().unwrap(),
            SimDisplayTarget::Primary1,
            "{s}"
        );
    }
    assert_eq!(
        "3".parse::<SimDisplayTarget>().unwrap(),
        SimDisplayTarget::ScreenId(3)
    );
}

#[test]
fn unknown_display_is_an_error_not_a_custom_name() {
    for s in ["Internal-1", "left", "primary-2", "-1", "3x"] {
        let err = s.parse::<SimDisplayTarget>().unwrap_err();
        assert!(err.to_string().contains("unknown display"), "{s}: {err}");
    }
    assert_eq!(SimDisplayTarget::parse_opt(Some("  ")).unwrap(), None);
    assert_eq!(SimDisplayTarget::parse_opt(None).unwrap(), None);
    assert!(SimDisplayTarget::parse_opt(Some("bogus")).is_err());
}

#[test]
fn serde_round_trips_and_accepts_numbers() {
    for t in [
        SimDisplayTarget::Primary,
        SimDisplayTarget::Primary1,
        SimDisplayTarget::ScreenId(7),
    ] {
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(serde_json::from_str::<SimDisplayTarget>(&json).unwrap(), t);
    }
    assert_eq!(
        serde_json::to_string(&SimDisplayTarget::Primary1).unwrap(),
        "\"primary-1\""
    );
    assert_eq!(
        serde_json::from_str::<SimDisplayTarget>("3").unwrap(),
        SimDisplayTarget::ScreenId(3)
    );
    assert_eq!(
        serde_json::from_str::<SimDisplayTarget>("\"inner\"").unwrap(),
        SimDisplayTarget::Primary1
    );
    assert!(serde_json::from_str::<SimDisplayTarget>("\"bogus\"").is_err());
}

#[test]
fn derived_names_come_from_the_target() {
    assert_eq!(SimDisplayTarget::Primary1.simctl_arg(), "primary-1");
    assert_eq!(SimDisplayTarget::ScreenId(3).simctl_arg(), "3");
    assert_eq!(cache_suffix(None), "primary");
    assert_eq!(cache_suffix(Some(SimDisplayTarget::Primary1)), "primary-1");
    assert_eq!(
        cache_suffix(Some(SimDisplayTarget::ScreenId(4))),
        "screen-4"
    );
    assert!(!is_non_primary(None));
    assert!(!is_non_primary(Some(SimDisplayTarget::Primary)));
    assert!(is_non_primary(Some(SimDisplayTarget::Primary1)));
}

#[test]
fn capabilities_drop_displays_without_a_digitizer() {
    let d = duo();
    assert_eq!(d.displays.len(), 2);
    assert_eq!(d.displays[1].native_px, (2007, 2853));
    assert_eq!(d.displays[1].native_rotation, QuarterTurn::R270);
    assert!(d.is_multi_display());
    assert!(!phone().is_multi_display());
}

#[test]
fn resolve_and_canonicalize_targets() {
    let d = duo();
    assert_eq!(d.resolve(None).unwrap().device_name, "primary");
    assert_eq!(
        d.resolve(Some(SimDisplayTarget::ScreenId(3)))
            .unwrap()
            .device_name,
        "primary-1"
    );
    assert_eq!(
        d.canonical_target(Some(SimDisplayTarget::ScreenId(3)))
            .unwrap(),
        Some(SimDisplayTarget::Primary1)
    );
    assert_eq!(
        d.ax_display_index(Some(SimDisplayTarget::Primary1))
            .unwrap(),
        1
    );
    assert_eq!(
        d.ax_display_index(Some(SimDisplayTarget::ScreenId(1)))
            .unwrap(),
        0
    );
    let err = phone()
        .resolve(Some(SimDisplayTarget::Primary1))
        .unwrap_err()
        .to_string();
    assert!(err.contains("has no display primary-1"), "{err}");
    assert!(
        d.resolve(Some(SimDisplayTarget::ScreenId(2))).is_err(),
        "TV out has no digitizer"
    );
}

#[test]
fn ui_sizes_follow_orientation() {
    let d = duo();
    let inner = d.resolve(Some(SimDisplayTarget::Primary1)).unwrap().clone();
    let cover = d.resolve(Some(SimDisplayTarget::Primary)).unwrap().clone();
    // Inner display: natural interface is landscape.
    let t = DisplayTransform::new(inner.clone(), None);
    assert_eq!(t.ui_size_pt(), (951.0, 669.0));
    assert!(!t.orientation_observed);
    assert_eq!(
        DisplayTransform::new(inner.clone(), Some(UiOrientation::LandscapeLeft)).ui_size_pt(),
        (951.0, 669.0)
    );
    assert_eq!(
        DisplayTransform::new(inner, Some(UiOrientation::Portrait)).ui_size_pt(),
        (669.0, 951.0)
    );
    assert_eq!(
        DisplayTransform::new(cover.clone(), Some(UiOrientation::Portrait)).ui_size_pt(),
        (466.0, 678.0)
    );
    assert_eq!(
        DisplayTransform::new(cover, Some(UiOrientation::LandscapeRight)).ui_size_pt(),
        (678.0, 466.0)
    );
    let p = phone().resolve(None).unwrap().clone();
    assert_eq!(
        DisplayTransform::new(p, Some(UiOrientation::Portrait)).ui_size_pt(),
        (402.0, 874.0)
    );
}

#[test]
fn corner_mapping_matches_the_table() {
    let p = phone().resolve(None).unwrap().clone();
    let close = |a: (f64, f64), b: (f64, f64)| (a.0 - b.0).abs() < 1e-9 && (a.1 - b.1).abs() < 1e-9;
    // UI top-left in each orientation lands on this native corner.
    let cases = [
        (UiOrientation::Portrait, (0.0, 0.0)),
        (UiOrientation::LandscapeRight, (1.0, 0.0)),
        (UiOrientation::PortraitUpsideDown, (1.0, 1.0)),
        (UiOrientation::LandscapeLeft, (0.0, 1.0)),
    ];
    for (o, want) in cases {
        let t = DisplayTransform::new(p.clone(), Some(o));
        assert!(close(t.ui_to_native_norm(0.0, 0.0), want), "{o:?}");
    }
}

#[test]
fn duo_inner_matches_the_measured_ios_27_3_mapping() {
    // Measured on an iOS 27.3 iPhone Duo (hid_macos history): UI (x, y) on the inner display
    // in Landscape Left lands at native (y / 669, 1 - x / 951).
    let inner = duo()
        .resolve(Some(SimDisplayTarget::Primary1))
        .unwrap()
        .clone();
    let t = DisplayTransform::new(inner, Some(UiOrientation::LandscapeLeft));
    let (u, v) = t.ui_to_native_norm(603.0, 330.0);
    assert!((u - 330.0 / 669.0).abs() < 1e-9);
    assert!((v - (1.0 - 603.0 / 951.0)).abs() < 1e-9);
}

#[test]
fn ui_native_and_shot_round_trip_in_every_orientation() {
    let inner = duo()
        .resolve(Some(SimDisplayTarget::Primary1))
        .unwrap()
        .clone();
    for o in [
        UiOrientation::Portrait,
        UiOrientation::LandscapeLeft,
        UiOrientation::LandscapeRight,
        UiOrientation::PortraitUpsideDown,
    ] {
        let t = DisplayTransform::new(inner.clone(), Some(o));
        let (w, h) = t.ui_size_pt();
        for (x, y) in [(10.0, 20.0), (w * 0.3, h * 0.7), (w - 1.0, h - 1.0)] {
            let (u, v) = t.ui_to_native_norm(x, y);
            let (bx, by) = t.native_norm_to_ui(u, v);
            assert!(
                (bx - x).abs() < 1e-6 && (by - y).abs() < 1e-6,
                "{o:?} native {x},{y}"
            );
            for shot in [ShotFrame::Interface, ShotFrame::Native] {
                let (px, py) = t.ui_to_shot_px(x, y, shot);
                let (sx, sy) = t.shot_px_to_ui(px, py, shot);
                assert!(
                    (sx - x).abs() < 1e-6 && (sy - y).abs() < 1e-6,
                    "{o:?} {shot:?} {x},{y}"
                );
            }
        }
    }
}

#[test]
fn quarter_turn_algebra() {
    for a in QuarterTurn::ALL {
        assert_eq!(a.compose(a.inverse()), QuarterTurn::R0);
        for b in QuarterTurn::ALL {
            assert_eq!(a.compose(b), b.compose(a));
        }
    }
    assert_eq!(QuarterTurn::from_degrees(-90), Some(QuarterTurn::R270));
    assert_eq!(QuarterTurn::from_degrees(45), None);
}

#[test]
fn enumerate_parses_every_display_block() {
    let listing = "Port:\n    UUID: F8741939\n    Connected Screens:\n    (1) LCD:\n        Screen ID: 1\n        Name: LCD\n        Device Name: primary\n        Pixel Size: {1398, 2034}\n        UI Orientation: Portrait\n    (2) TVOut:\n        Screen ID: 2\n        Device Name: external-0\n        UI Orientation: Ambiguous\n    (3) LCD-1:\n        Screen ID: 3\n        Name: LCD-1\n        Device Name: primary-1\n        Pixel Size: {2007, 2853}\n        UI Orientation: Landscape Left\n";
    let d = parse_enumerate(listing);
    assert_eq!(d.len(), 3);
    assert_eq!(d[0].screen_id, Some(1));
    assert_eq!(d[0].ui_orientation, Some(UiOrientation::Portrait));
    assert_eq!(d[1].ui_orientation, None);
    assert_eq!(d[2].device_name, "primary-1");
    assert_eq!(d[2].screen_id, Some(3));
    assert_eq!(d[2].pixel_size, Some((2007, 2853)));
    assert_eq!(d[2].ui_orientation, Some(UiOrientation::LandscapeLeft));
}

#[test]
fn devicetype_bundle_path_from_simctl_json() {
    let json = br#"{"devicetypes":[{"identifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-Duo","bundlePath":"/L/iPhone Duo.simdevicetype"}]}"#;
    assert_eq!(
        spec::parse_devicetype_bundle_path(
            json,
            "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo"
        ),
        Some(std::path::PathBuf::from("/L/iPhone Duo.simdevicetype"))
    );
    assert_eq!(spec::parse_devicetype_bundle_path(json, "x"), None);
}

fn facts(dt: &str) -> live::DeviceFacts {
    live::DeviceFacts {
        device_type_id: dt.to_string(),
        runtime: "iOS.27.3".to_string(),
        runtime_build: Some("24C5037i".to_string()),
    }
}

const DUO_ENUM: &str = "    (1) LCD:\n        Screen ID: 1\n        Device Name: primary\n        UI Orientation: Portrait\n    (3) LCD-1:\n        Screen ID: 3\n        Device Name: primary-1\n        UI Orientation: Landscape Left\n";

fn record(
    key: CalibrationKey,
    formula: QuarterTurn,
    measured: Option<QuarterTurn>,
    at: u64,
) -> CalibrationRecord {
    CalibrationRecord {
        key,
        formula_rotation: formula,
        measured_rotation: measured,
        max_error_pt: measured.map(|_| 0.5),
        points: Vec::new(),
        measured_at_epoch_secs: at,
        xcloom_version: "test".into(),
    }
}

fn inner_key(build: Option<&str>) -> CalibrationKey {
    CalibrationKey {
        runtime: "iOS.27.3".into(),
        runtime_build: build.map(str::to_string),
        device_type_id: duo().device_type_id,
        display: "primary-1".into(),
        orientation: UiOrientation::LandscapeLeft,
    }
}

#[test]
fn unrotated_default_display_is_identity_without_a_record() {
    let p = phone();
    let listing = "    (1) LCD:\n        Screen ID: 1\n        Device Name: primary\n        UI Orientation: Portrait\n";
    let live = live::build_live_transform(
        &p,
        &facts(&p.device_type_id),
        &parse_enumerate(listing),
        None,
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(live.calibration, CalibrationStatus::Identity);
    assert!(live.calibration.is_trusted());
    assert_eq!(live.hid_screen_id, 0);
    assert_eq!(live.to_digitizer(201.0, 437.0).unwrap(), (0.5, 0.5));
}

#[test]
fn rotated_or_secondary_displays_need_a_calibration_record() {
    let p = phone();
    let landscape = "    (1) LCD:\n        Screen ID: 1\n        Device Name: primary\n        UI Orientation: Landscape Left\n";
    let live = live::build_live_transform(
        &p,
        &facts(&p.device_type_id),
        &parse_enumerate(landscape),
        None,
        &[],
        &[],
    )
    .unwrap();
    assert!(
        matches!(live.calibration, CalibrationStatus::Unverified { .. }),
        "{:?}",
        live.calibration
    );
    assert!(!live.calibration.is_trusted());
    assert_eq!(live.ui_size_pt(), (874.0, 402.0));
    let d = duo();
    let inner = live::build_live_transform(
        &d,
        &facts(&d.device_type_id),
        &parse_enumerate(DUO_ENUM),
        Some(SimDisplayTarget::Primary1),
        &[],
        &[],
    )
    .unwrap();
    assert!(matches!(
        inner.calibration,
        CalibrationStatus::Unverified { .. }
    ));
    assert_eq!(inner.hid_screen_id, 3);
    assert!(
        inner.untrusted_reason().contains("xcloom sim calibrate"),
        "{}",
        inner.untrusted_reason()
    );
}

#[test]
fn a_calibration_record_supplies_the_measured_rotation() {
    let d = duo();
    // The runtime's digitizer turned out to use 90 instead of the formula's 270.
    let local = vec![record(
        inner_key(Some("24C5037i")),
        QuarterTurn::R270,
        Some(QuarterTurn::R90),
        10,
    )];
    let live = live::build_live_transform(
        &d,
        &facts(&d.device_type_id),
        &parse_enumerate(DUO_ENUM),
        Some(SimDisplayTarget::Primary1),
        &local,
        &[],
    )
    .unwrap();
    assert_eq!(
        live.calibration,
        CalibrationStatus::Verified {
            source: CalibrationSource::Local,
            rotation: QuarterTurn::R90,
            formula_matched: false
        }
    );
    // UI top-left maps through the measured rotation: R90 sends (0, 0) to native (1, 0).
    assert_eq!(live.to_digitizer(0.0, 0.0).unwrap(), (1.0, 0.0));
}

#[test]
fn calibration_precedence_local_then_builtin_and_exact_build_first() {
    let key = inner_key(Some("24C5037i"));
    let builtin = vec![record(
        inner_key(None),
        QuarterTurn::R270,
        Some(QuarterTurn::R270),
        1,
    )];
    let local = vec![
        record(
            inner_key(None),
            QuarterTurn::R270,
            Some(QuarterTurn::R180),
            50,
        ),
        record(
            inner_key(Some("24C5037i")),
            QuarterTurn::R270,
            Some(QuarterTurn::R90),
            5,
        ),
    ];
    let s = calibration::status_for(&key, QuarterTurn::R270, false, &local, &builtin);
    assert_eq!(
        s.rotation(),
        Some(QuarterTurn::R90),
        "exact build beats newer build-less record"
    );
    let s = calibration::status_for(&key, QuarterTurn::R270, false, &[], &builtin);
    assert!(matches!(
        s,
        CalibrationStatus::Verified {
            source: CalibrationSource::Builtin,
            formula_matched: true,
            ..
        }
    ));
    // A record for another build does not apply.
    let other = vec![record(
        inner_key(Some("24B91014")),
        QuarterTurn::R270,
        Some(QuarterTurn::R270),
        1,
    )];
    assert!(matches!(
        calibration::status_for(&key, QuarterTurn::R270, false, &other, &[]),
        CalibrationStatus::Unverified { .. }
    ));
    // A failed calibration refuses to map at all.
    let failed = vec![record(inner_key(None), QuarterTurn::R270, None, 1)];
    let s = calibration::status_for(&key, QuarterTurn::R270, false, &failed, &[]);
    assert!(matches!(s, CalibrationStatus::Failed { .. }));
    assert_eq!(s.rotation(), None);
}

#[test]
fn fit_rotation_recovers_the_digitizer_rotation() {
    let native_pt = (669.0, 951.0);
    for truth in QuarterTurn::ALL {
        let points: Vec<_> = [(0.2, 0.3), (0.8, 0.25), (0.5, 0.5), (0.3, 0.8), (0.75, 0.7)]
            .iter()
            .map(|&(u, v)| {
                let (wu, hu) = if truth.swaps_axes() {
                    (native_pt.1, native_pt.0)
                } else {
                    native_pt
                };
                let (a, b) = transform::rotate_norm(u, v, truth.inverse());
                calibration::CalibrationPoint {
                    ui: (0.0, 0.0),
                    sent_native: (u, v),
                    observed_ui: Some((a * wu + 0.4, b * hu - 0.3)),
                }
            })
            .collect();
        let (r, err) = calibration::fit_rotation(&points, native_pt).unwrap();
        assert_eq!(r, truth);
        assert!(err < 1.0);
    }
    // Two points are not enough to decide.
    let few = vec![
        calibration::CalibrationPoint {
            ui: (0.0, 0.0),
            sent_native: (0.5, 0.5),
            observed_ui: Some((1.0, 1.0))
        };
        2
    ];
    assert!(calibration::fit_rotation(&few, native_pt).is_none());
}

#[test]
fn calibration_records_round_trip_on_disk() {
    let td = tempfile::tempdir().unwrap();
    let rec = record(
        inner_key(Some("24C5037i")),
        QuarterTurn::R270,
        Some(QuarterTurn::R270),
        7,
    );
    let path = calibration::save_local_record(td.path(), &rec).unwrap();
    assert!(path
        .file_name()
        .unwrap()
        .to_string_lossy()
        .ends_with(".json"));
    assert_eq!(calibration::load_local_records(td.path()), vec![rec]);
}

#[test]
fn builtin_calibration_table_parses() {
    // The shipped table must deserialize; an unparsable table would silently disable every record.
    let raw = include_str!("calibration_builtin.json");
    let parsed: Vec<CalibrationRecord> = serde_json::from_str(raw).unwrap();
    assert_eq!(parsed.len(), calibration::builtin_records().len());
}

#[test]
fn json_display_arguments() {
    use serde_json::json;
    assert_eq!(SimDisplayTarget::from_json(None).unwrap(), None);
    assert_eq!(
        SimDisplayTarget::from_json(Some(&json!(null))).unwrap(),
        None
    );
    assert_eq!(SimDisplayTarget::from_json(Some(&json!(""))).unwrap(), None);
    assert_eq!(
        SimDisplayTarget::from_json(Some(&json!("cover"))).unwrap(),
        Some(SimDisplayTarget::Primary)
    );
    assert_eq!(
        SimDisplayTarget::from_json(Some(&json!(3))).unwrap(),
        Some(SimDisplayTarget::ScreenId(3))
    );
    assert!(SimDisplayTarget::from_json(Some(&json!("nope"))).is_err());
    assert!(SimDisplayTarget::from_json(Some(&json!(-1))).is_err());
    assert!(SimDisplayTarget::from_json(Some(&json!(true))).is_err());
}

#[test]
fn probe_label_parses() {
    assert_eq!(
        probe::parse_probe_label("n=3 x=120.5 y=88.0"),
        Some((3, 120.5, 88.0))
    );
    assert_eq!(probe::parse_probe_label("n=0").map(|p| p.0), Some(0));
    assert_eq!(probe::parse_probe_label("hello"), None);
}

#[test]
fn orientation_lists_parse() {
    let all = probe::parse_orientations(&["all".into()]).unwrap();
    assert_eq!(all.len(), 4);
    assert_eq!(
        probe::parse_orientations(&["portrait,landscape-left".into()]).unwrap(),
        vec![UiOrientation::Portrait, UiOrientation::LandscapeLeft]
    );
    assert!(probe::parse_orientations(&["sideways".into()]).is_err());
    assert!(probe::parse_orientations(&[]).unwrap().is_empty());
}

#[test]
fn ios_26_main_screen_name_is_matched_and_unreported_orientation_defaults_to_portrait() {
    // iOS 26.1 `simctl io enumerate` names the main screen `PurpleMain`.
    let listing = "    (1) LCD:\n        Screen ID: 1\n        Device Name: PurpleMain\n        UI Orientation: Landscape Left\n";
    assert_eq!(parse_enumerate(listing)[0].device_name, "primary");
    let ipad_caps = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>displays</key><array>
<dict><key>deviceName</key><string>primary</string><key>screenID</key><integer>1</integer>
<key>width</key><integer>1668</integer><key>height</key><integer>2420</integer>
<key>scale</key><integer>2</integer><key>nativeRotation</key><integer>270</integer>
<key>hasDigitizer</key><true/></dict></array></dict></plist>"#;
    let ipad = DeviceDisplaySpecs::from_capabilities(
        "com.apple.CoreSimulator.SimDeviceType.iPad-Pro-11-inch-M5-12GB",
        ipad_caps.as_bytes(),
    )
    .unwrap();
    let f = facts(&ipad.device_type_id);
    let live =
        live::build_live_transform(&ipad, &f, &parse_enumerate(listing), None, &[], &[]).unwrap();
    assert_eq!(live.orientation, Some(UiOrientation::LandscapeLeft));
    // No orientation reported: portrait, not the panel's nativeRotation of 270.
    let none = live::build_live_transform(&ipad, &f, &[], None, &[], &[]).unwrap();
    assert_eq!(none.orientation, None);
    assert_eq!(none.ui_size_pt(), (834.0, 1210.0));
    assert_eq!(none.calibration, CalibrationStatus::Identity);
}
