use super::baseline::reset_to_clean_baseline_with;
use super::disabled::{attribute_layers, verify_stock_with};
use super::fake::FakeDeviceOps;
use super::ops::{
    parse_clock_24h, primary_orientation, set_clock_24h_with, status_bar_list_has_override,
};
use super::*;
use crate::boot::fake::{fail, ok, print_disabled, FakeRunner};
use crate::posture::SimOrientation;

const UDID: &str = "00000000-0000-4000-8000-0000000000C3";

fn light_large() -> DeviceUiState {
    DeviceUiState {
        appearance: Some("light".into()),
        content_size: Some("large".into()),
        increase_contrast: Some(false),
        clock_24h: Some(false),
        status_bar_overridden: Some(false),
        orientation: Some(UiOrientation::Portrait),
        ..DeviceUiState::default()
    }
}

fn sets(ops: &FakeDeviceOps) -> Vec<String> {
    ops.events()
        .into_iter()
        .filter(|e| e.starts_with("set ") || e.starts_with("fail "))
        .collect()
}

#[test]
fn ledger_keeps_the_first_original_and_forgets_a_field_set_back_to_it() {
    let mut l = DeviceStateLedger::new(UDID, "boot-1");
    l.record(
        Some(FieldValue::Appearance("light".into())),
        FieldValue::Appearance("dark".into()),
        "sim ui",
        10,
    );
    // A later change keeps the original from before XCLoom's first change.
    l.record(
        Some(FieldValue::Appearance("dark".into())),
        FieldValue::Appearance("dark".into()),
        "sim screenshot",
        11,
    );
    assert_eq!(
        l.original(DeviceField::Appearance),
        Some(FieldValue::Appearance("light".into()))
    );
    assert_eq!(l.mutations.len(), 1, "one entry per field");
    assert_eq!(l.mutations[0].source, "sim screenshot");
    assert_eq!(
        l.mutations[0].before,
        Some(FieldValue::Appearance("light".into()))
    );

    // `xxxl` is the same text size as `extra-extra-extra-large`.
    l.record(
        Some(FieldValue::ContentSize("large".into())),
        FieldValue::ContentSize("xxxl".into()),
        "sim ui",
        12,
    );
    l.record(
        None,
        FieldValue::ContentSize("default".into()),
        "sim ui",
        13,
    );
    assert!(
        !l.touched(DeviceField::ContentSize),
        "back at the original: nothing to restore"
    );

    l.record(None, FieldValue::Appearance("light".into()), "sim ui", 14);
    assert!(l.mutations.is_empty());
    assert_eq!(l.last_known.appearance.as_deref(), Some("light"));
}

#[test]
fn ledger_store_roundtrips_and_drops_per_boot_fields_on_reboot() {
    let td = tempfile::tempdir().unwrap();
    let store = LedgerStore::new(td.path());
    store
        .update(UDID, "boot-1", |l| {
            l.record(
                Some(FieldValue::Appearance("light".into())),
                FieldValue::Appearance("dark".into()),
                "sim ui",
                1,
            );
            l.record(
                Some(FieldValue::HingeDeg(0.0)),
                FieldValue::HingeDeg(180.0),
                "sim hinge",
                1,
            );
            l.record(
                Some(FieldValue::StatusBarOverridden(false)),
                FieldValue::StatusBarOverridden(true),
                "status bar",
                1,
            );
        })
        .unwrap();
    let same_boot = store.load(UDID, "boot-1");
    assert_eq!(same_boot.mutations.len(), 3);
    assert_eq!(same_boot.last_known.hinge_deg, Some(180.0));

    // CoreSimulator keeps the appearance across a reboot; the hinge and status bar reset.
    let rebooted = store.load(UDID, "boot-2");
    assert_eq!(rebooted.mutations.len(), 1);
    assert!(rebooted.touched(DeviceField::Appearance));
    assert_eq!(rebooted.last_known.hinge_deg, None);
    assert_eq!(rebooted.boot_token, "boot-2");

    // A ledger with nothing left in it is removed.
    store
        .update(UDID, "boot-2", |l| l.forget(DeviceField::Appearance))
        .unwrap();
    assert!(!td.path().join(format!("{UDID}.json")).exists());
    assert!(store.update("../evil", "b", |_| ()).is_err());
}

#[test]
fn restore_all_puts_back_originals_and_reports_drift_unknown_and_failures() {
    let td = tempfile::tempdir().unwrap();
    let store = LedgerStore::new(td.path());
    store
        .update(UDID, "b", |l| {
            l.record(
                Some(FieldValue::Appearance("light".into())),
                FieldValue::Appearance("dark".into()),
                "sim ui",
                1,
            );
            l.record(
                Some(FieldValue::ContentSize("large".into())),
                FieldValue::ContentSize("ax-xxxl".into()),
                "sim ui",
                1,
            );
            l.record(
                Some(FieldValue::Locale("en_US".into())),
                FieldValue::Locale("ja_JP".into()),
                "sim locale",
                1,
            );
            l.record(
                None,
                FieldValue::Orientation(UiOrientation::LandscapeLeft),
                "sim rotate",
                1,
            );
            l.record(
                Some(FieldValue::StatusBarOverridden(false)),
                FieldValue::StatusBarOverridden(true),
                "status bar",
                1,
            );
        })
        .unwrap();
    // Someone else changed the text size after XCLoom; the status bar fails to clear.
    let mut ops = FakeDeviceOps::with_state(DeviceUiState {
        appearance: Some("dark".into()),
        content_size: Some("small".into()),
        locale: Some("ja_JP".into()),
        status_bar_overridden: Some(true),
        orientation: Some(UiOrientation::LandscapeLeft),
        ..DeviceUiState::default()
    });
    ops.fail_on = Some(DeviceField::StatusBarOverridden);
    let rep = restore_all_with(&store, UDID, "b", &mut ops);
    assert_eq!(rep.restored, vec!["appearance", "locale"]);
    assert_eq!(rep.drifted, vec!["content_size"]);
    assert_eq!(rep.unknown_original, vec!["orientation"]);
    assert_eq!(rep.failed.len(), 1);
    assert!(rep.failed[0].starts_with("status_bar_overridden: "));
    assert_eq!(
        sets(&ops),
        vec![
            "set appearance=light",
            "set locale=en_US",
            "fail status_bar_overridden=false"
        ]
    );
    // Only the failed field stays for the next restore.
    let left = store.load(UDID, "b");
    assert_eq!(
        left.mutations
            .iter()
            .map(|m| m.after.field())
            .collect::<Vec<_>>(),
        vec![DeviceField::StatusBarOverridden]
    );
    let again = restore_all_with(
        &store,
        UDID,
        "b",
        &mut FakeDeviceOps::with_state(light_large()),
    );
    assert_eq!(again.restored, vec!["status_bar_overridden"]);
    assert!(store.load(UDID, "b").mutations.is_empty());
}

#[test]
fn scoped_state_puts_back_on_drop_and_only_what_changed() {
    let ops = FakeDeviceOps::with_state(light_large());
    {
        let mut scope = ScopedDeviceState::with_ops(UDID, false, ops.clone());
        scope
            .apply(&[
                FieldValue::Appearance("dark".into()),
                FieldValue::ContentSize("ax-xxxl".into()),
                // Already the current value: not a change, so not put back.
                FieldValue::IncreaseContrast(false),
            ])
            .unwrap();
        scope
            .apply(&[FieldValue::StatusBarOverridden(true)])
            .unwrap();
    }
    assert_eq!(
        sets(&ops),
        vec![
            "set appearance=dark",
            "set content_size=ax-xxxl",
            "set increase_contrast=false",
            "set status_bar_overridden=true",
            "set status_bar_overridden=false",
            "set appearance=light",
            "set content_size=large",
        ]
    );
    assert_eq!(*ops.state.borrow(), light_large());

    // An unreadable trait is left as it is instead of being guessed.
    let unknown = FakeDeviceOps::default();
    {
        let mut scope = ScopedDeviceState::with_ops(UDID, false, unknown.clone());
        scope
            .apply(&[FieldValue::Appearance("dark".into())])
            .unwrap();
    }
    assert_eq!(sets(&unknown), vec!["set appearance=dark"]);
}

#[test]
fn persist_keeps_ui_and_status_bar_but_the_hinge_goes_back_to_its_earlier_angle() {
    let ops = FakeDeviceOps::with_state(DeviceUiState {
        hinge_deg: Some(90.0),
        ..light_large()
    });
    {
        let mut scope = ScopedDeviceState::with_ops(UDID, true, ops.clone());
        scope
            .apply(&[FieldValue::Appearance("dark".into())])
            .unwrap();
        scope
            .apply(&[FieldValue::StatusBarOverridden(true)])
            .unwrap();
        scope.apply(&[FieldValue::HingeDeg(180.0)]).unwrap();
    }
    assert_eq!(
        sets(&ops),
        vec![
            "set appearance=dark",
            "set status_bar_overridden=true",
            "set hinge_deg=180.0",
            "set hinge_deg=90.0",
        ],
        "back to the 90 deg it had before, not folded to 0"
    );
    let reads: Vec<String> = ops
        .events()
        .into_iter()
        .filter(|e| e.starts_with("read "))
        .collect();
    assert_eq!(
        reads,
        vec!["read hinge_deg"],
        "traits kept as set are not read"
    );

    // A hinge angle XCLoom never set this boot is unknown: a Duo boots folded.
    let unknown = FakeDeviceOps::with_state(light_large());
    {
        let mut scope = ScopedDeviceState::with_ops(UDID, false, unknown.clone());
        scope.apply(&[FieldValue::HingeDeg(180.0)]).unwrap();
        let back = scope.restore_now().unwrap();
        assert_eq!(back, vec![FieldValue::HingeDeg(0.0)]);
    }
    assert_eq!(
        sets(&unknown),
        vec!["set hinge_deg=180.0", "set hinge_deg=0.0"]
    );
}

#[test]
fn scoped_restore_goes_on_after_one_field_fails_and_reports_the_error() {
    let mut ops = FakeDeviceOps::with_state(light_large());
    ops.fail_on = Some(DeviceField::StatusBarOverridden);
    let mut scope = ScopedDeviceState::with_ops(UDID, false, ops.clone());
    scope
        .apply(&[FieldValue::Appearance("dark".into())])
        .unwrap();
    scope.note_changed(&[DeviceField::StatusBarOverridden]);
    scope.remember(&[DeviceField::StatusBarOverridden]);
    let err = scope.restore_now().unwrap_err();
    assert!(format!("{err:#}").contains("status_bar_overridden"));
    assert_eq!(
        sets(&ops),
        vec![
            "set appearance=dark",
            "fail status_bar_overridden=false",
            "set appearance=light"
        ]
    );
}

#[test]
fn clean_baseline_reset_reports_what_differed_and_skips_duo_orientation() {
    let mut ops = FakeDeviceOps::with_state(DeviceUiState {
        appearance: Some("dark".into()),
        content_size: Some("accessibility-extra-extra-extra-large".into()),
        increase_contrast: Some(false),
        clock_24h: Some(true),
        status_bar_overridden: None,
        orientation: Some(UiOrientation::LandscapeLeft),
        ..DeviceUiState::default()
    });
    let rep = reset_to_clean_baseline_with(&mut ops, UDID, true);
    assert_eq!(
        rep.reset,
        vec![
            "appearance",
            "content_size",
            "clock_24h",
            "status_bar_overridden",
            "orientation"
        ]
    );
    assert_eq!(rep.unreadable, vec!["status_bar_overridden"]);
    assert!(rep.errors.is_empty());
    assert_eq!(rep.state, light_large());
    assert_eq!(*ops.state.borrow(), light_large());

    // Already clean: nothing is set.
    let mut clean = FakeDeviceOps::with_state(light_large());
    let rep = reset_to_clean_baseline_with(&mut clean, UDID, true);
    assert!(rep.reset.is_empty());
    assert!(sets(&clean).is_empty());

    // An iPhone Duo keeps the orientation of its fold posture; a failed field is reported.
    let mut duo = FakeDeviceOps::with_state(DeviceUiState {
        orientation: Some(UiOrientation::LandscapeLeft),
        clock_24h: Some(true),
        ..light_large()
    });
    duo.fail_on = Some(DeviceField::Clock24h);
    let rep = reset_to_clean_baseline_with(&mut duo, UDID, false);
    assert!(rep.reset.is_empty());
    assert_eq!(rep.skipped.len(), 1);
    assert!(rep.skipped[0].starts_with("orientation"));
    assert_eq!(rep.errors.len(), 1);
    assert!(rep.errors[0].starts_with("clock_24h: "));
    assert_eq!(rep.state.clock_24h, Some(true), "reports the state it left");
    assert_eq!(
        duo.state.borrow().orientation,
        Some(UiOrientation::LandscapeLeft)
    );
}

#[test]
fn print_disabled_parsing_counts_only_disabled_and_rejects_unknown_output() {
    // Captured from `xcrun simctl spawn <udid> launchctl print-disabled system` on iOS 27.3.
    let real = "\tdisabled services = {\n\t\t\"com.apple.companionmessagesd\" => enabled\n\t\t\"com.apple.chronod\" => disabled\n\t\t\"com.apple.searchd\" => true\n\t\t\"com.example.thirdparty\" => disabled\n\t}\n";
    let got = parse_print_disabled(real).unwrap();
    assert_eq!(
        got.into_iter().collect::<Vec<_>>(),
        vec![
            "com.apple.chronod",
            "com.apple.searchd",
            "com.example.thirdparty"
        ]
    );
    assert!(parse_print_disabled("\tdisabled services = {\n\t}\n")
        .unwrap()
        .is_empty());
    assert!(
        parse_print_disabled("").is_err(),
        "no block is not 'nothing disabled'"
    );
    assert!(parse_print_disabled("Unrecognized subcommand").is_err());
}

#[test]
fn stock_verification_names_each_disabled_daemon_and_its_layer() {
    let td = tempfile::tempdir().unwrap();
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("tmp");
    let tmp_plist = crate::boot::sim_disabled_plist_path(&tmp_root, UDID).unwrap();
    std::fs::create_dir_all(tmp_plist.parent().unwrap()).unwrap();
    xcloom_core::plist_ext::merge_plist_bool_entries(
        &tmp_plist,
        &[
            ("com.apple.chronod", true),
            ("com.apple.pairedsyncd", false),
        ],
        xcloom_core::plist_ext::PlistFormat::Xml,
    )
    .unwrap();
    let data_plist = crate::boot::sim_data_disabled_plist_path(&devices_root, UDID);
    std::fs::create_dir_all(data_plist.parent().unwrap()).unwrap();
    xcloom_core::plist_ext::merge_plist_bool_entries(
        &data_plist,
        &[("com.apple.searchd", true)],
        xcloom_core::plist_ext::PlistFormat::Binary,
    )
    .unwrap();

    let mut runner = FakeRunner::new(|_, args| {
        if args.iter().any(|a| a == "print-disabled") {
            return print_disabled(&[
                "com.apple.chronod",
                "com.apple.searchd",
                "com.apple.mobiletimerd",
                "com.example.notapple",
            ]);
        }
        ok("")
    });
    let v = verify_stock_with(&mut runner, UDID, Some((&devices_root, &tmp_root))).unwrap();
    assert!(runner.ran(&[
        "simctl",
        "spawn",
        UDID,
        "launchctl",
        "print-disabled",
        "system"
    ]));
    assert_eq!(
        v.disabled,
        vec![
            DisabledEntry {
                label: "com.apple.chronod".into(),
                layer: DisabledLayer::LaunchdTmp
            },
            DisabledEntry {
                label: "com.apple.mobiletimerd".into(),
                layer: DisabledLayer::Runtime
            },
            DisabledEntry {
                label: "com.apple.searchd".into(),
                layer: DisabledLayer::DataVolume
            },
        ]
    );
    let msg = v.failure(UDID, false).unwrap();
    assert!(msg.contains("com.apple.chronod (launchd_tmp)"), "{msg}");
    assert!(msg.contains("com.apple.searchd (data_volume)"), "{msg}");
    assert!(msg.contains("com.apple.mobiletimerd (runtime)"), "{msg}");
    assert!(!msg.contains("notapple"));
    assert!(v
        .failure(UDID, true)
        .unwrap()
        .contains("boot it again with --stock"));

    let mut clean = FakeRunner::new(|_, _| print_disabled(&[]));
    assert!(verify_stock_with(&mut clean, UDID, None)
        .unwrap()
        .is_stock());
    let mut broken = FakeRunner::new(|_, _| fail(1, "Unable to lookup in current state: Shutdown"));
    assert!(
        verify_stock_with(&mut broken, UDID, None).is_err(),
        "a check that cannot run is an error, never a pass"
    );
    let mut empty = FakeRunner::new(|_, _| ok(""));
    assert!(verify_stock_with(&mut empty, UDID, None).is_err());
    assert_eq!(
        attribute_layers(&Default::default(), &[]),
        Vec::<DisabledEntry>::new()
    );
}

#[test]
fn device_state_reads_parse_simctl_output() {
    let mut runner = FakeRunner::new(|_, args| {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        match a.as_slice() {
            [_, "ui", _, "appearance"] => ok("dark\n"),
            [_, "ui", _, "content_size"] => ok("extra-extra-extra-large\n"),
            [_, "ui", _, "increase_contrast"] => ok("enabled\n"),
            [_, "spawn", _, "defaults", "read", _, "AppleLocale"] => ok("ja_JP\n"),
            [_, "spawn", _, "defaults", "read", _, "AppleICUForce24HourTime"] => fail(
                1,
                "Error: Could not find key 'AppleICUForce24HourTime' in domain 'kCFPreferencesAnyApplication'.",
            ),
            [_, "status_bar", _, "list"] => ok(
                "Current Status Bar Overrides:\n=============================\nTime: 9:41 \n",
            ),
            [_, "io", _, "enumerate"] => ok(
                "    (1) LCD:\n        Device Name: primary\n        UI Orientation: Landscape Left\n        Device Name: external-0\n        UI Orientation: Ambiguous\n",
            ),
            _ => fail(1, "unexpected"),
        }
    });
    let st = read_device_state_with(&mut runner, UDID, &DeviceField::ALL);
    assert_eq!(st.appearance.as_deref(), Some("dark"));
    assert_eq!(st.content_size.as_deref(), Some("extra-extra-extra-large"));
    assert_eq!(st.increase_contrast, Some(true));
    assert_eq!(st.locale.as_deref(), Some("ja_JP"));
    assert_eq!(st.clock_24h, Some(false), "a missing key means not forced");
    assert_eq!(st.status_bar_overridden, Some(true));
    assert_eq!(st.orientation, Some(UiOrientation::LandscapeLeft));
    assert_eq!(st.hinge_deg, None);

    assert!(!status_bar_list_has_override(
        "Current Status Bar Overrides:\n=============================\n"
    ));
    assert_eq!(parse_clock_24h(&ok("1\n")), Some(true));
    assert_eq!(parse_clock_24h(&fail(1, "Domain not reachable")), None);
    assert_eq!(
        primary_orientation("Device Name: primary\nUI Orientation: Portrait\n"),
        Some(UiOrientation::Portrait)
    );

    // Unreadable values stay unknown.
    let mut down = FakeRunner::new(|_, _| fail(149, "device is not booted"));
    let st = read_device_state_with(&mut down, UDID, &DeviceField::ALL);
    assert_eq!(st, DeviceUiState::default());
}

#[test]
fn clock_and_orientation_mappings() {
    let mut runner = FakeRunner::new(|_, args| {
        if args.iter().any(|a| a == "delete") {
            fail(1, "Domain (.GlobalPreferences) not found.\nDefaults have not been changed.\n2026 defaults[1:2] Key AppleICUForce24HourTime does not exist in domain")
        } else {
            ok("")
        }
    });
    set_clock_24h_with(&mut runner, UDID, true).unwrap();
    assert!(runner.ran(&[
        "write",
        ".GlobalPreferences",
        "AppleICUForce24HourTime",
        "-bool",
        "YES"
    ]));
    set_clock_24h_with(&mut runner, UDID, false).unwrap();
    assert!(runner.ran(&["delete", ".GlobalPreferences", "AppleICUForce24HourTime"]));

    for q in [
        UiOrientation::Portrait,
        UiOrientation::LandscapeLeft,
        UiOrientation::PortraitUpsideDown,
        UiOrientation::LandscapeRight,
    ] {
        assert_eq!(
            UiOrientation::from_device_orientation(q.device_orientation()),
            Some(q)
        );
    }
    assert_eq!(
        UiOrientation::from_device_orientation(SimOrientation::FaceUp),
        None
    );
    assert_eq!(
        UiOrientation::parse("Portrait Upside Down"),
        Some(UiOrientation::PortraitUpsideDown)
    );
    assert_eq!(UiOrientation::parse("Ambiguous"), None);
    assert_eq!(
        serde_json::to_value(FieldValue::Orientation(UiOrientation::LandscapeRight)).unwrap(),
        serde_json::json!({"field": "orientation", "value": "landscape-right"})
    );
}

#[test]
fn release_does_not_warn_about_per_boot_fields_nobody_can_read() {
    let r = super::RestoreAllReport {
        unknown_original: vec!["hinge_deg".into(), "orientation".into()],
        ..Default::default()
    };
    assert!(super::release_messages("U", &r).is_empty());
    let r = super::RestoreAllReport {
        unknown_original: vec!["hinge_deg".into(), "content_size".into()],
        ..Default::default()
    };
    let msgs = super::release_messages("U", &r);
    assert_eq!(msgs.len(), 1);
    assert!(
        msgs[0].contains("could not put back content_size:"),
        "{msgs:?}"
    );
    assert!(!msgs[0].contains("hinge_deg"), "{msgs:?}");
}

#[test]
fn an_appearance_only_screenshot_leaves_a_hand_set_text_size_alone() {
    // The caller set an accessibility text size by hand; the screenshot only asks for dark.
    let ops = FakeDeviceOps::with_state(DeviceUiState {
        content_size: Some("accessibility-extra-extra-extra-large".into()),
        ..light_large()
    });
    {
        let mut scope = ScopedDeviceState::with_ops(UDID, false, ops.clone());
        let ui = crate::SimUiSettings {
            appearance: Some("dark".into()),
            ..crate::SimUiSettings::default()
        };
        scope.apply(&DeviceUiState::values_from_ui(&ui)).unwrap();
    }
    assert_eq!(
        sets(&ops),
        vec!["set appearance=dark", "set appearance=light"]
    );
    let reads: Vec<String> = ops
        .events()
        .into_iter()
        .filter(|e| e.starts_with("read "))
        .collect();
    assert_eq!(reads, vec!["read appearance"]);
    assert_eq!(
        ops.state.borrow().content_size.as_deref(),
        Some("accessibility-extra-extra-extra-large")
    );
}
