use super::*;

#[test]
fn orientation_parse_handles_kebab_camel_and_aliases() {
    assert_eq!(
        SimOrientation::parse("portrait").unwrap(),
        SimOrientation::Portrait
    );
    assert_eq!(
        SimOrientation::parse("portrait-upside-down").unwrap(),
        SimOrientation::PortraitUpsideDown
    );
    assert_eq!(
        SimOrientation::parse("portraitUpsideDown").unwrap(),
        SimOrientation::PortraitUpsideDown
    );
    assert_eq!(
        SimOrientation::parse("landscape-left").unwrap(),
        SimOrientation::LandscapeLeft
    );
    assert_eq!(
        SimOrientation::parse("landscape").unwrap(),
        SimOrientation::LandscapeLeft
    );
    assert_eq!(
        SimOrientation::parse("landscapeRight").unwrap(),
        SimOrientation::LandscapeRight
    );
    assert_eq!(
        SimOrientation::parse("face-up").unwrap(),
        SimOrientation::FaceUp
    );
    assert_eq!(
        SimOrientation::parse("faceDown").unwrap(),
        SimOrientation::FaceDown
    );
    assert!(SimOrientation::parse("diagonal").is_err());
}

#[test]
fn rotate_status_compares_against_the_expected_interface_orientation() {
    // `simctl io enumerate` excerpts from an iOS 27.3 iPhone Duo (unfolded) and iPhone 18 Pro.
    let duo = "    (1) LCD:\n        Screen ID: 1\n        Device Name: primary\n        UI Orientation: Landscape Left\n    (2) TVOut:\n        Device Name: external-0\n        UI Orientation: Ambiguous\n    (3) LCD-1:\n        Device Name: primary-1\n        UI Orientation: Landscape Left\n";
    let duo_o = primary_ui_orientations(duo).unwrap();
    assert_eq!(duo_o, "primary=Landscape Left, primary-1=Landscape Left");
    // The Duo ignores the request: the interface stays landscape-left.
    let (status, reason) = rotate_status(SimOrientation::Portrait, Some(&duo_o), Some(&duo_o));
    assert_eq!(status, "contradicted");
    assert!(reason.unwrap().contains("iPhone Duo"));

    let portrait =
        primary_ui_orientations("        Device Name: primary\n        UI Orientation: Portrait\n");
    let landscape_left = primary_ui_orientations(
        "        Device Name: primary\n        UI Orientation: Landscape Left\n",
    );
    // Device landscape-right shows the interface in landscape-left (measured on iOS 27.3).
    assert_eq!(
        rotate_status(
            SimOrientation::LandscapeRight,
            portrait.as_deref(),
            landscape_left.as_deref()
        ),
        ("ok", None)
    );
    // Turning somewhere else is not success.
    let (s2, r2) = rotate_status(
        SimOrientation::LandscapeLeft,
        portrait.as_deref(),
        landscape_left.as_deref(),
    );
    assert_eq!(s2, "contradicted");
    assert!(r2.unwrap().contains("instead of landscape-right"));
    // Already there: ok.
    assert_eq!(
        rotate_status(
            SimOrientation::Portrait,
            portrait.as_deref(),
            portrait.as_deref()
        )
        .0,
        "ok"
    );
    assert_eq!(
        rotate_status(
            SimOrientation::FaceUp,
            portrait.as_deref(),
            portrait.as_deref()
        )
        .0,
        "unverified"
    );
    assert_eq!(
        rotate_status(SimOrientation::Portrait, None, None).0,
        "unverified"
    );
    assert_eq!(primary_ui_orientations("no screens"), None);
}

#[test]
fn hinge_status_reads_the_inner_display() {
    assert_eq!(hinge_status(180.0, Some(true)).0, "ok");
    assert_eq!(hinge_status(0.0, Some(false)).0, "ok");
    assert_eq!(hinge_status(90.0, Some(true)).0, "ok");
    let (s, r) = hinge_status(180.0, Some(false));
    assert_eq!(s, "contradicted");
    assert!(r.unwrap().contains("dark"));
    assert_eq!(hinge_status(0.0, Some(true)).0, "contradicted");
    assert_eq!(hinge_status(0.0, None).0, "unverified");
}

#[test]
fn dark_frames_are_recognised() {
    use crate::png_diff::{encode_png_rgba, RgbaImage};
    let solid = |v: u8| {
        encode_png_rgba(&RgbaImage {
            width: 32,
            height: 32,
            pixels: [v, v, v, 255].repeat(32 * 32),
        })
        .unwrap()
    };
    assert_eq!(is_dark_frame(&solid(0)), Some(true));
    assert_eq!(is_dark_frame(&solid(255)), Some(false));
    let mut mixed = [0u8, 0, 0, 255].repeat(32 * 32);
    for px in mixed.as_chunks_mut::<4>().0.iter_mut().take(512) {
        px.copy_from_slice(&[230, 230, 230, 255]);
    }
    let mixed = encode_png_rgba(&RgbaImage {
        width: 32,
        height: 32,
        pixels: mixed,
    })
    .unwrap();
    assert_eq!(is_dark_frame(&mixed), Some(false));
    assert_eq!(is_dark_frame(b"not a png"), None);
}

#[test]
fn devicectl_orientation_args_and_hinge_validation() {
    let udid = "00000000-0000-4000-8000-0000000000D4";
    let args = build_devicectl_orientation_args(udid, SimOrientation::LandscapeLeft);
    assert_eq!(
        args,
        vec![
            OsString::from("devicectl"),
            OsString::from("device"),
            OsString::from("orientation"),
            OsString::from("set"),
            OsString::from("--device"),
            OsString::from(udid),
            OsString::from("landscapeLeft"),
        ]
    );

    assert_eq!(validate_hinge_angle(0.0).unwrap(), 0.0);
    assert_eq!(validate_hinge_angle(90.0).unwrap(), 90.0);
    assert_eq!(validate_hinge_angle(180.0).unwrap(), 180.0);
    assert!(validate_hinge_angle(-0.1).is_err());
    assert!(validate_hinge_angle(180.1).is_err());
    assert!(validate_hinge_angle(f64::NAN).is_err());
    assert!(validate_hinge_angle(f64::INFINITY).is_err());

    assert_eq!(classify_hinge_posture(0.0), "folded");
    assert_eq!(classify_hinge_posture(90.0), "half-folded");
    assert_eq!(classify_hinge_posture(180.0), "unfolded");

    assert!(displays_output_indicates_foldable(
        "    (3) LCD-1:\n        Screen ID: 3\n        Device Name: primary-1\n"
    ));
    assert!(!displays_output_indicates_foldable(
        "    (1) LCD:\n        Screen ID: 1\n        Device Name: primary\n"
    ));
    // A display name that merely mentions primary-1 elsewhere is not a foldable.
    assert!(!displays_output_indicates_foldable(
        "Port: primary-1 (Main Screen 1)"
    ));
}

#[test]
fn hinge_posture_state_is_idempotent_within_same_boot_and_resets_across_reboots() {
    use crate::device_state::{FieldValue, LedgerStore};
    let td = tempfile::tempdir().unwrap();
    let store = LedgerStore::new(td.path());
    let udid = "00000000-0000-4000-8000-0000000000A1";
    let hinge = |token: &str| store.load(udid, token).last_known.hinge_deg;
    assert_eq!(hinge("boot-1"), None);
    assert!(!is_hinge_already_at_target(None, 0.0));

    store
        .update(udid, "boot-1", |l| {
            l.record(None, FieldValue::HingeDeg(0.0), "sim hinge", 1)
        })
        .unwrap();
    let loaded = hinge("boot-1");
    assert_eq!(loaded, Some(0.0));
    assert!(is_hinge_already_at_target(loaded, 0.0));
    assert!(!is_hinge_already_at_target(loaded, 180.0));

    // Different simulator boot session invalidates stale posture state.
    assert_eq!(hinge("boot-2"), None);

    // Default iPhone Duo display follows active hinge posture: unfolded -> inner (`primary-1`),
    // folded or unknown -> cover (`primary`).
    assert_eq!(
        default_duo_display_for_hinge_angle(None),
        SimDisplayTarget::Primary
    );
    assert_eq!(
        default_duo_display_for_hinge_angle(Some(0.0)),
        SimDisplayTarget::Primary
    );
    assert_eq!(
        default_duo_display_for_hinge_angle(Some(15.0)),
        SimDisplayTarget::Primary
    );
    assert_eq!(
        default_duo_display_for_hinge_angle(Some(90.0)),
        SimDisplayTarget::Primary1
    );
    assert_eq!(
        default_duo_display_for_hinge_angle(Some(180.0)),
        SimDisplayTarget::Primary1
    );
    assert_eq!(
        default_duo_display_for_hinge_angle(Some(f64::NAN)),
        SimDisplayTarget::Primary
    );
}
