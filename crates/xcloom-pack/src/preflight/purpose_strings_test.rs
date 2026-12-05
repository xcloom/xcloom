use super::*;
use crate::preflight::privacy_manifest_tests::{build_synthetic_macho64, SyntheticMachoSpec};
use std::fs;

const N_UNDF_EXT: u8 = 0x01;

fn write_bin(dir: &std::path::Path, name: &str, spec: &SyntheticMachoSpec<'_>) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, build_synthetic_macho64(spec)).unwrap();
    p
}

fn info(pairs: &[(&str, &str)]) -> plist::Dictionary {
    let mut d = plist::Dictionary::new();
    for (k, v) in pairs {
        d.insert((*k).into(), plist::Value::String((*v).into()));
    }
    d
}

fn check(bins: Vec<PathBuf>, info: &plist::Dictionary) -> Vec<PreflightIssue> {
    check_purpose_strings(
        &PurposeUnit {
            label: "Demo.app".into(),
            info,
            binaries: bins,
        },
        "error",
    )
}

#[test]
fn camera_and_microphone_symbols_without_keys_are_itms_90683_naming_the_symbol() {
    let td = tempfile::tempdir().unwrap();
    let bin = write_bin(
        td.path(),
        "Demo",
        &SyntheticMachoSpec {
            symbols: &[
                ("_OBJC_CLASS_$_ARSession", N_UNDF_EXT),
                ("_AVAudioSessionCategoryPlayAndRecord", N_UNDF_EXT),
            ],
            ..Default::default()
        },
    );
    let issues = check(vec![bin], &info(&[]));
    assert_eq!(issues.len(), 2, "{issues:?}");
    assert!(issues
        .iter()
        .all(|i| i.code == "ITMS-90683" && i.severity == "error"));
    let camera = issues
        .iter()
        .find(|i| i.message.contains("NSCameraUsageDescription"))
        .unwrap();
    assert!(camera.message.contains("_OBJC_CLASS_$_ARSession (in Demo)"));
    assert!(camera.message.contains("has no NSCameraUsageDescription"));
    let mic = issues
        .iter()
        .find(|i| i.message.contains("NSMicrophoneUsageDescription"))
        .unwrap();
    assert!(mic.message.contains("_AVAudioSessionCategoryPlayAndRecord"));
}

#[test]
fn present_keys_satisfy_rules_and_empty_values_do_not() {
    let td = tempfile::tempdir().unwrap();
    let bin = write_bin(
        td.path(),
        "Demo",
        &SyntheticMachoSpec {
            symbols: &[
                ("_OBJC_CLASS_$_AVCaptureVideoDataOutput", N_UNDF_EXT),
                ("_OBJC_CLASS_$_CLLocationManager", N_UNDF_EXT),
            ],
            ..Default::default()
        },
    );
    let ok = info(&[
        ("NSCameraUsageDescription", "Scans documents."),
        (
            "NSLocationWhenInUseUsageDescription",
            "Shows nearby places.",
        ),
    ]);
    assert!(check(vec![bin.clone()], &ok).is_empty());

    let empty = info(&[
        ("NSCameraUsageDescription", "  "),
        (
            "NSLocationAlwaysAndWhenInUseUsageDescription",
            "Tracks runs.",
        ),
    ]);
    let issues = check(vec![bin], &empty);
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert!(issues[0]
        .message
        .contains("has an empty NSCameraUsageDescription"));
}

#[test]
fn ambiguous_classes_need_their_access_selector_in_the_same_binary() {
    let td = tempfile::tempdir().unwrap();
    // AVAudioSession for playback and AVAudioEngine without `inputNode` need no microphone key;
    // HKHealthStore without the authorization request needs no Health key.
    let playback = write_bin(
        td.path(),
        "Playback",
        &SyntheticMachoSpec {
            symbols: &[
                ("_OBJC_CLASS_$_AVAudioSession", N_UNDF_EXT),
                ("_AVAudioSessionCategoryPlayback", N_UNDF_EXT),
                ("_OBJC_CLASS_$_AVAudioEngine", N_UNDF_EXT),
                ("_OBJC_CLASS_$_HKHealthStore", N_UNDF_EXT),
                ("_OBJC_CLASS_$_PHPickerViewController", N_UNDF_EXT),
                ("_OBJC_CLASS_$_CMMotionManager", N_UNDF_EXT),
            ],
            objc_methnames: &["setCategory:error:", "isHealthDataAvailable"],
            ..Default::default()
        },
    );
    assert!(check(vec![playback], &info(&[])).is_empty());

    // The selector alone (for example the app's own delegate method name) is not enough either.
    let selector_only = write_bin(
        td.path(),
        "SelectorOnly",
        &SyntheticMachoSpec {
            symbols: &[("_printf", N_UNDF_EXT)],
            objc_methnames: &[
                "inputNode",
                "requestTrackingAuthorizationWithCompletionHandler:",
            ],
            ..Default::default()
        },
    );
    assert!(check(vec![selector_only], &info(&[])).is_empty());

    // Class and selector in one binary do fire.
    let recorder = write_bin(
        td.path(),
        "Tuner",
        &SyntheticMachoSpec {
            symbols: &[("_OBJC_CLASS_$_AVAudioEngine", N_UNDF_EXT)],
            objc_methnames: &["inputNode"],
            ..Default::default()
        },
    );
    let issues = check(vec![recorder], &info(&[]));
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert!(issues[0]
        .message
        .contains("_OBJC_CLASS_$_AVAudioEngine + -inputNode (in Tuner)"));
}

#[test]
fn healthkit_swift_overlay_authorization_request_needs_a_health_key() {
    let td = tempfile::tempdir().unwrap();
    let bin = write_bin(
        td.path(),
        "Steps",
        &SyntheticMachoSpec {
            chained_imports: &[
                "_OBJC_CLASS_$_HKHealthStore",
                "_$sSo13HKHealthStoreC9HealthKitE20requestAuthorization7toShare4readyShySo12HKSampleTypeCG_ShySo08HKObjectK0CGtYaKF",
            ],
            ..Default::default()
        },
    );
    let issues = check(vec![bin.clone()], &info(&[]));
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert!(issues[0]
        .message
        .contains("NSHealthShareUsageDescription or NSHealthUpdateUsageDescription"));
    assert!(check(
        vec![bin],
        &info(&[("NSHealthShareUsageDescription", "Reads steps.")])
    )
    .is_empty());
}

#[test]
fn photo_add_only_accepts_either_photo_key_and_framework_binaries_count_for_the_host() {
    let td = tempfile::tempdir().unwrap();
    let app_bin = write_bin(
        td.path(),
        "Demo",
        &SyntheticMachoSpec {
            symbols: &[("_printf", N_UNDF_EXT)],
            ..Default::default()
        },
    );
    let sdk_bin = write_bin(
        td.path(),
        "ShareSDK",
        &SyntheticMachoSpec {
            filetype: 6,
            chained_imports: &["_UIImageWriteToSavedPhotosAlbum"],
            ..Default::default()
        },
    );
    let issues = check(vec![app_bin.clone(), sdk_bin.clone()], &info(&[]));
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert!(issues[0].message.contains("(in ShareSDK)"));
    assert!(issues[0]
        .message
        .contains("NSPhotoLibraryAddUsageDescription or NSPhotoLibraryUsageDescription"));
    for key in [
        "NSPhotoLibraryAddUsageDescription",
        "NSPhotoLibraryUsageDescription",
    ] {
        assert!(check(
            vec![app_bin.clone(), sdk_bin.clone()],
            &info(&[(key, "Saves edited photos.")])
        )
        .is_empty());
    }
}

#[test]
fn bare_phphotolibrary_and_cllocationmanager_are_downgraded_to_warning_while_access_selectors_stay_error(
) {
    let td = tempfile::tempdir().unwrap();

    // 1. Bare PHPhotoLibrary (e.g. PHPickerConfiguration(photoLibrary: .shared())) -> warning, not hard error.
    let picker_bin = write_bin(
        td.path(),
        "Picker",
        &SyntheticMachoSpec {
            symbols: &[
                ("_OBJC_CLASS_$_PHPickerViewController", N_UNDF_EXT),
                ("_OBJC_CLASS_$_PHPhotoLibrary", N_UNDF_EXT),
            ],
            objc_methnames: &["sharedPhotoLibrary"],
            ..Default::default()
        },
    );
    let picker_issues = check(vec![picker_bin], &info(&[]));
    assert_eq!(picker_issues.len(), 1, "{picker_issues:?}");
    assert_eq!(picker_issues[0].code, "ITMS-90683");
    assert_eq!(picker_issues[0].severity, "warning");

    // 2. PHPhotoLibrary + performChanges:completionHandler: -> hard error preserved.
    let write_photo_bin = write_bin(
        td.path(),
        "PhotoWriter",
        &SyntheticMachoSpec {
            symbols: &[("_OBJC_CLASS_$_PHPhotoLibrary", N_UNDF_EXT)],
            objc_methnames: &["performChanges:completionHandler:"],
            ..Default::default()
        },
    );
    let writer_issues = check(vec![write_photo_bin], &info(&[]));
    assert_eq!(writer_issues.len(), 1, "{writer_issues:?}");
    assert_eq!(writer_issues[0].code, "ITMS-90683");
    assert_eq!(writer_issues[0].severity, "error");
    assert!(writer_issues[0]
        .message
        .contains("_OBJC_CLASS_$_PHPhotoLibrary + -performChanges:completionHandler:"));

    // 3. Bare CLLocationManager (e.g. authorizationStatus / locationServicesEnabled) -> warning.
    let loc_check_bin = write_bin(
        td.path(),
        "LocCheck",
        &SyntheticMachoSpec {
            symbols: &[("_OBJC_CLASS_$_CLLocationManager", N_UNDF_EXT)],
            objc_methnames: &["locationServicesEnabled"],
            ..Default::default()
        },
    );
    let loc_warn = check(vec![loc_check_bin], &info(&[]));
    assert_eq!(loc_warn.len(), 1, "{loc_warn:?}");
    assert_eq!(loc_warn[0].code, "ITMS-90683");
    assert_eq!(loc_warn[0].severity, "warning");

    // 4. CLLocationManager + requestWhenInUseAuthorization -> hard error preserved.
    let loc_req_bin = write_bin(
        td.path(),
        "LocReq",
        &SyntheticMachoSpec {
            symbols: &[("_OBJC_CLASS_$_CLLocationManager", N_UNDF_EXT)],
            objc_methnames: &["requestWhenInUseAuthorization"],
            ..Default::default()
        },
    );
    let loc_err = check(vec![loc_req_bin], &info(&[]));
    assert_eq!(loc_err.len(), 1, "{loc_err:?}");
    assert_eq!(loc_err[0].code, "ITMS-90683");
    assert_eq!(loc_err[0].severity, "error");
    assert!(loc_err[0]
        .message
        .contains("_OBJC_CLASS_$_CLLocationManager + -requestWhenInUseAuthorization"));
}
