//! Missing purpose strings (`ITMS-90683`).
//!
//! App Store Connect rejects a build whose binary references a protected-resource API (camera,
//! microphone, photos, location, contacts, ...) when the bundle's `Info.plist` lacks the matching
//! `NS*UsageDescription` key. This check reads the same references with the shared Mach-O
//! scanner ([`scan_macho_file_refs`]): imported symbols and `__objc_methname` selectors.
//!
//! To keep false positives low, a rule fires only on an API that by itself requests access (a
//! capture output class, `CLLocationManager`, ...). Classes that are also used without access
//! (`AVAudioSession`, `EKEventStore`, `HKHealthStore`) count only together with the selector that
//! requests access, in the same binary. Every finding names the symbol that triggered it.

use super::privacy_manifest::{scan_macho_file_refs, MachoRefMatchers};
use super::PreflightIssue;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// One protected resource and the APIs that need its purpose string.
pub(crate) struct PurposeRule {
    /// What the user is asked to share, for the message ("camera", "microphone", ...).
    pub resource: &'static str,
    /// Any of these `Info.plist` keys with a non-empty value satisfies the rule.
    pub keys: &'static [&'static str],
    /// Imported symbols that each require the key on their own (strong trigger).
    pub symbols: &'static [&'static str],
    /// `(imported class, selector)` pairs that require the key only when both appear in one binary (strong trigger).
    pub class_with_selector: &'static [(&'static str, &'static str)],
    /// Broad imported class symbols that can appear without requesting user access (for example
    /// `PHPickerConfiguration(photoLibrary: .shared())`, `CLLocationManager.locationServicesEnabled()`,
    /// or transitive SDK references). Downgraded to `warning` unless paired with an access selector.
    pub warning_only_symbols: &'static [&'static str],
}

pub(crate) const PURPOSE_RULES: &[PurposeRule] = &[
    PurposeRule {
        resource: "camera",
        keys: &["NSCameraUsageDescription"],
        symbols: &[
            "_OBJC_CLASS_$_AVCaptureVideoDataOutput",
            "_OBJC_CLASS_$_AVCapturePhotoOutput",
            "_OBJC_CLASS_$_AVCaptureStillImageOutput",
            "_OBJC_CLASS_$_AVCaptureVideoPreviewLayer",
            "_OBJC_CLASS_$_AVCaptureMetadataOutput",
            "_OBJC_CLASS_$_AVCaptureDepthDataOutput",
            "_OBJC_CLASS_$_VNDocumentCameraViewController",
            "_OBJC_CLASS_$_ARSession",
            "_OBJC_CLASS_$_ARSCNView",
            "_OBJC_CLASS_$_ARSKView",
            "_OBJC_CLASS_$_ARWorldTrackingConfiguration",
            "_OBJC_CLASS_$_ARFaceTrackingConfiguration",
            "_OBJC_CLASS_$_ARBodyTrackingConfiguration",
            "_OBJC_CLASS_$_ARImageTrackingConfiguration",
        ],
        class_with_selector: &[],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "microphone",
        keys: &["NSMicrophoneUsageDescription"],
        symbols: &[
            "_OBJC_CLASS_$_AVAudioRecorder",
            "_AVAudioSessionCategoryRecord",
            "_AVAudioSessionCategoryPlayAndRecord",
            "_OBJC_CLASS_$_AVCaptureAudioDataOutput",
            "_OBJC_CLASS_$_AVCaptureAudioFileOutput",
        ],
        class_with_selector: &[
            ("_OBJC_CLASS_$_AVAudioEngine", "inputNode"),
            (
                "_OBJC_CLASS_$_AVAudioApplication",
                "requestRecordPermissionWithCompletionHandler:",
            ),
            ("_OBJC_CLASS_$_AVAudioSession", "requestRecordPermission:"),
        ],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "the photo library",
        keys: &["NSPhotoLibraryUsageDescription"],
        symbols: &[
            "_OBJC_CLASS_$_PHAsset",
            "_OBJC_CLASS_$_PHAssetCollection",
            "_OBJC_CLASS_$_PHCollectionList",
        ],
        class_with_selector: &[],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "adding to the photo library",
        keys: &[
            "NSPhotoLibraryAddUsageDescription",
            "NSPhotoLibraryUsageDescription",
        ],
        symbols: &[
            "_UIImageWriteToSavedPhotosAlbum",
            "_UISaveVideoAtPathToSavedPhotosAlbum",
            "_OBJC_CLASS_$_PHAssetChangeRequest",
            "_OBJC_CLASS_$_PHAssetCreationRequest",
        ],
        class_with_selector: &[
            (
                "_OBJC_CLASS_$_PHPhotoLibrary",
                "performChanges:completionHandler:",
            ),
            ("_OBJC_CLASS_$_PHPhotoLibrary", "performChangesAndWait:error:"),
            ("_OBJC_CLASS_$_PHPhotoLibrary", "requestAuthorization:"),
            (
                "_OBJC_CLASS_$_PHPhotoLibrary",
                "requestAuthorizationForAccessLevel:handler:",
            ),
        ],
        warning_only_symbols: &["_OBJC_CLASS_$_PHPhotoLibrary"],
    },
    PurposeRule {
        resource: "location",
        keys: &[
            "NSLocationWhenInUseUsageDescription",
            "NSLocationAlwaysAndWhenInUseUsageDescription",
            // macOS reads this key.
            "NSLocationUsageDescription",
        ],
        symbols: &[],
        class_with_selector: &[
            (
                "_OBJC_CLASS_$_CLLocationManager",
                "requestWhenInUseAuthorization",
            ),
            (
                "_OBJC_CLASS_$_CLLocationManager",
                "requestAlwaysAuthorization",
            ),
            ("_OBJC_CLASS_$_CLLocationManager", "startUpdatingLocation"),
            ("_OBJC_CLASS_$_CLLocationManager", "requestLocation"),
            (
                "_OBJC_CLASS_$_CLLocationManager",
                "startMonitoringSignificantLocationChanges",
            ),
            ("_OBJC_CLASS_$_CLLocationManager", "startMonitoringForRegion:"),
            (
                "_OBJC_CLASS_$_CLLocationManager",
                "startRangingBeaconsSatisfyingConstraint:",
            ),
        ],
        warning_only_symbols: &["_OBJC_CLASS_$_CLLocationManager"],
    },
    PurposeRule {
        resource: "contacts",
        keys: &["NSContactsUsageDescription"],
        symbols: &[
            "_OBJC_CLASS_$_CNContactStore",
            "_ABAddressBookCreateWithOptions",
        ],
        class_with_selector: &[],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "calendars",
        keys: &[
            "NSCalendarsFullAccessUsageDescription",
            "NSCalendarsWriteOnlyAccessUsageDescription",
            "NSCalendarsUsageDescription",
        ],
        symbols: &[],
        class_with_selector: &[
            (
                "_OBJC_CLASS_$_EKEventStore",
                "requestFullAccessToEventsWithCompletion:",
            ),
            (
                "_OBJC_CLASS_$_EKEventStore",
                "requestWriteOnlyAccessToEventsWithCompletion:",
            ),
        ],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "reminders",
        keys: &[
            "NSRemindersFullAccessUsageDescription",
            "NSRemindersUsageDescription",
        ],
        symbols: &[],
        class_with_selector: &[(
            "_OBJC_CLASS_$_EKEventStore",
            "requestFullAccessToRemindersWithCompletion:",
        )],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "calendars or reminders",
        keys: &[
            "NSCalendarsFullAccessUsageDescription",
            "NSCalendarsWriteOnlyAccessUsageDescription",
            "NSCalendarsUsageDescription",
            "NSRemindersFullAccessUsageDescription",
            "NSRemindersUsageDescription",
        ],
        symbols: &[],
        class_with_selector: &[(
            "_OBJC_CLASS_$_EKEventStore",
            "requestAccessToEntityType:completion:",
        )],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "motion and fitness activity",
        keys: &["NSMotionUsageDescription"],
        symbols: &[
            "_OBJC_CLASS_$_CMMotionActivityManager",
            "_OBJC_CLASS_$_CMPedometer",
        ],
        class_with_selector: &[],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "Health data",
        keys: &[
            "NSHealthShareUsageDescription",
            "NSHealthUpdateUsageDescription",
        ],
        // The Swift overlay `HKHealthStore.requestAuthorization(toShare:read:) async throws`
        // (and its async function pointer), which never goes through the ObjC selector.
        symbols: &[
            "_$sSo13HKHealthStoreC9HealthKitE20requestAuthorization7toShare4readyShySo12HKSampleTypeCG_ShySo08HKObjectK0CGtYaKF",
            "_$sSo13HKHealthStoreC9HealthKitE20requestAuthorization7toShare4readyShySo12HKSampleTypeCG_ShySo08HKObjectK0CGtYaKFTu",
        ],
        class_with_selector: &[(
            "_OBJC_CLASS_$_HKHealthStore",
            "requestAuthorizationToShareTypes:readTypes:completion:",
        )],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "Bluetooth",
        keys: &["NSBluetoothAlwaysUsageDescription"],
        symbols: &[
            "_OBJC_CLASS_$_CBCentralManager",
            "_OBJC_CLASS_$_CBPeripheralManager",
        ],
        class_with_selector: &[],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "speech recognition",
        keys: &["NSSpeechRecognitionUsageDescription"],
        symbols: &["_OBJC_CLASS_$_SFSpeechRecognizer"],
        class_with_selector: &[],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "the media library",
        keys: &["NSAppleMusicUsageDescription"],
        symbols: &[
            "_OBJC_CLASS_$_MPMediaLibrary",
            "_OBJC_CLASS_$_MPMediaQuery",
        ],
        class_with_selector: &[],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "HomeKit",
        keys: &["NSHomeKitUsageDescription"],
        symbols: &["_OBJC_CLASS_$_HMHomeManager"],
        class_with_selector: &[],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "NFC",
        keys: &["NFCReaderUsageDescription"],
        symbols: &[
            "_OBJC_CLASS_$_NFCNDEFReaderSession",
            "_OBJC_CLASS_$_NFCTagReaderSession",
            "_OBJC_CLASS_$_NFCVASReaderSession",
        ],
        class_with_selector: &[],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "tracking",
        keys: &["NSUserTrackingUsageDescription"],
        symbols: &[],
        class_with_selector: &[(
            "_OBJC_CLASS_$_ATTrackingManager",
            "requestTrackingAuthorizationWithCompletionHandler:",
        )],
        warning_only_symbols: &[],
    },
    PurposeRule {
        resource: "Siri",
        keys: &["NSSiriUsageDescription"],
        symbols: &[],
        class_with_selector: &[("_OBJC_CLASS_$_INPreferences", "requestSiriAuthorization:")],
        warning_only_symbols: &[],
    },
];

fn match_purpose_import(sym: &str) -> Option<&'static str> {
    PURPOSE_RULES
        .iter()
        .flat_map(|r| {
            r.symbols
                .iter()
                .chain(r.class_with_selector.iter().map(|(class, _)| class))
                .chain(r.warning_only_symbols.iter())
        })
        .find(|s| **s == sym)
        .copied()
}

fn match_purpose_selector(sel: &str) -> Option<&'static str> {
    PURPOSE_RULES
        .iter()
        .flat_map(|r| r.class_with_selector.iter().map(|(_, s)| s))
        .find(|s| **s == sel)
        .copied()
}

fn no_cstring_match(_: &str) -> Option<&'static str> {
    None
}

const PURPOSE_MATCHERS: MachoRefMatchers<&'static str> = MachoRefMatchers {
    undef: match_purpose_import,
    selector: match_purpose_selector,
    cstring: no_cstring_match,
};

/// A bundle whose `Info.plist` must carry the purpose strings its binaries need: the app with its
/// main executable and embedded frameworks, or one app extension with its executable.
pub(crate) struct PurposeUnit<'a> {
    pub label: String,
    pub info: &'a plist::Dictionary,
    pub binaries: Vec<PathBuf>,
}

/// Strong and warning-only triggers of `rule` found in one binary's references.
fn rule_triggers(rule: &PurposeRule, refs: &BTreeSet<&'static str>) -> (Vec<String>, Vec<String>) {
    let mut strong: Vec<String> = rule
        .symbols
        .iter()
        .filter(|s| refs.contains(*s))
        .map(|s| s.to_string())
        .collect();
    for (class, sel) in rule.class_with_selector {
        if refs.contains(class) && refs.contains(sel) {
            strong.push(format!("{class} + -{sel}"));
        }
    }
    let warn_only: Vec<String> = if strong.is_empty() {
        rule.warning_only_symbols
            .iter()
            .filter(|s| refs.contains(*s))
            .map(|s| s.to_string())
            .collect()
    } else {
        Vec::new()
    };
    (strong, warn_only)
}

fn purpose_value_state(info: &plist::Dictionary, key: &str) -> Option<bool> {
    info.get(key)
        .map(|v| v.as_string().is_some_and(|s| !s.trim().is_empty()))
}

/// `ITMS-90683` findings for one bundle.
pub(crate) fn check_purpose_strings(unit: &PurposeUnit<'_>, severity: &str) -> Vec<PreflightIssue> {
    // rule index -> (strong triggers, warning-only triggers) where each maps trigger -> binaries
    #[allow(clippy::type_complexity)]
    let mut fired: BTreeMap<
        usize,
        (
            BTreeMap<String, BTreeSet<String>>,
            BTreeMap<String, BTreeSet<String>>,
        ),
    > = BTreeMap::new();
    for bin in &unit.binaries {
        // Malformed binaries are reported by the structural checks (`ITMS-90086`).
        let Ok(hits) = scan_macho_file_refs(bin, &PURPOSE_MATCHERS) else {
            continue;
        };
        let refs: BTreeSet<&'static str> = hits.into_keys().collect();
        let bin_name = bin
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        for (idx, rule) in PURPOSE_RULES.iter().enumerate() {
            let (strong, warn_only) = rule_triggers(rule, &refs);
            for trigger in strong {
                fired
                    .entry(idx)
                    .or_default()
                    .0
                    .entry(trigger)
                    .or_default()
                    .insert(bin_name.clone());
            }
            for trigger in warn_only {
                fired
                    .entry(idx)
                    .or_default()
                    .1
                    .entry(trigger)
                    .or_default()
                    .insert(bin_name.clone());
            }
        }
    }

    let mut out = Vec::new();
    for (idx, (strong_triggers, warn_triggers)) in fired {
        let rule = &PURPOSE_RULES[idx];
        let states: Vec<Option<bool>> = rule
            .keys
            .iter()
            .map(|k| purpose_value_state(unit.info, k))
            .collect();
        if states.contains(&Some(true)) {
            continue;
        }
        let state = if states.contains(&Some(false)) {
            "an empty"
        } else {
            "no"
        };
        let (effective_severity, triggers) = if !strong_triggers.is_empty() {
            (severity, strong_triggers)
        } else {
            ("warning", warn_triggers)
        };
        let found: Vec<String> = triggers
            .iter()
            .map(|(trigger, bins)| {
                let bins: Vec<&str> = bins.iter().map(String::as_str).collect();
                format!("{trigger} (in {})", bins.join(", "))
            })
            .collect();
        out.push(PreflightIssue {
            code: "ITMS-90683".into(),
            severity: effective_severity.into(),
            message: format!(
                "Missing purpose string in '{}' Info.plist: code in the bundle requests {} access through {}, but Info.plist has {state} {}. Add the key with a sentence that tells the user why the app needs this access.",
                unit.label,
                rule.resource,
                found.join("; "),
                rule.keys.join(" or "),
            ),
        });
    }
    out
}

#[cfg(test)]
#[path = "purpose_strings_tests.rs"]
mod tests;
