//! Pure in-memory unit tests for [`super::plan_side_by_side`] exercising Stage 2 with zero disk
//! I/O and zero subprocesses.

use super::*;
use crate::ota::install_mode::{InstallMode, PreviewPackaging, PLIST_KEY_STRIPPED_ENTITLEMENTS};
use crate::ota::nested_bundles::NestedBundleKind;
use crate::ota::overlay_files::{GoogleClientIdSync, PreparedOverlayEntry};
use crate::ota::prebuilt_runtime::CODE_RUNTIME_MIN_IOS;
use crate::ota::snapshot::{
    BinaryRole, BundleLayoutSnapshot, BundleSnapshot, EmbeddedProfileSnapshot,
    EmbeddedProfileState, InfoPlistSnapshot, MachoBinarySnapshot, NestedBundleSnapshot,
    SignableItemKind, SignableItemSnapshot,
};
use plist::{Dictionary, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use xcloom_core::macho::{
    InjectionHeadroom, MachoBuildVersion, ObservedAppLayout, SliceInjectionHeadroom, PLATFORM_IOS,
    PLATFORM_IOSSIMULATOR, PLATFORM_MACOS, PLATFORM_WATCHOS, PLATFORM_WATCHOSSIMULATOR,
    XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY,
};
use xcloom_core::plist_ext::PlistFormat;
use xcloom_sign::{EntitlementsPolicy, ProvisioningProfileMeta};

/// Fixed deterministic timestamp used across all pure planner tests (zero ambient clock reads).
const TEST_NOW_UNIX: i64 = 1_800_000_000;

fn base_plan_input(now_unix: i64) -> SideBySidePlanInput {
    SideBySidePlanInput {
        options: SideBySidePlanOptions::default(),
        fallback_display_name: None,
        main_profile: None,
        extra_profiles: Vec::new(),
        runtime_payloads: Vec::new(),
        runtime_min_ios: None,
        overlays: Vec::new(),
        signing: SigningPlanInput::default(),
        now_unix,
    }
}

fn ios_bv(minos: &str) -> MachoBuildVersion {
    MachoBuildVersion {
        arch: "arm64".into(),
        platform_id: PLATFORM_IOS,
        minos: minos.into(),
        sdk: "17.0".into(),
    }
}

fn watchos_bv() -> MachoBuildVersion {
    MachoBuildVersion {
        arch: "arm64".into(),
        platform_id: PLATFORM_WATCHOS,
        minos: "10.0".into(),
        sdk: "10.0".into(),
    }
}

fn watchos_sim_bv() -> MachoBuildVersion {
    MachoBuildVersion {
        arch: "arm64".into(),
        platform_id: PLATFORM_WATCHOSSIMULATOR,
        minos: "10.0".into(),
        sdk: "10.0".into(),
    }
}

fn sim_bv() -> MachoBuildVersion {
    MachoBuildVersion {
        arch: "arm64".into(),
        platform_id: PLATFORM_IOSSIMULATOR,
        minos: "17.0".into(),
        sdk: "17.0".into(),
    }
}

fn macos_bv() -> MachoBuildVersion {
    MachoBuildVersion {
        arch: "arm64".into(),
        platform_id: PLATFORM_MACOS,
        minos: "14.0".into(),
        sdk: "14.0".into(),
    }
}

/// Minimal in-memory 64-bit Mach-O dylib with `LC_BUILD_VERSION` (`PLATFORM_IOS`).
fn minimal_ios_dylib_bytes() -> Vec<u8> {
    let mut bin = vec![0u8; 0x100];
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    bin[12..16].copy_from_slice(&6u32.to_le_bytes()); // MH_DYLIB
    bin[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
    bin[20..24].copy_from_slice(&24u32.to_le_bytes()); // sizeofcmds = 24
    bin[32..36].copy_from_slice(&0x32u32.to_le_bytes()); // LC_BUILD_VERSION
    bin[36..40].copy_from_slice(&24u32.to_le_bytes());
    bin[40..44].copy_from_slice(&PLATFORM_IOS.to_le_bytes());
    bin[44..48].copy_from_slice(&(17u32 << 16).to_le_bytes());
    bin[48..52].copy_from_slice(&(17u32 << 16).to_le_bytes());
    bin
}

fn make_profile(
    name: &str,
    team_id: &str,
    app_id_pattern: &str,
    expired: bool,
    certs: &[&[u8]],
    extra_ents: &[(&str, Value)],
) -> ProvisioningProfileMeta {
    let exp_secs = if expired {
        (TEST_NOW_UNIX - 3 * 86_400) as u64
    } else {
        (TEST_NOW_UNIX + 60 * 86_400) as u64
    };
    let exp = std::time::UNIX_EPOCH + std::time::Duration::from_secs(exp_secs);
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        Value::String(app_id_pattern.to_string()),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String(team_id.to_string()),
    );
    ent.insert("get-task-allow".into(), Value::Boolean(true));
    ent.insert(
        "aps-environment".into(),
        Value::String("development".into()),
    );
    for (k, v) in extra_ents {
        ent.insert((*k).to_string(), v.clone());
    }
    let mut root = Dictionary::new();
    root.insert("Name".into(), Value::String(name.to_string()));
    root.insert(
        "TeamIdentifier".into(),
        Value::Array(vec![Value::String(team_id.to_string())]),
    );
    root.insert("Entitlements".into(), Value::Dictionary(ent));
    root.insert("ExpirationDate".into(), Value::Date(plist::Date::from(exp)));
    root.insert(
        "ProvisionedDevices".into(),
        Value::Array(vec![Value::String("00008140-000A1B2C3D4E5F60".into())]),
    );
    if !certs.is_empty() {
        root.insert(
            "DeveloperCertificates".into(),
            Value::Array(certs.iter().map(|c| Value::Data(c.to_vec())).collect()),
        );
    }
    let mut xml = Vec::new();
    Value::Dictionary(root).to_writer_xml(&mut xml).unwrap();
    let cms = xcloom_test_support::cms_signed_data(&xml);
    ProvisioningProfileMeta::from_bytes(cms).unwrap()
}

fn make_rich_in_memory_snapshot() -> BundleSnapshot {
    let mut url_type = Dictionary::new();
    url_type.insert(
        "CFBundleURLSchemes".into(),
        Value::Array(vec![
            Value::String("studio".into()),
            Value::String("fb1234567890".into()),
            Value::String("com.googleusercontent.apps.111-prod".into()),
        ]),
    );
    let mut root_dict = Dictionary::new();
    root_dict.insert("CFBundleExecutable".into(), Value::String("Studio".into()));
    root_dict.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.studio".into()),
    );
    root_dict.insert("CFBundleDisplayName".into(), Value::String("Studio".into()));
    root_dict.insert("CFBundleName".into(), Value::String("Studio".into()));
    root_dict.insert("MinimumOSVersion".into(), Value::String("16.0".into()));
    root_dict.insert(
        "CFBundleURLTypes".into(),
        Value::Array(vec![Value::Dictionary(url_type)]),
    );
    root_dict.insert(
        XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY.into(),
        Value::String("Frameworks/libXCLoomAppCode.dylib".into()),
    );

    let mut widget_dict = Dictionary::new();
    widget_dict.insert("CFBundleExecutable".into(), Value::String("Widget".into()));
    widget_dict.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.studio.widget".into()),
    );

    let mut watch_dict = Dictionary::new();
    watch_dict.insert(
        "CFBundleExecutable".into(),
        Value::String("WatchApp".into()),
    );
    watch_dict.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.studio.watch".into()),
    );
    watch_dict.insert(
        "WKCompanionAppBundleIdentifier".into(),
        Value::String("com.acme.studio".into()),
    );

    let mut watch_ext_dict = Dictionary::new();
    watch_ext_dict.insert(
        "CFBundleExecutable".into(),
        Value::String("WatchExt".into()),
    );
    watch_ext_dict.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.studio.watch.ext".into()),
    );
    watch_ext_dict.insert(
        "WKAppBundleIdentifier".into(),
        Value::String("com.acme.studio.watch".into()),
    );

    let mut clip_dict = Dictionary::new();
    clip_dict.insert("CFBundleExecutable".into(), Value::String("Clip".into()));
    clip_dict.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.studio.clip".into()),
    );

    let stale_watch_prof = make_profile(
        "Stale Watch",
        "TEAM112233",
        "TEAM112233.com.acme.studio.watch",
        false,
        &[],
        &[],
    );

    let mut compiled_root_ents = Dictionary::new();
    compiled_root_ents.insert("aps-environment".into(), Value::String("production".into()));
    compiled_root_ents.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(vec![Value::String("group.com.acme.studio".into())]),
    );

    let mut compiled_widget_ents = Dictionary::new();
    compiled_widget_ents.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(vec![Value::String("group.com.acme.studio".into())]),
    );

    BundleSnapshot {
        bundle_stem: "Studio".into(),
        is_macos_bundle: false,
        root_info: InfoPlistSnapshot {
            rel_path: PathBuf::from("Info.plist"),
            dict: root_dict,
            format: PlistFormat::Xml,
        },
        root_raw_bundle_id: "com.acme.studio".into(),
        root_layout: BundleLayoutSnapshot::Observed {
            layout: ObservedAppLayout::XcloomTwoLayer {
                code_dylib_rel_path: "Frameworks/libXCLoomAppCode.dylib".into(),
            },
            launch_executable_rel: PathBuf::from("Studio"),
            code_image_rel: PathBuf::from("Frameworks/libXCLoomAppCode.dylib"),
            runtime_injection_target_rel: PathBuf::from("Studio"),
        },
        injection_target_headerpad: Some(
            InjectionHeadroom::from_slices(vec![SliceInjectionHeadroom {
                is_64: true,
                cmds_end_offset: 0x200,
                data_floor_offset: 0x400,
                reclaimed_codesig_cmd_bytes: 16,
                first_nonzero_pad_offset: None,
                existing_dylib_loads: Vec::new(),
            }])
            .unwrap(),
        ),
        root_macho_binaries: vec![
            MachoBinarySnapshot {
                rel_path: PathBuf::from("Studio"),
                role: BinaryRole::MainExecutable,
                build_versions: Ok(vec![ios_bv("16.0")]),
            },
            MachoBinarySnapshot {
                rel_path: PathBuf::from("Frameworks/libXCLoomAppCode.dylib"),
                role: BinaryRole::TwoLayerCodeDylib,
                build_versions: Ok(vec![ios_bv("16.0")]),
            },
            MachoBinarySnapshot {
                rel_path: PathBuf::from("Frameworks/CoreKit.framework/CoreKit"),
                role: BinaryRole::FrameworkExecutable,
                build_versions: Ok(vec![ios_bv("16.0")]),
            },
        ],
        root_framework_problems: Vec::new(),
        root_embedded_profile: EmbeddedProfileSnapshot {
            rel_path: PathBuf::from("embedded.mobileprovision"),
            state: EmbeddedProfileState::Absent,
        },
        nested_bundles: vec![
            NestedBundleSnapshot {
                rel_dir: PathBuf::from("PlugIns/Widget.appex"),
                parent_rel_dir: PathBuf::new(),
                kind: NestedBundleKind::Extension,
                in_watch_app: false,
                info_plist: InfoPlistSnapshot {
                    rel_path: PathBuf::from("PlugIns/Widget.appex/Info.plist"),
                    dict: widget_dict,
                    format: PlistFormat::Binary,
                },
                raw_bundle_id: "com.acme.studio.widget".into(),
                layout: BundleLayoutSnapshot::Observed {
                    layout: ObservedAppLayout::SingleBinary,
                    launch_executable_rel: PathBuf::from("Widget"),
                    code_image_rel: PathBuf::from("Widget"),
                    runtime_injection_target_rel: PathBuf::from("Widget"),
                },
                macho_binaries: vec![MachoBinarySnapshot {
                    rel_path: PathBuf::from("Widget"),
                    role: BinaryRole::MainExecutable,
                    build_versions: Ok(vec![ios_bv("16.0")]),
                }],
                framework_problems: Vec::new(),
                embedded_profile: EmbeddedProfileSnapshot {
                    rel_path: PathBuf::from("PlugIns/Widget.appex/embedded.mobileprovision"),
                    state: EmbeddedProfileState::Absent,
                },
            },
            NestedBundleSnapshot {
                rel_dir: PathBuf::from("Watch/WatchApp.app"),
                parent_rel_dir: PathBuf::new(),
                kind: NestedBundleKind::WatchApp,
                in_watch_app: false,
                info_plist: InfoPlistSnapshot {
                    rel_path: PathBuf::from("Watch/WatchApp.app/Info.plist"),
                    dict: watch_dict,
                    format: PlistFormat::Xml,
                },
                raw_bundle_id: "com.acme.studio.watch".into(),
                layout: BundleLayoutSnapshot::Observed {
                    layout: ObservedAppLayout::SingleBinary,
                    launch_executable_rel: PathBuf::from("WatchApp"),
                    code_image_rel: PathBuf::from("WatchApp"),
                    runtime_injection_target_rel: PathBuf::from("WatchApp"),
                },
                macho_binaries: vec![MachoBinarySnapshot {
                    rel_path: PathBuf::from("WatchApp"),
                    role: BinaryRole::MainExecutable,
                    build_versions: Ok(vec![watchos_bv()]),
                }],
                framework_problems: Vec::new(),
                embedded_profile: EmbeddedProfileSnapshot {
                    rel_path: PathBuf::from("Watch/WatchApp.app/embedded.mobileprovision"),
                    state: EmbeddedProfileState::Present {
                        raw_bytes: stale_watch_prof.raw_bytes.clone(),
                        parsed: Ok(Box::new(stale_watch_prof)),
                    },
                },
            },
            NestedBundleSnapshot {
                rel_dir: PathBuf::from("Watch/WatchApp.app/PlugIns/WatchExt.appex"),
                parent_rel_dir: PathBuf::from("Watch/WatchApp.app"),
                kind: NestedBundleKind::Extension,
                in_watch_app: true,
                info_plist: InfoPlistSnapshot {
                    rel_path: PathBuf::from("Watch/WatchApp.app/PlugIns/WatchExt.appex/Info.plist"),
                    dict: watch_ext_dict,
                    format: PlistFormat::Xml,
                },
                raw_bundle_id: "com.acme.studio.watch.ext".into(),
                layout: BundleLayoutSnapshot::Observed {
                    layout: ObservedAppLayout::SingleBinary,
                    launch_executable_rel: PathBuf::from("WatchExt"),
                    code_image_rel: PathBuf::from("WatchExt"),
                    runtime_injection_target_rel: PathBuf::from("WatchExt"),
                },
                macho_binaries: vec![MachoBinarySnapshot {
                    rel_path: PathBuf::from("WatchExt"),
                    role: BinaryRole::MainExecutable,
                    build_versions: Ok(vec![watchos_bv()]),
                }],
                framework_problems: Vec::new(),
                embedded_profile: EmbeddedProfileSnapshot {
                    rel_path: PathBuf::from(
                        "Watch/WatchApp.app/PlugIns/WatchExt.appex/embedded.mobileprovision",
                    ),
                    state: EmbeddedProfileState::Absent,
                },
            },
            NestedBundleSnapshot {
                rel_dir: PathBuf::from("AppClips/Clip.app"),
                parent_rel_dir: PathBuf::new(),
                kind: NestedBundleKind::AppClip,
                in_watch_app: false,
                info_plist: InfoPlistSnapshot {
                    rel_path: PathBuf::from("AppClips/Clip.app/Info.plist"),
                    dict: clip_dict,
                    format: PlistFormat::Xml,
                },
                raw_bundle_id: "com.acme.studio.clip".into(),
                layout: BundleLayoutSnapshot::Observed {
                    layout: ObservedAppLayout::SingleBinary,
                    launch_executable_rel: PathBuf::from("Clip"),
                    code_image_rel: PathBuf::from("Clip"),
                    runtime_injection_target_rel: PathBuf::from("Clip"),
                },
                macho_binaries: vec![MachoBinarySnapshot {
                    rel_path: PathBuf::from("Clip"),
                    role: BinaryRole::MainExecutable,
                    build_versions: Ok(vec![ios_bv("16.0")]),
                }],
                framework_problems: Vec::new(),
                embedded_profile: EmbeddedProfileSnapshot {
                    rel_path: PathBuf::from("AppClips/Clip.app/embedded.mobileprovision"),
                    state: EmbeddedProfileState::Absent,
                },
            },
        ],
        other_profiled_bundles: Vec::new(),
        icon_rel_paths: vec![PathBuf::from("AppIcon60x60@2x.png")],
        signable_items: vec![
            SignableItemSnapshot {
                rel_path: PathBuf::new(),
                kind: SignableItemKind::RootApp,
                bundle_id: Some("com.acme.studio".into()),
                compiled_entitlements: compiled_root_ents,
            },
            SignableItemSnapshot {
                rel_path: PathBuf::from("Frameworks/CoreKit.framework"),
                kind: SignableItemKind::Framework,
                bundle_id: Some("com.acme.corekit".into()),
                compiled_entitlements: Dictionary::new(),
            },
            SignableItemSnapshot {
                rel_path: PathBuf::from("Frameworks/libXCLoomAppCode.dylib"),
                kind: SignableItemKind::Dylib,
                bundle_id: None,
                compiled_entitlements: Dictionary::new(),
            },
            SignableItemSnapshot {
                rel_path: PathBuf::from("PlugIns/Widget.appex"),
                kind: SignableItemKind::Extension,
                bundle_id: Some("com.acme.studio.widget".into()),
                compiled_entitlements: compiled_widget_ents,
            },
            SignableItemSnapshot {
                rel_path: PathBuf::from("Watch/WatchApp.app"),
                kind: SignableItemKind::NestedApp,
                bundle_id: Some("com.acme.studio.watch".into()),
                compiled_entitlements: Dictionary::new(),
            },
            SignableItemSnapshot {
                rel_path: PathBuf::from("Watch/WatchApp.app/PlugIns/WatchExt.appex"),
                kind: SignableItemKind::Extension,
                bundle_id: Some("com.acme.studio.watch.ext".into()),
                compiled_entitlements: Dictionary::new(),
            },
            SignableItemSnapshot {
                rel_path: PathBuf::from("AppClips/Clip.app"),
                kind: SignableItemKind::NestedApp,
                bundle_id: Some("com.acme.studio.clip".into()),
                compiled_entitlements: Dictionary::new(),
            },
        ],
    }
}

#[test]
fn plan_side_by_side_computes_ids_plists_overlays_runtime_profiles_icons_and_deepest_first_signing_order(
) {
    let snap = make_rich_in_memory_snapshot();
    let leaf_cert = b"pure-unit-test-leaf-cert-der";
    let main_prof = make_profile(
        "Studio Dev",
        "TEAM112233",
        "TEAM112233.com.acme.studio.dev",
        false,
        &[leaf_cert],
        &[(
            "com.apple.security.application-groups",
            Value::Array(vec![Value::String("group.com.acme.studio.dev".into())]),
        )],
    );
    let widget_prof = make_profile(
        "Widget Dev",
        "TEAM112233",
        "TEAM112233.com.acme.studio.dev.widget",
        false,
        &[leaf_cert],
        &[(
            "com.apple.security.application-groups",
            Value::Array(vec![Value::String("group.com.acme.studio.dev".into())]),
        )],
    );

    let dylib_bytes: Arc<[u8]> = Arc::from(minimal_ios_dylib_bytes());
    let claim = "pcl_0123456789abcdef0123456789abcdef";
    let opts = SideBySidePlanOptions {
        team_id: "TEAM112233".into(),
        entitlements_policy: EntitlementsPolicy::Rewrite,
        tunnel_pairing_plist: BTreeMap::from([
            (
                PLIST_KEY_RELAY_URL.to_string(),
                "https://relay.example.com".to_string(),
            ),
            (PLIST_KEY_PAIR_CLAIM_ID.to_string(), claim.to_string()),
            ("XCLoomHostPubkey".to_string(), "04abcdef".to_string()),
        ]),
        register_url_schemes: vec!["xcloom".into()],
        stripped_entitlements: vec!["main app: aps-environment".into()],
        inject_mic_usage_description: Some("Voice pin note".into()),
        inject_camera_usage_description: Some("Scan pairing QR".into()),
        ..SideBySidePlanOptions::default()
    };

    let input = SideBySidePlanInput {
        options: opts,
        fallback_display_name: Some("Studio".into()),
        main_profile: Some(main_prof.clone()),
        extra_profiles: vec![widget_prof.clone()],
        runtime_payloads: vec![
            RuntimePayloadInput {
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
                bytes: Arc::clone(&dylib_bytes),
            },
            RuntimePayloadInput {
                bundle_filename: "libXCLoomDevOverlay.dylib".into(),
                bytes: dylib_bytes,
            },
        ],
        runtime_min_ios: Some("17.0".into()),
        overlays: vec![PreparedOverlayEntry {
            dest_label: "GoogleService-Info.plist".into(),
            on_disk_rel: PathBuf::from("GoogleService-Info.plist"),
            source_path: PathBuf::from("/virtual/dev-GoogleService-Info.plist"),
            containing_bundle_rel: PathBuf::new(),
            google_client_id_sync: Some(GoogleClientIdSync {
                old_client_id: Some("com.googleusercontent.apps.111-prod".into()),
                new_client_id: "com.googleusercontent.apps.222-dev".into(),
            }),
            preloaded_bytes: None,
        }],
        signing: SigningPlanInput {
            requested: true,
            is_adhoc: false,
            leaf_cert_der: Some(leaf_cert.to_vec()),
        },
        now_unix: TEST_NOW_UNIX,
    };

    let plan = plan_side_by_side(&snap, &input).unwrap();
    // Determinism check: identical inputs produce byte-for-byte identical plan.
    assert_eq!(plan, plan_side_by_side(&snap, &input).unwrap());

    assert_eq!(plan.original_bundle_id, "com.acme.studio");
    assert_eq!(plan.bundle_id, "com.acme.studio.dev");
    assert_eq!(plan.display_name, "Studio Dev");
    assert_eq!(plan.effective_team, "TEAM112233");
    assert!(plan.bundle_id_changed);

    // URL schemes: app scheme prefixed, Facebook preserved + warned, overlaid Google synced without warning.
    assert_eq!(
        plan.url_schemes,
        vec![
            "dev-studio",
            "fb1234567890",
            "com.googleusercontent.apps.222-dev",
        ]
    );
    assert_eq!(
        plan.preserved_url_schemes,
        vec!["fb1234567890", "com.googleusercontent.apps.222-dev"]
    );
    assert!(plan.warnings.iter().any(|w| w.contains("fb1234567890")));
    assert!(!plan
        .warnings
        .iter()
        .any(|w| w.contains("com.googleusercontent.apps.222-dev")));
    assert!(plan
        .warnings
        .iter()
        .any(|w| w.contains("raised the .dev copy's MinimumOSVersion to 17.0")));

    // Root Info.plist carries bumped MinimumOSVersion, pairing keys, xcloom scheme, and preserves two-layer keys.
    let root_write = plan
        .plist_writes
        .iter()
        .find(|w| w.rel_path == Path::new("Info.plist"))
        .unwrap();
    assert!(root_write.mutated);
    assert_eq!(
        root_write
            .dict
            .get("MinimumOSVersion")
            .and_then(Value::as_string),
        Some("17.0")
    );
    assert_eq!(
        root_write
            .dict
            .get(XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY)
            .and_then(Value::as_string),
        Some("Frameworks/libXCLoomAppCode.dylib")
    );
    assert_eq!(
        root_write
            .dict
            .get(PLIST_KEY_PAIR_CLAIM_ID)
            .and_then(Value::as_string),
        Some(claim)
    );
    assert!(root_write
        .dict
        .contains_key(PLIST_KEY_STRIPPED_ENTITLEMENTS));

    // Nested bundle IDs and Watch companion pointers.
    assert_eq!(
        plan.nested_bundle_ids
            .get("PlugIns/Widget.appex")
            .map(String::as_str),
        Some("com.acme.studio.dev.widget")
    );
    assert_eq!(
        plan.nested_bundle_ids
            .get("Watch/WatchApp.app")
            .map(String::as_str),
        Some("com.acme.studio.dev.watch")
    );
    assert_eq!(
        plan.nested_bundle_ids
            .get("Watch/WatchApp.app/PlugIns/WatchExt.appex")
            .map(String::as_str),
        Some("com.acme.studio.dev.watch.ext")
    );
    assert_eq!(
        plan.nested_bundle_ids
            .get("AppClips/Clip.app")
            .map(String::as_str),
        Some("com.acme.studio.dev.clip")
    );
    let watch_write = plan
        .plist_writes
        .iter()
        .find(|w| w.rel_path == Path::new("Watch/WatchApp.app/Info.plist"))
        .unwrap();
    assert_eq!(
        watch_write
            .dict
            .get("WKCompanionAppBundleIdentifier")
            .and_then(Value::as_string),
        Some("com.acme.studio.dev")
    );
    let watch_ext_write = plan
        .plist_writes
        .iter()
        .find(|w| w.rel_path == Path::new("Watch/WatchApp.app/PlugIns/WatchExt.appex/Info.plist"))
        .unwrap();
    assert_eq!(
        watch_ext_write
            .dict
            .get("WKAppBundleIdentifier")
            .and_then(Value::as_string),
        Some("com.acme.studio.dev.watch")
    );

    // Profile actions: root & widget get Write, stale Watch profile gets Remove.
    let root_pa = plan
        .profile_actions
        .iter()
        .find(|p| p.bundle_rel.as_os_str().is_empty())
        .unwrap();
    assert_eq!(root_pa.action, ProfileAction::Write(main_prof.raw_bytes));
    let widget_pa = plan
        .profile_actions
        .iter()
        .find(|p| p.bundle_rel == Path::new("PlugIns/Widget.appex"))
        .unwrap();
    assert_eq!(
        widget_pa.action,
        ProfileAction::Write(widget_prof.raw_bytes)
    );
    let watch_pa = plan
        .profile_actions
        .iter()
        .find(|p| p.bundle_rel == Path::new("Watch/WatchApp.app"))
        .unwrap();
    assert_eq!(watch_pa.action, ProfileAction::Remove);

    // Runtime injections target thin launch stub in exact order.
    assert_eq!(plan.runtime_injections.len(), 2);
    assert_eq!(
        plan.runtime_injections[0].dst_rel,
        PathBuf::from("Frameworks/libXCLoomHotKernel.dylib")
    );
    assert_eq!(
        plan.runtime_injections[0].install_name,
        "@executable_path/Frameworks/libXCLoomHotKernel.dylib"
    );
    assert_eq!(
        plan.runtime_injections[0].injection_target_rel,
        PathBuf::from("Studio")
    );
    assert_eq!(
        plan.runtime_injections[1].dst_rel,
        PathBuf::from("Frameworks/libXCLoomDevOverlay.dylib")
    );

    // Icon badge plan.
    assert_eq!(
        plan.icon_badges,
        vec![PlannedIconBadge {
            rel_path: PathBuf::from("AppIcon60x60@2x.png"),
            label: "DEV".into(),
        }]
    );

    // Signing plan: deepest nested first, host app ("") strictly last, includes injected dylibs!
    let signing = plan.signing_plan.expect("signing plan present");
    assert!(!signing.can_skip_if_unchanged_and_valid);
    assert_eq!(
        signing.signing_order.first().unwrap().rel_path,
        PathBuf::from("Watch/WatchApp.app/PlugIns/WatchExt.appex")
    );
    assert_eq!(
        signing.signing_order.last().unwrap().rel_path,
        PathBuf::new()
    );
    for pair in signing.signing_order.windows(2) {
        assert!(
            pair[0].depth >= pair[1].depth,
            "signing_order must be non-increasing by depth: {:?}",
            signing.signing_order
        );
    }
    assert!(signing
        .signing_order
        .iter()
        .any(|s| s.rel_path == Path::new("Frameworks/libXCLoomHotKernel.dylib")));
    assert!(signing
        .signing_order
        .iter()
        .any(|s| s.rel_path == Path::new("Frameworks/libXCLoomDevOverlay.dylib")));

    // Rewritten entitlements for root & widget.
    let root_ent = signing.entitlements_by_rel.get(Path::new("")).unwrap();
    assert_eq!(
        root_ent
            .get("com.apple.security.application-groups")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_string),
        Some("group.com.acme.studio.dev")
    );
}

#[test]
fn plan_side_by_side_in_place_no_badge_debug_dylib_and_macos_layout_paths() {
    let mut snap = make_rich_in_memory_snapshot();
    let mut opts = SideBySideOptions::default();
    PreviewPackaging {
        install_mode: InstallMode::InPlace,
        no_badge: true,
        overlay_files: Vec::new(),
        stripped_entitlements: Vec::new(),
    }
    .apply(&mut opts);

    let plan = plan_side_by_side(
        &snap,
        &SideBySidePlanInput {
            options: SideBySidePlanOptions::from(&opts),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap();
    assert_eq!(plan.original_bundle_id, "com.acme.studio");
    assert_eq!(plan.bundle_id, "com.acme.studio");
    assert!(!plan.bundle_id_changed);
    assert_eq!(plan.display_name, "Studio");
    assert_eq!(
        plan.url_schemes,
        vec![
            "studio",
            "fb1234567890",
            "com.googleusercontent.apps.111-prod",
        ]
    );
    assert!(plan.icon_badges.is_empty());
    assert!(plan.compiled_entitlements.is_empty());

    // XcodeDebugDylib targets the companion dylib, and macOS bundle places dylibs in Contents/Frameworks.
    snap.is_macos_bundle = true;
    snap.root_info.rel_path = PathBuf::from("Contents/Info.plist");
    snap.root_layout = BundleLayoutSnapshot::Observed {
        layout: ObservedAppLayout::XcodeDebugDylib {
            companion_rel_path: "Contents/MacOS/Studio.debug.dylib".into(),
        },
        launch_executable_rel: PathBuf::from("Contents/MacOS/Studio"),
        code_image_rel: PathBuf::from("Contents/MacOS/Studio.debug.dylib"),
        runtime_injection_target_rel: PathBuf::from("Contents/MacOS/Studio.debug.dylib"),
    };
    snap.root_macho_binaries = vec![MachoBinarySnapshot {
        rel_path: PathBuf::from("Contents/MacOS/Studio"),
        role: BinaryRole::MainExecutable,
        build_versions: Ok(vec![macos_bv()]),
    }];

    let mac_plan = plan_side_by_side(
        &snap,
        &SideBySidePlanInput {
            options: SideBySidePlanOptions {
                badge_icons: false,
                ..SideBySidePlanOptions::default()
            },
            runtime_payloads: vec![RuntimePayloadInput {
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
                bytes: Arc::from(vec![0u8; 16]), // non-iOS payload skips iOS platform gate
            }],
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap();
    assert_eq!(
        mac_plan.runtime_injections[0].dst_rel,
        PathBuf::from("Contents/Frameworks/libXCLoomHotKernel.dylib")
    );
    assert_eq!(
        mac_plan.runtime_injections[0].install_name,
        "@executable_path/../Frameworks/libXCLoomHotKernel.dylib"
    );
    assert_eq!(
        mac_plan.runtime_injections[0].injection_target_rel,
        PathBuf::from("Contents/MacOS/Studio.debug.dylib")
    );
}

#[test]
fn plan_side_by_side_pure_fail_closed_gates() {
    let base_snap = make_rich_in_memory_snapshot();
    let ios_rt: Arc<[u8]> = Arc::from(minimal_ios_dylib_bytes());

    // 1. Simulator framework in Frameworks/ fails closed when injecting iOS device runtime.
    let mut sim_fw_snap = base_snap.clone();
    sim_fw_snap.root_macho_binaries.push(MachoBinarySnapshot {
        rel_path: PathBuf::from("Frameworks/BadSim.framework/BadSim"),
        role: BinaryRole::FrameworkExecutable,
        build_versions: Ok(vec![sim_bv()]),
    });
    let err = plan_side_by_side(
        &sim_fw_snap,
        &SideBySidePlanInput {
            runtime_payloads: vec![RuntimePayloadInput {
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
                bytes: Arc::clone(&ios_rt),
            }],
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("Frameworks/BadSim.framework/BadSim")
            && format!("{err:#}").contains("ios-simulator"),
        "{err:#}"
    );

    // 2. Non-iOS-device dylib (PLATFORM_MACOS) in iOS app Frameworks/ fails closed.
    let mut mac_fw_snap = base_snap.clone();
    mac_fw_snap.root_macho_binaries.push(MachoBinarySnapshot {
        rel_path: PathBuf::from("Frameworks/libMacOnly.dylib"),
        role: BinaryRole::FrameworkDylib,
        build_versions: Ok(vec![macos_bv()]),
    });
    let err = plan_side_by_side(
        &mac_fw_snap,
        &SideBySidePlanInput {
            runtime_payloads: vec![RuntimePayloadInput {
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
                bytes: Arc::clone(&ios_rt),
            }],
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("Frameworks/libMacOnly.dylib")
            && format!("{err:#}").contains("non-matching platform"),
        "{err:#}"
    );

    // 3. Deterministic expiry boundary: the exact same profile PASSES when now_unix < expiration
    //    and FAILS when now_unix >= expiration, and non-positive now_unix fails closed.
    let timed_prof = make_profile(
        "Timed",
        "TEAM112233",
        "TEAM112233.com.acme.studio.dev",
        false,
        &[],
        &[],
    );
    let exp_unix = timed_prof.expiration_unix;
    assert!(plan_side_by_side(
        &base_snap,
        &SideBySidePlanInput {
            main_profile: Some(timed_prof.clone()),
            ..base_plan_input(exp_unix - 60)
        },
    )
    .is_ok());
    for at_or_after in [exp_unix, exp_unix + 60] {
        let err = plan_side_by_side(
            &base_snap,
            &SideBySidePlanInput {
                main_profile: Some(timed_prof.clone()),
                ..base_plan_input(at_or_after)
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("expired"), "{err:#}");
    }
    let zero_clock_err = plan_side_by_side(
        &base_snap,
        &SideBySidePlanInput {
            main_profile: Some(timed_prof),
            ..base_plan_input(0)
        },
    )
    .unwrap_err();
    assert!(
        format!("{zero_clock_err:#}").contains("non-positive now_unix"),
        "{zero_clock_err:#}"
    );

    // 4. Signing leaf certificate missing from DeveloperCertificates fails closed.
    let prof_with_cert = make_profile(
        "CertCheck",
        "TEAM112233",
        "TEAM112233.com.acme.studio.dev",
        false,
        &[b"expected-cert-der"],
        &[],
    );
    let err = plan_side_by_side(
        &base_snap,
        &SideBySidePlanInput {
            main_profile: Some(prof_with_cert),
            signing: SigningPlanInput {
                requested: true,
                is_adhoc: false,
                leaf_cert_der: Some(b"wrong-cert-der".to_vec()),
            },
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("DeveloperCertificates"),
        "{err:#}"
    );

    // 5. Missing MinimumOSVersion + no executable PLATFORM_IOS slice fails with CODE_RUNTIME_MIN_IOS.
    let mut no_minos_snap = base_snap.clone();
    no_minos_snap.root_info.dict.remove("MinimumOSVersion");
    no_minos_snap.root_macho_binaries.clear();
    let err = plan_side_by_side(
        &no_minos_snap,
        &SideBySidePlanInput {
            runtime_payloads: vec![RuntimePayloadInput {
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
                bytes: Arc::clone(&ios_rt),
            }],
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains(CODE_RUNTIME_MIN_IOS), "{err:#}");

    // 6. TwoLayerCodeDylib targeting PLATFORM_MACOS in an iOS app fails closed.
    let mut bad_two_layer = base_snap.clone();
    bad_two_layer.root_macho_binaries[1].build_versions = Ok(vec![macos_bv()]);
    let err = plan_side_by_side(
        &bad_two_layer,
        &SideBySidePlanInput {
            runtime_payloads: vec![RuntimePayloadInput {
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
                bytes: Arc::clone(&ios_rt),
            }],
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("libXCLoomAppCode.dylib")
            && format!("{err:#}").contains("non-matching platform"),
        "{err:#}"
    );

    // 7. DebugDylibCompanion targeting PLATFORM_MACOS in an iOS app fails closed.
    let mut bad_dbg = base_snap.clone();
    bad_dbg.root_macho_binaries[1] = MachoBinarySnapshot {
        rel_path: PathBuf::from("Studio.debug.dylib"),
        role: BinaryRole::DebugDylibCompanion,
        build_versions: Ok(vec![macos_bv()]),
    };
    let err = plan_side_by_side(
        &bad_dbg,
        &SideBySidePlanInput {
            runtime_payloads: vec![RuntimePayloadInput {
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
                bytes: Arc::clone(&ios_rt),
            }],
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("Studio.debug.dylib")
            && format!("{err:#}").contains("non-matching platform"),
        "{err:#}"
    );

    // 8. Fat primary executable mixing PLATFORM_IOS + PLATFORM_MACOS in an iOS bundle fails closed.
    let mut fat_mixed = base_snap.clone();
    fat_mixed.root_macho_binaries[0].build_versions = Ok(vec![ios_bv("16.0"), macos_bv()]);
    let err = plan_side_by_side(
        &fat_mixed,
        &SideBySidePlanInput {
            runtime_payloads: vec![RuntimePayloadInput {
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
                bytes: ios_rt,
            }],
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("Studio") && format!("{err:#}").contains("macos"),
        "{err:#}"
    );

    // 9. Watch/*.app with PLATFORM_WATCHOS framework passes, while PLATFORM_MACOS or
    //    PLATFORM_WATCHOSSIMULATOR inside Watch/*.app/Frameworks/ fails closed.
    let mut watch_good = base_snap.clone();
    watch_good.nested_bundles[1]
        .macho_binaries
        .push(MachoBinarySnapshot {
            rel_path: PathBuf::from("Frameworks/WatchKit.framework/WatchKit"),
            role: BinaryRole::FrameworkExecutable,
            build_versions: Ok(vec![watchos_bv()]),
        });
    assert!(check_snapshot_device_platform(&watch_good).is_empty());

    let mut watch_mac_bad = base_snap.clone();
    watch_mac_bad.nested_bundles[1]
        .macho_binaries
        .push(MachoBinarySnapshot {
            rel_path: PathBuf::from("Frameworks/BadMac.framework/BadMac"),
            role: BinaryRole::FrameworkExecutable,
            build_versions: Ok(vec![macos_bv()]),
        });
    let watch_mac_problems = check_snapshot_device_platform(&watch_mac_bad);
    assert!(
        watch_mac_problems
            .iter()
            .any(|p| p.contains("Watch/WatchApp.app")
                && p.contains("Frameworks/BadMac.framework/BadMac")
                && p.contains("watchOS device")),
        "{watch_mac_problems:?}"
    );

    let mut watch_sim_bad = base_snap;
    watch_sim_bad.nested_bundles[1]
        .macho_binaries
        .push(MachoBinarySnapshot {
            rel_path: PathBuf::from("Frameworks/BadSim.framework/BadSim"),
            role: BinaryRole::FrameworkExecutable,
            build_versions: Ok(vec![watchos_sim_bv()]),
        });
    let watch_sim_problems = check_snapshot_device_platform(&watch_sim_bad);
    assert!(
        watch_sim_problems
            .iter()
            .any(|p| p.contains("Watch/WatchApp.app")
                && p.contains("Frameworks/BadSim.framework/BadSim")
                && p.contains("watchos-simulator")),
        "{watch_sim_problems:?}"
    );
}

#[test]
fn plan_side_by_side_covers_strip_verify_auto_policies_and_adhoc_skip_fast_path() {
    let snap = make_rich_in_memory_snapshot();
    let leaf_cert = b"policy-test-cert";
    let main_prof = make_profile(
        "Studio Dev",
        "TEAM112233",
        "TEAM112233.com.acme.studio.dev",
        false,
        &[leaf_cert],
        &[],
    );

    // 1. Strip removes shared-data entitlements (App Groups) and leaves no shared-data warning.
    let strip_plan = plan_side_by_side(
        &snap,
        &SideBySidePlanInput {
            options: SideBySidePlanOptions {
                team_id: "TEAM112233".into(),
                entitlements_policy: EntitlementsPolicy::Strip,
                ..SideBySidePlanOptions::default()
            },
            main_profile: Some(main_prof.clone()),
            signing: SigningPlanInput {
                requested: true,
                is_adhoc: false,
                leaf_cert_der: Some(leaf_cert.to_vec()),
            },
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap();
    let strip_signing = strip_plan.signing_plan.unwrap();
    let strip_root_ent = strip_signing
        .entitlements_by_rel
        .get(Path::new(""))
        .unwrap();
    assert!(!strip_root_ent.contains_key("com.apple.security.application-groups"));
    assert!(!strip_plan
        .warnings
        .iter()
        .any(|w| w.contains("keeps the production data entitlements")));

    // 2. Verify keeps the compiled App Group and emits the shared-data warning.
    let verify_plan = plan_side_by_side(
        &snap,
        &SideBySidePlanInput {
            options: SideBySidePlanOptions {
                team_id: "TEAM112233".into(),
                entitlements_policy: EntitlementsPolicy::Verify,
                ..SideBySidePlanOptions::default()
            },
            main_profile: Some(main_prof.clone()),
            signing: SigningPlanInput {
                requested: true,
                is_adhoc: false,
                leaf_cert_der: Some(leaf_cert.to_vec()),
            },
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap();
    let verify_signing = verify_plan.signing_plan.unwrap();
    let verify_root_ent = verify_signing
        .entitlements_by_rel
        .get(Path::new(""))
        .unwrap();
    assert!(verify_root_ent.contains_key("com.apple.security.application-groups"));
    assert!(verify_plan
        .warnings
        .iter()
        .any(|w| w.contains("keeps the production data entitlements")));

    // 3. Auto drops ungranted App Group, flips aps-environment to development, and reports notes.
    let auto_plan = plan_side_by_side(
        &snap,
        &SideBySidePlanInput {
            options: SideBySidePlanOptions {
                team_id: "TEAM112233".into(),
                entitlements_policy: EntitlementsPolicy::Auto,
                ..SideBySidePlanOptions::default()
            },
            main_profile: Some(main_prof),
            signing: SigningPlanInput {
                requested: true,
                is_adhoc: false,
                leaf_cert_der: Some(leaf_cert.to_vec()),
            },
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap();
    let auto_signing = auto_plan.signing_plan.unwrap();
    let auto_root_ent = auto_signing.entitlements_by_rel.get(Path::new("")).unwrap();
    assert!(!auto_root_ent.contains_key("com.apple.security.application-groups"));
    assert_eq!(
        auto_root_ent
            .get("aps-environment")
            .and_then(Value::as_string),
        Some("development")
    );
    assert!(auto_signing
        .entitlement_changes
        .iter()
        .any(|n| n.contains("removed `com.apple.security.application-groups`")));

    // 4. Ad-hoc with no profiles under Verify/Auto sets can_skip_if_unchanged_and_valid == true,
    //    whereas Strip sets it to false.
    let adhoc_verify = plan_side_by_side(
        &snap,
        &SideBySidePlanInput {
            options: SideBySidePlanOptions {
                entitlements_policy: EntitlementsPolicy::Verify,
                ..SideBySidePlanOptions::default()
            },
            signing: SigningPlanInput {
                requested: true,
                is_adhoc: true,
                leaf_cert_der: None,
            },
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap();
    assert!(
        adhoc_verify
            .signing_plan
            .unwrap()
            .can_skip_if_unchanged_and_valid
    );

    let adhoc_strip = plan_side_by_side(
        &snap,
        &SideBySidePlanInput {
            options: SideBySidePlanOptions {
                entitlements_policy: EntitlementsPolicy::Strip,
                ..SideBySidePlanOptions::default()
            },
            signing: SigningPlanInput {
                requested: true,
                is_adhoc: true,
                leaf_cert_der: None,
            },
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap();
    assert!(
        !adhoc_strip
            .signing_plan
            .unwrap()
            .can_skip_if_unchanged_and_valid
    );
}

#[test]
fn plan_side_by_side_preflights_macho_headerpad_before_stage3_mutation() {
    let dylib_bytes: Arc<[u8]> = Arc::from(minimal_ios_dylib_bytes());
    let two_payloads = vec![
        RuntimePayloadInput {
            bundle_filename: "libXCLoomHotKernel.dylib".into(),
            bytes: Arc::clone(&dylib_bytes),
        },
        RuntimePayloadInput {
            bundle_filename: "libXCLoomDevOverlay.dylib".into(),
            bytes: Arc::clone(&dylib_bytes),
        },
    ];
    let kernel_only = vec![RuntimePayloadInput {
        bundle_filename: "libXCLoomHotKernel.dylib".into(),
        bytes: Arc::clone(&dylib_bytes),
    }];

    // 1. Tight 32 B headerpad fails closed right in Stage 2 with exact bytes and remediation,
    //    without obsolete ENABLE_DEBUG_DYLIB=NO advice and without misleading --no-overlay advice
    //    (since kernel-only 80 B does not fit in 32 B either).
    let mut tight_snap = make_rich_in_memory_snapshot();
    tight_snap.injection_target_headerpad = Some(
        InjectionHeadroom::from_slices(vec![SliceInjectionHeadroom {
            is_64: true,
            cmds_end_offset: 0x200,
            data_floor_offset: 0x200 + 32,
            reclaimed_codesig_cmd_bytes: 16,
            first_nonzero_pad_offset: None,
            existing_dylib_loads: Vec::new(),
        }])
        .unwrap(),
    );
    let err = plan_side_by_side(
        &tight_snap,
        &SideBySidePlanInput {
            runtime_payloads: two_payloads.clone(),
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .expect_err("tight 32 B headerpad must fail inside pure Stage 2 planner");
    let msg = format!("{err:#}");
    for needle in [
        "insufficient Mach-O header padding",
        "Studio",
        "32 bytes usable",
        "need 160 bytes",
        "-Wl,-headerpad,0x100",
        "-Wl,-headerpad_max_install_names",
        "--no-runtime",
    ] {
        assert!(msg.contains(needle), "missing `{needle}` in: {msg}");
    }
    assert!(
        !msg.contains("ENABLE_DEBUG_DYLIB=NO"),
        "must not emit obsolete ENABLE_DEBUG_DYLIB=NO advice: {msg}"
    );
    assert!(
        !msg.contains("--no-overlay"),
        "must not suggest --no-overlay when kernel-only does not fit: {msg}"
    );

    // Without runtime payloads (--no-runtime), tight 32 B headerpad plans cleanly.
    let no_rt_plan = plan_side_by_side(&tight_snap, &base_plan_input(TEST_NOW_UNIX)).unwrap();
    assert!(no_rt_plan.runtime_injections.is_empty());

    // 2. 100 B usable fails for kernel + overlay (160 B) AND suggests `--no-overlay` because
    //    kernel only (80 B) actually fits across all slices.
    let mut mid_snap = make_rich_in_memory_snapshot();
    mid_snap.injection_target_headerpad = Some(
        InjectionHeadroom::from_slices(vec![SliceInjectionHeadroom {
            is_64: true,
            cmds_end_offset: 0x200,
            data_floor_offset: 0x200 + 100,
            reclaimed_codesig_cmd_bytes: 16,
            first_nonzero_pad_offset: None,
            existing_dylib_loads: Vec::new(),
        }])
        .unwrap(),
    );
    let mid_err = plan_side_by_side(
        &mid_snap,
        &SideBySidePlanInput {
            runtime_payloads: two_payloads.clone(),
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .expect_err("100 B usable must fail for kernel + overlay");
    let mid_msg = format!("{mid_err:#}");
    assert!(
        mid_msg.contains("--no-overlay"),
        "expected --no-overlay hint when kernel-only fits: {mid_msg}"
    );
    // Hint matches `HOT_KERNEL_DYLIB_NAME` by filename, not positional `runtime_payloads[0]`:
    // put an oversized (>100 B) payload at `[0]` and `HOT_KERNEL_DYLIB_NAME` (80 B) at `[1]`.
    let asymmetric_payloads = vec![
        RuntimePayloadInput {
            bundle_filename:
                "libXCLoomVeryLongOverlayPayloadNameThatExceeds100BytesHeaderpadBudget.dylib".into(),
            bytes: Arc::clone(&dylib_bytes),
        },
        two_payloads[0].clone(),
    ];
    let rev_err = plan_side_by_side(
        &mid_snap,
        &SideBySidePlanInput {
            runtime_payloads: asymmetric_payloads,
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .expect_err("asymmetric payloads must still fail for 2 dylibs on 100 B pad");
    assert!(
        format!("{rev_err:#}").contains("--no-overlay"),
        "expected --no-overlay hint by matching HOT_KERNEL_DYLIB_NAME at [1]: {rev_err:#}"
    );
    let kernel_plan = plan_side_by_side(
        &mid_snap,
        &SideBySidePlanInput {
            runtime_payloads: kernel_only,
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap();
    assert_eq!(kernel_plan.runtime_injections.len(), 1);

    // 3. Non-zero headerpad slack byte inside the required region fails closed in pure Stage 2.
    let mut dirty_snap = make_rich_in_memory_snapshot();
    dirty_snap.injection_target_headerpad = Some(
        InjectionHeadroom::from_slices(vec![SliceInjectionHeadroom {
            is_64: true,
            cmds_end_offset: 0x200,
            data_floor_offset: 0x400,
            reclaimed_codesig_cmd_bytes: 16,
            first_nonzero_pad_offset: Some(0x210),
            existing_dylib_loads: Vec::new(),
        }])
        .unwrap(),
    );
    let dirty_err = plan_side_by_side(
        &dirty_snap,
        &SideBySidePlanInput {
            runtime_payloads: two_payloads.clone(),
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .expect_err("non-zero headerpad byte must fail inside pure Stage 2 planner");
    let dirty_msg = format!("{dirty_err:#}");
    assert!(
        dirty_msg.contains("non-zero bytes found in Mach-O headerpad")
            && dirty_msg.contains("0x210"),
        "unexpected non-zero headerpad message: {dirty_msg}"
    );

    // 4. Idempotent re-plan with 0 B remaining headroom succeeds when install names are already loaded.
    let mut idem_snap = make_rich_in_memory_snapshot();
    idem_snap.injection_target_headerpad = Some(
        InjectionHeadroom::from_slices(vec![SliceInjectionHeadroom {
            is_64: true,
            cmds_end_offset: 0x200,
            data_floor_offset: 0x200,
            reclaimed_codesig_cmd_bytes: 16,
            first_nonzero_pad_offset: None,
            existing_dylib_loads: vec![
                "@executable_path/Frameworks/libXCLoomHotKernel.dylib".into(),
                "@executable_path/Frameworks/libXCLoomDevOverlay.dylib".into(),
            ],
        }])
        .unwrap(),
    );
    let idem_plan = plan_side_by_side(
        &idem_snap,
        &SideBySidePlanInput {
            runtime_payloads: two_payloads.clone(),
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap();
    assert_eq!(idem_plan.runtime_injections.len(), 2);

    // 5. Uninspected headerpad (`None`) fails closed whenever runtime payloads are requested.
    let mut uninspected = make_rich_in_memory_snapshot();
    uninspected.injection_target_headerpad = None;
    let missing_err = plan_side_by_side(
        &uninspected,
        &SideBySidePlanInput {
            runtime_payloads: two_payloads,
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .expect_err("uninspected headerpad must fail closed when runtime injection is requested");
    assert!(format!("{missing_err:#}").contains("headerpad was not inspected"));
}

#[test]
fn pure_planner_enforces_two_layer_stub_isolation_and_zero_gen0_lc_load_dylib() {
    let kernel_payload = RuntimePayloadInput {
        bundle_filename: "libXCLoomHotKernel.dylib".into(),
        bytes: Arc::from(minimal_ios_dylib_bytes()),
    };

    // 1. Healthy XcloomTwoLayer bundle injects ONLY into the thin launch stub (`Studio`).
    let ok_snap = make_rich_in_memory_snapshot();
    let ok_plan = plan_side_by_side(
        &ok_snap,
        &SideBySidePlanInput {
            runtime_payloads: vec![kernel_payload.clone()],
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap();
    assert_eq!(ok_plan.runtime_injections.len(), 1);
    assert_eq!(
        ok_plan.runtime_injections[0].injection_target_rel,
        PathBuf::from("Studio")
    );

    // 2. Thin stub that statically links Gen-0 code dylib fails closed (including case variants).
    for load_entry in [
        "@rpath/libXCLoomAppCode.dylib",
        "@rpath/LIBXCLOOMAPPCODE.DYLIB",
    ] {
        let mut bad_load_snap = make_rich_in_memory_snapshot();
        bad_load_snap.injection_target_headerpad = Some(
            InjectionHeadroom::from_slices(vec![SliceInjectionHeadroom {
                is_64: true,
                cmds_end_offset: 0x200,
                data_floor_offset: 0x600,
                reclaimed_codesig_cmd_bytes: 16,
                first_nonzero_pad_offset: None,
                existing_dylib_loads: vec![load_entry.into()],
            }])
            .unwrap(),
        );
        let err = plan_side_by_side(
            &bad_load_snap,
            &SideBySidePlanInput {
                runtime_payloads: vec![kernel_payload.clone()],
                runtime_min_ios: Some("17.0".into()),
                ..base_plan_input(TEST_NOW_UNIX)
            },
        )
        .expect_err("thin stub linking Gen-0 code dylib must fail closed");
        assert!(format!("{err:#}").contains("zero LC_LOAD_DYLIB"));
    }

    // 3. Runtime dylib filename colliding with Gen-0 code dylib path fails closed (case-insensitive).
    for colliding_name in ["libXCLoomAppCode.dylib", "libxcloomappcode.dylib"] {
        let colliding = RuntimePayloadInput {
            bundle_filename: colliding_name.into(),
            bytes: Arc::from(minimal_ios_dylib_bytes()),
        };
        let collide_err = plan_side_by_side(
            &ok_snap,
            &SideBySidePlanInput {
                runtime_payloads: vec![colliding],
                runtime_min_ios: Some("17.0".into()),
                ..base_plan_input(TEST_NOW_UNIX)
            },
        )
        .expect_err("runtime dylib colliding with Gen-0 code dylib must fail closed");
        assert!(format!("{collide_err:#}").contains("collides with two-layer Gen-0 code dylib"));
    }

    // 4. Bundle-root `Studio.xcloom.dylib` layout injects into thin stub `Studio` and rejects
    //    `@executable_path/Studio.xcloom.dylib` static linkage.
    let mut root_snap = make_rich_in_memory_snapshot();
    root_snap.root_layout = BundleLayoutSnapshot::Observed {
        layout: ObservedAppLayout::XcloomTwoLayer {
            code_dylib_rel_path: "Studio.xcloom.dylib".into(),
        },
        launch_executable_rel: PathBuf::from("Studio"),
        code_image_rel: PathBuf::from("Studio.xcloom.dylib"),
        runtime_injection_target_rel: PathBuf::from("Studio"),
    };
    let root_plan = plan_side_by_side(
        &root_snap,
        &SideBySidePlanInput {
            runtime_payloads: vec![kernel_payload.clone()],
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .unwrap();
    assert_eq!(
        root_plan.runtime_injections[0].injection_target_rel,
        PathBuf::from("Studio")
    );
    root_snap.injection_target_headerpad = Some(
        InjectionHeadroom::from_slices(vec![SliceInjectionHeadroom {
            is_64: true,
            cmds_end_offset: 0x200,
            data_floor_offset: 0x600,
            reclaimed_codesig_cmd_bytes: 16,
            first_nonzero_pad_offset: None,
            existing_dylib_loads: vec!["@executable_path/Studio.xcloom.dylib".into()],
        }])
        .unwrap(),
    );
    let root_bad = plan_side_by_side(
        &root_snap,
        &SideBySidePlanInput {
            runtime_payloads: vec![kernel_payload],
            runtime_min_ios: Some("17.0".into()),
            ..base_plan_input(TEST_NOW_UNIX)
        },
    )
    .expect_err("bundle-root two-layer stub linking Studio.xcloom.dylib must fail closed");
    assert!(format!("{root_bad:#}").contains("zero LC_LOAD_DYLIB"));
}
