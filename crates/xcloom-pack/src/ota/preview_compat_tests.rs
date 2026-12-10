//! `preview_compat_audit`, `preview.overlay_files` and the decision table on real fixture bundles
//! (signed with entitlements, CMS-wrapped profiles). Included from `ota_test.rs`, whose fixture
//! builders it uses.

use super::*;
use crate::ota::compat_audit::{
    preview_compat_audit, BundleCompat, BundleKind, CompatAudit, CompatAuditInput, CompatFinding,
};
use crate::ota::install_mode::{
    decide_preview_install, InstallGate, InstallGateInput, InstallMode, PreviewPackaging,
    CODE_ENTITLEMENT_LOSS, CODE_IN_PLACE_PROFILE, PLIST_KEY_STRIPPED_ENTITLEMENTS,
};
use crate::ota::overlay_files::{resolve_overlay_files, OverlayFile};
use xcloom_test_support::PlistWriteNoSyncExt;

const TEAM: &str = "TEAM445599";
const OLD_CLIENT: &str = "com.googleusercontent.apps.111-old";
const NEW_CLIENT: &str = "com.googleusercontent.apps.222-new";

fn google_plist(bundle_id: &str, reversed_client_id: &str) -> Vec<u8> {
    let mut d = Dictionary::new();
    d.insert("BUNDLE_ID".into(), Value::String(bundle_id.into()));
    d.insert(
        "REVERSED_CLIENT_ID".into(),
        Value::String(reversed_client_id.into()),
    );
    let mut out = Vec::new();
    Value::Dictionary(d).to_writer_xml(&mut out).unwrap();
    out
}

/// `Sample.app` (com.acme.sky) with a Google Sign-In scheme and `GoogleService-Info.plist`, a
/// Share extension, the fixture Watch app, and entitlements: App Groups, Sign in with Apple and
/// WeatherKit on the app, App Groups on the extension.
fn sky_app(dir: &Path) -> PathBuf {
    let app = build_fixture_ios_app_with_extensions_and_watch(
        dir,
        "com.acme.sky",
        "Sky",
        &["sky", OLD_CLIENT],
        &[("PlugIns", "com.acme.sky.share")],
        "com.acme.sky.watch",
        "com.acme.sky.watch.ext",
    );
    fs::write(
        app.join("GoogleService-Info.plist"),
        google_plist("com.acme.sky", OLD_CLIENT),
    )
    .unwrap();
    let mut main = Dictionary::new();
    main.insert(
        "com.apple.security.application-groups".into(),
        strs(&["group.com.acme.sky"]),
    );
    main.insert("com.apple.developer.applesignin".into(), strs(&["Default"]));
    main.insert(
        "com.apple.developer.weatherkit".into(),
        Value::Boolean(true),
    );
    let mut share = Dictionary::new();
    share.insert(
        "com.apple.security.application-groups".into(),
        strs(&["group.com.acme.sky"]),
    );
    let mut init = BTreeMap::new();
    init.insert(app.clone(), main);
    init.insert(app.join("PlugIns/share.appex"), share);
    sign_app_tree_pure(&app, TEAM, &init, &SigningMaterial::AdHoc).unwrap();
    app
}

fn profile(
    dir: &Path,
    name: &str,
    app_id: &str,
    extra: &[(&str, Value)],
) -> ProvisioningProfileMeta {
    ProvisioningProfileMeta::from_file(&profile_file(dir, name, app_id, true, extra)).unwrap()
}

/// A profile for `app_id` written to `dir/name`: Development when `development`, else Ad Hoc.
fn profile_file(
    dir: &Path,
    name: &str,
    app_id: &str,
    development: bool,
    extra: &[(&str, Value)],
) -> PathBuf {
    let leaf = signing_leaf_certificate(test_signing_material())
        .unwrap()
        .to_vec();
    let p = dir.join(name);
    fs::write(
        &p,
        build_device_profile(
            TEAM,
            &format!("{TEAM}.{app_id}"),
            &["00008140-000A1B2C3D4E5F61"],
            development,
            &[&leaf],
            extra,
        ),
    )
    .unwrap();
    p
}

fn gate_for(mode: InstallMode, policy: EntitlementsPolicy, audit: &CompatAudit) -> InstallGate {
    decide_preview_install(&InstallGateInput {
        mode,
        policy,
        audit,
        in_place_confirmed: true,
    })
}

fn kinds(findings: &[CompatFinding]) -> Vec<String> {
    findings
        .iter()
        .map(|f| match f {
            CompatFinding::HighRiskEntitlementLoss { key, .. } => format!("high:{key}"),
            CompatFinding::EntitlementLoss { key, .. } => format!("other:{key}"),
            CompatFinding::UngrantedEntitlement { key, .. } => format!("ungranted:{key}"),
            CompatFinding::GoogleServiceBundleIdMismatch { .. } => "google".into(),
            CompatFinding::ThirdPartyLoginCallback { scheme, .. } => format!("callback:{scheme}"),
            CompatFinding::MissingProfile => "missing_profile".into(),
            CompatFinding::ThirdPartyCrashReporter { sdk } => format!("crash_reporter:{sdk}"),
            CompatFinding::AntiTamperOrRasp { indicators } => {
                format!("rasp:{}", indicators.join(","))
            }
            CompatFinding::RuntimeCompatScanIncomplete { binary, .. } => {
                format!("scan_incomplete:{binary}")
            }
        })
        .collect()
}

#[test]
fn compat_audit_finds_high_risk_losses_google_plist_callbacks_and_missing_profiles() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sky_app(&tmp.path().join("src"));
    // The .dev profile grants nothing the app asks for; only the root bundle is covered.
    let root = profile(tmp.path(), "root.mobileprovision", "com.acme.sky.dev", &[]);
    let profiles = vec![root];
    let run = |policy, overlays: &[OverlayFile]| {
        preview_compat_audit(
            &app,
            &CompatAuditInput {
                bundle_id_suffix: ".dev",
                team_id: TEAM,
                profiles: &profiles,
                policy,
                overlay_files: overlays,
            },
        )
        .unwrap()
    };

    let audit = run(EntitlementsPolicy::Auto, &[]);
    let main = &audit.bundles[0];
    assert_eq!(
        (main.kind, main.label(), main.signed_bundle_id.as_str()),
        (BundleKind::Root, "main app".to_string(), "com.acme.sky.dev")
    );
    let k = kinds(&main.findings);
    for want in [
        "high:com.apple.security.application-groups",
        "high:com.apple.developer.applesignin",
        "other:com.apple.developer.weatherkit",
        "google",
        &format!("callback:{OLD_CLIENT}"),
    ] {
        assert!(k.iter().any(|x| x == want), "{want} in {k:?}");
    }
    // Every nested bundle is audited under its .dev ID; none has a profile here.
    let share = audit
        .bundles
        .iter()
        .find(|b| b.path == "PlugIns/share.appex")
        .unwrap();
    assert_eq!(share.kind, BundleKind::Extension);
    assert_eq!(share.signed_bundle_id, "com.acme.sky.dev.share");
    assert_eq!(kinds(&share.findings), ["missing_profile"]);
    let watch_ids: Vec<(&str, BundleKind, &str)> = audit
        .bundles
        .iter()
        .filter(|b| b.path.starts_with("Watch/"))
        .map(|b| (b.path.as_str(), b.kind, b.signed_bundle_id.as_str()))
        .collect();
    assert_eq!(
        watch_ids,
        [
            (
                "Watch/CompanionWatch.app",
                BundleKind::WatchApp,
                "com.acme.sky.dev.watch"
            ),
            (
                "Watch/CompanionWatch.app/PlugIns/CompanionWatchExt.appex",
                BundleKind::Extension,
                "com.acme.sky.dev.watch.ext"
            ),
        ],
        "a Watch extension is named under the Watch app, as the packager names it"
    );

    let block = gate_for(InstallMode::SideBySide, EntitlementsPolicy::Auto, &audit);
    let InstallGate::Block { code, reason } = block else {
        panic!("auto must block: {block:?}");
    };
    assert_eq!(code, CODE_ENTITLEMENT_LOSS);
    assert!(
        reason.contains("GoogleService-Info.plist BUNDLE_ID is com.acme.sky"),
        "{reason}"
    );

    // A dev GoogleService-Info.plist from `preview.overlay_files` clears the mismatch, and the
    // Google scheme moves to the .dev client ID, which the production app does not register.
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("dev")).unwrap();
    fs::write(
        repo.join("dev/GoogleService-Info.plist"),
        google_plist("com.acme.sky.dev", NEW_CLIENT),
    )
    .unwrap();
    let overlays = resolve_overlay_files(
        &BTreeMap::from([(
            "GoogleService-Info.plist".to_string(),
            "dev/GoogleService-Info.plist".to_string(),
        )]),
        &repo,
    )
    .unwrap();
    let k = kinds(&run(EntitlementsPolicy::Auto, &overlays).bundles[0].findings);
    assert!(!k.iter().any(|x| x == "google"), "{k:?}");
    assert!(!k.iter().any(|x| x.starts_with("callback:")), "{k:?}");

    // Strip records what it removes from each bundle.
    let stripped = run(EntitlementsPolicy::Strip, &[]).stripped_entitlements();
    assert!(stripped.contains(&"main app: com.apple.security.application-groups".to_string()));
    assert!(stripped
        .contains(&"PlugIns/share.appex: com.apple.security.application-groups".to_string()));
}

#[test]
fn rewrite_passes_only_when_the_dev_profiles_grant_the_suffixed_containers() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sky_app(&tmp.path().join("src"));
    let granting = |group: &str| {
        vec![
            profile(
                tmp.path(),
                &format!("root-{group}.mobileprovision"),
                "com.acme.sky.dev",
                &[
                    ("com.apple.security.application-groups", strs(&[group])),
                    ("com.apple.developer.applesignin", strs(&["Default"])),
                ],
            ),
            profile(
                tmp.path(),
                &format!("ext-{group}.mobileprovision"),
                "com.acme.sky.dev.*",
                &[("com.apple.security.application-groups", strs(&[group]))],
            ),
        ]
    };
    let decide = |profiles: &[ProvisioningProfileMeta]| {
        let audit = preview_compat_audit(
            &app,
            &CompatAuditInput {
                bundle_id_suffix: ".dev",
                team_id: TEAM,
                profiles,
                policy: EntitlementsPolicy::Rewrite,
                overlay_files: &[],
            },
        )
        .unwrap();
        let gate = gate_for(InstallMode::SideBySide, EntitlementsPolicy::Rewrite, &audit);
        (audit, gate)
    };
    let (audit, gate) = decide(&granting("group.com.acme.sky.dev"));
    assert!(
        audit.bundles[0]
            .rewrites
            .iter()
            .any(|r| r.contains("group.com.acme.sky -> group.com.acme.sky.dev")),
        "{:?}",
        audit.bundles[0].rewrites
    );
    let InstallGate::Pass { notes } = gate else {
        panic!("granted rewrite passes: {gate:?}");
    };
    assert!(
        notes
            .iter()
            .any(|n| n.contains("-> group.com.acme.sky.dev")),
        "{notes:?}"
    );
    // The profiles grant only the production group: the rewritten one would be lost.
    let (_, gate) = decide(&granting("group.com.acme.sky"));
    assert!(
        matches!(&gate, InstallGate::Block { code, .. } if code == CODE_ENTITLEMENT_LOSS),
        "{gate:?}"
    );
}

#[test]
fn in_place_audits_the_original_bundle_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sky_app(&tmp.path().join("src"));
    let profiles = vec![profile(
        tmp.path(),
        "orig.mobileprovision",
        "com.acme.sky",
        &[],
    )];
    let audit = preview_compat_audit(
        &app,
        &CompatAuditInput {
            bundle_id_suffix: "",
            team_id: TEAM,
            profiles: &profiles,
            policy: EntitlementsPolicy::Verify,
            overlay_files: &[],
        },
    )
    .unwrap();
    assert!(
        audit
            .bundles
            .iter()
            .all(|b| b.signed_bundle_id == b.bundle_id),
        "{audit:?}"
    );
    // The production GoogleService-Info.plist matches the unchanged bundle ID, and the app that
    // registers the Google Sign-In scheme is the one being replaced: nothing is shared.
    let k = kinds(&audit.bundles[0].findings);
    assert!(!k.contains(&"google".to_string()), "{k:?}");
    assert!(!k.iter().any(|x| x.starts_with("callback:")), "{k:?}");
    // The extension has no profile for its original ID: in place refuses it.
    let gate = gate_for(InstallMode::InPlace, EntitlementsPolicy::Verify, &audit);
    assert!(
        matches!(&gate, InstallGate::Block { reason, .. } if reason.contains("PlugIns/share.appex")),
        "{gate:?}"
    );
}

/// `preview.overlay_files` replaces the configuration in the clone, moves the Google Sign-In
/// scheme to the new client ID (kept unprefixed as a third-party callback), and `strip` writes
/// `XCLoomStrippedEntitlements` for the overlay; the source bundle is untouched.
#[test]
fn overlay_files_replace_config_and_sync_the_google_scheme() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sky_app(&tmp.path().join("src"));
    let before = fs::read(app.join("GoogleService-Info.plist")).unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("dev")).unwrap();
    let dev_plist = google_plist("com.acme.sky.dev", NEW_CLIENT);
    fs::write(repo.join("dev/GoogleService-Info.plist"), &dev_plist).unwrap();
    let overlays = resolve_overlay_files(
        &BTreeMap::from([(
            "GoogleService-Info.plist".to_string(),
            "dev/GoogleService-Info.plist".to_string(),
        )]),
        &repo,
    )
    .unwrap();
    let mut opts = SideBySideOptions {
        badge_icons: false,
        ..SideBySideOptions::default()
    };
    PreviewPackaging {
        overlay_files: overlays,
        stripped_entitlements: vec!["main app: com.apple.security.application-groups".into()],
        ..PreviewPackaging::default()
    }
    .apply(&mut opts);
    let dst = tmp.path().join("out/Sample.app");
    let rep = prepare_side_by_side_app(&app, &dst, &opts, None).unwrap();

    assert_eq!(
        fs::read(dst.join("GoogleService-Info.plist")).unwrap(),
        dev_plist
    );
    assert_eq!(
        fs::read(app.join("GoogleService-Info.plist")).unwrap(),
        before
    );
    let overlay = rep.overlay.expect("overlay report");
    assert_eq!(overlay.replaced, ["GoogleService-Info.plist"]);
    assert_eq!(
        overlay.url_scheme_syncs,
        [format!("Info.plist: {OLD_CLIENT} -> {NEW_CLIENT}")]
    );
    let (info, _) = read_plist_preserving_format(&dst.join("Info.plist")).unwrap();
    let schemes: Vec<&str> = info["CFBundleURLTypes"].as_array().unwrap()[0]
        .as_dictionary()
        .unwrap()["CFBundleURLSchemes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_string)
        .collect();
    assert_eq!(schemes, ["dev-sky", NEW_CLIENT]);
    assert_eq!(
        info[PLIST_KEY_STRIPPED_ENTITLEMENTS],
        strs(&["main app: com.apple.security.application-groups"])
    );
    // The production app does not register the .dev client's scheme: no shared-callback warning.
    assert!(
        !rep.warnings
            .iter()
            .any(|w| w.contains("kept third-party callback")),
        "{:?}",
        rep.warnings
    );
    // Without the overlay the production Google scheme is kept and shared, and said so.
    let rep = prepare_side_by_side_app(
        &app,
        &tmp.path().join("plain/Sample.app"),
        &SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        None,
    )
    .unwrap();
    assert!(
        rep.warnings.iter().any(|w| w.contains(&format!(
            "kept third-party callback URL scheme `{OLD_CLIENT}`"
        ))),
        "{:?}",
        rep.warnings
    );
}

/// An App Clip is renamed under the `.dev` root by the packager and audited under that name.
#[test]
fn app_clips_are_renamed_and_audited_under_the_dev_root() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sky_app(&tmp.path().join("src"));
    let clip = app.join("AppClips/Clip.app");
    fs::create_dir_all(&clip).unwrap();
    fs::copy(app.join("Sample"), clip.join("Clip")).unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.sky.Clip".into()),
    );
    info.insert("CFBundleExecutable".into(), Value::String("Clip".into()));
    Value::Dictionary(info)
        .write_xml_nosync(clip.join("Info.plist"))
        .unwrap();

    let rep = prepare_side_by_side_app(
        &app,
        &tmp.path().join("out/Sample.app"),
        &SideBySideOptions::default(),
        None,
    )
    .unwrap();
    assert_eq!(
        rep.nested_bundle_ids
            .get("AppClips/Clip.app")
            .map(String::as_str),
        Some("com.acme.sky.dev.Clip")
    );
    let audit = preview_compat_audit(
        &app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: TEAM,
            profiles: &[],
            policy: EntitlementsPolicy::Auto,
            overlay_files: &[],
        },
    )
    .unwrap();
    let entry = audit
        .bundles
        .iter()
        .find(|b| b.path == "AppClips/Clip.app")
        .unwrap();
    assert_eq!(
        (entry.kind, entry.signed_bundle_id.as_str()),
        (BundleKind::AppClip, "com.acme.sky.dev.Clip")
    );
}

#[test]
fn overlay_files_refuse_unsafe_destinations_and_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("dev")).unwrap();
    fs::write(repo.join("dev/a.plist"), b"<plist/>").unwrap();
    fs::write(tmp.path().join("outside.plist"), b"<plist/>").unwrap();
    std::os::unix::fs::symlink(
        tmp.path().join("outside.plist"),
        repo.join("dev/link.plist"),
    )
    .unwrap();
    let resolve = |dest: &str, src: &str| {
        resolve_overlay_files(
            &BTreeMap::from([(dest.to_string(), src.to_string())]),
            &repo,
        )
    };
    assert!(resolve("Config/a.plist", "dev/a.plist").is_ok());
    for (dest, src, why) in [
        ("../a.plist", "dev/a.plist", "inside the .app"),
        ("/etc/a.plist", "dev/a.plist", "inside the .app"),
        ("Info.plist", "dev/a.plist", "an Info.plist"),
        ("PlugIns/x.appex/Info.plist", "dev/a.plist", "an Info.plist"),
        (
            "embedded.mobileprovision",
            "dev/a.plist",
            "a provisioning profile",
        ),
        (
            "_CodeSignature/CodeResources",
            "dev/a.plist",
            "a code signature",
        ),
        ("a.plist", "dev/missing.plist", "missing"),
        ("a.plist", "dev/link.plist", "regular file"),
        ("a.plist", "../outside.plist", "outside the repository"),
    ] {
        let err = format!("{:#}", resolve(dest, src).unwrap_err());
        assert!(err.contains(why), "{dest} <- {src}: {err}");
    }

    // At packaging time the destination must exist and must not be code.
    let app = sky_app(&tmp.path().join("src"));
    for (dest, why) in [("Missing.plist", "does not exist"), ("Sample", "Mach-O")] {
        let err = prepare_side_by_side_app(
            &app,
            &tmp.path().join(format!("out-{dest}/Sample.app")),
            &SideBySideOptions {
                overlay_files: vec![OverlayFile {
                    dest: dest.into(),
                    source: repo.join("dev/a.plist"),
                }],
                ..SideBySideOptions::default()
            },
            None,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains(why), "{dest}: {err:#}");
    }
}

/// Whether the audit says a device accepts every bundle: each has a profile and is signed only
/// with what it grants.
fn audit_predicts_installable(audit: &CompatAudit) -> bool {
    !audit.findings().any(|(_, f)| {
        matches!(
            f,
            CompatFinding::MissingProfile | CompatFinding::UngrantedEntitlement { .. }
        )
    })
}

/// Audit `app` as the preview would, then package and sign it for real with the same profiles
/// and policy, and run the device-install check on the result.
fn audit_and_package(
    app: &Path,
    out: &Path,
    (main, extensions): (&Path, &[PathBuf]),
    mode: InstallMode,
    policy: EntitlementsPolicy,
) -> (CompatAudit, InstallGate, InstallabilityReport) {
    let suffix = match mode {
        InstallMode::SideBySide => ".dev",
        InstallMode::InPlace => "",
    };
    let mut profiles = vec![ProvisioningProfileMeta::from_file(main).unwrap()];
    profiles.extend(
        extensions
            .iter()
            .map(|p| ProvisioningProfileMeta::from_file(p).unwrap()),
    );
    let audit = preview_compat_audit(
        app,
        &CompatAuditInput {
            bundle_id_suffix: suffix,
            team_id: TEAM,
            profiles: &profiles,
            policy,
            overlay_files: &[],
        },
    )
    .unwrap();
    let gate = gate_for(mode, policy, &audit);
    let mut opts = SideBySideOptions {
        team_id: TEAM.into(),
        profile_path: Some(main.to_path_buf()),
        extra_profile_paths: extensions.to_vec(),
        entitlements_policy: policy,
        badge_icons: false,
        ..SideBySideOptions::default()
    };
    PreviewPackaging {
        install_mode: mode,
        stripped_entitlements: audit.stripped_entitlements(),
        ..PreviewPackaging::default()
    }
    .apply(&mut opts);
    let dst = out.join(format!("{}-{}/Sample.app", mode.as_str(), policy.as_str()));
    let mat = test_signing_material();
    prepare_side_by_side_app(app, &dst, &opts, Some(mat)).unwrap();
    let report = check_device_installability(&dst, signing_leaf_certificate(mat)).unwrap();
    (audit, gate, report)
}

/// The audit and the device-install check agree on `sky_app` under every policy: a gate that
/// passes is a bundle the check accepts, and the audit's installability prediction is the
/// check's verdict. `strip` (the printed fix) installs even though the `.dev` profiles grant
/// neither WeatherKit nor Sign in with Apple, and lists every key it took away.
#[test]
fn audit_gate_and_device_install_check_agree_on_every_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sky_app(&tmp.path().join("src"));
    let group_dev = || {
        (
            "com.apple.security.application-groups",
            strs(&["group.com.acme.sky.dev"]),
        )
    };
    let main = profile_file(
        tmp.path(),
        "main.mobileprovision",
        "com.acme.sky.dev",
        true,
        &[group_dev()],
    );
    let ext = [profile_file(
        tmp.path(),
        "ext.mobileprovision",
        "com.acme.sky.dev.*",
        true,
        &[group_dev()],
    )];
    let policies = [
        // Keeps what each profile grants: installable, but the App Group and Sign in with Apple
        // are lost (and GoogleService-Info.plist names the production ID), so the gate stops.
        (EntitlementsPolicy::Auto, false, true),
        // The production App Group is not granted: the check refuses it, so the gate does too.
        (EntitlementsPolicy::Verify, false, false),
        // The suffixed App Group is granted; Sign in with Apple is lost, which rewrite blocks on.
        (EntitlementsPolicy::Rewrite, false, true),
        (EntitlementsPolicy::Strip, true, true),
    ];
    let tmp_path = tmp.path();
    let app_ref = &app;
    let main_ref = &main;
    let ext_ref = &ext;
    std::thread::scope(|s| {
        for (policy, gate_passes, installable) in policies {
            s.spawn(move || {
                let (audit, gate, report) = audit_and_package(
                    app_ref,
                    tmp_path,
                    (main_ref, ext_ref),
                    InstallMode::SideBySide,
                    policy,
                );
                let problems = report.problem_lines().join("\n");
                assert_eq!(report.installable, installable, "{policy:?}: {problems}");
                assert_eq!(
                    audit_predicts_installable(&audit),
                    report.installable,
                    "{policy:?}: audit {audit:?}\ncheck: {problems}"
                );
                assert_eq!(
                    matches!(gate, InstallGate::Pass { .. }),
                    gate_passes,
                    "{policy:?}: {gate:?}"
                );
                if policy == EntitlementsPolicy::Strip {
                    assert_eq!(
                        audit.stripped_entitlements(),
                        [
                            "main app: com.apple.security.application-groups",
                            "main app: com.apple.developer.applesignin",
                            "main app: com.apple.developer.weatherkit",
                            "PlugIns/share.appex: com.apple.security.application-groups",
                        ]
                    );
                }
            });
        }
    });

    let (info, _) =
        read_plist_preserving_format(&tmp.path().join("side-by-side-strip/Sample.app/Info.plist"))
            .unwrap();
    assert_eq!(
        info[PLIST_KEY_STRIPPED_ENTITLEMENTS],
        strs(&[
            "main app: com.apple.security.application-groups",
            "main app: com.apple.developer.applesignin",
            "main app: com.apple.developer.weatherkit",
            "PlugIns/share.appex: com.apple.security.application-groups",
        ])
    );
}

/// In place with a Development profile for the app and an Ad Hoc one for the Share extension:
/// the audit records each bundle's channel and the gate refuses the Ad Hoc one. With
/// Development profiles granting what each bundle is built with, the gate passes and the signed
/// build installs.
#[test]
fn in_place_needs_development_profiles_for_the_app_and_every_extension() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sky_app(&tmp.path().join("src"));
    let granted = [
        (
            "com.apple.security.application-groups",
            strs(&["group.com.acme.sky"]),
        ),
        ("com.apple.developer.applesignin", strs(&["Default"])),
        ("com.apple.developer.weatherkit", Value::Boolean(true)),
    ];
    let main = profile_file(
        tmp.path(),
        "main.mobileprovision",
        "com.acme.sky",
        true,
        &granted,
    );
    let share = |development: bool| {
        profile_file(
            tmp.path(),
            &format!("share-{development}.mobileprovision"),
            "com.acme.sky.share",
            development,
            &granted[..1],
        )
    };
    let watch = profile_file(
        tmp.path(),
        "watch.mobileprovision",
        "com.acme.sky.watch*",
        true,
        &[],
    );

    let (audit, gate, _) = audit_and_package(
        &app,
        &tmp.path().join("adhoc"),
        (&main, &[share(false), watch.clone()]),
        InstallMode::InPlace,
        EntitlementsPolicy::Verify,
    );
    let share_entry = audit
        .bundles
        .iter()
        .find(|b| b.path == "PlugIns/share.appex")
        .unwrap();
    assert_eq!(share_entry.profile_channel, Some(ProfileChannel::AdHoc));
    assert_eq!(
        audit.bundles[0].profile_channel,
        Some(ProfileChannel::Development)
    );
    let InstallGate::Block { code, reason } = gate else {
        panic!("an Ad Hoc extension profile must block in place: {gate:?}");
    };
    assert_eq!(code, CODE_IN_PLACE_PROFILE);
    assert!(
        reason.contains("PlugIns/share.appex (ad-hoc profile)"),
        "{reason}"
    );

    let (audit, gate, report) = audit_and_package(
        &app,
        &tmp.path().join("dev"),
        (&main, &[share(true), watch]),
        InstallMode::InPlace,
        EntitlementsPolicy::Verify,
    );
    assert!(
        matches!(gate, InstallGate::Pass { .. }),
        "{gate:?}\n{audit:?}"
    );
    assert!(report.installable, "{}", report.problem_lines().join("\n"));
    assert!(audit
        .bundles
        .iter()
        .all(|b| b.signed_bundle_id == b.bundle_id));
}

/// Keys the signer sets from the profile for every bundle; never reported by the audit.
fn is_identity_key(key: &str) -> bool {
    matches!(
        key,
        "application-identifier"
            | "com.apple.application-identifier"
            | "com.apple.developer.team-identifier"
            | "get-task-allow"
    )
}

fn string_values(v: &Value) -> Vec<&str> {
    match v {
        Value::String(s) => vec![s.as_str()],
        Value::Array(items) => items.iter().filter_map(Value::as_string).collect(),
        _ => Vec::new(),
    }
}

/// `sky_app` plus an App Clip, every bundle signed with entitlements as Xcode builds it: the app
/// asks for an App Group, its keychain group, Sign in with Apple and WeatherKit; the Share
/// extension for the App Group; the Watch app, its extension and the App Clip for their
/// application identifier only.
fn sky_app_built_by_xcode(dir: &Path) -> PathBuf {
    let app = sky_app(dir);
    let clip = app.join("AppClips/Clip.app");
    fs::create_dir_all(&clip).unwrap();
    fs::copy(app.join("Sample"), clip.join("Clip")).unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.sky.Clip".into()),
    );
    info.insert("CFBundleExecutable".into(), Value::String("Clip".into()));
    Value::Dictionary(info)
        .write_xml_nosync(clip.join("Info.plist"))
        .unwrap();
    let built = |bundle_id: &str, extra: &[(&str, Value)]| {
        let mut d = Dictionary::new();
        d.insert(
            "application-identifier".into(),
            Value::String(format!("{TEAM}.{bundle_id}")),
        );
        d.insert(
            "com.apple.developer.team-identifier".into(),
            Value::String(TEAM.into()),
        );
        d.insert("get-task-allow".into(), Value::Boolean(true));
        for (k, v) in extra {
            d.insert((*k).into(), v.clone());
        }
        d
    };
    let group = || {
        (
            "com.apple.security.application-groups",
            strs(&["group.com.acme.sky"]),
        )
    };
    let entitlements = BTreeMap::from([
        (
            app.clone(),
            built(
                "com.acme.sky",
                &[
                    group(),
                    (
                        "keychain-access-groups",
                        strs(&[&format!("{TEAM}.com.acme.sky")]),
                    ),
                    ("com.apple.developer.applesignin", strs(&["Default"])),
                    ("com.apple.developer.weatherkit", Value::Boolean(true)),
                ],
            ),
        ),
        (
            app.join("PlugIns/share.appex"),
            built("com.acme.sky.share", &[group()]),
        ),
        (
            app.join("Watch/CompanionWatch.app"),
            built("com.acme.sky.watch", &[]),
        ),
        (
            app.join("Watch/CompanionWatch.app/PlugIns/CompanionWatchExt.appex"),
            built("com.acme.sky.watch.ext", &[]),
        ),
        (clip, built("com.acme.sky.Clip", &[])),
    ]);
    sign_app_tree_pure(&app, TEAM, &entitlements, &SigningMaterial::AdHoc).unwrap();
    app
}

/// The audit's prediction for one bundle against what it was signed with (`signed`), from what
/// the source bundle was built with (`built`): each key it reports lost is gone (or shorter),
/// every other key the bundle asked for is there, `strip` removed the shared-data keys, nothing
/// the bundle did not ask for is signed except its own keychain group, no value is a wildcard,
/// and what it reports as not granted is what the profile does not grant.
fn assert_signed_as_audited(
    ctx: &str,
    entry: &BundleCompat,
    built: &Dictionary,
    signed: &Dictionary,
    policy: EntitlementsPolicy,
    profiles: &[ProvisioningProfileMeta],
) {
    use crate::ota::compat_audit::EntitlementLoss;
    let lost: BTreeMap<&str, EntitlementLoss> = entry
        .findings
        .iter()
        .filter_map(|f| match f {
            CompatFinding::HighRiskEntitlementLoss { key, loss, .. }
            | CompatFinding::EntitlementLoss { key, loss } => Some((key.as_str(), *loss)),
            _ => None,
        })
        .collect();
    for (key, asked) in built {
        if is_identity_key(key) {
            continue;
        }
        if policy == EntitlementsPolicy::Strip
            && SHARED_DATA_ENTITLEMENT_KEYS.contains(&key.as_str())
        {
            assert!(
                entry.stripped.contains(key) && !signed.contains_key(key),
                "{ctx}: `{key}` stripped {:?}, signed {signed:?}",
                entry.stripped
            );
            continue;
        }
        match (lost.get(key.as_str()), signed.get(key)) {
            (Some(EntitlementLoss::Dropped), None) | (None, Some(_)) => {}
            (Some(EntitlementLoss::Narrowed), Some(got))
                if string_values(got).len() < string_values(asked).len() => {}
            (loss, got) => panic!("{ctx}: `{key}`: the audit says {loss:?}, signed with {got:?}"),
        }
    }
    for (key, val) in signed {
        assert!(
            string_values(val).iter().all(|v| !v.contains('*')),
            "{ctx}: wildcard signed in `{key}`: {val:?}"
        );
        if is_identity_key(key) || built.contains_key(key) {
            continue;
        }
        let own_group = format!("{TEAM}.{}", entry.signed_bundle_id);
        assert!(
            key == "keychain-access-groups"
                && policy != EntitlementsPolicy::Strip
                && string_values(val) == [own_group.as_str()],
            "{ctx}: signed with `{key}` = {val:?}, which the bundle never asked for"
        );
    }
    let mut audit_ungranted: Vec<&str> = entry
        .findings
        .iter()
        .filter_map(|f| match f {
            CompatFinding::UngrantedEntitlement { key, .. } => Some(key.as_str()),
            _ => None,
        })
        .collect();
    audit_ungranted.sort_unstable();
    let mut ungranted: Vec<String> = entry
        .profile
        .as_ref()
        .map(|name| {
            let profile = profiles.iter().find(|p| &p.name == name).unwrap();
            xcloom_sign::profile::ungranted_entitlements(signed, &profile.entitlements)
                .into_iter()
                .map(|(k, _)| k)
                .collect()
        })
        .unwrap_or_default();
    ungranted.sort_unstable();
    assert_eq!(audit_ungranted, ungranted, "{ctx}: not granted");
}

/// With the runtime dylibs injected (which drops the main executable's signature), the pure
/// signer and the Keychain signer's plans sign every bundle with what the audit of the source
/// app predicts, under each policy side by side and in place, and neither adds what only the
/// profile grants (HealthKit, the `TEAM.*` keychain wildcard).
#[test]
fn signers_sign_what_the_audit_predicts_with_the_runtime_injected() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sky_app_built_by_xcode(&tmp.path().join("src"));
    let built = read_compiled_entitlements(&app).unwrap();
    assert_eq!(built.len(), 5, "{:?}", built.keys().collect::<Vec<_>>());
    assert!(built.values().all(|d| !d.is_empty()));
    let runtime = tmp.path().join("libXCLoomHotKernel.dylib");
    fs::write(&runtime, synth_test_macho_arm64()).unwrap();

    let profile_set = |root_id: &str, group: &str| {
        let grants = [
            ("com.apple.security.application-groups", strs(&[group])),
            ("com.apple.developer.applesignin", strs(&["Default"])),
            ("com.apple.developer.healthkit", Value::Boolean(true)),
            ("keychain-access-groups", strs(&[&format!("{TEAM}.*")])),
        ];
        let main = profile_file(
            tmp.path(),
            &format!("{root_id}.mobileprovision"),
            root_id,
            true,
            &grants,
        );
        let nested = profile_file(
            tmp.path(),
            &format!("{root_id}.nested.mobileprovision"),
            &format!("{root_id}.*"),
            true,
            &grants,
        );
        (main, vec![nested])
    };
    let side_by_side = profile_set("com.acme.sky.dev", "group.com.acme.sky.dev");
    let in_place = profile_set("com.acme.sky", "group.com.acme.sky");

    let cases = [
        (InstallMode::SideBySide, EntitlementsPolicy::Auto),
        (InstallMode::SideBySide, EntitlementsPolicy::Strip),
        (InstallMode::SideBySide, EntitlementsPolicy::Rewrite),
        (InstallMode::SideBySide, EntitlementsPolicy::Verify),
        (InstallMode::InPlace, EntitlementsPolicy::Verify),
        (InstallMode::InPlace, EntitlementsPolicy::Auto),
    ];
    let tmp_path = tmp.path();
    let app_ref = &app;
    let built_ref = &built;
    let runtime_ref = &runtime;
    let sbs_ref = &side_by_side;
    let inp_ref = &in_place;
    std::thread::scope(|s| {
        for (mode, policy) in cases {
            s.spawn(move || {
                let ctx = format!("{}/{}", mode.as_str(), policy.as_str());
                let (main, extensions) = match mode {
                    InstallMode::SideBySide => sbs_ref,
                    InstallMode::InPlace => inp_ref,
                };
                let suffix = match mode {
                    InstallMode::SideBySide => ".dev",
                    InstallMode::InPlace => "",
                };
                let mut profiles = vec![ProvisioningProfileMeta::from_file(main).unwrap()];
                profiles.extend(
                    extensions
                        .iter()
                        .map(|p| ProvisioningProfileMeta::from_file(p).unwrap()),
                );
                let audit = preview_compat_audit(
                    app_ref,
                    &CompatAuditInput {
                        bundle_id_suffix: suffix,
                        team_id: TEAM,
                        profiles: &profiles,
                        policy,
                        overlay_files: &[],
                    },
                )
                .unwrap();
                let mut opts = SideBySideOptions {
                    team_id: TEAM.into(),
                    profile_path: Some(main.clone()),
                    extra_profile_paths: extensions.clone(),
                    entitlements_policy: policy,
                    badge_icons: false,
                    inject_runtime_dylibs: kernel_injection(runtime_ref.clone()),
                    ..SideBySideOptions::default()
                };
                PreviewPackaging {
                    install_mode: mode,
                    stripped_entitlements: audit.stripped_entitlements(),
                    ..PreviewPackaging::default()
                }
                .apply(&mut opts);

                // The pure signer, for real.
                let dst = tmp_path.join(format!("{ctx}/pure/Sample.app"));
                let rep =
                    prepare_side_by_side_app(app_ref, &dst, &opts, Some(test_signing_material()))
                        .unwrap_or_else(|e| panic!("{ctx}: {e:#}"));
                assert_eq!(
                    rep.injected_runtime_dylib_names,
                    ["libXCLoomHotKernel.dylib"]
                );
                let signed = read_compiled_entitlements(&dst).unwrap();
                assert_eq!(
                    signed.keys().collect::<Vec<_>>(),
                    built_ref.keys().collect::<Vec<_>>(),
                    "{ctx}"
                );
                assert_eq!(audit.bundles.len(), built_ref.len(), "{ctx}");
                for entry in &audit.bundles {
                    let rel = Path::new(&entry.path);
                    assert_signed_as_audited(
                        &format!("{ctx} {}", entry.label()),
                        entry,
                        &built_ref[rel],
                        &signed[rel],
                        policy,
                        &profiles,
                    );
                }

                // The Keychain signer's plans from the snapshot the packager hands it.
                let kc_dst = tmp_path.join(format!("{ctx}/keychain/Sample.app"));
                let rep = prepare_side_by_side_app(app_ref, &kc_dst, &opts, None).unwrap();
                assert!(rep.injected_runtime_dylib, "{ctx}");
                assert_eq!(
                    &rep.compiled_entitlements, built_ref,
                    "{ctx}: read before injection"
                );
                let plans = xcloom_sign::prepare_macos_codesign_bundle_plans(
                    &kc_dst,
                    &xcloom_sign::CodesignPlanRequest {
                        compiled: Some(&rep.compiled_entitlements),
                        policy,
                        bundle_id_suffix: suffix,
                        root_rename: (rep.original_bundle_id != rep.bundle_id)
                            .then_some((rep.original_bundle_id.as_str(), rep.bundle_id.as_str())),
                        ..xcloom_sign::CodesignPlanRequest::auto(
                            &profiles[0],
                            &profiles[1..],
                            TEAM,
                            &rep.bundle_id,
                        )
                    },
                )
                .unwrap();
                let planned: CompiledEntitlements = plans
                    .into_iter()
                    .map(|p| {
                        let rel = p.bundle_path.strip_prefix(&kc_dst).unwrap().to_path_buf();
                        (rel, p.entitlements)
                    })
                    .collect();
                assert_eq!(
                    planned, signed,
                    "{ctx}: Keychain plans against the pure signer"
                );
            });
        }
    });
}
