use super::*;
use crate::ota::compat_audit::{BundleCompat, BundleKind, EntitlementLoss};
use std::path::{Path, PathBuf};
use xcloom_sign::ProfileChannel;

fn bundle(findings: Vec<CompatFinding>) -> BundleCompat {
    BundleCompat {
        path: String::new(),
        kind: BundleKind::Root,
        bundle_id: "com.acme.sky".into(),
        signed_bundle_id: "com.acme.sky.dev".into(),
        profile: Some("Sky Dev".into()),
        profile_channel: Some(ProfileChannel::Development),
        rewrites: Vec::new(),
        stripped: Vec::new(),
        findings,
    }
}

fn audit(findings: Vec<CompatFinding>) -> CompatAudit {
    CompatAudit {
        bundles: vec![bundle(findings)],
    }
}

fn app_groups_lost() -> CompatFinding {
    CompatFinding::HighRiskEntitlementLoss {
        key: "com.apple.security.application-groups".into(),
        loss: EntitlementLoss::Dropped,
        asked: vec!["group.com.acme.sky".into()],
        granted: Vec::new(),
    }
}

fn google_mismatch() -> CompatFinding {
    CompatFinding::GoogleServiceBundleIdMismatch {
        plist_bundle_id: "com.acme.sky".into(),
        signed_bundle_id: "com.acme.sky.dev".into(),
    }
}

fn weatherkit_lost() -> CompatFinding {
    CompatFinding::EntitlementLoss {
        key: "com.apple.developer.weatherkit".into(),
        loss: EntitlementLoss::Dropped,
    }
}

fn callback() -> CompatFinding {
    CompatFinding::ThirdPartyLoginCallback {
        scheme: "fb123456".into(),
        owner: "Facebook Login".into(),
    }
}

fn ungranted() -> CompatFinding {
    CompatFinding::UngrantedEntitlement {
        key: "com.apple.developer.weatherkit".into(),
        problem:
            "entitlement `com.apple.developer.weatherkit` = true is not in the provisioning profile"
                .into(),
    }
}

/// `a` with its root bundle's profile on `channel`.
fn on_channel(mut a: CompatAudit, channel: ProfileChannel) -> CompatAudit {
    a.bundles[0].profile_channel = Some(channel);
    a
}

fn gate(
    mode: InstallMode,
    policy: EntitlementsPolicy,
    a: &CompatAudit,
    confirmed: bool,
) -> InstallGate {
    decide_preview_install(&InstallGateInput {
        mode,
        policy,
        audit: a,
        in_place_confirmed: confirmed,
    })
}

fn code(g: &InstallGate) -> Option<&str> {
    match g {
        InstallGate::Block { code, .. } => Some(code),
        InstallGate::Pass { .. } => None,
    }
}

/// Every row of the decision table in the module documentation, with a finding of each kind.
#[test]
fn every_row_of_the_entitlement_decision_table() {
    use EntitlementsPolicy as P;
    use InstallMode as M;
    let loss = audit(vec![app_groups_lost()]);
    let google = audit(vec![google_mismatch()]);
    let minor = audit(vec![weatherkit_lost(), callback()]);
    let missing = audit(vec![CompatFinding::MissingProfile]);
    let refused = audit(vec![ungranted()]);
    let clean = audit(Vec::new());
    let loss_code = Some(CODE_ENTITLEMENT_LOSS);
    let rows: &[(M, P, &CompatAudit, bool, Option<&str>)] = &[
        // side-by-side + auto: only non-sensitive drops pass.
        (M::SideBySide, P::Auto, &minor, false, None),
        (M::SideBySide, P::Auto, &clean, false, None),
        (M::SideBySide, P::Auto, &loss, false, loss_code),
        (M::SideBySide, P::Auto, &google, false, loss_code),
        (M::SideBySide, P::Auto, &missing, false, loss_code),
        // side-by-side + rewrite: blocks when what it signs is not granted.
        (M::SideBySide, P::Rewrite, &loss, false, loss_code),
        (M::SideBySide, P::Rewrite, &google, false, None),
        (M::SideBySide, P::Rewrite, &clean, false, None),
        // side-by-side + strip: the containers were given up; a device refusal still blocks.
        (M::SideBySide, P::Strip, &loss, false, None),
        (M::SideBySide, P::Strip, &google, false, None),
        (M::SideBySide, P::Strip, &missing, false, loss_code),
        (M::SideBySide, P::Strip, &refused, false, loss_code),
        // side-by-side + verify: what the device-install check refuses blocks here too.
        (M::SideBySide, P::Verify, &loss, false, None),
        (M::SideBySide, P::Verify, &google, false, None),
        (M::SideBySide, P::Verify, &missing, false, loss_code),
        (M::SideBySide, P::Verify, &refused, false, loss_code),
        // in-place + verify: Development profiles that grant everything, then the confirmation.
        (
            M::InPlace,
            P::Verify,
            &clean,
            false,
            Some(CODE_IN_PLACE_UNCONFIRMED),
        ),
        (M::InPlace, P::Verify, &clean, true, None),
        (
            M::InPlace,
            P::Verify,
            &missing,
            true,
            Some(CODE_IN_PLACE_PROFILE),
        ),
        (
            M::InPlace,
            P::Verify,
            &refused,
            true,
            Some(CODE_IN_PLACE_PROFILE),
        ),
        // The bundle ID does not change in place, so neither a lost entitlement nor the Google
        // plist stops it.
        (M::InPlace, P::Verify, &loss, true, None),
        (M::InPlace, P::Verify, &google, true, None),
    ];
    for (mode, policy, a, confirmed, want) in rows {
        assert_eq!(
            code(&gate(*mode, *policy, a, *confirmed)),
            *want,
            "{mode:?} {policy:?} {:?}",
            a.bundles[0].findings
        );
    }
    for p in [P::Auto, P::Rewrite, P::Strip] {
        assert_eq!(
            code(&gate(M::InPlace, p, &clean, true)),
            Some(CODE_IN_PLACE_ENTITLEMENTS),
            "{p:?}"
        );
    }
}

/// In place, every matched profile must be a Development profile: an Ad Hoc profile on the
/// extension alone blocks, and the reason names it.
#[test]
fn in_place_refuses_any_non_development_profile() {
    let mut a = audit(Vec::new());
    a.bundles.push(BundleCompat {
        path: "PlugIns/Share.appex".into(),
        kind: BundleKind::Extension,
        bundle_id: "com.acme.sky.share".into(),
        signed_bundle_id: "com.acme.sky.share".into(),
        profile_channel: Some(ProfileChannel::AdHoc),
        ..bundle(Vec::new())
    });
    let g = gate(InstallMode::InPlace, EntitlementsPolicy::Verify, &a, true);
    let InstallGate::Block { code: c, reason } = g else {
        panic!("{g:?}");
    };
    assert_eq!(c, CODE_IN_PLACE_PROFILE);
    assert!(
        reason.contains("PlugIns/Share.appex (ad-hoc profile) is not a Development profile"),
        "{reason}"
    );
    assert!(!reason.contains("main app ("), "{reason}");
    let root_adhoc = on_channel(audit(Vec::new()), ProfileChannel::AdHoc);
    assert_eq!(
        code(&gate(
            InstallMode::InPlace,
            EntitlementsPolicy::Verify,
            &root_adhoc,
            true
        )),
        Some(CODE_IN_PLACE_PROFILE)
    );
}

#[test]
fn blocks_name_the_lost_entitlement_and_passes_carry_notes() {
    let a = CompatAudit {
        bundles: vec![BundleCompat {
            rewrites: vec![
                "`com.apple.security.application-groups`: group.a -> group.a.dev".into(),
            ],
            stripped: vec!["keychain-access-groups".into()],
            ..bundle(vec![app_groups_lost(), weatherkit_lost()])
        }],
    };
    match gate(InstallMode::SideBySide, EntitlementsPolicy::Auto, &a, false) {
        InstallGate::Block { reason, .. } => {
            assert!(reason.contains("main app: `com.apple.security.application-groups` dropped (not granted: group.com.acme.sky)"), "{reason}");
            assert!(
                !reason.contains("weatherkit"),
                "a non-sensitive loss is not a reason: {reason}"
            );
        }
        other => panic!("{other:?}"),
    }
    let InstallGate::Pass { notes } = gate(
        InstallMode::SideBySide,
        EntitlementsPolicy::Strip,
        &a,
        false,
    ) else {
        panic!("strip passes");
    };
    assert!(
        notes.contains(&"stripped main app: keychain-access-groups".to_string()),
        "{notes:?}"
    );
    let InstallGate::Pass { notes } = gate(
        InstallMode::InPlace,
        EntitlementsPolicy::Verify,
        &audit(Vec::new()),
        true,
    ) else {
        panic!("confirmed in-place passes");
    };
    assert_eq!(notes.len(), IN_PLACE_WARNING.len());
    assert!(notes[0].contains("same data container"));
    assert!(
        notes.iter().any(|n| n.contains("schema migration")),
        "the warning names irreversible migrations: {notes:?}"
    );
    assert!(
        !notes.iter().any(|n| n.contains("FairPlay")),
        "no unverified claim about App Store installs: {notes:?}"
    );
    let table = render_impact_table(&InstallGateInput {
        mode: InstallMode::SideBySide,
        policy: EntitlementsPolicy::Auto,
        audit: &a,
        in_place_confirmed: false,
    });
    assert!(table.contains("best effort"), "{table}");
    assert!(table.contains("BLOCK  main app"), "{table}");
    assert!(table.contains("note   main app"), "{table}");
}

#[test]
fn install_mode_parses_defaults_and_presets() {
    assert_eq!(
        "in-place".parse::<InstallMode>().unwrap(),
        InstallMode::InPlace
    );
    assert_eq!("".parse::<InstallMode>().unwrap(), InstallMode::SideBySide);
    assert!("in_place".parse::<InstallMode>().is_err());
    assert_eq!(
        InstallMode::SideBySide.default_entitlements_policy(),
        EntitlementsPolicy::Auto
    );
    assert_eq!(
        InstallMode::InPlace.default_entitlements_policy(),
        EntitlementsPolicy::Verify
    );

    let overlay = OverlayFile {
        dest: "GoogleService-Info.plist".into(),
        source: PathBuf::from("/repo/dev/GoogleService-Info.plist"),
    };
    let mut side = SideBySideOptions::default();
    PreviewPackaging {
        overlay_files: vec![overlay.clone()],
        stripped_entitlements: vec!["main app: keychain-access-groups".into()],
        ..PreviewPackaging::default()
    }
    .apply(&mut side);
    assert_eq!(side.bundle_id_suffix, ".dev");
    assert_eq!(side.url_scheme_prefix, "dev-");
    assert!(side.badge_icons && side.display_suffix == " Dev");
    assert_eq!(side.overlay_files, vec![overlay.clone()]);
    assert_eq!(side.stripped_entitlements.len(), 1);

    // In place: original bundle ID and URL schemes, the badge and " Dev" kept, no overlays.
    let mut in_place = SideBySideOptions::default();
    PreviewPackaging {
        install_mode: InstallMode::InPlace,
        overlay_files: vec![overlay],
        ..PreviewPackaging::default()
    }
    .apply(&mut in_place);
    assert_eq!(in_place.bundle_id_suffix, "");
    assert_eq!(in_place.url_scheme_prefix, "");
    assert!(in_place.badge_icons && in_place.display_suffix == " Dev");
    assert!(in_place.overlay_files.is_empty());

    let mut plain = SideBySideOptions::default();
    PreviewPackaging {
        install_mode: InstallMode::InPlace,
        no_badge: true,
        ..PreviewPackaging::default()
    }
    .apply(&mut plain);
    assert!(!plain.badge_icons && plain.display_suffix.is_empty());
}

#[test]
fn loss_commands_provision_the_dev_ids_strip_or_install_in_place() {
    let mut a = audit(vec![app_groups_lost()]);
    a.bundles.push(BundleCompat {
        path: "PlugIns/Share.appex".into(),
        kind: BundleKind::Extension,
        bundle_id: "com.acme.sky.share".into(),
        signed_bundle_id: "com.acme.sky.dev.share".into(),
        ..bundle(Vec::new())
    });
    let files = vec![(
        "com.acme.sky.dev".to_string(),
        PathBuf::from("/cache/preview compat/com.acme.sky.dev.entitlements"),
    )];
    let input = LossCommandsInput {
        audit: &a,
        team_id: "TEAM123456",
        dev_for_target: Some(Path::new("/work/My App")),
        dev_for_scheme: Some("Sky"),
        bundle_id_suffix: ".dev",
        entitlements_files: &files,
        preview_command: "xcloom preview --repo . --profile dev.mobileprovision",
        preview_command_without_profiles: "xcloom preview --repo .",
        strip_passes: true,
    };
    let cmds = entitlement_loss_commands(&input);
    assert_eq!(
        cmds.provision,
        "xcloom provision --dev-for '/work/My App' --scheme Sky --team-id TEAM123456"
    );
    let custom_suffix_cmds = entitlement_loss_commands(&LossCommandsInput {
        bundle_id_suffix: ".preview",
        ..input
    });
    assert_eq!(
        custom_suffix_cmds.provision,
        "xcloom provision --dev-for '/work/My App' --scheme Sky --bundle-id-suffix .preview --team-id TEAM123456"
    );
    let explicit_cmds = entitlement_loss_commands(&LossCommandsInput {
        dev_for_target: None,
        dev_for_scheme: None,
        ..input
    });
    assert_eq!(
        explicit_cmds.provision,
        "xcloom provision --bundle-id com.acme.sky.dev,com.acme.sky.dev.share --profile-type ios-app-development --team-id TEAM123456 --entitlements 'com.acme.sky.dev=/cache/preview compat/com.acme.sky.dev.entitlements'"
    );
    assert_eq!(
        cmds.strip.as_deref(),
        Some("xcloom preview --repo . --profile dev.mobileprovision --entitlements strip")
    );
    assert_eq!(
        cmds.in_place,
        "xcloom preview --repo . --install-mode in-place --yes-share-container"
    );
    // Strip is offered only when it would pass; IDs and team are shell-quoted.
    let mut b = a.clone();
    b.bundles[1].signed_bundle_id = "com.acme.sky.dev.$(rm)".into();
    let cmds = entitlement_loss_commands(&LossCommandsInput {
        audit: &b,
        team_id: "TEAM 1",
        dev_for_target: None,
        dev_for_scheme: None,
        strip_passes: false,
        ..input
    });
    assert_eq!(cmds.strip, None);
    assert!(
        cmds.provision.starts_with(
            "xcloom provision --bundle-id 'com.acme.sky.dev,com.acme.sky.dev.$(rm)' --profile-type ios-app-development --team-id 'TEAM 1'"
        ),
        "{}",
        cmds.provision
    );
    assert_eq!(shell_word("it's"), "'it'\\''s'");
    assert_eq!(shell_word("a/b.c"), "a/b.c");
    assert_eq!(shell_word(""), "''");
}
