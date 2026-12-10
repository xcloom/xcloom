use super::*;

const TEAM: &str = "TEAM123456";

fn strs(v: &[&str]) -> Value {
    Value::Array(v.iter().map(|s| Value::String((*s).into())).collect())
}

fn profile(app_id: &str, extra: &[(&str, Value)]) -> ProvisioningProfileMeta {
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        Value::String(format!("{TEAM}.{app_id}")),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String(TEAM.into()),
    );
    ent.insert("get-task-allow".into(), Value::Boolean(true));
    for (k, v) in extra {
        ent.insert((*k).into(), v.clone());
    }
    let mut root = Dictionary::new();
    root.insert("Name".into(), Value::String("Sky Dev".into()));
    root.insert("TeamIdentifier".into(), strs(&[TEAM]));
    root.insert("ApplicationIdentifierPrefix".into(), strs(&[TEAM]));
    root.insert("ProvisionedDevices".into(), strs(&["UDID-1"]));
    root.insert("Entitlements".into(), Value::Dictionary(ent));
    let mut xml = Vec::new();
    Value::Dictionary(root).to_writer_xml(&mut xml).unwrap();
    ProvisioningProfileMeta::from_bytes(xcloom_test_support::cms_signed_data(&xml)).unwrap()
}

/// What a production `com.acme.sky` build asks for.
fn sky_compiled() -> Dictionary {
    let mut d = Dictionary::new();
    d.insert(
        "application-identifier".into(),
        Value::String(format!("{TEAM}.com.acme.sky")),
    );
    d.insert(
        "com.apple.security.application-groups".into(),
        strs(&["group.com.acme.sky"]),
    );
    d.insert(
        "keychain-access-groups".into(),
        strs(&[&format!("{TEAM}.com.acme.sky")]),
    );
    d.insert("com.apple.developer.applesignin".into(), strs(&["Default"]));
    d.insert(
        "com.apple.developer.weatherkit".into(),
        Value::Boolean(true),
    );
    d.insert("aps-environment".into(), Value::String("production".into()));
    d.insert(
        "com.apple.security.app-sandbox".into(),
        Value::Boolean(true),
    );
    d
}

/// The `.dev` profile grants push, the `.dev` App Group and the team's keychain groups; no
/// Sign in with Apple, no WeatherKit.
fn dev_profile() -> ProvisioningProfileMeta {
    profile(
        "com.acme.sky.dev",
        &[
            ("aps-environment", Value::String("development".into())),
            (
                "com.apple.security.application-groups",
                strs(&["group.com.acme.sky.dev"]),
            ),
            ("keychain-access-groups", strs(&[&format!("{TEAM}.*")])),
        ],
    )
}

fn run(policy: EntitlementsPolicy, compiled: &Dictionary) -> BundleEntitlements {
    let prof = dev_profile();
    signed_entitlements_for(&BundleEntitlementsInput {
        compiled,
        profile: Some(&prof),
        policy,
        bundle_id_suffix: ".dev",
        team_id: TEAM,
        bundle_id: "com.acme.sky.dev",
        root_rename: Some(("com.acme.sky", "com.acme.sky.dev")),
        is_macos: false,
    })
}

fn keys(d: &Dictionary) -> Vec<&str> {
    d.keys().map(String::as_str).collect()
}

/// The module table, row by row, on one bundle: what is signed, what is reported, and that only
/// `verify` can leave entitlements the profile does not grant.
#[test]
fn each_policy_signs_what_the_module_table_says() {
    let compiled = sky_compiled();
    for policy in [
        EntitlementsPolicy::Verify,
        EntitlementsPolicy::Auto,
        EntitlementsPolicy::Rewrite,
        EntitlementsPolicy::Strip,
    ] {
        let out = run(policy, &compiled);
        let signed = &out.signed;
        assert_eq!(
            signed["application-identifier"],
            Value::String(format!("{TEAM}.com.acme.sky.dev")),
            "{policy:?}"
        );
        assert_eq!(
            signed["aps-environment"],
            Value::String("development".into()),
            "{policy:?}: the profile's push environment"
        );
        assert_eq!(
            out.macos_only_removed,
            ["removed macOS-only `com.apple.security.app-sandbox`"],
            "{policy:?}"
        );
        assert!(!signed.contains_key("com.apple.security.app-sandbox"));
        assert_eq!(
            out.ungranted.is_empty(),
            policy != EntitlementsPolicy::Verify,
            "{policy:?}: {:?}",
            out.ungranted
        );
        match policy {
            EntitlementsPolicy::Verify => {
                let ungranted: Vec<&str> = out.ungranted.iter().map(|(k, _)| k.as_str()).collect();
                assert_eq!(
                    ungranted,
                    [
                        "com.apple.security.application-groups",
                        "com.apple.developer.applesignin",
                        "com.apple.developer.weatherkit",
                    ],
                    "verify keeps what was built and names what the profile lacks"
                );
            }
            EntitlementsPolicy::Auto => {
                assert_eq!(
                    out.dropped_keys(),
                    [
                        "com.apple.security.application-groups",
                        "com.apple.developer.applesignin",
                        "com.apple.developer.weatherkit",
                    ]
                );
                assert!(out.policy_changes.is_empty());
            }
            EntitlementsPolicy::Rewrite => {
                assert_eq!(
                    signed["com.apple.security.application-groups"],
                    strs(&["group.com.acme.sky.dev"])
                );
                assert_eq!(
                    signed["keychain-access-groups"],
                    strs(&[&format!("{TEAM}.com.acme.sky.dev")])
                );
                assert!(out
                    .policy_changes
                    .contains(&"`com.apple.security.application-groups`: group.com.acme.sky -> group.com.acme.sky.dev".to_string()));
                assert_eq!(
                    out.dropped_keys(),
                    [
                        "com.apple.developer.applesignin",
                        "com.apple.developer.weatherkit"
                    ]
                );
            }
            EntitlementsPolicy::Strip => {
                assert!(!signed.contains_key("com.apple.security.application-groups"));
                assert_eq!(
                    out.stripped_keys(),
                    [
                        "keychain-access-groups",
                        "com.apple.security.application-groups",
                        "com.apple.developer.applesignin",
                        "com.apple.developer.weatherkit",
                    ],
                    "the shared-data keys, then what the profile does not grant"
                );
            }
        }
        assert!(
            out.notes().all(|n| !n.contains("application-identifier")),
            "identity keys are not reported"
        );
    }
}

/// Without a profile only the rename and the policy apply; App Clip identifiers follow the
/// renamed root.
#[test]
fn without_a_profile_only_the_rename_and_the_policy_apply() {
    let mut compiled = Dictionary::new();
    compiled.insert(
        "application-identifier".into(),
        Value::String("OLDTEAM.com.acme.sky.Clip".into()),
    );
    compiled.insert(
        "com.apple.developer.parent-application-identifiers".into(),
        strs(&["OLDTEAM.com.acme.sky", "$(AppIdentifierPrefix)com.acme.sky"]),
    );
    compiled.insert(
        "com.apple.security.application-groups".into(),
        strs(&["group.com.acme.sky"]),
    );
    let out = signed_entitlements_for(&BundleEntitlementsInput {
        compiled: &compiled,
        profile: None,
        policy: EntitlementsPolicy::Strip,
        bundle_id_suffix: ".dev",
        team_id: TEAM,
        bundle_id: "com.acme.sky.dev.Clip",
        root_rename: Some(("com.acme.sky", "com.acme.sky.dev")),
        is_macos: false,
    });
    assert_eq!(
        out.signed["application-identifier"],
        Value::String(format!("{TEAM}.com.acme.sky.dev.Clip"))
    );
    assert_eq!(
        out.signed["com.apple.developer.parent-application-identifiers"],
        strs(&[
            "OLDTEAM.com.acme.sky.dev",
            "$(AppIdentifierPrefix)com.acme.sky"
        ]),
        "a placeholder is left for the build setting it names"
    );
    assert_eq!(
        out.stripped_shared,
        ["com.apple.security.application-groups"]
    );
    assert_eq!(out.signed, out.asked);
    assert!(out.ungranted.is_empty() && out.profile_changes.is_empty());
}

fn non_identity_keys(d: &Dictionary) -> Vec<&str> {
    keys(d)
        .into_iter()
        .filter(|k| !is_identity_entitlement(k))
        .collect()
}

/// An unsigned build asked for nothing: it is signed with the concrete values its profile
/// grants, without any shared-data entitlement under `strip` (not even a keychain group the
/// profile lists by name), and nothing is reported as lost. Under `verify` the profile's
/// `TEAM.*` keychain group is signed as the bundle's own group, never as the wildcard.
#[test]
fn an_unsigned_build_starts_from_the_profile() {
    let out = run(EntitlementsPolicy::Strip, &Dictionary::new());
    assert!(out.asked.is_empty());
    assert!(out.dropped_keys().is_empty() && out.profile_changes.is_empty());
    assert_eq!(
        non_identity_keys(&out.signed),
        ["aps-environment"],
        "{:?}",
        out.signed
    );
    assert!(out.ungranted.is_empty());

    let shared_group = format!("{TEAM}.com.acme.shared");
    let named = profile(
        "com.acme.sky.dev",
        &[(
            "keychain-access-groups",
            strs(&[&format!("{TEAM}.com.acme.sky.dev"), &shared_group]),
        )],
    );
    for (prof, label) in [(dev_profile(), "TEAM.*"), (named, "named groups")] {
        let decide = |policy| {
            signed_entitlements_for(&BundleEntitlementsInput {
                compiled: &Dictionary::new(),
                profile: Some(&prof),
                policy,
                bundle_id_suffix: ".dev",
                team_id: TEAM,
                bundle_id: "com.acme.sky.dev",
                root_rename: Some(("com.acme.sky", "com.acme.sky.dev")),
                is_macos: false,
            })
        };
        let strip = decide(EntitlementsPolicy::Strip);
        assert!(
            !strip.signed.contains_key("keychain-access-groups"),
            "{label}: {:?}",
            strip.signed
        );
        let verify = decide(EntitlementsPolicy::Verify);
        let groups = &verify.signed["keychain-access-groups"];
        assert!(
            groups
                .as_array()
                .unwrap()
                .iter()
                .all(|g| !g.as_string().unwrap().contains('*')),
            "{label}: {groups:?}"
        );
        assert!(
            verify.ungranted.is_empty(),
            "{label}: {:?}",
            verify.ungranted
        );
    }
}

/// A bundle asking only for keychain groups the profile does not grant loses the key, and says
/// so: the profile's own group never stands in for them, so the audit sees the loss.
#[test]
fn ungranted_keychain_groups_are_dropped_not_replaced_by_the_profile_group() {
    let prof = profile(
        "com.acme.sky.dev",
        &[(
            "keychain-access-groups",
            strs(&[&format!("{TEAM}.com.acme.sky.dev")]),
        )],
    );
    let mut compiled = Dictionary::new();
    compiled.insert(
        "keychain-access-groups".into(),
        strs(&[&format!("{TEAM}.com.acme.shared")]),
    );
    for policy in [EntitlementsPolicy::Auto, EntitlementsPolicy::Rewrite] {
        let out = signed_entitlements_for(&BundleEntitlementsInput {
            compiled: &compiled,
            profile: Some(&prof),
            policy,
            bundle_id_suffix: ".dev",
            team_id: TEAM,
            bundle_id: "com.acme.sky.dev",
            root_rename: Some(("com.acme.sky", "com.acme.sky.dev")),
            is_macos: false,
        });
        assert!(
            !out.signed.contains_key("keychain-access-groups"),
            "{policy:?}: {:?}",
            out.signed
        );
        assert_eq!(out.dropped_keys(), ["keychain-access-groups"], "{policy:?}");
        assert!(out.ungranted.is_empty(), "{policy:?}: {:?}", out.ungranted);
    }
}

/// A bundle built with one shared-data entitlement keeps nothing the profile adds once `strip`
/// removes it: no HealthKit, no App Group, no keychain group. It is not an unsigned build.
#[test]
fn strip_of_a_single_shared_entitlement_does_not_start_from_the_profile() {
    let prof = profile(
        "com.acme.sky.dev",
        &[
            ("aps-environment", Value::String("development".into())),
            ("com.apple.developer.healthkit", Value::Boolean(true)),
            (
                "com.apple.security.application-groups",
                strs(&["group.com.acme.sky.dev"]),
            ),
            ("keychain-access-groups", strs(&[&format!("{TEAM}.*")])),
        ],
    );
    let mut compiled = Dictionary::new();
    compiled.insert(
        "com.apple.security.application-groups".into(),
        strs(&["group.com.acme.sky"]),
    );
    let out = signed_entitlements_for(&BundleEntitlementsInput {
        compiled: &compiled,
        profile: Some(&prof),
        policy: EntitlementsPolicy::Strip,
        bundle_id_suffix: ".dev",
        team_id: TEAM,
        bundle_id: "com.acme.sky.dev",
        root_rename: Some(("com.acme.sky", "com.acme.sky.dev")),
        is_macos: false,
    });
    assert_eq!(
        non_identity_keys(&out.signed),
        ["aps-environment"],
        "the profile's push environment only: {:?}",
        out.signed
    );
    assert_eq!(
        out.stripped_keys(),
        ["com.apple.security.application-groups"]
    );
    assert!(out.ungranted.is_empty());
}

#[test]
fn high_risk_covers_every_shared_data_key_and_the_capability_families() {
    for key in SHARED_DATA_ENTITLEMENT_KEYS {
        assert!(is_high_risk_entitlement_key(key), "{key}");
    }
    for key in [
        "aps-environment",
        "com.apple.developer.healthkit",
        "com.apple.developer.healthkit.access",
        "com.apple.developer.in-app-payments",
        "com.apple.developer.pass-type-identifiers",
        "com.apple.developer.carplay-audio",
    ] {
        assert!(is_high_risk_entitlement_key(key), "{key}");
    }
    assert!(!is_high_risk_entitlement_key(
        "com.apple.developer.weatherkit"
    ));
    for p in ["auto", "verify", "rewrite", "strip"] {
        assert_eq!(p.parse::<EntitlementsPolicy>().unwrap().as_str(), p);
    }
}
