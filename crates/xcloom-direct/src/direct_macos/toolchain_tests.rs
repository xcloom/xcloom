use super::*;

fn collect_upcoming(flags: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < flags.len() {
        if flags[i] == "-enable-upcoming-feature" {
            out.push(flags[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

#[test]
fn approachable_concurrency_swift5_emits_all_five_and_swift6_omits_builtins() {
    let mut s5 = BTreeMap::new();
    s5.insert("SWIFT_VERSION".into(), "5.10".into());
    s5.insert("SWIFT_APPROACHABLE_CONCURRENCY".into(), "YES".into());
    let mut f5 = Vec::new();
    append_xcode_swift_concurrency_flags(&s5, &mut f5);
    assert_eq!(
        collect_upcoming(&f5),
        vec![
            "DisableOutwardActorInference",
            "GlobalActorIsolatedTypesUsability",
            "InferIsolatedConformances",
            "InferSendableFromCaptures",
            "NonisolatedNonsendingByDefault",
        ]
    );

    for ver in ["6", "6.0", "6.2"] {
        let mut s6 = BTreeMap::new();
        s6.insert("SWIFT_VERSION".into(), ver.into());
        s6.insert("SWIFT_APPROACHABLE_CONCURRENCY".into(), "YES".into());
        s6.insert(
            "SWIFT_UPCOMING_FEATURE_INTERNAL_IMPORTS_BY_DEFAULT".into(),
            "true".into(),
        );
        let mut f6 = Vec::new();
        append_xcode_swift_concurrency_flags(&s6, &mut f6);
        assert_eq!(
            collect_upcoming(&f6),
            vec![
                "InferIsolatedConformances",
                "InternalImportsByDefault",
                "NonisolatedNonsendingByDefault",
            ],
            "Swift {ver} must omit Swift 6 built-in upcoming features"
        );
    }
}

#[test]
fn approachable_concurrency_respects_explicit_no_zero_false_opt_outs_and_other_swift_flags() {
    let mut settings = BTreeMap::new();
    settings.insert("SWIFT_VERSION".into(), "5.0".into());
    settings.insert("SWIFT_APPROACHABLE_CONCURRENCY".into(), "YES".into());
    settings.insert(
        "SWIFT_UPCOMING_FEATURE_NONISOLATED_NONSENDING_BY_DEFAULT".into(),
        "NO".into(),
    );
    settings.insert(
        "SWIFT_UPCOMING_FEATURE_INFER_ISOLATED_CONFORMANCES".into(),
        "0".into(),
    );
    settings.insert(
        "SWIFT_UPCOMING_FEATURE_INFER_SENDABLE_FROM_CAPTURES".into(),
        "false".into(),
    );
    let mut flags = Vec::new();
    append_xcode_swift_concurrency_flags(&settings, &mut flags);
    assert_eq!(
        collect_upcoming(&flags),
        vec![
            "DisableOutwardActorInference",
            "GlobalActorIsolatedTypesUsability",
        ]
    );

    let mut via_other = BTreeMap::new();
    via_other.insert("SWIFT_APPROACHABLE_CONCURRENCY".into(), "1".into());
    via_other.insert("OTHER_SWIFT_FLAGS".into(), "-swift-version 6".into());
    via_other.insert(
        "SWIFT_UPCOMING_FEATURE_NONISOLATED_NONSENDING_BY_DEFAULT".into(),
        "NO".into(),
    );
    let mut flags_other = Vec::new();
    append_xcode_swift_concurrency_flags(&via_other, &mut flags_other);
    assert_eq!(
        collect_upcoming(&flags_other),
        vec!["InferIsolatedConformances"]
    );
}

#[test]
fn target_enables_swift_cxx_interop_detects_build_setting_and_other_swift_flags() {
    let mut s = BTreeMap::new();
    assert!(!target_enables_swift_cxx_interop(&s));
    s.insert("SWIFT_OBJC_INTEROP_MODE".into(), "objcxx".into());
    assert!(target_enables_swift_cxx_interop(&s));

    let mut s2 = BTreeMap::new();
    s2.insert(
        "OTHER_SWIFT_FLAGS".into(),
        "-cxx-interoperability-mode=default".into(),
    );
    assert!(target_enables_swift_cxx_interop(&s2));

    let mut s3 = BTreeMap::new();
    s3.insert(
        "OTHER_SWIFT_FLAGS".into(),
        "-cxx-interoperability-mode=off".into(),
    );
    assert!(!target_enables_swift_cxx_interop(&s3));
}
