use super::*;

fn s(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn excluded_patterns_drop_files_and_included_patterns_bring_them_back() {
    let f = SourceFileFilter::from_settings(&s(&[
        (
            "EXCLUDED_SOURCE_FILE_NAMES",
            "$(inherited) Mock*.swift \"*/Fixtures/*\" *.$(SKIP_EXT)",
        ),
        ("INCLUDED_SOURCE_FILE_NAMES", "MockClock.swift"),
        ("SKIP_EXT", "md"),
    ]))
    .unwrap()
    .unwrap();
    for (path, kept) in [
        ("/P/App/MockNetwork.swift", false),
        ("/P/App/MockClock.swift", true),
        ("/P/App/Real.swift", true),
        ("/P/App/Fixtures/data.json", false),
        ("/P/App/Notes.md", false),
        ("/P/App/Fixtures.swift", true),
    ] {
        assert_eq!(f.keeps(Path::new(path)), kept, "{path}");
    }
    // Included alone excludes nothing.
    assert!(
        SourceFileFilter::from_settings(&s(&[("INCLUDED_SOURCE_FILE_NAMES", "Only.swift")]))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        SourceFileFilter::from_settings(&s(&[("EXCLUDED_SOURCE_FILE_NAMES", "a[")])).unwrap_err(),
        "a["
    );
}

#[test]
fn unset_plain_macro_expands_to_empty_matching_xcode() {
    let no_env = |_: &str| false;

    // Signal-iOS shape: excluded relative path drops the file while unset INCLUDED macro -> "".
    let f = SourceFileFilter::from_settings_with_env(
        &s(&[
            (
                "EXCLUDED_SOURCE_FILE_NAMES",
                "SignalTests/Assets/input_video.mp4",
            ),
            ("INCLUDED_SOURCE_FILE_NAMES", "$(MAYBE_INPUT_VIDEO_PATH)"),
        ]),
        no_env,
    )
    .unwrap()
    .unwrap();
    assert!(!f.keeps(Path::new("/Repo/SignalTests/Assets/input_video.mp4")));
    assert!(f.keeps(Path::new("/Repo/SignalTests/Other.swift")));

    // Unset EXCLUDED macro alone produces no filter (Ok(None)).
    assert!(SourceFileFilter::from_settings_with_env(
        &s(&[("EXCLUDED_SOURCE_FILE_NAMES", "$(MAYBE_INPUT_VIDEO_PATH)")]),
        no_env,
    )
    .unwrap()
    .is_none());
    assert!(SourceFileFilter::from_settings_with_env(
        &s(&[("EXCLUDED_SOURCE_FILE_NAMES", "${MAYBE_INPUT_VIDEO_PATH}")]),
        no_env,
    )
    .unwrap()
    .is_none());

    // Mixed list with unset var in the middle drops the empty token and keeps siblings.
    let mixed = SourceFileFilter::from_settings_with_env(
        &s(&[(
            "EXCLUDED_SOURCE_FILE_NAMES",
            "Foo.swift $(UNSET_VAR) Bar.swift",
        )]),
        no_env,
    )
    .unwrap()
    .unwrap();
    assert!(!mixed.keeps(Path::new("/P/Foo.swift")));
    assert!(!mixed.keeps(Path::new("/P/Bar.swift")));
    assert!(mixed.keeps(Path::new("/P/Keep.swift")));

    // Partial inline unset var collapses to empty inside the pattern (`prefix__suffix.swift`).
    let partial = SourceFileFilter::from_settings_with_env(
        &s(&[(
            "EXCLUDED_SOURCE_FILE_NAMES",
            "prefix_$(UNSET_VAR)_suffix.swift",
        )]),
        no_env,
    )
    .unwrap()
    .unwrap();
    assert!(!partial.keeps(Path::new("/P/prefix__suffix.swift")));
    assert!(partial.keeps(Path::new("/P/prefix_x_suffix.swift")));
}

#[test]
fn defined_var_multi_pattern_nested_and_default_modifier_expand() {
    let no_env = |_: &str| false;

    // Defined single pattern re-includes the Signal-iOS test video.
    let reincluded = SourceFileFilter::from_settings_with_env(
        &s(&[
            (
                "EXCLUDED_SOURCE_FILE_NAMES",
                "SignalTests/Assets/input_video.mp4",
            ),
            ("INCLUDED_SOURCE_FILE_NAMES", "$(MAYBE_INPUT_VIDEO_PATH)"),
            (
                "MAYBE_INPUT_VIDEO_PATH",
                "SignalTests/Assets/input_video.mp4",
            ),
        ]),
        no_env,
    )
    .unwrap()
    .unwrap();
    assert!(reincluded.keeps(Path::new("/Repo/SignalTests/Assets/input_video.mp4")));

    // Defined var holding multiple whitespace-separated patterns.
    let multi = SourceFileFilter::from_settings_with_env(
        &s(&[
            ("EXCLUDED_SOURCE_FILE_NAMES", "$(MAYBE_INPUT_VIDEO_PATH)"),
            (
                "MAYBE_INPUT_VIDEO_PATH",
                "Video1.mp4 \"My Video2.mp4\" $(STILL_UNSET)",
            ),
        ]),
        no_env,
    )
    .unwrap()
    .unwrap();
    assert!(!multi.keeps(Path::new("/P/Video1.mp4")));
    assert!(!multi.keeps(Path::new("/P/My Video2.mp4")));
    assert!(multi.keeps(Path::new("/P/Other.mp4")));

    // Multi-hop nested variable expansion + indirect $($(PTR)) + :default= + :lower on defined var.
    let nested = SourceFileFilter::from_settings_with_env(
        &s(&[
            (
                "EXCLUDED_SOURCE_FILE_NAMES",
                "$(OUTER_LIST) $($(PTR_VAR)) $(UNSET_DEF:default=Fallback.swift) $(MIXED_CASE:lower)",
            ),
            ("OUTER_LIST", "$(INNER_LIST)"),
            ("INNER_LIST", "One.swift Two.swift"),
            ("PTR_VAR", "TARGET_FILE"),
            ("TARGET_FILE", "Indirect.swift"),
            ("MIXED_CASE", "LowerMe.Swift"),
        ]),
        no_env,
    )
    .unwrap()
    .unwrap();
    for dropped in [
        "/P/One.swift",
        "/P/Two.swift",
        "/P/Indirect.swift",
        "/P/Fallback.swift",
        "/P/lowerme.swift",
    ] {
        assert!(
            !nested.keeps(Path::new(dropped)),
            "expected drop: {dropped}"
        );
    }
    assert!(nested.keeps(Path::new("/P/Keep.swift")));
}

#[test]
fn cycles_and_excessive_nesting_fail_closed() {
    let no_env = |_: &str| false;

    // Self-referential cycle must fail closed (never silently expand to empty).
    let cycle_err = SourceFileFilter::from_settings_with_env(
        &s(&[
            ("EXCLUDED_SOURCE_FILE_NAMES", "$(LOOP_A)"),
            ("LOOP_A", "$(LOOP_B)"),
            ("LOOP_B", "$(LOOP_A)"),
        ]),
        no_env,
    )
    .unwrap_err();
    assert_eq!(cycle_err, "$(LOOP_A)");

    // Nesting deeper than MAX_LIST_EXPAND_DEPTH must fail closed.
    let mut deep = BTreeMap::new();
    deep.insert(
        "EXCLUDED_SOURCE_FILE_NAMES".to_string(),
        "$(V0)".to_string(),
    );
    for idx in 0..=MAX_LIST_EXPAND_DEPTH {
        deep.insert(format!("V{idx}"), format!("$(V{})", idx + 1));
    }
    deep.insert(
        format!("V{}", MAX_LIST_EXPAND_DEPTH + 1),
        "Leaf.swift".to_string(),
    );
    assert!(SourceFileFilter::from_settings_with_env(&deep, no_env).is_err());
}

#[test]
fn unsupported_modifiers_malformed_xcode_builtins_defaults_env_and_raw_conditional_fail_closed() {
    let no_env = |_: &str| false;

    // Modifier on unset var, unknown modifier on defined var, malformed/unbalanced syntax,
    // empty ref, nested unresolved ref, and Xcode built-ins (including WITH `:default=...`)
    // all fail closed.
    for bad in [
        "$(UNSET_VAR:lower)",
        "$(UNSET_VAR:bogusmod)",
        "$(DEFINED_VAR:bogusmod)",
        "$(UNBALANCED",
        "prefix_${UNBALANCED",
        "$()",
        "${}",
        "$($(OUTER_UNSET))",
        "$(arch)/ArchOnly.swift",
        "$(CURRENT_ARCH)/ArchOnly.swift",
        "$(BUILT_PRODUCTS_DIR)/Gen.swift",
        "$(SRCROOT)/MissingSrcroot.swift",
        "$(CONFIGURATION)/MissingCfg.swift",
        "$(SWIFT_PLATFORM_TARGET_PREFIX).swift",
        "$(SWIFT_PLATFORM_TARGET_PREFIX:default=fallback.swift)",
        "$(BUILT_PRODUCTS_DIR:default=/tmp)/Gen.swift",
        "$(UNLOCALIZED_RESOURCES_FOLDER_PATH)/Asset.dat",
        "$(CLANG_UNKNOWN_FUTURE_FLAG).c",
    ] {
        let err = SourceFileFilter::from_settings_with_env(
            &s(&[
                ("EXCLUDED_SOURCE_FILE_NAMES", bad),
                ("DEFINED_VAR", "Hello.swift"),
            ]),
            no_env,
        )
        .expect_err(&format!("expected fail-closed for {bad}"));
        assert_eq!(err, bad, "error should preserve offending token for {bad}");
    }

    // Same fail-closed discipline applies to INCLUDED_SOURCE_FILE_NAMES even when EXCLUDED is unset.
    assert!(SourceFileFilter::from_settings_with_env(
        &s(&[("INCLUDED_SOURCE_FILE_NAMES", "$(UNSET_VAR:lower)")]),
        no_env,
    )
    .is_err());
    assert!(SourceFileFilter::from_settings_with_env(
        &s(&[(
            "INCLUDED_SOURCE_FILE_NAMES",
            "$(SWIFT_PLATFORM_TARGET_PREFIX).swift"
        )]),
        no_env,
    )
    .is_err());

    // When SRCROOT / CONFIGURATION ARE defined in settings, they resolve cleanly.
    let resolved_builtin = SourceFileFilter::from_settings_with_env(
        &s(&[
            (
                "EXCLUDED_SOURCE_FILE_NAMES",
                "$(SRCROOT)/$(CONFIGURATION)/Gen.swift",
            ),
            ("SRCROOT", "/Repo"),
            ("CONFIGURATION", "Debug"),
        ]),
        no_env,
    )
    .unwrap()
    .unwrap();
    assert!(!resolved_builtin.keeps(Path::new("/Repo/Debug/Gen.swift")));
    assert!(resolved_builtin.keeps(Path::new("/Repo/Release/Gen.swift")));

    // An unset build setting that IS present in the process environment fails closed BOTH
    // plainly AND when wrapped in `:default=...` (cannot bypass ambient env detection).
    for pat in [
        "$(MAYBE_INPUT_VIDEO_PATH)",
        "$(MAYBE_INPUT_VIDEO_PATH:default=Fallback.swift)",
        "prefix_$(MAYBE_INPUT_VIDEO_PATH:default=Fallback)_suffix.swift",
    ] {
        let env_err = SourceFileFilter::from_settings_with_env(
            &s(&[("EXCLUDED_SOURCE_FILE_NAMES", pat)]),
            |k| k == "MAYBE_INPUT_VIDEO_PATH",
        )
        .unwrap_err();
        assert_eq!(env_err, pat);
    }

    // Strict no-env mode (`--untrusted-pr`) fails closed on any unset macro without probing
    // host env, while still allowing fully resolved settings.
    assert_eq!(
        SourceFileFilter::from_settings_strict_no_env(&s(&[(
            "EXCLUDED_SOURCE_FILE_NAMES",
            "$(MAYBE_INPUT_VIDEO_PATH)",
        )]))
        .unwrap_err(),
        "$(MAYBE_INPUT_VIDEO_PATH)"
    );
    assert!(SourceFileFilter::from_settings_strict_no_env(&s(&[
        ("EXCLUDED_SOURCE_FILE_NAMES", "$(SRCROOT)/Drop.swift"),
        ("SRCROOT", "/Repo"),
    ]))
    .unwrap()
    .is_some());

    // Unevaluated conditional keys passed raw into `settings` fail closed.
    let cond_err = SourceFileFilter::from_settings_with_env(
        &s(&[(
            "EXCLUDED_SOURCE_FILE_NAMES[sdk=iphonesimulator*]",
            "SimOnly.swift",
        )]),
        no_env,
    )
    .unwrap_err();
    assert_eq!(cond_err, "EXCLUDED_SOURCE_FILE_NAMES[sdk=iphonesimulator*]");
}

#[test]
fn evaluated_conditional_sdk_and_arch_settings_work_with_unset_macros() {
    use crate::xcconfig::{SettingsStack, XcconfigContext};
    use xcloom_core::config::ApplePlatform;

    let mut stack = SettingsStack::new();
    stack.push_settings_map(&s(&[
        (
            "EXCLUDED_SOURCE_FILE_NAMES[arch=*]",
            "SignalTests/Assets/input_video.mp4",
        ),
        (
            "EXCLUDED_SOURCE_FILE_NAMES[sdk=iphonesimulator*]",
            "$(inherited) $(MAYBE_INPUT_VIDEO_PATH) SimOnly.swift",
        ),
        (
            "INCLUDED_SOURCE_FILE_NAMES[arch=*]",
            "$(MAYBE_INPUT_VIDEO_PATH)",
        ),
    ]));

    let sim_vals = stack
        .evaluate(&XcconfigContext::for_platform(
            ApplePlatform::IosSimulator,
            "Debug",
            None,
        ))
        .values;
    let sim_filter = SourceFileFilter::from_settings_with_env(&sim_vals, |_| false)
        .unwrap()
        .unwrap();
    assert!(!sim_filter.keeps(Path::new("/Repo/SignalTests/Assets/input_video.mp4")));
    assert!(!sim_filter.keeps(Path::new("/Repo/SimOnly.swift")));
    assert!(sim_filter.keeps(Path::new("/Repo/Real.swift")));

    let ios_vals = stack
        .evaluate(&XcconfigContext::for_platform(
            ApplePlatform::Ios,
            "Debug",
            None,
        ))
        .values;
    let ios_filter = SourceFileFilter::from_settings_with_env(&ios_vals, |_| false)
        .unwrap()
        .unwrap();
    assert!(!ios_filter.keeps(Path::new("/Repo/SignalTests/Assets/input_video.mp4")));
    assert!(ios_filter.keeps(Path::new("/Repo/SimOnly.swift")));
}

#[test]
fn settings_stack_evaluate_preserves_undef_defaults_and_indirect_wrappers_for_fail_closed() {
    use crate::xcconfig::{SettingsStack, XcconfigContext};
    use xcloom_core::config::ApplePlatform;

    let ctx = XcconfigContext::for_platform(ApplePlatform::MacOs, "Debug", None);

    // d1: Xcode built-in with `:default=` survives `SettingsStack::evaluate` and fails closed.
    let mut s1 = SettingsStack::new();
    s1.push_settings_map(&s(&[
        ("EXCLUDED_SOURCE_FILE_NAMES", "x_*.swift"),
        (
            "INCLUDED_SOURCE_FILE_NAMES",
            "x_$(SWIFT_PLATFORM_TARGET_PREFIX:default=ios).swift",
        ),
    ]));
    let vals1 = s1.evaluate(&ctx).values;
    assert!(
        vals1["INCLUDED_SOURCE_FILE_NAMES"].contains("SWIFT_PLATFORM_TARGET_PREFIX"),
        "evaluate must preserve undefined built-in :default=, got {:?}",
        vals1["INCLUDED_SOURCE_FILE_NAMES"]
    );
    assert!(
        SourceFileFilter::from_settings_pure(&vals1).is_err(),
        "built-in with :default= must fail closed even in pure planning"
    );
    assert!(
        SourceFileFilter::from_settings_with_env(&vals1, |_| false).is_err(),
        "built-in with :default= must fail closed"
    );

    // d2: Custom unset var with `:default=` survives `SettingsStack::evaluate`:
    // fails closed when set in ambient env or untrusted mode, resolves default when unset.
    let mut s2 = SettingsStack::new();
    s2.push_settings_map(&s(&[
        ("EXCLUDED_SOURCE_FILE_NAMES", "x_*.swift"),
        (
            "INCLUDED_SOURCE_FILE_NAMES",
            "x_$(REVIEW_ENV_PROBE_R2:default=ios).swift",
        ),
    ]));
    let vals2 = s2.evaluate(&ctx).values;
    assert!(
        SourceFileFilter::from_settings_with_env(&vals2, |k| k == "REVIEW_ENV_PROBE_R2").is_err(),
        "env-defined custom var with :default= must fail closed after SettingsStack::evaluate"
    );
    assert!(
        SourceFileFilter::from_settings_strict_no_env(&vals2).is_err(),
        "untrusted strict mode must fail closed on :default= over undefined var without probing env"
    );
    let f2 = SourceFileFilter::from_settings_with_env(&vals2, |_| false)
        .expect("unset custom var with :default= must resolve cleanly when env is unset")
        .unwrap();
    assert!(f2.keeps(Path::new("/Repo/x_ios.swift")));
    assert!(!f2.keeps(Path::new("/Repo/x_macos.swift")));

    // Indirect inline wrapper (`A_WRAPPER` evaluated alphabetically before `EXCLUDED_*`):
    // fails closed BOTH through `SettingsStack::evaluate` AND direct `from_settings` map!
    let mut s3 = SettingsStack::new();
    s3.push_settings_map(&s(&[
        ("A_WRAPPER", "$(CURRENT_ARCH:default=arm64)"),
        ("EXCLUDED_SOURCE_FILE_NAMES", "prefix_$(A_WRAPPER).swift"),
    ]));
    let vals3 = s3.evaluate(&ctx).values;
    assert!(
        SourceFileFilter::from_settings_with_env(&vals3, |_| false).is_err(),
        "indirect wrapper :default= over Xcode built-in must fail closed after evaluate: {:?}",
        vals3["EXCLUDED_SOURCE_FILE_NAMES"]
    );
    let direct_wrap = s(&[
        ("A_WRAPPER", "$(CURRENT_ARCH:default=arm64)"),
        ("EXCLUDED_SOURCE_FILE_NAMES", "prefix_$(A_WRAPPER).swift"),
    ]);
    assert!(
        SourceFileFilter::from_settings_with_env(&direct_wrap, |_| false).is_err(),
        "indirect wrapper :default= over Xcode built-in must also fail closed on direct map"
    );

    // Indirect wrapper + modifier (`:lower`) must NOT mangle reserved var casing.
    let mut s4 = SettingsStack::new();
    s4.push_settings_map(&s(&[
        ("A_WRAPPER", "$(CURRENT_ARCH:default=arm64)"),
        ("EXCLUDED_SOURCE_FILE_NAMES", "$(A_WRAPPER:lower).swift"),
    ]));
    let vals4 = s4.evaluate(&ctx).values;
    assert!(
        SourceFileFilter::from_settings_with_env(&vals4, |_| false).is_err(),
        "modified wrapper over Xcode built-in must fail closed: {:?}",
        vals4["EXCLUDED_SOURCE_FILE_NAMES"]
    );

    // Reference cycle through `SettingsStack::evaluate` must fail closed (not collapse to "").
    let mut s5 = SettingsStack::new();
    s5.push_settings_map(&s(&[
        ("CYCLE_A", "$(CYCLE_B)"),
        ("CYCLE_B", "$(CYCLE_A)"),
        ("EXCLUDED_SOURCE_FILE_NAMES", "$(CYCLE_A)"),
    ]));
    let vals5 = s5.evaluate(&ctx).values;
    assert!(
        SourceFileFilter::from_settings_with_env(&vals5, |_| false).is_err(),
        "evaluated cycle must fail closed instead of collapsing to empty: {:?}",
        vals5["EXCLUDED_SOURCE_FILE_NAMES"]
    );
}
