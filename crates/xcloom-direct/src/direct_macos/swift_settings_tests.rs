use super::*;

#[test]
fn swift_codegen_settings_follow_swift_xcspec() {
    let m = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    };
    // Testability: SWIFT_ENABLE_TESTABILITY wins over ENABLE_TESTABILITY, then the default.
    assert!(swift_enable_testability(
        &m(&[
            ("SWIFT_ENABLE_TESTABILITY", "YES"),
            ("ENABLE_TESTABILITY", "NO")
        ]),
        false
    ));
    assert!(!swift_enable_testability(
        &m(&[
            ("SWIFT_ENABLE_TESTABILITY", "NO"),
            ("ENABLE_TESTABILITY", "YES")
        ]),
        true
    ));
    assert!(swift_enable_testability(
        &m(&[("ENABLE_TESTABILITY", "YES")]),
        false
    ));
    assert!(swift_enable_testability(&m(&[]), true));

    // Whole-module: SWIFT_WHOLE_MODULE_OPTIMIZATION overrides SWIFT_COMPILATION_MODE.
    let wmo = |p: &[(&str, &str)]| swift_wholemodule_setting(&m(p));
    assert_eq!(
        wmo(&[
            ("SWIFT_WHOLE_MODULE_OPTIMIZATION", "YES"),
            ("SWIFT_COMPILATION_MODE", "singlefile")
        ]),
        Some(true)
    );
    assert_eq!(
        wmo(&[("SWIFT_COMPILATION_MODE", "wholemodule")]),
        Some(true)
    );
    assert_eq!(
        wmo(&[("SWIFT_COMPILATION_MODE", "incremental")]),
        Some(false)
    );
    assert_eq!(wmo(&[("SWIFT_WHOLE_MODULE_OPTIMIZATION", "NO")]), None);

    // Exclusivity, including the -Onone split of `full` / `debug-only`.
    let excl =
        |v: &str, o: &str| swift_exclusivity_flag(&m(&[("SWIFT_ENFORCE_EXCLUSIVE_ACCESS", v)]), o);
    assert_eq!(excl("default", "-Onone"), None);
    assert_eq!(
        excl("on", "-O").as_deref(),
        Some("-enforce-exclusivity=checked")
    );
    assert_eq!(
        excl("off", "-Onone").as_deref(),
        Some("-enforce-exclusivity=unchecked")
    );
    assert_eq!(
        excl("compile-time", "-O").as_deref(),
        Some("-enforce-exclusivity=unchecked")
    );
    assert_eq!(
        excl("debug-only", "-Onone").as_deref(),
        Some("-enforce-exclusivity=checked")
    );
    assert_eq!(
        excl("full", "-O").as_deref(),
        Some("-enforce-exclusivity=unchecked")
    );
    assert_eq!(
        excl("none", "-O").as_deref(),
        Some("-enforce-exclusivity=none")
    );
    assert_eq!(swift_exclusivity_flag(&m(&[]), "-O"), None);

    // Library evolution defaults to BUILD_LIBRARY_FOR_DISTRIBUTION.
    assert!(swift_library_evolution(&m(&[(
        "BUILD_LIBRARY_FOR_DISTRIBUTION",
        "YES"
    )])));
    assert!(!swift_library_evolution(&m(&[
        ("BUILD_LIBRARY_FOR_DISTRIBUTION", "YES"),
        ("SWIFT_ENABLE_LIBRARY_EVOLUTION", "NO")
    ])));
    assert!(!swift_library_evolution(&m(&[])));

    // Swift C++ standard library hardening follows Swift.xcspec Layer A rules.
    assert_eq!(LAYER_A_SETTINGS, rule_eval::SWIFT_LAYER_A_CANONICAL_ORDER);
    assert!(swift_cxx_library_hardening_args(&m(&[])).is_empty());
    assert_eq!(
        swift_cxx_library_hardening_args(&m(&[("GCC_OPTIMIZATION_LEVEL", "0")])),
        [
            "-Xcc",
            "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG"
        ]
    );
    assert_eq!(
        swift_cxx_library_hardening_args(&m(&[("ENABLE_ENHANCED_SECURITY", "YES")])),
        [
            "-Xcc",
            "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST"
        ]
    );
    assert_eq!(
        swift_cxx_library_hardening_args(&m(&[
            ("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "fast"),
            ("SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING", "none"),
        ])),
        [
            "-Xcc",
            "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE"
        ]
    );
    assert!(issues(&m(&[
        ("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "fast"),
        ("SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING", ""),
    ]))
    .iter()
    .any(|(k, _)| k == "SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING"));

    // SWIFT_PACKAGE_NAME follows Swift.xcspec (`!= ""` -> `-package-name <value>`).
    assert_eq!(swift_package_name(&m(&[])), None);
    assert_eq!(swift_package_name(&m(&[("SWIFT_PACKAGE_NAME", "")])), None);
    assert_eq!(
        swift_package_name(&m(&[("SWIFT_PACKAGE_NAME", "$(inherited)")])),
        None
    );
    assert_eq!(
        swift_package_name(&m(&[("SWIFT_PACKAGE_NAME", "pulse")])).as_deref(),
        Some("pulse")
    );
    assert_eq!(
        swift_package_name(&m(&[("SWIFT_PACKAGE_NAME", "$(inherited) my-pkg")])).as_deref(),
        Some("my-pkg")
    );
    assert_eq!(
        swift_package_name(&m(&[("SWIFT_PACKAGE_NAME", "my.pkg_2")])).as_deref(),
        Some("my.pkg_2")
    );
    for bad in [
        "$(PKG)",
        "-bad",
        "@evil.rsp",
        "foo@bar",
        ".hidden",
        "a..b",
        "a/b",
        r"a\b",
        "has space",
    ] {
        assert_eq!(
            swift_package_name(&m(&[("SWIFT_PACKAGE_NAME", bad)])),
            None,
            "invalid SWIFT_PACKAGE_NAME={bad:?} must not emit -package-name"
        );
        assert!(
            issues(&m(&[("SWIFT_PACKAGE_NAME", bad)]))
                .iter()
                .any(|(k, v)| k == "SWIFT_PACKAGE_NAME" && v == bad),
            "invalid SWIFT_PACKAGE_NAME={bad:?} must fail closed"
        );
    }

    // Combining non-empty SWIFT_PACKAGE_NAME with BUILD_LIBRARY_FOR_DISTRIBUTION=YES or
    // SWIFT_EMIT_MODULE_INTERFACE=YES emits `<arch>.package.swiftinterface` in Xcode 27.2,
    // so Direct must fail closed until `.package.swiftinterface` emission is modeled.
    assert!(
        issues(&m(&[
            ("SWIFT_PACKAGE_NAME", "pulse"),
            ("BUILD_LIBRARY_FOR_DISTRIBUTION", "YES"),
        ]))
        .iter()
        .any(|(k, v)| k == "SWIFT_PACKAGE_NAME" && v.contains("BUILD_LIBRARY_FOR_DISTRIBUTION")),
        "SWIFT_PACKAGE_NAME + BUILD_LIBRARY_FOR_DISTRIBUTION=YES must fail closed"
    );
    assert!(
        issues(&m(&[
            ("SWIFT_PACKAGE_NAME", "pulse"),
            ("SWIFT_EMIT_MODULE_INTERFACE", "YES"),
        ]))
        .iter()
        .any(|(k, v)| k == "SWIFT_PACKAGE_NAME" && v.contains("SWIFT_EMIT_MODULE_INTERFACE")),
        "SWIFT_PACKAGE_NAME + SWIFT_EMIT_MODULE_INTERFACE=YES must fail closed"
    );
    assert!(
        issues(&m(&[
            ("SWIFT_PACKAGE_NAME", "pulse"),
            ("BUILD_LIBRARY_FOR_DISTRIBUTION", "NO"),
        ]))
        .is_empty(),
        "SWIFT_PACKAGE_NAME + BUILD_LIBRARY_FOR_DISTRIBUTION=NO must remain modeled cleanly"
    );
}

#[test]
fn inherited_and_invalid_values() {
    let m = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    };
    assert_eq!(
        swift_exclusivity_flag(
            &m(&[("SWIFT_ENFORCE_EXCLUSIVE_ACCESS", "$(inherited) on")]),
            "-O"
        )
        .as_deref(),
        Some("-enforce-exclusivity=checked")
    );
    assert!(swift_library_evolution(&m(&[(
        "BUILD_LIBRARY_FOR_DISTRIBUTION",
        "${inherited} YES"
    )])));
    assert_eq!(
        issues(&m(&[
            ("SWIFT_WHOLE_MODULE_OPTIMIZATION", "$(WMO)"),
            ("SWIFT_UPCOMING_FEATURE_EXISTENTIAL_ANY", "MIGRATE"),
            ("SWIFT_ENFORCE_EXCLUSIVE_ACCESS", "$(EXCL)"),
        ])),
        [
            (
                "SWIFT_WHOLE_MODULE_OPTIMIZATION".to_string(),
                "$(WMO)".to_string()
            ),
            (
                "SWIFT_ENFORCE_EXCLUSIVE_ACCESS".to_string(),
                "$(EXCL)".to_string()
            ),
            (
                "SWIFT_UPCOMING_FEATURE_EXISTENTIAL_ANY".to_string(),
                "MIGRATE".to_string()
            ),
        ]
    );
}
