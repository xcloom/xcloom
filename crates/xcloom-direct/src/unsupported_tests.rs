use super::*;

#[test]
fn categorises_macos_only_inputs_and_lists_all_at_once() {
    assert_eq!(
        unsupported_input_category(Path::new("Base.lproj/Main.storyboard")),
        Some("interface-builder")
    );
    assert_eq!(
        unsupported_input_category(Path::new("V.xib")),
        Some("interface-builder")
    );
    assert_eq!(
        unsupported_input_category(Path::new("M.xcdatamodeld")),
        Some("core-data-model")
    );
    assert_eq!(
        unsupported_input_category(Path::new("S.METAL")),
        Some("metal")
    );
    assert_eq!(unsupported_input_category(Path::new("a.png")), None);
    let inputs = vec![
        UnsupportedInput::new("run-script", Some("App"), "PBXShellScriptBuildPhase 'Lint'"),
        UnsupportedInput::new(
            "interface-builder",
            Some("App"),
            "Base.lproj/Main.storyboard",
        ),
    ];
    let err = enforce_supported_inputs(&inputs, &BTreeSet::new())
        .unwrap_err()
        .to_string();
    assert!(err.contains(UNSUPPORTED_INPUT_CODE));
    assert!(
        err.contains("Lint") && err.contains("Main.storyboard"),
        "{err}"
    );
    assert!(
        err.contains("--allow-unsupported interface-builder,run-script"),
        "{err}"
    );

    let allowed = parse_allow_unsupported(&["run-script,interface-builder".into()]).unwrap();
    let warns = enforce_supported_inputs(&inputs, &allowed).unwrap();
    assert_eq!(warns.len(), 2);
    assert!(parse_allow_unsupported(&["remote-swift-package".into()]).is_err());
    assert!(parse_allow_unsupported(&["bogus".into()]).is_err());

    let entitlement = UnsupportedInput::new(
        "simulator-signature-entitlement",
        Some("Widget"),
        "com.apple.security.hardened-process",
    );
    let simulator = enforce_supported_inputs(std::slice::from_ref(&entitlement), &BTreeSet::new())
        .unwrap_err()
        .to_string();
    assert!(!simulator.contains("Linux builder"), "{simulator}");
    let mut mixed = inputs;
    mixed.push(entitlement);
    let err = enforce_supported_inputs(&mixed, &BTreeSet::new())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Widget") && err.contains("--engine xcodebuild"),
        "{err}"
    );
    assert!(
        err.starts_with(&format!(
            "{UNSUPPORTED_INPUT_CODE}: the selected build engine"
        )) && !err.contains("To build anyway"),
        "{err}"
    );
}

#[test]
fn supports_messages_sticker_pack_product_type() {
    assert!(is_supported_product_type(
        "com.apple.product-type.app-extension.messages-sticker-pack"
    ));
    assert!(is_supported_product_type(
        "com.apple.product-type.app-extension"
    ));
    assert!(!is_supported_product_type(
        "com.apple.product-type.bundle.unit-test"
    ));
}

#[test]
fn fallback_attribution_table_is_complete_unique_and_fails_closed_on_unknown_codes() {
    let rules = all_fallback_rules();
    assert_eq!(
        rules.len(),
        UNSUPPORTED_CATEGORIES.len() + EXTRA_FALLBACK_RULES.len(),
        "all_fallback_rules must include every UNSUPPORTED_CATEGORIES + EXTRA_FALLBACK_RULES entry"
    );
    let mut seen = BTreeSet::new();
    for r in &rules {
        assert!(
            seen.insert(r.code),
            "duplicate fallback attribution code '{}'",
            r.code
        );
        assert!(
            !r.category.is_empty() && !r.owner_action.is_empty(),
            "fallback rule '{}' must have non-empty category and owner_action",
            r.code
        );
        assert_eq!(lookup_fallback_rule(r.code).unwrap(), *r);
    }
    // All 3 PR attribution buckets must be represented in the canonical table.
    for attr in FallbackAttribution::ALL {
        assert!(
            rules.iter().any(|r| r.attribution == attr),
            "attribution {:?} has no entries in canonical table",
            attr
        );
    }

    // Negative fixture: unknown or unmapped codes MUST fail closed.
    for bogus in ["", "unknown-future-rule", "xcloom_gap", "unmodeled_setting"] {
        let err = lookup_fallback_rule(bogus).unwrap_err().to_string();
        assert!(
            err.contains("unknown or unmapped fallback attribution code"),
            "expected fail-closed error for '{bogus}', got: {err}"
        );
    }
    let bogus_input = UnsupportedInput {
        category: "nonexistent-category".to_string(),
        target: Some("App".to_string()),
        item: "FOO = BAR".to_string(),
        path: None,
    };
    assert!(structured_fallback_from_unsupported(&bogus_input, false).is_err());

    // Structured parsing from multi-entry preflight reason preserves targets & 3-category attribution.
    let reason = "unsupported direct-engine build rule [unmodeled-setting]: GCC_STRICT_ALIASING = NO (Signal); [run-script]: Lint (App) (disallowed under --untrusted-pr)";
    let parsed = structured_fallbacks_from_reason(reason);
    assert_eq!(parsed.len(), 2, "{parsed:?}");
    assert_eq!(parsed[0].code, "unmodeled-setting");
    assert_eq!(parsed[0].target.as_deref(), Some("Signal"));
    assert_eq!(parsed[0].attribution, FallbackAttribution::XcloomPr);
    assert_eq!(parsed[1].code, "untrusted-pr-script");
    assert_eq!(parsed[1].target.as_deref(), Some("App"));
    assert_eq!(parsed[1].attribution, FallbackAttribution::AppRepoDocs);

    // App .xcloom.json onboarding reasons map cleanly to `app_xcloom_json_pr`.
    let signing_fbs = structured_fallbacks_from_reason(
        "iphoneos device build has no signing certificate and profile in the XCLoom cache",
    );
    assert_eq!(signing_fbs.len(), 1);
    assert_eq!(signing_fbs[0].code, "device-signing-required");
    assert_eq!(
        signing_fbs[0].attribution,
        FallbackAttribution::AppXcloomJsonPr
    );

    // Runtime DirectFallback delegation inherits the underlying bracketed rule attribution.
    let dfb = crate::perf_audit::DirectFallback {
        target: "LegacyKit".to_string(),
        category: crate::perf_audit::DirectFallbackCategory::DelegatedTarget,
        reason: "built with xcodebuild: [unmodeled-setting] FOO = BAR".to_string(),
    };
    let sfb = structured_fallback_from_direct(&dfb);
    assert_eq!(sfb.code, "unmodeled-setting");
    assert_eq!(sfb.category, "delegated_target");
    assert_eq!(sfb.attribution, FallbackAttribution::XcloomPr);

    // Unknown `[code]` and unrecognized phrases NEVER silently drop or blame `delegated_target`.
    let unknown_bracket = structured_fallbacks_from_reason(
        "unsupported direct-engine build rule [future-unknown-cat]: SomeRule (App)",
    );
    assert_eq!(unknown_bracket.len(), 1);
    assert_eq!(unknown_bracket[0].code, "unclassified-fallback");
    assert!(unknown_bracket[0].reason.contains("[future-unknown-cat]"));
    assert_eq!(unknown_bracket[0].target.as_deref(), Some("App"));

    let unknown_plain = structured_fallbacks_from_reason("unexpected future preflight notice");
    assert_eq!(unknown_plain.len(), 1);
    assert_eq!(unknown_plain[0].code, "unclassified-fallback");
    assert_ne!(unknown_plain[0].code, "delegated_target");

    // Explicit mappings for main-target, prebuilt-ipa, archive, and parenthetical value safety.
    assert_eq!(
        structured_fallbacks_from_reason(
            "unable to resolve application target for direct preflight (no app target)"
        )[0]
        .code,
        "main-target"
    );
    assert_eq!(
        structured_fallbacks_from_reason("--prebuilt-ipa uses an existing .ipa")[0].code,
        "xcodebuild-only-switch"
    );
    assert_eq!(
        structured_fallbacks_from_reason("--archive uses an existing .xcarchive")[0].code,
        "xcodebuild-only-switch"
    );
    let paren_val = structured_fallbacks_from_reason(
        "unsupported direct-engine build rule [unmodeled-setting]: OTHER_CFLAGS = -DFOO=(bar=1)",
    );
    assert_eq!(paren_val.len(), 1);
    assert_eq!(paren_val[0].target, None);
    assert_eq!(paren_val[0].reason, "OTHER_CFLAGS = -DFOO=(bar=1)");

    // Both target-level `[missing-xcconfig]` and project-level wrapped parse failures map to
    // `missing-xcconfig` (`app_repo_docs`), never `project-parse-error` (`xcloom_pr`).
    let target_missing_xc = structured_fallbacks_from_reason(
        "unsupported direct-engine build rule [missing-xcconfig]: Unable to open baseConfigurationReference .xcconfig 'Configs/Secrets.xcconfig' for configuration 'Debug' (ToolB)",
    );
    assert_eq!(target_missing_xc.len(), 1);
    assert_eq!(target_missing_xc[0].code, "missing-xcconfig");
    assert_eq!(target_missing_xc[0].target.as_deref(), Some("ToolB"));
    assert_eq!(
        target_missing_xc[0].attribution,
        FallbackAttribution::AppRepoDocs
    );

    let proj_missing_xc = structured_fallbacks_from_reason(
        "failed to parse .xcodeproj for direct preflight (Unable to open baseConfigurationReference .xcconfig '/repo/Debug.xcconfig' for configuration 'Debug')",
    );
    assert_eq!(proj_missing_xc.len(), 1);
    assert_eq!(proj_missing_xc[0].code, "missing-xcconfig");
    assert_eq!(
        proj_missing_xc[0].attribution,
        FallbackAttribution::AppRepoDocs
    );

    // `missing-xcconfig` is non-allowable (`--allow-unsupported missing-xcconfig` rejected).
    assert!(parse_allow_unsupported(&["missing-xcconfig".to_string()]).is_err());
    let err_msg = enforce_supported_inputs(
        &[UnsupportedInput::new(
            "missing-xcconfig",
            Some("ToolB"),
            "Unable to open baseConfigurationReference .xcconfig 'Missing.xcconfig'",
        )],
        &BTreeSet::new(),
    )
    .unwrap_err()
    .to_string();
    assert!(!err_msg.contains("--allow-unsupported missing-xcconfig"));
}
