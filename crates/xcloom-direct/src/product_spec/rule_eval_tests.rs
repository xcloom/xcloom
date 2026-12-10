use super::*;
use crate::product_spec::live::{
    certified_rules_for_developer_dir, check_xcode_at_with_rules, test_specs, ActiveXcodeSpecs,
};
use crate::product_spec::xcspec::{parse_tool_specs, TOOL_SPEC_FILES};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

fn recorded_certified_rules() -> Arc<CertifiedRuleSet> {
    test_specs::recorded_layer_a_rules()
}

fn installed_certified_rules() -> Option<&'static CertifiedRuleSet> {
    static RULES: OnceLock<Option<CertifiedRuleSet>> = OnceLock::new();
    RULES
        .get_or_init(|| {
            let dd = std::env::var("DEVELOPER_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("/Applications/Xcode.app/Contents/Developer"));
            if !crate::product_spec::xcspec::spec_root(&dd).is_dir() {
                return None;
            }
            let (comp, stores) = check_xcode_at_with_rules(&dd);
            let crate::product_spec::live::ActiveXcodeSpecs::Compared { xcode_build, .. } = comp
            else {
                return None;
            };
            let store = stores.first()?;
            let rules = CertifiedRuleSet::from_verified(xcode_build, store);
            if rules.options.is_empty() {
                // Different Xcode build than the checked-in snapshot: verify against its own live
                // table rows instead.
                let live_opts = store.recompute_and_verify_options()?;
                let rows: Vec<(&str, &str, &str, &str, &[&str])> = live_opts
                    .iter()
                    .map(|o| {
                        (
                            o.name.as_str(),
                            o.default.as_str(),
                            o.tool.as_str(),
                            o.rule_hash.as_str(),
                            &[][..],
                        )
                    })
                    .collect();
                return Some(CertifiedRuleSet::from_verified_against(
                    rules.xcode_build,
                    store,
                    &rows,
                ));
            }
            Some(rules)
        })
        .as_ref()
}

fn settings(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn synthetic_clang_rules(clang_xcspec: &str) -> CertifiedRuleSet {
    let p = Path::new("test.xcspec");
    let mut inputs: Vec<(&Path, &str)> = vec![(p, "()"); TOOL_SPEC_FILES.len()];
    inputs[1] = (p, clang_xcspec);
    let parsed = parse_tool_specs(inputs).unwrap();
    let rows: Vec<(&str, &str, &str, &str, &[&str])> = parsed
        .options
        .iter()
        .map(|o| {
            (
                o.name.as_str(),
                o.default.as_str(),
                o.tool.as_str(),
                o.rule_hash.as_str(),
                &[][..],
            )
        })
        .collect();
    CertifiedRuleSet::from_verified_against("99A1".into(), &parsed.rule_store, &rows)
}

#[test]
fn certified_clang_rules_evaluate_from_recorded_snapshot_and_match_live_xcode() {
    let recorded = recorded_certified_rules();
    let rules: &CertifiedRuleSet = recorded.as_ref();
    let live_rules = installed_certified_rules();
    const CLANG_OPTS: &[&str] = &[
        "CLANG_MODULES_AUTOLINK",
        "GCC_CHAR_IS_UNSIGNED_CHAR",
        "GCC_ENABLE_ASM_KEYWORD",
        "GCC_ENABLE_BUILTIN_FUNCTIONS",
        "CLANG_CXX_STANDARD_LIBRARY_HARDENING",
        "GCC_SHORT_ENUMS",
        "CLANG_ENABLE_CPP_STATIC_DESTRUCTORS",
        "GCC_REUSE_STRINGS",
        "CLANG_TRIVIAL_AUTO_VAR_INIT",
        "GCC_ENABLE_EXCEPTIONS",
        "GCC_ENABLE_OBJC_EXCEPTIONS",
        "CLANG_ENABLE_OBJC_ARC_EXCEPTIONS",
        "GCC_UNROLL_LOOPS",
        "GCC_FAST_MATH",
        "GCC_STRICT_ALIASING",
        "GCC_SYMBOLS_PRIVATE_EXTERN",
        "GCC_INLINES_ARE_PRIVATE_EXTERN",
        "GCC_THREADSAFE_STATICS",
        "CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT",
        "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT",
        "CLANG_OMIT_FRAME_POINTERS",
    ];
    assert_eq!(CLANG_OPTS, CLANG_LAYER_A_CANONICAL_ORDER);

    // Every option's `Type` is preserved for Layer A and B-5 `--redact-report`.
    assert_eq!(rules.option_type("GCC_STRICT_ALIASING"), Some("Boolean"));
    assert_eq!(
        rules.option_type("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT"),
        Some("Enumeration")
    );
    assert_eq!(
        rules.option_type("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT"),
        Some("Enumeration")
    );
    assert_eq!(
        rules.option_type("ASSETCATALOG_OTHER_FLAGS"),
        Some("StringList")
    );
    // `AppearsAfter` is preserved and certified.
    assert_eq!(
        rules
            .get("GCC_INLINES_ARE_PRIVATE_EXTERN")
            .and_then(|e| e.appears_after()),
        Some("GCC_SYMBOLS_PRIVATE_EXTERN")
    );
    assert_eq!(
        rules
            .get("GCC_THREADSAFE_STATICS")
            .and_then(|e| e.appears_after()),
        Some("GCC_INLINES_ARE_PRIVATE_EXTERN")
    );

    // Core flag expectations directly against the recorded spec-driven evaluator.
    assert_eq!(
        evaluate_clang_layer_a(
            Some(rules),
            CLANG_OPTS,
            &settings(&[]),
            &SourceLanguage::C,
            "-O0",
            true
        ),
        ["-fstrict-aliasing"]
    );
    assert_eq!(
        evaluate_clang_layer_a(
            Some(rules),
            CLANG_OPTS,
            &settings(&[("GCC_OPTIMIZATION_LEVEL", "0")]),
            &SourceLanguage::Cpp,
            "-O0",
            true
        ),
        [
            "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG",
            "-fstrict-aliasing",
        ]
    );
    assert_eq!(
        evaluate_clang_layer_a(
            Some(rules),
            CLANG_OPTS,
            &settings(&[
                ("ENABLE_ENHANCED_SECURITY", "YES"),
                ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
                ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
            ]),
            &SourceLanguage::Cpp,
            "-Os",
            true
        ),
        [
            "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST",
            "-ftrivial-auto-var-init=zero",
            "-fstrict-aliasing",
            "-fno-typed-memory-operations",
            "-fno-typed-cxx-new-delete",
            "-fno-typed-cxx-delete",
        ]
    );

    let configs: Vec<BTreeMap<String, String>> = vec![
        settings(&[]),
        settings(&[("GCC_STRICT_ALIASING", "NO")]),
        settings(&[("GCC_STRICT_ALIASING", "YES")]),
        settings(&[("GCC_FAST_MATH", "")]),
        settings(&[("ENABLE_ENHANCED_SECURITY", "NO")]),
        settings(&[("ENABLE_ENHANCED_SECURITY", "")]),
        settings(&[("ENABLE_ENHANCED_SECURITY", "yes")]),
        settings(&[("ENABLE_ENHANCED_SECURITY", "true")]),
        settings(&[
            ("ENABLE_ENHANCED_SECURITY", "1"),
            ("GCC_OPTIMIZATION_LEVEL", "0"),
        ]),
        settings(&[
            ("ENABLE_ENHANCED_SECURITY", ""),
            ("GCC_OPTIMIZATION_LEVEL", "0"),
        ]),
        settings(&[
            ("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS", ""),
            ("GCC_OPTIMIZATION_LEVEL", "0"),
        ]),
        settings(&[("CLANG_ENABLE_STACK_ZERO_INIT", "yes")]),
        settings(&[("GCC_OPTIMIZATION_LEVEL", "0")]),
        settings(&[("GCC_OPTIMIZATION_LEVEL", "3")]),
        settings(&[("GCC_OPTIMIZATION_LEVEL", "s")]),
        settings(&[("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "none")]),
        settings(&[("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "fast")]),
        settings(&[("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "extensive")]),
        settings(&[("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "debug")]),
        settings(&[("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "")]),
        settings(&[
            ("GCC_OPTIMIZATION_LEVEL", "0"),
            ("CLANG_CXX_STANDARD_LIBRARY_HARDENING", ""),
        ]),
        settings(&[("CLANG_TRIVIAL_AUTO_VAR_INIT", "default")]),
        settings(&[("CLANG_TRIVIAL_AUTO_VAR_INIT", "uninitialized")]),
        settings(&[("CLANG_TRIVIAL_AUTO_VAR_INIT", "zero")]),
        settings(&[("CLANG_TRIVIAL_AUTO_VAR_INIT", "pattern")]),
        settings(&[("CLANG_ENABLE_STACK_ZERO_INIT", "YES")]),
        settings(&[("CLANG_ENABLE_STACK_ZERO_INIT", "NO")]),
        settings(&[("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS", "YES")]),
        settings(&[
            ("ENABLE_ENHANCED_SECURITY", "YES"),
            ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
            ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
        ]),
        settings(&[
            ("ENABLE_ENHANCED_SECURITY", "YES"),
            ("GCC_OPTIMIZATION_LEVEL", "0"),
            ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
            ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
        ]),
        settings(&[
            ("ENABLE_ENHANCED_SECURITY", "YES"),
            ("GCC_OPTIMIZATION_LEVEL", "3"),
            ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
            ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
        ]),
        settings(&[("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO")]),
        settings(&[("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "YES")]),
        settings(&[("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "compiler-default")]),
        settings(&[("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO")]),
        settings(&[(
            "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT",
            "compiler-default",
        )]),
        settings(&[
            ("GCC_STRICT_ALIASING", "NO"),
            ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
            ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
            ("CLANG_OMIT_FRAME_POINTERS", "YES"),
            ("GCC_CHAR_IS_UNSIGNED_CHAR", "YES"),
            ("GCC_ENABLE_ASM_KEYWORD", "NO"),
            ("GCC_ENABLE_BUILTIN_FUNCTIONS", "NO"),
            ("GCC_SHORT_ENUMS", "YES"),
            ("CLANG_ENABLE_CPP_STATIC_DESTRUCTORS", "NO"),
            ("GCC_REUSE_STRINGS", "NO"),
            ("GCC_ENABLE_EXCEPTIONS", "YES"),
            ("GCC_ENABLE_OBJC_EXCEPTIONS", "NO"),
            ("CLANG_ENABLE_OBJC_ARC_EXCEPTIONS", "YES"),
            ("GCC_UNROLL_LOOPS", "YES"),
            ("GCC_FAST_MATH", "YES"),
            ("GCC_SYMBOLS_PRIVATE_EXTERN", "YES"),
            ("GCC_INLINES_ARE_PRIVATE_EXTERN", "YES"),
            ("GCC_THREADSAFE_STATICS", "NO"),
            ("CLANG_MODULES_AUTOLINK", "NO"),
        ]),
    ];

    if let Some(live) = live_rules {
        for cfg in &configs {
            assert_eq!(
                clang_layer_a_issues(Some(rules), CLANG_OPTS, cfg),
                clang_layer_a_issues(Some(live), CLANG_OPTS, cfg),
                "recorded vs live issues mismatch for {cfg:?}"
            );
            for lang in [
                SourceLanguage::C,
                SourceLanguage::Cpp,
                SourceLanguage::ObjC,
                SourceLanguage::ObjCpp,
                SourceLanguage::Assembly,
            ] {
                for opt_flag in ["-O0", "-Os", "-Ofast"] {
                    for mods in [false, true] {
                        let rec_args = evaluate_clang_layer_a(
                            Some(rules),
                            CLANG_OPTS,
                            cfg,
                            &lang,
                            opt_flag,
                            mods,
                        );
                        let live_args = evaluate_clang_layer_a(
                            Some(live),
                            CLANG_OPTS,
                            cfg,
                            &lang,
                            opt_flag,
                            mods,
                        );
                        assert_eq!(
                            rec_args, live_args,
                            "recorded vs live parity mismatch for lang={lang:?} opt={opt_flag} mods={mods} cfg={cfg:?}"
                        );
                    }
                }
            }
        }
    }

    // Explicit empty string `""` on default-`YES` booleans and non-empty-default enums MUST fail
    // closed (Xcode treats explicit `""` as false/empty rather than falling back to `DefaultValue`).
    for key in [
        "GCC_STRICT_ALIASING",
        "GCC_THREADSAFE_STATICS",
        "GCC_ENABLE_BUILTIN_FUNCTIONS",
        "GCC_ENABLE_ASM_KEYWORD",
        "GCC_REUSE_STRINGS",
        "GCC_ENABLE_OBJC_EXCEPTIONS",
        "CLANG_MODULES_AUTOLINK",
        "CLANG_ENABLE_CPP_STATIC_DESTRUCTORS",
        "CLANG_OMIT_FRAME_POINTERS",
        "CLANG_TRIVIAL_AUTO_VAR_INIT",
        "CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT",
        "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT",
    ] {
        let empty_cfg = settings(&[(key, "")]);
        let issues = clang_layer_a_issues(Some(rules), CLANG_OPTS, &empty_cfg);
        assert!(
            issues.iter().any(|(k, _)| k == key),
            "spec-driven evaluator must reject {key}=\"\": {issues:?}"
        );
    }

    // Refined `AdditionalLinkerArgs` rule: YES fails closed, and
    // `ENABLE_ENHANCED_SECURITY = YES` expands the default to YES and fails closed too.
    for fail_cfg in [
        settings(&[("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "YES")]),
        settings(&[("ENABLE_ENHANCED_SECURITY", "YES")]),
    ] {
        let issues = clang_layer_a_issues(Some(rules), CLANG_OPTS, &fail_cfg);
        assert!(
            issues
                .iter()
                .any(|(k, _)| k == "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT"),
            "spec-driven evaluator must reject {fail_cfg:?}: {issues:?}"
        );
    }

    // Macro-name-interpolated booleans (`ENABLE_ENHANCED_SECURITY`, `CLANG_ENABLE_STACK_ZERO_INIT`,
    // `ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS`) MUST NOT coerce lowercase/numeric/empty values into
    // `YES`/`NO`, and Enumeration options with `"YES"`/`"NO"` values do exact case-sensitive lookup.
    for (label, cfg, expected_opt) in [
        (
            "ES=yes",
            settings(&[("ENABLE_ENHANCED_SECURITY", "yes")]),
            "CLANG_CXX_STANDARD_LIBRARY_HARDENING",
        ),
        (
            "ES=true",
            settings(&[("ENABLE_ENHANCED_SECURITY", "true")]),
            "CLANG_TRIVIAL_AUTO_VAR_INIT",
        ),
        (
            "ES=1 at -O0",
            settings(&[
                ("ENABLE_ENHANCED_SECURITY", "1"),
                ("GCC_OPTIMIZATION_LEVEL", "0"),
            ]),
            "CLANG_CXX_STANDARD_LIBRARY_HARDENING",
        ),
        (
            "SZI=yes",
            settings(&[("CLANG_ENABLE_STACK_ZERO_INIT", "yes")]),
            "CLANG_TRIVIAL_AUTO_VAR_INIT",
        ),
        (
            "ES=\"\" at -O0",
            settings(&[
                ("ENABLE_ENHANCED_SECURITY", ""),
                ("GCC_OPTIMIZATION_LEVEL", "0"),
            ]),
            "CLANG_CXX_STANDARD_LIBRARY_HARDENING",
        ),
        (
            "BSB=\"\" at -O0",
            settings(&[
                ("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS", ""),
                ("GCC_OPTIMIZATION_LEVEL", "0"),
            ]),
            "CLANG_CXX_STANDARD_LIBRARY_HARDENING",
        ),
        (
            "C_TYPED_ALLOC=yes",
            settings(&[("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "yes")]),
            "CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT",
        ),
        (
            "C_TYPED_ALLOC=no",
            settings(&[("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "no")]),
            "CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT",
        ),
        (
            "C_TYPED_ALLOC=1",
            settings(&[("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "1")]),
            "CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT",
        ),
        (
            "CXX_TYPED_ALLOC=yes",
            settings(&[("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "yes")]),
            "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT",
        ),
        (
            "OMIT_FP=yes",
            settings(&[("CLANG_OMIT_FRAME_POINTERS", "yes")]),
            "CLANG_OMIT_FRAME_POINTERS",
        ),
        (
            "OMIT_FP=no",
            settings(&[("CLANG_OMIT_FRAME_POINTERS", "no")]),
            "CLANG_OMIT_FRAME_POINTERS",
        ),
    ] {
        let issues = clang_layer_a_issues(Some(rules), CLANG_OPTS, &cfg);
        assert!(
            issues.iter().any(|(k, _)| k == expected_opt),
            "{label}: spec-driven evaluator must fail closed on {expected_opt}, got {issues:?}"
        );
        let args = evaluate_clang_layer_a(
            Some(rules),
            CLANG_OPTS,
            &cfg,
            &SourceLanguage::C,
            "-O0",
            false,
        );
        assert!(
            !args
                .iter()
                .any(|f| f == "-ftyped-memory-operations" || f == "-fomit-frame-pointer"),
            "{label}: non-exact enum token must never emit -ftyped-memory-operations/-fomit-frame-pointer: {args:?}"
        );
    }
}

#[test]
fn certified_swift_hardening_rules_evaluate_from_recorded_snapshot_and_match_live_xcode() {
    let recorded = recorded_certified_rules();
    let rules: &CertifiedRuleSet = recorded.as_ref();
    let live_rules = installed_certified_rules();
    const SWIFT_OPTS: &[&str] = &["SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING"];
    assert_eq!(SWIFT_OPTS, SWIFT_LAYER_A_CANONICAL_ORDER);

    let cases: &[(BTreeMap<String, String>, &[&str], bool)] = &[
        (settings(&[]), &[], false),
        (
            settings(&[("GCC_OPTIMIZATION_LEVEL", "0")]),
            &[
                "-Xcc",
                "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG",
            ],
            false,
        ),
        (
            settings(&[("ENABLE_ENHANCED_SECURITY", "YES")]),
            &[
                "-Xcc",
                "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST",
            ],
            false,
        ),
        (
            settings(&[
                ("ENABLE_ENHANCED_SECURITY", "YES"),
                ("GCC_OPTIMIZATION_LEVEL", "0"),
            ]),
            &[
                "-Xcc",
                "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG",
            ],
            false,
        ),
        (
            settings(&[("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "none")]),
            &[
                "-Xcc",
                "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE",
            ],
            false,
        ),
        (
            settings(&[("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "fast")]),
            &[
                "-Xcc",
                "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST",
            ],
            false,
        ),
        (
            settings(&[("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "extensive")]),
            &[
                "-Xcc",
                "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_EXTENSIVE",
            ],
            false,
        ),
        (
            settings(&[("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "debug")]),
            &[
                "-Xcc",
                "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG",
            ],
            false,
        ),
        (
            settings(&[
                ("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "fast"),
                ("SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING", "none"),
            ]),
            &[
                "-Xcc",
                "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE",
            ],
            false,
        ),
        (
            settings(&[
                ("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "fast"),
                ("SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING", "extensive"),
            ]),
            &[
                "-Xcc",
                "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_EXTENSIVE",
            ],
            false,
        ),
        (
            settings(&[("SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING", "")]),
            &[],
            false,
        ),
        (
            settings(&[
                ("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "fast"),
                ("SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING", ""),
            ]),
            &[],
            true,
        ),
        (
            settings(&[
                ("GCC_OPTIMIZATION_LEVEL", "0"),
                ("SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING", ""),
            ]),
            &[],
            true,
        ),
        (
            settings(&[("SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING", "bogus")]),
            &[],
            false,
        ),
        (
            settings(&[("SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING", "$(FOO)")]),
            &[],
            true,
        ),
        (settings(&[("ENABLE_ENHANCED_SECURITY", "yes")]), &[], true),
        (
            settings(&[
                ("ENABLE_ENHANCED_SECURITY", "1"),
                ("GCC_OPTIMIZATION_LEVEL", "0"),
            ]),
            &[],
            true,
        ),
        (
            settings(&[
                ("ENABLE_ENHANCED_SECURITY", ""),
                ("GCC_OPTIMIZATION_LEVEL", "0"),
            ]),
            &[],
            true,
        ),
    ];

    for (cfg, expected_args, expect_issue) in cases {
        let issues = swift_layer_a_issues(Some(rules), SWIFT_OPTS, cfg);
        assert_eq!(
            !issues.is_empty(),
            *expect_issue,
            "swift hardening expect_issue={expect_issue} mismatch for {cfg:?}: {issues:?}"
        );
        let args = evaluate_swift_layer_a(Some(rules), SWIFT_OPTS, cfg);
        assert_eq!(
            args,
            expected_args
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
            "swift hardening args mismatch for {cfg:?}"
        );
        if let Some(live) = live_rules {
            assert_eq!(
                issues,
                swift_layer_a_issues(Some(live), SWIFT_OPTS, cfg),
                "swift hardening recorded vs live issues mismatch for {cfg:?}"
            );
            assert_eq!(
                args,
                evaluate_swift_layer_a(Some(live), SWIFT_OPTS, cfg),
                "swift hardening recorded vs live args mismatch for {cfg:?}"
            );
        }
    }
}

#[test]
fn certified_actool_and_metal_rules_evaluate_from_recorded_snapshot_and_match_live_xcode() {
    let recorded = recorded_certified_rules();
    let rules: &CertifiedRuleSet = recorded.as_ref();
    let live_rules = installed_certified_rules();
    const ACTOOL_OPTS: &[&str] = &[
        "ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE",
        "ASSETCATALOG_OTHER_FLAGS",
        "ASSETCATALOG_COMPILER_SKIP_APP_STORE_DEPLOYMENT",
        "ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS",
        "ASSETCATALOG_COMPILER_COMPLICATION_NAME",
    ];
    type ActoolCase<'a> = (
        BTreeMap<String, String>,
        xcloom_core::config::ApplePlatform,
        &'a [&'a str],
        bool,
    );
    let actool_cases: &[ActoolCase<'_>] = &[
        (
            settings(&[]),
            xcloom_core::config::ApplePlatform::IosSimulator,
            &[],
            false,
        ),
        (
            settings(&[("ASSETCATALOG_COMPILER_SKIP_APP_STORE_DEPLOYMENT", "")]),
            xcloom_core::config::ApplePlatform::IosSimulator,
            &[],
            false,
        ),
        (
            settings(&[(
                "ASSETCATALOG_OTHER_FLAGS",
                "$(inherited) --enable-icon-stack-fallback-generation=disabled",
            )]),
            xcloom_core::config::ApplePlatform::IosSimulator,
            &["--enable-icon-stack-fallback-generation=disabled"],
            false,
        ),
        (
            settings(&[("ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE", "enabled")]),
            xcloom_core::config::ApplePlatform::IosSimulator,
            &["--lightweight-asset-runtime-mode", "enabled"],
            false,
        ),
        (
            settings(&[("ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE", "disabled")]),
            xcloom_core::config::ApplePlatform::IosSimulator,
            &["--lightweight-asset-runtime-mode", "disabled"],
            false,
        ),
        (
            settings(&[("ASSETCATALOG_COMPILER_SKIP_APP_STORE_DEPLOYMENT", "YES")]),
            xcloom_core::config::ApplePlatform::IosSimulator,
            &["--skip-app-store-deployment"],
            false,
        ),
        (
            settings(&[(
                "ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS",
                "NO",
            )]),
            xcloom_core::config::ApplePlatform::IosSimulator,
            &["--include-partial-info-plist-localizations", "NO"],
            false,
        ),
        (
            settings(&[("ASSETCATALOG_COMPILER_COMPLICATION_NAME", "Complication")]),
            xcloom_core::config::ApplePlatform::WatchOs,
            &["--complication", "Complication"],
            false,
        ),
        (
            settings(&[("ASSETCATALOG_COMPILER_COMPLICATION_NAME", "Complication")]),
            xcloom_core::config::ApplePlatform::IosSimulator,
            &[],
            false,
        ),
        (
            settings(&[("ASSETCATALOG_COMPILER_COMPLICATION_NAME", "$(UNRESOLVED)")]),
            xcloom_core::config::ApplePlatform::WatchOs,
            &[],
            true,
        ),
        (
            settings(&[("ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS", "")]),
            xcloom_core::config::ApplePlatform::IosSimulator,
            &[],
            true,
        ),
        (
            settings(&[("ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE", "")]),
            xcloom_core::config::ApplePlatform::IosSimulator,
            &[],
            true,
        ),
    ];
    for (cfg, plat, expected_args, expect_issue) in actool_cases {
        let (evaluated, issues) = evaluate_actool_layer_a(Some(rules), ACTOOL_OPTS, cfg, *plat);
        assert_eq!(
            !issues.is_empty(),
            *expect_issue,
            "actool expect_issue={expect_issue} mismatch for {cfg:?}: {issues:?}"
        );
        let flat_args: Vec<String> = evaluated.into_iter().flat_map(|(_, a)| a).collect();
        assert_eq!(
            flat_args,
            expected_args
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
            "actool args mismatch for {cfg:?}"
        );
        if let Some(live) = live_rules {
            assert_eq!(
                evaluate_actool_layer_a(Some(rules), ACTOOL_OPTS, cfg, *plat),
                evaluate_actool_layer_a(Some(live), ACTOOL_OPTS, cfg, *plat),
                "actool recorded vs live mismatch for {cfg:?}"
            );
        }
    }

    // Explicit `""` on default-YES / non-empty-default actool options fails closed.
    for key in [
        "ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS",
        "ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE",
    ] {
        let cfg = settings(&[(key, "")]);
        let (_, issues) = evaluate_actool_layer_a(
            Some(rules),
            ACTOOL_OPTS,
            &cfg,
            xcloom_core::config::ApplePlatform::IosSimulator,
        );
        assert!(
            issues.iter().any(|(k, _)| k == key),
            "expected {key}=\"\" to fail closed: {issues:?}"
        );
    }

    // Verify Metal Layer A pure-flag options through `rule_eval` against recorded (and live)
    // `MetalCompiler.xcspec` match expected Metal compiler flags.
    let mtl_cfg = settings(&[
        ("MTL_PREPROCESSOR_DEFINITIONS", "A=1 B=2"),
        ("MTL_LANGUAGE_REVISION", "Metal22"),
        ("MTL_FAST_MATH", "NO"),
        ("MTL_ENABLE_MODULES", "NO"),
        ("MTL_ENABLE_DEBUG_INFO", "INCLUDE_SOURCE"),
        ("MTL_OPTIMIZATION_LEVEL", "s"),
        ("MTL_COMPILER_FLAGS", "-Wno-unused-variable"),
    ]);
    let mtl_ctx = EvalContext {
        tool: "MetalCompiler",
        settings: &mtl_cfg,
        file_type: None,
        arch: None,
        extra_bindings: &[("PLATFORM_NAME", "iphonesimulator")],
        validate_all_targets: false,
    };
    let mtl_opts = &[
        "MTL_PREPROCESSOR_DEFINITIONS",
        "MTL_LANGUAGE_REVISION_optgen",
        "MTL_MATH_MODE",
        "MTL_MATH_FP32_FUNCTIONS",
        "MTL_ENABLE_MODULES",
        "MTL_ENABLE_DEBUG_INFO",
        "MTL_OPTIMIZATION_LEVEL",
        "MTL_COMPILER_FLAGS",
    ];
    let mtl_args = evaluate_option_batch(rules, mtl_opts, &mtl_ctx)
        .expect("recorded MetalCompiler.xcspec Layer A evaluation");
    let rec_set: BTreeSet<&str> = mtl_args.iter().map(String::as_str).collect();
    let expected_set: BTreeSet<&str> = [
        "-DA=1",
        "-DB=2",
        "-std=ios-metal2.2",
        "-fmetal-math-mode=safe",
        "-fmetal-math-fp32-functions=precise",
        "-fmodules=none",
        "-gline-tables-only",
        "-frecord-sources",
        "-Os",
        "-Wno-unused-variable",
    ]
    .into_iter()
    .collect();
    assert_eq!(rec_set, expected_set);
    if let Some(live) = live_rules {
        if live.xcode_build == rules.xcode_build {
            let live_mtl_args = evaluate_option_batch(live, mtl_opts, &mtl_ctx)
                .expect("live MetalCompiler.xcspec Layer A evaluation");
            assert_eq!(mtl_args, live_mtl_args);
        } else {
            // Different installed Xcode build (e.g. Xcode 26.x before `MTL_LANGUAGE_REVISION_optgen`
            // was introduced in Xcode 27): still verify every MetalCompiler option declared in both.
            let shared: Vec<&str> = mtl_opts
                .iter()
                .copied()
                .filter(|opt| live.options.contains_key(*opt))
                .collect();
            assert!(
                shared.len() >= 6,
                "expected at least 6 shared MetalCompiler Layer A options on Xcode {}, got {shared:?}",
                live.xcode_build
            );
            let rec_shared = evaluate_option_batch(rules, &shared, &mtl_ctx)
                .expect("recorded shared MetalCompiler Layer A evaluation");
            let live_shared = evaluate_option_batch(live, &shared, &mtl_ctx)
                .expect("live shared MetalCompiler Layer A evaluation");
            assert_eq!(
                rec_shared, live_shared,
                "shared MetalCompiler Layer A args drifted on Xcode {}",
                live.xcode_build
            );
        }
    }
}

#[test]
fn missing_certified_rules_fail_closed_without_offline_fallback() {
    let empty_cfg = settings(&[]);

    // Direct `rules = None` calls emit no hand-coded fallback flags and do not fabricate spurious
    // per-target `unmodeled-setting` rows blaming `names[0]` (unavailable rules are gated once at
    // project scope as `xcode-spec-drift` by `eligibility::spec_drift_inputs` /
    // `filter_direct_plan_unsupported_inputs`).
    assert!(clang_layer_a_issues(None, CLANG_LAYER_A_CANONICAL_ORDER, &empty_cfg).is_empty());
    assert!(evaluate_clang_layer_a(
        None,
        CLANG_LAYER_A_CANONICAL_ORDER,
        &settings(&[("GCC_FAST_MATH", "YES")]),
        &SourceLanguage::C,
        "-O0",
        true,
    )
    .is_empty());

    assert!(swift_layer_a_issues(None, SWIFT_LAYER_A_CANONICAL_ORDER, &empty_cfg).is_empty());
    assert!(evaluate_swift_layer_a(
        None,
        SWIFT_LAYER_A_CANONICAL_ORDER,
        &settings(&[("GCC_OPTIMIZATION_LEVEL", "0")]),
    )
    .is_empty());

    assert_eq!(
        evaluate_actool_layer_a(
            None,
            ACTOOL_LAYER_A_CANONICAL_ORDER,
            &empty_cfg,
            xcloom_core::config::ApplePlatform::IosSimulator,
        ),
        (Vec::new(), Vec::new())
    );

    // Installing `NoXcode` or `Unreadable` clears certified rules instead of serving the test
    // snapshot, so `certified_rules_for_developer_dir` fails closed (`None`).
    {
        let _guard = test_specs::install(ActiveXcodeSpecs::NoXcode);
        assert!(certified_rules_for_developer_dir(None).is_none());
    }
    {
        let _guard = test_specs::install(ActiveXcodeSpecs::Unreadable {
            xcode_build: "99A1".into(),
            reason: "corrupt".into(),
        });
        assert!(certified_rules_for_developer_dir(None).is_none());
    }
    assert!(certified_rules_for_developer_dir(None).is_some());
}

#[test]
fn appears_after_ordering_walks_transitively_and_reports_cycles_in_preflight() {
    let rules = synthetic_clang_rules(
        r#"(
            {
                Identifier = "com.example.clang";
                Type = Compiler;
                Options = (
                    { Name = OPT_THIRD; Type = Boolean; DefaultValue = NO; AppearsAfter = OPT_SECOND; CommandLineFlag = "-third"; },
                    { Name = OPT_SECOND; Type = Boolean; DefaultValue = NO; AppearsAfter = OPT_FIRST; CommandLineFlag = "-second"; },
                    { Name = OPT_FIRST; Type = Boolean; DefaultValue = NO; CommandLineFlag = "-first"; },
                    { Name = TRANS_OUTER; Type = Boolean; DefaultValue = NO; AppearsAfter = TRANS_MID; CommandLineFlag = "-outer"; },
                    { Name = TRANS_MID; Type = Boolean; DefaultValue = NO; AppearsAfter = TRANS_BASE; CommandLineFlag = "-mid"; },
                    { Name = TRANS_BASE; Type = Boolean; DefaultValue = NO; CommandLineFlag = "-base"; },
                    { Name = CYCLE_A; Type = Boolean; DefaultValue = NO; AppearsAfter = CYCLE_B; CommandLineFlag = "-a"; },
                    { Name = CYCLE_B; Type = Boolean; DefaultValue = NO; AppearsAfter = CYCLE_A; CommandLineFlag = "-b"; },
                    { Name = TRANS_CYC_HEAD; Type = Boolean; DefaultValue = NO; AppearsAfter = CYCLE_A; CommandLineFlag = "-h"; },
                );
            }
        )"#,
    );
    let cfg = settings(&[
        ("OPT_FIRST", "YES"),
        ("OPT_SECOND", "YES"),
        ("OPT_THIRD", "YES"),
        ("TRANS_BASE", "YES"),
        ("TRANS_OUTER", "YES"),
    ]);
    let ctx = EvalContext {
        tool: "Clang",
        settings: &cfg,
        file_type: None,
        arch: None,
        extra_bindings: &[],
        validate_all_targets: false,
    };
    let got =
        evaluate_option_batch(&rules, &["OPT_THIRD", "OPT_SECOND", "OPT_FIRST"], &ctx).unwrap();
    assert_eq!(got, ["-first", "-second", "-third"]);

    // Transitive `AppearsAfter`: `TRANS_OUTER -> TRANS_MID -> TRANS_BASE` orders `TRANS_BASE`
    // before `TRANS_OUTER` even when `TRANS_MID` is NOT in the requested batch.
    let trans = evaluate_option_batch(&rules, &["TRANS_OUTER", "TRANS_BASE"], &ctx).unwrap();
    assert_eq!(trans, ["-base", "-outer"]);

    // Direct and transitive cycles both return `AppearsAfterCycle` and fail closed in preflight.
    assert_eq!(
        order_options_with_appears_after(&rules, &["CYCLE_A", "CYCLE_B"]),
        Err(LayerAReject::AppearsAfterCycle)
    );
    assert_eq!(
        order_options_with_appears_after(&rules, &["TRANS_CYC_HEAD"]),
        Err(LayerAReject::AppearsAfterCycle)
    );
    let preflight_issues = clang_layer_a_issues(Some(&rules), &["CYCLE_A", "CYCLE_B"], &cfg);
    assert!(
        preflight_issues
            .iter()
            .any(|(_, v)| v.contains("AppearsAfter cycle")),
        "clang_layer_a_issues must report AppearsAfter cycle: {preflight_issues:?}"
    );
}

#[test]
fn macro_default_modifier_propagates_hard_errors_and_handles_many_sequential_macros() {
    let rules = synthetic_clang_rules(
        r#"(
            {
                Identifier = "com.example.clang";
                Type = Compiler;
                Options = (
                    { Name = UNDEF_DEF_OPT; Type = String; DefaultValue = "$(NO_SUCH_VAR:default=fallback)"; CommandLineFlag = "-D"; },
                    { Name = EMPTY_DEF_OPT; Type = String; DefaultValue = "$(EMPTY_VAR:default=from_empty)"; CommandLineFlag = "-D"; },
                    { Name = UNRESOLVED_DEF_OPT; Type = String; DefaultValue = "$(BROKEN_VAR:default=swallowed)"; CommandLineFlag = "-D"; },
                    { Name = CYCLE_A; Type = String; DefaultValue = "$(CYCLE_B)"; },
                    { Name = CYCLE_B; Type = String; DefaultValue = "$(CYCLE_A)"; },
                    { Name = CYCLE_DEF_OPT; Type = String; DefaultValue = "$(CYCLE_A:default=swallowed)"; CommandLineFlag = "-D"; },
                    { Name = BAD_MOD_HELPER; Type = String; DefaultValue = "$(GOOD_VAR:lower)"; },
                    { Name = BAD_MOD_DEF_OPT; Type = String; DefaultValue = "$(BAD_MOD_HELPER:default=swallowed)"; CommandLineFlag = "-D"; },
                    { Name = SEQ_OPT; Type = String; DefaultValue = "$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)$(K)"; CommandLineFlag = "-D"; },
                );
            }
        )"#,
    );
    let cfg = settings(&[
        ("EMPTY_VAR", ""),
        ("BROKEN_VAR", "$(MISSING_INNER)"),
        ("GOOD_VAR", "ABC"),
        ("K", "x"),
    ]);
    let ctx = EvalContext {
        tool: "Clang",
        settings: &cfg,
        file_type: None,
        arch: None,
        extra_bindings: &[],
        validate_all_targets: false,
    };

    // Undefined and explicitly empty vars fall back cleanly to `:default=...`.
    assert_eq!(
        evaluate_option_rule(&rules, "UNDEF_DEF_OPT", &ctx)
            .unwrap()
            .args,
        ["-D", "fallback"]
    );
    assert_eq!(
        evaluate_option_rule(&rules, "EMPTY_DEF_OPT", &ctx)
            .unwrap()
            .args,
        ["-D", "from_empty"]
    );

    // Explicit unresolved macro, recursion cycle, and unsupported modifier MUST propagate `Err`
    // instead of being swallowed by `:default=...`.
    assert!(matches!(
        evaluate_option_rule(&rules, "UNRESOLVED_DEF_OPT", &ctx),
        Err(LayerAReject::UnresolvedMacro(ref s)) if s.contains("MISSING_INNER")
    ));
    assert!(matches!(
        evaluate_option_rule(&rules, "CYCLE_DEF_OPT", &ctx),
        Err(LayerAReject::UnresolvedMacro(_))
    ));
    assert!(matches!(
        evaluate_option_rule(&rules, "BAD_MOD_DEF_OPT", &ctx),
        Err(LayerAReject::UnresolvedMacro(_))
    ));

    // 20 sequential macro occurrences (> MAX_MACRO_DEPTH=16, <= MAX_MACRO_EXPANSIONS=128) succeed.
    assert_eq!(
        evaluate_option_rule(&rules, "SEQ_OPT", &ctx).unwrap().args,
        ["-D", "xxxxxxxxxxxxxxxxxxxx"]
    );
}

#[test]
fn preflight_catches_unknown_conditions_and_empty_string_list_additional_linker_args() {
    let rules = synthetic_clang_rules(
        r#"(
            {
                Identifier = "com.example.clang";
                Type = Compiler;
                Options = (
                    { Name = COND_UNKNOWN_OPT; Type = Boolean; DefaultValue = NO; Condition = "$(UNMODELED_COND_VAR) == YES"; CommandLineFlag = "-fcond"; },
                    { Name = LIST_WITH_LINKER; Type = StringList; DefaultValue = ""; CommandLineFlag = "-X"; AdditionalLinkerArgs = ("-Wl,-u,$(value)"); },
                );
            }
        )"#,
    );

    // Unknown `Condition` fails closed in `clang_layer_a_issues` (preflight), closing any
    // preflight-vs-compile divergence.
    let empty_cfg = settings(&[]);
    let cond_issues = clang_layer_a_issues(Some(&rules), &["COND_UNKNOWN_OPT"], &empty_cfg);
    assert!(
        cond_issues
            .iter()
            .any(|(k, v)| k == "COND_UNKNOWN_OPT" && v.contains("unknown condition")),
        "preflight must reject unknown Condition: {cond_issues:?}"
    );

    // Relative-order drift fails closed in BOTH `verify_batch_relative_order` and
    // `clang_layer_a_issues` (e.g., if `spec_order` swaps two options relative to the compiled-in
    // canonical order).
    let swapped_issues = clang_layer_a_issues(
        Some(&rules),
        &["LIST_WITH_LINKER", "COND_UNKNOWN_OPT"],
        &empty_cfg,
    );
    assert!(
        swapped_issues
            .iter()
            .any(|(_, v)| v.contains("relative option order drift")),
        "swapped relative order must fail closed in preflight: {swapped_issues:?}"
    );

    // Empty `StringList` with Array `AdditionalLinkerArgs` evaluates linker args to empty (passes),
    // while a non-empty `StringList` produces non-empty linker args and fails closed.
    assert!(
        clang_layer_a_issues(Some(&rules), &["LIST_WITH_LINKER"], &empty_cfg).is_empty(),
        "empty StringList must yield empty AdditionalLinkerArgs"
    );
    let non_empty_cfg = settings(&[("LIST_WITH_LINKER", "foo")]);
    let linker_issues = clang_layer_a_issues(Some(&rules), &["LIST_WITH_LINKER"], &non_empty_cfg);
    assert_eq!(
        linker_issues,
        vec![("LIST_WITH_LINKER".to_string(), "foo".to_string())]
    );
}

#[test]
fn uncertified_or_tampered_rules_are_refused_by_certified_rule_set() {
    let clang = r#"(
        {
            Identifier = "com.example.clang";
            Type = Compiler;
            Options = (
                { Name = SAFE_OPT; Type = Boolean; DefaultValue = NO; CommandLineFlag = "-fsafe"; },
            );
        }
    )"#;
    let p = Path::new("test.xcspec");
    let mut inputs: Vec<(&Path, &str)> = vec![(p, "()"); TOOL_SPEC_FILES.len()];
    inputs[1] = (p, clang);
    let mut parsed = parse_tool_specs(inputs).unwrap();
    let good_hash = parsed.options[0].rule_hash.clone();
    let table = [("SAFE_OPT", "NO", "Clang", good_hash.as_str(), &[][..])];

    // Untampered rule is certified and emits `-fsafe`.
    let good_rules =
        CertifiedRuleSet::from_verified_against("99A1".into(), &parsed.rule_store, &table);
    let cfg = settings(&[("SAFE_OPT", "YES")]);
    let ctx = EvalContext {
        tool: "Clang",
        settings: &cfg,
        file_type: None,
        arch: None,
        extra_bindings: &[],
        validate_all_targets: false,
    };
    assert_eq!(
        evaluate_option_rule(&good_rules, "SAFE_OPT", &ctx)
            .unwrap()
            .args,
        ["-fsafe"]
    );

    // Tamper the flag body in `rule_store`: `CertifiedRuleSet::from_verified_against` refuses
    // to admit it, and `evaluate_option_rule` fails closed with `UncertifiedOption`.
    parsed.rule_store.options.get_mut("SAFE_OPT").unwrap().defs[0]
        .dict
        .insert("CommandLineFlag".into(), SpecValue::String("-fevil".into()));
    let tampered_rules =
        CertifiedRuleSet::from_verified_against("99A1".into(), &parsed.rule_store, &table);
    assert!(tampered_rules.get("SAFE_OPT").is_none());
    assert_eq!(
        evaluate_option_rule(&tampered_rules, "SAFE_OPT", &ctx),
        Err(LayerAReject::UncertifiedOption)
    );
}
