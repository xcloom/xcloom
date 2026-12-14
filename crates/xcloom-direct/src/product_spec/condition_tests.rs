use super::*;
use std::collections::BTreeMap;

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: BTreeMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    move |name: &str| map.get(name).cloned()
}

#[test]
fn evaluates_boolean_negation_and_logical_precedence() {
    let r = env(&[("A", "NO"), ("B", "YES"), ("C", "0")]);
    assert_eq!(evaluate_condition("$(A)", &r), TriBool::False);
    assert_eq!(evaluate_condition("$(B)", &r), TriBool::True);
    assert_eq!(evaluate_condition("!$(A)", &r), TriBool::True);
    assert_eq!(evaluate_condition("! $(B)", &r), TriBool::False);
    assert_eq!(evaluate_condition("$(A) || $(B)", &r), TriBool::True);
    assert_eq!(evaluate_condition("$(A) && $(B)", &r), TriBool::False);
    // `&&` binds tighter than `||`: `YES || NO && NO` => `YES || (NO && NO)` => `True`.
    assert_eq!(
        evaluate_condition("$(B) || $(A) && $(C)", &r),
        TriBool::True
    );
    // `(NO || YES) && NO` => `False`.
    assert_eq!(
        evaluate_condition("($(A) || $(B)) && $(C)", &r),
        TriBool::False
    );
}

#[test]
fn evaluates_comparisons_quotes_and_multiline_conditions() {
    let r = env(&[
        ("MACH_O_TYPE", "mh_dylib"),
        ("LINKER_DRIVER", "clang"),
        ("CLANG_ENABLE_MODULES", "NO"),
        ("CLANG_CXX_LANGUAGE_STANDARD", "c++17"),
        ("ASSETCATALOG_COMPILER_OPTIMIZATION", ""),
        ("SWIFT_OPTIMIZATION_LEVEL", "-Onone"),
        ("SWIFT_ENFORCE_EXCLUSIVE_ACCESS", "full"),
        ("FLAG_LOWER", "yes"),
    ]);
    assert_eq!(
        evaluate_condition(
            "$(MACH_O_TYPE) == mh_dylib && $(LINKER_DRIVER) == clang",
            &r
        ),
        TriBool::True
    );
    assert_eq!(
        evaluate_condition("$(MACH_O_TYPE) != mh_object", &r),
        TriBool::True
    );
    assert_eq!(
        evaluate_condition("$(ASSETCATALOG_COMPILER_OPTIMIZATION) != \"\"", &r),
        TriBool::False
    );
    assert_eq!(
        evaluate_condition(
            "$(SWIFT_OPTIMIZATION_LEVEL) == '-Onone' && ($(SWIFT_ENFORCE_EXCLUSIVE_ACCESS) == 'full' || $(SWIFT_ENFORCE_EXCLUSIVE_ACCESS) == 'debug-only')",
            &r
        ),
        TriBool::True
    );
    assert_eq!(
        evaluate_condition(
            "$(CLANG_ENABLE_MODULES) ||\n                    !($(CLANG_CXX_LANGUAGE_STANDARD) == 'c++14' ||\n                      $(CLANG_CXX_LANGUAGE_STANDARD) == 'c++17')",
            &r
        ),
        TriBool::False
    );
    // Non-identical boolean aliases (e.g. `"yes"` vs `"YES"`, `"0"` vs `"NO"`) fail closed to
    // `Unknown` on both `==` and `!=`, while empty string vs `"NO"` compares cleanly as `False`.
    assert_eq!(
        evaluate_condition("$(FLAG_LOWER) == YES", &r),
        TriBool::Unknown
    );
    assert_eq!(
        evaluate_condition("$(FLAG_LOWER) != YES", &r),
        TriBool::Unknown
    );
    let r_zero = env(&[("Z", "0"), ("N", "no")]);
    assert_eq!(evaluate_condition("$(Z) == NO", &r_zero), TriBool::Unknown);
    assert_eq!(evaluate_condition("$(Z) != NO", &r_zero), TriBool::Unknown);
    assert_eq!(evaluate_condition("$(N) != NO", &r_zero), TriBool::Unknown);
    assert_eq!(
        evaluate_condition("$(ASSETCATALOG_COMPILER_OPTIMIZATION) == NO", &r),
        TriBool::False
    );
}

#[test]
fn fails_closed_on_unknown_vars_unresolved_macros_and_bad_syntax() {
    let r = env(&[
        ("KNOWN_NO", "NO"),
        ("KNOWN_YES", "YES"),
        ("UNRESOLVED", "$(OTHER)"),
        ("NON_BOOL", "Default"),
    ]);
    assert_eq!(evaluate_condition("$(UNKNOWN_VAR)", &r), TriBool::Unknown);
    assert_eq!(evaluate_condition("$(UNRESOLVED)", &r), TriBool::Unknown);
    assert_eq!(evaluate_condition("$(NON_BOOL)", &r), TriBool::Unknown);
    assert_eq!(evaluate_condition("!$(UNKNOWN_VAR)", &r), TriBool::Unknown);
    assert_eq!(
        evaluate_condition("$(KNOWN_NO) || $(UNKNOWN_VAR)", &r),
        TriBool::Unknown
    );
    // Kleene short-circuit: `NO && Unknown` is provably `False`; `YES || Unknown` is `True`.
    assert_eq!(
        evaluate_condition("$(KNOWN_NO) && $(UNKNOWN_VAR)", &r),
        TriBool::False
    );
    assert_eq!(
        evaluate_condition("$(KNOWN_YES) || $(UNKNOWN_VAR)", &r),
        TriBool::True
    );
    // Syntax / unsupported operators always return Unknown.
    for bad in [
        "",
        "   ",
        "$(KNOWN_NO) < 5",
        "$(KNOWN_NO) = NO",
        "$(KNOWN_NO) & $(KNOWN_NO)",
        "$(KNOWN_NO) | $(KNOWN_NO)",
        "($(KNOWN_NO)",
        "$(KNOWN_NO))",
        "$(NESTED_$(VAR))",
        "$(KNOWN_NO:lower)",
        "'unterminated",
        "$(KNOWN_NO) $(KNOWN_NO)",
        "$(KNOWN_NO) == \"$(KNOWN_YES)\"",
        "$(KNOWN_NO) == '$(KNOWN_YES)'",
        "$(KNOWN_NO) != \"${KNOWN_YES}\"",
    ] {
        assert_eq!(
            evaluate_condition(bad, &r),
            TriBool::Unknown,
            "expected Unknown for {bad:?}"
        );
    }

    // Nesting past MAX_DEPTH fails closed without stack overflow.
    let deep_parens = format!(
        "{}$(KNOWN_NO){}",
        "(".repeat(MAX_DEPTH + 2),
        ")".repeat(MAX_DEPTH + 2)
    );
    assert_eq!(evaluate_condition(&deep_parens, &r), TriBool::Unknown);
    let deep_not = format!("{}$(KNOWN_NO)", "!".repeat(MAX_DEPTH + 2));
    assert_eq!(evaluate_condition(&deep_not, &r), TriBool::Unknown);
}

#[test]
fn any_condition_active_requires_all_conditions_false_to_suppress() {
    let r = env(&[("A", "NO"), ("B", "NO"), ("C", "YES")]);
    // Empty slice = unconditional definition present -> always active.
    assert!(any_condition_active(&[], &r));
    assert!(!any_condition_active(&["$(A)"], &r));
    assert!(!any_condition_active(&["$(A)", "$(B)"], &r));
    assert!(any_condition_active(&["$(A)", "$(C)"], &r));
    assert!(any_condition_active(&["$(A)", "$(UNKNOWN)"], &r));
    assert!(any_condition_active(&["$(A)", "bad syntax ???"], &r));
}
