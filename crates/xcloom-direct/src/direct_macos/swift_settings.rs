//! Swift.xcspec code-generation settings the engine reads itself: testability, whole-module
//! compilation, exclusivity enforcement and library evolution, plus `SWIFT_UPCOMING_FEATURE_*`.
//! The compile (`swift_compile::prepare`), SwiftPM tuning and preflight ([`issues`]) use these
//! functions.

use crate::pbxproj_build::setting_values::{self, boolean_opt, has_unresolved};
use crate::product_spec::live::certified_rules_for_developer_dir;
use crate::product_spec::rule_eval;
use std::collections::BTreeMap;
use std::path::Path;

/// Admitted Layer A `Swift.xcspec` pure-flag settings in canonical relative order.
const LAYER_A_SETTINGS: &[&str] = &["SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING"];

/// Whether Swift compiles with `-enable-testing`: `SWIFT_ENABLE_TESTABILITY` when the target
/// sets it, else `ENABLE_TESTABILITY` (which Xcode hands to Swift), else `default`.
pub(crate) fn swift_enable_testability(settings: &BTreeMap<String, String>, default: bool) -> bool {
    boolean_opt(settings, "SWIFT_ENABLE_TESTABILITY")
        .or_else(|| boolean_opt(settings, "ENABLE_TESTABILITY"))
        .unwrap_or(default)
}

/// Whole-module compilation as the target asks for it: `Some(true)` for
/// `SWIFT_WHOLE_MODULE_OPTIMIZATION = YES` (Swift.xcspec ignores `SWIFT_COMPILATION_MODE` then)
/// or `SWIFT_COMPILATION_MODE = wholemodule`, `Some(false)` for `singlefile` (or the older
/// `incremental`), `None` when neither is set.
pub(crate) fn swift_wholemodule_setting(settings: &BTreeMap<String, String>) -> Option<bool> {
    if boolean_opt(settings, "SWIFT_WHOLE_MODULE_OPTIMIZATION") == Some(true) {
        return Some(true);
    }
    match setting_values::scalar(settings, "SWIFT_COMPILATION_MODE")
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("wholemodule") => Some(true),
        Some("singlefile") | Some("incremental") => Some(false),
        _ => None,
    }
}

/// Swift.xcspec's `SWIFT_ENFORCE_EXCLUSIVE_ACCESS` argument after the optimization flag
/// `opt_flag`: `on` checks at run time, `off` / `compile-time` do not, `full` and `debug-only`
/// check only in `-Onone` builds, `default` (or unset) passes nothing.
pub(crate) fn swift_exclusivity_flag(
    settings: &BTreeMap<String, String>,
    opt_flag: &str,
) -> Option<String> {
    let value = setting_values::scalar(settings, "SWIFT_ENFORCE_EXCLUSIVE_ACCESS")?;
    let mode = match value.as_str() {
        "default" => return None,
        "on" => "checked",
        "off" | "compile-time" => "unchecked",
        "full" | "debug-only" if opt_flag == "-Onone" => "checked",
        "full" | "debug-only" => "unchecked",
        other => other,
    };
    Some(format!("-enforce-exclusivity={mode}"))
}

/// `SWIFT_ENABLE_LIBRARY_EVOLUTION`, whose default is `$(BUILD_LIBRARY_FOR_DISTRIBUTION)`.
pub(crate) fn swift_library_evolution(settings: &BTreeMap<String, String>) -> bool {
    boolean_opt(settings, "SWIFT_ENABLE_LIBRARY_EVOLUTION")
        .or_else(|| boolean_opt(settings, "BUILD_LIBRARY_FOR_DISTRIBUTION"))
        .unwrap_or(false)
}

/// `SWIFT_EMIT_MODULE_INTERFACE`, whose default is `$(BUILD_LIBRARY_FOR_DISTRIBUTION)`: the
/// compile also writes `<Module>.swiftinterface` and `<Module>.private.swiftinterface`, which a
/// framework carries in `Modules/<Module>.swiftmodule/`.
pub(crate) fn swift_emit_module_interface(settings: &BTreeMap<String, String>) -> bool {
    boolean_opt(settings, "SWIFT_EMIT_MODULE_INTERFACE")
        .or_else(|| boolean_opt(settings, "BUILD_LIBRARY_FOR_DISTRIBUTION"))
        .unwrap_or(false)
}

/// `SWIFT_PACKAGE_NAME` (`Swift.xcspec`), emitted as `-package-name <name>` whenever non-empty
/// (matching Xcode's `Condition = "$(SWIFT_PACKAGE_NAME) != \"\""`). Returns `None` when unset,
/// empty, or invalid/unresolved (reported by [`issues_for_developer_dir`]).
pub(crate) fn swift_package_name(settings: &BTreeMap<String, String>) -> Option<String> {
    let val = setting_values::scalar(settings, "SWIFT_PACKAGE_NAME")?;
    is_valid_swift_package_name(&val).then_some(val)
}

fn is_valid_swift_package_name(val: &str) -> bool {
    // Reject empty, unresolved macros, leading `-`/`.`/`@` (Xcode 27.2 `swiftc`/`swift-frontend`
    // expands `-package-name @evil.rsp` as a compiler response file!), path traversal/separators,
    // whitespace, and shell/control characters.
    !val.is_empty()
        && !has_unresolved(val)
        && !val.starts_with('-')
        && !val.starts_with('.')
        && !val.contains("..")
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// `SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING` (`Swift.xcspec`), defaulting to
/// `$(CLANG_CXX_STANDARD_LIBRARY_HARDENING)` with no `Condition`, emitting
/// `-Xcc -D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_{NONE|FAST|EXTENSIVE|DEBUG}` for both
/// pure Swift and `objcxx` targets when the resolved mode is non-empty.
pub(crate) fn swift_cxx_library_hardening_args_for_developer_dir(
    settings: &BTreeMap<String, String>,
    developer_dir: Option<&Path>,
) -> Vec<String> {
    let rules = certified_rules_for_developer_dir(developer_dir);
    rule_eval::evaluate_swift_layer_a(rules.as_deref(), LAYER_A_SETTINGS, settings)
}

#[cfg(test)]
pub(crate) fn swift_cxx_library_hardening_args(settings: &BTreeMap<String, String>) -> Vec<String> {
    swift_cxx_library_hardening_args_for_developer_dir(settings, None)
}

/// Values of these settings the engine cannot pass on: a boolean that is not `YES`/`NO`, an
/// unresolved exclusivity mode, the `MIGRATE` mode of an upcoming feature
/// (`-enable-upcoming-feature X:migrate`), and invalid or ambiguous Layer A Swift hardening
/// values.
pub(crate) fn issues_for_developer_dir(
    settings: &BTreeMap<String, String>,
    developer_dir: Option<&Path>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for k in [
        "SWIFT_ENABLE_TESTABILITY",
        "ENABLE_TESTABILITY",
        "SWIFT_WHOLE_MODULE_OPTIMIZATION",
        "SWIFT_ENABLE_LIBRARY_EVOLUTION",
        "SWIFT_EMIT_MODULE_INTERFACE",
        "BUILD_LIBRARY_FOR_DISTRIBUTION",
    ] {
        if let Err(v) = setting_values::boolean(settings, k) {
            out.push((k.to_string(), v));
        }
    }
    if let Some(v) = setting_values::scalar(settings, "SWIFT_ENFORCE_EXCLUSIVE_ACCESS")
        && has_unresolved(&v)
    {
        out.push(("SWIFT_ENFORCE_EXCLUSIVE_ACCESS".into(), v));
    }
    if let Some(v) = setting_values::scalar(settings, "SWIFT_PACKAGE_NAME") {
        if !is_valid_swift_package_name(&v) {
            out.push(("SWIFT_PACKAGE_NAME".into(), v));
        } else if boolean_opt(settings, "BUILD_LIBRARY_FOR_DISTRIBUTION") == Some(true)
            || swift_emit_module_interface(settings)
        {
            // Xcode 27.2 emits `<arch>.package.swiftinterface` when both `SWIFT_PACKAGE_NAME` and
            // module interface / library distribution emission are active; fail closed until the
            // Direct engine emits `.package.swiftinterface`.
            out.push((
                "SWIFT_PACKAGE_NAME".into(),
                format!("{v} (with BUILD_LIBRARY_FOR_DISTRIBUTION/SWIFT_EMIT_MODULE_INTERFACE)"),
            ));
        }
    }
    for k in settings.keys() {
        if k.starts_with("SWIFT_UPCOMING_FEATURE_")
            && setting_values::scalar(settings, k)
                .is_some_and(|v| v.eq_ignore_ascii_case("MIGRATE"))
        {
            out.push((k.clone(), "MIGRATE".into()));
        }
    }
    let rules = certified_rules_for_developer_dir(developer_dir);
    out.extend(rule_eval::swift_layer_a_issues(
        rules.as_deref(),
        LAYER_A_SETTINGS,
        settings,
    ));
    out
}

#[cfg(test)]
pub(crate) fn issues(settings: &BTreeMap<String, String>) -> Vec<(String, String)> {
    issues_for_developer_dir(settings, None)
}

#[cfg(test)]
mod tests {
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
        let excl = |v: &str, o: &str| {
            swift_exclusivity_flag(&m(&[("SWIFT_ENFORCE_EXCLUSIVE_ACCESS", v)]), o)
        };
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
}
