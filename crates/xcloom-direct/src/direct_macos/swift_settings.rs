//! Swift.xcspec code-generation settings the engine reads itself: testability, whole-module
//! compilation, exclusivity enforcement and library evolution, plus `SWIFT_UPCOMING_FEATURE_*`.
//! The compile (`swift_compile::prepare`), SwiftPM tuning and preflight ([`issues`]) use these
//! functions.

use crate::pbxproj_build::setting_values::{self, boolean_opt, has_unresolved};
use std::collections::BTreeMap;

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

/// Values of these settings the engine cannot pass on: a boolean that is not `YES`/`NO`, an
/// unresolved exclusivity mode, and the `MIGRATE` mode of an upcoming feature
/// (`-enable-upcoming-feature X:migrate`), which is not reproduced.
pub(crate) fn issues(settings: &BTreeMap<String, String>) -> Vec<(String, String)> {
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
    for k in settings.keys() {
        if k.starts_with("SWIFT_UPCOMING_FEATURE_")
            && setting_values::scalar(settings, k)
                .is_some_and(|v| v.eq_ignore_ascii_case("MIGRATE"))
        {
            out.push((k.clone(), "MIGRATE".into()));
        }
    }
    out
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
