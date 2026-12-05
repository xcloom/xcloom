//! Clang.xcspec code-generation settings the engine passes per source file:
//! `GCC_SYMBOLS_PRIVATE_EXTERN`, `GCC_INLINES_ARE_PRIVATE_EXTERN`, `GCC_FAST_MATH` and
//! `GCC_ENABLE_OBJC_EXCEPTIONS`. The compile (`objc_fw`) and preflight ([`issues`]) use them.

use crate::pbxproj_build::setting_values::{self, boolean_opt};
use crate::pbxproj_build::SourceLanguage;
use std::collections::BTreeMap;

const SETTINGS: &[&str] = &[
    "GCC_SYMBOLS_PRIVATE_EXTERN",
    "GCC_INLINES_ARE_PRIVATE_EXTERN",
    "GCC_FAST_MATH",
    "GCC_ENABLE_OBJC_EXCEPTIONS",
];

/// Clang.xcspec code-generation settings for one source of `language`, after the optimization
/// flag `opt_flag` (`-O0`, `-Ofast`, ...): `GCC_SYMBOLS_PRIVATE_EXTERN`,
/// `GCC_INLINES_ARE_PRIVATE_EXTERN` (C++ and Objective-C++ only), `GCC_FAST_MATH` (not with
/// `-Ofast`, whose `LLVM_IMPLICIT_AGGRESSIVE_OPTIMIZATIONS` already implies it) and
/// `GCC_ENABLE_OBJC_EXCEPTIONS` (Objective-C and Objective-C++ only; YES, the default, passes
/// nothing).
pub(crate) fn clang_codegen_setting_flags(
    settings: &BTreeMap<String, String>,
    language: &SourceLanguage,
    opt_flag: &str,
) -> Vec<String> {
    let is_cpp_family = matches!(language, SourceLanguage::Cpp | SourceLanguage::ObjCpp);
    let is_objc_family = matches!(language, SourceLanguage::ObjC | SourceLanguage::ObjCpp);
    let mut out = Vec::new();
    if boolean_opt(settings, "GCC_SYMBOLS_PRIVATE_EXTERN") == Some(true) {
        out.push("-fvisibility=hidden".to_string());
    }
    if is_cpp_family && boolean_opt(settings, "GCC_INLINES_ARE_PRIVATE_EXTERN") == Some(true) {
        out.push("-fvisibility-inlines-hidden".to_string());
    }
    if opt_flag != "-Ofast" && boolean_opt(settings, "GCC_FAST_MATH") == Some(true) {
        out.push("-ffast-math".to_string());
    }
    if is_objc_family && boolean_opt(settings, "GCC_ENABLE_OBJC_EXCEPTIONS") == Some(false) {
        out.push("-fno-objc-exceptions".to_string());
    }
    out
}

/// A value of these settings that is not a boolean (an unresolved reference): the compile would
/// read it as unset.
pub(crate) fn issues(settings: &BTreeMap<String, String>) -> Vec<(String, String)> {
    SETTINGS
        .iter()
        .filter_map(|k| {
            setting_values::boolean(settings, k)
                .err()
                .map(|v| (k.to_string(), v))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn clang_codegen_settings_follow_clang_xcspec_per_language() {
        use SourceLanguage::{Assembly, Cpp, ObjC, ObjCpp, C};
        let all = m(&[
            ("GCC_SYMBOLS_PRIVATE_EXTERN", "YES"),
            ("GCC_INLINES_ARE_PRIVATE_EXTERN", "YES"),
            ("GCC_FAST_MATH", "YES"),
            ("GCC_ENABLE_OBJC_EXCEPTIONS", "NO"),
        ]);
        let f = |t: &BTreeMap<String, String>, l: SourceLanguage, o: &str| {
            clang_codegen_setting_flags(t, &l, o)
        };
        assert_eq!(f(&all, C, "-O0"), ["-fvisibility=hidden", "-ffast-math"]);
        assert_eq!(
            f(&all, Cpp, "-O0"),
            [
                "-fvisibility=hidden",
                "-fvisibility-inlines-hidden",
                "-ffast-math"
            ]
        );
        assert_eq!(
            f(&all, ObjC, "-O0"),
            ["-fvisibility=hidden", "-ffast-math", "-fno-objc-exceptions"]
        );
        assert_eq!(
            f(&all, ObjCpp, "-Os"),
            [
                "-fvisibility=hidden",
                "-fvisibility-inlines-hidden",
                "-ffast-math",
                "-fno-objc-exceptions"
            ]
        );
        // -Ofast already implies fast math (LLVM_IMPLICIT_AGGRESSIVE_OPTIMIZATIONS).
        assert_eq!(f(&all, C, "-Ofast"), ["-fvisibility=hidden"]);
        // Defaults (and YES for Objective-C exceptions) pass nothing.
        let defaults = m(&[("GCC_ENABLE_OBJC_EXCEPTIONS", "YES")]);
        for l in [C, Cpp, ObjC, ObjCpp, Assembly] {
            assert!(f(&defaults, l.clone(), "-O0").is_empty(), "{l:?}");
        }
    }
}
