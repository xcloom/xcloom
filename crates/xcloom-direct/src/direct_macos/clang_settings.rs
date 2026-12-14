//! Clang.xcspec Layer A pure-flag settings evaluated per source file through the hash-certified
//! `.xcspec` rule evaluator ([`crate::product_spec::rule_eval`]). Both compilation (`objc_fw`) and
//! preflight ([`issues`]) call this module so admitted flags and fail-closed rejections stay
//! aligned.

use crate::pbxproj_build::{setting_values, SourceLanguage};
use crate::product_spec::live::certified_rules_for_developer_dir;
use crate::product_spec::rule_eval;
use std::collections::BTreeMap;
use std::path::Path;
use xcloom_core::config::ApplePlatform;

pub(crate) fn clang_codegen_setting_flags_for_developer_dir(
    settings: &BTreeMap<String, String>,
    language: &SourceLanguage,
    opt_flag: &str,
    modules_enabled: bool,
    developer_dir: Option<&Path>,
) -> Vec<String> {
    let rules = certified_rules_for_developer_dir(developer_dir);
    rule_eval::evaluate_clang_layer_a(
        rules.as_deref(),
        rule_eval::CLANG_LAYER_A_CANONICAL_ORDER,
        settings,
        language,
        opt_flag,
        modules_enabled,
    )
}

/// Admitted Clang Layer A settings whose value is invalid, unresolved, uncertified, or requires
/// unmodeled non-Clang actions:
/// - non-empty `AdditionalLinkerArgs` (for example
///   `CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT = YES`, explicit or inherited from
///   `ENABLE_ENHANCED_SECURITY = YES`);
/// - effective `ENABLE_POINTER_AUTHENTICATION = YES` on non-simulator platforms (where real Xcode
///   adds `arm64e` to `ARCHS`; on `iphonesimulator`, Xcode keeps `arm64`/`x86_64` with zero flag
///   changes);
/// - non-strict values for macro-name-interpolated booleans (`ENABLE_ENHANCED_SECURITY`,
///   `CLANG_ENABLE_STACK_ZERO_INIT`, `ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS`), where Xcode
///   interpolates the literal string into helper macro names instead of coercing case/numeric
///   booleans;
/// - `ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS` set to anything other than strict `NO` or unset
///   (real Xcode emits `-Werror=unsafe-buffer-usage`, which is not yet modeled).
pub(crate) fn issues_for_context(
    settings: &BTreeMap<String, String>,
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut es_enabled = false;
    if let Some(raw) =
        setting_values::scalar_or_explicit_empty(settings, "ENABLE_ENHANCED_SECURITY")
    {
        match raw.as_str() {
            "YES" => es_enabled = true,
            "NO" => {}
            "" => out.push((
                "ENABLE_ENHANCED_SECURITY".to_string(),
                "<empty or inherited; requires YES or NO>".to_string(),
            )),
            _ => out.push(("ENABLE_ENHANCED_SECURITY".to_string(), raw)),
        }
    }

    if let Some(raw) =
        setting_values::scalar_or_explicit_empty(settings, "CLANG_ENABLE_STACK_ZERO_INIT")
    {
        match raw.as_str() {
            "YES" | "NO" => {}
            "" => out.push((
                "CLANG_ENABLE_STACK_ZERO_INIT".to_string(),
                "<empty or inherited; requires YES or NO>".to_string(),
            )),
            _ => out.push(("CLANG_ENABLE_STACK_ZERO_INIT".to_string(), raw)),
        }
    }

    if let Some(raw) =
        setting_values::scalar_or_explicit_empty(settings, "ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS")
    {
        match raw.as_str() {
            "NO" => {}
            "" => out.push((
                "ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS".to_string(),
                "<empty or inherited; requires NO>".to_string(),
            )),
            _ => out.push(("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS".to_string(), raw)),
        }
    }

    let pa_enabled =
        match setting_values::scalar_or_explicit_empty(settings, "ENABLE_POINTER_AUTHENTICATION") {
            Some(raw) if raw.is_empty() => {
                if es_enabled {
                    out.push((
                        "ENABLE_POINTER_AUTHENTICATION".to_string(),
                        "<empty or inherited; default is YES>".to_string(),
                    ));
                    None
                } else {
                    Some(false)
                }
            }
            Some(raw) => {
                if setting_values::has_unresolved(&raw) {
                    out.push(("ENABLE_POINTER_AUTHENTICATION".to_string(), raw));
                    None
                } else {
                    match setting_values::boolean(settings, "ENABLE_POINTER_AUTHENTICATION") {
                        Ok(Some(b)) => Some(b),
                        Ok(None) => Some(false),
                        Err(bad) => {
                            out.push(("ENABLE_POINTER_AUTHENTICATION".to_string(), bad));
                            None
                        }
                    }
                }
            }
            None => Some(es_enabled),
        };
    if pa_enabled == Some(true) && platform != ApplePlatform::IosSimulator {
        out.push((
            "ENABLE_POINTER_AUTHENTICATION".to_string(),
            "YES".to_string(),
        ));
    }

    let rules = certified_rules_for_developer_dir(developer_dir);
    out.extend(rule_eval::clang_layer_a_issues(
        rules.as_deref(),
        rule_eval::CLANG_LAYER_A_CANONICAL_ORDER,
        settings,
    ));
    out
}

#[cfg(test)]
use rule_eval::CLANG_LAYER_A_CANONICAL_ORDER as SETTINGS;

#[cfg(test)]
pub(crate) fn clang_codegen_setting_flags(
    settings: &BTreeMap<String, String>,
    language: &SourceLanguage,
    opt_flag: &str,
    modules_enabled: bool,
) -> Vec<String> {
    clang_codegen_setting_flags_for_developer_dir(
        settings,
        language,
        opt_flag,
        modules_enabled,
        None,
    )
}

#[cfg(test)]
pub(crate) fn issues(settings: &BTreeMap<String, String>) -> Vec<(String, String)> {
    issues_for_context(settings, ApplePlatform::IosSimulator, None)
}

#[cfg(test)]
#[path = "clang_settings_tests.rs"]
mod tests;
