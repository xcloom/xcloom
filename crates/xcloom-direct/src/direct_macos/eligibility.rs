//! Which compiler and linker build settings the Direct engine reproduces.
//!
//! Xcode's Swift, Clang, Ld and Libtool specifications list every build setting that changes a
//! command line ([`crate::product_spec::tool_options`], generated from the installed Xcode). A
//! target that sets one of them to a value other than its default, when the engine neither
//! models the setting nor can ignore it, is reported as an `unmodeled-setting` unsupported input:
//! `--engine auto` then builds with xcodebuild (or delegates that target) instead of producing a
//! bundle that silently differs. When a new Xcode adds a setting, it lands here as unmodeled.

use crate::pbxproj_build::ResolvedPbxTarget;
use crate::product_spec::tool_options::TOOL_OPTIONS;
use crate::product_spec::ProductKind;
use crate::unsupported::UnsupportedInput;
use xcloom_core::config::ApplePlatform;

/// Settings the engine turns into compiler or linker arguments (each appears as a string in the
/// engine's source; a test checks that).
pub(crate) const MODELED_SETTINGS: &[&str] = &[
    "BUNDLE_LOADER",
    "CLANG_CXX_LANGUAGE_STANDARD",
    "CLANG_CXX_LIBRARY",
    "CLANG_ENABLE_MODULES",
    "CLANG_ENABLE_OBJC_ARC",
    "CLANG_ENABLE_OBJC_WEAK",
    "DEAD_CODE_STRIPPING",
    "ENABLE_NS_ASSERTIONS",
    "ENABLE_STRICT_OBJC_MSGSEND",
    "FRAMEWORK_SEARCH_PATHS",
    "GCC_C_LANGUAGE_STANDARD",
    "GCC_ENABLE_CPP_EXCEPTIONS",
    "GCC_ENABLE_CPP_RTTI",
    "GCC_NO_COMMON_BLOCKS",
    "GCC_OPTIMIZATION_LEVEL",
    "GCC_PREPROCESSOR_DEFINITIONS",
    "LD_OPTIMIZATION_LEVEL",
    "LD_RUNPATH_SEARCH_PATHS",
    "LLVM_LTO",
    "OTHER_SWIFT_FLAGS",
    "SDKROOT",
    "SWIFT_ACTIVE_COMPILATION_CONDITIONS",
    "SWIFT_COMPILATION_MODE",
    "SWIFT_DEFAULT_ACTOR_ISOLATION",
    "SWIFT_ENABLE_BARE_SLASH_REGEX",
    "SWIFT_LTO",
    "SWIFT_OBJC_INTEROP_MODE",
    "SWIFT_OPTIMIZATION_LEVEL",
    "SWIFT_STRICT_CONCURRENCY",
];

/// Families the engine handles by prefix (`SWIFT_UPCOMING_FEATURE_*` become
/// `-enable-upcoming-feature` flags).
const MODELED_PREFIXES: &[&str] = &["SWIFT_UPCOMING_FEATURE_"];

/// Settings that only change which diagnostics the compiler prints, not what it produces. The
/// engine does not reproduce Xcode's warning set; it does not need to for a correct product.
const DIAGNOSTIC_PREFIXES: &[&str] = &["CLANG_WARN_", "GCC_WARN_", "CLANG_ANALYZER_"];
const DIAGNOSTIC_SETTINGS: &[&str] = &[
    "GCC_TREAT_WARNINGS_AS_ERRORS",
    "SWIFT_TREAT_WARNINGS_AS_ERRORS",
    "SWIFT_SUPPRESS_WARNINGS",
    "GCC_WARN_INHIBIT_ALL_WARNINGS",
    "WARNING_CFLAGS",
    "CLANG_TIDY_BUGPRONE_ASSERT_SIDE_EFFECT",
    "CLANG_TIDY_BUGPRONE_INFINITE_LOOP",
    "CLANG_TIDY_MISC_REDUNDANT_EXPRESSION",
];

/// How the engine treats one setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingClass {
    Modeled,
    DiagnosticsOnly,
    Unmodeled,
}

pub(crate) fn classify_setting(name: &str) -> SettingClass {
    if MODELED_SETTINGS.contains(&name) || MODELED_PREFIXES.iter().any(|p| name.starts_with(p)) {
        SettingClass::Modeled
    } else if DIAGNOSTIC_SETTINGS.contains(&name)
        || DIAGNOSTIC_PREFIXES.iter().any(|p| name.starts_with(p))
    {
        SettingClass::DiagnosticsOnly
    } else {
        SettingClass::Unmodeled
    }
}

/// Settings that reach an option only through its default (`SWIFT_ENABLE_LIBRARY_EVOLUTION =
/// $(BUILD_LIBRARY_FOR_DISTRIBUTION)`) and that the engine reads itself.
const INDIRECTLY_MODELED: &[&str] = &[
    "APPLICATION_EXTENSION_API_ONLY",
    "CURRENT_ARCH",
    "DEBUG_INFORMATION_FORMAT",
    "LD_ENTRY_POINT",
    "MAKE_MERGEABLE",
    // Also the default of OTHER_LDRFLAGS, which only master-object links read.
    "OTHER_LDFLAGS",
    "PRODUCT_MODULE_NAME",
    "SWIFT_APPROACHABLE_CONCURRENCY",
];

/// Such settings that change only diagnostics, indexing or debug info, not the product.
const INDIRECT_NO_PRODUCT_EFFECT: &[&str] = &[
    "CLANG_ANALYZER_MALLOC",
    "CLANG_ENABLE_MODULE_DEBUGGING",
    "COLOR_DIAGNOSTICS",
    "INDEX_ENABLE_DATA_STORE",
    "INDEX_STORE_COMPRESS",
    "INDEX_STORE_ONLY_PROJECT_FILES",
];

/// Defaults of such settings when they are not `NO` or empty.
const INDIRECT_DEFAULTS: &[(&str, &str)] = &[
    ("LINK_OBJC_RUNTIME", "YES"),
    ("LINK_WITH_STANDARD_LIBRARIES", "YES"),
];

/// A setting's value with a leading `$(inherited)` and quotes removed; `None` when empty.
pub(super) fn own_value<'a>(target: &'a ResolvedPbxTarget, name: &str) -> Option<&'a str> {
    let raw = target.build_settings.get(name)?;
    let value = raw.trim().trim_matches('"').trim();
    let value = value.strip_prefix("$(inherited)").unwrap_or(value).trim();
    (!value.is_empty()).then_some(value)
}

/// `(name, value)` of every command-line setting `target` sets to a non-default value that the
/// engine does not model. An option whose default is an expression (`$(...)`) counts as set
/// whenever the target gives it a value. An option the target leaves alone whose default is one
/// other setting (`$(BUILD_LIBRARY_FOR_DISTRIBUTION)`) takes that setting's value, so the other
/// setting is reported when it is set to a non-default value the engine does not read.
pub(crate) fn unmodeled_settings(target: &ResolvedPbxTarget) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (name, default, _tool) in TOOL_OPTIONS {
        if classify_setting(name) != SettingClass::Unmodeled {
            continue;
        }
        let Some(value) = own_value(target, name) else {
            if let Some(source) = indirect_source(default)
                && let Some(value) = indirect_value(target, source)
                && !out.iter().any(|(n, _)| n == source)
            {
                out.push((source.to_string(), value.to_string()));
            }
            continue;
        };
        if !default.contains("$(") && value.eq_ignore_ascii_case(default.trim()) {
            continue;
        }
        out.push(((*name).to_string(), value.to_string()));
    }
    out
}

/// `X` when `default` is exactly `$(X)`.
fn indirect_source(default: &str) -> Option<&str> {
    let inner = default.trim().strip_prefix("$(")?.strip_suffix(')')?;
    inner
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        .then_some(inner)
}

/// The value of `source` when it changes the product and the engine does not reproduce it.
fn indirect_value<'a>(target: &'a ResolvedPbxTarget, source: &str) -> Option<&'a str> {
    if classify_setting(source) != SettingClass::Unmodeled
        || INDIRECTLY_MODELED.contains(&source)
        || INDIRECT_NO_PRODUCT_EFFECT.contains(&source)
        || TOOL_OPTIONS.iter().any(|(n, _, _)| *n == source)
    {
        return None;
    }
    let value = own_value(target, source)?;
    let default = INDIRECT_DEFAULTS
        .iter()
        .find(|(n, _)| *n == source)
        .map_or("NO", |(_, d)| d);
    (!value.eq_ignore_ascii_case(default)).then_some(value)
}

/// Settings outside the compiler and linker specifications that change the product, checked
/// only where they apply. `None` when `target` is fine.
fn unmodeled_product_settings(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Vec<(String, String)> {
    let get = |k: &str| {
        target
            .build_settings
            .get(k)
            .map(|v| v.trim().trim_matches('"').trim())
            .map(|v| {
                v.strip_prefix("$(inherited)")
                    .unwrap_or(v)
                    .trim()
                    .to_string()
            })
            .filter(|v| !v.is_empty())
    };
    let yes = |k: &str| get(k).is_some_and(|v| v.eq_ignore_ascii_case("YES"));
    let mut out = Vec::new();
    let mut flag = |k: &str, v: String| out.push((k.to_string(), v));
    if platform == ApplePlatform::MacOs {
        // The engine signs macOS products without App Sandbox entitlements or the hardened
        // runtime flag.
        for k in ["ENABLE_APP_SANDBOX", "ENABLE_HARDENED_RUNTIME"] {
            if yes(k) {
                flag(k, "YES".into());
            }
        }
    }
    if platform == ApplePlatform::Ios {
        // Device signing takes entitlements from the profile; turning off Xcode's base
        // entitlement injection (get-task-allow, ...) is not reproduced.
        if get("CODE_SIGN_INJECT_BASE_ENTITLEMENTS").is_some_and(|v| v.eq_ignore_ascii_case("NO")) {
            flag("CODE_SIGN_INJECT_BASE_ENTITLEMENTS", "NO".into());
        }
    }
    // The engine compiles every source file in the build phase and builds the active
    // architecture.
    for k in ["EXCLUDED_SOURCE_FILE_NAMES", "INCLUDED_SOURCE_FILE_NAMES"] {
        if let Some(v) = get(k) {
            flag(k, v);
        }
    }
    if let Some(v) = get("EXCLUDED_ARCHS").filter(|v| {
        v.split_whitespace()
            .any(|a| a.starts_with("arm64") || a == "x86_64")
    }) {
        flag("EXCLUDED_ARCHS", v);
    }
    if yes("INFOPLIST_PREPROCESS") {
        flag("INFOPLIST_PREPROCESS", "YES".into());
    }
    // The engine generates Swift for Core ML models (or skips codegen when set to None) and
    // generates Swift for Intents definitions.
    let swift_or_auto =
        |v: &str| v.eq_ignore_ascii_case("swift") || v.eq_ignore_ascii_case("automatic");
    let coreml_modeled = |v: &str| swift_or_auto(v) || v.eq_ignore_ascii_case("none");
    if !target.ml_models.is_empty()
        && let Some(v) = get("COREML_CODEGEN_LANGUAGE").filter(|v| !coreml_modeled(v))
    {
        flag("COREML_CODEGEN_LANGUAGE", v);
    }
    if !target.intent_definitions.is_empty()
        && let Some(v) = get("INTENTS_CODEGEN_LANGUAGE").filter(|v| !swift_or_auto(v))
    {
        flag("INTENTS_CODEGEN_LANGUAGE", v);
    }
    if !target.metal_sources.is_empty() {
        for k in [
            "MTL_HEADER_SEARCH_PATHS",
            "MTL_PREPROCESSOR_DEFINITIONS",
            "MTL_LANGUAGE_REVISION",
            "OTHER_METAL_FLAGS",
        ] {
            if let Some(v) = get(k) {
                flag(k, v);
            }
        }
        // `metal` compiles with fast math unless told otherwise; only NO changes the output.
        if get("MTL_FAST_MATH").is_some_and(|v| v.eq_ignore_ascii_case("NO")) {
            flag("MTL_FAST_MATH", "NO".into());
        }
    }
    // The engine turns SWIFT_UPCOMING_FEATURE_* = YES into -enable-upcoming-feature; the
    // MIGRATE mode (`-enable-upcoming-feature X:migrate`) is not reproduced.
    for (k, v) in &target.build_settings {
        if k.starts_with("SWIFT_UPCOMING_FEATURE_") && v.trim().eq_ignore_ascii_case("MIGRATE") {
            flag(k, "MIGRATE".into());
        }
    }
    out
}

/// Target shapes the engine does not lay out or package the way Xcode does yet; each is an
/// unsupported input so `--engine auto` falls back instead of producing a different bundle.
fn structural_issues(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Vec<(&'static str, String)> {
    let kind = ProductKind::from_identifier(&target.product_type);
    let mut out = Vec::new();
    if platform == ApplePlatform::MacOs
        && matches!(
            kind,
            Some(
                ProductKind::AppExtension
                    | ProductKind::ExtensionKitExtension
                    | ProductKind::MessagesExtension
                    | ProductKind::StickerPack
                    | ProductKind::Framework
                    | ProductKind::StaticFramework
            )
        )
    {
        out.push((
            "macos-bundle-layout",
            format!(
                "{} on macOS needs the Contents/ (and Versions/A for frameworks) layout",
                target.product_type
            ),
        ));
    }
    let sdk = target
        .build_settings
        .get("SDKROOT")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if kind == Some(ProductKind::WatchKit2Extension)
        || (kind == Some(ProductKind::Bundle) && sdk.starts_with("watch"))
    {
        out.push((
            "watch-target",
            format!("{} inside a watch app", target.product_type),
        ));
    }
    if platform == ApplePlatform::Ios && kind == Some(ProductKind::AppClip) {
        out.push((
            "app-clip-device",
            "App Clip device build (default entitlement com.apple.developer.on-demand-install-capable is not injected)"
                .to_string(),
        ));
    }
    out
}

/// Mergeable libraries and merged binaries: Xcode merges them in Release and, in Debug, links the
/// app against `ReexportedBinaries/` copies with a stub left in `Frameworks/`; the engine
/// reproduces neither, so the whole build falls back (the issue names the app, which cannot be
/// delegated).
pub(crate) fn merge_inputs(
    app_target: &ResolvedPbxTarget,
    targets: &[&ResolvedPbxTarget],
) -> Vec<UnsupportedInput> {
    let setting_is = |t: &ResolvedPbxTarget, k: &str, vals: &[&str]| {
        t.build_settings
            .get(k)
            .is_some_and(|v| vals.iter().any(|x| v.trim().eq_ignore_ascii_case(x)))
    };
    let mergeable: Vec<&str> = targets
        .iter()
        .filter(|t| setting_is(t, "MERGEABLE_LIBRARY", &["YES"]))
        .map(|t| t.name.as_str())
        .collect();
    let merges = setting_is(app_target, "MERGED_BINARY_TYPE", &["automatic", "manual"]);
    if mergeable.is_empty() && !merges {
        return Vec::new();
    }
    let what = if mergeable.is_empty() {
        "MERGED_BINARY_TYPE merges dependencies".to_string()
    } else {
        format!("mergeable libraries: {}", mergeable.join(", "))
    };
    vec![UnsupportedInput::new(
        "mergeable-library",
        Some(&app_target.name),
        what,
    )]
}

/// Structural issues and unmodeled product settings of each target as unsupported inputs.
pub(crate) fn platform_inputs<'a>(
    targets: impl IntoIterator<Item = &'a ResolvedPbxTarget>,
    platform: ApplePlatform,
) -> Vec<UnsupportedInput> {
    let mut out = Vec::new();
    for t in targets {
        for (cat, item) in structural_issues(t, platform) {
            out.push(UnsupportedInput::new(cat, Some(&t.name), item));
        }
        for (name, value) in unmodeled_product_settings(t, platform) {
            out.push(UnsupportedInput::new(
                "unmodeled-setting",
                Some(&t.name),
                format!("{name} = {value}"),
            ));
        }
    }
    out
}

/// [`unmodeled_settings`] of each target as `unmodeled-setting` unsupported inputs.
pub(crate) fn unmodeled_setting_inputs<'a>(
    targets: impl IntoIterator<Item = &'a ResolvedPbxTarget>,
) -> Vec<UnsupportedInput> {
    let mut out = Vec::new();
    for t in targets {
        for (name, value) in unmodeled_settings(t) {
            out.push(UnsupportedInput::new(
                "unmodeled-setting",
                Some(&t.name),
                format!("{name} = {value}"),
            ));
        }
    }
    out
}

#[cfg(test)]
#[path = "eligibility_tests.rs"]
mod tests;
