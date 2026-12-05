//! Which compiler and linker build settings the Direct engine reproduces.
//!
//! Xcode's Swift, Clang, Ld and Libtool specifications list every build setting that changes a
//! command line ([`crate::product_spec::tool_options`], generated from the installed Xcode). A
//! target that sets one of them to a value other than its default, when the engine neither
//! models the setting nor can ignore it, is reported as an `unmodeled-setting` unsupported input:
//! `--engine auto` then builds with xcodebuild (or delegates that target) instead of producing a
//! bundle that silently differs. When a new Xcode adds a setting, it lands here as unmodeled.

use super::setting_registry;
use crate::pbxproj_build::setting_values;
use crate::pbxproj_build::ResolvedPbxTarget;
use crate::product_spec::tool_options::TOOL_OPTIONS;
use crate::product_spec::ProductKind;
use crate::unsupported::UnsupportedInput;
use xcloom_core::config::ApplePlatform;

/// Defaults of settings that reach an option only through its default, when they are not `NO`
/// or empty.
const INDIRECT_DEFAULTS: &[(&str, &str)] = &[
    ("LINK_OBJC_RUNTIME", "YES"),
    ("LINK_WITH_STANDARD_LIBRARIES", "YES"),
];

/// A setting's value as its tool reads it (`setting_values::scalar`); `None` when unset or
/// empty.
pub(super) fn own_value(target: &ResolvedPbxTarget, name: &str) -> Option<String> {
    setting_values::scalar(&target.build_settings, name)
}

/// `(name, value)` of every command-line setting `target` sets to a non-default value that the
/// engine does not model. An option whose default is an expression (`$(...)`) counts as set
/// whenever the target gives it a value. An option the target leaves alone whose default is one
/// other setting (`$(BUILD_LIBRARY_FOR_DISTRIBUTION)`) takes that setting's value, so the other
/// setting is reported when it is set to a non-default value the engine does not read.
pub(crate) fn unmodeled_settings(target: &ResolvedPbxTarget) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (name, default, _tool) in TOOL_OPTIONS {
        if setting_registry::lookup(name).is_some() {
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
fn indirect_value(target: &ResolvedPbxTarget, source: &str) -> Option<String> {
    if setting_registry::lookup(source).is_some()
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

/// Values the owners of the registered settings (see `setting_registry`) cannot reproduce for
/// `target` on `platform`.
fn unmodeled_product_settings(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Vec<(String, String)> {
    setting_registry::Owner::ALL
        .iter()
        .flat_map(|o| o.issues(target, platform))
        .collect()
}

/// `EXCLUDED_ARCHS` when it excludes `build_arch`, the one architecture the engine builds for the
/// target (entries are patterns: `arm64*`, `*`), or when an entry does not resolve. Excluding
/// other architectures (the common `EXCLUDED_ARCHS[sdk=iphonesimulator*] = x86_64`) changes
/// nothing the engine produces.
pub(crate) fn excluded_arch_issue(
    settings: &std::collections::BTreeMap<String, String>,
    build_arch: &str,
) -> Option<(String, String)> {
    let entries = setting_values::list(settings, "EXCLUDED_ARCHS");
    let hit = entries.iter().any(|a| {
        setting_values::has_unresolved(a)
            || globset::Glob::new(a)
                .map(|g| g.compile_matcher().is_match(build_arch))
                .unwrap_or(true)
    });
    hit.then(|| ("EXCLUDED_ARCHS".to_string(), entries.join(" ")))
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

/// Copy Files items of plain files are placed by the app bundle assembler only, so they are
/// supported on the applications (or App Clips) in `assembled_apps`: the app being built, or the
/// host app of the test bundle being built (`build_macos_direct` assembles it). On any other
/// target they would be dropped, so those targets fall back.
pub(crate) fn copy_files_inputs(
    assembled_apps: &[&ResolvedPbxTarget],
    targets: &[&ResolvedPbxTarget],
) -> Vec<UnsupportedInput> {
    let assembled = |t: &ResolvedPbxTarget| {
        assembled_apps.iter().any(|a| a.id == t.id)
            && matches!(
                ProductKind::from_identifier(&t.product_type),
                Some(ProductKind::Application | ProductKind::AppClip)
            )
    };
    targets
        .iter()
        .filter(|t| !assembled(t))
        .flat_map(|t| {
            t.copy_files.iter().map(|c| {
                UnsupportedInput::new(
                    "copy-files",
                    Some(&t.name),
                    format!(
                        "{} copied into '{}' of a {} target",
                        c.src.display(),
                        c.bundle_dir,
                        t.product_type
                    ),
                )
            })
        })
        .collect()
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
pub(super) mod tests;
