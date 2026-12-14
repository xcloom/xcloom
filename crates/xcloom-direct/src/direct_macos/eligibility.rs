//! Which compiler, linker, asset-catalog and Metal build settings the Direct engine reproduces.
//!
//! Xcode's Swift, Clang, Ld, Libtool, AssetCatalogCompiler, MetalCompiler and MetalLinker
//! specifications list every build setting that changes a command line
//! ([`crate::product_spec::tool_options`], generated from the installed Xcode). A target that sets
//! one of them to a value other than its default, when the engine neither models the setting nor
//! can ignore it, is reported as an `unmodeled-setting` unsupported input: `--engine auto` then
//! builds with xcodebuild (or delegates that target) instead of producing a bundle that silently
//! differs. The table is regenerated per Xcode build; until then, settings a different active
//! Xcode added, dropped, re-defaulted, moved or remapped reach a target through
//! [`spec_drift_inputs`] (`xcode-spec-drift`).

use super::setting_registry;
use crate::pbxproj_build::platform_family::PlatformFamily;
use crate::pbxproj_build::setting_values;
use crate::pbxproj_build::{split_shell_words, ResolvedPbxTarget};
use crate::product_spec::condition::any_condition_active;
use crate::product_spec::live::{ActiveXcodeSpecs, BlockDrift, OptionDrift, ToolOptionDrift};
use crate::product_spec::tool_options::{TOOL_OPTIONS, TOOL_OPTIONS_XCODE_BUILD};
use crate::product_spec::ProductKind;
use crate::unsupported::UnsupportedInput;
use std::collections::BTreeSet;
use xcloom_core::config::ApplePlatform;

/// Resolve the effective Apple platform for `target` inside a build targeting `build_platform`.
///
/// Embedded companion targets (for example a watchOS companion target with `SDKROOT = watchos` or
/// `ProductKind::WatchApp2` inside an iOS app build) compile against their own platform domain
/// rather than the top-level app's build platform.
pub(crate) fn effective_target_platform(
    target: &ResolvedPbxTarget,
    build_platform: ApplePlatform,
) -> ApplePlatform {
    let family_to_platform = |fam: PlatformFamily, explicit_sim: bool| match fam {
        PlatformFamily::Ios => {
            if explicit_sim || build_platform == ApplePlatform::IosSimulator {
                ApplePlatform::IosSimulator
            } else {
                ApplePlatform::Ios
            }
        }
        PlatformFamily::MacOs => ApplePlatform::MacOs,
        PlatformFamily::WatchOs => ApplePlatform::WatchOs,
        PlatformFamily::TvOs => ApplePlatform::TvOs,
        PlatformFamily::VisionOs => ApplePlatform::VisionOs,
    };
    if let Some(sdk) = target
        .build_settings
        .get("SDKROOT")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
        && let Some(fam) = PlatformFamily::from_platform_token(sdk)
    {
        return family_to_platform(fam, sdk.to_ascii_lowercase().contains("simulator"));
    }
    if let Some(sp) = target.build_settings.get("SUPPORTED_PLATFORMS") {
        let mut fams = Vec::new();
        for tok in split_shell_words(sp) {
            if let Some(fam) = PlatformFamily::from_platform_token(&tok)
                && !fams.contains(&fam)
            {
                fams.push(fam);
            }
        }
        if let [only] = fams[..] {
            return family_to_platform(only, false);
        }
    }
    match ProductKind::from_identifier(&target.product_type) {
        Some(ProductKind::WatchApp2 | ProductKind::WatchKit2Extension) => ApplePlatform::WatchOs,
        Some(ProductKind::TvAppExtension | ProductKind::TvBroadcastExtension) => {
            ApplePlatform::TvOs
        }
        _ => build_platform,
    }
}

/// Whether `target` links under Xcode's `embedded-simulator` domain (`Embedded-Simulator.xcspec`),
/// taking the target's own `SDKROOT` into account (e.g. a macOS helper inside an iOS Simulator
/// build does NOT link under `embedded-simulator`, whereas an iOS or watchOS companion target in
/// an iOS Simulator build or an explicit `*simulator` `SDKROOT` does).
pub(crate) fn is_embedded_simulator_target(
    target: &ResolvedPbxTarget,
    build_platform: ApplePlatform,
) -> bool {
    let eff = effective_target_platform(target, build_platform);
    if eff == ApplePlatform::MacOs {
        return false;
    }
    if let Some(sdk) = target
        .build_settings
        .get("SDKROOT")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
        && sdk.to_ascii_lowercase().contains("simulator")
    {
        return true;
    }
    build_platform == ApplePlatform::IosSimulator
}

/// Default of a setting that reaches an option only through its default, on `platform`.
///
/// Matches Xcode's platform defaults (`MacOSX.platform/Info.plist` sets `COMPRESS_PNG_FILES = NO`
/// while embedded platforms default to `YES` from `CopyPNGFile.xcspec`, matching
/// `resources::compile_xcassets`).
fn indirect_default(source: &str, platform: ApplePlatform) -> &'static str {
    match source {
        "COMPRESS_PNG_FILES" => {
            if platform == ApplePlatform::MacOs {
                "NO"
            } else {
                "YES"
            }
        }
        "LINK_OBJC_RUNTIME" | "LINK_WITH_STANDARD_LIBRARIES" => "YES",
        _ => "NO",
    }
}

/// Explicit allowlist of `.xcspec` `Condition` variables whose unset default is verified to match
/// Xcode and is never overridden by XcodeGen `SettingPresets` or the Direct engine's own defaults.
///
/// Any variable outside this allowlist (for example `CLANG_ENABLE_MODULES`,
/// `CLANG_CXX_LANGUAGE_STANDARD`, `GCC_OPTIMIZATION_LEVEL`, `MTL_ENABLE_DEBUG_INFO`,
/// `DEFINES_MODULE`, `ENABLE_CODE_COVERAGE`, `LINKER_DRIVER`, `EFFECTIVE_SWIFT_VERSION`, or
/// `variant`) returns `None` when unset so `Condition` evaluation fails closed (`Unknown` ->
/// active) instead of suppressing an active flag under XcodeGen or Direct defaults.
fn safe_unset_condition_default(var: &str) -> Option<&'static str> {
    match var {
        "CLANG_ADDRESS_SANITIZER" | "SWIFT_ADDRESS_SANITIZER" => {
            Some("$(ENABLE_ADDRESS_SANITIZER)")
        }
        "CLANG_UNDEFINED_BEHAVIOR_SANITIZER" => Some("$(ENABLE_UNDEFINED_BEHAVIOR_SANITIZER)"),
        "CLANG_LIBFUZZER" => Some("$(ENABLE_LIBFUZZER)"),
        "CLANG_ENABLE_BOUNDS_SAFETY" => Some("$(ENABLE_C_BOUNDS_SAFETY)"),
        "ENABLE_ADDRESS_SANITIZER"
        | "ENABLE_UNDEFINED_BEHAVIOR_SANITIZER"
        | "CLANG_UNDEFINED_BEHAVIOR_SANITIZER_TRAP_ON_SECURITY_ISSUES"
        | "ENABLE_THREAD_SANITIZER"
        | "ENABLE_SCUDO_SANITIZER"
        | "ENABLE_MEMORY_TAGGING_ADDRESS_SANITIZER"
        | "ENABLE_SANITIZER_COVERAGE"
        | "ENABLE_LIBFUZZER"
        | "ENABLE_C_BOUNDS_SAFETY"
        | "CLANG_ENABLE_BOUNDS_ATTRIBUTES"
        | "CLANG_COVERAGE_MAPPING"
        | "BUILD_ACTIVE_RESOURCES_ONLY"
        | "SEPARATE_SYMBOL_EDIT" => Some("NO"),
        _ => None,
    }
}

/// Resolve a build setting referenced by a `.xcspec` `Condition` expression for `target`, failing
/// closed (`None`) on any cycle, unresolved `$(...)`, or unset/empty variable outside
/// [`safe_unset_condition_default`].
fn resolve_condition_var(
    var: &str,
    target: &ResolvedPbxTarget,
    depth: usize,
    visiting: &mut BTreeSet<String>,
) -> Option<String> {
    if depth >= 8 || !visiting.insert(var.to_string()) {
        return None;
    }
    let result = (|| {
        // `target.build_settings` stores already-evaluated values where `KEY = $(inherited)` with
        // nothing below it collapses to `""`. Treat only non-empty evaluated values as explicit
        // bindings; empty or unset keys consult `safe_unset_condition_default` and fail closed
        // (`None` -> `TriBool::Unknown` -> active) for every variable outside the allowlist so an
        // evaluated `$(inherited)` can never masquerade as `NO` and hide an active flag under
        // XcodeGen SettingPresets or Direct Engine defaults.
        if let Some(val) = own_value(target, var) {
            return (!setting_values::has_unresolved(&val)).then_some(val);
        }
        let default = safe_unset_condition_default(var)?;
        if let Some(src) = indirect_source(default) {
            return resolve_condition_var(src, target, depth + 1, visiting);
        }
        Some(default.to_string())
    })();
    visiting.remove(var);
    result
}

/// Whether at least one command-line-affecting definition of an option with `conditions` may be
/// active for `target`. Fails closed (`true`) when any condition is unknown.
pub(crate) fn option_conditions_active(conditions: &[&str], target: &ResolvedPbxTarget) -> bool {
    any_condition_active(conditions, &|var| {
        let mut visiting = BTreeSet::new();
        resolve_condition_var(var, target, 0, &mut visiting)
    })
}

/// A setting's value as its tool reads it (`setting_values::scalar`); `None` when unset or
/// empty.
pub(super) fn own_value(target: &ResolvedPbxTarget, name: &str) -> Option<String> {
    setting_values::scalar(&target.build_settings, name)
}

/// `(name, value)` of every active command-line setting `target` sets to a non-default value that
/// the engine does not model on `platform`. Options whose `.xcspec` `Condition` expressions ALL
/// provably evaluate to `false` (for example `CLANG_ADDRESS_SANITIZER_CONTAINER_OVERFLOW` when
/// Address Sanitizer is off) emit no compiler or linker flags and are skipped; any unknown or
/// unevaluable condition fails closed and stays active. An option whose default is an expression
/// (`$(...)`) counts as set whenever the target gives it a value. An option the target leaves
/// alone whose default is one other setting (`$(BUILD_LIBRARY_FOR_DISTRIBUTION)`) takes that
/// setting's value, so the other setting is reported when it is set to a non-default value the
/// engine does not read.
pub(crate) fn unmodeled_settings_for_platform(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (name, default, _tool, _rule_hash, conditions) in TOOL_OPTIONS {
        if setting_registry::lookup(name).is_some() {
            continue;
        }
        let Some(value) = own_value(target, name) else {
            if let Some(source) = indirect_source(default)
                && let Some(value) = indirect_value(target, source, platform)
                && (conditions.is_empty() || option_conditions_active(conditions, target))
                && !out.iter().any(|(n, _)| n == source)
            {
                out.push((source.to_string(), value.to_string()));
            }
            continue;
        };
        if is_literal_default(&value, default) {
            continue;
        }
        if !conditions.is_empty() && !option_conditions_active(conditions, target) {
            continue;
        }
        out.push(((*name).to_string(), value.to_string()));
    }
    out.sort();
    out
}

#[cfg(test)]
pub(crate) fn unmodeled_settings(target: &ResolvedPbxTarget) -> Vec<(String, String)> {
    unmodeled_settings_for_platform(target, ApplePlatform::IosSimulator)
}

/// `X` when `default` is exactly `$(X)`.
fn indirect_source(default: &str) -> Option<&str> {
    let inner = default.trim().strip_prefix("$(")?.strip_suffix(')')?;
    inner
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        .then_some(inner)
}

/// The value of `source` when it changes the product on `platform` and the engine does not
/// reproduce it.
fn indirect_value(
    target: &ResolvedPbxTarget,
    source: &str,
    platform: ApplePlatform,
) -> Option<String> {
    if setting_registry::lookup(source).is_some()
        || TOOL_OPTIONS.iter().any(|(n, _, _, _, _)| *n == source)
    {
        return None;
    }
    let value = own_value(target, source)?;
    let default = indirect_default(source, platform);
    (!value.eq_ignore_ascii_case(default)).then_some(value)
}

/// Trust and toolchain context shared by Direct Engine eligibility & setting-owner checks.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct EligibilityContext<'a> {
    pub(crate) untrusted_source_build: bool,
    pub(crate) developer_dir: Option<&'a std::path::Path>,
}

/// Values the owners of the registered settings (see `setting_registry`) cannot reproduce for
/// `target` on `platform`.
fn unmodeled_product_settings(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
    ctx: EligibilityContext<'_>,
) -> Vec<(String, String)> {
    setting_registry::Owner::ALL
        .iter()
        .flat_map(|o| o.issues_with_context(target, platform, ctx))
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

/// Positive-evidence `(platform × ProductKind)` check backed by [`crate::product_spec::capability`].
fn structural_issues(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Vec<(&'static str, String)> {
    use crate::product_spec::capability::{capability_for_platform, Capability, Engine};
    use ApplePlatform::*;
    use ProductKind::*;
    let Some(kind) = ProductKind::from_identifier(&target.product_type) else {
        return Vec::new();
    };
    if super::signing::target_embeds_simulator_entitlements(target, platform)
        && (target.code_sign_entitlements.is_some() || target.inline_entitlements.is_some())
        && let Err(issue) = super::signing::simulator_explicit_entitlements(target)
    {
        return vec![("simulator-signature-entitlement", issue.to_owned())];
    }
    let eff_plat = effective_target_platform(target, platform);
    if kind == WatchKit2Extension || (kind == Bundle && eff_plat == WatchOs) {
        return vec![(
            "watch-target",
            format!("{} inside a watch app", target.product_type),
        )];
    }
    if platform == Ios && kind == AppClip {
        return vec![(
            "app-clip-device",
            "App Clip device build (default entitlement com.apple.developer.on-demand-install-capable is not injected)"
                .to_string(),
        )];
    }
    if eff_plat == MacOs
        && matches!(
            kind,
            AppExtension
                | ExtensionKitExtension
                | IntentsServiceExtension
                | MessagesApp
                | MessagesExtension
                | StickerPack
                | Framework
                | StaticFramework
                | Bundle
                | XpcService
                | UiTestBundle
        )
    {
        return vec![(
            "macos-bundle-layout",
            format!(
                "{} on macOS needs the Contents/ (and Versions/A for frameworks) layout",
                target.product_type
            ),
        )];
    }
    let watch_host_ok = kind != WatchApp2 || matches!(platform, IosSimulator | Ios | WatchOs);
    if watch_host_ok
        && capability_for_platform(kind, eff_plat, Engine::Direct) == Capability::Supported
    {
        Vec::new()
    } else {
        vec![(
            "unsupported-platform-product",
            format!(
                "{} is not proved on {}",
                target.product_type,
                eff_plat.as_str()
            ),
        )]
    }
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

/// Structural issues and unmodeled product settings of each target as unsupported inputs,
/// passing `ctx` through to setting owners (`untrusted_source_build` gates env probing and
/// `developer_dir` scopes Layer A rule lookup).
pub(crate) fn platform_inputs_with_context<'a>(
    targets: impl IntoIterator<Item = &'a ResolvedPbxTarget>,
    platform: ApplePlatform,
    ctx: EligibilityContext<'_>,
) -> Vec<UnsupportedInput> {
    let mut out = Vec::new();
    for t in targets {
        for (cat, item) in structural_issues(t, platform) {
            out.push(UnsupportedInput::new(cat, Some(&t.name), item));
        }
        for (name, value) in unmodeled_product_settings(t, platform, ctx) {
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
pub(crate) fn platform_inputs<'a>(
    targets: impl IntoIterator<Item = &'a ResolvedPbxTarget>,
    platform: ApplePlatform,
) -> Vec<UnsupportedInput> {
    platform_inputs_with_context(targets, platform, EligibilityContext::default())
}

/// Differences between the active Xcode's compiler and linker specifications and
/// [`TOOL_OPTIONS`] (see [`crate::product_spec::live`]) that reach a target, as
/// `xcode-spec-drift` unsupported inputs naming the setting and both Xcode builds. Settings
/// registered as having no product effect are skipped. A target that sets an option is reached
/// by [`set_option_drift`]; one that leaves it unset gets the active Xcode's default, so a
/// difference in that default ([`unset_option_drift`]) is one project-level input. When no active
/// Xcode is found or its specifications cannot be read, one project-level `xcode-spec-drift`
/// input is emitted so Layer A evaluation fails closed once at project scope.
pub(crate) fn spec_drift_inputs<'a>(
    targets: impl IntoIterator<Item = &'a ResolvedPbxTarget>,
    specs: &ActiveXcodeSpecs,
) -> Vec<UnsupportedInput> {
    let (xcode_build, drift, spec_block_drift) = match specs {
        ActiveXcodeSpecs::NoXcode => {
            return vec![UnsupportedInput::new(
                "xcode-spec-drift",
                None,
                "certified Xcode .xcspec rules are unavailable: no active Xcode found",
            )];
        }
        #[cfg(any(test, feature = "test-support"))]
        ActiveXcodeSpecs::TestAssumeMatched => return Vec::new(),
        ActiveXcodeSpecs::Unreadable {
            xcode_build,
            reason,
        } => {
            return vec![UnsupportedInput::new(
                "xcode-spec-drift",
                None,
                format!(
                    "cannot read the compiler, linker, asset-catalog, Metal, domain-extension, and build-system default specifications of Xcode {xcode_build}: {reason}"
                ),
            )];
        }
        ActiveXcodeSpecs::Compared {
            xcode_build,
            drift,
            spec_block_drift,
            ..
        } => (xcode_build.as_str(), drift, spec_block_drift),
    };
    let targets: Vec<&ResolvedPbxTarget> = targets.into_iter().collect();
    let mut out = Vec::new();
    for d in drift {
        if setting_registry::lookup(&d.name) == Some(setting_registry::Handling::NoProductEffect) {
            continue;
        }
        let mut left_unset = false;
        for t in &targets {
            let Some(value) = own_value(t, &d.name) else {
                left_unset = true;
                continue;
            };
            if let Some(why) = set_option_drift(d, &value, xcode_build) {
                out.push(UnsupportedInput::new(
                    "xcode-spec-drift",
                    Some(&t.name),
                    format!("{} = {value}: {why}", d.name),
                ));
            }
        }
        if left_unset && let Some(why) = unset_option_drift(d, xcode_build) {
            out.push(UnsupportedInput::new(
                "xcode-spec-drift",
                None,
                format!("{} (unset): {why}", d.name),
            ));
        }
    }
    for b in spec_block_drift {
        let why = match &b.drift {
            BlockDrift::Added => format!(
                "specification block declared by Xcode {xcode_build} ({}) but not by Xcode {TOOL_OPTIONS_XCODE_BUILD}",
                b.tool
            ),
            BlockDrift::Removed => format!(
                "specification block no longer declared by Xcode {xcode_build} ({} in Xcode {TOOL_OPTIONS_XCODE_BUILD})",
                b.tool
            ),
            BlockDrift::Changed {
                table_header_hash,
                live_header_hash,
            } => format!(
                "specification template changed ({}, header `{table_header_hash}` in Xcode {TOOL_OPTIONS_XCODE_BUILD} vs `{live_header_hash}` in Xcode {xcode_build})",
                b.tool
            ),
        };
        let label = if b.domain.is_empty() {
            format!("{} ({})", b.tool, b.identifier)
        } else {
            format!("{} ({}, domain `{}`)", b.tool, b.identifier, b.domain)
        };
        out.push(UnsupportedInput::new(
            "xcode-spec-drift",
            None,
            format!("{label}: {why}"),
        ));
    }
    out
}

/// Whether `value` is the literal default `default` (an expression default is never matched).
fn is_literal_default(value: &str, default: &str) -> bool {
    !default.contains("$(") && !default.contains("${") && value.eq_ignore_ascii_case(default.trim())
}

/// Why drift `d` changes the product of a target that sets the option to `value` (never empty):
/// an option the table lacks or the active Xcode dropped, whatever the value, since one Xcode
/// turns it into arguments and the engine follows the other (a set literal default is no
/// exception: Xcode passes it as it does when the option is unset, see [`unset_option_drift`]);
/// an option that moved to another tool or whose command-line rule closure changed; or, for an
/// option the engine does not model, a value the table check accepts as the default that is not
/// the active Xcode's default, or any value when the active Xcode's default is an expression the
/// engine cannot compare. Other values of a re-defaulted option are either modeled by the engine
/// or reported by [`unmodeled_settings`].
fn set_option_drift(d: &ToolOptionDrift, value: &str, xcode_build: &str) -> Option<String> {
    match &d.drift {
        OptionDrift::Added { default } => Some(format!(
            "declared by Xcode {xcode_build} ({}, default `{default}`) but not by Xcode {TOOL_OPTIONS_XCODE_BUILD}, which the engine follows",
            d.tool
        )),
        OptionDrift::Removed { .. } => Some(format!(
            "no longer declared by Xcode {xcode_build} ({} in Xcode {TOOL_OPTIONS_XCODE_BUILD})",
            d.tool
        )),
        OptionDrift::Changed { table_tool, .. } if *table_tool != d.tool => Some(format!(
            "moved from {table_tool} (Xcode {TOOL_OPTIONS_XCODE_BUILD}) to {} in Xcode {xcode_build}",
            d.tool
        )),
        OptionDrift::Changed {
            table_rule_hash,
            live_rule_hash,
            ..
        } if table_rule_hash != live_rule_hash => Some(format!(
            "command-line mapping changed ({}, rule `{table_rule_hash}` in Xcode {TOOL_OPTIONS_XCODE_BUILD} vs `{live_rule_hash}` in Xcode {xcode_build})",
            d.tool
        )),
        OptionDrift::Changed {
            table_default,
            live_default,
            ..
        } if setting_registry::lookup(&d.name).is_none() => {
            if is_literal_default(value, table_default) && !is_literal_default(value, live_default)
            {
                Some(format!(
                    "the default in Xcode {TOOL_OPTIONS_XCODE_BUILD} ({}), so the engine treats it as unset, but Xcode {xcode_build}'s default is `{live_default}`",
                    d.tool
                ))
            } else if live_default.contains("$(") || live_default.contains("${") {
                Some(format!(
                    "Xcode {xcode_build}'s default is the expression `{live_default}` ({}; `{table_default}` in Xcode {TOOL_OPTIONS_XCODE_BUILD}), which the engine does not evaluate",
                    d.tool
                ))
            } else {
                None
            }
        }
        OptionDrift::Changed { .. } => None,
    }
}

/// Why drift `d` changes the product of a target that leaves the option unset, which gets the
/// active Xcode's default: a re-defaulted, moved or remapped option, or a non-empty default the
/// table does not have (added) or the active Xcode no longer applies (removed).
fn unset_option_drift(d: &ToolOptionDrift, xcode_build: &str) -> Option<String> {
    match &d.drift {
        OptionDrift::Changed {
            table_default,
            live_default,
            table_tool,
            table_rule_hash,
            live_rule_hash,
        } => {
            let mut what = Vec::new();
            if table_default != live_default {
                what.push(format!(
                    "default changed from `{table_default}` (Xcode {TOOL_OPTIONS_XCODE_BUILD}) to `{live_default}` in Xcode {xcode_build}"
                ));
            }
            if *table_tool != d.tool {
                what.push(format!(
                    "moved from {table_tool} (Xcode {TOOL_OPTIONS_XCODE_BUILD}) to {} in Xcode {xcode_build}",
                    d.tool
                ));
            }
            if table_rule_hash != live_rule_hash {
                what.push(format!(
                    "command-line mapping changed ({}, rule `{table_rule_hash}` in Xcode {TOOL_OPTIONS_XCODE_BUILD} vs `{live_rule_hash}` in Xcode {xcode_build})",
                    d.tool
                ));
            }
            (!what.is_empty()).then(|| what.join("; "))
        }
        OptionDrift::Added { default } => (!default.trim().is_empty()).then(|| {
            format!(
                "declared by Xcode {xcode_build} ({}, default `{default}`) but not by Xcode {TOOL_OPTIONS_XCODE_BUILD}, which the engine follows",
                d.tool
            )
        }),
        OptionDrift::Removed { default } => (!default.trim().is_empty()).then(|| {
            format!(
                "default `{default}` in Xcode {TOOL_OPTIONS_XCODE_BUILD} ({}), no longer declared by Xcode {xcode_build}",
                d.tool
            )
        }),
    }
}

/// [`unmodeled_settings_for_platform`] of each target as `unmodeled-setting` unsupported inputs.
pub(crate) fn unmodeled_setting_inputs<'a>(
    targets: impl IntoIterator<Item = &'a ResolvedPbxTarget>,
    platform: ApplePlatform,
) -> Vec<UnsupportedInput> {
    let mut out = Vec::new();
    for t in targets {
        for (name, value) in unmodeled_settings_for_platform(t, platform) {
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
pub(crate) mod tests;
