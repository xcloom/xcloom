//! Build-plan support checks shared by the Linux and macOS Direct builders.
//!
//! Xcode projects can contain inputs this builder cannot reproduce faithfully (Run Script
//! phases, Interface Builder files, Core Data models, Metal shaders, watch apps, CocoaPods,
//! ...). Silently skipping them produces an `.ipa` that installs but crashes or misbehaves.
//! Instead, the parser records every such input as an [`UnsupportedInput`]; the build plan
//! fails with [`UNSUPPORTED_INPUT_CODE`] listing all of them at once, unless the caller
//! explicitly allows a category (`--allow-unsupported <category>`), in which case the input
//! is left out of the bundle and a warning is printed and returned in the build result.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// Error code for a build plan that contains unsupported inputs.
pub const UNSUPPORTED_INPUT_CODE: &str = "XCLOOM-LINUX-UNSUPPORTED";

/// Typed error emitted when the native direct build/test engine hits an input or toolchain
/// capability it intentionally does not implement (such as an incompatible `.xcframework` slice,
/// missing `appintentsmetadataprocessor`, unseeded SwiftPM binary target, untrusted build-tool
/// plugin, or unsupported standalone `Package.swift` platform).
///
/// Under `--engine auto`, callers downcast via [`Self::find`] to route cleanly to `xcodebuild`
/// (or `swift test`) without matching arbitrary compiler diagnostics; under `--engine direct` or
/// `--untrusted-pr`, the error surfaces directly with its diagnostic message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectUnsupportedError {
    pub reason: String,
    prefixed: bool,
}

impl DirectUnsupportedError {
    /// Construct an error whose `Display` formats as `XCLOOM-DIRECT-UNSUPPORTED: <reason>`.
    pub fn prefixed(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            prefixed: true,
        }
    }

    /// Construct an error whose `Display` formats as `<reason>` verbatim.
    pub fn plain(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            prefixed: false,
        }
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for DirectUnsupportedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.prefixed {
            write!(f, "XCLOOM-DIRECT-UNSUPPORTED: {}", self.reason)
        } else {
            f.write_str(&self.reason)
        }
    }
}

impl std::error::Error for DirectUnsupportedError {}

/// Synthetic product type assigned to parsed `PBXAggregateTarget` entries.
pub const PRODUCT_TYPE_AGGREGATE: &str = "com.apple.product-type.aggregate";

pub use xcloom_core::parity_types::{FallbackAttribution, StructuredFallback};

/// Canonical metadata for one fallback or unsupported rule code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallbackRuleSpec {
    pub code: &'static str,
    pub category: &'static str,
    pub attribution: FallbackAttribution,
    pub owner_action: &'static str,
}

/// Category, description, PR attribution, and alternative for each kind of unsupported input.
/// `allowable == false` categories always fail (skipping them cannot produce a working app).
pub struct UnsupportedCategory {
    pub name: &'static str,
    pub allowable: bool,
    pub what: &'static str,
    pub remedy: &'static str,
    pub attribution: FallbackAttribution,
    pub owner_action: &'static str,
}

pub const UNSUPPORTED_CATEGORIES: &[UnsupportedCategory] = &[
    UnsupportedCategory {
        name: "run-script",
        allowable: true,
        what: "Run Script build phase (not executed by the Linux builder)",
        remedy: "run the script's work before building and commit or generate its outputs, or build on macOS",
        attribution: FallbackAttribution::AppRepoDocs,
        owner_action: "document or run repo-private script phases in the app repo outside untrusted/Linux builds",
    },
    UnsupportedCategory {
        name: "unmodeled-setting",
        allowable: true,
        what: "compiler or linker build setting set to a value the engine does not reproduce",
        remedy: "build with `--engine xcodebuild`, or remove the setting if the default is fine",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "model the Xcode build setting in xcloom-direct setting_registry and compiler flag builders",
    },
    UnsupportedCategory {
        name: "macos-bundle-layout",
        allowable: true,
        what: "macOS app extension or framework (the engine lays these out flat, not in Contents/ or Versions/A)",
        remedy: "build with `--engine xcodebuild`",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "implement versioned macOS Contents/ and Versions/A bundle assembly in xcloom-direct",
    },
    UnsupportedCategory {
        name: "watch-target",
        allowable: true,
        what: "WatchKit 2 extension or watch resource bundle (not built by the engine's watch slice)",
        remedy: "build with `--engine xcodebuild`, or move to a single-target watch app",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "add WatchKit 2 extension and watch resource bundle packaging in xcloom-direct",
    },
    UnsupportedCategory {
        name: "xcode-spec-drift",
        allowable: true,
        what: "build setting whose compiler, linker, asset-catalog, Metal, domain-extension, or build-system default specification in the active Xcode differs from the one the engine was built against",
        remedy: "build with `--engine xcodebuild`, or use an xcloom release that supports this Xcode build",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "regenerate xcloom-direct product_spec tool_options for the new Xcode build",
    },
    UnsupportedCategory {
        name: "on-demand-resources",
        allowable: true,
        what: "On-Demand Resources ASSET_TAGS on target resources (asset packs are not assembled)",
        remedy: "build with `--engine xcodebuild`, or set ENABLE_ON_DEMAND_RESOURCES = NO",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "implement On-Demand Resources asset pack assembly in xcloom-direct",
    },
    UnsupportedCategory {
        name: "synchronized-group-exception",
        allowable: true,
        what: "PBXFileSystemSynchronizedBuildFileExceptionSet field not modeled by the Direct engine (platformFiltersByRelativePath, attributesByRelativePath, or unrecognized reference-ID membershipExceptions)",
        remedy: "build with `--engine xcodebuild`",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "model the missing synchronized-group exception field in xcloom-direct pbxproj_build",
    },
    UnsupportedCategory {
        name: "xcodegen-spec",
        allowable: true,
        what: "unmodeled XcodeGen project.yml specification feature (include, schemeTemplates, targetTemplates, preGenCommand/postGenCommand, or unmodeled scheme property)",
        remedy: "build with `--engine xcodebuild` (via project_generator) or simplify project.yml",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "model the XcodeGen project.yml directive in xcloom-direct or configure project_generator in .xcloom.json",
    },
    UnsupportedCategory {
        name: "scheme-action",
        allowable: true,
        what: "scheme pre-action or post-action (the Direct engine does not run scheme actions), or a scheme file it cannot read or parse completely",
        remedy: "build with `--engine xcodebuild`, or move the script into a Run Script build phase",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "add scheme pre/post-action execution support in xcloom-direct or inspect the malformed .xcscheme",
    },
    UnsupportedCategory {
        name: "scheme-build-setting",
        allowable: true,
        what: "scheme BuildAction or LaunchAction setting the Direct engine does not reproduce (such as buildImplicitDependencies=\"NO\" or LaunchAction sanitizers)",
        remedy: "build with `--engine xcodebuild`, or adjust the scheme setting",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "model the scheme BuildAction/LaunchAction setting in xcloom-direct",
    },
    UnsupportedCategory {
        name: "test-plan",
        allowable: true,
        what: "test plan (.xctestplan) the scheme's Test action uses (the Direct test runner does not read test plans yet)",
        remedy: "test with `--engine xcodebuild`",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "model the unsupported .xctestplan option in xcloom-direct xctestplan",
    },
    UnsupportedCategory {
        name: "test-selection",
        allowable: true,
        what: "tests the scheme skips or selects (the Direct test runner would run every test of the bundle)",
        remedy: "test with `--engine xcodebuild`",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "model the unsupported test selection clause in xcloom-direct xctestplan",
    },
    UnsupportedCategory {
        name: "test-environment",
        allowable: true,
        what: "environment variables or launch arguments the scheme gives the test process (the Direct test runner does not pass them)",
        remedy: "test with `--engine xcodebuild`",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "model the unsupported test environment or launch argument expansion in xcloom-direct",
    },
    UnsupportedCategory {
        name: "test-option",
        allowable: true,
        what: "TestAction diagnostic, sanitizer, code coverage, locale, attachment, or unrecognized option (the Direct test runner does not reproduce it)",
        remedy: "test with `--engine xcodebuild`",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "model the unsupported TestAction option in xcloom-direct xcscheme/tests_build",
    },
    UnsupportedCategory {
        name: "mergeable-library",
        allowable: true,
        what: "mergeable library or merged binary (Xcode's merge and Debug re-export layout are not reproduced)",
        remedy: "build with `--engine xcodebuild`",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "implement mergeable library and ReexportedBinaries linking in xcloom-direct",
    },
    UnsupportedCategory {
        name: "simulator-signature-entitlement",
        allowable: false,
        what: "iOS Simulator entitlement that Direct cannot preserve in the code signature",
        remedy: "build with `--engine xcodebuild`",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "preserve simulator signature entitlements in xcloom-direct signing",
    },
    UnsupportedCategory {
        name: "app-clip-device",
        allowable: true,
        what: "App Clip in a device build (its default entitlement is not injected)",
        remedy: "build with `--engine xcodebuild`, or build for the simulator",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "inject App Clip device default entitlements in xcloom-direct signing",
    },
    UnsupportedCategory {
        name: "unsupported-platform-product",
        allowable: true,
        what: "product type not yet proved on the requested Apple platform",
        remedy: "build with `--engine xcodebuild`",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "prove the (platform, ProductKind) cell with a real xcodebuild parity fixture before allowing it in eligibility",
    },
    UnsupportedCategory {
        name: "spm-duplicate-static-product",
        allowable: false,
        what: "non-dynamic SwiftPM library product linked statically by multiple dynamic Mach-O images in the same process",
        remedy: "build with `--engine xcodebuild` or declare the shared SwiftPM library product `type: .dynamic`",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "synthesize dynamic PackageFrameworks promotion for multi-image automatic SwiftPM products in xcloom-direct",
    },
    UnsupportedCategory {
        name: "copy-files",
        allowable: true,
        what: "Copy Files build phase item the engine does not place (a prebuilt framework or library, a helper, a plain file, or a custom destination)",
        remedy: "build with `--engine xcodebuild`, or move plain files into the Copy Bundle Resources phase",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "model the Copy Files destination or target product type in xcloom-direct",
    },
    UnsupportedCategory {
        name: "build-rule",
        allowable: true,
        what: "custom PBXBuildRule (not executed by the Linux builder)",
        remedy: "pre-generate the rule's outputs and add them to the target, or build on macOS",
        attribution: FallbackAttribution::AppRepoDocs,
        owner_action: "keep custom PBXBuildRule generation documented in the app repo or run trusted macOS builds",
    },
    UnsupportedCategory {
        name: "aggregate-target",
        allowable: true,
        what: "dependency on a PBXAggregateTarget (its scripts are not run)",
        remedy: "run the aggregate target's work before building, or build on macOS",
        attribution: FallbackAttribution::AppRepoDocs,
        owner_action: "keep aggregate-target script prerequisites documented in the app repo or run trusted macOS builds",
    },
    UnsupportedCategory {
        name: "legacy-target",
        allowable: true,
        what: "dependency on an external build system PBXLegacyTarget (its build tool is not run)",
        remedy: "run the legacy target's external build tool before building, or build on macOS with xcodebuild",
        attribution: FallbackAttribution::AppRepoDocs,
        owner_action: "document external PBXLegacyTarget build-tool prerequisites in the app repo",
    },
    UnsupportedCategory {
        name: "interface-builder",
        allowable: true,
        what: "Interface Builder file (.storyboard / .xib needs ibtool, which has no Linux port)",
        remedy: "use SwiftUI or programmatic UIKit and a `UILaunchScreen` Info.plist dictionary, or build on macOS",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "ensure ibtool compilation path covers this target shape in xcloom-direct (macOS required)",
    },
    UnsupportedCategory {
        name: "core-data-model",
        allowable: true,
        what: "Core Data model (.xcdatamodeld / .xcdatamodel / .xcmappingmodel needs momc/mapc)",
        remedy: "build the model in code with NSManagedObjectModel, ship a precompiled .momd as a resource, or build on macOS",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "ensure momc/mapc compilation path covers this target shape in xcloom-direct (macOS required)",
    },
    UnsupportedCategory {
        name: "metal",
        allowable: true,
        what: "Metal shader source (.metal needs the Metal compiler)",
        remedy: "ship a precompiled default.metallib as a resource, compile shaders at runtime, or build on macOS",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "ensure Metal compiler path covers this target shape in xcloom-direct (macOS MetalToolchain required)",
    },
    UnsupportedCategory {
        name: "intents",
        allowable: true,
        what: "SiriKit intent definition (.intentdefinition needs intentbuilderc)",
        remedy: "migrate to App Intents (Swift code), or build on macOS",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "ensure intentbuilderc compilation path covers this target shape in xcloom-direct (macOS required)",
    },
    UnsupportedCategory {
        name: "ml-model",
        allowable: true,
        what: "Core ML model (.mlmodel / .mlpackage needs coremlc)",
        remedy: "ship a precompiled .mlmodelc as a resource, or build on macOS",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "ensure coremlc compilation path covers this target shape in xcloom-direct (macOS required)",
    },
    UnsupportedCategory {
        name: "compiled-resource",
        allowable: true,
        what: "resource that Xcode compiles with a macOS-only tool (.scnassets, .rcproject, .icon, .spriteatlas outside asset catalogs)",
        remedy: "ship the compiled form as a plain resource, or build on macOS",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "add native compiler support for this Apple compiled resource type in xcloom-direct",
    },
    UnsupportedCategory {
        name: "unsupported-source",
        allowable: true,
        what: "source file with no compiler rule in the Linux builder (assembly, lex/yacc, MIG, OpenCL, ...)",
        remedy: "convert it to C/Objective-C/C++/Swift, or build on macOS",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "add a compiler rule for this source file extension in xcloom-direct",
    },
    UnsupportedCategory {
        name: "product-type",
        allowable: true,
        what: "dependency target of an unsupported product type (watch app, resource bundle, test bundle, App Clip, Messages extension, ...)",
        remedy: "remove the dependency for the Linux build or build on macOS; allowing it leaves the product out of the app",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "add product-type build support in xcloom-direct product_spec and non_app",
    },
    UnsupportedCategory {
        name: "cocoapods",
        allowable: true,
        what: "CocoaPods integration (Podfile / Pods project / [CP] script phases are not run)",
        remedy: "migrate the pods to Swift Package Manager, or build on macOS",
        attribution: FallbackAttribution::AppRepoDocs,
        owner_action: "run pod install in the app repo or migrate CocoaPods scripts before untrusted/Linux builds",
    },
    UnsupportedCategory {
        name: "cross-project-reference",
        allowable: true,
        what: "dependency on a target or product of another .xcodeproj (workspace sibling or subproject)",
        remedy: "turn the subproject into a local Swift package, or build on macOS",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "resolve the cross-project target reference in xcloom-direct workspace graph",
    },
    UnsupportedCategory {
        name: "asset-catalog",
        allowable: true,
        what: "asset catalog entries the pure-Rust Assets.car compiler cannot reproduce",
        remedy: "see the per-asset list; convert to supported forms (PNG/JPEG images, colors, data, SF Symbol sets)",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "add support for this asset catalog entry in xcloom-car or delegate to actool on macOS",
    },
    UnsupportedCategory {
        name: "remote-swift-package",
        allowable: false,
        what: "remote Swift package without a checkout (would fail later with `no such module`)",
        remedy: "resolve packages first (`xcodebuild -resolvePackageDependencies` or `swift package resolve`) so SourcePackages/checkouts exists, or commit Package.resolved so a trusted build can fetch the pinned revision",
        attribution: FallbackAttribution::AppXcloomJsonPr,
        owner_action: "commit Package.resolved or pass --cloned-source-packages-dir with resolved SwiftPM checkouts",
    },
    UnsupportedCategory {
        name: "main-target",
        allowable: false,
        what: "selected target is not an iOS application",
        remedy: "pass `--scheme <AppTarget>` naming a `com.apple.product-type.application` target",
        attribution: FallbackAttribution::AppXcloomJsonPr,
        owner_action: "set the application scheme in .xcloom.json or pass --scheme <AppTarget>",
    },
    UnsupportedCategory {
        name: "missing-xcconfig",
        allowable: false,
        what: "target references a baseConfigurationReference .xcconfig file that does not exist on disk",
        remedy: "commit, generate, or fix the missing .xcconfig referenced by baseConfigurationReference in the app repo",
        attribution: FallbackAttribution::AppRepoDocs,
        owner_action: "commit, generate, or fix the missing .xcconfig referenced by baseConfigurationReference in the app repo",
    },
];

/// Additional canonical fallback codes emitted by Direct Engine preflight and runtime fast-path
/// fallbacks outside [`UNSUPPORTED_CATEGORIES`].
pub const EXTRA_FALLBACK_RULES: &[FallbackRuleSpec] = &[
    FallbackRuleSpec {
        code: "explicit_modules",
        category: "explicit_modules",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "file an XCLoom issue with the Swift explicit-module scan failure; implicit module cache remains safe",
    },
    FallbackRuleSpec {
        code: "host_macro",
        category: "host_macro",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "file an XCLoom issue to extend direct host-macro compilation for this macro closure",
    },
    FallbackRuleSpec {
        code: "delegated_target",
        category: "delegated_target",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "file an XCLoom issue for the delegated dependency target's unsupported rule",
    },
    FallbackRuleSpec {
        code: "xcframework-slice-unavailable",
        category: "xcframework",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "verify .xcframework slice platform/arch compatibility or file an XCLoom issue",
    },
    FallbackRuleSpec {
        code: "standalone-spm-platform",
        category: "swift-package",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "build standalone Package.swift for macos/ios-simulator or add platform support in xcloom-direct",
    },
    FallbackRuleSpec {
        code: "device-signing-required",
        category: "signing",
        attribution: FallbackAttribution::AppXcloomJsonPr,
        owner_action: "pass --p12/--profile (or --adhoc-inspect) or cache signing credentials in .xcloom.json / XCLoom store",
    },
    FallbackRuleSpec {
        code: "archive-signing-required",
        category: "signing",
        attribution: FallbackAttribution::AppXcloomJsonPr,
        owner_action: "pass distribution --p12/--profile or cache team credentials in the XCLoom signing store",
    },
    FallbackRuleSpec {
        code: "archive-simulator-unsupported",
        category: "archive",
        attribution: FallbackAttribution::AppXcloomJsonPr,
        owner_action: "archive with --platform ios (device) instead of ios-simulator",
    },
    FallbackRuleSpec {
        code: "xcodebuild-only-switch",
        category: "policy",
        attribution: FallbackAttribution::AppXcloomJsonPr,
        owner_action: "remove --xcode-archive/--xcode-export/--allow-asc-writes or archive_strategy in .xcloom.json to use Direct Engine",
    },
    FallbackRuleSpec {
        code: "package-outside-workspace-root",
        category: "workspace",
        attribution: FallbackAttribution::AppXcloomJsonPr,
        owner_action: "set workspace_root in .xcloom.json or pass --workspace-root covering the local Swift package",
    },
    FallbackRuleSpec {
        code: "project-not-detected",
        category: "project",
        attribution: FallbackAttribution::AppXcloomJsonPr,
        owner_action: "set project, workspace, or project_generator in .xcloom.json or pass --project/--workspace",
    },
    FallbackRuleSpec {
        code: "untrusted-pr-script",
        category: "untrusted-pr",
        attribution: FallbackAttribution::AppRepoDocs,
        owner_action: "run untrusted PRs in an isolated VM; shell scripts, macros, and build rules stay blocked under --untrusted-pr",
    },
    FallbackRuleSpec {
        code: "missing-xcode-tool",
        category: "toolchain",
        attribution: FallbackAttribution::AppRepoDocs,
        owner_action: "install the missing Xcode tool component on the host (for example xcodebuild -downloadComponent MetalToolchain)",
    },
    FallbackRuleSpec {
        code: "cocoapods-not-prepared",
        category: "cocoapods",
        attribution: FallbackAttribution::AppRepoDocs,
        owner_action: "run pod install in the app repository so Pods/Pods.xcodeproj and Pods/Manifest.lock exist",
    },
    FallbackRuleSpec {
        code: "custom-xcodebuild-override",
        category: "policy",
        attribution: FallbackAttribution::AppRepoDocs,
        owner_action: "unset custom xcodebuild binary overrides when targeting Direct Engine",
    },
    FallbackRuleSpec {
        code: "project-parse-error",
        category: "project-parse",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "file an XCLoom issue with the project/workspace/project.yml parser failure",
    },
    FallbackRuleSpec {
        code: "bundle-invariant-failed",
        category: "bundle-invariant",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "fix the Direct Engine bundle invariant violation reported by `xcloom verify bundle-invariants`",
    },
    FallbackRuleSpec {
        code: "unclassified-fallback",
        category: "unclassified",
        attribution: FallbackAttribution::XcloomPr,
        owner_action: "inspect fallback_reason and register an explicit rule in xcloom-direct/src/unsupported.rs",
    },
];

pub fn category(name: &str) -> Option<&'static UnsupportedCategory> {
    UNSUPPORTED_CATEGORIES.iter().find(|c| c.name == name)
}

/// Complete sorted list of every canonical fallback/unsupported rule code and its 3-category PR
/// attribution. Consumed by `xcloom skill check` and CI drift tests.
pub fn all_fallback_rules() -> Vec<FallbackRuleSpec> {
    let mut rules: Vec<FallbackRuleSpec> = UNSUPPORTED_CATEGORIES
        .iter()
        .map(|c| FallbackRuleSpec {
            code: c.name,
            category: c.name,
            attribution: c.attribution,
            owner_action: c.owner_action,
        })
        .chain(EXTRA_FALLBACK_RULES.iter().copied())
        .collect();
    rules.sort_by(|a, b| a.code.cmp(b.code));
    rules
}

/// Look up canonical PR attribution metadata for `code`. Fails closed on unknown or unmapped codes.
pub fn lookup_fallback_rule(code: &str) -> Result<FallbackRuleSpec> {
    if let Some(c) = category(code) {
        return Ok(FallbackRuleSpec {
            code: c.name,
            category: c.name,
            attribution: c.attribution,
            owner_action: c.owner_action,
        });
    }
    if let Some(extra) = EXTRA_FALLBACK_RULES.iter().find(|r| r.code == code) {
        return Ok(*extra);
    }
    bail!("unknown or unmapped fallback attribution code '{code}'")
}

/// Construct a [`StructuredFallback`] from an [`UnsupportedInput`] using the single code table.
/// Fails closed if `input.category` is not registered in [`UNSUPPORTED_CATEGORIES`].
pub fn structured_fallback_from_unsupported(
    input: &UnsupportedInput,
    untrusted_pr: bool,
) -> Result<StructuredFallback> {
    let code = if untrusted_pr
        && matches!(
            input.category.as_str(),
            "run-script" | "aggregate-target" | "legacy-target" | "build-rule"
        ) {
        "untrusted-pr-script"
    } else {
        input.category.as_str()
    };
    let rule = lookup_fallback_rule(code)?;
    Ok(StructuredFallback {
        code: rule.code.to_string(),
        category: rule.category.to_string(),
        target: input.target.clone(),
        reason: input.item.clone(),
        attribution: rule.attribution,
        owner_action: rule.owner_action.to_string(),
    })
}

/// Construct a [`StructuredFallback`] from a runtime [`crate::perf_audit::DirectFallback`] using
/// the single code table.
pub fn structured_fallback_from_direct(
    fb: &crate::perf_audit::DirectFallback,
) -> StructuredFallback {
    let default_code = match fb.category {
        crate::perf_audit::DirectFallbackCategory::ExplicitModules => "explicit_modules",
        crate::perf_audit::DirectFallbackCategory::HostMacro => "host_macro",
        crate::perf_audit::DirectFallbackCategory::DelegatedTarget => "delegated_target",
    };
    let rule = if matches!(
        fb.category,
        crate::perf_audit::DirectFallbackCategory::DelegatedTarget
    ) && let Some(bracketed) = extract_first_bracket_code(&fb.reason)
        && let Ok(specific) = lookup_fallback_rule(bracketed)
    {
        specific
    } else {
        lookup_fallback_rule(default_code)
            .expect("built-in DirectFallbackCategory code must exist in EXTRA_FALLBACK_RULES")
    };
    StructuredFallback {
        code: rule.code.to_string(),
        category: default_code.to_string(),
        target: Some(fb.target.clone()),
        reason: fb.reason.clone(),
        attribution: rule.attribution,
        owner_action: rule.owner_action.to_string(),
    }
}

fn extract_first_bracket_code(text: &str) -> Option<&str> {
    let start = text.find('[')? + 1;
    let end = start + text[start..].find(']')?;
    let code = text[start..end].trim();
    (!code.is_empty()).then_some(code)
}

/// Split a formatted `format_unsupported_preflight_reason` body (`item (Target)` or `item`)
/// without mistakenly chopping value-embedded parentheticals like `OTHER_CFLAGS = -DFOO=(bar)` or
/// `foo (legacy note)` when the parenthetical contains flag syntax, paths, or macro syntax.
fn split_preflight_item_and_target(clean_body: &str) -> (String, Option<String>) {
    let Some(p_open) = clean_body.rfind(" (") else {
        return (clean_body.to_string(), None);
    };
    if !clean_body.ends_with(')') {
        return (clean_body.to_string(), None);
    }
    let before = clean_body[..p_open].trim();
    let inner = clean_body[p_open + 2..clean_body.len() - 1].trim();
    if before.is_empty() || inner.is_empty() {
        return (clean_body.to_string(), None);
    }
    // Reject obvious non-target parentheticals (nested parens, flags, paths, macros, assignments,
    // or error messages such as `disallowed under ...`).
    let looks_like_target_list = !inner.contains(['(', ')', '=', '$', '/', '\\', ';', ':'])
        && !inner.starts_with('-')
        && !inner.to_ascii_lowercase().starts_with("disallowed ");
    if looks_like_target_list {
        (before.to_string(), Some(inner.to_string()))
    } else {
        (clean_body.to_string(), None)
    }
}

/// Parse a preflight `fallback_reason` string into structured [`StructuredFallback`] entries backed
/// strictly by the single code table.
pub fn structured_fallbacks_from_reason(reason: &str) -> Vec<StructuredFallback> {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    // 1. Parse structured `[cat]: item (Targets)` segments from `format_unsupported_preflight_reason`.
    let mut parsed = Vec::new();
    let mut cursor = trimmed;
    while let Some(open) = cursor.find('[') {
        let after_open = &cursor[open + 1..];
        let Some(close) = after_open.find(']') else {
            break;
        };
        let cat = after_open[..close].trim();
        let rest = &after_open[close + 1..];
        let next_seg_end = rest.find("; [").unwrap_or(rest.len());
        let body = rest[..next_seg_end].trim().trim_start_matches(':').trim();
        let is_untrusted_script = body.contains("disallowed under --untrusted-pr");
        let lookup_code = if is_untrusted_script
            && matches!(
                cat,
                "run-script" | "aggregate-target" | "legacy-target" | "build-rule"
            ) {
            "untrusted-pr-script"
        } else {
            cat
        };
        let clean_body = body
            .trim_end_matches(" (disallowed under --untrusted-pr)")
            .trim();
        let (item, target) = split_preflight_item_and_target(clean_body);
        if let Ok(rule) = lookup_fallback_rule(lookup_code) {
            parsed.push(StructuredFallback {
                code: rule.code.to_string(),
                category: rule.category.to_string(),
                target,
                reason: if is_untrusted_script {
                    format!("{item} (disallowed under --untrusted-pr)")
                } else {
                    item
                },
                attribution: rule.attribution,
                owner_action: rule.owner_action.to_string(),
            });
        } else {
            // Never silently drop unknown bracketed `[code]` entries or misattribute them to
            // `delegated_target`; emit an explicit `unclassified-fallback` carrying the original code.
            let unclass = lookup_fallback_rule("unclassified-fallback")
                .expect("unclassified-fallback must exist in EXTRA_FALLBACK_RULES");
            parsed.push(StructuredFallback {
                code: unclass.code.to_string(),
                category: unclass.category.to_string(),
                target,
                reason: format!("[{cat}]: {body}"),
                attribution: unclass.attribution,
                owner_action: unclass.owner_action.to_string(),
            });
        }
        if next_seg_end >= rest.len() {
            break;
        }
        cursor = &rest[next_seg_end + 2..];
    }
    if !parsed.is_empty() {
        return parsed;
    }

    // 2. Map canonical non-bracketed preflight fallback phrases to their single-table code.
    let low = trimmed.to_ascii_lowercase();
    let code = if low.contains("iphoneos device build has no signing certificate") {
        "device-signing-required"
    } else if low.contains("archive has no distribution certificate") {
        "archive-signing-required"
    } else if low.contains("ios-simulator archive goes to xcodebuild") {
        "archive-simulator-unsupported"
    } else if low.contains("archive_strategy")
        || low.contains("--xcode-archive")
        || low.contains("--xcode-export")
        || low.contains("--allow-asc-writes")
        || low.contains("--prebuilt-ipa")
        || low.contains("--archive uses an existing .xcarchive")
        || low.contains("xcode-archive")
        || low.contains("xcode-export")
        || low.contains("allow-asc-writes")
        || low.contains("mode 'testflight' requires xcodebuild")
    {
        "xcodebuild-only-switch"
    } else if low.contains("unable to resolve application target") {
        "main-target"
    } else if low.contains(&crate::xcconfig::MISSING_BASE_XCCONFIG_PREFIX.to_ascii_lowercase()) {
        "missing-xcconfig"
    } else if low.contains("failed to parse .xcworkspace")
        || low.contains("failed to parse .xcodeproj")
        || low.contains("failed to parse project.yml")
        || low.contains("unable to resolve build graph")
    {
        "project-parse-error"
    } else if low.contains("unavailable in developer_dir") {
        "missing-xcode-tool"
    } else if low.contains(".xcframework incompatible") {
        "xcframework-slice-unavailable"
    } else if low.contains("workspace_root") || low.contains("outside source_root") {
        "package-outside-workspace-root"
    } else if low.contains("remote swiftpm package") || low.contains("sourcepackages checkout") {
        "remote-swift-package"
    } else if low.contains("standalone package.swift") {
        "standalone-spm-platform"
    } else if low.contains("pods/pods.xcodeproj") || low.contains("pod install") {
        "cocoapods-not-prepared"
    } else if low.contains("custom xcodebuild binary override") {
        "custom-xcodebuild-override"
    } else if low.contains("--untrusted-pr") {
        "untrusted-pr-script"
    } else if low.contains("same-process duplicate static swiftpm") {
        "spm-duplicate-static-product"
    } else if low.contains("direct post-build invariant") {
        "bundle-invariant-failed"
    } else if low.contains("no supported direct-engine project detected") {
        "project-not-detected"
    } else {
        "unclassified-fallback"
    };

    let rule = lookup_fallback_rule(code)
        .expect("mapped preflight fallback code must exist in canonical rule table");
    vec![StructuredFallback {
        code: rule.code.to_string(),
        category: rule.category.to_string(),
        target: None,
        reason: trimmed.to_string(),
        attribution: rule.attribution,
        owner_action: rule.owner_action.to_string(),
    }]
}

/// One unsupported input found while planning a build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedInput {
    /// Category name (see [`UNSUPPORTED_CATEGORIES`]); also the `--allow-unsupported` key.
    pub category: String,
    /// Target that contains the input (`None` for project-level inputs).
    pub target: Option<String>,
    /// The offending item (file path, build phase, dependency, ...).
    pub item: String,
    /// The file, when the input is one: a target's file-name filter drops inputs for the files
    /// it excludes (`ResolvedPbxTarget::apply_source_file_name_filters`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<std::path::PathBuf>,
}

impl UnsupportedInput {
    pub fn new(category: &str, target: Option<&str>, item: impl Into<String>) -> Self {
        debug_assert!(
            self::category(category).is_some(),
            "unknown category {category}"
        );
        Self {
            category: category.to_string(),
            target: target.map(str::to_string),
            item: item.into(),
            path: None,
        }
    }

    /// The input with the file it is.
    pub fn with_path(mut self, path: &Path) -> Self {
        self.path = Some(path.to_path_buf());
        self
    }

    pub fn render(&self) -> String {
        let cat = category(&self.category);
        let what = cat.map(|c| c.what).unwrap_or("unsupported input");
        let remedy = cat.map(|c| c.remedy).unwrap_or("build on macOS");
        let tgt = self
            .target
            .as_deref()
            .map(|t| format!("target '{t}': "))
            .unwrap_or_default();
        format!(
            "[{}] {tgt}{} -- {what}; alternative: {remedy}",
            self.category, self.item
        )
    }
}

fn lower_ext(path: &Path) -> String {
    path.extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Category for a file or directory that needs a macOS-only compiler, or `None` if it can be
/// compiled or copied as-is.
pub fn unsupported_input_category(path: &Path) -> Option<&'static str> {
    match lower_ext(path).as_str() {
        "storyboard" | "xib" => Some("interface-builder"),
        "xcdatamodeld" | "xcdatamodel" | "xcmappingmodel" => Some("core-data-model"),
        "metal" => Some("metal"),
        "intentdefinition" => Some("intents"),
        "mlmodel" | "mlpackage" => Some("ml-model"),
        "scnassets" | "rcproject" | "icon" | "spriteatlas" | "xcstickers" => {
            Some("compiled-resource")
        }
        _ => None,
    }
}

/// `true` for Sources-phase files Xcode also ignores for app builds (headers, docs, plists).
pub fn is_ignorable_source_member(path: &Path) -> bool {
    matches!(
        lower_ext(path).as_str(),
        "h" | "hh"
            | "hpp"
            | "hxx"
            | "inc"
            | "inl"
            | "pch"
            | "def"
            | "modulemap"
            | "docc"
            | "md"
            | "txt"
            | "plist"
            | "entitlements"
            | "xcconfig"
            | "json"
            | "strings"
    )
}

/// Product types the Linux builder builds ([`crate::product_spec::capability`]).
pub fn is_supported_product_type(product_type: &str) -> bool {
    crate::product_spec::capability::supports_identifier(
        product_type,
        crate::product_spec::capability::Engine::Linux,
    )
}

/// Fail with [`UNSUPPORTED_INPUT_CODE`] listing every input whose category is not in `allowed`;
/// return warnings for the allowed ones.
pub fn enforce_supported_inputs(
    inputs: &[UnsupportedInput],
    allowed: &BTreeSet<String>,
) -> Result<Vec<String>> {
    let mut fatal = Vec::new();
    let mut warnings = Vec::new();
    for inp in inputs {
        let allowable = category(&inp.category)
            .map(|c| c.allowable)
            .unwrap_or(false);
        if allowable && allowed.contains(&inp.category) {
            warnings.push(format!(
                "warning: skipped unsupported input (allowed by --allow-unsupported {}): {}",
                inp.category,
                inp.render()
            ));
        } else {
            fatal.push(inp.render());
        }
    }
    if !fatal.is_empty() {
        // A skip hint is actionable only if it clears every blocker.
        let hint = if inputs
            .iter()
            .all(|i| category(&i.category).is_some_and(|c| c.allowable))
        {
            let mut cats: Vec<_> = inputs.iter().map(|i| i.category.as_str()).collect();
            cats.sort_unstable();
            cats.dedup();
            format!(
                "\nTo build anyway and leave these inputs out of the app, pass `--allow-unsupported {}` (the app may not work).",
                cats.join(",")
            )
        } else {
            String::new()
        };
        bail!(
            "{UNSUPPORTED_INPUT_CODE}: the selected build engine cannot reproduce {} input(s) of this project:\n  - {}{hint}",
            fatal.len(),
            fatal.join("\n  - ")
        );
    }
    Ok(warnings)
}

/// Parse a comma-separated `--allow-unsupported` list, rejecting unknown or non-allowable names.
pub fn parse_allow_unsupported(values: &[String]) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for v in values {
        for part in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match category(part) {
                Some(c) if c.allowable => {
                    out.insert(part.to_string());
                }
                Some(_) => bail!("--allow-unsupported {part}: this category cannot be skipped"),
                None => bail!(
                    "--allow-unsupported {part}: unknown category (expected one of: {})",
                    UNSUPPORTED_CATEGORIES
                        .iter()
                        .filter(|c| c.allowable)
                        .map(|c| c.name)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "unsupported_tests.rs"]
mod tests;
