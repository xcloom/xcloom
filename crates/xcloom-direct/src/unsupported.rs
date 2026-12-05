//! Build-plan support check for the Linux builder.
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

/// Synthetic product type assigned to parsed `PBXAggregateTarget` entries.
pub const PRODUCT_TYPE_AGGREGATE: &str = "com.apple.product-type.aggregate";

/// Category, description, and alternative for each kind of unsupported input.
/// `allowable == false` categories always fail (skipping them cannot produce a working app).
pub struct UnsupportedCategory {
    pub name: &'static str,
    pub allowable: bool,
    pub what: &'static str,
    pub remedy: &'static str,
}

pub const UNSUPPORTED_CATEGORIES: &[UnsupportedCategory] = &[
    UnsupportedCategory {
        name: "run-script",
        allowable: true,
        what: "Run Script build phase (not executed by the Linux builder)",
        remedy: "run the script's work before building and commit or generate its outputs, or build on macOS",
    },
    UnsupportedCategory {
        name: "unmodeled-setting",
        allowable: true,
        what: "compiler or linker build setting set to a value the engine does not reproduce",
        remedy: "build with `--engine xcodebuild`, or remove the setting if the default is fine",
    },
    UnsupportedCategory {
        name: "macos-bundle-layout",
        allowable: true,
        what: "macOS app extension or framework (the engine lays these out flat, not in Contents/ or Versions/A)",
        remedy: "build with `--engine xcodebuild`",
    },
    UnsupportedCategory {
        name: "watch-target",
        allowable: true,
        what: "WatchKit 2 extension or watch resource bundle (not built by the engine's watch slice)",
        remedy: "build with `--engine xcodebuild`, or move to a single-target watch app",
    },
    UnsupportedCategory {
        name: "mergeable-library",
        allowable: true,
        what: "mergeable library or merged binary (Xcode's merge and Debug re-export layout are not reproduced)",
        remedy: "build with `--engine xcodebuild`",
    },
    UnsupportedCategory {
        name: "app-clip-device",
        allowable: true,
        what: "App Clip in a device build (its default entitlement is not injected)",
        remedy: "build with `--engine xcodebuild`, or build for the simulator",
    },
    UnsupportedCategory {
        name: "copy-files",
        allowable: true,
        what: "Copy Files build phase item the engine does not place (a prebuilt framework or library, a helper, a plain file, or a custom destination)",
        remedy: "build with `--engine xcodebuild`, or move plain files into the Copy Bundle Resources phase",
    },
    UnsupportedCategory {
        name: "build-rule",
        allowable: true,
        what: "custom PBXBuildRule (not executed by the Linux builder)",
        remedy: "pre-generate the rule's outputs and add them to the target, or build on macOS",
    },
    UnsupportedCategory {
        name: "aggregate-target",
        allowable: true,
        what: "dependency on a PBXAggregateTarget (its scripts are not run)",
        remedy: "run the aggregate target's work before building, or build on macOS",
    },
    UnsupportedCategory {
        name: "legacy-target",
        allowable: true,
        what: "dependency on an external build system PBXLegacyTarget (its build tool is not run)",
        remedy: "run the legacy target's external build tool before building, or build on macOS with xcodebuild",
    },
    UnsupportedCategory {
        name: "interface-builder",
        allowable: true,
        what: "Interface Builder file (.storyboard / .xib needs ibtool, which has no Linux port)",
        remedy: "use SwiftUI or programmatic UIKit and a `UILaunchScreen` Info.plist dictionary, or build on macOS",
    },
    UnsupportedCategory {
        name: "core-data-model",
        allowable: true,
        what: "Core Data model (.xcdatamodeld / .xcdatamodel / .xcmappingmodel needs momc/mapc)",
        remedy: "build the model in code with NSManagedObjectModel, ship a precompiled .momd as a resource, or build on macOS",
    },
    UnsupportedCategory {
        name: "metal",
        allowable: true,
        what: "Metal shader source (.metal needs the Metal compiler)",
        remedy: "ship a precompiled default.metallib as a resource, compile shaders at runtime, or build on macOS",
    },
    UnsupportedCategory {
        name: "intents",
        allowable: true,
        what: "SiriKit intent definition (.intentdefinition needs intentbuilderc)",
        remedy: "migrate to App Intents (Swift code), or build on macOS",
    },
    UnsupportedCategory {
        name: "ml-model",
        allowable: true,
        what: "Core ML model (.mlmodel / .mlpackage needs coremlc)",
        remedy: "ship a precompiled .mlmodelc as a resource, or build on macOS",
    },
    UnsupportedCategory {
        name: "compiled-resource",
        allowable: true,
        what: "resource that Xcode compiles with a macOS-only tool (.scnassets, .rcproject, .icon, .spriteatlas outside asset catalogs)",
        remedy: "ship the compiled form as a plain resource, or build on macOS",
    },
    UnsupportedCategory {
        name: "unsupported-source",
        allowable: true,
        what: "source file with no compiler rule in the Linux builder (assembly, lex/yacc, MIG, OpenCL, ...)",
        remedy: "convert it to C/Objective-C/C++/Swift, or build on macOS",
    },
    UnsupportedCategory {
        name: "product-type",
        allowable: true,
        what: "dependency target of an unsupported product type (watch app, resource bundle, test bundle, App Clip, Messages extension, ...)",
        remedy: "remove the dependency for the Linux build or build on macOS; allowing it leaves the product out of the app",
    },
    UnsupportedCategory {
        name: "cocoapods",
        allowable: true,
        what: "CocoaPods integration (Podfile / Pods project / [CP] script phases are not run)",
        remedy: "migrate the pods to Swift Package Manager, or build on macOS",
    },
    UnsupportedCategory {
        name: "cross-project-reference",
        allowable: true,
        what: "dependency on a target or product of another .xcodeproj (workspace sibling or subproject)",
        remedy: "turn the subproject into a local Swift package, or build on macOS",
    },
    UnsupportedCategory {
        name: "asset-catalog",
        allowable: true,
        what: "asset catalog entries the pure-Rust Assets.car compiler cannot reproduce",
        remedy: "see the per-asset list; convert to supported forms (PNG/JPEG images, colors, data, SF Symbol sets)",
    },
    UnsupportedCategory {
        name: "remote-swift-package",
        allowable: false,
        what: "remote Swift package without a checkout (would fail later with `no such module`)",
        remedy: "resolve packages first (`xcodebuild -resolvePackageDependencies` or `swift package resolve`) so SourcePackages/checkouts exists, or commit Package.resolved so a trusted build can fetch the pinned revision",
    },
    UnsupportedCategory {
        name: "main-target",
        allowable: false,
        what: "selected target is not an iOS application",
        remedy: "pass `--scheme <AppTarget>` naming a `com.apple.product-type.application` target",
    },
];

pub fn category(name: &str) -> Option<&'static UnsupportedCategory> {
    UNSUPPORTED_CATEGORIES.iter().find(|c| c.name == name)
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
        let mut cats: Vec<&str> = inputs
            .iter()
            .filter(|i| category(&i.category).is_some_and(|c| c.allowable))
            .map(|i| i.category.as_str())
            .collect();
        cats.sort_unstable();
        cats.dedup();
        let hint = if cats.is_empty() {
            String::new()
        } else {
            format!(
                "\nTo build anyway and leave these inputs out of the app, pass `--allow-unsupported {}` (the app may not work).",
                cats.join(",")
            )
        };
        bail!(
            "{UNSUPPORTED_INPUT_CODE}: the Linux builder cannot reproduce {} input(s) of this project:\n  - {}{hint}",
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
mod tests {
    use super::*;

    #[test]
    fn categorises_macos_only_inputs_and_lists_all_at_once() {
        assert_eq!(
            unsupported_input_category(Path::new("Base.lproj/Main.storyboard")),
            Some("interface-builder")
        );
        assert_eq!(
            unsupported_input_category(Path::new("V.xib")),
            Some("interface-builder")
        );
        assert_eq!(
            unsupported_input_category(Path::new("M.xcdatamodeld")),
            Some("core-data-model")
        );
        assert_eq!(
            unsupported_input_category(Path::new("S.METAL")),
            Some("metal")
        );
        assert_eq!(unsupported_input_category(Path::new("a.png")), None);
        let inputs = vec![
            UnsupportedInput::new("run-script", Some("App"), "PBXShellScriptBuildPhase 'Lint'"),
            UnsupportedInput::new(
                "interface-builder",
                Some("App"),
                "Base.lproj/Main.storyboard",
            ),
        ];
        let err = enforce_supported_inputs(&inputs, &BTreeSet::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains(UNSUPPORTED_INPUT_CODE));
        assert!(
            err.contains("Lint") && err.contains("Main.storyboard"),
            "{err}"
        );
        assert!(
            err.contains("--allow-unsupported interface-builder,run-script"),
            "{err}"
        );

        let allowed = parse_allow_unsupported(&["run-script,interface-builder".into()]).unwrap();
        let warns = enforce_supported_inputs(&inputs, &allowed).unwrap();
        assert_eq!(warns.len(), 2);
        assert!(parse_allow_unsupported(&["remote-swift-package".into()]).is_err());
        assert!(parse_allow_unsupported(&["bogus".into()]).is_err());
    }

    #[test]
    fn supports_messages_sticker_pack_product_type() {
        assert!(is_supported_product_type(
            "com.apple.product-type.app-extension.messages-sticker-pack"
        ));
        assert!(is_supported_product_type(
            "com.apple.product-type.app-extension"
        ));
        assert!(!is_supported_product_type(
            "com.apple.product-type.bundle.unit-test"
        ));
    }
}
