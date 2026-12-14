//! Plan data model: source languages, script phases, resources, Swift package references,
//! resolved targets, and the parsed `PbxProject`.

use super::{PbxBuildRule, PbxLegacyTargetSpec, PRODUCT_TYPE_LEGACY};
use crate::unsupported::{UnsupportedInput, PRODUCT_TYPE_AGGREGATE};
use anyhow::{bail, Result};
use plist::Dictionary;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// Explicit bundle subdirectory where a host target's `PBXCopyFilesBuildPhase` embeds a
/// dependency `.appex` target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppexEmbedSubdir {
    /// `<App>.app/Extensions/` (`Contents/Extensions/` on macOS) — ExtensionKit extensions.
    Extensions,
    /// `<App>.app/PlugIns/` (`Contents/PlugIns/` on macOS) — classic `NSExtension` extensions.
    PlugIns,
}

impl AppexEmbedSubdir {
    pub const fn as_flat_subdir(self) -> &'static str {
        match self {
            Self::Extensions => "Extensions",
            Self::PlugIns => "PlugIns",
        }
    }

    pub const fn for_platform(self, platform: ApplePlatform) -> &'static str {
        match (platform, self) {
            (ApplePlatform::MacOs, Self::Extensions) => "Contents/Extensions",
            (ApplePlatform::MacOs, Self::PlugIns) => "Contents/PlugIns",
            (_, Self::Extensions) => "Extensions",
            (_, Self::PlugIns) => "PlugIns",
        }
    }

    /// Default subdirectory for an `.appex` target when no explicit `PBXCopyFilesBuildPhase`
    /// destination was recorded: ExtensionKit -> `Extensions`, classic `NSExtension` -> `PlugIns`.
    pub fn default_for_product_type(product_type: &str) -> Self {
        if product_type == "com.apple.product-type.extensionkit-extension" {
            Self::Extensions
        } else {
            Self::PlugIns
        }
    }

    /// Resolve the canonical `.appex` embed subdirectory: explicit `PBXCopyFilesBuildPhase`
    /// destination wins over the `product_type` default.
    pub fn resolve(explicit: Option<Self>, product_type: &str) -> Self {
        explicit.unwrap_or_else(|| Self::default_for_product_type(product_type))
    }
}

/// Canonical flat bundle subdirectory for embedded extensions, App Clips, and XPC services:
/// explicit `PBXCopyFilesBuildPhase` destination (`Extensions` / `PlugIns`) when recorded,
/// otherwise ExtensionKit -> `"Extensions"`, XPC service -> `"XPCServices"`, App Clip ->
/// `"AppClips"`, classic `NSExtension` -> `"PlugIns"`.
pub fn resolve_appex_embed_subdir_flat(
    host_target: &ResolvedPbxTarget,
    dep_id: &str,
    dep_product_type: &str,
) -> &'static str {
    if let Some(explicit) = host_target.dep_embed_subdirs.get(dep_id) {
        return explicit.as_flat_subdir();
    }
    match dep_product_type {
        "com.apple.product-type.xpc-service" => "XPCServices",
        "com.apple.product-type.application.on-demand-install-capable" => "AppClips",
        _ => AppexEmbedSubdir::resolve(None, dep_product_type).as_flat_subdir(),
    }
}

/// Platform-aware variant of [`resolve_appex_embed_subdir_flat`]: macOS nests under
/// `Contents/{Extensions,XPCServices,AppClips,PlugIns}`, while flat-bundle Apple platforms use
/// top-level subdirectories.
pub fn resolve_appex_embed_subdir_for_platform(
    host_target: &ResolvedPbxTarget,
    dep_id: &str,
    dep_product_type: &str,
    platform: ApplePlatform,
) -> &'static str {
    if let Some(explicit) = host_target.dep_embed_subdirs.get(dep_id) {
        return explicit.for_platform(platform);
    }
    if platform == ApplePlatform::MacOs {
        match dep_product_type {
            "com.apple.product-type.xpc-service" => "Contents/XPCServices",
            "com.apple.product-type.application.on-demand-install-capable" => "Contents/AppClips",
            _ => AppexEmbedSubdir::resolve(None, dep_product_type).for_platform(platform),
        }
    } else {
        resolve_appex_embed_subdir_flat(host_target, dep_id, dep_product_type)
    }
}

/// Record an explicit `.appex` embed subdirectory for `dep_id` on a host target.
///
/// If the same dependency is already recorded with a different destination (for example, one Copy
/// Files phase embeds it in `PlugIns` and another embeds it in `Extensions`), report an explicit
/// `copy-files` unsupported input instead of silently overwriting the earlier destination.
pub(crate) fn record_appex_embed_subdir(
    dep_embed_subdirs: &mut BTreeMap<String, AppexEmbedSubdir>,
    dep_id: &str,
    subdir: AppexEmbedSubdir,
    host_target_name: &str,
    dep_label: &str,
    unsupported_inputs: &mut Vec<UnsupportedInput>,
) {
    if let Some(&existing) = dep_embed_subdirs.get(dep_id) {
        if existing != subdir {
            unsupported_inputs.push(UnsupportedInput::new(
                "copy-files",
                Some(host_target_name),
                format!(
                    "conflicting appex embed destinations for '{dep_label}': '{}' vs '{}'",
                    existing.as_flat_subdir(),
                    subdir.as_flat_subdir(),
                ),
            ));
        }
        return;
    }
    dep_embed_subdirs.insert(dep_id.to_string(), subdir);
}

/// True when `product_type` identifies an app extension (`.appex`) target that can be embedded
/// into a host app's `PlugIns/` or `Extensions/` directory.
pub fn is_embeddable_appex_product_type(product_type: &str) -> bool {
    matches!(
        product_type,
        "com.apple.product-type.app-extension"
            | "com.apple.product-type.app-extension.messages-sticker-pack"
            | "com.apple.product-type.app-extension.intents-service"
            | "com.apple.product-type.app-extension.messages"
            | "com.apple.product-type.extensionkit-extension"
            | "com.apple.product-type.watchkit2-extension"
            | "com.apple.product-type.tv-app-extension"
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceLanguage {
    Swift,
    C,
    ObjC,
    Cpp,
    ObjCpp,
    Assembly,
}

impl SourceLanguage {
    pub fn from_path(path: &Path) -> Option<Self> {
        match path
            .extension()
            .and_then(|s| s.to_str())?
            .to_ascii_lowercase()
            .as_str()
        {
            "swift" => Some(Self::Swift),
            "c" => Some(Self::C),
            "m" => Some(Self::ObjC),
            "cpp" | "cc" | "cxx" => Some(Self::Cpp),
            "mm" => Some(Self::ObjCpp),
            _ => None,
        }
    }

    /// Like [`Self::from_path`], also classifying `.s`/`.S` assembly sources for direct macOS
    /// SwiftPM targets (such as BoringSSL crypto routines) without changing the Linux plan-check
    /// classification of `.s` files in Xcode targets.
    pub fn from_path_with_assembly(path: &Path) -> Option<Self> {
        if let Some(lang) = Self::from_path(path) {
            return Some(lang);
        }
        let ext = path.extension().and_then(|s| s.to_str())?;
        if ext.eq_ignore_ascii_case("s") {
            Some(Self::Assembly)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PbxScriptStage {
    PreCompile,
    PostCompile,
    PreResources,
    #[default]
    PostLink,
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxShellScriptPhase {
    pub name: String,
    pub shell_path: String,
    pub shell_script: String,
    pub input_paths: Vec<String>,
    pub output_paths: Vec<String>,
    #[serde(default)]
    pub input_file_list_paths: Vec<String>,
    #[serde(default)]
    pub output_file_list_paths: Vec<String>,
    #[serde(default)]
    pub stage: PbxScriptStage,
    #[serde(default = "default_true_bool")]
    pub based_on_dependency_analysis: bool,
    #[serde(default)]
    pub run_only_for_deployment_postprocessing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PbxSourceFile {
    pub path: PathBuf,
    pub language: SourceLanguage,
    pub compiler_flags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PbxResourceItem {
    XcStrings(PathBuf),
    XcAssets(PathBuf),
    LocalizedFile { lang: String, path: PathBuf },
    BundleFile(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxRemoteSwiftPackageRef {
    pub id: String,
    pub repository_url: String,
    pub identity: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxSwiftPackageProductDep {
    pub product_name: String,
    pub package_dir: Option<PathBuf>,
    pub remote_url: Option<String>,
    pub package_identity: Option<String>,
}

/// The bundle identifier for `target`: the non-empty `override_id` if given, else the target's
/// resolved `PRODUCT_BUNDLE_IDENTIFIER`. Fails (instead of inventing one) when neither is set.
pub fn require_target_bundle_id(
    target: &ResolvedPbxTarget,
    override_id: Option<&str>,
) -> Result<String> {
    if let Some(id) = override_id.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(id.to_string());
    }
    let id = target.bundle_id.trim();
    if id.is_empty() {
        bail!(
            "target '{}' has no PRODUCT_BUNDLE_IDENTIFIER: set it in the target's build settings or .xcconfig, or pass `--bundle-id <id>` (MCP: `bundle_id`) for the app target",
            target.name
        );
    }
    Ok(id.to_string())
}

/// A file or directory a `PBXCopyFilesBuildPhase` copies into the product, other than dependency
/// products (embedded by their product type's rule) and `.xcframework`s (embedded by the link).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxCopyFile {
    pub src: PathBuf,
    /// Directory relative to the product bundle root (`Frameworks`, `Contents/Frameworks`, `""`
    /// for the wrapper), from `copy_files_bundle_dir`.
    pub bundle_dir: String,
    /// `ATTRIBUTES = (CodeSignOnCopy)`: Xcode signs the copy with the product's identity.
    pub code_sign_on_copy: bool,
    /// `ATTRIBUTES = (RemoveHeadersOnCopy)`: `Headers` and `PrivateHeaders` of a copied
    /// framework are left out.
    pub remove_headers_on_copy: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResolvedPbxTarget {
    pub id: String,
    pub name: String,
    pub product_name: String,
    pub module_name: String,
    pub product_type: String,
    pub bundle_id: String,
    pub marketing_version: String,
    pub current_project_version: String,
    pub deployment_target: String,
    pub explicit_deployment_target: Option<String>,
    pub infoplist_file: Option<PathBuf>,
    pub info_plist_properties: Dictionary,
    pub generate_infoplist: bool,
    pub code_sign_entitlements: Option<PathBuf>,
    pub inline_entitlements: Option<Dictionary>,
    pub bridging_header: Option<PathBuf>,
    #[serde(default)]
    pub public_headers: Vec<PathBuf>,
    #[serde(default)]
    pub private_headers: Vec<PathBuf>,
    #[serde(default)]
    pub project_headers: Vec<PathBuf>,
    #[serde(default)]
    pub prefix_header: Option<PathBuf>,
    #[serde(default)]
    pub modulemap_file: Option<PathBuf>,
    pub sources: Vec<PbxSourceFile>,
    pub header_search_dirs: Vec<PathBuf>,
    pub resources: Vec<PbxResourceItem>,
    pub interface_builder_files: Vec<PathBuf>,
    pub metal_sources: Vec<PathBuf>,
    pub icon_bundles: Vec<PathBuf>,
    #[serde(default)]
    pub core_data_models: Vec<PathBuf>,
    #[serde(default)]
    pub core_data_mapping_models: Vec<PathBuf>,
    #[serde(default)]
    pub intent_definitions: Vec<PathBuf>,
    #[serde(default)]
    pub ml_models: Vec<PathBuf>,
    #[serde(default)]
    pub scn_assets: Vec<PathBuf>,
    #[serde(default)]
    pub sprite_atlases: Vec<PathBuf>,
    #[serde(default)]
    pub build_rules: Vec<PbxBuildRule>,
    #[serde(default)]
    pub extra_build_rule_inputs: Vec<PathBuf>,
    /// Plain files and directories of Copy Files phases (see [`PbxCopyFile`]).
    #[serde(default)]
    pub copy_files: Vec<PbxCopyFile>,
    #[serde(default)]
    pub legacy_target: Option<PbxLegacyTargetSpec>,
    pub shell_script_phases: Vec<PbxShellScriptPhase>,
    pub xcframeworks: Vec<PathBuf>,
    pub system_frameworks: Vec<String>,
    #[serde(default)]
    pub weak_system_frameworks: Vec<String>,
    pub system_libraries: Vec<String>,
    pub dependency_target_ids: Vec<String>,
    /// Explicit `.appex` embed subdirectories recorded from `PBXCopyFilesBuildPhase` entries
    /// (keyed by dependency target ID), e.g., `dstSubfolderSpec = 1, dstPath = "Extensions"` ->
    /// [`AppexEmbedSubdir::Extensions`].
    #[serde(default)]
    pub dep_embed_subdirs: BTreeMap<String, AppexEmbedSubdir>,
    /// Dependency targets this target embeds through a Copy Files phase item without
    /// `RemoveHeadersOnCopy`: they keep `Headers`, `PrivateHeaders` and `Modules` in the app.
    /// Every other embedded framework is stripped of them, as Xcode's default embed does.
    #[serde(default)]
    pub dep_keep_headers: Vec<String>,
    pub swift_package_products: Vec<PbxSwiftPackageProductDep>,
    /// SwiftPM product names explicitly listed in this target's `Embed Frameworks`
    /// (`PBXCopyFilesBuildPhase`, `dstSubfolderSpec = 10`) phase.
    #[serde(default)]
    pub embedded_spm_products: Vec<String>,
    /// `.xcframework` paths explicitly listed in this target's `Embed Frameworks`
    /// (`PBXCopyFilesBuildPhase`, `dstSubfolderSpec = 10`) phase (as opposed to link-only
    /// "Do Not Embed" `.xcframework`s in `PBXFrameworksBuildPhase`).
    #[serde(default)]
    pub embedded_xcframeworks: Vec<PathBuf>,
    pub build_settings: BTreeMap<String, String>,
    /// Problems found while evaluating the build settings (unknown `$(VAR:modifier)`,
    /// reference cycles); the values are still Xcode's.
    pub settings_diagnostics: Vec<String>,
}

impl ResolvedPbxTarget {
    pub fn is_app_extension(&self) -> bool {
        matches!(
            self.product_type.as_str(),
            "com.apple.product-type.app-extension"
                | "com.apple.product-type.app-extension.messages-sticker-pack"
                | "com.apple.product-type.extensionkit-extension"
                | "com.apple.product-type.watchkit2-extension"
        )
    }

    pub fn is_unit_test(&self) -> bool {
        self.product_type == "com.apple.product-type.bundle.unit-test"
    }

    pub fn is_ui_test(&self) -> bool {
        self.product_type == "com.apple.product-type.bundle.ui-testing"
    }

    pub fn is_aggregate(&self) -> bool {
        self.product_type == PRODUCT_TYPE_AGGREGATE
    }

    pub fn is_legacy(&self) -> bool {
        self.product_type == PRODUCT_TYPE_LEGACY
    }

    pub fn is_app_clip(&self) -> bool {
        self.product_type == "com.apple.product-type.application.on-demand-install-capable"
    }

    pub fn is_xpc_service(&self) -> bool {
        self.product_type == "com.apple.product-type.xpc-service"
    }

    pub fn is_watch_app(&self) -> bool {
        self.product_type == "com.apple.product-type.application.watchapp2"
    }

    pub fn is_messages_app(&self) -> bool {
        self.product_type == "com.apple.product-type.application.messages"
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PbxProject {
    pub source_root: PathBuf,
    pub pbxproj_path: PathBuf,
    pub local_spm_packages: Vec<PathBuf>,
    pub remote_spm_packages: Vec<PbxRemoteSwiftPackageRef>,
    pub targets: Vec<ResolvedPbxTarget>,
    /// Inputs the Linux builder cannot reproduce (checked against the build graph at plan time).
    pub unsupported_inputs: Vec<UnsupportedInput>,
    /// Xcode 16 `PBXFileSystemSynchronizedRootGroup` roots discovered in this project (used to
    /// invalidate `pbx-plan-v5` caches when files are added, renamed, or removed on disk).
    #[serde(default)]
    pub sync_group_roots: Vec<PathBuf>,
    /// Base directories expanded via recursive `HEADER_SEARCH_PATHS` (`/**`) entries.
    #[serde(default)]
    pub recursive_header_roots: Vec<PathBuf>,
    /// Verified CocoaPods `Pods/` root directory when this graph was loaded from an `.xcworkspace`
    /// referencing a generated `Pods/Pods.xcodeproj` alongside `Pods/Manifest.lock`.
    #[serde(default)]
    pub cocoapods_pods_root: Option<PathBuf>,
    /// Declared build configuration names (from `XCConfigurationList` or `project.yml` `configs:`).
    #[serde(default)]
    pub available_configurations: Vec<String>,
    /// `PBXProject.attributes.TargetAttributes[<test_target_id>].TestTargetID -> <host_target_id>`
    /// mappings used to disambiguate hosted unit-test targets when multiple apps share `PRODUCT_NAME`.
    #[serde(default)]
    pub test_target_ids: BTreeMap<String, String>,
}
