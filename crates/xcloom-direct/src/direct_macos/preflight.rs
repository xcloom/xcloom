use super::*;
use crate::pbxproj_build::{
    collect_cocoapods_cache_input_files, collect_plan_unsupported_inputs, detect_project_kind,
    display_rel, parse_xcworkspace_project_for_platform, parse_xcworkspace_project_graph,
    unique_cache_tmp_path, LinuxProjectKind, PbxProject, ResolvedPbxTarget, ResolvedWorkspaceGraph,
    PRODUCT_TYPE_RESOURCE_BUNDLE,
};
use crate::product_spec::live::{check_active_xcode, ActiveXcodeSpecs};
use crate::spm_graph::{
    verify_pbx_spm_products_for_platform, PbxSpmVerifyOptions, SpmProductCheckOutcome,
    StatHashCache,
};
use crate::unsupported::UnsupportedInput;
use crate::xcodegen::{
    parse_xcodegen_file, xcodegen_declared_scheme_names, xcodegen_resolve_scheme_target_hint,
    xcodegen_resolve_scheme_testable_names, xcodegen_scheme_unsupported_inputs,
};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};

use crate::xcscheme::{
    resolve_scheme_blueprint_name, resolve_scheme_testable_names,
    scheme_file_has_build_pre_shell_actions, scheme_file_unsupported_inputs_for_build,
    scheme_file_unsupported_inputs_for_platform, xcodeproj_scheme_file, SchemeUse,
};

/// Machine-readable classification for user-input errors proven during Direct Engine preflight
/// or project loading (such as a nonexistent `--scheme` or misspelled `--configuration`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DirectInvalidInputKind {
    UnknownScheme,
    UnknownConfiguration,
}

impl DirectInvalidInputKind {
    /// Stable CLI `--json` error code corresponding to this input error.
    pub fn cli_error_code(self) -> &'static str {
        match self {
            Self::UnknownScheme => "scheme_not_detected",
            Self::UnknownConfiguration => "usage_error",
        }
    }
}

// The scheme list at the end of an unknown-scheme message, written by
// `detect_unknown_scheme_error` and read back by `DirectInvalidInputError::available_schemes`.
const AVAILABLE_SCHEMES: &str = "available schemes: ";
const AVAILABLE_TARGETS: &str = "available targets: ";
const AND_TARGETS: &str = "; targets: ";
const LIST_SEP: &str = ", ";

/// Typed user-input error emitted when a build/test invocation specifies an invalid `--scheme` or
/// `--configuration` against the project's declared schemes/targets/configurations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectInvalidInputError {
    pub kind: DirectInvalidInputKind,
    pub message: String,
}

impl DirectInvalidInputError {
    pub fn new(kind: DirectInvalidInputKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn unknown_scheme(message: impl Into<String>) -> Self {
        Self::new(DirectInvalidInputKind::UnknownScheme, message)
    }

    pub fn unknown_configuration(message: impl Into<String>) -> Self {
        Self::new(DirectInvalidInputKind::UnknownConfiguration, message)
    }

    pub fn code(&self) -> &'static str {
        self.kind.cli_error_code()
    }

    /// The `--scheme` values an unknown-scheme message lists: the shared schemes, or the targets
    /// when the project has no shared scheme. Reads the list `detect_unknown_scheme_error` writes
    /// at the end of the message; empty for other kinds and when the project lists none.
    pub fn available_schemes(&self) -> Vec<String> {
        if self.kind != DirectInvalidInputKind::UnknownScheme {
            return Vec::new();
        }
        let Some(start) = self.message.rfind(" (available ") else {
            return Vec::new();
        };
        let tail = self.message[start + 2..].trim_end_matches(')');
        let Some(list) = tail
            .strip_prefix(AVAILABLE_SCHEMES)
            .or_else(|| tail.strip_prefix(AVAILABLE_TARGETS))
        else {
            return Vec::new();
        };
        let list = list.split(AND_TARGETS).next().unwrap_or("");
        list.split(LIST_SEP)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|e| e.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for DirectInvalidInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DirectInvalidInputError {}

/// Fast preflight verdict for `--engine auto` deciding whether `build_macos_direct` can own a local
/// macOS build (Debug, Release, or custom configuration) or whether to fall back explicitly to
/// `xcodebuild` with a reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectAutoPreflight {
    Eligible {
        project_kind: LinuxProjectKind,
    },
    NeedsRemoteSpmResolve {
        project_kind: LinuxProjectKind,
        missing_identities: Vec<String>,
    },
    /// The caller supplied an invalid user input (such as a nonexistent `--scheme` or misspelled
    /// `--configuration`) that neither the Direct Engine nor `xcodebuild` can build cleanly. Fail
    /// fast with actionable choices instead of falling back to `xcodebuild`.
    InvalidInput {
        kind: DirectInvalidInputKind,
        reason: String,
    },
    Fallback {
        reason: String,
    },
}

impl DirectAutoPreflight {
    /// Human-readable fallback reason when direct-engine preflight is not immediately eligible.
    pub fn fallback_reason(&self) -> Option<String> {
        match self {
            Self::Eligible { .. } => None,
            Self::InvalidInput { reason, .. } | Self::Fallback { reason } => Some(reason.clone()),
            Self::NeedsRemoteSpmResolve {
                missing_identities, ..
            } => {
                let first = missing_identities
                    .first()
                    .map(String::as_str)
                    .unwrap_or("unknown");
                Some(format!(
                    "remote SwiftPM package '{first}' has no pre-seeded local SourcePackages checkout"
                ))
            }
        }
    }

    /// Actionable user-input error when preflight proved the requested build cannot succeed on any
    /// engine (for example, an unknown `--scheme` or misspelled `--configuration`).
    pub fn invalid_input_reason(&self) -> Option<&str> {
        match self {
            Self::InvalidInput { reason, .. } => Some(reason.as_str()),
            _ => None,
        }
    }

    /// Structured user-input error kind + message when preflight rejected invalid input.
    pub fn invalid_input_error(&self) -> Option<DirectInvalidInputError> {
        match self {
            Self::InvalidInput { kind, reason } => {
                Some(DirectInvalidInputError::new(*kind, reason.clone()))
            }
            _ => None,
        }
    }
}

pub(super) fn collect_container_scheme_names(
    container: &Path,
    include_userdata: bool,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let collect_dir = |dir: &Path, out: &mut BTreeSet<String>| {
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("xcscheme"))
                    && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
                {
                    let s = stem.trim();
                    if !s.is_empty() {
                        out.insert(s.to_string());
                    }
                }
            }
        }
    };
    collect_dir(&container.join("xcshareddata/xcschemes"), &mut names);
    if include_userdata && let Ok(rd) = fs::read_dir(container.join("xcuserdata")) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                collect_dir(&p.join("xcschemes"), &mut names);
            }
        }
    }
    names
}

fn local_spm_manifest_mentions_scheme(pkg_dir: &Path, scheme: &str) -> bool {
    if pkg_dir.file_name().and_then(|s| s.to_str()) == Some(scheme) {
        return true;
    }
    let quoted_dbl = format!("\"{scheme}\"");
    let manifest_path = pkg_dir.join("Package.swift");
    match xcloom_core::fs_safe::read_bounded_regular_bytes(
        &manifest_path,
        2 * 1024 * 1024,
        Some(pkg_dir),
    ) {
        Ok(bytes) => std::str::from_utf8(&bytes).is_ok_and(|raw| raw.contains(&quoted_dbl)),
        Err(xcloom_core::fs_safe::BoundedReadError::Io(e))
            if e.kind() == std::io::ErrorKind::NotFound =>
        {
            false
        }
        // Symlinked, oversized, FIFO, or unreadable manifest: cannot prove the scheme does not
        // exist, so fail safe and let `xcodebuild` decide instead of throwing `UnknownScheme`.
        Err(_) => true,
    }
}

fn container_display_label(resolved_kind: LinuxProjectKind, resolved_path: &Path) -> String {
    match resolved_kind {
        LinuxProjectKind::XcodeProj => {
            let xp =
                if resolved_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                    resolved_path.parent().unwrap_or(resolved_path)
                } else {
                    resolved_path
                };
            xp.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("project.xcodeproj")
                .to_string()
        }
        LinuxProjectKind::XcWorkspace => {
            let ws_dir = if resolved_path.file_name().and_then(|s| s.to_str())
                == Some("contents.xcworkspacedata")
            {
                resolved_path.parent().unwrap_or(resolved_path)
            } else {
                resolved_path
            };
            ws_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("workspace.xcworkspace")
                .to_string()
        }
        LinuxProjectKind::XcodeGen => resolved_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("project.yml")
            .to_string(),
        LinuxProjectKind::SwiftPackage | LinuxProjectKind::Auto => resolved_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("project")
            .to_string(),
    }
}

/// Determine whether a requested `--configuration` is absent from the project's declared build
/// configurations (`XCBuildConfiguration` names in `.xcodeproj`/`.xcworkspace` or `configs:` in
/// `project.yml`). Matching is exact-case, matching `xcodebuild` (which silently falls back to
/// `defaultConfigurationName` on wrong case such as `release` for `Release`).
pub(super) fn detect_unknown_configuration_error(
    resolved_kind: LinuxProjectKind,
    resolved_path: &Path,
    proj: &PbxProject,
    configuration: &str,
) -> Option<String> {
    let req = configuration.trim();
    if req.is_empty() || proj.available_configurations.is_empty() {
        return None;
    }
    if proj.available_configurations.iter().any(|c| c == req) {
        return None;
    }
    let container_label = container_display_label(resolved_kind, resolved_path);
    Some(format!(
        "configuration '{req}' not found in {container_label} (available configurations: {})",
        proj.available_configurations.join(", ")
    ))
}

/// Fast project-level `--configuration` validation for all local build engines (`auto`, `direct`,
/// `xcodebuild`) and modes (`build`, `archive`, `testflight`), catching misspelled configurations
/// before launching a slow fallback build into a bogus `<Config>-iphonesimulator/` directory.
pub fn validate_local_build_configuration(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    configuration: &str,
    untrusted_pr: bool,
    project_path: Option<&Path>,
) -> std::result::Result<(), DirectInvalidInputError> {
    let req = configuration.trim();
    if req.is_empty() {
        return Ok(());
    }
    let project_candidate = resolve_preflight_project_candidate(repo_real, vcfg, project_path);
    let Ok((resolved_kind, resolved_path)) =
        detect_project_kind(&project_candidate, LinuxProjectKind::Auto)
    else {
        return Ok(());
    };
    let proj = match resolved_kind {
        LinuxProjectKind::XcodeProj => {
            let xcodeproj_dir =
                if resolved_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                    resolved_path
                        .parent()
                        .unwrap_or(&resolved_path)
                        .to_path_buf()
                } else {
                    resolved_path.clone()
                };
            let confine_canon =
                resolve_trusted_project_confine_root(repo_real, &xcodeproj_dir, vcfg, untrusted_pr);
            match crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform_confined(
                &resolved_path,
                req,
                ApplePlatform::IosSimulator,
                Some("26.0"),
                &BTreeMap::new(),
                &confine_canon,
            ) {
                Ok(p) => p,
                Err(_) => return Ok(()),
            }
        }
        LinuxProjectKind::XcWorkspace => {
            let ws_real =
                fs::canonicalize(&resolved_path).unwrap_or_else(|_| resolved_path.clone());
            let confine_canon =
                resolve_trusted_project_confine_root(repo_real, &ws_real, vcfg, untrusted_pr);
            match parse_xcworkspace_project_for_platform(
                &ws_real,
                Some(&confine_canon),
                None,
                req,
                ApplePlatform::IosSimulator,
                Some("26.0"),
            ) {
                Ok(ws) => ws.merged_project,
                Err(_) => return Ok(()),
            }
        }
        LinuxProjectKind::XcodeGen => {
            match parse_xcodegen_file(&resolved_path, req, Some("26.0")) {
                Ok(p) => p,
                Err(_) => return Ok(()),
            }
        }
        LinuxProjectKind::SwiftPackage | LinuxProjectKind::Auto => return Ok(()),
    };
    if let Some(reason) =
        detect_unknown_configuration_error(resolved_kind, &resolved_path, &proj, req)
    {
        return Err(DirectInvalidInputError::unknown_configuration(reason));
    }
    Ok(())
}

/// Determine whether an explicit `--scheme` is provably absent from a cleanly parsed project or
/// workspace (so falling back to `xcodebuild` would only fail slower and lose the available scheme
/// list). Returns `None` whenever the scheme might legitimately exist outside `PbxProject` (such
/// as a user-local `.xcscheme`, a local SwiftPM product scheme, or an unparsed workspace member).
pub(super) fn detect_unknown_scheme_error(
    resolved_kind: LinuxProjectKind,
    resolved_path: &Path,
    proj: &PbxProject,
    scheme: &str,
) -> Option<String> {
    let req = scheme.trim();
    if req.is_empty() {
        return None;
    }

    // 1. Check all targets in the parsed project(s) (any product type: app, framework, test, etc.).
    if proj
        .targets
        .iter()
        .any(|t| t.name == req || t.product_name == req)
    {
        return None;
    }

    // 2. Check referenced SwiftPM products and local SwiftPM packages (Xcode auto-generates schemes
    //    for local SwiftPM packages/products).
    if proj.targets.iter().any(|t| {
        t.swift_package_products
            .iter()
            .any(|p| p.product_name == req || p.package_identity.as_deref() == Some(req))
    }) {
        return None;
    }
    if proj
        .local_spm_packages
        .iter()
        .any(|pkg| local_spm_manifest_mentions_scheme(pkg, req))
    {
        return None;
    }

    // 3. Collect shared & user-local `.xcscheme` files from the container(s).
    let mut shared_schemes: BTreeSet<String> = BTreeSet::new();
    let mut all_schemes: BTreeSet<String> = BTreeSet::new();
    let container_label: String;

    match resolved_kind {
        LinuxProjectKind::XcodeProj => {
            let xp =
                if resolved_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                    resolved_path.parent().unwrap_or(resolved_path)
                } else {
                    resolved_path
                };
            container_label = xp
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("project.xcodeproj")
                .to_string();
            shared_schemes.extend(collect_container_scheme_names(xp, false));
            all_schemes.extend(collect_container_scheme_names(xp, true));
        }
        LinuxProjectKind::XcWorkspace => {
            let ws_dir = if resolved_path.file_name().and_then(|s| s.to_str())
                == Some("contents.xcworkspacedata")
            {
                resolved_path.parent().unwrap_or(resolved_path)
            } else {
                resolved_path
            };
            let ws = crate::xcworkspace::parse_xcworkspace(ws_dir).ok()?;
            // If any member project is missing on disk or any workspace-level SwiftPM package
            // mentions the requested scheme, stay fail-safe and let xcodebuild decide.
            if ws.projects.iter().any(|p| !p.exists()) {
                return None;
            }
            if ws
                .spm_packages
                .iter()
                .any(|pkg| local_spm_manifest_mentions_scheme(pkg, req))
            {
                return None;
            }
            container_label = ws_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("workspace.xcworkspace")
                .to_string();
            shared_schemes.extend(collect_container_scheme_names(ws_dir, false));
            all_schemes.extend(collect_container_scheme_names(ws_dir, true));
            for mp in &ws.projects {
                if mp.file_stem().and_then(|s| s.to_str()) == Some("Pods") {
                    continue;
                }
                shared_schemes.extend(collect_container_scheme_names(mp, false));
                all_schemes.extend(collect_container_scheme_names(mp, true));
            }
        }
        LinuxProjectKind::XcodeGen => {
            container_label = resolved_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("project.yml")
                .to_string();
            for sname in xcodegen_declared_scheme_names(resolved_path, &proj.source_root) {
                shared_schemes.insert(sname.clone());
                all_schemes.insert(sname);
            }
        }
        LinuxProjectKind::SwiftPackage | LinuxProjectKind::Auto => return None,
    }

    if all_schemes.contains(req) {
        return None;
    }

    let mut targets: Vec<&str> = proj
        .targets
        .iter()
        .filter(|t| !t.is_aggregate())
        .map(|t| t.name.as_str())
        .collect();
    if targets.is_empty() {
        targets = proj.targets.iter().map(|t| t.name.as_str()).collect();
    }
    let schemes_vec: Vec<&str> = shared_schemes.iter().map(String::as_str).collect();

    let available_desc = match (schemes_vec.is_empty(), targets.is_empty()) {
        (false, false) if schemes_vec != targets => format!(
            "{AVAILABLE_SCHEMES}{}{AND_TARGETS}{}",
            schemes_vec.join(LIST_SEP),
            targets.join(LIST_SEP)
        ),
        (false, _) => format!("{AVAILABLE_SCHEMES}{}", schemes_vec.join(LIST_SEP)),
        (true, false) => format!("{AVAILABLE_TARGETS}{}", targets.join(LIST_SEP)),
        (true, true) => "no schemes or targets found".to_string(),
    };

    Some(format!(
        "scheme '{req}' not found in {container_label} ({available_desc})"
    ))
}

/// Verify every directly linked `.xcframework` on non-delegated targets has a compatible slice
/// for `(platform, target_arch)` before entering the Direct Engine. Missing paths are tolerated
/// only when trusted shell scripts / aggregate / legacy targets / custom build rules may generate
/// them during the build; existing `.xcframework` bundles are always checked via `Info.plist`.
fn check_target_xcframeworks_for_preflight(
    targets: &[&ResolvedPbxTarget],
    delegated_ids: &BTreeSet<String>,
    platform: ApplePlatform,
    target_arch: &str,
    allow_run_scripts: bool,
    has_trusted_build_pre_actions: bool,
) -> Option<String> {
    let may_generate_xcf = allow_run_scripts
        && (has_trusted_build_pre_actions
            || targets.iter().any(|t| {
                !t.shell_script_phases.is_empty()
                    || t.is_aggregate()
                    || t.is_legacy()
                    || !t.build_rules.is_empty()
            }));
    for t in targets {
        if delegated_ids.contains(&t.id) {
            continue;
        }
        for xcf_path in &t.xcframeworks {
            if !xcf_path.is_dir() && may_generate_xcf {
                continue;
            }
            if let Err(e) = crate::xcframework::preflight_check_xcframework_slice(
                xcf_path,
                platform,
                target_arch,
            ) {
                return Some(format!(
                    "target '{}' links .xcframework incompatible with direct engine: {e:#}",
                    t.name
                ));
            }
        }
    }
    None
}

/// The first Xcode tool a target in `build_order` needs that `developer_dir` lacks, as a fallback
/// reason (shared by app and test preflight).
pub(super) fn missing_resource_tool(
    build_order: &[&ResolvedPbxTarget],
    developer_dir: Option<&Path>,
) -> Option<String> {
    use super::toolchain::{
        developer_dir_has_coremlc, developer_dir_has_ibtool, developer_dir_has_intentbuilderc,
        developer_dir_has_metal, developer_dir_has_momc, developer_dir_has_scntool,
    };
    type Needs = fn(&ResolvedPbxTarget) -> bool;
    type Probe = fn(Option<&Path>) -> bool;
    type ToolCheck = (Needs, Probe, &'static str, &'static str);
    let checks: [ToolCheck; 7] = [
        (
            |t| !t.core_data_mapping_models.is_empty(),
            developer_dir_has_mapc,
            "Core Data mapping model (.xcmappingmodel)",
            "mapc",
        ),
        (
            |t| !t.intent_definitions.is_empty(),
            developer_dir_has_intentbuilderc,
            "SiriKit .intentdefinition",
            "intentbuilderc",
        ),
        (
            |t| !t.ml_models.is_empty(),
            developer_dir_has_coremlc,
            "Core ML model (.mlmodel/.mlpackage)",
            "coremlc",
        ),
        (
            |t| !t.scn_assets.is_empty(),
            developer_dir_has_scntool,
            "SceneKit .scnassets",
            "scntool",
        ),
        (
            |t| !t.interface_builder_files.is_empty(),
            developer_dir_has_ibtool,
            "Interface Builder file (.storyboard/.xib)",
            "ibtool",
        ),
        (
            |t| !t.core_data_models.is_empty(),
            developer_dir_has_momc,
            "Core Data model (.xcdatamodeld)",
            "momc",
        ),
        (
            |t| !t.metal_sources.is_empty(),
            developer_dir_has_metal,
            "Metal shader (.metal)",
            "metal (Metal Toolchain component)",
        ),
    ];
    for (needs, has, what, tool) in checks {
        if build_order.iter().any(|t| needs(t)) && !has(developer_dir) {
            return Some(format!(
                "project contains {what}, and '{tool}' is unavailable in DEVELOPER_DIR"
            ));
        }
    }
    None
}

/// Why `--engine auto` sends `mode` to xcodebuild before looking at the project, if it does.
/// `build` and `archive` run on the Direct Engine. An archive is for a device and is signed for
/// distribution: an `ios-simulator` archive, and an archive without a certificate and profile in
/// the XCLoom store or on the command line (xcodebuild would sign it with the Keychain), go to
/// xcodebuild. The archive's artifacts are checked after the build
/// (`xcloom_worker` `verify_direct_archive`).
pub(super) fn archive_or_build_mode_reason(
    mode: &str,
    platform: ApplePlatform,
    has_direct_signing: bool,
) -> Option<String> {
    match mode {
        "build" => None,
        "archive" if platform == ApplePlatform::IosSimulator => Some(
            "an ios-simulator archive goes to xcodebuild (archives are built for devices)"
                .to_string(),
        ),
        "archive" if !has_direct_signing => Some(
            "archive has no distribution certificate and profile in the XCLoom cache or on the command line, so xcodebuild signs it with the Keychain"
                .to_string(),
        ),
        "archive" => None,
        _ => Some(format!(
            "mode '{mode}' requires xcodebuild (auto direct targets local build and archive)"
        )),
    }
}

/// Format every remaining blocking [`UnsupportedInput`] into a single deterministic,
/// non-truncating preflight fallback reason.
///
/// Distinct `(category, item)` entries are sorted deterministically so multi-target graphs always
/// report the same order and never drop secondary blocking settings behind the first one. A single
/// unique entry preserves the exact historical `"{prefix} [cat]: item{extra}"` format.
pub(crate) fn format_unsupported_preflight_reason(
    prefix: &str,
    issues: &[UnsupportedInput],
    untrusted_pr: bool,
) -> String {
    let mut grouped: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    for u in issues {
        let targets = grouped
            .entry((u.category.as_str(), u.item.as_str()))
            .or_default();
        if let Some(t) = u.target.as_deref() {
            targets.insert(t);
        }
    }
    let untrusted_suffix = |cat: &str| -> &'static str {
        if untrusted_pr
            && matches!(
                cat,
                "run-script" | "aggregate-target" | "legacy-target" | "build-rule"
            )
        {
            " (disallowed under --untrusted-pr)"
        } else {
            ""
        }
    };
    if grouped.len() <= 1 {
        if let Some(((cat, item), _)) = grouped.into_iter().next() {
            return format!("{prefix} [{cat}]: {item}{}", untrusted_suffix(cat));
        }
        return prefix.to_string();
    }
    let parts: Vec<String> = grouped
        .into_iter()
        .map(|((cat, item), targets)| {
            let tgt_suffix = if targets.is_empty() {
                String::new()
            } else {
                let list: Vec<&str> = targets.into_iter().collect();
                format!(" ({})", list.join(", "))
            };
            format!("[{cat}]: {item}{tgt_suffix}{}", untrusted_suffix(cat))
        })
        .collect();
    format!("{prefix} {}", parts.join("; "))
}

/// Unified direct-engine unsupported-input filter shared by both `preflight_direct_macos_eligibility`
/// and `build_macos_direct` so preflight and execution never drift on which build rules are eligible.
pub(super) fn filter_direct_plan_unsupported_inputs(
    proj: &PbxProject,
    app_target: &ResolvedPbxTarget,
    build_order: &[&ResolvedPbxTarget],
    allow_run_scripts: bool,
    platform: ApplePlatform,
    specs: &ActiveXcodeSpecs,
    ctx: super::eligibility::EligibilityContext<'_>,
) -> Vec<UnsupportedInput> {
    let mut targets: Vec<&ResolvedPbxTarget> = vec![app_target];
    for t in build_order {
        if !targets.iter().any(|x| x.id == t.id) {
            targets.push(t);
        }
    }
    let mut spec_drift = super::eligibility::spec_drift_inputs(targets.iter().copied(), specs);
    if !matches!(
        specs,
        ActiveXcodeSpecs::NoXcode | ActiveXcodeSpecs::Unreadable { .. }
    ) && crate::product_spec::live::certified_rules_for_developer_dir(ctx.developer_dir)
        .is_none()
    {
        spec_drift.push(UnsupportedInput::new(
            "xcode-spec-drift",
            None,
            "certified Xcode .xcspec rules are unavailable for the active developer directory",
        ));
    }
    collect_plan_unsupported_inputs(proj, app_target, build_order)
        .into_iter()
        .chain(super::eligibility::unmodeled_setting_inputs(
            targets.iter().copied(),
            platform,
        ))
        .chain(super::eligibility::platform_inputs_with_context(
            targets.iter().copied(),
            platform,
            ctx,
        ))
        .chain(spec_drift)
        .chain(super::eligibility::merge_inputs(app_target, &targets))
        .chain(super::eligibility::copy_files_inputs(
            &assembled_targets(app_target, &targets),
            &targets,
        ))
        .filter(|u| {
            if matches!(
                u.category.as_str(),
                "core-data-model"
                    | "interface-builder"
                    | "metal"
                    | "asset-catalog"
                    | "intents"
                    | "ml-model"
            ) {
                return false;
            }
            if u.category == "compiled-resource" {
                let low = u.item.to_ascii_lowercase();
                if low.ends_with(".icon")
                    || low.ends_with(".xcstickers")
                    || low.ends_with(".scnassets")
                    || low.ends_with(".spriteatlas")
                {
                    return false;
                }
            }
            if u.category == "unsupported-source" {
                let low = u.item.to_ascii_lowercase();
                if low.ends_with(".s") {
                    return false;
                }
                if allow_run_scripts
                    && let Some(tname) = u.target.as_deref()
                    && let Some(t) = build_order.iter().find(|t| t.name == tname)
                {
                    let cand = Path::new(&u.item);
                    if t.build_rules.iter().any(|r| {
                        is_supported_pbx_build_rule(r)
                            && crate::pbxproj_build::pbx_build_rule_matches_path(r, cand)
                    }) {
                        return false;
                    }
                }
            }
            if u.category == "product-type" {
                if let Some(tname) = u.target.as_deref()
                    && let Some(t) = build_order.iter().find(|t| t.name == tname)
                    && (is_direct_macos_supported_dep_product_type(&t.product_type)
                        || (allow_run_scripts
                            && t.product_type == crate::pbxproj_build::PRODUCT_TYPE_LEGACY))
                {
                    return false;
                }
                if u.item
                    .contains(&format!("({PRODUCT_TYPE_RESOURCE_BUNDLE})"))
                {
                    return false;
                }
            }
            if u.category == "cocoapods" && proj.cocoapods_pods_root.is_some() {
                if u.target.is_none() {
                    return false;
                }
                if allow_run_scripts && u.item.starts_with("PBXShellScriptBuildPhase ") {
                    return false;
                }
            }
            if allow_run_scripts
                && matches!(
                    u.category.as_str(),
                    "run-script" | "aggregate-target" | "legacy-target"
                )
            {
                return false;
            }
            if u.category == "on-demand-resources"
                && let Some(tname) = u.target.as_deref()
                && let Some(t) = targets.iter().find(|t| t.name == tname)
            {
                let odr_off = match crate::pbxproj_build::setting_values::boolean(
                    &t.build_settings,
                    "ENABLE_ON_DEMAND_RESOURCES",
                ) {
                    Ok(Some(false)) => true,
                    Ok(None) => {
                        super::actool_settings::enable_on_demand_resources_product_default(
                            t, platform,
                        ) == Ok(false)
                    }
                    Ok(Some(true)) | Err(_) => false,
                };
                if odr_off {
                    return false;
                }
            }
            if allow_run_scripts
                && u.category == "build-rule"
                && let Some(tname) = u.target.as_deref()
                && let Some(t) = build_order.iter().find(|t| t.name == tname)
                && !t.build_rules.is_empty()
                && t.build_rules.iter().all(is_supported_pbx_build_rule)
            {
                return false;
            }
            true
        })
        .collect()
}

pub(super) fn resolve_preflight_project_candidate(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    explicit_project_path: Option<&Path>,
) -> PathBuf {
    if let Some(explicit) = explicit_project_path.filter(|p| !p.as_os_str().is_empty()) {
        return if explicit.is_absolute() {
            explicit.to_path_buf()
        } else {
            repo_real.join(explicit)
        };
    }
    if let Some(cfg) = vcfg {
        if !cfg.workspace.trim().is_empty() {
            return repo_real.join(cfg.workspace.trim());
        }
        if !cfg.project.trim().is_empty() {
            return repo_real.join(cfg.project.trim());
        }
    }
    repo_real.to_path_buf()
}

/// Fast, subprocess-free preflight checking whether `--engine auto` can run this local macOS build
/// through the native direct engine (`direct_macos.rs`) or must fall back explicitly to `xcodebuild`.
#[allow(clippy::too_many_arguments)]
pub fn preflight_direct_macos_eligibility(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    platform: ApplePlatform,
    configuration: &str,
    mode: &str,
    untrusted_pr: bool,
    has_direct_device_signing: bool,
    has_xcodebuild_override: bool,
    cloned_source_packages_dirs: &[PathBuf],
) -> DirectAutoPreflight {
    preflight_direct_macos_eligibility_with_developer_dir(
        repo_real,
        vcfg,
        scheme,
        platform,
        configuration,
        mode,
        untrusted_pr,
        has_direct_device_signing,
        has_xcodebuild_override,
        cloned_source_packages_dirs,
        None,
        None,
    )
}

/// Same as [`preflight_direct_macos_eligibility`], checking toolchain tools (`mapc`,
/// `appintentsmetadataprocessor`) against an explicitly resolved `DEVELOPER_DIR` and evaluating an
/// optional explicit `-workspace`/`-project` container path so preflight and the direct build
/// always inspect the exact same container and Xcode installation.
#[allow(clippy::too_many_arguments)]
pub fn preflight_direct_macos_eligibility_with_developer_dir(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    platform: ApplePlatform,
    configuration: &str,
    mode: &str,
    untrusted_pr: bool,
    has_direct_device_signing: bool,
    has_xcodebuild_override: bool,
    cloned_source_packages_dirs: &[PathBuf],
    developer_dir: Option<&Path>,
    project_path: Option<&Path>,
) -> DirectAutoPreflight {
    preflight_direct_macos_eligibility_with_cache(
        repo_real,
        vcfg,
        scheme,
        platform,
        configuration,
        mode,
        untrusted_pr,
        has_direct_device_signing,
        has_xcodebuild_override,
        cloned_source_packages_dirs,
        developer_dir,
        project_path,
        None,
        &BTreeMap::new(),
    )
}

/// Same as [`preflight_direct_macos_eligibility_with_developer_dir`], additionally sharing the
/// probed toolchain metadata and in-process/on-disk `pbx-plan-v5` cache (`cache_dir` +
/// `extra_build_settings`) with `build_macos_direct` so large `.xcodeproj`/`.xcworkspace` graphs
/// (`Wikipedia-iOS`, `Signal-iOS`) are parsed ONCE instead of twice.
#[allow(clippy::too_many_arguments)]
pub fn preflight_direct_macos_eligibility_with_cache(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    platform: ApplePlatform,
    configuration: &str,
    mode: &str,
    untrusted_pr: bool,
    has_direct_device_signing: bool,
    has_xcodebuild_override: bool,
    cloned_source_packages_dirs: &[PathBuf],
    developer_dir: Option<&Path>,
    project_path: Option<&Path>,
    cache_dir: Option<&Path>,
    extra_build_settings: &BTreeMap<String, String>,
) -> DirectAutoPreflight {
    if let Some(reason) = archive_or_build_mode_reason(mode, platform, has_direct_device_signing) {
        return DirectAutoPreflight::Fallback { reason };
    }
    if has_xcodebuild_override {
        return DirectAutoPreflight::Fallback {
            reason: "custom xcodebuild binary override specified".to_string(),
        };
    }
    if platform == ApplePlatform::Ios && !has_direct_device_signing {
        return DirectAutoPreflight::Fallback {
            // `build`, `run`, `hot` and `preview` all reach this; only some have
            // `--adhoc-inspect`, so the reason names the signing inputs and no flag.
            reason: "iphoneos device build has no signing certificate and profile in the XCLoom cache or on the command line, so xcodebuild signs it with the Keychain".to_string(),
        };
    }
    let project_candidate = resolve_preflight_project_candidate(repo_real, vcfg, project_path);
    if let Err(reason) = check_cocoapods_preflight_readiness(repo_real, &project_candidate) {
        return DirectAutoPreflight::Fallback { reason };
    }

    let (resolved_kind, resolved_path) =
        match detect_project_kind(&project_candidate, LinuxProjectKind::Auto) {
            Ok(pair) => pair,
            Err(e) => {
                return DirectAutoPreflight::Fallback {
                    reason: format!("no supported direct-engine project detected ({e})"),
                };
            }
        };

    if resolved_kind == LinuxProjectKind::SwiftPackage {
        if !matches!(platform, ApplePlatform::MacOs | ApplePlatform::IosSimulator) {
            return DirectAutoPreflight::Fallback {
                reason: format!(
                    "standalone Package.swift direct build supports macos and ios-simulator (requested '{}')",
                    platform.as_str()
                ),
            };
        }
        let cfg_trimmed = configuration.trim();
        if !cfg_trimmed.is_empty()
            && !cfg_trimmed.eq_ignore_ascii_case("debug")
            && !cfg_trimmed.eq_ignore_ascii_case("release")
        {
            return DirectAutoPreflight::InvalidInput {
                kind: DirectInvalidInputKind::UnknownConfiguration,
                reason: format!(
                    "configuration '{}' not supported for standalone Package.swift (available: [\"Debug\", \"Release\"])",
                    cfg_trimmed
                ),
            };
        }
        let pkg_root = if resolved_path.is_file() {
            resolved_path
                .parent()
                .unwrap_or(&resolved_path)
                .to_path_buf()
        } else {
            resolved_path.clone()
        };
        let confine_canon =
            resolve_trusted_project_confine_root(repo_real, &pkg_root, vcfg, untrusted_pr);
        let eff_sp_dirs =
            standalone_spm_effective_source_packages_dirs(&pkg_root, cloned_source_packages_dirs);
        let swift_ver_hint = cache_dir.and_then(|cdir| {
            probe_macos_direct_toolchain_with_cache(platform, developer_dir, Some(cdir))
                .ok()
                .map(|tc| tc.swift_version)
                .filter(|s| !s.is_empty())
        });
        return match crate::spm_graph::verify_standalone_spm_package_with_options(
            &crate::spm_graph::StandaloneSpmVerifyRequest {
                pkg_root: &pkg_root,
                confine_root: &confine_canon,
                scheme,
                platform,
                for_tests: false,
                cloned_source_packages_dirs: &eff_sp_dirs,
                allow_untrusted_plugins: !untrusted_pr,
                swift_version_hint: swift_ver_hint.as_deref(),
                cache_dir,
                developer_dir,
            },
        ) {
            crate::spm_graph::StandaloneSpmVerifyOutcome::Ok { .. } => {
                DirectAutoPreflight::Eligible {
                    project_kind: LinuxProjectKind::SwiftPackage,
                }
            }
            crate::spm_graph::StandaloneSpmVerifyOutcome::MissingRemoteCheckouts(ids) => {
                DirectAutoPreflight::NeedsRemoteSpmResolve {
                    project_kind: LinuxProjectKind::SwiftPackage,
                    missing_identities: ids,
                }
            }
            crate::spm_graph::StandaloneSpmVerifyOutcome::UnknownScheme(reason) => {
                DirectAutoPreflight::InvalidInput {
                    kind: DirectInvalidInputKind::UnknownScheme,
                    reason,
                }
            }
            crate::spm_graph::StandaloneSpmVerifyOutcome::Fallback(reason) => {
                DirectAutoPreflight::Fallback { reason }
            }
        };
    }

    // When a `cache_dir` is provided by `local_pipeline`, align `(sdk_version,
    // BUILD_MACHINE_OS_BUILD)` with `load_app_project` by probing `MacosDirectToolchain` ONCE
    // (memoized in-process) and populating `load_or_parse_*_cached_confined` so
    // `build_macos_direct` hits the in-process `PbxProject` cache in 0 ms!
    let mut swift_version_hint: Option<String> = None;
    let mut resolved_dev_dir_hint: Option<PathBuf> = developer_dir.map(Path::to_path_buf);
    let mut loaded_stat_cache: Option<StatHashCache> = None;
    let mut cached_parse_params: Option<(String, BTreeMap<String, String>, &Path)> =
        if let Some(cdir) = cache_dir {
            probe_macos_direct_toolchain_with_cache(platform, developer_dir, Some(cdir))
                .ok()
                .map(|tc| {
                    let mut eff = extra_build_settings.clone();
                    if !tc.host_os_build.is_empty() && !eff.contains_key("BUILD_MACHINE_OS_BUILD") {
                        eff.insert("BUILD_MACHINE_OS_BUILD".into(), tc.host_os_build);
                    }
                    if let Some(tid) = vcfg.map(|c| c.team_id.trim()).filter(|s| !s.is_empty()) {
                        eff.entry("DEVELOPMENT_TEAM".into())
                            .or_insert_with(|| tid.to_string());
                    }
                    if !tc.swift_version.is_empty() {
                        swift_version_hint = Some(tc.swift_version);
                    }
                    if tc.developer_dir.is_dir() {
                        resolved_dev_dir_hint = Some(tc.developer_dir);
                    }
                    loaded_stat_cache = Some(StatHashCache::load(cdir));
                    (tc.sdk_version, eff, cdir)
                })
        } else {
            None
        };

    let t_pf_total = std::time::Instant::now();
    let t_pf_pbx = std::time::Instant::now();
    // Preflight parses canonical paths (`ws_real`), so compare against the canonical root.
    let (proj, target_hint, scheme_file, scheme_root) = match resolved_kind {
        LinuxProjectKind::XcWorkspace => {
            let scheme_opt = (!scheme.trim().is_empty()).then(|| scheme.trim());
            let ws_real =
                fs::canonicalize(&resolved_path).unwrap_or_else(|_| resolved_path.clone());
            let confine_canon =
                resolve_trusted_project_confine_root(repo_real, &ws_real, vcfg, untrusted_pr);
            let parsed = if let (Some((ref sdk_ver, ref eff_settings, cdir)), Some(stat_cache)) =
                (cached_parse_params.take(), loaded_stat_cache.as_ref())
            {
                load_or_parse_xcworkspace_cached_confined(
                    &ws_real,
                    Some(&confine_canon),
                    scheme_opt,
                    configuration,
                    platform,
                    sdk_ver,
                    eff_settings,
                    cdir,
                    stat_cache,
                )
            } else {
                parse_xcworkspace_project_for_platform(
                    &ws_real,
                    Some(&confine_canon),
                    scheme_opt,
                    configuration,
                    platform,
                    Some("26.0"),
                )
            };
            match parsed {
                Ok(ws) => (
                    ws.merged_project,
                    ws.effective_target_hint,
                    ws.scheme_file,
                    Some(confine_canon),
                ),
                Err(e) => {
                    return DirectAutoPreflight::Fallback {
                        reason: format!(
                            "failed to parse .xcworkspace for direct preflight ({})",
                            explain_confine_root_error(&e)
                        ),
                    };
                }
            }
        }
        LinuxProjectKind::XcodeProj => {
            let xcodeproj_dir =
                if resolved_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                    resolved_path
                        .parent()
                        .unwrap_or(&resolved_path)
                        .to_path_buf()
                } else {
                    resolved_path.clone()
                };
            let confine_canon =
                resolve_trusted_project_confine_root(repo_real, &xcodeproj_dir, vcfg, untrusted_pr);
            let parsed = if let (Some((ref sdk_ver, ref eff_settings, cdir)), Some(stat_cache)) =
                (cached_parse_params.take(), loaded_stat_cache.as_ref())
            {
                crate::pbxproj_build::parse_xcodeproj_with_subprojects_graph(
                    &resolved_path,
                    Some(&confine_canon),
                    |xp_dir, confine| {
                        load_or_parse_xcodeproj_cached_confined(
                            xp_dir,
                            configuration,
                            platform,
                            sdk_ver,
                            eff_settings,
                            cdir,
                            stat_cache,
                            Some(confine),
                        )
                    },
                )
            } else {
                crate::pbxproj_build::parse_xcodeproj_with_subprojects_graph(
                    &resolved_path,
                    Some(&confine_canon),
                    |xp_dir, confine| {
                        crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform_confined(
                            xp_dir,
                            configuration,
                            platform,
                            Some("26.0"),
                            &BTreeMap::new(),
                            confine,
                        )
                    },
                )
            };
            let proj = match parsed {
                Ok(p) => p,
                Err(e) => {
                    return DirectAutoPreflight::Fallback {
                        reason: format!(
                            "failed to parse .xcodeproj for direct preflight ({})",
                            explain_confine_root_error(&e)
                        ),
                    };
                }
            };
            let hint = (!scheme.trim().is_empty()).then(|| {
                let s = scheme.trim();
                if proj
                    .targets
                    .iter()
                    .any(|t| !t.is_aggregate() && (t.name == s || t.product_name == s))
                {
                    s.to_string()
                } else {
                    resolve_scheme_blueprint_name(&xcodeproj_dir, s, Some(&confine_canon))
                        .unwrap_or_else(|| s.to_string())
                }
            });
            (
                proj,
                hint,
                xcodeproj_scheme_file(&xcodeproj_dir, scheme),
                Some(confine_canon),
            )
        }
        LinuxProjectKind::XcodeGen => {
            let proj = match parse_xcodegen_file(&resolved_path, configuration, Some("26.0")) {
                Ok(p) => p,
                Err(e) => {
                    let reason =
                        if let Some(u) = crate::unsupported::DirectUnsupportedError::find(&e) {
                            let msg = u.to_string();
                            msg.strip_prefix("XCLOOM-DIRECT-UNSUPPORTED: ")
                                .unwrap_or(&msg)
                                .to_string()
                        } else {
                            format!("failed to parse project.yml for direct preflight ({e})")
                        };
                    return DirectAutoPreflight::Fallback { reason };
                }
            };
            let hint = xcodegen_resolve_scheme_target_hint(
                &resolved_path,
                &proj.source_root,
                scheme,
                &proj,
            )
            .or_else(|| (!scheme.trim().is_empty()).then(|| scheme.trim().to_string()));
            (proj, hint, None, None)
        }
        LinuxProjectKind::SwiftPackage | LinuxProjectKind::Auto => unreachable!(),
    };

    let pf_pbx_ms = t_pf_pbx.elapsed().as_millis();
    if let Some(reason) =
        detect_unknown_configuration_error(resolved_kind, &resolved_path, &proj, configuration)
    {
        return DirectAutoPreflight::InvalidInput {
            kind: DirectInvalidInputKind::UnknownConfiguration,
            reason,
        };
    }

    let app_target = match proj.select_application_target(target_hint.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            if let Some(reason) =
                detect_unknown_scheme_error(resolved_kind, &resolved_path, &proj, scheme)
            {
                return DirectAutoPreflight::InvalidInput {
                    kind: DirectInvalidInputKind::UnknownScheme,
                    reason,
                };
            }
            return DirectAutoPreflight::Fallback {
                reason: format!("unable to resolve application target for direct preflight ({e})"),
            };
        }
    };
    let full_order = match proj.topological_build_order(&app_target.id) {
        Ok(o) => o,
        Err(e) => {
            return DirectAutoPreflight::Fallback {
                reason: format!("unable to resolve build graph for direct preflight ({e})"),
            };
        }
    };
    let (_, watchos_owned_ids) = collect_watchos_companion_targets(&proj, app_target, platform);
    let build_order: Vec<&ResolvedPbxTarget> = full_order
        .into_iter()
        .filter(|t| t.id == app_target.id || target_supports_platform(t, platform))
        .collect();
    let plan_targets_with_watch =
        extend_plan_targets_with_watch(&proj, &build_order, &watchos_owned_ids);

    // Check `--untrusted-pr` script/rule/legacy gates across both iOS and watchOS companion targets.
    for t in &plan_targets_with_watch {
        if untrusted_pr && !t.shell_script_phases.is_empty() {
            return DirectAutoPreflight::Fallback {
                reason: format!(
                    "target '{}' contains shell script build phase '{}' disallowed under --untrusted-pr",
                    t.name, t.shell_script_phases[0].name
                ),
            };
        }
    }

    let specs = check_active_xcode(resolved_dev_dir_hint.as_deref(), cache_dir);
    let eligibility_ctx = super::eligibility::EligibilityContext {
        untrusted_source_build: untrusted_pr || xcloom_core::config::is_untrusted_pr_env(),
        developer_dir: resolved_dev_dir_hint.as_deref(),
    };
    let mut plan_issues = filter_direct_plan_unsupported_inputs(
        &proj,
        app_target,
        &plan_targets_with_watch,
        !untrusted_pr,
        platform,
        &specs,
        eligibility_ctx,
    );
    let scheme_use = if mode == "archive" {
        SchemeUse::Archive
    } else {
        SchemeUse::Build
    };
    let trusted_build_scheme_actions = !untrusted_pr && !xcloom_core::config::is_untrusted_pr_env();
    plan_issues.extend(scheme_file_unsupported_inputs_for_build(
        scheme_file.as_deref(),
        scheme_root.as_deref(),
        scheme_use,
        trusted_build_scheme_actions,
    ));
    let has_trusted_build_pre_actions = trusted_build_scheme_actions
        && scheme_file_has_build_pre_shell_actions(scheme_file.as_deref(), scheme_root.as_deref());
    if resolved_kind == LinuxProjectKind::XcodeGen {
        plan_issues.extend(xcodegen_scheme_unsupported_inputs(
            &resolved_path,
            &proj.source_root,
            scheme,
            &build_order,
            scheme_use,
        ));
    }

    // Layer 2 — Per-Target Hybrid Delegation: if every remaining unsupported input belongs
    // strictly to delegatable non-app dependency targets on a trusted build, stay Eligible!
    let delegation = plan_hybrid_delegation(
        &[app_target],
        &build_order,
        plan_issues,
        !untrusted_pr && resolved_kind != LinuxProjectKind::XcodeGen,
    );
    if !delegation.remaining.is_empty() {
        return DirectAutoPreflight::Fallback {
            reason: format_unsupported_preflight_reason(
                "unsupported direct-engine build rule",
                &delegation.remaining,
                untrusted_pr,
            ),
        };
    }

    if let Some(reason) = check_cocoapods_resources_scripts_for_uncompiled(
        &proj,
        &build_order,
        configuration,
        developer_dir,
    ) {
        return DirectAutoPreflight::Fallback { reason };
    }

    // Check Xcode tool availability for Layer 1 native compilers.
    if let Some(reason) = missing_resource_tool(&build_order, developer_dir) {
        return DirectAutoPreflight::Fallback { reason };
    }

    let target_arch = macos_direct_target_arch(platform, extra_build_settings);
    if let Some(reason) = check_target_xcframeworks_for_preflight(
        &build_order,
        &delegation.delegated_ids,
        platform,
        &target_arch,
        !untrusted_pr,
        has_trusted_build_pre_actions,
    ) {
        return DirectAutoPreflight::Fallback { reason };
    }

    // When any target in `build_order` imports `AppIntents`, require `appintentsmetadataprocessor`
    // in the resolved Xcode toolchain so `--engine auto` falls back cleanly rather than omitting
    // `Metadata.appintents`. Check tool availability first (~0.01 ms stat) so we only scan Swift
    // sources when `appintentsmetadataprocessor` is actually absent.
    let t_pf_ai = std::time::Instant::now();
    let missing_appintents_tool = !developer_dir_has_appintents_processor(developer_dir);
    let uses_appintents = missing_appintents_tool
        && build_order.iter().any(|t| {
            let swift_refs: Vec<&crate::pbxproj_build::PbxSourceFile> = t
                .sources
                .iter()
                .filter(|s| s.language == crate::pbxproj_build::SourceLanguage::Swift)
                .collect();
            if let Some(sc) = loaded_stat_cache.as_ref() {
                target_sources_use_appintents_cached(&swift_refs, &[], sc)
            } else {
                target_sources_use_appintents(&swift_refs, &[])
            }
        });
    let pf_ai_ms = t_pf_ai.elapsed().as_millis();
    if uses_appintents {
        return DirectAutoPreflight::Fallback {
            reason: "project imports AppIntents, and 'appintentsmetadataprocessor' is unavailable in DEVELOPER_DIR".to_string(),
        };
    }

    // Verify every SwiftPM product referenced by build targets resolves to an in-scope local
    // package or pre-seeded SourcePackages checkout (including package-less product deps).
    let t_pf_spm = std::time::Instant::now();
    let spm_outcome = verify_pbx_spm_products_for_platform(
        &proj,
        &build_order,
        cloned_source_packages_dirs,
        !untrusted_pr,
        PbxSpmVerifyOptions {
            platform: Some(platform),
            target_arch: Some(&target_arch),
            swift_version_hint: swift_version_hint.as_deref(),
            cache_dir,
            developer_dir: resolved_dev_dir_hint.as_deref(),
            allow_deferred_local_packages: has_trusted_build_pre_actions,
        },
    );
    if let Some(sc) = loaded_stat_cache.as_ref() {
        sc.save_if_dirty();
    }
    if crate::direct_profile_enabled() {
        eprintln!(
            "[direct-profile] preflight_breakdown pbx_ms={} appintents_ms={} spm_verify_ms={} total_ms={}",
            pf_pbx_ms,
            pf_ai_ms,
            t_pf_spm.elapsed().as_millis(),
            t_pf_total.elapsed().as_millis()
        );
    }
    match spm_outcome {
        SpmProductCheckOutcome::Ok => DirectAutoPreflight::Eligible {
            project_kind: resolved_kind,
        },
        SpmProductCheckOutcome::MissingRemoteCheckouts(missing_identities) => {
            DirectAutoPreflight::NeedsRemoteSpmResolve {
                project_kind: resolved_kind,
                missing_identities,
            }
        }
        SpmProductCheckOutcome::Fallback(reason) => DirectAutoPreflight::Fallback { reason },
    }
}

/// Load or parse a `.xcodeproj` using a stat-hash-validated on-disk JSON snapshot under
/// `<cache_dir>/pbx-plan-v5/` keyed by `project.pbxproj`, all `.xcconfig` files under
/// `source_root`, `configuration`, `platform`, and `sdk_version`.
#[cfg(test)]
pub(super) fn load_or_parse_xcodeproj_cached(
    xcodeproj_or_pbxproj: &Path,
    configuration: &str,
    platform: ApplePlatform,
    sdk_version: &str,
    extra_build_settings: &BTreeMap<String, String>,
    cache_dir: &Path,
    stat_cache: &StatHashCache,
) -> Result<PbxProject> {
    load_or_parse_xcodeproj_cached_confined(
        xcodeproj_or_pbxproj,
        configuration,
        platform,
        sdk_version,
        extra_build_settings,
        cache_dir,
        stat_cache,
        None,
    )
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CachedPbxPlanEntry {
    schema_version: u32,
    #[serde(default)]
    confine_root: PathBuf,
    #[serde(default)]
    relocatable: bool,
    dynamic_tree_digest: String,
    project: PbxProject,
}

/// 10: plans filter EXCLUDED_SOURCE_FILE_NAMES and carry Copy Files phase files.
/// 11: files are classified once (`target_files`); unsupported inputs carry their file.
/// 12: targets record the frameworks they embed without RemoveHeadersOnCopy.
/// 13: project records `TargetAttributes.TestTargetID` for multiplatform host-app disambiguation.
/// 14: build phases record non-empty `ASSET_TAGS` on target resources as `on-demand-resources`.
/// 15: synchronized root group exception sets record `assetTagsByRelativePath` as `on-demand-resources`.
/// 16: synchronized root group exception sets resolve `/Localized/` & `/Localized: ` membership/asset-tag keys, fail closed on unmatched `assetTagsByRelativePath`, and guard `platformFiltersByRelativePath`, `attributesByRelativePath`, and unrecognized reference-ID `membershipExceptions`.
/// 17: source file filters expand genuinely unset custom macros and match trailing path-component suffixes purely from project settings (env-free cached plans).
/// 18: source-filter settings preserve undefined `$(VAR:default=...)` references and cycles through `SettingsStack::evaluate` so cached plans never collapse Xcode built-in or ambient-env defaults early.
/// 19: missing `baseConfigurationReference` `.xcconfig` fails closed (project-level parse error, target-level `UnsupportedInput`), sibling `Podfile` exclusion checks active CocoaPods references, and `Podfile` content + `Pods/Pods.xcodeproj` presence are hashed into the plan cache key.
/// 20: `PBXSourcesBuildPhase` resolves localized `PBXVariantGroup` compilables + `PROJECT_CLASS_PREFIX` and fails closed on build-output source refs unless declared by a `PreCompile` shell script output, `PBXFileSystemSynchronizedRootGroup` prunes nested `Package.swift` directories, and `HEADER_SEARCH_PATHS` supports confined `$(BUILD_DIR)/../../SourcePackages/...` tokens, confines repo-local fallbacks, and resolves relative entries against target `SRCROOT`.
/// 21: target-level missing `baseConfigurationReference` `.xcconfig` emits non-allowable `missing-xcconfig` (`app_repo_docs`) instead of `unmodeled-setting`.
/// 22: `ResolvedPbxTarget::embedded_spm_products` records SwiftPM product names explicitly listed in `Embed Frameworks` (`PBXCopyFilesBuildPhase`, `dstSubfolderSpec = 10`) phases.
/// 23: `ResolvedPbxTarget::embedded_xcframeworks` records `.xcframework` paths explicitly listed in `Embed Frameworks` (`PBXCopyFilesBuildPhase`, `dstSubfolderSpec = 10`) phases.
/// 24: `ResolvedPbxTarget::weak_system_frameworks` records `ATTRIBUTES = (Weak,)` framework links and `PBXFileSystemSynchronizedRootGroup` prunes `.docc` documentation catalogs.
const CACHED_PBX_PLAN_SCHEMA_VERSION: u32 = 24;

#[allow(clippy::too_many_arguments)]
pub(super) fn load_or_parse_xcodeproj_cached_confined(
    xcodeproj_or_pbxproj: &Path,
    configuration: &str,
    platform: ApplePlatform,
    sdk_version: &str,
    extra_build_settings: &BTreeMap<String, String>,
    cache_dir: &Path,
    stat_cache: &StatHashCache,
    confine_root_override: Option<&Path>,
) -> Result<PbxProject> {
    let pbxproj_path =
        if xcodeproj_or_pbxproj.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
            xcodeproj_or_pbxproj.to_path_buf()
        } else {
            xcodeproj_or_pbxproj.join("project.pbxproj")
        };
    let source_root = pbxproj_path
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let effective_confine = confine_root_override.unwrap_or(&source_root);
    let confine_str = effective_confine.to_str().unwrap_or("");
    let relocatable = !confine_str.is_empty()
        && pbxproj_path.starts_with(effective_confine)
        && source_root.starts_with(effective_confine)
        && !extra_build_settings
            .values()
            .any(|v| v.contains(confine_str));

    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-pbx-plan-v21\0");
    hasher.update(CACHED_PBX_PLAN_SCHEMA_VERSION.to_le_bytes());
    if relocatable {
        hasher.update(b"reloc:");
        hasher.update(display_rel(&pbxproj_path, effective_confine).as_bytes());
        hasher.update(b"\0");
        hasher.update(display_rel(&source_root, effective_confine).as_bytes());
        hasher.update(b"\0");
    } else {
        hasher.update(source_root.to_string_lossy().as_bytes());
        hasher.update(b"\0");
        if confine_root_override.is_some() {
            hasher.update(b"confine:");
            hasher.update(effective_confine.to_string_lossy().as_bytes());
            hasher.update(b"\0");
        }
    }
    hasher.update(configuration.as_bytes());
    hasher.update(b"\0");
    hasher.update(platform.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(sdk_version.as_bytes());
    hasher.update(b"\0");
    for (k, v) in extra_build_settings {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(b"--xcconfigs--\0");
    let (pbx_len, pbx_d) = stat_cache.hash_file(&pbxproj_path)?;
    hasher.update(pbx_len.to_le_bytes());
    hasher.update(pbx_d);

    let mut xcconfigs: Vec<PathBuf> = collect_xcconfig_files_cached(effective_confine, cache_dir);
    collect_cocoapods_cache_input_files(effective_confine, &mut xcconfigs);
    if source_root != effective_confine {
        xcconfigs.extend(collect_xcconfig_files_cached(&source_root, cache_dir));
        collect_cocoapods_cache_input_files(&source_root, &mut xcconfigs);
    }
    xcconfigs.sort();
    xcconfigs.dedup();
    for xc in &xcconfigs {
        if let Ok((len, d)) = stat_cache.hash_file(xc) {
            hasher.update(display_rel(xc, effective_confine).as_bytes());
            hasher.update(b"\0");
            hasher.update(len.to_le_bytes());
            hasher.update(d);
        }
    }

    // Hash `Podfile` content and `Pods/Pods.xcodeproj` presence so sibling-Podfile detection and
    // CocoaPods plan checks invalidate immediately whenever `Podfile` or `Pods/` changes.
    hasher.update(b"--podfile-state--\0");
    let mut podfile_roots = vec![source_root.clone()];
    if effective_confine != source_root {
        podfile_roots.push(effective_confine.to_path_buf());
    }
    podfile_roots.sort();
    podfile_roots.dedup();
    for root in &podfile_roots {
        let pf = root.join("Podfile");
        hasher.update(display_rel(&pf, effective_confine).as_bytes());
        hasher.update(b"\0");
        if pf.is_file()
            && let Ok((len, d)) = stat_cache.hash_file(&pf)
        {
            hasher.update(b"P");
            hasher.update(len.to_le_bytes());
            hasher.update(d);
        } else {
            hasher.update(b"A");
        }
        let has_pods = root.join("Pods").join("Pods.xcodeproj").is_dir();
        hasher.update([u8::from(has_pods)]);
    }

    let plan_key = hex::encode(hasher.finalize());
    let mem_key = (effective_confine.to_path_buf(), plan_key.clone());
    type InProcPbxCache = std::sync::Mutex<BTreeMap<(PathBuf, String), (String, PbxProject)>>;
    static IN_PROCESS_PBX_CACHE: std::sync::OnceLock<InProcPbxCache> = std::sync::OnceLock::new();
    let mem_cache = IN_PROCESS_PBX_CACHE.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()));
    if let Ok(guard) = mem_cache.lock()
        && let Some((cached_tree_digest, cached_proj)) = guard.get(&mem_key)
    {
        let current_tree = compute_pbx_dynamic_tree_digest_cached(
            &cached_proj.sync_group_roots,
            &cached_proj.recursive_header_roots,
            effective_confine,
            cache_dir,
        );
        if current_tree == *cached_tree_digest {
            return Ok(cached_proj.clone());
        }
    }
    let plan_file = cache_dir
        .join("pbx-plan-v5")
        .join(format!("{plan_key}.json"));
    if let Ok(raw) = fs::read_to_string(&plan_file)
        && let Ok(mut entry) = serde_json::from_str::<CachedPbxPlanEntry>(&raw)
        && entry.schema_version == CACHED_PBX_PLAN_SCHEMA_VERSION
    {
        let old_confine = if entry.confine_root.as_os_str().is_empty() {
            entry.project.source_root.clone()
        } else {
            entry.confine_root.clone()
        };
        let rebased_ok = if old_confine == effective_confine {
            true
        } else if relocatable && entry.relocatable {
            rebase_pbx_project_paths(&mut entry.project, &old_confine, effective_confine)
        } else {
            false
        };
        if rebased_ok {
            let current_tree = compute_pbx_dynamic_tree_digest_cached(
                &entry.project.sync_group_roots,
                &entry.project.recursive_header_roots,
                effective_confine,
                cache_dir,
            );
            if current_tree == entry.dynamic_tree_digest {
                if let Ok(mut guard) = mem_cache.lock() {
                    if guard.len() > 16 {
                        guard.clear();
                    }
                    guard.insert(mem_key, (entry.dynamic_tree_digest, entry.project.clone()));
                }
                return Ok(entry.project);
            }
        }
    }

    let proj = if let Some(explicit_confine) = confine_root_override {
        PbxProject::parse_xcodeproj_for_platform_confined(
            xcodeproj_or_pbxproj,
            configuration,
            platform,
            Some(sdk_version),
            extra_build_settings,
            explicit_confine,
        )?
    } else {
        PbxProject::parse_xcodeproj_for_platform_with_overrides(
            xcodeproj_or_pbxproj,
            configuration,
            platform,
            Some(sdk_version),
            extra_build_settings,
        )?
    };
    let dynamic_tree_digest = compute_pbx_dynamic_tree_digest_cached(
        &proj.sync_group_roots,
        &proj.recursive_header_roots,
        effective_confine,
        cache_dir,
    );
    if let Ok(mut guard) = mem_cache.lock() {
        if guard.len() > 16 {
            guard.clear();
        }
        guard.insert(mem_key, (dynamic_tree_digest.clone(), proj.clone()));
    }
    if let Some(parent) = plan_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = unique_cache_tmp_path(plan_file.parent().unwrap_or(cache_dir), &plan_key, "json");
    let entry_relocatable = relocatable && project_paths_confined_to(&proj, effective_confine);
    let entry = CachedPbxPlanEntry {
        schema_version: CACHED_PBX_PLAN_SCHEMA_VERSION,
        confine_root: effective_confine.to_path_buf(),
        relocatable: entry_relocatable,
        dynamic_tree_digest,
        project: proj.clone(),
    };
    if let Ok(serialized) = serde_json::to_string(&entry)
        && fs::write(&tmp, serialized).is_ok()
        && fs::rename(&tmp, &plan_file).is_err()
    {
        let _ = fs::remove_file(&tmp);
    }
    Ok(proj)
}

/// Validate that `candidate` is a real, non-symlink ancestor directory of `child_canon` that sits
/// strictly below system/user-home roots (`/`, `/Users`, `/Volumes`, `/Volumes/<vol>`, `$HOME`,
/// `/System`, `/Library`, `/private`, `/tmp`, `/var`, etc.) so monorepo confinement can widen
/// safely without ever exposing system or home-directory trees.
fn is_safe_monorepo_ancestor_root(child_canon: &Path, candidate: &Path) -> bool {
    let Ok(cand_canon) = fs::canonicalize(candidate) else {
        return false;
    };
    if !cand_canon.is_dir() || !child_canon.starts_with(&cand_canon) {
        return false;
    }
    if cand_canon == child_canon {
        return true;
    }
    // Reject symlinks anywhere on the chain from `child_canon` up to `cand_canon`.
    let mut walk = Some(child_canon);
    while let Some(d) = walk {
        if let Ok(meta) = fs::symlink_metadata(d)
            && meta.file_type().is_symlink()
        {
            return false;
        }
        if d == cand_canon {
            break;
        }
        walk = d.parent();
    }
    let comps: Vec<String> = cand_canon
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if comps.len() < 2 {
        return false;
    }
    // Never allow `/Volumes/<disk>`, `/Users/<user>`, `/private/tmp`, `/private/var`, etc.
    if matches!(
        comps[0].as_str(),
        "System" | "Library" | "Applications" | "etc" | "usr" | "bin" | "sbin" | "dev" | "proc"
    ) {
        return false;
    }
    if comps[0] == "Volumes" && comps.len() < 3 {
        return false;
    }
    if comps[0] == "Users" && comps.len() < 3 {
        return false;
    }
    if comps[0] == "private"
        && matches!(comps[1].as_str(), "tmp" | "var" | "etc")
        && comps.len() < 3
    {
        return false;
    }
    if let Ok(home) = std::env::var("HOME")
        && let Ok(home_canon) = fs::canonicalize(home)
        && cand_canon == home_canon
    {
        return false;
    }
    true
}

/// Scan `xcodeproj_dir/project.pbxproj` for parent-relative `XCLocalSwiftPackageReference` paths
/// (up to 4 `..` hops) that resolve to real `Package.swift` directories, returning the tightest
/// safe common ancestor of `repo_canon` and all discovered packages.
fn infer_non_git_monorepo_root_from_pbxproj(
    repo_canon: &Path,
    xcodeproj_dir: &Path,
) -> Option<PathBuf> {
    // Callers pass the `.xcodeproj`, its `project.pbxproj`, or the directory holding the project
    // (the usual `--repo ios` case); resolve the last one to the project inside it.
    let pbx_path = if xcodeproj_dir.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj")
    {
        xcodeproj_dir.to_path_buf()
    } else if xcodeproj_dir.extension().and_then(|s| s.to_str()) == Some("xcodeproj") {
        xcodeproj_dir.join("project.pbxproj")
    } else {
        crate::pbxproj_build::find_xcodeproj_in_dir(xcodeproj_dir)
            .ok()?
            .join("project.pbxproj")
    };
    let source_root = pbx_path.parent()?.parent()?;
    let source_canon = fs::canonicalize(source_root).ok()?;
    let bytes = xcloom_core::fs_safe::read_bounded_regular_bytes(
        &pbx_path,
        crate::pbxproj_build::MAX_PBXPROJ_BYTES as u64,
        Some(&source_canon),
    )
    .ok()?;
    let raw = String::from_utf8(bytes).ok()?;
    if !raw.contains("XCLocalSwiftPackageReference") {
        return None;
    }
    let root = crate::pbxproj_build::parse_openstep_pbxproj_ref(&raw).ok()?;
    let objects = root.as_dict()?.get("objects")?.as_dict()?;

    let mut common = repo_canon.to_path_buf();
    let mut widened = false;
    for obj in objects.values() {
        if obj.get_str("isa") != Some("XCLocalSwiftPackageReference") {
            continue;
        }
        let Some(rel) = obj
            .get_str("relativePath")
            .or_else(|| obj.get_str("path"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let rel_path = Path::new(rel);
        if rel_path.is_absolute() {
            continue;
        }
        let parent_hops = rel_path
            .components()
            .filter(|c| matches!(c, std::path::Component::ParentDir))
            .count();
        if parent_hops == 0 || parent_hops > 4 {
            continue;
        }
        let joined = source_canon.join(rel_path);
        let Ok(pkg_canon) = fs::canonicalize(&joined) else {
            continue;
        };
        if !pkg_canon.is_dir() || !crate::spm_macros::dir_has_any_spm_manifest(&pkg_canon) {
            continue;
        }
        // Compute longest common ancestor of `common` and `pkg_canon`.
        let mut lca = PathBuf::new();
        for (a, b) in common.components().zip(pkg_canon.components()) {
            if a == b {
                lca.push(a.as_os_str());
            } else {
                break;
            }
        }
        if is_safe_monorepo_ancestor_root(repo_canon, &lca) && pkg_canon.starts_with(&lca) {
            common = lca;
            widened = true;
        }
    }
    widened.then_some(common)
}

/// Scan a standalone `Package.swift` (and its local `.package(path: ...)` closure) for bounded
/// parent-relative local SwiftPM packages (up to 4 `..` hops) that resolve to real SwiftPM
/// package directories, returning the tightest safe common ancestor of `repo_canon` and all
/// discovered sibling packages.
fn infer_non_git_monorepo_root_from_package_swift(
    repo_canon: &Path,
    project_path: &Path,
) -> Option<PathBuf> {
    let pkg_dir = if project_path.is_file() {
        project_path.parent()?
    } else {
        project_path
    };
    if !crate::spm_macros::dir_has_any_spm_manifest(pkg_dir) {
        return None;
    }
    let root_canon = fs::canonicalize(pkg_dir).ok()?;
    let mut common = repo_canon.to_path_buf();
    let mut widened = false;
    let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
    let mut queue: std::collections::VecDeque<PathBuf> = std::collections::VecDeque::new();
    visited.insert(root_canon.clone());
    queue.push_back(root_canon);

    while let Some(cur_dir) = queue.pop_front() {
        if visited.len() > 64 {
            break;
        }
        let (local_deps, _) = crate::spm_graph::prescan_package_swift_dep_refs(&cur_dir);
        for dep_path in local_deps {
            let parent_hops = dep_path
                .strip_prefix(&cur_dir)
                .ok()
                .map(|rel| {
                    rel.components()
                        .filter(|c| matches!(c, std::path::Component::ParentDir))
                        .count()
                })
                .unwrap_or(0);
            if parent_hops > 4 {
                continue;
            }
            let Ok(dep_canon) = fs::canonicalize(&dep_path) else {
                continue;
            };
            if !dep_canon.is_dir() || !crate::spm_macros::dir_has_any_spm_manifest(&dep_canon) {
                continue;
            }
            let mut lca = PathBuf::new();
            for (a, b) in common.components().zip(dep_canon.components()) {
                if a == b {
                    lca.push(a.as_os_str());
                } else {
                    break;
                }
            }
            if is_safe_monorepo_ancestor_root(repo_canon, &lca) && dep_canon.starts_with(&lca) {
                if lca != common {
                    common = lca;
                    widened = true;
                }
                if visited.insert(dep_canon.clone()) {
                    queue.push_back(dep_canon);
                }
            }
        }
    }
    widened.then_some(common)
}

/// Resolve the confinement root for a standalone `Package.swift` build or test run.
///
/// Explicit `workspace_confine_root` is honored after verifying it encloses `pkg_root`.
/// Under untrusted mode (`!allow_untrusted_plugins`) with no explicit root, strictly confines to
/// `pkg_root`. In trusted mode, auto-widens to the enclosing `.git`/`.xcloom.json` root or
/// bounded non-git monorepo ancestor via [`resolve_trusted_project_confine_root`].
pub(super) fn resolve_standalone_spm_confine_root(
    pkg_root: &Path,
    workspace_confine_root: Option<&Path>,
    allow_untrusted_plugins: bool,
) -> Result<PathBuf> {
    let pkg_canon = fs::canonicalize(pkg_root).unwrap_or_else(|_| pkg_root.to_path_buf());
    if let Some(ws) = workspace_confine_root {
        let ws_canon = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
        if !pkg_canon.starts_with(&ws_canon) {
            anyhow::bail!(
                "standalone Package.swift root '{}' is outside workspace_confine_root '{}'",
                pkg_canon.display(),
                ws_canon.display()
            );
        }
        return Ok(ws_canon);
    }
    if !allow_untrusted_plugins {
        return Ok(pkg_canon);
    }
    Ok(resolve_trusted_project_confine_root(
        &pkg_canon, &pkg_canon, None, false,
    ))
}

/// Build the effective pre-seeded `SourcePackages` search list for a standalone `Package.swift`,
/// ensuring `pkg_root/.build` and `pkg_root/SourcePackages` remain visible even when `source_root`
/// is widened to an enclosing monorepo confinement root.
pub(super) fn standalone_spm_effective_source_packages_dirs(
    pkg_root: &Path,
    explicit_dirs: &[PathBuf],
) -> Vec<PathBuf> {
    let mut dirs = explicit_dirs.to_vec();
    for cand in [pkg_root.join(".build"), pkg_root.join("SourcePackages")] {
        if cand.is_dir() && !dirs.contains(&cand) {
            dirs.push(cand);
        }
    }
    dirs
}

/// Resolve the confinement root for a local `.xcodeproj`, `.xcworkspace`, or standalone
/// `Package.swift` build.
///
/// Under `untrusted_pr == true`, ALWAYS returns `repo_real` (never widens).
/// In trusted local mode, honors `.xcloom.json` `workspace_root`, enclosing `.xcloom.json` / `.git`,
/// and (for non-git monorepos) bounded parent-relative local SwiftPM sibling packages up to 4 `..`
/// hops when their common ancestor is a safe non-system directory.
pub fn resolve_trusted_project_confine_root(
    repo_real: &Path,
    project_path: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
) -> PathBuf {
    let repo_canon = fs::canonicalize(repo_real).unwrap_or_else(|_| repo_real.to_path_buf());
    if untrusted_pr {
        return repo_canon;
    }
    // 1. Explicit `.xcloom.json` `workspace_root` (relative to `repo_real`).
    if let Some(ws_root_raw) = vcfg
        .map(|c| c.workspace_root.trim())
        .filter(|s| !s.is_empty())
    {
        let p = Path::new(ws_root_raw);
        let cand = if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_canon.join(p)
        };
        if is_safe_monorepo_ancestor_root(&repo_canon, &cand)
            && let Ok(canon) = fs::canonicalize(&cand)
        {
            return canon;
        }
    }
    // 2. Enclosing `.xcloom.json` (with ancestor scope) or non-symlink `.git` root.
    let mut cur = repo_canon.parent();
    while let Some(dir) = cur {
        if let Ok(meta) = fs::symlink_metadata(dir)
            && meta.file_type().is_symlink()
        {
            break;
        }
        let has_git = fs::symlink_metadata(dir.join(".git"))
            .map(|m| !m.file_type().is_symlink())
            .unwrap_or(false);
        let has_cfg = dir.join(".xcloom.json").is_file();
        if (has_git || has_cfg) && is_safe_monorepo_ancestor_root(&repo_canon, dir) {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    // 3. Trusted non-git monorepo fallback: bounded parent-relative local SwiftPM packages.
    if let Some(inferred) = infer_non_git_monorepo_root_from_pbxproj(&repo_canon, project_path) {
        return inferred;
    }
    if let Some(inferred) =
        infer_non_git_monorepo_root_from_package_swift(&repo_canon, project_path)
    {
        return inferred;
    }
    repo_canon
}

/// Append a hint to errors about project paths that leave the confinement root.
pub fn explain_confine_root_error(err: &anyhow::Error) -> String {
    let msg = format!("{err:#}");
    if msg.contains("outside source_root") || msg.contains("escapes source_root") {
        format!(
            "{msg}; if this is a shared package in a monorepo, pass --workspace-root <monorepo root> or set \"workspace_root\" in .xcloom.json"
        )
    } else {
        msg
    }
}

/// Resolve the confinement root for parsing a `.xcworkspace` so preflight (`Some(repo_real)`) and
/// the build path always enforce the same boundary (allowing monorepo layouts like
/// `App/App.xcworkspace -> ../Shared/Shared.xcodeproj` inside a repository while still rejecting
/// escapes outside the repository root).
pub(crate) fn resolve_workspace_confine_root(
    project_path: &Path,
    workspace_path: &Path,
) -> Option<PathBuf> {
    let ws_canon =
        fs::canonicalize(workspace_path).unwrap_or_else(|_| workspace_path.to_path_buf());
    if project_path.is_dir()
        && project_path.extension().and_then(|s| s.to_str()) != Some("xcworkspace")
    {
        let proj_canon =
            fs::canonicalize(project_path).unwrap_or_else(|_| project_path.to_path_buf());
        if ws_canon.starts_with(&proj_canon) {
            return Some(proj_canon);
        }
    }
    let mut cur = ws_canon.parent();
    while let Some(dir) = cur {
        if dir.join(".xcloom.json").is_file() || dir.join(".git").exists() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn load_or_parse_xcworkspace_cached_confined(
    workspace_path: &Path,
    confine_root: Option<&Path>,
    scheme_or_target: Option<&str>,
    configuration: &str,
    platform: ApplePlatform,
    sdk_version: &str,
    extra_build_settings: &BTreeMap<String, String>,
    cache_dir: &Path,
    stat_cache: &StatHashCache,
) -> Result<ResolvedWorkspaceGraph> {
    let ws_real = fs::canonicalize(workspace_path).unwrap_or_else(|_| workspace_path.to_path_buf());
    let confine_canon =
        confine_root.map(|r| fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf()));
    parse_xcworkspace_project_graph(
        &ws_real,
        confine_canon.as_deref(),
        scheme_or_target,
        |xcodeproj_dir, member_confine_root| {
            load_or_parse_xcodeproj_cached_confined(
                xcodeproj_dir,
                configuration,
                platform,
                sdk_version,
                extra_build_settings,
                cache_dir,
                stat_cache,
                Some(member_confine_root),
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(super) fn load_or_parse_xcworkspace_cached(
    workspace_path: &Path,
    scheme_or_target: Option<&str>,
    configuration: &str,
    platform: ApplePlatform,
    sdk_version: &str,
    extra_build_settings: &BTreeMap<String, String>,
    cache_dir: &Path,
    stat_cache: &StatHashCache,
) -> Result<ResolvedWorkspaceGraph> {
    let confine_root = resolve_workspace_confine_root(workspace_path, workspace_path);
    load_or_parse_xcworkspace_cached_confined(
        workspace_path,
        confine_root.as_deref(),
        scheme_or_target,
        configuration,
        platform,
        sdk_version,
        extra_build_settings,
        cache_dir,
        stat_cache,
    )
}

pub(super) fn collect_xcconfig_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 6 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname.starts_with('.')
            || matches!(
                fname,
                "build" | "DerivedData" | "SourcePackages" | "Pods" | "node_modules" | "target"
            )
        {
            continue;
        }
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_dir() {
            collect_xcconfig_files(&p, depth + 1, out);
        } else if sm.file_type().is_file()
            && p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("xcconfig"))
        {
            out.push(p);
        }
    }
}

/// Fast, subprocess-free preflight checking whether `--engine auto` can run `xcloom test` on
/// macOS through the native direct test engine (`build_macos_direct_tests`).
#[allow(clippy::too_many_arguments)]
pub fn preflight_direct_macos_test_eligibility(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    platform: ApplePlatform,
    cloned_source_packages_dirs: &[PathBuf],
    allow_run_scripts: bool,
    project_path: Option<&Path>,
) -> DirectAutoPreflight {
    preflight_direct_macos_test_eligibility_with_filters(
        repo_real,
        vcfg,
        scheme,
        platform,
        cloned_source_packages_dirs,
        allow_run_scripts,
        project_path,
        &[],
    )
}

/// Classification of a single test filter token for Direct Engine target validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectTestFilterSpec {
    pub raw: String,
    /// `true` when supplied via Apple's `--only-testing` flag (leading segment MUST name a test
    /// target, except Swift Testing IDs). `false` when supplied via `--filter` (which also accepts
    /// bare `ClassName` / `ClassName/testMethod` without a target prefix unless it names a known
    /// non-Direct test target or has `>= 3` segments).
    pub strict_target_prefix: bool,
}

impl DirectTestFilterSpec {
    pub fn only_testing(raw: impl Into<String>) -> Self {
        Self {
            raw: raw.into(),
            strict_target_prefix: true,
        }
    }

    pub fn filter(raw: impl Into<String>) -> Self {
        Self {
            raw: raw.into(),
            strict_target_prefix: false,
        }
    }
}

/// Returns `true` when `id` syntactically looks like a Swift Testing (`@Test`) identifier rather
/// than an `XCTestCase` target/class/method filter (e.g. `RateSuite/rateLimit()`,
/// `Outer/Inner/test()`, parameterized `run(value:)`, display names with whitespace/quotes, or
/// 3+-segment identifiers whose leaf does not start with `test`).
pub fn looks_like_swift_testing_id(id: &str) -> bool {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return false;
    }
    let leaf = trimmed
        .split('/')
        .map(str::trim)
        .rfind(|s| !s.is_empty())
        .unwrap_or(trimmed);
    if leaf.ends_with("()")
        || leaf.contains('(')
        || leaf.contains(')')
        || trimmed.contains(char::is_whitespace)
        || trimmed.contains('"')
    {
        return true;
    }
    let seg_count = trimmed
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .count();
    seg_count >= 3 && !leaf.starts_with("test")
}

/// Extract the first non-empty `/`-delimited segment of a test filter specifier.
pub fn filter_first_path_segment(raw: &str) -> Option<&str> {
    raw.trim().split('/').map(str::trim).find(|s| !s.is_empty())
}

/// Check whether `raw`'s leading target component matches any alias in `(name, product_name,
/// module_name)`. Checks the full first `/`-segment BEFORE falling back to the prefix before `.`
/// so dotted target names like `App.Tests` match cleanly alongside legacy `CoreTests.MathTests/test`.
pub fn filter_matches_target_aliases(raw: &str, aliases: (&str, &str, &str)) -> bool {
    let Some(first_slash) = filter_first_path_segment(raw) else {
        return false;
    };
    let matches_seg = |seg: &str| {
        (!aliases.0.is_empty() && seg == aliases.0)
            || (!aliases.1.is_empty() && seg == aliases.1)
            || (!aliases.2.is_empty() && seg == aliases.2)
    };
    if matches_seg(first_slash) {
        return true;
    }
    if let Some((before_dot, _)) = first_slash.split_once('.') {
        let dot_trim = before_dot.trim();
        if !dot_trim.is_empty() && matches_seg(dot_trim) {
            return true;
        }
    }
    false
}

/// Canonical display name for an unmatched filter's leading target component.
pub fn filter_unmatched_target_label(raw: &str) -> Option<&str> {
    let first_slash = filter_first_path_segment(raw)?;
    if raw.contains('/')
        && let Some((before_dot, _)) = first_slash.split_once('.')
    {
        let dot_trim = before_dot.trim();
        if !dot_trim.is_empty() {
            return Some(dot_trim);
        }
    }
    Some(first_slash)
}

pub(super) fn collect_known_non_direct_test_target_aliases(
    proj: &PbxProject,
    selected_unit_tests: &[&ResolvedPbxTarget],
    all_ui_tests: &[&ResolvedPbxTarget],
    testable_names: &[String],
) -> Vec<(String, String, String)> {
    let mut out: Vec<(String, String, String)> = Vec::new();
    let is_selected_or_ui = |name: &str| {
        selected_unit_tests
            .iter()
            .any(|t| t.name == name || t.product_name == name || t.module_name == name)
            || all_ui_tests
                .iter()
                .any(|t| t.name == name || t.product_name == name || t.module_name == name)
    };
    // 1. Excluded PBX unit-test targets (e.g. not in scheme or different platform).
    for t in &proj.targets {
        if t.product_type == "com.apple.product-type.bundle.unit-test"
            && !selected_unit_tests.iter().any(|s| s.id == t.id)
        {
            out.push((
                t.name.clone(),
                t.product_name.clone(),
                t.module_name.clone(),
            ));
        }
    }
    // 2. Local SwiftPM package `testTarget`s (cannot be built by PBX Direct test runner).
    //    Collect package dirs from BOTH `proj.local_spm_packages` (pbxproj XCLocalSwiftPackageReference)
    //    AND `target.swift_package_products[*].package_dir` (XcodeGen local packages).
    let mut local_pkg_dirs: BTreeSet<&Path> = proj
        .local_spm_packages
        .iter()
        .map(PathBuf::as_path)
        .collect();
    for t in &proj.targets {
        for dep in &t.swift_package_products {
            if let Some(pkg_dir) = dep.package_dir.as_deref() {
                local_pkg_dirs.insert(pkg_dir);
            }
        }
    }
    for pkg_dir in local_pkg_dirs {
        for name in crate::pbxproj_build::discover_local_spm_test_target_names(pkg_dir) {
            if !is_selected_or_ui(&name) {
                let c99 = crate::pbxproj_build::c99_ext_identifier(&name);
                out.push((name.clone(), name, c99));
            }
        }
    }
    // 3. Scheme testables not matching any PBX unit/UI test target (e.g. remote SPM test targets).
    for tn in testable_names {
        let trimmed = tn.trim();
        if !trimmed.is_empty() && !is_selected_or_ui(trimmed) {
            let c99 = crate::pbxproj_build::c99_ext_identifier(trimmed);
            out.push((trimmed.to_string(), trimmed.to_string(), c99));
        }
    }
    out
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct DirectPbxFilterResolution {
    pub(super) requested_ui_tests: Vec<String>,
    pub(super) unmatched_targets: Vec<String>,
}

/// Unified filter classification shared by `--engine auto` preflight AND explicit `--engine direct`
/// build validation:
/// - Resolves `name`, `product_name`, and `module_name` aliases symmetrically (checking full first
///   `/`-segment before `.` splitting).
/// - Exempts Swift Testing IDs (`looks_like_swift_testing_id` or membership in
///   `known_swift_testing_ids`, regardless of 1, 2, or 3+ segments) from unmatched-target errors.
/// - Distinguishes strict `--only-testing` (leading segment is a target name) from permissive
///   `--filter` (bare 1- or 2-segment class/method filters pass through unless they match a known
///   non-Direct test target, while 3+-segment filters with unknown target fail closed).
/// - Never misattributes an unmatched `--only-testing` target on a mixed Unit+UI scheme to
///   `bundle.ui-testing`.
pub(super) fn classify_pbx_direct_test_filters(
    proj: &PbxProject,
    selected_unit_tests: &[&ResolvedPbxTarget],
    scheme_ui_tests: &[&ResolvedPbxTarget],
    testable_names: &[String],
    platform: ApplePlatform,
    filter_specs: &[DirectTestFilterSpec],
    known_swift_testing_ids: &BTreeSet<String>,
) -> DirectPbxFilterResolution {
    let all_ui_tests: Vec<&ResolvedPbxTarget> = proj
        .targets
        .iter()
        .filter(|t| t.is_ui_test() && target_supports_platform(t, platform))
        .collect();
    if filter_specs.is_empty() {
        return DirectPbxFilterResolution {
            requested_ui_tests: scheme_ui_tests.iter().map(|t| t.name.clone()).collect(),
            unmatched_targets: Vec::new(),
        };
    }
    let known_non_direct = collect_known_non_direct_test_target_aliases(
        proj,
        selected_unit_tests,
        &all_ui_tests,
        testable_names,
    );
    let mut requested_ui_tests: Vec<String> = Vec::new();
    let mut unmatched_targets: Vec<String> = Vec::new();
    let mut has_unscoped_filter = false;

    for spec in filter_specs {
        let trimmed = spec.raw.trim();
        let segs: Vec<&str> = trimmed
            .split('/')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if segs.is_empty() {
            continue;
        }
        // 1. Explicit UI-testing target match (all 3 aliases: name, product_name, module_name).
        if let Some(ui_t) = all_ui_tests.iter().find(|t| {
            filter_matches_target_aliases(
                trimmed,
                (
                    t.name.as_str(),
                    t.product_name.as_str(),
                    t.module_name.as_str(),
                ),
            )
        }) {
            if !requested_ui_tests.contains(&ui_t.name) {
                requested_ui_tests.push(ui_t.name.clone());
            }
            continue;
        }
        // 2. Selected Direct unit-test target match (all 3 aliases).
        if selected_unit_tests.iter().any(|t| {
            filter_matches_target_aliases(
                trimmed,
                (
                    t.name.as_str(),
                    t.product_name.as_str(),
                    t.module_name.as_str(),
                ),
            )
        }) {
            continue;
        }
        // 3. Known non-Direct test target (excluded PBX unit test, local SPM testTarget, or
        //    non-Direct scheme testable) — rejected even via permissive `--filter`!
        if let Some((non_direct_name, _, _)) = known_non_direct.iter().find(|(n, p, m)| {
            filter_matches_target_aliases(trimmed, (n.as_str(), p.as_str(), m.as_str()))
        }) {
            if !unmatched_targets.contains(non_direct_name) {
                unmatched_targets.push(non_direct_name.clone());
            }
            continue;
        }
        // 4. Swift Testing IDs (1-, 2-, or 3+-segment like `RateSuite/rateLimit()`,
        //    `Outer/Inner/test()`, display names, or recorded `known_swift_testing_ids`) are
        //    exempt from target-name rejection!
        if looks_like_swift_testing_id(trimmed) || known_swift_testing_ids.contains(trimmed) {
            has_unscoped_filter = true;
            continue;
        }
        // 5. Strict `--only-testing` OR 3+-segment `Target/Class/method` requires a valid target;
        //    NEVER treat an unmatched target as `has_unscoped_filter` (avoids misattributing
        //    `--only-testing MissingTarget` to `bundle.ui-testing` on mixed Unit+UI schemes!).
        if spec.strict_target_prefix || segs.len() >= 3 {
            if let Some(label) = filter_unmatched_target_label(trimmed)
                && !unmatched_targets.iter().any(|u| u == label)
            {
                unmatched_targets.push(label.to_string());
            }
            continue;
        }
        // 6. Permissive 1- or 2-segment `--filter` (`AuthTests`, `AuthTests/testLogin`): allow
        //    passing through as an unscoped class/method filter.
        has_unscoped_filter = true;
    }

    if requested_ui_tests.is_empty() && unmatched_targets.is_empty() && has_unscoped_filter {
        requested_ui_tests = scheme_ui_tests.iter().map(|t| t.name.clone()).collect();
    }
    DirectPbxFilterResolution {
        requested_ui_tests,
        unmatched_targets,
    }
}

/// Filter-aware variant of [`preflight_direct_macos_test_eligibility`]: detects
/// `com.apple.product-type.bundle.ui-testing` targets (such as XCUITest and iOS 27
/// `AppIntentsTesting` targets) in the scheme or requested filters so `--engine auto` delegates
/// them to `xcodebuild` instead of skipping or failing them under the unit-test direct runner.
#[allow(clippy::too_many_arguments)]
pub fn preflight_direct_macos_test_eligibility_with_filters(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    platform: ApplePlatform,
    cloned_source_packages_dirs: &[PathBuf],
    allow_run_scripts: bool,
    project_path: Option<&Path>,
    filters: &[String],
) -> DirectAutoPreflight {
    let specs: Vec<DirectTestFilterSpec> = filters
        .iter()
        .map(|f| DirectTestFilterSpec::only_testing(f.clone()))
        .collect();
    preflight_direct_macos_test_eligibility_with_specs(
        repo_real,
        vcfg,
        scheme,
        platform,
        cloned_source_packages_dirs,
        allow_run_scripts,
        project_path,
        &specs,
        &BTreeSet::new(),
        None,
        None,
    )
}

/// Spec-aware preflight distinguishing strict `--only-testing` from permissive `--filter` and
/// honoring known Swift Testing IDs consistently across Pass 1 and `--retry-flakes` passes.
/// `developer_dir` and `cache_dir` are the ones the test build gets
/// (`MacosDirectTestBuildOptions`), so both compare the same Xcode's compiler specifications.
#[allow(clippy::too_many_arguments)]
pub fn preflight_direct_macos_test_eligibility_with_specs(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    platform: ApplePlatform,
    cloned_source_packages_dirs: &[PathBuf],
    allow_run_scripts: bool,
    project_path: Option<&Path>,
    filter_specs: &[DirectTestFilterSpec],
    known_swift_testing_ids: &BTreeSet<String>,
    developer_dir: Option<&Path>,
    cache_dir: Option<&Path>,
) -> DirectAutoPreflight {
    if !matches!(platform, ApplePlatform::IosSimulator | ApplePlatform::MacOs) {
        return DirectAutoPreflight::Fallback {
            reason: format!(
                "direct test engine supports ios-simulator and macos (requested '{}')",
                platform.as_str()
            ),
        };
    }
    let project_candidate = resolve_preflight_project_candidate(repo_real, vcfg, project_path);
    if let Err(reason) = check_cocoapods_preflight_readiness(repo_real, &project_candidate) {
        return DirectAutoPreflight::Fallback { reason };
    }

    let (resolved_kind, resolved_path) =
        match detect_project_kind(&project_candidate, LinuxProjectKind::Auto) {
            Ok(pair) => pair,
            Err(e) => {
                return DirectAutoPreflight::Fallback {
                    reason: format!("no supported direct-engine test project detected ({e})"),
                };
            }
        };

    if resolved_kind == LinuxProjectKind::SwiftPackage {
        if !allow_run_scripts {
            return DirectAutoPreflight::Fallback {
                reason: "standalone Package.swift tests under --untrusted-pr require trusted mode"
                    .to_string(),
            };
        }
        let pkg_root = if resolved_path.is_file() {
            resolved_path
                .parent()
                .unwrap_or(&resolved_path)
                .to_path_buf()
        } else {
            resolved_path.clone()
        };
        let confine_canon =
            resolve_trusted_project_confine_root(repo_real, &pkg_root, vcfg, !allow_run_scripts);
        let eff_sp_dirs =
            standalone_spm_effective_source_packages_dirs(&pkg_root, cloned_source_packages_dirs);
        return match crate::spm_graph::verify_standalone_spm_package_with_options(
            &crate::spm_graph::StandaloneSpmVerifyRequest {
                pkg_root: &pkg_root,
                confine_root: &confine_canon,
                scheme,
                platform,
                for_tests: true,
                cloned_source_packages_dirs: &eff_sp_dirs,
                allow_untrusted_plugins: allow_run_scripts,
                swift_version_hint: None,
                cache_dir: None,
                developer_dir: None,
            },
        ) {
            crate::spm_graph::StandaloneSpmVerifyOutcome::Ok { root_test_targets } => {
                if !filter_specs.is_empty() {
                    let mod_names: Vec<String> = root_test_targets
                        .iter()
                        .map(|n| crate::pbxproj_build::c99_ext_identifier(n))
                        .collect();
                    let aliases: Vec<(&str, &str, &str)> = root_test_targets
                        .iter()
                        .zip(mod_names.iter())
                        .map(|(n, m)| (n.as_str(), n.as_str(), m.as_str()))
                        .collect();
                    if let Err(e) = super::tests_build::validate_direct_filter_specs_against_aliases(
                        &aliases,
                        filter_specs,
                        known_swift_testing_ids,
                    ) {
                        return DirectAutoPreflight::Fallback {
                            reason: format!("{e:#}"),
                        };
                    }
                }
                DirectAutoPreflight::Eligible {
                    project_kind: LinuxProjectKind::SwiftPackage,
                }
            }
            crate::spm_graph::StandaloneSpmVerifyOutcome::MissingRemoteCheckouts(ids) => {
                DirectAutoPreflight::NeedsRemoteSpmResolve {
                    project_kind: LinuxProjectKind::SwiftPackage,
                    missing_identities: ids,
                }
            }
            crate::spm_graph::StandaloneSpmVerifyOutcome::UnknownScheme(reason) => {
                DirectAutoPreflight::InvalidInput {
                    kind: DirectInvalidInputKind::UnknownScheme,
                    reason,
                }
            }
            crate::spm_graph::StandaloneSpmVerifyOutcome::Fallback(reason) => {
                DirectAutoPreflight::Fallback { reason }
            }
        };
    }

    // Preflight parses canonical paths (`ws_real`), so compare against the canonical root.
    let (proj, target_hint, testable_names, scheme_file, scheme_root) = match resolved_kind {
        LinuxProjectKind::XcWorkspace => {
            let scheme_opt = (!scheme.trim().is_empty()).then(|| scheme.trim());
            let ws_real =
                fs::canonicalize(&resolved_path).unwrap_or_else(|_| resolved_path.clone());
            let confine_canon =
                resolve_trusted_project_confine_root(repo_real, &ws_real, vcfg, !allow_run_scripts);
            match parse_xcworkspace_project_for_platform(
                &ws_real,
                Some(&confine_canon),
                scheme_opt,
                "Debug",
                platform,
                Some("26.0"),
            ) {
                Ok(ws) => (
                    ws.merged_project,
                    ws.effective_target_hint,
                    ws.testable_names,
                    ws.scheme_file,
                    Some(confine_canon),
                ),
                Err(e) => {
                    return DirectAutoPreflight::Fallback {
                        reason: format!(
                            "failed to parse .xcworkspace for direct test preflight ({e})"
                        ),
                    };
                }
            }
        }
        LinuxProjectKind::XcodeProj => {
            let xcodeproj_dir =
                if resolved_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                    resolved_path
                        .parent()
                        .unwrap_or(&resolved_path)
                        .to_path_buf()
                } else {
                    resolved_path.clone()
                };
            let confine_canon = resolve_trusted_project_confine_root(
                repo_real,
                &xcodeproj_dir,
                vcfg,
                !allow_run_scripts,
            );
            let proj = match crate::pbxproj_build::parse_xcodeproj_with_subprojects_graph(
                &resolved_path,
                Some(&confine_canon),
                |xp_dir, confine| {
                    crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform_confined(
                        xp_dir,
                        "Debug",
                        platform,
                        Some("26.0"),
                        &BTreeMap::new(),
                        confine,
                    )
                },
            ) {
                Ok(p) => p,
                Err(e) => {
                    return DirectAutoPreflight::Fallback {
                        reason: format!(
                            "failed to parse .xcodeproj for direct test preflight ({})",
                            explain_confine_root_error(&e)
                        ),
                    };
                }
            };
            let testables = if !scheme.trim().is_empty() {
                resolve_scheme_testable_names(&xcodeproj_dir, scheme.trim(), Some(&confine_canon))
            } else {
                Vec::new()
            };
            let hint = (!scheme.trim().is_empty()).then(|| {
                let s = scheme.trim();
                if proj
                    .targets
                    .iter()
                    .any(|t| t.name == s || t.product_name == s)
                {
                    s.to_string()
                } else {
                    resolve_scheme_blueprint_name(&xcodeproj_dir, s, Some(&confine_canon))
                        .unwrap_or_else(|| s.to_string())
                }
            });
            let scheme_file = xcodeproj_scheme_file(&xcodeproj_dir, scheme);
            (proj, hint, testables, scheme_file, Some(confine_canon))
        }
        LinuxProjectKind::XcodeGen => {
            let proj = match parse_xcodegen_file(&resolved_path, "Debug", Some("26.0")) {
                Ok(p) => p,
                Err(e) => {
                    let reason =
                        if let Some(u) = crate::unsupported::DirectUnsupportedError::find(&e) {
                            let msg = u.to_string();
                            msg.strip_prefix("XCLOOM-DIRECT-UNSUPPORTED: ")
                                .unwrap_or(&msg)
                                .to_string()
                        } else {
                            format!("failed to parse project.yml for direct test preflight ({e})")
                        };
                    return DirectAutoPreflight::Fallback { reason };
                }
            };
            let testables =
                xcodegen_resolve_scheme_testable_names(&resolved_path, &proj.source_root, scheme);
            let hint = xcodegen_resolve_scheme_target_hint(
                &resolved_path,
                &proj.source_root,
                scheme,
                &proj,
            )
            .or_else(|| (!scheme.trim().is_empty()).then(|| scheme.trim().to_string()));
            (proj, hint, testables, None, None)
        }
        LinuxProjectKind::SwiftPackage | LinuxProjectKind::Auto => unreachable!(),
    };

    if let Some(reason) = detect_unknown_scheme_error(resolved_kind, &resolved_path, &proj, scheme)
    {
        return DirectAutoPreflight::InvalidInput {
            kind: DirectInvalidInputKind::UnknownScheme,
            reason,
        };
    }
    let mut scheme_issues = scheme_file_unsupported_inputs_for_platform(
        scheme_file.as_deref(),
        scheme_root.as_deref(),
        SchemeUse::Test,
        Some(platform),
    );
    if scheme_issues.is_empty() {
        let exec_meta = crate::xctestplan::resolve_scheme_test_execution_for_project(
            scheme_file.as_deref(),
            scheme_root.as_deref(),
            &proj,
            "",
            None,
        );
        scheme_issues.extend(exec_meta.unsupported_issues);
    }
    if !scheme_issues.is_empty() {
        return DirectAutoPreflight::Fallback {
            reason: format_unsupported_preflight_reason(
                "unsupported direct-engine test input",
                &scheme_issues,
                false,
            ),
        };
    }

    let selected: Vec<&ResolvedPbxTarget> = proj
        .select_unit_test_targets(target_hint.as_deref(), &testable_names)
        .into_iter()
        .filter(|t| target_supports_platform(t, platform))
        .collect();
    let scheme_ui_tests: Vec<&ResolvedPbxTarget> = proj
        .select_ui_test_targets(target_hint.as_deref(), &testable_names)
        .into_iter()
        .filter(|t| target_supports_platform(t, platform))
        .collect();
    let resolution = classify_pbx_direct_test_filters(
        &proj,
        &selected,
        &scheme_ui_tests,
        &testable_names,
        platform,
        filter_specs,
        known_swift_testing_ids,
    );
    if !resolution.requested_ui_tests.is_empty() {
        return DirectAutoPreflight::Fallback {
            reason: format!(
                "test selection includes com.apple.product-type.bundle.ui-testing target(s) [{}], which require xcodebuild",
                resolution.requested_ui_tests.join(", ")
            ),
        };
    }
    if selected.is_empty() {
        return DirectAutoPreflight::Fallback {
            reason: "no com.apple.product-type.bundle.unit-test target found for platform"
                .to_string(),
        };
    }
    if !resolution.unmatched_targets.is_empty() {
        let avail: Vec<&str> = selected.iter().map(|t| t.name.as_str()).collect();
        return DirectAutoPreflight::Fallback {
            reason: format!(
                "requested --only-testing target(s) [{}] not found in direct unit-test targets [{}]; falling back to xcodebuild",
                resolution.unmatched_targets.join(", "),
                avail.join(", ")
            ),
        };
    }

    let mut all_targets: Vec<&ResolvedPbxTarget> = Vec::new();
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    for tt in &selected {
        if let Ok(order) = proj.topological_build_order(&tt.id) {
            for t in order {
                if (t.id == tt.id || target_supports_platform(t, platform))
                    && seen_ids.insert(t.id.as_str())
                {
                    all_targets.push(t);
                }
            }
        }
        if let Some(host_app) = proj.resolve_host_app_target_for_test(tt) {
            if !target_supports_platform(host_app, platform) {
                return DirectAutoPreflight::Fallback {
                    reason: format!(
                        "test target '{}' references host app '{}' which does not support platform '{}'",
                        tt.name,
                        host_app.name,
                        platform.as_str()
                    ),
                };
            }
            if let Ok(order) = proj.topological_build_order(&host_app.id) {
                for t in order {
                    if (t.id == host_app.id || target_supports_platform(t, platform))
                        && seen_ids.insert(t.id.as_str())
                    {
                        all_targets.push(t);
                    }
                }
            }
        }
    }

    if !allow_run_scripts {
        for t in &all_targets {
            if !t.shell_script_phases.is_empty() {
                return DirectAutoPreflight::Fallback {
                    reason: format!(
                        "target '{}' contains shell script build phase '{}' disallowed when allow_run_scripts is false",
                        t.name, t.shell_script_phases[0].name
                    ),
                };
            }
            if t.is_aggregate() {
                return DirectAutoPreflight::Fallback {
                    reason: format!(
                        "target '{}' is an aggregate target disallowed when allow_run_scripts is false",
                        t.name
                    ),
                };
            }
        }
    }

    let specs = check_active_xcode(developer_dir, cache_dir);
    let mut test_remaining: Vec<UnsupportedInput> = Vec::new();
    if resolved_kind == LinuxProjectKind::XcodeGen {
        test_remaining.extend(xcodegen_scheme_unsupported_inputs(
            &resolved_path,
            &proj.source_root,
            scheme,
            &all_targets,
            SchemeUse::Test,
        ));
    }
    let mut delegated_ids: BTreeSet<String> = BTreeSet::new();
    let eligibility_ctx = super::eligibility::EligibilityContext {
        untrusted_source_build: !allow_run_scripts || xcloom_core::config::is_untrusted_pr_env(),
        developer_dir,
    };
    for tt in &selected {
        let plan = plan_test_bundle_graph(
            &proj,
            tt,
            platform,
            allow_run_scripts,
            allow_run_scripts && resolved_kind != LinuxProjectKind::XcodeGen,
            &specs,
            eligibility_ctx,
        );
        test_remaining.extend(plan.remaining);
        delegated_ids.extend(plan.delegated_ids);
    }
    if !test_remaining.is_empty() {
        return DirectAutoPreflight::Fallback {
            reason: format_unsupported_preflight_reason(
                "unsupported direct-engine test build rule",
                &test_remaining,
                false,
            ),
        };
    }

    if let Some(reason) =
        check_cocoapods_resources_scripts_for_uncompiled(&proj, &all_targets, "Debug", None)
    {
        return DirectAutoPreflight::Fallback { reason };
    }

    if let Some(reason) = missing_resource_tool(&all_targets, developer_dir) {
        return DirectAutoPreflight::Fallback {
            reason: reason.replacen("project contains", "test target graph contains", 1),
        };
    }

    let mut test_extra_settings = BTreeMap::new();
    if allow_run_scripts && let Some(cfg) = vcfg {
        for (k, v) in &cfg.build_settings {
            test_extra_settings.insert(k.clone(), v.clone());
        }
        for (k, v) in &cfg.build_only_settings {
            test_extra_settings.insert(k.clone(), v.clone());
        }
    }
    let target_arch = macos_direct_target_arch(platform, &test_extra_settings);
    if let Some(reason) = check_target_xcframeworks_for_preflight(
        &all_targets,
        &delegated_ids,
        platform,
        &target_arch,
        allow_run_scripts,
        false,
    ) {
        return DirectAutoPreflight::Fallback { reason };
    }

    match verify_pbx_spm_products_for_platform(
        &proj,
        &all_targets,
        cloned_source_packages_dirs,
        allow_run_scripts,
        PbxSpmVerifyOptions {
            platform: Some(platform),
            target_arch: Some(&target_arch),
            swift_version_hint: None,
            cache_dir,
            developer_dir,
            allow_deferred_local_packages: false,
        },
    ) {
        SpmProductCheckOutcome::Ok => DirectAutoPreflight::Eligible {
            project_kind: resolved_kind,
        },
        SpmProductCheckOutcome::MissingRemoteCheckouts(missing_identities) => {
            DirectAutoPreflight::NeedsRemoteSpmResolve {
                project_kind: resolved_kind,
                missing_identities,
            }
        }
        SpmProductCheckOutcome::Fallback(reason) => DirectAutoPreflight::Fallback { reason },
    }
}

/// The targets of a build the engine assembles itself, which delegation never hands to
/// xcodebuild and whose Copy Files items it places: the root (an app, or a test bundle) and,
/// for a test bundle, every application in its graph (`build_macos_direct_tests` builds each
/// through `build_macos_direct`: the `TEST_HOST` and any other app the tests depend on).
pub(super) fn assembled_targets<'a>(
    root: &'a ResolvedPbxTarget,
    order: &[&'a ResolvedPbxTarget],
) -> Vec<&'a ResolvedPbxTarget> {
    let mut out = vec![root];
    if root.is_unit_test() {
        out.extend(
            order.iter().copied().filter(|t| {
                t.id != root.id && t.product_type == "com.apple.product-type.application"
            }),
        );
    }
    out
}

/// The unsupported inputs of one test bundle's build graph (the bundle and its dependencies, its
/// `TEST_HOST` app and the app's dependencies) after Layer 2 delegation, the same plan an app
/// build makes: dependency targets with issues go to `xcodebuild -target` when every issue is on
/// such a target; the bundle and its host app (which the engine assembles) never do. The test
/// preflight and `build_macos_direct_tests` both use it.
pub(super) fn plan_test_bundle_graph(
    proj: &PbxProject,
    test_target: &ResolvedPbxTarget,
    platform: ApplePlatform,
    allow_run_scripts: bool,
    allow_delegation: bool,
    specs: &ActiveXcodeSpecs,
    ctx: super::eligibility::EligibilityContext<'_>,
) -> DelegationPlan {
    let host_app = proj.resolve_host_app_target_for_test(test_target);
    let mut order: Vec<&ResolvedPbxTarget> = Vec::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for root in std::iter::once(test_target).chain(host_app) {
        if let Ok(graph) = proj.topological_build_order(&root.id) {
            for t in graph {
                if (t.id == root.id || target_supports_platform(t, platform))
                    && seen.insert(t.id.as_str())
                {
                    order.push(t);
                }
            }
        }
    }
    let issues: Vec<UnsupportedInput> = filter_direct_plan_unsupported_inputs(
        proj,
        test_target,
        &order,
        allow_run_scripts,
        platform,
        specs,
        ctx,
    )
    .into_iter()
    .filter(|u| u.category != "main-target")
    .collect();
    let assembled = assembled_targets(test_target, &order);
    plan_hybrid_delegation(&assembled, &order, issues, allow_delegation)
}

#[cfg(test)]
mod trusted_confine_tests {
    use super::*;

    fn write_pbxproj_with_local_pkg(xp_dir: &Path, rel_pkg: &str) {
        fs::create_dir_all(xp_dir).unwrap();
        let pbx = format!(
            "// !$*UTF8*$!\n{{\nobjects = {{\n  A1 = {{ isa = XCLocalSwiftPackageReference; relativePath = \"{rel_pkg}\"; }};\n}};\n}}\n"
        );
        fs::write(xp_dir.join("project.pbxproj"), pbx).unwrap();
    }

    #[test]
    fn trusted_confine_honors_explicit_workspace_root_and_blocks_untrusted_pr() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("workspace");
        let app_dir = root.join("apps/sample/ios");
        let pkg_dir = root.join("packages/SharedKit");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("Package.swift"),
            "// swift-tools-version: 6.0\n",
        )
        .unwrap();
        let xp = app_dir.join("Sample.xcodeproj");
        write_pbxproj_with_local_pkg(&xp, "../../../packages/SharedKit");

        let cfg = XCLoomRepoConfig {
            workspace_root: "../../..".into(),
            ..Default::default()
        };

        let trusted = resolve_trusted_project_confine_root(&app_dir, &xp, Some(&cfg), false);
        assert_eq!(trusted, fs::canonicalize(&root).unwrap());

        let untrusted = resolve_trusted_project_confine_root(&app_dir, &xp, Some(&cfg), true);
        assert_eq!(untrusted, fs::canonicalize(&app_dir).unwrap());
    }

    #[test]
    fn trusted_confine_infers_non_git_monorepo_parent_local_spm_without_config() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("factory");
        let app_dir = root.join("apps/sample/ios");
        let pkg_dir = root.join("packages/SharedKit");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("Package.swift"),
            "// swift-tools-version: 6.0\n",
        )
        .unwrap();
        let xp = app_dir.join("Sample.xcodeproj");
        write_pbxproj_with_local_pkg(&xp, "../../../packages/SharedKit");

        let trusted = resolve_trusted_project_confine_root(&app_dir, &xp, None, false);
        assert_eq!(trusted, fs::canonicalize(&root).unwrap());
        // The local build passes the directory holding the project (`--repo ios`), not the
        // `.xcodeproj` itself.
        let from_dir = resolve_trusted_project_confine_root(&app_dir, &app_dir, None, false);
        assert_eq!(from_dir, fs::canonicalize(&root).unwrap());
    }

    #[test]
    fn trusted_confine_rejects_excessive_parent_traversal_or_system_root() {
        let td = tempfile::tempdir().unwrap();
        let app_dir = td.path().join("a/b/c/d/e/app");
        let xp = app_dir.join("App.xcodeproj");
        write_pbxproj_with_local_pkg(&xp, "../../../../../../outside");

        let bad_cfg = XCLoomRepoConfig {
            workspace_root: "/".into(),
            ..Default::default()
        };

        let resolved = resolve_trusted_project_confine_root(&app_dir, &xp, Some(&bad_cfg), false);
        assert_eq!(resolved, fs::canonicalize(&app_dir).unwrap());
    }

    #[test]
    fn preflight_allows_release_and_custom_configs_for_build_and_keeps_archive_fallback() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("RelApp");
        fs::create_dir_all(repo.join("Sources")).unwrap();
        fs::write(
            repo.join("Sources/App.swift"),
            "@main struct RelApp { static func main() {} }\n",
        )
        .unwrap();
        fs::write(
            repo.join("project.yml"),
            "name: RelApp\noptions:\n  bundleIdPrefix: com.example\nconfigs:\n  Debug: debug\n  Release: release\n  Staging: release\ntargets:\n  RelApp:\n    type: application\n    platform: iOS\n    deploymentTarget: \"17.0\"\n    sources:\n      - path: Sources\n    settings:\n      base:\n        PRODUCT_BUNDLE_IDENTIFIER: com.example.relapp\n      configs:\n        Debug:\n          SWIFT_ACTIVE_COMPILATION_CONDITIONS: DEBUG\n        Release:\n          SWIFT_ACTIVE_COMPILATION_CONDITIONS: RELEASE_FLAG\n        Staging:\n          SWIFT_ACTIVE_COMPILATION_CONDITIONS: STAGING_FLAG\n",
        )
        .unwrap();

        for cfg in ["Debug", "Release", "Staging"] {
            assert_eq!(
                preflight_direct_macos_eligibility(
                    &repo,
                    None,
                    "RelApp",
                    ApplePlatform::IosSimulator,
                    cfg,
                    "build",
                    false,
                    false,
                    false,
                    &[],
                ),
                DirectAutoPreflight::Eligible {
                    project_kind: LinuxProjectKind::XcodeGen,
                },
                "expected config '{cfg}' to be eligible for local direct build"
            );
        }
        assert!(matches!(
            preflight_direct_macos_eligibility(
                &repo,
                None,
                "RelApp",
                ApplePlatform::IosSimulator,
                "Release",
                "archive",
                false,
                false,
                false,
                &[],
            ),
            DirectAutoPreflight::Fallback { ref reason } if reason.contains("archive")
        ));
    }
}

#[cfg(test)]
#[path = "preflight_guard_tests.rs"]
mod guard_tests;
