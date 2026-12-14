//! Direct Engine preflight validation helpers for schemes, build configurations,
//! `.xcframework` slices, resource tools, and unsupported-input filtering.

use super::super::cocoapods::is_direct_macos_supported_dep_product_type;
use super::super::extra_compilers::is_supported_pbx_build_rule;
use super::super::toolchain::developer_dir_has_mapc;
use super::pbx_cache::resolve_trusted_project_confine_root;
use super::tests_elig::assembled_targets;
use super::{DirectInvalidInputError, AND_TARGETS, AVAILABLE_SCHEMES, AVAILABLE_TARGETS, LIST_SEP};
use crate::pbxproj_build::{
    collect_plan_unsupported_inputs, detect_project_kind, parse_xcworkspace_project_for_platform,
    LinuxProjectKind, PbxProject, ResolvedPbxTarget, PRODUCT_TYPE_RESOURCE_BUNDLE,
};
use crate::product_spec::live::ActiveXcodeSpecs;
use crate::unsupported::UnsupportedInput;
use crate::xcodegen::{parse_xcodegen_file, xcodegen_declared_scheme_names};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};

pub(in crate::direct_macos) fn collect_container_scheme_names(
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

pub(super) fn local_spm_manifest_mentions_scheme(pkg_dir: &Path, scheme: &str) -> bool {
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

pub(super) fn container_display_label(
    resolved_kind: LinuxProjectKind,
    resolved_path: &Path,
) -> String {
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
pub(in crate::direct_macos) fn detect_unknown_configuration_error(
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
pub(in crate::direct_macos) fn detect_unknown_scheme_error(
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
pub(super) fn check_target_xcframeworks_for_preflight(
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
pub(in crate::direct_macos) fn missing_resource_tool(
    build_order: &[&ResolvedPbxTarget],
    developer_dir: Option<&Path>,
) -> Option<String> {
    use super::super::toolchain::{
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
pub(in crate::direct_macos) fn archive_or_build_mode_reason(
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
pub(in crate::direct_macos) fn filter_direct_plan_unsupported_inputs(
    proj: &PbxProject,
    app_target: &ResolvedPbxTarget,
    build_order: &[&ResolvedPbxTarget],
    allow_run_scripts: bool,
    platform: ApplePlatform,
    specs: &ActiveXcodeSpecs,
    ctx: super::super::eligibility::EligibilityContext<'_>,
) -> Vec<UnsupportedInput> {
    let mut targets: Vec<&ResolvedPbxTarget> = vec![app_target];
    for t in build_order {
        if !targets.iter().any(|x| x.id == t.id) {
            targets.push(t);
        }
    }
    let mut spec_drift =
        super::super::eligibility::spec_drift_inputs(targets.iter().copied(), specs);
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
        .chain(super::super::eligibility::unmodeled_setting_inputs(
            targets.iter().copied(),
            platform,
        ))
        .chain(super::super::eligibility::platform_inputs_with_context(
            targets.iter().copied(),
            platform,
            ctx,
        ))
        .chain(spec_drift)
        .chain(super::super::eligibility::merge_inputs(
            app_target, &targets,
        ))
        .chain(super::super::eligibility::copy_files_inputs(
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
                        super::super::actool_settings::enable_on_demand_resources_product_default(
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

pub(in crate::direct_macos) fn resolve_preflight_project_candidate(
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
