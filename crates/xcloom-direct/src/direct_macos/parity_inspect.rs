//! Direct Engine parity inspection helpers for `xcloom verify parity` (`--fast` and `--full`).
//!
//! Computes the canonical 5-bucket per-setting ownership table (`Modeled`, `Indirect`,
//! `NoProductEffect`, `Guarded`, `Unmodeled`), extracts Xcode `.xcspec` `Type` and enum `Values`
//! metadata for deterministic `--redact-report` output, and emits structured `fallbacks[]` rows
//! from the single rule table in [`crate::unsupported`].

use super::eligibility::{
    effective_target_platform, own_value, unmodeled_settings_for_platform, EligibilityContext,
};
use super::preflight::{
    filter_direct_plan_unsupported_inputs, load_or_parse_xcodeproj_cached_confined,
    load_or_parse_xcworkspace_cached_confined, preflight_direct_macos_eligibility_with_cache,
    resolve_preflight_project_candidate, resolve_trusted_project_confine_root, DirectAutoPreflight,
    DirectInvalidInputKind,
};
use super::setting_registry::{self, Handling, Owner};
use super::{
    plan_hybrid_delegation, probe_macos_direct_toolchain_with_cache, target_supports_platform,
};
use crate::pbxproj_build::{
    detect_project_kind, parse_xcodeproj_with_subprojects_graph,
    parse_xcworkspace_project_for_platform, LinuxProjectKind, PbxProject, ResolvedPbxTarget,
};
use crate::product_spec::live::{active_certified_rules, check_active_xcode, ActiveXcodeSpecs};
use crate::product_spec::tool_options::TOOL_OPTIONS;
use crate::product_spec::xcspec::SpecValue;
use crate::spm_graph::StatHashCache;
use crate::unsupported::{
    structured_fallback_from_direct, structured_fallback_from_unsupported,
    structured_fallbacks_from_reason, StructuredFallback,
};
use crate::xcodegen::{
    parse_xcodegen_file, xcodegen_resolve_scheme_target_hint, xcodegen_scheme_unsupported_inputs,
};
use crate::xcscheme::{
    resolve_scheme_blueprint_name, scheme_file_unsupported_inputs, xcodeproj_scheme_file, SchemeUse,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};

pub use xcloom_core::parity_types::{
    SettingOwnershipBucket, SettingOwnershipCounts, SettingOwnershipEntry, XcspecOptionTypeInfo,
};

/// Input parameters for read-only Direct Engine parity inspection.
pub struct DirectParityInspectRequest<'a> {
    pub repo_real: &'a Path,
    pub vcfg: Option<&'a XCLoomRepoConfig>,
    pub scheme: &'a str,
    pub platform: ApplePlatform,
    pub configuration: &'a str,
    pub mode: &'a str,
    pub untrusted_pr: bool,
    pub has_direct_device_signing: bool,
    pub cloned_source_packages_dirs: &'a [PathBuf],
    pub developer_dir: Option<&'a Path>,
    pub project_path: Option<&'a Path>,
    pub cache_dir: Option<&'a Path>,
    pub extra_build_settings: &'a BTreeMap<String, String>,
}

/// Complete read-only parity preflight & setting ownership report for a repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectParityInspectReport {
    pub project_kind: String,
    pub resolved_project_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_target: Option<String>,
    #[serde(default)]
    pub build_order_targets: Vec<String>,
    #[serde(default)]
    pub delegated_targets: Vec<String>,
    pub direct_eligible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_input_kind: Option<DirectInvalidInputKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    pub xcode_spec_status: String,
    #[serde(default)]
    pub setting_ownership: Vec<SettingOwnershipEntry>,
    pub ownership_counts: SettingOwnershipCounts,
    #[serde(default)]
    pub fallbacks: Vec<StructuredFallback>,
    #[serde(default)]
    pub evaluated_settings_by_target: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub xcspec_types: BTreeMap<String, XcspecOptionTypeInfo>,
}

fn owner_label(owner: Owner) -> &'static str {
    match owner {
        Owner::Engine => "Engine",
        Owner::Clang => "Clang",
        Owner::AssetCatalog => "AssetCatalog",
        Owner::Swift => "Swift",
        Owner::Link => "Link",
        Owner::Metal => "Metal",
        Owner::Entitlements => "Entitlements",
        Owner::Signing => "Signing",
        Owner::InfoPlist => "InfoPlist",
        Owner::SourceFilter => "SourceFilter",
        Owner::Codegen => "Codegen",
        Owner::Arch => "Arch",
    }
}

/// Classify a build setting name into its Direct Engine ownership bucket and owner module.
pub fn classify_setting_ownership(name: &str) -> (SettingOwnershipBucket, Option<&'static str>) {
    match setting_registry::lookup(name) {
        Some(Handling::Modeled(owner)) => {
            (SettingOwnershipBucket::Modeled, Some(owner_label(owner)))
        }
        Some(Handling::Indirect(owner)) => {
            (SettingOwnershipBucket::Indirect, Some(owner_label(owner)))
        }
        Some(Handling::Guarded(owner)) => {
            (SettingOwnershipBucket::Guarded, Some(owner_label(owner)))
        }
        Some(Handling::NoProductEffect) => (SettingOwnershipBucket::NoProductEffect, None),
        None => (SettingOwnershipBucket::Unmodeled, None),
    }
}

fn extract_enum_values(dict: &BTreeMap<String, SpecValue>, is_enum: bool) -> Vec<String> {
    let mut vals = BTreeSet::new();
    if let Some(SpecValue::Array(items)) = dict.get("Values") {
        for item in items {
            match item {
                SpecValue::String(s) => {
                    let t = s.trim();
                    if !t.is_empty() {
                        vals.insert(t.to_string());
                    }
                }
                SpecValue::Dict(d) => {
                    if let Some(s) = d.get("Value").and_then(SpecValue::as_str) {
                        let t = s.trim();
                        if !t.is_empty() {
                            vals.insert(t.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if is_enum && let Some(SpecValue::Dict(cla)) = dict.get("CommandLineArgs") {
        for k in cla.keys() {
            let t = k.trim();
            if !t.is_empty() && !t.starts_with("<<") {
                vals.insert(t.to_string());
            }
        }
    }
    vals.into_iter().collect()
}

/// Load the active Xcode's `.xcspec` `Type` and enum `Values` metadata for every guarded tool
/// option (falling back to compiled-in `TOOL_OPTIONS` tool names when no Xcode rules are active).
pub fn xcspec_option_type_map(
    developer_dir: Option<&Path>,
    cache_dir: Option<&Path>,
) -> BTreeMap<String, XcspecOptionTypeInfo> {
    let mut out = BTreeMap::new();
    for &(name, _default, tool, _hash, _conds) in TOOL_OPTIONS {
        out.insert(
            name.to_string(),
            XcspecOptionTypeInfo {
                option_type: None,
                enum_values: Vec::new(),
                tool: Some(tool.to_string()),
            },
        );
    }
    if let Some(rules) = active_certified_rules(developer_dir, cache_dir) {
        for (name, entry) in &rules.options {
            let opt_type = entry.option_type().map(str::to_string);
            let is_enum = opt_type
                .as_deref()
                .is_some_and(|t| matches!(t.to_ascii_lowercase().as_str(), "enum" | "enumeration"));
            let enum_values = entry
                .primary_dict()
                .map(|d| extract_enum_values(d, is_enum))
                .unwrap_or_default();
            out.insert(
                name.clone(),
                XcspecOptionTypeInfo {
                    option_type: opt_type,
                    enum_values,
                    tool: Some(entry.tool.clone()),
                },
            );
        }
    }
    out
}

fn project_kind_label(kind: LinuxProjectKind) -> &'static str {
    match kind {
        LinuxProjectKind::XcodeProj => "xcodeproj",
        LinuxProjectKind::XcWorkspace => "xcworkspace",
        LinuxProjectKind::XcodeGen => "xcodegen",
        LinuxProjectKind::SwiftPackage => "swift_package",
        LinuxProjectKind::Auto => "auto",
    }
}

fn xcode_spec_status_label(specs: &ActiveXcodeSpecs) -> &'static str {
    match specs {
        ActiveXcodeSpecs::NoXcode => "no_xcode",
        #[cfg(any(test, feature = "test-support"))]
        ActiveXcodeSpecs::TestAssumeMatched => "test_assumed",
        ActiveXcodeSpecs::Unreadable { .. } => "unreadable",
        ActiveXcodeSpecs::Compared {
            drift,
            spec_block_drift,
            ..
        } => {
            if drift.is_empty() && spec_block_drift.is_empty() {
                "matched"
            } else {
                "drifted"
            }
        }
    }
}

fn push_unique_fallback(out: &mut Vec<StructuredFallback>, item: StructuredFallback) {
    if !out
        .iter()
        .any(|f| f.code == item.code && f.target == item.target && f.reason == item.reason)
    {
        out.push(item);
    }
}

/// Inspect a repository read-only for Direct Engine parity preflight, setting ownership, and
/// 3-category PR fallback attribution.
pub fn inspect_direct_parity_preflight(
    req: &DirectParityInspectRequest<'_>,
) -> Result<DirectParityInspectReport> {
    let preflight = preflight_direct_macos_eligibility_with_cache(
        req.repo_real,
        req.vcfg,
        req.scheme,
        req.platform,
        req.configuration,
        req.mode,
        req.untrusted_pr,
        req.has_direct_device_signing,
        false,
        req.cloned_source_packages_dirs,
        req.developer_dir,
        req.project_path,
        req.cache_dir,
        req.extra_build_settings,
    );

    let direct_eligible = matches!(preflight, DirectAutoPreflight::Eligible { .. });
    let invalid_input_kind = match &preflight {
        DirectAutoPreflight::InvalidInput { kind, .. } => Some(*kind),
        DirectAutoPreflight::Eligible { .. }
        | DirectAutoPreflight::NeedsRemoteSpmResolve { .. }
        | DirectAutoPreflight::Fallback { .. } => None,
    };
    let fallback_reason = preflight.fallback_reason();

    let mut resolved_dev_dir_hint: Option<PathBuf> = req.developer_dir.map(Path::to_path_buf);
    let mut loaded_stat_cache: Option<StatHashCache> = None;
    let mut cached_parse_params: Option<(String, BTreeMap<String, String>, &Path)> =
        if let Some(cdir) = req.cache_dir {
            probe_macos_direct_toolchain_with_cache(req.platform, req.developer_dir, Some(cdir))
                .ok()
                .map(|tc| {
                    let mut eff = req.extra_build_settings.clone();
                    if !tc.host_os_build.is_empty() && !eff.contains_key("BUILD_MACHINE_OS_BUILD") {
                        eff.insert("BUILD_MACHINE_OS_BUILD".into(), tc.host_os_build);
                    }
                    if let Some(tid) = req.vcfg.map(|c| c.team_id.trim()).filter(|s| !s.is_empty())
                    {
                        eff.entry("DEVELOPMENT_TEAM".into())
                            .or_insert_with(|| tid.to_string());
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

    let specs = check_active_xcode(resolved_dev_dir_hint.as_deref(), req.cache_dir);
    let xcode_spec_status = xcode_spec_status_label(&specs).to_string();
    let xcspec_types = xcspec_option_type_map(resolved_dev_dir_hint.as_deref(), req.cache_dir);

    let project_candidate =
        resolve_preflight_project_candidate(req.repo_real, req.vcfg, req.project_path);
    let (resolved_kind, resolved_path) =
        match detect_project_kind(&project_candidate, LinuxProjectKind::Auto) {
            Ok(pair) => pair,
            Err(_) => {
                let mut fallbacks = Vec::new();
                if invalid_input_kind.is_none()
                    && let Some(reason) = fallback_reason.as_deref()
                {
                    for fb in structured_fallbacks_from_reason(reason) {
                        push_unique_fallback(&mut fallbacks, fb);
                    }
                }
                return Ok(DirectParityInspectReport {
                    project_kind: "unknown".to_string(),
                    resolved_project_path: project_candidate.display().to_string(),
                    app_target: None,
                    build_order_targets: Vec::new(),
                    delegated_targets: Vec::new(),
                    direct_eligible,
                    invalid_input_kind,
                    fallback_reason,
                    xcode_spec_status,
                    setting_ownership: Vec::new(),
                    ownership_counts: SettingOwnershipCounts::default(),
                    fallbacks,
                    evaluated_settings_by_target: BTreeMap::new(),
                    xcspec_types,
                });
            }
        };

    let mut report = DirectParityInspectReport {
        project_kind: project_kind_label(resolved_kind).to_string(),
        resolved_project_path: resolved_path.display().to_string(),
        app_target: None,
        build_order_targets: Vec::new(),
        delegated_targets: Vec::new(),
        direct_eligible,
        invalid_input_kind,
        fallback_reason: fallback_reason.clone(),
        xcode_spec_status,
        setting_ownership: Vec::new(),
        ownership_counts: SettingOwnershipCounts::default(),
        fallbacks: Vec::new(),
        evaluated_settings_by_target: BTreeMap::new(),
        xcspec_types: xcspec_types.clone(),
    };

    if resolved_kind == LinuxProjectKind::SwiftPackage {
        if invalid_input_kind.is_none()
            && let Some(reason) = fallback_reason.as_deref()
        {
            for fb in structured_fallbacks_from_reason(reason) {
                push_unique_fallback(&mut report.fallbacks, fb);
            }
        }
        return Ok(report);
    }

    let parsed_container = match resolved_kind {
        LinuxProjectKind::XcWorkspace => {
            let scheme_opt = (!req.scheme.trim().is_empty()).then(|| req.scheme.trim());
            let ws_real =
                fs::canonicalize(&resolved_path).unwrap_or_else(|_| resolved_path.clone());
            let confine_canon = resolve_trusted_project_confine_root(
                req.repo_real,
                &ws_real,
                req.vcfg,
                req.untrusted_pr,
            );
            let parsed = if let (Some((ref sdk_ver, ref eff, cdir)), Some(stat_cache)) =
                (cached_parse_params.take(), loaded_stat_cache.as_ref())
            {
                load_or_parse_xcworkspace_cached_confined(
                    &ws_real,
                    Some(&confine_canon),
                    scheme_opt,
                    req.configuration,
                    req.platform,
                    sdk_ver,
                    eff,
                    cdir,
                    stat_cache,
                )
            } else {
                parse_xcworkspace_project_for_platform(
                    &ws_real,
                    Some(&confine_canon),
                    scheme_opt,
                    req.configuration,
                    req.platform,
                    Some("26.0"),
                )
            };
            parsed.ok().map(|ws| {
                (
                    ws.merged_project,
                    ws.effective_target_hint,
                    ws.scheme_file,
                    Some(confine_canon),
                )
            })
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
                req.repo_real,
                &xcodeproj_dir,
                req.vcfg,
                req.untrusted_pr,
            );
            let parsed = if let (Some((ref sdk_ver, ref eff, cdir)), Some(stat_cache)) =
                (cached_parse_params.take(), loaded_stat_cache.as_ref())
            {
                parse_xcodeproj_with_subprojects_graph(
                    &resolved_path,
                    Some(&confine_canon),
                    |xp_dir, confine| {
                        load_or_parse_xcodeproj_cached_confined(
                            xp_dir,
                            req.configuration,
                            req.platform,
                            sdk_ver,
                            eff,
                            cdir,
                            stat_cache,
                            Some(confine),
                        )
                    },
                )
            } else {
                parse_xcodeproj_with_subprojects_graph(
                    &resolved_path,
                    Some(&confine_canon),
                    |xp_dir, confine| {
                        PbxProject::parse_xcodeproj_for_platform_confined(
                            xp_dir,
                            req.configuration,
                            req.platform,
                            Some("26.0"),
                            req.extra_build_settings,
                            confine,
                        )
                    },
                )
            };
            parsed.ok().map(|proj| {
                let hint = (!req.scheme.trim().is_empty()).then(|| {
                    let s = req.scheme.trim();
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
                    xcodeproj_scheme_file(&xcodeproj_dir, req.scheme),
                    Some(confine_canon),
                )
            })
        }
        LinuxProjectKind::XcodeGen => {
            parse_xcodegen_file(&resolved_path, req.configuration, Some("26.0"))
                .ok()
                .map(|proj| {
                    let hint = xcodegen_resolve_scheme_target_hint(
                        &resolved_path,
                        &proj.source_root,
                        req.scheme,
                        &proj,
                    )
                    .or_else(|| {
                        (!req.scheme.trim().is_empty()).then(|| req.scheme.trim().to_string())
                    });
                    (proj, hint, None, None)
                })
        }
        LinuxProjectKind::SwiftPackage | LinuxProjectKind::Auto => None,
    };

    let Some((proj, target_hint, scheme_file, scheme_root)) = parsed_container else {
        if invalid_input_kind.is_none()
            && let Some(reason) = fallback_reason.as_deref()
        {
            for fb in structured_fallbacks_from_reason(reason) {
                push_unique_fallback(&mut report.fallbacks, fb);
            }
        }
        return Ok(report);
    };

    let Ok(app_target) = proj.select_application_target(target_hint.as_deref()) else {
        if invalid_input_kind.is_none()
            && let Some(reason) = fallback_reason.as_deref()
        {
            for fb in structured_fallbacks_from_reason(reason) {
                push_unique_fallback(&mut report.fallbacks, fb);
            }
        }
        return Ok(report);
    };
    report.app_target = Some(app_target.name.clone());

    let build_order: Vec<&ResolvedPbxTarget> = match proj.topological_build_order(&app_target.id) {
        Ok(full_order) => full_order
            .into_iter()
            .filter(|t| t.id == app_target.id || target_supports_platform(t, req.platform))
            .collect(),
        Err(_) => vec![app_target],
    };
    report.build_order_targets = build_order.iter().map(|t| t.name.clone()).collect();

    let eligibility_ctx = EligibilityContext {
        untrusted_source_build: req.untrusted_pr || xcloom_core::config::is_untrusted_pr_env(),
        developer_dir: resolved_dev_dir_hint.as_deref(),
    };
    let mut plan_issues = filter_direct_plan_unsupported_inputs(
        &proj,
        app_target,
        &build_order,
        !req.untrusted_pr,
        req.platform,
        &specs,
        eligibility_ctx,
    );
    let scheme_use = if req.mode == "archive" {
        SchemeUse::Archive
    } else {
        SchemeUse::Build
    };
    plan_issues.extend(scheme_file_unsupported_inputs(
        scheme_file.as_deref(),
        scheme_root.as_deref(),
        scheme_use,
    ));
    if resolved_kind == LinuxProjectKind::XcodeGen {
        plan_issues.extend(xcodegen_scheme_unsupported_inputs(
            &resolved_path,
            &proj.source_root,
            req.scheme,
            &build_order,
            scheme_use,
        ));
    }

    let delegation = plan_hybrid_delegation(
        &[app_target],
        &build_order,
        plan_issues,
        !req.untrusted_pr && resolved_kind != LinuxProjectKind::XcodeGen,
    );
    if invalid_input_kind.is_none() {
        for t in &build_order {
            if delegation.delegated_ids.contains(&t.id) {
                report.delegated_targets.push(t.name.clone());
                push_unique_fallback(
                    &mut report.fallbacks,
                    structured_fallback_from_direct(&crate::perf_audit::DirectFallback {
                        category: crate::perf_audit::DirectFallbackCategory::DelegatedTarget,
                        target: t.name.clone(),
                        reason: format!(
                            "non-app dependency target '{}' delegated to xcodebuild while app stays on Direct Engine",
                            t.name
                        ),
                    }),
                );
            }
        }
        for u in &delegation.remaining {
            push_unique_fallback(
                &mut report.fallbacks,
                structured_fallback_from_unsupported(u, req.untrusted_pr)?,
            );
        }
        // Always merge preflight-level fallbacks (e.g. `device-signing-required`, `remote-swift-package`,
        // `missing-xcode-tool`, `untrusted-pr-script`) even when `delegation.remaining` is non-empty.
        if let Some(reason) = fallback_reason.as_deref() {
            let is_bracketed_rule_summary = reason
                .contains("unsupported direct-engine build rule [")
                && !delegation.remaining.is_empty();
            if !is_bracketed_rule_summary {
                for fb in structured_fallbacks_from_reason(reason) {
                    push_unique_fallback(&mut report.fallbacks, fb);
                }
            }
        }
    }

    let tool_option_names: BTreeSet<&str> = TOOL_OPTIONS.iter().map(|(n, _, _, _, _)| *n).collect();

    for target in &build_order {
        let eff_platform = effective_target_platform(target, req.platform);
        report
            .evaluated_settings_by_target
            .insert(target.name.clone(), target.build_settings.clone());

        let active_unmodeled: BTreeMap<String, String> =
            unmodeled_settings_for_platform(target, eff_platform)
                .into_iter()
                .collect();
        let active_owner_issues: BTreeSet<String> = Owner::ALL
            .iter()
            .flat_map(|o| o.issues_with_context(target, eff_platform, eligibility_ctx))
            .map(|(name, _)| name)
            .collect();

        let mut candidate_keys: BTreeSet<String> = BTreeSet::new();
        for key in target.build_settings.keys() {
            if setting_registry::lookup(key).is_some()
                || tool_option_names.contains(key.as_str())
                || active_unmodeled.contains_key(key)
                || active_owner_issues.contains(key)
            {
                candidate_keys.insert(key.clone());
            }
        }
        for key in active_unmodeled.keys() {
            candidate_keys.insert(key.clone());
        }

        for key in candidate_keys {
            let value = active_unmodeled
                .get(&key)
                .cloned()
                .or_else(|| own_value(target, &key))
                .unwrap_or_default();
            if value.is_empty() && !active_unmodeled.contains_key(&key) {
                continue;
            }
            let (ownership, owner) = classify_setting_ownership(&key);
            let triggers_fallback = match ownership {
                SettingOwnershipBucket::Unmodeled => active_unmodeled.contains_key(&key),
                SettingOwnershipBucket::Guarded
                | SettingOwnershipBucket::Modeled
                | SettingOwnershipBucket::Indirect => active_owner_issues.contains(&key),
                SettingOwnershipBucket::NoProductEffect => false,
            };
            let spec_info = xcspec_types.get(&key);
            report.ownership_counts.record(ownership);
            report.setting_ownership.push(SettingOwnershipEntry {
                target: target.name.clone(),
                setting: key,
                value,
                ownership,
                owner: owner.map(str::to_string),
                xcspec_type: spec_info.and_then(|s| s.option_type.clone()),
                tool: spec_info.and_then(|s| s.tool.clone()),
                triggers_fallback,
            });
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unsupported::FallbackAttribution;

    #[test]
    fn classify_setting_ownership_covers_all_five_buckets() {
        assert_eq!(
            classify_setting_ownership("SWIFT_OPTIMIZATION_LEVEL"),
            (SettingOwnershipBucket::Modeled, Some("Engine"))
        );
        assert_eq!(
            classify_setting_ownership("OTHER_LDFLAGS"),
            (SettingOwnershipBucket::Indirect, Some("Engine"))
        );
        assert_eq!(
            classify_setting_ownership("GCC_TREAT_WARNINGS_AS_ERRORS"),
            (SettingOwnershipBucket::NoProductEffect, None)
        );
        assert_eq!(
            classify_setting_ownership("ENABLE_ON_DEMAND_RESOURCES"),
            (SettingOwnershipBucket::Guarded, Some("AssetCatalog"))
        );
        assert_eq!(
            classify_setting_ownership("SWIFT_ENABLE_EXPLICIT_MODULES_UNKNOWN_X"),
            (SettingOwnershipBucket::Unmodeled, None)
        );
    }

    #[test]
    fn inspect_direct_parity_preflight_classifies_settings_and_emits_structured_fallbacks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("App")).unwrap();
        fs::write(root.join("App/main.swift"), "print(\"ok\")\n").unwrap();
        let xp = root.join("Demo.xcodeproj");
        fs::create_dir_all(&xp).unwrap();
        let pbx = r#"// !$*UTF8*$!
{
  archiveVersion = 1;
  objectVersion = 56;
  objects = {
    1000 = { isa = PBXProject; buildConfigurationList = 2000; mainGroup = 3000; targets = (4000); };
    2000 = { isa = XCConfigurationList; buildConfigurations = (2001); defaultConfigurationName = Debug; };
    2001 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {
      SDKROOT = iphoneos;
      IPHONEOS_DEPLOYMENT_TARGET = 17.0;
      SWIFT_VERSION = 5.0;
      SWIFT_OPTIMIZATION_LEVEL = "-Onone";
      GCC_TREAT_WARNINGS_AS_ERRORS = YES;
      ENABLE_ADDRESS_SANITIZER = YES;
    }; };
    3000 = { isa = PBXGroup; children = (5000); sourceTree = "<group>"; };
    4000 = { isa = PBXNativeTarget; name = Demo; productName = Demo; productType = "com.apple.product-type.application"; buildConfigurationList = 4100; buildPhases = (4200); dependencies = (); };
    4100 = { isa = XCConfigurationList; buildConfigurations = (4101); defaultConfigurationName = Debug; };
    4101 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {
      PRODUCT_BUNDLE_IDENTIFIER = com.example.demo;
      GENERATE_INFOPLIST_FILE = YES;
    }; };
    4200 = { isa = PBXSourcesBuildPhase; files = (4201); };
    4201 = { isa = PBXBuildFile; fileRef = 5000; };
    5000 = { isa = PBXFileReference; path = "App/main.swift"; sourceTree = SOURCE_ROOT; };
  };
  rootObject = 1000;
}
"#;
        fs::write(xp.join("project.pbxproj"), pbx).unwrap();

        let report = inspect_direct_parity_preflight(&DirectParityInspectRequest {
            repo_real: root,
            vcfg: None,
            scheme: "Demo",
            platform: ApplePlatform::IosSimulator,
            configuration: "Debug",
            mode: "build",
            untrusted_pr: false,
            has_direct_device_signing: false,
            cloned_source_packages_dirs: &[],
            developer_dir: None,
            project_path: None,
            cache_dir: None,
            extra_build_settings: &BTreeMap::new(),
        })
        .unwrap();

        assert_eq!(report.project_kind, "xcodeproj");
        assert_eq!(report.app_target.as_deref(), Some("Demo"));
        assert!(!report.direct_eligible);
        assert!(report.ownership_counts.modeled >= 1);
        assert!(report.ownership_counts.no_product_effect >= 1);
        assert!(report.ownership_counts.unmodeled >= 1);
        assert!(report.setting_ownership.iter().any(|e| {
            e.setting == "ENABLE_ADDRESS_SANITIZER"
                && e.ownership == SettingOwnershipBucket::Unmodeled
                && e.triggers_fallback
        }));
        assert!(report.fallbacks.iter().any(|f| {
            f.code == "unmodeled-setting"
                && f.attribution == FallbackAttribution::XcloomPr
                && f.reason.contains("ENABLE_ADDRESS_SANITIZER")
        }));
    }

    #[test]
    fn unavailable_xcspec_rules_emit_single_project_spec_drift_without_poisoning_setting_ownership()
    {
        use crate::product_spec::live::test_specs;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("App")).unwrap();
        fs::create_dir_all(root.join("Kit")).unwrap();
        fs::write(root.join("App/main.swift"), "import Kit\nprint(k)\n").unwrap();
        fs::write(root.join("Kit/Kit.swift"), "public let k = 1\n").unwrap();
        let xp = root.join("Demo.xcodeproj");
        fs::create_dir_all(&xp).unwrap();
        let pbx = r#"// !$*UTF8*$!
{
  archiveVersion = 1;
  objectVersion = 56;
  objects = {
    1000 = { isa = PBXProject; buildConfigurationList = 2000; mainGroup = 3000; targets = (4000, 6000); };
    2000 = { isa = XCConfigurationList; buildConfigurations = (2001); defaultConfigurationName = Debug; };
    2001 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {
      SDKROOT = iphoneos;
      IPHONEOS_DEPLOYMENT_TARGET = 17.0;
      SWIFT_VERSION = 5.0;
      CLANG_MODULES_AUTOLINK = YES;
      ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE = enabled;
      SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING = fast;
    }; };
    3000 = { isa = PBXGroup; children = (5000, 7000); sourceTree = "<group>"; };
    4000 = { isa = PBXNativeTarget; name = Demo; productName = Demo; productType = "com.apple.product-type.application"; buildConfigurationList = 4100; buildPhases = (4200); dependencies = (4300); };
    4100 = { isa = XCConfigurationList; buildConfigurations = (4101); defaultConfigurationName = Debug; };
    4101 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {
      PRODUCT_BUNDLE_IDENTIFIER = com.example.demo;
      GENERATE_INFOPLIST_FILE = YES;
    }; };
    4200 = { isa = PBXSourcesBuildPhase; files = (4201); };
    4201 = { isa = PBXBuildFile; fileRef = 5000; };
    4300 = { isa = PBXTargetDependency; target = 6000; targetProxy = 4301; };
    4301 = { isa = PBXContainerItemProxy; containerPortal = 1000; proxyType = 1; remoteGlobalIDString = 6000; remoteInfo = Kit; };
    5000 = { isa = PBXFileReference; path = "App/main.swift"; sourceTree = SOURCE_ROOT; };
    6000 = { isa = PBXNativeTarget; name = Kit; productName = Kit; productType = "com.apple.product-type.framework"; buildConfigurationList = 6100; buildPhases = (6200); dependencies = (); };
    6100 = { isa = XCConfigurationList; buildConfigurations = (6101); defaultConfigurationName = Debug; };
    6101 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {
      PRODUCT_BUNDLE_IDENTIFIER = com.example.kit;
      GENERATE_INFOPLIST_FILE = YES;
    }; };
    6200 = { isa = PBXSourcesBuildPhase; files = (6201); };
    6201 = { isa = PBXBuildFile; fileRef = 7000; };
    7000 = { isa = PBXFileReference; path = "Kit/Kit.swift"; sourceTree = SOURCE_ROOT; };
  };
  rootObject = 1000;
}
"#;
        fs::write(xp.join("project.pbxproj"), pbx).unwrap();

        let cases = [
            (ActiveXcodeSpecs::NoXcode, "no_xcode", "no active Xcode"),
            (
                ActiveXcodeSpecs::Unreadable {
                    xcode_build: "99A1".into(),
                    reason: "corrupt spec".into(),
                },
                "unreadable",
                "Xcode 99A1: corrupt spec",
            ),
        ];

        for (spec_state, expected_status, expected_reason_needle) in cases {
            let _guard = test_specs::install(spec_state);
            let report = inspect_direct_parity_preflight(&DirectParityInspectRequest {
                repo_real: root,
                vcfg: None,
                scheme: "Demo",
                platform: ApplePlatform::IosSimulator,
                configuration: "Debug",
                mode: "build",
                untrusted_pr: false,
                has_direct_device_signing: false,
                cloned_source_packages_dirs: &[],
                developer_dir: None,
                project_path: None,
                cache_dir: None,
                extra_build_settings: &BTreeMap::new(),
            })
            .unwrap();

            assert!(!report.direct_eligible, "status={expected_status}");
            assert_eq!(report.xcode_spec_status, expected_status);
            assert_eq!(
                report.build_order_targets.len(),
                2,
                "fixture must exercise multi-target build_order: {:?}",
                report.build_order_targets
            );
            assert_eq!(
                report.fallbacks.len(),
                1,
                "status={expected_status}: expected exactly one project-level xcode-spec-drift, got {:?}",
                report.fallbacks
            );
            assert_eq!(report.fallbacks[0].code, "xcode-spec-drift");
            assert_eq!(report.fallbacks[0].target, None);
            assert!(
                report.fallbacks[0].reason.contains(expected_reason_needle),
                "unexpected fallback reason: {:?}",
                report.fallbacks[0].reason
            );
            assert!(
                !report.setting_ownership.iter().any(|e| e.triggers_fallback),
                "unavailable rules must not poison setting_ownership[].triggers_fallback: {:?}",
                report
                    .setting_ownership
                    .iter()
                    .filter(|e| e.triggers_fallback)
                    .collect::<Vec<_>>()
            );
        }

        // Also verify `TestAssumeMatched` with missing certified rules fails closed once at
        // project scope (`xcode-spec-drift`, `target: None`) without blaming individual settings.
        let _rules_guard = test_specs::install_rules(None);
        let proj = PbxProject::parse_xcodeproj(&xp, "Debug").unwrap();
        let app = proj.select_application_target(Some("Demo")).unwrap();
        let order = proj.topological_build_order(&app.id).unwrap();
        let issues = filter_direct_plan_unsupported_inputs(
            &proj,
            app,
            &order,
            true,
            ApplePlatform::IosSimulator,
            &ActiveXcodeSpecs::TestAssumeMatched,
            EligibilityContext::default(),
        );
        assert_eq!(
            issues.len(),
            1,
            "missing certified rules must emit one project-level xcode-spec-drift: {issues:?}"
        );
        assert_eq!(issues[0].category, "xcode-spec-drift");
        assert_eq!(issues[0].target, None);
    }
}
