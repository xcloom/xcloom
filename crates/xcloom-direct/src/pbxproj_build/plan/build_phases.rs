//! Build phase collection for one target: `PBX*BuildPhase` members, platform filters,
//! and Swift package product dependencies.

use super::paths::normalize_lexical_preserving_symlinks;
use super::target::{ProjectIndex, TargetRef};
use super::*;
use crate::unsupported::UnsupportedInput;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// Files, products, and links a target collects from its build phases and Swift package
/// product dependencies.
pub(super) struct TargetPhaseInputs {
    pub(super) swift_package_products: Vec<PbxSwiftPackageProductDep>,
    pub(super) public_headers: Vec<PathBuf>,
    pub(super) private_headers: Vec<PathBuf>,
    pub(super) project_headers: Vec<PathBuf>,
    /// Files of the Sources and Resources phases (and, after `collect_sync_group_members`,
    /// of synchronized folders), classified by `target_files`.
    pub(super) files: TargetFiles,
    pub(super) extra_build_rule_inputs: Vec<PathBuf>,
    pub(super) copy_files: Vec<PbxCopyFile>,
    pub(super) shell_script_phases: Vec<PbxShellScriptPhase>,
    pub(super) xcframeworks: Vec<PathBuf>,
    pub(super) system_frameworks: Vec<String>,
    pub(super) weak_system_frameworks: Vec<String>,
    pub(super) system_libraries: Vec<String>,
    pub(super) dep_embed_subdirs: BTreeMap<String, AppexEmbedSubdir>,
    pub(super) dep_keep_headers: Vec<String>,
    pub(super) embedded_spm_products: Vec<String>,
    pub(super) embedded_xcframeworks: Vec<PathBuf>,
}

pub(super) fn parse_pbx_asset_tags_value(val: &PbxValueRef<'_>) -> Vec<String> {
    match val {
        PbxValueRef::Array(items) => {
            let mut tags = Vec::new();
            for item in items {
                match item.as_str() {
                    Some(s) => {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            tags.push(trimmed.to_string());
                        }
                    }
                    None => tags.push("<non-string>".to_string()),
                }
            }
            tags
        }
        PbxValueRef::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_string()]
            }
        }
        _ => vec!["<invalid>".to_string()],
    }
}

fn extract_pbx_build_file_asset_tags(bf_obj: &PbxValueRef<'_>) -> Vec<String> {
    let Some(val) = bf_obj
        .as_dict()
        .and_then(|d| d.get("settings"))
        .and_then(PbxValueRef::as_dict)
        .and_then(|s| s.get("ASSET_TAGS"))
    else {
        return Vec::new();
    };
    parse_pbx_asset_tags_value(val)
}

pub(super) fn record_pbx_resource_asset_tags(
    asset_tags: &[String],
    rpath: &Path,
    files: &TargetFiles,
    target_name: &str,
    source_root: &Path,
    unsupported_inputs: &mut Vec<UnsupportedInput>,
) {
    if asset_tags.is_empty() || !files.keeps(rpath) {
        return;
    }
    unsupported_inputs.push(
        UnsupportedInput::new(
            "on-demand-resources",
            Some(target_name),
            format!(
                "resource '{}' has On-Demand Resources ASSET_TAGS ({})",
                display_rel(rpath, source_root),
                asset_tags.join(", ")
            ),
        )
        .with_path(rpath),
    );
}

fn build_output_source_tree_virtual_root(source_tree: &str) -> Option<&'static str> {
    match source_tree {
        "BUILD_DIR" => Some("/__xcloom_build__/Build/Products"),
        "BUILT_PRODUCTS_DIR" | "CONFIGURATION_BUILD_DIR" | "TARGET_BUILD_DIR" => {
            Some("/__xcloom_build__/Build/Products/__CFG__")
        }
        "DERIVED_FILE_DIR" | "DERIVED_FILES_DIR" | "DERIVED_SOURCES_DIR" => {
            Some("/__xcloom_build__/Derived")
        }
        _ => None,
    }
}

fn build_output_swift_ref_declared_by_precompile_script(
    source_tree: &str,
    raw_path: &str,
    explicit_type: Option<&str>,
    source_root: &Path,
    confine_root: &Path,
    settings: &BTreeMap<String, String>,
    shell_script_phases: &[PbxShellScriptPhase],
) -> bool {
    let is_swift = Path::new(raw_path)
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
        || explicit_type == Some("sourcecode.swift");
    if !is_swift {
        return false;
    }
    let Some(anchor) = build_output_source_tree_virtual_root(source_tree) else {
        return false;
    };
    let want_virtual = normalize_lexical_preserving_symlinks(&Path::new(anchor).join(raw_path));
    let mut vars = settings.clone();
    vars.insert("SRCROOT".into(), source_root.display().to_string());
    vars.insert("SOURCE_ROOT".into(), source_root.display().to_string());
    vars.insert("PROJECT_DIR".into(), source_root.display().to_string());
    vars.insert(
        "BUILD_DIR".into(),
        "/__xcloom_build__/Build/Products".into(),
    );
    for k in [
        "BUILT_PRODUCTS_DIR",
        "CONFIGURATION_BUILD_DIR",
        "TARGET_BUILD_DIR",
    ] {
        vars.insert(k.into(), "/__xcloom_build__/Build/Products/__CFG__".into());
    }
    for k in [
        "DERIVED_FILE_DIR",
        "DERIVED_FILES_DIR",
        "DERIVED_SOURCES_DIR",
    ] {
        vars.insert(k.into(), "/__xcloom_build__/Derived".into());
    }
    let normalize_output_token = |raw_out: &str| -> Option<PathBuf> {
        let expanded = substitute_build_variables(raw_out, &vars);
        let trimmed = expanded.trim();
        if trimmed.is_empty() {
            return None;
        }
        let p = Path::new(trimmed);
        let joined = if p.is_absolute() {
            p.to_path_buf()
        } else {
            source_root.join(p)
        };
        Some(normalize_lexical_preserving_symlinks(&joined))
    };

    for phase in shell_script_phases {
        if phase.stage != PbxScriptStage::PreCompile {
            continue;
        }
        for raw_out in &phase.output_paths {
            if normalize_output_token(raw_out).as_deref() == Some(want_virtual.as_path()) {
                return true;
            }
        }
        for raw_list in &phase.output_file_list_paths {
            let expanded = substitute_build_variables(raw_list, &vars);
            let trimmed = expanded.trim();
            if trimmed.is_empty() {
                continue;
            }
            let list_path = resolve_relative_to_root(source_root, trimmed);
            let Ok(bytes) = xcloom_core::fs_safe::read_bounded_regular_bytes(
                &list_path,
                1024 * 1024,
                Some(confine_root),
            ) else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            for line in text.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                if normalize_output_token(l).as_deref() == Some(want_virtual.as_path()) {
                    return true;
                }
            }
        }
    }
    false
}

impl ProjectIndex<'_> {
    /// Walk the target's `buildPhases` (headers, sources, resources, frameworks, copy-files,
    /// shell scripts) and `packageProductDependencies`. Returns the collected inputs plus the
    /// directories of headers listed in `PBXHeadersBuildPhase`.
    pub(super) fn collect_build_phases(
        &self,
        target: &TargetRef<'_>,
        build_rules: &[PbxBuildRule],
        infoplist_file: Option<&Path>,
        file_filter: Option<SourceFileFilter>,
        dep_ids: &mut Vec<String>,
        unsupported_inputs: &mut Vec<UnsupportedInput>,
    ) -> Result<(TargetPhaseInputs, BTreeSet<PathBuf>)> {
        let Self {
            objects,
            source_root,
            confine_root,
            file_paths,
            variant_groups,
            local_pkg_by_id,
            remote_pkg_by_id,
            product_ref_to_target,
            ..
        } = *self;
        let TargetRef {
            obj: tobj,
            name,
            is_aggregate,
            ..
        } = *target;
        let mut swift_package_products: Vec<PbxSwiftPackageProductDep> = Vec::new();
        let mut push_spm_dep = |prod_obj_id: &str| {
            let Some(pobj) = objects.get(prod_obj_id) else {
                return;
            };
            if pobj.get_str("isa") != Some("XCSwiftPackageProductDependency") {
                return;
            }
            let Some(prod_name) = pobj.get_str("productName") else {
                return;
            };
            let pkg_id_opt = pobj.get_str("package");
            let pkg_dir = pkg_id_opt.and_then(|pkg_id| local_pkg_by_id.get(pkg_id).cloned());
            let remote_ref = pkg_id_opt.and_then(|pkg_id| remote_pkg_by_id.get(pkg_id).cloned());
            let entry = PbxSwiftPackageProductDep {
                product_name: prod_name.to_string(),
                package_dir: pkg_dir,
                remote_url: remote_ref.as_ref().map(|r| r.repository_url.clone()),
                package_identity: remote_ref.map(|r| r.identity),
            };
            if !swift_package_products.contains(&entry) {
                swift_package_products.push(entry);
            }
        };
        // Track `(seen_in_any_build_file, matched_any_build_file)` per `productRef` ID so
        // multiplatform targets with platform-filtered `PBXBuildFile` entries (e.g.
        // `platformFilters = (xros, )` on a visionOS-only package) do not drag excluded
        // packages into `swift_package_products` via `packageProductDependencies`.
        let mut product_ref_bf_status: BTreeMap<String, (bool, bool)> = BTreeMap::new();

        let mut public_headers = Vec::new();
        let mut private_headers = Vec::new();
        let mut project_headers = Vec::new();
        let mut phase_header_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        let mut files = TargetFiles::new(file_filter);
        let mut extra_build_rule_inputs = Vec::new();
        let mut copy_files: Vec<PbxCopyFile> = Vec::new();
        let mut shell_script_phases = Vec::new();
        let mut xcframeworks = Vec::new();
        let mut system_frameworks = Vec::new();
        let mut weak_system_frameworks = Vec::new();
        let mut system_libraries = Vec::new();
        let mut dep_embed_subdirs: BTreeMap<String, AppexEmbedSubdir> = BTreeMap::new();
        let mut dep_keep_headers: Vec<String> = Vec::new();
        let mut embedded_spm_products: Vec<String> = Vec::new();
        let mut embedded_xcframeworks: Vec<PathBuf> = Vec::new();
        let mut deferred_build_output_source_refs: Vec<(String, String, Option<String>)> =
            Vec::new();

        if let Some(phases) = tobj.get_array("buildPhases") {
            let has_sources_phase = phases.iter().any(|pv| {
                pv.as_str()
                    .and_then(|pid| objects.get(pid))
                    .and_then(|o| o.get_str("isa"))
                    == Some("PBXSourcesBuildPhase")
            });
            let has_frameworks_phase = phases.iter().any(|pv| {
                pv.as_str()
                    .and_then(|pid| objects.get(pid))
                    .and_then(|o| o.get_str("isa"))
                    == Some("PBXFrameworksBuildPhase")
            });
            let has_resources_phase = phases.iter().any(|pv| {
                pv.as_str()
                    .and_then(|pid| objects.get(pid))
                    .and_then(|o| o.get_str("isa"))
                    == Some("PBXResourcesBuildPhase")
            });
            let mut seen_sources_phase = false;
            let mut seen_frameworks_phase = false;
            let mut seen_resources_phase = false;

            for pv in phases {
                let Some(pid) = pv.as_str() else {
                    continue;
                };
                let Some(pobj) = objects.get(pid) else {
                    continue;
                };
                let phase_isa = pobj.get_str("isa").unwrap_or("");
                if phase_isa == "PBXSourcesBuildPhase" {
                    seen_sources_phase = true;
                } else if phase_isa == "PBXFrameworksBuildPhase" {
                    seen_frameworks_phase = true;
                } else if phase_isa == "PBXResourcesBuildPhase" {
                    seen_resources_phase = true;
                }
                if phase_isa == "PBXShellScriptBuildPhase" {
                    let phase_name = pobj.get_str("name").unwrap_or("Run Script");
                    let shell_path = pobj.get_str("shellPath").unwrap_or("/bin/sh").to_string();
                    let shell_script = pobj.get_str("shellScript").unwrap_or("").to_string();
                    let input_paths: Vec<String> = pobj
                        .get_array("inputPaths")
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(ToString::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let output_paths: Vec<String> = pobj
                        .get_array("outputPaths")
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(ToString::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let input_file_list_paths: Vec<String> = pobj
                        .get_array("inputFileListPaths")
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(ToString::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let output_file_list_paths: Vec<String> = pobj
                        .get_array("outputFileListPaths")
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(ToString::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let stage = if is_aggregate || (has_sources_phase && !seen_sources_phase) {
                        PbxScriptStage::PreCompile
                    } else if has_frameworks_phase && !seen_frameworks_phase {
                        PbxScriptStage::PostCompile
                    } else if has_resources_phase && !seen_resources_phase {
                        PbxScriptStage::PreResources
                    } else {
                        PbxScriptStage::PostLink
                    };
                    let based_on_dependency_analysis = pobj.get_str("alwaysOutOfDate") != Some("1")
                        && pobj.get_str("basedOnDependencyAnalysis") != Some("0");
                    let run_only_for_deployment_postprocessing =
                        pobj.get_str("runOnlyForDeploymentPostprocessing") == Some("1");
                    shell_script_phases.push(PbxShellScriptPhase {
                        name: phase_name.to_string(),
                        shell_path,
                        shell_script,
                        input_paths,
                        output_paths,
                        input_file_list_paths,
                        output_file_list_paths,
                        stage,
                        based_on_dependency_analysis,
                        run_only_for_deployment_postprocessing,
                    });
                    let cat = if phase_name.starts_with("[CP]") {
                        "cocoapods"
                    } else {
                        "run-script"
                    };
                    unsupported_inputs.push(UnsupportedInput::new(
                        cat,
                        Some(name),
                        format!("PBXShellScriptBuildPhase '{phase_name}'"),
                    ));
                    continue;
                }
                let Some(phase_files) = pobj.get_array("files") else {
                    continue;
                };

                match phase_isa {
                    "PBXHeadersBuildPhase" => {
                        for fv in phase_files {
                            let Some(bf_id) = fv.as_str() else {
                                continue;
                            };
                            let Some(bf_obj) = objects.get(bf_id) else {
                                continue;
                            };
                            if !self.matches_platform_filter(bf_obj) {
                                continue;
                            }
                            let Some(fref_id) = bf_obj.get_str("fileRef") else {
                                continue;
                            };
                            let Some(hdr_path) = file_paths.get(fref_id) else {
                                continue;
                            };
                            ensure_path_confined_to_source_root(
                                hdr_path,
                                confine_root,
                                "PBXHeadersBuildPhase header",
                            )?;
                            if let Some(parent) = hdr_path.parent() {
                                phase_header_dirs.insert(parent.to_path_buf());
                            }
                            let (is_public, is_private) = bf_obj
                                .as_dict()
                                .and_then(|d| d.get("settings"))
                                .and_then(|s| s.get_array("ATTRIBUTES"))
                                .map(|attrs| {
                                    let is_pub = attrs
                                        .iter()
                                        .filter_map(|v| v.as_str())
                                        .any(|a| a.eq_ignore_ascii_case("Public"));
                                    let is_priv = attrs
                                        .iter()
                                        .filter_map(|v| v.as_str())
                                        .any(|a| a.eq_ignore_ascii_case("Private"));
                                    (is_pub, is_priv)
                                })
                                .unwrap_or((false, false));
                            if is_public {
                                if !public_headers.contains(hdr_path) {
                                    public_headers.push(hdr_path.clone());
                                }
                            } else if is_private {
                                if !private_headers.contains(hdr_path) {
                                    private_headers.push(hdr_path.clone());
                                }
                            } else if !project_headers.contains(hdr_path) {
                                project_headers.push(hdr_path.clone());
                            }
                        }
                    }
                    "PBXSourcesBuildPhase" => {
                        for fv in phase_files {
                            let Some(bf_id) = fv.as_str() else {
                                continue;
                            };
                            let Some(bf_obj) = objects.get(bf_id) else {
                                continue;
                            };
                            if !self.matches_platform_filter(bf_obj) {
                                continue;
                            }
                            let Some(fref_id) = bf_obj.get_str("fileRef") else {
                                continue;
                            };
                            if let Some(variants) = variant_groups.get(fref_id) {
                                let asset_tags = extract_pbx_build_file_asset_tags(bf_obj);
                                let compiler_flags = bf_obj
                                    .as_dict()
                                    .and_then(|d| d.get("settings"))
                                    .and_then(|s| s.get_str("COMPILER_FLAGS"))
                                    .map(split_shell_words)
                                    .unwrap_or_default();
                                validate_compiler_flags(&compiler_flags)?;
                                let mut compilable: Vec<(&str, &PathBuf, BuildFileKind)> =
                                    Vec::new();
                                let mut localized_siblings: Vec<(&str, &PathBuf)> = Vec::new();
                                for (lang, vp) in variants {
                                    ensure_safe_bundle_leaf_name(lang, "PBXVariantGroup language")?;
                                    ensure_path_confined_to_source_root(
                                        vp,
                                        confine_root,
                                        "PBXVariantGroup source",
                                    )?;
                                    record_pbx_resource_asset_tags(
                                        &asset_tags,
                                        vp,
                                        &files,
                                        name,
                                        source_root,
                                        unsupported_inputs,
                                    );
                                    let kind = classify_build_file(vp, None);
                                    if matches!(
                                        kind,
                                        BuildFileKind::IntentDefinition
                                            | BuildFileKind::CoreDataModel
                                            | BuildFileKind::CoreDataMappingModel
                                            | BuildFileKind::MlModel
                                            | BuildFileKind::Source(_)
                                            | BuildFileKind::Metal
                                    ) {
                                        compilable.push((lang.as_str(), vp, kind));
                                    } else {
                                        localized_siblings.push((lang.as_str(), vp));
                                    }
                                }
                                if !compilable.is_empty() {
                                    let chosen_idx = compilable
                                        .iter()
                                        .position(|(lang, _, _)| lang.eq_ignore_ascii_case("Base"))
                                        .or_else(|| {
                                            compilable.iter().position(|(lang, _, _)| {
                                                lang.eq_ignore_ascii_case("en")
                                            })
                                        })
                                        .unwrap_or(0);
                                    let (_, chosen_path, chosen_kind) = &compilable[chosen_idx];
                                    let chosen_path: &PathBuf = chosen_path;
                                    if !matches!(chosen_kind, BuildFileKind::Source(_))
                                        && files.keeps(chosen_path)
                                        && build_rules
                                            .iter()
                                            .any(|r| pbx_build_rule_matches_path(r, chosen_path))
                                        && !extra_build_rule_inputs.contains(chosen_path)
                                    {
                                        extra_build_rule_inputs.push(chosen_path.clone());
                                    }
                                    files.add(
                                        chosen_path,
                                        chosen_kind.clone(),
                                        FilePhase::Sources,
                                        compiler_flags,
                                        &mut FileIssues {
                                            unsupported: unsupported_inputs,
                                            target_name: name,
                                            source_root,
                                        },
                                    );
                                    for (lang, vp) in localized_siblings {
                                        files.add_localized(
                                            lang,
                                            vp,
                                            &mut FileIssues {
                                                unsupported: unsupported_inputs,
                                                target_name: name,
                                                source_root,
                                            },
                                        );
                                    }
                                } else {
                                    for (_, vp) in localized_siblings {
                                        let kind = classify_build_file(vp, None);
                                        files.add(
                                            vp,
                                            kind,
                                            FilePhase::Sources,
                                            compiler_flags.clone(),
                                            &mut FileIssues {
                                                unsupported: unsupported_inputs,
                                                target_name: name,
                                                source_root,
                                            },
                                        );
                                    }
                                }
                                continue;
                            }
                            if let Some(fref_obj) = objects.get(fref_id)
                                && let Some(st) = fref_obj.get_str("sourceTree")
                                && build_output_source_tree_virtual_root(st).is_some()
                            {
                                let raw_p = fref_obj
                                    .get_str("path")
                                    .or_else(|| fref_obj.get_str("name"))
                                    .unwrap_or(fref_id);
                                let explicit_type = fref_obj
                                    .get_str("explicitFileType")
                                    .map(ToString::to_string);
                                deferred_build_output_source_refs.push((
                                    st.to_string(),
                                    raw_p.to_string(),
                                    explicit_type,
                                ));
                                continue;
                            }
                            let Some(src_path) = file_paths.get(fref_id) else {
                                continue;
                            };
                            ensure_path_confined_to_source_root(
                                src_path,
                                confine_root,
                                "PBXSourcesBuildPhase file",
                            )?;
                            let explicit_type = objects
                                .get(fref_id)
                                .and_then(|o| o.get_str("explicitFileType"));
                            let kind = classify_build_file(src_path, explicit_type);
                            if !matches!(kind, BuildFileKind::Source(_))
                                && files.keeps(src_path)
                                && build_rules
                                    .iter()
                                    .any(|r| pbx_build_rule_matches_path(r, src_path))
                                && !extra_build_rule_inputs.contains(src_path)
                            {
                                extra_build_rule_inputs.push(src_path.clone());
                            }
                            let asset_tags = extract_pbx_build_file_asset_tags(bf_obj);
                            record_pbx_resource_asset_tags(
                                &asset_tags,
                                src_path,
                                &files,
                                name,
                                source_root,
                                unsupported_inputs,
                            );
                            let compiler_flags = bf_obj
                                .as_dict()
                                .and_then(|d| d.get("settings"))
                                .and_then(|s| s.get_str("COMPILER_FLAGS"))
                                .map(split_shell_words)
                                .unwrap_or_default();
                            validate_compiler_flags(&compiler_flags)?;
                            files.add(
                                src_path,
                                kind,
                                FilePhase::Sources,
                                compiler_flags,
                                &mut FileIssues {
                                    unsupported: unsupported_inputs,
                                    target_name: name,
                                    source_root,
                                },
                            );
                        }
                    }
                    "PBXResourcesBuildPhase" => {
                        for fv in phase_files {
                            let Some(bf_id) = fv.as_str() else {
                                continue;
                            };
                            let Some(bf_obj) = objects.get(bf_id) else {
                                continue;
                            };
                            if !self.matches_platform_filter(bf_obj) {
                                continue;
                            }
                            let Some(fref_id) = bf_obj.get_str("fileRef") else {
                                continue;
                            };
                            let asset_tags = extract_pbx_build_file_asset_tags(bf_obj);
                            if let Some(variants) = variant_groups.get(fref_id) {
                                for (lang, vp) in variants {
                                    ensure_safe_bundle_leaf_name(lang, "PBXVariantGroup language")?;
                                    ensure_path_confined_to_source_root(
                                        vp,
                                        confine_root,
                                        "PBXVariantGroup resource",
                                    )?;
                                    record_pbx_resource_asset_tags(
                                        &asset_tags,
                                        vp,
                                        &files,
                                        name,
                                        source_root,
                                        unsupported_inputs,
                                    );
                                    files.add_localized(
                                        lang,
                                        vp,
                                        &mut FileIssues {
                                            unsupported: unsupported_inputs,
                                            target_name: name,
                                            source_root,
                                        },
                                    );
                                }
                                continue;
                            }
                            if let Some(rpath) = file_paths.get(fref_id) {
                                ensure_path_confined_to_source_root(
                                    rpath,
                                    confine_root,
                                    "PBXResourcesBuildPhase resource",
                                )?;
                                if infoplist_file == Some(rpath.as_path()) {
                                    continue;
                                }
                                record_pbx_resource_asset_tags(
                                    &asset_tags,
                                    rpath,
                                    &files,
                                    name,
                                    source_root,
                                    unsupported_inputs,
                                );
                                let explicit_type = objects
                                    .get(fref_id)
                                    .and_then(|o| o.get_str("explicitFileType"));
                                files.add_path(
                                    rpath,
                                    explicit_type,
                                    FilePhase::Resources,
                                    Vec::new(),
                                    &mut FileIssues {
                                        unsupported: unsupported_inputs,
                                        target_name: name,
                                        source_root,
                                    },
                                );
                            }
                        }
                    }
                    "PBXFrameworksBuildPhase" => {
                        for fv in phase_files {
                            let Some(bf_id) = fv.as_str() else {
                                continue;
                            };
                            let Some(bf_obj) = objects.get(bf_id) else {
                                continue;
                            };
                            let plat_ok = self.matches_platform_filter(bf_obj);
                            if let Some(prod_ref_id) = bf_obj.get_str("productRef") {
                                let entry = product_ref_bf_status
                                    .entry(prod_ref_id.to_string())
                                    .or_insert((false, false));
                                entry.0 = true;
                                if plat_ok {
                                    entry.1 = true;
                                    push_spm_dep(prod_ref_id);
                                }
                            }
                            if !plat_ok {
                                continue;
                            }
                            let Some(fref_id) = bf_obj.get_str("fileRef") else {
                                continue;
                            };
                            if objects.get(fref_id).and_then(|o| o.get_str("isa"))
                                == Some("PBXReferenceProxy")
                            {
                                unsupported_inputs.push(UnsupportedInput::new(
                                    "cross-project-reference",
                                    Some(name),
                                    format!(
                                        "linked product '{}' from another project",
                                        objects
                                            .get(fref_id)
                                            .and_then(|o| o.get_str("path"))
                                            .unwrap_or(fref_id)
                                    ),
                                ));
                                continue;
                            }
                            if let Some(dep_tid) = product_ref_to_target.get(fref_id) {
                                if !dep_ids.contains(dep_tid) {
                                    dep_ids.push(dep_tid.clone());
                                }
                                continue;
                            }
                            if let Some(fpath) = file_paths.get(fref_id) {
                                let ext = fpath.extension().and_then(|s| s.to_str()).unwrap_or("");
                                let stem = fpath.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                                if ext.eq_ignore_ascii_case("xcframework") {
                                    ensure_path_confined_to_source_root(
                                        fpath,
                                        confine_root,
                                        "PBXFrameworksBuildPhase .xcframework",
                                    )?;
                                    if !xcframeworks.contains(fpath) {
                                        xcframeworks.push(fpath.clone());
                                    }
                                } else if ext == "framework" && !stem.is_empty() {
                                    let is_weak = bf_has_attribute(bf_obj, "Weak");
                                    let dest = if is_weak {
                                        &mut weak_system_frameworks
                                    } else {
                                        &mut system_frameworks
                                    };
                                    if !dest.iter().any(|f| f == stem) {
                                        dest.push(stem.to_string());
                                    }
                                } else if matches!(ext, "tbd" | "dylib" | "a") {
                                    let lib = stem.strip_prefix("lib").unwrap_or(stem);
                                    if !lib.is_empty() && !system_libraries.iter().any(|l| l == lib)
                                    {
                                        system_libraries.push(lib.to_string());
                                    }
                                }
                            }
                        }
                    }
                    "PBXCopyFilesBuildPhase" => {
                        // Dependency products are embedded by their product type's rule (or an
                        // explicit `Extensions`/`PlugIns` copy-files phase for `.appex` targets)
                        // and `.xcframework`s by the link step. Anything else in a Copy Files
                        // phase, or a dependency copied to an unsupported destination, is reported
                        // so `--engine auto` falls back instead of dropping it.
                        let dst_spec_res =
                            CopyFilesEmbedDestination::resolve_phase_dst_subfolder_spec(pobj);
                        let dst_path = pobj.get_str("dstPath").unwrap_or("");
                        let copy_dest = dst_spec_res.as_deref().ok().and_then(|s| {
                            classify_copy_files_destination(s, dst_path, self.platform)
                        });
                        let dst_spec_label = || match &dst_spec_res {
                            Ok(spec) => format!("dstSubfolderSpec={spec}"),
                            Err(detail) => detail.clone(),
                        };
                        for fv in phase_files {
                            let Some(bf_id) = fv.as_str() else {
                                continue;
                            };
                            let Some(bf_obj) = objects.get(bf_id) else {
                                continue;
                            };
                            let plat_ok = self.matches_platform_filter(bf_obj);
                            if let Some(prod_ref_id) = bf_obj.get_str("productRef") {
                                let entry = product_ref_bf_status
                                    .entry(prod_ref_id.to_string())
                                    .or_insert((false, false));
                                entry.0 = true;
                                if plat_ok {
                                    entry.1 = true;
                                    if copy_dest == Some(CopyFilesEmbedDestination::Frameworks)
                                        && let Some(pobj) = objects.get(prod_ref_id)
                                        && pobj.get_str("isa")
                                            == Some("XCSwiftPackageProductDependency")
                                        && let Some(pname) = pobj.get_str("productName")
                                        && !embedded_spm_products.iter().any(|p| p == pname)
                                    {
                                        embedded_spm_products.push(pname.to_string());
                                    }
                                }
                            }
                            if !plat_ok {
                                continue;
                            }
                            if let Some(fref_id) = bf_obj.get_str("fileRef") {
                                if let Some(dep_tid) = product_ref_to_target.get(fref_id) {
                                    if !dep_ids.contains(dep_tid) {
                                        dep_ids.push(dep_tid.clone());
                                    }
                                    let dep_obj = objects.get(dep_tid);
                                    let dep_product_type = dep_obj
                                        .and_then(|o| o.get_str("productType"))
                                        .unwrap_or("");
                                    let dep_label = dep_obj
                                        .and_then(|o| o.get_str("name"))
                                        .unwrap_or(dep_tid.as_str());
                                    let is_appex_dep =
                                        is_embeddable_appex_product_type(dep_product_type);
                                    let dest_matches_dep = match copy_dest {
                                        Some(CopyFilesEmbedDestination::Extensions) => is_appex_dep,
                                        Some(_) => true,
                                        None => false,
                                    };
                                    if !dest_matches_dep {
                                        unsupported_inputs.push(UnsupportedInput::new(
                                            "copy-files",
                                            Some(name),
                                            format!(
                                                "dependency product copied to {} dstPath='{dst_path}'",
                                                dst_spec_label()
                                            ),
                                        ));
                                    } else if copy_dest
                                        == Some(CopyFilesEmbedDestination::Frameworks)
                                    {
                                        if !bf_has_attribute(bf_obj, "RemoveHeadersOnCopy")
                                            && !dep_keep_headers.contains(dep_tid)
                                        {
                                            dep_keep_headers.push(dep_tid.clone());
                                        }
                                    } else if copy_dest
                                        == Some(CopyFilesEmbedDestination::Extensions)
                                    {
                                        record_appex_embed_subdir(
                                            &mut dep_embed_subdirs,
                                            dep_tid,
                                            AppexEmbedSubdir::Extensions,
                                            name,
                                            dep_label,
                                            unsupported_inputs,
                                        );
                                    } else if copy_dest == Some(CopyFilesEmbedDestination::PlugIns)
                                        && is_appex_dep
                                    {
                                        record_appex_embed_subdir(
                                            &mut dep_embed_subdirs,
                                            dep_tid,
                                            AppexEmbedSubdir::PlugIns,
                                            name,
                                            dep_label,
                                            unsupported_inputs,
                                        );
                                    }
                                } else if let Some(fpath) = file_paths.get(fref_id) {
                                    let is_xcframework = fpath
                                        .extension()
                                        .and_then(|s| s.to_str())
                                        .map(|e| e.eq_ignore_ascii_case("xcframework"))
                                        .unwrap_or(false);
                                    let attrs: Vec<&str> = bf_obj
                                        .as_dict()
                                        .and_then(|d| d.get("settings"))
                                        .and_then(|s| s.get_array("ATTRIBUTES"))
                                        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                                        .unwrap_or_default();
                                    let item = (!is_xcframework)
                                        .then(|| {
                                            let dst_spec = dst_spec_res.as_deref().ok()?;
                                            PbxCopyFile::new(
                                                fpath.clone(),
                                                dst_spec,
                                                dst_path,
                                                self.platform,
                                                &attrs,
                                            )
                                        })
                                        .flatten();
                                    if let Some(item) = item {
                                        ensure_path_confined_to_source_root(
                                            fpath,
                                            confine_root,
                                            "PBXCopyFilesBuildPhase file",
                                        )?;
                                        if !copy_files.contains(&item) {
                                            copy_files.push(item);
                                        }
                                    } else if !is_xcframework {
                                        unsupported_inputs.push(UnsupportedInput::new(
                                            "copy-files",
                                            Some(name),
                                            format!(
                                                "{} ({} dstPath='{dst_path}')",
                                                fpath.display(),
                                                dst_spec_label()
                                            ),
                                        ));
                                    }
                                    if is_xcframework {
                                        if dst_spec_res.is_err() {
                                            unsupported_inputs.push(UnsupportedInput::new(
                                                "copy-files",
                                                Some(name),
                                                format!(
                                                    "{} ({} dstPath='{dst_path}')",
                                                    fpath.display(),
                                                    dst_spec_label()
                                                ),
                                            ));
                                        }
                                        ensure_path_confined_to_source_root(
                                            fpath,
                                            confine_root,
                                            "PBXCopyFilesBuildPhase .xcframework",
                                        )?;
                                        if !xcframeworks.contains(fpath) {
                                            xcframeworks.push(fpath.clone());
                                        }
                                        if copy_dest == Some(CopyFilesEmbedDestination::Frameworks)
                                            && !embedded_xcframeworks.contains(fpath)
                                        {
                                            embedded_xcframeworks.push(fpath.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        for (st, raw_p, explicit_type) in deferred_build_output_source_refs {
            if !build_output_swift_ref_declared_by_precompile_script(
                &st,
                &raw_p,
                explicit_type.as_deref(),
                source_root,
                confine_root,
                target.settings,
                &shell_script_phases,
            ) {
                unsupported_inputs.push(UnsupportedInput::new(
                    "unsupported-source",
                    Some(name),
                    format!(
                        "PBXSourcesBuildPhase build-output reference '{raw_p}' (sourceTree={st}) is not declared in a PreCompile PBXShellScriptBuildPhase output"
                    ),
                ));
            }
        }

        if let Some(pkg_deps) = tobj.get_array("packageProductDependencies") {
            for pd in pkg_deps {
                if let Some(pd_id) = pd.as_str() {
                    let excluded_by_platform = product_ref_bf_status
                        .get(pd_id)
                        .is_some_and(|&(seen, matched)| seen && !matched);
                    if !excluded_by_platform {
                        push_spm_dep(pd_id);
                    }
                }
            }
        }

        Ok((
            TargetPhaseInputs {
                swift_package_products,
                public_headers,
                private_headers,
                project_headers,
                files,
                extra_build_rule_inputs,
                copy_files,
                shell_script_phases,
                xcframeworks,
                system_frameworks,
                weak_system_frameworks,
                system_libraries,
                dep_embed_subdirs,
                dep_keep_headers,
                embedded_spm_products,
                embedded_xcframeworks,
            },
            phase_header_dirs,
        ))
    }
}

fn bf_has_attribute(bf_obj: &PbxValueRef<'_>, attr: &str) -> bool {
    bf_obj
        .as_dict()
        .and_then(|d| d.get("settings"))
        .and_then(|s| s.get_array("ATTRIBUTES"))
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(attr)))
}

/// Standard bundle embed destination recognized from a `PBXCopyFilesBuildPhase`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CopyFilesEmbedDestination {
    Frameworks,
    PlugIns,
    Executables,
    Extensions,
    AppClips,
    Watch,
    SystemExtensions,
}

impl CopyFilesEmbedDestination {
    /// Map an Xcode 16+ (`objectVersion = 77`) `PBXCopyFilesBuildPhase.dstSubfolder` wrapper
    /// part name to its canonical numeric `dstSubfolderSpec` code, matching Apple's
    /// `DevToolsCore.framework` `PBXWrapperPartFromString` / `PBXStringFromWrapperPart` table
    /// (verified against Xcode 27.2 `27B52`).
    pub(crate) fn dst_subfolder_name_to_spec(name: &str) -> Option<&'static str> {
        match name.trim() {
            "None" => Some("0"),
            "Wrapper" => Some("1"),
            "InfoPlist" => Some("2"),
            "PkgInfo" => Some("3"),
            "MainExecutable" => Some("4"),
            "Contents" => Some("5"),
            "Executables" => Some("6"),
            "Resources" => Some("7"),
            "Headers" => Some("8"),
            "PrivateHeaders" => Some("9"),
            "Frameworks" => Some("10"),
            "SharedFrameworks" => Some("11"),
            "SharedSupport" => Some("12"),
            "PlugIns" => Some("13"),
            "AppleScripts" => Some("14"),
            "Java" => Some("15"),
            "Product" => Some("16"),
            "MainExecutable_Shallow" => Some("17"),
            _ => None,
        }
    }

    /// Resolve a `PBXCopyFilesBuildPhase`'s effective numeric `dstSubfolderSpec` from
    /// `dstSubfolderSpec` (legacy numeric) and/or `dstSubfolder` (Xcode 16+ `objectVersion = 77`
    /// named wrapper part). Fails closed on unknown `dstSubfolder` strings, conflicting
    /// `dstSubfolder` + `dstSubfolderSpec` pairs, or when neither field is present.
    pub(crate) fn resolve_phase_dst_subfolder_spec<'a>(
        pobj: &'a PbxValueRef<'a>,
    ) -> Result<&'a str, String> {
        let raw_spec = pobj.get_str("dstSubfolderSpec").map(str::trim);
        let raw_sub = pobj.get_str("dstSubfolder").map(str::trim);
        match (raw_spec.filter(|s| !s.is_empty()), raw_sub) {
            (Some(spec), None) => Ok(spec),
            (None, Some(sub)) => Self::dst_subfolder_name_to_spec(sub)
                .ok_or_else(|| format!("unknown dstSubfolder='{sub}'")),
            (Some(spec), Some(sub)) => match Self::dst_subfolder_name_to_spec(sub) {
                Some(mapped) if mapped == spec => Ok(mapped),
                Some(mapped) => Err(format!(
                    "conflicting dstSubfolder='{sub}' (spec {mapped}) and dstSubfolderSpec={spec}"
                )),
                None => Err(format!(
                    "unknown dstSubfolder='{sub}' with dstSubfolderSpec={spec}"
                )),
            },
            (None, None) => Err("dstSubfolderSpec=".to_string()),
        }
    }
}

/// Classify a `PBXCopyFilesBuildPhase` destination (`dstSubfolderSpec` + `dstPath`) into the
/// standard Xcode bundle embed folder it targets, or `None` for any unsupported/unexpected path.
///
/// Supported destinations:
/// - `PlugIns` (13), `Frameworks` (10), `Executables` (6) with an empty subpath;
/// - Wrapper (1) with normalized subpath `"Extensions"` (`"Extensions"` or `"Extensions/"`) on
///   non-macOS flat-bundle platforms (strictly rejecting `..`, leading `/`, any other wrapper
///   path, and macOS where Wrapper is `<App>.app/` rather than `Contents/`);
/// - Products Directory (16) with the App Clip, Watch, Extensions, or SystemExtensions folder.
pub(crate) fn classify_copy_files_destination(
    spec: &str,
    path: &str,
    platform: ApplePlatform,
) -> Option<CopyFilesEmbedDestination> {
    if path.contains('\0') || path.contains('\\') {
        return None;
    }
    let trimmed = path.trim();
    match spec.trim() {
        "10" => trimmed
            .is_empty()
            .then_some(CopyFilesEmbedDestination::Frameworks),
        "13" => trimmed
            .is_empty()
            .then_some(CopyFilesEmbedDestination::PlugIns),
        "6" => trimmed
            .is_empty()
            .then_some(CopyFilesEmbedDestination::Executables),
        "1" => {
            if platform == ApplePlatform::MacOs
                || trimmed.starts_with('/')
                || trimmed.contains("..")
            {
                return None;
            }
            let normalized = trimmed.strip_suffix('/').unwrap_or(trimmed);
            (normalized == "Extensions").then_some(CopyFilesEmbedDestination::Extensions)
        }
        "16" => {
            if trimmed.contains("..") {
                return None;
            }
            let normalized = trimmed.strip_suffix('/').unwrap_or(trimmed);
            match normalized {
                "$(CONTENTS_FOLDER_PATH)/AppClips" => Some(CopyFilesEmbedDestination::AppClips),
                "$(CONTENTS_FOLDER_PATH)/Watch" => Some(CopyFilesEmbedDestination::Watch),
                "$(EXTENSIONS_FOLDER_PATH)" | "$(CONTENTS_FOLDER_PATH)/Extensions" => {
                    Some(CopyFilesEmbedDestination::Extensions)
                }
                "$(SYSTEM_EXTENSIONS_FOLDER_PATH)"
                | "$(CONTENTS_FOLDER_PATH)/Library/SystemExtensions" => {
                    Some(CopyFilesEmbedDestination::SystemExtensions)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Whether a Copy Files phase writes where Xcode's embed rules put dependency products:
/// `PlugIns` (13), `Frameworks` (10), `Executables` (6) with no subpath, the Wrapper (1) with
/// `"Extensions"` on non-macOS flat bundles, or Products Directory (16) with the App Clip, Watch,
/// Extensions or SystemExtensions folder.
#[cfg(test)]
pub(crate) fn copy_files_destination_is_standard(
    spec: &str,
    path: &str,
    platform: ApplePlatform,
) -> bool {
    classify_copy_files_destination(spec, path, platform).is_some()
}

#[cfg(test)]
mod copy_files_destination_tests {
    use super::{
        classify_copy_files_destination, copy_files_destination_is_standard as std_dst,
        CopyFilesEmbedDestination,
    };
    use xcloom_core::config::ApplePlatform;

    #[test]
    fn embed_destinations_xcode_uses_are_standard_and_others_are_not() {
        let ios = ApplePlatform::IosSimulator;
        let mac = ApplePlatform::MacOs;
        assert!(std_dst("13", "", ios));
        assert!(std_dst("10", "", ios));
        assert!(std_dst("6", "", ios));
        assert!(std_dst("1", "Extensions", ios));
        assert!(std_dst("1", "Extensions/", ios));
        assert!(std_dst("1", " Extensions/ ", ios));
        assert_eq!(
            classify_copy_files_destination("1", "Extensions", ios),
            Some(CopyFilesEmbedDestination::Extensions)
        );
        assert_eq!(
            classify_copy_files_destination("1", "Extensions/", ios),
            Some(CopyFilesEmbedDestination::Extensions)
        );
        assert!(std_dst("1", "Extensions", ApplePlatform::Ios));
        assert!(std_dst("1", "Extensions", ApplePlatform::WatchOs));
        assert!(std_dst("1", "Extensions", ApplePlatform::TvOs));
        assert!(std_dst("1", "Extensions", ApplePlatform::VisionOs));
        // On macOS, Wrapper (spec=1) writes to <App>.app/Extensions (bundle root, not Contents/),
        // so spec=1 Extensions MUST be rejected while spec=16 $(EXTENSIONS_FOLDER_PATH) is allowed.
        assert!(!std_dst("1", "Extensions", mac));
        assert!(!std_dst("1", "Extensions/", mac));
        assert_eq!(
            classify_copy_files_destination("16", "$(EXTENSIONS_FOLDER_PATH)", mac),
            Some(CopyFilesEmbedDestination::Extensions)
        );
        assert_eq!(
            classify_copy_files_destination("16", "$(CONTENTS_FOLDER_PATH)/Extensions", mac),
            Some(CopyFilesEmbedDestination::Extensions)
        );

        assert!(std_dst("16", "$(CONTENTS_FOLDER_PATH)/AppClips", ios));
        assert!(std_dst("16", "$(CONTENTS_FOLDER_PATH)/Watch/", ios));
        assert!(std_dst("16", "$(EXTENSIONS_FOLDER_PATH)", ios));
        assert!(std_dst("16", "$(CONTENTS_FOLDER_PATH)/Extensions", ios));

        assert!(!std_dst("1", "../Extensions", ios));
        assert!(!std_dst("1", "/Extensions", ios));
        assert!(!std_dst("1", "/Extensions/", ios));
        assert!(!std_dst("1", "./Extensions", ios));
        assert!(!std_dst("1", "Extensions/..", ios));
        assert!(!std_dst("1", "Extensions/../Extensions", ios));
        assert!(!std_dst("1", "Extensions//", ios));
        assert!(!std_dst("1", "Extensions/Sub", ios));
        assert!(!std_dst("1", "ArbitraryDir", ios));
        assert!(!std_dst("1", "", ios));
        assert!(!std_dst("1", "Contents/Library/LoginItems", ios));
        assert!(!std_dst("1", "Contents/Extensions", ios));
        assert!(!std_dst("1", "PlugIns", ios));
        assert!(!std_dst("1", "Extensions\\Sub", ios));
        assert!(!std_dst("1", "Extensions\0", ios));
        assert!(!std_dst("13", "/", ios));
        assert!(!std_dst("13", "Helpers", ios));
        assert!(!std_dst("7", "Fonts", ios));
        assert!(!std_dst("16", "Contents/Helpers", ios));
        assert!(!std_dst("", "", ios));
    }

    #[test]
    fn object_version_77_dst_subfolder_names_map_canonically_and_fail_closed_on_unknown_or_conflict(
    ) {
        use crate::pbxproj_build::parse_openstep_pbxproj_ref;

        let expected = [
            ("None", "0"),
            ("Wrapper", "1"),
            ("InfoPlist", "2"),
            ("PkgInfo", "3"),
            ("MainExecutable", "4"),
            ("Contents", "5"),
            ("Executables", "6"),
            ("Resources", "7"),
            ("Headers", "8"),
            ("PrivateHeaders", "9"),
            ("Frameworks", "10"),
            ("SharedFrameworks", "11"),
            ("SharedSupport", "12"),
            ("PlugIns", "13"),
            ("AppleScripts", "14"),
            ("Java", "15"),
            ("Product", "16"),
            ("MainExecutable_Shallow", "17"),
        ];
        for (name, spec) in expected {
            assert_eq!(
                CopyFilesEmbedDestination::dst_subfolder_name_to_spec(name),
                Some(spec),
                "{name} must map to {spec}"
            );
        }
        for unknown in [
            "",
            "Absolute",
            "ProductsDirectory",
            "JavaResources",
            "XPCServices",
            "Bogus",
        ] {
            assert_eq!(
                CopyFilesEmbedDestination::dst_subfolder_name_to_spec(unknown),
                None,
                "unknown wrapper part {unknown:?} must fail closed"
            );
        }

        let resolve = |body: &str| {
            let raw = format!("{{ {body} }}");
            let val = parse_openstep_pbxproj_ref(&raw).unwrap();
            CopyFilesEmbedDestination::resolve_phase_dst_subfolder_spec(&val).map(str::to_string)
        };

        assert_eq!(resolve("dstSubfolder = PlugIns;"), Ok("13".into()));
        assert_eq!(resolve("dstSubfolder = Product;"), Ok("16".into()));
        assert_eq!(resolve("dstSubfolder = Frameworks;"), Ok("10".into()));
        assert_eq!(resolve("dstSubfolderSpec = 13;"), Ok("13".into()));
        assert_eq!(
            resolve("dstSubfolder = PlugIns; dstSubfolderSpec = 13;"),
            Ok("13".into())
        );

        let conflict = resolve("dstSubfolder = Frameworks; dstSubfolderSpec = 13;").unwrap_err();
        assert!(conflict.contains("conflicting"), "{conflict}");

        let unknown = resolve("dstSubfolder = Bogus;").unwrap_err();
        assert!(
            unknown.contains("unknown dstSubfolder='Bogus'"),
            "{unknown}"
        );

        let empty_sub = resolve("dstSubfolder = \"\";").unwrap_err();
        assert!(empty_sub.contains("unknown dstSubfolder=''"), "{empty_sub}");

        let missing = resolve("dstPath = \"\";").unwrap_err();
        assert_eq!(missing, "dstSubfolderSpec=");
    }

    #[test]
    fn xcframework_only_copy_files_phase_fails_closed_on_unknown_or_conflicting_dst_subfolder() {
        let parse_with_phase_attrs = |phase_attrs: &str| {
            let td = tempfile::tempdir().unwrap();
            let root = td.path();
            let xp = root.join("Demo.xcodeproj");
            std::fs::create_dir_all(&xp).unwrap();
            std::fs::create_dir_all(root.join("Vendor.xcframework")).unwrap();
            std::fs::write(root.join("App.swift"), "struct App {}\n").unwrap();
            let pbx = format!(
                r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {{
		ROOT = {{ isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_APP ); }};
		GRP = {{ isa = PBXGroup; children = ( F_APP, F_XCF ); sourceTree = "<group>"; }};
		F_APP = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; }};
		F_XCF = {{ isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor.xcframework; sourceTree = "<group>"; }};
		BF_APP = {{ isa = PBXBuildFile; fileRef = F_APP; }};
		BF_XCF = {{ isa = PBXBuildFile; fileRef = F_XCF; }};
		PH_SRC = {{ isa = PBXSourcesBuildPhase; files = ( BF_APP ); }};
		PH_COPY = {{ isa = PBXCopyFilesBuildPhase; dstPath = ""; {phase_attrs} files = ( BF_XCF ); }};
		T_APP = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC, PH_COPY );
			dependencies = ();
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
		}};
		P_CFG = {{ isa = XCBuildConfiguration; buildSettings = {{ SDKROOT = iphoneos; PRODUCT_BUNDLE_IDENTIFIER = "com.example.demo"; }}; name = Debug; }};
		P_CL = {{ isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; }};
		CFG_APP = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_NAME = Demo; }}; name = Debug; }};
		CL_APP = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; }};
	}};
	rootObject = ROOT;
}}
"#
            );
            std::fs::write(xp.join("project.pbxproj"), pbx).unwrap();
            crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform(
                &xp,
                "Debug",
                xcloom_core::config::ApplePlatform::IosSimulator,
                Some("27.0"),
            )
            .unwrap()
        };

        let ok_proj = parse_with_phase_attrs("dstSubfolder = Frameworks;");
        assert!(
            !ok_proj
                .unsupported_inputs
                .iter()
                .any(|u| u.category == "copy-files"),
            "valid dstSubfolder=Frameworks on xcframework phase must pass: {:?}",
            ok_proj.unsupported_inputs
        );

        let unknown_proj = parse_with_phase_attrs("dstSubfolder = MadeUp;");
        assert!(
            unknown_proj
                .unsupported_inputs
                .iter()
                .any(|u| u.category == "copy-files"
                    && u.item.contains("unknown dstSubfolder='MadeUp'")),
            "unknown dstSubfolder on xcframework-only phase must fail closed: {:?}",
            unknown_proj.unsupported_inputs
        );

        let conflict_proj =
            parse_with_phase_attrs("dstSubfolder = PlugIns; dstSubfolderSpec = 10;");
        assert!(
            conflict_proj
                .unsupported_inputs
                .iter()
                .any(|u| u.category == "copy-files" && u.item.contains("conflicting")),
            "conflicting dstSubfolder + dstSubfolderSpec on xcframework-only phase must fail closed: {:?}",
            conflict_proj.unsupported_inputs
        );
    }

    #[test]
    fn sources_phase_handles_declared_swift_and_fails_closed_on_undeclared_or_objc_built_products_refs(
    ) {
        let parse_case = |fref_line: &str,
                          script_phase: &str,
                          phase_list: &str,
                          xcf_body: Option<&str>| {
            let td = tempfile::tempdir().unwrap();
            let repo = td.path().join("repo");
            let xp = repo.join("Demo.xcodeproj");
            std::fs::create_dir_all(&xp).unwrap();
            std::fs::write(repo.join("App.swift"), "import Foundation\n").unwrap();
            if let Some(body) = xcf_body {
                std::fs::write(repo.join("Out.xcfilelist"), body).unwrap();
            }
            let pbx = format!(
                r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {{
		ROOT = {{ isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_APP ); }};
		GRP = {{ isa = PBXGroup; children = ( F_APP, F_GEN ); sourceTree = "<group>"; }};
		F_APP = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; }};
		{fref_line}
		BF_APP = {{ isa = PBXBuildFile; fileRef = F_APP; }};
		BF_GEN = {{ isa = PBXBuildFile; fileRef = F_GEN; }};
		{script_phase}
		PH_SRC = {{ isa = PBXSourcesBuildPhase; files = ( BF_APP, BF_GEN ); }};
		T_APP = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( {phase_list} );
			dependencies = ();
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
		}};
		P_CFG = {{ isa = XCBuildConfiguration; buildSettings = {{ SDKROOT = iphoneos; PRODUCT_BUNDLE_IDENTIFIER = "com.example.demo"; }}; name = Debug; }};
		P_CL = {{ isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; }};
		CFG_APP = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_NAME = Demo; }}; name = Debug; }};
		CL_APP = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; }};
	}};
	rootObject = ROOT;
}}
"#
            );
            std::fs::write(xp.join("project.pbxproj"), pbx).unwrap();
            crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform(
                &xp,
                "Debug",
                xcloom_core::config::ApplePlatform::IosSimulator,
                Some("27.0"),
            )
            .unwrap()
        };

        // 1. Script-declared generated Swift file via outputPaths -> allowed cleanly.
        let declared_swift = parse_case(
            r#"F_GEN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = Secrets.swift; path = "../Secrets/Secrets.swift"; sourceTree = BUILT_PRODUCTS_DIR; };"#,
            r#"PH_GEN = { isa = PBXShellScriptBuildPhase; name = "Gen"; shellPath = /bin/sh; shellScript = "echo ok"; outputPaths = ( "$(BUILD_DIR)/Secrets/Secrets.swift" ); };"#,
            "PH_GEN, PH_SRC",
            None,
        );
        assert_eq!(declared_swift.targets[0].sources.len(), 1);
        assert!(
            !declared_swift
                .unsupported_inputs
                .iter()
                .any(|u| u.category == "unsupported-source"),
            "declared PreCompile Swift output must not trigger generated-source fallback: {:?}",
            declared_swift.unsupported_inputs
        );

        // 2. Script-declared generated Swift file via outputFileListPaths (.xcfilelist) -> allowed.
        let declared_xcfilelist = parse_case(
            r#"F_GEN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = Gen.swift; path = "Gen.swift"; sourceTree = DERIVED_FILE_DIR; };"#,
            r#"PH_GEN = { isa = PBXShellScriptBuildPhase; name = "Gen"; shellPath = /bin/sh; shellScript = "echo ok"; outputFileListPaths = ( "$(SRCROOT)/Out.xcfilelist" ); };"#,
            "PH_GEN, PH_SRC",
            Some("# outputs\n$(DERIVED_FILE_DIR)/Gen.swift\n"),
        );
        assert!(
            !declared_xcfilelist
                .unsupported_inputs
                .iter()
                .any(|u| u.category == "unsupported-source"),
            "xcfilelist-declared PreCompile Swift output must pass: {:?}",
            declared_xcfilelist.unsupported_inputs
        );

        // 3. Undeclared BUILT_PRODUCTS_DIR .swift ref -> fails closed with generated-source!
        let undeclared_swift = parse_case(
            r#"F_GEN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = Missing.swift; path = "../Secrets/Missing.swift"; sourceTree = BUILT_PRODUCTS_DIR; };"#,
            "",
            "PH_SRC",
            None,
        );
        assert!(
            undeclared_swift
                .unsupported_inputs
                .iter()
                .any(|u| u.category == "unsupported-source" && u.item.contains("Missing.swift")),
            "undeclared BUILT_PRODUCTS_DIR .swift ref must fail closed: {:?}",
            undeclared_swift.unsupported_inputs
        );

        // 4. Generated BUILT_PRODUCTS_DIR .m ref (even if declared in script) -> fails closed!
        let generated_objc = parse_case(
            r#"F_GEN = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; name = Gen.m; path = "Gen.m"; sourceTree = BUILT_PRODUCTS_DIR; };"#,
            r#"PH_GEN = { isa = PBXShellScriptBuildPhase; name = "Gen"; shellPath = /bin/sh; shellScript = "echo ok"; outputPaths = ( "$(BUILT_PRODUCTS_DIR)/Gen.m" ); };"#,
            "PH_GEN, PH_SRC",
            None,
        );
        assert!(
            generated_objc
                .unsupported_inputs
                .iter()
                .any(|u| u.category == "unsupported-source" && u.item.contains("Gen.m")),
            "generated BUILT_PRODUCTS_DIR .m ref must fail closed: {:?}",
            generated_objc.unsupported_inputs
        );
    }
}
