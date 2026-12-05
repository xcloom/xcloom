//! Build phase collection for one target: `PBX*BuildPhase` members, platform filters,
//! and Swift package product dependencies.

use super::target::{ProjectIndex, TargetRef};
use super::*;
use crate::unsupported::{
    is_ignorable_source_member, unsupported_input_category, UnsupportedInput,
};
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
    pub(super) sources: Vec<PbxSourceFile>,
    pub(super) resources: Vec<PbxResourceItem>,
    pub(super) interface_builder_files: Vec<PathBuf>,
    pub(super) metal_sources: Vec<PathBuf>,
    pub(super) icon_bundles: Vec<PathBuf>,
    pub(super) core_data_models: Vec<PathBuf>,
    pub(super) core_data_mapping_models: Vec<PathBuf>,
    pub(super) intent_definitions: Vec<PathBuf>,
    pub(super) ml_models: Vec<PathBuf>,
    pub(super) scn_assets: Vec<PathBuf>,
    pub(super) sprite_atlases: Vec<PathBuf>,
    pub(super) extra_build_rule_inputs: Vec<PathBuf>,
    pub(super) shell_script_phases: Vec<PbxShellScriptPhase>,
    pub(super) xcframeworks: Vec<PathBuf>,
    pub(super) system_frameworks: Vec<String>,
    pub(super) system_libraries: Vec<String>,
    pub(super) dep_embed_subdirs: BTreeMap<String, AppexEmbedSubdir>,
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
        let mut sources = Vec::new();
        let mut resources = Vec::new();
        let mut interface_builder_files = Vec::new();
        let mut metal_sources = Vec::new();
        let mut icon_bundles = Vec::new();
        let mut core_data_models = Vec::new();
        let mut core_data_mapping_models = Vec::new();
        let mut intent_definitions = Vec::new();
        let mut ml_models = Vec::new();
        let mut scn_assets = Vec::new();
        let mut sprite_atlases = Vec::new();
        let mut extra_build_rule_inputs = Vec::new();
        let mut shell_script_phases = Vec::new();
        let mut xcframeworks = Vec::new();
        let mut system_frameworks = Vec::new();
        let mut system_libraries = Vec::new();
        let mut dep_embed_subdirs: BTreeMap<String, AppexEmbedSubdir> = BTreeMap::new();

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
                            let Some(src_path) = file_paths.get(fref_id) else {
                                continue;
                            };
                            ensure_path_confined_to_source_root(
                                src_path,
                                confine_root,
                                "PBXSourcesBuildPhase file",
                            )?;
                            let Some(lang) = SourceLanguage::from_path_with_assembly(src_path)
                            else {
                                let rel = display_rel(src_path, source_root);
                                if build_rules
                                    .iter()
                                    .any(|r| pbx_build_rule_matches_path(r, src_path))
                                    && !extra_build_rule_inputs.contains(src_path)
                                {
                                    extra_build_rule_inputs.push(src_path.clone());
                                }
                                if let Some(cat) = unsupported_input_category(src_path) {
                                    if cat == "metal" && !metal_sources.contains(src_path) {
                                        metal_sources.push(src_path.clone());
                                    }
                                    if cat == "core-data-model"
                                        && is_momc_model_path(src_path)
                                        && !core_data_models.contains(src_path)
                                    {
                                        core_data_models.push(src_path.clone());
                                    }
                                    if cat == "core-data-model"
                                        && is_mapc_model_path(src_path)
                                        && !core_data_mapping_models.contains(src_path)
                                    {
                                        core_data_mapping_models.push(src_path.clone());
                                    }
                                    if cat == "intents" && !intent_definitions.contains(src_path) {
                                        intent_definitions.push(src_path.clone());
                                    }
                                    if cat == "ml-model" && !ml_models.contains(src_path) {
                                        ml_models.push(src_path.clone());
                                    }
                                    unsupported_inputs.push(UnsupportedInput::new(
                                        cat,
                                        Some(name),
                                        rel,
                                    ));
                                } else if !is_ignorable_source_member(src_path) {
                                    unsupported_inputs.push(UnsupportedInput::new(
                                        "unsupported-source",
                                        Some(name),
                                        rel,
                                    ));
                                }
                                continue;
                            };
                            if lang == SourceLanguage::Assembly {
                                unsupported_inputs.push(UnsupportedInput::new(
                                    "unsupported-source",
                                    Some(name),
                                    display_rel(src_path, source_root),
                                ));
                            }
                            let compiler_flags = bf_obj
                                .as_dict()
                                .and_then(|d| d.get("settings"))
                                .and_then(|s| s.get_str("COMPILER_FLAGS"))
                                .map(split_shell_words)
                                .unwrap_or_default();
                            validate_compiler_flags(&compiler_flags)?;
                            sources.push(PbxSourceFile {
                                path: src_path.clone(),
                                language: lang,
                                compiler_flags,
                            });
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
                            if let Some(variants) = variant_groups.get(fref_id) {
                                for (lang, vp) in variants {
                                    ensure_safe_bundle_leaf_name(lang, "PBXVariantGroup language")?;
                                    ensure_path_confined_to_source_root(
                                        vp,
                                        confine_root,
                                        "PBXVariantGroup resource",
                                    )?;
                                    if let Some(cat) = unsupported_input_category(vp) {
                                        if cat == "interface-builder"
                                            && !interface_builder_files.contains(vp)
                                        {
                                            interface_builder_files.push(vp.clone());
                                        }
                                        unsupported_inputs.push(UnsupportedInput::new(
                                            cat,
                                            Some(name),
                                            display_rel(vp, source_root),
                                        ));
                                        continue;
                                    }
                                    resources.push(PbxResourceItem::LocalizedFile {
                                        lang: lang.clone(),
                                        path: vp.clone(),
                                    });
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
                                if unsupported_input_category(rpath) == Some("interface-builder")
                                    && !interface_builder_files.contains(rpath)
                                {
                                    interface_builder_files.push(rpath.clone());
                                }
                                if unsupported_input_category(rpath) == Some("metal")
                                    && !metal_sources.contains(rpath)
                                {
                                    metal_sources.push(rpath.clone());
                                }
                                if unsupported_input_category(rpath) == Some("core-data-model")
                                    && is_momc_model_path(rpath)
                                    && !core_data_models.contains(rpath)
                                {
                                    core_data_models.push(rpath.clone());
                                }
                                if unsupported_input_category(rpath) == Some("core-data-model")
                                    && is_mapc_model_path(rpath)
                                    && !core_data_mapping_models.contains(rpath)
                                {
                                    core_data_mapping_models.push(rpath.clone());
                                }
                                if rpath
                                    .extension()
                                    .and_then(|s| s.to_str())
                                    .is_some_and(|e| e.eq_ignore_ascii_case("icon"))
                                    && !icon_bundles.contains(rpath)
                                {
                                    icon_bundles.push(rpath.clone());
                                }
                                if is_xcstickers_path(rpath)
                                    && !resources.iter().any(
                                        |r| matches!(r, PbxResourceItem::XcAssets(p) if p == rpath),
                                    )
                                {
                                    resources.push(PbxResourceItem::XcAssets(rpath.clone()));
                                }
                                if is_intent_definition_path(rpath)
                                    && !intent_definitions.contains(rpath)
                                {
                                    intent_definitions.push(rpath.clone());
                                }
                                if is_ml_model_path(rpath) && !ml_models.contains(rpath) {
                                    ml_models.push(rpath.clone());
                                }
                                if is_scnassets_path(rpath) && !scn_assets.contains(rpath) {
                                    scn_assets.push(rpath.clone());
                                }
                                if is_spriteatlas_path(rpath) && !sprite_atlases.contains(rpath) {
                                    sprite_atlases.push(rpath.clone());
                                }
                                classify_resource_path(
                                    rpath,
                                    &mut resources,
                                    unsupported_inputs,
                                    name,
                                    source_root,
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
                                    if !system_frameworks.iter().any(|f| f == stem) {
                                        system_frameworks.push(stem.to_string());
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
                        let dst_spec = pobj.get_str("dstSubfolderSpec").unwrap_or("");
                        let dst_path = pobj.get_str("dstPath").unwrap_or("");
                        let copy_dest =
                            classify_copy_files_destination(dst_spec, dst_path, self.platform);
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
                                                "dependency product copied to dstSubfolderSpec={dst_spec} dstPath='{dst_path}'"
                                            ),
                                        ));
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
                                    if !is_xcframework {
                                        unsupported_inputs.push(UnsupportedInput::new(
                                            "copy-files",
                                            Some(name),
                                            format!(
                                                "{} (dstSubfolderSpec={dst_spec} dstPath='{dst_path}')",
                                                fpath.display()
                                            ),
                                        ));
                                    }
                                    if is_xcframework {
                                        ensure_path_confined_to_source_root(
                                            fpath,
                                            confine_root,
                                            "PBXCopyFilesBuildPhase .xcframework",
                                        )?;
                                        if !xcframeworks.contains(fpath) {
                                            xcframeworks.push(fpath.clone());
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
                sources,
                resources,
                interface_builder_files,
                metal_sources,
                icon_bundles,
                core_data_models,
                core_data_mapping_models,
                intent_definitions,
                ml_models,
                scn_assets,
                sprite_atlases,
                extra_build_rule_inputs,
                shell_script_phases,
                xcframeworks,
                system_frameworks,
                system_libraries,
                dep_embed_subdirs,
            },
            phase_header_dirs,
        ))
    }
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
}
