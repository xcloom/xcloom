//! Per-target resolution: build settings, dependencies, header search paths, and the
//! final `ResolvedPbxTarget`.

use super::build_phases::TargetPhaseInputs;
use super::{
    c99_ext_identifier, collect_config_list_names_ref,
    ensure_bundle_resource_confined_to_source_root, ensure_path_confined_to_source_root,
    ensure_safe_bundle_leaf_name, push_header_search_path_token_tracked, resolve_config_list_ref,
    resolve_relative_to_root, split_shell_words, substitute_build_variables,
    validate_compiler_flags, PbxDictRef, PbxRemoteSwiftPackageRef, PbxResourceItem, PbxValueRef,
    ResolvedPbxTarget, SourceFileFilter, SyncSkipFiles, PRODUCT_TYPE_LEGACY,
};
use crate::unsupported::{UnsupportedInput, PRODUCT_TYPE_AGGREGATE};
use crate::xcconfig::{xcode_builtin_settings, SettingsStack, XcconfigContext};
use anyhow::{bail, Result};
use plist::Dictionary;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// Project-wide indexes and parse inputs shared by every target of one `project.pbxproj`.
pub(super) struct ProjectIndex<'a> {
    pub(super) objects: &'a PbxDictRef<'a>,
    pub(super) project_obj: &'a PbxValueRef<'a>,
    pub(super) root_object_id: &'a str,
    pub(super) source_root: &'a Path,
    pub(super) confine_root: &'a Path,
    pub(super) pbxproj_path: &'a Path,
    pub(super) configuration: &'a str,
    pub(super) platform: ApplePlatform,
    pub(super) extra_build_settings: &'a BTreeMap<String, String>,
    pub(super) xcconfig_ctx: &'a XcconfigContext,
    pub(super) file_paths: &'a BTreeMap<String, PathBuf>,
    pub(super) variant_groups: &'a BTreeMap<String, Vec<(String, PathBuf)>>,
    pub(super) sync_group_dirs: &'a BTreeMap<String, PathBuf>,
    pub(super) project_header_dirs: &'a BTreeSet<PathBuf>,
    pub(super) local_pkg_by_id: &'a BTreeMap<String, PathBuf>,
    pub(super) remote_pkg_by_id: &'a BTreeMap<String, PbxRemoteSwiftPackageRef>,
    pub(super) proj_stack: &'a SettingsStack,
    pub(super) product_ref_to_target: &'a BTreeMap<String, String>,
    pub(super) sync_exceptions_by_target:
        &'a BTreeMap<String, Vec<(String, PathBuf, &'a PbxValueRef<'a>)>>,
    pub(super) sync_phase_exceptions_by_phase:
        &'a BTreeMap<String, Vec<(String, PathBuf, &'a PbxValueRef<'a>)>>,
    pub(super) target_attributes: Option<&'a PbxDictRef<'a>>,
}

/// The target being resolved: object id, target object, name, and whether it is a
/// `PBXAggregateTarget`.
#[derive(Clone, Copy)]
pub(super) struct TargetRef<'a> {
    pub(super) id: &'a str,
    pub(super) obj: &'a PbxValueRef<'a>,
    pub(super) name: &'a str,
    pub(super) product_type: &'a str,
    pub(super) is_aggregate: bool,
    pub(super) settings: &'a BTreeMap<String, String>,
}

impl ProjectIndex<'_> {
    /// Whether a `PBXBuildFile` / `PBXTargetDependency` applies to the platform being planned
    /// (`platformFilters` / `platformFilter`; entries without filters always apply).
    pub(super) fn matches_platform_filter(&self, obj: &PbxValueRef<'_>) -> bool {
        let platform = self.platform;
        let filter_matches = |f: &str| -> bool {
            let fl = f.trim().to_ascii_lowercase();
            match platform {
                ApplePlatform::Ios | ApplePlatform::IosSimulator => {
                    fl == "ios" || fl == "iphoneos" || fl == "iphonesimulator"
                }
                ApplePlatform::MacOs => fl == "macos" || fl == "macosx",
                ApplePlatform::TvOs => fl == "tvos" || fl == "appletvos",
                ApplePlatform::WatchOs => fl == "watchos",
                ApplePlatform::VisionOs => fl == "xros" || fl == "visionos",
            }
        };
        if let Some(filters) = obj.get_array("platformFilters")
            && !filters.is_empty()
        {
            return filters
                .iter()
                .filter_map(|v| v.as_str())
                .any(filter_matches);
        }
        if let Some(single) = obj
            .get_str("platformFilter")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return filter_matches(single);
        }
        true
    }

    fn resolve_confined_setting_path(
        &self,
        settings: &BTreeMap<String, String>,
        key: &str,
        trim_value: bool,
    ) -> Result<Option<PathBuf>> {
        match settings
            .get(key)
            .map(|v| substitute_build_variables(v, settings))
            .filter(|s| !s.trim().is_empty())
        {
            Some(rel) => {
                let p = resolve_relative_to_root(
                    self.source_root,
                    if trim_value { rel.trim() } else { &rel },
                );
                ensure_path_confined_to_source_root(&p, self.confine_root, key)?;
                Ok(Some(p))
            }
            None => Ok(None),
        }
    }

    /// Resolve one `PBXNativeTarget`, `PBXAggregateTarget`, or `PBXLegacyTarget` (other target
    /// kinds yield `None`), appending its unsupported inputs, configuration names, and recursive
    /// header roots to the project-wide lists.
    pub(super) fn resolve_target(
        &self,
        tid: &str,
        tobj: &PbxValueRef<'_>,
        available_configurations: &mut Vec<String>,
        unsupported_inputs: &mut Vec<UnsupportedInput>,
        recursive_header_roots: &mut Vec<PathBuf>,
    ) -> Result<Option<ResolvedPbxTarget>> {
        let Self {
            objects,
            project_obj,
            root_object_id,
            source_root,
            confine_root,
            pbxproj_path,
            configuration,
            extra_build_settings,
            xcconfig_ctx,
            file_paths,
            sync_group_dirs,
            project_header_dirs,
            proj_stack,
            target_attributes,
            ..
        } = *self;
        let target_isa = tobj.get_str("isa").unwrap_or("");
        let is_aggregate = target_isa == "PBXAggregateTarget";
        let is_legacy = target_isa == "PBXLegacyTarget";
        if target_isa != "PBXNativeTarget" && !is_aggregate && !is_legacy {
            return Ok(None);
        };

        let name = tobj.get_str("name").unwrap_or("App").to_string();
        let product_type = if is_aggregate {
            PRODUCT_TYPE_AGGREGATE.to_string()
        } else if is_legacy {
            PRODUCT_TYPE_LEGACY.to_string()
        } else {
            tobj.get_str("productType")
                .unwrap_or("com.apple.product-type.application")
                .to_string()
        };
        let legacy_target =
            is_legacy.then(|| crate::pbxproj_build::rules::parse_pbx_legacy_target(tobj));

        // Level 3 (target .xcconfig) + level 4 (target buildSettings) above the project
        // levels, over the build system's built-ins (level 0); evaluated once, lazily.
        let mut levels = proj_stack.clone();
        if let Some(cid) = tobj.get_str("buildConfigurationList") {
            for cname in collect_config_list_names_ref(objects, cid) {
                if !available_configurations.contains(&cname) {
                    available_configurations.push(cname);
                }
            }
            resolve_config_list_ref(
                objects,
                cid,
                configuration,
                file_paths,
                sync_group_dirs,
                confine_root,
                &mut levels,
            )?;
        }
        let mut builtins = xcode_builtin_settings(
            xcconfig_ctx,
            &source_root.join(
                pbxproj_path
                    .parent()
                    .and_then(|p| p.file_name())
                    .unwrap_or_else(|| std::ffi::OsStr::new("project.xcodeproj")),
            ),
            source_root,
            &name,
            Some(&product_type),
            project_obj.get_str("developmentRegion"),
        );
        crate::pbxproj_build::cocoapods::inject_cocoapods_builtin_settings(
            &mut builtins,
            source_root,
            confine_root,
            pbxproj_path,
        );
        if let Some(pfx) = project_obj
            .as_dict()
            .and_then(|d| d.get("attributes"))
            .and_then(PbxValueRef::as_dict)
            .and_then(|a| a.get("CLASSPREFIX"))
            .and_then(PbxValueRef::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            builtins.insert("PROJECT_CLASS_PREFIX".into(), pfx.to_string());
        }
        if !levels.assigns("PRODUCT_NAME", xcconfig_ctx) {
            // Xcode leaves PRODUCT_NAME empty here (and cannot name the product); XCLoom
            // keeps building with the target's productName.
            builtins.insert(
                "PRODUCT_NAME".into(),
                tobj.get_str("productName")
                    .unwrap_or("$(TARGET_NAME)")
                    .to_string(),
            );
        }
        let mut stack = SettingsStack::from_values(&builtins);
        stack.extend(&levels);
        if !extra_build_settings.is_empty() {
            let overrides = SettingsStack::from_values(extra_build_settings);
            stack.extend(&overrides);
        }
        let evaluated = stack.evaluate(xcconfig_ctx);
        let mut settings_diagnostics = evaluated.diagnostics;
        let mut settings = evaluated.values;

        let raw_prod_name = settings
            .get("PRODUCT_NAME")
            .cloned()
            .or_else(|| tobj.get_str("productName").map(ToString::to_string))
            .unwrap_or_else(|| "$(TARGET_NAME)".to_string());
        let mut product_name = substitute_build_variables(&raw_prod_name, &settings);
        if is_aggregate || is_legacy {
            if product_name.trim().is_empty() {
                product_name = name.clone();
            }
        } else {
            ensure_safe_bundle_leaf_name(&product_name, "PRODUCT_NAME")?;
        }
        settings.insert("PRODUCT_NAME".into(), product_name.clone());
        settings.insert("EXECUTABLE_NAME".into(), product_name.clone());

        let raw_mod_name = settings
            .get("PRODUCT_MODULE_NAME")
            .cloned()
            .unwrap_or_else(|| c99_ext_identifier(&product_name));
        let module_name = c99_ext_identifier(&substitute_build_variables(&raw_mod_name, &settings));
        settings.insert("PRODUCT_MODULE_NAME".into(), module_name.clone());

        if !settings.contains_key("DEVELOPMENT_LANGUAGE") {
            settings.insert("DEVELOPMENT_LANGUAGE".into(), "en".into());
        }
        // Xcode ignores TargetAttributes.DevelopmentTeam for simulator builds.
        // Promoting it here would change both entitlement prefixes for the entire app.
        if self.platform != ApplePlatform::IosSimulator
            && settings
                .get("DEVELOPMENT_TEAM")
                .is_none_or(|s| s.trim().is_empty())
            && let Some(attr_team) = target_attributes
                .and_then(|ta| ta.get(tid))
                .and_then(|entry| entry.get_str("DevelopmentTeam"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            settings.insert("DEVELOPMENT_TEAM".into(), attr_team.to_string());
        }

        // Empty when the project never sets PRODUCT_BUNDLE_IDENTIFIER (Xcode invents no
        // identifier); producing a bundle then fails in `require_target_bundle_id`.
        let bundle_id = settings
            .get("PRODUCT_BUNDLE_IDENTIFIER")
            .map(|v| substitute_build_variables(v, &settings))
            .filter(|s| !s.is_empty())
            .unwrap_or_default();

        // Empty when the project never sets MARKETING_VERSION (Xcode invents no version).
        let marketing_version = settings
            .get("MARKETING_VERSION")
            .map(|v| substitute_build_variables(v, &settings))
            .unwrap_or_default();

        // Empty when the project never sets CURRENT_PROJECT_VERSION (NativeBuildSystem.xcspec
        // defines DefaultValue = "").
        let current_project_version = settings
            .get("CURRENT_PROJECT_VERSION")
            .map(|v| substitute_build_variables(v, &settings))
            .unwrap_or_default();
        if !current_project_version.is_empty() {
            settings.insert(
                "CURRENT_PROJECT_VERSION".into(),
                current_project_version.clone(),
            );
        }

        let explicit_deployment_target = settings
            .get("IPHONEOS_DEPLOYMENT_TARGET")
            .map(|v| substitute_build_variables(v, &settings))
            .filter(|s| !s.is_empty());
        let deployment_target = explicit_deployment_target
            .clone()
            .unwrap_or_else(|| "17.0".to_string());

        let infoplist_file =
            self.resolve_confined_setting_path(&settings, "INFOPLIST_FILE", false)?;
        let generate_infoplist = settings
            .get("GENERATE_INFOPLIST_FILE")
            .map(|v| v.eq_ignore_ascii_case("YES"))
            .unwrap_or(false);
        let code_sign_entitlements =
            self.resolve_confined_setting_path(&settings, "CODE_SIGN_ENTITLEMENTS", false)?;
        let bridging_header =
            self.resolve_confined_setting_path(&settings, "SWIFT_OBJC_BRIDGING_HEADER", true)?;
        let prefix_header =
            self.resolve_confined_setting_path(&settings, "GCC_PREFIX_HEADER", true)?;
        let modulemap_file =
            self.resolve_confined_setting_path(&settings, "MODULEMAP_FILE", true)?;

        let mut dep_ids = Vec::new();
        if let Some(deps) = tobj.get_array("dependencies") {
            for dv in deps {
                if let Some(did) = dv.as_str()
                    && let Some(dobj) = objects.get(did)
                {
                    if !self.matches_platform_filter(dobj) {
                        continue;
                    }
                    if let Some(target_ref) = dobj.get_str("target") {
                        let dep_isa = objects
                            .get(target_ref)
                            .and_then(|o| o.get_str("isa"))
                            .unwrap_or("");
                        if dep_isa == "PBXAggregateTarget" {
                            let dep_name = objects
                                .get(target_ref)
                                .and_then(|o| o.get_str("name"))
                                .unwrap_or(target_ref);
                            unsupported_inputs.push(UnsupportedInput::new(
                                "aggregate-target",
                                Some(&name),
                                format!("PBXAggregateTarget '{dep_name}'"),
                            ));
                            if !dep_ids.iter().any(|x| x == target_ref) {
                                dep_ids.push(target_ref.to_string());
                            }
                        } else if dep_isa == "PBXLegacyTarget" {
                            let dep_name = objects
                                .get(target_ref)
                                .and_then(|o| o.get_str("name"))
                                .unwrap_or(target_ref);
                            unsupported_inputs.push(UnsupportedInput::new(
                                "legacy-target",
                                Some(&name),
                                format!("PBXLegacyTarget '{dep_name}'"),
                            ));
                            if !dep_ids.iter().any(|x| x == target_ref) {
                                dep_ids.push(target_ref.to_string());
                            }
                        } else if !dep_ids.iter().any(|x| x == target_ref) {
                            dep_ids.push(target_ref.to_string());
                        }
                    } else if let Some(proxy) =
                        dobj.get_str("targetProxy").and_then(|pid| objects.get(pid))
                        && proxy.get_str("containerPortal") != Some(root_object_id)
                    {
                        unsupported_inputs.push(UnsupportedInput::new(
                            "cross-project-reference",
                            Some(&name),
                            format!(
                                "target dependency '{}' in another project",
                                proxy.get_str("remoteInfo").unwrap_or("?")
                            ),
                        ));
                    }
                }
            }
        }
        let build_rules = crate::pbxproj_build::rules::parse_pbx_build_rules(tobj, objects);
        if !build_rules.is_empty() {
            unsupported_inputs.push(UnsupportedInput::new(
                "build-rule",
                Some(&name),
                "PBXBuildRule(s) in buildRules",
            ));
        }

        let target = TargetRef {
            id: tid,
            obj: tobj,
            name: &name,
            product_type: &product_type,
            is_aggregate,
            settings: &settings,
        };
        let (mut inputs, phase_header_dirs) = self.collect_build_phases(
            &target,
            &build_rules,
            infoplist_file.as_deref(),
            SourceFileFilter::from_settings_pure(&settings)
                .ok()
                .flatten(),
            &mut dep_ids,
            unsupported_inputs,
        )?;

        let is_pods_proj = pbxproj_path
            .parent()
            .is_some_and(crate::pbxproj_build::cocoapods::is_pods_xcodeproj_path);
        let mut target_header_dirs = if is_pods_proj {
            // Isolate each Pod target inside `Pods/Pods.xcodeproj` to its own headers,
            // sources, and explicit search paths instead of leaking every other Pod's
            // header directories into `-I`.
            let mut isolated = phase_header_dirs;
            for s in &inputs.files.sources {
                if let Some(parent) = s.path.parent() {
                    isolated.insert(parent.to_path_buf());
                }
            }
            for p in [
                modulemap_file.as_deref(),
                prefix_header.as_deref(),
                bridging_header.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                if let Some(parent) = p.parent() {
                    isolated.insert(parent.to_path_buf());
                }
            }
            isolated
        } else {
            let mut dirs = project_header_dirs.clone();
            dirs.extend(phase_header_dirs);
            dirs
        };
        let sync_skip_files = SyncSkipFiles {
            infoplist: infoplist_file.as_deref(),
            entitlements: code_sign_entitlements.as_deref(),
            prefix_header: prefix_header.as_deref(),
            modulemap_file: modulemap_file.as_deref(),
            bridging_header: bridging_header.as_deref(),
        };
        self.collect_sync_group_members(&target, sync_skip_files, &mut inputs, unsupported_inputs)?;
        for res in &inputs.files.resources {
            let p = match res {
                PbxResourceItem::BundleFile(p) | PbxResourceItem::LocalizedFile { path: p, .. } => {
                    Some(p.as_path())
                }
                _ => None,
            };
            if let Some(p) = p
                && p.is_dir()
            {
                ensure_bundle_resource_confined_to_source_root(
                    p,
                    confine_root,
                    "bundle folder resource",
                )?;
            }
        }
        target_header_dirs.extend(std::mem::take(&mut inputs.files.header_dirs));
        let TargetPhaseInputs {
            intent_codegen,
            swift_package_products,
            files,
            public_headers,
            private_headers,
            project_headers,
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
        } = inputs;

        let mut header_search_dirs: Vec<PathBuf> = target_header_dirs
            .iter()
            .filter(|d| ensure_path_confined_to_source_root(d, confine_root, "header dir").is_ok())
            .cloned()
            .collect();
        for hdr_key in ["HEADER_SEARCH_PATHS", "USER_HEADER_SEARCH_PATHS"] {
            if let Some(raw_hdr_paths) = settings.get(hdr_key) {
                for tok in split_shell_words(&substitute_build_variables(raw_hdr_paths, &settings))
                {
                    if tok != "$(inherited)"
                        && !tok.is_empty()
                        && let Some(rec_root) = push_header_search_path_token_tracked(
                            &tok,
                            source_root,
                            confine_root,
                            &mut header_search_dirs,
                            Some(&mut settings_diagnostics),
                        )?
                        && !recursive_header_roots.contains(&rec_root)
                    {
                        recursive_header_roots.push(rec_root);
                    }
                }
            }
        }

        if let Some(se) = settings.get("SWIFT_EXEC").filter(|s| !s.trim().is_empty()) {
            bail!(
                "disallowed SWIFT_EXEC compiler override in project.pbxproj target '{}': '{se}'",
                name
            );
        }
        for flag_setting_key in [
            "OTHER_CFLAGS",
            "OTHER_CPLUSPLUSFLAGS",
            "OTHER_SWIFT_FLAGS",
            "OTHER_LDFLAGS",
        ] {
            if let Some(raw_flags) = settings.get(flag_setting_key) {
                validate_compiler_flags(&split_shell_words(raw_flags))?;
                let expanded_flags = substitute_build_variables(raw_flags, &settings);
                validate_compiler_flags(&split_shell_words(&expanded_flags))?;
            }
        }

        let mut resolved = ResolvedPbxTarget {
            id: tid.to_string(),
            name,
            product_name,
            module_name,
            product_type,
            bundle_id,
            marketing_version,
            current_project_version,
            deployment_target,
            explicit_deployment_target,
            infoplist_file,
            info_plist_properties: Dictionary::new(),
            generate_infoplist,
            code_sign_entitlements,
            inline_entitlements: None,
            bridging_header,
            public_headers,
            private_headers,
            project_headers,
            prefix_header,
            modulemap_file,
            sources: files.sources,
            header_search_dirs,
            resources: files.resources,
            interface_builder_files: files.interface_builder_files,
            metal_sources: files.metal_sources,
            icon_bundles: files.icon_bundles,
            core_data_models: files.core_data_models,
            core_data_mapping_models: files.core_data_mapping_models,
            intent_definitions: files.intent_definitions,
            ml_models: files.ml_models,
            scn_assets: files.scn_assets,
            sprite_atlases: files.sprite_atlases,
            build_rules,
            extra_build_rule_inputs,
            copy_files,
            legacy_target,
            shell_script_phases,
            xcframeworks,
            system_frameworks,
            weak_system_frameworks,
            system_libraries,
            dependency_target_ids: dep_ids,
            dep_embed_subdirs,
            dep_keep_headers,
            swift_package_products,
            embedded_spm_products,
            embedded_xcframeworks,
            build_settings: settings,
            settings_diagnostics,
        };
        resolved.apply_source_file_name_filters(unsupported_inputs);
        // One generator mode per target. Mixed file attributes require Xcode.
        if !intent_codegen.is_empty() {
            let mut modes = BTreeSet::new();
            for path in &resolved.intent_definitions {
                let mut attrs = intent_codegen
                    .iter()
                    .filter(|(p, _)| p == path)
                    .map(|(_, v)| v.as_str());
                modes.insert(attrs.next());
                modes.extend(attrs.map(Some));
            }
            let settings = &mut resolved.build_settings;
            match (modes.len(), modes.first().copied().flatten()) {
                (0 | 1, None) => (),
                (1, Some("no")) => {
                    settings.insert("INTENTS_CODEGEN_LANGUAGE".into(), "None".into());
                }
                (1, Some(v @ ("public" | "private" | "project"))) => {
                    settings.insert("INTENTS_CODEGEN_VISIBILITY".into(), v.into());
                }
                _ => unsupported_inputs.push(UnsupportedInput::new(
                    "intents",
                    Some(&resolved.name),
                    "mixed or unknown intent definition code generation attributes",
                )),
            }
        }
        Ok(Some(resolved))
    }
}
