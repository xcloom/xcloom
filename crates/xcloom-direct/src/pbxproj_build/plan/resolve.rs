//! Whole-project resolution pass of `PbxProject` parsing: group paths, Swift package
//! references, project settings, and synchronized-folder exception index, then one
//! `ProjectIndex::resolve_target` call per target.

use super::target::ProjectIndex;
use super::{
    collect_config_list_names_ref, collect_pbx_file_tree, discover_local_spm_packages_in_sync_root,
    ensure_path_confined_to_source_root, find_enclosing_git_root, resolve_config_list_ref,
    resolve_pbx_node_path, resolve_relative_to_root, PbxDictRef, PbxFileTree, PbxProject,
    PbxRemoteSwiftPackageRef, PbxValueRef,
};
use crate::spm_macros::{dir_has_any_spm_manifest, spm_package_identity_from_url};
use crate::unsupported::UnsupportedInput;
use crate::xcconfig::{SettingsStack, XcconfigContext};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

impl PbxProject {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn parse_root_for_platform_inner<'a>(
        root: &'a PbxValueRef<'a>,
        source_root: &Path,
        confine_root: &Path,
        pbxproj_path: &Path,
        configuration: &str,
        platform: ApplePlatform,
        sdk_version: Option<&str>,
        extra_build_settings: &BTreeMap<String, String>,
        allow_git_root_widen: bool,
    ) -> Result<Self> {
        let root_dict = root
            .as_dict()
            .ok_or_else(|| anyhow::anyhow!("project.pbxproj root is not a dictionary"))?;
        let objects = root_dict
            .get("objects")
            .and_then(|v| v.as_dict())
            .ok_or_else(|| anyhow::anyhow!("project.pbxproj missing 'objects' dictionary"))?;
        let root_object_id = root_dict
            .get("rootObject")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("project.pbxproj missing 'rootObject'"))?;
        let project_obj = objects
            .get(root_object_id)
            .ok_or_else(|| anyhow::anyhow!("rootObject '{root_object_id}' not found in objects"))?;

        // 1. Walk PBXGroup / PBXVariantGroup / PBXFileSystemSynchronizedRootGroup hierarchy to resolve paths.
        let PbxFileTree {
            file_paths,
            variant_groups,
            sync_group_dirs,
        } = collect_pbx_file_tree(objects, project_obj, source_root, true);

        // Collect all directories containing `.h` / `.hpp` headers in the project for C/ObjC `-I` search paths.
        let mut project_header_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        for p in file_paths.values() {
            if let Some(ext) = p.extension().and_then(|s| s.to_str())
                && matches!(ext, "h" | "hpp" | "hxx")
                && let Some(parent) = p.parent()
            {
                project_header_dirs.insert(parent.to_path_buf());
            }
        }

        let xcconfig_ctx = XcconfigContext::for_platform(platform, configuration, sdk_version);

        // 1b. Discover `XCLocalSwiftPackageReference` & `XCRemoteSwiftPackageReference` packages declared in the project.
        // Monorepo subprojects (e.g. `firefox-ios/focus-ios/Blockzilla.xcodeproj` referencing
        // `../MozillaRustComponents` or `../BrowserKit`) may reference sibling local SwiftPM
        // packages via parent-relative `../` paths when parsed in default (non-confined) mode,
        // confined strictly within the enclosing non-symlink git repository root.
        // When an explicit security `confine_root` is passed (`!allow_git_root_widen`), NEVER
        // widen past `confine_root` even if an ancestor directory happens to contain `.git`.
        let local_spm_confine_root = if allow_git_root_widen {
            find_enclosing_git_root(confine_root).unwrap_or_else(|| confine_root.to_path_buf())
        } else {
            confine_root.to_path_buf()
        };
        let mut local_pkg_by_id: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut local_spm_packages: Vec<PathBuf> = Vec::new();
        let mut remote_pkg_by_id: BTreeMap<String, PbxRemoteSwiftPackageRef> = BTreeMap::new();
        let mut remote_spm_packages: Vec<PbxRemoteSwiftPackageRef> = Vec::new();

        let mut register_pkg_obj = |pid: &str, pobj: &PbxValueRef<'_>| -> Result<()> {
            match pobj.get_str("isa") {
                Some("XCLocalSwiftPackageReference") => {
                    if local_pkg_by_id.contains_key(pid) {
                        return Ok(());
                    }
                    if let Some(rel) = pobj
                        .get_str("relativePath")
                        .or_else(|| pobj.get_str("path"))
                    {
                        let pkg_dir = resolve_relative_to_root(source_root, rel);
                        ensure_path_confined_to_source_root(
                            &pkg_dir,
                            &local_spm_confine_root,
                            "XCLocalSwiftPackageReference",
                        )?;
                        local_pkg_by_id.insert(pid.to_string(), pkg_dir.clone());
                        if !local_spm_packages.contains(&pkg_dir) {
                            local_spm_packages.push(pkg_dir);
                        }
                    }
                }
                Some("XCRemoteSwiftPackageReference") => {
                    if remote_pkg_by_id.contains_key(pid) {
                        return Ok(());
                    }
                    if let Some(url) = pobj
                        .get_str("repositoryURL")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let identity = spm_package_identity_from_url(url);
                        let rref = PbxRemoteSwiftPackageRef {
                            id: pid.to_string(),
                            repository_url: url.to_string(),
                            identity,
                        };
                        remote_pkg_by_id.insert(pid.to_string(), rref.clone());
                        if !remote_spm_packages
                            .iter()
                            .any(|x| x.repository_url == rref.repository_url)
                        {
                            remote_spm_packages.push(rref);
                        }
                    }
                }
                _ => {}
            }
            Ok(())
        };

        if let Some(pkg_refs) = project_obj.get_array("packageReferences") {
            for pv in pkg_refs {
                if let Some(pid) = pv.as_str()
                    && let Some(pobj) = objects.get(pid)
                {
                    register_pkg_obj(pid, pobj)?;
                }
            }
        }
        // Fallback: also catch any `XCLocalSwiftPackageReference` / `XCRemoteSwiftPackageReference` in `objects`.
        let sorted_objects = objects.iter_sorted();
        for &(oid, obj) in &sorted_objects {
            register_pkg_obj(oid, obj)?;
        }
        // Also discover local SwiftPM packages added as `PBXFileReference` folders (like Apple's
        // Food Truck referencing `FoodTruckKit` with `lastKnownFileType = wrapper`).
        for fp in file_paths.values() {
            if fp.is_dir()
                && dir_has_any_spm_manifest(fp)
                && ensure_path_confined_to_source_root(
                    fp,
                    &local_spm_confine_root,
                    "local SwiftPM fileRef",
                )
                .is_ok()
                && !local_spm_packages.contains(fp)
            {
                local_spm_packages.push(fp.clone());
            }
        }
        // Xcode 16 `PBXFileSystemSynchronizedRootGroup` local SwiftPM package discovery (e.g.
        // NetNewsWire's synchronized `Modules` folder containing `Modules/Account/Package.swift`).
        let mut sync_group_roots: Vec<PathBuf> = Vec::new();
        for dir in sync_group_dirs.values() {
            if ensure_path_confined_to_source_root(
                dir,
                confine_root,
                "PBXFileSystemSynchronizedRootGroup",
            )
            .is_ok()
                && !sync_group_roots.contains(dir)
            {
                sync_group_roots.push(dir.clone());
            }
        }
        for obj in objects.values() {
            if obj.get_str("isa") == Some("PBXFileSystemSynchronizedRootGroup")
                && let Some(p) = obj.get_str("path").filter(|s| !s.is_empty())
            {
                let dir = resolve_pbx_node_path(source_root, source_root, obj, p);
                if ensure_path_confined_to_source_root(
                    &dir,
                    confine_root,
                    "PBXFileSystemSynchronizedRootGroup",
                )
                .is_ok()
                    && !sync_group_roots.contains(&dir)
                {
                    sync_group_roots.push(dir);
                }
            }
        }
        sync_group_roots.sort();
        for sroot in &sync_group_roots {
            discover_local_spm_packages_in_sync_root(
                sroot,
                confine_root,
                0,
                &mut local_spm_packages,
            );
        }

        // 2. Project-level assignments (level 1: project .xcconfig, level 2: project
        // buildSettings), kept unevaluated: Xcode evaluates them per target (`$(TARGET_NAME)`,
        // a target's `PRODUCT_NAME`, ...), see `SettingsStack`.
        let mut proj_stack = SettingsStack::new();
        let mut available_configurations: Vec<String> = Vec::new();
        if let Some(cid) = project_obj.get_str("buildConfigurationList") {
            for cname in collect_config_list_names_ref(objects, cid) {
                if !available_configurations.contains(&cname) {
                    available_configurations.push(cname);
                }
            }
            resolve_config_list_ref(
                objects,
                cid,
                configuration,
                &file_paths,
                &sync_group_dirs,
                confine_root,
                &mut proj_stack,
            )?;
            // Project-level missing `baseConfigurationReference` `.xcconfig` fails the build
            // immediately (matching Xcode 27.2).
            if let Some(m) = proj_stack.missing_base_xcconfigs().first() {
                anyhow::bail!("{}", m.format_message());
            }
        }

        // Map productReference -> target_id so PBXFrameworksBuildPhase library links also imply target deps.
        let mut product_ref_to_target: BTreeMap<String, String> = BTreeMap::new();
        if let Some(target_ids) = project_obj.get_array("targets") {
            for tid_val in target_ids {
                if let Some(tid) = tid_val.as_str()
                    && let Some(tobj) = objects.get(tid)
                    && let Some(pref) = tobj.get_str("productReference")
                {
                    product_ref_to_target.insert(pref.to_string(), tid.to_string());
                }
            }
        }

        let mut unsupported_inputs: Vec<UnsupportedInput> = Vec::new();
        let mut recursive_header_roots: Vec<PathBuf> = Vec::new();
        let podfile_path = source_root.join("Podfile");
        let has_pods_xcodeproj = source_root.join("Pods").join("Pods.xcodeproj").is_dir();
        if podfile_path.is_file() || has_pods_xcodeproj {
            let pbx_integrates = pbx_objects_integrate_cocoapods(objects);
            let proj_stem = pbxproj_path
                .parent()
                .and_then(|p| p.file_stem())
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let is_pure_spm_without_pods = !has_pods_xcodeproj
                && (!local_spm_packages.is_empty() || !remote_spm_packages.is_empty());
            if !xcloom_core::pbxproj_cocoapods::xcodeproj_exempt_from_sibling_podfile(
                proj_stem,
                pbx_integrates,
                is_pure_spm_without_pods,
                podfile_path.is_file().then_some(podfile_path.as_path()),
            ) {
                unsupported_inputs.push(UnsupportedInput::new(
                    "cocoapods",
                    None,
                    "Podfile / Pods/Pods.xcodeproj",
                ));
            }
        }

        // Pre-index Xcode 16+ synchronized root group exception sets across all
        // `PBXFileSystemSynchronizedRootGroup` objects:
        // - `PBXFileSystemSynchronizedBuildFileExceptionSet` by `target` id (exclusions on owned
        //   groups and inverse inclusions on non-owned groups)
        // - `PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet` by `buildPhase` id
        //   (explicit inclusions into a specific build phase, overriding target-level exclusions
        //   on owned groups and including from non-owned groups as well).
        let mut sync_exceptions_by_target: BTreeMap<
            String,
            Vec<(String, PathBuf, &'a PbxValueRef<'a>)>,
        > = BTreeMap::new();
        let mut sync_phase_exceptions_by_phase: BTreeMap<
            String,
            Vec<(String, PathBuf, &'a PbxValueRef<'a>)>,
        > = BTreeMap::new();
        for &(sid, sobj) in &sorted_objects {
            if sobj.get_str("isa") != Some("PBXFileSystemSynchronizedRootGroup") {
                continue;
            }
            let sync_dir = sync_group_dirs.get(sid).cloned().or_else(|| {
                sobj.get_str("path")
                    .map(|p| resolve_pbx_node_path(source_root, source_root, sobj, p))
            });
            let Some(dir) = sync_dir else {
                continue;
            };
            if let Some(exc_ids) = sobj.get_array("exceptions") {
                for ev in exc_ids {
                    let Some(eid) = ev.as_str() else {
                        continue;
                    };
                    let Some(eobj) = objects.get(eid) else {
                        continue;
                    };
                    match eobj.get_str("isa") {
                        Some("PBXFileSystemSynchronizedBuildFileExceptionSet") => {
                            if let Some(target_id) = eobj.get_str("target") {
                                sync_exceptions_by_target
                                    .entry(target_id.to_string())
                                    .or_default()
                                    .push((sid.to_string(), dir.clone(), eobj));
                            }
                        }
                        Some("PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet") => {
                            if let Some(phase_id) = eobj.get_str("buildPhase") {
                                sync_phase_exceptions_by_phase
                                    .entry(phase_id.to_string())
                                    .or_default()
                                    .push((sid.to_string(), dir.clone(), eobj));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        // 3. Resolve each PBXNativeTarget and PBXAggregateTarget
        let target_attributes = project_obj
            .as_dict()
            .and_then(|d| d.get("attributes"))
            .and_then(PbxValueRef::as_dict)
            .and_then(|a| a.get("TargetAttributes"))
            .and_then(PbxValueRef::as_dict);
        let mut test_target_ids: BTreeMap<String, String> = BTreeMap::new();
        if let Some(ta) = target_attributes {
            for (tid, entry) in ta.iter_sorted() {
                if let Some(host_id) = entry
                    .get_str("TestTargetID")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    test_target_ids.insert(tid.to_string(), host_id.to_string());
                }
            }
        }
        let index = ProjectIndex {
            objects,
            project_obj,
            root_object_id,
            source_root,
            confine_root,
            pbxproj_path,
            configuration,
            platform,
            extra_build_settings,
            xcconfig_ctx: &xcconfig_ctx,
            file_paths: &file_paths,
            variant_groups: &variant_groups,
            sync_group_dirs: &sync_group_dirs,
            project_header_dirs: &project_header_dirs,
            local_pkg_by_id: &local_pkg_by_id,
            remote_pkg_by_id: &remote_pkg_by_id,
            proj_stack: &proj_stack,
            product_ref_to_target: &product_ref_to_target,
            sync_exceptions_by_target: &sync_exceptions_by_target,
            sync_phase_exceptions_by_phase: &sync_phase_exceptions_by_phase,
            target_attributes,
        };
        let mut targets = Vec::new();
        if let Some(target_ids) = project_obj.get_array("targets") {
            for tid_val in target_ids {
                let Some(tid) = tid_val.as_str() else {
                    continue;
                };
                let Some(tobj) = objects.get(tid) else {
                    continue;
                };
                if let Some(target) = index.resolve_target(
                    tid,
                    tobj,
                    &mut available_configurations,
                    &mut unsupported_inputs,
                    &mut recursive_header_roots,
                )? {
                    // Target-level missing `baseConfigurationReference` `.xcconfig` is scoped
                    // strictly to that target so unrelated targets in the same project/workspace
                    // continue to build (matching Xcode 27.2), while building that target fails
                    // closed.
                    for diag in &target.settings_diagnostics {
                        if diag.starts_with(crate::xcconfig::MISSING_BASE_XCCONFIG_PREFIX) {
                            unsupported_inputs.push(UnsupportedInput::new(
                                "missing-xcconfig",
                                Some(&target.name),
                                diag.clone(),
                            ));
                        }
                    }
                    targets.push(target);
                }
            }
        }

        recursive_header_roots.sort();
        Ok(Self {
            source_root: source_root.to_path_buf(),
            pbxproj_path: pbxproj_path.to_path_buf(),
            local_spm_packages,
            remote_spm_packages,
            targets,
            unsupported_inputs,
            sync_group_roots,
            recursive_header_roots,
            cocoapods_pods_root: None,
            available_configurations,
            test_target_ids,
        })
    }
}

/// Detect active CocoaPods integration directly on the already-parsed `.pbxproj` `objects` table
/// using the canonical predicates from [`xcloom_core::pbxproj_cocoapods`] (zero duplicate disk
/// reads or parses).
fn pbx_objects_integrate_cocoapods(objects: &PbxDictRef<'_>) -> bool {
    use xcloom_core::pbxproj_cocoapods::{
        is_cocoapods_product_path, is_cocoapods_script_phase_name, is_cocoapods_setting_name,
        is_cocoapods_setting_value, is_cocoapods_xcconfig_path,
    };

    let mut pod_xcconfig_ids: BTreeSet<&str> = BTreeSet::new();
    let mut pod_product_ids: BTreeSet<&str> = BTreeSet::new();
    for (id, obj) in objects {
        if obj.get_str("isa") == Some("PBXFileReference") {
            let name = obj.get_str("name").unwrap_or("");
            let path = obj.get_str("path").unwrap_or("");
            if is_cocoapods_xcconfig_path(name) || is_cocoapods_xcconfig_path(path) {
                pod_xcconfig_ids.insert(id);
            }
            if is_cocoapods_product_path(name) || is_cocoapods_product_path(path) {
                pod_product_ids.insert(id);
            }
        }
    }

    for (_, obj) in objects {
        match obj.get_str("isa") {
            Some("XCBuildConfiguration") => {
                if let Some(bref) = obj.get_str("baseConfigurationReference")
                    && pod_xcconfig_ids.contains(bref)
                {
                    return true;
                }
                if let Some(rel) = obj.get_str("baseConfigurationReferenceRelativePath")
                    && is_cocoapods_xcconfig_path(rel)
                {
                    return true;
                }
                if let Some(bs) = obj
                    .as_dict()
                    .and_then(|d| d.get("buildSettings"))
                    .and_then(PbxValueRef::as_dict)
                {
                    for (k, v) in bs {
                        if is_cocoapods_setting_name(k) {
                            return true;
                        }
                        if let Some(sv) = v.as_str()
                            && is_cocoapods_setting_value(sv)
                        {
                            return true;
                        }
                        if let Some(arr) = v.as_array()
                            && arr
                                .iter()
                                .filter_map(PbxValueRef::as_str)
                                .any(is_cocoapods_setting_value)
                        {
                            return true;
                        }
                    }
                }
            }
            Some("PBXShellScriptBuildPhase") => {
                if obj
                    .get_str("name")
                    .is_some_and(is_cocoapods_script_phase_name)
                {
                    return true;
                }
            }
            Some("PBXBuildFile") => {
                if let Some(fref) = obj.get_str("fileRef")
                    && pod_product_ids.contains(fref)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}
