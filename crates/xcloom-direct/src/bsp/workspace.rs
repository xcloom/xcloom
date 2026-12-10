//! BSP workspace loading, multi-platform `.pbxproj` detection, live source discovery,
//! watch snapshots, and `buildTarget/outputPaths` resolution.

use super::{
    path_to_file_uri, target_uri_for, BspTargetPlatform, BspTargetRecord, LoadedBspWorkspace,
    WatchSnapshot,
};
use crate::direct_macos::{DirectHotIndex, DirectHotTargetEntry};
use crate::pbxproj_build::{
    detect_project_kind, parse_local_spm_package_manifest, parse_openstep_pbxproj_ref,
    parse_xcodeproj_with_subprojects_graph, parse_xcworkspace_project_graph, split_shell_words,
    LinuxProjectKind, PbxDictRef, PbxProject, PbxSourceFile, PbxValueRef, ResolvedPbxTarget,
    SourceLanguage,
};
use crate::xcodegen::parse_xcodegen_file;
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::{is_ignored_workspace_dir, ApplePlatform, XCLoomRepoConfig};

fn detect_platform_from_raw_settings(
    sdkroot: Option<&str>,
    supported_platforms: Option<&str>,
) -> Option<BspTargetPlatform> {
    if let Some(sdk) = sdkroot
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "auto")
    {
        if sdk.contains("macos") {
            return Some(BspTargetPlatform::MacOs);
        }
        if sdk.contains("watch") {
            return Some(BspTargetPlatform::WatchOsSimulator);
        }
        if sdk.contains("appletv") || sdk.contains("tvos") {
            return Some(BspTargetPlatform::TvOsSimulator);
        }
        if sdk.contains("xros") || sdk.contains("vision") {
            return Some(BspTargetPlatform::VisionOsSimulator);
        }
        if sdk.contains("iphone") {
            return Some(BspTargetPlatform::IosSimulator);
        }
    }
    if let Some(sp) = supported_platforms
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        let has_ios = sp.contains("iphonesimulator") || sp.contains("iphoneos");
        let has_mac = sp.contains("macosx");
        let has_watch = sp.contains("watchsimulator") || sp.contains("watchos");
        let has_tv = sp.contains("appletvsimulator") || sp.contains("appletvos");
        let has_xr = sp.contains("xrsimulator") || sp.contains("xros");
        if has_ios {
            return Some(BspTargetPlatform::IosSimulator);
        }
        if has_mac {
            return Some(BspTargetPlatform::MacOs);
        }
        if has_watch {
            return Some(BspTargetPlatform::WatchOsSimulator);
        }
        if has_tv {
            return Some(BspTargetPlatform::TvOsSimulator);
        }
        if has_xr {
            return Some(BspTargetPlatform::VisionOsSimulator);
        }
    }
    None
}

fn detect_platform_from_deployment_keys(
    settings: &BTreeMap<String, String>,
) -> Option<BspTargetPlatform> {
    let has = |k: &str| settings.get(k).is_some_and(|v| !v.trim().is_empty());
    let mut found: Vec<BspTargetPlatform> = Vec::new();
    if has("MACOSX_DEPLOYMENT_TARGET") {
        found.push(BspTargetPlatform::MacOs);
    }
    if has("WATCHOS_DEPLOYMENT_TARGET") {
        found.push(BspTargetPlatform::WatchOsSimulator);
    }
    if has("TVOS_DEPLOYMENT_TARGET") {
        found.push(BspTargetPlatform::TvOsSimulator);
    }
    if has("XROS_DEPLOYMENT_TARGET") {
        found.push(BspTargetPlatform::VisionOsSimulator);
    }
    if has("IPHONEOS_DEPLOYMENT_TARGET") {
        found.push(BspTargetPlatform::IosSimulator);
    }
    if found.len() == 1 {
        Some(found[0])
    } else {
        None
    }
}

fn detect_target_platform(
    target: &ResolvedPbxTarget,
    fallback: BspTargetPlatform,
) -> BspTargetPlatform {
    detect_platform_from_raw_settings(
        target.build_settings.get("SDKROOT").map(String::as_str),
        target
            .build_settings
            .get("SUPPORTED_PLATFORMS")
            .map(String::as_str),
    )
    .or_else(|| detect_platform_from_deployment_keys(&target.build_settings))
    .unwrap_or(fallback)
}

fn pbx_value_to_setting_string(val: &PbxValueRef<'_>) -> Option<String> {
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    if let Some(items) = val.as_array() {
        let joined: Vec<&str> = items
            .iter()
            .filter_map(PbxValueRef::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        return (!joined.is_empty()).then(|| joined.join(" "));
    }
    None
}

fn extract_pbx_config_settings<'a>(
    objects: &'a PbxDictRef<'a>,
    config_list_id: &str,
) -> Option<&'a PbxDictRef<'a>> {
    let cl = objects.get(config_list_id)?;
    let cfg_ids = cl.get_array("buildConfigurations")?;
    let default_name = cl.get_str("defaultConfigurationName");
    let mut chosen: Option<&PbxValueRef<'a>> = None;
    for cid in cfg_ids {
        let Some(id_str) = cid.as_str() else {
            continue;
        };
        let Some(cfg) = objects.get(id_str) else {
            continue;
        };
        let name = cfg.get_str("name").unwrap_or("");
        if name.eq_ignore_ascii_case("Debug") {
            chosen = Some(cfg);
            break;
        }
        if default_name.is_some_and(|dn| dn == name) || chosen.is_none() {
            chosen = Some(cfg);
        }
    }
    chosen?
        .as_dict()
        .and_then(|d| d.get("buildSettings"))
        .and_then(PbxValueRef::as_dict)
}

fn detect_xcodeproj_platforms_before_parse(
    xp_dir: &Path,
    confine: &Path,
    fallback: BspTargetPlatform,
) -> Vec<BspTargetPlatform> {
    let pbxproj_path = if xp_dir.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
        xp_dir.to_path_buf()
    } else {
        xp_dir.join("project.pbxproj")
    };
    let Ok(raw_bytes) = xcloom_core::fs_safe::read_bounded_regular_bytes(
        &pbxproj_path,
        crate::pbxproj_build::MAX_PBXPROJ_BYTES as u64,
        Some(confine),
    ) else {
        return vec![fallback];
    };
    let Ok(raw) = String::from_utf8(raw_bytes) else {
        return vec![fallback];
    };
    let Ok(root_val) = parse_openstep_pbxproj_ref(&raw) else {
        return vec![fallback];
    };
    let Some(root_dict) = root_val.as_dict() else {
        return vec![fallback];
    };
    let Some(objects) = root_dict.get("objects").and_then(PbxValueRef::as_dict) else {
        return vec![fallback];
    };
    let Some(root_id) = root_dict.get("rootObject").and_then(PbxValueRef::as_str) else {
        return vec![fallback];
    };
    let Some(proj_obj) = objects.get(root_id) else {
        return vec![fallback];
    };

    let proj_bs = proj_obj
        .get_str("buildConfigurationList")
        .and_then(|cid| extract_pbx_config_settings(objects, cid));
    let proj_sdk = proj_bs
        .and_then(|bs| bs.get("SDKROOT"))
        .and_then(pbx_value_to_setting_string);
    let proj_sp = proj_bs
        .and_then(|bs| bs.get("SUPPORTED_PLATFORMS"))
        .and_then(pbx_value_to_setting_string);

    let mut detected: Vec<BspTargetPlatform> = Vec::new();
    if let Some(target_ids) = proj_obj.get_array("targets") {
        for tid_val in target_ids {
            let Some(tid) = tid_val.as_str() else {
                continue;
            };
            let Some(tobj) = objects.get(tid) else {
                continue;
            };
            if tobj.get_str("isa") != Some("PBXNativeTarget") {
                continue;
            }
            let tbs = tobj
                .get_str("buildConfigurationList")
                .and_then(|cid| extract_pbx_config_settings(objects, cid));
            let t_sdk = tbs
                .and_then(|bs| bs.get("SDKROOT"))
                .and_then(pbx_value_to_setting_string)
                .or_else(|| proj_sdk.clone());
            let t_sp = tbs
                .and_then(|bs| bs.get("SUPPORTED_PLATFORMS"))
                .and_then(pbx_value_to_setting_string)
                .or_else(|| proj_sp.clone());
            if let Some(plat) = detect_platform_from_raw_settings(t_sdk.as_deref(), t_sp.as_deref())
                && !detected.contains(&plat)
            {
                detected.push(plat);
            }
        }
    }
    if detected.is_empty() {
        if let Some(plat) =
            detect_platform_from_raw_settings(proj_sdk.as_deref(), proj_sp.as_deref())
        {
            detected.push(plat);
        } else {
            detected.push(fallback);
        }
    }
    detected
}

fn parse_xcodeproj_multiplatform_confined(
    xp_dir: &Path,
    confine: &Path,
    fallback: BspTargetPlatform,
) -> Result<PbxProject> {
    let bsp_platforms = detect_xcodeproj_platforms_before_parse(xp_dir, confine, fallback);
    let mut apple_platforms: Vec<ApplePlatform> = Vec::new();
    for bp in &bsp_platforms {
        let ap = bp.as_apple_platform();
        if !apple_platforms.contains(&ap) {
            apple_platforms.push(ap);
        }
    }
    let primary_apple = apple_platforms
        .first()
        .copied()
        .unwrap_or_else(|| fallback.as_apple_platform());
    let mut proj = PbxProject::parse_xcodeproj_for_platform_confined(
        xp_dir,
        "Debug",
        primary_apple,
        None,
        &BTreeMap::new(),
        confine,
    )?;

    if apple_platforms.len() > 1 {
        for &other_apple in &apple_platforms[1..] {
            if let Ok(other_proj) = PbxProject::parse_xcodeproj_for_platform_confined(
                xp_dir,
                "Debug",
                other_apple,
                None,
                &BTreeMap::new(),
                confine,
            ) {
                for target in &mut proj.targets {
                    if detect_target_platform(target, fallback).as_apple_platform() == other_apple
                        && let Some(rep) = other_proj.targets.iter().find(|ot| ot.id == target.id)
                    {
                        *target = rep.clone();
                    }
                }
            }
        }
    }
    Ok(proj)
}

fn target_min_os_for_platform(target: &ResolvedPbxTarget, platform: BspTargetPlatform) -> String {
    let key = match platform {
        BspTargetPlatform::MacOs => "MACOSX_DEPLOYMENT_TARGET",
        BspTargetPlatform::WatchOs | BspTargetPlatform::WatchOsSimulator => {
            "WATCHOS_DEPLOYMENT_TARGET"
        }
        BspTargetPlatform::TvOs | BspTargetPlatform::TvOsSimulator => "TVOS_DEPLOYMENT_TARGET",
        BspTargetPlatform::VisionOs | BspTargetPlatform::VisionOsSimulator => {
            "XROS_DEPLOYMENT_TARGET"
        }
        BspTargetPlatform::Ios | BspTargetPlatform::IosSimulator => "IPHONEOS_DEPLOYMENT_TARGET",
    };
    if let Some(v) = target
        .build_settings
        .get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return v.to_string();
    }
    if !target.deployment_target.trim().is_empty() {
        return target.deployment_target.trim().to_string();
    }
    match platform {
        BspTargetPlatform::MacOs => "14.0".to_string(),
        BspTargetPlatform::WatchOs | BspTargetPlatform::WatchOsSimulator => "10.0".to_string(),
        BspTargetPlatform::TvOs | BspTargetPlatform::TvOsSimulator => "17.0".to_string(),
        BspTargetPlatform::VisionOs | BspTargetPlatform::VisionOsSimulator => "1.0".to_string(),
        BspTargetPlatform::Ios | BspTargetPlatform::IosSimulator => "17.0".to_string(),
    }
}

fn load_hot_index(work_dir: &Path) -> Option<DirectHotIndex> {
    let hot_path = work_dir.join("hot-index.json");
    let raw = fs::read_to_string(hot_path).ok()?;
    serde_json::from_str::<DirectHotIndex>(&raw).ok()
}

fn match_hot_entry(
    hot_index: Option<&DirectHotIndex>,
    display_name: &str,
    module_name: &str,
    is_spm: bool,
) -> Option<DirectHotTargetEntry> {
    let idx = hot_index?;
    idx.targets
        .iter()
        .find(|e| e.target_name == display_name && e.is_local_spm == is_spm)
        .or_else(|| {
            idx.targets
                .iter()
                .find(|e| e.module_name == module_name && e.is_local_spm == is_spm)
        })
        .or_else(|| {
            idx.targets
                .iter()
                .find(|e| e.target_name == display_name || e.module_name == module_name)
        })
        .cloned()
}

fn collect_work_dir_spm_module_dirs(work_dir: &Path, out: &mut Vec<PathBuf>) {
    for sub in ["local-spm", "spm-direct"] {
        let dir = work_dir.join(sub);
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_dir() {
                continue;
            }
            let sm = p.join("swiftmod");
            if sm.is_dir() && !out.contains(&sm) {
                out.push(sm);
            }
            // Handle config-scoped subdirs like `spm-direct/Debug-iphonesimulator/<Mod>/swiftmod`.
            if let Ok(inner_rd) = fs::read_dir(&p) {
                for inner in inner_rd.flatten() {
                    let ism = inner.path().join("swiftmod");
                    if ism.is_dir() && !out.contains(&ism) {
                        out.push(ism);
                    }
                }
            }
        }
    }
}

pub(super) fn load_bsp_workspace(root: &Path, work_dir: &Path) -> LoadedBspWorkspace {
    let mut watched_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut watched_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    watched_files.insert(work_dir.join("hot-index.json"));
    watched_files.insert(root.join(".xcloom.json"));

    let hot_index = load_hot_index(work_dir);
    let repo_cfg_platform = XCLoomRepoConfig::load_optional(root)
        .ok()
        .flatten()
        .and_then(|c| BspTargetPlatform::parse(&c.platform));
    let hot_default_platform = hot_index
        .as_ref()
        .and_then(|i| BspTargetPlatform::parse(&i.default_platform));
    let fallback_platform = repo_cfg_platform
        .or(hot_default_platform)
        .unwrap_or(BspTargetPlatform::IosSimulator);

    let Ok((kind, resolved_path)) = detect_project_kind(root, LinuxProjectKind::Auto) else {
        return LoadedBspWorkspace {
            targets: Vec::new(),
            hot_index,
            watched_files,
            watched_dirs,
        };
    };

    let mut out: Vec<BspTargetRecord> = Vec::new();
    let mut local_spm_dirs: Vec<PathBuf> = Vec::new();

    match kind {
        LinuxProjectKind::XcWorkspace => {
            watched_files.insert(resolved_path.join("contents.xcworkspacedata"));
            let mut seen_pbx = BTreeSet::new();
            if let Ok(ws) = parse_xcworkspace_project_graph(
                &resolved_path,
                Some(root),
                None,
                |xp_dir, confine| {
                    let pbx =
                        if xp_dir.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                            xp_dir.to_path_buf()
                        } else {
                            xp_dir.join("project.pbxproj")
                        };
                    seen_pbx.insert(pbx);
                    parse_xcodeproj_multiplatform_confined(xp_dir, confine, fallback_platform)
                },
            ) {
                watched_files.extend(seen_pbx);
                local_spm_dirs.extend(ws.merged_project.local_spm_packages.clone());
                collect_pbx_project_targets(
                    &ws.merged_project,
                    work_dir,
                    fallback_platform,
                    hot_index.as_ref(),
                    &mut out,
                );
            }
        }
        LinuxProjectKind::XcodeProj => {
            let pbx =
                if resolved_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                    resolved_path.clone()
                } else {
                    resolved_path.join("project.pbxproj")
                };
            watched_files.insert(pbx);
            let mut seen_pbx = BTreeSet::new();
            if let Ok(proj) = parse_xcodeproj_with_subprojects_graph(
                &resolved_path,
                Some(root),
                |xp_dir, confine| {
                    let sub_pbx =
                        if xp_dir.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                            xp_dir.to_path_buf()
                        } else {
                            xp_dir.join("project.pbxproj")
                        };
                    seen_pbx.insert(sub_pbx);
                    parse_xcodeproj_multiplatform_confined(xp_dir, confine, fallback_platform)
                },
            ) {
                watched_files.extend(seen_pbx);
                local_spm_dirs.extend(proj.local_spm_packages.clone());
                collect_pbx_project_targets(
                    &proj,
                    work_dir,
                    fallback_platform,
                    hot_index.as_ref(),
                    &mut out,
                );
            }
        }
        LinuxProjectKind::XcodeGen => {
            watched_files.insert(resolved_path.clone());
            if let Ok(proj) = parse_xcodegen_file(&resolved_path, "Debug", None) {
                local_spm_dirs.extend(proj.local_spm_packages.clone());
                collect_pbx_project_targets(
                    &proj,
                    work_dir,
                    fallback_platform,
                    hot_index.as_ref(),
                    &mut out,
                );
            }
        }
        LinuxProjectKind::SwiftPackage => {
            let pkg_dir = if resolved_path.is_file() {
                resolved_path.parent().unwrap_or(root).to_path_buf()
            } else {
                resolved_path
            };
            local_spm_dirs.push(pkg_dir);
        }
        LinuxProjectKind::Auto => {}
    }

    // Parse any local SwiftPM packages (standalone or referenced by `.xcodeproj` / `.xcworkspace`).
    let mut seen_pkg_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for pkg_dir in local_spm_dirs {
        let canon_pkg = fs::canonicalize(&pkg_dir).unwrap_or(pkg_dir);
        if !seen_pkg_dirs.insert(canon_pkg.clone()) || !canon_pkg.is_dir() {
            continue;
        }
        watched_files.insert(canon_pkg.join("Package.swift"));
        let confine = if canon_pkg.starts_with(root) {
            root
        } else {
            canon_pkg.as_path()
        };
        if let Ok(manifest) = parse_local_spm_package_manifest(&canon_pkg, confine, None) {
            let default_platform = out
                .first()
                .map(|t| t.platform)
                .or(repo_cfg_platform)
                .or(hot_default_platform)
                .unwrap_or(BspTargetPlatform::MacOs);
            let default_min_os = out
                .first()
                .map(|t| t.min_os.clone())
                .unwrap_or_else(|| "14.0".to_string());
            for spm_t in manifest.targets {
                let uri =
                    target_uri_for("spm", &format!("{}/{}", manifest.package_name, spm_t.name));
                let dep_uris: Vec<String> = spm_t
                    .dependencies
                    .iter()
                    .map(|d| target_uri_for("spm", &format!("{}/{}", manifest.package_name, d)))
                    .collect();
                let mut hdr_dirs = spm_t.header_search_dirs.clone();
                if let Some(ref pub_hdr) = spm_t.public_headers_dir
                    && !hdr_dirs.contains(pub_hdr)
                {
                    hdr_dirs.push(pub_hdr.clone());
                }
                let mut dep_mod_dirs = Vec::new();
                collect_work_dir_spm_module_dirs(work_dir, &mut dep_mod_dirs);

                let hot_entry =
                    match_hot_entry(hot_index.as_ref(), &spm_t.name, &spm_t.module_name, true);
                let mut generated_sources: Vec<PathBuf> = Vec::new();
                let mut src_dirs: Vec<PathBuf> = Vec::new();
                if spm_t.target_dir.is_dir() {
                    src_dirs.push(
                        fs::canonicalize(&spm_t.target_dir)
                            .unwrap_or_else(|_| spm_t.target_dir.clone()),
                    );
                }
                for s in &spm_t.sources {
                    if let Some(p) = s.path.parent() {
                        let cp = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
                        if !src_dirs.contains(&cp) {
                            src_dirs.push(cp);
                        }
                    }
                }
                if let Some(ref he) = hot_entry {
                    for gp in &he.extra_generated_swift {
                        if gp.is_file() && !generated_sources.contains(gp) {
                            generated_sources.push(gp.clone());
                        }
                    }
                    for sd in &he.target_source_dirs {
                        let cp = fs::canonicalize(sd).unwrap_or_else(|_| sd.clone());
                        if cp.is_dir() && !src_dirs.contains(&cp) {
                            src_dirs.push(cp);
                        }
                    }
                }

                let mut settings = BTreeMap::new();
                settings.insert(
                    "SWIFT_ACTIVE_COMPILATION_CONDITIONS".into(),
                    "DEBUG SWIFT_PACKAGE".into(),
                );
                let eff_platform = hot_entry
                    .as_ref()
                    .and_then(|e| BspTargetPlatform::parse(&e.platform))
                    .unwrap_or(default_platform);
                let eff_min_os = hot_entry
                    .as_ref()
                    .map(|e| e.min_os.trim())
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .unwrap_or_else(|| default_min_os.clone());
                let exclude_paths: Vec<PathBuf> = spm_t
                    .exclude_paths
                    .into_iter()
                    .map(|p| fs::canonicalize(&p).unwrap_or(p))
                    .collect();
                out.push(BspTargetRecord {
                    uri,
                    display_name: spm_t.name,
                    module_name: spm_t.module_name,
                    base_dir: manifest.root_dir.clone(),
                    platform: eff_platform,
                    min_os: eff_min_os,
                    is_app: false,
                    is_test: false,
                    is_appex: false,
                    is_spm: true,
                    sources: spm_t.sources,
                    generated_sources,
                    source_dirs: src_dirs,
                    exclude_paths,
                    header_search_dirs: hdr_dirs,
                    framework_search_dirs: Vec::new(),
                    bridging_header: None,
                    build_settings: settings,
                    dep_uris,
                    dep_module_search_dirs: dep_mod_dirs,
                    hot_entry,
                });
            }
        }
    }

    // Discover newly added `.swift` files inside target source directories (even before
    // `.pbxproj` is updated) without ever stealing files explicitly owned by another target.
    discover_live_swift_sources_in_target_dirs(root, &mut out, &mut watched_dirs);

    LoadedBspWorkspace {
        targets: out,
        hot_index,
        watched_files,
        watched_dirs,
    }
}

fn discover_live_swift_sources_in_target_dirs(
    root: &Path,
    targets: &mut [BspTargetRecord],
    watched_dirs: &mut BTreeSet<PathBuf>,
) {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut explicitly_owned: BTreeSet<PathBuf> = BTreeSet::new();
    for t in targets.iter() {
        for s in &t.sources {
            explicitly_owned.insert(fs::canonicalize(&s.path).unwrap_or_else(|_| s.path.clone()));
        }
    }

    let mut candidate_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut all_source_dirs: Vec<PathBuf> = Vec::new();
    for t in targets.iter() {
        for d in &t.source_dirs {
            let cd = fs::canonicalize(d).unwrap_or_else(|_| d.clone());
            if cd.is_dir() {
                candidate_dirs.insert(cd.clone());
                all_source_dirs.push(cd);
            }
        }
    }
    let mut globally_excluded_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for t in targets.iter() {
        for ex in &t.exclude_paths {
            let cex = fs::canonicalize(ex).unwrap_or_else(|_| ex.clone());
            if cex.is_dir()
                && !all_source_dirs
                    .iter()
                    .any(|sd| *sd == cex || sd.starts_with(&cex))
            {
                globally_excluded_dirs.insert(cex);
            }
        }
    }

    let mut discovered_files: BTreeSet<PathBuf> = BTreeSet::new();
    fn walk_source_dir(
        dir: &Path,
        recurse: bool,
        globally_excluded_dirs: &BTreeSet<PathBuf>,
        watched_dirs: &mut BTreeSet<PathBuf>,
        out_files: &mut BTreeSet<PathBuf>,
    ) {
        if globally_excluded_dirs
            .iter()
            .any(|ex| dir == ex || dir.starts_with(ex))
        {
            return;
        }
        if !watched_dirs.insert(dir.to_path_buf()) {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if fname.starts_with('.') {
                continue;
            }
            if p.is_dir() {
                if !recurse
                    || is_ignored_workspace_dir(fname)
                    || fname.ends_with(".xcassets")
                    || fname.ends_with(".bundle")
                    || fname == "Pods"
                {
                    continue;
                }
                let cp = fs::canonicalize(&p).unwrap_or(p);
                walk_source_dir(&cp, true, globally_excluded_dirs, watched_dirs, out_files);
            } else if p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
            {
                let cp = fs::canonicalize(&p).unwrap_or(p);
                out_files.insert(cp);
            }
        }
    }

    for dir in candidate_dirs {
        // Avoid recursing across the entire repository root if a target has top-level files;
        // direct children of root are still watched and discovered cleanly.
        let recurse = dir != canon_root;
        walk_source_dir(
            &dir,
            recurse,
            &globally_excluded_dirs,
            watched_dirs,
            &mut discovered_files,
        );
    }

    let spm_package_roots: Vec<PathBuf> = targets
        .iter()
        .filter(|t| t.is_spm)
        .map(|t| fs::canonicalize(&t.base_dir).unwrap_or_else(|_| t.base_dir.clone()))
        .collect();

    // Assign any unowned `.swift` files to the best matching target by nearest source directory.
    for file_path in discovered_files {
        if explicitly_owned.contains(&file_path) {
            continue;
        }
        if spm_package_roots.iter().any(|pkg_root| {
            crate::spm_graph::sources::is_package_root_manifest_file(&file_path, pkg_root)
        }) {
            continue;
        }
        let Some(fdir) = file_path.parent() else {
            continue;
        };
        let mut best: Option<((usize, usize), usize)> = None;
        for (idx, t) in targets.iter().enumerate() {
            if t.exclude_paths.iter().any(|ex| {
                let cex = fs::canonicalize(ex).unwrap_or_else(|_| ex.clone());
                file_path == cex || file_path.starts_with(&cex)
            }) {
                continue;
            }
            for sd in &t.source_dirs {
                let csd = fs::canonicalize(sd).unwrap_or_else(|_| sd.clone());
                let score = if csd == fdir {
                    Some((3usize, csd.components().count()))
                } else if csd != canon_root && fdir.starts_with(&csd) {
                    Some((2usize, csd.components().count()))
                } else {
                    None
                };
                if let Some(sc) = score
                    && best.is_none_or(|(b_sc, _)| sc > b_sc)
                {
                    best = Some((sc, idx));
                }
            }
        }
        if let Some((_, idx)) = best {
            targets[idx].sources.push(PbxSourceFile {
                path: file_path.clone(),
                language: SourceLanguage::Swift,
                compiler_flags: Vec::new(),
            });
            explicitly_owned.insert(file_path);
        }
    }

    for t in targets.iter_mut() {
        t.sources.sort_by(|a, b| a.path.cmp(&b.path));
    }
}

pub(super) fn capture_watch_snapshot(
    watched_files: &BTreeSet<PathBuf>,
    watched_dirs: &BTreeSet<PathBuf>,
) -> WatchSnapshot {
    let mut files = BTreeMap::new();
    for f in watched_files {
        let meta = fs::metadata(f)
            .ok()
            .and_then(|m| Some((m.modified().ok()?, m.len())));
        files.insert(f.clone(), meta);
    }
    let mut dirs = BTreeMap::new();
    for d in watched_dirs {
        let entry = fs::metadata(d).ok().and_then(|m| {
            let mtime = m.modified().ok()?;
            let mut names: Vec<String> = fs::read_dir(d)
                .ok()?
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_str()?.to_string();
                    if name.starts_with('.') {
                        return None;
                    }
                    Some(name)
                })
                .collect();
            names.sort();
            Some((mtime, names))
        });
        dirs.insert(d.clone(), entry);
    }
    WatchSnapshot { files, dirs }
}

fn collect_pbx_project_targets(
    proj: &PbxProject,
    work_dir: &Path,
    fallback_platform: BspTargetPlatform,
    hot_index: Option<&DirectHotIndex>,
    out: &mut Vec<BspTargetRecord>,
) {
    let id_to_uri: BTreeMap<&str, String> = proj
        .targets
        .iter()
        .filter(|t| !t.is_aggregate() && !t.is_legacy())
        .map(|t| (t.id.as_str(), target_uri_for("target", &t.name)))
        .collect();

    for t in &proj.targets {
        if t.is_aggregate() || t.is_legacy() {
            continue;
        }
        let hot_entry = match_hot_entry(hot_index, &t.name, &t.module_name, false);
        let platform = hot_entry
            .as_ref()
            .and_then(|e| BspTargetPlatform::parse(&e.platform))
            .unwrap_or_else(|| detect_target_platform(t, fallback_platform));
        let min_os = hot_entry
            .as_ref()
            .map(|e| e.min_os.trim())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| target_min_os_for_platform(t, platform));

        let mut fw_dirs: Vec<PathBuf> = Vec::new();
        if let Some(raw_fsp) = t.build_settings.get("FRAMEWORK_SEARCH_PATHS") {
            for tok in split_shell_words(raw_fsp) {
                let clean = tok.trim();
                if clean.is_empty() || clean == "$(inherited)" || clean.contains("$(") {
                    continue;
                }
                let p = if Path::new(clean).is_absolute() {
                    PathBuf::from(clean)
                } else {
                    proj.source_root.join(clean)
                };
                if !fw_dirs.contains(&p) {
                    fw_dirs.push(p);
                }
            }
        }
        let dep_uris: Vec<String> = t
            .dependency_target_ids
            .iter()
            .filter_map(|did| id_to_uri.get(did.as_str()).cloned())
            .collect();

        let mut dep_mod_dirs: Vec<PathBuf> = Vec::new();
        let config_scope = platform.as_apple_platform().products_dir_name("Debug");
        let targets_work_root = work_dir.join("targets").join(&config_scope);
        for did in &t.dependency_target_ids {
            if let Some(dep_t) = proj.targets.iter().find(|x| &x.id == did) {
                for sub in ["swift-inc/swiftmod", "swift-wmo/swiftmod"] {
                    let cand = targets_work_root.join(&dep_t.module_name).join(sub);
                    if cand.is_dir() && !dep_mod_dirs.contains(&cand) {
                        dep_mod_dirs.push(cand);
                    }
                }
            }
        }
        collect_work_dir_spm_module_dirs(work_dir, &mut dep_mod_dirs);

        let mut generated_sources: Vec<PathBuf> = Vec::new();
        let mut src_dirs: Vec<PathBuf> = Vec::new();
        for s in &t.sources {
            if let Some(p) = s.path.parent() {
                let cp = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
                if !src_dirs.contains(&cp) {
                    src_dirs.push(cp);
                }
            }
        }
        if let Some(ref he) = hot_entry {
            for gp in &he.extra_generated_swift {
                if gp.is_file() && !generated_sources.contains(gp) {
                    generated_sources.push(gp.clone());
                }
            }
            for sd in &he.target_source_dirs {
                let cp = fs::canonicalize(sd).unwrap_or_else(|_| sd.clone());
                if cp.is_dir() && !src_dirs.contains(&cp) {
                    src_dirs.push(cp);
                }
            }
        }

        out.push(BspTargetRecord {
            uri: target_uri_for("target", &t.name),
            display_name: t.name.clone(),
            module_name: t.module_name.clone(),
            base_dir: proj.source_root.clone(),
            platform,
            min_os,
            is_app: t.product_type == "com.apple.product-type.application",
            is_test: t.is_unit_test() || t.is_ui_test(),
            is_appex: t.is_app_extension(),
            is_spm: false,
            sources: t.sources.clone(),
            generated_sources,
            source_dirs: src_dirs,
            exclude_paths: Vec::new(),
            header_search_dirs: t.header_search_dirs.clone(),
            framework_search_dirs: fw_dirs,
            bridging_header: t.bridging_header.clone(),
            build_settings: t.build_settings.clone(),
            dep_uris,
            dep_module_search_dirs: dep_mod_dirs,
            hot_entry,
        });
    }
}

fn push_output_path(
    items: &mut Vec<Value>,
    seen: &mut BTreeSet<String>,
    p: &Path,
    default_kind: u8,
) {
    if p.as_os_str().is_empty() {
        return;
    }
    let abs = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let uri = path_to_file_uri(&abs);
    if seen.insert(uri.clone()) {
        let kind = if abs.is_file() {
            1
        } else if abs.is_dir() {
            2
        } else {
            default_kind
        };
        items.push(json!({
            "uri": uri,
            "kind": kind,
        }));
    }
}

pub(super) fn collect_target_output_paths(target: &BspTargetRecord, work_dir: &Path) -> Vec<Value> {
    let mut items: Vec<Value> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    if let Some(ref he) = target.hot_entry {
        if !he.app_bundle_path.as_os_str().is_empty() {
            push_output_path(&mut items, &mut seen, &he.app_bundle_path, 2);
        }
        if !he.executable_path.as_os_str().is_empty() {
            push_output_path(&mut items, &mut seen, &he.executable_path, 1);
        }
        if let Some(ref inc) = he.inc_dir {
            let sm = inc.join("swiftmod");
            if sm.is_dir() {
                push_output_path(&mut items, &mut seen, &sm, 2);
            } else if !inc.as_os_str().is_empty() {
                push_output_path(&mut items, &mut seen, inc, 2);
            }
        }
    }

    let config_scope = target
        .platform
        .as_apple_platform()
        .products_dir_name("Debug");
    if target.is_spm {
        for sub in [
            work_dir
                .join("local-spm")
                .join(&target.module_name)
                .join("swiftmod"),
            work_dir
                .join("spm-direct")
                .join(&target.module_name)
                .join("swiftmod"),
        ] {
            if sub.is_dir() {
                push_output_path(&mut items, &mut seen, &sub, 2);
            }
        }
        if items.is_empty() {
            push_output_path(
                &mut items,
                &mut seen,
                &work_dir.join("local-spm").join(&target.module_name),
                2,
            );
        }
    } else {
        let target_work = work_dir
            .join("targets")
            .join(&config_scope)
            .join(&target.module_name);
        for sub in ["swift-inc/swiftmod", "swift-wmo/swiftmod"] {
            let cand = target_work.join(sub);
            if cand.is_dir() {
                push_output_path(&mut items, &mut seen, &cand, 2);
            }
        }
        let app_prod = work_dir
            .join("products")
            .join(&config_scope)
            .join(format!("{}.app", target.display_name));
        if app_prod.exists() {
            push_output_path(&mut items, &mut seen, &app_prod, 2);
        }
        if items.is_empty() {
            push_output_path(&mut items, &mut seen, &target_work, 2);
        }
    }

    items
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::Duration;
    use xcloom_test_support::{hang_guard, mkfifo};

    #[test]
    fn detect_xcodeproj_platforms_confines_and_rejects_fifo_pbxproj() {
        let td = tempfile::tempdir().unwrap();
        let src_dir = td.path().join("repo");
        let outside = td.path().join("outside");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let fifo_proj = src_dir.join("Fifo.xcodeproj");
        fs::create_dir_all(&fifo_proj).unwrap();
        mkfifo(&fifo_proj.join("project.pbxproj"));
        let (fp, sd) = (fifo_proj.clone(), src_dir.clone());
        let fifo_plats = hang_guard(
            Duration::from_secs(30),
            "detect_xcodeproj_platforms_before_parse on FIFO project.pbxproj",
            move || {
                detect_xcodeproj_platforms_before_parse(&fp, &sd, BspTargetPlatform::IosSimulator)
            },
        );
        assert_eq!(fifo_plats, vec![BspTargetPlatform::IosSimulator]);

        // Escaping symlinked `.xcodeproj` containing macOS settings must fall back without reading.
        let ext_proj = outside.join("MacOnly.xcodeproj");
        fs::create_dir_all(&ext_proj).unwrap();
        fs::write(
            ext_proj.join("project.pbxproj"),
            r#"// !$*UTF8*$!
{
	objects = {
		CFG = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = macosx; }; };
		CL = { isa = XCConfigurationList; buildConfigurations = ( CFG ); defaultConfigurationName = Debug; };
		T1 = { isa = PBXNativeTarget; name = MacApp; buildConfigurationList = CL; };
		PROJ = { isa = PBXProject; buildConfigurationList = CL; targets = ( T1 ); };
	};
	rootObject = PROJ;
}
"#,
        )
        .unwrap();
        let linked_proj = src_dir.join("Linked.xcodeproj");
        symlink(&ext_proj, &linked_proj).unwrap();
        let esc_plats = detect_xcodeproj_platforms_before_parse(
            &linked_proj,
            &src_dir,
            BspTargetPlatform::IosSimulator,
        );
        assert_eq!(esc_plats, vec![BspTargetPlatform::IosSimulator]);
    }

    #[test]
    fn bsp_live_discovery_excludes_package_root_manifests_and_exclude_paths_for_path_dot_spm() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("repo");
        let pkg = root.join("DotPkg");
        fs::create_dir_all(pkg.join("Sub")).unwrap();
        fs::create_dir_all(pkg.join("Ignored")).unwrap();
        let manifest = r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "DotPkg",
    products: [.library(name: "DotPkg", targets: ["DotPkg"])],
    targets: [
        .target(
            name: "DotPkg",
            path: ".",
            exclude: ["Ignored", "Excluded.swift"]
        )
    ]
)
"#;
        fs::write(pkg.join("Package.swift"), manifest).unwrap();
        fs::write(pkg.join("Package@swift-5.9.swift"), manifest).unwrap();
        fs::write(pkg.join("Model.swift"), "public struct Model {}\n").unwrap();
        fs::write(pkg.join("Excluded.swift"), "let excluded = 1\n").unwrap();
        fs::write(pkg.join("Sub/Package.swift"), "public struct SubPkg {}\n").unwrap();
        fs::write(pkg.join("Ignored/Skip.swift"), "let skip = 1\n").unwrap();

        let ws = load_bsp_workspace(&pkg, &td.path().join("work"));
        let target = ws
            .targets
            .iter()
            .find(|t| t.display_name == "DotPkg")
            .expect("DotPkg target");
        let canon_pkg = fs::canonicalize(&pkg).unwrap();
        let rels: Vec<String> = target
            .sources
            .iter()
            .map(|s| {
                let cp = fs::canonicalize(&s.path).unwrap_or_else(|_| s.path.clone());
                cp.strip_prefix(&canon_pkg)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert_eq!(
            rels,
            vec!["Model.swift", "Sub/Package.swift"],
            "BSP live discovery must not attach root manifests or excluded files/dirs to path: \".\" targets"
        );

        // Also test when `dir != canon_root` (nested package inside a workspace root where
        // `walk_source_dir` recurses into subdirectories!).
        let nested_pkg = root.join("Packages/NestedDot");
        fs::create_dir_all(nested_pkg.join("Sub")).unwrap();
        fs::create_dir_all(nested_pkg.join("Ignored/Deep")).unwrap();
        fs::write(nested_pkg.join("Package.swift"), manifest).unwrap();
        fs::write(nested_pkg.join("Model.swift"), "public struct M {}\n").unwrap();
        fs::write(nested_pkg.join("Excluded.swift"), "let ex = 1\n").unwrap();
        fs::write(nested_pkg.join("Sub/Extra.swift"), "public struct E {}\n").unwrap();
        fs::write(
            nested_pkg.join("Ignored/Deep/NeverInclude.swift"),
            "let nope = 1\n",
        )
        .unwrap();
        let parsed = parse_local_spm_package_manifest(&nested_pkg, &root, None).unwrap();
        let spm_t = parsed.targets.into_iter().next().unwrap();
        let canon_nested = fs::canonicalize(&nested_pkg).unwrap();
        let mut records = vec![BspTargetRecord {
            uri: "file:///nested".into(),
            display_name: spm_t.name,
            module_name: spm_t.module_name,
            base_dir: parsed.root_dir,
            platform: BspTargetPlatform::IosSimulator,
            min_os: "17.0".into(),
            is_app: false,
            is_test: false,
            is_appex: false,
            is_spm: true,
            sources: spm_t.sources,
            generated_sources: Vec::new(),
            source_dirs: vec![canon_nested.clone()],
            exclude_paths: spm_t
                .exclude_paths
                .into_iter()
                .map(|p| fs::canonicalize(&p).unwrap_or(p))
                .collect(),
            header_search_dirs: Vec::new(),
            framework_search_dirs: Vec::new(),
            bridging_header: None,
            build_settings: BTreeMap::new(),
            dep_uris: Vec::new(),
            dep_module_search_dirs: Vec::new(),
            hot_entry: None,
        }];
        let mut watched = BTreeSet::new();
        discover_live_swift_sources_in_target_dirs(&root, &mut records, &mut watched);
        let nested_rels: Vec<String> = records[0]
            .sources
            .iter()
            .map(|s| {
                let cp = fs::canonicalize(&s.path).unwrap_or_else(|_| s.path.clone());
                cp.strip_prefix(&canon_nested)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert_eq!(
            nested_rels,
            vec!["Model.swift", "Sub/Extra.swift"],
            "recursive BSP live discovery on nested path: \".\" package must skip excluded dirs/files"
        );
        assert!(
            !watched.contains(&fs::canonicalize(nested_pkg.join("Ignored")).unwrap()),
            "excluded directory must not be walked or watched"
        );
    }
}
