//! Dynamic SwiftPM library product (`.library(name: ..., type: .dynamic, targets: [...])`)
//! linking and `PackageFrameworks/<ProductName>.framework` assembly.

use super::super::link::{link_target_cached_direct, LinkTargetSpec};
use super::super::parse_os_version_strict;
use super::artifacts::BuiltDynamicSpmFramework;
use super::*;
use crate::pbxproj_build::{c99_ext_identifier, ResolvedPbxTarget};
use crate::spm_graph::{validate_single_path_component, SpmProductKind};
use crate::xcframework::ResolvedXcFrameworkSlice;
use plist::{Dictionary, Value as PlistValue};

pub(super) type DynamicProdId = (String, String);

/// Link every active explicit `type: .dynamic` SwiftPM library product into
/// `<work_root>/PackageFrameworks/<ProductName>.framework` via the shared dylib linker and
/// return the map of linked dynamic frameworks without mutating `built_targets` globally.
pub(super) fn link_active_dynamic_spm_products(
    graph: &FullSpmGraph,
    spec: &SpmGraphCompileSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
    effective_min_os_by_target: &BTreeMap<String, String>,
    built_targets: &BTreeMap<String, BuiltDirectSpmTarget>,
) -> Result<BTreeMap<DynamicProdId, BuiltDynamicSpmFramework>> {
    if built_targets.is_empty() {
        return Ok(BTreeMap::new());
    }
    let active = collect_active_dynamic_products(graph, spec.pbx_targets, built_targets)?;
    if active.is_empty() {
        return Ok(BTreeMap::new());
    }
    if ctx.tc.platform == ApplePlatform::MacOs {
        let names: Vec<&str> = active.keys().map(|(_, n)| n.as_str()).collect();
        return Err(anyhow::Error::new(
            crate::unsupported::DirectUnsupportedError::plain(format!(
                "dynamic SwiftPM library product(s) [{}] require macOS versioned framework layout (Versions/A), which is not yet supported in Direct Engine",
                names.join(", ")
            )),
        ));
    }

    let mut seen_prod_names: BTreeMap<&str, &str> = BTreeMap::new();
    let mut member_owner: BTreeMap<String, DynamicProdId> = BTreeMap::new();
    for (prod_id, mkeys) in &active {
        if let Some(prev_pkg) = seen_prod_names.insert(prod_id.1.as_str(), prod_id.0.as_str()) {
            return Err(anyhow::Error::new(
                crate::unsupported::DirectUnsupportedError::plain(format!(
                    "duplicate dynamic SwiftPM product name '{}' across packages '{}' and '{}'",
                    prod_id.1, prev_pkg, prod_id.0
                )),
            ));
        }
        for mk in mkeys {
            if let Some(prev) = member_owner.insert(mk.clone(), prod_id.clone())
                && &prev != prod_id
            {
                return Err(anyhow::Error::new(
                    crate::unsupported::DirectUnsupportedError::plain(format!(
                        "SwiftPM target '{}' is owned by multiple active dynamic products ('{}' and '{}')",
                        mk, prev.1, prod_id.1
                    )),
                ));
            }
        }
    }

    let mut closures: BTreeMap<DynamicProdId, DynamicProductClosure<'_>> = BTreeMap::new();
    for (prod_id, mkeys) in &active {
        let c = collect_dynamic_product_closure(prod_id, mkeys, graph, &active, built_targets);
        if c.static_archives.is_empty() {
            return Err(anyhow::Error::new(
                crate::unsupported::DirectUnsupportedError::plain(format!(
                    "dynamic SwiftPM library product '{}' has no compiled object archives to link",
                    prod_id.1
                )),
            ));
        }
        closures.insert(prod_id.clone(), c);
    }

    let topo_prods = topo_sort_closures(&closures)?;
    let pkg_fw_root = spec.work_root.join("PackageFrameworks");
    fs::create_dir_all(&pkg_fw_root)?;
    let dead_code_stripping = spec.pbx_targets.is_empty()
        || !spec.pbx_targets.iter().all(|t| {
            t.build_settings
                .get("DEAD_CODE_STRIPPING")
                .is_some_and(|v| {
                    let s = v.trim();
                    s.eq_ignore_ascii_case("NO") || s == "0" || s.eq_ignore_ascii_case("false")
                })
        });

    let env = DynamicFwLinkEnv {
        graph,
        spec,
        ctx,
        effective_min_os_by_target,
        pkg_fw_root: &pkg_fw_root,
        dead_code_stripping,
    };
    let mut built_fws: BTreeMap<DynamicProdId, BuiltDynamicSpmFramework> = BTreeMap::new();
    for prod_id in &topo_prods {
        let fw = link_one_dynamic_spm_product(
            prod_id,
            &active[prod_id],
            &closures[prod_id],
            &built_fws,
            &env,
        )?;
        built_fws.insert(prod_id.clone(), fw);
    }
    Ok(built_fws)
}

fn collect_active_dynamic_products(
    graph: &FullSpmGraph,
    pbx_targets: &[&ResolvedPbxTarget],
    built_targets: &BTreeMap<String, BuiltDirectSpmTarget>,
) -> Result<BTreeMap<DynamicProdId, Vec<String>>> {
    let mut active_ids: BTreeSet<DynamicProdId> = BTreeSet::new();
    for pt in pbx_targets {
        for req in &pt.swift_package_products {
            let hint = req
                .package_identity
                .as_deref()
                .or_else(|| {
                    req.package_dir
                        .as_deref()
                        .and_then(|d| d.file_name())
                        .and_then(|s| s.to_str())
                })
                .or(req.remote_url.as_deref())
                .map(normalize_spm_identity);
            if let Some(p) = graph.resolve_product(&req.product_name, hint.as_deref())
                && p.kind == SpmProductKind::Dynamic
            {
                active_ids.insert((p.package_identity.clone(), p.name.clone()));
            }
        }
    }
    for tk in built_targets.keys() {
        if let Some(deps) = graph.target_dynamic_product_deps.get(tk) {
            active_ids.extend(deps.iter().cloned());
        }
    }
    let mut active = BTreeMap::new();
    for pid in active_ids {
        validate_single_path_component(&pid.1, "dynamic SwiftPM product name")?;
        if let Some(p) = graph.scoped_products.get(&pid)
            && p.kind == SpmProductKind::Dynamic
            && p.target_keys
                .iter()
                .any(|mk| built_targets.contains_key(mk))
        {
            active.insert(pid, p.target_keys.clone());
        }
    }
    Ok(active)
}

pub(super) struct DynamicProductClosure<'a> {
    pub(super) static_archives: Vec<&'a BuiltDirectSpmTarget>,
    pub(super) target_keys: Vec<String>,
    pub(super) dep_dynamic_prods: Vec<DynamicProdId>,
    pub(super) xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(super) linker_frameworks: BTreeSet<String>,
    pub(super) linker_libraries: BTreeSet<String>,
}

fn collect_dynamic_product_closure<'a>(
    prod_id: &DynamicProdId,
    member_keys: &[String],
    graph: &FullSpmGraph,
    active: &BTreeMap<DynamicProdId, Vec<String>>,
    built_targets: &'a BTreeMap<String, BuiltDirectSpmTarget>,
) -> DynamicProductClosure<'a> {
    let (mut static_archives, mut target_keys, mut xcframeworks) =
        (Vec::new(), Vec::new(), Vec::new());
    let (mut dep_dynamic_set, mut linker_frameworks, mut linker_libraries) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = member_keys.iter().map(String::as_str).collect();
    while let Some(tk) = stack.pop() {
        if !seen.insert(tk) {
            continue;
        }
        // Only product-level dynamic dependencies (`target_dynamic_product_deps`) become dynamic
        // `LC_LOAD_DYLIB` edges; same-package target deps (`dependency_keys`) are statically
        // folded into this dynamic framework binary, matching Xcode 27.2.
        let mut dyn_dep_members: BTreeSet<&str> = BTreeSet::new();
        if let Some(dp_list) = graph.target_dynamic_product_deps.get(tk) {
            for dp in dp_list {
                if dp != prod_id && active.contains_key(dp) {
                    dep_dynamic_set.insert(dp.clone());
                    if let Some(mks) = active.get(dp) {
                        dyn_dep_members.extend(mks.iter().map(String::as_str));
                    }
                }
            }
        }
        target_keys.push(tk.to_string());
        if let Some(art) = built_targets.get(tk) {
            if art.archive_path.as_ref().is_some_and(|p| p.is_file()) {
                static_archives.push(art);
            }
            for xcf in &art.xcframeworks {
                if !xcframeworks
                    .iter()
                    .any(|x: &ResolvedXcFrameworkSlice| x.xcframework_dir == xcf.xcframework_dir)
                {
                    xcframeworks.push(xcf.clone());
                }
            }
            linker_frameworks.extend(art.linker_frameworks.iter().cloned());
            linker_libraries.extend(art.linker_libraries.iter().cloned());
        }
        if let Some(t) = graph.targets.get(tk) {
            for dk in &t.dependency_keys {
                if !dyn_dep_members.contains(dk.as_str()) {
                    stack.push(dk.as_str());
                }
            }
        }
    }
    static_archives.sort_by(|a, b| a.key.cmp(&b.key));
    xcframeworks.sort_by(|a, b| a.xcframework_dir.cmp(&b.xcframework_dir));
    DynamicProductClosure {
        static_archives,
        target_keys,
        dep_dynamic_prods: dep_dynamic_set.into_iter().collect(),
        xcframeworks,
        linker_frameworks,
        linker_libraries,
    }
}

pub(super) fn topo_sort_closures(
    closures: &BTreeMap<DynamicProdId, DynamicProductClosure<'_>>,
) -> Result<Vec<DynamicProdId>> {
    let mut order = Vec::with_capacity(closures.len());
    let mut state: BTreeMap<&DynamicProdId, u8> = BTreeMap::new();
    fn visit<'a>(
        prod: &'a DynamicProdId,
        closures: &'a BTreeMap<DynamicProdId, DynamicProductClosure<'_>>,
        state: &mut BTreeMap<&'a DynamicProdId, u8>,
        order: &mut Vec<DynamicProdId>,
    ) -> Result<()> {
        match state.get(prod).copied() {
            Some(2) => return Ok(()),
            Some(1) => anyhow::bail!(
                "cyclic dynamic SwiftPM product dependency involving '{}'",
                prod.1
            ),
            _ => {}
        }
        state.insert(prod, 1);
        if let Some(c) = closures.get(prod) {
            for dp in &c.dep_dynamic_prods {
                if let Some((k, _)) = closures.get_key_value(dp) {
                    visit(k, closures, state, order)?;
                }
            }
        }
        state.insert(prod, 2);
        order.push(prod.clone());
        Ok(())
    }
    for p in closures.keys() {
        visit(p, closures, &mut state, &mut order)?;
    }
    Ok(order)
}

fn max_os_version<'a>(fallback: &'a str, others: impl Iterator<Item = &'a str>) -> &'a str {
    let (mut best, mut best_ver): (Option<&'a str>, Option<(u32, u32, u32)>) = (None, None);
    for cand in others {
        if let Some(cv) = parse_os_version_strict(cand)
            && best_ver.is_none_or(|bv| cv > bv)
        {
            (best, best_ver) = (Some(cand), Some(cv));
        }
    }
    best.unwrap_or(fallback)
}

pub(super) fn dynamic_spm_link_target(
    prod_id: &DynamicProdId,
    bundle_id: &str,
    min_os: &str,
    linker_frameworks: &BTreeSet<String>,
    linker_libraries: &BTreeSet<String>,
    dead_code_stripping: bool,
    hot_ready: bool,
) -> ResolvedPbxTarget {
    let (pkg_ident, prod_name) = prod_id;
    let mut build_settings = BTreeMap::from([
        ("LD_RUNPATH_SEARCH_PATHS".into(), "@loader_path".into()),
        (
            "DEAD_CODE_STRIPPING".into(),
            if dead_code_stripping { "YES" } else { "NO" }.into(),
        ),
    ]);
    if hot_ready {
        build_settings.insert(
            "OTHER_SWIFT_FLAGS".into(),
            "-enable-implicit-dynamic".into(),
        );
    }
    ResolvedPbxTarget {
        id: format!("SPM_DYN_{pkg_ident}_{prod_name}"),
        name: prod_name.clone(),
        product_name: prod_name.clone(),
        module_name: c99_ext_identifier(prod_name),
        product_type: "com.apple.product-type.framework".into(),
        bundle_id: bundle_id.to_string(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: min_os.to_string(),
        explicit_deployment_target: Some(min_os.to_string()),
        system_frameworks: linker_frameworks.iter().cloned().collect(),
        weak_system_frameworks: Vec::new(),
        system_libraries: linker_libraries.iter().cloned().collect(),
        build_settings,
        ..Default::default()
    }
}

struct DynamicFwLinkEnv<'a> {
    graph: &'a FullSpmGraph,
    spec: &'a SpmGraphCompileSpec<'a>,
    ctx: &'a DirectBuildCtx<'a>,
    effective_min_os_by_target: &'a BTreeMap<String, String>,
    pkg_fw_root: &'a Path,
    dead_code_stripping: bool,
}

fn link_one_dynamic_spm_product(
    prod_id: &DynamicProdId,
    member_keys: &[String],
    closure: &DynamicProductClosure<'_>,
    built_fws: &BTreeMap<DynamicProdId, BuiltDynamicSpmFramework>,
    env: &DynamicFwLinkEnv<'_>,
) -> Result<BuiltDynamicSpmFramework> {
    let (pkg_ident, prod_name) = prod_id;
    validate_single_path_component(prod_name, "dynamic SwiftPM product name")?;
    let (tc, spec, ctx) = (env.ctx.tc, env.spec, env.ctx);
    let fw_min_os = max_os_version(
        spec.min_os,
        closure
            .target_keys
            .iter()
            .filter_map(|tk| env.effective_min_os_by_target.get(tk).map(String::as_str)),
    );
    let fw_triple = tc.sdk_target().target_triple(&spec.tuning.arch, fw_min_os);
    let fw_tc_domain = compute_object_cache_toolchain_digest(
        &tc.swift_version,
        &tc.clang_version,
        &tc.sdk_version,
        &tc.sdk_build_version,
        &fw_triple,
    );
    let link_ctx = DirectBuildCtx {
        tc_domain: Some(&fw_tc_domain),
        ..*ctx
    };
    let bundle_id = format!(
        "{}.{}",
        c99_ext_identifier(pkg_ident),
        c99_ext_identifier(prod_name)
    );
    let link_target = dynamic_spm_link_target(
        prod_id,
        &bundle_id,
        fw_min_os,
        &closure.linker_frameworks,
        &closure.linker_libraries,
        env.dead_code_stripping,
        spec.tuning.hot_ready,
    );

    let mut link_spm_deps: Vec<BuiltDirectSpmTarget> = closure
        .dep_dynamic_prods
        .iter()
        .filter_map(|dp| {
            let dep_fw = built_fws.get(dp)?;
            Some(BuiltDirectSpmTarget {
                key: format!("dyn::{}::{}", dp.0, dp.1),
                module_name: dp.1.clone(),
                dynamic_framework_bundle: Some(dep_fw.bundle_dir.clone()),
                dynamic_framework_product_name: Some(dep_fw.product_name.clone()),
                dynamic_framework_digest: Some(dep_fw.digest),
                ..Default::default()
            })
        })
        .collect();
    let force_load_keys: BTreeSet<String> = closure
        .static_archives
        .iter()
        .map(|a| a.key.clone())
        .collect();
    link_spm_deps.extend(closure.static_archives.iter().map(|a| (*a).clone()));

    let stage_root =
        crate::pbxproj_build::unique_cache_tmp_path(env.pkg_fw_root, prod_name, "stage");
    let stage_fw_dir = stage_root.join(format!("{prod_name}.framework"));
    fs::create_dir_all(&stage_fw_dir)?;
    let install_name = format!("@rpath/{prod_name}.framework/{prod_name}");
    let empty_deps = BTreeMap::new();
    let stage_res = (|| -> Result<([u8; 32], [u8; 32])> {
        let (_, _, cas_bin) = link_target_cached_direct(
            &LinkTargetSpec {
                target: &link_target,
                is_dylib: true,
                is_appex: false,
                is_unit_test: false,
                export_dynamic: false,
                bundle_loader: None,
                is_debug: spec.is_debug,
                install_name: Some(&install_name),
                triple: &fw_triple,
                source_root: spec.source_root,
                object_files: &[],
                built_deps: &empty_deps,
                dep_graph: None,
                spm_deps: &link_spm_deps,
                force_load_spm_keys: Some(&force_load_keys),
                xcframeworks: &closure.xcframeworks,
                out_path: &stage_fw_dir.join(prod_name),
                prev_link_key: None,
                simulator_entitlements: None,
            },
            &link_ctx,
        )?;
        let dev_lang = env
            .graph
            .packages
            .get(pkg_ident)
            .map(|p| p.default_localization.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("en");
        let info_dict =
            build_dynamic_spm_framework_info_plist(&bundle_id, prod_name, dev_lang, fw_min_os, tc);
        let stage_plist = stage_fw_dir.join("Info.plist");
        write_bundle_info_plist_file(&stage_plist, &info_dict, tc.platform, None)?;
        Ok((
            ctx.stat_cache.hash_file(&cas_bin)?.1,
            ctx.stat_cache.hash_file(&stage_plist)?.1,
        ))
    })();
    let (bin_sha, plist_sha) = match stage_res {
        Ok(v) => v,
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_root);
            return Err(err);
        }
    };

    let mut dig_h = Sha256::new();
    dig_h.update(b"spm-dyn-fw-bundle-v2\0");
    dig_h.update(bin_sha);
    dig_h.update(plist_sha);
    let fw_digest: [u8; 32] = dig_h.finalize().into();

    let fw_dir = env.pkg_fw_root.join(format!("{prod_name}.framework"));
    let already_current = fs::symlink_metadata(&fw_dir)
        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        && ctx
            .stat_cache
            .hash_file(&fw_dir.join(prod_name))
            .ok()
            .is_some_and(|(_, s)| s == bin_sha)
        && ctx
            .stat_cache
            .hash_file(&fw_dir.join("Info.plist"))
            .ok()
            .is_some_and(|(_, s)| s == plist_sha);
    if !already_current {
        let backup = stage_root.join("prev.framework");
        let had_prev = fs::symlink_metadata(&fw_dir).is_ok();
        if had_prev {
            fs::rename(&fw_dir, &backup)?;
        }
        if let Err(err) = fs::rename(&stage_fw_dir, &fw_dir) {
            if had_prev {
                let _ = fs::rename(&backup, &fw_dir);
            }
            let _ = fs::remove_dir_all(&stage_root);
            return Err(err.into());
        }
    }
    let _ = fs::remove_dir_all(&stage_root);
    let member_set: BTreeSet<&str> = member_keys.iter().map(String::as_str).collect();
    let included_static_keys: Vec<String> = closure
        .target_keys
        .iter()
        .filter(|k| !member_set.contains(k.as_str()))
        .cloned()
        .collect();
    Ok(BuiltDynamicSpmFramework {
        product_name: prod_name.clone(),
        bundle_dir: fw_dir,
        digest: fw_digest,
        member_keys: member_keys.to_vec(),
        included_static_keys,
        dep_dynamic_prods: closure.dep_dynamic_prods.clone(),
    })
}

fn build_dynamic_spm_framework_info_plist(
    bundle_id: &str,
    prod_name: &str,
    dev_lang: &str,
    min_os: &str,
    tc: &MacosDirectToolchain,
) -> Dictionary {
    let mut dict = Dictionary::new();
    let trimmed_build_os = tc.host_os_build.trim();
    if !trimmed_build_os.is_empty() {
        dict.insert(
            "BuildMachineOSBuild".into(),
            PlistValue::String(trimmed_build_os.into()),
        );
    }
    for (k, v) in [
        ("CFBundleDevelopmentRegion", dev_lang),
        ("CFBundleExecutable", prod_name),
        ("CFBundleIdentifier", bundle_id),
        ("CFBundleInfoDictionaryVersion", "6.0"),
        ("CFBundleName", prod_name),
        ("CFBundlePackageType", "FMWK"),
        ("CFBundleShortVersionString", "1.0"),
        ("CFBundleVersion", "1"),
    ] {
        dict.insert(k.into(), PlistValue::String(v.into()));
    }
    dict.insert(
        "CFBundleSupportedPlatforms".into(),
        PlistValue::Array(vec![PlistValue::String(
            tc.sdk_target().cf_bundle_supported_platform().into(),
        )]),
    );
    for (k, v) in tc.sdk_manifest.dt_info_plist_entries(min_os) {
        dict.insert(k, PlistValue::String(v));
    }
    let device_fams: &[i64] = match tc.platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator => &[1, 2],
        ApplePlatform::WatchOs => &[4],
        ApplePlatform::TvOs => &[3],
        ApplePlatform::VisionOs => &[7],
        ApplePlatform::MacOs => &[],
    };
    if !device_fams.is_empty() {
        dict.insert(
            "UIDeviceFamily".into(),
            PlistValue::Array(
                device_fams
                    .iter()
                    .map(|&n| PlistValue::Integer(n.into()))
                    .collect(),
            ),
        );
    }
    dict
}
