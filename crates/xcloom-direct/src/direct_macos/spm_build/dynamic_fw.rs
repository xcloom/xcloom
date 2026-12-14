//! Dynamic SwiftPM framework linking and `PackageFrameworks/<FrameworkName>.framework` assembly
//! for explicit `type: .dynamic` library products, promoted `.automatic` library products
//! (`<ProductName>_<CFStringHashHex>_PackageProduct.framework`), and promoted internal library
//! modules (`<ModuleName>.framework`).

use super::super::action_plan::DynamicSpmLinkKind;
use super::super::link::{link_target_cached_direct, LinkTargetSpec};
use super::super::parse_os_version_strict;
use super::super::spm_target::spm_target_uses_appintents;
use super::artifacts::BuiltDynamicSpmFramework;
use super::{
    compute_object_cache_toolchain_digest, fs, resolve_xcframework_slice_for_target,
    write_bundle_info_plist_file, ApplePlatform, BTreeMap, BTreeSet, BuiltDirectSpmTarget,
    DirectBuildCtx, FullSpmGraph, MacosDirectToolchain, Path, PathBuf, Sha256, SourceLanguage,
    SpmGraphCompileSpec,
};
use crate::pbxproj_build::{c99_ext_identifier, PbxSourceFile, ResolvedPbxTarget};
use crate::spm_graph::{
    pbx_spm_dep_pkg_hint, sanitize_spm_bundle_id_component, validate_dynamic_spm_unit_invariants,
    validate_single_path_component, DynamicSpmUnitInvariantRow, DynamicSpmUnitKey,
    PromotedDynamicSpmUnit, SpmProductKind, StatHashCache,
};
use crate::xcframework::{ResolvedXcFrameworkSlice, XcFrameworkLinkage};
use anyhow::Result;
use plist::{Dictionary, Value as PlistValue};
use sha2::Digest;
use xcloom_core::fs_clone::clone_or_copy_entry;

pub(super) struct ActiveDynamicSpmUnit {
    pub(super) package_identity: String,
    pub(super) logical_name: String,
    pub(super) framework_name: String,
    pub(super) member_keys: Vec<String>,
    pub(super) is_promoted: bool,
    pub(super) is_module: bool,
}

/// Link every active explicit `type: .dynamic` SwiftPM library product AND every promoted
/// `.automatic` product / internal module into `<work_root>/PackageFrameworks/<FwName>.framework`
/// via the shared dylib linker, without mutating `built_targets` globally.
pub(super) fn link_active_dynamic_spm_products(
    graph: &FullSpmGraph,
    spec: &SpmGraphCompileSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
    effective_min_os_by_target: &BTreeMap<String, String>,
    built_targets: &BTreeMap<String, BuiltDirectSpmTarget>,
    promoted: &BTreeMap<DynamicSpmUnitKey, PromotedDynamicSpmUnit>,
) -> Result<BTreeMap<DynamicSpmUnitKey, BuiltDynamicSpmFramework>> {
    if built_targets.is_empty() {
        return Ok(BTreeMap::new());
    }
    let active = collect_active_dynamic_units(graph, spec.pbx_targets, built_targets, promoted)?;
    if active.is_empty() {
        return Ok(BTreeMap::new());
    }
    let invariant_rows: Vec<DynamicSpmUnitInvariantRow<'_>> = active
        .iter()
        .map(|(key, u)| DynamicSpmUnitInvariantRow {
            key,
            package_identity: u.package_identity.as_str(),
            logical_name: u.logical_name.as_str(),
            framework_name: u.framework_name.as_str(),
            member_keys: u.member_keys.as_slice(),
        })
        .collect();
    if let Some(reason) =
        validate_dynamic_spm_unit_invariants(&invariant_rows, Some(ctx.tc.platform), "dynamic")
    {
        return Err(anyhow::Error::new(
            crate::unsupported::DirectUnsupportedError::plain(reason),
        ));
    }

    let mut closures: BTreeMap<DynamicSpmUnitKey, DynamicProductClosure<'_>> = BTreeMap::new();
    for (unit_key, unit) in &active {
        let c = collect_dynamic_unit_closure(
            unit_key,
            &unit.member_keys,
            graph,
            &active,
            built_targets,
        );
        if c.static_archives.is_empty() {
            return Err(anyhow::Error::new(
                crate::unsupported::DirectUnsupportedError::plain(format!(
                    "dynamic SwiftPM library product '{}' has no compiled object archives to link",
                    unit.logical_name
                )),
            ));
        }
        let appintents_targets =
            dynamic_unit_appintents_targets(&c, graph, built_targets, ctx.stat_cache);
        if !appintents_targets.is_empty() {
            return Err(anyhow::Error::new(
                crate::unsupported::DirectUnsupportedError::plain(format!(
                    "dynamic SwiftPM framework '{}' contains AppIntents target(s) [{}], which require dynamic-framework AppIntents metadata extraction and are not yet supported in Direct Engine",
                    unit.logical_name,
                    appintents_targets.join(", ")
                )),
            ));
        }
        closures.insert(unit_key.clone(), c);
    }

    let topo_units = topo_sort_closures(&closures)?;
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

    let ambient_xcfs = collect_ambient_xcframeworks(
        built_targets,
        spec.pbx_targets,
        ctx.tc.sdk_target(),
        &spec.tuning.arch,
    );
    let env = DynamicFwLinkEnv {
        graph,
        spec,
        ctx,
        effective_min_os_by_target,
        built_targets,
        ambient_xcfs: &ambient_xcfs,
        pkg_fw_root: &pkg_fw_root,
        dead_code_stripping,
    };
    let mut built_fws: BTreeMap<DynamicSpmUnitKey, BuiltDynamicSpmFramework> = BTreeMap::new();
    for unit_key in &topo_units {
        let fw =
            link_one_dynamic_spm_unit(&active[unit_key], &closures[unit_key], &built_fws, &env)?;
        built_fws.insert(unit_key.clone(), fw);
    }
    Ok(built_fws)
}

fn collect_active_dynamic_units(
    graph: &FullSpmGraph,
    pbx_targets: &[&ResolvedPbxTarget],
    built_targets: &BTreeMap<String, BuiltDirectSpmTarget>,
    promoted: &BTreeMap<DynamicSpmUnitKey, PromotedDynamicSpmUnit>,
) -> Result<BTreeMap<DynamicSpmUnitKey, ActiveDynamicSpmUnit>> {
    let mut active_explicit_ids: BTreeSet<(String, String)> = BTreeSet::new();
    for pt in pbx_targets {
        for req in &pt.swift_package_products {
            let hint = pbx_spm_dep_pkg_hint(req);
            if let Some(p) = graph.resolve_product(&req.product_name, hint.as_deref())
                && p.kind == SpmProductKind::Dynamic
            {
                active_explicit_ids
                    .insert((p.package_identity.to_ascii_lowercase(), p.name.clone()));
            }
        }
    }
    for tk in built_targets.keys() {
        if let Some(deps) = graph.target_dynamic_product_deps.get(tk) {
            for (pkg, pname) in deps {
                active_explicit_ids.insert((pkg.to_ascii_lowercase(), pname.clone()));
            }
        }
    }

    let mut active = BTreeMap::new();
    for pid in active_explicit_ids {
        validate_single_path_component(&pid.1, "dynamic SwiftPM product name")?;
        if let Some(p) = graph.scoped_products.get(&pid)
            && p.kind == SpmProductKind::Dynamic
            && p.target_keys
                .iter()
                .any(|mk| built_targets.contains_key(mk))
        {
            let key = DynamicSpmUnitKey::Product(pid.0.clone(), pid.1.clone());
            active.insert(
                key,
                ActiveDynamicSpmUnit {
                    package_identity: pid.0,
                    logical_name: p.name.clone(),
                    framework_name: p.name.clone(),
                    member_keys: p.target_keys.clone(),
                    is_promoted: false,
                    is_module: false,
                },
            );
        }
    }

    for (ukey, unit) in promoted {
        validate_single_path_component(&unit.framework_name, "promoted SwiftPM framework name")?;
        if !unit
            .member_target_keys
            .iter()
            .any(|mk| built_targets.contains_key(mk))
        {
            continue;
        }
        active
            .entry(ukey.clone())
            .or_insert_with(|| ActiveDynamicSpmUnit {
                package_identity: unit.package_identity.clone(),
                logical_name: unit.logical_name.clone(),
                framework_name: unit.framework_name.clone(),
                member_keys: unit.member_target_keys.clone(),
                is_promoted: true,
                is_module: matches!(ukey, DynamicSpmUnitKey::Module(_)),
            });
    }
    Ok(active)
}

/// Return sorted SwiftPM target keys folded into a dynamic/promoted framework closure that use
/// `AppIntents` (either via source scan or already-extracted static `Metadata.appintents/`).
/// Host `appintents.rs` skips `dynamic_framework_bundle.is_some()` assuming dynamic frameworks own
/// their own metadata, so we fail closed until dynamic-framework AppIntents extraction is modeled.
fn dynamic_unit_appintents_targets(
    closure: &DynamicProductClosure<'_>,
    graph: &FullSpmGraph,
    built_targets: &BTreeMap<String, BuiltDirectSpmTarget>,
    stat_cache: &StatHashCache,
) -> Vec<String> {
    let mut hits: BTreeSet<String> = BTreeSet::new();
    for tk in &closure.target_keys {
        if let Some(art) = built_targets.get(tk)
            && let Some(dir) = art.archive_path.as_deref().and_then(Path::parent)
            && dir
                .join("Metadata.appintents/extract.actionsdata")
                .is_file()
        {
            hits.insert(tk.clone());
            continue;
        }
        if let Some(t) = graph.targets.get(tk) {
            let sorted_sources: Vec<(String, &PbxSourceFile)> = t
                .sources
                .iter()
                .map(|sf| (sf.path.display().to_string(), sf))
                .collect();
            if spm_target_uses_appintents(t, &sorted_sources, &[], None, stat_cache) {
                hits.insert(tk.clone());
            }
        }
    }
    hits.into_iter().collect()
}

pub(super) struct DynamicProductClosure<'a> {
    pub(super) static_archives: Vec<&'a BuiltDirectSpmTarget>,
    pub(super) target_keys: Vec<String>,
    pub(super) dep_dynamic_units: Vec<DynamicSpmUnitKey>,
    pub(super) xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(super) linker_frameworks: BTreeSet<String>,
    pub(super) linker_libraries: BTreeSet<String>,
    pub(super) resource_bundles: Vec<(String, PathBuf, String)>,
}

fn collect_dynamic_unit_closure<'a>(
    unit_key: &DynamicSpmUnitKey,
    member_keys: &[String],
    graph: &FullSpmGraph,
    active: &BTreeMap<DynamicSpmUnitKey, ActiveDynamicSpmUnit>,
    built_targets: &'a BTreeMap<String, BuiltDirectSpmTarget>,
) -> DynamicProductClosure<'a> {
    let (mut static_archives, mut target_keys, mut xcframeworks) =
        (Vec::new(), Vec::new(), Vec::new());
    let (mut dep_dynamic_set, mut linker_frameworks, mut linker_libraries) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut resource_bundles_map: BTreeMap<String, (PathBuf, String)> = BTreeMap::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = member_keys.iter().map(String::as_str).collect();

    while let Some(tk) = stack.pop() {
        if !seen.insert(tk) {
            continue;
        }
        // Any product-level dependency whose product is active (explicit `.dynamic` or promoted
        // `.automatic`) becomes a dynamic `LC_LOAD_DYLIB` edge rather than being statically folded.
        let mut dyn_dep_members: BTreeSet<&str> = BTreeSet::new();
        for (dp_pkg, dp_name) in graph
            .target_product_deps
            .get(tk)
            .into_iter()
            .flatten()
            .chain(
                graph
                    .target_dynamic_product_deps
                    .get(tk)
                    .into_iter()
                    .flatten(),
            )
        {
            let dp_key = DynamicSpmUnitKey::Product(dp_pkg.to_ascii_lowercase(), dp_name.clone());
            if &dp_key != unit_key
                && let Some(dep_unit) = active.get(&dp_key)
            {
                dep_dynamic_set.insert(dp_key);
                dyn_dep_members.extend(dep_unit.member_keys.iter().map(String::as_str));
            }
        }
        target_keys.push(tk.to_string());
        if let Some(art) = built_targets.get(tk) {
            if art.archive_path.as_ref().is_some_and(|p| p.is_file()) {
                static_archives.push(art);
            }
            if let Some(ref res_bundle) = art.resource_bundle
                && res_bundle.is_dir()
                && let Some(bname) = res_bundle.file_name().and_then(|s| s.to_str())
            {
                resource_bundles_map
                    .entry(bname.to_string())
                    .or_insert_with(|| (res_bundle.clone(), art.resource_bundle_digest.clone()));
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
                if dyn_dep_members.contains(dk.as_str()) {
                    continue;
                }
                let mod_key = DynamicSpmUnitKey::Module(dk.clone());
                if &mod_key != unit_key && active.contains_key(&mod_key) {
                    dep_dynamic_set.insert(mod_key);
                    continue;
                }
                stack.push(dk.as_str());
            }
        }
    }
    static_archives.sort_by(|a, b| a.key.cmp(&b.key));
    xcframeworks.sort_by(|a, b| a.xcframework_dir.cmp(&b.xcframework_dir));
    let resource_bundles = resource_bundles_map
        .into_iter()
        .map(|(name, (path, dig))| (name, path, dig))
        .collect();
    DynamicProductClosure {
        static_archives,
        target_keys,
        dep_dynamic_units: dep_dynamic_set.into_iter().collect(),
        xcframeworks,
        linker_frameworks,
        linker_libraries,
        resource_bundles,
    }
}

pub(super) fn topo_sort_closures(
    closures: &BTreeMap<DynamicSpmUnitKey, DynamicProductClosure<'_>>,
) -> Result<Vec<DynamicSpmUnitKey>> {
    let mut order = Vec::with_capacity(closures.len());
    let mut state: BTreeMap<&DynamicSpmUnitKey, u8> = BTreeMap::new();
    fn visit<'a>(
        unit: &'a DynamicSpmUnitKey,
        closures: &'a BTreeMap<DynamicSpmUnitKey, DynamicProductClosure<'_>>,
        state: &mut BTreeMap<&'a DynamicSpmUnitKey, u8>,
        order: &mut Vec<DynamicSpmUnitKey>,
    ) -> Result<()> {
        match state.get(unit).copied() {
            Some(2) => return Ok(()),
            Some(1) => anyhow::bail!(
                "cyclic dynamic SwiftPM product dependency involving '{}'",
                unit.display_name()
            ),
            _ => {}
        }
        state.insert(unit, 1);
        if let Some(c) = closures.get(unit) {
            for dp in &c.dep_dynamic_units {
                if let Some((k, _)) = closures.get_key_value(dp) {
                    visit(k, closures, state, order)?;
                }
            }
        }
        state.insert(unit, 2);
        order.push(unit.clone());
        Ok(())
    }
    for u in closures.keys() {
        visit(u, closures, &mut state, &mut order)?;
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

pub(super) struct DynamicSpmLinkTargetSpec<'a> {
    pub(super) package_identity: &'a str,
    pub(super) framework_name: &'a str,
    pub(super) bundle_id: &'a str,
    pub(super) min_os: &'a str,
    pub(super) linker_frameworks: &'a BTreeSet<String>,
    pub(super) linker_libraries: &'a BTreeSet<String>,
    pub(super) dead_code_stripping: bool,
    pub(super) hot_ready: bool,
    pub(super) has_swift: bool,
    pub(super) emit_loader_path_rpath: bool,
}

pub(super) fn dynamic_spm_link_target(spec: &DynamicSpmLinkTargetSpec<'_>) -> ResolvedPbxTarget {
    let mut build_settings = BTreeMap::from([(
        "DEAD_CODE_STRIPPING".into(),
        if spec.dead_code_stripping {
            "YES"
        } else {
            "NO"
        }
        .into(),
    )]);
    if spec.emit_loader_path_rpath {
        build_settings.insert("LD_RUNPATH_SEARCH_PATHS".into(), "@loader_path".into());
    }
    if spec.hot_ready {
        build_settings.insert(
            "OTHER_SWIFT_FLAGS".into(),
            "-enable-implicit-dynamic".into(),
        );
    }
    let link_kind = DynamicSpmLinkKind::from_has_swift(spec.has_swift);
    ResolvedPbxTarget {
        id: link_kind.format_target_id(spec.package_identity, spec.framework_name),
        name: spec.framework_name.to_string(),
        product_name: spec.framework_name.to_string(),
        module_name: c99_ext_identifier(spec.framework_name),
        product_type: "com.apple.product-type.framework".into(),
        bundle_id: spec.bundle_id.to_string(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: spec.min_os.to_string(),
        explicit_deployment_target: Some(spec.min_os.to_string()),
        system_frameworks: spec.linker_frameworks.iter().cloned().collect(),
        weak_system_frameworks: Vec::new(),
        system_libraries: spec.linker_libraries.iter().cloned().collect(),
        build_settings,
        ..Default::default()
    }
}

struct DynamicFwLinkEnv<'a> {
    graph: &'a FullSpmGraph,
    spec: &'a SpmGraphCompileSpec<'a>,
    ctx: &'a DirectBuildCtx<'a>,
    effective_min_os_by_target: &'a BTreeMap<String, String>,
    built_targets: &'a BTreeMap<String, BuiltDirectSpmTarget>,
    ambient_xcfs: &'a [ResolvedXcFrameworkSlice],
    pkg_fw_root: &'a Path,
    dead_code_stripping: bool,
}

/// Extract `link "<lib>"` and `link framework "<fw>"` directives from a Clang `module.modulemap`
/// file (ignoring `//` and `/* ... */` comments).
pub(super) fn parse_modulemap_link_directives(text: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    enum Tok {
        Word(String),
        Quoted(String),
        Other,
    }
    let bytes = text.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'"' {
            i += 1;
            let mut s = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                if let Some(ch) = text[i..].chars().next() {
                    s.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            toks.push(Tok::Quoted(s));
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            toks.push(Tok::Word(text[start..i].to_string()));
            continue;
        }
        toks.push(Tok::Other);
        i += 1;
    }

    let mut libs = BTreeSet::new();
    let mut frameworks = BTreeSet::new();
    let mut t = 0usize;
    while t < toks.len() {
        if let Tok::Word(ref w) = toks[t]
            && w == "link"
        {
            match toks.get(t + 1) {
                Some(Tok::Quoted(name)) => {
                    if !name.is_empty() {
                        libs.insert(name.clone());
                    }
                    t += 2;
                    continue;
                }
                Some(Tok::Word(kw)) if kw == "framework" => {
                    if let Some(Tok::Quoted(name)) = toks.get(t + 2) {
                        if !name.is_empty() {
                            frameworks.insert(name.clone());
                        }
                        t += 3;
                        continue;
                    }
                }
                _ => {}
            }
        }
        t += 1;
    }
    (libs, frameworks)
}

fn collect_ambient_xcframeworks(
    built_targets: &BTreeMap<String, BuiltDirectSpmTarget>,
    pbx_targets: &[&ResolvedPbxTarget],
    sdk_target: xcloom_core::config::SdkTarget,
    arch: &str,
) -> Vec<ResolvedXcFrameworkSlice> {
    let mut seen_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut out = Vec::new();
    for art in built_targets.values() {
        for xcf in &art.xcframeworks {
            if seen_dirs.insert(xcf.xcframework_dir.clone()) {
                out.push(xcf.clone());
            }
        }
    }
    for pt in pbx_targets {
        for xcf_p in &pt.xcframeworks {
            if seen_dirs.contains(xcf_p) {
                continue;
            }
            if let Ok(slice) = resolve_xcframework_slice_for_target(xcf_p, sdk_target, arch)
                && seen_dirs.insert(slice.xcframework_dir.clone())
            {
                out.push(slice);
            }
        }
    }
    out.sort_by(|a, b| a.xcframework_dir.cmp(&b.xcframework_dir));
    out
}

/// Match sibling project/SPM `.xcframework` slices that satisfy auto-linked `link "<lib>"` or
/// `link framework "<fw>"` directives from `.systemLibrary`/C modulemaps (or `linkerSettings`) in
/// this dynamic framework's closure, mirroring Xcode's shared `BUILT_PRODUCTS_DIR` `-L`/`-F` search
/// visibility for processed XCFrameworks.
pub(super) fn augment_closure_xcframeworks_for_auto_links(
    closure: &DynamicProductClosure<'_>,
    graph: &FullSpmGraph,
    built_targets: &BTreeMap<String, BuiltDirectSpmTarget>,
    ambient_xcfs: &[ResolvedXcFrameworkSlice],
) -> Vec<ResolvedXcFrameworkSlice> {
    let mut out = closure.xcframeworks.clone();
    if ambient_xcfs.is_empty() {
        return out;
    }
    let mut wanted_libs = closure.linker_libraries.clone();
    let mut wanted_fws = closure.linker_frameworks.clone();
    for tk in &closure.target_keys {
        let mm_path = built_targets
            .get(tk)
            .and_then(|a| a.modulemap_path.as_deref())
            .or_else(|| {
                graph
                    .targets
                    .get(tk)
                    .and_then(|t| t.system_modulemap_path.as_deref())
            });
        if let Some(p) = mm_path
            && let Ok(text) = fs::read_to_string(p)
        {
            let (libs, fws) = parse_modulemap_link_directives(&text);
            wanted_libs.extend(libs);
            wanted_fws.extend(fws);
        }
    }
    if wanted_libs.is_empty() && wanted_fws.is_empty() {
        return out;
    }
    for xcf in ambient_xcfs {
        if out
            .iter()
            .any(|existing| existing.xcframework_dir == xcf.xcframework_dir)
        {
            continue;
        }
        let matched = match xcf.linkage {
            XcFrameworkLinkage::StaticLibrary => xcf
                .binary_path
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|fname| fname.strip_prefix("lib"))
                .and_then(|s| s.strip_suffix(".a"))
                .is_some_and(|stem| wanted_libs.contains(stem)),
            XcFrameworkLinkage::StaticFramework | XcFrameworkLinkage::DynamicFramework => xcf
                .framework_name
                .as_deref()
                .is_some_and(|fw| wanted_fws.contains(fw)),
        };
        if matched {
            out.push(xcf.clone());
        }
    }
    out.sort_by(|a, b| a.xcframework_dir.cmp(&b.xcframework_dir));
    out
}

fn link_one_dynamic_spm_unit(
    unit: &ActiveDynamicSpmUnit,
    closure: &DynamicProductClosure<'_>,
    built_fws: &BTreeMap<DynamicSpmUnitKey, BuiltDynamicSpmFramework>,
    env: &DynamicFwLinkEnv<'_>,
) -> Result<BuiltDynamicSpmFramework> {
    let pkg_ident = &unit.package_identity;
    let fw_name = &unit.framework_name;
    validate_single_path_component(fw_name, "dynamic SwiftPM framework name")?;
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
        sanitize_spm_bundle_id_component(pkg_ident),
        sanitize_spm_bundle_id_component(&unit.logical_name)
    );
    let has_swift = closure.target_keys.iter().any(|tk| {
        env.graph.targets.get(tk).is_some_and(|t| {
            t.sources
                .iter()
                .any(|s| s.language == SourceLanguage::Swift)
        }) || env
            .built_targets
            .get(tk)
            .is_some_and(|a| a.swiftmodule_dir.is_some())
    });
    let link_target = dynamic_spm_link_target(&DynamicSpmLinkTargetSpec {
        package_identity: pkg_ident,
        framework_name: fw_name,
        bundle_id: &bundle_id,
        min_os: fw_min_os,
        linker_frameworks: &closure.linker_frameworks,
        linker_libraries: &closure.linker_libraries,
        dead_code_stripping: env.dead_code_stripping,
        hot_ready: spec.tuning.hot_ready,
        has_swift,
        emit_loader_path_rpath: spec.is_debug
            && (!unit.is_module || !closure.dep_dynamic_units.is_empty()),
    });

    let mut link_spm_deps: Vec<BuiltDirectSpmTarget> = closure
        .dep_dynamic_units
        .iter()
        .filter_map(|dp| {
            let dep_fw = built_fws.get(dp)?;
            Some(BuiltDirectSpmTarget {
                key: format!("dyn::{}", dep_fw.framework_name),
                module_name: dep_fw.framework_name.clone(),
                dynamic_framework_bundle: Some(dep_fw.bundle_dir.clone()),
                dynamic_framework_product_name: Some(dep_fw.product_name.clone()),
                dynamic_framework_digest: Some(dep_fw.digest),
                dynamic_framework_is_promoted: dep_fw.is_promoted,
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

    let effective_xcfs = augment_closure_xcframeworks_for_auto_links(
        closure,
        env.graph,
        env.built_targets,
        env.ambient_xcfs,
    );
    let stage_root = crate::pbxproj_build::unique_cache_tmp_path(env.pkg_fw_root, fw_name, "stage");
    let stage_fw_dir = stage_root.join(format!("{fw_name}.framework"));
    fs::create_dir_all(&stage_fw_dir)?;
    let install_name = format!("@rpath/{fw_name}.framework/{fw_name}");
    let empty_deps = BTreeMap::new();
    let embeds_resource_bundles = unit.is_promoted && !unit.is_module;
    struct StagedDynamicFwParts {
        bin_sha: [u8; 32],
        plist_sha: [u8; 32],
        staged_module_files: Vec<(PathBuf, [u8; 32])>,
    }
    let stage_res = (|| -> Result<StagedDynamicFwParts> {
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
                xcframeworks: &effective_xcfs,
                out_path: &stage_fw_dir.join(fw_name),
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
            build_dynamic_spm_framework_info_plist(&bundle_id, fw_name, dev_lang, fw_min_os, tc);
        let stage_plist = stage_fw_dir.join("Info.plist");
        write_bundle_info_plist_file(&stage_plist, &info_dict, tc.platform, None)?;
        // Empirical Xcode 27.2 (`CODE_SIGN_IDENTITY=-`): ONLY promoted `.automatic` package product
        // frameworks (`<Product>_<hash>_PackageProduct.framework`, `unit.is_promoted && !unit.is_module`)
        // embed SwiftPM resource `.bundle`s inside the `.framework/`. Both explicit `type: .dynamic`
        // products AND promoted internal modules (`<Module>.framework`) stage their resource
        // `.bundle`s only at the host `.app` root.
        if embeds_resource_bundles {
            for (bname, bpath, _) in &closure.resource_bundles {
                clone_or_copy_entry(bpath, &stage_fw_dir.join(bname))?;
            }
        }
        let mut staged_module_files = Vec::new();
        if unit.is_module
            && let Some(mk) = unit.member_keys.first()
            && let Some(art) = env.built_targets.get(mk)
            && let Some(ref smd) = art.swiftmodule_dir
        {
            staged_module_files = stage_promoted_module_swiftmodule(
                &stage_fw_dir,
                smd,
                &art.module_name,
                &fw_triple,
                ctx.stat_cache,
            )?;
        }
        Ok(StagedDynamicFwParts {
            bin_sha: ctx.stat_cache.hash_file(&cas_bin)?.1,
            plist_sha: ctx.stat_cache.hash_file(&stage_plist)?.1,
            staged_module_files,
        })
    })();
    let StagedDynamicFwParts {
        bin_sha,
        plist_sha,
        staged_module_files,
    } = match stage_res {
        Ok(v) => v,
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_root);
            return Err(err);
        }
    };

    let mut dig_h = Sha256::new();
    dig_h.update(b"spm-dyn-fw-bundle-v6\0");
    dig_h.update(bin_sha);
    dig_h.update(plist_sha);
    dig_h.update([u8::from(unit.is_module), u8::from(unit.is_promoted)]);
    if embeds_resource_bundles {
        for (bname, _, bdig) in &closure.resource_bundles {
            dig_h.update(bname.as_bytes());
            dig_h.update(b"\0");
            dig_h.update(bdig.as_bytes());
            dig_h.update(b"\0");
        }
    }
    for (rel, sha) in &staged_module_files {
        dig_h.update(b"mod\0");
        dig_h.update(rel.to_string_lossy().as_bytes());
        dig_h.update(b"\0");
        dig_h.update(sha);
    }
    let fw_digest: [u8; 32] = dig_h.finalize().into();
    let fw_digest_hex = hex::encode(fw_digest);

    let fw_dir = env.pkg_fw_root.join(format!("{fw_name}.framework"));
    let digest_marker = env.pkg_fw_root.join(format!("{fw_name}.framework.digest"));
    let bundles_present = !embeds_resource_bundles
        || closure
            .resource_bundles
            .iter()
            .all(|(bname, _, _)| fw_dir.join(bname).is_dir());
    let modules_current = staged_module_files.iter().all(|(rel, expected_sha)| {
        ctx.stat_cache
            .hash_file(&fw_dir.join(rel))
            .ok()
            .is_some_and(|(_, s)| s == *expected_sha)
    }) && (!staged_module_files.is_empty()
        || !fw_dir.join("Modules").exists());
    let marker_matches = fs::read_to_string(&digest_marker)
        .ok()
        .is_some_and(|s| s.trim() == fw_digest_hex);
    let already_current = fs::symlink_metadata(&fw_dir)
        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        && bundles_present
        && modules_current
        && marker_matches
        && ctx
            .stat_cache
            .hash_file(&fw_dir.join(fw_name))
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
        let _ = fs::write(&digest_marker, &fw_digest_hex);
    }
    let _ = fs::remove_dir_all(&stage_root);
    let member_set: BTreeSet<&str> = unit.member_keys.iter().map(String::as_str).collect();
    let included_static_keys: Vec<String> = closure
        .target_keys
        .iter()
        .filter(|k| !member_set.contains(k.as_str()))
        .cloned()
        .collect();
    Ok(BuiltDynamicSpmFramework {
        product_name: unit.logical_name.clone(),
        framework_name: fw_name.clone(),
        is_promoted: unit.is_promoted,
        bundle_dir: fw_dir,
        digest: fw_digest,
        member_keys: unit.member_keys.clone(),
        included_static_keys,
        dep_dynamic_units: closure.dep_dynamic_units.clone(),
    })
}

fn build_dynamic_spm_framework_info_plist(
    bundle_id: &str,
    fw_name: &str,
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
        ("CFBundleExecutable", fw_name),
        ("CFBundleIdentifier", bundle_id),
        ("CFBundleInfoDictionaryVersion", "6.0"),
        ("CFBundleName", fw_name),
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

/// Mirror Xcode 27.2's `Modules/<Module>.swiftmodule/` bundle layout inside a promoted internal
/// SwiftPM library module framework (`PackageFrameworks/<Module>.framework`), returning the sorted
/// `(rel_path_under_fw, sha256)` list of every staged file so callers hash and verify them cleanly.
fn stage_promoted_module_swiftmodule(
    fw_dir: &Path,
    swiftmodule_dir: &Path,
    module_name: &str,
    triple: &str,
    stat_cache: &StatHashCache,
) -> Result<Vec<(PathBuf, [u8; 32])>> {
    let mod_rel = PathBuf::from("Modules").join(format!("{module_name}.swiftmodule"));
    let mod_root = fw_dir.join(&mod_rel);
    let triple_name = super::super::non_app::module_triple_name(triple);
    let mut created = false;
    let mut staged: Vec<(PathBuf, [u8; 32])> = Vec::new();
    for ext in ["abi.json", "swiftdoc", "swiftmodule"] {
        let src = swiftmodule_dir.join(format!("{module_name}.{ext}"));
        if src.is_file() {
            if !created {
                fs::create_dir_all(&mod_root)?;
                created = true;
            }
            let rel = mod_rel.join(format!("{triple_name}.{ext}"));
            let dst = fw_dir.join(&rel);
            clone_or_copy_entry(&src, &dst)?;
            let sha = stat_cache.hash_file(&dst)?.1;
            staged.push((rel, sha));
        }
    }
    let src_info = swiftmodule_dir.join(format!("{module_name}.swiftsourceinfo"));
    if src_info.is_file() {
        let proj_rel = mod_rel.join("Project");
        fs::create_dir_all(fw_dir.join(&proj_rel))?;
        let rel = proj_rel.join(format!("{triple_name}.swiftsourceinfo"));
        let dst = fw_dir.join(&rel);
        clone_or_copy_entry(&src_info, &dst)?;
        let sha = stat_cache.hash_file(&dst)?.1;
        staged.push((rel, sha));
    }
    staged.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(staged)
}

/// Stage a lightweight compile-time `<Module>.framework/Modules/<Module>.swiftmodule/` stub under
/// `<work_root>/PromotedModuleFrameworks/<Module>-<tag>/` right after a promoted internal SwiftPM
/// module finishes Stage 1 (`-emit-module`). Passing the returned parent directory via `-F` lets
/// Swift consumers (including parallel `pbx_overlap` targets and transitive framework consumers
/// like `WatchApp -> Shared.framework -> HAKit.framework`) discover the promoted module as a
/// framework and emit `LC_LINKER_OPTION: -framework <Module>` identically to Xcode 27.2.
pub(super) fn stage_promoted_module_compile_framework(
    work_root: &Path,
    swiftmodule_dir: &Path,
    module_name: &str,
    triple: &str,
    swiftmodule_digest: Option<[u8; 32]>,
    stat_cache: &StatHashCache,
) -> Result<PathBuf> {
    validate_single_path_component(module_name, "promoted SwiftPM module name")?;
    let triple_name = super::super::non_app::module_triple_name(triple);
    let mut h = Sha256::new();
    h.update(b"spm-promoted-compile-fw-v2\0");
    h.update(module_name.as_bytes());
    h.update(b"\0");
    h.update(triple_name.as_bytes());
    h.update(b"\0");
    if let Some(d) = swiftmodule_digest {
        h.update(b"smod-dig\0");
        h.update(d);
    }
    for ext in ["abi.json", "swiftdoc", "swiftmodule", "swiftsourceinfo"] {
        let p = swiftmodule_dir.join(format!("{module_name}.{ext}"));
        if p.is_file() {
            let sha = stat_cache.hash_file(&p)?.1;
            h.update(ext.as_bytes());
            h.update(b"\0");
            h.update(sha);
        }
    }
    let tag = &hex::encode(h.finalize())[..16];
    let root = work_root.join("PromotedModuleFrameworks");
    fs::create_dir_all(&root)?;
    let parent_dir = root.join(format!("{module_name}-{tag}"));
    let expected_smod = parent_dir
        .join(format!(
            "{module_name}.framework/Modules/{module_name}.swiftmodule"
        ))
        .join(format!("{triple_name}.swiftmodule"));
    if expected_smod.is_file() {
        return Ok(parent_dir);
    }
    let stage_parent =
        crate::pbxproj_build::unique_cache_tmp_path(&root, module_name, "compile-fw");
    let stage_fw = stage_parent.join(format!("{module_name}.framework"));
    fs::create_dir_all(&stage_fw)?;
    if let Err(err) = stage_promoted_module_swiftmodule(
        &stage_fw,
        swiftmodule_dir,
        module_name,
        triple,
        stat_cache,
    ) {
        let _ = fs::remove_dir_all(&stage_parent);
        return Err(err);
    }
    if let Err(err) = fs::rename(&stage_parent, &parent_dir) {
        let _ = fs::remove_dir_all(&stage_parent);
        if !expected_smod.is_file() {
            return Err(err.into());
        }
    }
    Ok(parent_dir)
}
