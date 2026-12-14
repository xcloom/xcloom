//! Transitive SwiftPM product BFS closure, binary `.xcframework` slice verification,
//! and duplicate static-product detection across same-process Mach-O images.

use super::super::declarative::prescan_package_swift_dep_refs;
use super::super::graph::{normalize_spm_identity, parse_swift_version_tuple};
use super::super::plugins;
use super::catalog::PackageProductCatalog;
use super::manifest_graph::{
    detect_host_swift_version_for_preflight, load_manifest_graph_with_options,
    LoadManifestGraphOptions, ManifestPluginUsage, ManifestTargetDep, ManifestTargetKind,
    ParsedManifestGraph,
};
use super::{PbxSpmVerifyOptions, SpmProductCheckOutcome};
use crate::pbxproj_build::{display_rel, ensure_path_confined_to_source_root};
use crate::spm_macros::dir_has_any_spm_manifest;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

pub(super) fn lookup_cached_graph<'a>(
    dir: &Path,
    cache: &'a BTreeMap<PathBuf, Option<ParsedManifestGraph>>,
) -> Option<(PathBuf, &'a ParsedManifestGraph)> {
    let c = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    cache.get(&c).and_then(|g| g.as_ref()).map(|g| (c, g))
}

pub(super) fn resolve_dep_pkg_dir_for_closure(
    cur_g: &ParsedManifestGraph,
    package_ref: &str,
    catalog: &PackageProductCatalog,
) -> Option<PathBuf> {
    let norm = normalize_spm_identity(package_ref);
    let lookup_cat = |k: &str| {
        catalog
            .checkouts
            .get(k)
            .or_else(|| catalog.local_by_ident.get(k))
    };
    let raw = cur_g
        .local_deps
        .get(&norm)
        .or_else(|| cur_g.remote_deps.get(&norm).and_then(|r| lookup_cat(r)))
        .or_else(|| lookup_cat(&norm))?;
    Some(fs::canonicalize(raw).unwrap_or_else(|_| raw.clone()))
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ClosureVerifyOptions<'a> {
    pub(super) verify: PbxSpmVerifyOptions<'a>,
    pub(super) is_debug: Option<bool>,
}

pub(super) fn preload_manifest_graphs(
    dirs: &[(PathBuf, PathBuf)],
    allow_untrusted_plugins: bool,
    opts: ClosureVerifyOptions<'_>,
    cache: &mut BTreeMap<PathBuf, Option<ParsedManifestGraph>>,
) {
    let load_opts = LoadManifestGraphOptions {
        allow_untrusted_plugins,
        swift_version_hint: opts.verify.swift_version_hint,
        cache_dir: opts.verify.cache_dir,
        developer_dir: opts.verify.developer_dir,
        platform: opts.verify.platform,
        is_debug: opts.is_debug,
    };
    let loaded: Vec<(PathBuf, Option<ParsedManifestGraph>)> = dirs
        .par_iter()
        .map(|(canon, dir)| {
            (
                canon.clone(),
                load_manifest_graph_with_options(dir, load_opts),
            )
        })
        .collect();
    for (canon, g) in loaded {
        cache.insert(canon, g);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_spm_product_bfs_closure(
    source_root: &Path,
    confine_root: Option<&Path>,
    catalog: &mut PackageProductCatalog,
    bfs: VecDeque<(PathBuf, Option<BTreeSet<String>>)>,
    manifest_graph_cache: &mut BTreeMap<PathBuf, Option<ParsedManifestGraph>>,
    mut seen_missing_norm: BTreeSet<String>,
    mut missing_remote_identities: Vec<String>,
    opts: ClosureVerifyOptions<'_>,
) -> SpmProductCheckOutcome {
    let PbxSpmVerifyOptions {
        platform,
        target_arch,
        swift_version_hint,
        cache_dir,
        developer_dir,
        allow_deferred_local_packages,
    } = opts.verify;
    let is_debug = opts.is_debug;
    let mut inspected_products_by_dir: BTreeMap<PathBuf, BTreeSet<(String, bool)>> =
        BTreeMap::new();
    let mut inspected_targets_by_dir: BTreeMap<PathBuf, BTreeSet<(String, bool)>> = BTreeMap::new();
    let mut fallback_prescanned_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut bfs: VecDeque<(PathBuf, Option<BTreeSet<String>>, bool)> =
        bfs.into_iter().map(|(d, p)| (d, p, false)).collect();

    // Pre-warm all manifest dumps reachable via fast (<1ms) `prescan_package_swift_dep_refs` from
    // the initial BFS seeds in ONE parallel wave instead of 3-4 sequential BFS waves (~8s saved on
    // large SwiftPM graphs such as Swiftfin on cold builds).
    if !bfs.is_empty() {
        let mut pre_queue: VecDeque<PathBuf> = bfs.iter().map(|(d, _, _)| d.clone()).collect();
        let mut pre_seen: BTreeSet<PathBuf> = BTreeSet::new();
        let mut pre_dirs: Vec<(PathBuf, PathBuf)> = Vec::new();
        while let Some(dir) = pre_queue.pop_front() {
            let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if !pre_seen.insert(canon.clone()) {
                continue;
            }
            if !dir.is_dir() || !dir_has_any_spm_manifest(&dir) {
                continue;
            }
            if !manifest_graph_cache.contains_key(&canon) {
                pre_dirs.push((canon, dir.clone()));
            }
            let (sub_locals, sub_remotes) = prescan_package_swift_dep_refs(&dir);
            for sl in sub_locals {
                if let Some(cr) = confine_root
                    && ensure_path_confined_to_source_root(&sl, cr, "local SwiftPM package")
                        .is_err()
                {
                    continue;
                }
                if sl.is_dir() && dir_has_any_spm_manifest(&sl) {
                    pre_queue.push_back(sl);
                }
            }
            for sr in sub_remotes {
                let norm = normalize_spm_identity(&sr);
                if let Some(chk) = catalog.checkouts.get(&norm) {
                    pre_queue.push_back(chk.clone());
                } else if let Some(loc) = catalog.local_by_ident.get(&norm) {
                    pre_queue.push_back(loc.clone());
                }
            }
        }
        if !pre_dirs.is_empty() {
            preload_manifest_graphs(
                &pre_dirs,
                catalog.allow_untrusted_plugins,
                opts,
                manifest_graph_cache,
            );
        }
    }

    while !bfs.is_empty() {
        // Preload every uncached package manifest in the current BFS wave in parallel so
        // imperative manifests invoking `swift package dump-package` never serialize across cores.
        let mut wave_uncached: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut wave_seen: BTreeSet<PathBuf> = BTreeSet::new();
        for (dir, _, _) in &bfs {
            let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
            if !manifest_graph_cache.contains_key(&canon) && wave_seen.insert(canon.clone()) {
                wave_uncached.push((canon, dir.clone()));
            }
        }
        if wave_uncached.len() > 1 {
            if swift_version_hint
                .map(str::trim)
                .filter(|s| parse_swift_version_tuple(s).is_some())
                .is_none()
            {
                let _ = detect_host_swift_version_for_preflight();
            }
            preload_manifest_graphs(
                &wave_uncached,
                catalog.allow_untrusted_plugins,
                opts,
                manifest_graph_cache,
            );
        }

        let wave_len = bfs.len();
        for _ in 0..wave_len {
            let Some((pkg_dir, wanted_prods_opt, pkg_from_plugin)) = bfs.pop_front() else {
                break;
            };
            let canon = fs::canonicalize(&pkg_dir).unwrap_or_else(|_| pkg_dir.clone());
            let pkg_ident = pkg_dir
                .file_name()
                .and_then(|s| s.to_str())
                .map(normalize_spm_identity)
                .unwrap_or_else(|| "package".to_string());

            let new_wanted: Option<Vec<String>> = match wanted_prods_opt {
                Some(prods) => {
                    let seen_set = inspected_products_by_dir.entry(canon.clone()).or_default();
                    let fresh: Vec<String> = prods
                        .into_iter()
                        .filter(|p| seen_set.insert((p.clone(), pkg_from_plugin)))
                        .collect();
                    if fresh.is_empty() {
                        continue;
                    }
                    Some(fresh)
                }
                None => {
                    if !fallback_prescanned_dirs.insert(canon.clone()) {
                        continue;
                    }
                    None
                }
            };

            let graph_opt = manifest_graph_cache
                .entry(canon.clone())
                .or_insert_with(|| {
                    load_manifest_graph_with_options(
                        &pkg_dir,
                        LoadManifestGraphOptions {
                            allow_untrusted_plugins: catalog.allow_untrusted_plugins,
                            swift_version_hint,
                            cache_dir,
                            developer_dir,
                            platform,
                            is_debug,
                        },
                    )
                })
                .clone();

            let Some(graph) = graph_opt.filter(|g| !g.targets.is_empty() || !g.products.is_empty())
            else {
                // Truly opaque imperative manifest with zero structurally parseable products/targets:
                // fall back once to prescanning declared package dependencies.
                if fallback_prescanned_dirs.insert(canon.clone()) || new_wanted.is_none() {
                    let (sub_locals, sub_remotes) = prescan_package_swift_dep_refs(&pkg_dir);
                    for sl in sub_locals {
                        if let Some(cr) = confine_root
                            && let Err(e) = ensure_path_confined_to_source_root(
                                &sl,
                                cr,
                                "local SwiftPM package",
                            )
                        {
                            return SpmProductCheckOutcome::Fallback(format!("{e:#}"));
                        }
                        if !sl.is_dir() || !dir_has_any_spm_manifest(&sl) {
                            if allow_deferred_local_packages {
                                continue;
                            }
                            return SpmProductCheckOutcome::Fallback(format!(
                            "transitive local SwiftPM package '{}' referenced by '{}' is missing Package.swift",
                            display_rel(&sl, source_root),
                            pkg_ident
                        ));
                        }
                        bfs.push_back((sl, None, pkg_from_plugin));
                    }
                    for sr in sub_remotes {
                        let norm = normalize_spm_identity(&sr);
                        if let Some(chk) = catalog.checkouts.get(&norm).cloned() {
                            bfs.push_back((chk, None, pkg_from_plugin));
                        } else if let Some(loc) = catalog.local_by_ident.get(&norm).cloned() {
                            bfs.push_back((loc, None, pkg_from_plugin));
                        } else if seen_missing_norm.insert(norm) {
                            missing_remote_identities.push(sr);
                        }
                    }
                }
                continue;
            };

            let mut target_queue: VecDeque<(String, bool)> = VecDeque::new();
            if let Some(ref fresh_prods) = new_wanted {
                for p in fresh_prods {
                    if let Some(tlist) = graph.products.get(p) {
                        for tn in tlist {
                            target_queue.push_back((tn.clone(), pkg_from_plugin));
                        }
                    } else if graph.targets.contains_key(p) {
                        target_queue.push_back((p.clone(), pkg_from_plugin));
                    }
                }
            } else {
                for (tn, tinfo) in &graph.targets {
                    if matches!(
                        tinfo.kind,
                        ManifestTargetKind::Regular
                            | ManifestTargetKind::Executable
                            | ManifestTargetKind::System
                            | ManifestTargetKind::Macro
                    ) {
                        target_queue.push_back((tn.clone(), pkg_from_plugin));
                    }
                }
            }

            let enqueue_dep_package = |package_ref: &str,
                                       product_name: &str,
                                       from_plugin: bool,
                                       catalog_ref: &PackageProductCatalog,
                                       bfs_q: &mut VecDeque<(
                PathBuf,
                Option<BTreeSet<String>>,
                bool,
            )>,
                                       seen_missing: &mut BTreeSet<String>,
                                       missing_out: &mut Vec<String>|
             -> Option<SpmProductCheckOutcome> {
                let norm = normalize_spm_identity(package_ref);
                let mut wanted = BTreeSet::new();
                wanted.insert(product_name.to_string());
                if let Some(lp) = graph.local_deps.get(&norm) {
                    if let Some(cr) = confine_root
                        && let Err(e) =
                            ensure_path_confined_to_source_root(lp, cr, "local SwiftPM package")
                    {
                        return Some(SpmProductCheckOutcome::Fallback(format!("{e:#}")));
                    }
                    if !lp.is_dir() || !dir_has_any_spm_manifest(lp) {
                        if allow_deferred_local_packages {
                            return None;
                        }
                        return Some(SpmProductCheckOutcome::Fallback(format!(
                            "transitive local SwiftPM package '{}' referenced by '{}' is missing Package.swift",
                            display_rel(lp, source_root),
                            pkg_ident
                        )));
                    }
                    bfs_q.push_back((lp.clone(), Some(wanted), from_plugin));
                    return None;
                }
                let remote_ident = graph
                    .remote_deps
                    .get(&norm)
                    .cloned()
                    .unwrap_or_else(|| norm.clone());
                if let Some(chk) = catalog_ref
                    .checkouts
                    .get(&remote_ident)
                    .or_else(|| catalog_ref.checkouts.get(&norm))
                    .cloned()
                {
                    bfs_q.push_back((chk, Some(wanted), from_plugin));
                } else if let Some(loc) = catalog_ref
                    .local_by_ident
                    .get(&remote_ident)
                    .or_else(|| catalog_ref.local_by_ident.get(&norm))
                    .cloned()
                {
                    bfs_q.push_back((loc, Some(wanted), from_plugin));
                } else if !remote_ident.is_empty() && seen_missing.insert(remote_ident.clone()) {
                    missing_out.push(remote_ident);
                }
                None
            };

            while let Some((tname, from_plugin)) = target_queue.pop_front() {
                let seen_targets = inspected_targets_by_dir.entry(canon.clone()).or_default();
                if !seen_targets.insert((tname.clone(), from_plugin)) {
                    continue;
                }
                let Some(tinfo) = graph.targets.get(&tname) else {
                    continue;
                };
                let dep_from_plugin = from_plugin || tinfo.kind == ManifestTargetKind::Plugin;

                if tinfo.kind == ManifestTargetKind::Binary {
                    if from_plugin {
                        // SE-0305 plugin host-tool binary target (`.artifactbundle`) rather than a
                        // linked `.xcframework`: verify a host-compatible executable exists in the
                        // bundle (or trigger remote resolution when artifacts have not been seeded).
                        let local_is_ab = tinfo.local_binary_path.as_deref().is_some_and(|rel| {
                            Path::new(rel)
                                .extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("artifactbundle"))
                        });
                        if let Some(ref rel) = tinfo.local_binary_path
                            && local_is_ab
                        {
                            let local_ab = pkg_dir.join(rel);
                            if let Err(e) = ensure_path_confined_to_source_root(
                                &local_ab,
                                &pkg_dir,
                                "SwiftPM plugin artifactbundle path",
                            ) {
                                return SpmProductCheckOutcome::Fallback(format!("{e:#}"));
                            }
                            if let Err(e) = plugins::parse_artifactbundle_host_tools(&local_ab) {
                                return SpmProductCheckOutcome::Fallback(format!(
                                    "SwiftPM plugin binary target '{}' in package '{}' has unusable local .artifactbundle '{}': {e:#}",
                                    tinfo.name, pkg_ident, rel
                                ));
                            }
                            continue;
                        }
                        if let Some(ab_path) = catalog.artifact_bundle_path(
                            &pkg_ident,
                            graph.package_name_ident.as_deref(),
                            &tinfo.name,
                        ) {
                            if let Err(e) = plugins::parse_artifactbundle_host_tools(ab_path) {
                                return SpmProductCheckOutcome::Fallback(format!(
                                    "SwiftPM plugin binary target '{}' in package '{}' has incompatible .artifactbundle for host macOS: {e:#}",
                                    tinfo.name, pkg_ident
                                ));
                            }
                            continue;
                        }
                        if catalog
                            .binary_artifact_path(
                                &pkg_ident,
                                graph.package_name_ident.as_deref(),
                                &tinfo.name,
                            )
                            .is_none()
                            && tinfo.local_binary_path.is_none()
                        {
                            if !catalog.has_resolved_binary_artifacts {
                                let key = format!(
                                    "binary:{pkg_ident}:{}",
                                    tinfo.name.to_ascii_lowercase()
                                );
                                if seen_missing_norm.insert(key) {
                                    missing_remote_identities.push(tinfo.name.clone());
                                }
                                continue;
                            }
                            return SpmProductCheckOutcome::Fallback(format!(
                                "SwiftPM plugin binary target '{}' in package '{}' has no pre-seeded .artifactbundle artifact",
                                tinfo.name, pkg_ident
                            ));
                        }
                    }
                    let resolved_xcf: Option<PathBuf> = if let Some(ref rel) =
                        tinfo.local_binary_path
                    {
                        let local_xcf = pkg_dir.join(rel);
                        if let Err(e) = ensure_path_confined_to_source_root(
                            &local_xcf,
                            &pkg_dir,
                            "SwiftPM binary target path",
                        ) {
                            return SpmProductCheckOutcome::Fallback(format!("{e:#}"));
                        }
                        if !local_xcf.is_dir() {
                            if allow_deferred_local_packages {
                                None
                            } else {
                                return SpmProductCheckOutcome::Fallback(format!(
                                    "SwiftPM binary target '{}' in package '{}' references missing local artifact '{}'",
                                    tinfo.name, pkg_ident, rel
                                ));
                            }
                        } else {
                            Some(local_xcf)
                        }
                    } else if let Some(art_xcf) = catalog.binary_artifact_path(
                        &pkg_ident,
                        graph.package_name_ident.as_deref(),
                        &tinfo.name,
                    ) {
                        Some(art_xcf.to_path_buf())
                    } else {
                        if !catalog.has_resolved_binary_artifacts {
                            let key =
                                format!("binary:{pkg_ident}:{}", tinfo.name.to_ascii_lowercase());
                            if seen_missing_norm.insert(key) {
                                missing_remote_identities.push(tinfo.name.clone());
                            }
                        } else {
                            return SpmProductCheckOutcome::Fallback(format!(
                            "SwiftPM binary target '{}' in package '{}' has no pre-seeded .xcframework artifact",
                            tinfo.name, pkg_ident
                        ));
                        }
                        None
                    };
                    if let Some(fail) = resolved_xcf.as_deref().and_then(|p| {
                        check_binary_xcf_slice(p, &tinfo.name, &pkg_ident, platform, target_arch)
                    }) {
                        return fail;
                    }
                }

                for dep in &tinfo.deps {
                    match dep {
                        ManifestTargetDep::Target(dn) => {
                            target_queue.push_back((dn.clone(), dep_from_plugin));
                        }
                        ManifestTargetDep::Product {
                            product_name,
                            package_ref,
                        } => {
                            if let Some(fail) = enqueue_dep_package(
                                package_ref,
                                product_name,
                                dep_from_plugin,
                                catalog,
                                &mut bfs,
                                &mut seen_missing_norm,
                                &mut missing_remote_identities,
                            ) {
                                return fail;
                            }
                        }
                        ManifestTargetDep::ByName(bn) => {
                            if graph.targets.contains_key(bn) {
                                target_queue.push_back((bn.clone(), dep_from_plugin));
                                continue;
                            }
                            let norm = normalize_spm_identity(bn);
                            if graph.local_deps.contains_key(&norm)
                                || graph.remote_deps.contains_key(&norm)
                            {
                                if let Some(fail) = enqueue_dep_package(
                                    bn,
                                    bn,
                                    dep_from_plugin,
                                    catalog,
                                    &mut bfs,
                                    &mut seen_missing_norm,
                                    &mut missing_remote_identities,
                                ) {
                                    return fail;
                                }
                                continue;
                            }
                            // Search declared local & already-checked-out remote dependencies for the
                            // package exporting product `bn`.
                            let cand_dirs: Vec<PathBuf> = graph
                                .local_deps
                                .values()
                                .filter(|lp| {
                                    confine_root.is_none_or(|cr| {
                                        ensure_path_confined_to_source_root(
                                            lp,
                                            cr,
                                            "local SwiftPM package",
                                        )
                                        .is_ok()
                                    })
                                })
                                .cloned()
                                .chain(graph.remote_deps.values().filter_map(|rid| {
                                    catalog
                                        .checkouts
                                        .get(rid)
                                        .or_else(|| catalog.local_by_ident.get(rid))
                                        .cloned()
                                }))
                                .collect();
                            let matched_dep_dir = cand_dirs
                                .into_iter()
                                .find(|cand| catalog.manifest_provides(cand, bn).1);
                            if let Some(dep_dir) = matched_dep_dir {
                                bfs.push_back((
                                    dep_dir,
                                    Some(BTreeSet::from([bn.clone()])),
                                    dep_from_plugin,
                                ));
                            } else if dep_from_plugin
                                && let Some(ab_path) = catalog.artifact_bundle_path(
                                    &pkg_ident,
                                    graph.package_name_ident.as_deref(),
                                    bn,
                                )
                            {
                                if let Err(e) = plugins::parse_artifactbundle_host_tools(ab_path) {
                                    return SpmProductCheckOutcome::Fallback(format!(
                                        "SwiftPM plugin binary target '{bn}' in package '{pkg_ident}' has incompatible .artifactbundle for host macOS: {e:#}"
                                    ));
                                }
                                continue;
                            } else if let Some(art_xcf) = catalog.binary_artifact_path(
                                &pkg_ident,
                                graph.package_name_ident.as_deref(),
                                bn,
                            ) {
                                if let Some(fail) = check_binary_xcf_slice(
                                    art_xcf,
                                    bn,
                                    &pkg_ident,
                                    platform,
                                    target_arch,
                                ) {
                                    return fail;
                                }
                                continue;
                            } else {
                                // If none of the already-present declared dependencies provide `bn`,
                                // request resolution for any declared remote dependencies missing a checkout.
                                for rid in graph.remote_deps.values() {
                                    if !catalog.checkouts.contains_key(rid)
                                        && !catalog.local_by_ident.contains_key(rid)
                                        && seen_missing_norm.insert(rid.clone())
                                    {
                                        missing_remote_identities.push(rid.clone());
                                    }
                                }
                            }
                        }
                    }
                }

                for pu in &tinfo.plugin_usages {
                    match pu {
                        ManifestPluginUsage::LocalPlugin(pn) => {
                            target_queue.push_back((pn.clone(), true));
                        }
                        ManifestPluginUsage::PackagePlugin {
                            plugin_name,
                            package_ref,
                        } => {
                            if let Some(fail) = enqueue_dep_package(
                                package_ref,
                                plugin_name,
                                true,
                                catalog,
                                &mut bfs,
                                &mut seen_missing_norm,
                                &mut missing_remote_identities,
                            ) {
                                return fail;
                            }
                        }
                    }
                }
            }
        }
    }

    if !missing_remote_identities.is_empty() {
        return SpmProductCheckOutcome::MissingRemoteCheckouts(missing_remote_identities);
    }

    SpmProductCheckOutcome::Ok
}

pub(super) fn check_binary_xcf_slice(
    xcf_path: &Path,
    target_name: &str,
    pkg_ident: &str,
    platform: Option<ApplePlatform>,
    target_arch: Option<&str>,
) -> Option<SpmProductCheckOutcome> {
    let plat = platform?;
    let arch = target_arch.unwrap_or_else(|| crate::direct_macos::default_arch_for_platform(plat));
    crate::xcframework::preflight_check_xcframework_slice(xcf_path, plat, arch)
        .err()
        .map(|e| {
            SpmProductCheckOutcome::Fallback(format!(
                "SwiftPM binary target '{target_name}' in package '{pkg_ident}' has incompatible .xcframework for direct engine: {e:#}"
            ))
        })
}
