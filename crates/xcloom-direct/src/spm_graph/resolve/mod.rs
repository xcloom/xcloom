//! Unified SwiftPM product resolution, preflight verification, and stale-hint reconciliation
//! shared by preflight, app builds, unit-test builds, and watchOS companion builds.

mod catalog;
mod closure;
mod manifest_graph;
mod promotion;

#[cfg(test)]
pub(super) use manifest_graph::{
    load_manifest_graph_for_swift_version, parse_declarative_json_to_graph,
    parse_manifest_graph_structural,
};
pub use promotion::{
    cf_string_hash_utf16, compute_package_product_framework_name, plan_spm_dynamic_promotions,
    sanitize_spm_bundle_id_component, validate_dynamic_spm_unit_invariants,
    DynamicSpmUnitInvariantRow, DynamicSpmUnitKey, PromotedDynamicSpmUnit, PromotionProductRef,
    SpmPromotionGraphView, SpmPromotionPlan,
};

use super::graph::normalize_spm_identity;
use crate::pbxproj_build::{
    c99_ext_identifier, display_rel, ensure_path_confined_to_source_root, PbxProject,
    ResolvedPbxTarget,
};
use crate::spm_macros::enforce_zero_trust_spm_tree;
use catalog::{FallbackProvider, PackageProductCatalog};
use closure::{run_spm_product_bfs_closure, ClosureVerifyOptions};
use manifest_graph::{
    load_manifest_graph_with_options, LoadManifestGraphOptions, ManifestTargetKind,
    ParsedManifestGraph,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// Outcome of fast, subprocess-free SwiftPM product verification across a set of Xcode targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpmProductCheckOutcome {
    Ok,
    MissingRemoteCheckouts(Vec<String>),
    Fallback(String),
}

/// Optional target, architecture, and cache parameters for [`verify_pbx_spm_products_for_platform`].
#[derive(Debug, Default, Clone, Copy)]
pub struct PbxSpmVerifyOptions<'a> {
    pub platform: Option<ApplePlatform>,
    pub target_arch: Option<&'a str>,
    pub swift_version_hint: Option<&'a str>,
    pub cache_dir: Option<&'a Path>,
    pub developer_dir: Option<&'a Path>,
    /// When `true` (trusted read-only preflight on a scheme with `BuildAction` `<PreActions>`
    /// shell scripts), local SwiftPM packages or local binary artifacts not yet present on disk
    /// are deferred so `<PreActions>` can download/generate them; confinement is still enforced
    /// and the actual build fails closed if they remain missing after `<PreActions>`.
    pub allow_deferred_local_packages: bool,
}

/// Request parameters for verifying a standalone `Package.swift` for Direct Engine build or test.
pub struct StandaloneSpmVerifyRequest<'a> {
    pub pkg_root: &'a Path,
    pub confine_root: &'a Path,
    pub scheme: &'a str,
    pub platform: ApplePlatform,
    pub for_tests: bool,
    pub cloned_source_packages_dirs: &'a [PathBuf],
    pub allow_untrusted_plugins: bool,
    pub swift_version_hint: Option<&'a str>,
    pub cache_dir: Option<&'a Path>,
    pub developer_dir: Option<&'a Path>,
}

/// Outcome of standalone `Package.swift` Direct Engine preflight verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandaloneSpmVerifyOutcome {
    Ok {
        /// Sorted root `testTarget` names discovered in `Package.swift` (populated when `for_tests`).
        root_test_targets: Vec<String>,
    },
    MissingRemoteCheckouts(Vec<String>),
    UnknownScheme(String),
    Fallback(String),
}

/// Resolved & stale-hint-reconciled seed lists passed into `load_full_spm_graph`.
#[derive(Debug, Clone, Default)]
pub struct SpmProductSeeds {
    pub locals: Vec<PathBuf>,
    pub remotes: Vec<String>,
    pub products: Vec<(Option<String>, String)>,
}

/// Fast verification that EVERY `swift_package_products` entry referenced by any target in
/// `targets` (and ONLY the transitive target & package dependency closure reachable from those
/// requested products) resolves cleanly before the direct engine starts compiling.
///
/// Evaluates SwiftPM `.when(platforms: ...)` dependency conditions against `opts.platform` and
/// checks that every reachable binary target's `.xcframework` carries a slice compatible with
/// `(opts.platform, opts.target_arch)`. When `allow_untrusted_plugins == false` (e.g.
/// `--untrusted-pr`), non-declarative `Package.swift` manifests are never executed via
/// `swift package dump-package`.
pub fn verify_pbx_spm_products_for_platform(
    proj: &PbxProject,
    targets: &[&ResolvedPbxTarget],
    cloned_source_packages_dirs: &[PathBuf],
    allow_untrusted_plugins: bool,
    opts: PbxSpmVerifyOptions<'_>,
) -> SpmProductCheckOutcome {
    let mut catalog =
        PackageProductCatalog::new(proj, cloned_source_packages_dirs, allow_untrusted_plugins);
    let mut missing_remote_identities: Vec<String> = Vec::new();
    let mut seen_missing_norm: BTreeSet<String> = BTreeSet::new();
    let mut seed_wanted_by_dir: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();

    let try_seed_fallback = |catalog: &mut PackageProductCatalog,
                             product_name: &str,
                             seed_wanted: &mut BTreeMap<PathBuf, BTreeSet<String>>|
     -> bool {
        let Some(fb) = catalog.find_fallback_provider(proj, product_name) else {
            return false;
        };
        let dir_opt = match fb {
            FallbackProvider::Local { dir, .. } => Some(dir),
            FallbackProvider::Remote { identity } => catalog.checkouts.get(&identity).cloned(),
        };
        if let Some(dir) = dir_opt {
            seed_wanted
                .entry(dir)
                .or_default()
                .insert(product_name.to_string());
        }
        true
    };
    let resolve_or_defer = |catalog: &mut PackageProductCatalog,
                            product_name: &str,
                            seed_wanted: &mut BTreeMap<PathBuf, BTreeSet<String>>,
                            seen_missing: &mut BTreeSet<String>,
                            missing_out: &mut Vec<String>|
     -> bool {
        try_seed_fallback(catalog, product_name, seed_wanted)
            || catalog.collect_missing_project_remotes(proj, seen_missing, missing_out)
    };

    for t in targets {
        for dep in &t.swift_package_products {
            if let Some(ref pkg_dir) = dep.package_dir {
                let (has_manifest, provides) =
                    catalog.manifest_provides(pkg_dir, &dep.product_name);
                if !has_manifest {
                    if opts.allow_deferred_local_packages
                        && ensure_path_confined_to_source_root(
                            pkg_dir,
                            &proj.source_root,
                            "local SwiftPM package",
                        )
                        .is_ok()
                    {
                        continue;
                    }
                    return SpmProductCheckOutcome::Fallback(format!(
                        "local SwiftPM package '{}' referenced by target '{}' is missing Package.swift",
                        display_rel(pkg_dir, &proj.source_root),
                        t.name
                    ));
                }
                if provides {
                    seed_wanted_by_dir
                        .entry(pkg_dir.clone())
                        .or_default()
                        .insert(dep.product_name.clone());
                    continue;
                }
                if resolve_or_defer(
                    &mut catalog,
                    &dep.product_name,
                    &mut seed_wanted_by_dir,
                    &mut seen_missing_norm,
                    &mut missing_remote_identities,
                ) {
                    continue;
                }
                return SpmProductCheckOutcome::Fallback(format!(
                    "SwiftPM product '{}' referenced by target '{}' not found in local package '{}'",
                    dep.product_name,
                    t.name,
                    display_rel(pkg_dir, &proj.source_root)
                ));
            } else if let Some(raw_ref) = dep
                .package_identity
                .as_deref()
                .or(dep.remote_url.as_deref())
            {
                let ident = normalize_spm_identity(raw_ref);
                let Some(chk_dir) = catalog.checkouts.get(&ident).cloned() else {
                    if !try_seed_fallback(&mut catalog, &dep.product_name, &mut seed_wanted_by_dir)
                        && seen_missing_norm.insert(ident)
                    {
                        missing_remote_identities.push(raw_ref.to_string());
                    }
                    continue;
                };
                let (has_manifest, provides) =
                    catalog.manifest_provides(&chk_dir, &dep.product_name);
                if has_manifest && provides {
                    seed_wanted_by_dir
                        .entry(chk_dir)
                        .or_default()
                        .insert(dep.product_name.clone());
                    continue;
                }
                if resolve_or_defer(
                    &mut catalog,
                    &dep.product_name,
                    &mut seed_wanted_by_dir,
                    &mut seen_missing_norm,
                    &mut missing_remote_identities,
                ) {
                    continue;
                }
                return SpmProductCheckOutcome::Fallback(format!(
                    "SwiftPM product '{}' referenced by target '{}' not found in pre-seeded remote package '{}'",
                    dep.product_name, t.name, raw_ref
                ));
            } else {
                // Package-less `XCSwiftPackageProductDependency` (`package = None`): search all
                // in-scope local packages AND all pre-seeded checkouts of project-level
                // `XCRemoteSwiftPackageReference` packages.
                if resolve_or_defer(
                    &mut catalog,
                    &dep.product_name,
                    &mut seed_wanted_by_dir,
                    &mut seen_missing_norm,
                    &mut missing_remote_identities,
                ) {
                    continue;
                }
                return SpmProductCheckOutcome::Fallback(format!(
                    "SwiftPM product '{}' referenced by target '{}' could not be resolved in local or pre-seeded SourcePackages",
                    dep.product_name, t.name
                ));
            }
        }
    }

    // Walk ONLY the transitive target & package dependency closure reachable from the scheme's
    // requested `swift_package_products`, propagating exact requested product names on every edge
    // so unreferenced test/plugin/executable/binary targets and unreferenced package dependencies
    // (e.g. `openapi-generator`, `swift-docc-plugin`) never cause false fallbacks.
    let bfs: VecDeque<(PathBuf, Option<BTreeSet<String>>)> = seed_wanted_by_dir
        .into_iter()
        .map(|(dir, prods)| (dir, Some(prods)))
        .collect();

    let is_debug_opt: Option<bool> = targets.iter().find_map(|t| {
        t.build_settings
            .get("CONFIGURATION")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|cfg| cfg.eq_ignore_ascii_case("debug"))
    });
    let mut manifest_graph_cache: BTreeMap<PathBuf, Option<ParsedManifestGraph>> = BTreeMap::new();
    let outcome = run_spm_product_bfs_closure(
        &proj.source_root,
        None,
        &mut catalog,
        bfs,
        &mut manifest_graph_cache,
        seen_missing_norm,
        missing_remote_identities,
        ClosureVerifyOptions {
            verify: opts,
            is_debug: is_debug_opt,
        },
    );
    if outcome != SpmProductCheckOutcome::Ok {
        return outcome;
    }
    match promotion::preflight_dynamic_spm_requirements(
        targets,
        opts.platform,
        &catalog,
        &manifest_graph_cache,
    ) {
        Some(reason) => SpmProductCheckOutcome::Fallback(reason),
        None => SpmProductCheckOutcome::Ok,
    }
}

pub fn pbx_spm_dep_pkg_hint(
    req: &crate::pbxproj_build::PbxSwiftPackageProductDep,
) -> Option<String> {
    req.package_identity
        .as_deref()
        .or_else(|| {
            req.package_dir
                .as_ref()
                .and_then(|d| d.file_name())
                .and_then(|s| s.to_str())
        })
        .or(req.remote_url.as_deref())
        .map(normalize_spm_identity)
}

/// Verify a standalone SwiftPM `Package.swift` for Direct Engine `build` or `test` eligibility:
/// enforces confinement, checks zero-trust manifest rules under `!allow_untrusted_plugins`,
/// validates optional `--scheme` against products/targets/tests, and walks the transitive active
/// dependency closure for the requested `ApplePlatform` to catch missing local packages, binary
/// artifacts, or missing remote checkouts (`MissingRemoteCheckouts`).
pub fn verify_standalone_spm_package_with_options(
    req: &StandaloneSpmVerifyRequest<'_>,
) -> StandaloneSpmVerifyOutcome {
    let pkg_canon = fs::canonicalize(req.pkg_root).unwrap_or_else(|_| req.pkg_root.to_path_buf());
    let confine_canon =
        fs::canonicalize(req.confine_root).unwrap_or_else(|_| req.confine_root.to_path_buf());
    if let Err(e) = ensure_path_confined_to_source_root(&pkg_canon, &confine_canon, "SwiftPM root")
    {
        return StandaloneSpmVerifyOutcome::Fallback(format!("{e:#}"));
    }
    if !req.allow_untrusted_plugins
        && let Err(e) = enforce_zero_trust_spm_tree(&pkg_canon, &confine_canon, None, true)
    {
        return StandaloneSpmVerifyOutcome::Fallback(format!("{e:#}"));
    }

    let Some(root_graph) = load_manifest_graph_with_options(
        &pkg_canon,
        LoadManifestGraphOptions {
            allow_untrusted_plugins: req.allow_untrusted_plugins,
            swift_version_hint: req.swift_version_hint,
            cache_dir: req.cache_dir,
            developer_dir: req.developer_dir,
            platform: Some(req.platform),
            is_debug: None,
        },
    ) else {
        return StandaloneSpmVerifyOutcome::Fallback(format!(
            "unable to parse Package.swift in {}",
            pkg_canon.display()
        ));
    };

    let pkg_dir_ident = pkg_canon
        .file_name()
        .and_then(|s| s.to_str())
        .map(normalize_spm_identity)
        .unwrap_or_default();
    let scheme_trimmed = req.scheme.trim();
    let scheme_matches_pkg = !scheme_trimmed.is_empty()
        && (root_graph
            .package_name_ident
            .as_deref()
            .is_some_and(|p| p == normalize_spm_identity(scheme_trimmed))
            || (!pkg_dir_ident.is_empty()
                && pkg_dir_ident == normalize_spm_identity(scheme_trimmed)));

    let mut root_test_targets: Vec<String> = root_graph
        .targets
        .values()
        .filter(|t| t.kind == ManifestTargetKind::Test)
        .map(|t| t.name.clone())
        .collect();
    root_test_targets.sort();

    let selected_root_targets: BTreeSet<String> = if req.for_tests {
        if root_test_targets.is_empty() {
            return StandaloneSpmVerifyOutcome::Fallback(
                "standalone Package.swift declares no testTarget".to_string(),
            );
        }
        if scheme_trimmed.is_empty() || scheme_matches_pkg {
            root_test_targets.iter().cloned().collect()
        } else {
            let matched: BTreeSet<String> = root_test_targets
                .iter()
                .filter(|tn| {
                    tn.as_str() == scheme_trimmed || c99_ext_identifier(tn) == scheme_trimmed
                })
                .cloned()
                .collect();
            if matched.is_empty() {
                return StandaloneSpmVerifyOutcome::UnknownScheme(format!(
                    "testTarget '{}' not found in {} (available: {:?})",
                    scheme_trimmed,
                    pkg_canon.display(),
                    root_test_targets
                ));
            }
            matched
        }
    } else {
        let mut buildable: Vec<String> = root_graph
            .targets
            .values()
            .filter(|t| {
                matches!(
                    t.kind,
                    ManifestTargetKind::Regular | ManifestTargetKind::Executable
                )
            })
            .map(|t| t.name.clone())
            .collect();
        buildable.sort();
        if buildable.is_empty() {
            return StandaloneSpmVerifyOutcome::Fallback(
                "standalone Package.swift declares no buildable library or executable target"
                    .to_string(),
            );
        }
        if scheme_trimmed.is_empty() || scheme_matches_pkg {
            buildable.iter().cloned().collect()
        } else if let Some(prod_targets) = root_graph.products.get(scheme_trimmed) {
            let filtered: BTreeSet<String> = prod_targets
                .iter()
                .filter(|tn| root_graph.targets.contains_key(*tn))
                .cloned()
                .collect();
            if filtered.is_empty() {
                prod_targets.iter().cloned().collect()
            } else {
                filtered
            }
        } else {
            let matched: BTreeSet<String> = buildable
                .iter()
                .filter(|tn| {
                    tn.as_str() == scheme_trimmed || c99_ext_identifier(tn) == scheme_trimmed
                })
                .cloned()
                .collect();
            if matched.is_empty() {
                let prod_names: Vec<&str> =
                    root_graph.products.keys().map(String::as_str).collect();
                return StandaloneSpmVerifyOutcome::UnknownScheme(format!(
                    "scheme/target '{}' not found in {} (available products: {:?}, targets: {:?})",
                    scheme_trimmed,
                    pkg_canon.display(),
                    prod_names,
                    buildable
                ));
            }
            matched
        }
    };

    let mut catalog = PackageProductCatalog::for_standalone(
        &confine_canon,
        req.cloned_source_packages_dirs,
        req.allow_untrusted_plugins,
    );
    let mut preseeded_cache = BTreeMap::new();
    preseeded_cache.insert(pkg_canon.clone(), Some(root_graph));
    let mut bfs = VecDeque::new();
    bfs.push_back((pkg_canon, Some(selected_root_targets)));

    match run_spm_product_bfs_closure(
        &confine_canon,
        Some(&confine_canon),
        &mut catalog,
        bfs,
        &mut preseeded_cache,
        BTreeSet::new(),
        Vec::new(),
        ClosureVerifyOptions {
            verify: PbxSpmVerifyOptions {
                platform: Some(req.platform),
                target_arch: None,
                swift_version_hint: req.swift_version_hint,
                cache_dir: req.cache_dir,
                developer_dir: req.developer_dir,
                allow_deferred_local_packages: false,
            },
            is_debug: None,
        },
    ) {
        SpmProductCheckOutcome::Ok => StandaloneSpmVerifyOutcome::Ok { root_test_targets },
        SpmProductCheckOutcome::MissingRemoteCheckouts(ids) => {
            StandaloneSpmVerifyOutcome::MissingRemoteCheckouts(ids)
        }
        SpmProductCheckOutcome::Fallback(reason) => StandaloneSpmVerifyOutcome::Fallback(reason),
    }
}

/// Collect raw SwiftPM seed lists (`locals`, `remotes`, `(pkg_hint, product)`) for `targets`
/// without inspecting manifests on disk.
pub fn collect_pbx_spm_seeds(proj: &PbxProject, targets: &[&ResolvedPbxTarget]) -> SpmProductSeeds {
    let mut locals: Vec<PathBuf> = Vec::new();
    let mut remotes: Vec<String> = Vec::new();
    let mut products: Vec<(Option<String>, String)> = Vec::new();
    let mut any_packageless_dep = false;

    let push_uniq = |v: &mut Vec<PathBuf>, p: &PathBuf| {
        if !v.contains(p) {
            v.push(p.clone());
        }
    };
    let push_remote = |v: &mut Vec<String>, raw: &str| {
        let norm = normalize_spm_identity(raw);
        if !v.contains(&norm) {
            v.push(norm);
        }
    };
    for t in targets {
        for pd in &t.swift_package_products {
            products.push((pbx_spm_dep_pkg_hint(pd), pd.product_name.clone()));
            if let Some(ref d) = pd.package_dir {
                push_uniq(&mut locals, d);
            } else if pd.package_identity.is_none() && pd.remote_url.is_none() {
                any_packageless_dep = true;
            }
            if let Some(id) = pd.package_identity.as_deref().or(pd.remote_url.as_deref()) {
                push_remote(&mut remotes, id);
            }
        }
    }
    if any_packageless_dep || (locals.is_empty() && remotes.is_empty()) {
        for d in &proj.local_spm_packages {
            push_uniq(&mut locals, d);
        }
        for r in &proj.remote_spm_packages {
            push_remote(&mut remotes, &r.identity);
        }
    }
    SpmProductSeeds {
        locals,
        remotes,
        products,
    }
}

/// Reconcile stale `XCSwiftPackageProductDependency` package hints (e.g. `productName =
/// PulseLogHandler` pointing to `package = Pulse` after `PulseLogHandler` split into its own
/// project-level `XCRemoteSwiftPackageReference`) so `load_full_spm_graph` seeds and activates the
/// package that actually exports the product.
pub fn reconcile_stale_pbx_spm_seeds(
    proj: &PbxProject,
    cloned_source_packages_dirs: &[PathBuf],
    seeds: &mut SpmProductSeeds,
) {
    let mut catalog = PackageProductCatalog::new(proj, cloned_source_packages_dirs, false);
    for (pkg_hint, prod_name) in seeds.products.iter_mut() {
        let &mut Some(ref hint) = pkg_hint else {
            continue;
        };
        let hint_norm = normalize_spm_identity(hint);
        let hinted_dir = catalog
            .local_by_ident
            .get(&hint_norm)
            .or_else(|| catalog.checkouts.get(&hint_norm))
            .cloned();
        let hinted_provides =
            hinted_dir.is_some_and(|hdir| catalog.manifest_provides(&hdir, prod_name).1);
        if hinted_provides {
            continue;
        }
        match catalog.find_fallback_provider(proj, prod_name) {
            Some(FallbackProvider::Local { identity, dir }) => {
                if !seeds.locals.contains(&dir) {
                    seeds.locals.push(dir);
                }
                if !identity.is_empty() {
                    *pkg_hint = Some(identity);
                }
            }
            Some(FallbackProvider::Remote { identity }) => {
                if !seeds.remotes.contains(&identity) {
                    seeds.remotes.push(identity.clone());
                }
                *pkg_hint = Some(identity);
            }
            None => {}
        }
    }
}

/// Unified entry point for app, unit-test, and watchOS direct builds: collects SwiftPM seeds for
/// `targets` and reconciles any stale `XCSwiftPackageProductDependency` package hints against
/// local and pre-seeded `SourcePackages` manifests.
pub fn collect_and_reconcile_pbx_spm_seeds(
    proj: &PbxProject,
    targets: &[&ResolvedPbxTarget],
    cloned_source_packages_dirs: &[PathBuf],
) -> SpmProductSeeds {
    let mut seeds = collect_pbx_spm_seeds(proj, targets);
    if !seeds.products.is_empty() {
        reconcile_stale_pbx_spm_seeds(proj, cloned_source_packages_dirs, &mut seeds);
    }
    seeds
}
