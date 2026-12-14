//! Fixed-point dynamic promotion planner for automatic SwiftPM library diamonds, mirroring
//! Xcode 27.2's `SWBTaskConstruction.GlobalProductPlan.resolveDiamondProblemsInPackages` and
//! `SwiftPM.framework`'s `PackagePIFBuilder.computePackageProductFrameworkName`.
//!
//! Pure, zero-I/O, cross-platform (macOS + Linux) module shared as the single owner by both
//! preflight (`ManifestPromotionView`) and Direct Engine compilation (`FullSpmGraph`).

use super::super::graph::normalize_spm_identity;
use super::super::{FullSpmGraph, SpmProductKind, SpmTargetType};
use super::catalog::PackageProductCatalog;
use super::closure::{lookup_cached_graph, resolve_dep_pkg_dir_for_closure};
use super::manifest_graph::{ManifestTargetDep, ManifestTargetKind, ParsedManifestGraph};
use super::pbx_spm_dep_pkg_hint;
use crate::pbxproj_build::{PbxSwiftPackageProductDep, ResolvedPbxTarget};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// CoreFoundation's deterministic 64-bit `CFStringHash` over UTF-16 code units, matching
/// `NSString.hash` / `String.hash` in Xcode 27.2's `SwiftPM.framework`.
pub fn cf_string_hash_utf16(s: &str) -> i64 {
    let units: Vec<u16> = s.encode_utf16().collect();
    let len = units.len();
    let mut result: u64 = len as u64;

    let step_slice = |mut acc: u64, slice: &[u16]| -> u64 {
        let mut i = 0;
        while i + 4 <= slice.len() {
            // Match Apple CoreFoundation `__CFStrHashCharacters` C integer promotion verbatim:
            // `result = result * 67503105U + c0 * 16974593U + c1 * 66049 + c2 * 257 + c3;`
            // `c0 * 16974593U` wraps in `u32` (zero-extended to `u64`), whereas `c1 * 66049` has
            // no `U` suffix so it wraps in `i32` (sign-extended to `u64` for UTF-16 code units
            // >= 0x7F00, including surrogate pairs).
            let t0 = u64::from(u32::from(slice[i]).wrapping_mul(16_974_593));
            let t1 = i32::from(slice[i + 1]).wrapping_mul(66_049) as i64 as u64;
            let t2 = u64::from(slice[i + 2]).wrapping_mul(257);
            let t3 = u64::from(slice[i + 3]);
            acc = acc
                .wrapping_mul(67_503_105)
                .wrapping_add(t0)
                .wrapping_add(t1)
                .wrapping_add(t2)
                .wrapping_add(t3);
            i += 4;
        }
        while i < slice.len() {
            acc = acc.wrapping_mul(257).wrapping_add(slice[i] as u64);
            i += 1;
        }
        acc
    };

    if len <= 96 {
        result = step_slice(result, &units);
    } else {
        let mid = (len >> 1) - 16;
        result = step_slice(result, &units[0..32]);
        result = step_slice(result, &units[mid..mid + 32]);
        result = step_slice(result, &units[len - 32..len]);
    }

    result.wrapping_add(result.wrapping_shl((len & 31) as u32)) as i64
}

/// Exact Xcode 27.2 promoted `.automatic` product framework stem:
/// `<productName>_<CFStringHashHex>_PackageProduct`.
pub fn compute_package_product_framework_name(product_name: &str) -> String {
    let h = cf_string_hash_utf16(product_name);
    if h < 0 {
        format!("{product_name}_-{:X}_PackageProduct", h.unsigned_abs())
    } else {
        format!("{product_name}_{h:X}_PackageProduct")
    }
}

/// Sanitize a SwiftPM package identity or product/module name into an RFC-1034 `CFBundleIdentifier`
/// component matching SwiftPM's PIF builder (preserving ASCII alphanumerics, `-`, and `.`).
pub fn sanitize_spm_bundle_id_component(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if out.is_empty() {
        "package".to_string()
    } else {
        out
    }
}

/// Canonical identifier for any dynamic SwiftPM framework unit (explicit `type: .dynamic`
/// product, promoted `.automatic` product, or promoted internal library module).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum DynamicSpmUnitKey {
    /// Library product keyed by `(normalized_package_identity, product_name)`.
    Product(String, String),
    /// Promoted internal library module keyed by `"{normalized_package_identity}::{target_name}"`.
    Module(String),
}

impl DynamicSpmUnitKey {
    pub fn display_name(&self) -> &str {
        match self {
            Self::Product(_, pname) => pname.as_str(),
            Self::Module(tk) => tk.split("::").nth(1).unwrap_or(tk.as_str()),
        }
    }
}

/// One SwiftPM product or internal module promoted to a dynamic `.framework` inside
/// `PackageFrameworks/` to eliminate same-process static duplication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotedDynamicSpmUnit {
    pub key: DynamicSpmUnitKey,
    pub package_identity: String,
    /// Product name (for `Product`) or module/target name (for `Module`), used in `CFBundleIdentifier`.
    pub logical_name: String,
    /// On-disk framework stem (`<Name>_<CFStringHashHex>_PackageProduct` or `<ModuleName>`).
    pub framework_name: String,
    /// Member target keys owned directly by this promoted dynamic unit.
    pub member_target_keys: Vec<String>,
}

/// Result of fixed-point SwiftPM diamond promotion planning across an Xcode target closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpmPromotionPlan {
    Planned {
        promoted: BTreeMap<DynamicSpmUnitKey, PromotedDynamicSpmUnit>,
    },
    /// Fail-closed: explicit `type: .static` diamond (without `DISABLE_DIAMOND_PROBLEM_DIAGNOSTIC=YES`),
    /// unresolvable framework-name or target-ownership conflict, or unsupported macOS `Versions/A`
    /// layout for promoted frameworks.
    Unsupported(String),
}

/// Product metadata queried by [`plan_spm_dynamic_promotions`].
#[derive(Debug, Clone)]
pub struct PromotionProductRef {
    pub package_identity: String,
    pub product_name: String,
    pub kind: SpmProductKind,
    pub member_target_keys: Vec<String>,
}

/// Abstract read-only view over either preflight manifest graphs or a resolved [`FullSpmGraph`].
pub trait SpmPromotionGraphView {
    fn resolve_pbx_product(&self, req: &PbxSwiftPackageProductDep) -> Option<PromotionProductRef>;
    fn get_product(&self, pkg_ident: &str, prod_name: &str) -> Option<PromotionProductRef>;
    fn target_product_deps(&self, tk: &str) -> Vec<(String, String)>;
    fn target_direct_dep_keys(&self, tk: &str) -> Vec<String>;
    fn regular_target_info(&self, tk: &str) -> Option<(String, String)>;
    fn module_conflicts_with_product_name(&self, tk: &str) -> bool;
    /// Upper bound on distinct SwiftPM targets and products in this graph, used to size the
    /// fixed-point convergence budget cleanly by SPM graph size rather than Xcode target count.
    fn graph_unit_bound(&self) -> usize;
}

impl SpmPromotionGraphView for FullSpmGraph {
    fn resolve_pbx_product(&self, req: &PbxSwiftPackageProductDep) -> Option<PromotionProductRef> {
        let hint = pbx_spm_dep_pkg_hint(req);
        if let Some(p) = self.resolve_product(&req.product_name, hint.as_deref()) {
            return Some(PromotionProductRef {
                package_identity: p.package_identity.clone(),
                product_name: p.name.clone(),
                kind: p.kind,
                member_target_keys: p.target_keys.clone(),
            });
        }
        let tkeys = self.resolve_product_targets(&req.product_name, hint.as_deref())?;
        let pkg_ident = tkeys
            .first()
            .and_then(|tk| self.targets.get(tk))
            .map(|t| t.package_identity.clone())
            .or(hint)
            .unwrap_or_else(|| "package".into());
        Some(PromotionProductRef {
            package_identity: pkg_ident,
            product_name: req.product_name.clone(),
            kind: SpmProductKind::Automatic,
            member_target_keys: tkeys.to_vec(),
        })
    }

    fn get_product(&self, pkg_ident: &str, prod_name: &str) -> Option<PromotionProductRef> {
        let p = self
            .scoped_products
            .get(&(pkg_ident.to_ascii_lowercase(), prod_name.to_string()))?;
        Some(PromotionProductRef {
            package_identity: p.package_identity.clone(),
            product_name: p.name.clone(),
            kind: p.kind,
            member_target_keys: p.target_keys.clone(),
        })
    }

    fn target_product_deps(&self, tk: &str) -> Vec<(String, String)> {
        let mut out = self
            .target_product_deps
            .get(tk)
            .cloned()
            .unwrap_or_default();
        if let Some(dyn_deps) = self.target_dynamic_product_deps.get(tk) {
            for dep in dyn_deps {
                if !out.contains(dep) {
                    out.push(dep.clone());
                }
            }
        }
        out
    }

    fn target_direct_dep_keys(&self, tk: &str) -> Vec<String> {
        self.targets
            .get(tk)
            .map(|t| t.dependency_keys.clone())
            .unwrap_or_default()
    }

    fn regular_target_info(&self, tk: &str) -> Option<(String, String)> {
        let t = self.targets.get(tk)?;
        (t.target_type == SpmTargetType::Regular)
            .then(|| (t.package_identity.clone(), t.name.clone()))
    }

    fn module_conflicts_with_product_name(&self, tk: &str) -> bool {
        let Some(t) = self.targets.get(tk) else {
            return false;
        };
        self.scoped_products
            .get(&(t.package_identity.to_ascii_lowercase(), t.name.clone()))
            .is_some_and(|p| {
                p.kind == SpmProductKind::Dynamic
                    || (p.target_keys.len() > 1
                        || p.target_keys.first().map(String::as_str) != Some(tk))
            })
    }

    fn graph_unit_bound(&self) -> usize {
        self.targets
            .len()
            .saturating_add(self.scoped_products.len())
    }
}

/// Preflight adapter backing [`SpmPromotionGraphView`] from the already-loaded
/// `ParsedManifestGraph` cache (zero additional manifest parsing or filesystem I/O).
pub(super) struct ManifestPromotionView<'a> {
    catalog: &'a PackageProductCatalog,
    cache: &'a BTreeMap<PathBuf, Option<ParsedManifestGraph>>,
    dir_by_ident: BTreeMap<String, PathBuf>,
    ident_by_dir: BTreeMap<PathBuf, String>,
}

impl<'a> ManifestPromotionView<'a> {
    pub(super) fn new(
        catalog: &'a PackageProductCatalog,
        cache: &'a BTreeMap<PathBuf, Option<ParsedManifestGraph>>,
    ) -> Self {
        let mut dir_by_ident: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut ident_by_dir = BTreeMap::new();
        for (dir, maybe_g) in cache {
            let Some(g) = maybe_g.as_ref() else {
                continue;
            };
            let ident = manifest_pkg_ident(dir, g);
            let preferred_dir = catalog
                .local_by_ident
                .get(&ident)
                .or_else(|| catalog.checkouts.get(&ident));
            let is_preferred = preferred_dir.is_some_and(|pd| pd == dir);
            match dir_by_ident.entry(ident.clone()) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(dir.clone());
                }
                std::collections::btree_map::Entry::Occupied(mut e) if is_preferred => {
                    e.insert(dir.clone());
                }
                std::collections::btree_map::Entry::Occupied(_) => {}
            }
            ident_by_dir.insert(dir.clone(), ident);
        }
        Self {
            catalog,
            cache,
            dir_by_ident,
            ident_by_dir,
        }
    }

    fn lookup_dir_graph(&self, dir: &Path) -> Option<(PathBuf, &'a ParsedManifestGraph, String)> {
        let (canon, g) = lookup_cached_graph(dir, self.cache)?;
        let ident = self
            .ident_by_dir
            .get(&canon)
            .cloned()
            .unwrap_or_else(|| manifest_pkg_ident(&canon, g));
        Some((canon, g, ident))
    }

    fn product_from_graph(
        &self,
        ident: &str,
        g: &ParsedManifestGraph,
        prod_name: &str,
        allow_bare_target_fallback: bool,
    ) -> Option<PromotionProductRef> {
        let members: Vec<String> = if let Some(ts) = g.products.get(prod_name) {
            ts.iter().map(|tn| format!("{ident}::{tn}")).collect()
        } else if allow_bare_target_fallback && g.targets.contains_key(prod_name) {
            vec![format!("{ident}::{prod_name}")]
        } else {
            return None;
        };
        let kind = if g.dynamic_products.contains(prod_name) {
            SpmProductKind::Dynamic
        } else if g.static_products.contains(prod_name) {
            SpmProductKind::Static
        } else {
            SpmProductKind::Automatic
        };
        Some(PromotionProductRef {
            package_identity: ident.to_string(),
            product_name: prod_name.to_string(),
            kind,
            member_target_keys: members,
        })
    }

    fn split_target_key<'k>(
        &self,
        tk: &'k str,
    ) -> Option<(&'k str, &'k str, &'a ParsedManifestGraph)> {
        let (pkg_ident, tname) = tk.split_once("::")?;
        let dir = self.dir_by_ident.get(pkg_ident)?;
        let g = self.cache.get(dir)?.as_ref()?;
        Some((pkg_ident, tname, g))
    }
}

fn manifest_pkg_ident(dir: &Path, g: &ParsedManifestGraph) -> String {
    dir.file_name()
        .and_then(|s| s.to_str())
        .map(normalize_spm_identity)
        .or_else(|| g.package_name_ident.clone())
        .unwrap_or_else(|| "package".into())
}

impl SpmPromotionGraphView for ManifestPromotionView<'_> {
    fn resolve_pbx_product(&self, req: &PbxSwiftPackageProductDep) -> Option<PromotionProductRef> {
        let hinted_entry = req
            .package_dir
            .as_deref()
            .and_then(|d| self.lookup_dir_graph(d))
            .or_else(|| {
                let h = normalize_spm_identity(
                    req.package_identity
                        .as_deref()
                        .or(req.remote_url.as_deref())?,
                );
                let d = self
                    .catalog
                    .checkouts
                    .get(&h)
                    .or_else(|| self.catalog.local_by_ident.get(&h))
                    .or_else(|| self.dir_by_ident.get(&h))?;
                self.lookup_dir_graph(d)
            });
        // Match `FullSpmGraph::resolve_pbx_product`: check declared products first (hinted
        // package, then all packages in deterministic `package_identity` order), and only fall
        // back to bare target names when no declared product matches.
        if let Some((_, g, ref ident)) = hinted_entry
            && let Some(p) = self.product_from_graph(ident, g, &req.product_name, false)
        {
            return Some(p);
        }
        for (ident, dir) in &self.dir_by_ident {
            if let Some(Some(g)) = self.cache.get(dir)
                && let Some(p) = self.product_from_graph(ident, g, &req.product_name, false)
            {
                return Some(p);
            }
        }
        if let Some((_, g, ref ident)) = hinted_entry
            && let Some(p) = self.product_from_graph(ident, g, &req.product_name, true)
        {
            return Some(p);
        }
        for (ident, dir) in &self.dir_by_ident {
            if let Some(Some(g)) = self.cache.get(dir)
                && let Some(p) = self.product_from_graph(ident, g, &req.product_name, true)
            {
                return Some(p);
            }
        }
        None
    }

    fn get_product(&self, pkg_ident: &str, prod_name: &str) -> Option<PromotionProductRef> {
        let low = pkg_ident.to_ascii_lowercase();
        let dir = self.dir_by_ident.get(&low)?;
        let g = self.cache.get(dir)?.as_ref()?;
        self.product_from_graph(&low, g, prod_name, false)
    }

    fn target_product_deps(&self, tk: &str) -> Vec<(String, String)> {
        let Some((_, tname, cur_g)) = self.split_target_key(tk) else {
            return Vec::new();
        };
        let Some(ti) = cur_g.targets.get(tname) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for dep in &ti.deps {
            match dep {
                ManifestTargetDep::Product {
                    product_name,
                    package_ref,
                } => {
                    if let Some(d) =
                        resolve_dep_pkg_dir_for_closure(cur_g, package_ref, self.catalog)
                        && let Some((_, _, ident)) = self.lookup_dir_graph(&d)
                    {
                        let entry = (ident, product_name.clone());
                        if !out.contains(&entry) {
                            out.push(entry);
                        }
                    }
                }
                ManifestTargetDep::ByName(bn) => {
                    if cur_g.targets.contains_key(bn) {
                        continue;
                    }
                    let dep_dir =
                        resolve_dep_pkg_dir_for_closure(cur_g, bn, self.catalog).or_else(|| {
                            self.dir_by_ident.values().find_map(|c| {
                                self.cache
                                    .get(c)?
                                    .as_ref()?
                                    .products
                                    .contains_key(bn)
                                    .then(|| c.clone())
                            })
                        });
                    if let Some(d) = dep_dir
                        && let Some((_, _, ident)) = self.lookup_dir_graph(&d)
                    {
                        let entry = (ident, bn.clone());
                        if !out.contains(&entry) {
                            out.push(entry);
                        }
                    }
                }
                ManifestTargetDep::Target(_) => {}
            }
        }
        out
    }

    fn target_direct_dep_keys(&self, tk: &str) -> Vec<String> {
        let Some((pkg_ident, tname, cur_g)) = self.split_target_key(tk) else {
            return Vec::new();
        };
        let Some(ti) = cur_g.targets.get(tname) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for dep in &ti.deps {
            match dep {
                ManifestTargetDep::Target(dtn) => {
                    let dk = format!("{pkg_ident}::{dtn}");
                    if !out.contains(&dk) {
                        out.push(dk);
                    }
                }
                ManifestTargetDep::ByName(bn) if cur_g.targets.contains_key(bn) => {
                    let dk = format!("{pkg_ident}::{bn}");
                    if !out.contains(&dk) {
                        out.push(dk);
                    }
                }
                _ => {}
            }
        }
        out
    }

    fn regular_target_info(&self, tk: &str) -> Option<(String, String)> {
        let (pkg_ident, tname, cur_g) = self.split_target_key(tk)?;
        let ti = cur_g.targets.get(tname)?;
        (ti.kind == ManifestTargetKind::Regular).then(|| (pkg_ident.to_string(), tname.to_string()))
    }

    fn module_conflicts_with_product_name(&self, tk: &str) -> bool {
        let Some((_, tname, cur_g)) = self.split_target_key(tk) else {
            return false;
        };
        if cur_g.dynamic_products.contains(tname) {
            return true;
        }
        cur_g
            .products
            .get(tname)
            .is_some_and(|ts| ts.len() > 1 || ts.first().map(String::as_str) != Some(tname))
    }

    fn graph_unit_bound(&self) -> usize {
        self.cache
            .values()
            .flatten()
            .map(|g| g.targets.len().saturating_add(g.products.len()))
            .fold(0usize, usize::saturating_add)
    }
}

fn is_static_xcode_lib(t: &ResolvedPbxTarget) -> bool {
    t.product_type == "com.apple.product-type.library.static"
        || (t.product_type == "com.apple.product-type.framework"
            && t.build_settings
                .get("MACH_O_TYPE")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("staticlib")))
}

fn is_dynamic_xcode_lib(t: &ResolvedPbxTarget) -> bool {
    !is_static_xcode_lib(t)
        && matches!(
            t.product_type.as_str(),
            "com.apple.product-type.framework" | "com.apple.product-type.library.dynamic"
        )
}

fn is_process_root_target(t: &ResolvedPbxTarget) -> bool {
    !is_dynamic_xcode_lib(t)
        && !is_static_xcode_lib(t)
        && t.product_type != crate::pbxproj_build::PRODUCT_TYPE_RESOURCE_BUNDLE
        && !t.is_aggregate()
}

fn target_disables_diamond_diagnostic(t: &ResolvedPbxTarget) -> bool {
    t.build_settings
        .get("DISABLE_DIAMOND_PROBLEM_DIAGNOSTIC")
        .is_some_and(|v| {
            let s = v.trim();
            s.eq_ignore_ascii_case("YES") || s == "1" || s.eq_ignore_ascii_case("true")
        })
}

/// Collect the dynamic Mach-O images loaded in the same OS process as `root`.
fn collect_process_xcode_images<'a>(
    root: &'a ResolvedPbxTarget,
    by_id: &BTreeMap<&'a str, &'a ResolvedPbxTarget>,
) -> Vec<&'a ResolvedPbxTarget> {
    let mut images: Vec<&'a ResolvedPbxTarget> = vec![root];
    let mut seen: BTreeSet<&'a str> = BTreeSet::from([root.id.as_str()]);
    let mut stack: Vec<&'a ResolvedPbxTarget> = vec![root];
    while let Some(cur) = stack.pop() {
        for dep_id in &cur.dependency_target_ids {
            let Some(&dep) = by_id.get(dep_id.as_str()) else {
                continue;
            };
            if !is_dynamic_xcode_lib(dep) && !is_static_xcode_lib(dep) {
                continue;
            }
            if seen.insert(dep.id.as_str()) {
                if is_dynamic_xcode_lib(dep) {
                    images.push(dep);
                }
                stack.push(dep);
            }
        }
    }
    images
}

/// Collect all `XCSwiftPackageProductDependency` entries linked statically into one dynamic Xcode
/// image (itself plus any transitive static Xcode libraries it links).
fn collect_xcode_image_spm_products<'a>(
    img: &'a ResolvedPbxTarget,
    by_id: &BTreeMap<&'a str, &'a ResolvedPbxTarget>,
) -> Vec<&'a PbxSwiftPackageProductDep> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<&'a str> = BTreeSet::from([img.id.as_str()]);
    let mut stack: Vec<&'a ResolvedPbxTarget> = vec![img];
    while let Some(cur) = stack.pop() {
        out.extend(cur.swift_package_products.iter());
        for dep_id in &cur.dependency_target_ids {
            if let Some(&dep) = by_id.get(dep_id.as_str())
                && is_static_xcode_lib(dep)
                && seen.insert(dep.id.as_str())
            {
                stack.push(dep);
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ConsumerId {
    XcodeTarget(String),
    DynamicSpmUnit(DynamicSpmUnitKey),
}

#[derive(Default)]
struct ProcessPassState {
    consumers_by_product: BTreeMap<(String, String), BTreeMap<ConsumerId, String>>,
    consumers_by_target: BTreeMap<String, BTreeMap<ConsumerId, String>>,
    explicit_static_members: BTreeSet<String>,
    explicit_dyn_members: BTreeSet<String>,
    explicit_dyn_framework_names: BTreeSet<String>,
}

fn format_consumer_labels(consumers: &BTreeMap<ConsumerId, String>) -> String {
    let mut labels: Vec<&str> = consumers.values().map(String::as_str).collect();
    labels.sort();
    labels.join(", ")
}

struct ImageWalkSeed<'a> {
    consumer_id: ConsumerId,
    image_label: &'a str,
    initial_products: Vec<PromotionProductRef>,
    initial_targets: Vec<String>,
    self_unit: Option<&'a DynamicSpmUnitKey>,
}

fn product_has_unpromoted_regular_member<V: SpmPromotionGraphView>(
    view: &V,
    prod: &PromotionProductRef,
    promoted: &BTreeMap<DynamicSpmUnitKey, PromotedDynamicSpmUnit>,
) -> bool {
    prod.member_target_keys.iter().any(|mk| {
        view.regular_target_info(mk).is_some()
            && !promoted.contains_key(&DynamicSpmUnitKey::Module(mk.clone()))
    })
}

fn walk_image_static_closure<V: SpmPromotionGraphView>(
    view: &V,
    seed: ImageWalkSeed<'_>,
    promoted: &BTreeMap<DynamicSpmUnitKey, PromotedDynamicSpmUnit>,
    dyn_queue: &mut Vec<DynamicSpmUnitKey>,
    state: &mut ProcessPassState,
) {
    let mut target_stack: Vec<(String, bool)> = seed
        .initial_targets
        .into_iter()
        .map(|tk| (tk, false))
        .collect();
    let mut visited_targets: BTreeSet<(String, bool)> = BTreeSet::new();

    for prod in seed.initial_products {
        let pk = (
            prod.package_identity.to_ascii_lowercase(),
            prod.product_name.clone(),
        );
        let unit_key = DynamicSpmUnitKey::Product(pk.0.clone(), pk.1.clone());
        if prod.kind == SpmProductKind::Dynamic || promoted.contains_key(&unit_key) {
            if seed.self_unit != Some(&unit_key) {
                dyn_queue.push(unit_key);
            }
            for mk in &prod.member_target_keys {
                let mod_key = DynamicSpmUnitKey::Module(mk.clone());
                if promoted.contains_key(&mod_key) && seed.self_unit != Some(&mod_key) {
                    dyn_queue.push(mod_key);
                }
            }
            continue;
        }
        if prod.kind != SpmProductKind::Automatic
            || product_has_unpromoted_regular_member(view, &prod, promoted)
        {
            state
                .consumers_by_product
                .entry(pk)
                .or_default()
                .insert(seed.consumer_id.clone(), seed.image_label.to_string());
        }
        let is_explicit_static = prod.kind == SpmProductKind::Static;
        for mk in prod.member_target_keys {
            target_stack.push((mk, is_explicit_static));
        }
    }

    while let Some((tk, under_explicit_static)) = target_stack.pop() {
        let mod_key = DynamicSpmUnitKey::Module(tk.clone());
        if !under_explicit_static
            && promoted.contains_key(&mod_key)
            && seed.self_unit != Some(&mod_key)
        {
            dyn_queue.push(mod_key);
            continue;
        }
        if !visited_targets.insert((tk.clone(), under_explicit_static)) {
            continue;
        }
        if under_explicit_static {
            state.explicit_static_members.insert(tk.clone());
        }
        if view.regular_target_info(&tk).is_some() {
            state
                .consumers_by_target
                .entry(tk.clone())
                .or_default()
                .insert(seed.consumer_id.clone(), seed.image_label.to_string());
        }
        let mut prod_dep_members: BTreeSet<String> = BTreeSet::new();
        for (dp_pkg, dp_name) in view.target_product_deps(&tk) {
            let Some(dp) = view.get_product(&dp_pkg, &dp_name) else {
                continue;
            };
            prod_dep_members.extend(dp.member_target_keys.iter().cloned());
            let dp_key = DynamicSpmUnitKey::Product(
                dp.package_identity.to_ascii_lowercase(),
                dp.product_name.clone(),
            );
            if dp.kind == SpmProductKind::Dynamic || promoted.contains_key(&dp_key) {
                if seed.self_unit != Some(&dp_key) {
                    dyn_queue.push(dp_key);
                }
                for mk in &dp.member_target_keys {
                    let mk_mod = DynamicSpmUnitKey::Module(mk.clone());
                    if promoted.contains_key(&mk_mod) && seed.self_unit != Some(&mk_mod) {
                        dyn_queue.push(mk_mod);
                    }
                }
                continue;
            }
            if dp.kind != SpmProductKind::Automatic
                || product_has_unpromoted_regular_member(view, &dp, promoted)
            {
                state
                    .consumers_by_product
                    .entry((
                        dp.package_identity.to_ascii_lowercase(),
                        dp.product_name.clone(),
                    ))
                    .or_default()
                    .insert(seed.consumer_id.clone(), seed.image_label.to_string());
            }
            let child_static = under_explicit_static || dp.kind == SpmProductKind::Static;
            for mk in dp.member_target_keys {
                target_stack.push((mk, child_static));
            }
        }
        for dk in view.target_direct_dep_keys(&tk) {
            if !prod_dep_members.contains(&dk) {
                target_stack.push((dk, under_explicit_static));
            }
        }
    }
}

fn dynamic_unit_label<V: SpmPromotionGraphView>(
    view: &V,
    unit_key: &DynamicSpmUnitKey,
    promoted: &BTreeMap<DynamicSpmUnitKey, PromotedDynamicSpmUnit>,
) -> String {
    if let Some(u) = promoted.get(unit_key) {
        return format!("{}.framework", u.framework_name);
    }
    match unit_key {
        DynamicSpmUnitKey::Product(pkg, pname) => {
            let name = view
                .get_product(pkg, pname)
                .map(|p| p.product_name)
                .unwrap_or_else(|| pname.clone());
            format!("{name}.framework")
        }
        DynamicSpmUnitKey::Module(_) => {
            format!("{}.framework", unit_key.display_name())
        }
    }
}

/// Run Xcode 27.2's fixed-point diamond promotion planner across all process roots in `targets`.
pub fn plan_spm_dynamic_promotions<V: SpmPromotionGraphView>(
    view: &V,
    targets: &[&ResolvedPbxTarget],
    platform: Option<ApplePlatform>,
) -> SpmPromotionPlan {
    // Each iteration promotes at least one product or module, and each product/module can be
    // promoted at most once, so `2 * (spm_targets + spm_products) + xcode_targets` (floored at 64)
    // strictly bounds any valid convergence while failing closed on pathological graphs.
    let max_iters = view
        .graph_unit_bound()
        .saturating_mul(2)
        .saturating_add(targets.len())
        .max(64);
    plan_spm_dynamic_promotions_with_max_iters(view, targets, platform, max_iters)
}

fn plan_spm_dynamic_promotions_with_max_iters<V: SpmPromotionGraphView>(
    view: &V,
    targets: &[&ResolvedPbxTarget],
    platform: Option<ApplePlatform>,
    max_iters: usize,
) -> SpmPromotionPlan {
    let by_id: BTreeMap<&str, &ResolvedPbxTarget> =
        targets.iter().map(|t| (t.id.as_str(), *t)).collect();
    let process_roots: Vec<&ResolvedPbxTarget> = targets
        .iter()
        .copied()
        .filter(|t| is_process_root_target(t))
        .collect();
    if process_roots.is_empty() {
        return SpmPromotionPlan::Planned {
            promoted: BTreeMap::new(),
        };
    }

    let mut promoted: BTreeMap<DynamicSpmUnitKey, PromotedDynamicSpmUnit> = BTreeMap::new();
    let mut converged = false;

    for _ in 0..max_iters {
        let mut new_product_promotions: BTreeMap<DynamicSpmUnitKey, PromotedDynamicSpmUnit> =
            BTreeMap::new();
        let mut new_module_promotions: BTreeMap<DynamicSpmUnitKey, PromotedDynamicSpmUnit> =
            BTreeMap::new();

        for &root in &process_roots {
            let xcode_images = collect_process_xcode_images(root, &by_id);
            let root_diag_disabled = target_disables_diamond_diagnostic(root);
            let mut state = ProcessPassState::default();
            let mut dyn_queue: Vec<DynamicSpmUnitKey> = Vec::new();

            for &img in &xcode_images {
                let mut prods = Vec::new();
                for req in collect_xcode_image_spm_products(img, &by_id) {
                    if let Some(p) = view.resolve_pbx_product(req) {
                        prods.push(p);
                    }
                }
                walk_image_static_closure(
                    view,
                    ImageWalkSeed {
                        consumer_id: ConsumerId::XcodeTarget(img.id.clone()),
                        image_label: &img.name,
                        initial_products: prods,
                        initial_targets: Vec::new(),
                        self_unit: None,
                    },
                    &promoted,
                    &mut dyn_queue,
                    &mut state,
                );
            }

            let mut seen_dyn: BTreeSet<DynamicSpmUnitKey> = BTreeSet::new();
            while let Some(unit_key) = dyn_queue.pop() {
                if !seen_dyn.insert(unit_key.clone()) {
                    continue;
                }
                let (members, is_explicit_dyn, explicit_fw_name) =
                    if let Some(u) = promoted.get(&unit_key) {
                        (u.member_target_keys.clone(), false, None)
                    } else if let DynamicSpmUnitKey::Product(pkg, pname) = &unit_key
                        && let Some(p) = view.get_product(pkg, pname)
                        && p.kind == SpmProductKind::Dynamic
                    {
                        (p.member_target_keys, true, Some(p.product_name))
                    } else {
                        continue;
                    };
                if is_explicit_dyn {
                    state.explicit_dyn_members.extend(members.iter().cloned());
                    if let Some(name) = explicit_fw_name {
                        state.explicit_dyn_framework_names.insert(name);
                    }
                }
                let label = dynamic_unit_label(view, &unit_key, &promoted);
                walk_image_static_closure(
                    view,
                    ImageWalkSeed {
                        consumer_id: ConsumerId::DynamicSpmUnit(unit_key.clone()),
                        image_label: &label,
                        initial_products: Vec::new(),
                        initial_targets: members,
                        self_unit: Some(&unit_key),
                    },
                    &promoted,
                    &mut dyn_queue,
                    &mut state,
                );
            }

            // Phase A: product-level diamonds (matches Xcode promoting colliding automatic
            // products first, including simultaneous multi-hop chains like JellyfinAPI -> Get +
            // URLQueryEncoder).
            let mut root_promoted_any_product = false;
            for ((pkg_ident, prod_name), imgs) in &state.consumers_by_product {
                if imgs.len() < 2 {
                    continue;
                }
                let Some(prod) = view.get_product(pkg_ident, prod_name) else {
                    continue;
                };
                match prod.kind {
                    SpmProductKind::Static => {
                        if root_diag_disabled {
                            continue;
                        }
                        return SpmPromotionPlan::Unsupported(format!(
                            "same-process duplicate static SwiftPM product '{}' (explicit type: .static) linked by multiple dynamic images in '{}' ({})",
                            prod.product_name,
                            root.name,
                            format_consumer_labels(imgs)
                        ));
                    }
                    SpmProductKind::Automatic => {
                        // Skip products that wrap only `.binaryTarget` / `.systemLibrary` targets
                        // (e.g. `.xcframework` wrappers) or whose regular targets have already
                        // been promoted as standalone internal module frameworks.
                        if !product_has_unpromoted_regular_member(view, &prod, &promoted) {
                            continue;
                        }
                        let remaining_members: Vec<String> = prod
                            .member_target_keys
                            .into_iter()
                            .filter(|mk| {
                                !promoted.contains_key(&DynamicSpmUnitKey::Module(mk.clone()))
                            })
                            .collect();
                        let key = DynamicSpmUnitKey::Product(
                            prod.package_identity.to_ascii_lowercase(),
                            prod.product_name.clone(),
                        );
                        if !promoted.contains_key(&key) {
                            let fw_name =
                                compute_package_product_framework_name(&prod.product_name);
                            new_product_promotions.insert(
                                key.clone(),
                                PromotedDynamicSpmUnit {
                                    key,
                                    package_identity: prod.package_identity.to_ascii_lowercase(),
                                    logical_name: prod.product_name.clone(),
                                    framework_name: fw_name,
                                    member_target_keys: remaining_members,
                                },
                            );
                            root_promoted_any_product = true;
                        }
                    }
                    SpmProductKind::Dynamic => {}
                }
            }

            if root_promoted_any_product {
                // Re-run after product promotions settle so internal targets folded inside a
                // newly promoted product (e.g. C helper target `CHelper`) are not spuriously
                // split into separate module frameworks.
                continue;
            }

            // Phase B: residual target-level diamonds across distinct product names or explicit
            // `.dynamic` boundaries (Probes 4, 11, 14).
            for (tk, imgs) in &state.consumers_by_target {
                if imgs.len() < 2 {
                    continue;
                }
                if state.explicit_static_members.contains(tk) {
                    if root_diag_disabled {
                        continue;
                    }
                    return SpmPromotionPlan::Unsupported(format!(
                        "same-process duplicate static SwiftPM target '{}' linked by multiple dynamic images in '{}' ({})",
                        tk,
                        root.name,
                        format_consumer_labels(imgs)
                    ));
                }
                if state.explicit_dyn_members.contains(tk) {
                    return SpmPromotionPlan::Unsupported(format!(
                        "same-process duplicate static SwiftPM target '{}' linked by multiple dynamic images in '{}' ({}) while already owned by an explicit dynamic product",
                        tk,
                        root.name,
                        format_consumer_labels(imgs)
                    ));
                }
                let Some((pkg_ident, mod_name)) = view.regular_target_info(tk) else {
                    continue;
                };
                if view.module_conflicts_with_product_name(tk)
                    || state.explicit_dyn_framework_names.contains(&mod_name)
                {
                    return SpmPromotionPlan::Unsupported(format!(
                        "same-process duplicate static SwiftPM target '{}' linked by multiple dynamic images in '{}' ({}) cannot be promoted dynamically because of a product name conflict",
                        tk,
                        root.name,
                        format_consumer_labels(imgs)
                    ));
                }
                let key = DynamicSpmUnitKey::Module(tk.clone());
                if !promoted.contains_key(&key) {
                    new_module_promotions.insert(
                        key.clone(),
                        PromotedDynamicSpmUnit {
                            key,
                            package_identity: pkg_ident.to_ascii_lowercase(),
                            logical_name: mod_name.clone(),
                            framework_name: mod_name,
                            member_target_keys: vec![tk.clone()],
                        },
                    );
                }
            }
        }

        if !new_product_promotions.is_empty() {
            promoted.extend(new_product_promotions);
            continue;
        }
        if !new_module_promotions.is_empty() {
            // When an internal target `T` is promoted to `<T>.framework` (e.g. because sibling
            // product `HAKit+PromiseKit` depends directly on target `HAKit`), collapse any
            // already-promoted product wrapper owning `T` so `T` has a single dynamic owner
            // (`<T>.framework` rather than both `<T>_<hash>_PackageProduct.framework` and
            // `<T>.framework`), matching Xcode 27.2.
            let newly_promoted_modules: BTreeSet<String> = new_module_promotions
                .keys()
                .filter_map(|k| match k {
                    DynamicSpmUnitKey::Module(tk) => Some(tk.clone()),
                    DynamicSpmUnitKey::Product(_, _) => None,
                })
                .collect();
            promoted.retain(|ukey, unit| {
                if !matches!(ukey, DynamicSpmUnitKey::Product(_, _)) {
                    return true;
                }
                unit.member_target_keys
                    .retain(|mk| !newly_promoted_modules.contains(mk));
                unit.member_target_keys
                    .iter()
                    .any(|mk| view.regular_target_info(mk).is_some())
            });
            promoted.extend(new_module_promotions);
            continue;
        }
        converged = true;
        break;
    }

    if !converged {
        return SpmPromotionPlan::Unsupported(format!(
            "SwiftPM dynamic promotion fixed-point did not converge within {max_iters} iterations"
        ));
    }

    if let Some(reason) = validate_promoted_units(view, &promoted, platform) {
        return SpmPromotionPlan::Unsupported(reason);
    }

    SpmPromotionPlan::Planned { promoted }
}

/// Borrowed descriptor row for [`validate_dynamic_spm_unit_invariants`], shared between preflight
/// promotion validation (`validate_promoted_units`) and link-time dynamic framework assembly
/// (`link_active_dynamic_spm_products`).
pub struct DynamicSpmUnitInvariantRow<'a> {
    pub key: &'a DynamicSpmUnitKey,
    pub package_identity: &'a str,
    pub logical_name: &'a str,
    pub framework_name: &'a str,
    pub member_keys: &'a [String],
}

fn macos_layout_reason<'a>(label_prefix: &str, names: impl Iterator<Item = &'a str>) -> String {
    format!(
        "{label_prefix} SwiftPM library product(s) [{}] require macOS versioned framework layout (Versions/A), which is not yet supported in Direct Engine",
        names.collect::<Vec<_>>().join(", ")
    )
}

/// Shared safety invariants for active/promoted dynamic SwiftPM framework units:
/// 1. Fail-closed macOS `Versions/A` guard,
/// 2. Unique on-disk `<FrameworkName>.framework` stem across packages,
/// 3. Single dynamic unit owner per SwiftPM member target key.
pub fn validate_dynamic_spm_unit_invariants(
    units: &[DynamicSpmUnitInvariantRow<'_>],
    platform: Option<ApplePlatform>,
    label_prefix: &str,
) -> Option<String> {
    if units.is_empty() {
        return None;
    }
    if platform == Some(ApplePlatform::MacOs) {
        return Some(macos_layout_reason(
            label_prefix,
            units.iter().map(|u| u.logical_name),
        ));
    }
    let mut seen_fw_names: BTreeMap<&str, &str> = BTreeMap::new();
    let mut member_owner: BTreeMap<&str, (&DynamicSpmUnitKey, &str)> = BTreeMap::new();
    for unit in units {
        if let Some(prev_pkg) = seen_fw_names.insert(unit.framework_name, unit.package_identity) {
            return Some(format!(
                "duplicate {label_prefix} SwiftPM framework name '{}' across packages '{}' and '{}'",
                unit.framework_name, prev_pkg, unit.package_identity
            ));
        }
        for mk in unit.member_keys {
            if let Some((prev_key, prev_label)) =
                member_owner.insert(mk.as_str(), (unit.key, unit.logical_name))
                && prev_key != unit.key
            {
                return Some(format!(
                    "SwiftPM target '{}' is owned by multiple {label_prefix} frameworks ('{}' and '{}')",
                    mk, prev_label, unit.logical_name
                ));
            }
        }
    }
    None
}

/// Post-convergence safety invariants: unique framework names, single dynamic owner per target
/// key, no explicit dynamic product name collision, and fail-closed macOS `Versions/A` guard.
fn validate_promoted_units<V: SpmPromotionGraphView>(
    view: &V,
    promoted: &BTreeMap<DynamicSpmUnitKey, PromotedDynamicSpmUnit>,
    platform: Option<ApplePlatform>,
) -> Option<String> {
    if promoted.is_empty() {
        return None;
    }
    let rows: Vec<DynamicSpmUnitInvariantRow<'_>> = promoted
        .values()
        .map(|u| DynamicSpmUnitInvariantRow {
            key: &u.key,
            package_identity: u.package_identity.as_str(),
            logical_name: u.logical_name.as_str(),
            framework_name: u.framework_name.as_str(),
            member_keys: u.member_target_keys.as_slice(),
        })
        .collect();
    if let Some(reason) = validate_dynamic_spm_unit_invariants(&rows, platform, "promoted dynamic")
    {
        return Some(reason);
    }
    for unit in promoted.values() {
        if let DynamicSpmUnitKey::Module(_) = &unit.key
            && view
                .get_product(&unit.package_identity, &unit.framework_name)
                .is_some_and(|p| p.kind == SpmProductKind::Dynamic)
        {
            return Some(format!(
                "promoted SwiftPM module '{}' conflicts with active dynamic product '{}'",
                unit.logical_name, unit.framework_name
            ));
        }
    }
    None
}

fn dynamic_source_requirement(
    pkg_dir: &Path,
    dir: &Path,
    target: &super::manifest_graph::ManifestTargetInfo,
    test_link: bool,
) -> anyhow::Result<Option<&'static str>> {
    use crate::spm_graph::sources::{
        collect_spm_target_files, SpmTargetFilesOut, SpmTargetFilesRequest,
    };
    let paths = &target.paths;
    let mut sources = Vec::new();
    collect_spm_target_files(
        &SpmTargetFilesRequest {
            package_root: pkg_dir,
            confine_root: pkg_dir,
            target_dir: dir,
            target_name: &target.name,
            exclude_paths: &paths.excludes(dir),
            explicit_sources: &paths.sources,
            explicit_resources: &paths
                .resources
                .iter()
                .map(|(p, _)| dir.join(p))
                .collect::<Vec<_>>(),
            collect_implicit_resources: false,
        },
        &mut SpmTargetFilesOut {
            sources: &mut sources,
            resources: &mut vec![],
            core_data_models: &mut vec![],
            core_data_mapping_models: &mut vec![],
            header_dirs: &mut BTreeSet::new(),
            linux_issues: None,
        },
    )?;
    for source in sources {
        if source.language != crate::pbxproj_build::SourceLanguage::Swift {
            continue;
        }
        let bytes = crate::direct_macos::action_plan::SwiftSourceReader::read_bytes(&source.path)?;
        if crate::direct_macos::appintents::swift_source_uses_appintents(&bytes) {
            return Ok(Some("AppIntents"));
        }
        if test_link && let Some(module) = crate::direct_macos::simulator_test_framework(&bytes) {
            return Ok(Some(module));
        }
    }
    Ok(None)
}

/// Check each dynamic framework and the static targets folded into it. Only the
/// test bundle link supplies the developer library paths, not the framework link.
pub(super) fn preflight_dynamic_spm_requirements(
    targets: &[&ResolvedPbxTarget],
    platform: Option<ApplePlatform>,
    catalog: &PackageProductCatalog,
    cache: &BTreeMap<PathBuf, Option<ParsedManifestGraph>>,
) -> Option<String> {
    let view = ManifestPromotionView::new(catalog, cache);
    let promoted = match plan_spm_dynamic_promotions(&view, targets, platform) {
        SpmPromotionPlan::Unsupported(reason) => return Some(reason),
        SpmPromotionPlan::Planned { promoted } => promoted,
    };
    let mut active: BTreeMap<_, _> = promoted
        .into_iter()
        .map(|(key, unit)| (key, (unit.logical_name, unit.member_target_keys)))
        .collect();

    // Walk reachable SwiftPM targets/products from `targets` to discover any explicit `.dynamic`
    // library products (direct or transitive).
    let mut seen_targets: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = Vec::new();
    let mut visit_product =
        |p: PromotionProductRef, seen: &mut BTreeSet<String>, stack: &mut Vec<String>| {
            if p.kind == SpmProductKind::Dynamic {
                let key = DynamicSpmUnitKey::Product(p.package_identity, p.product_name.clone());
                active
                    .entry(key)
                    .or_insert_with(|| (p.product_name, p.member_target_keys.clone()));
            }
            for tk in p.member_target_keys {
                if seen.insert(tk.clone()) {
                    stack.push(tk);
                }
            }
        };
    for t in targets {
        for req in &t.swift_package_products {
            if let Some(p) = view.resolve_pbx_product(req) {
                visit_product(p, &mut seen_targets, &mut stack);
            }
        }
    }
    while let Some(tk) = stack.pop() {
        for (dp_pkg, dp_name) in view.target_product_deps(&tk) {
            if let Some(p) = view.get_product(&dp_pkg, &dp_name) {
                visit_product(p, &mut seen_targets, &mut stack);
            }
        }
        for dk in view.target_direct_dep_keys(&tk) {
            if seen_targets.insert(dk.clone()) {
                stack.push(dk);
            }
        }
    }

    if active.is_empty() {
        return None;
    }

    // Promotion already checked automatic products. Explicit products are only known
    // after walking reachable dependencies. Binary-only products have no framework to link.
    if platform == Some(ApplePlatform::MacOs) {
        let mut names = active
            .values()
            .filter(|(_, members)| {
                members
                    .iter()
                    .any(|tk| view.regular_target_info(tk).is_some())
            })
            .map(|(name, _)| name.as_str())
            .peekable();
        if names.peek().is_some() {
            return Some(macos_layout_reason("dynamic", names));
        }
    }

    // Check each active dynamic unit's folded target closure (stopping at other dynamic unit
    // boundaries, matching `collect_dynamic_unit_closure`).
    let test_link =
        platform == Some(ApplePlatform::IosSimulator) && targets.iter().any(|t| t.is_unit_test());
    let mut scanned = BTreeSet::new();
    for (unit_key, (logical_name, member_keys)) in &active {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut work: Vec<String> = member_keys.clone();
        let mut hits: BTreeSet<String> = BTreeSet::new();
        while let Some(tk) = work.pop() {
            if !seen.insert(tk.clone()) {
                continue;
            }
            let mut dyn_dep_members: BTreeSet<String> = BTreeSet::new();
            for (dp_pkg, dp_name) in view.target_product_deps(&tk) {
                let dp_pkg_low = dp_pkg.to_ascii_lowercase();
                let dp_key = DynamicSpmUnitKey::Product(dp_pkg_low.clone(), dp_name.clone());
                if &dp_key != unit_key
                    && let Some((_, dmembers)) = active.get(&dp_key)
                {
                    dyn_dep_members.extend(dmembers.iter().cloned());
                } else if let Some(p) = view.get_product(&dp_pkg_low, &dp_name) {
                    for dtk in p.member_target_keys {
                        let mod_key = DynamicSpmUnitKey::Module(dtk.clone());
                        if &mod_key != unit_key && active.contains_key(&mod_key) {
                            continue;
                        }
                        work.push(dtk);
                    }
                }
            }
            if scanned.insert(tk.clone())
                && let Some((pkg_ident, tname, g)) = view.split_target_key(&tk)
                && let Some(pkg_dir) = view.dir_by_ident.get(pkg_ident)
                && let Some(ti) = g.targets.get(tname)
                && matches!(
                    ti.kind,
                    ManifestTargetKind::Regular | ManifestTargetKind::Executable
                )
            {
                let tdir =
                    if let Some(rel) = ti.custom_path.as_deref().filter(|s| !s.trim().is_empty()) {
                        pkg_dir.join(rel.trim())
                    } else {
                        let non_test_count = g
                            .targets
                            .values()
                            .filter(|t| t.kind != ManifestTargetKind::Test)
                            .count();
                        crate::spm_graph::sources::resolve_default_spm_target_dir(
                            pkg_dir,
                            tname,
                            false,
                            false,
                            non_test_count <= 1,
                        )
                    };
                if let Err(e) = crate::pbxproj_build::ensure_path_confined_to_source_root(
                    &tdir,
                    pkg_dir,
                    "SwiftPM target path",
                ) {
                    return Some(format!("{e:#}"));
                }
                match dynamic_source_requirement(pkg_dir, &tdir, ti, test_link) {
                    Err(e) => return Some(format!("{e:#}")),
                    Ok(Some("AppIntents")) => { hits.insert(tk.clone()); }
                    Ok(Some(module)) => return Some(format!(
                        "dynamic SwiftPM framework '{logical_name}' includes target '{tk}' importing {module}, which requires xcodebuild to link the simulator test libraries"
                    )),
                    Ok(None) => {}
                }
            }
            for dk in view.target_direct_dep_keys(&tk) {
                if dyn_dep_members.contains(&dk) {
                    continue;
                }
                let mod_key = DynamicSpmUnitKey::Module(dk.clone());
                if &mod_key != unit_key && active.contains_key(&mod_key) {
                    continue;
                }
                work.push(dk);
            }
        }
        if !hits.is_empty() {
            let list: Vec<String> = hits.into_iter().collect();
            return Some(format!(
                "dynamic SwiftPM framework '{}' contains AppIntents target(s) [{}], which require dynamic-framework AppIntents metadata extraction and are not yet supported in Direct Engine",
                logical_name,
                list.join(", ")
            ));
        }
    }
    None
}

#[cfg(test)]
#[path = "promotion_tests.rs"]
mod tests;
