//! Multi-patch ABI overlay persistence and fail-closed module-presence verification for
//! [`super::diff_swift_binary_abi`].
//!
//! When Patch 1 introduces a brand-new Swift nominal type, protocol, or opaque-result declaration
//! (`func makeNew() -> some Equatable`), `hot_rebind.c` rebinds Patch 1's `TX` slots on Patch 2.
//! Persisting newly introduced ABI entries into [`AcceptedPatchAbiOverlay`] (committed only when
//! the patch is applied under `defer_index_additions`) guarantees Patch 2 cannot mutate Patch 1's
//! newly introduced layout or opaque underlying type as if it were still brand-new.

use super::{
    diff_swift_binary_abi, extract_swift_binary_abi, extract_swift_mangled_module,
    read_bounded_macho_bytes, BinaryLayoutChange, OpaqueTypeAbi, SwiftBinaryAbi, SwiftTypeAbi,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Compact ABI overlay recording brand-new types, their conformances, and opaque descriptors
/// introduced by already-accepted hot patches since the last full build.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedPatchAbiOverlay {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub types: BTreeMap<String, SwiftTypeAbi>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub conformances_by_owner: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub opaque_types: BTreeMap<String, OpaqueTypeAbi>,
}

impl AcceptedPatchAbiOverlay {
    pub fn is_empty(&self) -> bool {
        self.types.is_empty()
            && self.conformances_by_owner.is_empty()
            && self.opaque_types.is_empty()
    }

    /// Merge `other` into `self`, keeping the earliest accepted ABI fingerprint per symbol.
    /// Returns `true` if any new entry was recorded.
    pub fn merge_from(&mut self, other: &Self) -> bool {
        let mut changed = false;
        for (k, v) in &other.types {
            if !self.types.contains_key(k) {
                self.types.insert(k.clone(), v.clone());
                changed = true;
            }
        }
        for (owner, confs) in &other.conformances_by_owner {
            let set = self.conformances_by_owner.entry(owner.clone()).or_default();
            for c in confs {
                if set.insert(c.clone()) {
                    changed = true;
                }
            }
        }
        for (decl, op) in &other.opaque_types {
            if !self.opaque_types.contains_key(decl) {
                self.opaque_types.insert(decl.clone(), op.clone());
                changed = true;
            }
        }
        changed
    }
}

/// Overlay accepted patch ABI entries onto a parsed baseline binary ABI snapshot.
/// Baseline definitions always win over overlay definitions.
pub fn merge_overlay_into_baseline(
    baseline: &mut SwiftBinaryAbi,
    overlay: &AcceptedPatchAbiOverlay,
) {
    for (k, v) in &overlay.types {
        baseline.types.entry(k.clone()).or_insert_with(|| v.clone());
    }
    for (owner, confs) in &overlay.conformances_by_owner {
        let entry = baseline
            .conformances_by_owner
            .entry(owner.clone())
            .or_default();
        for c in confs {
            entry.insert(c.clone());
            if let Some(ty) = baseline.types.get_mut(owner) {
                ty.conformances.insert(c.clone());
            }
        }
    }
    for (decl, op) in &overlay.opaque_types {
        baseline
            .opaque_types
            .entry(decl.clone())
            .or_insert_with(|| op.clone());
    }
}

/// Collect brand-new types, their conformances, and brand-new opaque declarations introduced
/// by a passing patch set (absent from `baseline_with_overlay`).
pub fn extract_new_abi_overlay(
    baseline_with_overlay: &SwiftBinaryAbi,
    patch_abis: &[SwiftBinaryAbi],
) -> AcceptedPatchAbiOverlay {
    let mut overlay = AcceptedPatchAbiOverlay::default();
    for patch in patch_abis {
        for (k, ty) in &patch.types {
            if !baseline_with_overlay.types.contains_key(k) {
                overlay.types.entry(k.clone()).or_insert_with(|| ty.clone());
            }
        }
        for (decl, op) in &patch.opaque_types {
            if !baseline_with_overlay.opaque_types.contains_key(decl) {
                overlay
                    .opaque_types
                    .entry(decl.clone())
                    .or_insert_with(|| op.clone());
            }
        }
    }
    for patch in patch_abis {
        for (owner, confs) in &patch.conformances_by_owner {
            if overlay.types.contains_key(owner) {
                overlay
                    .conformances_by_owner
                    .entry(owner.clone())
                    .or_default()
                    .extend(confs.iter().cloned());
            }
        }
    }
    overlay
}

/// Fail-closed check ensuring the resolved baseline Mach-O host image actually contains Swift
/// symbols for `module_name` whenever we patch an existing indexed file whose `.o` defines Swift
/// descriptors belonging to `module_name`.
///
/// Prevents a misattributed host image (for example `App` instead of `FeatureFramework` in a
/// multi-framework workspace) from silently comparing against zero baseline types of `module_name`.
pub fn check_module_presence_in_baseline(
    module_name: &str,
    baseline_abi: &SwiftBinaryAbi,
    patch_abis: &[SwiftBinaryAbi],
    baseline_label: &str,
) -> Option<BinaryLayoutChange> {
    if module_name.is_empty()
        || !module_name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
    {
        return None;
    }
    let patch_has_module_descriptors = patch_abis.iter().any(|p| {
        p.types
            .keys()
            .chain(p.opaque_types.keys())
            .chain(p.conformances_by_owner.keys())
            .any(|sym| extract_swift_mangled_module(sym) == Some(module_name))
    });
    if !patch_has_module_descriptors {
        return None;
    }
    if baseline_abi.defined_swift_modules.contains(module_name) {
        return None;
    }
    Some(BinaryLayoutChange::UnverifiableReflectionMetadata {
        mangled_base: baseline_label.to_string(),
        detail: format!(
            "resolved baseline Mach-O contains zero defined Swift symbols for module '{module_name}' (wrong host image attribution or stripped baseline)"
        ),
    })
}

/// Verify compiled patch `.o` files against EVERY resolved baseline Mach-O host image for a
/// target, overlaying previously accepted patch ABI additions and enforcing fail-closed module
/// presence when patching existing indexed files.
///
/// Returns `(changes, newly_introduced_overlay)`. When `changes` is non-empty, callers MUST fail
/// closed into a full rebuild and MUST NOT commit the returned overlay.
pub(crate) fn verify_patch_objects_against_baselines_with_overlay(
    baseline_binaries: &[PathBuf],
    module_name: &str,
    has_existing_indexed_file: bool,
    existing_overlay: &AcceptedPatchAbiOverlay,
    patch_obj_paths: &[PathBuf],
) -> (Vec<BinaryLayoutChange>, AcceptedPatchAbiOverlay) {
    if baseline_binaries.is_empty() {
        return (
            vec![BinaryLayoutChange::UnverifiableReflectionMetadata {
                mangled_base: "<baseline>".into(),
                detail: "no baseline Mach-O binaries provided for ABI verification".into(),
            }],
            AcceptedPatchAbiOverlay::default(),
        );
    }

    let mut patch_abis = Vec::with_capacity(patch_obj_paths.len());
    for obj_path in patch_obj_paths {
        let obj_bytes = match read_bounded_macho_bytes(obj_path) {
            Ok(b) => b,
            Err(e) => {
                return (
                    vec![BinaryLayoutChange::UnverifiableReflectionMetadata {
                        mangled_base: obj_path.display().to_string(),
                        detail: format!("could not read compiled patch object: {e:#}"),
                    }],
                    AcceptedPatchAbiOverlay::default(),
                );
            }
        };
        match extract_swift_binary_abi(&obj_bytes) {
            Ok(a) => patch_abis.push(a),
            Err(e) => {
                return (
                    vec![BinaryLayoutChange::UnverifiableReflectionMetadata {
                        mangled_base: obj_path.display().to_string(),
                        detail: format!("could not extract Swift ABI from patch object: {e:#}"),
                    }],
                    AcceptedPatchAbiOverlay::default(),
                );
            }
        }
    }

    let mut all_changes = Vec::new();
    let mut combined_new_overlay = AcceptedPatchAbiOverlay::default();
    for baseline_binary in baseline_binaries {
        let label = baseline_binary.display().to_string();
        let baseline_bytes = match read_bounded_macho_bytes(baseline_binary) {
            Ok(b) => b,
            Err(e) => {
                all_changes.push(BinaryLayoutChange::UnverifiableReflectionMetadata {
                    mangled_base: label,
                    detail: format!("could not read baseline binary: {e:#}"),
                });
                continue;
            }
        };
        let mut baseline_abi = match extract_swift_binary_abi(&baseline_bytes) {
            Ok(a) => a,
            Err(e) => {
                all_changes.push(BinaryLayoutChange::UnverifiableReflectionMetadata {
                    mangled_base: label,
                    detail: format!("could not parse baseline Swift ABI: {e:#}"),
                });
                continue;
            }
        };
        if has_existing_indexed_file
            && let Some(change) =
                check_module_presence_in_baseline(module_name, &baseline_abi, &patch_abis, &label)
        {
            all_changes.push(change);
            continue;
        }
        merge_overlay_into_baseline(&mut baseline_abi, existing_overlay);
        let diffs = diff_swift_binary_abi(&baseline_abi, &patch_abis);
        if diffs.is_empty() {
            let new_ov = extract_new_abi_overlay(&baseline_abi, &patch_abis);
            combined_new_overlay.merge_from(&new_ov);
        } else {
            all_changes.extend(diffs);
        }
    }

    if !all_changes.is_empty() {
        return (all_changes, AcceptedPatchAbiOverlay::default());
    }
    (all_changes, combined_new_overlay)
}
