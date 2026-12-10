//! Pure table-driven single-sided bundle invariant checks (`INV-001`..`INV-011`).
//!
//! Designed to run in milliseconds without requiring a reference `xcodebuild` output:
//! - In `xcloom build --engine auto`, catches broken Direct Engine bundles post-build so the
//!   pipeline can discard the Direct product and fall back to `xcodebuild`.
//! - In corpus evaluation and `xcloom verify bundle-invariants`, runs on BOTH Direct and
//!   `xcodebuild` outputs (any rule failing on a real `xcodebuild` bundle is immediately exposed
//!   as a miscalibrated rule).

use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value as PlistValue};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use xcloom_core::macho::{
    extract_macho_entitlements_section, is_macho_or_fat_file, macho_file_build_versions,
    parse_macho_structural_summary, MachoBuildVersion, MachoDylibLoadKind, MachoSliceStructure,
    PLATFORM_IOS, PLATFORM_IOSSIMULATOR, PLATFORM_MACCATALYST, PLATFORM_MACOS, PLATFORM_TVOS,
    PLATFORM_TVOSSIMULATOR, PLATFORM_WATCHOS, PLATFORM_WATCHOSSIMULATOR, PLATFORM_XROS,
    PLATFORM_XROSSIMULATOR,
};
use xcloom_core::plist_ext::read_plist_preserving_format;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleKind {
    App,
    WatchApp,
    AppEx,
    Xpc,
    Framework,
    SystemExtension,
}

impl BundleKind {
    pub fn is_executable_bundle(self) -> bool {
        !matches!(self, Self::Framework)
    }
}

/// Pure, in-memory description of one bundle inside an `.app` tree.
#[derive(Debug, Clone)]
pub struct InspectedBundle {
    /// Path relative to the root `.app` (`""` for the root bundle itself).
    pub rel_path: String,
    pub kind: BundleKind,
    /// Relative path of the nearest enclosing `.app` / `Watch/*.app` bundle, if nested.
    pub parent_bundle_rel: Option<String>,
    /// Relative path of the nearest enclosing executable bundle (`.app`, `Watch/*.app`, `.appex`,
    /// `.xpc`, `.systemextension`), used by `INV-010` when resolving framework `@executable_path`
    /// and inherited `LC_RPATH` entries.
    pub enclosing_exec_bundle_rel: Option<String>,
    /// True when this bundle lives inside a `.framework` subtree (e.g., third-party macOS
    /// frameworks like `Sparkle.framework/Versions/B/XPCServices/*.xpc`).
    pub inside_framework: bool,
    pub info_plist: Option<Dictionary>,
    pub info_plist_error: Option<String>,
    /// Path of the primary executable relative to the root `.app`, when declared.
    pub exec_rel_path: Option<String>,
    pub exec_exists: bool,
    /// True when the declared executable exists on disk but is neither a valid Mach-O/fat binary
    /// nor a macOS `Contents/MacOS/` `#!` launcher script.
    pub exec_not_macho: bool,
    pub exec_build_versions: Option<std::result::Result<Vec<MachoBuildVersion>, String>>,
    pub exec_structure: Option<std::result::Result<Vec<MachoSliceStructure>, String>>,
    /// Parsed embedded `__TEXT,__entitlements` / `__TEXT,__ents_der` plist dictionary from the
    /// executable, or `Some(Err(..))` if parsing failed (fail-closed in `INV-007`).
    pub exec_entitlements: Option<std::result::Result<Dictionary, String>>,
    pub has_code_signature_dir: bool,
}

/// Pure, in-memory snapshot of an `.app` directory tree inspected by [`evaluate_bundle_invariants`].
#[derive(Debug, Clone, Default)]
pub struct BundleTreeSnapshot {
    pub root_is_signed: bool,
    pub root_has_code_signature_dir: bool,
    pub bundles: Vec<InspectedBundle>,
    /// Every file and symlink inside the root bundle (relative `/`-separated paths).
    pub existing_files: BTreeSet<String>,
    /// In-bundle symlink map (`link_rel_path -> normalized_target_rel_path`) for resolving macOS
    /// versioned framework symlinks (such as `Versions/Current`) purely in memory.
    pub symlinks: BTreeMap<String, String>,
}

/// One failing invariant rule on a bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleInvariantViolation {
    pub rule_id: String,
    pub bundle: String,
    pub detail: String,
}

/// Verdict returned by [`evaluate_bundle_invariants`] and [`check_bundle_invariants`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleInvariantsReport {
    pub ok: bool,
    pub bundles_checked: usize,
    pub violations: Vec<BundleInvariantViolation>,
}

impl BundleInvariantsReport {
    pub fn rule_ids_csv(&self) -> String {
        let ids: BTreeSet<&str> = self.violations.iter().map(|v| v.rule_id.as_str()).collect();
        ids.into_iter().collect::<Vec<_>>().join(",")
    }

    pub fn summary_line(&self) -> String {
        if self.violations.is_empty() {
            return format!("ok ({} bundle(s) checked)", self.bundles_checked);
        }
        let first = &self.violations[0];
        let where_label = if first.bundle.is_empty() {
            "."
        } else {
            first.bundle.as_str()
        };
        format!(
            "[{}] {}: {} ({} violation(s) across {} bundle(s))",
            self.rule_ids_csv(),
            where_label,
            first.detail,
            self.violations.len(),
            self.bundles_checked
        )
    }
}

fn bundle_label(rel: &str) -> String {
    if rel.is_empty() {
        ".".to_string()
    } else {
        rel.to_string()
    }
}

fn bundle_id(b: &InspectedBundle) -> Option<&str> {
    b.info_plist
        .as_ref()
        .and_then(|d| d.get("CFBundleIdentifier"))
        .and_then(PlistValue::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn contains_unexpanded_macro(val: &PlistValue, path: &str, out: &mut Vec<(String, String)>) {
    match val {
        PlistValue::String(s) => {
            if has_build_setting_macro(s) {
                out.push((path.to_string(), s.clone()));
            }
        }
        PlistValue::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                contains_unexpanded_macro(item, &format!("{path}[{idx}]"), out);
            }
        }
        PlistValue::Dictionary(dict) => {
            for (k, v) in dict {
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                contains_unexpanded_macro(v, &child, out);
            }
        }
        _ => {}
    }
}

fn has_build_setting_macro(s: &str) -> bool {
    let bytes = s.as_bytes();
    for i in 0..bytes.len().saturating_sub(2) {
        if bytes[i] == b'$' && (bytes[i + 1] == b'(' || bytes[i + 1] == b'{') {
            let close = if bytes[i + 1] == b'(' { b')' } else { b'}' };
            if bytes[i + 2..].contains(&close) {
                return true;
            }
        }
    }
    false
}

fn expected_platform_ids_for_supported_platform(name: &str) -> Option<&'static [u32]> {
    match name {
        "iPhoneOS" => Some(&[PLATFORM_IOS]),
        "iPhoneSimulator" => Some(&[PLATFORM_IOSSIMULATOR]),
        "WatchOS" => Some(&[PLATFORM_WATCHOS]),
        "WatchSimulator" => Some(&[PLATFORM_WATCHOSSIMULATOR]),
        "AppleTVOS" => Some(&[PLATFORM_TVOS]),
        "AppleTVSimulator" => Some(&[PLATFORM_TVOSSIMULATOR]),
        "XROS" => Some(&[PLATFORM_XROS]),
        "XRSimulator" => Some(&[PLATFORM_XROSSIMULATOR]),
        "MacOSX" => Some(&[PLATFORM_MACOS, PLATFORM_MACCATALYST]),
        _ => None,
    }
}

/// Normalize a relative `/`-separated path lexically, resolving `.` and `..`.
/// Returns `None` if `..` escapes above the root bundle.
fn normalize_rel_path(raw: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn parent_rel_dir(rel_file: &str) -> &str {
    match rel_file.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

fn expand_dyld_token(raw: &str, executable_dir: &str, loader_dir: &str) -> Option<String> {
    let (base, rest) = if let Some(rest) = raw.strip_prefix("@executable_path") {
        (executable_dir, rest)
    } else {
        (loader_dir, raw.strip_prefix("@loader_path")?)
    };
    let rest = rest.trim_start_matches('/');
    let joined = if base.is_empty() {
        rest.to_string()
    } else if rest.is_empty() {
        base.to_string()
    } else {
        format!("{base}/{rest}")
    };
    normalize_rel_path(&joined)
}

fn is_system_runtime_rpath_dylib(suffix: &str) -> bool {
    let leaf = suffix.rsplit('/').next().unwrap_or(suffix);
    leaf.starts_with("libswift")
        || leaf.starts_with("libXCTest")
        || suffix.starts_with("XCTest.framework/")
        || suffix.starts_with("XCTestCore.framework/")
        || suffix.starts_with("XCUIAutomation.framework/")
        || suffix.starts_with("Testing.framework/")
        || suffix.starts_with("StoreKitTest.framework/")
}

fn is_apple_system_dylib_path(load_path: &str) -> bool {
    load_path.starts_with("/System/")
        || load_path.starts_with("/usr/lib/")
        || load_path.starts_with("/Library/Apple/")
        || load_path.starts_with("/Developer/")
}

fn path_exists_in_snapshot(
    norm: &str,
    existing_files: &BTreeSet<String>,
    symlinks: &BTreeMap<String, String>,
) -> bool {
    if existing_files.contains(norm) {
        return true;
    }
    if symlinks.is_empty() {
        return false;
    }
    let mut cur = norm.to_string();
    for _ in 0..8 {
        let mut expanded = None;
        let parts: Vec<&str> = cur.split('/').collect();
        for len in (1..=parts.len()).rev() {
            let prefix = parts[..len].join("/");
            if let Some(target) = symlinks.get(&prefix) {
                let tail = parts[len..].join("/");
                let combined = if tail.is_empty() {
                    target.clone()
                } else if target.is_empty() {
                    tail
                } else {
                    format!("{target}/{tail}")
                };
                expanded = normalize_rel_path(&combined);
                break;
            }
        }
        let Some(next) = expanded else {
            return false;
        };
        if existing_files.contains(&next) {
            return true;
        }
        if next == cur {
            return false;
        }
        cur = next;
    }
    false
}

fn resolve_dylib_in_bundle(
    load_path: &str,
    executable_dir: &str,
    loader_dir: &str,
    // Each entry pairs an `LC_RPATH` string with the directory of the image that declared it
    // (dyld expands `@loader_path` relative to the rpath-declaring image, not the downstream
    // framework inheriting the rpath).
    rpaths: &[(&str, &str)],
    existing_files: &BTreeSet<String>,
    symlinks: &BTreeMap<String, String>,
) -> bool {
    if let Some(suffix) = load_path.strip_prefix("@rpath/") {
        if is_system_runtime_rpath_dylib(suffix) {
            return true;
        }
        for &(rp, declaring_loader_dir) in rpaths {
            let Some(base) = expand_dyld_token(rp, executable_dir, declaring_loader_dir) else {
                continue;
            };
            let candidate = if base.is_empty() {
                suffix.to_string()
            } else {
                format!("{base}/{suffix}")
            };
            if let Some(norm) = normalize_rel_path(&candidate)
                && path_exists_in_snapshot(&norm, existing_files, symlinks)
            {
                return true;
            }
        }
        return false;
    }
    if load_path.starts_with("@executable_path/") || load_path.starts_with("@loader_path/") {
        return expand_dyld_token(load_path, executable_dir, loader_dir)
            .is_some_and(|norm| path_exists_in_snapshot(&norm, existing_files, symlinks));
    }
    if load_path.starts_with('/') {
        return is_apple_system_dylib_path(load_path);
    }
    false
}

type InvariantRuleFn = fn(&BundleTreeSnapshot, &mut Vec<BundleInvariantViolation>);

const INVARIANT_RULES: &[(&str, InvariantRuleFn)] = &[
    ("INV-001", rule_missing_metadata_or_executable),
    ("INV-002", rule_child_bundle_id_prefix),
    ("INV-003", rule_watch_companion_bundle_id),
    ("INV-004", rule_watch_single_target_keys),
    ("INV-005", rule_platform_macho_consistency),
    ("INV-006", rule_appex_extension_point),
    ("INV-007", rule_unexpanded_plist_macro),
    ("INV-008", rule_no_duplicate_bundle_ids),
    ("INV-009", rule_plist_value_types),
    ("INV-010", rule_unresolved_dylib_rpath),
    ("INV-011", rule_nested_bundle_signed),
];

/// Evaluate all single-sided bundle invariants purely in memory.
pub fn evaluate_bundle_invariants(snapshot: &BundleTreeSnapshot) -> BundleInvariantsReport {
    let mut violations = Vec::new();
    for &(_id, rule_fn) in INVARIANT_RULES {
        rule_fn(snapshot, &mut violations);
    }
    BundleInvariantsReport {
        ok: violations.is_empty(),
        bundles_checked: snapshot.bundles.len(),
        violations,
    }
}

fn rule_missing_metadata_or_executable(
    snapshot: &BundleTreeSnapshot,
    out: &mut Vec<BundleInvariantViolation>,
) {
    if snapshot.bundles.is_empty() {
        out.push(BundleInvariantViolation {
            rule_id: "INV-001".into(),
            bundle: ".".into(),
            detail: "bundle tree contains zero inspectable bundles".into(),
        });
        return;
    }
    for b in &snapshot.bundles {
        let label = bundle_label(&b.rel_path);
        if let Some(ref err) = b.info_plist_error {
            out.push(BundleInvariantViolation {
                rule_id: "INV-001".into(),
                bundle: label.clone(),
                detail: format!("failed to parse Info.plist: {err}"),
            });
            continue;
        }
        let Some(ref dict) = b.info_plist else {
            out.push(BundleInvariantViolation {
                rule_id: "INV-001".into(),
                bundle: label.clone(),
                detail: "missing Info.plist".into(),
            });
            continue;
        };
        if b.kind.is_executable_bundle() && bundle_id(b).is_none() {
            out.push(BundleInvariantViolation {
                rule_id: "INV-001".into(),
                bundle: label.clone(),
                detail: "missing or empty CFBundleIdentifier in Info.plist".into(),
            });
        }
        let exe = dict
            .get("CFBundleExecutable")
            .and_then(PlistValue::as_string)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if b.kind.is_executable_bundle() {
            if exe.is_none() {
                out.push(BundleInvariantViolation {
                    rule_id: "INV-001".into(),
                    bundle: label.clone(),
                    detail: "missing or empty CFBundleExecutable in Info.plist".into(),
                });
            } else if !b.exec_exists {
                out.push(BundleInvariantViolation {
                    rule_id: "INV-001".into(),
                    bundle: label.clone(),
                    detail: format!(
                        "declared CFBundleExecutable '{}' does not exist in bundle",
                        exe.unwrap_or_default()
                    ),
                });
            }
        }
        if exe.is_some() && b.exec_exists && b.exec_not_macho {
            out.push(BundleInvariantViolation {
                rule_id: "INV-001".into(),
                bundle: label,
                detail: format!(
                    "declared CFBundleExecutable '{}' is not a valid Mach-O binary",
                    exe.unwrap_or_default()
                ),
            });
        }
    }
}

fn rule_child_bundle_id_prefix(
    snapshot: &BundleTreeSnapshot,
    out: &mut Vec<BundleInvariantViolation>,
) {
    let by_rel: BTreeMap<&str, &InspectedBundle> = snapshot
        .bundles
        .iter()
        .map(|b| (b.rel_path.as_str(), b))
        .collect();
    for b in &snapshot.bundles {
        if b.inside_framework || !matches!(b.kind, BundleKind::WatchApp | BundleKind::AppEx) {
            continue;
        }
        let Some(ref parent_rel) = b.parent_bundle_rel else {
            continue;
        };
        let (Some(parent_id), Some(child_id)) = (
            by_rel.get(parent_rel.as_str()).and_then(|p| bundle_id(p)),
            bundle_id(b),
        ) else {
            continue;
        };
        let expected_prefix = format!("{parent_id}.");
        if !child_id.starts_with(&expected_prefix) {
            out.push(BundleInvariantViolation {
                rule_id: "INV-002".into(),
                bundle: bundle_label(&b.rel_path),
                detail: format!(
                    "child CFBundleIdentifier '{child_id}' does not start with parent prefix '{expected_prefix}'"
                ),
            });
        }
    }
}

fn rule_watch_companion_bundle_id(
    snapshot: &BundleTreeSnapshot,
    out: &mut Vec<BundleInvariantViolation>,
) {
    let root_id = snapshot
        .bundles
        .iter()
        .find(|b| b.rel_path.is_empty())
        .and_then(bundle_id);
    let Some(root_id) = root_id else {
        return;
    };
    for b in &snapshot.bundles {
        if b.kind != BundleKind::WatchApp {
            continue;
        }
        let Some(comp) = b
            .info_plist
            .as_ref()
            .and_then(|d| d.get("WKCompanionAppBundleIdentifier"))
            .and_then(PlistValue::as_string)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if comp != root_id {
            out.push(BundleInvariantViolation {
                rule_id: "INV-003".into(),
                bundle: bundle_label(&b.rel_path),
                detail: format!(
                    "WKCompanionAppBundleIdentifier '{comp}' does not match parent app CFBundleIdentifier '{root_id}'"
                ),
            });
        }
    }
}

fn rule_watch_single_target_keys(
    snapshot: &BundleTreeSnapshot,
    out: &mut Vec<BundleInvariantViolation>,
) {
    for b in &snapshot.bundles {
        if b.kind != BundleKind::WatchApp {
            continue;
        }
        let Some(ref dict) = b.info_plist else {
            continue;
        };
        let is_legacy_watchkit2 = dict
            .get("WKWatchKitApp")
            .and_then(PlistValue::as_boolean)
            .unwrap_or(false);
        if is_legacy_watchkit2 {
            continue;
        }
        if dict.get("WKApplication").and_then(PlistValue::as_boolean) != Some(true) {
            out.push(BundleInvariantViolation {
                rule_id: "INV-004".into(),
                bundle: bundle_label(&b.rel_path),
                detail: "single-target watchOS app Info.plist is missing WKApplication = true"
                    .into(),
            });
        }
    }
}

fn rule_platform_macho_consistency(
    snapshot: &BundleTreeSnapshot,
    out: &mut Vec<BundleInvariantViolation>,
) {
    for b in &snapshot.bundles {
        let label = bundle_label(&b.rel_path);
        let Some(ref bv_res) = b.exec_build_versions else {
            continue;
        };
        let bvs = match bv_res {
            Ok(v) => v,
            Err(err) => {
                out.push(BundleInvariantViolation {
                    rule_id: "INV-005".into(),
                    bundle: label,
                    detail: format!("failed parsing executable LC_BUILD_VERSION: {err}"),
                });
                continue;
            }
        };
        let Some(supported) = b
            .info_plist
            .as_ref()
            .and_then(|d| d.get("CFBundleSupportedPlatforms"))
            .and_then(PlistValue::as_array)
        else {
            continue;
        };
        let mut allowed_ids = BTreeSet::new();
        for item in supported {
            if let Some(name) = item.as_string()
                && let Some(ids) = expected_platform_ids_for_supported_platform(name)
            {
                allowed_ids.extend(ids.iter().copied());
            }
        }
        if allowed_ids.is_empty() {
            continue;
        }
        for bv in bvs {
            if !allowed_ids.contains(&bv.platform_id) {
                out.push(BundleInvariantViolation {
                    rule_id: "INV-005".into(),
                    bundle: label.clone(),
                    detail: format!(
                        "executable slice {} targets {} (platform={}), conflicting with CFBundleSupportedPlatforms {:?}",
                        bv.arch,
                        bv.platform_name(),
                        bv.platform_id,
                        supported
                            .iter()
                            .filter_map(PlistValue::as_string)
                            .collect::<Vec<_>>()
                    ),
                });
            }
        }
    }
}

fn rule_appex_extension_point(
    snapshot: &BundleTreeSnapshot,
    out: &mut Vec<BundleInvariantViolation>,
) {
    for b in &snapshot.bundles {
        if b.kind != BundleKind::AppEx {
            continue;
        }
        let Some(ref dict) = b.info_plist else {
            continue;
        };
        let is_sticker_pack = dict
            .get("LSApplicationIsStickerProvider")
            .and_then(PlistValue::as_string)
            .is_some_and(|s| s.eq_ignore_ascii_case("YES"))
            || dict
                .get("LSApplicationIsStickerProvider")
                .and_then(PlistValue::as_boolean)
                == Some(true);
        if !is_sticker_pack
            && !dict.contains_key("NSExtension")
            && !dict.contains_key("EXAppExtensionAttributes")
        {
            out.push(BundleInvariantViolation {
                rule_id: "INV-006".into(),
                bundle: bundle_label(&b.rel_path),
                detail:
                    "app extension Info.plist declares neither NSExtension nor EXAppExtensionAttributes"
                        .into(),
            });
        }
    }
}

fn rule_unexpanded_plist_macro(
    snapshot: &BundleTreeSnapshot,
    out: &mut Vec<BundleInvariantViolation>,
) {
    for b in &snapshot.bundles {
        if !b.inside_framework
            && let Some(ref dict) = b.info_plist
        {
            let mut hits = Vec::new();
            contains_unexpanded_macro(&PlistValue::Dictionary(dict.clone()), "", &mut hits);
            for (key_path, val) in hits {
                out.push(BundleInvariantViolation {
                    rule_id: "INV-007".into(),
                    bundle: bundle_label(&b.rel_path),
                    detail: format!(
                        "unexpanded build setting macro in Info.plist key '{key_path}': '{val}'"
                    ),
                });
            }
        }
        match b.exec_entitlements {
            Some(Ok(ref ent)) if !b.inside_framework => {
                let mut hits = Vec::new();
                contains_unexpanded_macro(&PlistValue::Dictionary(ent.clone()), "", &mut hits);
                for (key_path, val) in hits {
                    out.push(BundleInvariantViolation {
                        rule_id: "INV-007".into(),
                        bundle: bundle_label(&b.rel_path),
                        detail: format!(
                            "unexpanded build setting macro in __TEXT,__entitlements key '{key_path}': '{val}'"
                        ),
                    });
                }
            }
            Some(Err(ref err)) => {
                out.push(BundleInvariantViolation {
                    rule_id: "INV-007".into(),
                    bundle: bundle_label(&b.rel_path),
                    detail: format!("failed to parse embedded __TEXT,__entitlements plist: {err}"),
                });
            }
            _ => {}
        }
    }
}

fn rule_no_duplicate_bundle_ids(
    snapshot: &BundleTreeSnapshot,
    out: &mut Vec<BundleInvariantViolation>,
) {
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for b in &snapshot.bundles {
        if b.inside_framework || !b.kind.is_executable_bundle() {
            continue;
        }
        let Some(bid) = bundle_id(b) else {
            continue;
        };
        if let Some(prev_rel) = seen.insert(bid, b.rel_path.as_str()) {
            out.push(BundleInvariantViolation {
                rule_id: "INV-008".into(),
                bundle: bundle_label(&b.rel_path),
                detail: format!(
                    "duplicate CFBundleIdentifier '{bid}' also claimed by '{}'",
                    bundle_label(prev_rel)
                ),
            });
        }
    }
}

fn rule_plist_value_types(snapshot: &BundleTreeSnapshot, out: &mut Vec<BundleInvariantViolation>) {
    for b in &snapshot.bundles {
        let Some(ref dict) = b.info_plist else {
            continue;
        };
        let label = bundle_label(&b.rel_path);
        if let Some(v) = dict.get("UIDeviceFamily") {
            let ok = v
                .as_array()
                .is_some_and(|arr| arr.iter().all(|item| item.as_signed_integer().is_some()));
            if !ok {
                out.push(BundleInvariantViolation {
                    rule_id: "INV-009".into(),
                    bundle: label.clone(),
                    detail: "UIDeviceFamily must be an array of integers".into(),
                });
            }
        }
        if let Some(v) = dict.get("UIRequiredDeviceCapabilities")
            && !matches!(v, PlistValue::Array(_) | PlistValue::Dictionary(_))
        {
            out.push(BundleInvariantViolation {
                rule_id: "INV-009".into(),
                bundle: label.clone(),
                detail: "UIRequiredDeviceCapabilities must be an array or dictionary, not a scalar"
                    .into(),
            });
        }
        for key in [
            "CFBundleSupportedPlatforms",
            "UISupportedInterfaceOrientations",
            "UISupportedInterfaceOrientations~ipad",
            "UISupportedInterfaceOrientations~iphone",
        ] {
            if let Some(v) = dict.get(key) {
                let ok = v
                    .as_array()
                    .is_some_and(|arr| arr.iter().all(|item| item.as_string().is_some()));
                if !ok {
                    out.push(BundleInvariantViolation {
                        rule_id: "INV-009".into(),
                        bundle: label.clone(),
                        detail: format!("{key} must be an array of strings"),
                    });
                }
            }
        }
        for typo in [
            "UISupportedInterfaceOrientations_iPad",
            "UISupportedInterfaceOrientations_iPhone",
        ] {
            if dict.contains_key(typo) {
                out.push(BundleInvariantViolation {
                    rule_id: "INV-009".into(),
                    bundle: label.clone(),
                    detail: format!(
                        "unmapped Info.plist key '{typo}' (Apple expects '~ipad'/'~iphone')"
                    ),
                });
            }
        }
    }
}

fn rule_unresolved_dylib_rpath(
    snapshot: &BundleTreeSnapshot,
    out: &mut Vec<BundleInvariantViolation>,
) {
    let by_rel: BTreeMap<&str, &InspectedBundle> = snapshot
        .bundles
        .iter()
        .map(|b| (b.rel_path.as_str(), b))
        .collect();

    for b in &snapshot.bundles {
        let label = bundle_label(&b.rel_path);
        let Some(ref struct_res) = b.exec_structure else {
            continue;
        };
        let slices = match struct_res {
            Ok(v) => v,
            Err(err) => {
                out.push(BundleInvariantViolation {
                    rule_id: "INV-010".into(),
                    bundle: label,
                    detail: format!("failed parsing executable Mach-O load commands: {err}"),
                });
                continue;
            }
        };
        let Some(ref exec_rel) = b.exec_rel_path else {
            continue;
        };
        let loader_dir = parent_rel_dir(exec_rel);
        // For frameworks/dylibs loaded by an enclosing executable bundle, `@executable_path`
        // resolves relative to that enclosing executable's directory (and its LC_RPATHs are
        // inherited at runtime by dyld).
        let host_bundle = if b.kind == BundleKind::Framework {
            b.enclosing_exec_bundle_rel
                .as_deref()
                .or(b.parent_bundle_rel.as_deref())
                .and_then(|pr| by_rel.get(pr).copied())
                .unwrap_or(b)
        } else {
            b
        };
        let executable_dir = host_bundle
            .exec_rel_path
            .as_deref()
            .map(parent_rel_dir)
            .unwrap_or(loader_dir);
        let host_rpaths: Vec<(&str, &str)> = host_bundle
            .exec_structure
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .into_iter()
            .flatten()
            .flat_map(|s| s.rpaths.iter().map(|rp| (rp.as_str(), executable_dir)))
            .collect();
        // Also inherit rpaths from any enclosing ancestor framework (e.g. an inner framework
        // bundled under `Outer.framework/Versions/A/Frameworks/Inner.framework`), preserving each
        // ancestor framework's own loader directory for `@loader_path` expansion.
        let mut ancestor_fw_rpaths: Vec<(&str, &str)> = Vec::new();
        if b.kind == BundleKind::Framework && !b.rel_path.is_empty() {
            for other in &snapshot.bundles {
                if other.kind == BundleKind::Framework
                    && !other.rel_path.is_empty()
                    && other.rel_path != b.rel_path
                    && b.rel_path.starts_with(&other.rel_path)
                    && b.rel_path.as_bytes().get(other.rel_path.len()) == Some(&b'/')
                    && let Some(other_exec) = other.exec_rel_path.as_deref()
                    && let Some(Ok(other_slices)) = other.exec_structure.as_ref()
                {
                    let other_dir = parent_rel_dir(other_exec);
                    for os in other_slices {
                        for rp in &os.rpaths {
                            let pair = (rp.as_str(), other_dir);
                            if !ancestor_fw_rpaths.contains(&pair) {
                                ancestor_fw_rpaths.push(pair);
                            }
                        }
                    }
                }
            }
        }

        for slice in slices {
            let mut eff_rpaths: Vec<(&str, &str)> = slice
                .rpaths
                .iter()
                .map(|rp| (rp.as_str(), loader_dir))
                .collect();
            if b.kind == BundleKind::Framework {
                for &pair in &ancestor_fw_rpaths {
                    if !eff_rpaths.contains(&pair) {
                        eff_rpaths.push(pair);
                    }
                }
                for &pair in &host_rpaths {
                    if !eff_rpaths.contains(&pair) {
                        eff_rpaths.push(pair);
                    }
                }
            }
            for load in &slice.dylib_loads {
                if load.kind == MachoDylibLoadKind::LoadWeak {
                    continue;
                }
                if !resolve_dylib_in_bundle(
                    &load.path,
                    executable_dir,
                    loader_dir,
                    &eff_rpaths,
                    &snapshot.existing_files,
                    &snapshot.symlinks,
                ) {
                    let rpath_display: Vec<&str> = eff_rpaths.iter().map(|(rp, _)| *rp).collect();
                    out.push(BundleInvariantViolation {
                        rule_id: "INV-010".into(),
                        bundle: label.clone(),
                        detail: format!(
                            "{}: unresolved dylib dependency '{}' (LC_RPATH={rpath_display:?})",
                            slice.arch, load.path
                        ),
                    });
                }
            }
        }
    }
}

fn rule_nested_bundle_signed(
    snapshot: &BundleTreeSnapshot,
    out: &mut Vec<BundleInvariantViolation>,
) {
    if !snapshot.root_is_signed {
        return;
    }
    for b in &snapshot.bundles {
        if b.rel_path.is_empty() {
            continue;
        }
        let label = bundle_label(&b.rel_path);
        if snapshot.root_has_code_signature_dir && !b.has_code_signature_dir {
            out.push(BundleInvariantViolation {
                rule_id: "INV-011".into(),
                bundle: label.clone(),
                detail:
                    "root bundle has _CodeSignature, but nested bundle is missing _CodeSignature"
                        .into(),
            });
        }
        let Some(Ok(ref slices)) = b.exec_structure else {
            continue;
        };
        if !slices.is_empty() && !slices.iter().all(|s| s.has_code_signature) {
            out.push(BundleInvariantViolation {
                rule_id: "INV-011".into(),
                bundle: label,
                detail: "root bundle is signed, but nested bundle Mach-O lacks LC_CODE_SIGNATURE"
                    .into(),
            });
        }
    }
}

fn slash_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn classify_bundle_dir(root: &Path, dir: &Path) -> Option<BundleKind> {
    let ext = dir.extension().and_then(|s| s.to_str()).unwrap_or("");
    if dir == root {
        return match ext {
            "app" => Some(BundleKind::App),
            "appex" => Some(BundleKind::AppEx),
            "framework" => Some(BundleKind::Framework),
            "xpc" => Some(BundleKind::Xpc),
            "systemextension" => Some(BundleKind::SystemExtension),
            _ => None,
        };
    }
    let rel = slash_rel(root, dir);
    match ext {
        "app" => {
            if rel.starts_with("Watch/") || rel.contains("/Watch/") {
                Some(BundleKind::WatchApp)
            } else {
                Some(BundleKind::App)
            }
        }
        "appex" => Some(BundleKind::AppEx),
        "xpc" => Some(BundleKind::Xpc),
        "framework" => Some(BundleKind::Framework),
        "systemextension" => Some(BundleKind::SystemExtension),
        _ => None,
    }
}

fn bundle_info_plist_path(dir: &Path) -> Option<PathBuf> {
    [
        dir.join("Info.plist"),
        dir.join("Contents/Info.plist"),
        dir.join("Resources/Info.plist"),
        dir.join("Versions/Current/Resources/Info.plist"),
    ]
    .into_iter()
    .find(|cand| cand.is_file())
}

fn bundle_executable_path(dir: &Path, exec_name: &str) -> PathBuf {
    let mac_exec = dir.join("Contents/MacOS").join(exec_name);
    if mac_exec.is_file() {
        return mac_exec;
    }
    dir.join(exec_name)
}

fn is_shebang_script(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic).is_ok() && magic == *b"#!"
}

fn record_in_bundle_symlink(rel: &str, link_path: &Path, symlinks: &mut BTreeMap<String, String>) {
    let Ok(target) = fs::read_link(link_path) else {
        return;
    };
    if target.is_absolute() {
        return;
    }
    let target_str = target
        .components()
        .filter_map(|c| match c {
            Component::CurDir => Some(".".to_string()),
            Component::ParentDir => Some("..".to_string()),
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    let base = parent_rel_dir(rel);
    let joined = if base.is_empty() {
        target_str
    } else {
        format!("{base}/{target_str}")
    };
    if let Some(norm) = normalize_rel_path(&joined) {
        symlinks.insert(rel.to_string(), norm);
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_bundle_tree(
    root: &Path,
    canon_root: &Path,
    cur: &Path,
    enclosing_app_rel: Option<&str>,
    enclosing_exec_rel: Option<&str>,
    inside_framework: bool,
    snapshot: &mut BundleTreeSnapshot,
) -> Result<()> {
    let mut items: Vec<PathBuf> = fs::read_dir(cur)
        .with_context(|| format!("reading bundle directory {}", cur.display()))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    items.sort();

    for p in items {
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        let ft = sm.file_type();
        let rel = slash_rel(root, &p);
        if ft.is_symlink() {
            snapshot.existing_files.insert(rel.clone());
            record_in_bundle_symlink(&rel, &p, &mut snapshot.symlinks);
            continue;
        }
        if ft.is_file() {
            snapshot.existing_files.insert(rel);
            continue;
        }
        if !ft.is_dir() {
            continue;
        }
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == "_CodeSignature" || fname == "SC_Info" || fname.ends_with(".dSYM") {
            continue;
        }

        let mut next_enclosing_app = enclosing_app_rel.map(str::to_string);
        let mut next_enclosing_exec = enclosing_exec_rel.map(str::to_string);
        let mut next_inside_framework = inside_framework;
        if let Some(kind) = classify_bundle_dir(root, &p) {
            let inspected = inspect_single_bundle(
                root,
                canon_root,
                &p,
                kind,
                enclosing_app_rel,
                enclosing_exec_rel,
                inside_framework,
            );
            if matches!(kind, BundleKind::App | BundleKind::WatchApp) {
                next_enclosing_app = Some(inspected.rel_path.clone());
            }
            if kind.is_executable_bundle() {
                next_enclosing_exec = Some(inspected.rel_path.clone());
            }
            if kind == BundleKind::Framework {
                next_inside_framework = true;
            }
            snapshot.bundles.push(inspected);
        }
        walk_bundle_tree(
            root,
            canon_root,
            &p,
            next_enclosing_app.as_deref(),
            next_enclosing_exec.as_deref(),
            next_inside_framework,
            snapshot,
        )?;
    }
    Ok(())
}

fn inspect_single_bundle(
    root: &Path,
    canon_root: &Path,
    dir: &Path,
    kind: BundleKind,
    parent_bundle_rel: Option<&str>,
    enclosing_exec_bundle_rel: Option<&str>,
    inside_framework: bool,
) -> InspectedBundle {
    let rel_path = if dir == root {
        String::new()
    } else {
        slash_rel(root, dir)
    };
    let has_code_signature_dir = dir.join("_CodeSignature").is_dir()
        || dir.join("Contents/_CodeSignature").is_dir()
        || dir.join("Versions/Current/_CodeSignature").is_dir();

    let (info_plist, info_plist_error) = match bundle_info_plist_path(dir) {
        Some(pl_path) => match read_plist_preserving_format(&pl_path) {
            Ok((dict, _)) => (Some(dict), None),
            Err(e) => (None, Some(format!("{e:#}"))),
        },
        None => (None, None),
    };

    let exec_name = info_plist
        .as_ref()
        .and_then(|d| d.get("CFBundleExecutable"))
        .and_then(PlistValue::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (
        exec_rel_path,
        exec_exists,
        exec_not_macho,
        exec_build_versions,
        exec_structure,
        exec_entitlements,
    ) = match exec_name {
        Some(name) => {
            let exec_path = bundle_executable_path(dir, name);
            // Resolve symlinked macOS versioned framework executables (e.g.
            // `Sparkle.framework/Sparkle -> Versions/B/Sparkle`) when they remain inside the
            // bundle so `@loader_path` matches macOS dyld's real loader directory.
            let rel = if fs::symlink_metadata(&exec_path).is_ok_and(|m| m.file_type().is_symlink())
                && let Ok(canon_exec) = fs::canonicalize(&exec_path)
                && canon_exec.starts_with(canon_root)
            {
                slash_rel(canon_root, &canon_exec)
            } else {
                slash_rel(root, &exec_path)
            };
            if exec_path.is_file() {
                if is_macho_or_fat_file(&exec_path) {
                    let bvs = macho_file_build_versions(&exec_path).map_err(|e| format!("{e:#}"));
                    let st =
                        parse_macho_structural_summary(&exec_path).map_err(|e| format!("{e:#}"));
                    let ent = match extract_macho_entitlements_section(&exec_path) {
                        Ok(Some(dict)) => Some(Ok(dict)),
                        Ok(None) => None,
                        Err(e) => Some(Err(format!("{e:#}"))),
                    };
                    (Some(rel), true, false, Some(bvs), Some(st), ent)
                } else {
                    let allowed_script =
                        rel.contains("Contents/MacOS/") && is_shebang_script(&exec_path);
                    (Some(rel), true, !allowed_script, None, None, None)
                }
            } else {
                (Some(rel), false, false, None, None, None)
            }
        }
        None => (None, false, false, None, None, None),
    };

    InspectedBundle {
        rel_path,
        kind,
        parent_bundle_rel: parent_bundle_rel.map(str::to_string),
        enclosing_exec_bundle_rel: enclosing_exec_bundle_rel.map(str::to_string),
        inside_framework,
        info_plist,
        info_plist_error,
        exec_rel_path,
        exec_exists,
        exec_not_macho,
        exec_build_versions,
        exec_structure,
        exec_entitlements,
        has_code_signature_dir,
    }
}

/// Inspect an on-disk `.app` (or `.appex` / `.framework`) bundle tree and evaluate all
/// single-sided bundle invariants (`INV-001`..`INV-011`).
pub fn check_bundle_invariants(bundle_root: &Path) -> Result<BundleInvariantsReport> {
    if !bundle_root.is_dir() {
        bail!("bundle directory does not exist: {}", bundle_root.display());
    }
    let canon_root = fs::canonicalize(bundle_root).unwrap_or_else(|_| bundle_root.to_path_buf());
    let root_kind = classify_bundle_dir(bundle_root, bundle_root).unwrap_or(BundleKind::App);
    let root_bundle = inspect_single_bundle(
        bundle_root,
        &canon_root,
        bundle_root,
        root_kind,
        None,
        None,
        false,
    );
    let root_has_code_signature_dir = root_bundle.has_code_signature_dir;
    let root_is_signed = root_has_code_signature_dir
        || root_bundle
            .exec_structure
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .is_some_and(|slices| {
                !slices.is_empty() && slices.iter().all(|s| s.has_code_signature)
            });

    let mut snapshot = BundleTreeSnapshot {
        root_is_signed,
        root_has_code_signature_dir,
        bundles: vec![root_bundle],
        existing_files: BTreeSet::new(),
        symlinks: BTreeMap::new(),
    };
    walk_bundle_tree(
        bundle_root,
        &canon_root,
        bundle_root,
        Some(""),
        Some(""),
        false,
        &mut snapshot,
    )?;
    Ok(evaluate_bundle_invariants(&snapshot))
}

#[cfg(test)]
#[path = "bundle_invariants_tests.rs"]
mod tests;
