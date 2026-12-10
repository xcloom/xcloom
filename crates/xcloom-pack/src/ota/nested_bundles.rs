//! The bundle IDs of a side-by-side `.dev` tree: the renamed root ([`dev_root_ids`]) and every
//! nested bundle ([`plan_nested_bundles`]): `PlugIns/*.appex` and `Extensions/*.appex` (named
//! under the bundle that contains them), `Watch/*.app` and `AppClips/*.app` (named under the
//! root), and the extensions inside a Watch app (named under the Watch app). The pure side-by-side
//! planner rewrites each nested `Info.plist` dictionary via [`rewrite_nested_info_plist_dict`];
//! the compatibility audit reads the same plan from the source app, so both name every bundle the
//! same way.

use anyhow::{bail, Result};
use plist::{Dictionary, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_sign::replace_root_id_prefix;

use super::{ensure_not_symlink, find_bundle_info_plist_strict};

const MAX_NESTED_WALK_DEPTH: usize = 16;

/// Canonical nested-bundle containers inside an `.app` / `.appex` bundle.
pub(super) const NESTED_BUNDLE_CONTAINERS: [(&str, &str, NestedBundleKind); 4] = [
    ("PlugIns", "appex", NestedBundleKind::Extension),
    ("Extensions", "appex", NestedBundleKind::Extension),
    ("Watch", "app", NestedBundleKind::WatchApp),
    ("AppClips", "app", NestedBundleKind::AppClip),
];

/// Validate a side-by-side `--bundle-id-suffix` (such as `.dev` or `.preview`) using one shared
/// rule for both `xcloom preview` and `xcloom provision --dev-for`.
pub fn validate_bundle_id_suffix(raw: &str) -> Result<String> {
    let sfx = raw.trim();
    if sfx.is_empty()
        || !sfx.starts_with('.')
        || super::validate_bundle_id(&format!("a{sfx}")).is_err()
    {
        bail!(
            "--bundle-id-suffix '{sfx}' must be a non-empty dot-prefixed bundle ID suffix such as '.dev'"
        );
    }
    Ok(sfx.to_string())
}

/// `(production root ID, signed root ID)` for a root bundle ID and a bundle ID suffix,
/// idempotently: a root that already ends with the suffix is not suffixed again, and its
/// production ID is the root without the suffix. An empty suffix (in place) keeps the ID.
pub fn dev_root_ids(raw_root_id: &str, suffix: &str) -> (String, String) {
    if suffix.is_empty() {
        return (raw_root_id.to_string(), raw_root_id.to_string());
    }
    match raw_root_id.strip_suffix(suffix) {
        Some(base) if !base.is_empty() => (base.to_string(), raw_root_id.to_string()),
        _ => (raw_root_id.to_string(), format!("{raw_root_id}{suffix}")),
    }
}

pub(super) fn sanitize_bundle_id_leaf(raw: &str, fallback: &str) -> String {
    let keep = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect()
    };
    let cleaned = keep(raw);
    if !cleaned.is_empty() {
        return cleaned;
    }
    let fb = keep(fallback);
    if fb.is_empty() {
        "ext".to_string()
    } else {
        fb
    }
}

/// Rewrite a child bundle identifier so that:
/// 1. `<base_root_id>.<rest>` becomes `<new_root_id>.<rest>` idempotently (never `.dev.dev`).
/// 2. Every rewritten bundle ID strictly satisfies `installd`'s
///    `id.starts_with("<required_parent_id>.")` (and since `required_parent_id` equals
///    `new_root_id` or starts with `"<new_root_id>."`, every nested bundle also satisfies
///    `id.starts_with("<new_root_id>.")`).
pub fn rewrite_nested_bundle_id(
    raw_id: &str,
    base_root_id: &str,
    new_root_id: &str,
    required_parent_id: &str,
    fallback_stem: &str,
) -> String {
    let req_prefix = format!("{required_parent_id}.");
    if raw_id.starts_with(&req_prefix) && raw_id.len() > req_prefix.len() {
        return raw_id.to_string();
    }
    if let Some(rest) = raw_id.strip_prefix(&format!("{base_root_id}."))
        && !rest.is_empty()
    {
        let cand = format!("{new_root_id}.{rest}");
        if cand.starts_with(&req_prefix) && cand.len() > req_prefix.len() {
            return cand;
        }
        return format!("{required_parent_id}.{rest}");
    }
    let leaf_src = raw_id.rsplit('.').next().unwrap_or("");
    let leaf = sanitize_bundle_id_leaf(leaf_src, fallback_stem);
    format!("{required_parent_id}.{leaf}")
}

/// Resolve `(required_parent_id, new_bundle_id)` for one nested bundle.
///
/// Extensions are named under the bundle holding them (`parent_new_id`); Watch apps and App Clips
/// are named under the root app (`new_root_id`).
pub(super) fn resolve_nested_bundle_id(
    kind: NestedBundleKind,
    raw_id: &str,
    bundle_dir: &Path,
    parent_new_id: &str,
    base_root_id: &str,
    new_root_id: &str,
) -> (String, String) {
    let required_parent = match kind {
        NestedBundleKind::Extension => parent_new_id,
        NestedBundleKind::WatchApp | NestedBundleKind::AppClip => new_root_id,
    };
    let stem = bundle_dir
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("ext");
    let new_id = rewrite_nested_bundle_id(raw_id, base_root_id, new_root_id, required_parent, stem);
    (required_parent.to_string(), new_id)
}

/// What kind of nested bundle a [`NestedBundle`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestedBundleKind {
    /// `PlugIns/*.appex` or `Extensions/*.appex`.
    Extension,
    /// `Watch/*.app`.
    WatchApp,
    /// `AppClips/*.app`.
    AppClip,
}

/// One nested bundle discovered on disk under `PlugIns/`, `Extensions/`, `Watch/`, or `AppClips/`,
/// in deterministic parent-before-child order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DiscoveredNestedBundle {
    pub dir: PathBuf,
    pub rel_dir: PathBuf,
    pub parent_rel_dir: PathBuf,
    pub kind: NestedBundleKind,
    /// The containing bundle is a Watch app (its extensions point back at it).
    pub in_watch_app: bool,
    pub info_plist_path: PathBuf,
}

/// One nested bundle and the bundle ID the side-by-side tree gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedBundle {
    pub dir: PathBuf,
    pub kind: NestedBundleKind,
    /// `CFBundleIdentifier` before the rename.
    pub raw_id: String,
    pub new_id: String,
    /// New ID of the bundle that contains it.
    pub parent_new_id: String,
    /// The containing bundle is a Watch app (its extensions point back at it).
    pub in_watch_app: bool,
}

/// Bundle directories with `extension` directly inside `container`, sorted; symlinks refused.
pub(super) fn bundles_in(container: &Path, extension: &str) -> Result<Vec<PathBuf>> {
    let label = container
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("container")
        .to_string();
    let Some(csm) = ensure_not_symlink(container, &label)? else {
        return Ok(Vec::new());
    };
    if !csm.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(container)?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .map(|e| e.path())
        .collect();
    entries.sort();
    let mut out = Vec::new();
    for p in entries {
        let Some(sm) = ensure_not_symlink(&p, &format!("entry inside {label}"))? else {
            continue;
        };
        if sm.is_dir() && p.extension().and_then(|s| s.to_str()) == Some(extension) {
            out.push(p);
        }
    }
    Ok(out)
}

fn walk_discovered_nested(
    root_app: &Path,
    parent: &Path,
    parent_rel: &Path,
    in_watch_app: bool,
    require_info_plist: bool,
    depth: usize,
    out: &mut Vec<DiscoveredNestedBundle>,
) -> Result<()> {
    if depth >= MAX_NESTED_WALK_DEPTH {
        bail!(
            "nested bundle depth exceeded limit ({MAX_NESTED_WALK_DEPTH}) under {}",
            parent.display()
        );
    }
    let mut bases = vec![parent.to_path_buf()];
    let contents = parent.join("Contents");
    if ensure_not_symlink(&contents, "Contents directory")?.is_some_and(|sm| sm.is_dir()) {
        bases.push(contents);
    }
    for base in bases {
        for (container, extension, kind) in NESTED_BUNDLE_CONTAINERS {
            for dir in bundles_in(&base.join(container), extension)? {
                let Some(info_plist_path) = find_bundle_info_plist_strict(&dir)? else {
                    if require_info_plist {
                        bail!("missing Info.plist in nested bundle {}", dir.display());
                    }
                    continue;
                };
                let rel_dir = dir.strip_prefix(root_app).unwrap_or(&dir).to_path_buf();
                out.push(DiscoveredNestedBundle {
                    dir: dir.clone(),
                    rel_dir: rel_dir.clone(),
                    parent_rel_dir: parent_rel.to_path_buf(),
                    kind,
                    in_watch_app: kind == NestedBundleKind::Extension && in_watch_app,
                    info_plist_path,
                });
                walk_discovered_nested(
                    root_app,
                    &dir,
                    &rel_dir,
                    kind == NestedBundleKind::WatchApp,
                    require_info_plist,
                    depth + 1,
                    out,
                )?;
            }
        }
    }
    Ok(())
}

/// Canonical single walker for every nested bundle under `root_app` (`PlugIns/*.appex`,
/// `Extensions/*.appex`, `Watch/*.app`, `AppClips/*.app`, and extensions inside Watch apps),
/// parents before children, failing closed on symlinks and excessive depth.
pub(super) fn discover_nested_bundles(
    root_app: &Path,
    require_info_plist: bool,
) -> Result<Vec<DiscoveredNestedBundle>> {
    let mut out = Vec::new();
    walk_discovered_nested(
        root_app,
        root_app,
        Path::new(""),
        false,
        require_info_plist,
        0,
        &mut out,
    )?;
    Ok(out)
}

/// Every nested bundle of `root_app` with the ID the side-by-side rename gives it, parents
/// before children. Reads only; symlinked containers and bundles are refused.
pub fn plan_nested_bundles(
    root_app: &Path,
    base_root_id: &str,
    new_root_id: &str,
) -> Result<Vec<NestedBundle>> {
    let discovered = discover_nested_bundles(root_app, false)?;
    let mut id_by_rel: BTreeMap<PathBuf, String> = BTreeMap::new();
    id_by_rel.insert(PathBuf::new(), new_root_id.to_string());
    let mut out = Vec::with_capacity(discovered.len());
    for entry in discovered {
        let (dict, _) = read_plist_preserving_format(&entry.info_plist_path)?;
        let raw_id = dict
            .get("CFBundleIdentifier")
            .and_then(Value::as_string)
            .unwrap_or("")
            .to_string();
        let parent_new_id = id_by_rel
            .get(&entry.parent_rel_dir)
            .map(String::as_str)
            .unwrap_or(new_root_id);
        let (required_parent, new_id) = resolve_nested_bundle_id(
            entry.kind,
            &raw_id,
            &entry.dir,
            parent_new_id,
            base_root_id,
            new_root_id,
        );
        debug_assert!(new_id.starts_with(&format!("{new_root_id}.")));
        id_by_rel.insert(entry.rel_dir, new_id.clone());
        out.push(NestedBundle {
            dir: entry.dir,
            kind: entry.kind,
            raw_id,
            new_id,
            parent_new_id: required_parent,
            in_watch_app: entry.in_watch_app,
        });
    }
    Ok(out)
}

/// Collect every nested bundle of `root_app` (`PlugIns/*.appex`, `Extensions/*.appex`,
/// `Watch/*.app`, `AppClips/*.app`, and extensions nested inside a Watch app), parents before
/// children, failing closed if any nested bundle is a symlink, lacks an `Info.plist`, has an
/// unreadable `Info.plist`, or lacks `CFBundleIdentifier`.
pub fn collect_nested_bundles_strict(root_app: &Path) -> Result<Vec<(PathBuf, String)>> {
    let discovered = discover_nested_bundles(root_app, true)?;
    let mut out = Vec::with_capacity(discovered.len());
    for entry in discovered {
        let (dict, _) = read_plist_preserving_format(&entry.info_plist_path)?;
        let bid = dict
            .get("CFBundleIdentifier")
            .and_then(Value::as_string)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "missing CFBundleIdentifier in {}",
                    entry.info_plist_path.display()
                )
            })?
            .to_string();
        out.push((entry.dir, bid));
    }
    Ok(out)
}

/// Parameters for purely rewriting one nested bundle's `Info.plist` dictionary.
pub(super) struct NestedPlistRewrite<'a> {
    pub kind: NestedBundleKind,
    pub new_id: &'a str,
    pub parent_new_id: &'a str,
    pub in_watch_app: bool,
    pub base_root_id: &'a str,
    pub new_root_id: &'a str,
}

/// Purely rewrite a nested bundle's `Info.plist` dictionary with its new bundle ID and companion
/// pointers (`WKCompanionAppBundleIdentifier`, `WKAppBundleIdentifier`, and
/// `NSExtension.NSExtensionAttributes.WKAppBundleIdentifier`).
pub(super) fn rewrite_nested_info_plist_dict(
    orig: &Dictionary,
    target: &NestedPlistRewrite<'_>,
) -> Dictionary {
    let mut dict = orig.clone();
    dict.insert(
        "CFBundleIdentifier".into(),
        Value::String(target.new_id.to_string()),
    );
    let rename = |v: &str| replace_root_id_prefix(v, target.base_root_id, target.new_root_id);
    match target.kind {
        NestedBundleKind::Extension => {
            if let Some(comp) = dict
                .get("WKCompanionAppBundleIdentifier")
                .and_then(Value::as_string)
                .map(str::to_string)
            {
                dict.insert(
                    "WKCompanionAppBundleIdentifier".into(),
                    Value::String(rename(&comp)),
                );
            }
            let watch_app_id = |cur: &str| {
                if target.in_watch_app {
                    target.parent_new_id.to_string()
                } else {
                    rename(cur)
                }
            };
            if let Some(cur) = dict
                .get("WKAppBundleIdentifier")
                .and_then(Value::as_string)
                .map(str::to_string)
            {
                dict.insert(
                    "WKAppBundleIdentifier".into(),
                    Value::String(watch_app_id(&cur)),
                );
            }
            if let Some(Value::Dictionary(ns_ext)) = dict.get_mut("NSExtension")
                && let Some(Value::Dictionary(attrs)) = ns_ext.get_mut("NSExtensionAttributes")
                && let Some(cur) = attrs
                    .get("WKAppBundleIdentifier")
                    .and_then(Value::as_string)
                    .map(str::to_string)
            {
                attrs.insert(
                    "WKAppBundleIdentifier".into(),
                    Value::String(watch_app_id(&cur)),
                );
            }
        }
        NestedBundleKind::WatchApp => {
            dict.insert(
                "WKCompanionAppBundleIdentifier".into(),
                Value::String(target.new_root_id.to_string()),
            );
        }
        NestedBundleKind::AppClip => {}
    }
    dict
}

#[cfg(test)]
mod strict_tests {
    use super::collect_nested_bundles_strict;
    use plist::{Dictionary, Value};
    use std::fs;
    use std::path::Path;
    use xcloom_test_support::PlistWriteNoSyncExt;

    fn write_info_plist(bundle_dir: &Path, bundle_id: &str) {
        fs::create_dir_all(bundle_dir).unwrap();
        let mut d = Dictionary::new();
        d.insert(
            "CFBundleIdentifier".into(),
            Value::String(bundle_id.to_string()),
        );
        Value::Dictionary(d)
            .write_xml_nosync(bundle_dir.join("Info.plist"))
            .unwrap();
    }

    #[test]
    fn collect_nested_bundles_strict_covers_appclips_watch_and_watch_extensions() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Demo.app");
        write_info_plist(&app, "com.example.demo");
        write_info_plist(&app.join("PlugIns/Widget.appex"), "com.example.demo.widget");
        write_info_plist(&app.join("AppClips/DemoClip.app"), "com.example.demo.clip");
        write_info_plist(&app.join("Watch/DemoWatch.app"), "com.example.demo.watch");
        write_info_plist(
            &app.join("Watch/DemoWatch.app/Extensions/WatchWidget.appex"),
            "com.example.demo.watch.widget",
        );
        write_info_plist(
            &app.join("Watch/DemoWatch.app/PlugIns/WatchIntent.appex"),
            "com.example.demo.watch.intent",
        );

        let found = collect_nested_bundles_strict(&app).unwrap();
        let ids: Vec<&str> = found.iter().map(|(_, bid)| bid.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "com.example.demo.widget",
                "com.example.demo.watch",
                "com.example.demo.watch.intent",
                "com.example.demo.watch.widget",
                "com.example.demo.clip",
            ]
        );
    }

    #[test]
    fn collect_nested_bundles_strict_fails_closed_on_missing_corrupt_or_symlinked_bundles() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Broken.app");
        write_info_plist(&app, "com.example.broken");

        // Missing Info.plist in AppClip fails closed.
        let clip = app.join("AppClips/Clip.app");
        fs::create_dir_all(&clip).unwrap();
        let err = collect_nested_bundles_strict(&app).unwrap_err();
        assert!(format!("{err:#}").contains("missing Info.plist"), "{err:#}");

        // Missing CFBundleIdentifier fails closed.
        Value::Dictionary(Dictionary::new())
            .write_xml_nosync(clip.join("Info.plist"))
            .unwrap();
        let err = collect_nested_bundles_strict(&app).unwrap_err();
        assert!(
            format!("{err:#}").contains("missing CFBundleIdentifier"),
            "{err:#}"
        );

        // Corrupt Info.plist fails closed.
        fs::write(clip.join("Info.plist"), b"not valid xml <<<").unwrap();
        assert!(collect_nested_bundles_strict(&app).is_err());

        // Symlinked nested bundle fails closed on Unix.
        #[cfg(unix)]
        {
            fs::remove_dir_all(&clip).unwrap();
            let outside = tmp.path().join("outside.app");
            write_info_plist(&outside, "com.example.outside");
            std::os::unix::fs::symlink(&outside, &clip).unwrap();
            let err = collect_nested_bundles_strict(&app).unwrap_err();
            assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        }
    }
}
