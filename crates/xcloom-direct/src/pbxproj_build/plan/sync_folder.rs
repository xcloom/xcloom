//! Xcode 16+ synchronized root group (`PBXFileSystemSynchronizedRootGroup`) membership:
//! exception sets, folder walking, and per-target member collection.

use super::build_phases::{
    classify_copy_files_destination, parse_pbx_asset_tags_value, record_pbx_resource_asset_tags,
    CopyFilesEmbedDestination, TargetPhaseInputs,
};
use super::target::{ProjectIndex, TargetRef};
use super::{
    classify_build_file, display_rel, ensure_bundle_resource_confined_to_source_root,
    ensure_path_confined_to_source_root, resolve_pbx_node_path, split_shell_words,
    validate_compiler_flags, BuildFileKind, FileIssues, FilePhase, PbxCopyFile, PbxValueRef,
    TargetFiles,
};
use crate::unsupported::UnsupportedInput;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Default)]
struct SyncExceptionMeta {
    membership_rels: BTreeSet<String>,
    localized_membership_keys: BTreeSet<String>,
    unknown_membership_exceptions: Vec<String>,
    extra_compiler_flags: BTreeMap<String, Vec<String>>,
    asset_tags_by_rel: BTreeMap<String, Vec<String>>,
    invalid_asset_tags_field: bool,
    platform_filters_entries: Vec<String>,
    invalid_platform_filters_field: bool,
    attributes_entries: Vec<String>,
    invalid_attributes_field: bool,
}

fn is_localized_sync_ref_id(raw: &str) -> bool {
    let s = raw.trim().replace('\\', "/");
    s.starts_with("/Localized/")
        || s.starts_with("/Localized: ")
        || s.starts_with("Localized: ")
        || s.contains("/Localized: ")
}

/// Normalize Xcode `PBXFileSystemSynchronizedGroupRelativeReferenceID` localized keys
/// (`"/Localized: Foo.strings"`, `"/Localized/Foo.strings"`, `"Sub/Localized: Foo.strings"`,
/// `"/Localized/Sub/Foo.strings"`) into a canonical `<prefix>Localized: <tail>` form.
///
/// The slash form is only recognized when anchored at leading `"/Localized/"` so ordinary
/// source/resource directories such as `Localized/MacOnly.swift` or
/// `Features/Localized/Shared.swift` stay regular relative paths.
fn canonicalize_localized_sync_key(raw: &str) -> Option<String> {
    let s = raw.trim().replace('\\', "/");
    if let Some(rest) = s.strip_prefix("/Localized/") {
        let tail = normalize_sync_rel(rest);
        return (!tail.is_empty()).then(|| format!("Localized: {tail}"));
    }
    let trimmed = s.trim_start_matches('/');
    if let Some(rest) = trimmed.strip_prefix("Localized: ") {
        let tail = normalize_sync_rel(rest);
        return (!tail.is_empty()).then(|| format!("Localized: {tail}"));
    }
    if let Some((prefix, rest)) = trimmed.split_once("/Localized: ") {
        let p = normalize_sync_rel(prefix);
        let t = normalize_sync_rel(rest);
        if !t.is_empty() {
            return Some(if p.is_empty() {
                format!("Localized: {t}")
            } else {
                format!("{p}/Localized: {t}")
            });
        }
    }
    None
}

/// Split a canonicalized localized key (`"Localized: InfoPlist.strings"`,
/// `"Localized: Intents/Resources/AppIntentVocabulary.plist"`, or
/// `"Intents/Resources/Localized: AppIntentVocabulary.plist"`) into `(parent_rel, leaf_name)`
/// representing `<sync_root>/<parent_rel>/<lang>.lproj/<leaf_name>`.
fn split_localized_sync_key_parent_and_leaf(key: &str) -> Option<(String, String)> {
    let (prefix, tail) = if let Some(rest) = key.strip_prefix("Localized: ") {
        ("", rest)
    } else if let Some((p, rest)) = key.split_once("/Localized: ") {
        (p, rest)
    } else {
        return None;
    };
    let (tail_parent, leaf) = match tail.rsplit_once('/') {
        Some((tp, lf)) => (tp, lf),
        None => ("", tail),
    };
    if leaf.is_empty() {
        return None;
    }
    let parent = match (prefix.is_empty(), tail_parent.is_empty()) {
        (true, true) => String::new(),
        (false, true) => prefix.to_string(),
        (true, false) => tail_parent.to_string(),
        (false, false) => format!("{prefix}/{tail_parent}"),
    };
    Some((parent, leaf.to_string()))
}

fn normalize_asset_tag_key(raw: &str) -> String {
    if let Some(loc) = canonicalize_localized_sync_key(raw) {
        return loc;
    }
    let trimmed = raw.trim();
    if trimmed.starts_with('/') {
        // Preserve leading `/` for unrecognized Xcode reference-ID prefixes so they cannot
        // silently collapse into a regular relative path and instead fail closed as unmatched.
        return trimmed.to_string();
    }
    let norm = normalize_sync_rel(trimmed);
    if norm.is_empty() {
        "<empty>".to_string()
    } else {
        norm
    }
}

fn pbx_exception_entry_is_non_empty(val: &PbxValueRef<'_>) -> bool {
    match val {
        PbxValueRef::Array(items) => !items.is_empty(),
        PbxValueRef::String(s) => !s.trim().is_empty(),
        PbxValueRef::Dict(d) => !d.is_empty(),
        _ => true,
    }
}

fn collect_non_empty_exception_dict_keys(
    eobj: &PbxValueRef<'_>,
    field_name: &str,
    entries_out: &mut Vec<String>,
    invalid_out: &mut bool,
) {
    let Some(raw_field) = eobj.as_dict().and_then(|d| d.get(field_name)) else {
        return;
    };
    let Some(dict) = raw_field.as_dict() else {
        *invalid_out = true;
        return;
    };
    for (raw_rel, val) in dict {
        if pbx_exception_entry_is_non_empty(val) {
            let entry = match raw_rel.trim() {
                "" => "<empty>",
                s => s,
            }
            .to_string();
            if !entries_out.contains(&entry) {
                entries_out.push(entry);
            }
        }
    }
}

fn parse_sync_exception_set_metadata(
    eobj: &PbxValueRef<'_>,
    sync_dir: &Path,
    confine_root: &Path,
    meta: &mut SyncExceptionMeta,
    inputs: &mut TargetPhaseInputs,
) -> Result<()> {
    if let Some(mem_exc) = eobj.get_array("membershipExceptions") {
        for mv in mem_exc {
            if let Some(raw_rel) = mv.as_str() {
                if let Some(loc_key) = canonicalize_localized_sync_key(raw_rel) {
                    meta.localized_membership_keys.insert(loc_key);
                    continue;
                }
                let trimmed = raw_rel.trim();
                if trimmed.starts_with('/') {
                    let entry = trimmed.to_string();
                    if !meta.unknown_membership_exceptions.contains(&entry) {
                        meta.unknown_membership_exceptions.push(entry);
                    }
                    continue;
                }
                let norm = normalize_sync_rel(trimmed);
                if !norm.is_empty() {
                    meta.membership_rels.insert(norm);
                }
            }
        }
    }
    if let Some(flags_dict) = eobj
        .as_dict()
        .and_then(|d| d.get("additionalCompilerFlagsByRelativePath"))
        .and_then(|v| v.as_dict())
    {
        for (raw_rel, val) in flags_dict {
            if let Some(raw_flags) = val.as_str() {
                let norm = normalize_sync_rel(raw_rel);
                let parsed = split_shell_words(raw_flags);
                validate_compiler_flags(&parsed)?;
                if !norm.is_empty() && !parsed.is_empty() {
                    meta.extra_compiler_flags
                        .entry(norm)
                        .or_default()
                        .extend(parsed);
                }
            }
        }
    }
    if let Some(raw_tags_field) = eobj
        .as_dict()
        .and_then(|d| d.get("assetTagsByRelativePath"))
    {
        if let Some(tags_dict) = raw_tags_field.as_dict() {
            for (raw_rel, val) in tags_dict {
                let parsed = parse_pbx_asset_tags_value(val);
                if parsed.is_empty() {
                    continue;
                }
                let key = normalize_asset_tag_key(raw_rel);
                let entry = meta.asset_tags_by_rel.entry(key).or_default();
                for tag in parsed {
                    if !entry.contains(&tag) {
                        entry.push(tag);
                    }
                }
            }
        } else {
            meta.invalid_asset_tags_field = true;
        }
    }
    collect_non_empty_exception_dict_keys(
        eobj,
        "platformFiltersByRelativePath",
        &mut meta.platform_filters_entries,
        &mut meta.invalid_platform_filters_field,
    );
    collect_non_empty_exception_dict_keys(
        eobj,
        "attributesByRelativePath",
        &mut meta.attributes_entries,
        &mut meta.invalid_attributes_field,
    );
    for (field, label, dst) in [
        (
            "publicHeaders",
            "PBXFileSystemSynchronizedBuildFileExceptionSet publicHeaders",
            &mut inputs.public_headers,
        ),
        (
            "privateHeaders",
            "PBXFileSystemSynchronizedBuildFileExceptionSet privateHeaders",
            &mut inputs.private_headers,
        ),
    ] {
        if let Some(hdrs) = eobj.get_array(field) {
            for hv in hdrs {
                if let Some(trimmed) = hv.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    let hdr_p = sync_dir.join(trimmed);
                    ensure_path_confined_to_source_root(&hdr_p, confine_root, label)?;
                    if !dst.contains(&hdr_p) {
                        dst.push(hdr_p);
                    }
                }
            }
        }
    }
    Ok(())
}

fn emit_sync_exception_unsupported_inputs(
    meta: &SyncExceptionMeta,
    matched_asset_tag_keys: &BTreeSet<String>,
    is_owned_group: bool,
    dir: &Path,
    target_name: &str,
    source_root: &Path,
    unsupported_inputs: &mut Vec<UnsupportedInput>,
) {
    let rel_dir = display_rel(dir, source_root);
    if meta.invalid_asset_tags_field {
        unsupported_inputs.push(
            UnsupportedInput::new(
                "on-demand-resources",
                Some(target_name),
                format!(
                    "synchronized folder '{rel_dir}' has non-dictionary assetTagsByRelativePath (<invalid>)"
                ),
            )
            .with_path(dir),
        );
    }
    for (key, tags) in &meta.asset_tags_by_rel {
        if tags.is_empty() || matched_asset_tag_keys.contains(key) {
            continue;
        }
        // On owned synchronized groups, a relative path or localized key explicitly excluded
        // from the target via `membershipExceptions` is intentionally absent from its bundle.
        if is_owned_group {
            if meta.localized_membership_keys.contains(key) {
                continue;
            }
            if !is_localized_sync_ref_id(key)
                && !key.starts_with('/')
                && key != "<empty>"
                && is_sync_rel_excluded(key, &meta.membership_rels)
            {
                continue;
            }
        }
        unsupported_inputs.push(
            UnsupportedInput::new(
                "on-demand-resources",
                Some(target_name),
                format!(
                    "synchronized folder '{rel_dir}' has unmatched assetTagsByRelativePath entry '{key}' ({})",
                    tags.join(", ")
                ),
            )
            .with_path(dir),
        );
    }
    if !meta.unknown_membership_exceptions.is_empty() {
        unsupported_inputs.push(
            UnsupportedInput::new(
                "synchronized-group-exception",
                Some(target_name),
                format!(
                    "synchronized folder '{rel_dir}' uses unrecognized reference-ID membershipExceptions ({})",
                    meta.unknown_membership_exceptions.join(", ")
                ),
            )
            .with_path(dir),
        );
    }
    for (field, invalid, entries) in [
        (
            "platformFiltersByRelativePath",
            meta.invalid_platform_filters_field,
            &meta.platform_filters_entries,
        ),
        (
            "attributesByRelativePath",
            meta.invalid_attributes_field,
            &meta.attributes_entries,
        ),
    ] {
        let msg = if invalid {
            format!("synchronized folder '{rel_dir}' has non-dictionary {field} (<invalid>)")
        } else if !entries.is_empty() {
            format!(
                "synchronized folder '{rel_dir}' sets {field} ({})",
                entries.join(", ")
            )
        } else {
            continue;
        };
        unsupported_inputs.push(
            UnsupportedInput::new("synchronized-group-exception", Some(target_name), msg)
                .with_path(dir),
        );
    }
}

fn normalize_sync_rel(raw: &str) -> String {
    let normalized = raw.trim().replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

fn sync_rel_from_root(path: &Path, sync_root: &Path) -> Option<String> {
    let rel = path.strip_prefix(sync_root).ok()?;
    let norm = normalize_sync_rel(&rel.to_string_lossy());
    (!norm.is_empty()).then_some(norm)
}

fn is_sync_rel_excluded(rel: &str, excluded: &BTreeSet<String>) -> bool {
    if excluded.is_empty() {
        return false;
    }
    if excluded.contains(rel) {
        return true;
    }
    let mut cur = rel;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if excluded.contains(parent) {
            return true;
        }
        cur = parent;
    }
    false
}

fn is_sync_rel_localized_excluded(rel: &str, excluded_localized: &BTreeSet<String>) -> bool {
    if excluded_localized.is_empty() {
        return false;
    }
    localized_sync_lookup_keys(rel)
        .iter()
        .any(|k| excluded_localized.contains(k))
}

#[derive(Clone, Copy, Default)]
pub struct SyncSkipFiles<'a> {
    pub(in crate::pbxproj_build) infoplist: Option<&'a Path>,
    pub(in crate::pbxproj_build) entitlements: Option<&'a Path>,
    pub(in crate::pbxproj_build) prefix_header: Option<&'a Path>,
    pub(in crate::pbxproj_build) modulemap_file: Option<&'a Path>,
    pub(in crate::pbxproj_build) bridging_header: Option<&'a Path>,
}

impl<'a> SyncSkipFiles<'a> {
    fn contains(&self, p: &Path) -> bool {
        self.infoplist == Some(p)
            || self.entitlements == Some(p)
            || self.prefix_header == Some(p)
            || self.modulemap_file == Some(p)
            || self.bridging_header == Some(p)
    }
}

/// Derive canonical localized lookup candidates for a relative path containing a `<lang>.lproj`
/// directory (e.g. `en.lproj/Banner.json` -> `["Localized: Banner.json"]`;
/// `Sub/en.lproj/Pack/Item.json` -> `["Sub/Localized: Pack/Item.json",
/// "Localized: Sub/Pack/Item.json", "Sub/Localized: Pack", "Localized: Sub/Pack"]`).
fn localized_sync_lookup_keys(rel: &str) -> Vec<String> {
    let segs: Vec<&str> = rel.split('/').collect();
    let Some(lproj_idx) = segs
        .iter()
        .position(|s| s.ends_with(".lproj") && s.len() > ".lproj".len())
    else {
        return Vec::new();
    };
    let tail_segs = &segs[lproj_idx + 1..];
    if tail_segs.is_empty() {
        return Vec::new();
    }
    let prefix = segs[..lproj_idx].join("/");
    let mut out = Vec::new();
    for end in (1..=tail_segs.len()).rev() {
        let tail = tail_segs[..end].join("/");
        if prefix.is_empty() {
            out.push(format!("Localized: {tail}"));
        } else {
            out.push(format!("{prefix}/Localized: {tail}"));
            out.push(format!("Localized: {prefix}/{tail}"));
        }
    }
    out
}

fn lookup_sync_asset_tags(
    rel: &str,
    asset_tags: &BTreeMap<String, Vec<String>>,
    matched_keys: &mut BTreeSet<String>,
) -> Vec<String> {
    if asset_tags.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut record = |key: &str| {
        if let Some(tags) = asset_tags.get(key) {
            matched_keys.insert(key.to_string());
            for tag in tags {
                if !out.contains(tag) {
                    out.push(tag.clone());
                }
            }
        }
    };
    let mut cur = Some(rel);
    while let Some(path) = cur {
        record(path);
        cur = path.rsplit_once('/').map(|(parent, _)| parent);
    }
    for loc_key in localized_sync_lookup_keys(rel) {
        record(&loc_key);
    }
    out
}

/// One synchronized folder: its root, the relative paths excluded from the target, localized
/// reference-ID exclusions, per-file compiler flags, per-relative-path On-Demand Resources asset
/// tags, and files the target's settings already name.
pub struct SyncFolder<'a> {
    pub root: &'a Path,
    pub excluded_rels: &'a BTreeSet<String>,
    pub excluded_localized: &'a BTreeSet<String>,
    pub compiler_flags: &'a BTreeMap<String, Vec<String>>,
    pub asset_tags: &'a BTreeMap<String, Vec<String>>,
    pub skip_files: SyncSkipFiles<'a>,
}

fn collect_synchronized_entry(
    p: &Path,
    folder: &SyncFolder<'_>,
    files: &mut TargetFiles,
    issues: &mut FileIssues<'_>,
    matched_asset_tag_keys: &mut BTreeSet<String>,
) -> Result<()> {
    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
        return Ok(());
    };
    if fname.starts_with('.')
        || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(fname)
    {
        return Ok(());
    }
    let rel_opt = sync_rel_from_root(p, folder.root);
    if let Some(ref rel) = rel_opt
        && is_sync_rel_excluded(rel, folder.excluded_rels)
    {
        return Ok(());
    }
    if folder.skip_files.contains(p) {
        return Ok(());
    }
    let kind = classify_build_file(p, None);
    if p.is_dir() && kind == BuildFileKind::Other {
        if let Some(lang) = fname.strip_suffix(".lproj") {
            let mut subs: Vec<PathBuf> = fs::read_dir(p)?.flatten().map(|e| e.path()).collect();
            subs.sort();
            for sub in subs {
                let sub_rel_opt = sync_rel_from_root(&sub, folder.root);
                if let Some(ref sub_rel) = sub_rel_opt
                    && (is_sync_rel_excluded(sub_rel, folder.excluded_rels)
                        || is_sync_rel_localized_excluded(sub_rel, folder.excluded_localized))
                {
                    continue;
                }
                if sub.is_file() || classify_build_file(&sub, None) != BuildFileKind::Other {
                    files.add_localized(lang, &sub, issues);
                    if let Some(ref sub_rel) = sub_rel_opt {
                        let tags = lookup_sync_asset_tags(
                            sub_rel,
                            folder.asset_tags,
                            matched_asset_tag_keys,
                        );
                        record_pbx_resource_asset_tags(
                            &tags,
                            &sub,
                            files,
                            issues.target_name,
                            issues.source_root,
                            issues.unsupported,
                        );
                    }
                }
            }
            return Ok(());
        }
        if !fname.ends_with(".bundle") {
            // Xcode 16+ synchronized root groups do not descend into `.docc` documentation
            // catalogs (omitted completely) or nested local SwiftPM package directories containing
            // `Package.swift` (resolved separately via `discover_local_spm_packages_in_sync_root`).
            // Verified on Xcode 27.2: `.docc` catalogs are omitted from the target, whereas a
            // nested directory containing `Package.swift` is NOT descended for `.swift` sources
            // and is instead copied as an opaque folder resource (`CpResource` -> `BundleFile`),
            // matching `.bundle` directories. Only `Package.swift` triggers this behavior (not
            // `Package@swift-*.swift` alone), while an explicit file-level inverse
            // `membershipExceptions` entry pointing inside a package directory still passes
            // through because `p.is_dir()` is false for files.
            if fname.ends_with(".docc") {
                return Ok(());
            }
            if !p.join("Package.swift").is_file() {
                let mut entries: Vec<PathBuf> =
                    fs::read_dir(p)?.flatten().map(|e| e.path()).collect();
                entries.sort();
                for e in entries {
                    collect_synchronized_entry(&e, folder, files, issues, matched_asset_tag_keys)?;
                }
                return Ok(());
            }
        }
    }
    let compiler_flags = rel_opt
        .as_deref()
        .and_then(|r| folder.compiler_flags.get(r))
        .cloned()
        .unwrap_or_default();
    files.add(p, kind, FilePhase::Folder, compiler_flags, issues);
    if let Some(ref rel) = rel_opt {
        let tags = lookup_sync_asset_tags(rel, folder.asset_tags, matched_asset_tag_keys);
        record_pbx_resource_asset_tags(
            &tags,
            p,
            files,
            issues.target_name,
            issues.source_root,
            issues.unsupported,
        );
    }
    Ok(())
}

/// Include all `<lang>.lproj/<leaf_name>` matches under `<sync_root>/<parent_rel>` for an inverse
/// `PBXFileSystemSynchronizedBuildFileExceptionSet` localized `membershipExceptions` entry such as
/// `"/Localized/InfoPlist.strings"` or `"/Localized/Intents/Resources/AppIntentVocabulary.plist"`.
fn collect_inverse_localized_sync_membership(
    loc_key: &str,
    folder: &SyncFolder<'_>,
    confine_root: &Path,
    files: &mut TargetFiles,
    issues: &mut FileIssues<'_>,
    matched_asset_tag_keys: &mut BTreeSet<String>,
) -> Result<()> {
    let Some((parent_rel, leaf_name)) = split_localized_sync_key_parent_and_leaf(loc_key) else {
        return Ok(());
    };
    let parent_dir = if parent_rel.is_empty() {
        folder.root.to_path_buf()
    } else {
        folder.root.join(&parent_rel)
    };
    ensure_path_confined_to_source_root(
        &parent_dir,
        confine_root,
        "PBXFileSystemSynchronizedBuildFileExceptionSet localized membershipExceptions",
    )?;
    if !parent_dir.is_dir() {
        return Ok(());
    }
    let mut children: Vec<PathBuf> = fs::read_dir(&parent_dir)?
        .flatten()
        .map(|e| e.path())
        .collect();
    children.sort();
    for child in children {
        let Some(cname) = child.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(lang) = cname.strip_suffix(".lproj") else {
            continue;
        };
        if lang.is_empty() || !child.is_dir() {
            continue;
        }
        let cand = child.join(&leaf_name);
        ensure_path_confined_to_source_root(
            &cand,
            confine_root,
            "PBXFileSystemSynchronizedBuildFileExceptionSet localized membershipExceptions",
        )?;
        if !cand.exists() || folder.skip_files.contains(&cand) {
            continue;
        }
        if cand.is_file() || classify_build_file(&cand, None) != BuildFileKind::Other {
            files.add_localized(lang, &cand, issues);
            if let Some(sub_rel) = sync_rel_from_root(&cand, folder.root) {
                let tags =
                    lookup_sync_asset_tags(&sub_rel, folder.asset_tags, matched_asset_tag_keys);
                record_pbx_resource_asset_tags(
                    &tags,
                    &cand,
                    files,
                    issues.target_name,
                    issues.source_root,
                    issues.unsupported,
                );
            }
        }
    }
    Ok(())
}

fn collect_synchronized_folder_tracking(
    folder: &SyncFolder<'_>,
    files: &mut TargetFiles,
    issues: &mut FileIssues<'_>,
    matched_asset_tag_keys: &mut BTreeSet<String>,
) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(folder.root)?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for e in entries {
        collect_synchronized_entry(&e, folder, files, issues, matched_asset_tag_keys)?;
    }
    Ok(())
}

/// Every member of `folder` (minus its exclusions) into `files`.
pub fn collect_synchronized_folder(
    folder: &SyncFolder<'_>,
    files: &mut TargetFiles,
    issues: &mut FileIssues<'_>,
) -> Result<()> {
    let mut matched = BTreeSet::new();
    collect_synchronized_folder_tracking(folder, files, issues, &mut matched)
}

/// Resolve and confine every existing `membershipExceptions` relative path under `dir`.
fn resolve_confined_membership_entries(
    dir: &Path,
    confine_root: &Path,
    membership_rels: &BTreeSet<String>,
    label: &str,
) -> Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::with_capacity(membership_rels.len());
    for norm_rel in membership_rels {
        let entry_path = dir.join(norm_rel);
        ensure_path_confined_to_source_root(&entry_path, confine_root, label)?;
        if entry_path.exists() {
            out.push((norm_rel.clone(), entry_path));
        }
    }
    Ok(out)
}

impl ProjectIndex<'_> {
    /// Collect members of the target's Xcode 16+ synchronized root groups, honoring
    /// `PBXFileSystemSynchronizedBuildFileExceptionSet` exclusions on owned groups and inverse
    /// `membershipExceptions` inclusions from groups the target does not own.
    pub(super) fn collect_sync_group_members(
        &self,
        target: &TargetRef<'_>,
        sync_skip_files: SyncSkipFiles<'_>,
        inputs: &mut TargetPhaseInputs,
        unsupported_inputs: &mut Vec<UnsupportedInput>,
    ) -> Result<()> {
        let Self {
            objects,
            source_root,
            confine_root,
            sync_group_dirs,
            sync_exceptions_by_target,
            ..
        } = *self;
        let TargetRef {
            id: tid,
            obj: tobj,
            name,
            ..
        } = *target;
        // Support Xcode 16+ `fileSystemSynchronizedGroups` (`PBXFileSystemSynchronizedRootGroup`)
        // including owning-target exclusions, non-owning-target inverse inclusions (including
        // `/Localized/<rel>` and `/Localized: <rel>` reference IDs), and fail-closed guards across
        // `PBXFileSystemSynchronizedBuildFileExceptionSet` fields (`membershipExceptions`,
        // `additionalCompilerFlagsByRelativePath`, `assetTagsByRelativePath`,
        // `platformFiltersByRelativePath`, `attributesByRelativePath`, `publicHeaders`,
        // `privateHeaders`).
        let mut owned_sync_ids: BTreeSet<String> = BTreeSet::new();
        if let Some(sync_ids) = tobj.get_array("fileSystemSynchronizedGroups") {
            for sv in sync_ids {
                let Some(sid) = sv.as_str() else {
                    continue;
                };
                owned_sync_ids.insert(sid.to_string());
                let sync_obj = objects.get(sid);
                let sync_dir = sync_group_dirs.get(sid).cloned().or_else(|| {
                    sync_obj.and_then(|o| {
                        o.get_str("path")
                            .map(|p| resolve_pbx_node_path(source_root, source_root, o, p))
                    })
                });
                if let Some(dir) = sync_dir {
                    ensure_path_confined_to_source_root(
                        &dir,
                        confine_root,
                        "fileSystemSynchronizedGroups directory",
                    )?;
                    let mut meta = SyncExceptionMeta::default();
                    if let Some(exc_ids) = sync_obj.and_then(|o| o.get_array("exceptions")) {
                        for ev in exc_ids {
                            let Some(eid) = ev.as_str() else {
                                continue;
                            };
                            let Some(eobj) = objects.get(eid) else {
                                continue;
                            };
                            if eobj.get_str("isa")
                                != Some("PBXFileSystemSynchronizedBuildFileExceptionSet")
                            {
                                continue;
                            }
                            if eobj.get_str("target") != Some(tid) {
                                continue;
                            }
                            parse_sync_exception_set_metadata(
                                eobj,
                                &dir,
                                confine_root,
                                &mut meta,
                                inputs,
                            )?;
                        }
                    }
                    let mut matched_asset_tag_keys = BTreeSet::new();
                    if dir.is_dir() {
                        collect_synchronized_folder_tracking(
                            &SyncFolder {
                                root: &dir,
                                excluded_rels: &meta.membership_rels,
                                excluded_localized: &meta.localized_membership_keys,
                                compiler_flags: &meta.extra_compiler_flags,
                                asset_tags: &meta.asset_tags_by_rel,
                                skip_files: sync_skip_files,
                            },
                            &mut inputs.files,
                            &mut FileIssues {
                                unsupported: unsupported_inputs,
                                target_name: name,
                                source_root,
                            },
                            &mut matched_asset_tag_keys,
                        )?;
                    }
                    emit_sync_exception_unsupported_inputs(
                        &meta,
                        &matched_asset_tag_keys,
                        true,
                        &dir,
                        name,
                        source_root,
                        unsupported_inputs,
                    );
                }
            }
        }
        // Xcode 16 inverse `PBXFileSystemSynchronizedBuildFileExceptionSet`: when an exception
        // set on a synchronized root group targets `tid` and `tid` does NOT directly own that
        // root group, `membershipExceptions` names the relative paths INCLUDED into `tid`.
        if let Some(exc_entries) = sync_exceptions_by_target.get(tid) {
            let empty_excluded: BTreeSet<String> = BTreeSet::new();
            for (sid, dir, eobj) in exc_entries {
                if owned_sync_ids.contains(sid) {
                    continue;
                }
                ensure_path_confined_to_source_root(
                    dir,
                    confine_root,
                    "fileSystemSynchronizedGroups directory",
                )?;
                let mut meta = SyncExceptionMeta::default();
                parse_sync_exception_set_metadata(eobj, dir, confine_root, &mut meta, inputs)?;
                let mut matched_asset_tag_keys = BTreeSet::new();
                let folder = SyncFolder {
                    root: dir,
                    excluded_rels: &empty_excluded,
                    excluded_localized: &empty_excluded,
                    compiler_flags: &meta.extra_compiler_flags,
                    asset_tags: &meta.asset_tags_by_rel,
                    skip_files: sync_skip_files,
                };
                let mut sync_issues = FileIssues {
                    unsupported: unsupported_inputs,
                    target_name: name,
                    source_root,
                };
                let resolved_entries = resolve_confined_membership_entries(
                    dir,
                    confine_root,
                    &meta.membership_rels,
                    "PBXFileSystemSynchronizedBuildFileExceptionSet membershipExceptions",
                )?;
                for (_norm_rel, entry_path) in resolved_entries {
                    collect_synchronized_entry(
                        &entry_path,
                        &folder,
                        &mut inputs.files,
                        &mut sync_issues,
                        &mut matched_asset_tag_keys,
                    )?;
                }
                for loc_key in &meta.localized_membership_keys {
                    collect_inverse_localized_sync_membership(
                        loc_key,
                        &folder,
                        confine_root,
                        &mut inputs.files,
                        &mut sync_issues,
                        &mut matched_asset_tag_keys,
                    )?;
                }
                emit_sync_exception_unsupported_inputs(
                    &meta,
                    &matched_asset_tag_keys,
                    false,
                    dir,
                    name,
                    source_root,
                    unsupported_inputs,
                );
            }
        }
        self.collect_sync_build_phase_membership_exceptions(
            target,
            sync_skip_files,
            inputs,
            unsupported_inputs,
        )?;
        Ok(())
    }

    /// Resolve Xcode 16+ `PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet` entries:
    /// references a target's specific `buildPhase` (`PBXResourcesBuildPhase`, `PBXSourcesBuildPhase`,
    /// `PBXHeadersBuildPhase`, `PBXCopyFilesBuildPhase`, `PBXFrameworksBuildPhase`) and explicitly
    /// includes its `membershipExceptions` into that phase.
    fn collect_sync_build_phase_membership_exceptions(
        &self,
        target: &TargetRef<'_>,
        sync_skip_files: SyncSkipFiles<'_>,
        inputs: &mut TargetPhaseInputs,
        unsupported_inputs: &mut Vec<UnsupportedInput>,
    ) -> Result<()> {
        let Self {
            objects,
            source_root,
            confine_root,
            platform,
            sync_phase_exceptions_by_phase,
            ..
        } = *self;
        let TargetRef {
            obj: tobj, name, ..
        } = *target;
        let Some(phase_ids) = tobj.get_array("buildPhases") else {
            return Ok(());
        };
        let empty_excluded: BTreeSet<String> = BTreeSet::new();
        const EXC_LABEL: &str =
            "PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet membershipExceptions";
        for pv in phase_ids {
            let Some(phase_id) = pv.as_str() else {
                continue;
            };
            let Some(phase_excs) = sync_phase_exceptions_by_phase.get(phase_id) else {
                continue;
            };
            let Some(pobj) = objects.get(phase_id) else {
                continue;
            };
            let phase_isa = pobj.get_str("isa").unwrap_or("");
            for (_sid, dir, eobj) in phase_excs {
                ensure_path_confined_to_source_root(
                    dir,
                    confine_root,
                    "fileSystemSynchronizedGroups directory",
                )?;
                let mut meta = SyncExceptionMeta::default();
                parse_sync_exception_set_metadata(eobj, dir, confine_root, &mut meta, inputs)?;
                let mut matched_asset_tag_keys = BTreeSet::new();
                let folder = SyncFolder {
                    root: dir,
                    excluded_rels: &empty_excluded,
                    excluded_localized: &empty_excluded,
                    compiler_flags: &meta.extra_compiler_flags,
                    asset_tags: &meta.asset_tags_by_rel,
                    skip_files: sync_skip_files,
                };
                let mut sync_issues = FileIssues {
                    unsupported: unsupported_inputs,
                    target_name: name,
                    source_root,
                };
                let resolve_entries = || {
                    resolve_confined_membership_entries(
                        dir,
                        confine_root,
                        &meta.membership_rels,
                        EXC_LABEL,
                    )
                };
                match phase_isa {
                    "PBXResourcesBuildPhase" => {
                        for (norm_rel, entry_path) in resolve_entries()? {
                            inputs.files.add_path(
                                &entry_path,
                                None,
                                FilePhase::Resources,
                                Vec::new(),
                                &mut sync_issues,
                            );
                            let tags = lookup_sync_asset_tags(
                                &norm_rel,
                                &meta.asset_tags_by_rel,
                                &mut matched_asset_tag_keys,
                            );
                            record_pbx_resource_asset_tags(
                                &tags,
                                &entry_path,
                                &inputs.files,
                                name,
                                source_root,
                                sync_issues.unsupported,
                            );
                        }
                        for loc_key in &meta.localized_membership_keys {
                            collect_inverse_localized_sync_membership(
                                loc_key,
                                &folder,
                                confine_root,
                                &mut inputs.files,
                                &mut sync_issues,
                                &mut matched_asset_tag_keys,
                            )?;
                        }
                    }
                    "PBXSourcesBuildPhase" => {
                        for (norm_rel, entry_path) in resolve_entries()? {
                            let compiler_flags = meta
                                .extra_compiler_flags
                                .get(&norm_rel)
                                .cloned()
                                .unwrap_or_default();
                            inputs.files.add_path(
                                &entry_path,
                                None,
                                FilePhase::Sources,
                                compiler_flags,
                                &mut sync_issues,
                            );
                        }
                    }
                    "PBXHeadersBuildPhase" => {
                        for (_norm_rel, entry_path) in resolve_entries()? {
                            if !inputs.project_headers.contains(&entry_path) {
                                inputs.project_headers.push(entry_path.clone());
                            }
                            if let Some(parent) = entry_path.parent() {
                                inputs.files.header_dirs.insert(parent.to_path_buf());
                            }
                        }
                    }
                    "PBXCopyFilesBuildPhase" => {
                        let dst_spec_res =
                            CopyFilesEmbedDestination::resolve_phase_dst_subfolder_spec(pobj);
                        let dst_path = pobj.get_str("dstPath").unwrap_or("");
                        let copy_dest = dst_spec_res
                            .as_deref()
                            .ok()
                            .and_then(|s| classify_copy_files_destination(s, dst_path, platform));
                        for (_norm_rel, entry_path) in resolve_entries()? {
                            let is_xcframework = entry_path
                                .extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("xcframework"));
                            if is_xcframework {
                                if dst_spec_res.is_ok()
                                    && copy_dest == Some(CopyFilesEmbedDestination::Frameworks)
                                {
                                    if !inputs.xcframeworks.contains(&entry_path) {
                                        inputs.xcframeworks.push(entry_path.clone());
                                    }
                                    if !inputs.embedded_xcframeworks.contains(&entry_path) {
                                        inputs.embedded_xcframeworks.push(entry_path.clone());
                                    }
                                } else {
                                    let spec_desc = match &dst_spec_res {
                                        Ok(spec) => format!("dstSubfolderSpec={spec}"),
                                        Err(detail) => detail.clone(),
                                    };
                                    sync_issues.unsupported.push(
                                        UnsupportedInput::new(
                                            "copy-files",
                                            Some(name),
                                            format!(
                                                "synchronized .xcframework '{}' copied to unsupported destination ({spec_desc}, dstPath='{dst_path}')",
                                                display_rel(&entry_path, source_root)
                                            ),
                                        )
                                        .with_path(&entry_path),
                                    );
                                }
                                continue;
                            }
                            let item = dst_spec_res.as_deref().ok().and_then(|dst_spec| {
                                PbxCopyFile::new(
                                    entry_path.clone(),
                                    dst_spec,
                                    dst_path,
                                    platform,
                                    &[],
                                )
                            });
                            if let Some(item) = item {
                                ensure_bundle_resource_confined_to_source_root(
                                    &entry_path,
                                    confine_root,
                                    EXC_LABEL,
                                )?;
                                if !inputs.copy_files.contains(&item) {
                                    inputs.copy_files.push(item);
                                }
                            } else {
                                sync_issues.unsupported.push(
                                    UnsupportedInput::new(
                                        "copy-files",
                                        Some(name),
                                        format!(
                                            "synchronized file '{}' copied to unsupported destination dstPath='{dst_path}'",
                                            display_rel(&entry_path, source_root)
                                        ),
                                    )
                                    .with_path(&entry_path),
                                );
                            }
                        }
                    }
                    "PBXFrameworksBuildPhase" => {
                        for (_norm_rel, entry_path) in resolve_entries()? {
                            let ext = entry_path
                                .extension()
                                .and_then(|s| s.to_str())
                                .unwrap_or("");
                            if ext.eq_ignore_ascii_case("xcframework") {
                                if !inputs.xcframeworks.contains(&entry_path) {
                                    inputs.xcframeworks.push(entry_path);
                                }
                            } else {
                                // Every path in a synchronized root group is a local repository
                                // artifact under `source_root`, never an SDK system library.
                                // Never misclassify local `.framework`/`.a`/`.dylib`/`.tbd` files
                                // into `system_frameworks`/`system_libraries` without `-F`/`-L`
                                // search paths and embedding — fail closed to `xcodebuild`.
                                sync_issues.unsupported.push(
                                    UnsupportedInput::new(
                                        "synchronized-group-exception",
                                        Some(name),
                                        format!(
                                            "synchronized local binary '{}' in PBXFrameworksBuildPhase is not supported directly (only .xcframework is supported)",
                                            display_rel(&entry_path, source_root)
                                        ),
                                    )
                                    .with_path(&entry_path),
                                );
                            }
                        }
                    }
                    other => {
                        if !meta.membership_rels.is_empty()
                            || !meta.localized_membership_keys.is_empty()
                        {
                            sync_issues.unsupported.push(
                                UnsupportedInput::new(
                                    "synchronized-group-exception",
                                    Some(name),
                                    format!(
                                        "PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet targets unsupported buildPhase '{other}'"
                                    ),
                                )
                                .with_path(dir),
                            );
                        }
                    }
                }
                emit_sync_exception_unsupported_inputs(
                    &meta,
                    &matched_asset_tag_keys,
                    false,
                    dir,
                    name,
                    source_root,
                    unsupported_inputs,
                );
            }
        }
        Ok(())
    }
}
