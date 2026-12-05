//! Xcode 16+ synchronized root group (`PBXFileSystemSynchronizedRootGroup`) membership:
//! exception sets, folder walking, and per-target member collection.

use super::build_phases::TargetPhaseInputs;
use super::target::{ProjectIndex, TargetRef};
use super::*;
use crate::unsupported::UnsupportedInput;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

fn parse_sync_exception_set_metadata(
    eobj: &PbxValueRef<'_>,
    sync_dir: &Path,
    confine_root: &Path,
    membership_rels: &mut BTreeSet<String>,
    extra_compiler_flags: &mut BTreeMap<String, Vec<String>>,
    public_headers: &mut Vec<PathBuf>,
    private_headers: &mut Vec<PathBuf>,
) -> Result<()> {
    if let Some(mem_exc) = eobj.get_array("membershipExceptions") {
        for mv in mem_exc {
            if let Some(raw_rel) = mv.as_str() {
                let norm = normalize_sync_rel(raw_rel);
                if !norm.is_empty() {
                    membership_rels.insert(norm);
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
                    extra_compiler_flags.entry(norm).or_default().extend(parsed);
                }
            }
        }
    }
    if let Some(pub_hdrs) = eobj.get_array("publicHeaders") {
        for hv in pub_hdrs {
            if let Some(raw_rel) = hv.as_str() {
                let trimmed = raw_rel.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let hdr_p = sync_dir.join(trimmed);
                ensure_path_confined_to_source_root(
                    &hdr_p,
                    confine_root,
                    "PBXFileSystemSynchronizedBuildFileExceptionSet publicHeaders",
                )?;
                if !public_headers.contains(&hdr_p) {
                    public_headers.push(hdr_p);
                }
            }
        }
    }
    if let Some(priv_hdrs) = eobj.get_array("privateHeaders") {
        for hv in priv_hdrs {
            if let Some(raw_rel) = hv.as_str() {
                let trimmed = raw_rel.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let hdr_p = sync_dir.join(trimmed);
                ensure_path_confined_to_source_root(
                    &hdr_p,
                    confine_root,
                    "PBXFileSystemSynchronizedBuildFileExceptionSet privateHeaders",
                )?;
                if !private_headers.contains(&hdr_p) {
                    private_headers.push(hdr_p);
                }
            }
        }
    }
    Ok(())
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

/// One synchronized folder: its root, the relative paths excluded from the target, per-file
/// compiler flags, and files the target's settings already name.
pub struct SyncFolder<'a> {
    pub root: &'a Path,
    pub excluded_rels: &'a BTreeSet<String>,
    pub compiler_flags: &'a BTreeMap<String, Vec<String>>,
    pub skip_files: SyncSkipFiles<'a>,
}

fn collect_synchronized_entry(
    p: &Path,
    folder: &SyncFolder<'_>,
    files: &mut TargetFiles,
    issues: &mut FileIssues<'_>,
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
                if let Some(sub_rel) = sync_rel_from_root(&sub, folder.root)
                    && is_sync_rel_excluded(&sub_rel, folder.excluded_rels)
                {
                    continue;
                }
                if sub.is_file() || classify_build_file(&sub, None) != BuildFileKind::Other {
                    files.add_localized(lang, &sub, issues);
                }
            }
            return Ok(());
        }
        if !fname.ends_with(".bundle") {
            let mut entries: Vec<PathBuf> = fs::read_dir(p)?.flatten().map(|e| e.path()).collect();
            entries.sort();
            for e in entries {
                collect_synchronized_entry(&e, folder, files, issues)?;
            }
            return Ok(());
        }
    }
    let compiler_flags = rel_opt
        .as_deref()
        .and_then(|r| folder.compiler_flags.get(r))
        .cloned()
        .unwrap_or_default();
    files.add(p, kind, FilePhase::Folder, compiler_flags, issues);
    Ok(())
}

/// Every member of `folder` (minus its exclusions) into `files`.
pub fn collect_synchronized_folder(
    folder: &SyncFolder<'_>,
    files: &mut TargetFiles,
    issues: &mut FileIssues<'_>,
) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(folder.root)?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for e in entries {
        collect_synchronized_entry(&e, folder, files, issues)?;
    }
    Ok(())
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
        // including BOTH owning-target exclusions AND non-owning-target inverse inclusions via
        // `PBXFileSystemSynchronizedBuildFileExceptionSet` (`membershipExceptions`,
        // `additionalCompilerFlagsByRelativePath`, `publicHeaders`, `privateHeaders`).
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
                    let mut excluded_rels: BTreeSet<String> = BTreeSet::new();
                    let mut extra_compiler_flags: BTreeMap<String, Vec<String>> = BTreeMap::new();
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
                                &mut excluded_rels,
                                &mut extra_compiler_flags,
                                &mut inputs.public_headers,
                                &mut inputs.private_headers,
                            )?;
                        }
                    }
                    if dir.is_dir() {
                        collect_synchronized_folder(
                            &SyncFolder {
                                root: &dir,
                                excluded_rels: &excluded_rels,
                                compiler_flags: &extra_compiler_flags,
                                skip_files: sync_skip_files,
                            },
                            &mut inputs.files,
                            &mut FileIssues {
                                unsupported: unsupported_inputs,
                                target_name: name,
                                source_root,
                            },
                        )?;
                    }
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
                let mut included_rels: BTreeSet<String> = BTreeSet::new();
                let mut extra_compiler_flags: BTreeMap<String, Vec<String>> = BTreeMap::new();
                parse_sync_exception_set_metadata(
                    eobj,
                    dir,
                    confine_root,
                    &mut included_rels,
                    &mut extra_compiler_flags,
                    &mut inputs.public_headers,
                    &mut inputs.private_headers,
                )?;
                let folder = SyncFolder {
                    root: dir,
                    excluded_rels: &empty_excluded,
                    compiler_flags: &extra_compiler_flags,
                    skip_files: sync_skip_files,
                };
                let mut sync_issues = FileIssues {
                    unsupported: unsupported_inputs,
                    target_name: name,
                    source_root,
                };
                for norm_rel in &included_rels {
                    let entry_path = dir.join(norm_rel);
                    ensure_path_confined_to_source_root(
                        &entry_path,
                        confine_root,
                        "PBXFileSystemSynchronizedBuildFileExceptionSet membershipExceptions",
                    )?;
                    if !entry_path.exists() {
                        continue;
                    }
                    collect_synchronized_entry(
                        &entry_path,
                        &folder,
                        &mut inputs.files,
                        &mut sync_issues,
                    )?;
                }
            }
        }
        Ok(())
    }
}
