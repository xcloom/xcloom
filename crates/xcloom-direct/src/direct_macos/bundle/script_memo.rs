//! Shell script phase environment, input stamps, and the output-tree memo snapshot/replay.

use super::*;
use crate::pbxproj_build::{substitute_build_variables, ResolvedPbxTarget};
use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub(in crate::direct_macos) struct ScriptPhaseEnv<'a> {
    pub(in crate::direct_macos) target: &'a ResolvedPbxTarget,
    pub(in crate::direct_macos) source_root: &'a Path,
    pub(in crate::direct_macos) project_path: Option<&'a Path>,
    pub(in crate::direct_macos) target_work_dir: &'a Path,
    pub(in crate::direct_macos) products_dir: &'a Path,
    pub(in crate::direct_macos) bundle_dir: &'a Path,
    pub(in crate::direct_macos) bundle_rel_name: &'a str,
    pub(in crate::direct_macos) bundle_id: &'a str,
    pub(in crate::direct_macos) configuration: &'a str,
    pub(in crate::direct_macos) is_archive: bool,
    pub(in crate::direct_macos) tc: &'a MacosDirectToolchain,
    pub(in crate::direct_macos) script_env: &'a BTreeMap<String, String>,
}

#[derive(Debug, Default)]
pub(in crate::direct_macos) struct ScriptRunSummary {
    pub(in crate::direct_macos) any_executed: bool,
    pub(in crate::direct_macos) output_swift_files: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct CachedScriptStamp {
    pub(super) signature_sha256: String,
    pub(super) input_digests: BTreeMap<String, String>,
    pub(super) output_digests: BTreeMap<String, String>,
}

pub(super) fn normalize_lexical_script_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.is_absolute() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

pub(super) fn resolve_script_path(source_root: &Path, expanded: &str) -> PathBuf {
    let trimmed = expanded.trim();
    let p = Path::new(trimmed);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        source_root.join(p)
    };
    normalize_lexical_script_path(&joined)
}

pub(super) fn write_resolved_xcfilelist(
    dest_dir: &Path,
    file_name: &str,
    entries: &[PathBuf],
) -> Result<PathBuf> {
    fs::create_dir_all(dest_dir)?;
    let out_path = dest_dir.join(file_name);
    let mut body = String::new();
    for entry in entries {
        body.push_str(&entry.display().to_string());
        body.push('\n');
    }
    let unchanged = fs::read_to_string(&out_path).is_ok_and(|prev| prev == body);
    if !unchanged {
        fs::write(&out_path, body.as_bytes())
            .with_context(|| format!("writing resolved xcfilelist {}", out_path.display()))?;
    }
    Ok(out_path)
}

pub(super) fn read_xcfilelist_paths(
    list_path: &Path,
    source_root: &Path,
    vars: &BTreeMap<String, String>,
) -> Result<Vec<PathBuf>> {
    let raw = fs::read_to_string(list_path)
        .with_context(|| format!("reading xcfilelist {}", list_path.display()))?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let expanded = substitute_build_variables(trimmed, vars);
        if !expanded.trim().is_empty() {
            out.push(resolve_script_path(source_root, &expanded));
        }
    }
    Ok(out)
}

pub(super) fn hash_path_for_script_stamp(p: &Path, stat_cache: &StatHashCache) -> Option<String> {
    let meta = fs::metadata(p).ok()?;
    if meta.is_file() {
        let (_, d) = stat_cache.hash_file(p).ok()?;
        Some(hex::encode(d))
    } else if meta.is_dir() {
        let mut items = Vec::new();
        collect_dir_files_sorted(p, "", &mut items).ok()?;
        let mut h = Sha256::new();
        h.update(b"dir\0");
        for (rel, fp) in items {
            let (len, d) = stat_cache.hash_file(&fp).ok()?;
            h.update(rel.as_bytes());
            h.update(b"\0");
            h.update(len.to_le_bytes());
            h.update(d);
        }
        Some(hex::encode(h.finalize()))
    } else {
        None
    }
}

/// Deterministic content digest of all files and symlinks beneath `root`, excluding top-level
/// directory/file names listed in `skip_top` (e.g. `["_CodeSignature"]` or the app executable).
/// Uses `StatHashCache` so unchanged files avoid re-reading disk bytes across builds.
pub(in crate::direct_macos) fn dir_tree_content_digest_excluding(
    root: &Path,
    skip_top: &[&str],
    stat_cache: &StatHashCache,
) -> String {
    #[derive(Clone)]
    enum TreeEntry {
        File(String, PathBuf),
        Symlink(String, String),
    }

    fn walk(dir: &Path, prefix: &str, skip_top: &[&str], out: &mut Vec<TreeEntry>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if prefix.is_empty() && skip_top.contains(&name.as_str()) {
                continue;
            }
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                out.push(TreeEntry::Symlink(rel, target));
            } else if meta.is_dir() {
                walk(&path, &rel, skip_top, out);
            } else if meta.is_file() {
                out.push(TreeEntry::File(rel, path));
            }
        }
    }

    let mut entries = Vec::new();
    if root.is_dir() {
        walk(root, "", skip_top, &mut entries);
    }
    entries.sort_by(|a, b| {
        let ka = match a {
            TreeEntry::File(r, _) | TreeEntry::Symlink(r, _) => r.as_str(),
        };
        let kb = match b {
            TreeEntry::File(r, _) | TreeEntry::Symlink(r, _) => r.as_str(),
        };
        ka.cmp(kb)
    });
    let hashed: Vec<(String, u8, u64, [u8; 32])> = entries
        .par_iter()
        .map(|entry| match entry {
            TreeEntry::File(rel, path) => match stat_cache.hash_file(path) {
                Ok((len, d)) => (rel.clone(), b'F', len, d),
                Err(_) => (rel.clone(), b'?', 0, [0u8; 32]),
            },
            TreeEntry::Symlink(rel, target) => {
                let d: [u8; 32] = Sha256::digest(target.as_bytes()).into();
                (rel.clone(), b'L', target.len() as u64, d)
            }
        })
        .collect();
    let mut h = Sha256::new();
    h.update(b"xcloom-tree-content-v1\0");
    for (rel, kind, len, d) in hashed {
        h.update([kind]);
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(len.to_le_bytes());
        h.update(d);
    }
    hex::encode(h.finalize())
}

const SCRIPT_MEMO_MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const SCRIPT_MEMO_MAX_GIT_DIRTY: usize = 200;

pub(super) fn script_memo_enabled() -> bool {
    std::env::var("XCLOOM_DIRECT_SCRIPT_MEMO").as_deref() != Ok("0")
}

pub(super) fn script_xcrun_shim_enabled() -> bool {
    std::env::var("XCLOOM_DIRECT_SCRIPT_SHIM").as_deref() != Ok("0")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SnapshotEntry {
    File {
        len: u64,
        sha256: [u8; 32],
        mode: u32,
    },
    Symlink {
        target: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ScriptMemoWrite {
    rel: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blob_sha256: Option<String>,
    #[serde(default)]
    mode: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    symlink_target: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(in crate::direct_macos) struct ScriptMemoRootDelta {
    #[serde(default)]
    writes: Vec<ScriptMemoWrite>,
    #[serde(default)]
    pub(super) deletes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct ScriptMemoEntry {
    pub(super) version: u32,
    pub(super) bundle_delta: ScriptMemoRootDelta,
    pub(super) products_bundle_delta: ScriptMemoRootDelta,
    pub(super) derived_delta: ScriptMemoRootDelta,
    pub(super) srcroot_delta: ScriptMemoRootDelta,
}

pub(super) fn snapshot_dir_tree(
    root: &Path,
    skip_top: &[&str],
    stat_cache: &StatHashCache,
) -> BTreeMap<String, SnapshotEntry> {
    fn walk(
        dir: &Path,
        prefix: &str,
        skip_top: &[&str],
        stat_cache: &StatHashCache,
        out: &mut BTreeMap<String, SnapshotEntry>,
    ) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if prefix.is_empty() && skip_top.contains(&name.as_str()) {
                continue;
            }
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(&path) {
                    out.insert(
                        rel,
                        SnapshotEntry::Symlink {
                            target: target.to_string_lossy().into_owned(),
                        },
                    );
                }
            } else if meta.is_dir() {
                walk(&path, &rel, skip_top, stat_cache, out);
            } else if meta.is_file()
                && let Ok((len, sha256)) = stat_cache.hash_file(&path)
            {
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    meta.permissions().mode() & 0o777
                };
                #[cfg(not(unix))]
                let mode = 0o644;
                out.insert(rel, SnapshotEntry::File { len, sha256, mode });
            }
        }
    }
    let mut map = BTreeMap::new();
    if root.is_dir() {
        walk(root, "", skip_top, stat_cache, &mut map);
    }
    map
}

pub(super) fn build_script_memo_root_delta(
    root: &Path,
    before: &BTreeMap<String, SnapshotEntry>,
    after: &BTreeMap<String, SnapshotEntry>,
    blob_dirs: &[PathBuf],
    total_bytes: &mut u64,
) -> Option<ScriptMemoRootDelta> {
    let mut delta = ScriptMemoRootDelta::default();
    for rel in before.keys() {
        if !after.contains_key(rel) {
            delta.deletes.push(rel.clone());
        }
    }
    for (rel, entry) in after {
        if before.get(rel) == Some(entry) {
            continue;
        }
        match entry {
            SnapshotEntry::Symlink { target } => {
                delta.writes.push(ScriptMemoWrite {
                    rel: rel.clone(),
                    blob_sha256: None,
                    mode: 0,
                    symlink_target: Some(target.clone()),
                });
            }
            SnapshotEntry::File { len, sha256, mode } => {
                *total_bytes = total_bytes.saturating_add(*len);
                if *total_bytes > SCRIPT_MEMO_MAX_TOTAL_BYTES {
                    return None;
                }
                let src = root.join(rel);
                if !src.is_file() {
                    return None;
                }
                let hex_dig = hex::encode(sha256);
                for bdir in blob_dirs {
                    let _ = fs::create_dir_all(bdir);
                    let dst = bdir.join(&hex_dig);
                    if !dst.is_file() {
                        let _ = atomic_commit_file_to_cas(&src, &dst, PublishMeta::default());
                    }
                }
                delta.writes.push(ScriptMemoWrite {
                    rel: rel.clone(),
                    blob_sha256: Some(hex_dig),
                    mode: *mode,
                    symlink_target: None,
                });
            }
        }
    }
    Some(delta)
}

fn confined_memo_rel_path(root: &Path, canon_root: &Path, rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return None;
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return None;
    }
    let mut comps: Vec<&std::ffi::OsStr> = Vec::new();
    for c in rel_path.components() {
        match c {
            std::path::Component::Normal(seg) => comps.push(seg),
            _ => return None,
        }
    }
    if comps.is_empty() {
        return None;
    }
    // Reject any existing symlink ancestor strictly before the leaf so neither writes nor deletes
    // can traverse through a symlink to escape `root`.
    let mut cur = root.to_path_buf();
    for seg in &comps[..comps.len().saturating_sub(1)] {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return None;
            }
            if !fs::canonicalize(&cur).ok()?.starts_with(canon_root) {
                return None;
            }
        }
    }
    cur.push(comps[comps.len() - 1]);
    if !cur.starts_with(root) {
        return None;
    }
    Some(cur)
}

fn is_valid_memo_blob_digest(dig: &str) -> bool {
    dig.len() == 64 && dig.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(in crate::direct_macos) fn replay_script_memo_root_delta(
    root: &Path,
    delta: &ScriptMemoRootDelta,
    blob_dirs: &[PathBuf],
    stat_cache: &StatHashCache,
) -> Option<bool> {
    fs::create_dir_all(root).ok()?;
    let canon_root = fs::canonicalize(root).ok()?;

    // Pre-validate every delete and write path up front so an invalid/escaping memo never
    // partially mutates the destination tree.
    let mut resolved_deletes: Vec<PathBuf> = Vec::with_capacity(delta.deletes.len());
    for rel in &delta.deletes {
        resolved_deletes.push(confined_memo_rel_path(root, &canon_root, rel)?);
    }
    for w in &delta.writes {
        let _ = confined_memo_rel_path(root, &canon_root, &w.rel)?;
        if let Some(ref dig) = w.blob_sha256
            && !is_valid_memo_blob_digest(dig)
        {
            return None;
        }
    }

    let mut changed = false;
    for p in resolved_deletes {
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(&p).ok()?;
            } else {
                fs::remove_file(&p).ok()?;
            }
            changed = true;
        }
    }
    for w in &delta.writes {
        // Re-check ancestor confinement in case an earlier write created a symlink in `root`.
        let dst = confined_memo_rel_path(root, &canon_root, &w.rel)?;
        if let Some(ref sym) = w.symlink_target {
            if let Ok(cur) = fs::read_link(&dst)
                && cur == Path::new(sym)
            {
                continue;
            }
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).ok()?;
            }
            if dst.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&dst);
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(sym, &dst).ok()?;
            changed = true;
        } else if let Some(ref dig) = w.blob_sha256 {
            if dst.is_file()
                && let Ok((_, cur_d)) = stat_cache.hash_file(&dst)
                && hex::encode(cur_d) == *dig
            {
                continue;
            }
            let blob = blob_dirs
                .iter()
                .map(|d| d.join(dig))
                .find(|p| p.is_file())?;
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).ok()?;
            }
            let bytes = fs::read(&blob).ok()?;
            fs::write(&dst, &bytes).ok()?;
            #[cfg(unix)]
            if w.mode != 0 {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(w.mode));
            }
            changed = true;
        }
    }
    Some(changed)
}
