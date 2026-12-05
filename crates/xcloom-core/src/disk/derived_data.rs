use super::types::PruneSafety;
use crate::config::repo_id_for_dir;
use crate::fs_safe::lexical_normalize;
use crate::plist_ext::read_plist_preserving_format;
use plist::Value as PlistValue;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn canonical_or_lexical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| lexical_normalize(path))
}

#[derive(Debug, Clone)]
pub(super) struct ActiveWorktreeMatcher {
    pub raw: PathBuf,
    pub canonical: PathBuf,
    dir_name: Option<String>,
    repo_id: String,
}

impl ActiveWorktreeMatcher {
    pub(super) fn from_roots(roots: &[PathBuf]) -> Vec<Self> {
        roots
            .iter()
            .map(|r| {
                let canonical = canonical_or_lexical(r);
                let dir_name = canonical
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_string())
                    .filter(|s| !s.is_empty());
                let repo_id = repo_id_for_dir(r);
                Self {
                    raw: lexical_normalize(r),
                    canonical,
                    dir_name,
                    repo_id,
                }
            })
            .collect()
    }

    pub(super) fn matches_workspace_path(&self, ws_path: &Path) -> bool {
        let ws_lex = lexical_normalize(ws_path);
        let ws_canon = canonical_or_lexical(ws_path);
        let non_root_ws = ws_canon.components().count() >= 2;
        ws_canon.starts_with(&self.canonical)
            || ws_lex.starts_with(&self.raw)
            || (non_root_ws && self.canonical.starts_with(&ws_canon))
    }

    pub(super) fn matches_entry_name(&self, entry_name: &str) -> bool {
        if entry_name == self.repo_id {
            return true;
        }
        if let Some(ref dn) = self.dir_name {
            if entry_name == dn {
                return true;
            }
            if dn.len() >= 3 {
                let prefix = format!("{dn}-");
                if entry_name.starts_with(&prefix) {
                    return true;
                }
            }
        }
        false
    }
}

pub(crate) fn read_derived_data_workspace_path(entry_dir: &Path) -> Option<PathBuf> {
    for candidate in ["info.plist", "Info.plist"] {
        let p = entry_dir.join(candidate);
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        if let Ok((dict, _)) = read_plist_preserving_format(&p) {
            for key in ["WorkspacePath", "ProjectPath"] {
                if let Some(PlistValue::String(s)) = dict.get(key) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(PathBuf::from(trimmed));
                    }
                }
            }
        }
    }
    None
}

pub(super) fn match_active_worktree_for_derived_data<'a>(
    entry_dir: &Path,
    entry_name: &str,
    matchers: &'a [ActiveWorktreeMatcher],
) -> Option<&'a ActiveWorktreeMatcher> {
    if matchers.is_empty() {
        return None;
    }
    let entry_canon = canonical_or_lexical(entry_dir);
    for m in matchers {
        if entry_canon.starts_with(&m.canonical) {
            return Some(m);
        }
    }
    if let Some(ws_path) = read_derived_data_workspace_path(entry_dir) {
        return matchers.iter().find(|m| m.matches_workspace_path(&ws_path));
    }
    matchers.iter().find(|m| m.matches_entry_name(entry_name))
}

pub(super) fn check_recent_protection(
    latest_mtime_secs: Option<u64>,
    now_secs: u64,
    protect_recent_secs: u64,
) -> Option<PruneSafety> {
    if protect_recent_secs == 0 {
        return None;
    }
    let mtime = latest_mtime_secs?;
    if mtime >= now_secs || now_secs.saturating_sub(mtime) < protect_recent_secs {
        let hours = protect_recent_secs / 3600;
        let reason = if hours > 0 && protect_recent_secs.is_multiple_of(3600) {
            format!("modified within last {hours}h protection window")
        } else {
            format!("modified within last {protect_recent_secs}s protection window")
        };
        return Some(PruneSafety::Protected { reason });
    }
    None
}
