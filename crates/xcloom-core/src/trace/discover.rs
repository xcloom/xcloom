//! Symlink-safe discovery of the newest Xcode `.xcactivitylog` under DerivedData search roots.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Scan DerivedData roots for the newest `Logs/Build/*.xcactivitylog` file (symlink-safe).
///
/// Accepts direct `Logs/Build` directories, single-project DerivedData directories containing
/// `Logs/Build`, or parent DerivedData directories containing `<Project-hash>/Logs/Build`.
///
/// With `workspace`, only DerivedData folders whose `info.plist` `WorkspacePath` lies inside
/// that directory count. A folder under a parent DerivedData root (Xcode's shared one holds
/// every project's builds) must name its workspace; a root given directly may lack `info.plist`.
pub fn find_latest_xcactivitylog(
    search_roots: &[PathBuf],
    workspace: Option<&Path>,
) -> Option<PathBuf> {
    let mut best: Option<(SystemTime, PathBuf)> = None;
    let workspace = workspace.map(|w| (w.to_path_buf(), crate::disk::canonical_or_lexical(w)));
    let belongs = |dd_dir: &Path, needs_plist: bool| match &workspace {
        None => true,
        Some((raw, canonical)) => match crate::disk::read_derived_data_workspace_path(dd_dir) {
            Some(p) => {
                p.starts_with(raw) || crate::disk::canonical_or_lexical(&p).starts_with(canonical)
            }
            None => !needs_plist,
        },
    };

    for root in search_roots {
        let Ok(meta) = fs::symlink_metadata(root) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }

        // Case 1: root itself contains `*.xcactivitylog` (e.g. caller passed `.../Logs/Build`).
        if root.ancestors().nth(2).is_none_or(|dd| belongs(dd, false)) {
            scan_xcactivitylog_dir(root, &mut best);
        }

        // Case 2: root is a DerivedData project directory (`<root>/Logs/Build`).
        if belongs(root, false) {
            scan_xcactivitylog_dir(&root.join("Logs").join("Build"), &mut best);
        }

        // Case 3: root is a parent DerivedData folder (`<root>/<Project>/Logs/Build`).
        if let Ok(rd) = fs::read_dir(root) {
            let mut subdirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            subdirs.sort();
            for sub in subdirs {
                let Ok(sm) = fs::symlink_metadata(&sub) else {
                    continue;
                };
                if sm.file_type().is_symlink() || !sm.file_type().is_dir() || !belongs(&sub, true) {
                    continue;
                }
                let nested_logs = sub.join("Logs").join("Build");
                scan_xcactivitylog_dir(&nested_logs, &mut best);
            }
        }
    }

    best.map(|(_, p)| p)
}

fn scan_xcactivitylog_dir(dir: &Path, best: &mut Option<(SystemTime, PathBuf)>) {
    let Ok(dm) = fs::symlink_metadata(dir) else {
        return;
    };
    if dm.file_type().is_symlink() || !dm.file_type().is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        if path.extension().and_then(|s| s.to_str()) != Some("xcactivitylog") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let modified = meta.modified().unwrap_or(UNIX_EPOCH);
        let replace = match best {
            None => true,
            Some((best_time, best_path)) => {
                modified > *best_time || (modified == *best_time && path > *best_path)
            }
        };
        if replace {
            *best = Some((modified, path));
        }
    }
}
