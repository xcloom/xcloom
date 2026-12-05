//! `xcloom clean`: removes this project's derived data and Canvas copies (and, with `--cas`, the
//! shared compilation cache), or with `--dry-run` lists them with their sizes.

use super::is_non_symlink_dir;
use anyhow::Result;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use xcloom_core::config::repo_id_for_dir;

/// CAS-preserving `xcloom clean`. With `dry_run` nothing is removed and the paths that would be
/// are reported with their sizes.
pub fn run_clean_cmd(
    repo: &Path,
    derived_data: bool,
    canvas: bool,
    cas: bool,
    dry_run: bool,
    as_json: bool,
) -> Result<()> {
    let t0 = Instant::now();
    let repo_real = fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
    let repo_id = repo_id_for_dir(&repo_real);
    let default_all_non_cas = !derived_data && !canvas && !cas;

    let clean_dd = derived_data || default_all_non_cas;
    let clean_canvas = canvas || default_all_non_cas;

    let mut removed_paths: Vec<String> = Vec::new();
    let mut sized: Vec<(String, u64)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut freed_bytes = 0u64;

    let xcloom_cache = xcloom_core::cache_root::cache_root();
    let cache_ancestors_safe =
        xcloom_cache.parent().is_some_and(is_non_symlink_dir) && is_non_symlink_dir(&xcloom_cache);

    if clean_dd {
        for segs in [&[".build"][..], &["build", "DerivedData"][..]] {
            if let Some((removed, sz)) = remove_confined_repo_subdir(&repo_real, segs, dry_run) {
                freed_bytes += sz;
                sized.push((removed.display().to_string(), sz));
            }
        }
        if cache_ancestors_safe {
            for sub in ["local-dd", "derived-data", "local-work", "workspaces"] {
                let d = xcloom_cache.join(sub);
                if !is_non_symlink_dir(&d) {
                    continue;
                }
                if let Ok(entries) = fs::read_dir(&d) {
                    for e in entries.flatten() {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if name.contains(&repo_id) {
                            let ep = e.path();
                            // A plain `xcloom clean` keeps resolved SwiftPM checkouts so the next
                            // build does not fetch remote packages again; `--derived-data`
                            // removes the whole folder.
                            let keep: &[&str] = if derived_data {
                                &[]
                            } else {
                                &[KEPT_ON_DEFAULT_CLEAN]
                            };
                            for (removed, sz) in remove_dir_except(&ep, keep, dry_run) {
                                freed_bytes += sz;
                                sized.push((removed.display().to_string(), sz));
                            }
                        }
                    }
                }
            }
            let warm_pool = xcloom_cache
                .join("warm-slots")
                .join(xcloom_worker::repo_key_for_worktree(&repo_real));
            let warm_clean = xcloom_worker::clean_warm_slot_pool(&warm_pool, dry_run);
            for (removed, sz) in warm_clean.removed {
                freed_bytes += sz;
                sized.push((removed.display().to_string(), sz));
            }
            warnings.extend(warm_clean.skipped_notes);
        }
    }

    if clean_canvas {
        for segs in [&[".xcloom", "canvas"][..], &[".velox", "canvas"][..]] {
            if let Some((removed, sz)) = remove_confined_repo_subdir(&repo_real, segs, dry_run) {
                freed_bytes += sz;
                sized.push((removed.display().to_string(), sz));
            }
        }
        let git_entry = repo_real.join(".git");
        if !dry_run
            && fs::symlink_metadata(&git_entry)
                .map(|m| !m.file_type().is_symlink())
                .unwrap_or(false)
        {
            let _ = Command::new("git")
                .args(["-C", &repo_real.to_string_lossy(), "worktree", "prune"])
                .output();
        }
    }

    let l1_cas_dir = xcloom_cache.join("cas-l1");
    let cas_note = format!(
        "--cas {} the compilation caches under {} (cas-l1, direct-cas, global-direct-cas, and their shared module caches), shared by every project and git worktree that builds on this machine; their next builds start cold",
        if dry_run { "would remove" } else { "removes" },
        xcloom_cache.display()
    );
    if cas && cache_ancestors_safe {
        for (p, sz) in remove_cas_dirs(&xcloom_cache, dry_run) {
            freed_bytes += sz;
            sized.push((p.display().to_string(), sz));
        }
    }
    if !dry_run {
        removed_paths = sized.iter().map(|(p, _)| p.clone()).collect();
    }

    let mut payload = json!({
        "dry_run": dry_run,
        "removed_paths": removed_paths,
        "freed_bytes": if dry_run { 0 } else { freed_bytes },
        "preserved_l1_cas": !cas || dry_run,
        "l1_cas_dir": l1_cas_dir,
        "l1_cas_shared": true,
        "elapsed_ms": t0.elapsed().as_secs_f64() * 1000.0,
    });
    if dry_run {
        payload["would_remove"] = json!(sized
            .iter()
            .map(|(p, b)| json!({"path": p, "bytes": b}))
            .collect::<Vec<_>>());
        payload["would_free_bytes"] = json!(freed_bytes);
    }
    if cas {
        warnings.push(cas_note.clone());
    }
    if !warnings.is_empty() {
        payload["warnings"] = json!(warnings);
    }
    if as_json {
        let doc = crate::output::json_status_document(payload, None);
        crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
        return Ok(());
    }
    for w in &warnings {
        eprintln!("xcloom clean: warning: {w}");
    }
    let kept: Vec<PathBuf> = if cas {
        Vec::new()
    } else {
        existing_cas_dirs(&xcloom_cache)
    };
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let text = CleanText {
        dry_run,
        cas,
        sized: &sized,
        kept: &kept,
        elapsed_ms: payload["elapsed_ms"].as_f64().unwrap_or(0.0),
    };
    print!("{}", text.render(home.as_deref()));
    Ok(())
}

/// The compilation caches under `cache` that exist as real directories: what a `clean` without
/// `--cas` leaves in place.
pub(super) fn existing_cas_dirs(cache: &Path) -> Vec<PathBuf> {
    xcloom_core::disk::XCLOOM_CAS_SUBDIRS
        .iter()
        .map(|rel| cache.join(rel))
        .filter(|p| p.parent().is_some_and(is_non_symlink_dir) && is_non_symlink_dir(p))
        .collect()
}

/// What `xcloom clean` prints without `--json`: sizes in binary units (as `cache stats` and
/// `disk`), home paths as `~`, and the shared caches it kept, when there are any.
pub(super) struct CleanText<'a> {
    pub dry_run: bool,
    pub cas: bool,
    pub sized: &'a [(String, u64)],
    pub kept: &'a [PathBuf],
    pub elapsed_ms: f64,
}

impl CleanText<'_> {
    pub(super) fn render(&self, home: Option<&Path>) -> String {
        use crate::term_style::tilde_path;
        use std::fmt::Write as _;
        use xcloom_core::units::format_bytes_binary;
        let total: u64 = self.sized.iter().map(|(_, b)| b).sum();
        let n = self.sized.len();
        let paths = if n == 1 { "path" } else { "paths" };
        let mut out = String::new();
        if self.dry_run {
            let _ = writeln!(
                out,
                "xcloom clean --dry-run: would remove {n} {paths}, {}; nothing was removed",
                format_bytes_binary(total)
            );
            for (p, b) in self.sized {
                let _ = writeln!(
                    out,
                    "  {:>10}  {}",
                    format_bytes_binary(*b),
                    tilde_path(p, home)
                );
            }
        } else {
            let _ = writeln!(
                out,
                "xcloom clean: removed {n} {paths} ({} freed) in {:.1} ms",
                format_bytes_binary(total),
                self.elapsed_ms
            );
        }
        if !self.cas && !self.kept.is_empty() {
            let kept: Vec<String> = self
                .kept
                .iter()
                .map(|p| tilde_path(&p.display().to_string(), home))
                .collect();
            let _ = writeln!(
                out,
                "  kept: {} (compilation caches shared by every project on this machine; pass --cas to remove them)",
                kept.join(", ")
            );
        }
        out
    }
}

/// Remove every compilation cache under the cache root `cache` (see
/// [`xcloom_core::disk::XCLOOM_CAS_SUBDIRS`]): real directories only, never through a symlink.
/// Returns what was removed (or with `dry_run`, what would be) and its approximate size.
pub(super) fn remove_cas_dirs(cache: &Path, dry_run: bool) -> Vec<(PathBuf, u64)> {
    xcloom_core::disk::XCLOOM_CAS_SUBDIRS
        .iter()
        .map(|rel| cache.join(rel))
        .filter(|p| p.parent().is_some_and(is_non_symlink_dir))
        .filter_map(|p| remove_dir_if_real_dir(&p, dry_run).map(|sz| (p, sz)))
        .collect()
}

/// Derived-data entry a plain `xcloom clean` keeps (resolved SwiftPM checkouts).
const KEPT_ON_DEFAULT_CLEAN: &str = "SourcePackages";

/// Remove `dir`, or with `keep` non-empty only its children not named in `keep`. Returns the
/// removed paths and their approximate sizes. Symlinks are never followed. With `dry_run` the
/// same paths and sizes are returned and nothing is removed.
pub(super) fn remove_dir_except(dir: &Path, keep: &[&str], dry_run: bool) -> Vec<(PathBuf, u64)> {
    let has_kept = keep.iter().any(|k| is_non_symlink_dir(&dir.join(k)));
    if !has_kept {
        return remove_dir_if_real_dir(dir, dry_run)
            .map(|sz| vec![(dir.to_path_buf(), sz)])
            .unwrap_or_default();
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if keep.contains(&name.as_str()) {
            continue;
        }
        let p = e.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        let sz = if meta.is_dir() && !meta.file_type().is_symlink() {
            dir_bytes_approx(&p)
        } else {
            meta.len()
        };
        let removed = if dry_run {
            true
        } else if meta.is_dir() && !meta.file_type().is_symlink() {
            fs::remove_dir_all(&p).is_ok()
        } else {
            fs::remove_file(&p).is_ok()
        };
        if removed {
            out.push((p, sz));
        }
    }
    out
}

fn remove_dir_if_real_dir(p: &Path, dry_run: bool) -> Option<u64> {
    let meta = fs::symlink_metadata(p).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let sz = dir_bytes_approx(p);
    if !dry_run {
        fs::remove_dir_all(p).ok()?;
    }
    Some(sz)
}

fn remove_confined_repo_subdir(
    repo_real: &Path,
    rel_segments: &[&str],
    dry_run: bool,
) -> Option<(PathBuf, u64)> {
    if rel_segments.is_empty() {
        return None;
    }
    let mut cur = repo_real.to_path_buf();
    for seg in rel_segments {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
    }
    let canon = fs::canonicalize(&cur).ok()?;
    if !canon.starts_with(repo_real) || canon == repo_real {
        return None;
    }
    let sz = dir_bytes_approx(&cur);
    if !dry_run {
        fs::remove_dir_all(&cur).ok()?;
    }
    Some((cur, sz))
}

fn dir_bytes_approx(p: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return 0;
    }
    let mut sum = 0u64;
    if let Ok(entries) = fs::read_dir(p) {
        for e in entries.flatten() {
            sum += dir_bytes_approx(&e.path());
        }
    }
    sum
}
