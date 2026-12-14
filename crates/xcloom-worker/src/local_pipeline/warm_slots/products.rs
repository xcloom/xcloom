//! Post-build warm-slot path rewriting, product materialization, and `Package.resolved` sync-back.

use super::TEMP_SYNC_SEQ;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Precomputed path rewriter mapping warm-slot `src/` (and optional `DerivedData/Build/Products`)
/// aliases back to the caller's paths without per-line `fs::canonicalize` syscalls.
#[derive(Debug, Clone)]
pub struct SlotPathRewriter {
    rules: Vec<(String, String)>,
}

impl SlotPathRewriter {
    fn collect_aliases(path: &Path) -> Vec<String> {
        let mut aliases: Vec<String> = Vec::new();
        let push_alias = |list: &mut Vec<String>, p: &Path| {
            let s = p.to_string_lossy().trim_end_matches('/').to_string();
            if !s.is_empty() && !list.contains(&s) {
                list.push(s);
            }
        };
        push_alias(&mut aliases, path);
        if let Ok(canon) = fs::canonicalize(path) {
            push_alias(&mut aliases, &canon);
            let cs = canon.to_string_lossy();
            if let Some(stripped) = cs.strip_prefix("/private/") {
                let short = format!("/{stripped}");
                if !aliases.contains(&short) {
                    aliases.push(short);
                }
            }
        }
        aliases
    }

    pub fn new(slot_src: &Path, caller_repo: &Path) -> Self {
        let mut rw = Self { rules: Vec::new() };
        rw.add_pair(slot_src, caller_repo);
        rw
    }

    /// Also map `slot_dd/Build/Products` aliases back to `caller_dd/Build/Products` while leaving
    /// `Intermediates.noindex` paths pointing at the real files on disk inside `slot_dd`.
    pub fn with_derived_data_products(mut self, slot_dd: &Path, caller_dd: &Path) -> Self {
        self.add_pair(
            &slot_dd.join("Build").join("Products"),
            &caller_dd.join("Build").join("Products"),
        );
        self
    }

    fn add_pair(&mut self, from: &Path, to: &Path) {
        let replacement = to.to_string_lossy().trim_end_matches('/').to_string();
        for alias in Self::collect_aliases(from) {
            if !self.rules.iter().any(|(a, _)| a == &alias) {
                self.rules.push((alias, replacement.clone()));
            }
        }
        self.rules.sort_by_key(|(a, _)| std::cmp::Reverse(a.len()));
    }

    pub fn rewrite(&self, line: &str) -> String {
        let mut out = line.to_string();
        for (alias, replacement) in &self.rules {
            if out.contains(alias.as_str()) {
                out = out.replace(alias.as_str(), replacement);
            }
        }
        out
    }
}

/// Convenience wrapper over [`SlotPathRewriter::new`] for single-line rewriting in unit tests.
#[cfg(test)]
pub fn rewrite_slot_path_in_line(line: &str, slot_src: &Path, caller_repo: &Path) -> String {
    SlotPathRewriter::new(slot_src, caller_repo).rewrite(line)
}

fn bundle_latest_mtime(bundle: &Path) -> Option<SystemTime> {
    let mut latest = fs::metadata(bundle).ok()?.modified().ok();
    for rel in ["Info.plist", "Contents/Info.plist", "Contents/MacOS"] {
        let p = bundle.join(rel);
        if let Ok(m) = fs::metadata(&p) {
            if let Ok(t) = m.modified() {
                latest = Some(latest.map_or(t, |cur| cur.max(t)));
            }
            if m.is_dir()
                && let Ok(rd) = fs::read_dir(&p)
            {
                for ent in rd.flatten() {
                    if let Ok(t) = ent.metadata().and_then(|em| em.modified()) {
                        latest = Some(latest.map_or(t, |cur| cur.max(t)));
                    }
                }
            }
        }
    }
    // Check top-level executable inside iOS `.app` bundle (`App.app/App`).
    if let Some(stem) = bundle.file_stem()
        && let Ok(t) = fs::metadata(bundle.join(stem)).and_then(|m| m.modified())
    {
        latest = Some(latest.map_or(t, |cur| cur.max(t)));
    }
    latest
}

fn scheme_matches_bundle(scheme: &str, bundle_path: &Path) -> bool {
    let norm = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect()
    };
    let s = norm(scheme);
    if s.is_empty() {
        return false;
    }
    let stem = bundle_path
        .file_stem()
        .and_then(|n| n.to_str())
        .map(norm)
        .unwrap_or_default();
    !stem.is_empty() && (stem == s || s.starts_with(&stem))
}

/// Materialize ONLY the freshly built target `.app` bundle (and matching `.dSYM`, plus companion
/// `.swiftmodule` / `PackageFrameworks` when present) from `slot_dd/Build/Products/<products_subpath>`
/// into `caller_dd/Build/Products/<products_subpath>` BEFORE releasing the slot lease.
///
/// Prevents cross-branch `.app` pollution in shared warm slots by preferring bundles modified at
/// or after `build_started_at - 2s` and matching `scheme`, clearing stale `.app` bundles from
/// `caller_dd` first, and never blindly copying unrelated `.app` bundles from older builds.
pub fn materialize_slot_products(
    slot_dd: &Path,
    caller_dd: &Path,
    products_subpath: &str,
    scheme: &str,
    build_started_at: SystemTime,
) -> Result<Option<PathBuf>> {
    let src_products = slot_dd
        .join("Build")
        .join("Products")
        .join(products_subpath);
    if !src_products.is_dir() {
        return Ok(None);
    }
    let dst_products = caller_dd
        .join("Build")
        .join("Products")
        .join(products_subpath);
    fs::create_dir_all(&dst_products)
        .with_context(|| format!("creating caller products dir {}", dst_products.display()))?;

    let cutoff = build_started_at
        .checked_sub(Duration::from_secs(2))
        .unwrap_or(UNIX_EPOCH);

    let mut apps: Vec<(PathBuf, bool, bool, SystemTime)> = Vec::new();
    let mut dsyms: Vec<(PathBuf, SystemTime)> = Vec::new();
    let mut companions: Vec<PathBuf> = Vec::new();

    let mut entries: Vec<PathBuf> = fs::read_dir(&src_products)?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();

    for entry in entries {
        if !entry.is_dir() {
            continue;
        }
        let name = entry
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let ext = entry.extension().and_then(|s| s.to_str());
        if ext == Some("app") {
            let mtime = bundle_latest_mtime(&entry).unwrap_or(UNIX_EPOCH);
            let is_fresh = mtime >= cutoff;
            let matches_scheme = scheme_matches_bundle(scheme, &entry);
            apps.push((entry, is_fresh, matches_scheme, mtime));
        } else if ext == Some("dSYM") {
            let mtime = bundle_latest_mtime(&entry).unwrap_or(UNIX_EPOCH);
            dsyms.push((entry, mtime));
        } else if ext == Some("swiftmodule") || name == "PackageFrameworks" {
            companions.push(entry);
        }
    }

    // Rank candidate `.app` bundles:
    // 1. Fresh (built during this invocation) AND matches scheme
    // 2. Fresh (built during this invocation, newest first)
    // 3. Matches scheme (handles 0-compile warm no-op rebuilds where Xcode didn't touch the `.app`)
    // 4. Most recently modified `.app`
    apps.sort_by(|a, b| {
        (b.1 && b.2)
            .cmp(&(a.1 && a.2))
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.0.cmp(&b.0))
    });

    // Clear stale `.app` / `.dSYM` bundles in caller's products directory before materializing.
    if let Ok(rd) = fs::read_dir(&dst_products) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() && matches!(p.extension().and_then(|s| s.to_str()), Some("app" | "dSYM"))
            {
                let _ = fs::remove_dir_all(&p);
            }
        }
    }

    let mut materialized_app: Option<PathBuf> = None;
    let mut selected_app_name: Option<String> = None;
    if let Some((app_src, _, _, _)) = apps.first()
        && let Some(name) = app_src.file_name()
    {
        let dst = dst_products.join(name);
        xcloom_core::fs_clone::clone_or_copy_entry(app_src, &dst).with_context(|| {
            format!(
                "materializing warm slot product {} -> {}",
                app_src.display(),
                dst.display()
            )
        })?;
        selected_app_name = Some(name.to_string_lossy().into_owned());
        materialized_app = Some(dst);
    }

    // Materialize matching `.dSYM` for the selected `.app` plus any freshly generated `.dSYM`s.
    let expected_app_dsym = selected_app_name.as_deref().map(|n| format!("{n}.dSYM"));
    for (dsym_src, mtime) in dsyms {
        let dsym_name = dsym_src
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let is_selected_match = expected_app_dsym
            .as_deref()
            .is_some_and(|exp| exp == dsym_name);
        if is_selected_match || mtime >= cutoff {
            let dst = dst_products.join(&dsym_name);
            xcloom_core::fs_clone::clone_or_copy_entry(&dsym_src, &dst).with_context(|| {
                format!(
                    "materializing warm slot dSYM {} -> {}",
                    dsym_src.display(),
                    dst.display()
                )
            })?;
        }
    }

    for comp_src in companions {
        if let Some(name) = comp_src.file_name() {
            let dst = dst_products.join(name);
            let _ = xcloom_core::fs_clone::clone_or_copy_entry(&comp_src, &dst);
        }
    }

    Ok(materialized_app)
}

/// If `xcodebuild` created or updated `Package.resolved` inside `slot_src` and its bytes differ
/// from `caller_repo`, atomically copy it back to `caller_repo` (cleaning up temp files on error).
pub fn sync_package_resolved_back(
    slot_src: &Path,
    caller_repo: &Path,
    container_args: &[String],
) -> Result<bool> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = crate::worktree_cache::package_resolved_path(slot_src, container_args)
        && let Ok(rel) = p.strip_prefix(slot_src)
    {
        candidates.push(rel.to_path_buf());
    }
    if slot_src.join("Package.resolved").is_file() {
        let root_rel = PathBuf::from("Package.resolved");
        if !candidates.contains(&root_rel) {
            candidates.push(root_rel);
        }
    }
    let mut updated = false;
    for rel in candidates {
        let src = slot_src.join(&rel);
        if !src.is_file() {
            continue;
        }
        let dst = caller_repo.join(&rel);
        let src_bytes = fs::read(&src)?;
        let same = dst
            .is_file()
            .then(|| fs::read(&dst).ok())
            .flatten()
            .is_some_and(|b| b == src_bytes);
        if !same {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            let seq = TEMP_SYNC_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = dst
                .parent()
                .unwrap_or(caller_repo)
                .join(format!(".xcloom-pkgres-tmp-{}-{seq}", std::process::id()));
            if let Err(err) = fs::write(&tmp, &src_bytes) {
                let _ = fs::remove_file(&tmp);
                return Err(err)
                    .with_context(|| format!("writing temp Package.resolved {}", tmp.display()));
            }
            if let Err(err) = fs::rename(&tmp, &dst) {
                let _ = fs::remove_file(&tmp);
                return Err(err).with_context(|| {
                    format!(
                        "renaming Package.resolved {} -> {}",
                        tmp.display(),
                        dst.display()
                    )
                });
            }
            updated = true;
        }
    }
    Ok(updated)
}
