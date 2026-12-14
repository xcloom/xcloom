//! Safe cleanup of XCLoom-marked branch container stores.

use super::runtime_build::validate_sim_bundle_id;
use super::sim_store::{
    default_branch_sim_lock_dir, read_branch_store_state, validate_runtime_cache_marker,
    validate_snapshot_marker, validate_store_root_marker, BranchSimProcessLock, BranchStoreState,
};
use super::{SNAPSHOT_MARKER_FILENAME, STORE_MARKER_FILENAME};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Component, Path, PathBuf};
use xcloom_branches::BranchSandboxManager;
use xcloom_sim::validate_explicit_sim_udid;

/// Options for `xcloom branch clean-store` and MCP `xcloom_branch` `action: clean_store`.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize)]
pub struct CleanStoreRequest {
    #[serde(default)]
    pub store: Option<PathBuf>,
    #[serde(default)]
    pub udid: Option<String>,
    #[serde(default)]
    pub bundle_id: Option<String>,
    #[serde(default, alias = "branch_id")]
    pub branch: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    /// Also delete the seed baseline while a branch is active in the simulator container. The
    /// seed is then the only copy of the baseline data, so this loses it.
    #[serde(default)]
    pub discard_baseline: bool,
}

impl CleanStoreRequest {
    /// Treat empty optional strings and paths (common in MCP calls) as absent.
    pub fn normalized(&self) -> Self {
        let text = |v: &Option<String>| v.clone().filter(|s| !s.trim().is_empty());
        Self {
            store: self.store.clone().filter(|p| !p.as_os_str().is_empty()),
            udid: text(&self.udid),
            bundle_id: text(&self.bundle_id),
            branch: text(&self.branch),
            dry_run: self.dry_run,
            discard_baseline: self.discard_baseline,
        }
    }
}

pub(super) fn measure_tree_files_and_bytes(path: &Path) -> Result<(usize, u64)> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat store entry {}", path.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() || ft.is_file() {
        return Ok((1, meta.len()));
    }
    if ft.is_dir() {
        let mut files = 0usize;
        let mut bytes = 0u64;
        for entry in
            fs::read_dir(path).with_context(|| format!("reading store dir {}", path.display()))?
        {
            let entry = entry?;
            let (sub_f, sub_b) = measure_tree_files_and_bytes(&entry.path())?;
            files += sub_f;
            bytes += sub_b;
        }
        return Ok((files, bytes));
    }
    Ok((0, 0))
}

pub(super) fn validate_safe_cleanup_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        bail!("cleanup target path must not be empty");
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!(
            "refusing cleanup target containing '..': {}",
            path.display()
        );
    }
    if path == Path::new("/") {
        bail!("refusing to clean filesystem root '/'");
    }
    let home = xcloom_core::config::home_dir();
    if path == home {
        bail!("refusing to clean user home directory {}", home.display());
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("refusing to clean symlinked store path {}", path.display());
        }
        if let Ok(canon) = fs::canonicalize(path) {
            if canon == Path::new("/") {
                bail!("refusing to clean filesystem root '/'");
            }
            if let Ok(canon_home) = fs::canonicalize(&home)
                && canon == canon_home
            {
                bail!("refusing to clean user home directory {}", canon.display());
            }
        }
    }
    Ok(())
}

pub(super) fn clean_single_marked_store(
    store_root: &Path,
    branch: Option<&str>,
    dry_run: bool,
    discard_baseline: bool,
    lock_dir: &Path,
) -> Result<Value> {
    validate_safe_cleanup_path(store_root)?;
    if !store_root.exists() {
        let target_path = match branch {
            Some(b) => store_root
                .join("branches")
                .join(BranchSandboxManager::encode_branch_dir_slug(b)?),
            None => store_root.to_path_buf(),
        };
        return Ok(json!({
            "ok": true,
            "dry_run": dry_run,
            "existed": false,
            "target_path": target_path,
            "branch": branch,
            "entries": [],
            "skipped_unrecognized": [],
            "files_to_remove": 0,
            "bytes_to_free": 0,
            "removed_files": 0,
            "bytes_freed": 0,
            "warnings": [],
        }));
    }

    let store_meta = fs::symlink_metadata(store_root)
        .with_context(|| format!("stat {}", store_root.display()))?;
    if store_meta.file_type().is_symlink() || !store_meta.is_dir() {
        bail!(
            "store cleanup target {} is not a regular directory",
            store_root.display()
        );
    }

    // REQUIRED #1: Strict schema-validated store root marker (NEVER delete unmarked directories).
    let marker = validate_store_root_marker(store_root)?;

    // REQUIRED #5: Exclusive per-(udid, bundle_id) flock preventing races with switch-sim.
    let _process_lock =
        BranchSimProcessLock::try_acquire(lock_dir, &marker.udid, &marker.bundle_id)?;

    // REQUIRED #2: Check `switching` state BEFORE single-branch vs whole-store split so BOTH
    // `--branch` AND whole-store `clean-store` refuse while a recovery snapshot is needed!
    let active_state = read_branch_store_state(&store_root.join("active_branch.json"));
    if let Some(BranchStoreState::Switching {
        ref from_branch,
        ref to_branch,
        ..
    }) = active_state
    {
        bail!(
            "refusing to clean branch store {} while a switch is in progress or requires crash recovery (state='switching', from={:?}, to='{}'); run `xcloom branches switch-sim --udid {} --bundle-id {} --store {} --recover` before cleaning",
            store_root.display(),
            from_branch,
            to_branch,
            marker.udid,
            marker.bundle_id,
            store_root.display()
        );
    }

    let mut warnings = Vec::new();

    if let Some(b) = branch {
        if let Some(BranchStoreState::Active { ref branch_id, .. }) = active_state
            && branch_id == b
        {
            bail!(
                    "refusing to remove currently active branch '{b}' via --branch; switch to another branch first or clean the whole store once finished"
                );
        }
        let branch_slug = BranchSandboxManager::encode_branch_dir_slug(b)?;
        let branch_dir = store_root.join("branches").join(&branch_slug);
        validate_safe_cleanup_path(&branch_dir)?;
        if !branch_dir.exists() {
            return Ok(json!({
                "ok": true,
                "dry_run": dry_run,
                "existed": false,
                "target_path": branch_dir,
                "branch": b,
                "entries": [],
                "skipped_unrecognized": [],
                "files_to_remove": 0,
                "bytes_to_free": 0,
                "removed_files": 0,
                "bytes_freed": 0,
                "warnings": warnings,
            }));
        }
        let bmeta = fs::symlink_metadata(&branch_dir)
            .with_context(|| format!("stat {}", branch_dir.display()))?;
        if bmeta.file_type().is_symlink() || !bmeta.is_dir() {
            bail!(
                "branch snapshot target {} is not a regular directory",
                branch_dir.display()
            );
        }
        validate_snapshot_marker(
            &branch_dir,
            "branch",
            Some(b),
            &marker.udid,
            &marker.bundle_id,
        )
        .with_context(|| {
            format!(
                "refusing to remove branch directory {} without a valid {}",
                branch_dir.display(),
                SNAPSHOT_MARKER_FILENAME
            )
        })?;

        let (files_to_remove, bytes_to_free) = measure_tree_files_and_bytes(&branch_dir)?;
        let entries = vec![json!({
            "name": b,
            "path": branch_dir,
            "files": files_to_remove,
            "bytes": bytes_to_free,
        })];
        if dry_run {
            return Ok(json!({
                "ok": true,
                "dry_run": true,
                "existed": true,
                "target_path": branch_dir,
                "branch": b,
                "entries": entries,
                "skipped_unrecognized": [],
                "files_to_remove": files_to_remove,
                "bytes_to_free": bytes_to_free,
                "removed_files": 0,
                "bytes_freed": 0,
                "warnings": warnings,
            }));
        }
        fs::remove_dir_all(&branch_dir)
            .with_context(|| format!("removing branch snapshot {}", branch_dir.display()))?;
        return Ok(json!({
            "ok": true,
            "dry_run": false,
            "existed": true,
            "target_path": branch_dir,
            "branch": b,
            "entries": entries,
            "skipped_unrecognized": [],
            "files_to_remove": files_to_remove,
            "bytes_to_free": bytes_to_free,
            "removed_files": files_to_remove,
            "bytes_freed": bytes_to_free,
            "warnings": warnings,
        }));
    }

    // Whole-store cleanup: ONLY delete schema-verified store/snapshot/runtime entries;
    // NEVER delete unrecognized user files or directories inside store_root!
    #[derive(Clone)]
    enum CleanAction {
        RemoveFile(PathBuf),
        RemoveDirAll(PathBuf),
    }

    let mut planned_actions: Vec<CleanAction> = Vec::new();
    let mut entries = Vec::new();
    let mut skipped_unrecognized: Vec<PathBuf> = Vec::new();
    let mut files_to_remove = 0usize;
    let mut bytes_to_free = 0u64;
    let mut branches_dir_has_unrecognized = false;
    let mut saw_branches_dir = false;
    let mut store_marker_entry: Option<(PathBuf, usize, u64)> = None;
    let mut active_state_entry: Option<(PathBuf, usize, u64)> = None;
    let mut kept_active_seed = false;

    let mut top_entries: Vec<fs::DirEntry> = fs::read_dir(store_root)
        .with_context(|| format!("listing {}", store_root.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    top_entries.sort_by_key(|e| e.file_name());

    for entry in top_entries {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = fs::symlink_metadata(&p)
            .with_context(|| format!("stat store entry {}", p.display()))?;
        let ft = meta.file_type();

        if ft.is_symlink() {
            skipped_unrecognized.push(p);
            continue;
        }

        match name.as_str() {
            STORE_MARKER_FILENAME if ft.is_file() => {
                store_marker_entry = Some((p, 1, meta.len()));
            }
            "active_branch.json" if ft.is_file() => {
                // Only consider active_branch.json eligible for removal if its recorded
                // (udid, bundle_id), when present, match the store root marker AND no other
                // entries in the store were skipped.
                let owner_matches = match read_branch_store_state(&p) {
                    Some(
                        BranchStoreState::Active {
                            udid: ref st_udid,
                            bundle_id: ref st_bundle,
                            ..
                        }
                        | BranchStoreState::Switching {
                            udid: ref st_udid,
                            bundle_id: ref st_bundle,
                            ..
                        },
                    ) => {
                        let udid_ok = st_udid
                            .as_deref()
                            .map(|u| u.eq_ignore_ascii_case(&marker.udid))
                            .unwrap_or(true);
                        let bundle_ok = st_bundle
                            .as_deref()
                            .map(|b| b == marker.bundle_id)
                            .unwrap_or(true);
                        udid_ok && bundle_ok
                    }
                    None => false,
                };
                if owner_matches {
                    active_state_entry = Some((p, 1, meta.len()));
                } else {
                    skipped_unrecognized.push(p);
                }
            }
            "seed" if ft.is_dir() => {
                if let (false, Some(BranchStoreState::Active { branch_id, .. })) =
                    (discard_baseline, &active_state)
                {
                    // The container holds branch `branch_id`; the seed snapshot is the only copy
                    // of the baseline data, so it stays until the store is no longer active.
                    warnings.push(format!(
                        "kept seed baseline {} because branch '{branch_id}' is active in the simulator container and the seed is the only copy of the baseline data (pass --discard-baseline to delete it anyway)",
                        p.display()
                    ));
                    kept_active_seed = true;
                    continue;
                }
                if validate_snapshot_marker(&p, "seed", None, &marker.udid, &marker.bundle_id)
                    .is_ok()
                {
                    let (f, b) = measure_tree_files_and_bytes(&p)?;
                    files_to_remove += f;
                    bytes_to_free += b;
                    entries.push(json!({"name": name, "path": p, "files": f, "bytes": b}));
                    planned_actions.push(CleanAction::RemoveDirAll(p));
                } else {
                    skipped_unrecognized.push(p);
                }
            }
            "runtime" if ft.is_dir() => {
                if validate_runtime_cache_marker(&p, &marker.udid, &marker.bundle_id).is_ok() {
                    let (f, b) = measure_tree_files_and_bytes(&p)?;
                    files_to_remove += f;
                    bytes_to_free += b;
                    entries.push(json!({"name": name, "path": p, "files": f, "bytes": b}));
                    planned_actions.push(CleanAction::RemoveDirAll(p));
                } else {
                    skipped_unrecognized.push(p);
                }
            }
            "branches" if ft.is_dir() => {
                saw_branches_dir = true;
                let mut child_entries: Vec<fs::DirEntry> = fs::read_dir(&p)
                    .with_context(|| format!("listing {}", p.display()))?
                    .collect::<std::io::Result<Vec<_>>>()?;
                child_entries.sort_by_key(|e| e.file_name());
                for child in child_entries {
                    let cp = child.path();
                    let cname = child.file_name().to_string_lossy().into_owned();
                    let cmeta = fs::symlink_metadata(&cp)
                        .with_context(|| format!("stat {}", cp.display()))?;
                    let decoded_branch = BranchSandboxManager::decode_branch_dir_slug(&cname);
                    if !cmeta.file_type().is_symlink()
                        && cmeta.is_dir()
                        && validate_snapshot_marker(
                            &cp,
                            "branch",
                            Some(&decoded_branch),
                            &marker.udid,
                            &marker.bundle_id,
                        )
                        .is_ok()
                    {
                        let (f, b) = measure_tree_files_and_bytes(&cp)?;
                        files_to_remove += f;
                        bytes_to_free += b;
                        entries.push(json!({
                            "name": format!("branches/{cname}"),
                            "path": cp,
                            "files": f,
                            "bytes": b,
                        }));
                        planned_actions.push(CleanAction::RemoveDirAll(cp));
                    } else {
                        branches_dir_has_unrecognized = true;
                        skipped_unrecognized.push(cp);
                    }
                }
            }
            _ => {
                skipped_unrecognized.push(p);
            }
        }
    }

    let can_remove_store_root = skipped_unrecognized.is_empty() && !kept_active_seed;
    if can_remove_store_root {
        if let Some((ap, f, b)) = active_state_entry {
            files_to_remove += f;
            bytes_to_free += b;
            entries.push(json!({
                "name": "active_branch.json",
                "path": ap,
                "files": f,
                "bytes": b,
            }));
            planned_actions.push(CleanAction::RemoveFile(ap));
        }
        if let Some((mp, f, b)) = store_marker_entry {
            files_to_remove += f;
            bytes_to_free += b;
            entries.push(json!({
                "name": STORE_MARKER_FILENAME,
                "path": mp,
                "files": f,
                "bytes": b,
            }));
            planned_actions.push(CleanAction::RemoveFile(mp));
        }
    } else if !skipped_unrecognized.is_empty() {
        warnings.push(format!(
            "preserved {} unrecognized entry/entries inside {} and kept store root directory and active_branch.json intact",
            skipped_unrecognized.len(),
            store_root.display()
        ));
    }

    if dry_run {
        return Ok(json!({
            "ok": true,
            "dry_run": true,
            "existed": true,
            "target_path": store_root,
            "branch": Value::Null,
            "kept_active_seed": kept_active_seed,
            "entries": entries,
            "skipped_unrecognized": skipped_unrecognized,
            "files_to_remove": files_to_remove,
            "bytes_to_free": bytes_to_free,
            "removed_files": 0,
            "bytes_freed": 0,
            "warnings": warnings,
        }));
    }

    for action in planned_actions {
        match action {
            CleanAction::RemoveFile(p) => {
                fs::remove_file(&p)
                    .with_context(|| format!("removing store file {}", p.display()))?;
            }
            CleanAction::RemoveDirAll(p) => {
                fs::remove_dir_all(&p)
                    .with_context(|| format!("removing verified store dir {}", p.display()))?;
            }
        }
    }
    if saw_branches_dir && !branches_dir_has_unrecognized {
        let branches_dir = store_root.join("branches");
        if branches_dir.is_dir() {
            let _rm = fs::remove_dir(&branches_dir);
        }
    }
    if can_remove_store_root {
        fs::remove_dir(store_root)
            .with_context(|| format!("removing empty store root {}", store_root.display()))?;
    }

    Ok(json!({
        "ok": true,
        "dry_run": false,
        "existed": true,
        "target_path": store_root,
        "branch": Value::Null,
        "kept_active_seed": kept_active_seed,
        "entries": entries,
        "skipped_unrecognized": skipped_unrecognized,
        "files_to_remove": files_to_remove,
        "bytes_to_free": bytes_to_free,
        "removed_files": files_to_remove,
        "bytes_freed": bytes_to_free,
        "warnings": warnings,
    }))
}

pub fn execute_clean_store(req: &CleanStoreRequest) -> Result<Value> {
    execute_clean_store_with_lock_dir(req, &default_branch_sim_lock_dir())
}

pub(super) fn execute_clean_store_with_lock_dir(
    req: &CleanStoreRequest,
    lock_dir: &Path,
) -> Result<Value> {
    let udid = match req.udid.as_deref() {
        Some(u) => Some(validate_explicit_sim_udid(u)?.to_string()),
        None => None,
    };
    let bundle_id = match req.bundle_id.as_deref() {
        Some(b) => Some(validate_sim_bundle_id(b)?.to_string()),
        None => None,
    };
    let branch = match req.branch.as_deref() {
        Some(b) => {
            BranchSandboxManager::validate_branch_id(b)?;
            Some(b.to_string())
        }
        None => None,
    };

    if req.store.is_none() && bundle_id.is_some() && udid.is_none() {
        bail!("--bundle-id requires --udid when --store is not specified");
    }

    let default_cache_base = xcloom_core::cache_root::home_state_dir().join("branch-sim-stores");

    if let Some(ref explicit_store) = req.store {
        return clean_single_marked_store(
            explicit_store,
            branch.as_deref(),
            req.dry_run,
            req.discard_baseline,
            lock_dir,
        );
    }

    if let (Some(u), Some(b)) = (udid.as_deref(), bundle_id.as_deref()) {
        let store_dir = default_cache_base.join(u).join(b);
        return clean_single_marked_store(
            &store_dir,
            branch.as_deref(),
            req.dry_run,
            req.discard_baseline,
            lock_dir,
        );
    }

    if branch.is_some() {
        bail!("--branch requires either --store <dir> or both --udid <UUID> and --bundle-id <ID>");
    }

    // Multi-store default cache cleanup (`--udid <UUID>` or entire `~/.cache/xcloom/branch-sim-stores`).
    let scope_dir = match udid.as_deref() {
        Some(u) => default_cache_base.join(u),
        None => default_cache_base,
    };
    validate_safe_cleanup_path(&scope_dir)?;
    if !scope_dir.exists() {
        return Ok(json!({
            "ok": true,
            "dry_run": req.dry_run,
            "existed": false,
            "target_path": scope_dir,
            "branch": Value::Null,
            "entries": [],
            "skipped_unrecognized": [],
            "files_to_remove": 0,
            "bytes_to_free": 0,
            "removed_files": 0,
            "bytes_freed": 0,
            "warnings": [],
        }));
    }

    let mut store_candidates = Vec::new();
    let mut skipped_unrecognized = Vec::new();
    if udid.is_some() {
        for entry in fs::read_dir(&scope_dir)? {
            let p = entry?.path();
            if p.join(STORE_MARKER_FILENAME).is_file() {
                store_candidates.push(p);
            } else {
                skipped_unrecognized.push(p);
            }
        }
    } else {
        for udid_entry in fs::read_dir(&scope_dir)? {
            let up = udid_entry?.path();
            if !up.is_dir() || fs::symlink_metadata(&up)?.file_type().is_symlink() {
                skipped_unrecognized.push(up);
                continue;
            }
            for app_entry in fs::read_dir(&up)? {
                let ap = app_entry?.path();
                if ap.join(STORE_MARKER_FILENAME).is_file() {
                    store_candidates.push(ap);
                } else {
                    skipped_unrecognized.push(ap);
                }
            }
        }
    }
    store_candidates.sort();

    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    let mut files_to_remove = 0usize;
    let mut bytes_to_free = 0u64;
    let mut removed_files = 0usize;
    let mut bytes_freed = 0u64;

    for cand in store_candidates {
        let rep =
            clean_single_marked_store(&cand, None, req.dry_run, req.discard_baseline, lock_dir)?;
        files_to_remove += rep["files_to_remove"].as_u64().unwrap_or(0) as usize;
        bytes_to_free += rep["bytes_to_free"].as_u64().unwrap_or(0);
        removed_files += rep["removed_files"].as_u64().unwrap_or(0) as usize;
        bytes_freed += rep["bytes_freed"].as_u64().unwrap_or(0);
        if let Some(arr) = rep["entries"].as_array() {
            entries.extend(arr.iter().cloned());
        }
        if let Some(arr) = rep["skipped_unrecognized"].as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    skipped_unrecognized.push(PathBuf::from(s));
                }
            }
        }
        if let Some(arr) = rep["warnings"].as_array() {
            for w in arr {
                if let Some(s) = w.as_str() {
                    warnings.push(s.to_string());
                }
            }
        }
    }

    Ok(json!({
        "ok": true,
        "dry_run": req.dry_run,
        "existed": true,
        "target_path": scope_dir,
        "branch": Value::Null,
        "entries": entries,
        "skipped_unrecognized": skipped_unrecognized,
        "files_to_remove": files_to_remove,
        "bytes_to_free": bytes_to_free,
        "removed_files": removed_files,
        "bytes_freed": bytes_freed,
        "warnings": warnings,
    }))
}
