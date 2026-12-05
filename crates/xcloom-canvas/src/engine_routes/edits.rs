use super::http::{
    map_confined_path_error, read_file_nofollow_bounded, workspace_roots, EngineError,
};
use super::{sandbox_lock_for_canvas, MAX_SEED_COPY_DEPTH, STAGE_NONCE};
use crate::dag::resolve_confined_worktree_path;
use crate::server::{ApiResult, CanvasServerState};
use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use xcloom_branches::BranchSandboxManager;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SandboxInitRequest {
    #[serde(default)]
    pub seed_source_rel: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxInitResponse {
    pub ok: bool,
    pub seed_initialized: bool,
    pub files_copied: usize,
    pub symlinks_preserved: usize,
    pub branches: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SandboxBranchRequest {
    pub branch_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxBranchResponse {
    pub ok: bool,
    pub branch_id: String,
    pub sandbox_rel_path: String,
    pub reused_existing: bool,
    pub used_apfs_clonefile: bool,
    pub elapsed_micros: u128,
    pub branches: Vec<String>,
}

fn branch_sandbox_paths(canvas_dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let base = canvas_dir.join("branch-sandboxes");
    let seed = base.join("seed");
    let branches = base.join("branches");
    (base, seed, branches)
}

fn next_staging_path(base: &Path, kind: &str) -> PathBuf {
    let n = STAGE_NONCE.fetch_add(1, Ordering::Relaxed);
    base.join(format!(".xcloom-{kind}-{}-{n}", std::process::id()))
}

/// Validate that a relative symlink inside `canon_src_root` resolves strictly within `canon_src_root`.
/// Preserves valid internal relative symlinks (for example `Versions/Current -> A` or Pods headers)
/// and rejects absolute symlinks or relative symlinks that traverse outside the seed root.
fn validate_seed_symlink(
    canon_src_root: &Path,
    entry_path: &Path,
    link_target: &Path,
) -> Result<(), EngineError> {
    if link_target.as_os_str().is_empty() {
        return Err(EngineError::Forbidden(format!(
            "symlink escape: empty symlink target at '{}'",
            entry_path.display()
        )));
    }
    if link_target.is_absolute() {
        return Err(EngineError::Forbidden(format!(
            "symlink escape: absolute symlink '{}' -> '{}' is disallowed",
            entry_path.display(),
            link_target.display()
        )));
    }

    let rel_entry = entry_path.strip_prefix(canon_src_root).map_err(|_| {
        EngineError::Forbidden(format!(
            "symlink escape: '{}' is outside seed root",
            entry_path.display()
        ))
    })?;

    let mut stack: Vec<OsString> = Vec::new();
    if let Some(parent) = rel_entry.parent() {
        for comp in parent.components() {
            match comp {
                Component::Normal(seg) => stack.push(seg.to_os_string()),
                Component::CurDir => {}
                _ => {
                    return Err(EngineError::Forbidden(format!(
                        "symlink escape: invalid parent component for '{}'",
                        entry_path.display()
                    )));
                }
            }
        }
    }

    for comp in link_target.components() {
        match comp {
            Component::Normal(seg) => stack.push(seg.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(EngineError::Forbidden(format!(
                        "symlink escape: relative symlink '{}' -> '{}' leaves seed root",
                        entry_path.display(),
                        link_target.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(EngineError::Forbidden(format!(
                    "symlink escape: rooted symlink '{}' -> '{}' is disallowed",
                    entry_path.display(),
                    link_target.display()
                )));
            }
        }
    }

    // If the link target exists (or resolves through chained links), verify canonical confinement too.
    match fs::canonicalize(entry_path) {
        Ok(canon_target) => {
            if !canon_target.starts_with(canon_src_root) {
                return Err(EngineError::Forbidden(format!(
                    "symlink escape: symlink '{}' resolves outside seed root",
                    entry_path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Dangling relative symlink whose lexical target remains strictly inside canon_src_root.
            // Check every existing ancestor of the lexical target to block chained escapes.
            let mut probe = canon_src_root.to_path_buf();
            for seg in &stack {
                probe.push(seg);
                if probe.exists() {
                    let canon_probe = fs::canonicalize(&probe).map_err(|err| {
                        EngineError::Forbidden(format!(
                            "symlink escape: cannot verify target ancestor '{}': {err}",
                            probe.display()
                        ))
                    })?;
                    if !canon_probe.starts_with(canon_src_root) {
                        return Err(EngineError::Forbidden(format!(
                            "symlink escape: symlink '{}' traverses outside seed root",
                            entry_path.display()
                        )));
                    }
                }
            }
        }
        Err(e) => {
            return Err(EngineError::Forbidden(format!(
                "symlink escape: refusing unreadable/cyclic symlink '{}': {e}",
                entry_path.display()
            )));
        }
    }

    Ok(())
}

#[derive(Default)]
struct SeedCopyStats {
    files_copied: usize,
    symlinks_preserved: usize,
}

fn copy_seed_tree_confined(
    canon_src_root: &Path,
    src_dir: &Path,
    dst_dir: &Path,
    depth: usize,
    stats: &mut SeedCopyStats,
) -> Result<(), EngineError> {
    if depth > MAX_SEED_COPY_DEPTH {
        return Err(EngineError::BadRequest(format!(
            "seed directory nesting exceeded maximum depth of {MAX_SEED_COPY_DEPTH}"
        )));
    }
    fs::create_dir_all(dst_dir).map_err(|e| {
        EngineError::Internal(format!("creating staging dir '{}': {e}", dst_dir.display()))
    })?;

    let mut entries: Vec<_> = fs::read_dir(src_dir)
        .map_err(|e| {
            EngineError::Internal(format!("reading seed dir '{}': {e}", src_dir.display()))
        })?
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| {
            EngineError::Internal(format!("iterating seed dir '{}': {e}", src_dir.display()))
        })?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        let src_entry = entry.path();
        let dst_entry = dst_dir.join(&name);
        let meta = fs::symlink_metadata(&src_entry)
            .map_err(|e| EngineError::Internal(format!("stat '{}': {e}", src_entry.display())))?;
        let ft = meta.file_type();

        if ft.is_symlink() {
            let link_target = fs::read_link(&src_entry).map_err(|e| {
                EngineError::Internal(format!("read_link '{}': {e}", src_entry.display()))
            })?;
            validate_seed_symlink(canon_src_root, &src_entry, &link_target)?;
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&link_target, &dst_entry).map_err(|e| {
                    EngineError::Internal(format!(
                        "creating staged symlink '{}': {e}",
                        dst_entry.display()
                    ))
                })?;
                stats.symlinks_preserved += 1;
            }
            #[cfg(not(unix))]
            {
                let canon_target = fs::canonicalize(&src_entry).map_err(|e| {
                    EngineError::Forbidden(format!(
                        "symlink '{}' cannot be copied on non-Unix host: {e}",
                        src_entry.display()
                    ))
                })?;
                if !canon_target.starts_with(canon_src_root) {
                    return Err(EngineError::Forbidden(
                        "symlink escape outside seed root".into(),
                    ));
                }
                if canon_target.is_file() {
                    fs::copy(&canon_target, &dst_entry).map_err(|e| {
                        EngineError::Internal(format!("copying '{}': {e}", dst_entry.display()))
                    })?;
                    stats.files_copied += 1;
                }
            }
        } else if ft.is_dir() {
            copy_seed_tree_confined(canon_src_root, &src_entry, &dst_entry, depth + 1, stats)?;
        } else if ft.is_file() {
            // Open with O_NOFOLLOW + fstat to close TOCTOU between symlink_metadata and read.
            let bytes = read_file_nofollow_bounded(&src_entry, 64 * 1024 * 1024)?;
            fs::write(&dst_entry, &bytes).map_err(|e| {
                EngineError::Internal(format!(
                    "writing staged file '{}': {e}",
                    dst_entry.display()
                ))
            })?;
            let _ = fs::set_permissions(&dst_entry, meta.permissions());
            stats.files_copied += 1;
        } else {
            return Err(EngineError::Forbidden(format!(
                "refusing to copy special file in seed: '{}'",
                src_entry.display()
            )));
        }
    }

    Ok(())
}

/// Atomically replace `seed_dir` with `staging_dir`. If `seed_dir` already exists, moves it to a
/// backup path first and restores it if the swap fails.
fn atomic_swap_seed_dir(
    base: &Path,
    staging_dir: &Path,
    seed_dir: &Path,
) -> Result<(), EngineError> {
    let had_existing = seed_dir.exists() || seed_dir.symlink_metadata().is_ok();
    let backup_dir = next_staging_path(base, "seed-backup");

    if had_existing {
        fs::rename(seed_dir, &backup_dir).map_err(|e| {
            let _ = fs::remove_dir_all(staging_dir);
            EngineError::Internal(format!(
                "moving existing seed '{}' aside: {e}",
                seed_dir.display()
            ))
        })?;
    }

    if let Err(e) = fs::rename(staging_dir, seed_dir) {
        if had_existing {
            let _ = fs::rename(&backup_dir, seed_dir);
        }
        let _ = fs::remove_dir_all(staging_dir);
        return Err(EngineError::Internal(format!(
            "swapping staged seed into '{}': {e}",
            seed_dir.display()
        )));
    }

    if had_existing {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    Ok(())
}

pub(super) async fn handle_sandbox_init(
    State(state): State<CanvasServerState>,
    Json(req): Json<SandboxInitRequest>,
) -> ApiResult<Json<SandboxInitResponse>> {
    let (repo_root, canvas_dir) = workspace_roots(&state).await;
    let _sandbox_guard = sandbox_lock_for_canvas(&canvas_dir).lock_owned().await;

    let res = tokio::task::spawn_blocking(move || -> Result<SandboxInitResponse, EngineError> {
        let (base, seed_dir, branches_root) = branch_sandbox_paths(&canvas_dir);
        fs::create_dir_all(&base).map_err(|e| {
            EngineError::Internal(format!("creating sandbox base '{}': {e}", base.display()))
        })?;

        let staging_dir = next_staging_path(&base, "seed-stage");
        let mut stats = SeedCopyStats::default();

        if let Some(rel) = req
            .seed_source_rel
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let src_path = resolve_confined_worktree_path(&repo_root, rel, false)
                .map_err(map_confined_path_error)?;
            let src_meta = fs::symlink_metadata(&src_path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    EngineError::NotFound(format!("seed source directory not found: '{rel}'"))
                } else {
                    EngineError::Internal(format!("stat seed source '{rel}': {e}"))
                }
            })?;
            if src_meta.file_type().is_symlink() {
                return Err(EngineError::Forbidden(format!(
                    "symlink escape: seed source '{rel}' cannot be a symlink"
                )));
            }
            if !src_meta.is_dir() {
                return Err(EngineError::BadRequest(format!(
                    "seed source '{rel}' must be a directory"
                )));
            }
            let canon_src_root = fs::canonicalize(&src_path).map_err(|e| {
                EngineError::Internal(format!("canonicalizing seed source '{rel}': {e}"))
            })?;
            if let Err(err) = copy_seed_tree_confined(
                &canon_src_root,
                &canon_src_root,
                &staging_dir,
                0,
                &mut stats,
            ) {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }
        } else {
            fs::create_dir_all(&staging_dir).map_err(|e| {
                EngineError::Internal(format!(
                    "creating empty staging seed '{}': {e}",
                    staging_dir.display()
                ))
            })?;
        }

        #[cfg(test)]
        super::test_hooks::on_sandbox_init_in_flight(&canvas_dir);

        // Only after staging fully succeeds do we swap into `seed_dir`.
        atomic_swap_seed_dir(&base, &staging_dir, &seed_dir)?;

        let mgr = BranchSandboxManager::new(&seed_dir, &branches_root)
            .map_err(|e| EngineError::Internal(format!("initializing sandbox manager: {e:#}")))?;
        let branches = mgr
            .list_branches()
            .map_err(|e| EngineError::Internal(format!("listing branch sandboxes: {e:#}")))?;

        Ok(SandboxInitResponse {
            ok: true,
            seed_initialized: true,
            files_copied: stats.files_copied,
            symlinks_preserved: stats.symlinks_preserved,
            branches,
        })
    })
    .await
    .map_err(|e| EngineError::Internal(format!("sandbox init task failed: {e}")).into_api_error())?
    .map_err(EngineError::into_api_error)?;

    Ok(Json(res))
}

pub(super) async fn handle_sandbox_switch(
    State(state): State<CanvasServerState>,
    Json(req): Json<SandboxBranchRequest>,
) -> ApiResult<Json<SandboxBranchResponse>> {
    BranchSandboxManager::validate_branch_id(&req.branch_id)
        .map_err(|e| EngineError::BadRequest(format!("{e:#}")).into_api_error())?;

    let (_repo_root, canvas_dir) = workspace_roots(&state).await;
    let _sandbox_guard = sandbox_lock_for_canvas(&canvas_dir).lock_owned().await;
    let branch_id = req.branch_id;

    let res = tokio::task::spawn_blocking(move || -> Result<SandboxBranchResponse, EngineError> {
        #[cfg(test)]
        super::test_hooks::on_sandbox_switch_entered(&canvas_dir);

        let (_base, seed_dir, branches_root) = branch_sandbox_paths(&canvas_dir);
        if !seed_dir.is_dir() {
            return Err(EngineError::Conflict(
                "branch sandbox seed is not initialized; call POST /api/engines/branches/sandbox/init first".into(),
            ));
        }
        let mgr = BranchSandboxManager::new(&seed_dir, &branches_root)
            .map_err(|e| EngineError::Internal(format!("opening sandbox manager: {e:#}")))?;
        let provision = mgr
            .ensure_branch(&branch_id)
            .map_err(|e| EngineError::Internal(format!("switching branch sandbox: {e:#}")))?;
        let branches = mgr
            .list_branches()
            .map_err(|e| EngineError::Internal(format!("listing branch sandboxes: {e:#}")))?;

        Ok(SandboxBranchResponse {
            ok: true,
            branch_id: provision.branch_id,
            sandbox_rel_path: format!(".xcloom/canvas/branch-sandboxes/branches/{branch_id}"),
            reused_existing: provision.reused_existing,
            used_apfs_clonefile: provision.used_apfs_clonefile,
            elapsed_micros: provision.elapsed_micros,
            branches,
        })
    })
    .await
    .map_err(|e| EngineError::Internal(format!("sandbox switch task failed: {e}")).into_api_error())?
    .map_err(EngineError::into_api_error)?;

    Ok(Json(res))
}

pub(super) async fn handle_sandbox_reset(
    State(state): State<CanvasServerState>,
    Json(req): Json<SandboxBranchRequest>,
) -> ApiResult<Json<SandboxBranchResponse>> {
    BranchSandboxManager::validate_branch_id(&req.branch_id)
        .map_err(|e| EngineError::BadRequest(format!("{e:#}")).into_api_error())?;

    let (_repo_root, canvas_dir) = workspace_roots(&state).await;
    let _sandbox_guard = sandbox_lock_for_canvas(&canvas_dir).lock_owned().await;
    let branch_id = req.branch_id;

    let res = tokio::task::spawn_blocking(move || -> Result<SandboxBranchResponse, EngineError> {
        #[cfg(test)]
        super::test_hooks::on_sandbox_switch_entered(&canvas_dir);

        let (_base, seed_dir, branches_root) = branch_sandbox_paths(&canvas_dir);
        if !seed_dir.is_dir() {
            return Err(EngineError::Conflict(
                "branch sandbox seed is not initialized; call POST /api/engines/branches/sandbox/init first".into(),
            ));
        }
        let mgr = BranchSandboxManager::new(&seed_dir, &branches_root)
            .map_err(|e| EngineError::Internal(format!("opening sandbox manager: {e:#}")))?;
        let provision = mgr
            .reset_branch(&branch_id)
            .map_err(|e| EngineError::Internal(format!("resetting branch sandbox: {e:#}")))?;
        let branches = mgr
            .list_branches()
            .map_err(|e| EngineError::Internal(format!("listing branch sandboxes: {e:#}")))?;

        Ok(SandboxBranchResponse {
            ok: true,
            branch_id: provision.branch_id,
            sandbox_rel_path: format!(".xcloom/canvas/branch-sandboxes/branches/{branch_id}"),
            reused_existing: provision.reused_existing,
            used_apfs_clonefile: provision.used_apfs_clonefile,
            elapsed_micros: provision.elapsed_micros,
            branches,
        })
    })
    .await
    .map_err(|e| EngineError::Internal(format!("sandbox reset task failed: {e}")).into_api_error())?
    .map_err(EngineError::into_api_error)?;

    Ok(Json(res))
}
