//! Confined worktree filesystem operations, git diff/apply, and SwiftUI screen discovery.

use super::types::*;
use super::{ForkBase, SKIPPED_TOP_DIRS};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::sha256_hex;

pub fn validate_node_id(node_id: &str) -> Result<()> {
    if node_id.is_empty() || node_id.len() > 64 {
        bail!("invalid node id length");
    }
    if !node_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("invalid characters in node id '{node_id}'");
    }
    Ok(())
}

pub(super) fn ensure_not_symlink(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!("symlink escape rejected at '{}'", path.display());
    }
    Ok(())
}

pub(super) fn ensure_dir_not_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("symlink escape rejected at '{}'", path.display());
            }
            if !meta.is_dir() {
                bail!("expected directory at '{}'", path.display());
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

pub(super) fn ensure_optional_dir_confined(path: &Path, canon_repo_root: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("symlink escape rejected at '{}'", path.display());
        }
        if !meta.is_dir() {
            bail!("expected directory at '{}'", path.display());
        }
        let canon = fs::canonicalize(path)?;
        if !canon.starts_with(canon_repo_root) {
            bail!(
                "escaped worktree confinement at '{}' (outside {})",
                path.display(),
                canon_repo_root.display()
            );
        }
    }
    Ok(())
}

pub(super) fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

pub(super) fn read_and_sanitize_graph(
    graph_path: &Path,
    canon_root: &Path,
    nodes_dir: &Path,
    worktrees_dir: &Path,
) -> Result<CanvasGraph> {
    ensure_not_symlink(graph_path)?;
    let raw = fs::read(graph_path).with_context(|| format!("reading {}", graph_path.display()))?;
    let mut graph: CanvasGraph = serde_json::from_slice(&raw)
        .with_context(|| format!("parsing {}", graph_path.display()))?;
    sanitize_and_reanchor_loaded_graph(&mut graph, canon_root, nodes_dir, worktrees_dir)?;
    Ok(graph)
}

/// Write `graph` through a unique temporary file and atomically rename it over `graph_path`.
pub(super) fn write_graph_atomically(
    canvas_dir: &Path,
    graph_path: &Path,
    graph: &CanvasGraph,
) -> Result<()> {
    ensure_dir_not_symlink(canvas_dir)?;
    ensure_not_symlink(graph_path)?;
    let short = Uuid::new_v4().simple().to_string();
    let tmp_path = canvas_dir.join(format!(
        "canvas_graph.json.{}.{}.tmp",
        std::process::id(),
        &short[..12]
    ));
    let json = serde_json::to_vec_pretty(graph)?;
    let write_res = (|| -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("creating {}", tmp_path.display()))?;
        std::io::Write::write_all(&mut f, &json)?;
        xcloom_core::fs_safe::sync_to_disk(&f)?;
        fs::rename(&tmp_path, graph_path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

pub(super) fn sanitize_and_reanchor_loaded_graph(
    graph: &mut CanvasGraph,
    canon_root: &Path,
    nodes_dir: &Path,
    worktrees_dir: &Path,
) -> Result<()> {
    validate_node_id(&graph.root_node_id)?;
    graph.repo_root = canon_root.to_path_buf();

    let mut seen_ids = BTreeSet::new();
    let mut found_root = false;
    let root_id = graph.root_node_id.clone();

    for node in &mut graph.nodes {
        validate_node_id(&node.id)?;
        if !seen_ids.insert(node.id.clone()) {
            bail!("duplicate node id '{}' in canvas_graph.json", node.id);
        }
        if let Some(ref pid) = node.parent_id {
            validate_node_id(pid)?;
        }

        if node.id == root_id {
            found_root = true;
            node.worktree_dir = canon_root.to_path_buf();
        } else {
            let expected_wt = worktrees_dir.join(&node.id);
            ensure_optional_dir_confined(&expected_wt, canon_root)?;
            node.worktree_dir = expected_wt;
        }

        let node_dir = nodes_dir.join(&node.id);
        ensure_dir_not_symlink(&node_dir)?;
        let expected_cont = node_dir.join("container");
        ensure_optional_dir_confined(&expected_cont, canon_root)?;
        node.container_dir = Some(expected_cont);

        let expected_png = node_dir.join("frame.png");
        ensure_not_symlink(&expected_png)?;
        node.frame_png_path = expected_png;

        let expected_tree = node_dir.join("tree.json");
        ensure_not_symlink(&expected_tree)?;
        node.tree_json_path = Some(expected_tree);
    }

    if !found_root {
        bail!("missing root node '{}' in canvas_graph.json", root_id);
    }
    if let Some(ref sel) = graph.active_selected_id
        && !seen_ids.contains(sel)
    {
        graph.active_selected_id = Some(root_id);
    }
    Ok(())
}

pub(super) fn sanitize_branch_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '/' {
            out.push(ch.to_ascii_lowercase());
        } else if (ch.is_whitespace() || ch == '·')
            && !out.ends_with('-')
            && !out.ends_with('/')
            && !out.is_empty()
        {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '/').to_string();
    if trimmed.is_empty() {
        "winner".to_string()
    } else {
        trimmed
    }
}

pub(super) fn should_skip_entry_name(name: &str) -> bool {
    SKIPPED_TOP_DIRS.contains(&name)
}

pub(super) fn is_git_repo(dir: &Path) -> bool {
    dir.join(".git").exists()
}

pub(super) fn git_has_head_commit(repo_dir: &Path) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Create the isolated worktree for a fork of `src_worktree` and return the fork base it starts from.
///
/// Inside a committed git repository: `git worktree add --detach` at `src_worktree`'s `HEAD`,
/// then overlay the parent's uncommitted (dirty + untracked, non-ignored) files. Ignored files
/// (`.env`, `Secrets.xcconfig`, ...) are never copied. Elsewhere: APFS `clonefile(2)` /
/// recursive copy of the tree (skipping `.xcloom`, `.git`, `target`, `.build`, `DerivedData`).
pub(super) fn create_isolated_cow_worktree(
    repo_root: &Path,
    src_worktree: &Path,
    dst_worktree: &Path,
) -> Result<ForkBase> {
    if dst_worktree.exists() {
        fs::remove_dir_all(dst_worktree)?;
    }
    if let Some(parent) = dst_worktree.parent() {
        fs::create_dir_all(parent)?;
    }

    if is_git_repo(repo_root) && git_has_head_commit(repo_root) {
        let base_commit = git_head_sha(src_worktree).or_else(|| git_head_sha(repo_root));
        if let Some(commit) = base_commit {
            let wt_out = Command::new("git")
                .arg("-C")
                .arg(repo_root)
                .args(["worktree", "add", "--detach"])
                .arg(dst_worktree)
                .arg(&commit)
                .output()
                .context("running git worktree add")?;
            if !wt_out.status.success() {
                bail!(
                    "git worktree add failed: {}",
                    String::from_utf8_lossy(&wt_out.stderr).trim()
                );
            }
            let overlay = overlay_dirty_git_files(src_worktree, dst_worktree)?;
            return Ok(ForkBase::Git { commit, overlay });
        }
    }

    fs::create_dir_all(dst_worktree)?;
    clone_filtered_tree(src_worktree, dst_worktree)?;
    Ok(ForkBase::Snapshot {
        files: content_fingerprint(dst_worktree),
    })
}

pub(super) fn git_head_sha(dir: &Path) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Remove a node worktree (deregistering it from git first when applicable).
pub(super) fn remove_worktree_dir(repo_root: &Path, worktree: &Path) {
    if is_git_repo(repo_root) {
        let _ = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["worktree", "remove", "--force"])
            .arg(worktree)
            .output();
    }
    if worktree.exists() {
        let _ = fs::remove_dir_all(worktree);
    }
    if is_git_repo(repo_root) {
        let _ = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["worktree", "prune"])
            .output();
    }
}

pub(super) fn clone_filtered_tree(src_dir: &Path, dst_dir: &Path) -> Result<()> {
    for entry in fs::read_dir(src_dir).with_context(|| format!("reading {}", src_dir.display()))? {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if should_skip_entry_name(name_str) {
            continue;
        }
        let src_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&src_path) else {
            continue;
        };
        if !meta.file_type().is_file() && !meta.file_type().is_dir() {
            if !meta.file_type().is_symlink() {
                eprintln!(
                    "xcloom canvas: skipping non-regular special file during worktree clone: {}",
                    src_path.display()
                );
            }
            continue;
        }
        let dst_path = dst_dir.join(&fname);
        clone_or_copy_entry(&src_path, &dst_path)?;
    }
    Ok(())
}

/// Overlay `src_worktree`'s uncommitted changes onto `dst_worktree`, returning the overlaid
/// paths with the SHA-256 of their content (`None` = deleted).
pub(super) fn overlay_dirty_git_files(
    src_worktree: &Path,
    dst_worktree: &Path,
) -> Result<BTreeMap<String, Option<String>>> {
    let mut overlay = BTreeMap::new();
    let out = Command::new("git")
        .arg("-C")
        .arg(src_worktree)
        .args(["status", "--porcelain", "-uall", "-z"])
        .output()
        .context("running git status")?;
    if !out.status.success() {
        bail!(
            "git status failed in {}: {}",
            src_worktree.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let mut entries = out.stdout.split(|&b| b == 0).peekable();
    while let Some(rec) = entries.next() {
        if rec.len() < 4 {
            continue;
        }
        let status_xy = &rec[0..2];
        let rel_bytes = &rec[3..];
        let mut paths: Vec<(&[u8], bool)> = vec![(rel_bytes, false)];
        // Rename/copy entries emit an extra origin path record; a renamed origin is gone.
        if (status_xy[0] == b'R' || status_xy[0] == b'C')
            && let Some(origin) = entries.next()
            && status_xy[0] == b'R'
        {
            paths.push((origin, true));
        }
        for (raw, origin_removed) in paths {
            let Ok(rel_str) = std::str::from_utf8(raw) else {
                continue;
            };
            if rel_str
                .split('/')
                .next()
                .is_some_and(should_skip_entry_name)
            {
                continue;
            }
            let Ok(src_file) = resolve_confined_worktree_path(src_worktree, rel_str, false) else {
                continue;
            };
            let Ok(dst_file) = resolve_confined_worktree_path(dst_worktree, rel_str, true) else {
                continue;
            };
            let deleted = origin_removed
                || status_xy[0] == b'D'
                || status_xy[1] == b'D'
                || !src_file.exists();
            if deleted {
                let _ = fs::remove_file(&dst_file);
                overlay.insert(rel_str.to_string(), None);
            } else if let Ok(meta) = fs::symlink_metadata(&src_file)
                && !meta.file_type().is_symlink()
                && meta.is_file()
            {
                clone_or_copy_entry(&src_file, &dst_file)?;
                let bytes = fs::read(&dst_file)?;
                overlay.insert(rel_str.to_string(), Some(sha256_hex(&bytes)));
            }
        }
    }
    Ok(overlay)
}

/// Validate and resolve a relative path strictly inside `worktree_dir`, rejecting `..`,
/// absolute/drive prefixes, NUL bytes, `.xcloom`/`.git` internal directories, and any symlink component.
pub fn resolve_confined_worktree_path(
    worktree_dir: &Path,
    rel_path: &str,
    create_parents: bool,
) -> Result<PathBuf> {
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.contains('\\')
        || rel_path.starts_with('/')
        || rel_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        bail!("unsafe relative path '{rel_path}'");
    }

    let canon_root = fs::canonicalize(worktree_dir)
        .with_context(|| format!("canonicalizing worktree {}", worktree_dir.display()))?;
    let parsed = Path::new(rel_path);
    let mut normal_parts: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in parsed.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if normal_parts.is_empty() && (s == ".xcloom" || s == ".velox" || s == ".git") {
                    bail!("access to internal '{s}' directory is forbidden");
                }
                normal_parts.push(seg);
            }
            Component::CurDir => {
                bail!("unsafe '.' component in relative path '{rel_path}'");
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("path traversal rejected in relative path '{rel_path}'");
            }
        }
    }
    if normal_parts.is_empty() {
        bail!("empty relative path");
    }

    let mut cur = canon_root.clone();
    for (idx, seg) in normal_parts.iter().enumerate() {
        cur.push(seg);
        let is_last = idx + 1 == normal_parts.len();
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!("symlink escape rejected at '{}'", cur.display());
                }
                if !is_last && !meta.is_dir() {
                    bail!("non-directory parent component in '{rel_path}'");
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !is_last && create_parents {
                    fs::create_dir_all(&cur)?;
                }
            }
            Err(e) => return Err(e.into()),
        }
    }

    if let Some(parent) = cur.parent()
        && parent.exists()
    {
        let canon_parent = fs::canonicalize(parent)?;
        if !canon_parent.starts_with(&canon_root) {
            bail!("resolved path escaped worktree confinement: '{rel_path}'");
        }
    }

    Ok(cur)
}

pub(super) fn collect_swift_files_confined(
    root: &Path,
    cur: &Path,
    out: &mut Vec<String>,
) -> Result<()> {
    if out.len() >= 10_000 {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(cur) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.file_type().is_file() && !meta.file_type().is_dir() {
            if !meta.file_type().is_symlink() {
                eprintln!(
                    "xcloom canvas: skipping non-regular special file during swift file scan: {}",
                    p.display()
                );
            }
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if should_skip_entry_name(fname) || fname.starts_with('.') {
            continue;
        }
        if meta.is_dir() {
            collect_swift_files_confined(root, &p, out)?;
        } else if meta.is_file()
            && p.extension().and_then(|s| s.to_str()) == Some("swift")
            && let Ok(rel) = p.strip_prefix(root)
        {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

pub(super) fn collect_git_untracked_rel_paths(worktree_dir: &Path) -> BTreeSet<String> {
    let mut untracked = BTreeSet::new();
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(worktree_dir)
        .args([
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
            ".",
            ":!.xcloom",
            ":!.velox",
        ])
        .output()
    else {
        return untracked;
    };
    if !out.status.success() {
        return untracked;
    }
    for raw in out.stdout.split(|b| *b == 0) {
        if raw.is_empty() {
            continue;
        }
        let Ok(rel_str) = std::str::from_utf8(raw) else {
            continue;
        };
        let rel = rel_str.replace('\\', "/");
        if rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == ".." || should_skip_entry_name(seg))
        {
            continue;
        }
        let full = worktree_dir.join(&rel);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        untracked.insert(rel);
    }
    untracked
}

pub(super) fn compute_git_diff_stat(worktree_dir: &Path) -> DiffStat {
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(worktree_dir)
        .args([
            "diff",
            "--numstat",
            "HEAD",
            "--",
            ".",
            ":!.xcloom",
            ":!.velox",
        ])
        .output()
    else {
        return DiffStat::clean();
    };
    if !out.status.success() {
        return DiffStat::clean();
    }
    let mut files = 0usize;
    let mut ins = 0usize;
    let mut del = 0usize;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(a), Some(d), Some(_path)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        files += 1;
        ins += a.parse::<usize>().unwrap_or(0);
        del += d.parse::<usize>().unwrap_or(0);
    }

    // Also include newly created untracked files inside the git worktree.
    for rel in collect_git_untracked_rel_paths(worktree_dir) {
        let full = worktree_dir.join(&rel);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        files += 1;
        if meta.len() <= 2 * 1024 * 1024 {
            ins += fs::read_to_string(&full)
                .map(|s| s.lines().count().max(1))
                .unwrap_or(1);
        } else {
            ins += 1;
        }
    }

    DiffStat::from_counts(files, ins, del)
}

pub(super) fn collect_text_snapshot(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, String>) -> Result<()> {
        if out.len() >= 5_000 {
            return Ok(());
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if should_skip_entry_name(name) {
                continue;
            }
            if meta.is_dir() {
                walk(base, &p, out)?;
            } else if meta.is_file()
                && meta.len() <= 2 * 1024 * 1024
                && let Ok(text) = fs::read_to_string(&p)
                && let Ok(rel) = p.strip_prefix(base)
            {
                out.insert(rel.to_string_lossy().replace('\\', "/"), text);
            }
        }
        Ok(())
    }
    walk(root, root, &mut map)?;
    Ok(map)
}

pub(super) fn compute_tree_diff_stat(base_dir: &Path, candidate_dir: &Path) -> Result<DiffStat> {
    let base_files = collect_text_snapshot(base_dir)?;
    let cand_files = collect_text_snapshot(candidate_dir)?;
    let mut files_changed = 0usize;
    let mut insertions = 0usize;
    let mut deletions = 0usize;

    for (path, cand_txt) in &cand_files {
        match base_files.get(path) {
            None => {
                files_changed += 1;
                insertions += cand_txt.lines().count().max(1);
            }
            Some(base_txt) if base_txt != cand_txt => {
                files_changed += 1;
                let b_lines: Vec<&str> = base_txt.lines().collect();
                let c_lines: Vec<&str> = cand_txt.lines().collect();
                let common_prefix = b_lines
                    .iter()
                    .zip(&c_lines)
                    .take_while(|(a, b)| a == b)
                    .count();
                let common_suffix = b_lines[common_prefix..]
                    .iter()
                    .rev()
                    .zip(c_lines[common_prefix..].iter().rev())
                    .take_while(|(a, b)| a == b)
                    .count();
                deletions += b_lines.len().saturating_sub(common_prefix + common_suffix);
                insertions += c_lines.len().saturating_sub(common_prefix + common_suffix);
            }
            _ => {}
        }
    }
    for path in base_files.keys() {
        if !cand_files.contains_key(path) {
            files_changed += 1;
            deletions += base_files[path].lines().count().max(1);
        }
    }
    Ok(DiffStat::from_counts(files_changed, insertions, deletions))
}

pub(super) fn format_unified_new_file_hunk(rel: &str, txt: &str) -> String {
    let lines: Vec<&str> = txt.lines().collect();
    let mut hunk =
        format!("diff --git a/{rel} b/{rel}\nnew file mode 100644\n--- /dev/null\n+++ b/{rel}\n");
    if !lines.is_empty() {
        hunk.push_str(&format!("@@ -0,0 +1,{} @@\n", lines.len()));
        for line in lines {
            hunk.push_str(&format!("+{line}\n"));
        }
    }
    hunk
}

pub(super) fn export_unified_diff(repo_root: &Path, node_worktree: &Path) -> Result<String> {
    if is_git_repo(node_worktree)
        && git_has_head_commit(node_worktree)
        && let Ok(out) = Command::new("git")
            .arg("-C")
            .arg(node_worktree)
            .args(["diff", "HEAD", "--", ".", ":!.xcloom", ":!.velox"])
            .output()
        && out.status.success()
    {
        let mut patch = String::from_utf8_lossy(&out.stdout).into_owned();
        for rel in collect_git_untracked_rel_paths(node_worktree) {
            let full = node_worktree.join(&rel);
            let Ok(meta) = fs::symlink_metadata(&full) else {
                continue;
            };
            if meta.len() <= 2 * 1024 * 1024
                && let Ok(txt) = fs::read_to_string(&full)
            {
                patch.push_str(&format_unified_new_file_hunk(&rel, &txt));
            }
        }
        return Ok(patch);
    }
    // Pure-Rust fallback unified diff against `repo_root` (covers added, modified, and deleted files)
    export_unified_diff_between_dirs(repo_root, node_worktree)
}

/// One change a node made relative to its lineage fork base.
pub(super) struct NodeChange {
    rel: String,
    /// New content in the node (`None` = deleted in the node).
    node_bytes: Option<Vec<u8>>,
    /// SHA-256 of the fork-base content (`None` = absent at the fork point).
    base_hash: Option<String>,
}

pub(super) fn read_regular_file(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing to follow symlink at '{}'", path.display())
        }
        Ok(meta) if meta.is_file() => Ok(Some(fs::read(path)?)),
        Ok(_) => bail!("expected a regular file at '{}'", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn git_null_list(dir: &Path, args: &[&str]) -> Result<Vec<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .with_context(|| format!("running git {args:?}"))?;
    if !out.status.success() {
        bail!(
            "git {args:?} failed in {}: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out
        .stdout
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok().map(str::to_string))
        .collect())
}

/// Content of `rel` in git commit `commit` (`None` when the path does not exist there).
pub(super) fn git_blob_at(dir: &Path, commit: &str, rel: &str) -> Option<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["cat-file", "blob", &format!("{commit}:{rel}")])
        .output()
        .ok()?;
    out.status.success().then_some(out.stdout)
}

/// Compute the node's real changes relative to its lineage fork base.
pub(super) fn collect_node_changes(node_wt: &Path, base: &ForkBase) -> Result<Vec<NodeChange>> {
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    match base {
        ForkBase::Git { commit, overlay } => {
            candidates.extend(git_null_list(
                node_wt,
                &[
                    "diff",
                    "--name-only",
                    "-z",
                    "--no-renames",
                    commit.as_str(),
                    "--",
                ],
            )?);
            candidates.extend(git_null_list(
                node_wt,
                &["ls-files", "--others", "--exclude-standard", "-z"],
            )?);
            candidates.extend(overlay.keys().cloned());
        }
        ForkBase::Snapshot { files } => {
            candidates.extend(walk_regular_files(node_wt));
            candidates.extend(files.keys().cloned());
        }
    }

    let mut changes = Vec::new();
    for rel in candidates {
        if rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            || rel.split('/').next().is_some_and(should_skip_entry_name)
        {
            continue;
        }
        let base_hash = match base {
            ForkBase::Git { commit, overlay } => match overlay.get(&rel) {
                Some(h) => h.clone(),
                None => git_blob_at(node_wt, commit, &rel).map(|b| sha256_hex(&b)),
            },
            ForkBase::Snapshot { files } => files.get(&rel).cloned(),
        };
        let node_path = node_wt.join(&rel);
        let node_bytes = match fs::symlink_metadata(&node_path) {
            Ok(m) if m.file_type().is_symlink() => {
                bail!("node worktree contains a symlink at '{rel}'; refusing to promote it into the repository root")
            }
            Ok(m) if m.is_dir() => continue,
            _ => read_regular_file(&node_path)?,
        };
        let node_hash = node_bytes.as_deref().map(sha256_hex);
        if node_hash == base_hash {
            continue;
        }
        changes.push(NodeChange {
            rel,
            node_bytes,
            base_hash,
        });
    }
    Ok(changes)
}

/// Paths tracked by the root repository's index (empty for non-git roots).
pub(super) fn git_tracked_set(repo_root: &Path, rels: &[&str]) -> Result<BTreeSet<String>> {
    if !is_git_repo(repo_root) || rels.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut args = vec!["ls-files", "-z", "--"];
    args.extend(rels.iter().copied());
    Ok(git_null_list(repo_root, &args)?.into_iter().collect())
}

/// Write the node's real changes (relative to its lineage fork base) into `repo_root`.
///
/// Three-way rules per changed path: apply when the root still holds the fork-base content,
/// skip when the root already equals the node, otherwise report a conflict. In git roots,
/// files that are untracked or ignored in the root are never modified or deleted. Files the
/// node did not change are never touched. All conflicts are reported before anything is written.
pub(super) fn apply_node_changes_to_root(
    node_wt: &Path,
    repo_root: &Path,
    base: &ForkBase,
) -> Result<Vec<String>> {
    let changes = collect_node_changes(node_wt, base)?;
    let rels: Vec<&str> = changes.iter().map(|c| c.rel.as_str()).collect();
    let tracked = git_tracked_set(repo_root, &rels)?;
    let root_is_git = is_git_repo(repo_root);

    let mut conflicts = Vec::new();
    let mut plan: Vec<&NodeChange> = Vec::new();
    for ch in &changes {
        let root_path = resolve_confined_worktree_path(repo_root, &ch.rel, false)?;
        let root_bytes = match read_regular_file(&root_path) {
            Ok(b) => b,
            Err(e) => {
                conflicts.push(format!("{} ({e:#})", ch.rel));
                continue;
            }
        };
        let root_hash = root_bytes.as_deref().map(sha256_hex);
        let node_hash = ch.node_bytes.as_deref().map(sha256_hex);
        if root_hash == node_hash {
            continue;
        }
        if root_hash != ch.base_hash {
            conflicts.push(format!(
                "{} (changed in both the repository root and the node since the fork)",
                ch.rel
            ));
            continue;
        }
        if root_is_git && root_bytes.is_some() && !tracked.contains(&ch.rel) {
            conflicts.push(format!(
                "{} (untracked or ignored in the repository root; refusing to modify or delete it)",
                ch.rel
            ));
            continue;
        }
        plan.push(ch);
    }
    if !conflicts.is_empty() {
        bail!(
            "promote --apply-to-root aborted with {} conflict(s); nothing was written:\n  {}\nResolve them (or apply winner.patch manually) and retry",
            conflicts.len(),
            conflicts.join("\n  ")
        );
    }

    let mut applied = Vec::with_capacity(plan.len());
    for ch in plan {
        match &ch.node_bytes {
            Some(bytes) => {
                let dst = resolve_confined_worktree_path(repo_root, &ch.rel, true)?;
                fs::write(&dst, bytes).with_context(|| format!("writing {}", ch.rel))?;
            }
            None => {
                let dst = resolve_confined_worktree_path(repo_root, &ch.rel, false)?;
                fs::remove_file(&dst).with_context(|| format!("deleting {}", ch.rel))?;
            }
        }
        applied.push(ch.rel.clone());
    }
    Ok(applied)
}

pub(super) fn posix_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

pub(super) fn export_unified_diff_between_dirs(dir_a: &Path, dir_b: &Path) -> Result<String> {
    let base_files = collect_text_snapshot(dir_a)?;
    let cand_files = collect_text_snapshot(dir_b)?;
    let all_keys: BTreeSet<&String> = base_files.keys().chain(cand_files.keys()).collect();
    let mut patch = String::new();
    for rel in all_keys {
        match (base_files.get(rel), cand_files.get(rel)) {
            (None, Some(b_txt)) => {
                patch.push_str(&format_unified_new_file_hunk(rel, b_txt));
            }
            (Some(a_txt), None) => {
                let a_lines: Vec<&str> = a_txt.lines().collect();
                patch.push_str(&format!(
                    "diff --git a/{rel} b/{rel}\ndeleted file mode 100644\n--- a/{rel}\n+++ /dev/null\n"
                ));
                if !a_lines.is_empty() {
                    patch.push_str(&format!("@@ -1,{} +0,0 @@\n", a_lines.len()));
                    for line in a_lines {
                        patch.push_str(&format!("-{line}\n"));
                    }
                }
            }
            (Some(a_txt), Some(b_txt)) if a_txt != b_txt => {
                let a_lines: Vec<&str> = a_txt.lines().collect();
                let b_lines: Vec<&str> = b_txt.lines().collect();
                patch.push_str(&format!(
                    "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -{},{} +{},{} @@\n",
                    usize::from(!a_lines.is_empty()),
                    a_lines.len(),
                    usize::from(!b_lines.is_empty()),
                    b_lines.len()
                ));
                for line in a_lines {
                    patch.push_str(&format!("-{line}\n"));
                }
                for line in b_lines {
                    patch.push_str(&format!("+{line}\n"));
                }
            }
            _ => {}
        }
    }
    Ok(patch)
}

/// Scan Swift source files inside `repo_root` (ignoring build/git/canvas dirs and symlinks)
/// for `#Preview`, `PreviewProvider`, `TabView` / `NavigationStack` screens, deep-link schemes,
/// and `*Screen.swift` / `*View.swift` SwiftUI views.
pub fn discover_app_screens(repo_root: impl AsRef<Path>) -> Result<Vec<DiscoveredAppScreen>> {
    let root = repo_root.as_ref();
    let mut rel_swift = Vec::new();
    collect_swift_files_confined(root, root, &mut rel_swift)?;
    rel_swift.sort();

    // First pass: detect any deep-link URL scheme (e.g. `"myapp://checkout"`) across the repo.
    let mut repo_scheme: Option<String> = None;
    for rel in &rel_swift {
        let Ok(txt) = fs::read_to_string(root.join(rel)) else {
            continue;
        };
        if let Some(url) = extract_deep_link_literal(&txt) {
            repo_scheme = Some(url);
            break;
        }
    }

    let mut screens: Vec<DiscoveredAppScreen> = Vec::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();

    for rel in rel_swift {
        let full = root.join(&rel);
        let Ok(txt) = fs::read_to_string(&full) else {
            continue;
        };
        let file_deep_link = extract_deep_link_literal(&txt).or_else(|| repo_scheme.clone());
        let file_stem = Path::new(&rel)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Screen");

        for (idx, raw_line) in txt.lines().enumerate() {
            let line_no = (idx + 1) as u32;
            let line = raw_line.trim();

            // 1. `#Preview` or `#Preview("...")`
            if let Some(after) = line.strip_prefix("#Preview") {
                let preview_name = extract_quoted_string(after)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| file_stem.to_string());
                if seen_names.insert(preview_name.clone()) {
                    screens.push(DiscoveredAppScreen {
                        name: preview_name,
                        kind: "preview".to_string(),
                        rel_path: rel.clone(),
                        line: line_no,
                        deep_link_url: file_deep_link.clone(),
                    });
                }
                continue;
            }

            // 2. `struct Foo_Previews: PreviewProvider`
            if line.contains("PreviewProvider")
                && line.contains("struct ")
                && let Some(sname) = extract_swift_struct_name(line)
            {
                let clean_name = sname
                    .strip_suffix("_Previews")
                    .or_else(|| sname.strip_suffix("Previews"))
                    .unwrap_or(&sname)
                    .to_string();
                if seen_names.insert(clean_name.clone()) {
                    screens.push(DiscoveredAppScreen {
                        name: clean_name,
                        kind: "preview_provider".to_string(),
                        rel_path: rel.clone(),
                        line: line_no,
                        deep_link_url: file_deep_link.clone(),
                    });
                }
                continue;
            }

            // 3. `struct FooScreen: View` / `struct FooView: View` / `TabView` / `NavigationStack`
            if line.contains("struct ")
                && line.contains("View")
                && !line.contains("PreviewProvider")
                && let Some(sname) = extract_swift_struct_name(line)
            {
                let has_nav =
                    txt.contains("NavigationStack") || txt.contains("NavigationSplitView");
                let has_tabs = txt.contains("TabView") || txt.contains(".tabItem");
                let is_screen_file = file_stem.ends_with("Screen")
                    || file_stem.ends_with("Page")
                    || file_stem.ends_with("View");
                if (has_nav || has_tabs || is_screen_file) && seen_names.insert(sname.clone()) {
                    let kind = if has_tabs {
                        "tab"
                    } else if has_nav || sname.ends_with("Screen") {
                        "navigation_screen"
                    } else {
                        "view"
                    };
                    screens.push(DiscoveredAppScreen {
                        name: sname,
                        kind: kind.to_string(),
                        rel_path: rel.clone(),
                        line: line_no,
                        deep_link_url: file_deep_link.clone(),
                    });
                }
            }
        }
    }

    Ok(screens)
}

pub(super) fn extract_quoted_string(s: &str) -> Option<String> {
    let start = s.find('"')? + 1;
    let end = s[start..].find('"')?;
    Some(s[start..start + end].to_string())
}

pub(super) fn extract_swift_struct_name(line: &str) -> Option<String> {
    let idx = line.find("struct ")?;
    let rest = line[idx + 7..].trim_start();
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

pub(super) fn extract_deep_link_literal(txt: &str) -> Option<String> {
    for part in txt.split('"') {
        if let Some((scheme, rest)) = part.split_once("://")
            && !scheme.is_empty()
            && !matches!(scheme, "http" | "https" | "file" | "ws" | "wss")
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '+')
            && !rest.is_empty()
            && rest.len() < 120
            && !rest.chars().any(char::is_whitespace)
        {
            return Some(part.to_string());
        }
    }
    None
}
