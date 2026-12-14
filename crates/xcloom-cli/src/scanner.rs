use crate::output::CliError;
use anyhow::{bail, Result};
use ignore::WalkBuilder;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::XCLoomRepoConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub path: String,
    pub sha256: String,
    pub mode: u32,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SyncStatHint {
    pub(crate) mtime_ns: u128,
    pub(crate) size: u64,
    pub(crate) mode: u32,
    pub(crate) sha256: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ScannedRepoFile {
    pub(crate) entry: ManifestEntry,
    pub(crate) full_path: PathBuf,
    pub(crate) mtime_ns: u128,
    pub(crate) is_symlink: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ScannedRepoManifest {
    pub(crate) effective_ref: String,
    pub(crate) manifest: Vec<ManifestEntry>,
    pub(crate) sha_to_path: BTreeMap<String, PathBuf>,
    pub(crate) files: BTreeMap<String, ScannedRepoFile>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) hashed_files: usize,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) stat_cache_hits: usize,
}

pub(crate) fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedFileHash {
    mtime_ns: u128,
    size: u64,
    sha256: String,
}

/// The user's file-hash cache, or `None` under `cargo test`: tests scan throwaway temp repos, so
/// their hashes are of no later use, and in the user's cache they piled up as tens of thousands
/// of dead paths that every scan then read and rewrote.
fn hash_cache_path() -> Option<PathBuf> {
    if xcloom_core::config::is_cargo_test_process() {
        return None;
    }
    Some(xcloom_core::cache_root::home_state_dir().join("file-hashes-v3.json"))
}

fn load_hash_cache() -> HashMap<String, CachedFileHash> {
    if let Some(p) = hash_cache_path()
        && let Ok(txt) = fs::read_to_string(p)
        && let Ok(map) = serde_json::from_str(&txt)
    {
        return map;
    }
    HashMap::new()
}

static HASH_CACHE_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn atomic_hash_cache_tmp_path(target: &Path) -> PathBuf {
    let seq = HASH_CACHE_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nonce: u64 = rand::random();
    let stem = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file-hashes-v3.json");
    target.with_file_name(format!(
        ".{stem}.{}.{seq}.{nonce:08x}.tmp",
        std::process::id()
    ))
}

fn write_hash_cache_atomic(path: &Path, map: &HashMap<String, CachedFileHash>) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if map.len() > 80_000 {
        return;
    }
    if let Ok(bytes) = serde_json::to_vec(map) {
        let tmp = atomic_hash_cache_tmp_path(path);
        if fs::write(&tmp, bytes).is_ok() {
            if fs::rename(&tmp, path).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
}

fn save_hash_cache(map: &HashMap<String, CachedFileHash>) {
    if let Some(p) = hash_cache_path() {
        write_hash_cache_atomic(&p, map);
    }
}

pub fn git_metadata(repo_dir: &Path, git_ref: &str, vcfg: Option<&XCLoomRepoConfig>) -> Value {
    let fallback_name = vcfg
        .map(|c| c.name.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            repo_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("app")
        });
    let mut meta = json!({
        "repo_name": fallback_name,
        "branch": "",
        "commit_subject": "",
    });
    if tracked_work_tree(repo_dir).is_none() {
        return meta;
    }
    if let Some(b) = git_line(repo_dir, &["rev-parse", "--abbrev-ref", "HEAD"])
        && b != "HEAD"
    {
        meta["branch"] = json!(b);
    }
    // Same reading of `--ref` as `check_ref_is_head`: empty means HEAD, and a leading `-` is
    // never passed to git, where it would be an option (`--output=<file>` writes a file).
    let git_ref = match git_ref.trim() {
        "" => "HEAD",
        r => r,
    };
    if !git_ref.starts_with('-')
        && let Some(subject) = git_line(repo_dir, &["log", "-1", "--format=%s", git_ref, "--"])
    {
        let s: String = subject.trim().chars().take(120).collect();
        meta["commit_subject"] = json!(s);
    }
    meta
}

pub(crate) fn is_excluded_component(name: &str, skip_generated_xcodeproj: bool) -> bool {
    if skip_generated_xcodeproj && (name.ends_with(".xcodeproj") || name.ends_with(".xcworkspace"))
    {
        return true;
    }
    matches!(
        name,
        ".git"
            | ".build"
            | "DerivedData"
            | "xcuserdata"
            | ".swiftpm"
            | ".venv"
            | "node_modules"
            | ".dart_tool"
            | ".expo"
            | ".gradle"
            | "__pycache__"
            | ".DS_Store"
    ) || name.ends_with(".xcarchive")
        || name.ends_with(".xcresult")
        || name.ends_with(".dSYM")
        || name.ends_with(".xcuserstate")
}

fn is_excluded_rel_path(rel: &Path, skip_generated_xcodeproj: bool) -> bool {
    if rel.starts_with(".claude/worktrees")
        || rel.starts_with(".xcloom")
        || rel.starts_with(".velox")
    {
        return true;
    }
    rel.components()
        .any(|c| is_excluded_component(&c.as_os_str().to_string_lossy(), skip_generated_xcodeproj))
}

/// Which part of the git work tree a build reads from disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceScope {
    /// Only the `--repo` directory: what a remote build uploads.
    RepoDir,
    /// The whole work tree: a local build also reads local packages outside `--repo`
    /// (`../` paths under the workspace root, which defaults to the git root).
    WorkTree,
}

/// The git work tree holding a directory that the repository tracks.
struct TrackedWorkTree {
    /// `HEAD` commit, full hex.
    head: String,
    /// The work tree root, as git resolves it.
    top: PathBuf,
    /// The directory's path inside the work tree with a trailing `/` (`""` at the root).
    prefix: String,
}

/// At most this many dirty paths are named in a `dirty_working_tree` error.
const DIRTY_PATHS_SHOWN: usize = 5;

fn git_stdout(dir: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .ok()?;
    out.status.success().then_some(out.stdout)
}

/// Fast path: when neither `GIT_DIR` nor `GIT_WORK_TREE` is set and no ancestor of `dir` has a
/// `.git` file or directory, git cannot find a work tree; skip spawning `git rev-parse`.
fn may_be_in_git_repo(dir: &Path) -> bool {
    if std::env::var_os("GIT_DIR").is_some() || std::env::var_os("GIT_WORK_TREE").is_some() {
        return true;
    }
    dir.ancestors().any(|anc| anc.join(".git").exists())
}

/// The output without its line ending; other whitespace is kept, since a directory name may
/// begin or end with a space.
fn git_line(dir: &Path, args: &[&str]) -> Option<String> {
    git_stdout(dir, args).map(|o| {
        String::from_utf8_lossy(&o)
            .trim_end_matches(['\r', '\n'])
            .to_string()
    })
}

/// Finds the work tree around `repo_real` and its `HEAD`. `None` for a gitless directory, a
/// repository without commits, and a subdirectory that `HEAD` does not contain (an untracked or
/// ignored folder inside some enclosing repository, such as a home directory kept in git):
/// those builds get content-hash `tree-*` refs and no cleanliness check.
fn tracked_work_tree(repo_real: &Path) -> Option<TrackedWorkTree> {
    if !may_be_in_git_repo(repo_real) {
        return None;
    }
    // A bare repository, an unborn repository, or a path inside `.git/` fails or reports `false`
    // here; querying work-tree info and `HEAD^{commit}` in one invocation avoids an extra fork.
    let out = git_stdout(
        repo_real,
        &[
            "rev-parse",
            "--is-inside-work-tree",
            "--show-toplevel",
            "--show-prefix",
            "HEAD^{commit}",
        ],
    )?;
    let out = String::from_utf8_lossy(&out);
    let mut lines = out.split('\n');
    if lines.next() != Some("true") {
        return None;
    }
    let top = PathBuf::from(lines.next()?);
    let prefix = lines.next()?.to_string();
    let head = lines.next()?.trim_end_matches('\r').to_string();
    if head.len() < 40 || !head.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if !prefix.is_empty() {
        let tree = format!("HEAD:{}", prefix.trim_end_matches('/'));
        git_line(repo_real, &["rev-parse", "--verify", "--quiet", &tree])?;
    }
    Some(TrackedWorkTree { head, top, prefix })
}

/// Resolves the commit a build's sources are recorded under and checks the working tree against
/// it. This is the one place that decides whether a build may name a commit:
///
/// - `--ref` must resolve to the checked-out `HEAD` commit. Builds always read the working tree,
///   so naming any other commit would record sources under a commit they did not come from.
/// - Without `allow_dirty`, every change git reports in `scope` (modified, staged, deleted,
///   renamed and untracked files that are not git-ignored, plus files hidden from `git status`
///   by skip-worktree or assume-unchanged) fails with `dirty_working_tree`. Paths the scanner
///   never uploads (`.build`, `DerivedData`, `.xcloom/`, `.DS_Store`, ...) are not counted.
///
/// Returns `None` where no commit exists to name (see [`tracked_work_tree`]).
pub(crate) fn resolve_source_commit(
    repo_dir: &Path,
    git_ref: &str,
    allow_dirty: bool,
    scope: SourceScope,
) -> Result<Option<String>> {
    let repo_real = fs::canonicalize(repo_dir)?;
    let skip_gen_proj = repo_skips_generated_project(&repo_real);
    Ok(
        resolve_source_commit_inner(&repo_real, git_ref, allow_dirty, scope, skip_gen_proj)?
            .map(|(head, _)| head),
    )
}

/// Resolves the commit and, when `!allow_dirty` on [`SourceScope::RepoDir`], returns the
/// `repo_real`-relative cached file list already collected by `git ls-files -v` during the
/// cleanliness check so [`scan_repo_manifest_with_sync_hints`] does not run `git ls-files` twice.
fn resolve_source_commit_inner(
    repo_real: &Path,
    git_ref: &str,
    allow_dirty: bool,
    scope: SourceScope,
    skip_gen_proj: bool,
) -> Result<Option<(String, Option<Vec<String>>)>> {
    let Some(wt) = tracked_work_tree(repo_real) else {
        return Ok(None);
    };
    check_ref_is_head(repo_real, git_ref, &wt.head)?;
    let mut cached_files = None;
    if !allow_dirty {
        let (dirty, hidden_raw) = dirty_paths(repo_real, &wt, scope, skip_gen_proj)?;
        if !dirty.is_empty() {
            return Err(dirty_working_tree_error(&wt, &dirty));
        }
        if scope == SourceScope::RepoDir {
            let prefix = wt.prefix.as_str();
            let files: Vec<String> = hidden_raw
                .split(|&b| b == 0)
                .filter(|rec| rec.len() > 2 && rec[1] == b' ')
                .filter_map(|rec| std::str::from_utf8(&rec[2..]).ok())
                .filter_map(|full| full.strip_prefix(prefix))
                .map(str::to_string)
                .collect();
            cached_files = Some(files);
        }
    }
    Ok(Some((wt.head, cached_files)))
}

fn check_ref_is_head(repo_real: &Path, git_ref: &str, head: &str) -> Result<()> {
    let git_ref = git_ref.trim();
    if git_ref.is_empty() || git_ref == "HEAD" {
        return Ok(());
    }
    let resolved = if git_ref.starts_with('-') {
        None
    } else {
        git_line(
            repo_real,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{git_ref}^{{commit}}"),
            ],
        )
    };
    let Some(resolved) = resolved else {
        return Err(CliError::err(
            "ref_not_checked_out",
            format!("--ref {git_ref} is not a commit in {}", repo_real.display()),
        ));
    };
    if resolved != head {
        return Err(CliError::err(
            "ref_not_checked_out",
            format!(
                "--ref {git_ref} is commit {}, but HEAD is {}. Builds read the checked-out working tree, so they can only record HEAD; check out {git_ref} (or `git worktree add <dir> {git_ref}` and pass --repo <dir>) and build there",
                &resolved[..12.min(resolved.len())],
                &head[..12.min(head.len())],
            ),
        ));
    }
    Ok(())
}

/// One uncommitted change: a short label and the path relative to the work tree root.
type DirtyPath = (&'static str, String);

fn dirty_paths(
    repo_real: &Path,
    wt: &TrackedWorkTree,
    scope: SourceScope,
    skip_gen_proj: bool,
) -> Result<(Vec<DirtyPath>, Vec<u8>)> {
    let (mut out, hidden) = git_changes(repo_real, &wt.top, &wt.prefix, scope)?;
    let prefix = wt.prefix.as_str();
    out.retain(|(_, path)| !is_excluded_dirty_path(path, prefix, skip_gen_proj));
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out.dedup_by(|a, b| a.1 == b.1);
    Ok((out, hidden))
}

/// Paths as seen by a local build. Upload exclusions would hide tracked inputs
/// such as vendored dependencies, so only the dirty guard applies them.
pub(crate) fn worktree_changed_paths(top: &Path, project: &Path) -> Result<Vec<String>> {
    let (paths, _) = git_changes(top, top, "", SourceScope::WorkTree)?;
    // An XcodeGen run writes this even without init. Keep tracked changes
    // and same-named files outside the project root in the graph.
    let stamp = project.join(xcloom_worker::GEN_STAMP_FILENAME);
    Ok(paths
        .into_iter()
        .filter(|(kind, path)| *kind != "untracked" || top.join(path) != stamp)
        .map(|(_, path)| path)
        .collect())
}

fn git_changes(
    repo_real: &Path,
    top: &Path,
    prefix: &str,
    scope: SourceScope,
) -> Result<(Vec<DirtyPath>, Vec<u8>)> {
    // An upload never carries submodule content (the scanner skips gitlinks), so only a local
    // build, which compiles whatever the submodules hold, checks them.
    let (pathspec, submodules) = match scope {
        SourceScope::RepoDir => (".", "--ignore-submodules=all"),
        SourceScope::WorkTree => (":/", "--ignore-submodules=none"),
    };
    let status = git_stdout(
        repo_real,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            submodules,
            "--",
            pathspec,
        ],
    )
    .ok_or_else(|| {
        anyhow::anyhow!(
            "`git status` failed in {}; cannot check for uncommitted changes",
            repo_real.display()
        )
    })?;
    let hidden = git_stdout(
        repo_real,
        &["ls-files", "-v", "-z", "--full-name", "--", pathspec],
    )
    .ok_or_else(|| {
        anyhow::anyhow!(
            "`git ls-files` failed in {}; cannot check for uncommitted changes",
            repo_real.display()
        )
    })?;
    let mut out = parse_porcelain_status(&status);
    // A sparse checkout marks every file outside its cone skip-worktree and leaves it off disk.
    // Outside `--repo` such an absent file cannot be read by any build, so only skip-worktree
    // files that exist there count; inside `--repo` an absent one would be missing from the
    // upload, and an assume-unchanged file counts anywhere.
    out.extend(
        parse_hidden_index_entries(&hidden)
            .into_iter()
            .filter(|(label, path)| {
                *label != "skip-worktree"
                    || path.starts_with(prefix)
                    || fs::symlink_metadata(top.join(path)).is_ok()
            }),
    );
    Ok((out, hidden))
}

/// Parses `git status --porcelain=v1 -z`. Paths are relative to the work tree root; a rename or
/// copy carries its source path as the next NUL-terminated field, reported as well.
fn parse_porcelain_status(raw: &[u8]) -> Vec<DirtyPath> {
    let mut out = Vec::new();
    let mut fields = raw.split(|&b| b == 0).filter(|f| !f.is_empty());
    while let Some(rec) = fields.next() {
        if rec.len() < 4 {
            continue;
        }
        let (x, y) = (rec[0], rec[1]);
        let path = String::from_utf8_lossy(&rec[3..]).into_owned();
        let label = match (x, y) {
            (b'?', b'?') => "untracked",
            (b'R', _) | (_, b'R') => "renamed",
            (b'C', _) | (_, b'C') => "copied",
            (b'U', _) | (_, b'U') | (b'A', b'A') | (b'D', b'D') => "unmerged",
            (b'D', _) | (_, b'D') => "deleted",
            (b'A', _) => "added",
            (_, b' ') => "staged",
            _ => "modified",
        };
        // The source path follows for a rename or copy in either column (` R` is a work-tree
        // rename of an intent-to-add file).
        if (matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C'))
            && let Some(src) = fields.next()
        {
            out.push((label, String::from_utf8_lossy(src).into_owned()));
        }
        out.push((label, path));
    }
    out
}

/// Parses `git ls-files -v -z --full-name`: tag `S` marks skip-worktree entries and a lowercase
/// tag marks assume-unchanged ones. `git status` does not look at either, so their working-tree
/// content (or absence, which drops them from the upload) can differ from `HEAD` unreported.
fn parse_hidden_index_entries(raw: &[u8]) -> Vec<DirtyPath> {
    raw.split(|&b| b == 0)
        .filter(|rec| rec.len() > 2 && rec[1] == b' ')
        .filter_map(|rec| {
            let label = match rec[0] {
                b'S' | b's' => "skip-worktree",
                t if t.is_ascii_lowercase() => "assume-unchanged",
                _ => return None,
            };
            Some((label, String::from_utf8_lossy(&rec[2..]).into_owned()))
        })
        .collect()
}

/// Whether the scanner leaves `top_rel` (relative to the work tree root) out of every upload, so
/// a change to it cannot reach a build. Inside `--repo` this is exactly the upload rule; outside
/// it (only seen with [`SourceScope::WorkTree`]) the same names count at any depth, so another
/// app's `.xcloom/` state or `DerivedData` does not block a release.
fn is_excluded_dirty_path(top_rel: &str, prefix: &str, skip_gen_proj: bool) -> bool {
    let top_rel = top_rel.trim_end_matches('/');
    if let Some(rel) = top_rel.strip_prefix(prefix) {
        return is_excluded_rel_path(Path::new(rel), skip_gen_proj);
    }
    let comps: Vec<&str> = top_rel.split('/').collect();
    (0..comps.len()).any(|i| is_excluded_rel_path(Path::new(&comps[i..].join("/")), skip_gen_proj))
}

/// Last line of a `dirty_working_tree` error. Callers that refuse for a reason `--dirty` cannot
/// override replace it with their own next step.
pub(crate) const DIRTY_TREE_HINT: &str = "Commit or stash these changes, or pass --dirty to use the working tree as it is (the build is then recorded as <commit>-dirty-<hash>)";

fn dirty_working_tree_error(wt: &TrackedWorkTree, dirty: &[DirtyPath]) -> anyhow::Error {
    let mut lines: Vec<String> = dirty
        .iter()
        .take(DIRTY_PATHS_SHOWN)
        .map(|(label, path)| format!("  {label}: {path}"))
        .collect();
    if dirty.len() > DIRTY_PATHS_SHOWN {
        lines.push(format!(
            "  ... and {} more",
            dirty.len() - DIRTY_PATHS_SHOWN
        ));
    }
    let where_ = if wt.prefix.is_empty() {
        String::new()
    } else {
        " (paths are relative to the git root)".to_string()
    };
    CliError::err(
        "dirty_working_tree",
        format!(
            "the working tree differs from HEAD {} in {} path(s){where_}:\n{}\n{DIRTY_TREE_HINT}",
            &wt.head[..12.min(wt.head.len())],
            dirty.len(),
            lines.join("\n"),
        ),
    )
}

/// Only strip `.xcodeproj`/`.xcworkspace` when `.xcloom.json` explicitly configures a
/// `project_generator` to regenerate them on the worker. Repositories that commit a generated
/// `.xcodeproj` alongside `project.yml`/`Project.swift` (including Hosted Beta untrusted repos
/// where shell generators do not run) must retain their project container in the manifest.
fn repo_skips_generated_project(repo_real: &Path) -> bool {
    XCLoomRepoConfig::load_optional(repo_real)
        .ok()
        .flatten()
        .map(|c| !c.project_generator.trim().is_empty())
        .unwrap_or(false)
}

/// Multi-core repository file scanner & incremental SHA-256 manifest builder.
/// Supports committed Git trees, dirty working trees, 0-commit `.git` repos, and gitless folders.
pub fn scan_repo_manifest(
    repo_dir: &Path,
    git_ref: &str,
    allow_dirty: bool,
) -> Result<(String, Vec<ManifestEntry>, BTreeMap<String, PathBuf>)> {
    let scanned = scan_repo_manifest_with_sync_hints(repo_dir, git_ref, allow_dirty, None)?;
    Ok((scanned.effective_ref, scanned.manifest, scanned.sha_to_path))
}

/// Multi-core repository file scanner returning per-file stat metadata (`mtime_ns`, `size`, `mode`,
/// `is_symlink`) alongside the manifest. When `sync_hints` is provided (from `.xcloom/last-sync.json`),
/// unchanged non-symlink files whose `(mtime_ns, size, mode)` match reuse the cached `sha256` without
/// reading file bytes or touching the global cross-repo hash cache.
pub(crate) fn scan_repo_manifest_with_sync_hints(
    repo_dir: &Path,
    git_ref: &str,
    allow_dirty: bool,
    sync_hints: Option<&BTreeMap<String, SyncStatHint>>,
) -> Result<ScannedRepoManifest> {
    let repo_real = fs::canonicalize(repo_dir)?;
    let skip_gen_proj = repo_skips_generated_project(&repo_real);
    // Fails with `ref_not_checked_out` / `dirty_working_tree` before any file is read, so a
    // manifest is recorded under a bare commit only when it is exactly that commit's tree.
    let resolved = resolve_source_commit_inner(
        &repo_real,
        git_ref,
        allow_dirty,
        SourceScope::RepoDir,
        skip_gen_proj,
    )?;
    let (commit, prelisted_files) = match resolved {
        Some((head, prelisted)) => (Some(head), prelisted),
        None => (None, None),
    };

    let mut rel_files: Vec<PathBuf> = Vec::new();
    if commit.is_some() {
        let listed_paths: Vec<String> = if let Some(files) = prelisted_files {
            files
        } else {
            // `git ls-files` run from `--repo` lists only that directory, relative to it, which is
            // also how a monorepo subdirectory is scanned.
            let mut ls_args = vec!["ls-files", "-z", "--cached"];
            if allow_dirty {
                ls_args.extend(["--others", "--exclude-standard"]);
            }
            let listed = git_stdout(&repo_real, &ls_args).ok_or_else(|| {
                anyhow::anyhow!("`git ls-files` failed in {}", repo_real.display())
            })?;
            listed
                .split(|&b| b == 0)
                .filter(|raw| !raw.is_empty())
                .filter_map(|raw| std::str::from_utf8(raw).ok().map(str::to_string))
                .collect()
        };
        for s in listed_paths {
            let rel = PathBuf::from(s);
            if is_excluded_rel_path(&rel, skip_gen_proj) {
                continue;
            }
            let full = repo_real.join(&rel);
            // Skip broken symlinks, directories/submodules, or symlinks pointing outside repo_real
            let Ok(smeta) = fs::symlink_metadata(&full) else {
                continue;
            };
            if smeta.is_dir() {
                continue;
            }
            if smeta.file_type().is_symlink() {
                let Ok(resolved) = fs::canonicalize(&full) else {
                    continue;
                };
                if !resolved.starts_with(&repo_real) || resolved.is_dir() {
                    continue;
                }
            }
            if full.is_file() {
                rel_files.push(rel);
            }
        }
    } else {
        let root_for_filter = repo_real.clone();
        let walker = WalkBuilder::new(&repo_real)
            .hidden(false)
            .git_ignore(true)
            .require_git(false)
            .git_global(false)
            .git_exclude(true)
            .filter_entry(move |entry| {
                if entry.depth() == 0 {
                    return true;
                }
                if let Ok(rel) = entry.path().strip_prefix(&root_for_filter) {
                    return !is_excluded_rel_path(rel, skip_gen_proj);
                }
                let name = entry.file_name().to_string_lossy();
                !is_excluded_component(&name, skip_gen_proj)
            })
            .build();

        for item in walker.flatten() {
            let p = item.path();
            if p == repo_real {
                continue;
            }
            let Ok(smeta) = fs::symlink_metadata(p) else {
                continue;
            };
            if smeta.is_dir() {
                continue;
            }
            if smeta.file_type().is_symlink() {
                let Ok(resolved) = fs::canonicalize(p) else {
                    continue;
                };
                if !resolved.starts_with(&repo_real) || resolved.is_dir() {
                    continue;
                }
            }
            if p.is_file()
                && let Ok(rel) = p.strip_prefix(&repo_real)
            {
                rel_files.push(rel.to_path_buf());
            }
        }
    }

    rel_files.sort();
    rel_files.dedup();
    if rel_files.is_empty() {
        bail!("no source files found in {}", repo_real.display());
    }

    type ScannedComputeItem = (ScannedRepoFile, Option<(String, CachedFileHash)>, bool);

    let prev_global_cache = if sync_hints.is_some() {
        None
    } else {
        Some(load_hash_cache())
    };
    let computed: Vec<Result<ScannedComputeItem>> = rel_files
        .par_iter()
        .map(|rel| {
            let full = repo_real.join(rel);
            let smeta = fs::symlink_metadata(&full)?;
            let is_symlink = smeta.file_type().is_symlink();
            let meta = if is_symlink {
                fs::metadata(&full)?
            } else {
                smeta
            };
            let size = meta.len();
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o777
            };
            #[cfg(not(unix))]
            let mode = 0o644u32;

            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");

            let (sha256, stat_hit) = if let Some(hints) = sync_hints {
                if !is_symlink {
                    if let Some(hit) = hints.get(&rel_str) {
                        if hit.mtime_ns == mtime_ns
                            && hit.size == size
                            && hit.mode == mode
                            && is_valid_sha256_hex(&hit.sha256)
                        {
                            (hit.sha256.clone(), true)
                        } else {
                            (hex::encode(Sha256::digest(fs::read(&full)?)), false)
                        }
                    } else {
                        (hex::encode(Sha256::digest(fs::read(&full)?)), false)
                    }
                } else {
                    (hex::encode(Sha256::digest(fs::read(&full)?)), false)
                }
            } else if let Some(ref global) = prev_global_cache {
                let cache_key = full.to_string_lossy().into_owned();
                if let Some(hit) = global.get(&cache_key) {
                    if hit.size == size
                        && hit.mtime_ns == mtime_ns
                        && is_valid_sha256_hex(&hit.sha256)
                    {
                        (hit.sha256.clone(), true)
                    } else {
                        (hex::encode(Sha256::digest(fs::read(&full)?)), false)
                    }
                } else {
                    (hex::encode(Sha256::digest(fs::read(&full)?)), false)
                }
            } else {
                (hex::encode(Sha256::digest(fs::read(&full)?)), false)
            };

            let global_update = if prev_global_cache.is_some() {
                Some((
                    full.to_string_lossy().into_owned(),
                    CachedFileHash {
                        mtime_ns,
                        size,
                        sha256: sha256.clone(),
                    },
                ))
            } else {
                None
            };

            Ok((
                ScannedRepoFile {
                    entry: ManifestEntry {
                        path: rel_str,
                        sha256,
                        mode,
                        size,
                    },
                    full_path: full,
                    mtime_ns,
                    is_symlink,
                },
                global_update,
                stat_hit,
            ))
        })
        .collect();

    let mut manifest = Vec::with_capacity(computed.len());
    let mut sha_to_path = BTreeMap::new();
    let mut files = BTreeMap::new();
    let mut updated_cache = prev_global_cache;
    let mut hashed_files = 0usize;
    let mut stat_cache_hits = 0usize;

    for item in computed {
        let (scanned_file, global_update, stat_hit) = item?;
        if stat_hit {
            stat_cache_hits += 1;
        } else {
            hashed_files += 1;
        }
        sha_to_path
            .entry(scanned_file.entry.sha256.clone())
            .or_insert_with(|| scanned_file.full_path.clone());
        if let (Some(cache), Some((ckey, chash))) = (updated_cache.as_mut(), global_update) {
            cache.insert(ckey, chash);
        }
        manifest.push(scanned_file.entry.clone());
        files.insert(scanned_file.entry.path.clone(), scanned_file);
    }
    if let Some(cache) = updated_cache {
        save_hash_cache(&cache);
    }

    let effective_ref = manifest_ref(commit.as_deref(), allow_dirty, &manifest);

    Ok(ScannedRepoManifest {
        effective_ref,
        manifest,
        sha_to_path,
        files,
        hashed_files,
        stat_cache_hits,
    })
}

/// The ref a manifest is recorded under: the 12-hex commit only for a checked clean tree,
/// `<commit>-dirty-<hash>` whenever `--dirty` read the working tree as it is (whether or not it
/// happened to be clean), and `tree-<hash>` where there is no commit to name.
fn manifest_ref(commit: Option<&str>, allow_dirty: bool, manifest: &[ManifestEntry]) -> String {
    let tree_hash = || {
        let mut th = Sha256::new();
        for e in manifest {
            th.update(e.path.as_bytes());
            th.update(b":");
            th.update(e.sha256.as_bytes());
            th.update(b"\n");
        }
        hex::encode(th.finalize())
    };
    match commit {
        Some(sha) if !allow_dirty => sha[..sha.len().min(12)].to_string(),
        Some(sha) => format!("{}-dirty-{}", &sha[..sha.len().min(9)], &tree_hash()[..6]),
        None => format!("tree-{}", &tree_hash()[..10]),
    }
}

#[cfg(test)]
#[path = "scanner_tests.rs"]
pub(crate) mod tests;
