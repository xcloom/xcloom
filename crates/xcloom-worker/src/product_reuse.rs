//! Reuse of build products for an identical source tree (`docs/worktree-cache.md`).
//!
//! A local `build` whose inputs are the same as those of an earlier successful build does not run
//! `xcodebuild`:
//!
//! - same worktree, nothing changed since its last build: the products in its DerivedData are
//!   returned as they are;
//! - another worktree at the same tree: `Build/Products/<Configuration>-<platform>` of the
//!   earlier build is cloned (`clonefile(2)`) to `<DerivedData>/ReusedProducts/`, its absolute run
//!   paths are rewritten to the new location, and the changed binaries are re-signed ad hoc.
//!   `Build/` stays `xcodebuild`'s own, so cloned products never mix with a real build's.
//!
//! The key covers every file of the git checkout (HEAD, changed tracked files, untracked files and
//! ignored files other than a short list of tool-owned names), the `xcodebuild` command line with
//! per-worktree paths replaced, the build environment, Xcode, the host system and XCLoom itself.
//! A checkout the key cannot describe (submodules, sparse checkout, a symlink leaving the
//! repository, ...) is reported as unavailable and built normally. A build that read a file outside
//! the checkout is not stored.
//!
//! Off unless `XCLOOM_CACHE_REUSE_PRODUCTS=on`. With `XCLOOM_CACHE_PREWARM=on` as well, the
//! `build` command that returned a clone starts one real build of the worktree in the background,
//! so the first edit builds incrementally.

use crate::worktree_cache::path_spellings;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// `on` enables product reuse for local `build` runs (default off).
pub const ENV_REUSE: &str = "XCLOOM_CACHE_REUSE_PRODUCTS";
/// Stored builds kept per repository (default [`DEFAULT_KEEP`]).
pub const ENV_REUSE_KEEP: &str = "XCLOOM_CACHE_REUSE_KEEP";
pub const DEFAULT_KEEP: usize = 4;
/// `on`: after returning a clone, `xcloom build` starts a real build of the worktree in the background.
pub const ENV_PREWARM: &str = "XCLOOM_CACHE_PREWARM";
/// Value of [`ENV_REUSE`] in that background build: build for real even though a clone exists.
const MODE_REBUILD: &str = "rebuild";
/// Directory of cloned products inside a DerivedData.
pub const REUSED_DIR: &str = "ReusedProducts";

/// Untracked and ignored files hashed for one key. A checkout with more is not fingerprinted.
const MAX_LOOSE_FILES: usize = 20_000;
const MAX_LOOSE_BYTES: u64 = 512 * 1024 * 1024;

const MARKER_DIR: &str = ".xcloom-products";

/// Maximum tool binary size hashed in full for `config_digest` tool identity (2 MiB).
/// Larger binaries (such as `node`) hash their first and last 64 KiB alongside
/// canonical path, size, mtime, ctime, inode, and mode so upgrades and in-place
/// overwrites invalidate cached products in sub-millisecond time.
const FULL_TOOL_HASH_LIMIT: u64 = 2 * 1024 * 1024;
const EDGE_TOOL_HASH_BYTES: u64 = 64 * 1024;

const FRAMEWORK_TOOL_ENV_KEYS: [&str; 4] =
    ["FLUTTER_ROOT", "JAVA_HOME", "NODE_BINARY", "POD_BINARY"];

fn sha_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Directory inside the XCLoom local cache holding dependency snapshot stores and
/// store-side restore records.
pub fn dep_snapshot_store_root(cache_base: &Path) -> PathBuf {
    cache_base.join("dep-snapshots")
}

/// Default dependency snapshot store root (`<cache root>/dep-snapshots`, see
/// [`xcloom_core::cache_root::cache_root`]).
pub fn default_dep_snapshot_store_root() -> PathBuf {
    dep_snapshot_store_root(&xcloom_core::cache_root::cache_root())
}

// ------------------------------------------------------------------------------ tree fingerprint

/// Content identity of one git checkout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeFingerprint {
    /// HEAD commit.
    pub head: String,
    /// Digest of HEAD, the build directory inside the checkout, every changed tracked file and
    /// every untracked file.
    pub base: String,
    /// Ignored files (path relative to the checkout root -> content digest).
    pub ignored: BTreeMap<String, String>,
    /// Files whose content was read to compute this fingerprint.
    pub hashed_files: usize,
}

impl TreeFingerprint {
    pub fn ignored_digest(&self) -> String {
        let mut h = Sha256::new();
        for (p, d) in &self.ignored {
            h.update(p.as_bytes());
            h.update([0]);
            h.update(d.as_bytes());
            h.update([0]);
        }
        hex::encode(h.finalize())
    }
}

/// Names written by Xcode, SwiftPM, XCLoom, editors and agent tools. An untracked or ignored entry
/// with one of these names is not part of the key. Tracked files always are.
pub fn is_tool_owned_name(name: &str) -> bool {
    matches!(
        name,
        ".DS_Store"
            | "xcuserdata"
            | "DerivedData"
            | ".build"
            | ".swiftpm"
            | ".xcloom"
            | ".velox"
            | ".claude"
            | ".codex"
            | ".cursor"
            | ".idea"
            | ".vscode"
    ) || name.ends_with(".xcuserstate")
        || name.ends_with(".xcresult")
        || name.starts_with(crate::gen_cache::GEN_STAMP_FILENAME)
        || name.starts_with(crate::gen_cache::TREE_STATE_FILENAME)
}

fn has_tool_owned_component(rel: &str) -> bool {
    rel.split('/')
        .any(|c| !c.is_empty() && is_tool_owned_name(c))
}

fn git(dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        // `status` must not rewrite the index of a checkout another process may be using.
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .context("running git")?;
    if !out.status.success() {
        bail!(
            "git {} failed: {}",
            args.first().copied().unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

struct LooseBudget {
    files: usize,
    bytes: u64,
    max_files: usize,
    max_bytes: u64,
}

impl LooseBudget {
    fn new(max_files: usize, max_bytes: u64) -> Self {
        Self {
            files: 0,
            bytes: 0,
            max_files,
            max_bytes,
        }
    }

    fn charge(&mut self, len: u64) -> Result<(), String> {
        self.files += 1;
        self.bytes += len;
        if self.files > self.max_files || self.bytes > self.max_bytes {
            return Err(format!(
                "more than {} untracked or ignored files (or {} MB) to hash",
                self.max_files,
                self.max_bytes / (1024 * 1024)
            ));
        }
        Ok(())
    }
}

/// True when `dir/.git` says `dir` is another worktree of the repository whose common git
/// directory is `common_dir` (for example an agent worktree kept inside the main checkout).
fn is_worktree_of(dir: &Path, common_dir: &Path) -> bool {
    let dot_git = dir.join(".git");
    let Ok(text) = fs::read_to_string(&dot_git) else {
        return false;
    };
    let Some(target) = text.trim().strip_prefix("gitdir:") else {
        return false;
    };
    let target = dir.join(target.trim());
    let Ok(real) = fs::canonicalize(&target) else {
        return false;
    };
    real.starts_with(common_dir.join("worktrees"))
}

struct CheckoutRoots {
    /// Canonical root of the checkout.
    top_real: PathBuf,
    /// Canonical git directory shared by every worktree of the repository.
    common_dir: PathBuf,
}

/// Collect confined candidate lockfiles associated with a `Pods/` or `node_modules/`
/// directory. Sibling lockfiles in `dep_dir.parent()` take precedence; for nested
/// `node_modules/`, fall back to the checkout root only when no sibling JS lockfile exists.
fn candidate_dep_lockfiles(
    kind: xcloom_frameworks::DepKind,
    dep_dir: &Path,
    top_real: &Path,
) -> Vec<PathBuf> {
    let names: &[&str] = match kind {
        xcloom_frameworks::DepKind::Pods => &["Podfile.lock"],
        xcloom_frameworks::DepKind::NodeModules => &[
            "package-lock.json",
            "npm-shrinkwrap.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "bun.lock",
            "bun.lockb",
        ],
    };
    let collect_in = |dir: &Path| -> Vec<PathBuf> {
        let mut found = Vec::new();
        for name in names {
            let cand = dir.join(name);
            let Ok(meta) = fs::symlink_metadata(&cand) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            if let Ok(real) = fs::canonicalize(&cand)
                && real.starts_with(top_real)
            {
                found.push(real);
            }
        }
        found
    };

    if let Some(parent) = dep_dir.parent() {
        let sibling = collect_in(parent);
        if !sibling.is_empty() {
            return sibling;
        }
        if kind == xcloom_frameworks::DepKind::NodeModules {
            let parent_real = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
            if parent_real != top_real {
                return collect_in(top_real);
            }
        }
    }
    Vec::new()
}

/// If `abs` is a `Pods/` or `node_modules/` directory in a trusted local build and its
/// store-side restore record under `dep_snapshot_store` verifies against the current
/// on-disk lockfile and full stat signature, returns `"snap:<kind>:<tree_digest>"`.
///
/// Worktree-resident JSON stamp files are never read or trusted. Returns `None` on any
/// mismatch, tamper, error, or when `dep_snapshot_store` is `None` (untrusted builds),
/// forcing immediate fallback to normal file hashing and loose-file cap enforcement.
fn verified_dep_snapshot_entry(
    dep_dir: &Path,
    rel_dir: &str,
    roots: &CheckoutRoots,
    dep_snapshot_store: Option<&Path>,
) -> Option<String> {
    let store_root = dep_snapshot_store?;
    let dir_name = Path::new(rel_dir).file_name().and_then(|s| s.to_str())?;
    let expected_kind = match dir_name {
        "Pods" => xcloom_frameworks::DepKind::Pods,
        "node_modules" => xcloom_frameworks::DepKind::NodeModules,
        _ => return None,
    };
    if !store_root.join("restores").is_dir() {
        return None;
    }
    for lockfile in candidate_dep_lockfiles(expected_kind, dep_dir, &roots.top_real) {
        if let Ok(Some(stamp)) =
            xcloom_frameworks::verify_snapshot_stamp(store_root, dep_dir, &lockfile)
            && stamp.kind == expected_kind
        {
            return Some(format!(
                "snap:{}:{}",
                stamp.kind.as_str(),
                stamp.tree_digest
            ));
        }
    }
    None
}

/// Add `abs` (a file, a symlink or a directory tree) to `out` under `rel`.
fn hash_loose_entry(
    abs: &Path,
    rel: &str,
    roots: &CheckoutRoots,
    dep_snapshot_store: Option<&Path>,
    budget: &mut LooseBudget,
    out: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let Ok(meta) = fs::symlink_metadata(abs) else {
        out.insert(rel.to_string(), "missing".to_string());
        return Ok(());
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(abs).map_err(|e| format!("{rel}: {e}"))?;
        if let Ok(real) = fs::canonicalize(abs)
            && !real.starts_with(&roots.top_real)
        {
            return Err(format!("symlink {rel} points outside the checkout"));
        }
        budget.charge(0)?;
        out.insert(
            rel.to_string(),
            format!("l:{}", sha_hex(target.to_string_lossy().as_bytes())),
        );
    } else if ft.is_dir() {
        if is_worktree_of(abs, &roots.common_dir) {
            return Ok(());
        }
        let rel_dir = rel.trim_end_matches('/');
        if let Some(snap_entry) =
            verified_dep_snapshot_entry(abs, rel_dir, roots, dep_snapshot_store)
        {
            out.insert(rel_dir.to_string(), snap_entry);
            return Ok(());
        }
        let mut names: Vec<String> = fs::read_dir(abs)
            .map_err(|e| format!("{rel}: {e}"))?
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            if name == ".git" || is_tool_owned_name(&name) {
                continue;
            }
            let child_rel = format!("{rel_dir}/{name}");
            hash_loose_entry(
                &abs.join(&name),
                &child_rel,
                roots,
                dep_snapshot_store,
                budget,
                out,
            )?;
        }
    } else if ft.is_file() {
        budget.charge(meta.len())?;
        let bytes = fs::read(abs).map_err(|e| format!("{rel}: {e}"))?;
        #[cfg(unix)]
        let exec = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o111 != 0
        };
        #[cfg(not(unix))]
        let exec = false;
        out.insert(
            rel.to_string(),
            format!("{}:{}", if exec { "x" } else { "f" }, sha_hex(&bytes)),
        );
    } else {
        return Err(format!("{rel} is not a regular file, directory or symlink"));
    }
    Ok(())
}

/// Fingerprint the git checkout that contains `worktree`. `Err` carries the reason the checkout
/// cannot be described by a key (the caller then builds normally).
pub fn tree_fingerprint(worktree: &Path) -> Result<TreeFingerprint, String> {
    let store = default_dep_snapshot_store_root();
    tree_fingerprint_with_snapshot_store(worktree, Some(&store))
}

/// Fingerprint the git checkout that contains `worktree` using an explicit dependency snapshot
/// store root (`Some(store_root)` for trusted local builds, `None` for untrusted builds so the
/// snapshot store is never consulted).
pub fn tree_fingerprint_with_snapshot_store(
    worktree: &Path,
    dep_snapshot_store: Option<&Path>,
) -> Result<TreeFingerprint, String> {
    tree_fingerprint_inner(
        worktree,
        dep_snapshot_store,
        MAX_LOOSE_FILES,
        MAX_LOOSE_BYTES,
    )
}

fn tree_fingerprint_inner(
    worktree: &Path,
    dep_snapshot_store: Option<&Path>,
    max_loose_files: usize,
    max_loose_bytes: u64,
) -> Result<TreeFingerprint, String> {
    let head_out = git(
        worktree,
        &[
            "rev-parse",
            "--show-toplevel",
            "--show-prefix",
            "--path-format=absolute",
            "--git-common-dir",
            "HEAD",
        ],
    )
    .map_err(|_| "not a git checkout with at least one commit".to_string())?;
    let head_txt = String::from_utf8_lossy(&head_out);
    let lines: Vec<&str> = head_txt.split('\n').collect();
    if lines.len() < 4 {
        return Err("unexpected `git rev-parse` output".into());
    }
    let top = PathBuf::from(lines[0]);
    let prefix = lines[1].to_string();
    let common_dir = fs::canonicalize(lines[2]).unwrap_or_else(|_| PathBuf::from(lines[2]));
    let head = lines[3].trim().to_string();
    let roots = CheckoutRoots {
        top_real: fs::canonicalize(&top).unwrap_or_else(|_| top.clone()),
        common_dir,
    };

    // Index flags git itself would not report as a change, gitlinks, tracked symlinks, and
    // working-tree status are independent read-only git queries on `&top`; run them concurrently.
    let (index, status) = std::thread::scope(|s| {
        let index_h = s.spawn(|| git(&top, &["ls-files", "-s", "-v", "-z"]));
        let status_res = git(
            &top,
            &[
                "status",
                "--porcelain=v2",
                "-z",
                "--untracked-files=all",
                "--ignored=matching",
                "--no-renames",
            ],
        );
        let index_res = index_h
            .join()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("git ls-files thread panicked")));
        (index_res, status_res)
    });
    let index = index.map_err(|e| e.to_string())?;
    let mut has_gitattributes = false;
    for rec in index.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let rec = String::from_utf8_lossy(rec);
        let Some((meta, path)) = rec.split_once('\t') else {
            continue;
        };
        let mut fields = meta.split(' ');
        let tag = fields.next().unwrap_or("");
        let mode = fields.next().unwrap_or("");
        if tag == "S" || tag.chars().any(|c| c.is_ascii_lowercase()) {
            return Err(format!(
                "{path} is marked skip-worktree or assume-unchanged (sparse checkout?)"
            ));
        }
        match mode {
            "160000" => return Err(format!("submodule {path}")),
            "120000" => {
                let link = top.join(path);
                if let Ok(real) = fs::canonicalize(&link)
                    && !real.starts_with(&roots.top_real)
                {
                    return Err(format!(
                        "tracked symlink {path} points outside the checkout"
                    ));
                }
            }
            _ => {}
        }
        if path.rsplit('/').next() == Some(".gitattributes") {
            has_gitattributes = true;
        }
    }
    // A Git LFS file that was not downloaded is a small pointer file and git reports it as clean.
    if has_gitattributes {
        let lfs =
            git(&top, &["ls-files", "-z", ":(attr:filter=lfs)"]).map_err(|e| e.to_string())?;
        for rec in lfs.split(|&b| b == 0).filter(|r| !r.is_empty()) {
            let path = String::from_utf8_lossy(rec);
            let abs = top.join(path.as_ref());
            if fs::metadata(&abs).map(|m| m.len() < 1024).unwrap_or(false) {
                let body = fs::read(&abs).unwrap_or_default();
                if body.starts_with(b"version https://git-lfs") {
                    return Err(format!("Git LFS file {path} is not downloaded"));
                }
            }
        }
    }

    let status = status.map_err(|e| e.to_string())?;
    let mut budget = LooseBudget::new(max_loose_files, max_loose_bytes);
    let mut changed: BTreeMap<String, String> = BTreeMap::new();
    let mut ignored: BTreeMap<String, String> = BTreeMap::new();
    let mut records = status.split(|&b| b == 0).filter(|r| !r.is_empty());
    while let Some(rec) = records.next() {
        let rec = String::from_utf8_lossy(rec).into_owned();
        let (kind, rest) = rec.split_at(1);
        let rest = rest.trim_start_matches(' ');
        match kind {
            "1" | "2" => {
                let n = if kind == "1" { 8 } else { 9 };
                let fields: Vec<&str> = rest.splitn(n, ' ').collect();
                if fields.len() < n {
                    return Err("unexpected `git status` output".into());
                }
                if fields[1].starts_with('S') {
                    return Err(format!("submodule {}", fields[n - 1]));
                }
                let path = fields[n - 1];
                hash_loose_entry(
                    &top.join(path),
                    path,
                    &roots,
                    None,
                    &mut budget,
                    &mut changed,
                )?;
                if kind == "2"
                    && let Some(orig) = records.next()
                {
                    let orig = String::from_utf8_lossy(orig).into_owned();
                    hash_loose_entry(
                        &top.join(&orig),
                        &orig,
                        &roots,
                        None,
                        &mut budget,
                        &mut changed,
                    )?;
                }
            }
            "u" => return Err("unmerged paths".into()),
            "?" | "!" => {
                let path = rest;
                if has_tool_owned_component(path) {
                    continue;
                }
                let (into, store_opt) = if kind == "?" {
                    (&mut changed, None)
                } else {
                    (&mut ignored, dep_snapshot_store)
                };
                hash_loose_entry(&top.join(path), path, &roots, store_opt, &mut budget, into)?;
            }
            _ => {}
        }
    }

    let mut h = Sha256::new();
    h.update(b"xcloom-tree-v1\0");
    h.update(head.as_bytes());
    h.update([0]);
    h.update(prefix.as_bytes());
    h.update([0]);
    for (p, d) in &changed {
        h.update(p.as_bytes());
        h.update([0]);
        h.update(d.as_bytes());
        h.update([0]);
    }
    Ok(TreeFingerprint {
        head,
        base: hex::encode(h.finalize()),
        ignored,
        hashed_files: budget.files,
    })
}

// ------------------------------------------------------------------------------ build identity

/// Everything besides the source tree that decides what a local build produces.
pub struct BuildIdentity<'a> {
    /// The complete `xcodebuild` command line.
    pub command: &'a [String],
    pub build_env: &'a HashMap<String, String>,
    pub worktree: &'a Path,
    pub derived_data: &'a Path,
    pub cache_base: &'a Path,
    /// Directory of the per-worktree cache socket (a build setting, different in every worktree).
    pub socket_dir: &'a Path,
    pub xcode_build: &'a str,
}

fn replace_paths(arg: &str, subs: &[(String, &'static str)]) -> String {
    let mut s = arg.to_string();
    for (from, to) in subs {
        if !from.is_empty() && s.contains(from.as_str()) {
            s = s.replace(from.as_str(), to);
        }
    }
    s
}

fn hash_tool_file_identity(path: &Path, subs: &[(String, &'static str)], h: &mut Sha256) {
    let Ok(meta) = fs::metadata(path) else {
        h.update(b"missing\0");
        return;
    };
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let canonical_s = replace_paths(&canonical.to_string_lossy(), subs);
    h.update(b"present\0");
    h.update(canonical_s.as_bytes());
    h.update([0]);
    h.update(meta.len().to_le_bytes());
    let (mtime_secs, mtime_nanos) = match meta.modified() {
        Ok(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs().min(i64::MAX as u64) as i64, d.subsec_nanos()),
            Err(e) => {
                let d = e.duration();
                (-(d.as_secs().min(i64::MAX as u64) as i64), d.subsec_nanos())
            }
        },
        Err(_) => (0, 0),
    };
    h.update(mtime_secs.to_le_bytes());
    h.update(mtime_nanos.to_le_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        h.update(meta.ctime().to_le_bytes());
        h.update(meta.ctime_nsec().to_le_bytes());
        h.update(meta.ino().to_le_bytes());
        h.update(meta.mode().to_le_bytes());
    }
    #[cfg(not(unix))]
    {
        h.update(0i64.to_le_bytes());
        h.update(0i64.to_le_bytes());
        h.update(0u64.to_le_bytes());
        h.update(u32::from(meta.permissions().readonly()).to_le_bytes());
    }
    if meta.is_file()
        && let Ok(mut f) = fs::File::open(&canonical)
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut fh = Sha256::new();
        let len = meta.len();
        if len <= FULL_TOOL_HASH_LIMIT {
            let mut buf = [0u8; 16 * 1024];
            while let Ok(n) = f.read(&mut buf) {
                if n == 0 {
                    break;
                }
                fh.update(&buf[..n]);
            }
        } else {
            let mut head = vec![0u8; EDGE_TOOL_HASH_BYTES as usize];
            if f.read_exact(&mut head).is_ok() {
                fh.update(&head);
            }
            if f.seek(SeekFrom::End(-(EDGE_TOOL_HASH_BYTES as i64)))
                .is_ok()
            {
                let mut tail = vec![0u8; EDGE_TOOL_HASH_BYTES as usize];
                if f.read_exact(&mut tail).is_ok() {
                    fh.update(&tail);
                }
            }
        }
        h.update(fh.finalize());
    }
    h.update([0]);
}

/// Folds deterministic identities (canonical path, size, mtime, ctime, inode, mode,
/// and content digest) for any resolved framework tools (`NODE_BINARY`, `POD_BINARY`,
/// `FLUTTER_ROOT`, `JAVA_HOME`) present in `build_env` into `h`.
///
/// Upgrading a tool in place at the same path (for example `brew upgrade node` at
/// `/opt/homebrew/bin/node`) changes the folded identity and invalidates cached products.
fn fold_framework_tool_identities(
    build_env: &HashMap<String, String>,
    subs: &[(String, &'static str)],
    h: &mut Sha256,
) {
    let mut any = false;
    for key in FRAMEWORK_TOOL_ENV_KEYS {
        let Some(raw) = build_env.get(key).filter(|v| !v.trim().is_empty()) else {
            continue;
        };
        if !any {
            h.update(b"xcloom-framework-tools-v1\0");
            any = true;
        }
        h.update(key.as_bytes());
        h.update([0]);
        let base = Path::new(raw);
        match key {
            "NODE_BINARY" | "POD_BINARY" => {
                hash_tool_file_identity(base, subs, h);
            }
            "FLUTTER_ROOT" => {
                hash_tool_file_identity(&base.join("bin").join("flutter"), subs, h);
                hash_tool_file_identity(&base.join("version"), subs, h);
            }
            "JAVA_HOME" => {
                hash_tool_file_identity(&base.join("bin").join("java"), subs, h);
                hash_tool_file_identity(&base.join("release"), subs, h);
            }
            _ => {}
        }
    }
}

/// Standalone digest of resolved framework tool identities in `build_env` (for `request_digest`).
pub fn framework_tool_identities_digest(build_env: &HashMap<String, String>) -> String {
    let mut h = Sha256::new();
    fold_framework_tool_identities(build_env, &[], &mut h);
    hex::encode(h.finalize())
}

/// Digest of the build configuration with per-worktree paths replaced by placeholders.
pub fn config_digest(id: &BuildIdentity<'_>) -> String {
    // Longest first: DerivedData and the socket usually live under the cache directory.
    let mut subs: Vec<(String, &'static str)> = Vec::new();
    for (path, token) in [
        (id.derived_data, "<dd>"),
        (id.socket_dir, "<sock>"),
        (id.worktree, "<wt>"),
        (id.cache_base, "<cache>"),
    ] {
        for s in path_spellings(path) {
            subs.push((s, token));
        }
    }
    subs.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    let mut h = Sha256::new();
    h.update(b"xcloom-build-config-v1\0");
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    h.update([0]);
    h.update(id.xcode_build.as_bytes());
    h.update([0]);
    h.update(std::env::consts::ARCH.as_bytes());
    h.update([0]);
    h.update(host_system_version().as_bytes());
    h.update([0]);
    for arg in id.command {
        h.update(replace_paths(arg, &subs).as_bytes());
        h.update([0]);
    }
    let mut keys: Vec<&String> = id.build_env.keys().collect();
    keys.sort();
    for k in keys {
        h.update(k.as_bytes());
        h.update([0]);
        h.update(replace_paths(&id.build_env[k], &subs).as_bytes());
        h.update([0]);
    }
    fold_framework_tool_identities(id.build_env, &subs, &mut h);
    hex::encode(h.finalize())
}

/// Identity of the host system (macOS build), read without starting a process.
fn host_system_version() -> String {
    fs::read("/System/Library/CoreServices/SystemVersion.plist")
        .map(|b| sha_hex(&b))
        .unwrap_or_else(|_| std::env::consts::OS.to_string())
}

/// True when [`ENV_REUSE`] turns product reuse on for this process.
pub fn enabled_from_env() -> bool {
    matches!(
        std::env::var(ENV_REUSE)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "on" | "1" | "yes" | "true" | MODE_REBUILD
    )
}

/// True in the background build started after a clone (see [`start_background_build`]).
pub fn background_rebuild_from_env() -> bool {
    std::env::var(ENV_REUSE)
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case(MODE_REBUILD)
}

/// Digest of one build request from an already-computed [`TreeFingerprint`] plus `parts`.
pub fn request_digest_from_tree(tree: &TreeFingerprint, parts: &[String]) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-build-request-v1\0");
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    h.update([0]);
    h.update(host_system_version().as_bytes());
    h.update([0]);
    h.update(tree.base.as_bytes());
    h.update([0]);
    h.update(tree.ignored_digest().as_bytes());
    for p in parts {
        h.update([0]);
        h.update(p.as_bytes());
    }
    hex::encode(h.finalize())
}

/// Digest of one build request as it arrives: the source tree plus `parts` (the caller's options,
/// repository configuration, environment and Xcode). Two requests with the same digest lead to
/// the same key. It only serves [`cloned_answer_for_request`]; products are stored under the key.
pub fn request_digest(worktree: &Path, parts: &[String]) -> Option<String> {
    let tree = tree_fingerprint(worktree).ok()?;
    Some(request_digest_from_tree(&tree, parts))
}

/// While another build of the worktree holds the build lock: the clone that an identical request
/// was already given, if it is still intact. A clone is never written by a build, so it can be
/// returned without waiting. Returns the hit, the `product_reuse` report and what the earlier
/// request recorded about itself (`scheme`, `platform`).
pub fn cloned_answer_for_request(
    derived_data: &Path,
    request: &str,
) -> Option<(ReuseHit, Value, Value)> {
    let t0 = Instant::now();
    for e in fs::read_dir(derived_data.join(MARKER_DIR)).ok()?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(subdir) = name.strip_suffix(".json") else {
            continue;
        };
        let Some(m) = read_json(&e.path()) else {
            continue;
        };
        if m["kind"].as_str() != Some("cloned") || m["request"].as_str() != Some(request) {
            continue;
        }
        let dir = derived_data.join(REUSED_DIR).join(subdir);
        if m["products_signature"].as_str().is_none()
            || m["products_signature"].as_str() != products_signature(&dir).as_deref()
        {
            continue;
        }
        let report = json!({
            "state": "current",
            "key": m["key"],
            "products": "cloned",
            "while_another_build_runs": true,
            "debug_info": debug_info_json(&m, None),
            "seconds": t0.elapsed().as_secs_f64(),
        });
        let hit = ReuseHit {
            app_path: first_app_in(&dir).map(|p| p.to_string_lossy().into_owned()),
            diagnostics: m.get("diagnostics").cloned().unwrap_or_else(|| json!([])),
        };
        return Some((hit, report, m.get("answer").cloned().unwrap_or(Value::Null)));
    }
    None
}

pub fn reuse_key(config: &str, tree: &TreeFingerprint) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-products-v1\0");
    h.update(config.as_bytes());
    h.update([0]);
    h.update(tree.base.as_bytes());
    h.update([0]);
    h.update(tree.ignored_digest().as_bytes());
    hex::encode(&h.finalize()[..20])
}

// ------------------------------------------------------------------------------ products on disk

/// Digest of a product directory's listing: relative path, kind, size and modification time of
/// every entry. Detects products rebuilt, edited or partly deleted since it was recorded.
pub fn products_signature(dir: &Path) -> Option<String> {
    fn walk(dir: &Path, rel: &str, h: &mut Sha256, n: &mut usize) -> Option<()> {
        let mut entries: Vec<_> = fs::read_dir(dir).ok()?.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let meta = fs::symlink_metadata(e.path()).ok()?;
            let ft = meta.file_type();
            h.update(child_rel.as_bytes());
            h.update([0]);
            if ft.is_symlink() {
                h.update(b"l");
                h.update(fs::read_link(e.path()).ok()?.to_string_lossy().as_bytes());
            } else if ft.is_dir() {
                h.update(b"d");
                walk(&e.path(), &child_rel, h, n)?;
            } else {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                h.update(format!("f{}:{mtime}", meta.len()).as_bytes());
                *n += 1;
            }
            h.update([0]);
        }
        Some(())
    }
    if !dir.is_dir() {
        return None;
    }
    let mut h = Sha256::new();
    let mut n = 0usize;
    walk(dir, "", &mut h, &mut n)?;
    (n > 0).then(|| hex::encode(h.finalize()))
}

fn first_app_in(products_dir: &Path) -> Option<PathBuf> {
    let mut apps: Vec<PathBuf> = fs::read_dir(products_dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("app"))
        .collect();
    apps.sort();
    apps.into_iter().next()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn marker_path(derived_data: &Path, products_subdir: &str) -> PathBuf {
    derived_data
        .join(MARKER_DIR)
        .join(format!("{products_subdir}.json"))
}

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn write_json_atomic(path: &Path, v: &Value) -> Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&tmp, serde_json::to_vec_pretty(v)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

// ------------------------------------------------------------------------------ store

pub fn store_root(cache_base: &Path) -> PathBuf {
    cache_base.join("product-store")
}

fn keep_from_env() -> usize {
    std::env::var(ENV_REUSE_KEEP)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|n| *n >= 1)
        .unwrap_or(DEFAULT_KEEP)
}

/// Keep the `keep` most recently used stored builds of one repository.
pub fn trim_store(family_dir: &Path, keep: usize) {
    let Ok(rd) = fs::read_dir(family_dir) else {
        return;
    };
    let mut entries: Vec<(SystemTime, PathBuf)> = rd
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let stamp = e.path().join("entry.json");
            let t = fs::metadata(&stamp).and_then(|m| m.modified()).ok();
            match t {
                Some(t) => Some((t, e.path())),
                // A publication another process abandoned more than an hour ago.
                None if name.starts_with(".tmp-") => {
                    let old = e
                        .metadata()
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|d| d.as_secs() > 3600);
                    if old {
                        let _ = fs::remove_dir_all(e.path());
                    }
                    None
                }
                None => None,
            }
        })
        .collect();
    entries.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, path) in entries.into_iter().skip(keep) {
        let _ = fs::remove_dir_all(path);
    }
}

/// Remove stored builds of every repository that were not used for `max_age_days` (0 keeps all).
/// Returns how many were removed.
pub fn collect_old_stored_builds(cache_base: &Path, max_age_days: u64, now: SystemTime) -> u64 {
    if max_age_days == 0 {
        return 0;
    }
    let max_age = std::time::Duration::from_secs(max_age_days * 24 * 3600);
    let mut removed = 0u64;
    let Ok(families) = fs::read_dir(store_root(cache_base)) else {
        return 0;
    };
    for family in families.flatten() {
        let Ok(entries) = fs::read_dir(family.path()) else {
            continue;
        };
        for e in entries.flatten() {
            let used = fs::metadata(e.path().join("entry.json"))
                .and_then(|m| m.modified())
                .ok();
            let old = used
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|age| age > max_age);
            if old && fs::remove_dir_all(e.path()).is_ok() {
                removed += 1;
            }
        }
        // Drops the family directory once it is empty.
        let _ = fs::remove_dir(family.path());
    }
    removed
}

fn touch_file(path: &Path) {
    if let Ok(f) = fs::OpenOptions::new().append(true).open(path) {
        let _ = f.set_modified(SystemTime::now());
    }
}

/// Dependency paths recorded by the compilers (`.d` files under `intermediates`) that name an
/// existing file outside every root in `allowed`. Paths under a virtual `/^...` prefix are inside.
///
/// A dependency file restored from the compilation cache lists the paths of the worktree that
/// compiled it. A path inside one of `sibling_worktrees` (other worktrees of this repository)
/// therefore counts as inside when the same relative file exists under `checkout_root`.
pub fn external_inputs(
    intermediates: &Path,
    worktree: &Path,
    checkout_root: &Path,
    sibling_worktrees: &[PathBuf],
    allowed: &[PathBuf],
    limit: usize,
) -> Vec<String> {
    fn visit(dir: &Path, f: &mut dyn FnMut(&Path)) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                visit(&e.path(), f);
            } else if ft.is_file() && e.path().extension().and_then(|s| s.to_str()) == Some("d") {
                f(&e.path());
            }
        }
    }
    let allowed: Vec<String> = allowed.iter().flat_map(|p| path_spellings(p)).collect();
    let siblings: Vec<String> = sibling_worktrees
        .iter()
        .flat_map(|p| path_spellings(p))
        .collect();
    let mut seen: std::collections::BTreeSet<String> = Default::default();
    let mut found: Vec<String> = Vec::new();
    visit(intermediates, &mut |d_file| {
        if found.len() >= limit {
            return;
        }
        let Ok(text) = fs::read_to_string(d_file) else {
            return;
        };
        let text = text.replace("\\\n", " ");
        for line in text.lines() {
            let Some((_, deps)) = line.split_once(": ").or_else(|| line.split_once(":\t")) else {
                continue;
            };
            // Paths are separated by spaces; a space inside a path is written `\ `.
            for raw in deps.replace("\\ ", "\u{1}").split_whitespace() {
                let dep = raw.replace('\u{1}', " ");
                if dep.starts_with("/^") || !seen.insert(dep.clone()) {
                    continue;
                }
                let p = Path::new(&dep);
                let abs = if p.is_absolute() {
                    p.to_path_buf()
                } else if p.components().any(|c| matches!(c, Component::ParentDir)) {
                    worktree.join(p)
                } else {
                    continue;
                };
                let inside = |s: &str| {
                    allowed
                        .iter()
                        .any(|a| s == a || s.starts_with(&format!("{a}/")))
                };
                let abs_s = abs.to_string_lossy();
                if inside(&abs_s) {
                    continue;
                }
                let in_sibling = siblings.iter().any(|w| {
                    abs_s
                        .strip_prefix(w.as_str())
                        .and_then(|r| r.strip_prefix('/'))
                        .is_some_and(|r| checkout_root.join(r).is_file())
                });
                if in_sibling {
                    continue;
                }
                let Ok(real) = fs::canonicalize(&abs) else {
                    continue;
                };
                if !real.is_file() || inside(&real.to_string_lossy()) {
                    continue;
                }
                if found.len() < limit {
                    found.push(dep);
                }
            }
        }
    });
    found
}

// ------------------------------------------------------------------------------ pipeline glue

/// Products ready to use without running `xcodebuild`.
#[derive(Debug, Clone)]
pub struct ReuseHit {
    pub app_path: Option<String>,
    /// Diagnostics of the build that produced the products, with this worktree's paths.
    pub diagnostics: Value,
}

/// Per-build state for [`crate::run_local_pipeline`]: `try_reuse` -> (`before_real_build` ->
/// `after_real_build`) -> `json`.
pub struct ReuseSession {
    enabled: bool,
    /// The background build started after a clone: never answers from a clone, keeps it in place.
    rebuild: bool,
    worktree: PathBuf,
    derived_data: PathBuf,
    cache_base: PathBuf,
    /// Dependency snapshot store consulted for trusted local builds only (`None` disables store lookup).
    dep_snapshot_store: Option<PathBuf>,
    products_subdir: String,
    family: String,
    config: String,
    /// Optional pre-build tree fingerprint prefetched before acquiring the build lock.
    /// Consumed once in [`Self::try_reuse`]; invalidated on lock wait or generator runs.
    prefetched_tree: Option<TreeFingerprint>,
    tree: Option<TreeFingerprint>,
    key: Option<String>,
    /// [`request_digest`] of this build and what to record about it, for a clone's marker.
    request: Option<String>,
    answer: Value,
    report: Value,
}

impl ReuseSession {
    /// `eligible`: the caller's own conditions (a plain trusted `build`, not a dry run).
    pub fn new(
        worktree: &Path,
        derived_data: &Path,
        cache_base: &Path,
        products_subdir: &str,
        eligible: bool,
    ) -> Self {
        let mode = std::env::var(ENV_REUSE)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let on = matches!(mode.as_str(), "on" | "1" | "yes" | "true" | MODE_REBUILD);
        let mut s = Self::with_enabled(
            worktree,
            derived_data,
            cache_base,
            products_subdir,
            eligible && on,
        );
        s.rebuild = s.enabled && mode == MODE_REBUILD;
        s
    }

    pub fn with_enabled(
        worktree: &Path,
        derived_data: &Path,
        cache_base: &Path,
        products_subdir: &str,
        enabled: bool,
    ) -> Self {
        Self {
            enabled,
            rebuild: false,
            worktree: worktree.to_path_buf(),
            derived_data: derived_data.to_path_buf(),
            cache_base: cache_base.to_path_buf(),
            dep_snapshot_store: enabled.then(|| dep_snapshot_store_root(cache_base)),
            products_subdir: products_subdir.to_string(),
            family: String::new(),
            config: String::new(),
            prefetched_tree: None,
            tree: None,
            key: None,
            request: None,
            answer: Value::Null,
            report: json!({ "state": "off" }),
        }
    }

    /// Override or disable the dependency snapshot store used during fingerprinting.
    pub fn with_dep_snapshot_store(mut self, store: Option<PathBuf>) -> Self {
        self.dep_snapshot_store = store;
        self
    }

    /// Supply a tree fingerprint already computed earlier in this build so [`Self::try_reuse`]
    /// avoids a duplicate pre-build tree walk. Callers must pass `None` after waiting on the
    /// build lock or running a project generator.
    pub fn set_prefetched_tree(&mut self, tree: Option<TreeFingerprint>) {
        self.prefetched_tree = tree;
    }

    fn compute_tree_fingerprint(&self) -> Result<TreeFingerprint, String> {
        tree_fingerprint_with_snapshot_store(&self.worktree, self.dep_snapshot_store.as_deref())
    }

    fn products_dir(&self) -> PathBuf {
        self.derived_data
            .join("Build")
            .join("Products")
            .join(&self.products_subdir)
    }

    /// Where a clone of a stored build lives in this worktree's DerivedData.
    fn cloned_dir(&self) -> PathBuf {
        self.derived_data
            .join(REUSED_DIR)
            .join(&self.products_subdir)
    }

    fn dir_for_kind(&self, kind: Option<&str>) -> PathBuf {
        if kind == Some("built") {
            self.products_dir()
        } else {
            self.cloned_dir()
        }
    }

    /// Record the request this build answers (see [`cloned_answer_for_request`]).
    pub fn set_request(&mut self, request: Option<String>, answer: Value) {
        self.request = request;
        self.answer = answer;
    }

    /// True when product reuse is active for this build (`XCLOOM_CACHE_REUSE_PRODUCTS` on and eligible).
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// True for the background build started after a clone.
    pub fn is_background_rebuild(&self) -> bool {
        self.rebuild
    }

    /// Re-compute and atomically update this worktree's marker `products_signature` after
    /// post-processing a reused product in place (for example Keychain-less iOS re-signing after a
    /// clone or credential change) so the next identical build gets a `"current"` hit.
    pub fn refresh_products_signature(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let marker = marker_path(&self.derived_data, &self.products_subdir);
        let Some(mut m) = read_json(&marker) else {
            return Ok(());
        };
        let dir = self.dir_for_kind(m["kind"].as_str());
        let Some(sig) = products_signature(&dir) else {
            return Ok(());
        };
        if let Some(obj) = m.as_object_mut() {
            obj.insert("products_signature".into(), Value::String(sig));
            obj.insert("at".into(), json!(now_secs()));
        }
        write_json_atomic(&marker, &m)
    }

    fn family_dir(&self) -> PathBuf {
        store_root(&self.cache_base).join(&self.family)
    }

    /// Return products for this exact build if they exist: the worktree's own when nothing
    /// changed since they were built, otherwise a clone of a stored build when this worktree has
    /// no build state of its own.
    pub fn try_reuse(&mut self, id: &BuildIdentity<'_>) -> Option<ReuseHit> {
        if !self.enabled {
            return None;
        }
        let t0 = Instant::now();
        let tree = match self.prefetched_tree.take() {
            Some(t) => t,
            None => match self.compute_tree_fingerprint() {
                Ok(t) => t,
                Err(reason) => {
                    self.report = json!({ "state": "unavailable", "reason": reason });
                    return None;
                }
            },
        };
        self.family = crate::cache_explain::repo_family_id(&self.worktree);
        self.config = config_digest(id);
        let key = reuse_key(&self.config, &tree);
        self.tree = Some(tree);
        self.key = Some(key.clone());
        let marker = marker_path(&self.derived_data, &self.products_subdir);

        // 1. Products this worktree already has for this key, unchanged since they were recorded.
        if let Some(m) = read_json(&marker) {
            let kind = m["kind"].as_str();
            let dir = self.dir_for_kind(kind);
            if m["key"].as_str() == Some(key.as_str())
                && !(self.rebuild && kind != Some("built"))
                && m["products_signature"].as_str().is_some()
                && m["products_signature"].as_str() == products_signature(&dir).as_deref()
            {
                let entry = read_json(&self.family_dir().join(&key).join("entry.json"));
                let diagnostics = m.get("diagnostics").cloned().unwrap_or_else(|| json!([]));
                self.report = json!({
                    "state": "current",
                    "key": key,
                    "products": m["kind"],
                    "debug_info": debug_info_json(&m, entry.as_ref()),
                    "seconds": t0.elapsed().as_secs_f64(),
                });
                return Some(ReuseHit {
                    app_path: first_app_in(&dir).map(|p| p.to_string_lossy().into_owned()),
                    diagnostics,
                });
            }
        }
        if self.rebuild {
            self.report = json!({ "state": "miss", "key": key, "reason": "background build of this worktree's own build state" });
            return None;
        }

        // 2. A stored build of the same tree.
        let entry_dir = self.family_dir().join(&key);
        let Some(entry) = read_json(&entry_dir.join("entry.json")) else {
            self.report = json!({ "state": "miss", "key": key, "reason": self.miss_reason() });
            return None;
        };
        let stored = entry_dir.join("Products").join(&self.products_subdir);
        if entry["products_signature"].as_str().is_none()
            || entry["products_signature"].as_str() != products_signature(&stored).as_deref()
        {
            // Damaged or half-deleted: never serve it again.
            let _ = fs::remove_dir_all(&entry_dir);
            self.report = json!({ "state": "miss", "key": key, "reason": "the stored build was damaged and has been removed" });
            return None;
        }
        let cloned = self.cloned_dir();
        let origin_wt = entry["worktree"].as_str().unwrap_or("").to_string();
        let origin_dd = entry["derived_data"].as_str().unwrap_or("").to_string();
        let relocated = (|| -> Result<crate::macho_rpath::RelocateReport> {
            let _ = fs::remove_file(&marker);
            xcloom_core::fs_clone::clone_or_copy_entry(&stored, &cloned)?;
            // Binaries name the directory they were linked in as a run path; make it this one.
            if origin_dd.is_empty() {
                bail!("the stored build does not record where it was built");
            }
            let origin_products = Path::new(&origin_dd)
                .join("Build")
                .join("Products")
                .join(&self.products_subdir);
            // The spelling Xcode itself links with (it drops a leading `/private`).
            let to = path_spellings(&cloned)
                .into_iter()
                .min_by_key(|s| s.len())
                .unwrap_or_else(|| cloned.to_string_lossy().into_owned());
            let map: Vec<(String, String)> = path_spellings(&origin_products)
                .into_iter()
                .map(|from| (from, to.clone()))
                .collect();
            crate::macho_rpath::relocate_products(&cloned, &map)
        })();
        let relocated = match relocated {
            Ok(r) => r,
            Err(e) => {
                let _ = fs::remove_dir_all(&cloned);
                self.report = json!({ "state": "miss", "key": key, "reason": format!("cloning the stored build failed: {e:#}") });
                return None;
            }
        };
        touch_file(&entry_dir.join("entry.json"));
        let diagnostics = rewrite_diagnostic_paths(
            &entry["diagnostics"],
            &origin_wt,
            &self.worktree.to_string_lossy(),
        );
        let marker_json = json!({
            "key": key,
            "kind": "cloned",
            "products_signature": products_signature(&cloned),
            "from_worktree": origin_wt,
            "from_derived_data": origin_dd,
            "diagnostics": diagnostics,
            "request": self.request,
            "answer": self.answer,
            "at": now_secs(),
        });
        if let Err(e) = write_json_atomic(&marker, &marker_json) {
            let _ = fs::remove_dir_all(&cloned);
            self.report = json!({ "state": "miss", "key": key, "reason": format!("recording the clone failed: {e}") });
            return None;
        }
        self.report = json!({
            "state": "cloned",
            "key": key,
            "from_worktree": origin_wt,
            "built_at": entry["at"],
            "run_paths_rewritten": relocated.rpaths_rewritten,
            "binaries_resigned": relocated.files_rewritten,
            "debug_info": debug_info_json(&marker_json, Some(&entry)),
            "seconds": t0.elapsed().as_secs_f64(),
        });
        Some(ReuseHit {
            app_path: first_app_in(&cloned).map(|p| p.to_string_lossy().into_owned()),
            diagnostics,
        })
    }

    /// Why no stored build matches, compared with the most recent stored build of this repository.
    fn miss_reason(&self) -> String {
        let Some(tree) = &self.tree else {
            return String::new();
        };
        let Ok(rd) = fs::read_dir(self.family_dir()) else {
            return "no stored build of this repository".into();
        };
        let mut entries: Vec<(SystemTime, Value)> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path().join("entry.json");
                Some((fs::metadata(&p).ok()?.modified().ok()?, read_json(&p)?))
            })
            .collect();
        entries.sort_by_key(|a| std::cmp::Reverse(a.0));
        if entries.is_empty() {
            return "no stored build of this repository".into();
        }
        let same_config: Vec<&Value> = entries
            .iter()
            .map(|e| &e.1)
            .filter(|e| e["config"].as_str() == Some(&self.config))
            .collect();
        if same_config.is_empty() {
            return "stored builds used a different build configuration, environment, Xcode or XCLoom version".into();
        }
        if let Some(e) = same_config
            .iter()
            .find(|e| e["tree_base"].as_str() == Some(&tree.base))
        {
            let mut diff: Vec<String> = Vec::new();
            let stored = e["ignored"].as_object();
            for (p, d) in &tree.ignored {
                if stored.and_then(|o| o.get(p)).and_then(|v| v.as_str()) != Some(d.as_str()) {
                    diff.push(p.clone());
                }
            }
            if let Some(o) = stored {
                for p in o.keys().filter(|p| !tree.ignored.contains_key(*p)) {
                    diff.push(p.clone());
                }
            }
            diff.sort();
            diff.dedup();
            let n = diff.len();
            diff.truncate(5);
            return format!(
                "{n} git-ignored file(s) differ from the stored build of this commit: {}",
                diff.join(", ")
            );
        }
        if same_config
            .iter()
            .any(|e| e["head"].as_str() == Some(&tree.head))
        {
            return "tracked or untracked files differ from the stored build of this commit".into();
        }
        "no stored build of this commit".into()
    }

    /// Call right before `xcodebuild` runs: what was recorded about this worktree's products stops
    /// being true, and a clone of an older tree is dropped. The background build started after a
    /// clone leaves both alone, because the clone is still what callers were given.
    pub fn before_real_build(&mut self) {
        if self.rebuild {
            return;
        }
        let marker = marker_path(&self.derived_data, &self.products_subdir);
        let _ = fs::remove_file(&marker);
        let _ = fs::remove_dir_all(self.cloned_dir());
    }

    /// After a successful real build: record this worktree's products and store a clone of them
    /// for other worktrees. `diagnostics` is what the build reported; `resolved_packages` says
    /// whether the package graph is pinned by a `Package.resolved` inside the checkout.
    pub fn after_real_build(
        &mut self,
        id: &BuildIdentity<'_>,
        diagnostics: &Value,
        developer_dir: &str,
        resolved_packages: bool,
    ) {
        if !self.enabled || self.report["state"].as_str() != Some("miss") {
            return;
        }
        let outcome = self.record_and_store(id, diagnostics, developer_dir, resolved_packages);
        if let Some(o) = self.report.as_object_mut() {
            o.insert("stored".into(), json!(outcome.is_ok()));
            if let Err(why) = outcome {
                o.insert("not_stored_reason".into(), json!(why));
            }
        }
    }

    fn record_and_store(
        &self,
        id: &BuildIdentity<'_>,
        diagnostics: &Value,
        developer_dir: &str,
        resolved_packages: bool,
    ) -> Result<(), String> {
        let (Some(tree_before), Some(key)) = (self.tree.as_ref(), self.key.as_ref()) else {
            return Err("no key was computed before the build".into());
        };
        // The build must have seen one tree: a file edited while it ran makes the products a mix.
        if self.compute_tree_fingerprint()? != *tree_before {
            return Err("the source tree changed while the build ran".into());
        }
        let products = self.products_dir();
        let sig = products_signature(&products)
            .ok_or_else(|| format!("no products in {}", products.display()))?;

        // Inputs the key does not cover: nothing is recorded, so the next build runs xcodebuild.
        let has_checkouts = self
            .derived_data
            .join("SourcePackages")
            .join("checkouts")
            .read_dir()
            .map(|mut d| d.next().is_some())
            .unwrap_or(false);
        if has_checkouts && !resolved_packages {
            return Err(
                "remote Swift packages are not pinned by a Package.resolved in the checkout".into(),
            );
        }
        let top =
            git(&self.worktree, &["rev-parse", "--show-toplevel"]).map_err(|e| e.to_string())?;
        let mut allowed = vec![
            self.derived_data.clone(),
            self.cache_base.clone(),
            PathBuf::from(String::from_utf8_lossy(&top).trim()),
        ];
        if !developer_dir.is_empty() {
            let dev = Path::new(developer_dir);
            // `<Xcode>.app/Contents/Developer` -> the whole Xcode bundle (identified by its build).
            allowed.push(
                dev.ancestors()
                    .nth(2)
                    .filter(|p| p.extension().is_some())
                    .unwrap_or(dev)
                    .to_path_buf(),
            );
        }
        let checkout_root = allowed
            .get(2)
            .cloned()
            .unwrap_or_else(|| self.worktree.clone());
        let siblings: Vec<PathBuf> = git(&self.worktree, &["worktree", "list", "--porcelain"])
            .map(|out| {
                String::from_utf8_lossy(&out)
                    .lines()
                    .filter_map(|l| l.strip_prefix("worktree "))
                    .map(PathBuf::from)
                    .collect()
            })
            .unwrap_or_default();
        let external = external_inputs(
            &self
                .derived_data
                .join("Build")
                .join("Intermediates.noindex"),
            &self.worktree,
            &checkout_root,
            &siblings,
            &allowed,
            3,
        );
        if !external.is_empty() {
            return Err(format!(
                "the build read files outside the checkout: {}",
                external.join(", ")
            ));
        }

        write_json_atomic(
            &marker_path(&self.derived_data, &self.products_subdir),
            &json!({
                "key": key,
                "kind": "built",
                "products_signature": sig,
                "diagnostics": diagnostics,
                "at": now_secs(),
            }),
        )
        .map_err(|e| format!("recording the build failed: {e}"))?;
        if !self.rebuild {
            let _ = fs::remove_dir_all(self.cloned_dir());
        }

        let family_dir = self.family_dir();
        let entry_dir = family_dir.join(key);
        if entry_dir.join("entry.json").is_file() {
            touch_file(&entry_dir.join("entry.json"));
            return Ok(());
        }
        let tmp = family_dir.join(format!(".tmp-{}-{}", std::process::id(), now_secs()));
        let res: Result<()> = (|| {
            let stored = tmp.join("Products").join(&self.products_subdir);
            xcloom_core::fs_clone::clone_or_copy_entry(&products, &stored)?;
            let stored_sig = products_signature(&stored).context("stored products are empty")?;
            write_json_atomic(
                &tmp.join("entry.json"),
                &json!({
                    "key": key,
                    "config": self.config,
                    "tree_base": tree_before.base,
                    "head": tree_before.head,
                    "ignored": tree_before.ignored,
                    "products_subdir": self.products_subdir,
                    "products_signature": stored_sig,
                    "worktree": self.worktree.to_string_lossy(),
                    "derived_data": self.derived_data.to_string_lossy(),
                    "xcode_build": id.xcode_build,
                    "diagnostics": diagnostics,
                    "at": now_secs(),
                }),
            )?;
            // Another build of the same tree may have stored it first; either copy is valid.
            if fs::rename(&tmp, &entry_dir).is_err() && !entry_dir.join("entry.json").is_file() {
                bail!("could not move the stored build into place");
            }
            Ok(())
        })();
        let _ = fs::remove_dir_all(&tmp);
        res.map_err(|e| format!("storing the build failed: {e}"))?;
        trim_store(&family_dir, keep_from_env());
        Ok(())
    }

    /// `product_reuse` in the build's JSON result.
    pub fn json(&self) -> Value {
        self.report.clone()
    }
}

/// Start one real build of the worktree in the background by running this `xcloom build` command
/// again. It waits for the per-worktree build lock, builds with `xcodebuild`, and records the
/// result; its output goes to `log`. Returns what was done, for the build's JSON result.
pub fn start_background_build(log: &Path) -> Value {
    if !matches!(
        std::env::var(ENV_PREWARM)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "on" | "1" | "yes" | "true"
    ) {
        return json!({ "started": false, "reason": format!("{ENV_PREWARM} is not on") });
    }
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // Only the `build` command can be repeated as it is (not the MCP server or `xcloom dev`).
    if args.get(1).and_then(|a| a.to_str()) != Some("build") {
        return json!({ "started": false, "reason": "only `xcloom build` starts a background build" });
    }
    let spawn = || -> Result<u32> {
        let exe = std::env::current_exe()?;
        if let Some(p) = log.parent() {
            fs::create_dir_all(p)?;
        }
        let out = fs::File::create(log)?;
        let err = out.try_clone()?;
        let mut cmd = Command::new(exe);
        cmd.args(&args[1..])
            .env(ENV_REUSE, MODE_REBUILD)
            .env(ENV_PREWARM, "off")
            .stdin(std::process::Stdio::null())
            .stdout(out)
            .stderr(err);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Its own process group: it outlives this command and a Ctrl-C meant for it.
            cmd.process_group(0);
        }
        Ok(cmd.spawn()?.id())
    };
    match spawn() {
        Ok(pid) => json!({ "started": true, "pid": pid, "log": log.to_string_lossy() }),
        Err(e) => json!({ "started": false, "reason": format!("{e:#}") }),
    }
}

/// Where the debugger finds debug information for the returned products. A Debug build keeps it
/// in the object files of the DerivedData that linked the products.
fn debug_info_json(marker: &Value, entry: Option<&Value>) -> Value {
    if marker["kind"].as_str() == Some("built") {
        return json!({ "object_files": "this worktree's DerivedData" });
    }
    let from = marker["from_derived_data"]
        .as_str()
        .or_else(|| entry.and_then(|e| e["derived_data"].as_str()))
        .unwrap_or("");
    let present = !from.is_empty()
        && Path::new(from)
            .join("Build")
            .join("Intermediates.noindex")
            .is_dir();
    json!({
        "object_files": from,
        "present": present,
        "note": "breakpoints and variables resolve while that DerivedData is unchanged; a real build in this worktree makes them independent of it",
    })
}

/// Replace the worktree prefix of every `file` in a diagnostics array.
fn rewrite_diagnostic_paths(diagnostics: &Value, from: &str, to: &str) -> Value {
    let Some(items) = diagnostics.as_array() else {
        return json!([]);
    };
    if from.is_empty() || from == to {
        return diagnostics.clone();
    }
    let mut out = items.clone();
    for d in &mut out {
        if let Some(f) = d.get("file").and_then(|v| v.as_str())
            && let Some(rest) = f.strip_prefix(from)
            && (rest.is_empty() || rest.starts_with('/'))
        {
            d["file"] = json!(format!("{to}{rest}"));
        }
    }
    Value::Array(out)
}

#[cfg(test)]
#[path = "product_reuse_tests.rs"]
mod tests;
