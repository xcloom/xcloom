//! Fixed-path warm build slots for multi-worktree local `xcodebuild` runs.
//!
//! Several git worktrees of one repository share a bounded pool of fixed-path slots under
//! `<cache_dir>/warm-slots/<repo_key>/slot-<0..N-1>/`, each pairing a mirrored `src/` checkout
//! with a persistent `DerivedData/` directory bound to that fixed path. Content-diff syncing
//! (accelerated by a per-slot metadata manifest) leaves unchanged files untouched (preserving
//! their `mtime` and inode for Xcode/llbuild) while bumping the `mtime` of changed files so
//! checkouts of older commits always trigger recompilation.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Enable or disable fixed-path warm build slots (`0`/`off`/`false`/`no` disables; default enabled on macOS).
pub const ENV_WARM_SLOTS: &str = "XCLOOM_WARM_SLOTS";
/// Maximum number of warm build slots per repository family (default `3`, clamped to `1..=16`).
pub const ENV_WARM_SLOTS_MAX: &str = "XCLOOM_WARM_SLOTS_MAX";
/// Maximum seconds to wait when all warm build slots are busy before falling back in-place (default `15`).
pub const ENV_WARM_SLOTS_WAIT_SECS: &str = "XCLOOM_WARM_SLOTS_WAIT_SECS";

pub const DEFAULT_WARM_SLOTS_MAX: usize = 3;
pub const MIN_WARM_SLOTS_MAX: usize = 1;
pub const MAX_WARM_SLOTS_MAX: usize = 16;
pub const DEFAULT_WARM_SLOTS_WAIT_SECS: u64 = 15;

/// Directory/file names skipped consistently across eligibility scan, worktree sync, and pruning.
/// Note: `xcuserdata` is intentionally NOT skipped as a whole so user-local `.xcscheme` files
/// under `xcuserdata/*/xcschemes` stay available; volatile Xcode UI/debugger state inside it
/// (`xcdebugger`, `*.xcuserstate`) is skipped instead.
const SKIP_ENTRY_NAMES: &[&str] = &[
    ".git",
    "DerivedData",
    ".xcloom",
    ".DS_Store",
    ".build",
    "SourcePackages",
    ".xcloom-gen-stamp",
    "xcdebugger",
];

static TEMP_SYNC_SEQ: AtomicU64 = AtomicU64::new(1);

/// Resolved warm build slots configuration.
#[derive(Debug, Clone)]
pub struct WarmSlotConfig {
    pub enabled: bool,
    pub max_slots: usize,
    pub wait_timeout: Duration,
}

impl Default for WarmSlotConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_slots: DEFAULT_WARM_SLOTS_MAX,
            wait_timeout: Duration::from_secs(DEFAULT_WARM_SLOTS_WAIT_SECS),
        }
    }
}

impl WarmSlotConfig {
    /// Resolve configuration from CLI flag + environment lookup (injectable for tests).
    pub fn from_lookup(no_warm_slots: bool, get: impl Fn(&str) -> Option<String>) -> Self {
        let env_enabled = !matches!(
            get(ENV_WARM_SLOTS)
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref(),
            Some("0" | "off" | "no" | "false" | "disable" | "disabled")
        );
        let max_slots = get(ENV_WARM_SLOTS_MAX)
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_WARM_SLOTS_MAX)
            .clamp(MIN_WARM_SLOTS_MAX, MAX_WARM_SLOTS_MAX);
        let wait_secs = get(ENV_WARM_SLOTS_WAIT_SECS)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_WARM_SLOTS_WAIT_SECS);
        Self {
            enabled: !no_warm_slots && env_enabled,
            max_slots,
            wait_timeout: Duration::from_secs(wait_secs),
        }
    }

    pub fn from_process_env(no_warm_slots: bool) -> Self {
        Self::from_lookup(no_warm_slots, |k| std::env::var(k).ok())
    }
}

/// JSON metadata stored inside `slot.lock`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarmSlotMetadata {
    pub pid: u32,
    pub worktree_path: String,
    pub git_head: String,
    pub last_used_unix_s: u64,
}

/// Statistics returned by [`sync_worktree_to_slot`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WarmSlotSyncStats {
    pub synced_files: usize,
    pub unchanged_files: usize,
    pub removed_files: usize,
    pub sync_ms: f64,
}

/// Report emitted in the local `xcodebuild` build JSON as `"warm_slot"`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WarmSlotReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_files: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unchanged_files: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_files: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affinity_hit: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

impl WarmSlotReport {
    pub fn skipped(reason: impl Into<String>) -> Self {
        Self {
            skipped_reason: Some(reason.into()),
            ..Default::default()
        }
    }

    pub fn active(slot_index: usize, affinity_hit: bool, stats: &WarmSlotSyncStats) -> Self {
        Self {
            slot_index: Some(slot_index),
            synced_files: Some(stats.synced_files),
            unchanged_files: Some(stats.unchanged_files),
            removed_files: Some(stats.removed_files),
            sync_ms: Some(stats.sync_ms),
            affinity_hit: Some(affinity_hit),
            skipped_reason: None,
        }
    }
}

/// Eligibility verdict for using a warm build slot on a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarmSlotEligibility {
    Eligible,
    Bypass(String),
}

/// Parameters for [`prepare_warm_slot`].
#[derive(Debug, Clone)]
pub struct WarmSlotRequest {
    pub caller_repo: PathBuf,
    pub cache_dir: PathBuf,
    pub workspace_root: Option<PathBuf>,
    pub no_warm_slots: bool,
    pub untrusted_pr: bool,
    pub derived_data_override: bool,
    pub quiet: bool,
}

/// Outcome of preparing warm build slots for one `xcodebuild` run.
pub enum WarmSlotPreparation {
    Active {
        lease: WarmSlotLease,
        report: WarmSlotReport,
    },
    Skipped(WarmSlotReport),
}

/// Status snapshot of one warm build slot (`xcloom xcodebuild --status`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarmSlotStatusEntry {
    pub slot_index: usize,
    pub slot_dir: PathBuf,
    pub locked: bool,
    pub warm: bool,
    pub pid: u32,
    pub worktree_path: String,
    pub git_head: String,
    pub last_used_unix_s: u64,
    pub derived_data_bytes: u64,
}

/// Result of cleaning a repository's warm slot pool (`xcloom clean` / `xcloom xcodebuild --clean`).
#[derive(Debug, Clone, Default)]
pub struct WarmSlotCleanOutcome {
    pub removed: Vec<(PathBuf, u64)>,
    pub skipped_notes: Vec<String>,
}

/// Root directory under `<cache_dir>` containing all per-repository warm slot pools.
pub fn warm_slots_root(cache_dir: &Path) -> PathBuf {
    cache_dir.join("warm-slots")
}

/// Resolve the git worktree's own `GIT_DIR` (canonicalized) when `repo_dir` is inside a git
/// repository, so `xcodebuild` Run Script phases can be given `GIT_DIR` + `GIT_WORK_TREE`
/// pointing at the real checkout even while executing inside `slot/src`.
pub fn resolve_git_dir(repo_dir: &Path) -> Option<PathBuf> {
    let canon_repo = fs::canonicalize(repo_dir).unwrap_or_else(|_| repo_dir.to_path_buf());
    // Walk up from `canon_repo` to find the worktree root `.git` without spawning `git`.
    let mut cur = canon_repo.as_path();
    loop {
        let dot_git = cur.join(".git");
        if let Ok(meta) = fs::metadata(&dot_git) {
            if meta.is_dir() {
                return Some(fs::canonicalize(&dot_git).unwrap_or(dot_git));
            }
            if meta.is_file()
                && let Ok(raw) = fs::read_to_string(&dot_git)
                && let Some(target) = raw
                    .lines()
                    .next()
                    .and_then(|l| l.trim().strip_prefix("gitdir:"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let p = Path::new(target);
                let abs = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    cur.join(p)
                };
                if abs.is_dir() {
                    return Some(fs::canonicalize(&abs).unwrap_or(abs));
                }
            }
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    let out = Command::new("git")
        .args([
            "-C",
            &canon_repo.to_string_lossy(),
            "rev-parse",
            "--absolute-git-dir",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(&raw);
    Some(fs::canonicalize(&p).unwrap_or(p))
}

/// Find `(worktree_toplevel, git_common_dir)` quickly without spawning `git` when `.git` is an
/// ancestor of `repo_dir`, falling back to `git rev-parse` otherwise.
pub(crate) fn resolve_git_toplevel_and_common_dir(repo_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let canon_repo = fs::canonicalize(repo_dir).unwrap_or_else(|_| repo_dir.to_path_buf());
    let mut cur = canon_repo.as_path();
    loop {
        if let Some(common) = crate::cache_explain::fast_git_common_dir(cur) {
            let canon_top = fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
            let canon_common = fs::canonicalize(&common).unwrap_or(common);
            return Some((canon_top, canon_common));
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    let out = Command::new("git")
        .args([
            "-C",
            &canon_repo.to_string_lossy(),
            "rev-parse",
            "--show-toplevel",
            "--git-common-dir",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines();
    let top_raw = lines.next()?.trim();
    let common_raw = lines.next()?.trim();
    if top_raw.is_empty() || common_raw.is_empty() {
        return None;
    }
    let top = PathBuf::from(top_raw);
    let common = {
        let p = PathBuf::from(common_raw);
        if p.is_absolute() {
            p
        } else {
            canon_repo.join(p)
        }
    };
    Some((
        fs::canonicalize(&top).unwrap_or(top),
        fs::canonicalize(&common).unwrap_or(common),
    ))
}

/// Derive a stable repository pool key shared across all git worktrees of one repository
/// (`git rev-parse --git-common-dir` + relative monorepo subpath from `--show-toplevel`,
/// canonicalized + SHA-256 prefix), falling back to the canonical directory path hash for
/// non-git directories. Sibling apps in a monorepo (`apps/AppA` vs `apps/AppB`) get isolated
/// slot pools while `wt1/apps/AppA` and `wt2/apps/AppA` share one pool.
pub fn repo_key_for_worktree(repo_dir: &Path) -> String {
    let canon_repo = fs::canonicalize(repo_dir).unwrap_or_else(|_| repo_dir.to_path_buf());
    let mut h = Sha256::new();
    h.update(b"xcloom-warm-slots-v2\0");
    if let Some((top, common)) = resolve_git_toplevel_and_common_dir(&canon_repo) {
        let rel_prefix = canon_repo
            .strip_prefix(&top)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        h.update(common.to_string_lossy().as_bytes());
        h.update(b"\0");
        h.update(rel_prefix.as_bytes());
    } else {
        h.update(canon_repo.to_string_lossy().as_bytes());
    }
    hex::encode(&h.finalize()[..12])
}

/// Resolve the repository's current `HEAD` commit SHA, or an empty string for non-git dirs.
pub fn read_git_head(repo_dir: &Path) -> String {
    if let Some(fast) = fast_read_git_head(repo_dir) {
        return fast;
    }
    Command::new("git")
        .args(["-C", &repo_dir.to_string_lossy(), "rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn fast_read_git_head(repo_dir: &Path) -> Option<String> {
    let gitdir = resolve_git_dir(repo_dir)?;
    let head_raw = fs::read_to_string(gitdir.join("HEAD")).ok()?;
    let head = head_raw.trim();
    if let Some(ref_name) = head.strip_prefix("ref:") {
        let ref_name = ref_name.trim();
        let common = resolve_git_toplevel_and_common_dir(repo_dir)
            .map(|(_, c)| c)
            .unwrap_or(gitdir);
        if let Ok(sha) = fs::read_to_string(common.join(ref_name)) {
            let trimmed = sha.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if let Ok(packed) = fs::read_to_string(common.join("packed-refs")) {
            for line in packed.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                    continue;
                }
                if let Some((sha, name)) = line.split_once(' ')
                    && name.trim() == ref_name
                    && !sha.trim().is_empty()
                {
                    return Some(sha.trim().to_string());
                }
            }
        }
        return None;
    }
    if head.len() >= 7 && head.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(head.to_string())
    } else {
        None
    }
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn should_skip_name(name: &str) -> bool {
    SKIP_ENTRY_NAMES.contains(&name) || name.ends_with(".xcuserstate")
}

use xcloom_core::fs_safe::{
    apfs_clone_or_copy, atomic_write_bytes, lexical_normalize, resolve_canonical_prefix,
    set_mtime_owner_safe,
};

/// Compute a relative path from `from_dir` to `to_target` (both canonicalized inside the same root).
fn relative_path_between(from_dir: &Path, to_target: &Path) -> PathBuf {
    let from_comps: Vec<Component<'_>> = from_dir.components().collect();
    let to_comps: Vec<Component<'_>> = to_target.components().collect();
    let mut common = 0usize;
    while common < from_comps.len()
        && common < to_comps.len()
        && from_comps[common] == to_comps[common]
    {
        common += 1;
    }
    let mut out = PathBuf::new();
    for _ in common..from_comps.len() {
        out.push("..");
    }
    for comp in &to_comps[common..] {
        out.push(comp.as_os_str());
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Known DerivedData / SDK / toolchain Xcode build variables whose `../` relative paths resolve
/// inside DerivedData or the Xcode SDK rather than escaping the repository source tree.
const SAFE_EXTERNAL_XCODE_VARS: &[&str] = &[
    "BUILT_PRODUCTS_DIR",
    "TARGET_BUILD_DIR",
    "DERIVED_FILE_DIR",
    "CONFIGURATION_BUILD_DIR",
    "CONFIGURATION_TEMP_DIR",
    "SDKROOT",
    "DEVELOPER_DIR",
    "PLATFORM_DIR",
    "TOOLCHAIN_DIR",
    "TEMP_DIR",
    "SYMROOT",
    "OBJROOT",
    "PODS_CONFIGURATION_BUILD_DIR",
    "PODS_BUILD_DIR",
];

fn strip_leading_xcode_var(s: &str) -> Option<(&str, &str)> {
    if let Some(rest) = s.strip_prefix("$(") {
        let (var, after) = rest.split_once(')')?;
        return Some((var, after));
    }
    if let Some(rest) = s.strip_prefix("${") {
        let (var, after) = rest.split_once('}')?;
        return Some((var, after));
    }
    if let Some(rest) = s.strip_prefix('$') {
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        if end > 0 {
            return Some((&rest[..end], &rest[end..]));
        }
    }
    None
}

fn strip_compiler_path_flag_prefix(token: &str) -> &str {
    for prefix in [
        "-fmodule-map-file=",
        "-iquote",
        "-isystem",
        "-I",
        "-F",
        "-L",
        "group:",
        "container:",
    ] {
        if let Some(rest) = token.strip_prefix(prefix)
            && !rest.is_empty()
        {
            return rest;
        }
    }
    token
}

/// Return `true` iff `raw_ref` (resolved relative to `base_dir`) may escape `canon_repo`.
/// Fails closed on unknown `$(VAR)/../...` expressions (such as `${PODS_ROOT}/../..`) while
/// accurately resolving `SRCROOT` / `SOURCE_ROOT` / `PROJECT_DIR` against `canon_repo` and
/// exempting DerivedData/SDK-only variables.
fn relative_ref_escapes_repo(base_dir: &Path, canon_repo: &Path, raw_ref: &str) -> bool {
    let trimmed = raw_ref.trim().trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | ';' | ',' | '(' | ')' | '[' | ']' | '{' | '}'
        )
    });
    let stripped =
        strip_compiler_path_flag_prefix(trimmed).trim_matches(|c| matches!(c, '"' | '\'' | ';'));
    if stripped.is_empty() || !stripped.contains("..") {
        return false;
    }
    // Ignore non-path double-dot tokens such as Swift range operators (`0..10`, `a...b`).
    let has_parent_segment = stripped == ".."
        || stripped.starts_with("../")
        || stripped.ends_with("/..")
        || stripped.contains("/../");
    if !has_parent_segment {
        return false;
    }
    // Mach-O dyld runtime rpath specifiers (`@executable_path/../../Frameworks`,
    // `@loader_path/../Frameworks`, `@rpath/...`) and URLs are never build-time repo escapes.
    if stripped.starts_with("@executable_path/")
        || stripped.starts_with("@loader_path/")
        || stripped.starts_with("@rpath/")
        || stripped.contains("://")
    {
        return false;
    }
    if let Some((var, after)) = strip_leading_xcode_var(stripped) {
        if matches!(var, "SRCROOT" | "SOURCE_ROOT" | "PROJECT_DIR") {
            let rel_part = after.trim_start_matches('/');
            if rel_part.is_empty() {
                return false;
            }
            let resolved = lexical_normalize(&canon_repo.join(rel_part));
            return !resolved.starts_with(canon_repo);
        }
        if SAFE_EXTERNAL_XCODE_VARS.contains(&var) {
            return false;
        }
        // Fail closed for other variable-prefixed parent traversals (e.g. `${PODS_ROOT}/../..`).
        return true;
    }
    if Path::new(stripped).is_absolute() {
        return false;
    }
    let resolved = lexical_normalize(&base_dir.join(stripped));
    !resolved.starts_with(canon_repo)
}

/// Tokenize text across quotes, whitespace, commas, semicolons, and brackets/parentheses,
/// returning candidate tokens that contain `..`.
fn extract_parent_ref_tokens(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = content.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let quote = b;
            let start = i + 1;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    let lit = &content[start..i];
                    if lit.contains("..") {
                        let is_list_or_flags = lit.split_whitespace().any(|t| {
                            t == "$(inherited)"
                                || t == "${inherited}"
                                || t.starts_with("@executable_path/")
                                || t.starts_with("@loader_path/")
                                || t.starts_with("@rpath/")
                                || t.starts_with('-')
                        });
                        if !is_list_or_flags {
                            out.push(lit.to_string());
                        }
                        for sub in lit.split_whitespace() {
                            if sub.contains("..") {
                                out.push(sub.to_string());
                            }
                        }
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else if b.is_ascii_whitespace()
            || matches!(
                b,
                b',' | b';' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'='
            )
        {
            i += 1;
        } else {
            let start = i;
            let mut paren_depth = 0u32;
            let mut brace_depth = 0u32;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                    paren_depth += 1;
                    i += 2;
                    continue;
                }
                if c == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    brace_depth += 1;
                    i += 2;
                    continue;
                }
                if c == b')' && paren_depth > 0 {
                    paren_depth -= 1;
                    i += 1;
                    continue;
                }
                if c == b'}' && brace_depth > 0 {
                    brace_depth -= 1;
                    i += 1;
                    continue;
                }
                if paren_depth == 0
                    && brace_depth == 0
                    && (c.is_ascii_whitespace()
                        || matches!(
                            c,
                            b',' | b';'
                                | b'('
                                | b')'
                                | b'['
                                | b']'
                                | b'{'
                                | b'}'
                                | b'='
                                | b'"'
                                | b'\''
                        ))
                {
                    break;
                }
                i += 1;
            }
            if i == start {
                i += 1;
                continue;
            }
            let tok = &content[start..i];
            if tok.contains("..") {
                out.push(tok.to_string());
            }
        }
    }
    out
}

fn scan_text_tokens_for_escape(raw: &str, base_dir: &Path, canon_repo: &Path) -> Option<String> {
    extract_parent_ref_tokens(raw)
        .into_iter()
        .find(|tok| relative_ref_escapes_repo(base_dir, canon_repo, tok))
}

fn is_swift_package_manifest(name: &str) -> bool {
    name == "Package.swift" || (name.starts_with("Package@swift-") && name.ends_with(".swift"))
}

fn scan_xcloom_json_for_escape(path: &Path, parent: &Path, canon_repo: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    for key in ["project", "workspace", "workspace_root"] {
        if let Some(s) = val.get(key).and_then(|v| v.as_str())
            && relative_ref_escapes_repo(parent, canon_repo, s)
        {
            return Some(s.to_string());
        }
    }
    None
}

/// Scan `Package.swift` / `Package@swift-*.swift`, `*.xcodeproj/project.pbxproj`,
/// `*.xcworkspace/contents.xcworkspacedata`, `*.xcconfig`, `.xcloom.json`, and `project.yml`
/// for parent-relative (`../`) references escaping `canon_repo`, and check every symlink inside
/// `canon_repo` for targets escaping `canon_repo`.
fn scan_repo_for_escapes(canon_repo: &Path) -> Result<Option<String>> {
    let mut stack = vec![canon_repo.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                return Ok(Some(format!(
                    "unreadable directory '{}': {err}",
                    dir.display()
                )));
            }
        };
        let mut entries: Vec<PathBuf> = Vec::new();
        for ent in rd {
            entries.push(ent?.path());
        }
        entries.sort();

        for path in entries {
            let name = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.is_empty() || should_skip_name(&name) {
                continue;
            }
            let meta = fs::symlink_metadata(&path)
                .with_context(|| format!("inspecting {}", path.display()))?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                if let Some(reason) = check_symlink_escape(&path, canon_repo)? {
                    return Ok(Some(reason));
                }
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let parent = path.parent().unwrap_or(canon_repo);
            if is_swift_package_manifest(&name) {
                if let Ok(raw) = fs::read_to_string(&path)
                    && let Some(escaped) = scan_text_tokens_for_escape(&raw, parent, canon_repo)
                {
                    return Ok(Some(format!(
                        "{name} references parent-relative path '{escaped}' escaping repo_dir"
                    )));
                }
            } else if name == "project.pbxproj"
                && parent.extension().and_then(|e| e.to_str()) == Some("xcodeproj")
            {
                let proj_root = parent.parent().unwrap_or(canon_repo);
                if let Ok(raw) = fs::read_to_string(&path)
                    && let Some(escaped) = scan_text_tokens_for_escape(&raw, proj_root, canon_repo)
                {
                    return Ok(Some(format!(
                            "project.pbxproj references parent-relative path '{escaped}' escaping repo_dir"
                        )));
                }
            } else if name == "contents.xcworkspacedata"
                && parent.extension().and_then(|e| e.to_str()) == Some("xcworkspace")
            {
                let ws_root = parent.parent().unwrap_or(canon_repo);
                if let Ok(raw) = fs::read_to_string(&path)
                    && let Some(escaped) = scan_text_tokens_for_escape(&raw, ws_root, canon_repo)
                {
                    return Ok(Some(format!(
                            "contents.xcworkspacedata references parent-relative path '{escaped}' escaping repo_dir"
                        )));
                }
            } else if name.ends_with(".xcconfig") {
                if let Ok(raw) = fs::read_to_string(&path) {
                    // Strip `//` comments per line before scanning xcconfig directives/flags.
                    let stripped: String = raw
                        .lines()
                        .map(|l| l.split("//").next().unwrap_or(l))
                        .collect::<Vec<_>>()
                        .join("\n");
                    if let Some(escaped) =
                        scan_text_tokens_for_escape(&stripped, parent, canon_repo)
                    {
                        return Ok(Some(format!(
                            "{name} references parent-relative path '{escaped}' escaping repo_dir"
                        )));
                    }
                }
            } else if name == "project.yml" {
                if let Ok(raw) = fs::read_to_string(&path) {
                    let stripped: String = raw
                        .lines()
                        .filter(|l| !l.trim_start().starts_with('#'))
                        .collect::<Vec<_>>()
                        .join("\n");
                    if let Some(escaped) =
                        scan_text_tokens_for_escape(&stripped, parent, canon_repo)
                    {
                        return Ok(Some(format!(
                            "project.yml references parent-relative path '{escaped}' escaping repo_dir"
                        )));
                    }
                }
            } else if name == ".xcloom.json"
                && let Some(escaped) = scan_xcloom_json_for_escape(&path, parent, canon_repo)
            {
                return Ok(Some(format!(
                    ".xcloom.json references parent-relative path '{escaped}' escaping repo_dir"
                )));
            }
        }
    }
    Ok(None)
}

fn check_symlink_escape(link_path: &Path, canon_repo: &Path) -> Result<Option<String>> {
    let target = fs::read_link(link_path)
        .with_context(|| format!("reading symlink {}", link_path.display()))?;
    let rel_display = link_path
        .strip_prefix(canon_repo)
        .unwrap_or(link_path)
        .display()
        .to_string();
    let candidate = if target.is_absolute() {
        lexical_normalize(&target)
    } else {
        let parent = link_path.parent().unwrap_or(canon_repo);
        lexical_normalize(&parent.join(&target))
    };
    if !candidate.starts_with(canon_repo) {
        return Ok(Some(format!(
            "symlink '{rel_display}' targets '{}' outside repo_dir",
            target.display()
        )));
    }
    // Also verify canonical target when it exists (catches chained symlinks escaping repo_dir).
    if let Ok(canon_target) = fs::canonicalize(link_path)
        && !canon_target.starts_with(canon_repo)
    {
        return Ok(Some(format!(
            "symlink '{rel_display}' resolves to '{}' outside repo_dir",
            canon_target.display()
        )));
    }
    Ok(None)
}

/// Find the deepest existing ancestor of `path` and return its Unix device ID (`st_dev`).
#[cfg(unix)]
fn volume_device_id(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let mut cur = path.to_path_buf();
    loop {
        if let Ok(meta) = fs::metadata(&cur) {
            return Some(meta.dev());
        }
        if !cur.pop() {
            return None;
        }
    }
}

#[cfg(not(unix))]
fn volume_device_id(_path: &Path) -> Option<u64> {
    None
}

/// Absolutize `archive_out` and path-valued `extra_xcode_args` against `caller_cwd` / `repo_real`
/// before changing `current_dir` into a warm slot `src/`. Returns `Err(reason)` if an opaque or
/// unresolvable relative path flag is present so the caller can safely bypass warm slots.
pub fn absolutize_xcodebuild_paths(
    caller_cwd: &Path,
    repo_real: &Path,
    archive_out: Option<&Path>,
    extra_xcode_args: &[String],
) -> std::result::Result<(Option<PathBuf>, Vec<String>), String> {
    let abs_archive = archive_out.map(|p| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            lexical_normalize(&caller_cwd.join(p))
        }
    });

    const PATH_VALUE_FLAGS: &[&str] = &[
        "-resultBundlePath",
        "-xcconfig",
        "-derivedDataPath",
        "-exportOptionsPlist",
        "-exportPath",
        "-archivePath",
        "-clonedSourcePackagesDirPath",
        "-packageCachePath",
        "-authenticationKeyPath",
    ];
    const PATH_SETTING_SUFFIXES: &[&str] = &["_DIR", "_PATH", "_FILE", "_PLIST", "_ROOT"];
    const PATH_SETTING_EXACT: &[&str] = &[
        "SYMROOT",
        "OBJROOT",
        "DSTROOT",
        "CODE_SIGN_ENTITLEMENTS",
        "GCC_PREFIX_HEADER",
        "SWIFT_OBJC_BRIDGING_HEADER",
    ];

    let mut out = Vec::with_capacity(extra_xcode_args.len());
    let mut i = 0;
    while i < extra_xcode_args.len() {
        let arg = &extra_xcode_args[i];
        if PATH_VALUE_FLAGS.contains(&arg.as_str()) {
            out.push(arg.clone());
            if let Some(val) = extra_xcode_args.get(i + 1) {
                let p = Path::new(val);
                if p.is_absolute() {
                    out.push(val.clone());
                } else {
                    let cwd_cand = lexical_normalize(&caller_cwd.join(p));
                    let repo_cand = lexical_normalize(&repo_real.join(p));
                    let chosen = if cwd_cand.exists() || !repo_cand.exists() {
                        cwd_cand
                    } else {
                        repo_cand
                    };
                    out.push(chosen.to_string_lossy().into_owned());
                }
                i += 2;
                continue;
            }
            return Err(format!("extra_xcode_args flag '{arg}' missing path value"));
        }
        if let Some((k, v)) = arg.split_once('=') {
            let key_base = k.split('[').next().unwrap_or(k).trim().to_ascii_uppercase();
            let is_path_setting = PATH_SETTING_EXACT.contains(&key_base.as_str())
                || PATH_SETTING_SUFFIXES
                    .iter()
                    .any(|suf| key_base.ends_with(suf));
            if is_path_setting && !v.is_empty() && !v.starts_with('/') && !v.starts_with('$') {
                if v.contains("..") {
                    return Err(format!(
                        "extra_xcode_args setting '{k}' contains relative parent path '{v}'"
                    ));
                }
                let p = Path::new(v);
                let cwd_cand = lexical_normalize(&caller_cwd.join(p));
                let repo_cand = lexical_normalize(&repo_real.join(p));
                let chosen = if cwd_cand.exists() {
                    cwd_cand
                } else if repo_cand.exists() {
                    repo_cand
                } else {
                    // Relative build setting that doesn't exist yet (e.g. project-relative INFOPLIST_FILE):
                    // keep untouched when it stays inside repo without `..`.
                    out.push(arg.clone());
                    i += 1;
                    continue;
                };
                out.push(format!("{k}={}", chosen.to_string_lossy()));
                i += 1;
                continue;
            }
            out.push(arg.clone());
            i += 1;
            continue;
        }
        // Unknown `-flag <relative-path>` containing `./` or `../`: fail closed to in-place.
        if arg.starts_with('-')
            && let Some(next) = extra_xcode_args.get(i + 1)
            && !next.starts_with('-')
            && (next.starts_with("./") || next.starts_with("../") || next.contains("/../"))
        {
            return Err(format!(
                "extra_xcode_args flag '{arg}' carries relative path '{next}'"
            ));
        }
        out.push(arg.clone());
        i += 1;
    }

    Ok((abs_archive, out))
}

/// Determine whether a local `xcodebuild` run is eligible for fixed-path warm build slots.
/// Fails closed to [`WarmSlotEligibility::Bypass`] with a clear reason on any unsafe layout.
pub fn check_warm_slot_eligibility(
    repo_dir: &Path,
    cache_dir: &Path,
    workspace_root: Option<&Path>,
    cfg: &WarmSlotConfig,
    untrusted_pr: bool,
    derived_data_override: bool,
) -> WarmSlotEligibility {
    check_warm_slot_eligibility_with_platform(
        repo_dir,
        cache_dir,
        workspace_root,
        cfg,
        untrusted_pr,
        derived_data_override,
        cfg!(target_os = "macos"),
    )
}

pub(crate) fn check_warm_slot_eligibility_with_platform(
    repo_dir: &Path,
    cache_dir: &Path,
    workspace_root: Option<&Path>,
    cfg: &WarmSlotConfig,
    untrusted_pr: bool,
    derived_data_override: bool,
    is_macos: bool,
) -> WarmSlotEligibility {
    if !is_macos {
        return WarmSlotEligibility::Bypass(
            "unsupported platform: warm build slots require macOS".to_string(),
        );
    }
    if !cfg.enabled {
        return WarmSlotEligibility::Bypass(
            "disabled via --no-warm-slots or XCLOOM_WARM_SLOTS=0".to_string(),
        );
    }
    if untrusted_pr {
        return WarmSlotEligibility::Bypass("disabled under --untrusted-pr".to_string());
    }
    if derived_data_override {
        return WarmSlotEligibility::Bypass("custom DerivedData override specified".to_string());
    }
    let Ok(canon_repo) = fs::canonicalize(repo_dir) else {
        return WarmSlotEligibility::Bypass(format!(
            "cannot canonicalize repo_dir '{}'",
            repo_dir.display()
        ));
    };
    let slots_root = warm_slots_root(cache_dir);
    let norm_slots_root =
        resolve_canonical_prefix(&slots_root).unwrap_or_else(|_| lexical_normalize(&slots_root));
    if norm_slots_root.starts_with(&canon_repo) || canon_repo.starts_with(&norm_slots_root) {
        return WarmSlotEligibility::Bypass(format!(
            "cache_dir '{}' overlaps repo_dir (preventing recursive warm-slot sync)",
            cache_dir.display()
        ));
    }
    if let Some(ws_root) = workspace_root.filter(|p| !p.as_os_str().is_empty()) {
        let ws_abs = if ws_root.is_absolute() {
            ws_root.to_path_buf()
        } else {
            canon_repo.join(ws_root)
        };
        let canon_ws = fs::canonicalize(&ws_abs).unwrap_or_else(|_| lexical_normalize(&ws_abs));
        if !canon_ws.starts_with(&canon_repo) {
            return WarmSlotEligibility::Bypass(format!(
                "workspace_root '{}' points outside repo_dir",
                ws_root.display()
            ));
        }
    }
    if let (Some(repo_dev), Some(cache_dev)) =
        (volume_device_id(&canon_repo), volume_device_id(&slots_root))
        && repo_dev != cache_dev
    {
        return WarmSlotEligibility::Bypass(
            "repo_dir and cache_dir are on different volumes".to_string(),
        );
    }
    match scan_repo_for_escapes(&canon_repo) {
        Ok(Some(reason)) => WarmSlotEligibility::Bypass(reason),
        Ok(None) => WarmSlotEligibility::Eligible,
        Err(err) => WarmSlotEligibility::Bypass(format!("eligibility scan error: {err}")),
    }
}

/// Exclusive RAII lease on one warm build slot. Releases `flock(2)` and updates `slot.lock` on Drop.
pub struct WarmSlotLease {
    slot_index: usize,
    src_dir: PathBuf,
    derived_data_dir: PathBuf,
    lock_file: File,
    worktree_path: PathBuf,
    git_head: String,
    affinity_hit: bool,
}

impl WarmSlotLease {
    pub fn slot_index(&self) -> usize {
        self.slot_index
    }

    pub fn src_dir(&self) -> &Path {
        &self.src_dir
    }

    pub fn derived_data_dir(&self) -> &Path {
        &self.derived_data_dir
    }

    pub fn affinity_hit(&self) -> bool {
        self.affinity_hit
    }
}

impl Drop for WarmSlotLease {
    fn drop(&mut self) {
        let meta = WarmSlotMetadata {
            pid: 0,
            worktree_path: self.worktree_path.display().to_string(),
            git_head: self.git_head.clone(),
            last_used_unix_s: now_unix_s(),
        };
        let _ = write_slot_metadata(&mut self.lock_file, &meta);
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe {
                libc::flock(self.lock_file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

fn open_slot_lock_file(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating warm slot directory {}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_CLOEXEC);
    }
    opts.open(path)
        .with_context(|| format!("opening warm slot lock {}", path.display()))
}

#[cfg(unix)]
fn try_flock_exclusive(file: &File) -> bool {
    use std::os::unix::io::AsRawFd;
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return false;
    }
}

#[cfg(not(unix))]
fn try_flock_exclusive(_file: &File) -> bool {
    true
}

#[cfg(unix)]
fn unlock_flock(file: &File) {
    use std::os::unix::io::AsRawFd;
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
}

#[cfg(not(unix))]
fn unlock_flock(_file: &File) {}

fn read_slot_metadata_from_file(file: &mut File) -> Option<WarmSlotMetadata> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut buf = String::new();
    file.read_to_string(&mut buf).ok()?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

fn read_slot_metadata_path(path: &Path) -> Option<WarmSlotMetadata> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

fn write_slot_metadata(file: &mut File, meta: &WarmSlotMetadata) -> Result<()> {
    let payload = serde_json::to_vec(meta)?;
    file.seek(SeekFrom::Start(0))?;
    file.set_len(0)?;
    file.write_all(&payload)?;
    file.flush()?;
    Ok(())
}

/// Acquire an exclusive [`WarmSlotLease`] across `0..cfg.max_slots` using non-blocking `flock(2)`.
///
/// Among free slots, ranks strictly in anti-thrashing priority order:
/// 1. Exact `worktree_path` match (caller's own warm slot, `affinity_hit = true`).
/// 2. Exact `git_head` match (`affinity_hit = true`).
/// 3. Unused slot (no `DerivedData/` yet — spreads distinct worktrees across slots).
/// 4. Least recently used warm slot (`LRU`, smallest `last_used_unix_s`).
///
/// If all slots are busy, waits with bounded backoff (printing a status line naming active
/// holders' PIDs and worktrees when `!quiet`) up to `cfg.wait_timeout`, returning `Ok(None)` if
/// the wait budget elapses so callers can fall back in-place.
pub fn acquire_warm_slot(
    pool_dir: &Path,
    caller_repo: &Path,
    git_head: &str,
    cfg: &WarmSlotConfig,
    quiet: bool,
) -> Result<Option<WarmSlotLease>> {
    fs::create_dir_all(pool_dir)
        .with_context(|| format!("creating warm slots pool {}", pool_dir.display()))?;
    let max_slots = cfg.max_slots.clamp(MIN_WARM_SLOTS_MAX, MAX_WARM_SLOTS_MAX);
    let caller_repo_canon =
        fs::canonicalize(caller_repo).unwrap_or_else(|_| caller_repo.to_path_buf());
    let caller_repo_str = caller_repo_canon.display().to_string();
    let started = Instant::now();
    let mut backoff = Duration::from_millis(100);
    let mut last_notice: Option<Instant> = None;

    loop {
        struct Candidate {
            idx: usize,
            slot_dir: PathBuf,
            file: File,
            meta: Option<WarmSlotMetadata>,
            tier: u8,
            affinity_hit: bool,
        }

        let mut free: Vec<Candidate> = Vec::new();
        let mut busy: Vec<(usize, Option<WarmSlotMetadata>)> = Vec::new();

        for idx in 0..max_slots {
            let slot_dir = pool_dir.join(format!("slot-{idx}"));
            let lock_path = slot_dir.join("slot.lock");
            let mut file = open_slot_lock_file(&lock_path)?;
            if try_flock_exclusive(&file) {
                let meta = read_slot_metadata_from_file(&mut file);
                let is_warm = slot_dir.join("DerivedData").is_dir();
                let exact_worktree_match = meta.as_ref().is_some_and(|m| {
                    !m.worktree_path.is_empty() && m.worktree_path == caller_repo_str
                });
                let exact_head_match = !git_head.is_empty()
                    && meta
                        .as_ref()
                        .is_some_and(|m| !m.git_head.is_empty() && m.git_head == git_head);
                let (tier, affinity_hit) = if exact_worktree_match {
                    (0u8, true)
                } else if exact_head_match {
                    (1u8, true)
                } else if !is_warm {
                    (2u8, false)
                } else {
                    (3u8, false)
                };
                free.push(Candidate {
                    idx,
                    slot_dir,
                    file,
                    meta,
                    tier,
                    affinity_hit,
                });
            } else {
                busy.push((idx, read_slot_metadata_path(&lock_path)));
            }
        }

        if !free.is_empty() {
            free.sort_by(|a, b| {
                a.tier
                    .cmp(&b.tier)
                    .then_with(|| {
                        let ta = a.meta.as_ref().map(|m| m.last_used_unix_s).unwrap_or(0);
                        let tb = b.meta.as_ref().map(|m| m.last_used_unix_s).unwrap_or(0);
                        if a.tier <= 1 {
                            // Affinity tiers prefer the most recently used matching slot.
                            tb.cmp(&ta)
                        } else {
                            // Eviction tier (tier 3) uses LRU (smallest last_used_unix_s first).
                            ta.cmp(&tb)
                        }
                    })
                    .then_with(|| a.idx.cmp(&b.idx))
            });
            let mut winner = free.remove(0);
            for other in free {
                unlock_flock(&other.file);
            }
            let src_dir = winner.slot_dir.join("src");
            let derived_data_dir = winner.slot_dir.join("DerivedData");
            fs::create_dir_all(&src_dir)?;
            fs::create_dir_all(&derived_data_dir)?;
            let meta = WarmSlotMetadata {
                pid: std::process::id(),
                worktree_path: caller_repo_str,
                git_head: git_head.to_string(),
                last_used_unix_s: now_unix_s(),
            };
            write_slot_metadata(&mut winner.file, &meta)?;
            return Ok(Some(WarmSlotLease {
                slot_index: winner.idx,
                src_dir,
                derived_data_dir,
                lock_file: winner.file,
                worktree_path: caller_repo_canon,
                git_head: git_head.to_string(),
                affinity_hit: winner.affinity_hit,
            }));
        }

        if started.elapsed() >= cfg.wait_timeout {
            return Ok(None);
        }

        let should_log = last_notice
            .map(|t| t.elapsed() >= Duration::from_secs(5))
            .unwrap_or(true);
        if !quiet && should_log {
            let holders: Vec<String> = busy
                .iter()
                .map(|(idx, m)| match m {
                    Some(meta) if meta.pid > 0 && !meta.worktree_path.is_empty() => {
                        format!("slot-{idx}: pid {} ({})", meta.pid, meta.worktree_path)
                    }
                    Some(meta) if meta.pid > 0 => format!("slot-{idx}: pid {}", meta.pid),
                    _ => format!("slot-{idx}: active"),
                })
                .collect();
            eprintln!(
                "xcloom (local): all {max_slots} warm build slot(s) busy ({}); waiting for a free slot...",
                holders.join(", ")
            );
            last_notice = Some(Instant::now());
        }

        let remaining = cfg.wait_timeout.saturating_sub(started.elapsed());
        let step = backoff.min(remaining);
        if !step.is_zero() {
            std::thread::sleep(step);
        }
        backoff = (backoff * 2).min(Duration::from_secs(1));
    }
}

/// Inspect warm build slots inside `pool_dir` without acquiring or mutating slot metadata.
pub fn list_warm_slot_pool_status(pool_dir: &Path, max_slots: usize) -> Vec<WarmSlotStatusEntry> {
    let mut indices: BTreeSet<usize> = (0..max_slots).collect();
    if let Ok(rd) = fs::read_dir(pool_dir) {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str()
                && let Some(rest) = name.strip_prefix("slot-")
                && let Ok(idx) = rest.parse::<usize>()
            {
                indices.insert(idx);
            }
        }
    }
    let mut out = Vec::new();
    for idx in indices {
        let slot_dir = pool_dir.join(format!("slot-{idx}"));
        if !slot_dir.is_dir() {
            continue;
        }
        let lock_path = slot_dir.join("slot.lock");
        let meta = read_slot_metadata_path(&lock_path).unwrap_or_default();
        let locked = if lock_path.is_file() {
            match OpenOptions::new().read(true).open(&lock_path) {
                Ok(f) => {
                    if try_flock_exclusive(&f) {
                        unlock_flock(&f);
                        false
                    } else {
                        true
                    }
                }
                Err(_) => false,
            }
        } else {
            false
        };
        let dd_dir = slot_dir.join("DerivedData");
        let warm = dd_dir.is_dir();
        let derived_data_bytes = if warm { dir_bytes_approx(&dd_dir) } else { 0 };
        out.push(WarmSlotStatusEntry {
            slot_index: idx,
            slot_dir,
            locked,
            warm,
            pid: if locked { meta.pid } else { 0 },
            worktree_path: meta.worktree_path,
            git_head: meta.git_head,
            last_used_unix_s: meta.last_used_unix_s,
            derived_data_bytes,
        });
    }
    out
}

/// Remove unlocked `slot-*` directories inside `pool_dir` for `xcloom clean`, skipping any slot
/// currently locked by an active build.
pub fn clean_warm_slot_pool(pool_dir: &Path, dry_run: bool) -> WarmSlotCleanOutcome {
    let mut out = WarmSlotCleanOutcome::default();
    let Ok(meta) = fs::symlink_metadata(pool_dir) else {
        return out;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return out;
    }
    let Ok(rd) = fs::read_dir(pool_dir) else {
        return out;
    };
    let mut slots: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with("slot-"))
        })
        .collect();
    slots.sort();

    let mut any_skipped = false;
    for slot_dir in slots {
        let Ok(sm) = fs::symlink_metadata(&slot_dir) else {
            continue;
        };
        if sm.file_type().is_symlink() || !sm.file_type().is_dir() {
            continue;
        }
        let slot_name = slot_dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let lock_path = slot_dir.join("slot.lock");
        let held_lock = if lock_path.is_file() {
            match open_slot_lock_file(&lock_path) {
                Ok(f) if try_flock_exclusive(&f) => Some(f),
                Ok(_) => {
                    any_skipped = true;
                    out.skipped_notes.push(format!(
                        "warm build slot '{slot_name}' is actively locked by another build; skipped"
                    ));
                    continue;
                }
                Err(_) => None,
            }
        } else {
            None
        };
        let sz = dir_bytes_approx(&slot_dir);
        if dry_run || fs::remove_dir_all(&slot_dir).is_ok() {
            out.removed.push((slot_dir, sz));
        }
        if let Some(f) = held_lock {
            unlock_flock(&f);
        }
    }
    if !dry_run && !any_skipped {
        // Remove the empty pool container directory when every slot was cleaned.
        let is_empty = fs::read_dir(pool_dir)
            .map(|mut it| it.next().is_none())
            .unwrap_or(false);
        if is_empty {
            let _ = fs::remove_dir(pool_dir);
        }
    }
    out
}

fn dir_bytes_approx(p: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.file_type().is_file() {
        return meta.len();
    }
    if !meta.file_type().is_dir() {
        return 0;
    }
    let Ok(rd) = fs::read_dir(p) else {
        return 0;
    };
    let mut sum = 0u64;
    for ent in rd.flatten() {
        sum = sum.saturating_add(dir_bytes_approx(&ent.path()));
    }
    sum
}

const SLOT_MANIFEST_VERSION: u32 = 1;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct SlotManifestEntry {
    size: u64,
    src_mtime_ns: i128,
    dst_mtime_ns: i128,
    dst_ino: u64,
    mode: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SlotSyncManifest {
    version: u32,
    entries: BTreeMap<String, SlotManifestEntry>,
}

fn slot_manifest_path(slot_src: &Path) -> Option<PathBuf> {
    slot_src.parent().map(|p| p.join("slot.manifest.json"))
}

fn load_slot_manifest(slot_src: &Path) -> SlotSyncManifest {
    let Some(path) = slot_manifest_path(slot_src) else {
        return SlotSyncManifest {
            version: SLOT_MANIFEST_VERSION,
            entries: BTreeMap::new(),
        };
    };
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<SlotSyncManifest>(&raw).ok())
        .filter(|m| m.version == SLOT_MANIFEST_VERSION)
        .unwrap_or_else(|| SlotSyncManifest {
            version: SLOT_MANIFEST_VERSION,
            entries: BTreeMap::new(),
        })
}

fn save_slot_manifest(slot_src: &Path, manifest: &SlotSyncManifest) {
    let Some(path) = slot_manifest_path(slot_src) else {
        return;
    };
    let Ok(bytes) = serde_json::to_vec(manifest) else {
        return;
    };
    let _ = atomic_write_bytes(&path, &bytes);
}

fn mtime_nanos(meta: &fs::Metadata) -> i128 {
    match meta.modified() {
        Ok(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_nanos() as i128,
            Err(e) => -(e.duration().as_nanos() as i128),
        },
        Err(_) => 0,
    }
}

#[cfg(unix)]
fn file_inode(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn file_inode(_meta: &fs::Metadata) -> u64 {
    0
}

#[cfg(unix)]
fn file_mode_bits(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn file_mode_bits(_meta: &fs::Metadata) -> u32 {
    0o644
}

/// Return `true` iff two regular files have identical bytes (streaming 64 KiB comparison).
fn files_have_identical_content(a: &Path, b: &Path) -> Result<bool> {
    let mut fa = File::open(a).with_context(|| format!("opening {}", a.display()))?;
    let mut fb = File::open(b).with_context(|| format!("opening {}", b.display()))?;
    let mut buf_a = [0u8; 65536];
    let mut buf_b = [0u8; 65536];
    loop {
        let na = fa.read(&mut buf_a)?;
        let nb = fb.read(&mut buf_b)?;
        if na != nb {
            return Ok(false);
        }
        if na == 0 {
            return Ok(true);
        }
        if buf_a[..na] != buf_b[..nb] {
            return Ok(false);
        }
    }
}

/// Atomically copy/clone `src` into `dst` and explicitly bump `dst`'s `mtime` to at least
/// `SystemTime::now()` (and strictly newer than `prev_dst_mtime` when present) so Xcode/llbuild
/// always detects edits even when switching to an older commit with an older source timestamp.
/// Preserves `0444`/`0555` read-only and `0755` executable modes cleanly.
fn atomic_sync_file_with_bumped_mtime(
    src: &Path,
    dst: &Path,
    prev_dst_mtime: Option<SystemTime>,
) -> Result<()> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow::anyhow!("destination {} has no parent dir", dst.display()))?;
    fs::create_dir_all(parent)?;
    let seq = TEMP_SYNC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".xcloom-slot-tmp-{}-{seq}", std::process::id()));
    apfs_clone_or_copy(src, &tmp)?;
    let now = SystemTime::now();
    let target_mtime = match prev_dst_mtime {
        Some(prev) if prev >= now => prev.checked_add(Duration::from_millis(10)).unwrap_or(now),
        _ => now,
    };
    if let Err(err) = set_mtime_owner_safe(&tmp, target_mtime) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(err)
            .with_context(|| format!("renaming {} -> {}", tmp.display(), dst.display()));
    }
    Ok(())
}

/// On case-insensitive filesystems (macOS APFS default), resolve a case-only rename
/// (`Foo.swift` -> `foo.swift` or `Dir` -> `dir`) via a two-step rename before writing or pruning
/// so `prune_stale_slot_entries` never deletes the renamed entry.
fn reconcile_case_only_rename(
    dst_dir: &Path,
    expected_name: &str,
    dst_exact_names: &mut HashSet<String>,
    dst_lower_to_exact: &mut HashMap<String, String>,
) -> Result<bool> {
    if dst_exact_names.contains(expected_name) {
        return Ok(false);
    }
    let lower = expected_name.to_ascii_lowercase();
    let Some(old_name) = dst_lower_to_exact.get(&lower).cloned() else {
        return Ok(false);
    };
    if old_name == expected_name {
        return Ok(false);
    }
    let seq = TEMP_SYNC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".xcloom-case-tmp-{}-{seq}", std::process::id());
    let old_path = dst_dir.join(&old_name);
    let tmp_path = dst_dir.join(&tmp_name);
    let new_path = dst_dir.join(expected_name);
    fs::rename(&old_path, &tmp_path).with_context(|| {
        format!(
            "case-rename step 1 {} -> {}",
            old_path.display(),
            tmp_path.display()
        )
    })?;
    if let Err(err) = fs::rename(&tmp_path, &new_path) {
        let _ = fs::rename(&tmp_path, &old_path);
        return Err(err).with_context(|| {
            format!(
                "case-rename step 2 {} -> {}",
                tmp_path.display(),
                new_path.display()
            )
        });
    }
    dst_exact_names.remove(&old_name);
    dst_exact_names.insert(expected_name.to_string());
    dst_lower_to_exact.insert(lower, expected_name.to_string());
    Ok(true)
}

/// Content-diff and timestamp-preserving sync from `repo_dir` into `slot_src`.
///
/// - Uses `slot.manifest.json` fast path to skip re-reading unchanged files when `(size, mtime, ino, mode)` match.
/// - Leaves unchanged files completely untouched (preserving `mtime` and inode).
/// - Clones/copies changed or new files atomically and bumps their `mtime` to `>= now`.
/// - Rewrites valid intra-repo absolute symlinks to relative symlinks and fails closed on escaping symlinks.
/// - Handles case-only renames on case-insensitive APFS before pruning.
/// - Removes stale files/directories strictly confined under `slot_src` (never touching `DerivedData/`).
pub fn sync_worktree_to_slot(repo_dir: &Path, slot_src: &Path) -> Result<WarmSlotSyncStats> {
    let t0 = Instant::now();
    let canon_repo = fs::canonicalize(repo_dir)
        .with_context(|| format!("canonicalizing {}", repo_dir.display()))?;
    fs::create_dir_all(slot_src)
        .with_context(|| format!("creating slot src dir {}", slot_src.display()))?;
    let canon_slot_src = fs::canonicalize(slot_src)
        .with_context(|| format!("canonicalizing {}", slot_src.display()))?;

    let prev_manifest = load_slot_manifest(&canon_slot_src);
    let mut next_manifest = SlotSyncManifest {
        version: SLOT_MANIFEST_VERSION,
        entries: BTreeMap::new(),
    };

    let mut stats = WarmSlotSyncStats::default();
    let mut expected_entries: BTreeSet<PathBuf> = BTreeSet::new();
    let mut expected_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    // Walk `canon_repo` and mirror into `canon_slot_src`.
    let mut dir_stack: Vec<PathBuf> = vec![PathBuf::new()];
    while let Some(rel_dir) = dir_stack.pop() {
        let src_dir = if rel_dir.as_os_str().is_empty() {
            canon_repo.clone()
        } else {
            canon_repo.join(&rel_dir)
        };
        let dst_dir = if rel_dir.as_os_str().is_empty() {
            canon_slot_src.clone()
        } else {
            canon_slot_src.join(&rel_dir)
        };
        fs::create_dir_all(&dst_dir)?;

        // Snapshot actual on-disk spellings in `dst_dir` to detect case-only renames on APFS.
        let mut dst_exact_names: HashSet<String> = HashSet::new();
        let mut dst_lower_to_exact: HashMap<String, String> = HashMap::new();
        if let Ok(dst_rd) = fs::read_dir(&dst_dir) {
            for ent in dst_rd.flatten() {
                let dname = ent.file_name().to_string_lossy().into_owned();
                dst_lower_to_exact.insert(dname.to_ascii_lowercase(), dname.clone());
                dst_exact_names.insert(dname);
            }
        }

        let mut children: Vec<PathBuf> = Vec::new();
        for ent in
            fs::read_dir(&src_dir).with_context(|| format!("reading {}", src_dir.display()))?
        {
            children.push(ent?.path());
        }
        children.sort();

        for src_path in children {
            let name = src_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.is_empty() || should_skip_name(&name) {
                continue;
            }
            let case_renamed = reconcile_case_only_rename(
                &dst_dir,
                &name,
                &mut dst_exact_names,
                &mut dst_lower_to_exact,
            )?;

            let rel_path = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel_dir.join(&name)
            };
            let dst_path = canon_slot_src.join(&rel_path);
            let src_meta = fs::symlink_metadata(&src_path)
                .with_context(|| format!("stat {}", src_path.display()))?;
            let ft = src_meta.file_type();

            if ft.is_symlink() {
                if let Some(reason) = check_symlink_escape(&src_path, &canon_repo)? {
                    bail!("warm slot sync refused escaping symlink: {reason}");
                }
                expected_entries.insert(rel_path);
                let raw_target = fs::read_link(&src_path)?;
                // Rewrite valid intra-repo absolute symlinks to relative symlinks so `slot/src`
                // never dereferences files back in `caller_repo`.
                let effective_target = if raw_target.is_absolute() {
                    let norm_target = lexical_normalize(&raw_target);
                    let src_parent = src_path.parent().unwrap_or(&canon_repo);
                    relative_path_between(src_parent, &norm_target)
                } else {
                    raw_target
                };
                let same_link = !case_renamed
                    && fs::symlink_metadata(&dst_path)
                        .ok()
                        .is_some_and(|m| m.file_type().is_symlink())
                    && fs::read_link(&dst_path).ok().as_deref() == Some(effective_target.as_path());
                if same_link {
                    stats.unchanged_files += 1;
                } else {
                    remove_existing_slot_entry(&dst_path)?;
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(&effective_target, &dst_path)?;
                    #[cfg(not(unix))]
                    fs::copy(&src_path, &dst_path)?;
                    stats.synced_files += 1;
                }
                continue;
            }

            if ft.is_dir() {
                if let Ok(dm) = fs::symlink_metadata(&dst_path)
                    && !dm.file_type().is_dir()
                {
                    fs::remove_file(&dst_path)?;
                }
                expected_dirs.insert(rel_path.clone());
                dir_stack.push(rel_path);
                continue;
            }

            if !ft.is_file() {
                continue;
            }

            let rel_key = rel_path.to_string_lossy().into_owned();
            expected_entries.insert(rel_path);
            let src_size = src_meta.len();
            let src_mtime_ns = mtime_nanos(&src_meta);
            let src_mode = file_mode_bits(&src_meta);

            let existing_dst = fs::symlink_metadata(&dst_path).ok();
            let mut prev_mtime: Option<SystemTime> = None;
            if let Some(ref dm) = existing_dst {
                if dm.file_type().is_file() {
                    prev_mtime = dm.modified().ok();
                    let dst_mtime_ns = mtime_nanos(dm);
                    let dst_ino = file_inode(dm);
                    let dst_mode = file_mode_bits(dm);
                    // Fast path: manifest proves both source and slot files are unchanged.
                    let manifest_hit = !case_renamed
                        && prev_manifest.entries.get(&rel_key).is_some_and(|rec| {
                            rec.size == src_size
                                && rec.src_mtime_ns == src_mtime_ns
                                && rec.mode == src_mode
                                && dm.len() == src_size
                                && rec.dst_mtime_ns == dst_mtime_ns
                                && rec.dst_ino == dst_ino
                                && dst_mode == src_mode
                        });
                    if manifest_hit {
                        next_manifest.entries.insert(
                            rel_key,
                            SlotManifestEntry {
                                size: src_size,
                                src_mtime_ns,
                                dst_mtime_ns,
                                dst_ino,
                                mode: src_mode,
                            },
                        );
                        stats.unchanged_files += 1;
                        continue;
                    }
                    if !case_renamed
                        && dm.len() == src_size
                        && files_have_identical_content(&src_path, &dst_path)?
                    {
                        let effective_mode = if dst_mode != src_mode {
                            // Mode-only change (`chmod`): update permissions in place so `mtime`
                            // and inode stay intact and Xcode/llbuild does not recompile unchanged bytes.
                            #[cfg(unix)]
                            {
                                fs::set_permissions(&dst_path, src_meta.permissions())
                                    .with_context(|| {
                                        format!("updating permissions on {}", dst_path.display())
                                    })?;
                            }
                            src_mode
                        } else {
                            dst_mode
                        };
                        next_manifest.entries.insert(
                            rel_key,
                            SlotManifestEntry {
                                size: src_size,
                                src_mtime_ns,
                                dst_mtime_ns,
                                dst_ino,
                                mode: effective_mode,
                            },
                        );
                        stats.unchanged_files += 1;
                        continue;
                    }
                } else if dm.file_type().is_dir() {
                    fs::remove_dir_all(&dst_path)?;
                } else {
                    fs::remove_file(&dst_path)?;
                }
            }
            atomic_sync_file_with_bumped_mtime(&src_path, &dst_path, prev_mtime)?;
            if let Ok(new_dm) = fs::symlink_metadata(&dst_path) {
                next_manifest.entries.insert(
                    rel_key,
                    SlotManifestEntry {
                        size: src_size,
                        src_mtime_ns,
                        dst_mtime_ns: mtime_nanos(&new_dm),
                        dst_ino: file_inode(&new_dm),
                        mode: file_mode_bits(&new_dm),
                    },
                );
            }
            stats.synced_files += 1;
        }
    }

    // Prune stale files and directories strictly inside `canon_slot_src`.
    stats.removed_files = prune_stale_slot_entries(
        &canon_slot_src,
        Path::new(""),
        &expected_entries,
        &expected_dirs,
    )?;

    // Maintain a constant-path slot-local gitdir (`slot/src/.git` -> `../gitdir`) so Run Script
    // phases running `git rev-parse` / `git describe` / `git status` succeed without passing
    // worktree-specific `GIT_DIR` / `GIT_WORK_TREE` env vars that bust Xcode's environment hash.
    let _ = sync_slot_local_gitdir(&canon_repo, &canon_slot_src);

    save_slot_manifest(&canon_slot_src, &next_manifest);
    stats.sync_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    Ok(stats)
}

fn write_file_if_changed(path: &Path, bytes: &[u8]) -> Result<()> {
    if fs::read(path).ok().as_deref() == Some(bytes) {
        return Ok(());
    }
    atomic_write_bytes(path, bytes)
}

/// Maintain a constant-path slot-local gitdir (`<slot>/gitdir`) referenced by `<slot>/src/.git`
/// (`gitdir: ../gitdir`). Returns `Ok(true)` when git metadata is present and synced, `Ok(false)`
/// for non-git directories (removing any stale slot `.git` pointer).
///
/// Using a slot-local gitdir rather than exporting per-worktree `GIT_DIR` / `GIT_WORK_TREE`
/// keeps `xcodebuild`'s process environment byte-identical across worktrees while keeping the
/// caller worktree's `.git/index` completely untouched.
pub fn sync_slot_local_gitdir(caller_repo: &Path, slot_src: &Path) -> Result<bool> {
    let Some(slot_dir) = slot_src.parent() else {
        return Ok(false);
    };
    let slot_gitdir = slot_dir.join("gitdir");
    let dot_git_ptr = slot_src.join(".git");

    let Some(caller_git_dir) = resolve_git_dir(caller_repo) else {
        if dot_git_ptr.exists() || fs::symlink_metadata(&dot_git_ptr).is_ok() {
            let _ = remove_existing_slot_entry(&dot_git_ptr);
        }
        if slot_gitdir.exists() {
            let _ = fs::remove_dir_all(&slot_gitdir);
        }
        return Ok(false);
    };
    let canon_caller = fs::canonicalize(caller_repo).unwrap_or_else(|_| caller_repo.to_path_buf());
    let (worktree_top, git_common_dir) = resolve_git_toplevel_and_common_dir(&canon_caller)
        .unwrap_or_else(|| (canon_caller.clone(), caller_git_dir.clone()));

    fs::create_dir_all(&slot_gitdir)
        .with_context(|| format!("creating slot gitdir {}", slot_gitdir.display()))?;

    // `commondir` points to the shared repository `.git` (constant across all worktrees of a repo).
    let common_body = format!("{}\n", git_common_dir.display());
    write_file_if_changed(&slot_gitdir.join("commondir"), common_body.as_bytes())?;

    // `gitdir` points back to `<slot>/src/.git` (constant path inside the slot).
    let back_ptr = format!("{}\n", dot_git_ptr.display());
    write_file_if_changed(&slot_gitdir.join("gitdir"), back_ptr.as_bytes())?;

    // Sync `HEAD` (content-diffed) from caller's worktree gitdir.
    let caller_head = caller_git_dir.join("HEAD");
    if let Ok(head_bytes) = fs::read(&caller_head) {
        write_file_if_changed(&slot_gitdir.join("HEAD"), &head_bytes)?;
    }

    // Clone/copy caller's `index` into the slot-local gitdir only when building at the worktree
    // root (so `git status` matches the caller worktree without locking or mutating caller's index).
    let slot_index = slot_gitdir.join("index");
    let caller_index = caller_git_dir.join("index");
    if canon_caller == worktree_top && caller_index.is_file() {
        let same_index = fs::metadata(&slot_index)
            .ok()
            .zip(fs::metadata(&caller_index).ok())
            .is_some_and(|(dm, sm)| {
                dm.len() == sm.len()
                    && files_have_identical_content(&caller_index, &slot_index).unwrap_or(false)
            });
        if !same_index {
            let seq = TEMP_SYNC_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = slot_gitdir.join(format!(".xcloom-index-tmp-{}-{seq}", std::process::id()));
            if apfs_clone_or_copy(&caller_index, &tmp).is_ok() {
                if fs::rename(&tmp, &slot_index).is_err() {
                    let _ = fs::remove_file(&tmp);
                }
            } else {
                let _ = fs::remove_file(&tmp);
            }
        }
    } else if slot_index.exists() {
        let _ = fs::remove_file(&slot_index);
    }

    // Write constant `<slot>/src/.git` pointer file (`gitdir: ../gitdir`).
    if let Ok(meta) = fs::symlink_metadata(&dot_git_ptr)
        && (meta.file_type().is_dir() || meta.file_type().is_symlink())
    {
        remove_existing_slot_entry(&dot_git_ptr)?;
    }
    write_file_if_changed(&dot_git_ptr, b"gitdir: ../gitdir\n")?;
    Ok(true)
}

fn remove_existing_slot_entry(path: &Path) -> Result<()> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if meta.file_type().is_dir() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn prune_stale_slot_entries(
    canon_slot_src: &Path,
    rel_dir: &Path,
    expected_entries: &BTreeSet<PathBuf>,
    expected_dirs: &BTreeSet<PathBuf>,
) -> Result<usize> {
    let abs_dir = if rel_dir.as_os_str().is_empty() {
        canon_slot_src.to_path_buf()
    } else {
        canon_slot_src.join(rel_dir)
    };
    let mut removed = 0usize;
    let mut children: Vec<PathBuf> = Vec::new();
    for ent in fs::read_dir(&abs_dir)? {
        children.push(ent?.path());
    }
    children.sort();

    for child in children {
        let name = child
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.is_empty() || should_skip_name(&name) {
            continue;
        }
        let rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_dir.join(&name)
        };
        let meta = fs::symlink_metadata(&child)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            removed +=
                prune_stale_slot_entries(canon_slot_src, &rel, expected_entries, expected_dirs)?;
            if !expected_dirs.contains(&rel)
                && child.starts_with(canon_slot_src)
                && child != canon_slot_src
            {
                let _ = fs::remove_dir_all(&child);
            }
        } else if !expected_entries.contains(&rel) && child.starts_with(canon_slot_src) {
            fs::remove_file(&child)?;
            removed += 1;
        }
    }
    Ok(removed)
}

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

/// High-level entry point called from `run_local_xcodebuild_branch`: checks eligibility, acquires
/// an affinity-ranked warm slot, and syncs `caller_repo` into `slot/src`.
pub fn prepare_warm_slot(req: &WarmSlotRequest) -> WarmSlotPreparation {
    let cfg = WarmSlotConfig::from_process_env(req.no_warm_slots);
    match check_warm_slot_eligibility(
        &req.caller_repo,
        &req.cache_dir,
        req.workspace_root.as_deref(),
        &cfg,
        req.untrusted_pr,
        req.derived_data_override,
    ) {
        WarmSlotEligibility::Bypass(reason) => {
            WarmSlotPreparation::Skipped(WarmSlotReport::skipped(reason))
        }
        WarmSlotEligibility::Eligible => {
            let repo_key = repo_key_for_worktree(&req.caller_repo);
            let pool_dir = warm_slots_root(&req.cache_dir).join(&repo_key);
            let git_head = read_git_head(&req.caller_repo);
            match acquire_warm_slot(&pool_dir, &req.caller_repo, &git_head, &cfg, req.quiet) {
                Ok(Some(lease)) => match sync_worktree_to_slot(&req.caller_repo, lease.src_dir()) {
                    Ok(stats) => {
                        let report = WarmSlotReport::active(
                            lease.slot_index(),
                            lease.affinity_hit(),
                            &stats,
                        );
                        WarmSlotPreparation::Active { lease, report }
                    }
                    Err(err) => {
                        if !req.quiet {
                            eprintln!(
                                "xcloom (local): warm build slot sync bypassed ({err}); building in-place"
                            );
                        }
                        WarmSlotPreparation::Skipped(WarmSlotReport::skipped(format!(
                            "sync failed: {err}"
                        )))
                    }
                },
                Ok(None) => WarmSlotPreparation::Skipped(WarmSlotReport::skipped(
                    "all warm build slots busy (wait timeout elapsed)".to_string(),
                )),
                Err(err) => WarmSlotPreparation::Skipped(WarmSlotReport::skipped(format!(
                    "slot acquisition failed: {err}"
                ))),
            }
        }
    }
}

#[cfg(test)]
#[path = "warm_slots_tests.rs"]
mod tests;
