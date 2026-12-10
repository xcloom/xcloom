//! Cross-worktree Per-File `.o` Content-Addressed Storage (CAS) for Swift and C/ObjC targets.
//!
//! Eliminates whole-target recompilation on 1-line edits even inside brand-new git worktrees with
//! empty `work_dir`s:
//! - **C / ObjC / C++**: Uses `clang -MD -MF` dependency files (`crate::depcache::parse_make_depfile`)
//!   normalized with `@src/`, `@repo/`, `@direct-build/`, `@cas/`, `@spm-checkouts/`, and
//!   `@spm-artifacts/` so editing an unrelated header never invalidates other translation units,
//!   while any edit to an actually `#include`d header forces a recompile.
//! - **Swift**: Two-tier fail-closed per-file `.o` CAS keyed on normalized flags, file content,
//!   `.d` external header/modulemap deps, and intra-module declarations:
//!   - **Tier 1 (Module-Interface Match)**: Keyed on `intra_module_iface_digest` so body-only edits
//!     hit CAS for all unchanged files in O(1) across any worktree.
//!   - **Tier 2 (Fine-Grained `.swiftdeps` + `ABIRoot` Symbol Graph)**: Parses Swift's native
//!     `DEPS` LLVM bitcode (`.swiftdeps`) emitted by `swift-frontend -emit-reference-dependencies-path`
//!     and matches each file's exact depended-upon `topLevel`, `nominal`, `potentialMember`,
//!     `member`, and `dynamicLookup` symbols against the module's current `ABIRoot` symbol
//!     fingerprints — so adding an unreferenced top-level declaration or editing an unrelated type
//!     recompiles ONLY the edited file and its true intra-module dependents while restoring every
//!     other `.o` (and `.swiftconstvalues`) via `clonefile(2)`.

use super::swift_abi::{ParsedSwiftAbiDescriptor, SwiftFileCstSummary};
use super::*;
use crate::depcache::parse_make_depfile;
use crate::pbxproj_build::{display_rel, normalize_cache_key_arg_with_roots};
use crate::spm_graph::StatHashCache;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::RwLock;
use xcloom_core::fs_clone::clone_or_copy_entry;

/// Returns true unless `XCLOOM_DIRECT_PERFILE_CAS` is explicitly disabled (`0`/`false`/`no`/`off`).
pub(super) fn perfile_cas_enabled() -> bool {
    match env::var("XCLOOM_DIRECT_PERFILE_CAS") {
        Ok(val) => !matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

/// Cross-worktree dependency-file path normalizer and denormalizer.
pub(super) struct DepPathNormalizer {
    source_root: PathBuf,
    canon_source_root: Option<PathBuf>,
    repo_root: Option<PathBuf>,
    canon_repo_root: Option<PathBuf>,
    work_root: Option<PathBuf>,
    canon_work_root: Option<PathBuf>,
    cache_dir: PathBuf,
    canon_cache_dir: Option<PathBuf>,
    global_cache_dir: Option<PathBuf>,
    canon_global_cache_dir: Option<PathBuf>,
    /// Configured SwiftPM `SourcePackages` roots (`--cloned-source-packages-dir` and
    /// `<derived_data>/SourcePackages`) stored as `(raw, canonicalized)` pairs.
    source_packages_dirs: Vec<(PathBuf, Option<PathBuf>)>,
    stable_roots: Vec<PathBuf>,
    normalize_cache: RwLock<HashMap<PathBuf, Option<String>>>,
    search_dir_cache: RwLock<HashMap<PathBuf, String>>,
}

fn path_has_parent_dir(p: &Path) -> bool {
    p.components().any(|c| matches!(c, Component::ParentDir))
}

fn lexical_clean_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

impl DepPathNormalizer {
    pub(super) fn new(
        source_root: &Path,
        repo_root: Option<&Path>,
        work_root: Option<&Path>,
        cache_dir: &Path,
        tc: &MacosDirectToolchain,
        shared_module_cache: &Path,
    ) -> Self {
        let mut stable_roots = Vec::new();
        for r in [
            tc.sdk_path.as_path(),
            tc.developer_dir.as_path(),
            tc.toolchain_usr_dir.as_path(),
            tc.platform_dev_dir.as_path(),
            shared_module_cache,
        ] {
            if !r.as_os_str().is_empty() && !stable_roots.iter().any(|x| x == r) {
                stable_roots.push(r.to_path_buf());
            }
            if let Ok(c) = fs::canonicalize(r)
                && !stable_roots.contains(&c)
            {
                stable_roots.push(c);
            }
        }
        let mut source_packages_dirs = Vec::new();
        if let Some(dd_sp) = work_root
            .and_then(Path::parent)
            .map(|p| p.join("SourcePackages"))
        {
            let canon = fs::canonicalize(&dd_sp).ok();
            source_packages_dirs.push((dd_sp, canon));
        }
        Self {
            source_root: source_root.to_path_buf(),
            canon_source_root: fs::canonicalize(source_root).ok(),
            repo_root: repo_root.map(Path::to_path_buf),
            canon_repo_root: repo_root.and_then(|p| fs::canonicalize(p).ok()),
            work_root: work_root.map(Path::to_path_buf),
            canon_work_root: work_root.and_then(|p| fs::canonicalize(p).ok()),
            cache_dir: cache_dir.to_path_buf(),
            canon_cache_dir: fs::canonicalize(cache_dir).ok(),
            global_cache_dir: None,
            canon_global_cache_dir: None,
            source_packages_dirs,
            stable_roots,
            normalize_cache: RwLock::new(HashMap::new()),
            search_dir_cache: RwLock::new(HashMap::new()),
        }
    }

    pub(super) fn with_global_cache_dir(mut self, global_cache_dir: Option<&Path>) -> Self {
        self.global_cache_dir = global_cache_dir.map(Path::to_path_buf);
        self.canon_global_cache_dir = global_cache_dir.and_then(|p| fs::canonicalize(p).ok());
        self
    }

    pub(super) fn with_source_packages_dirs(mut self, dirs: &[PathBuf]) -> Self {
        for d in dirs {
            if d.as_os_str().is_empty() {
                continue;
            }
            if !self.source_packages_dirs.iter().any(|(raw, _)| raw == d) {
                let canon = fs::canonicalize(d).ok();
                self.source_packages_dirs.push((d.clone(), canon));
            }
        }
        self
    }

    pub(super) fn is_under_cache_dir(&self, p: &Path) -> bool {
        if Self::strip_pair(p, &self.cache_dir, self.canon_cache_dir.as_deref()).is_some() {
            return true;
        }
        if let Some(ref gdir) = self.global_cache_dir
            && Self::strip_pair(p, gdir, self.canon_global_cache_dir.as_deref()).is_some()
        {
            return true;
        }
        false
    }

    fn strip_pair(path: &Path, raw_root: &Path, canon_root: Option<&Path>) -> Option<String> {
        if let Ok(rel) = path.strip_prefix(raw_root) {
            return Some(rel.to_string_lossy().replace('\\', "/"));
        }
        if let (Some(cr), Ok(cp)) = (canon_root, fs::canonicalize(path))
            && let Ok(rel) = cp.strip_prefix(cr)
        {
            return Some(rel.to_string_lossy().replace('\\', "/"));
        }
        None
    }

    /// Zero-syscall prefix match against an already-canonicalized path.
    fn strip_pair_resolved(
        resolved: &Path,
        raw_root: &Path,
        canon_root: Option<&Path>,
    ) -> Option<String> {
        if let Ok(rel) = resolved.strip_prefix(raw_root) {
            return Some(rel.to_string_lossy().replace('\\', "/"));
        }
        if let Some(cr) = canon_root
            && let Ok(rel) = resolved.strip_prefix(cr)
        {
            return Some(rel.to_string_lossy().replace('\\', "/"));
        }
        None
    }

    /// Normalize a dependency file path from `.d` into a worktree-independent token, or `None` if
    /// it belongs to a stable toolchain/SDK root covered by `tc_domain`.
    pub(super) fn normalize(&self, raw_dep: &Path, base_cwd: Option<&Path>) -> Option<String> {
        let abs = if raw_dep.is_absolute() {
            raw_dep.to_path_buf()
        } else if let Some(cwd) = base_cwd {
            cwd.join(raw_dep)
        } else {
            self.source_root.join(raw_dep)
        };
        if !path_has_parent_dir(&abs) && self.stable_roots.iter().any(|r| abs.starts_with(r)) {
            return None;
        }
        if let Ok(guard) = self.normalize_cache.read()
            && let Some(cached) = guard.get(&abs)
        {
            return cached.clone();
        }
        let resolved = fs::canonicalize(&abs).unwrap_or_else(|_| {
            let cleaned = lexical_clean_path(&abs);
            let s = cleaned.to_string_lossy();
            if let Some(pos) = s.find("/.wt/") {
                self.source_root.join(&s[pos + 5..])
            } else {
                cleaned
            }
        });
        let result = self.normalize_resolved(&resolved);
        if let Ok(mut guard) = self.normalize_cache.write() {
            guard.insert(abs, result.clone());
        }
        result
    }

    fn normalize_resolved(&self, resolved: &Path) -> Option<String> {
        if self.stable_roots.iter().any(|r| resolved.starts_with(r)) {
            return None;
        }
        if let Some(rel) = Self::strip_pair_resolved(
            resolved,
            &self.source_root,
            self.canon_source_root.as_deref(),
        ) {
            return Some(format!("@src/{rel}"));
        }
        if let Some(ref rr) = self.repo_root
            && let Some(rel) =
                Self::strip_pair_resolved(resolved, rr, self.canon_repo_root.as_deref())
        {
            return Some(format!("@repo/{rel}"));
        }
        if let Some(ref wr) = self.work_root
            && let Some(rel) =
                Self::strip_pair_resolved(resolved, wr, self.canon_work_root.as_deref())
        {
            return Some(format!("@direct-build/{rel}"));
        }
        if let Some(rel) =
            Self::strip_pair_resolved(resolved, &self.cache_dir, self.canon_cache_dir.as_deref())
        {
            return Some(format!("@cas/{rel}"));
        }
        if let Some(ref gdir) = self.global_cache_dir
            && let Some(rel) =
                Self::strip_pair_resolved(resolved, gdir, self.canon_global_cache_dir.as_deref())
        {
            return Some(format!("@cas/{rel}"));
        }
        for (sp_raw, sp_canon) in &self.source_packages_dirs {
            if let Some(rel) = Self::strip_pair_resolved(
                resolved,
                &sp_raw.join("checkouts"),
                sp_canon.as_ref().map(|c| c.join("checkouts")).as_deref(),
            ) {
                return Some(format!("@spm-checkouts/{rel}"));
            }
            if let Some(rel) = Self::strip_pair_resolved(
                resolved,
                &sp_raw.join("artifacts"),
                sp_canon.as_ref().map(|c| c.join("artifacts")).as_deref(),
            ) {
                return Some(format!("@spm-artifacts/{rel}"));
            }
            if let Some(rel) = Self::strip_pair_resolved(resolved, sp_raw, sp_canon.as_deref()) {
                return Some(format!("@spm-root/{rel}"));
            }
        }
        let s = resolved.to_string_lossy().replace('\\', "/");
        for (marker, prefix) in [
            ("/direct-build/", "@direct-build/"),
            ("/SourcePackages/checkouts/", "@spm-checkouts/"),
            ("/SourcePackages/artifacts/", "@spm-artifacts/"),
        ] {
            if let Some(pos) = s.find(marker) {
                let candidate = format!("{prefix}{}", &s[pos + marker.len()..]);
                if self.denormalize(&candidate).is_some_and(|p| p.is_file()) {
                    return Some(candidate);
                }
            }
        }
        Some(s)
    }

    /// Normalize a `-I`/`-isystem`/`-iquote`/`-F`/`-iframework` search directory path into a
    /// worktree-stable token so search-dir ordering can be hashed into `compute_c_perfile_base_key`
    /// without breaking cross-worktree cache hits.
    pub(super) fn normalize_search_dir(&self, raw_dir: &Path) -> String {
        if let Ok(guard) = self.search_dir_cache.read()
            && let Some(cached) = guard.get(raw_dir)
        {
            return cached.clone();
        }
        let resolved = fs::canonicalize(raw_dir).unwrap_or_else(|_| raw_dir.to_path_buf());
        let out = self.normalize_search_dir_resolved(&resolved);
        if let Ok(mut guard) = self.search_dir_cache.write() {
            guard.insert(raw_dir.to_path_buf(), out.clone());
        }
        out
    }

    fn normalize_search_dir_resolved(&self, resolved: &Path) -> String {
        if let Some(rel) = Self::strip_pair_resolved(
            resolved,
            &self.source_root,
            self.canon_source_root.as_deref(),
        ) {
            return format!("@src/{rel}");
        }
        if let Some(ref rr) = self.repo_root
            && let Some(rel) =
                Self::strip_pair_resolved(resolved, rr, self.canon_repo_root.as_deref())
        {
            return format!("@repo/{rel}");
        }
        if let Some(ref wr) = self.work_root
            && let Some(rel) =
                Self::strip_pair_resolved(resolved, wr, self.canon_work_root.as_deref())
        {
            return format!("@direct-build/{rel}");
        }
        if let Some(rel) =
            Self::strip_pair_resolved(resolved, &self.cache_dir, self.canon_cache_dir.as_deref())
        {
            return format!("@cas/{rel}");
        }
        if let Some(ref gdir) = self.global_cache_dir
            && let Some(rel) =
                Self::strip_pair_resolved(resolved, gdir, self.canon_global_cache_dir.as_deref())
        {
            return format!("@cas/{rel}");
        }
        for (sp_raw, sp_canon) in &self.source_packages_dirs {
            if let Some(rel) = Self::strip_pair_resolved(
                resolved,
                &sp_raw.join("checkouts"),
                sp_canon.as_ref().map(|c| c.join("checkouts")).as_deref(),
            ) {
                return format!("@spm-checkouts/{rel}");
            }
            if let Some(rel) = Self::strip_pair_resolved(
                resolved,
                &sp_raw.join("artifacts"),
                sp_canon.as_ref().map(|c| c.join("artifacts")).as_deref(),
            ) {
                return format!("@spm-artifacts/{rel}");
            }
            if let Some(rel) = Self::strip_pair_resolved(resolved, sp_raw, sp_canon.as_deref()) {
                return format!("@spm-root/{rel}");
            }
        }
        for (idx, sr) in self.stable_roots.iter().enumerate() {
            if let Ok(rel) = resolved.strip_prefix(sr) {
                return format!("@stable{idx}/{}", rel.to_string_lossy().replace('\\', "/"));
            }
        }
        let s = resolved.to_string_lossy().replace('\\', "/");
        for (marker, prefix) in [
            ("/direct-build/", "@direct-build/"),
            ("/SourcePackages/checkouts/", "@spm-checkouts/"),
            ("/SourcePackages/artifacts/", "@spm-artifacts/"),
        ] {
            if let Some(pos) = s.find(marker) {
                return format!("{prefix}{}", &s[pos + marker.len()..]);
            }
        }
        s
    }

    /// Normalize a Swift/Clang compiler flag argument into a worktree-independent cache-key token,
    /// covering standalone paths, attached path flags (`-I`, `-F`, `-isystem`, `-iquote`,
    /// `-fmodule-map-file=`, `-ivfsoverlay`, `-vfsoverlay=`, `-fprofile-instr-use=`),
    /// `-swift-module-file=<Mod>=<path>`, and `<plugin_path>#<PluginName>` arguments across
    /// `source_root`, `repo_root`, `work_root`, `cache_dir`, `global_cache_dir`,
    /// `source_packages_dirs`, and stable toolchain/SDK roots.
    pub(super) fn normalize_flag_arg(&self, arg: &str) -> String {
        if let Some(val) = arg.strip_prefix("-vfsoverlay=")
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            return format!("-vfsoverlay={VFSOVERLAY_CACHE_KEY_SENTINEL}");
        }
        if let Some(val) = arg.strip_prefix("-ivfsoverlay=")
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            return format!("-ivfsoverlay={VFSOVERLAY_CACHE_KEY_SENTINEL}");
        }
        if let Some(rest) = arg.strip_prefix("-ivfsoverlay")
            && !rest.is_empty()
            && is_xcloom_managed_vfsoverlay_path(rest)
        {
            return format!("-ivfsoverlay{VFSOVERLAY_CACHE_KEY_SENTINEL}");
        }
        let norm_path_str = |raw: &str| -> String {
            if raw.starts_with('/')
                || raw.contains("/direct-build/")
                || raw.contains("/SourcePackages/")
            {
                self.normalize_search_dir(Path::new(raw))
            } else {
                normalize_cache_key_arg_with_roots(
                    raw,
                    &self.source_root,
                    self.repo_root.as_deref(),
                )
            }
        };
        if let Some(rest) = arg.strip_prefix("-swift-module-file=")
            && let Some((mod_name, p)) = rest.split_once('=')
        {
            return format!("-swift-module-file={mod_name}={}", norm_path_str(p));
        }
        for prefix in [
            "-fmodule-map-file=",
            "-vfsoverlay=",
            "-fprofile-instr-use=",
            "-isystem",
            "-iquote",
            "-ivfsoverlay",
            "-I",
            "-F",
        ] {
            if let Some(rest) = arg.strip_prefix(prefix)
                && !rest.is_empty()
                && rest.starts_with('/')
            {
                return format!("{prefix}{}", self.normalize_search_dir(Path::new(rest)));
            }
        }
        if let Some((lhs, rhs)) = arg.split_once('#')
            && lhs.starts_with('/')
            && !rhs.is_empty()
        {
            return format!("{}#{rhs}", self.normalize_search_dir(Path::new(lhs)));
        }
        if arg.starts_with('/') {
            return self.normalize_search_dir(Path::new(arg));
        }
        normalize_cache_key_arg_with_roots(arg, &self.source_root, self.repo_root.as_deref())
    }

    /// Normalize a full compiler flag argv slice, replacing XCLoom-managed 2-token
    /// `-vfsoverlay <path>` and `-ivfsoverlay <path>` pairs with
    /// [`VFSOVERLAY_CACHE_KEY_SENTINEL`] while preserving user-supplied overlays verbatim.
    pub(super) fn normalize_flag_argv(&self, args: &[String]) -> Vec<String> {
        normalize_xcloom_vfsoverlay_argv(args)
            .iter()
            .map(|a| self.normalize_flag_arg(a))
            .collect()
    }

    /// Map a normalized dependency token back to a concrete path in the active worktree/cache.
    pub(super) fn denormalize(&self, token: &str) -> Option<PathBuf> {
        if let Some(rel) = token.strip_prefix("@src/") {
            return Some(self.source_root.join(rel));
        }
        if let Some(rel) = token.strip_prefix("@repo/") {
            return self
                .repo_root
                .as_ref()
                .map(|r| r.join(rel))
                .or_else(|| Some(self.source_root.join(rel)));
        }
        if let Some(rel) = token.strip_prefix("@direct-build/") {
            return self.work_root.as_ref().map(|w| w.join(rel));
        }
        if let Some(rel) = token.strip_prefix("@cas/") {
            let local = self.cache_dir.join(rel);
            if local.is_file() {
                return Some(local);
            }
            if let Some(ref gdir) = self.global_cache_dir {
                let global = gdir.join(rel);
                if global.is_file() {
                    return Some(global);
                }
            }
            return Some(local);
        }
        if let Some(rel) = token.strip_prefix("@spm-checkouts/") {
            for (sp_raw, _) in &self.source_packages_dirs {
                let cand = sp_raw.join("checkouts").join(rel);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            for base in [
                self.work_root.as_deref(),
                self.repo_root.as_deref(),
                Some(self.source_root.as_path()),
            ]
            .into_iter()
            .flatten()
            {
                let cand = base.join("SourcePackages/checkouts").join(rel);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            return None;
        }
        if let Some(rel) = token.strip_prefix("@spm-artifacts/") {
            for (sp_raw, _) in &self.source_packages_dirs {
                let cand = sp_raw.join("artifacts").join(rel);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            for base in [
                self.work_root.as_deref(),
                self.repo_root.as_deref(),
                Some(self.source_root.as_path()),
            ]
            .into_iter()
            .flatten()
            {
                let cand = base.join("SourcePackages/artifacts").join(rel);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            return None;
        }
        if let Some(rel) = token.strip_prefix("@spm-root/") {
            for (sp_raw, _) in &self.source_packages_dirs {
                let cand = sp_raw.join(rel);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            return None;
        }
        let p = PathBuf::from(token);
        p.is_absolute().then_some(p)
    }
}

/// Returns true if `perfile-swift` has previously recorded entries for this exact target
/// environment key. Since `target_env_key` is hashed into both Tier-1 and Tier-2 base keys,
/// `false` guarantees zero per-file CAS hits are possible and cold Stage-1/Stage-2 overlap is safe.
pub(super) fn perfile_swift_env_seen(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    target_env_key: &[u8; 32],
) -> bool {
    let fname = hex::encode(&target_env_key[..16]);
    if cache_dir
        .join("perfile-swift/env-seen")
        .join(&fname)
        .is_file()
    {
        return true;
    }
    global_cache_dir.is_some_and(|g| g.join("perfile-swift/env-seen").join(&fname).is_file())
}

/// Record that `target_env_key` has populated `perfile-swift` so subsequent incremental builds run
/// Stage 1 first and restore unchanged `.o` artifacts from per-file CAS.
pub(super) fn mark_perfile_swift_env_seen(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    target_env_key: &[u8; 32],
) {
    let fname = hex::encode(&target_env_key[..16]);
    let _ = write_json_atomic(&cache_dir.join("perfile-swift/env-seen").join(&fname), b"1");
    if let Some(g) = global_cache_dir {
        let _ = write_json_atomic(&g.join("perfile-swift/env-seen").join(&fname), b"1");
    }
}

/// Hash a sorted list of normalized dependency tokens by resolving each to its concrete file in the
/// active worktree and hashing via `stat_cache`. Returns `None` if ANY dependency cannot be
/// resolved or does not exist on disk (fail-closed!).
fn hash_normalized_dep_tokens(
    tokens: &[String],
    normalizer: &DepPathNormalizer,
    stat_cache: &StatHashCache,
) -> Option<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"xcloom-perfile-deps-v1\0");
    h.update((tokens.len() as u64).to_le_bytes());
    for tok in tokens {
        let Some(concrete) = normalizer.denormalize(tok) else {
            if crate::direct_profile_enabled() {
                eprintln!("[xcloom-perfile-profile] unresolved dep token: {tok}");
            }
            return None;
        };
        if !concrete.is_file() {
            if crate::direct_profile_enabled() {
                eprintln!(
                    "[xcloom-perfile-profile] missing dep file: {tok} -> {}",
                    concrete.display()
                );
            }
            return None;
        }
        let (len, dig) = stat_cache.hash_file(&concrete).ok()?;
        h.update(tok.as_bytes());
        h.update(b"\0");
        h.update(len.to_le_bytes());
        h.update(dig);
    }
    Some(h.finalize().into())
}

// --- Pure-Rust Swift `.swiftdeps` LLVM Bitcode (`DEPS`) Parser ---

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct SwiftFileDeps {
    pub(super) depends_top_level: BTreeSet<String>,
    pub(super) depends_nominal: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(super) depends_member: BTreeSet<(String, String)>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(super) depends_dynamic: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(super) provides_top_level: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(super) provides_nominal: BTreeSet<String>,
}

struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit_pos: 0 }
    }

    fn remaining_bits(&self) -> usize {
        self.bytes
            .len()
            .saturating_mul(8)
            .saturating_sub(self.bit_pos)
    }

    fn read_bits(&mut self, n: usize) -> Option<u64> {
        if n > 64 || self.remaining_bits() < n {
            return None;
        }
        let mut val = 0u64;
        for i in 0..n {
            let byte = self.bytes[self.bit_pos / 8];
            let bit = ((byte >> (self.bit_pos % 8)) & 1) as u64;
            val |= bit << i;
            self.bit_pos += 1;
        }
        Some(val)
    }

    fn read_vbr(&mut self, width: usize) -> Option<u64> {
        if !(2..=32).contains(&width) {
            return None;
        }
        let mask = (1u64 << (width - 1)) - 1;
        let cont = 1u64 << (width - 1);
        let mut val = 0u64;
        let mut shift = 0usize;
        loop {
            let chunk = self.read_bits(width)?;
            if shift >= 64 {
                return None;
            }
            val |= (chunk & mask).wrapping_shl(shift as u32);
            if (chunk & cont) == 0 {
                return Some(val);
            }
            shift += width - 1;
        }
    }

    fn align32(&mut self) -> Option<()> {
        let rem = self.bit_pos % 32;
        if rem != 0 {
            let skip = 32 - rem;
            if self.remaining_bits() < skip {
                return None;
            }
            self.bit_pos += skip;
        }
        Some(())
    }

    fn read_blob(&mut self) -> Option<&'a [u8]> {
        let len = self.read_vbr(6)? as usize;
        self.align32()?;
        let start = self.bit_pos / 8;
        let end = start.checked_add(len)?;
        if end > self.bytes.len() {
            return None;
        }
        self.bit_pos = end * 8;
        self.align32()?;
        Some(&self.bytes[start..end])
    }
}

#[derive(Debug, Clone)]
enum BcOp {
    Literal(u64),
    Fixed(usize),
    Vbr(usize),
    Array(Box<BcOp>),
    Char6,
    Blob,
}

#[derive(Debug, Clone)]
enum BcVal {
    Int(u64),
    Bytes(Vec<u8>),
    Array(Vec<BcVal>),
}

impl BcVal {
    fn as_u64(&self) -> Option<u64> {
        match self {
            BcVal::Int(v) => Some(*v),
            _ => None,
        }
    }

    fn as_utf8(&self) -> Option<String> {
        match self {
            BcVal::Bytes(b) => String::from_utf8(b.clone()).ok(),
            BcVal::Array(arr) => {
                let mut bytes = Vec::with_capacity(arr.len());
                for item in arr {
                    let v = item.as_u64()?;
                    bytes.push(u8::try_from(v).ok()?);
                }
                String::from_utf8(bytes).ok()
            }
            BcVal::Int(_) => None,
        }
    }
}

const CHAR6_TABLE: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._";

fn read_bc_operand(op: &BcOp, br: &mut BitReader<'_>) -> Option<BcVal> {
    match op {
        BcOp::Literal(v) => Some(BcVal::Int(*v)),
        BcOp::Fixed(w) => Some(BcVal::Int(br.read_bits(*w)?)),
        BcOp::Vbr(w) => Some(BcVal::Int(br.read_vbr(*w)?)),
        BcOp::Char6 => {
            let idx = br.read_bits(6)? as usize;
            Some(BcVal::Int(*CHAR6_TABLE.get(idx)? as u64))
        }
        BcOp::Blob => Some(BcVal::Bytes(br.read_blob()?.to_vec())),
        BcOp::Array(elem_op) => {
            let count = br.read_vbr(6)? as usize;
            if count > 4 * 1024 * 1024 {
                return None;
            }
            let mut vals = Vec::with_capacity(count);
            for _ in 0..count {
                vals.push(read_bc_operand(elem_op, br)?);
            }
            Some(BcVal::Array(vals))
        }
    }
}

fn read_define_abbrev(br: &mut BitReader<'_>) -> Option<Vec<BcOp>> {
    let num_ops = br.read_vbr(5)? as usize;
    let mut raw = Vec::with_capacity(num_ops);
    for _ in 0..num_ops {
        let is_lit = br.read_bits(1)?;
        if is_lit == 1 {
            raw.push((0u64, br.read_vbr(8)?));
        } else {
            let enc = br.read_bits(3)?;
            let param = match enc {
                1 | 2 => br.read_vbr(5)?,
                3..=5 => 0,
                _ => return None,
            };
            raw.push((enc, param));
        }
    }
    let mut folded = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let (enc, param) = raw[i];
        let op = match enc {
            0 => BcOp::Literal(param),
            1 => BcOp::Fixed(param as usize),
            2 => BcOp::Vbr(param as usize),
            3 => {
                let &(ne, np) = raw.get(i + 1)?;
                i += 1;
                let inner = match ne {
                    0 => BcOp::Literal(np),
                    1 => BcOp::Fixed(np as usize),
                    2 => BcOp::Vbr(np as usize),
                    4 => BcOp::Char6,
                    _ => return None,
                };
                BcOp::Array(Box::new(inner))
            }
            4 => BcOp::Char6,
            5 => BcOp::Blob,
            _ => return None,
        };
        folded.push(op);
        i += 1;
    }
    Some(folded)
}

/// Parse a Swift compiler fine-grained reference dependency file (`.swiftdeps`, magic `DEPS`).
///
/// Fails closed (returns `None`) if the bitcode is malformed, uses an unknown schema, or contains
/// zero dependency graph nodes.
pub(super) fn parse_swiftdeps_bitcode(bytes: &[u8]) -> Option<SwiftFileDeps> {
    if bytes.len() < 8 || &bytes[..4] != b"DEPS" {
        return None;
    }
    let mut br = BitReader::new(&bytes[4..]);
    let mut block_abbrevs: BTreeMap<u64, Vec<Vec<BcOp>>> = BTreeMap::new();
    let mut active_abbrevs: Vec<Vec<Vec<BcOp>>> = vec![Vec::new()];
    let mut code_widths: Vec<usize> = vec![2];
    let mut block_stack: Vec<u64> = Vec::new();
    let mut blockinfo_target_bid: Option<u64> = None;

    // 1-indexed identifier table matching Swift's FineGrainedDependencyFormat (`0` = empty string).
    let mut idents: Vec<String> = vec![String::new()];
    let mut raw_nodes: Vec<(u64, usize, usize, u64)> = Vec::new();

    while br.remaining_bits() >= *code_widths.last()? {
        let cw = *code_widths.last()?;
        let cid = br.read_bits(cw)?;
        match cid {
            0 => {
                // END_BLOCK
                br.align32()?;
                let closed = block_stack.pop()?;
                if closed == 0 {
                    blockinfo_target_bid = None;
                }
                code_widths.pop()?;
                active_abbrevs.pop()?;
            }
            1 => {
                // ENTER_SUBBLOCK
                let bid = br.read_vbr(8)?;
                let new_cw = br.read_vbr(4)? as usize;
                if new_cw == 0 || new_cw > 32 {
                    return None;
                }
                br.align32()?;
                let _block_words = br.read_bits(32)?;
                block_stack.push(bid);
                code_widths.push(new_cw);
                let inherited = block_abbrevs.get(&bid).cloned().unwrap_or_default();
                active_abbrevs.push(inherited);
            }
            2 => {
                // DEFINE_ABBREV
                let abbrev = read_define_abbrev(&mut br)?;
                if block_stack.last().copied() == Some(0) {
                    if let Some(target_bid) = blockinfo_target_bid {
                        block_abbrevs.entry(target_bid).or_default().push(abbrev);
                    }
                } else {
                    active_abbrevs.last_mut()?.push(abbrev);
                }
            }
            3 => {
                // UNABBREV_RECORD
                let code = br.read_vbr(6)?;
                let n = br.read_vbr(6)? as usize;
                let mut vals = Vec::with_capacity(n);
                for _ in 0..n {
                    vals.push(br.read_vbr(6)?);
                }
                if block_stack.last().copied() == Some(0) {
                    if code == 1 && !vals.is_empty() {
                        blockinfo_target_bid = Some(vals[0]);
                    }
                } else if block_stack.last().copied() == Some(8) {
                    if code == 2 && vals.len() >= 5 {
                        raw_nodes.push((vals[0], vals[2] as usize, vals[3] as usize, vals[4]));
                    } else if code == 5 {
                        let bytes_vec: Option<Vec<u8>> =
                            vals.iter().map(|&v| u8::try_from(v).ok()).collect();
                        idents.push(String::from_utf8(bytes_vec?).ok()?);
                    }
                }
            }
            abbrev_id => {
                let idx = (abbrev_id as usize).checked_sub(4)?;
                let ops = active_abbrevs.last()?.get(idx)?.clone();
                let mut vals = Vec::with_capacity(ops.len());
                for op in &ops {
                    vals.push(read_bc_operand(op, &mut br)?);
                }
                if block_stack.last().copied() == Some(8) && !vals.is_empty() {
                    let code = vals[0].as_u64()?;
                    match code {
                        // IDENTIFIER_NODE
                        5 => {
                            let s = vals.get(1)?.as_utf8()?;
                            idents.push(s);
                        }
                        // SOURCE_FILE_DEP_GRAPH_NODE: [code, kind, aspect, ctx_idx, name_idx, is_provides]
                        2 => {
                            let kind = vals.get(1)?.as_u64()?;
                            let ctx_idx = vals.get(3)?.as_u64()? as usize;
                            let name_idx = vals.get(4)?.as_u64()? as usize;
                            let is_provides = vals.get(5)?.as_u64()?;
                            raw_nodes.push((kind, ctx_idx, name_idx, is_provides));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    if raw_nodes.is_empty() {
        return None;
    }

    let mut deps = SwiftFileDeps::default();
    for (kind, ctx_idx, name_idx, is_provides) in raw_nodes {
        let ctx = idents.get(ctx_idx)?.as_str();
        let name = idents.get(name_idx)?.as_str();
        if is_provides == 0 {
            match kind {
                // topLevel
                0 if !name.is_empty() => {
                    deps.depends_top_level.insert(name.to_string());
                }
                // nominal / potentialMember
                1 | 2 if !ctx.is_empty() => {
                    deps.depends_nominal.insert(ctx.to_string());
                }
                // member: `compute_swift_dep_symbols_digest` hashes the owning nominal type's
                // full `ABIRoot` subtree (`abi.nominal_fps.get(ctx)`), which is already tracked
                // via `depends_nominal`. Recording `ctx` once avoids serializing 20k+ redundant
                // external SDK `(ctx, member)` pairs (>1 MB JSON per Swift file).
                3 if !ctx.is_empty() => {
                    deps.depends_nominal.insert(ctx.to_string());
                }
                // dynamicLookup
                4 if !name.is_empty() => {
                    deps.depends_dynamic.insert(name.to_string());
                }
                _ => {}
            }
        } else {
            match kind {
                0 if !name.is_empty() => {
                    deps.provides_top_level.insert(name.to_string());
                }
                1 | 2 if !ctx.is_empty() => {
                    deps.provides_nominal.insert(ctx.to_string());
                }
                _ => {}
            }
        }
    }
    Some(deps)
}

/// Compute a digest over the current `ABIRoot` fingerprints of every symbol listed in `deps`.
///
/// Absent symbols hash as `[0u8]` while present symbols hash as `[1u8] || fp`, so adding a new
/// sibling declaration that shadows an external/stdlib symbol (e.g. a custom `+` operator or
/// `extension Int`) always changes the digest and forces recompilation.
pub(super) fn compute_swift_dep_symbols_digest(
    deps: &SwiftFileDeps,
    abi: &ParsedSwiftAbiDescriptor,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"xcloom-swift-dep-syms-v1\0");

    h.update(b"TL\0");
    h.update((deps.depends_top_level.len() as u64).to_le_bytes());
    for name in &deps.depends_top_level {
        h.update(name.as_bytes());
        h.update(b"\0");
        if let Some(fp) = abi.top_level_fps.get(name) {
            h.update([1u8]);
            h.update(fp);
        } else {
            h.update([0u8]);
        }
    }

    h.update(b"NM\0");
    h.update((deps.depends_nominal.len() as u64).to_le_bytes());
    for ctx in &deps.depends_nominal {
        h.update(ctx.as_bytes());
        h.update(b"\0");
        if let Some(fp) = abi.nominal_fps.get(ctx) {
            h.update([1u8]);
            h.update(fp);
        } else {
            h.update([0u8]);
        }
    }

    h.update(b"MB\0");
    h.update((deps.depends_member.len() as u64).to_le_bytes());
    for (ctx, mem) in &deps.depends_member {
        h.update(ctx.as_bytes());
        h.update(b"\0");
        h.update(mem.as_bytes());
        h.update(b"\0");
        if let Some(fp) = abi.nominal_fps.get(ctx) {
            h.update([1u8]);
            h.update(fp);
        } else {
            h.update([0u8]);
        }
    }

    h.update(b"DY\0");
    h.update((deps.depends_dynamic.len() as u64).to_le_bytes());
    for name in &deps.depends_dynamic {
        h.update(name.as_bytes());
        h.update(b"\0");
        if let Some(fp) = abi.dynamic_member_fps.get(name) {
            h.update([1u8]);
            h.update(fp);
        } else {
            h.update([0u8]);
        }
    }

    h.finalize().into()
}

// --- Per-File C/ObjC `.o` CAS (backed by `clang -MD -MF` depfiles) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CPerFileDepsManifest {
    version: u32,
    deps: Vec<String>,
}

/// Compute a header-directory-independent base key for one C/ObjC/C++ translation unit.
/// Actual included headers are tracked precisely via `clang -MD -MF` in `<base>.deps.json`.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_c_perfile_base_key(
    src: &Path,
    source_root: &Path,
    repo_root: Option<&Path>,
    normalizer: Option<&DepPathNormalizer>,
    flags: &[String],
    unhashed_flags: &[String],
    tc_domain: &[u8; 32],
    stat_cache: &StatHashCache,
    cocoapods_state_digest: Option<[u8; 32]>,
) -> Result<String> {
    let rel = if normalizer.is_some_and(|n| n.is_under_cache_dir(src)) {
        let fname = src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Generated.m");
        format!("__cas_generated/{fname}")
    } else if !src.starts_with(source_root) {
        if let Some(n) = normalizer {
            n.normalize_search_dir(src)
        } else {
            display_rel(src, source_root)
        }
    } else {
        display_rel(src, source_root)
    };
    let mut h = Sha256::new();
    h.update(b"xcloom-perfile-c-base-v4\0");
    h.update(tc_domain);
    h.update(rel.as_bytes());
    h.update(b"\0");
    let app_ext_api_only = flags.iter().any(|f| f == "-fapplication-extension");
    h.update([u8::from(app_ext_api_only)]);
    for f in flags {
        let norm = normalize_cache_key_arg_with_roots(f, source_root, repo_root);
        h.update(norm.as_bytes());
        h.update(b"\0");
    }
    let norm_dir = |dir_str: &str| -> String {
        if let Some(n) = normalizer {
            n.normalize_search_dir(Path::new(dir_str))
        } else {
            normalize_cache_key_arg_with_roots(dir_str, source_root, repo_root)
        }
    };
    // Include semantic unhashed flags (`-include <pch>`, `-fmodule-map-file=...`, and normalized
    // `-I`/`-isystem`/`-iquote`/`-F`/`-iframework` search-dir order) cross-worktree so adding,
    // removing, or reordering header/framework search paths invalidates against shadowing!
    let mut i = 0usize;
    while i < unhashed_flags.len() {
        let uf = unhashed_flags[i].as_str();
        if uf == "-include" {
            if let Some(pch_str) = unhashed_flags.get(i + 1) {
                let norm = norm_dir(pch_str);
                h.update(b"PCH\0");
                h.update(norm.as_bytes());
                h.update(b"\0");
                if let Ok((len, d)) = stat_cache.hash_file(Path::new(pch_str)) {
                    h.update(len.to_le_bytes());
                    h.update(d);
                }
            }
            i += 2;
            continue;
        }
        if matches!(uf, "-I" | "-isystem" | "-iquote" | "-F" | "-iframework") {
            if let Some(dir_str) = unhashed_flags.get(i + 1) {
                h.update(b"SD\0");
                h.update(uf.as_bytes());
                h.update(b"\0");
                h.update(norm_dir(dir_str).as_bytes());
                h.update(b"\0");
            }
            i += 2;
            continue;
        }
        if let Some(dir_str) = uf.strip_prefix("-I").filter(|s| !s.is_empty()) {
            h.update(b"SD\0-I\0");
            h.update(norm_dir(dir_str).as_bytes());
            h.update(b"\0");
            i += 1;
            continue;
        }
        if let Some(dir_str) = uf.strip_prefix("-F").filter(|s| !s.is_empty()) {
            h.update(b"SD\0-F\0");
            h.update(norm_dir(dir_str).as_bytes());
            h.update(b"\0");
            i += 1;
            continue;
        }
        if let Some(mm_str) = uf.strip_prefix("-fmodule-map-file=") {
            h.update(b"MM\0");
            if let Some(d) = hash_modulemap_normalized(Path::new(mm_str), stat_cache) {
                h.update(d);
            } else {
                let norm = normalize_cache_key_arg_with_roots(mm_str, source_root, repo_root);
                h.update(norm.as_bytes());
                h.update(b"\0");
            }
        }
        i += 1;
    }
    let (len, d) = stat_cache.hash_file(src)?;
    h.update(len.to_le_bytes());
    h.update(d);
    if let Some(cp_digest) = cocoapods_state_digest {
        h.update(b"CP\0");
        h.update(cp_digest);
    }
    Ok(hex::encode(h.finalize()))
}

fn write_json_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

pub(super) fn lookup_c_perfile_cas(
    base_key: &str,
    normalizer: &DepPathNormalizer,
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    stat_cache: &StatHashCache,
    counters: &CasCounters,
) -> Option<PathBuf> {
    if !perfile_cas_enabled() {
        return None;
    }
    let local_root = cache_dir.join("perfile-c");
    let manifest_candidates: Vec<(PathBuf, bool)> = [
        Some((
            local_root
                .join("manifests")
                .join(format!("{base_key}.json")),
            false,
        )),
        global_cache_dir.map(|g| {
            (
                g.join("perfile-c")
                    .join("manifests")
                    .join(format!("{base_key}.json")),
                true,
            )
        }),
    ]
    .into_iter()
    .flatten()
    .collect();

    for (mpath, _from_global) in manifest_candidates {
        let Ok(raw) = fs::read_to_string(&mpath) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<CPerFileDepsManifest>(&raw) else {
            continue;
        };
        if manifest.version != 1 {
            continue;
        }
        let Some(dep_dig) = hash_normalized_dep_tokens(&manifest.deps, normalizer, stat_cache)
        else {
            continue;
        };
        let full_key = format!("{base_key}-{}", hex::encode(&dep_dig[..16]));
        let local_obj = local_root.join("objs").join(format!("{full_key}.o"));
        if cas_hit_file(&local_obj) {
            counters.perfile_o_hits.fetch_add(1, Ordering::Relaxed);
            let diags = read_cached_sidecar_diagnostics(&local_obj);
            counters.record_diagnostics(&diags);
            return Some(local_obj);
        }
        if let Some(gdir) = global_cache_dir {
            let g_obj = gdir
                .join("perfile-c")
                .join("objs")
                .join(format!("{full_key}.o"));
            if g_obj.is_file() {
                let g_diag = cached_diag_sidecar_path(&g_obj);
                if g_diag.is_file() {
                    let _ = atomic_commit_file_to_cas(
                        &g_diag,
                        &cached_diag_sidecar_path(&local_obj),
                        PublishMeta::default(),
                    );
                }
                let _ = replicate_file_to_cas(&g_obj, &local_obj);
                let chosen = if cas_hit_file(&local_obj) {
                    local_obj
                } else if cas_hit_file(&g_obj) {
                    g_obj
                } else {
                    continue;
                };
                counters.perfile_o_hits.fetch_add(1, Ordering::Relaxed);
                counters.record_global_use("perfile-c/objs", &format!("{full_key}.o"));
                let diags = read_cached_sidecar_diagnostics(&chosen);
                counters.record_diagnostics(&diags);
                return Some(chosen);
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_c_perfile_cas(
    base_key: &str,
    depfile_path: &Path,
    compiled_obj: &Path,
    base_cwd: Option<&Path>,
    normalizer: &DepPathNormalizer,
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    stat_cache: &StatHashCache,
    produced: PublishMeta,
) -> Result<Option<PathBuf>> {
    if !perfile_cas_enabled() || !depfile_path.is_file() || !compiled_obj.is_file() {
        return Ok(None);
    }
    let raw = match fs::read_to_string(depfile_path) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    let parsed = parse_make_depfile(&raw);
    if parsed.is_empty() {
        return Ok(None);
    }
    let mut norm_set: BTreeSet<String> = BTreeSet::new();
    for dep in parsed {
        if let Some(tok) = normalizer.normalize(&dep, base_cwd) {
            norm_set.insert(tok);
        }
    }
    let deps: Vec<String> = norm_set.into_iter().collect();
    let Some(dep_dig) = hash_normalized_dep_tokens(&deps, normalizer, stat_cache) else {
        return Ok(None);
    };
    let full_key = format!("{base_key}-{}", hex::encode(&dep_dig[..16]));
    let local_root = cache_dir.join("perfile-c");
    let local_obj = local_root.join("objs").join(format!("{full_key}.o"));
    let src_diag = cached_diag_sidecar_path(compiled_obj);
    if src_diag.is_file() {
        let _ = atomic_commit_file_to_cas(
            &src_diag,
            &cached_diag_sidecar_path(&local_obj),
            PublishMeta::default(),
        );
    }
    atomic_commit_file_to_cas(compiled_obj, &local_obj, produced)?;

    let manifest = CPerFileDepsManifest { version: 1, deps };
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let _ = write_json_atomic(
        &local_root
            .join("manifests")
            .join(format!("{base_key}.json")),
        &manifest_bytes,
    );

    if let Some(gdir) = global_cache_dir {
        let g_root = gdir.join("perfile-c");
        let g_obj = g_root.join("objs").join(format!("{full_key}.o"));
        if src_diag.is_file() {
            let _ = atomic_commit_file_to_cas(
                &src_diag,
                &cached_diag_sidecar_path(&g_obj),
                PublishMeta::default(),
            );
        }
        let _ = atomic_commit_file_to_cas(compiled_obj, &g_obj, produced);
        let _ = write_json_atomic(
            &g_root.join("manifests").join(format!("{base_key}.json")),
            &manifest_bytes,
        );
    }
    Ok(Some(local_obj))
}

// --- Per-File Swift `.o` CAS (Tier 1 Module-Interface + Tier 2 `.swiftdeps` Symbol Graph) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SwiftTier1Manifest {
    version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ext_deps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ext_deps_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SwiftTier2Manifest {
    version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ext_deps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ext_deps_ref: Option<String>,
    swift_deps: SwiftFileDeps,
}

/// Target-scoped concurrent memoization for per-file Swift CAS lookup and recording.
///
/// Within one target's post-Stage-1 lookup or post-Stage-2 recording wave, external headers,
/// modulemaps, and own `.swift` paths are immutable; memoizing path classification, external
/// header digests, and deduplicated `ext_deps` blobs collapses millions of redundant
/// `fs::canonicalize()` / `StatHashCache` write-lock operations down to O(unique paths).
type DepHashEntry = Option<(u64, [u8; 32])>;

#[derive(Default)]
pub(super) struct SwiftPerFileMemo {
    dep_classify_cache: RwLock<HashMap<PathBuf, Option<String>>>,
    dep_hash_cache: RwLock<HashMap<String, DepHashEntry>>,
    ext_ref_digest_cache: RwLock<HashMap<String, Option<[u8; 32]>>>,
    ext_ref_written: RwLock<HashSet<PathBuf>>,
    ext_ref_loaded: RwLock<HashMap<PathBuf, Vec<String>>>,
}

pub(super) struct SwiftPerFileEnv<'a> {
    pub(super) target_env_key: [u8; 32],
    pub(super) intra_module_iface_digest: [u8; 32],
    pub(super) parsed_abi: Option<&'a ParsedSwiftAbiDescriptor>,
    pub(super) supplement_digest: Option<[u8; 32]>,
    pub(super) enable_testing: bool,
    pub(super) uses_appintents: bool,
    pub(super) normalizer: &'a DepPathNormalizer,
    /// Canonicalized paths of this module's own `.swift` files (excluded from `.d` external deps
    /// because sibling Swift interactions are tracked by `intra_module_iface_digest` and `.swiftdeps`).
    pub(super) own_swift_files: BTreeSet<PathBuf>,
    /// Directories holding upstream `.swiftmodule` files already hashed into `target_env_key` via
    /// canonical ABI digests (excluded from `.d` raw-byte external deps so body-only upstream edits
    /// never cause false per-file `.o` misses on unchanged downstream files).
    pub(super) tracked_swiftmodule_dirs: BTreeSet<PathBuf>,
    pub(super) cache_dir: &'a Path,
    pub(super) global_cache_dir: Option<&'a Path>,
    pub(super) stat_cache: &'a StatHashCache,
    pub(super) memo: SwiftPerFileMemo,
}

impl<'a> SwiftPerFileEnv<'a> {
    /// Pre-create CAS storage subdirectories once per target before parallel recording.
    pub(super) fn ensure_storage_dirs(&self) {
        for base in [Some(self.cache_dir), self.global_cache_dir]
            .into_iter()
            .flatten()
        {
            let root = base.join("perfile-swift");
            for sub in [
                "objs",
                "iface",
                "manifests",
                "ext-deps",
                "snapshots",
                "headers",
            ] {
                let _ = fs::create_dir_all(root.join(sub));
            }
        }
    }

    fn tier1_base_key(&self, rel_path: &str, file_hash_hex: &str) -> String {
        let mut h = Sha256::new();
        h.update(b"xcloom-perfile-swift-t1-v3\0");
        h.update(self.target_env_key);
        h.update(self.intra_module_iface_digest);
        h.update([u8::from(self.uses_appintents)]);
        h.update(rel_path.as_bytes());
        h.update(b"\0");
        h.update(file_hash_hex.as_bytes());
        hex::encode(h.finalize())
    }

    fn tier2_base_key(&self, rel_path: &str, file_hash_hex: &str) -> Option<String> {
        if !self.enable_testing {
            return None;
        }
        let supp = self.supplement_digest?;
        self.parsed_abi?;
        let mut h = Sha256::new();
        h.update(b"xcloom-perfile-swift-t2-v4\0");
        h.update(self.target_env_key);
        h.update(supp);
        h.update([u8::from(self.uses_appintents)]);
        h.update(rel_path.as_bytes());
        h.update(b"\0");
        h.update(file_hash_hex.as_bytes());
        Some(hex::encode(h.finalize()))
    }

    fn is_own_swift_file(&self, p: &Path) -> bool {
        if !p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
        {
            return false;
        }
        if self.own_swift_files.contains(p) {
            return true;
        }
        if let Ok(c) = fs::canonicalize(p) {
            return self.own_swift_files.contains(&c);
        }
        false
    }

    fn is_tracked_swiftmodule_artifact(&self, p: &Path) -> bool {
        if self.tracked_swiftmodule_dirs.is_empty() {
            return false;
        }
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let is_mod_artifact = fname.ends_with(".swiftmodule")
            || fname.ends_with(".swiftdoc")
            || fname.ends_with(".swiftsourceinfo")
            || fname.ends_with(".abi.json");
        if !is_mod_artifact {
            return false;
        }
        let check_path = |candidate: &Path| -> bool {
            if let Some(parent) = candidate.parent() {
                if self.tracked_swiftmodule_dirs.contains(parent) {
                    return true;
                }
                if let Some(gp) = parent.parent()
                    && self.tracked_swiftmodule_dirs.contains(gp)
                {
                    return true;
                }
            }
            false
        };
        if check_path(p) {
            return true;
        }
        fs::canonicalize(p).is_ok_and(|c| check_path(&c))
    }

    /// Memoized classification of one raw dependency path from a Swift `.d` file.
    fn classify_dep(&self, abs: PathBuf) -> Option<String> {
        if let Ok(guard) = self.memo.dep_classify_cache.read()
            && let Some(hit) = guard.get(&abs)
        {
            return hit.clone();
        }
        let res = if self.is_own_swift_file(&abs) || self.is_tracked_swiftmodule_artifact(&abs) {
            None
        } else {
            self.normalizer.normalize(&abs, None)
        };
        if let Ok(mut guard) = self.memo.dep_classify_cache.write() {
            guard.insert(abs, res.clone());
        }
        res
    }

    /// Hash one normalized external dep token once per target wave (avoids `StatHashCache`
    /// `< 2s` mtime re-reads and write-lock contention across thousands of sibling Swift files).
    fn hash_dep_token_cached(&self, tok: &str) -> Option<(u64, [u8; 32])> {
        if let Ok(guard) = self.memo.dep_hash_cache.read()
            && let Some(hit) = guard.get(tok)
        {
            return *hit;
        }
        let computed = (|| {
            let Some(concrete) = self.normalizer.denormalize(tok) else {
                if crate::direct_profile_enabled() {
                    eprintln!("[xcloom-perfile-profile] unresolved dep token: {tok}");
                }
                return None;
            };
            if !concrete.is_file() {
                if crate::direct_profile_enabled() {
                    eprintln!(
                        "[xcloom-perfile-profile] missing dep file: {tok} -> {}",
                        concrete.display()
                    );
                }
                return None;
            }
            self.stat_cache.hash_file(&concrete).ok()
        })();
        if let Ok(mut guard) = self.memo.dep_hash_cache.write() {
            guard.insert(tok.to_string(), computed);
        }
        computed
    }

    fn hash_ext_deps_cached(&self, ext_ref: Option<&str>, tokens: &[String]) -> Option<[u8; 32]> {
        if let Some(r) = ext_ref
            && let Ok(guard) = self.memo.ext_ref_digest_cache.read()
            && let Some(hit) = guard.get(r)
        {
            return *hit;
        }
        let mut h = Sha256::new();
        h.update(b"xcloom-perfile-deps-v1\0");
        h.update((tokens.len() as u64).to_le_bytes());
        for tok in tokens {
            let (len, dig) = self.hash_dep_token_cached(tok)?;
            h.update(tok.as_bytes());
            h.update(b"\0");
            h.update(len.to_le_bytes());
            h.update(dig);
        }
        let out = Some(h.finalize().into());
        if let Some(r) = ext_ref
            && let Ok(mut guard) = self.memo.ext_ref_digest_cache.write()
        {
            guard.insert(r.to_string(), out);
        }
        out
    }

    fn ensure_ext_deps_blob(&self, root: &Path, ext_ref: &str, ext_json: &[u8]) {
        let path = root.join("ext-deps").join(format!("{ext_ref}.json"));
        if let Ok(guard) = self.memo.ext_ref_written.read()
            && guard.contains(&path)
        {
            return;
        }
        if !path.is_file() {
            let _ = write_json_atomic(&path, ext_json);
        }
        if let Ok(mut guard) = self.memo.ext_ref_written.write() {
            guard.insert(path);
        }
    }

    fn resolve_manifest_ext_deps(
        &self,
        root: &Path,
        inline: &[String],
        ext_ref: Option<&str>,
    ) -> Option<Vec<String>> {
        if !inline.is_empty() {
            return Some(inline.to_vec());
        }
        let Some(r) = ext_ref else {
            return Some(Vec::new());
        };
        let path = root.join("ext-deps").join(format!("{r}.json"));
        if let Ok(guard) = self.memo.ext_ref_loaded.read()
            && let Some(hit) = guard.get(&path)
        {
            return Some(hit.clone());
        }
        let raw = fs::read_to_string(&path).ok()?;
        let parsed: Vec<String> = serde_json::from_str(&raw).ok()?;
        if let Ok(mut guard) = self.memo.ext_ref_loaded.write() {
            guard.insert(path, parsed.clone());
        }
        Some(parsed)
    }
}

fn restore_swift_perfile_artifacts(
    cas_root: &Path,
    full_key: &str,
    uses_appintents: bool,
    obj_dst: &Path,
    const_dst: Option<&Path>,
) -> Result<bool> {
    let objs_dir = cas_root.join("objs");
    let cas_obj = objs_dir.join(format!("{full_key}.o"));
    if !cas_hit_file(&cas_obj) {
        return Ok(false);
    }
    let cas_const = objs_dir.join(format!("{full_key}.swiftconstvalues"));
    if uses_appintents && (!cas_valid_file(&cas_const) || const_dst.is_none()) {
        return Ok(false);
    }
    if let Some(parent) = obj_dst.parent() {
        fs::create_dir_all(parent)?;
    }
    clone_or_copy_entry(&cas_obj, obj_dst)?;
    let cas_diag = cached_diag_sidecar_path(&cas_obj);
    let dst_diag = cached_diag_sidecar_path(obj_dst);
    if cas_valid_file(&cas_diag) {
        let _ = clone_or_copy_entry(&cas_diag, &dst_diag);
    } else {
        let _ = fs::remove_file(&dst_diag);
    }
    if uses_appintents && let Some(cdst) = const_dst {
        if let Some(parent) = cdst.parent() {
            fs::create_dir_all(parent)?;
        }
        clone_or_copy_entry(&cas_const, cdst)?;
    }
    Ok(true)
}

/// Attempt to restore a single Swift source file's `.o` (and `.swiftconstvalues` if AppIntents)
/// from per-file CAS via `clonefile(2)`.
///
/// Checks Tier 1 (whole-module interface match) then Tier 2 (fine-grained `.swiftdeps` symbol
/// graph against current `ABIRoot`). Always fails closed on missing manifests or changed deps.
pub(super) fn lookup_swift_perfile_cas(
    env: &SwiftPerFileEnv<'_>,
    rel_path: &str,
    file_hash_hex: &str,
    obj_dst: &Path,
    const_dst: Option<&Path>,
    counters: &CasCounters,
) -> Result<bool> {
    if !perfile_cas_enabled() {
        return Ok(false);
    }
    let local_root = env.cache_dir.join("perfile-swift");
    let global_root = env.global_cache_dir.map(|g| g.join("perfile-swift"));

    // Tier 1: Module-interface match
    let t1_base = env.tier1_base_key(rel_path, file_hash_hex);
    for (root, is_global) in [
        Some((&local_root, false)),
        global_root.as_ref().map(|g| (g, true)),
    ]
    .into_iter()
    .flatten()
    {
        let mpath = root.join("iface").join(format!("{t1_base}.json"));
        let Ok(raw) = fs::read_to_string(&mpath) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<SwiftTier1Manifest>(&raw) else {
            continue;
        };
        if manifest.version != 1 {
            continue;
        }
        let Some(ext_deps) = env.resolve_manifest_ext_deps(
            root,
            &manifest.ext_deps,
            manifest.ext_deps_ref.as_deref(),
        ) else {
            continue;
        };
        let Some(ext_dig) = env.hash_ext_deps_cached(manifest.ext_deps_ref.as_deref(), &ext_deps)
        else {
            continue;
        };
        let full_key = format!("t1-{t1_base}-{}", hex::encode(&ext_dig[..16]));
        if restore_swift_perfile_artifacts(
            root,
            &full_key,
            env.uses_appintents,
            obj_dst,
            const_dst,
        )? {
            if is_global {
                counters.record_global_use("perfile-swift/objs", &format!("{full_key}.o"));
            }
            counters.perfile_o_hits.fetch_add(1, Ordering::Relaxed);
            counters.record_diagnostics(&read_cached_sidecar_diagnostics(obj_dst));
            return Ok(true);
        }
    }

    // Tier 2: Fine-grained `.swiftdeps` + current `ABIRoot` per-symbol fingerprint match
    if let (Some(t2_base), Some(abi)) =
        (env.tier2_base_key(rel_path, file_hash_hex), env.parsed_abi)
    {
        for (root, is_global) in [
            Some((&local_root, false)),
            global_root.as_ref().map(|g| (g, true)),
        ]
        .into_iter()
        .flatten()
        {
            let mpath = root.join("manifests").join(format!("{t2_base}.json"));
            let Ok(raw) = fs::read_to_string(&mpath) else {
                continue;
            };
            let Ok(manifest) = serde_json::from_str::<SwiftTier2Manifest>(&raw) else {
                continue;
            };
            if manifest.version != 1 {
                continue;
            }
            let Some(ext_deps) = env.resolve_manifest_ext_deps(
                root,
                &manifest.ext_deps,
                manifest.ext_deps_ref.as_deref(),
            ) else {
                continue;
            };
            let Some(ext_dig) =
                env.hash_ext_deps_cached(manifest.ext_deps_ref.as_deref(), &ext_deps)
            else {
                continue;
            };
            let sym_dig = compute_swift_dep_symbols_digest(&manifest.swift_deps, abi);
            let full_key = format!(
                "t2-{t2_base}-{}-{}",
                hex::encode(&ext_dig[..12]),
                hex::encode(&sym_dig[..12])
            );
            if restore_swift_perfile_artifacts(
                root,
                &full_key,
                env.uses_appintents,
                obj_dst,
                const_dst,
            )? {
                if is_global {
                    counters.record_global_use("perfile-swift/objs", &format!("{full_key}.o"));
                }
                counters.perfile_o_hits.fetch_add(1, Ordering::Relaxed);
                counters.record_diagnostics(&read_cached_sidecar_diagnostics(obj_dst));
                return Ok(true);
            }
        }
    }

    Ok(false)
}

/// Compact metadata returned when recording one file into per-file Swift CAS, used to populate
/// `SwiftTargetSnapshot` without re-reading `.d` or `.swiftdeps` from disk.
#[derive(Debug, Clone)]
pub(super) struct SwiftRecordedFileMeta {
    pub(super) t1_full_key: String,
    pub(super) ext_deps_ref: String,
    pub(super) ext_deps_digest_hex: String,
    pub(super) swift_deps: Option<SwiftFileDeps>,
}

/// Cached artifact for a body-only or isolated-additive variant of a file relative to the
/// immutable Stage-1 baseline in `SwiftTargetSnapshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct SwiftSnapshotVariant {
    pub(super) obj_key: String,
    pub(super) ext_deps_ref: String,
    pub(super) ext_deps_digest_hex: String,
}

/// Per-file baseline entry stored in a `SwiftTargetSnapshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct SwiftTargetSnapshotFile {
    pub(super) content_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) cst: Option<SwiftFileCstSummary>,
    pub(super) t1_obj_key: String,
    pub(super) ext_deps_ref: String,
    pub(super) ext_deps_digest_hex: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) variant_artifacts: BTreeMap<String, SwiftSnapshotVariant>,
}

/// Cross-worktree baseline snapshot for a leaf / non-`emit_module` Swift target, enabling the
/// fail-closed CST incremental fast-path (skipping whole-module Stage-1 `-emit-module` on
/// body-only and isolated unreferenced additive edits).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct SwiftTargetSnapshot {
    pub(super) version: u32,
    pub(super) target_env_key_hex: String,
    pub(super) uses_appintents: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) objc_header_rel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) objc_header_cas_key: Option<String>,
    pub(super) intra_module_iface_digest_hex: String,
    pub(super) swiftdeps_complete: bool,
    pub(super) all_referenced_names: BTreeSet<String>,
    pub(super) files: BTreeMap<String, SwiftTargetSnapshotFile>,
}

fn swift_snapshot_path(base_cache_dir: &Path, target_env_key: &[u8; 32]) -> PathBuf {
    let fname = format!("{}.json", hex::encode(&target_env_key[..16]));
    base_cache_dir.join("perfile-swift/snapshots").join(fname)
}

pub(super) fn load_swift_target_snapshot(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    target_env_key: &[u8; 32],
) -> Option<SwiftTargetSnapshot> {
    let expected_hex = hex::encode(target_env_key);
    for base in [Some(cache_dir), global_cache_dir].into_iter().flatten() {
        let path = swift_snapshot_path(base, target_env_key);
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(snap) = serde_json::from_str::<SwiftTargetSnapshot>(&raw) else {
            continue;
        };
        if snap.version == 3 && snap.target_env_key_hex == expected_hex {
            return Some(snap);
        }
    }
    None
}

pub(super) fn save_swift_target_snapshot(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    target_env_key: &[u8; 32],
    snapshot: &SwiftTargetSnapshot,
) {
    let Ok(bytes) = serde_json::to_vec(snapshot) else {
        return;
    };
    // Snapshots are updated in place. Drop any seal a `--remote-cas` pull attached to the
    // previous version BEFORE replacing it: a seal describing the old bytes next to the new
    // file reads as `Invalid`, and a concurrent reader or push would quarantine the snapshot.
    for base in [Some(cache_dir), global_cache_dir].into_iter().flatten() {
        let path = swift_snapshot_path(base, target_env_key);
        let _ = fs::remove_file(xcloom_core::cas_entry::seal_path(&path));
        let _ = write_json_atomic(&path, &bytes);
    }
}

/// Delete the snapshot for `target_env_key` (and its seal) from every cache root, so later
/// edits never diff against a stale baseline.
pub(super) fn remove_swift_target_snapshot(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    target_env_key: &[u8; 32],
) {
    for base in [Some(cache_dir), global_cache_dir].into_iter().flatten() {
        let path = swift_snapshot_path(base, target_env_key);
        let _ = fs::remove_file(xcloom_core::cas_entry::seal_path(&path));
        let _ = fs::remove_file(&path);
    }
}

pub(super) fn store_swift_objc_header_cas(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    objc_hdr_path: &Path,
) -> Option<String> {
    let bytes = fs::read(objc_hdr_path).ok()?;
    let key = hex::encode(Sha256::digest(&bytes));
    let rel = format!("perfile-swift/headers/{key}.h");
    for base in [Some(cache_dir), global_cache_dir].into_iter().flatten() {
        let dst = base.join(&rel);
        if !dst.is_file() {
            let _ = write_json_atomic(&dst, &bytes);
        }
    }
    Some(key)
}

pub(super) fn restore_swift_objc_header_cas(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    cas_key: &str,
    dst: &Path,
) -> bool {
    // The key comes from a snapshot that may have been pulled from `--remote-cas`: accept only
    // a SHA-256 hex digest so it can never name a path outside `perfile-swift/headers/`.
    if cas_key.len() != 64
        || !cas_key
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return false;
    }
    let rel = format!("perfile-swift/headers/{cas_key}.h");
    for base in [Some(cache_dir), global_cache_dir].into_iter().flatten() {
        let src = base.join(&rel);
        if cas_valid_file(&src) {
            if let Some(parent) = dst.parent()
                && fs::create_dir_all(parent).is_err()
            {
                return false;
            }
            // Skip write if destination already holds identical bytes (keeps ObjC mtime intact!).
            if dst.is_file()
                && let Ok(cur) = fs::read(dst)
                && hex::encode(Sha256::digest(&cur)) == cas_key
            {
                return true;
            }
            if clone_or_copy_entry(&src, dst).is_ok() {
                return true;
            }
        }
    }
    false
}

/// Verify that a deduplicated `ext_deps_ref` blob still matches `expected_digest_hex` (first 32
/// hex chars = 16 bytes) in the current worktree, using `SwiftPerFileEnv::memo` so shared
/// header/modulemap sets are hashed only once per target.
pub(super) fn verify_swift_ext_deps_ref(
    env: &SwiftPerFileEnv<'_>,
    ext_deps_ref: &str,
    expected_digest_hex: &str,
) -> bool {
    let local_root = env.cache_dir.join("perfile-swift");
    let global_root = env.global_cache_dir.map(|g| g.join("perfile-swift"));
    for root in [Some(&local_root), global_root.as_ref()]
        .into_iter()
        .flatten()
    {
        if let Some(ext_deps) = env.resolve_manifest_ext_deps(root, &[], Some(ext_deps_ref)) {
            if let Some(dig) = env.hash_ext_deps_cached(Some(ext_deps_ref), &ext_deps) {
                return hex::encode(&dig[..16]) == expected_digest_hex;
            }
            return false;
        }
    }
    false
}

/// Check whether `t1_obj_key` exists in local or global `perfile-swift/objs/` (including
/// `.swiftconstvalues` when `uses_appintents == true`).
pub(super) fn has_swift_perfile_artifact_key(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    full_key: &str,
    uses_appintents: bool,
) -> bool {
    for base in [Some(cache_dir), global_cache_dir].into_iter().flatten() {
        let objs = base.join("perfile-swift/objs");
        if objs.join(format!("{full_key}.o")).is_file()
            && (!uses_appintents || objs.join(format!("{full_key}.swiftconstvalues")).is_file())
        {
            return true;
        }
    }
    false
}

/// Restore a previously recorded per-file Swift artifact by exact `full_key` via `clonefile(2)`.
pub(super) fn restore_swift_perfile_by_key(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    full_key: &str,
    uses_appintents: bool,
    obj_dst: &Path,
    const_dst: Option<&Path>,
    counters: &CasCounters,
) -> Result<bool> {
    let local_root = cache_dir.join("perfile-swift");
    let global_root = global_cache_dir.map(|g| g.join("perfile-swift"));
    for (root, is_global) in [
        Some((&local_root, false)),
        global_root.as_ref().map(|g| (g, true)),
    ]
    .into_iter()
    .flatten()
    {
        if restore_swift_perfile_artifacts(root, full_key, uses_appintents, obj_dst, const_dst)? {
            if is_global {
                counters.record_global_use("perfile-swift/objs", &format!("{full_key}.o"));
            }
            counters.perfile_o_hits.fetch_add(1, Ordering::Relaxed);
            counters.record_diagnostics(&read_cached_sidecar_diagnostics(obj_dst));
            return Ok(true);
        }
    }
    Ok(false)
}

/// Store a freshly compiled `.o` (and optional `.swiftconstvalues`) from the CST incremental fast
/// path under a content-addressed key in `perfile-swift/objs/`, returning the stored
/// `(full_key, ext_deps_ref, ext_deps_digest_hex)` so `SwiftTargetSnapshot` stays up to date for
/// chained edits even when Stage-1 `-emit-module` was skipped. `produced` is the cost of the
/// compiler process that wrote `obj_path`, sealed with the `.o`.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_swift_fastpath_artifact(
    env: &SwiftPerFileEnv<'_>,
    rel_path: &str,
    file_hash_hex: &str,
    obj_path: &Path,
    const_path: Option<&Path>,
    depfile_d_path: &Path,
    base_cwd: Option<&Path>,
    is_body_only: bool,
    produced: PublishMeta,
) -> Result<Option<(String, String, String)>> {
    if !perfile_cas_enabled() || !obj_path.is_file() || !depfile_d_path.is_file() {
        return Ok(None);
    }
    if env.uses_appintents && !const_path.is_some_and(Path::is_file) {
        return Ok(None);
    }
    let raw_d = match fs::read_to_string(depfile_d_path) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    let parsed_d = parse_make_depfile(&raw_d);
    if parsed_d.is_empty() {
        return Ok(None);
    }
    let mut ext_set: BTreeSet<String> = BTreeSet::new();
    for dep in parsed_d {
        let abs = if dep.is_absolute() {
            dep
        } else if let Some(cwd) = base_cwd {
            cwd.join(dep)
        } else {
            env.normalizer.source_root.join(dep)
        };
        if let Some(tok) = env.classify_dep(abs) {
            ext_set.insert(tok);
        }
    }
    let ext_deps: Vec<String> = ext_set.into_iter().collect();
    let ext_json = serde_json::to_vec(&ext_deps)?;
    let ext_ref = hex::encode(&Sha256::digest(&ext_json)[..16]);
    let Some(ext_dig) = env.hash_ext_deps_cached(Some(&ext_ref), &ext_deps) else {
        return Ok(None);
    };
    let ext_dig_hex = hex::encode(&ext_dig[..16]);
    let local_root = env.cache_dir.join("perfile-swift");
    let global_root = env.global_cache_dir.map(|g| g.join("perfile-swift"));
    env.ensure_storage_dirs();
    env.ensure_ext_deps_blob(&local_root, &ext_ref, &ext_json);
    if let Some(ref g) = global_root {
        env.ensure_ext_deps_blob(g, &ext_ref, &ext_json);
    }

    let full_key = if is_body_only {
        let t1_base = env.tier1_base_key(rel_path, file_hash_hex);
        let t1_full = format!("t1-{t1_base}-{ext_dig_hex}");
        let t1_manifest = serde_json::to_vec(&SwiftTier1Manifest {
            version: 1,
            ext_deps: Vec::new(),
            ext_deps_ref: Some(ext_ref.clone()),
        })?;
        let _ = write_json_atomic(
            &local_root.join("iface").join(format!("{t1_base}.json")),
            &t1_manifest,
        );
        if let Some(ref g) = global_root {
            let _ = write_json_atomic(
                &g.join("iface").join(format!("{t1_base}.json")),
                &t1_manifest,
            );
        }
        t1_full
    } else {
        let mut kh = Sha256::new();
        kh.update(b"xcloom-perfile-swift-fp-v3\0");
        kh.update(env.target_env_key);
        kh.update(env.intra_module_iface_digest);
        kh.update([u8::from(env.uses_appintents)]);
        kh.update(rel_path.as_bytes());
        kh.update(b"\0");
        kh.update(file_hash_hex.as_bytes());
        kh.update(b"\0");
        kh.update(&ext_dig[..16]);
        format!("fp-{}", hex::encode(&kh.finalize()[..24]))
    };

    let src_diag = cached_diag_sidecar_path(obj_path);
    for root in [Some(&local_root), global_root.as_ref()]
        .into_iter()
        .flatten()
    {
        let objs_dir = root.join("objs");
        let dst_obj = objs_dir.join(format!("{full_key}.o"));
        if src_diag.is_file() {
            let _ = atomic_commit_file_to_cas(
                &src_diag,
                &cached_diag_sidecar_path(&dst_obj),
                PublishMeta::default(),
            );
        }
        let _ = atomic_commit_file_to_cas(obj_path, &dst_obj, produced);
        if env.uses_appintents
            && let Some(cp) = const_path
        {
            let dst_const = objs_dir.join(format!("{full_key}.swiftconstvalues"));
            let _ = atomic_commit_file_to_cas(cp, &dst_const, PublishMeta::default());
        }
    }
    Ok(Some((full_key, ext_ref, ext_dig_hex)))
}

/// Commit a freshly compiled Swift `.o` (plus optional `.swiftconstvalues`) and its normalized
/// `.d` / `.swiftdeps` manifests into per-file CAS.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_swift_perfile_cas(
    env: &SwiftPerFileEnv<'_>,
    rel_path: &str,
    file_hash_hex: &str,
    obj_path: &Path,
    const_path: Option<&Path>,
    depfile_d_path: &Path,
    swiftdeps_path: Option<&Path>,
    base_cwd: Option<&Path>,
    produced: PublishMeta,
) -> Result<()> {
    let _ = record_swift_perfile_cas_with_meta(
        env,
        rel_path,
        file_hash_hex,
        obj_path,
        const_path,
        depfile_d_path,
        swiftdeps_path,
        base_cwd,
        produced,
    )?;
    Ok(())
}

/// Commit a freshly compiled Swift `.o` (plus optional `.swiftconstvalues`) and its normalized
/// `.d` / `.swiftdeps` manifests into per-file CAS, returning compact snapshot metadata.
/// `produced` is the cost of the compiler process that wrote `obj_path`, sealed with the `.o`.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_swift_perfile_cas_with_meta(
    env: &SwiftPerFileEnv<'_>,
    rel_path: &str,
    file_hash_hex: &str,
    obj_path: &Path,
    const_path: Option<&Path>,
    depfile_d_path: &Path,
    swiftdeps_path: Option<&Path>,
    base_cwd: Option<&Path>,
    produced: PublishMeta,
) -> Result<Option<SwiftRecordedFileMeta>> {
    if !perfile_cas_enabled() || !obj_path.is_file() || !depfile_d_path.is_file() {
        return Ok(None);
    }
    if env.uses_appintents && !const_path.is_some_and(Path::is_file) {
        return Ok(None);
    }
    let raw_d = match fs::read_to_string(depfile_d_path) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    let parsed_d = parse_make_depfile(&raw_d);
    if parsed_d.is_empty() {
        return Ok(None);
    }
    let mut ext_set: BTreeSet<String> = BTreeSet::new();
    for dep in parsed_d {
        let abs = if dep.is_absolute() {
            dep
        } else if let Some(cwd) = base_cwd {
            cwd.join(dep)
        } else {
            env.normalizer.source_root.join(dep)
        };
        if let Some(tok) = env.classify_dep(abs) {
            ext_set.insert(tok);
        }
    }
    let ext_deps: Vec<String> = ext_set.into_iter().collect();
    let ext_json = serde_json::to_vec(&ext_deps)?;
    let ext_ref = hex::encode(&Sha256::digest(&ext_json)[..16]);
    let Some(ext_dig) = env.hash_ext_deps_cached(Some(&ext_ref), &ext_deps) else {
        return Ok(None);
    };
    let ext_dig_hex = hex::encode(&ext_dig[..16]);

    let src_diag = cached_diag_sidecar_path(obj_path);
    let commit_pair = |root: &Path, full_key: &str, link_from_key: Option<&str>| -> Result<()> {
        let objs_dir = root.join("objs");
        let dst_obj = objs_dir.join(format!("{full_key}.o"));
        if src_diag.is_file() {
            let dst_diag = cached_diag_sidecar_path(&dst_obj);
            let linked_diag = link_from_key.is_some_and(|src_key| {
                !dst_diag.is_file()
                    && xcloom_core::cas_entry::alias_file(
                        &cached_diag_sidecar_path(&objs_dir.join(format!("{src_key}.o"))),
                        &dst_diag,
                    )
                    .unwrap_or(false)
            });
            if !linked_diag {
                let _ = atomic_commit_file_to_cas(&src_diag, &dst_diag, PublishMeta::default());
            }
        }
        let linked = link_from_key.is_some_and(|src_key| {
            !dst_obj.is_file()
                && xcloom_core::cas_entry::alias_file(
                    &objs_dir.join(format!("{src_key}.o")),
                    &dst_obj,
                )
                .unwrap_or(false)
        });
        if !linked {
            atomic_commit_file_to_cas(obj_path, &dst_obj, produced)?;
        }
        if env.uses_appintents
            && let Some(cp) = const_path
        {
            let dst_const = objs_dir.join(format!("{full_key}.swiftconstvalues"));
            let linked_const = link_from_key.is_some_and(|src_key| {
                !dst_const.is_file()
                    && xcloom_core::cas_entry::alias_file(
                        &objs_dir.join(format!("{src_key}.swiftconstvalues")),
                        &dst_const,
                    )
                    .unwrap_or(false)
            });
            if !linked_const {
                atomic_commit_file_to_cas(cp, &dst_const, PublishMeta::default())?;
            }
        }
        Ok(())
    };

    let local_root = env.cache_dir.join("perfile-swift");
    let global_root = env.global_cache_dir.map(|g| g.join("perfile-swift"));

    env.ensure_ext_deps_blob(&local_root, &ext_ref, &ext_json);
    if let Some(ref g) = global_root {
        env.ensure_ext_deps_blob(g, &ext_ref, &ext_json);
    }

    // Record Tier 1
    let t1_base = env.tier1_base_key(rel_path, file_hash_hex);
    let t1_full = format!("t1-{t1_base}-{ext_dig_hex}");
    let t1_manifest = serde_json::to_vec(&SwiftTier1Manifest {
        version: 1,
        ext_deps: Vec::new(),
        ext_deps_ref: Some(ext_ref.clone()),
    })?;
    let _ = commit_pair(&local_root, &t1_full, None);
    let _ = write_json_atomic(
        &local_root.join("iface").join(format!("{t1_base}.json")),
        &t1_manifest,
    );
    if let Some(ref g) = global_root {
        let _ = commit_pair(g, &t1_full, None);
        let _ = write_json_atomic(
            &g.join("iface").join(format!("{t1_base}.json")),
            &t1_manifest,
        );
    }

    // Parse `.swiftdeps` once for both Tier 2 CAS and snapshot dependency indexing.
    let parsed_sd = swiftdeps_path
        .filter(|p| p.is_file())
        .and_then(|p| fs::read(p).ok())
        .and_then(|b| parse_swiftdeps_bitcode(&b));

    // Record Tier 2 if `.swiftdeps` + `ABIRoot` are available
    if let (Some(t2_base), Some(abi), Some(swift_deps)) = (
        env.tier2_base_key(rel_path, file_hash_hex),
        env.parsed_abi,
        parsed_sd.as_ref(),
    ) {
        let sym_dig = compute_swift_dep_symbols_digest(swift_deps, abi);
        let t2_full = format!(
            "t2-{t2_base}-{}-{}",
            hex::encode(&ext_dig[..12]),
            hex::encode(&sym_dig[..12])
        );
        let t2_manifest = serde_json::to_vec(&SwiftTier2Manifest {
            version: 1,
            ext_deps: Vec::new(),
            ext_deps_ref: Some(ext_ref.clone()),
            swift_deps: swift_deps.clone(),
        })?;
        let _ = commit_pair(&local_root, &t2_full, Some(&t1_full));
        let _ = write_json_atomic(
            &local_root.join("manifests").join(format!("{t2_base}.json")),
            &t2_manifest,
        );
        if let Some(ref g) = global_root {
            let _ = commit_pair(g, &t2_full, Some(&t1_full));
            let _ = write_json_atomic(
                &g.join("manifests").join(format!("{t2_base}.json")),
                &t2_manifest,
            );
        }
    }

    Ok(Some(SwiftRecordedFileMeta {
        t1_full_key: t1_full,
        ext_deps_ref: ext_ref,
        ext_deps_digest_hex: ext_dig_hex,
        swift_deps: parsed_sd,
    }))
}

/// Build the canonical set of own Swift paths (both raw and canonicalized) for filtering `.d`
/// depfiles in `SwiftPerFileEnv`.
pub(super) fn collect_own_swift_path_set(paths: &[PathBuf]) -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    for p in paths {
        set.insert(p.clone());
        if let Ok(c) = fs::canonicalize(p) {
            set.insert(c);
        }
    }
    set
}

/// Build the canonical set of tracked upstream `.swiftmodule` search directories (both raw and
/// canonicalized) whose ABI digests are already hashed into `SwiftPerFileEnv::target_env_key`.
pub(super) fn collect_tracked_swiftmodule_dirs(
    dirs: impl IntoIterator<Item = PathBuf>,
) -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    for d in dirs {
        set.insert(d.clone());
        if let Ok(c) = fs::canonicalize(&d) {
            set.insert(c);
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct_macos::swift_abi::parse_swift_abi_descriptor_str;

    #[test]
    fn parse_swiftdeps_bitcode_rejects_invalid_and_empty_inputs() {
        assert!(parse_swiftdeps_bitcode(b"").is_none());
        assert!(parse_swiftdeps_bitcode(b"NOPE12345678").is_none());
        assert!(parse_swiftdeps_bitcode(b"DEPS\x00\x00\x00\x00").is_none());
    }

    #[test]
    fn truncated_sealed_perfile_object_is_a_miss_and_is_moved_aside() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("perfile-swift");
        let src = td.path().join("built.o");
        fs::write(&src, b"real object bytes").unwrap();
        let cas_obj = root.join("objs").join("t1-k.o");
        atomic_commit_file_to_cas(&src, &cas_obj, PublishMeta::default()).unwrap();
        let dst = td.path().join("work/a.o");
        assert!(restore_swift_perfile_artifacts(&root, "t1-k", false, &dst, None).unwrap());
        assert_eq!(fs::read(&dst).unwrap(), b"real object bytes");

        // A crash left the object empty: never hand a zero-byte object to the linker.
        fs::write(&cas_obj, b"").unwrap();
        let dst2 = td.path().join("work/b.o");
        assert!(!restore_swift_perfile_artifacts(&root, "t1-k", false, &dst2, None).unwrap());
        assert!(!cas_obj.exists(), "damaged entry must be moved aside");
        assert!(!dst2.exists());
        // The next commit publishes a clean replacement.
        atomic_commit_file_to_cas(&src, &cas_obj, PublishMeta::default()).unwrap();
        assert!(restore_swift_perfile_artifacts(&root, "t1-k", false, &dst2, None).unwrap());
    }

    #[test]
    fn tier2_swift_perfile_cas_hit_restores_sidecar_diagnostics() {
        let td = tempfile::tempdir().unwrap();
        let cache = td.path().join("cas");
        let src_dir = td.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let f_a = src_dir.join("A.swift");
        fs::write(&f_a, "func a() {}\n").unwrap();
        let dep_hdr = src_dir.join("Dep.h");
        fs::write(&dep_hdr, "// hdr\n").unwrap();

        let tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
        let stat_cache = StatHashCache::load(td.path());
        let mod_cache = td.path().join("modcache");
        fs::create_dir_all(&mod_cache).unwrap();
        let norm = DepPathNormalizer::new(&src_dir, None, None, &cache, &tc, &mod_cache);
        let parsed_abi = ParsedSwiftAbiDescriptor {
            module_name: "Demo".to_string(),
            canonical_abi_root_digest: [0x10u8; 32],
            top_level_fps: BTreeMap::from([("SomeDep".to_string(), [0x11u8; 32])]),
            nominal_fps: BTreeMap::new(),
            dynamic_member_fps: BTreeMap::new(),
        };
        let env = SwiftPerFileEnv {
            target_env_key: [0x22u8; 32],
            intra_module_iface_digest: [0x99u8; 32],
            parsed_abi: Some(&parsed_abi),
            supplement_digest: Some([0x44u8; 32]),
            enable_testing: true,
            uses_appintents: false,
            normalizer: &norm,
            own_swift_files: BTreeSet::from([f_a]),
            tracked_swiftmodule_dirs: BTreeSet::new(),
            cache_dir: &cache,
            global_cache_dir: None,
            stat_cache: &stat_cache,
            memo: SwiftPerFileMemo::default(),
        };
        env.ensure_storage_dirs();

        let mut sdeps = SwiftFileDeps::default();
        sdeps.depends_top_level.insert("SomeDep".into());
        let ext_tok = norm.normalize(&dep_hdr, None).expect("normalize header");
        let ext_deps = vec![ext_tok];
        let ext_dig = env
            .hash_ext_deps_cached(None, &ext_deps)
            .expect("hash ext deps");
        let sym_dig = compute_swift_dep_symbols_digest(&sdeps, &parsed_abi);
        let t2_base = env.tier2_base_key("A.swift", "deadbeef").expect("t2 base");
        let full_key = format!(
            "t2-{t2_base}-{}-{}",
            hex::encode(&ext_dig[..12]),
            hex::encode(&sym_dig[..12])
        );

        let local_root = cache.join("perfile-swift");
        let manifest_bytes = serde_json::to_vec(&SwiftTier2Manifest {
            version: 1,
            ext_deps,
            ext_deps_ref: None,
            swift_deps: sdeps,
        })
        .unwrap();
        write_json_atomic(
            &local_root.join("manifests").join(format!("{t2_base}.json")),
            &manifest_bytes,
        )
        .unwrap();

        let cas_obj = local_root.join("objs").join(format!("{full_key}.o"));
        let expected_warn = vec![xcloom_core::diagnostics::CompilerDiagnostic {
            severity: "warning".into(),
            file: Some("A.swift".into()),
            line: Some(1),
            column: Some(1),
            message: "tier2-sidecar-warning".into(),
            snippet: None,
        }];
        write_cached_sidecar_diagnostics(&cas_obj, &expected_warn);
        fs::write(&cas_obj, b"t2-obj-bytes").unwrap();

        let obj_restored = td.path().join("work/A.o");
        fs::create_dir_all(obj_restored.parent().unwrap()).unwrap();
        let counters = CasCounters::default();
        let hit =
            lookup_swift_perfile_cas(&env, "A.swift", "deadbeef", &obj_restored, None, &counters)
                .unwrap();
        assert!(hit, "Tier-2 per-file CAS must hit when SomeDep ABI matches");
        assert!(cached_diag_sidecar_path(&obj_restored).is_file());
        let diags = counters.take_diagnostics();
        assert_eq!(diags.len(), 1, "Tier-2 hit must record sidecar warning");
        assert_eq!(diags[0].message, "tier2-sidecar-warning");
    }

    #[test]
    fn dep_symbols_digest_is_stable_for_unrelated_decl_and_changes_on_referenced_or_shadowed() {
        let abi_base = parse_swift_abi_descriptor_str(
            r#"{
              "ABIRoot": {
                "kind": "Root",
                "name": "Demo",
                "children": [
                  {"kind": "Function", "name": "usedFn", "usr": "s:4Demo6usedFnSiyF"},
                  {"kind": "TypeDecl", "declKind": "Struct", "name": "Shared", "usr": "s:4Demo6SharedV",
                   "children": [{"kind": "Var", "name": "x", "hasStorage": true, "fixedbinaryorder": 0}]}
                ]
              }
            }"#,
            "Demo",
        )
        .unwrap();

        let abi_unrelated_added = parse_swift_abi_descriptor_str(
            r#"{
              "ABIRoot": {
                "kind": "Root",
                "name": "Demo",
                "children": [
                  {"kind": "Function", "name": "usedFn", "usr": "s:4Demo6usedFnSiyF"},
                  {"kind": "Var", "name": "brandNewMarker", "usr": "s:4Demo14brandNewMarkerSSvp"},
                  {"kind": "TypeDecl", "declKind": "Struct", "name": "Shared", "usr": "s:4Demo6SharedV",
                   "children": [{"kind": "Var", "name": "x", "hasStorage": true, "fixedbinaryorder": 0}]}
                ]
              }
            }"#,
            "Demo",
        )
        .unwrap();

        let abi_shadowed_plus = parse_swift_abi_descriptor_str(
            r#"{
              "ABIRoot": {
                "kind": "Root",
                "name": "Demo",
                "children": [
                  {"kind": "Function", "name": "usedFn", "usr": "s:4Demo6usedFnSiyF"},
                  {"kind": "Function", "name": "+", "usr": "s:4Demo1poiyS2i_SitF"},
                  {"kind": "TypeDecl", "declKind": "Struct", "name": "Shared", "usr": "s:4Demo6SharedV",
                   "children": [{"kind": "Var", "name": "x", "hasStorage": true, "fixedbinaryorder": 0}]}
                ]
              }
            }"#,
            "Demo",
        )
        .unwrap();

        let abi_prop_added = parse_swift_abi_descriptor_str(
            r#"{
              "ABIRoot": {
                "kind": "Root",
                "name": "Demo",
                "children": [
                  {"kind": "Function", "name": "usedFn", "usr": "s:4Demo6usedFnSiyF"},
                  {"kind": "TypeDecl", "declKind": "Struct", "name": "Shared", "usr": "s:4Demo6SharedV",
                   "children": [
                     {"kind": "Var", "name": "x", "hasStorage": true, "fixedbinaryorder": 0},
                     {"kind": "Var", "name": "y", "hasStorage": true, "fixedbinaryorder": 1}
                   ]}
                ]
              }
            }"#,
            "Demo",
        )
        .unwrap();

        let mut deps = SwiftFileDeps::default();
        deps.depends_top_level.insert("usedFn".into());
        deps.depends_top_level.insert("+".into());
        deps.depends_nominal.insert("4Demo6SharedV".into());

        let d0 = compute_swift_dep_symbols_digest(&deps, &abi_base);
        let d_unrel = compute_swift_dep_symbols_digest(&deps, &abi_unrelated_added);
        let d_shadow = compute_swift_dep_symbols_digest(&deps, &abi_shadowed_plus);
        let d_prop = compute_swift_dep_symbols_digest(&deps, &abi_prop_added);

        assert_eq!(
            d0, d_unrel,
            "unreferenced top-level addition must keep digest identical"
        );
        assert_ne!(
            d0, d_shadow,
            "shadowing depended-upon operator `+` MUST change digest"
        );
        assert_ne!(
            d0, d_prop,
            "adding stored property to depended-upon struct MUST change digest"
        );
    }

    #[test]
    fn objc_modulemap_hdr_fingerprint_and_c_perfile_search_dir_order_invalidate_cleanly() {
        let td = tempfile::tempdir().unwrap();
        let sc = StatHashCache::load(&td.path().join("stat1"));
        let hdr_cache = Mutex::new(BTreeMap::new());

        // 1. P0 #3: `objc/module.modulemap` + `<Module>-Swift.h` MUST be hashed into C target hdr_fp!
        let objc_dir = td.path().join("spm-direct/SwiftPkg/objc");
        fs::create_dir_all(&objc_dir).unwrap();
        let mm = objc_dir.join("module.modulemap");
        let swift_h = objc_dir.join("SwiftPkg-Swift.h");
        fs::write(
            &mm,
            "module SwiftPkg {\n    header \"SwiftPkg-Swift.h\"\n    requires objc\n}\n",
        )
        .unwrap();
        fs::write(&swift_h, "enum SwiftCode { SwiftCodeVal = 10 };\n").unwrap();
        let fp1 = compute_c_target_hdr_fingerprints(
            &[],
            None,
            &[],
            std::slice::from_ref(&mm),
            &[],
            None,
            td.path(),
            &hdr_cache,
            &sc,
        )
        .unwrap();

        fs::write(&swift_h, "enum SwiftCode { SwiftCodeVal = 42 };\n").unwrap();
        let sc2 = StatHashCache::load(&td.path().join("stat2"));
        let fp2 = compute_c_target_hdr_fingerprints(
            &[],
            None,
            &[],
            std::slice::from_ref(&mm),
            &[],
            None,
            td.path(),
            &hdr_cache,
            &sc2,
        )
        .unwrap();
        assert_ne!(
            fp1.without_pch, fp2.without_pch,
            "editing <Module>-Swift.h under objc/ MUST invalidate C/ObjC hdr_fingerprint"
        );

        // 2. P2 #2 + P0 #3 work_root: `compute_c_perfile_base_key` folds normalized `-I`/`-F`
        //    search-dir order cross-worktree and invalidates when order swaps!
        let wt1 = td.path().join("wt1");
        let wt2 = td.path().join("wt2");
        let work1 = td.path().join("work1");
        let work2 = td.path().join("work2");
        let cas = td.path().join("cas");
        for (w, wr) in [(&wt1, &work1), (&wt2, &work2)] {
            fs::create_dir_all(w.join("incA")).unwrap();
            fs::create_dir_all(w.join("incB")).unwrap();
            fs::create_dir_all(wr.join("spm-direct/SwiftPkg/objc")).unwrap();
            fs::write(
                w.join("m.m"),
                "#include <stdio.h>\nint f(void) { return 1; }\n",
            )
            .unwrap();
            fs::write(
                wr.join("spm-direct/SwiftPkg/objc/SwiftPkg-Swift.h"),
                "enum E { E1 = 1 };\n",
            )
            .unwrap();
        }
        let mk_norm = |src_r: &Path, work_r: &Path| DepPathNormalizer {
            source_root: src_r.to_path_buf(),
            canon_source_root: fs::canonicalize(src_r).ok(),
            repo_root: None,
            canon_repo_root: None,
            work_root: Some(work_r.to_path_buf()),
            canon_work_root: fs::canonicalize(work_r).ok(),
            cache_dir: cas.clone(),
            canon_cache_dir: fs::canonicalize(&cas).ok(),
            global_cache_dir: None,
            canon_global_cache_dir: None,
            source_packages_dirs: Vec::new(),
            stable_roots: vec![PathBuf::from("/Xcode/MacOSX.sdk")],
            normalize_cache: RwLock::new(HashMap::new()),
            search_dir_cache: RwLock::new(HashMap::new()),
        };
        let n1 = mk_norm(&wt1, &work1);
        let n2 = mk_norm(&wt2, &work2);

        // `@direct-build/...` round-trips cleanly with work_root wired!
        let dep_h1 = work1.join("spm-direct/SwiftPkg/objc/SwiftPkg-Swift.h");
        let tok = n1.normalize(&dep_h1, None).expect("must normalize");
        assert_eq!(
            tok,
            "@direct-build/spm-direct/SwiftPkg/objc/SwiftPkg-Swift.h"
        );
        assert_eq!(
            n2.denormalize(&tok),
            Some(work2.join("spm-direct/SwiftPkg/objc/SwiftPkg-Swift.h"))
        );

        let tc_dom = [7u8; 32];
        let flags = vec!["-O0".to_string()];
        let uh1 = vec![
            "-I".into(),
            wt1.join("incA").display().to_string(),
            "-I".into(),
            wt1.join("incB").display().to_string(),
            format!("-F{}", work1.join("spm-direct/SwiftPkg/objc").display()),
        ];
        let uh2_same = vec![
            "-I".into(),
            wt2.join("incA").display().to_string(),
            "-I".into(),
            wt2.join("incB").display().to_string(),
            format!("-F{}", work2.join("spm-direct/SwiftPkg/objc").display()),
        ];
        let uh2_swapped = vec![
            "-I".into(),
            wt2.join("incB").display().to_string(),
            "-I".into(),
            wt2.join("incA").display().to_string(),
            format!("-F{}", work2.join("spm-direct/SwiftPkg/objc").display()),
        ];

        let k1 = compute_c_perfile_base_key(
            &wt1.join("m.m"),
            &wt1,
            None,
            Some(&n1),
            &flags,
            &uh1,
            &tc_dom,
            &sc,
            None,
        )
        .unwrap();
        let k2_same = compute_c_perfile_base_key(
            &wt2.join("m.m"),
            &wt2,
            None,
            Some(&n2),
            &flags,
            &uh2_same,
            &tc_dom,
            &sc,
            None,
        )
        .unwrap();
        let k2_swapped = compute_c_perfile_base_key(
            &wt2.join("m.m"),
            &wt2,
            None,
            Some(&n2),
            &flags,
            &uh2_swapped,
            &tc_dom,
            &sc,
            None,
        )
        .unwrap();
        assert_eq!(
            k1, k2_same,
            "normalized -I/-F search dirs must stay identical across worktrees"
        );
        assert_ne!(
            k1, k2_swapped,
            "reordering -I search dirs MUST invalidate compute_c_perfile_base_key"
        );
    }

    #[test]
    fn normalize_flag_arg_stabilizes_worktree_and_cache_paths_for_swift_env_keys() {
        let td = tempfile::tempdir().unwrap();
        let wt1 = td.path().join("wt1");
        let wt2 = td.path().join("wt2");
        let work1 = td.path().join("work1/direct-build");
        let work2 = td.path().join("work2/direct-build");
        let cas = td.path().join("cas");
        let sp1 = td.path().join("dd1/SourcePackages");
        let sp2 = td.path().join("dd2/SourcePackages");
        for d in [
            wt1.join("App"),
            wt2.join("App"),
            work1.join("target-core/gen"),
            work2.join("target-core/gen"),
            cas.join("host-macros/abc"),
            sp1.join("checkouts/PkgA/include"),
            sp2.join("checkouts/PkgA/include"),
        ] {
            fs::create_dir_all(d).unwrap();
        }
        let mk_norm = |src_r: &Path, work_r: &Path, sp: &Path| DepPathNormalizer {
            source_root: src_r.to_path_buf(),
            canon_source_root: fs::canonicalize(src_r).ok(),
            repo_root: Some(src_r.to_path_buf()),
            canon_repo_root: fs::canonicalize(src_r).ok(),
            work_root: Some(work_r.to_path_buf()),
            canon_work_root: fs::canonicalize(work_r).ok(),
            cache_dir: cas.clone(),
            canon_cache_dir: fs::canonicalize(&cas).ok(),
            global_cache_dir: None,
            canon_global_cache_dir: None,
            source_packages_dirs: vec![(sp.to_path_buf(), fs::canonicalize(sp).ok())],
            stable_roots: vec![PathBuf::from("/Xcode/iPhoneSimulator.sdk")],
            normalize_cache: RwLock::new(HashMap::new()),
            search_dir_cache: RwLock::new(HashMap::new()),
        };
        let n1 = mk_norm(&wt1, &work1, &sp1);
        let n2 = mk_norm(&wt2, &work2, &sp2);

        let pairs = [
            (
                format!("-I{}", work1.join("target-core/gen").display()),
                format!("-I{}", work2.join("target-core/gen").display()),
            ),
            (
                format!("-F{}", work1.join("target-core/gen").display()),
                format!("-F{}", work2.join("target-core/gen").display()),
            ),
            (
                format!(
                    "-fmodule-map-file={}",
                    sp1.join("checkouts/PkgA/include/module.modulemap")
                        .display()
                ),
                format!(
                    "-fmodule-map-file={}",
                    sp2.join("checkouts/PkgA/include/module.modulemap")
                        .display()
                ),
            ),
            (
                format!("{}#MyMacro", cas.join("host-macros/abc/MyMacro").display()),
                format!("{}#MyMacro", cas.join("host-macros/abc/MyMacro").display()),
            ),
            (
                wt1.join("App/Bridge.h").display().to_string(),
                wt2.join("App/Bridge.h").display().to_string(),
            ),
        ];
        for (a1, a2) in pairs {
            assert_eq!(
                n1.normalize_flag_arg(&a1),
                n2.normalize_flag_arg(&a2),
                "flag normalization must match across worktrees for {a1} vs {a2}"
            );
        }
    }

    #[test]
    fn swift_perfile_cas_deduplicates_ext_deps_blobs_and_restores_across_fresh_memo() {
        let td = tempfile::tempdir().unwrap();
        let src_root = td.path().join("wt1");
        let cas_dir = td.path().join("cas");
        fs::create_dir_all(src_root.join("Sources")).unwrap();
        let hdr = src_root.join("Sources/Bridge.h");
        fs::write(&hdr, "#define VERSION 1\n").unwrap();
        let swift_src = src_root.join("Sources/Foo.swift");
        fs::write(&swift_src, "public let x = 1\n").unwrap();
        let obj = td.path().join("Foo.o");
        fs::write(&obj, b"FAKE-OBJ-BYTES").unwrap();
        let dep_d = td.path().join("Foo.d");
        fs::write(
            &dep_d,
            format!(
                "Foo.o : {} {} /Xcode/iPhoneSimulator.sdk/usr/include/stdio.h\n",
                swift_src.display(),
                hdr.display()
            ),
        )
        .unwrap();

        let norm = DepPathNormalizer {
            source_root: src_root.clone(),
            canon_source_root: fs::canonicalize(&src_root).ok(),
            repo_root: None,
            canon_repo_root: None,
            work_root: None,
            canon_work_root: None,
            cache_dir: cas_dir.clone(),
            canon_cache_dir: fs::canonicalize(&cas_dir).ok(),
            global_cache_dir: None,
            canon_global_cache_dir: None,
            source_packages_dirs: Vec::new(),
            stable_roots: vec![PathBuf::from("/Xcode/iPhoneSimulator.sdk")],
            normalize_cache: RwLock::new(HashMap::new()),
            search_dir_cache: RwLock::new(HashMap::new()),
        };
        let stat_cache = StatHashCache::load(&cas_dir);
        let own = collect_own_swift_path_set(std::slice::from_ref(&swift_src));
        let env1 = SwiftPerFileEnv {
            target_env_key: [7u8; 32],
            intra_module_iface_digest: [9u8; 32],
            parsed_abi: None,
            supplement_digest: None,
            enable_testing: true,
            uses_appintents: false,
            normalizer: &norm,
            own_swift_files: own.clone(),
            tracked_swiftmodule_dirs: BTreeSet::new(),
            cache_dir: &cas_dir,
            global_cache_dir: None,
            stat_cache: &stat_cache,
            memo: SwiftPerFileMemo::default(),
        };
        env1.ensure_storage_dirs();
        record_swift_perfile_cas(
            &env1,
            "Sources/Foo.swift",
            "deadbeef",
            &obj,
            None,
            &dep_d,
            None,
            Some(&src_root),
            PublishMeta::default(),
        )
        .unwrap();

        // Confirm `iface/*.json` stores compact `ext_deps_ref` instead of inlining `ext_deps`.
        let iface_files: Vec<PathBuf> = fs::read_dir(cas_dir.join("perfile-swift/iface"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(iface_files.len(), 1);
        let iface_raw = fs::read_to_string(&iface_files[0]).unwrap();
        assert!(
            iface_raw.contains("ext_deps_ref") && !iface_raw.contains("Bridge.h"),
            "Tier-1 manifest should reference deduplicated ext-deps blob: {iface_raw}"
        );

        // Lookup with a brand-new `SwiftPerFileMemo` must hit and restore `.o`.
        let env2 = SwiftPerFileEnv {
            target_env_key: [7u8; 32],
            intra_module_iface_digest: [9u8; 32],
            parsed_abi: None,
            supplement_digest: None,
            enable_testing: true,
            uses_appintents: false,
            normalizer: &norm,
            own_swift_files: own,
            tracked_swiftmodule_dirs: BTreeSet::new(),
            cache_dir: &cas_dir,
            global_cache_dir: None,
            stat_cache: &stat_cache,
            memo: SwiftPerFileMemo::default(),
        };
        let restored = td.path().join("restored/Foo.o");
        let counters = CasCounters::default();
        let hit = lookup_swift_perfile_cas(
            &env2,
            "Sources/Foo.swift",
            "deadbeef",
            &restored,
            None,
            &counters,
        )
        .unwrap();
        assert!(hit, "fresh-memo lookup must restore .o via ext_deps_ref");
        assert_eq!(fs::read(&restored).unwrap(), b"FAKE-OBJ-BYTES");
    }
}
