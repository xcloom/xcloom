//! Cross-worktree dependency-file path normalization and denormalization for per-file CAS.

use super::super::toolchain::MacosDirectToolchain;
use super::super::variant::{
    is_xcloom_managed_vfsoverlay_path, normalize_xcloom_vfsoverlay_argv,
    VFSOVERLAY_CACHE_KEY_SENTINEL,
};
use crate::pbxproj_build::normalize_cache_key_arg_with_roots;
use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;

/// Cross-worktree dependency-file path normalizer and denormalizer.
pub(in crate::direct_macos) struct DepPathNormalizer {
    pub(super) source_root: PathBuf,
    pub(super) canon_source_root: Option<PathBuf>,
    pub(super) repo_root: Option<PathBuf>,
    pub(super) canon_repo_root: Option<PathBuf>,
    pub(super) work_root: Option<PathBuf>,
    pub(super) canon_work_root: Option<PathBuf>,
    pub(super) cache_dir: PathBuf,
    pub(super) canon_cache_dir: Option<PathBuf>,
    pub(super) global_cache_dir: Option<PathBuf>,
    pub(super) canon_global_cache_dir: Option<PathBuf>,
    /// Configured SwiftPM `SourcePackages` roots (`--cloned-source-packages-dir` and
    /// `<derived_data>/SourcePackages`) stored as `(raw, canonicalized)` pairs.
    pub(super) source_packages_dirs: Vec<(PathBuf, Option<PathBuf>)>,
    pub(super) stable_roots: Vec<PathBuf>,
    pub(super) normalize_cache: RwLock<HashMap<PathBuf, Option<String>>>,
    pub(super) search_dir_cache: RwLock<HashMap<PathBuf, String>>,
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
    pub(in crate::direct_macos) fn new(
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

    pub(in crate::direct_macos) fn with_global_cache_dir(
        mut self,
        global_cache_dir: Option<&Path>,
    ) -> Self {
        self.global_cache_dir = global_cache_dir.map(Path::to_path_buf);
        self.canon_global_cache_dir = global_cache_dir.and_then(|p| fs::canonicalize(p).ok());
        self
    }

    pub(in crate::direct_macos) fn with_source_packages_dirs(mut self, dirs: &[PathBuf]) -> Self {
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

    pub(in crate::direct_macos) fn is_under_cache_dir(&self, p: &Path) -> bool {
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
    pub(in crate::direct_macos) fn normalize(
        &self,
        raw_dep: &Path,
        base_cwd: Option<&Path>,
    ) -> Option<String> {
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
    pub(in crate::direct_macos) fn normalize_search_dir(&self, raw_dir: &Path) -> String {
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
    pub(in crate::direct_macos) fn normalize_flag_arg(&self, arg: &str) -> String {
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
    pub(in crate::direct_macos) fn normalize_flag_argv(&self, args: &[String]) -> Vec<String> {
        normalize_xcloom_vfsoverlay_argv(args)
            .iter()
            .map(|a| self.normalize_flag_arg(a))
            .collect()
    }

    /// Map a normalized dependency token back to a concrete path in the active worktree/cache.
    pub(in crate::direct_macos) fn denormalize(&self, token: &str) -> Option<PathBuf> {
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
        for (prefix, subdir) in [
            ("@spm-checkouts/", "checkouts"),
            ("@spm-artifacts/", "artifacts"),
        ] {
            if let Some(rel) = token.strip_prefix(prefix) {
                for (sp_raw, _) in &self.source_packages_dirs {
                    let cand = sp_raw.join(subdir).join(rel);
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
                    let cand = base.join("SourcePackages").join(subdir).join(rel);
                    if cand.is_file() {
                        return Some(cand);
                    }
                }
                return None;
            }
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
