//! Dependency-tracked object cache.
//!
//! A cache key built only from the compiler flags and the primary source misses edits to
//! headers the project never registered (an `#include "inc/val.h"` next to the source, a
//! header pulled in through the bridging header, ...). Like ccache's direct mode, each
//! compilation is keyed in two steps:
//!
//! 1. `base` = SHA-256 of the toolchain domain, flags, and primary inputs;
//! 2. after a compile, the compiler's own dependency file (`clang -MD -MF`, `swiftc
//!    -emit-dependencies-path`) lists every file it actually read; `<base>.deps` records that
//!    list and the artifacts are stored under `<base>-<digest of those files' contents>`.
//!
//! A lookup re-hashes the recorded files; any edit to any of them changes the digest and
//! forces a recompile. Files under the SDK and toolchain are excluded from the digest because
//! the toolchain/SDK identity is already part of `base`.

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_MANIFEST_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parse a Make-style dependency file (`out: dep1 dep2 \` continuation lines, `\ ` escapes)
/// and return every prerequisite path in first-seen order (targets are dropped).
pub fn parse_make_depfile(text: &str) -> Vec<PathBuf> {
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut out: Vec<PathBuf> = Vec::new();
    for line in joined.lines() {
        // Split target list from prerequisites at the first unescaped ':' followed by whitespace/end.
        let bytes = line.as_bytes();
        let mut colon = None;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b':' && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()) {
                colon = Some(i);
                break;
            }
            i += 1;
        }
        let Some(c) = colon else {
            continue;
        };
        let deps = &line[c + 1..];
        let mut cur = String::new();
        let mut chars = deps.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    if let Some(&next) = chars.peek()
                        && (next == ' ' || next == '#' || next == '\\')
                    {
                        cur.push(next);
                        chars.next();
                        continue;
                    }
                    cur.push('\\');
                }
                '$' if chars.peek() == Some(&'$') => {
                    chars.next();
                    cur.push('$');
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        let p = PathBuf::from(std::mem::take(&mut cur));
                        if !out.contains(&p) {
                            out.push(p);
                        }
                    }
                }
                c => cur.push(c),
            }
        }
        if !cur.is_empty() {
            let p = PathBuf::from(cur);
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// Cache handle for one cache directory.
#[derive(Debug, Clone)]
pub struct DepCache {
    pub cache_dir: PathBuf,
    /// Roots whose files are covered by the toolchain digest (SDK, toolchain installation).
    pub stable_roots: Vec<PathBuf>,
    /// Source tree root normalized to `@src/...` in `.deps` manifests so worktrees stay isolated.
    pub source_root: Option<PathBuf>,
    source_root_canon: Option<PathBuf>,
}

/// Manifest computed from a finished compile's depfile, ready to commit AFTER output artifacts
/// have been renamed into place so `<base>.deps` never points at uncommitted outputs.
#[derive(Debug, Clone)]
pub struct PreparedDepManifest {
    pub full_key: String,
    base: String,
    body: String,
}

impl DepCache {
    pub fn new(cache_dir: &Path, stable_roots: Vec<PathBuf>) -> Self {
        let mut roots = Vec::new();
        for r in stable_roots {
            if !roots.contains(&r) {
                roots.push(r.clone());
            }
            if let Ok(c) = fs::canonicalize(&r)
                && !roots.contains(&c)
            {
                roots.push(c);
            }
        }
        Self {
            cache_dir: cache_dir.to_path_buf(),
            stable_roots: roots,
            source_root: None,
            source_root_canon: None,
        }
    }

    /// Attach the caller's `source_root` so paths inside it are stored as `@src/...` and
    /// resolved against each caller's own `source_root` on `lookup`.
    pub fn with_source_root(mut self, source_root: &Path) -> Self {
        let norm = crate::sandbox::lexical_normalize(source_root);
        let canon = fs::canonicalize(source_root).ok();
        self.source_root = Some(norm);
        self.source_root_canon = canon;
        self
    }

    fn is_stable(&self, p: &Path) -> bool {
        if self.stable_roots.iter().any(|r| p.starts_with(r)) {
            return true;
        }
        if let Ok(c) = fs::canonicalize(p)
            && self.stable_roots.iter().any(|r| c.starts_with(r))
        {
            return true;
        }
        false
    }

    fn manifest_path(&self, base: &str) -> PathBuf {
        self.cache_dir.join(format!("{base}.deps"))
    }

    fn normalize_dep_entry(&self, p: &Path) -> String {
        if let Some(ref sr) = self.source_root {
            let candidate = if p.is_relative() {
                crate::sandbox::lexical_normalize(&sr.join(p))
            } else {
                crate::sandbox::lexical_normalize(p)
            };
            let rel_opt = candidate
                .strip_prefix(sr)
                .ok()
                .map(Path::to_path_buf)
                .or_else(|| {
                    self.source_root_canon
                        .as_deref()
                        .and_then(|c| candidate.strip_prefix(c).ok().map(Path::to_path_buf))
                })
                .or_else(|| {
                    let canon_p = fs::canonicalize(&candidate).ok()?;
                    self.source_root_canon
                        .as_deref()
                        .and_then(|c| canon_p.strip_prefix(c).ok().map(Path::to_path_buf))
                        .or_else(|| canon_p.strip_prefix(sr).ok().map(Path::to_path_buf))
                });
            if let Some(rel) = rel_opt {
                let rel_s = rel.to_string_lossy().replace('\\', "/");
                if rel_s.is_empty() {
                    return "@src".to_string();
                }
                return format!("@src/{rel_s}");
            }
            return candidate.display().to_string();
        }
        p.display().to_string()
    }

    fn resolve_dep_entry(&self, entry: &str) -> PathBuf {
        if let Some(rel) = entry.strip_prefix("@src/") {
            if let Some(ref sr) = self.source_root {
                return sr.join(rel);
            }
        } else if entry == "@src"
            && let Some(ref sr) = self.source_root
        {
            return sr.clone();
        }
        PathBuf::from(entry)
    }

    /// Digest of the current contents of `deps` (missing files hash as missing).
    pub fn digest_files(deps: &[PathBuf]) -> String {
        let mut h = Sha256::new();
        h.update(b"xcloom-depcache-v1\0");
        for d in deps {
            h.update(d.as_os_str().as_encoded_bytes());
            h.update(b"\0");
            match fs::read(d) {
                Ok(bytes) => {
                    h.update((bytes.len() as u64).to_le_bytes());
                    h.update(&bytes);
                }
                Err(_) => h.update(b"\xffMISSING"),
            }
        }
        hex::encode(&h.finalize()[..16])
    }

    fn digest_entries(&self, entries: &[String]) -> String {
        let mut h = Sha256::new();
        h.update(b"xcloom-depcache-v2\0");
        for entry in entries {
            h.update(entry.as_bytes());
            h.update(b"\0");
            let resolved = self.resolve_dep_entry(entry);
            match fs::read(&resolved) {
                Ok(bytes) => {
                    h.update((bytes.len() as u64).to_le_bytes());
                    h.update(&bytes);
                }
                Err(_) => h.update(b"\xffMISSING"),
            }
        }
        hex::encode(&h.finalize()[..16])
    }

    /// Full artifact key for `base` if a manifest exists, computed from current file contents.
    pub fn lookup(&self, base: &str) -> Option<String> {
        let raw = fs::read_to_string(self.manifest_path(base)).ok()?;
        let entries: Vec<String> = raw
            .lines()
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect();
        Some(format!("{base}-{}", self.digest_entries(&entries)))
    }

    /// Parse `depfile`, normalize dependencies against `source_root`, and compute the full key
    /// without writing `<base>.deps` yet. Call [`Self::commit_manifest`] AFTER committing artifacts.
    pub fn prepare_record(
        &self,
        base: &str,
        depfile: &Path,
        extra_deps: &[PathBuf],
    ) -> Result<PreparedDepManifest> {
        let text = fs::read_to_string(depfile)
            .with_context(|| format!("reading compiler dependency file {}", depfile.display()))?;
        let mut entries: Vec<String> = Vec::new();
        for p in parse_make_depfile(&text)
            .into_iter()
            .chain(extra_deps.iter().cloned())
        {
            if !self.is_stable(&p) {
                let norm = self.normalize_dep_entry(&p);
                if !entries.contains(&norm) {
                    entries.push(norm);
                }
            }
        }
        entries.sort();
        let body: String = entries.iter().map(|d| format!("{d}\n")).collect();
        let full_key = format!("{base}-{}", self.digest_entries(&entries));
        Ok(PreparedDepManifest {
            full_key,
            base: base.to_string(),
            body,
        })
    }

    /// Atomically commit a prepared manifest to `<base>.deps`.
    pub fn commit_manifest(&self, prepared: &PreparedDepManifest) -> Result<()> {
        let manifest = self.manifest_path(&prepared.base);
        let tmp = self.cache_dir.join(format!(
            "{}.deps.tmp.{}.{}",
            prepared.base,
            std::process::id(),
            NEXT_MANIFEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&tmp, &prepared.body).with_context(|| format!("writing {}", tmp.display()))?;
        if let Err(err) = fs::rename(&tmp, &manifest) {
            let _ = fs::remove_file(&tmp);
            return Err(err).with_context(|| format!("committing {}", manifest.display()));
        }
        Ok(())
    }

    /// Record the dependencies of a finished compile (from its depfile) and return the full key.
    pub fn record(&self, base: &str, depfile: &Path, extra_deps: &[PathBuf]) -> Result<String> {
        let prepared = self.prepare_record(base, depfile, extra_deps)?;
        self.commit_manifest(&prepared)?;
        Ok(prepared.full_key)
    }
}

#[cfg(test)]
#[path = "depcache_tests.rs"]
mod tests;
