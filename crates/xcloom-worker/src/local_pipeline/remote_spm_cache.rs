//! Trust-namespaced bare-`repositories/` SwiftPM cache and concurrent `cas_prefetch` overlap.
//!
//! Security boundaries:
//! - Archives hold only bare git repository data under `repositories/<repo>/` (`HEAD`,
//!   `packed-refs`, `objects/**`, `refs/**`). Packing and extraction reject `.git/config`,
//!   `config`, `hooks/`, `info/`, `description`, `modules/`, `checkouts/`, `artifacts/`,
//!   symlinks, hardlinks, path traversal (`..`), and decompression bombs.
//! - Trust namespaces isolate untrusted PR runs from trusted caches:
//!   - `TrustedDefault` reads and writes `default`.
//!   - `TrustedBranch { ref_hash }` reads `pr-<ref_hash>` with read-only fallback to `default`,
//!     and writes only to `pr-<ref_hash>`.
//!   - `UntrustedPr` reads only from `untrusted-ro` / `default` (read-only) and never writes.
//! - Extraction stages into a private temp directory with `O_NOFOLLOW` and atomically publishes
//!   only after the full archive passes validation, so corrupt archives never pollute disk.

use anyhow::{anyhow, bail, Context, Result};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use xcloom_cas::{DirectCasManifestEntry, DirectCasScopePlan, DirectCasSyncStats};
use xcloom_cas::{DirectRemoteCasClient, DirectRemoteCasConfig};

pub const ENV_REMOTE_SPM_CACHE: &str = "XCLOOM_REMOTE_SPM_CACHE";
const ZSTD_MAGIC: &[u8; 4] = b"\x28\xb5\x2f\xfd";
const GZIP_MAGIC: &[u8; 2] = b"\x1f\x8b";
const CLEAN_BARE_GIT_CONFIG: &str =
    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n";

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);
static REMOTE_SPM_AUTH_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Count of HTTP 401/403 authentication or authorization failures seen by the remote SPM
/// presign client in this process so auth misconfiguration is never silently hidden as a
/// zero-hit cache miss.
pub fn remote_spm_auth_error_count() -> u64 {
    REMOTE_SPM_AUTH_ERRORS.load(Ordering::Relaxed)
}

/// Trust boundary controlling which bare-`repositories/` cache namespace may be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpmCacheTrustLevel {
    /// Trusted build on the repository default branch (read/write `default`).
    TrustedDefault,
    /// Trusted non-default branch/PR build (read `pr-<hash>` -> fallback `default`, write `pr-<hash>`).
    TrustedBranch { ref_hash: String },
    /// Untrusted/fork PR build (read-only fallback from `untrusted-ro` / `default`, zero writes).
    UntrustedPr,
    /// Authenticated local developer CLI build: reads `["local-dev", "default"]`, writes strictly
    /// to `"local-dev"`. CI/JIT callers never read or write `"local-dev"`.
    LocalDev,
}

impl SpmCacheTrustLevel {
    /// Derive the trust level for a job. Any `untrusted_pr == true` forces `UntrustedPr`.
    pub fn from_job(untrusted_pr: bool, is_default_branch: bool, git_ref: Option<&str>) -> Self {
        if untrusted_pr {
            return Self::UntrustedPr;
        }
        if is_default_branch {
            return Self::TrustedDefault;
        }
        let clean_ref = git_ref
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("branch");
        let digest = hex::encode(Sha256::digest(clean_ref.as_bytes()));
        Self::TrustedBranch {
            ref_hash: digest[..16].to_string(),
        }
    }

    /// Ordered namespaces to consult on cache restore.
    pub fn read_namespaces(&self) -> Vec<String> {
        match self {
            Self::TrustedDefault => vec!["default".to_string()],
            Self::TrustedBranch { ref_hash } => {
                vec![
                    format!("pr-{}", sanitize_ns_segment(ref_hash)),
                    "default".to_string(),
                ]
            }
            Self::UntrustedPr => vec!["untrusted-ro".to_string(), "default".to_string()],
            Self::LocalDev => vec!["local-dev".to_string(), "default".to_string()],
        }
    }

    /// Namespace permitted for cache writes, or `None` when writes are forbidden (`UntrustedPr`).
    pub fn write_namespace(&self) -> Option<String> {
        match self {
            Self::TrustedDefault => Some("default".to_string()),
            Self::TrustedBranch { ref_hash } => {
                Some(format!("pr-{}", sanitize_ns_segment(ref_hash)))
            }
            Self::UntrustedPr => None,
            Self::LocalDev => Some("local-dev".to_string()),
        }
    }

    /// Canonical label transmitted to control-plane presign requests.
    pub fn label(&self) -> String {
        match self {
            Self::TrustedDefault => "default".to_string(),
            Self::TrustedBranch { ref_hash } => format!("pr-{}", sanitize_ns_segment(ref_hash)),
            Self::UntrustedPr => "untrusted".to_string(),
            Self::LocalDev => "local-dev".to_string(),
        }
    }
}

fn sanitize_ns_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(48)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." || cleaned.contains("..") {
        "branch".to_string()
    } else {
        cleaned
    }
}

pub(crate) fn sanitize_key_segment(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." || cleaned.contains("..") {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// Resource bounds enforced when downloading or extracting bare-`repositories/` archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BareSpmArchiveLimits {
    pub max_wire_bytes: u64,
    pub max_extracted_bytes: u64,
    pub max_entries: usize,
    pub max_ratio: u64,
    pub ratio_floor_bytes: u64,
}

impl Default for BareSpmArchiveLimits {
    fn default() -> Self {
        Self {
            max_wire_bytes: 2 * 1024 * 1024 * 1024,
            max_extracted_bytes: 4 * 1024 * 1024 * 1024,
            max_entries: 200_000,
            max_ratio: 200,
            ratio_floor_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Content-addressed key binding `Package.resolved` digest (plus toolchain-independent `spm-v2`
/// `pins_digest` when parseable) and legacy Xcode/Swift toolchain versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BareSpmCacheKey {
    pub package_resolved_sha256: String,
    pub xcode_build: String,
    pub swift_version: String,
    /// Toolchain-independent 64-hex normalized `Package.resolved` pins digest (`spm-v2`).
    pub pins_digest: Option<String>,
}

impl BareSpmCacheKey {
    pub fn from_package_resolved(
        resolved_path: &Path,
        xcode_build: &str,
        swift_version: &str,
    ) -> Result<Self> {
        let bytes = fs::read(resolved_path)
            .with_context(|| format!("reading Package.resolved at {}", resolved_path.display()))?;
        let sha = hex::encode(Sha256::digest(&bytes));
        let pins_digest = xcloom_cas::compute_package_resolved_pins_digest(&bytes)
            .ok()
            .flatten();
        Ok(Self {
            package_resolved_sha256: sha,
            xcode_build: sanitize_key_segment(xcode_build, "unknown"),
            swift_version: sanitize_key_segment(swift_version, "unknown"),
            pins_digest,
        })
    }

    pub fn new(
        package_resolved_sha256: &str,
        xcode_build: &str,
        swift_version: &str,
    ) -> Result<Self> {
        let norm = package_resolved_sha256.trim().to_ascii_lowercase();
        if norm.len() != 64 || !norm.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            bail!("invalid package_resolved_sha256: expected 64 lowercase hex chars");
        }
        Ok(Self {
            package_resolved_sha256: norm,
            xcode_build: sanitize_key_segment(xcode_build, "unknown"),
            swift_version: sanitize_key_segment(swift_version, "unknown"),
            pins_digest: None,
        })
    }

    /// Attach a validated 64-hex toolchain-independent `spm-v2` `pins_digest`.
    pub fn with_pins_digest(mut self, pins_digest: &str) -> Result<Self> {
        let norm = pins_digest.trim().to_ascii_lowercase();
        if !xcloom_cas::is_valid_pins_digest(&norm) {
            bail!("invalid pins_digest: expected 64 lowercase hex chars");
        }
        self.pins_digest = Some(norm);
        Ok(self)
    }
}

/// Result of packing `SourcePackages/repositories/` into a sanitized Zstd tar archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedBareRepos {
    pub archive_path: PathBuf,
    pub sha256_hex: String,
    pub wire_bytes: u64,
    pub file_count: usize,
    pub repo_count: usize,
}

/// Outcome of restoring bare `repositories/` from cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BareSpmRestoreOutcome {
    Hit {
        namespace: String,
        repo_count: usize,
        file_count: usize,
        elapsed_ms: u64,
    },
    Miss {
        reason: String,
        elapsed_ms: u64,
    },
}

/// Outcome of saving bare `repositories/` to cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BareSpmSaveOutcome {
    Saved {
        namespace: String,
        repo_count: usize,
        file_count: usize,
        wire_bytes: u64,
        sha256_hex: String,
    },
    SkippedUntrusted,
    SkippedEmpty,
    SkippedReadOnly,
    SkippedOversized {
        wire_bytes: u64,
        max_wire_bytes: u64,
    },
    /// The archive cannot represent this content safely (for example a checkouts snapshot whose
    /// symlink leaves its package).
    SkippedUnsupported {
        reason: String,
    },
}

/// Bounded presign request timeout for remote SPM cache control-plane calls (5s connect / 10s
/// request so a blackholed network never stalls a local build).
pub const CLI_REMOTE_SPM_PRESIGN_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded transfer timeout for CLI local-dev best-effort SPM cache download/upload.
pub const CLI_REMOTE_SPM_TRANSFER_TIMEOUT: Duration = Duration::from_secs(15);

/// Remote presigned SPM cache endpoint configuration.
#[derive(Debug, Clone)]
pub struct RemoteSpmCacheConfig {
    pub server_url: String,
    pub bearer_token: Option<String>,
    pub build_id: Option<String>,
    pub lease_token: Option<String>,
    pub worker_id: Option<String>,
    /// Canonical repository identifier (`owner/name` or local repo id) for CLI presign requests.
    pub repo: Option<String>,
    /// When `true`, target `POST /v1/spm-cache/presign` with `Authorization: Bearer` only
    /// (never `x-worker-token`). Automatically enabled for [`SpmCacheTrustLevel::LocalDev`].
    pub use_cli_endpoint: bool,
    pub timeout: Duration,
}

impl RemoteSpmCacheConfig {
    pub fn new(server_url: impl Into<String>) -> Self {
        Self {
            server_url: server_url.into().trim().trim_end_matches('/').to_string(),
            bearer_token: None,
            build_id: None,
            lease_token: None,
            worker_id: None,
            repo: None,
            use_cli_endpoint: false,
            timeout: Duration::from_secs(60),
        }
    }
}

/// Returns `true` when remote bare-`repositories/` SwiftPM caching is enabled via env.
pub fn remote_spm_cache_enabled() -> bool {
    std::env::var(ENV_REMOTE_SPM_CACHE).ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

#[path = "remote_spm_verify.rs"]
mod verify;
#[cfg(feature = "oracle-tests")]
pub use verify::extract_and_verify_bare_repositories_archive_loopback_test;
pub use verify::{
    extract_and_verify_bare_repositories_archive, normalize_and_validate_bare_repo_member,
    verify_bare_repositories_against_pins,
};

struct CleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl CleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn open_file_create_nofollow(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .with_context(|| format!("creating {}", path.display()))
}

fn ensure_no_symlink_components(base_dir: &Path, rel_path: &str) -> Result<()> {
    let mut cur = base_dir.to_path_buf();
    let parts: Vec<&str> = rel_path.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    bail!(
                        "refusing symlinked or non-directory parent component '{}'",
                        cur.display()
                    );
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .with_context(|| format!("creating directory {}", cur.display()))?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn collect_bare_repo_files(
    source_packages_dir: &Path,
    cur_dir: &Path,
    out: &mut Vec<(PathBuf, String)>,
) -> Result<()> {
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for ent in fs::read_dir(cur_dir).with_context(|| format!("reading {}", cur_dir.display()))? {
        let ent = ent?;
        let Some(fname) = ent.file_name().to_str().map(String::from) else {
            continue;
        };
        entries.push((fname, ent.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (_, path) in entries {
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_bare_repo_files(source_packages_dir, &path, out)?;
        } else if meta.is_file() {
            let Ok(rel_os) = path.strip_prefix(source_packages_dir) else {
                continue;
            };
            let rel = rel_os.to_string_lossy().replace('\\', "/");
            if let Some(norm) = normalize_and_validate_bare_repo_member(&rel) {
                out.push((path, norm));
            }
        }
    }
    Ok(())
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

type ZstdTarBuilder = tar::Builder<zstd::stream::write::Encoder<'static, HashingWriter<File>>>;

/// Deterministic regular-file tar header (`uid`/`gid`/`mtime` zeroed).
fn regular_tar_header(size: u64, mode: u32) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(size);
    header.set_mode(mode);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();
    header
}

/// Write a `.tar.zst` filled by `fill` into a temp file beside `dest`, then rename it into place.
/// Returns the archive's SHA-256 and wire size.
fn write_zstd_tar_atomic(
    dest: &Path,
    tmp_prefix: &str,
    fill: impl FnOnce(&mut ZstdTarBuilder) -> Result<()>,
) -> Result<(String, u64)> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            anyhow!(
                "archive path {} must have a parent directory",
                dest.display()
            )
        })?;
    fs::create_dir_all(parent)?;
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!("{tmp_prefix}-{}-{seq}.tmp", std::process::id()));
    let mut guard = CleanupGuard::new(tmp_path.clone());
    let hashing = HashingWriter {
        inner: open_file_create_nofollow(&tmp_path)?,
        hasher: Sha256::new(),
        written: 0,
    };
    let zstd_enc = zstd::stream::write::Encoder::new(hashing, 3)
        .context("initializing zstd encoder for SPM cache archive")?;
    let mut tar_builder = tar::Builder::new(zstd_enc);
    fill(&mut tar_builder)?;
    let zstd_enc = tar_builder.into_inner().context("finishing tar stream")?;
    let mut hashing = zstd_enc.finish().context("finishing zstd stream")?;
    hashing.flush()?;
    let wire_bytes = hashing.written;
    let sha256_hex = hex::encode(hashing.hasher.finalize());
    drop(hashing.inner);
    fs::rename(&tmp_path, dest).with_context(|| {
        format!(
            "atomically committing SPM cache archive {} -> {}",
            tmp_path.display(),
            dest.display()
        )
    })?;
    guard.disarm();
    Ok((sha256_hex, wire_bytes))
}

/// Pack only sanitized bare git object data from `<source_packages_dir>/repositories/` into a
/// deterministic `.tar.zst` archive at `dest_archive_path` (atomically published via rename).
/// Returns `Ok(None)` when no bare repositories exist.
pub fn pack_bare_repositories_zstd(
    source_packages_dir: &Path,
    dest_archive_path: &Path,
) -> Result<Option<PackedBareRepos>> {
    let repos_root = source_packages_dir.join("repositories");
    let Ok(root_meta) = fs::symlink_metadata(&repos_root) else {
        return Ok(None);
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Ok(None);
    }

    let mut repo_names: Vec<String> = Vec::new();
    for ent in fs::read_dir(&repos_root)? {
        let ent = ent?;
        let Some(name) = ent.file_name().to_str().map(String::from) else {
            continue;
        };
        if !xcloom_cas::is_valid_bare_repo_dir_name(&name) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(ent.path()) else {
            continue;
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            repo_names.push(name);
        }
    }
    repo_names.sort();

    let mut files_to_pack: Vec<(PathBuf, String)> = Vec::new();
    let mut repos_included: BTreeSet<String> = BTreeSet::new();
    for repo in &repo_names {
        let repo_dir = repos_root.join(repo);
        let before = files_to_pack.len();
        for top in ["HEAD", "packed-refs", "shallow"] {
            let p = repo_dir.join(top);
            if let Ok(meta) = fs::symlink_metadata(&p)
                && meta.is_file()
                && !meta.file_type().is_symlink()
            {
                let rel = format!("repositories/{repo}/{top}");
                if let Some(norm) = normalize_and_validate_bare_repo_member(&rel) {
                    files_to_pack.push((p, norm));
                }
            }
        }
        for sub in ["objects", "refs"] {
            let sub_dir = repo_dir.join(sub);
            if let Ok(meta) = fs::symlink_metadata(&sub_dir)
                && meta.is_dir()
                && !meta.file_type().is_symlink()
            {
                collect_bare_repo_files(source_packages_dir, &sub_dir, &mut files_to_pack)?;
            }
        }
        if files_to_pack.len() > before {
            repos_included.insert(repo.clone());
        }
    }

    if files_to_pack.is_empty() {
        return Ok(None);
    }

    let (sha256_hex, wire_bytes) =
        write_zstd_tar_atomic(dest_archive_path, ".spm-bare-pack", |tar_builder| {
            for (src_path, rel_name) in &files_to_pack {
                let mut fh = File::open(src_path)
                    .with_context(|| format!("opening {}", src_path.display()))?;
                let mut header = regular_tar_header(fh.metadata()?.len(), 0o644);
                tar_builder
                    .append_data(&mut header, rel_name, &mut fh)
                    .with_context(|| format!("packing {rel_name}"))?;
            }
            Ok(())
        })?;

    Ok(Some(PackedBareRepos {
        archive_path: dest_archive_path.to_path_buf(),
        sha256_hex,
        wire_bytes,
        file_count: files_to_pack.len(),
        repo_count: repos_included.len(),
    }))
}

struct BoundedStreamReader<R> {
    inner: R,
    produced: u64,
    compressed_bytes: u64,
    limits: BareSpmArchiveLimits,
}

impl<R: Read> Read for BoundedStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.produced = self.produced.saturating_add(n as u64);
        let tar_cap = self
            .limits
            .max_extracted_bytes
            .saturating_add(64 * 1024 * 1024);
        if self.produced > tar_cap {
            return Err(io::Error::other(format!(
                "bare SPM archive decompressed stream exceeded {} byte limit",
                self.limits.max_extracted_bytes
            )));
        }
        if self.produced > self.limits.ratio_floor_bytes
            && self.produced
                > self
                    .limits
                    .max_ratio
                    .saturating_mul(self.compressed_bytes.max(1))
        {
            return Err(io::Error::other(format!(
                "bare SPM archive expansion ratio exceeded {}:1",
                self.limits.max_ratio
            )));
        }
        Ok(n)
    }
}

fn sha256_file_bounded(path: &Path, max_bytes: u64) -> Result<(String, u64)> {
    let mut fh = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = fh.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            bail!(
                "bare SPM archive {} exceeds max wire limit ({max_bytes} bytes)",
                path.display()
            );
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn extract_tar_stream_to_stage<R: Read>(
    reader: R,
    stage_root: &Path,
    limits: &BareSpmArchiveLimits,
) -> Result<(BTreeSet<String>, usize)> {
    // PAX and GNU long-name records are read whole by `tar`; the guard refuses large ones.
    let mut archive = tar::Archive::new(xcloom_core::tar_guard::TarHeaderGuard::new(reader));
    let mut entries_seen = 0usize;
    let mut extracted_bytes = 0u64;
    let mut files_extracted = 0usize;
    let mut repos_touched: BTreeSet<String> = BTreeSet::new();

    for entry_res in archive
        .entries()
        .context("reading bare SPM tar archive entries")?
    {
        let mut entry = entry_res.context("reading bare SPM tar entry")?;
        entries_seen += 1;
        if entries_seen > limits.max_entries {
            bail!(
                "bare SPM archive exceeds max entry count ({})",
                limits.max_entries
            );
        }
        let etype = entry.header().entry_type();
        let raw_path = entry.path_bytes().into_owned();
        let raw_str = std::str::from_utf8(&raw_path)
            .context("bare SPM archive contains non-UTF-8 member path")?;
        if etype.is_symlink() || etype.is_hard_link() {
            bail!("refusing symlink/hardlink entry {raw_str:?} in bare SPM archive");
        }
        if !etype.is_file() && !etype.is_dir() {
            bail!("refusing non-regular tar entry {etype:?} ({raw_str:?}) in bare SPM archive");
        }
        let Some(norm) = normalize_and_validate_bare_repo_member(raw_str) else {
            bail!("refusing disallowed bare SPM archive path {raw_str:?}");
        };
        if norm == "repositories" {
            continue;
        }
        let parts: Vec<&str> = norm.split('/').collect();
        if parts.len() >= 2 {
            repos_touched.insert(parts[1].to_string());
        }

        ensure_no_symlink_components(stage_root, &norm)?;
        let dst = stage_root.join(&norm);
        if etype.is_dir() {
            if let Ok(meta) = fs::symlink_metadata(&dst) {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    bail!("conflicting directory entry {norm:?} in bare SPM archive");
                }
            } else {
                fs::create_dir_all(&dst)?;
            }
            continue;
        }
        if !verify::is_valid_bare_repo_regular_file(&norm) {
            bail!("refusing disallowed regular-file path {raw_str:?} in bare SPM archive");
        }

        let remaining = limits.max_extracted_bytes.saturating_sub(extracted_bytes);
        if entry.size() > remaining {
            bail!(
                "bare SPM archive exceeds max extracted bytes ({})",
                limits.max_extracted_bytes
            );
        }
        let mut out = open_file_create_nofollow(&dst)?;
        let written = io::copy(
            &mut (&mut entry).take(remaining.saturating_add(1)),
            &mut out,
        )?;
        if written > remaining {
            bail!(
                "bare SPM archive file stream exceeded max extracted bytes ({})",
                limits.max_extracted_bytes
            );
        }
        extracted_bytes = extracted_bytes.saturating_add(written);
        files_extracted += 1;
    }

    if repos_touched.is_empty() {
        bail!("bare SPM archive contained zero valid repositories");
    }

    // Synthesize a clean minimal bare git config and required `objects/` + `refs/` directories
    // for every restored repository (`git` requires `HEAD`, `objects/`, and `refs/` to recognize
    // a bare repository, even when refs live only in `packed-refs`).
    let repos_dir = stage_root.join("repositories");
    for repo in &repos_touched {
        let repo_dir = repos_dir.join(repo);
        fs::create_dir_all(repo_dir.join("objects"))?;
        fs::create_dir_all(repo_dir.join("refs"))?;
        let cfg_path = repo_dir.join("config");
        let mut cfg = open_file_create_nofollow(&cfg_path)?;
        cfg.write_all(CLEAN_BARE_GIT_CONFIG.as_bytes())?;
    }

    Ok((repos_touched, files_extracted))
}

/// Verify and atomically extract a `.tar.zst` (or `.tar.gz`) bare-`repositories/` archive into
/// `<dest_source_packages>/repositories/`. On ANY integrity, path-traversal, symlink, config/hook,
/// or size error, removes staging cleanly and leaves `<dest_source_packages>/repositories/` untouched.
pub fn extract_bare_repositories_archive(
    archive_path: &Path,
    dest_source_packages: &Path,
    expected_sha256: Option<&str>,
    limits: &BareSpmArchiveLimits,
) -> Result<(usize, usize)> {
    let (actual_sha, wire_len) = sha256_file_bounded(archive_path, limits.max_wire_bytes)?;
    if let Some(exp) = expected_sha256 {
        let exp_norm = exp.trim().to_ascii_lowercase();
        if actual_sha != exp_norm {
            bail!("bare SPM archive SHA-256 mismatch: expected {exp_norm}, got {actual_sha}");
        }
    }

    let mut magic = [0u8; 4];
    {
        let mut probe = File::open(archive_path)?;
        let n = probe.read(&mut magic)?;
        if n < 2 {
            bail!("bare SPM archive {} is truncated", archive_path.display());
        }
    }

    fs::create_dir_all(dest_source_packages)?;
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_root =
        dest_source_packages.join(format!(".spm-bare-stage-{}-{seq}", std::process::id()));
    let mut stage_guard = CleanupGuard::new(stage_root.clone());
    fs::create_dir_all(stage_root.join("repositories"))?;

    let fh = File::open(archive_path)?;
    let (repos_touched, files_extracted) = if &magic == ZSTD_MAGIC {
        let dec = zstd::stream::read::Decoder::new(BufReader::new(fh))
            .context("initializing zstd decoder for bare SPM archive")?;
        let bounded = BoundedStreamReader {
            inner: dec,
            produced: 0,
            compressed_bytes: wire_len,
            limits: *limits,
        };
        extract_tar_stream_to_stage(bounded, &stage_root, limits)?
    } else if &magic[..2] == GZIP_MAGIC {
        let dec = GzDecoder::new(BufReader::new(fh));
        let bounded = BoundedStreamReader {
            inner: dec,
            produced: 0,
            compressed_bytes: wire_len,
            limits: *limits,
        };
        extract_tar_stream_to_stage(bounded, &stage_root, limits)?
    } else {
        bail!("unsupported bare SPM archive compression header (expected zstd or gzip)");
    };

    // Atomic per-repo publish into `<dest_source_packages>/repositories/<repo>`.
    let final_repos_root = dest_source_packages.join("repositories");
    fs::create_dir_all(&final_repos_root)?;
    for repo in &repos_touched {
        let src_repo = stage_root.join("repositories").join(repo);
        let dst_repo = final_repos_root.join(repo);
        if dst_repo.exists() {
            let backup = final_repos_root.join(format!(".{repo}.old-{}-{seq}", std::process::id()));
            let _ = fs::remove_dir_all(&backup);
            fs::rename(&dst_repo, &backup)?;
            if let Err(err) = fs::rename(&src_repo, &dst_repo) {
                let _ = fs::rename(&backup, &dst_repo);
                return Err(err).with_context(|| {
                    format!("committing restored bare repo {}", dst_repo.display())
                });
            }
            let _ = fs::remove_dir_all(&backup);
        } else {
            fs::rename(&src_repo, &dst_repo)
                .with_context(|| format!("committing restored bare repo {}", dst_repo.display()))?;
        }
    }

    let _ = fs::remove_dir_all(&stage_root);
    stage_guard.disarm();
    Ok((repos_touched.len(), files_extracted))
}

/// Trust-namespaced local/host L1 store for bare-`repositories/` `.tar.zst` archives.
#[derive(Debug, Clone)]
pub struct LocalBareSpmStore {
    root: PathBuf,
}

impl LocalBareSpmStore {
    pub fn in_cache_base(cache_base: &Path) -> Self {
        Self {
            root: cache_base.join("spm-bare-repos"),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn archive_path_for(&self, namespace: &str, key: &BareSpmCacheKey) -> PathBuf {
        self.root
            .join(sanitize_ns_segment(namespace))
            .join(&key.xcode_build)
            .join(&key.swift_version)
            .join(format!("{}.tar.zst", key.package_resolved_sha256))
    }

    /// Toolchain-independent `spm-v2` local L1 archive path (`v2/<ns>/<pins_digest>.tar.zst`).
    pub fn archive_path_v2(&self, namespace: &str, pins_digest: &str) -> PathBuf {
        self.root
            .join("v2")
            .join(sanitize_ns_segment(namespace))
            .join(format!("{pins_digest}.tar.zst"))
    }

    fn sha_sidecar_path(&self, archive_path: &Path) -> PathBuf {
        archive_path.with_extension("zst.sha256")
    }

    /// Restore bare `repositories/` from the highest-priority readable trust namespace,
    /// checking toolchain-independent `spm-v2` first and falling back to legacy `spm-v1`.
    /// Cache misses return `Ok(BareSpmRestoreOutcome::Miss { .. })` (non-fatal).
    pub fn restore(
        &self,
        key: &BareSpmCacheKey,
        trust: &SpmCacheTrustLevel,
        dest_source_packages: &Path,
        limits: &BareSpmArchiveLimits,
    ) -> Result<BareSpmRestoreOutcome> {
        self.restore_with_resolved(key, trust, dest_source_packages, None, limits)
    }

    /// Like [`Self::restore`], additionally verifying every pin in `resolved_path` when `spm-v2`
    /// pins are present. On a corrupt or unverifiable local L1 archive, quarantines (unlinks) the
    /// bad archive + sidecar, logs a warning, and continues to the next candidate instead of
    /// aborting the entire L1 lookup.
    pub fn restore_with_resolved(
        &self,
        key: &BareSpmCacheKey,
        trust: &SpmCacheTrustLevel,
        dest_source_packages: &Path,
        resolved_path: Option<&Path>,
        limits: &BareSpmArchiveLimits,
    ) -> Result<BareSpmRestoreOutcome> {
        let t0 = Instant::now();
        let mut candidates: Vec<(String, PathBuf, bool)> = Vec::new();
        if let Some(ref digest) = key.pins_digest {
            for ns in trust.read_namespaces() {
                candidates.push((ns.clone(), self.archive_path_v2(&ns, digest), true));
            }
        }
        for ns in trust.read_namespaces() {
            candidates.push((ns.clone(), self.archive_path_for(&ns, key), false));
        }
        let mut last_err: Option<String> = None;
        for (ns, archive_path, is_v2) in candidates {
            if !archive_path.is_file() {
                continue;
            }
            let sidecar_path = self.sha_sidecar_path(&archive_path);
            let expected_sha = fs::read_to_string(&sidecar_path)
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| s.len() == 64);
            let require_pin_verify = is_v2 || key.pins_digest.is_some();
            let extracted = match (resolved_path, require_pin_verify) {
                (Some(rp), true) => extract_and_verify_bare_repositories_archive(
                    &archive_path,
                    dest_source_packages,
                    rp,
                    expected_sha.as_deref(),
                    limits,
                ),
                (None, true) => {
                    anyhow::bail!(
                        "refusing unverified spm-v2 local restore without Package.resolved path"
                    );
                }
                (_, false) => extract_bare_repositories_archive(
                    &archive_path,
                    dest_source_packages,
                    expected_sha.as_deref(),
                    limits,
                ),
            };
            match extracted {
                Ok((repo_count, file_count)) => {
                    return Ok(BareSpmRestoreOutcome::Hit {
                        namespace: ns,
                        repo_count,
                        file_count,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                    });
                }
                Err(err) => {
                    eprintln!(
                        "xcloom-worker: warning: quarantining corrupt local L1 bare SPM archive {} (ns={ns}): {err:#}",
                        archive_path.display()
                    );
                    let _ = fs::remove_file(&archive_path);
                    let _ = fs::remove_file(&sidecar_path);
                    last_err = Some(format!("{err:#}"));
                }
            }
        }
        Ok(BareSpmRestoreOutcome::Miss {
            reason: last_err.unwrap_or_else(|| {
                "no cached bare SwiftPM archive found in readable namespaces".to_string()
            }),
            elapsed_ms: t0.elapsed().as_millis() as u64,
        })
    }

    /// Pack and atomically publish bare `repositories/` into the trust level's writable namespace
    /// (writing toolchain-independent `spm-v2` when `pins_digest` is available).
    /// Hard security invariant: `UntrustedPr` NEVER writes to any namespace.
    pub fn save(
        &self,
        key: &BareSpmCacheKey,
        trust: &SpmCacheTrustLevel,
        source_packages_dir: &Path,
    ) -> Result<BareSpmSaveOutcome> {
        let Some(write_ns) = trust.write_namespace() else {
            return Ok(BareSpmSaveOutcome::SkippedUntrusted);
        };
        let dest_archive = match key.pins_digest.as_deref() {
            Some(digest) => self.archive_path_v2(&write_ns, digest),
            None => self.archive_path_for(&write_ns, key),
        };
        let Some(packed) = pack_bare_repositories_zstd(source_packages_dir, &dest_archive)? else {
            return Ok(BareSpmSaveOutcome::SkippedEmpty);
        };
        let sidecar = self.sha_sidecar_path(&dest_archive);
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_sidecar =
            sidecar.with_extension(format!("sha256.tmp.{}.{seq}", std::process::id()));
        fs::write(&tmp_sidecar, format!("{}\n", packed.sha256_hex))?;
        if let Err(err) = fs::rename(&tmp_sidecar, &sidecar) {
            let _ = fs::remove_file(&tmp_sidecar);
            return Err(err.into());
        }
        Ok(BareSpmSaveOutcome::Saved {
            namespace: write_ns,
            repo_count: packed.repo_count,
            file_count: packed.file_count,
            wire_bytes: packed.wire_bytes,
            sha256_hex: packed.sha256_hex,
        })
    }
}

#[path = "remote_spm_transport.rs"]
mod transport;
pub(crate) use transport::{
    fetch_remote_spm_archive_for, upload_remote_spm_archive_for, PackOutcome, RemoteArchiveFetch,
    SpmPresignArtifact,
};
pub use transport::{
    restore_remote_bare_spm, restore_remote_bare_spm_verified, save_remote_bare_spm,
};

#[path = "remote_spm_checkouts.rs"]
pub mod checkouts;

/// Prewarmed Direct-CAS scope plan and prefetch outputs computed concurrently with SPM resolution.
#[derive(Debug, Clone)]
pub struct PrewarmedDirectCasPrefetch {
    pub plan: DirectCasScopePlan,
    pub pull_stats: DirectCasSyncStats,
    pub prior_remote_entries: BTreeMap<(String, String), DirectCasManifestEntry>,
}

/// Measured wall-clock breakdown from running SPM prepare/resolve concurrently with `cas_prefetch`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OverlapStageTimings {
    pub spm_stage_ms: u64,
    pub cas_prefetch_stage_ms: u64,
    pub overlap_wall_ms: u64,
}

/// Run the SPM cache/resolve future and the `cas_prefetch` future concurrently via `tokio::join!`,
/// returning both results together with measured per-stage and combined wall-clock timings.
pub async fn overlap_spm_and_cas_stages<SpmFut, CasFut, SpmOut, CasOut>(
    spm_fut: SpmFut,
    cas_fut: CasFut,
) -> (SpmOut, CasOut, OverlapStageTimings)
where
    SpmFut: Future<Output = SpmOut>,
    CasFut: Future<Output = CasOut>,
{
    let t_wall = Instant::now();
    let timed_spm = async {
        let t0 = Instant::now();
        let out = spm_fut.await;
        (out, t0.elapsed().as_millis() as u64)
    };
    let timed_cas = async {
        let t0 = Instant::now();
        let out = cas_fut.await;
        (out, t0.elapsed().as_millis() as u64)
    };
    let ((spm_out, spm_ms), (cas_out, cas_ms)) = tokio::join!(timed_spm, timed_cas);
    let timings = OverlapStageTimings {
        spm_stage_ms: spm_ms,
        cas_prefetch_stage_ms: cas_ms,
        overlap_wall_ms: t_wall.elapsed().as_millis() as u64,
    };
    (spm_out, cas_out, timings)
}

/// Compute the Direct-CAS scope plan and prefetch remote CAS entries into `direct_cas_dir`
/// independently of SwiftPM checkout materialization so it can overlap with SPM restore/resolve.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prewarm_direct_cas_prefetch(
    remote_cas_cfg: DirectRemoteCasConfig,
    repo_real: PathBuf,
    scheme_opt: Option<String>,
    platform: xcloom_core::config::ApplePlatform,
    configuration: String,
    developer_dir: Option<PathBuf>,
    direct_cas_dir: PathBuf,
    global_cache_dir: Option<PathBuf>,
    extra_build_settings: BTreeMap<String, String>,
) -> Result<PrewarmedDirectCasPrefetch> {
    fs::create_dir_all(&direct_cas_dir)?;
    let client = DirectRemoteCasClient::new(remote_cas_cfg)?;
    let cas_bg = direct_cas_dir.clone();
    let plan = tokio::task::spawn_blocking(move || {
        super::compute_direct_build_scope_plan(
            &repo_real,
            scheme_opt.as_deref(),
            platform,
            &configuration,
            "project",
            developer_dir.as_deref(),
            &cas_bg,
            &extra_build_settings,
        )
    })
    .await
    .context("joining overlapped direct remote-cas scope probe task")??;

    let fetch_scopes = plan.all_prefetch_scope_keys();
    let (pull_stats, prior_remote_entries) = client
        .prefetch_scopes(&fetch_scopes, &direct_cas_dir, global_cache_dir.as_deref())
        .await?;
    Ok(PrewarmedDirectCasPrefetch {
        plan,
        pull_stats,
        prior_remote_entries,
    })
}

/// Best-effort restore of bare `repositories/` into `dd_dir/SourcePackages` from local L1
/// trust-namespaced store first, then optional remote presigned endpoint (non-fatal on miss/error).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn restore_bare_spm_cache_best_effort(
    cache_base: &Path,
    dd_dir: &Path,
    resolved_path: Option<&Path>,
    xcode_build: &str,
    swift_version: &str,
    trust: &SpmCacheTrustLevel,
    remote_cfg: Option<&RemoteSpmCacheConfig>,
) -> BareSpmRestoreOutcome {
    let t0 = Instant::now();
    let Some(res_path) = resolved_path.filter(|p| p.is_file()) else {
        return BareSpmRestoreOutcome::Miss {
            reason: "no Package.resolved file".to_string(),
            elapsed_ms: 0,
        };
    };
    let key = match BareSpmCacheKey::from_package_resolved(res_path, xcode_build, swift_version) {
        Ok(k) => k,
        Err(e) => {
            return BareSpmRestoreOutcome::Miss {
                reason: format!("computing SPM cache key failed: {e}"),
                elapsed_ms: t0.elapsed().as_millis() as u64,
            };
        }
    };
    let dest_sp = dd_dir.join("SourcePackages");
    let limits = BareSpmArchiveLimits::default();
    let outcome = restore_bare_spm_layers(
        cache_base, &key, trust, &dest_sp, res_path, &limits, remote_cfg,
    )
    .await;
    if matches!(outcome, BareSpmRestoreOutcome::Hit { .. }) {
        // Lets the post-build save skip re-uploading an archive the cache already holds.
        let _ = fs::write(
            dest_sp.join(BARE_RESTORED_MARKER),
            bare_restored_marker(&key),
        );
    }
    outcome
}

const BARE_RESTORED_MARKER: &str = ".xcloom-bare-restored";

fn bare_restored_marker(key: &BareSpmCacheKey) -> String {
    if let Some(ref digest) = key.pins_digest {
        format!("bare-v2|{digest}")
    } else {
        format!(
            "bare|{}|{}|{}",
            key.package_resolved_sha256, key.xcode_build, key.swift_version
        )
    }
}

async fn restore_bare_spm_layers(
    cache_base: &Path,
    key: &BareSpmCacheKey,
    trust: &SpmCacheTrustLevel,
    dest_sp: &Path,
    resolved_path: &Path,
    limits: &BareSpmArchiveLimits,
    remote_cfg: Option<&RemoteSpmCacheConfig>,
) -> BareSpmRestoreOutcome {
    let t0 = Instant::now();
    // 1. Try local trust-namespaced store first (spm-v2 first, spm-v1 fallback; pin-verified).
    let local_store = LocalBareSpmStore::in_cache_base(cache_base);
    let (key_bg, trust_bg, dest_bg, rp_bg, limits_bg) = (
        key.clone(),
        trust.clone(),
        dest_sp.to_path_buf(),
        resolved_path.to_path_buf(),
        *limits,
    );
    if let Ok(Ok(hit @ BareSpmRestoreOutcome::Hit { .. })) =
        tokio::task::spawn_blocking(move || {
            local_store.restore_with_resolved(
                &key_bg,
                &trust_bg,
                &dest_bg,
                Some(&rp_bg),
                &limits_bg,
            )
        })
        .await
    {
        return hit;
    }

    // 2. Try remote presigned bare-`repositories/` cache (`spm-v2` verified when pins_digest is
    //    present; legacy `spm-v1` path for v1/SSH/empty lockfiles).
    if let Some(rcfg) = remote_cfg {
        let remote_res = if key.pins_digest.is_some() {
            restore_remote_bare_spm_verified(rcfg, key, trust, dest_sp, resolved_path, limits).await
        } else {
            restore_remote_bare_spm(rcfg, key, trust, dest_sp, limits).await
        };
        return match remote_res {
            Ok(outcome) => outcome,
            Err(e) => {
                eprintln!(
                    "xcloom-worker: warning: remote SPM cache restore failed (falling back): {e:#}"
                );
                BareSpmRestoreOutcome::Miss {
                    reason: format!("remote SPM cache restore failed (falling back): {e:#}"),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                }
            }
        };
    }

    BareSpmRestoreOutcome::Miss {
        reason: "local bare SPM cache miss and remote cache disabled".to_string(),
        elapsed_ms: t0.elapsed().as_millis() as u64,
    }
}

/// Best-effort save after a successful build: uploads the `checkouts-v1` snapshot when
/// `dd_dir/SourcePackages` holds checkouts verified for `Package.resolved` (remote worker cache
/// only; local CLI dev uses bare-repo archives only), and the bare `repositories/` archive unless
/// this job restored that exact archive. Both run concurrently.
/// Hard security invariant: never writes for `SpmCacheTrustLevel::UntrustedPr`.
#[allow(clippy::too_many_arguments)]
pub async fn save_bare_spm_cache_best_effort(
    cache_base: &Path,
    dd_dir: &Path,
    resolved_path: Option<&Path>,
    xcode_build: &str,
    swift_version: &str,
    trust: &SpmCacheTrustLevel,
    remote_cfg: Option<&RemoteSpmCacheConfig>,
    skip_local_publish: bool,
) -> BareSpmSaveOutcome {
    if trust.write_namespace().is_none() {
        return BareSpmSaveOutcome::SkippedUntrusted;
    }
    let Some(res_path) = resolved_path.filter(|p| p.is_file()) else {
        return BareSpmSaveOutcome::SkippedEmpty;
    };
    let Ok(key) = BareSpmCacheKey::from_package_resolved(res_path, xcode_build, swift_version)
    else {
        return BareSpmSaveOutcome::SkippedEmpty;
    };
    let source_packages = dd_dir.join("SourcePackages");

    let snapshot = async {
        {
            let rcfg = remote_cfg?;
            if rcfg.use_cli_endpoint || matches!(trust, SpmCacheTrustLevel::LocalDev) {
                return None;
            }
            let verified =
                crate::worktree_cache::expected_spm_snapshot_key(Some(res_path), xcode_build)
                    .ok()
                    .flatten()
                    .is_some_and(|k| {
                        crate::worktree_cache::source_packages_matches_key(dd_dir, &k)
                    });
            if !verified {
                return None;
            }
            let limits = BareSpmArchiveLimits::default();
            let res = checkouts::save_remote_checkouts_snapshot(
                rcfg,
                &key,
                trust,
                &source_packages,
                res_path,
                &limits,
            )
            .await;
            match res {
                Ok(BareSpmSaveOutcome::SkippedUnsupported { reason }) => {
                    eprintln!("xcloom-worker: SwiftPM checkouts snapshot not saved: {reason}");
                    None
                }
                Ok(outcome) => Some(outcome),
                Err(e) => {
                    eprintln!(
                        "xcloom-worker: warning: SwiftPM checkouts snapshot save failed (non-fatal): {e:#}"
                    );
                    None
                }
            }
        }
    };

    let bare = async {
        let restored_same = fs::read_to_string(source_packages.join(BARE_RESTORED_MARKER))
            .is_ok_and(|m| m.trim() == bare_restored_marker(&key));
        if restored_same || !source_packages.join("repositories").is_dir() {
            return BareSpmSaveOutcome::SkippedEmpty;
        }
        let mut outcome = BareSpmSaveOutcome::SkippedEmpty;
        if !skip_local_publish {
            let local_store = LocalBareSpmStore::in_cache_base(cache_base);
            let (key_bg, trust_bg, sp_bg) = (key.clone(), trust.clone(), source_packages.clone());
            if let Ok(Ok(saved)) =
                tokio::task::spawn_blocking(move || local_store.save(&key_bg, &trust_bg, &sp_bg))
                    .await
            {
                outcome = saved;
            }
        }
        if let Some(rcfg) = remote_cfg {
            match save_remote_bare_spm(rcfg, &key, trust, &source_packages).await {
                Ok(saved @ BareSpmSaveOutcome::Saved { .. }) => outcome = saved,
                Ok(_) => {}
                Err(e) => {
                    eprintln!(
                        "xcloom-worker: warning: remote SPM cache save failed (non-fatal): {e:#}"
                    );
                }
            }
        }
        outcome
    };

    match tokio::join!(bare, snapshot) {
        (saved @ BareSpmSaveOutcome::Saved { .. }, _) => saved,
        (_, Some(saved @ BareSpmSaveOutcome::Saved { .. })) => saved,
        (bare_outcome, _) => bare_outcome,
    }
}

/// Outcome of the overlapped SPM restore/preflight + Direct-CAS prefetch preparation stage.
pub struct RemoteDirectOverlapPrep {
    pub engine_decision: super::engine_select::LocalEnginePreflightOutcome,
    pub prewarmed_cas: Option<PrewarmedDirectCasPrefetch>,
    /// `Some(true)` only when `xcodebuild -resolvePackageDependencies` was skipped because a
    /// cache (checkouts snapshot, host stage, or already verified local checkouts) supplied the
    /// pinned packages; `Some(false)` when a cache was tried and resolution still ran.
    pub spm_cache_hit: Option<bool>,
    /// `"snapshot_hit"`, `"bare_plus_xcodebuild"`, `"cold_resolve"`, or `"none"`.
    pub spm_mode: &'static str,
    pub spm_cache_restore_ms: u64,
    /// Time spent in `xcodebuild -resolvePackageDependencies` (0 on a snapshot hit).
    pub spm_xcodebuild_ms: u64,
    pub spm_cache_warning: Option<String>,
    /// `spm_cache_restore_ms + spm_xcodebuild_ms`.
    pub spm_total_ms: u64,
    pub overlap_wall_ms: u64,
    pub trust: SpmCacheTrustLevel,
    pub remote_spm_cfg: Option<RemoteSpmCacheConfig>,
    pub swift_version: String,
    pub stage_hydration: Option<super::direct::DirectStageHydrationSummary>,
}

/// Run bare-`repositories/` SwiftPM cache restore + Direct Engine preflight/resolve concurrently
/// with Direct-CAS scope planning & blob prefetch (`cas_prefetch`).
#[allow(clippy::too_many_arguments)]
pub async fn prepare_remote_direct_overlapped(
    preflight_inp: &super::LocalEnginePreflightInput<'_>,
    worker_direct_cas: Option<&DirectRemoteCasConfig>,
    server_url: &str,
    worker_token: &str,
    build_id: &str,
    lease_id: &str,
    worker_id: &str,
    trust: SpmCacheTrustLevel,
    direct_extra_settings: BTreeMap<String, String>,
) -> RemoteDirectOverlapPrep {
    let remote_spm_cfg = remote_spm_cache_enabled().then(|| {
        let mut c = RemoteSpmCacheConfig::new(server_url);
        c.bearer_token = (!worker_token.trim().is_empty()).then(|| worker_token.trim().to_string());
        c.build_id = (!build_id.trim().is_empty()).then(|| build_id.trim().to_string());
        c.lease_token = (!lease_id.trim().is_empty()).then(|| lease_id.trim().to_string());
        c.worker_id = (!worker_id.trim().is_empty()).then(|| worker_id.trim().to_string());
        c
    });

    let (early_dev_dir, early_xcode_build) = super::resolve_early_xcode_build_and_dev_dir(
        preflight_inp.repo_real,
        preflight_inp.effective_vcfg,
        &preflight_inp.opts.mode,
        &preflight_inp.opts.extra_xcode_args,
    );
    let early_resolved = super::resolve_direct_container_args_and_path(
        preflight_inp.repo_real,
        preflight_inp.effective_vcfg,
        &preflight_inp.opts.extra_xcode_args,
    )
    .ok()
    .and_then(|(ca, _)| crate::worktree_cache::package_resolved_path(preflight_inp.repo_real, &ca))
    .or_else(|| {
        crate::worktree_cache::standalone_spm_package_resolved_path(
            preflight_inp.repo_real,
            preflight_inp.repo_real,
        )
    });
    let probed_swift = crate::toolchain_select::probe_swift_version_for_dev_dir_with_ephemeral(
        early_dev_dir.as_deref(),
        preflight_inp.opts.ephemeral_vm || preflight_inp.opts.hosted_ephemeral_vm,
    );
    let swift_version = sanitize_key_segment(&probed_swift, "unknown");

    let direct_cas_dir = if preflight_inp.opts.security().read_only_cache {
        preflight_inp
            .cache_base
            .join("untrusted")
            .join("direct-cas")
    } else {
        preflight_inp.cache_base.join("direct-cas")
    };

    // Hydrate pre-staged SPM `SourcePackages` and Direct-CAS blobs from the stage hooks'
    // snapshot via APFS `clonefile(2)` BEFORE falling back to network SPM restore or
    // `cas_prefetch`.
    let stage_hydration: Option<super::direct::DirectStageHydrationSummary> = match preflight_inp
        .opts
        .stage_hooks
        .as_ref()
        .map(|h| h.open_staged_snapshot())
    {
        Some(Ok(Some(snapshot))) => {
            let t_stage = Instant::now();
            let spm_hit = snapshot
                .hydrate_source_packages(
                    preflight_inp.dd_dir,
                    early_resolved.as_deref(),
                    Some(&early_xcode_build),
                )
                .unwrap_or(false);
            match snapshot.hydrate_cas(&direct_cas_dir) {
                Ok(cas_res) => Some(super::direct::DirectStageHydrationSummary {
                    stage_hydrate_ms: t_stage.elapsed().as_millis() as u64,
                    stage_cas_hits: cas_res.stage_cas_hits,
                    stage_spm_hit: spm_hit,
                    cas_complete: cas_res.cas_complete,
                    hydrated_cas_keys: cas_res.hydrated_keys.into_iter().collect(),
                    missing_cas_keys: cas_res.missing_keys,
                }),
                Err(_) => Some(super::direct::DirectStageHydrationSummary {
                    stage_hydrate_ms: t_stage.elapsed().as_millis() as u64,
                    stage_spm_hit: spm_hit,
                    ..Default::default()
                }),
            }
        }
        _ => None,
    };

    let stage_spm_hit = stage_hydration.as_ref().is_some_and(|s| s.stage_spm_hit);
    let stage_cas_complete = stage_hydration
        .as_ref()
        .is_some_and(|s| s.cas_complete && s.missing_cas_keys.is_empty());

    let spm_branch = async {
        let mut restore_ms = 0u64;
        let mut warnings: Vec<String> = Vec::new();
        let mut snapshot_dir: Option<PathBuf> = None;
        let mut bare_hit = false;
        // A cache layer was consulted (drives `spm_cache_hit` being `Some`).
        let mut tried = false;
        let restorable = !stage_spm_hit && !preflight_inp.opts.dry_run;
        let resolved = early_resolved.as_deref().filter(|_| restorable);
        let local_ready =
            resolved.is_some_and(|rp| local_checkouts_ready(preflight_inp, rp, &early_xcode_build));
        let bare_layer_configured = remote_spm_cfg.is_some()
            || LocalBareSpmStore::in_cache_base(preflight_inp.cache_base)
                .root()
                .is_dir();
        let restore_bare = |rp: &Path| {
            let rp = rp.to_path_buf();
            let (xb, sv, tr, rc) = (
                &early_xcode_build,
                &swift_version,
                &trust,
                remote_spm_cfg.as_ref(),
            );
            async move {
                let outcome = restore_bare_spm_cache_best_effort(
                    preflight_inp.cache_base,
                    preflight_inp.dd_dir,
                    Some(&rp),
                    xb,
                    sv,
                    tr,
                    rc,
                )
                .await;
                match outcome {
                    BareSpmRestoreOutcome::Hit { elapsed_ms, .. } => (true, elapsed_ms, None),
                    BareSpmRestoreOutcome::Miss { reason, elapsed_ms } => {
                        let warn = reason
                            .contains("remote SPM cache restore failed")
                            .then_some(reason);
                        (false, elapsed_ms, warn)
                    }
                }
            }
        };
        if let Some(rp) = resolved.filter(|_| !local_ready) {
            if preflight_inp.opts.cloned_source_packages_dir.is_none() {
                tried |= remote_spm_cfg.is_some();
                match checkouts::restore_checkouts_snapshot_best_effort(
                    preflight_inp.dd_dir,
                    rp,
                    &early_xcode_build,
                    &swift_version,
                    &trust,
                    remote_spm_cfg.as_ref(),
                )
                .await
                {
                    checkouts::SnapshotRestore::Hit { dir, elapsed_ms } => {
                        tried = true;
                        restore_ms += elapsed_ms;
                        snapshot_dir = Some(dir);
                    }
                    checkouts::SnapshotRestore::Miss {
                        warning,
                        elapsed_ms,
                    } => {
                        restore_ms += elapsed_ms;
                        warnings.extend(warning);
                    }
                }
            }
            if snapshot_dir.is_none() && bare_layer_configured {
                tried = true;
                let (hit, ms, warn) = restore_bare(rp).await;
                (bare_hit, restore_ms) = (hit, restore_ms + ms);
                warnings.extend(warn);
            }
        }
        let decision = match snapshot_dir {
            // Hand the verified snapshot to preflight and to the Direct branch as an extra
            // `SourcePackages` root; `dd_dir/SourcePackages` stays untouched for `xcodebuild`.
            Some(ref dir) => {
                let mut opts = preflight_inp.opts.clone();
                opts.cloned_source_packages_dir = Some(dir.clone());
                let inp = super::LocalEnginePreflightInput {
                    opts: &opts,
                    ..*preflight_inp
                };
                let mut d = super::select_local_engine_with_spm_preflight(&inp).await;
                if d.usable_dd_source_packages.is_none() {
                    d.usable_dd_source_packages = Some(dir.clone());
                }
                d
            }
            None => super::select_local_engine_with_spm_preflight(preflight_inp).await,
        };
        // Snapshot checkouts only serve the Direct engine. When preflight still picks
        // `xcodebuild`, give its own resolve the bare `repositories/` as before.
        if let (Some(_), Some(rp)) = (&snapshot_dir, resolved)
            && decision.engine != super::LocalBuildEngine::Direct
            && bare_layer_configured
        {
            let (hit, ms, warn) = restore_bare(rp).await;
            (bare_hit, restore_ms) = (hit, restore_ms + ms);
            warnings.extend(warn);
        }
        let cached = stage_spm_hit || local_ready || snapshot_dir.is_some();
        let (mode, cache_hit) = spm_attribution(
            decision.spm_resolve_ms > 0,
            cached,
            bare_hit,
            stage_spm_hit || local_ready || tried,
        );
        let warning = (!warnings.is_empty()).then(|| warnings.join("; "));
        (decision, cache_hit, mode, restore_ms, warning)
    };

    let cas_branch = async {
        if stage_cas_complete {
            return None;
        }
        let rcfg = worker_direct_cas.cloned()?;
        let scheme_opt = (!preflight_inp.scheme_early.trim().is_empty())
            .then(|| preflight_inp.scheme_early.trim().to_string());
        prewarm_direct_cas_prefetch(
            rcfg,
            preflight_inp.repo_real.to_path_buf(),
            scheme_opt,
            preflight_inp.platform_early,
            preflight_inp.cfg_early.to_string(),
            early_dev_dir.clone(),
            direct_cas_dir,
            None,
            direct_extra_settings,
        )
        .await
        .ok()
    };

    let (
        (engine_decision, spm_cache_hit, spm_mode, spm_cache_restore_ms, spm_cache_warning),
        prewarmed_cas,
        timings,
    ) = overlap_spm_and_cas_stages(spm_branch, cas_branch).await;
    let spm_xcodebuild_ms = engine_decision.spm_resolve_ms;
    let spm_total_ms = spm_cache_restore_ms.saturating_add(spm_xcodebuild_ms);
    let prep = RemoteDirectOverlapPrep {
        engine_decision,
        prewarmed_cas,
        spm_cache_hit,
        spm_mode,
        spm_cache_restore_ms,
        spm_xcodebuild_ms,
        spm_cache_warning,
        spm_total_ms,
        overlap_wall_ms: timings.overlap_wall_ms,
        trust,
        remote_spm_cfg,
        swift_version,
        stage_hydration,
    };
    if prep.spm_mode != "none" {
        eprintln!(
            "xcloom-worker: swiftpm mode={} cache_restore_ms={} xcodebuild_ms={} total_ms={}",
            prep.spm_mode, prep.spm_cache_restore_ms, prep.spm_xcodebuild_ms, prep.spm_total_ms
        );
    }
    prep
}

/// `(spm_mode, spm_cache_hit)` from what the SwiftPM stage did. `cached`: checkouts came from a
/// snapshot, host stage, or verified local copy. `tried`: any cache layer was consulted.
pub(crate) fn spm_attribution(
    xcodebuild_ran: bool,
    cached: bool,
    bare_hit: bool,
    tried: bool,
) -> (&'static str, Option<bool>) {
    let mode = match (xcodebuild_ran, cached, bare_hit) {
        (true, _, true) => "bare_plus_xcodebuild",
        (true, _, false) => "cold_resolve",
        (false, true, _) => "snapshot_hit",
        (false, false, _) => "none",
    };
    (
        mode,
        tried.then_some(!xcodebuild_ran && (cached || bare_hit)),
    )
}

/// True when this host can already supply checkouts for `resolved` without any cache restore:
/// `dd_dir/SourcePackages` is verified for it, or (trusted builds with seeding on) the local
/// `source-packages` store holds a complete snapshot that preflight will seed from.
fn local_checkouts_ready(
    inp: &super::LocalEnginePreflightInput<'_>,
    resolved: &Path,
    xcode_build: &str,
) -> bool {
    let Some(key) = crate::worktree_cache::expected_spm_snapshot_key(Some(resolved), xcode_build)
        .ok()
        .flatten()
    else {
        return false;
    };
    crate::worktree_cache::source_packages_matches_key(inp.dd_dir, &key)
        || (!inp.opts.security().untrusted_source()
            && inp.spm_seed_enabled
            && crate::worktree_cache::is_complete_spm_snapshot(
                &crate::worktree_cache::spm_store_dir(inp.cache_base).join(&key),
            ))
}

#[cfg(test)]
#[path = "remote_spm_cache_tests.rs"]
mod tests;
