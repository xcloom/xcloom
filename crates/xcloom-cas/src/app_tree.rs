//! File-level transfer of a built `.app` bundle over the existing Direct-CAS protocol.
//!
//! The worker hashes every regular file of the bundle, uploads only the files the server does
//! not hold yet as `app-file/<sha256>` blobs (`POST /v1/direct-cas/missing`, then
//! `POST /v1/direct-cas/blobs/batch`), and uploads a tree manifest (relative path, type, mode,
//! size, sha256, symlink target) as one `app-manifest/<key>` blob whose key is derived from the
//! build ID. Files come first, the manifest last, so a manifest on the server means its files
//! were stored.
//!
//! The client fetches the manifest, clones files it already holds from its local Direct-CAS
//! cache (APFS `clonefile(2)`), fetches the rest with `POST /v1/direct-cas/blobs/fetch-batch`,
//! and rebuilds the bundle in a fresh staging directory. Every file is hashed again after it is
//! placed; any missing blob, hash mismatch, invalid manifest, or HTTP error is returned with a
//! [`AppTreeMiss`] reason so the caller can fall back to the `.app.zip` artifact. A partial
//! bundle is never left at the destination.

use crate::direct_remote::{
    direct_cas_bucket_rel_dir, pack_direct_cas_entry, validate_confined_symlink,
    validate_tar_rel_path, verify_unpacked_symlinks_confined, DirectCasHttpStatus,
    DirectCasIntegrity, DirectCasManifestEntry, DirectCasRef, DirectRemoteCasBackend,
    DirectRemoteCasClient,
};
use anyhow::{anyhow, bail, Context, Result};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;
use xcloom_core::cas_entry;

/// Bucket of regular files, keyed by the sha256 of their contents.
pub const APP_FILE_BUCKET: &str = "app-file";
/// Bucket of tree manifests, keyed by [`app_manifest_key`].
pub const APP_MANIFEST_BUCKET: &str = "app-manifest";
/// Manifest schema version.
pub const APP_TREE_FORMAT: u32 = 1;
/// Largest manifest accepted, in bytes.
pub const MAX_APP_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
/// Raw bytes packed per upload round, so a large bundle is not held in memory at once.
const PUSH_ROUND_RAW_BYTES: u64 = 64 * 1024 * 1024;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Tree manifest of one `.app` bundle. Entries are in walk order: a directory comes before
/// anything inside it, and names within a directory are sorted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppTreeManifest {
    pub format: u32,
    /// Bundle directory name, such as `Demo.app`.
    pub app_name: String,
    pub entries: Vec<AppTreeEntry>,
}

/// One entry below the bundle root. Paths are relative, `/`-separated, without `.` or `..`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppTreeEntry {
    Dir {
        path: String,
        mode: u32,
    },
    File {
        path: String,
        mode: u32,
        size: u64,
        sha256: String,
    },
    Symlink {
        path: String,
        target: String,
    },
}

impl AppTreeEntry {
    pub fn path(&self) -> &str {
        match self {
            Self::Dir { path, .. } | Self::File { path, .. } | Self::Symlink { path, .. } => path,
        }
    }
}

/// Bounds a manifest must stay within before anything is fetched or written.
#[derive(Debug, Clone, Copy)]
pub struct AppTreeLimits {
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

/// Why the file-level path was not used. Each value names one cause; auth and server errors are
/// never reported as a cache miss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppTreeMiss {
    /// The server has no manifest for this build (older worker, or its upload failed).
    ManifestMissing,
    /// The server refused the credentials (HTTP 401 or 403).
    AuthDenied,
    /// Any other non-success HTTP status.
    ServerError,
    /// The request did not complete (connect, TLS, timeout, or a cut body).
    Network,
    /// The manifest did not parse or broke a path, size, or mode rule.
    InvalidManifest,
    /// A file the manifest names was not on the server.
    BlobMissing,
    /// A file blob arrived but did not decode or verify (not an `XCB1` frame, such as a proxy's
    /// HTML page; bad Zstd; or an envelope for another key).
    InvalidBlob,
    /// A placed file did not hash to its manifest sha256.
    HashMismatch,
    /// A local filesystem step failed.
    LocalIo,
    /// The Direct-CAS client could not be built from the configured URL.
    Config,
}

impl AppTreeMiss {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ManifestMissing => "manifest_missing",
            Self::AuthDenied => "auth_denied",
            Self::ServerError => "server_error",
            Self::Network => "network",
            Self::InvalidManifest => "invalid_manifest",
            Self::BlobMissing => "blob_missing",
            Self::InvalidBlob => "invalid_blob",
            Self::HashMismatch => "hash_mismatch",
            Self::LocalIo => "local_io",
            Self::Config => "config",
        }
    }

    /// Classify a failed request. In order: an HTTP status or transport error in the chain, a
    /// payload that failed its integrity check, a local I/O error, then `otherwise`. Integrity
    /// comes before I/O because a Zstd decoder reports a non-Zstd body as an `io::Error`.
    pub fn classify(err: &anyhow::Error, otherwise: Self) -> Self {
        for cause in err.chain() {
            if let Some(s) = cause.downcast_ref::<DirectCasHttpStatus>() {
                return if matches!(s.status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                    Self::AuthDenied
                } else {
                    Self::ServerError
                };
            }
            if cause.downcast_ref::<reqwest::Error>().is_some() {
                return Self::Network;
            }
        }
        if err
            .chain()
            .any(|c| c.downcast_ref::<DirectCasIntegrity>().is_some())
        {
            return Self::InvalidBlob;
        }
        if err
            .chain()
            .any(|c| c.downcast_ref::<std::io::Error>().is_some())
        {
            return Self::LocalIo;
        }
        otherwise
    }
}

/// A failed pull with its reason.
#[derive(Debug)]
pub struct AppTreePullError {
    pub miss: AppTreeMiss,
    pub error: anyhow::Error,
}

impl std::fmt::Display for AppTreePullError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {:#}", self.miss.as_str(), self.error)
    }
}

impl std::error::Error for AppTreePullError {}

fn miss(miss: AppTreeMiss) -> impl FnOnce(anyhow::Error) -> AppTreePullError {
    move |error| AppTreePullError { miss, error }
}

fn classified(otherwise: AppTreeMiss) -> impl FnOnce(anyhow::Error) -> AppTreePullError {
    move |error| AppTreePullError {
        miss: AppTreeMiss::classify(&error, otherwise),
        error,
    }
}

/// What a push uploaded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppTreePushReport {
    pub files: usize,
    pub unique_blobs: usize,
    pub uploaded_blobs: usize,
    /// Uncompressed size of the uploaded files (the wire bytes are zstd-compressed).
    pub uploaded_raw_bytes: u64,
    pub ms: u64,
}

/// What a pull read from the local cache and from the network.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppTreePullReport {
    pub files: usize,
    pub unique_blobs: usize,
    pub local_hits: usize,
    pub fetched_blobs: usize,
    /// Uncompressed size of the fetched files.
    pub fetched_raw_bytes: u64,
    pub manifest_ms: u64,
    pub fetch_ms: u64,
    pub materialize_ms: u64,
}

/// Direct-CAS key of the manifest for `build_id`.
pub fn app_manifest_key(build_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-app-tree-v1\0");
    h.update(build_id.as_bytes());
    hex::encode(h.finalize())
}

/// Walk `app_dir` without following symlinks and hash every regular file.
pub fn scan_app_tree(app_dir: &Path) -> Result<AppTreeManifest> {
    let meta =
        fs::symlink_metadata(app_dir).with_context(|| format!("reading {}", app_dir.display()))?;
    if !meta.is_dir() {
        bail!("{} is not a directory", app_dir.display());
    }
    let app_name = app_dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| validate_app_name(n).is_ok())
        .ok_or_else(|| anyhow!("{} is not a valid *.app name", app_dir.display()))?
        .to_string();
    let mut entries = Vec::new();
    let mut files: Vec<(usize, PathBuf)> = Vec::new();
    walk(app_dir, "", &mut entries, &mut files)?;
    let paths: Vec<&Path> = files.iter().map(|(_, p)| p.as_path()).collect();
    let hashes = hash_files_parallel(&paths)?;
    for ((idx, _), digest) in files.iter().zip(hashes) {
        if let AppTreeEntry::File { sha256, .. } = &mut entries[*idx] {
            *sha256 = digest;
        }
    }
    Ok(AppTreeManifest {
        format: APP_TREE_FORMAT,
        app_name,
        entries,
    })
}

fn walk(
    dir: &Path,
    rel: &str,
    entries: &mut Vec<AppTreeEntry>,
    files: &mut Vec<(usize, PathBuf)>,
) -> Result<()> {
    let mut names = Vec::new();
    for item in fs::read_dir(dir).with_context(|| format!("listing {}", dir.display()))? {
        let item = item?;
        let name = item
            .file_name()
            .into_string()
            .map_err(|n| anyhow!("non-UTF-8 name {n:?} in {}", dir.display()))?;
        names.push(name);
    }
    names.sort();
    for name in names {
        let path = dir.join(&name);
        let child = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&path)?
                .into_os_string()
                .into_string()
                .map_err(|t| anyhow!("non-UTF-8 symlink target {t:?} at {child}"))?;
            validate_confined_symlink(&child, &target)?;
            entries.push(AppTreeEntry::Symlink {
                path: child,
                target,
            });
        } else if ft.is_dir() {
            entries.push(AppTreeEntry::Dir {
                path: child.clone(),
                mode: unix_mode(&meta),
            });
            walk(&path, &child, entries, files)?;
        } else if ft.is_file() {
            files.push((entries.len(), path));
            entries.push(AppTreeEntry::File {
                path: child,
                mode: unix_mode(&meta),
                size: meta.len(),
                sha256: String::new(),
            });
        } else {
            bail!("{child} is neither a file, a directory, nor a symlink");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn unix_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn unix_mode(meta: &fs::Metadata) -> u32 {
    if meta.is_dir() {
        0o755
    } else {
        0o644
    }
}

/// Sha256 of each file, hashed on up to 8 threads.
fn hash_files_parallel(paths: &[&Path]) -> Result<Vec<String>> {
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, 8)
        .min(paths.len().max(1));
    let next = AtomicUsize::new(0);
    let mut done: Vec<(usize, Result<String>)> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut out = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(path) = paths.get(i) else { break };
                        out.push((i, sha256_file(path)));
                    }
                    out
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap_or_default())
            .collect()
    });
    if done.len() != paths.len() {
        bail!("a hashing thread panicked");
    }
    done.sort_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, r)| r).collect()
}

pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Fail when `path` no longer hashes to `key`, the sha256 the scan recorded. Checked before and
/// after packing, so a file that changed after the scan never lands under the wrong key.
fn ensure_unchanged(key: &str, path: &Path) -> Result<()> {
    let now = sha256_file(path)?;
    if now != key {
        bail!(
            "{} changed after it was scanned (sha256 {key}, now {now}); not uploading it",
            path.display()
        );
    }
    Ok(())
}

fn validate_app_name(name: &str) -> Result<()> {
    if name.len() > 255
        || name.len() <= ".app".len()
        || !name.ends_with(".app")
        || name.starts_with('.')
        || name.contains(['/', '\\', '\0'])
    {
        bail!("invalid app bundle name '{name}'");
    }
    Ok(())
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Check every rule a manifest must meet before it is used: format, bundle name, entry count,
/// normalized unique paths whose parents are directories listed earlier, modes within `0o777`,
/// sha256 keys, per-file and total size caps, and symlink targets that stay inside the bundle.
pub fn validate_app_tree(m: &AppTreeManifest, limits: &AppTreeLimits) -> Result<()> {
    if m.format != APP_TREE_FORMAT {
        bail!("unsupported app tree manifest format {}", m.format);
    }
    validate_app_name(&m.app_name)?;
    if m.entries.len() > limits.max_entries {
        bail!(
            "app tree manifest has {} entries (limit {})",
            m.entries.len(),
            limits.max_entries
        );
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut dirs: BTreeSet<&str> = BTreeSet::new();
    let mut total = 0u64;
    for e in &m.entries {
        let path = e.path();
        if validate_tar_rel_path(path)? != path {
            bail!("app tree path '{path}' is not in normal form");
        }
        if !seen.insert(path) {
            bail!("app tree path '{path}' appears twice");
        }
        if let Some((parent, _)) = path.rsplit_once('/')
            && !dirs.contains(parent)
        {
            bail!("app tree path '{path}' is not below a directory listed before it");
        }
        match e {
            AppTreeEntry::Dir { mode, .. } => {
                if *mode > 0o777 {
                    bail!("app tree directory '{path}' has mode {mode:o}");
                }
                dirs.insert(path);
            }
            AppTreeEntry::File {
                mode, size, sha256, ..
            } => {
                if *mode > 0o777 {
                    bail!("app tree file '{path}' has mode {mode:o}");
                }
                if !is_sha256_hex(sha256) {
                    bail!("app tree file '{path}' has an invalid sha256");
                }
                if *size > limits.max_file_bytes {
                    bail!(
                        "app tree file '{path}' is {size} bytes (limit {})",
                        limits.max_file_bytes
                    );
                }
                total = total.saturating_add(*size);
                if total > limits.max_total_bytes {
                    bail!(
                        "app tree files exceed {} bytes in total",
                        limits.max_total_bytes
                    );
                }
            }
            AppTreeEntry::Symlink { target, .. } => {
                validate_confined_symlink(path, target)?;
            }
        }
    }
    Ok(())
}

/// Unique file blobs of a manifest: sha256 to size.
fn unique_blobs(m: &AppTreeManifest) -> BTreeMap<&str, u64> {
    m.entries
        .iter()
        .filter_map(|e| match e {
            AppTreeEntry::File { sha256, size, .. } => Some((sha256.as_str(), *size)),
            _ => None,
        })
        .collect()
}

fn file_count(m: &AppTreeManifest) -> usize {
    m.entries
        .iter()
        .filter(|e| matches!(e, AppTreeEntry::File { .. }))
        .count()
}

/// Path of a blob's entry in a local Direct-CAS root.
pub fn local_blob_path(cas_dir: &Path, bucket: &str, key: &str) -> PathBuf {
    cas_dir.join(direct_cas_bucket_rel_dir(bucket)).join(key)
}

/// Removes a scratch path when dropped.
struct Scratch(PathBuf);

impl Scratch {
    /// Keep the path: nothing is removed on drop.
    fn disarm(mut self) {
        self.0 = PathBuf::new();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        match fs::symlink_metadata(&self.0) {
            Ok(m) if m.is_dir() => {
                if fs::remove_dir_all(&self.0).is_err() {
                    // A bundle may hold read-only directories; open them up and retry.
                    make_dirs_writable(&self.0);
                    let _ = fs::remove_dir_all(&self.0);
                }
            }
            Ok(_) => {
                let _ = fs::remove_file(&self.0);
            }
            Err(_) => {}
        }
    }
}

/// Give the owner `rwx` on `dir` and every directory below it, without following symlinks.
fn make_dirs_writable(dir: &Path) {
    let _ = set_mode(dir, 0o700);
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            make_dirs_writable(&e.path());
        }
    }
}

fn scratch_name(prefix: &str) -> String {
    format!(
        "{prefix}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

impl DirectRemoteCasClient {
    /// Send HTTP requests through `http` (for example a client whose connection to the same
    /// control plane is already open). Other backends ignore it.
    pub fn with_http_client(mut self, http: reqwest::Client) -> Self {
        if let DirectRemoteCasBackend::Http { http: own } = &mut self.backend {
            *own = http;
        }
        self
    }

    /// Upload the files of `app_dir` the server does not hold, then its manifest under
    /// [`app_manifest_key`]`(build_id)`. `scratch_dir` holds the manifest file while it uploads.
    pub async fn push_app_tree(
        &self,
        app_dir: &Path,
        build_id: &str,
        scratch_dir: &Path,
    ) -> Result<AppTreePushReport> {
        if self.config.read_only {
            bail!("refusing to push an app tree with a read-only Direct-CAS config");
        }
        let started = Instant::now();
        let dir = app_dir.to_path_buf();
        let manifest = tokio::task::spawn_blocking(move || scan_app_tree(&dir))
            .await
            .context("joining app tree scan")??;

        // First path of each unique blob, so identical files upload once.
        let mut sources: BTreeMap<String, (PathBuf, u64)> = BTreeMap::new();
        for e in &manifest.entries {
            if let AppTreeEntry::File {
                path, size, sha256, ..
            } = e
            {
                sources
                    .entry(sha256.clone())
                    .or_insert_with(|| (app_dir.join(path), *size));
            }
        }
        let refs: Vec<DirectCasRef> = sources
            .keys()
            .map(|k| DirectCasRef {
                bucket: APP_FILE_BUCKET.to_string(),
                key: k.clone(),
            })
            .collect();
        let missing = self.check_missing(&refs).await?;

        let mut report = AppTreePushReport {
            files: file_count(&manifest),
            unique_blobs: sources.len(),
            ..Default::default()
        };
        let mut round: Vec<(String, PathBuf)> = Vec::new();
        let mut round_bytes = 0u64;
        for r in missing {
            let Some((path, size)) = sources.get(&r.key) else {
                continue;
            };
            report.uploaded_blobs += 1;
            report.uploaded_raw_bytes += size;
            round.push((r.key, path.clone()));
            round_bytes += size;
            if round_bytes >= PUSH_ROUND_RAW_BYTES {
                self.push_file_blobs(std::mem::take(&mut round)).await?;
                round_bytes = 0;
            }
        }
        self.push_file_blobs(round).await?;

        let key = app_manifest_key(build_id);
        fs::create_dir_all(scratch_dir)?;
        let manifest_file = Scratch(scratch_dir.join(scratch_name(".app-manifest")));
        fs::write(&manifest_file.0, serde_json::to_vec(&manifest)?)?;
        self.push_blob(APP_MANIFEST_BUCKET, &key, &manifest_file.0)
            .await
            .context("uploading app tree manifest")?;
        report.ms = started.elapsed().as_millis() as u64;
        Ok(report)
    }

    async fn push_file_blobs(&self, round: Vec<(String, PathBuf)>) -> Result<()> {
        if round.is_empty() {
            return Ok(());
        }
        match &self.backend {
            DirectRemoteCasBackend::Http { http } => {
                let level = self.config.zstd_level;
                let packed = tokio::task::spawn_blocking(move || {
                    round
                        .into_iter()
                        .map(|(key, path)| {
                            ensure_unchanged(&key, &path)?;
                            let (wire, wire_sha) =
                                pack_direct_cas_entry(APP_FILE_BUCKET, &key, &path, level)?;
                            ensure_unchanged(&key, &path)?;
                            Ok((APP_FILE_BUCKET.to_string(), key, wire, wire_sha))
                        })
                        .collect::<Result<Vec<_>>>()
                })
                .await
                .context("joining app file pack")??;
                let mut meta = BTreeMap::new();
                self.push_prepacked_blobs_http_batched(http, packed, &mut meta)
                    .await
            }
            _ => {
                for (key, path) in round {
                    ensure_unchanged(&key, &path)?;
                    self.push_blob(APP_FILE_BUCKET, &key, &path).await?;
                    ensure_unchanged(&key, &path)?;
                }
                Ok(())
            }
        }
    }

    /// Rebuild the `.app` of `build_id` as `dest_parent/<app_name>` from the server manifest,
    /// reusing blobs already in `cas_dir` and fetching the rest into it.
    pub async fn pull_app_tree(
        &self,
        build_id: &str,
        cas_dir: &Path,
        dest_parent: &Path,
        limits: AppTreeLimits,
    ) -> std::result::Result<(PathBuf, AppTreePullReport), AppTreePullError> {
        let started = Instant::now();
        fs::create_dir_all(cas_dir)
            .map_err(anyhow::Error::from)
            .map_err(miss(AppTreeMiss::LocalIo))?;
        // Keep the cache collector away from the entries while they are cloned.
        let _gate = cas_entry::gate::shared(cas_dir);

        let manifest = self.fetch_app_manifest(build_id, cas_dir).await?;
        validate_app_tree(&manifest, &limits).map_err(miss(AppTreeMiss::InvalidManifest))?;
        let blobs = unique_blobs(&manifest);
        let mut report = AppTreePullReport {
            files: file_count(&manifest),
            unique_blobs: blobs.len(),
            manifest_ms: started.elapsed().as_millis() as u64,
            ..Default::default()
        };

        let fetch_start = Instant::now();
        let mut to_fetch: Vec<(String, u64)> = Vec::new();
        for (key, size) in &blobs {
            let entry = local_blob_path(cas_dir, APP_FILE_BUCKET, key);
            if cas_entry::check(&entry) == cas_entry::EntryState::Valid {
                cas_entry::note_hit(&entry);
                report.local_hits += 1;
            } else {
                to_fetch.push((key.to_string(), *size));
            }
        }
        self.fetch_file_blobs(&to_fetch, cas_dir).await?;
        for (key, size) in &to_fetch {
            let entry = local_blob_path(cas_dir, APP_FILE_BUCKET, key);
            if cas_entry::check(&entry) != cas_entry::EntryState::Valid {
                return Err(AppTreePullError {
                    miss: AppTreeMiss::BlobMissing,
                    error: anyhow!("blob {APP_FILE_BUCKET}/{key} is not on the server"),
                });
            }
            report.fetched_blobs += 1;
            report.fetched_raw_bytes += size;
        }
        report.fetch_ms = fetch_start.elapsed().as_millis() as u64;

        let mat_start = Instant::now();
        let cas = cas_dir.to_path_buf();
        let dest = dest_parent.to_path_buf();
        let app = tokio::task::spawn_blocking(move || materialize_app_tree(&manifest, &cas, &dest))
            .await
            .map_err(|e| AppTreePullError {
                miss: AppTreeMiss::LocalIo,
                error: anyhow!("joining app tree materialize: {e}"),
            })??;
        report.materialize_ms = mat_start.elapsed().as_millis() as u64;
        Ok((app, report))
    }

    async fn fetch_app_manifest(
        &self,
        build_id: &str,
        cas_dir: &Path,
    ) -> std::result::Result<AppTreeManifest, AppTreePullError> {
        // Always read the manifest from the server, never from a cached copy.
        let tmp = Scratch(cas_dir.join(scratch_name(".app-manifest-tmp")));
        let key = app_manifest_key(build_id);
        let found = self
            .pull_blob(APP_MANIFEST_BUCKET, &key, None, &tmp.0)
            .await
            .map_err(classified(AppTreeMiss::InvalidManifest))
            .map_err(|mut e| {
                // The manifest is a blob too; a payload that fails its check is a bad manifest.
                if e.miss == AppTreeMiss::InvalidBlob {
                    e.miss = AppTreeMiss::InvalidManifest;
                }
                e
            })?;
        if !found {
            return Err(AppTreePullError {
                miss: AppTreeMiss::ManifestMissing,
                error: anyhow!("no app tree manifest for build {build_id}"),
            });
        }
        let path = local_blob_path(&tmp.0, APP_MANIFEST_BUCKET, &key);
        let len = fs::metadata(&path)
            .map_err(anyhow::Error::from)
            .map_err(miss(AppTreeMiss::LocalIo))?
            .len();
        if len > MAX_APP_MANIFEST_BYTES {
            return Err(AppTreePullError {
                miss: AppTreeMiss::InvalidManifest,
                error: anyhow!("app tree manifest is {len} bytes (limit {MAX_APP_MANIFEST_BYTES})"),
            });
        }
        let raw = fs::read(&path)
            .map_err(anyhow::Error::from)
            .map_err(miss(AppTreeMiss::LocalIo))?;
        serde_json::from_slice(&raw)
            .map_err(anyhow::Error::from)
            .map_err(miss(AppTreeMiss::InvalidManifest))
    }

    async fn fetch_file_blobs(
        &self,
        to_fetch: &[(String, u64)],
        cas_dir: &Path,
    ) -> std::result::Result<(), AppTreePullError> {
        if to_fetch.is_empty() {
            return Ok(());
        }
        match &self.backend {
            DirectRemoteCasBackend::Http { http } => {
                let wanted = to_fetch
                    .iter()
                    .map(|(key, size)| {
                        (
                            DirectCasManifestEntry {
                                bucket: APP_FILE_BUCKET.to_string(),
                                key: key.clone(),
                                size_bytes: *size,
                                blob_sha256: None,
                            },
                            cas_dir.to_path_buf(),
                        )
                    })
                    .collect();
                self.prefetch_entries_http_batched(http, wanted)
                    .await
                    .map(|_| ())
                    .map_err(classified(AppTreeMiss::InvalidBlob))
            }
            _ => {
                for (key, _) in to_fetch {
                    self.pull_blob(APP_FILE_BUCKET, key, None, cas_dir)
                        .await
                        .map_err(classified(AppTreeMiss::InvalidBlob))?;
                }
                Ok(())
            }
        }
    }
}

/// Build `dest_parent/<app_name>` from `m` (already validated) and blobs in `cas_dir`.
///
/// Everything is written into a new staging directory under `dest_parent`: directories, then
/// files (cloned from the cache and hashed again), then symlinks, whose resolved targets are
/// checked to stay inside the bundle. Only a complete, verified bundle replaces the destination.
/// A file whose cache entry does not hash to its key has that entry removed, so the next pull
/// fetches it again.
pub fn materialize_app_tree(
    m: &AppTreeManifest,
    cas_dir: &Path,
    dest_parent: &Path,
) -> std::result::Result<PathBuf, AppTreePullError> {
    let io = miss(AppTreeMiss::LocalIo);
    if fs::symlink_metadata(dest_parent).is_ok_and(|md| md.file_type().is_symlink()) {
        return Err(io(anyhow!(
            "refusing symlinked destination '{}'",
            dest_parent.display()
        )));
    }
    fs::create_dir_all(dest_parent)
        .with_context(|| format!("creating {}", dest_parent.display()))
        .map_err(miss(AppTreeMiss::LocalIo))?;
    let stage = Scratch(dest_parent.join(scratch_name(".xcloom-app-stage")));
    fs::create_dir(&stage.0)
        .with_context(|| format!("creating {}", stage.0.display()))
        .map_err(miss(AppTreeMiss::LocalIo))?;
    let root = stage.0.join(&m.app_name);
    fs::create_dir(&root)
        .map_err(anyhow::Error::from)
        .map_err(miss(AppTreeMiss::LocalIo))?;

    let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    let mut links: Vec<(String, String)> = Vec::new();
    for e in &m.entries {
        match e {
            AppTreeEntry::Dir { path, mode } => {
                let dst = root.join(path);
                fs::create_dir(&dst)
                    .with_context(|| format!("creating {path}"))
                    .map_err(miss(AppTreeMiss::LocalIo))?;
                dir_modes.push((dst, *mode));
            }
            AppTreeEntry::File {
                path, mode, sha256, ..
            } => {
                let src = local_blob_path(cas_dir, APP_FILE_BUCKET, sha256);
                if !fs::symlink_metadata(&src).is_ok_and(|md| md.is_file()) {
                    let _ = cas_entry::quarantine(&src, "app file entry is not a regular file");
                    return Err(AppTreePullError {
                        miss: AppTreeMiss::HashMismatch,
                        error: anyhow!("{path}: cache entry {sha256} is not a regular file"),
                    });
                }
                let dst = root.join(path);
                place_file(&src, &dst)
                    .with_context(|| format!("placing {path}"))
                    .map_err(miss(AppTreeMiss::LocalIo))?;
                let got = sha256_file(&dst).map_err(miss(AppTreeMiss::LocalIo))?;
                if got != *sha256 {
                    let _ = cas_entry::quarantine(&src, "app file hash mismatch");
                    return Err(AppTreePullError {
                        miss: AppTreeMiss::HashMismatch,
                        error: anyhow!("{path}: expected sha256 {sha256}, got {got}"),
                    });
                }
                set_mode(&dst, *mode).map_err(miss(AppTreeMiss::LocalIo))?;
            }
            AppTreeEntry::Symlink { path, target } => links.push((path.clone(), target.clone())),
        }
    }
    for (path, target) in &links {
        make_symlink(target, &root.join(path))
            .with_context(|| format!("linking {path}"))
            .map_err(miss(AppTreeMiss::LocalIo))?;
    }
    verify_unpacked_symlinks_confined(&root, &links).map_err(miss(AppTreeMiss::InvalidManifest))?;
    // Deepest first, so a read-only directory never blocks a write below it.
    for (dir, mode) in dir_modes.iter().rev() {
        set_mode(dir, *mode).map_err(miss(AppTreeMiss::LocalIo))?;
    }

    let final_path = dest_parent.join(&m.app_name);
    replace_with(&root, &final_path, dest_parent).map_err(miss(AppTreeMiss::LocalIo))?;
    Ok(final_path)
}

/// Clone (or copy) `src` to a new file `dst`. The copy fallback opens `dst` with `create_new`,
/// so a name that collides on a case- or normalization-insensitive volume fails instead of
/// overwriting a file already placed and verified.
fn place_file(src: &Path, dst: &Path) -> Result<()> {
    if !xcloom_core::fs_clone::try_apfs_clonefile_strict(src, dst)? {
        let mut from = fs::File::open(src)?;
        let mut to = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dst)?;
        std::io::copy(&mut from, &mut to)?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("setting mode of {}", path.display()))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn make_symlink(target: &str, link: &Path) -> Result<()> {
    std::os::unix::fs::symlink(target, link)?;
    Ok(())
}

#[cfg(not(unix))]
fn make_symlink(_target: &str, link: &Path) -> Result<()> {
    bail!("symlink {} needs a unix host", link.display())
}

/// Move `staged` to `final_path`, moving an existing bundle there aside and deleting it.
fn replace_with(staged: &Path, final_path: &Path, dest_parent: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(final_path) {
        if md.file_type().is_symlink() {
            bail!("refusing to replace symlink '{}'", final_path.display());
        }
        let aside = Scratch(dest_parent.join(scratch_name(".xcloom-app-old")));
        fs::rename(final_path, &aside.0)
            .with_context(|| format!("moving aside {}", final_path.display()))?;
        if let Err(e) = fs::rename(staged, final_path) {
            // Put the previous bundle back rather than leave nothing at the destination.
            if fs::rename(&aside.0, final_path).is_ok() {
                aside.disarm();
            }
            return Err(e).with_context(|| format!("publishing {}", final_path.display()));
        }
        return Ok(());
    }
    fs::rename(staged, final_path).with_context(|| format!("publishing {}", final_path.display()))
}

#[cfg(test)]
#[path = "app_tree_tests.rs"]
mod tests;
