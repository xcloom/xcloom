//! Resolved SwiftPM checkout snapshots (`checkouts-v1`) for the remote SwiftPM cache.
//!
//! A snapshot holds the git-less checkout of every remote source-control pin in
//! `Package.resolved`, a sanitized `workspace-state.json`, and `xcloom-checkouts-manifest.json`
//! (format, `Package.resolved` SHA-256, and each pin's identity, revision and checkout
//! directory). Restoring one lets a fresh VM skip `xcodebuild -resolvePackageDependencies` when
//! `Package.resolved` is unchanged.
//!
//! Security boundaries, on top of the trust namespaces of the parent module:
//! - Archives never contain `.git` entries, `.gitmodules`, symlinks, hardlinks, special files,
//!   absolute paths, or `..`. Packing drops `.git` and `.gitmodules`, writes relative symlinks
//!   that stay inside their package out as regular copies, leaves out (and lists in the
//!   manifest) directory links that point at their own ancestor, and refuses the snapshot when a
//!   link is absolute, dangling, or leaves the package, when a file is hardlinked or special, or
//!   when `artifacts/` holds binary targets.
//! - Extraction rejects any such entry, enforces entry, byte, and ratio limits, stages into a
//!   private `0700` directory created by `mkdir` (never reusing an existing path) with files
//!   created `O_CREAT | O_EXCL | O_NOFOLLOW`, and publishes by rename only after every pin of the
//!   build's own `Package.resolved` is present at its pinned revision.
//! - Restored checkouts live in `<dd>/SourcePackages.xcloom-checkouts`, outside the
//!   `SourcePackages/` directory that `xcodebuild` owns, so an `xcodebuild` fallback never sees
//!   git-less checkouts.

use super::{
    ensure_no_symlink_components, fetch_remote_spm_archive_for, regular_tar_header,
    sha256_file_bounded, upload_remote_spm_archive_for, write_zstd_tar_atomic,
    BareSpmArchiveLimits, BareSpmCacheKey, BareSpmRestoreOutcome, BareSpmSaveOutcome,
    BoundedStreamReader, CleanupGuard, PackOutcome, PackedBareRepos, RemoteArchiveFetch,
    RemoteSpmCacheConfig, SpmCacheTrustLevel, SpmPresignArtifact, STAGE_SEQ, ZSTD_MAGIC,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

/// Archive format tag, also encoded into the remote key's Swift version segment.
pub const CHECKOUTS_SNAPSHOT_FORMAT: &str = "checkouts-v1";
/// Toolchain-independent `spm-v2` snapshot format tag.
pub const CHECKOUTS_V2_FORMAT: &str = "spm-v2";
/// Directory under the build's derived data that holds a restored snapshot.
pub const CHECKOUTS_SNAPSHOT_DIR: &str = "SourcePackages.xcloom-checkouts";
const MANIFEST_FILE: &str = "xcloom-checkouts-manifest.json";
const STATE_FILE: &str = "workspace-state.json";
const KEY_MARKER: &str = ".xcloom-checkouts-key";
const MAX_METADATA_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SYMLINK_DEPTH: usize = 8;
const MAX_SEGMENT_BYTES: usize = 255;

/// One pinned package recorded in a snapshot manifest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct SnapshotPin {
    identity: String,
    revision: String,
    subpath: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotManifest {
    format: String,
    package_resolved_sha256: String,
    /// Toolchain-independent 64-hex normalized pins digest (`spm-v2`), when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pins_digest: Option<String>,
    pins: Vec<SnapshotPin>,
    /// Directory symlinks that point at one of their own ancestors (a cycle such as GRDB's
    /// `Tests/CustomSQLite/GRDB -> ../..`). They cannot be written out as copies, so they are
    /// left out of the snapshot and listed here.
    #[serde(default)]
    omitted_links: Vec<String>,
}

/// Result of packing a checkouts snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckoutsPack {
    Packed(PackedBareRepos),
    /// The checkouts cannot be represented safely; the reason says why.
    Unsupported(String),
}

/// Counts from a verified snapshot extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckoutsRestoreStats {
    pub package_count: usize,
    pub file_count: usize,
}

/// Key of the checkouts snapshot for `key`. The remote presign API keys objects by
/// `(sha, xcode_build, swift_version, namespace)`, so the format is carried in the Swift version
/// segment (`<swift>.checkouts-v1`, at most 32 bytes) and never collides with the bare archive.
pub fn checkouts_snapshot_key(key: &BareSpmCacheKey) -> BareSpmCacheKey {
    let seg = format!("{}.{CHECKOUTS_SNAPSHOT_FORMAT}", key.swift_version);
    let swift_version = if seg.len() <= 32 {
        seg
    } else {
        let digest = hex::encode(Sha256::digest(key.swift_version.as_bytes()));
        format!("h{}.{CHECKOUTS_SNAPSHOT_FORMAT}", &digest[..18])
    };
    BareSpmCacheKey {
        swift_version,
        ..key.clone()
    }
}

/// Contents of the local reuse marker written into a restored snapshot directory.
/// When `key.pins_digest` is present, uses the toolchain-independent `spm-v2` marker so an
/// Xcode upgrade does not invalidate unchanged source checkouts.
pub fn checkouts_snapshot_marker(key: &BareSpmCacheKey, trust: &SpmCacheTrustLevel) -> String {
    if let Some(ref digest) = key.pins_digest {
        format!("{CHECKOUTS_V2_FORMAT}|{}|{digest}", trust.label())
    } else {
        format!(
            "{CHECKOUTS_SNAPSHOT_FORMAT}|{}|{}|{}|{}",
            trust.label(),
            key.package_resolved_sha256,
            key.xcode_build,
            key.swift_version
        )
    }
}

/// True when `dir` is a real directory holding a published snapshot whose marker equals `marker`.
pub fn local_checkouts_snapshot_matches(dir: &Path, marker: &str) -> bool {
    let is_real_dir =
        |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
    is_real_dir(dir)
        && is_real_dir(&dir.join("checkouts"))
        && read_bounded(&dir.join(KEY_MARKER), 4096)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .is_some_and(|s| s.trim() == marker)
}

fn dir_tree_is_clean_checkout(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for ent in rd {
        let Ok(ent) = ent else { return false };
        let name = ent.file_name();
        if let Some(s) = name.to_str()
            && (s.eq_ignore_ascii_case(".git") || s.eq_ignore_ascii_case(".gitmodules"))
        {
            return false;
        }
        let p = ent.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        if meta.is_dir() && !dir_tree_is_clean_checkout(&p) {
            return false;
        }
    }
    true
}

/// Reused-VM-safe verification of a pre-existing `<dd>/SourcePackages.xcloom-checkouts`:
/// checks the marker AND verifies `workspace-state.json`, every pinned revision, exact-case
/// checkout directories, `Package.swift`, and zero symlinks or `.git` dirs (`O_NOFOLLOW` hygiene).
pub fn local_checkouts_snapshot_verified(dir: &Path, marker: &str, resolved_path: &Path) -> bool {
    if !local_checkouts_snapshot_matches(dir, marker) {
        return false;
    }
    let Ok((_sha, _pins_digest, pins)) = read_build_pins(resolved_path) else {
        return false;
    };
    if pins.is_empty() {
        return false;
    }
    let Ok(state_raw) = read_bounded(&dir.join(STATE_FILE), MAX_METADATA_BYTES) else {
        return false;
    };
    let Ok((_state, state_pins)) = sanitize_workspace_state(&state_raw, &pins) else {
        return false;
    };
    let checkouts = dir.join("checkouts");
    let expected: BTreeSet<&str> = state_pins.iter().map(|p| p.subpath.as_str()).collect();
    let mut present = BTreeSet::new();
    let Ok(rd) = fs::read_dir(&checkouts) else {
        return false;
    };
    for ent in rd {
        let Ok(ent) = ent else { return false };
        present.insert(ent.file_name().to_string_lossy().into_owned());
    }
    if present.len() != expected.len() || !present.iter().all(|p| expected.contains(p.as_str())) {
        return false;
    }
    for pin in &state_pins {
        let pkg_dir = checkouts.join(&pin.subpath);
        let dir_ok =
            fs::symlink_metadata(&pkg_dir).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
        let manifest_ok = fs::symlink_metadata(pkg_dir.join("Package.swift"))
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink());
        if !dir_ok || !manifest_ok || !dir_tree_is_clean_checkout(&pkg_dir) {
            return false;
        }
    }
    true
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("reading {}", path.display()))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > max {
        bail!(
            "{} is not a regular file of at most {max} bytes",
            path.display()
        );
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    (&mut file).take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        bail!("{} grew past {max} bytes while reading", path.display());
    }
    Ok(buf)
}

/// SHA-256, normalized `spm-v2` pins digest, and remote pins (`identity -> revision`) of the
/// build's `Package.resolved`.
fn read_build_pins(
    resolved_path: &Path,
) -> Result<(String, Option<String>, BTreeMap<String, String>)> {
    let bytes = read_bounded(resolved_path, MAX_METADATA_BYTES)?;
    let sha = hex::encode(Sha256::digest(&bytes));
    let pins_digest = xcloom_cas::compute_package_resolved_pins_digest(&bytes)
        .ok()
        .flatten();
    let mut pins = BTreeMap::new();
    for pin in xcloom_cas::parse_package_resolved_pins(&bytes)? {
        let rev = pin.revision.to_ascii_lowercase();
        if let Some(prev) = pins.insert(pin.identity.clone(), rev.clone())
            && prev != rev
        {
            bail!("Package.resolved pins '{}' at two revisions", pin.identity);
        }
    }
    Ok((sha, pins_digest, pins))
}

/// `.git` or `.gitmodules` in any letter case (APFS is case-insensitive by default).
fn is_git_metadata_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case(".gitmodules")
}

/// Strict scp-style `[user@]host:path`: no password, no `file:`/`ext::` transports, no option
/// strings, a dotted host name, and a relative path without `..`, `:` or `@`.
fn is_scp_location(s: &str) -> bool {
    let Some((user_host, path)) = s.split_once(':') else {
        return false;
    };
    let path_ok = !path.is_empty()
        && !path.starts_with('/')
        && !path.contains([':', '@'])
        && !path.split('/').any(|seg| seg == "..");
    let (user, host) = match user_host.split_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, user_host),
    };
    let user_ok = user.is_none_or(|u| {
        !u.is_empty()
            && !u.starts_with('-')
            && u.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    });
    let host_ok = host.contains('.')
        && !host.starts_with(['-', '.'])
        && !host.ends_with(['-', '.'])
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    path_ok && user_ok && host_ok
}

/// Strip credentials from a package location and reject anything that is not a plain URL or
/// scp-style `user@host:path`.
fn sanitize_location(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 2048 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if s.contains("://") {
        let mut url = reqwest::Url::parse(s).ok()?;
        if !matches!(url.scheme(), "https" | "http" | "ssh" | "git") {
            return None;
        }
        url.set_username("").ok()?;
        url.set_password(None).ok()?;
        return Some(url.to_string());
    }
    is_scp_location(s).then(|| s.to_string())
}

fn plain_string(v: &Value, max: usize) -> Option<String> {
    v.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control))
        .map(String::from)
}

/// Rebuild `workspace-state.json` from an allowlist of fields for exactly the pins in
/// `pins`. Every pin must be a `remoteSourceControl` checkout at its pinned revision in a
/// distinct, valid checkout directory; binary artifacts are refused. Other dependencies (local
/// packages) are dropped. Returns the sanitized document and the manifest pins.
fn sanitize_workspace_state(
    raw: &[u8],
    pins: &BTreeMap<String, String>,
) -> std::result::Result<(Value, Vec<SnapshotPin>), String> {
    let root: Value = serde_json::from_slice(raw).map_err(|e| format!("{STATE_FILE}: {e}"))?;
    let version = root["version"]
        .as_u64()
        .ok_or_else(|| format!("{STATE_FILE} has no integer version"))?;
    let object = &root["object"];
    if object["artifacts"]
        .as_array()
        .is_some_and(|a| !a.is_empty())
    {
        return Err("binary target artifacts are not part of checkouts snapshots".into());
    }
    let deps = object["dependencies"]
        .as_array()
        .ok_or_else(|| format!("{STATE_FILE} has no dependencies array"))?;
    let mut out_deps = Vec::new();
    let mut out_pins = Vec::new();
    let mut subpaths = BTreeSet::new();
    let mut seen_identities = BTreeSet::new();
    for dep in deps {
        let pref = &dep["packageRef"];
        let Some(identity) = plain_string(&pref["identity"], 256).map(|s| s.to_ascii_lowercase())
        else {
            return Err(format!("{STATE_FILE} dependency without identity"));
        };
        let Some(pinned_rev) = pins.get(&identity) else {
            continue;
        };
        if !seen_identities.insert(identity.clone()) {
            return Err(format!("{STATE_FILE} lists package '{identity}' twice"));
        }
        if pref["kind"].as_str() != Some("remoteSourceControl")
            || dep["state"]["name"].as_str() != Some("sourceControlCheckout")
        {
            return Err(format!(
                "package '{identity}' is not a remote source-control checkout"
            ));
        }
        let checkout = &dep["state"]["checkoutState"];
        let revision = plain_string(&checkout["revision"], 128)
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if &revision != pinned_rev {
            return Err(format!(
                "package '{identity}' is checked out at '{revision}', Package.resolved pins '{pinned_rev}'"
            ));
        }
        let subpath = plain_string(&dep["subpath"], 160).unwrap_or_default();
        // Case-folded so two directories that alias on APFS cannot both claim a pin.
        if !xcloom_cas::is_valid_bare_repo_dir_name(&subpath)
            || !subpaths.insert(subpath.to_ascii_lowercase())
        {
            return Err(format!(
                "package '{identity}' has an invalid checkout directory"
            ));
        }
        let location = pref["location"]
            .as_str()
            .and_then(sanitize_location)
            .ok_or_else(|| format!("package '{identity}' has an unsupported location"))?;
        let mut checkout_out = json!({ "revision": revision });
        for field in ["version", "branch"] {
            if let Some(v) = plain_string(&checkout[field], 256) {
                checkout_out[field] = json!(v);
            }
        }
        out_deps.push(json!({
            "basedOn": null,
            "packageRef": {
                "identity": identity,
                "kind": "remoteSourceControl",
                "location": location,
                "name": plain_string(&pref["name"], 256).unwrap_or_else(|| identity.clone()),
            },
            "state": { "checkoutState": checkout_out, "name": "sourceControlCheckout" },
            "subpath": subpath,
        }));
        out_pins.push(SnapshotPin {
            identity,
            revision,
            subpath,
        });
    }
    let covered: BTreeSet<&str> = out_pins.iter().map(|p| p.identity.as_str()).collect();
    if let Some(missing) = pins.keys().find(|k| !covered.contains(k.as_str())) {
        return Err(format!(
            "pinned package '{missing}' has no source-control checkout in {STATE_FILE}"
        ));
    }
    out_pins.sort();
    let state = json!({
        "object": { "artifacts": [], "dependencies": out_deps, "prebuilts": [] },
        "version": version,
    });
    Ok((state, out_pins))
}

enum PackItem {
    Dir(String),
    File {
        src: PathBuf,
        rel: String,
        mode: u32,
        size: u64,
    },
}

/// Collects one package's files, dropping git metadata and writing confined symlinks out as
/// copies. Errors are reasons the package cannot be snapshotted.
struct CheckoutWalk<'a> {
    pkg_root: PathBuf,
    items: &'a mut Vec<PackItem>,
    omitted: &'a mut Vec<String>,
    bytes: &'a mut u64,
    limits: &'a BareSpmArchiveLimits,
}

impl CheckoutWalk<'_> {
    fn push(&mut self, item: PackItem) -> std::result::Result<(), String> {
        if let PackItem::File { size, .. } = &item {
            *self.bytes = self.bytes.saturating_add(*size);
        }
        self.items.push(item);
        if self.items.len() > self.limits.max_entries
            || *self.bytes > self.limits.max_extracted_bytes
        {
            return Err("checkouts exceed the snapshot entry or byte limit".into());
        }
        Ok(())
    }

    fn push_file(
        &mut self,
        src: &Path,
        rel: &str,
        meta: &fs::Metadata,
    ) -> std::result::Result<(), String> {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(format!("'{rel}' is a hardlink"));
        }
        let mode = if meta.mode() & 0o111 != 0 {
            0o755
        } else {
            0o644
        };
        self.push(PackItem::File {
            src: src.to_path_buf(),
            rel: rel.to_string(),
            mode,
            size: meta.len(),
        })
    }

    fn dir(&mut self, dir: &Path, rel: &str, depth: usize) -> std::result::Result<(), String> {
        let rd = fs::read_dir(dir).map_err(|e| format!("reading '{rel}': {e}"))?;
        let mut names = Vec::new();
        for ent in rd {
            names.push(
                ent.map_err(|e| format!("reading '{rel}': {e}"))?
                    .file_name(),
            );
        }
        names.sort();
        for os_name in names {
            let Some(name) = os_name.to_str() else {
                return Err(format!("non-UTF-8 file name under '{rel}'"));
            };
            if is_git_metadata_name(name) {
                continue;
            }
            if name.contains('\\') || name.len() > MAX_SEGMENT_BYTES {
                return Err(format!("unsupported file name '{name}' under '{rel}'"));
            }
            let path = dir.join(name);
            let child = format!("{rel}/{name}");
            let meta = fs::symlink_metadata(&path).map_err(|e| format!("'{child}': {e}"))?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                self.symlink(&path, &child, depth)?;
            } else if ft.is_dir() {
                self.push(PackItem::Dir(child.clone()))?;
                self.dir(&path, &child, depth)?;
            } else if ft.is_file() {
                self.push_file(&path, &child, &meta)?;
            } else {
                return Err(format!("'{child}' is a special file"));
            }
        }
        Ok(())
    }

    fn symlink(&mut self, link: &Path, rel: &str, depth: usize) -> std::result::Result<(), String> {
        if depth >= MAX_SYMLINK_DEPTH {
            return Err(format!(
                "symlink '{rel}' nests more than {MAX_SYMLINK_DEPTH} levels"
            ));
        }
        let target = fs::read_link(link).map_err(|e| format!("symlink '{rel}': {e}"))?;
        if target.is_absolute() {
            return Err(format!("symlink '{rel}' is absolute"));
        }
        let parent = link.parent().unwrap_or(link);
        let resolved = fs::canonicalize(parent.join(&target))
            .map_err(|_| format!("symlink '{rel}' is dangling"))?;
        let Ok(inside) = resolved.strip_prefix(&self.pkg_root) else {
            return Err(format!("symlink '{rel}' points outside its package"));
        };
        if inside
            .components()
            .any(|c| is_git_metadata_name(&c.as_os_str().to_string_lossy()))
        {
            return Err(format!("symlink '{rel}' points into git metadata"));
        }
        let meta = fs::metadata(&resolved).map_err(|e| format!("symlink '{rel}': {e}"))?;
        if meta.is_file() {
            return self.push_file(&resolved, rel, &meta);
        }
        if !meta.is_dir() {
            return Err(format!("symlink '{rel}' points at a special file"));
        }
        let link_canon = fs::canonicalize(parent)
            .map_err(|e| format!("symlink '{rel}': {e}"))?
            .join(link.file_name().unwrap_or_default());
        if link_canon.starts_with(&resolved) {
            self.omitted.push(rel.to_string());
            if self.items.len() + self.omitted.len() > self.limits.max_entries {
                return Err("checkouts exceed the snapshot entry limit".into());
            }
            return Ok(());
        }
        self.push(PackItem::Dir(rel.to_string()))?;
        self.dir(&resolved, rel, depth + 1)
    }
}

/// Pack the verified checkouts of `<source_packages_dir>` for the pins of `resolved_path` into a
/// deterministic `.tar.zst` at `dest_archive` (published by rename). Never fails for content
/// reasons: unsupported checkouts return [`CheckoutsPack::Unsupported`].
pub fn pack_checkouts_snapshot_zstd(
    source_packages_dir: &Path,
    resolved_path: &Path,
    dest_archive: &Path,
    limits: &BareSpmArchiveLimits,
) -> Result<CheckoutsPack> {
    let unsupported = |r: String| Ok(CheckoutsPack::Unsupported(r));
    let (resolved_sha, pins_digest, pins) = read_build_pins(resolved_path)?;
    if pins.is_empty() {
        return unsupported("Package.resolved has no remote pins".into());
    }
    if fs::read_dir(source_packages_dir.join("artifacts"))
        .is_ok_and(|mut rd| rd.any(|e| e.is_ok_and(|e| e.file_name() != ".DS_Store")))
    {
        return unsupported("binary target artifacts are not part of checkouts snapshots".into());
    }
    let Ok(state_raw) = read_bounded(&source_packages_dir.join(STATE_FILE), MAX_METADATA_BYTES)
    else {
        return unsupported(format!("no readable {STATE_FILE}"));
    };
    let (state, snap_pins) = match sanitize_workspace_state(&state_raw, &pins) {
        Ok(v) => v,
        Err(reason) => return unsupported(reason),
    };

    let checkouts = source_packages_dir.join("checkouts");
    let mut items = Vec::new();
    let mut omitted_links = Vec::new();
    let mut bytes = 0u64;
    for pin in &snap_pins {
        let root = checkouts.join(&pin.subpath);
        let real_dir = fs::symlink_metadata(&root).is_ok_and(|m| m.is_dir());
        let has_manifest =
            fs::symlink_metadata(root.join("Package.swift")).is_ok_and(|m| m.is_file());
        if !real_dir || !has_manifest {
            return unsupported(format!(
                "checkout '{}' is missing or has no Package.swift",
                pin.subpath
            ));
        }
        let rel = format!("checkouts/{}", pin.subpath);
        let mut walk = CheckoutWalk {
            pkg_root: fs::canonicalize(&root)?,
            items: &mut items,
            omitted: &mut omitted_links,
            bytes: &mut bytes,
            limits,
        };
        let walked = walk
            .push(PackItem::Dir(rel.clone()))
            .and_then(|()| walk.dir(&root, &rel, 0));
        if let Err(reason) = walked {
            return unsupported(reason);
        }
    }

    let manifest = SnapshotManifest {
        format: CHECKOUTS_SNAPSHOT_FORMAT.to_string(),
        package_resolved_sha256: resolved_sha,
        pins_digest,
        pins: snap_pins.clone(),
        omitted_links,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let state_bytes = serde_json::to_vec_pretty(&state)?;
    if manifest_bytes.len() as u64 > MAX_METADATA_BYTES
        || state_bytes.len() as u64 > MAX_METADATA_BYTES
    {
        return unsupported("snapshot metadata exceeds the extract-side size limit".into());
    }
    let file_count = items
        .iter()
        .filter(|i| matches!(i, PackItem::File { .. }))
        .count();
    let (sha256_hex, wire_bytes) = write_zstd_tar_atomic(dest_archive, ".spm-co-pack", |tb| {
        for (name, data) in [(MANIFEST_FILE, &manifest_bytes), (STATE_FILE, &state_bytes)] {
            let mut header = regular_tar_header(data.len() as u64, 0o644);
            tb.append_data(&mut header, name, data.as_slice())?;
        }
        for item in &items {
            match item {
                PackItem::Dir(rel) => {
                    let mut header = tar::Header::new_gnu();
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_size(0);
                    header.set_mode(0o755);
                    header.set_mtime(0);
                    header.set_cksum();
                    tb.append_data(&mut header, format!("{rel}/"), io::empty())?;
                }
                PackItem::File {
                    src,
                    rel,
                    mode,
                    size,
                } => {
                    let fh = File::open(src).with_context(|| format!("opening {rel}"))?;
                    let mut header = regular_tar_header(*size, *mode);
                    // `take` keeps the entry exactly `size` bytes if the file grows mid-pack.
                    let mut reader = fh.take(*size);
                    tb.append_data(&mut header, rel, &mut reader)
                        .with_context(|| format!("packing {rel}"))?;
                }
            }
        }
        Ok(())
    })?;
    Ok(CheckoutsPack::Packed(PackedBareRepos {
        archive_path: dest_archive.to_path_buf(),
        sha256_hex,
        wire_bytes,
        file_count,
        repo_count: snap_pins.len(),
    }))
}

enum Member {
    Manifest,
    State,
    Checkout(String),
}

/// Classify a raw tar member path before normalization. Only the manifest, the state file, and
/// paths under `checkouts/<valid-name>/` without `.git`/`.gitmodules` segments are accepted.
fn classify_member(raw: &str) -> Option<Member> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.starts_with('/')
        || raw.contains('\\')
        || raw.split('/').any(|seg| seg == "..")
    {
        return None;
    }
    let mut norm = raw;
    while let Some(rest) = norm.strip_prefix("./") {
        norm = rest;
    }
    let norm = norm.trim_end_matches('/');
    match norm {
        MANIFEST_FILE => return Some(Member::Manifest),
        STATE_FILE => return Some(Member::State),
        _ => {}
    }
    let parts: Vec<&str> = norm.split('/').collect();
    let bad_seg = |p: &&str| {
        p.is_empty() || *p == "." || is_git_metadata_name(p) || p.len() > MAX_SEGMENT_BYTES
    };
    if parts.len() < 2 || parts[0] != "checkouts" || parts.iter().any(bad_seg) {
        return None;
    }
    xcloom_cas::is_valid_bare_repo_dir_name(parts[1]).then(|| Member::Checkout(norm.to_string()))
}

fn create_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .with_context(|| format!("creating private staging directory {}", path.display()))
}

fn create_new_file_nofollow(path: &Path, mode: u32) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))
}

struct ExtractedEntries {
    manifest: Vec<u8>,
    state: Vec<u8>,
    file_count: usize,
}

fn extract_entries<R: Read>(
    reader: R,
    stage: &Path,
    limits: &BareSpmArchiveLimits,
) -> Result<ExtractedEntries> {
    // PAX and GNU long-name records are read whole by `tar`; the guard refuses large ones.
    let mut archive = tar::Archive::new(xcloom_core::tar_guard::TarHeaderGuard::new(reader));
    let (mut manifest, mut state): (Option<Vec<u8>>, Option<Vec<u8>>) = (None, None);
    let (mut entries_seen, mut extracted, mut file_count) = (0usize, 0u64, 0usize);
    for entry_res in archive
        .entries()
        .context("reading checkouts snapshot entries")?
    {
        let mut entry = entry_res.context("reading checkouts snapshot entry")?;
        entries_seen += 1;
        if entries_seen > limits.max_entries {
            bail!("checkouts snapshot exceeds {} entries", limits.max_entries);
        }
        let etype = entry.header().entry_type();
        let raw_path = entry.path_bytes().into_owned();
        let raw = std::str::from_utf8(&raw_path).context("non-UTF-8 checkouts snapshot path")?;
        if !etype.is_file() && !etype.is_dir() {
            bail!("refusing {etype:?} entry {raw:?} in checkouts snapshot");
        }
        let member = classify_member(raw)
            .ok_or_else(|| anyhow!("refusing disallowed checkouts snapshot path {raw:?}"))?;
        let rel = match member {
            Member::Manifest | Member::State => {
                let slot = if matches!(member, Member::Manifest) {
                    &mut manifest
                } else {
                    &mut state
                };
                if !etype.is_file() || slot.is_some() || entry.size() > MAX_METADATA_BYTES {
                    bail!("invalid or duplicate metadata entry {raw:?} in checkouts snapshot");
                }
                let mut buf = Vec::new();
                (&mut entry)
                    .take(MAX_METADATA_BYTES + 1)
                    .read_to_end(&mut buf)?;
                *slot = Some(buf);
                continue;
            }
            Member::Checkout(rel) => rel,
        };
        ensure_no_symlink_components(stage, &rel)?;
        let dst = stage.join(&rel);
        if etype.is_dir() {
            match fs::symlink_metadata(&dst) {
                Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
                Ok(_) => bail!("conflicting directory entry {rel:?} in checkouts snapshot"),
                Err(_) => fs::create_dir(&dst)?,
            }
            continue;
        }
        if rel.matches('/').count() < 2 {
            bail!("refusing file {rel:?} in place of a package directory");
        }
        let remaining = limits.max_extracted_bytes.saturating_sub(extracted);
        if entry.size() > remaining {
            bail!(
                "checkouts snapshot exceeds {} extracted bytes",
                limits.max_extracted_bytes
            );
        }
        let mode = if entry.header().mode().unwrap_or(0) & 0o111 != 0 {
            0o755
        } else {
            0o644
        };
        let mut out = create_new_file_nofollow(&dst, mode)?;
        let written = io::copy(
            &mut (&mut entry).take(remaining.saturating_add(1)),
            &mut out,
        )?;
        if written > remaining {
            bail!(
                "checkouts snapshot exceeds {} extracted bytes",
                limits.max_extracted_bytes
            );
        }
        extracted += written;
        file_count += 1;
    }
    Ok(ExtractedEntries {
        manifest: manifest.ok_or_else(|| anyhow!("checkouts snapshot has no {MANIFEST_FILE}"))?,
        state: state.ok_or_else(|| anyhow!("checkouts snapshot has no {STATE_FILE}"))?,
        file_count,
    })
}

/// Check the staged snapshot against the build's own `Package.resolved`: manifest format and
/// `Package.resolved` SHA-256, manifest pins equal to the sanitized state's pins, every pin
/// present with a `Package.swift`, and no extra packages. Returns the sanitized state.
fn verify_staged_snapshot(
    stage: &Path,
    extracted: &ExtractedEntries,
    resolved_sha: &str,
    expected_pins_digest: Option<&str>,
    pins: &BTreeMap<String, String>,
) -> Result<(Value, usize)> {
    let manifest: SnapshotManifest =
        serde_json::from_slice(&extracted.manifest).context("parsing snapshot manifest")?;
    if manifest.format != CHECKOUTS_SNAPSHOT_FORMAT && manifest.format != CHECKOUTS_V2_FORMAT {
        bail!(
            "unsupported checkouts snapshot format '{}'",
            manifest.format
        );
    }
    let digest_matched = match (manifest.pins_digest.as_deref(), expected_pins_digest) {
        (Some(m_dig), Some(e_dig)) => m_dig == e_dig,
        _ => manifest.package_resolved_sha256 == resolved_sha,
    };
    if !digest_matched {
        bail!("checkouts snapshot was built for a different Package.resolved");
    }
    if pins.is_empty() {
        bail!("Package.resolved has no remote pins; there is nothing to restore");
    }
    let (state, state_pins) =
        sanitize_workspace_state(&extracted.state, pins).map_err(|r| anyhow!(r))?;
    let mut manifest_pins = manifest.pins;
    manifest_pins.sort();
    if manifest_pins != state_pins {
        bail!("checkouts snapshot manifest and {STATE_FILE} disagree on pinned revisions");
    }
    let checkouts = stage.join("checkouts");
    let expected: BTreeSet<&str> = state_pins.iter().map(|p| p.subpath.as_str()).collect();
    let mut present = BTreeSet::new();
    if let Ok(rd) = fs::read_dir(&checkouts) {
        for ent in rd {
            present.insert(ent?.file_name().to_string_lossy().into_owned());
        }
    }
    for pin in &state_pins {
        // Exact-case directory name, so a case-insensitive path cannot alias another package.
        let manifest_ok = present.contains(&pin.subpath)
            && fs::symlink_metadata(checkouts.join(&pin.subpath).join("Package.swift"))
                .is_ok_and(|m| m.is_file());
        if !manifest_ok {
            bail!(
                "pinned package '{}' ({}) is missing from the checkouts snapshot",
                pin.identity,
                pin.revision
            );
        }
    }
    if let Some(extra) = present.iter().find(|p| !expected.contains(p.as_str())) {
        bail!("checkouts snapshot holds unpinned package directory '{extra}'");
    }
    Ok((state, state_pins.len()))
}

/// Verify and extract a `checkouts-v1` archive into `dest_dir`, replacing it atomically. Any
/// integrity, path, link, size, or pin mismatch leaves `dest_dir` untouched.
pub fn extract_checkouts_snapshot_archive(
    archive_path: &Path,
    dest_dir: &Path,
    resolved_path: &Path,
    expected_sha256: Option<&str>,
    marker: &str,
    limits: &BareSpmArchiveLimits,
) -> Result<CheckoutsRestoreStats> {
    let (actual_sha, wire_len) = sha256_file_bounded(archive_path, limits.max_wire_bytes)?;
    if let Some(exp) = expected_sha256
        && actual_sha != exp.trim().to_ascii_lowercase()
    {
        bail!("checkouts snapshot SHA-256 mismatch");
    }
    let mut magic = [0u8; 4];
    File::open(archive_path)?
        .read_exact(&mut magic)
        .context("checkouts snapshot is truncated")?;
    if &magic != ZSTD_MAGIC {
        bail!("checkouts snapshot is not zstd-compressed");
    }
    let (resolved_sha, pins_digest, pins) = read_build_pins(resolved_path)?;
    let parent = dest_dir
        .parent()
        .ok_or_else(|| anyhow!("snapshot destination {} has no parent", dest_dir.display()))?;
    fs::create_dir_all(parent)?;
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage = parent.join(format!(".spm-co-stage-{}-{seq}", std::process::id()));
    create_private_dir(&stage)?;
    let mut guard = CleanupGuard::new(stage.clone());

    let dec = zstd::stream::read::Decoder::new(BufReader::new(File::open(archive_path)?))
        .context("initializing zstd decoder for checkouts snapshot")?;
    let bounded = BoundedStreamReader {
        inner: dec,
        produced: 0,
        compressed_bytes: wire_len,
        limits: *limits,
    };
    let extracted = extract_entries(bounded, &stage, limits)?;
    let (state, package_count) = verify_staged_snapshot(
        &stage,
        &extracted,
        &resolved_sha,
        pins_digest.as_deref(),
        &pins,
    )?;
    create_new_file_nofollow(&stage.join(STATE_FILE), 0o644)?
        .write_all(&serde_json::to_vec_pretty(&state)?)?;
    create_new_file_nofollow(&stage.join(KEY_MARKER), 0o644)?.write_all(marker.as_bytes())?;

    let old = parent.join(format!(".spm-co-old-{}-{seq}", std::process::id()));
    let had_old = fs::symlink_metadata(dest_dir).is_ok();
    if had_old {
        fs::rename(dest_dir, &old)
            .with_context(|| format!("moving aside {}", dest_dir.display()))?;
    }
    if let Err(err) = fs::rename(&stage, dest_dir) {
        if had_old {
            let _ = fs::rename(&old, dest_dir);
        }
        return Err(err).with_context(|| format!("publishing {}", dest_dir.display()));
    }
    guard.disarm();
    if had_old {
        let _ = fs::remove_dir_all(&old).or_else(|_| fs::remove_file(&old));
    }
    Ok(CheckoutsRestoreStats {
        package_count,
        file_count: extracted.file_count,
    })
}

/// Restore the checkouts snapshot for `key` from the remote cache into `dest_dir`. The archive
/// is verified against `resolved_path` before it replaces `dest_dir`.
pub async fn restore_remote_checkouts_snapshot(
    cfg: &RemoteSpmCacheConfig,
    key: &BareSpmCacheKey,
    trust: &SpmCacheTrustLevel,
    dest_dir: &Path,
    resolved_path: &Path,
    limits: &BareSpmArchiveLimits,
) -> Result<BareSpmRestoreOutcome> {
    let marker = checkouts_snapshot_marker(key, trust);
    let (dest, resolved, lim) = (dest_dir.to_path_buf(), resolved_path.to_path_buf(), *limits);
    let fetched = fetch_remote_spm_archive_for(
        cfg,
        &checkouts_snapshot_key(key),
        trust,
        SpmPresignArtifact::Checkouts,
        limits,
        move |dl: PathBuf| {
            extract_checkouts_snapshot_archive(&dl, &dest, &resolved, None, &marker, &lim)
        },
    )
    .await?;
    Ok(match fetched {
        RemoteArchiveFetch::Hit {
            namespace,
            value,
            elapsed_ms,
        } => BareSpmRestoreOutcome::Hit {
            namespace,
            repo_count: value.package_count,
            file_count: value.file_count,
            elapsed_ms,
        },
        RemoteArchiveFetch::Miss { reason, elapsed_ms } => {
            BareSpmRestoreOutcome::Miss { reason, elapsed_ms }
        }
    })
}

/// Pack and upload the checkouts snapshot of `source_packages_dir` for trusted builds.
/// Hard security invariant: `UntrustedPr` returns `SkippedUntrusted` without contacting any URL.
pub async fn save_remote_checkouts_snapshot(
    cfg: &RemoteSpmCacheConfig,
    key: &BareSpmCacheKey,
    trust: &SpmCacheTrustLevel,
    source_packages_dir: &Path,
    resolved_path: &Path,
    limits: &BareSpmArchiveLimits,
) -> Result<BareSpmSaveOutcome> {
    if trust.write_namespace().is_none() {
        return Ok(BareSpmSaveOutcome::SkippedUntrusted);
    }
    let (sp, resolved, lim) = (
        source_packages_dir.to_path_buf(),
        resolved_path.to_path_buf(),
        *limits,
    );
    let ckey = checkouts_snapshot_key(key);
    upload_remote_spm_archive_for(
        cfg,
        &ckey,
        trust,
        SpmPresignArtifact::Checkouts,
        limits,
        move |dst: PathBuf| {
            Ok(
                match pack_checkouts_snapshot_zstd(&sp, &resolved, &dst, &lim)? {
                    CheckoutsPack::Packed(p) => PackOutcome::Packed(p),
                    CheckoutsPack::Unsupported(reason) => {
                        PackOutcome::Skipped(BareSpmSaveOutcome::SkippedUnsupported { reason })
                    }
                },
            )
        },
    )
    .await
}

/// Outcome of [`restore_checkouts_snapshot_best_effort`].
pub(crate) enum SnapshotRestore {
    Hit {
        dir: PathBuf,
        elapsed_ms: u64,
    },
    Miss {
        warning: Option<String>,
        elapsed_ms: u64,
    },
}

/// Reuse a matching snapshot already in `<dd>/SourcePackages.xcloom-checkouts` (trusted builds
/// only; untrusted builds always re-verify from the cache), else restore it from the remote
/// cache. Never fails: errors become a warning and a miss.
pub(crate) async fn restore_checkouts_snapshot_best_effort(
    dd_dir: &Path,
    resolved_path: &Path,
    xcode_build: &str,
    swift_version: &str,
    trust: &SpmCacheTrustLevel,
    remote_cfg: Option<&RemoteSpmCacheConfig>,
) -> SnapshotRestore {
    let t0 = std::time::Instant::now();
    let ms = || t0.elapsed().as_millis() as u64;
    let key =
        match BareSpmCacheKey::from_package_resolved(resolved_path, xcode_build, swift_version) {
            Ok(k) => k,
            Err(_) => {
                return SnapshotRestore::Miss {
                    warning: None,
                    elapsed_ms: ms(),
                }
            }
        };
    let dir = dd_dir.join(CHECKOUTS_SNAPSHOT_DIR);
    if *trust != SpmCacheTrustLevel::UntrustedPr
        && local_checkouts_snapshot_verified(
            &dir,
            &checkouts_snapshot_marker(&key, trust),
            resolved_path,
        )
    {
        return SnapshotRestore::Hit {
            dir,
            elapsed_ms: ms(),
        };
    }
    let Some(rcfg) = remote_cfg else {
        return SnapshotRestore::Miss {
            warning: None,
            elapsed_ms: ms(),
        };
    };
    let limits = BareSpmArchiveLimits::default();
    match restore_remote_checkouts_snapshot(rcfg, &key, trust, &dir, resolved_path, &limits).await {
        Ok(BareSpmRestoreOutcome::Hit { .. }) => SnapshotRestore::Hit {
            dir,
            elapsed_ms: ms(),
        },
        Ok(BareSpmRestoreOutcome::Miss { reason, .. }) => {
            // A failed verification is worth surfacing; a plain 404 miss is not.
            let rejected = reason != "remote SPM cache miss" && !reason.contains("HTTP 404/405");
            SnapshotRestore::Miss {
                warning: rejected.then(|| {
                    format!("remote SwiftPM checkouts snapshot rejected (falling back): {reason}")
                }),
                elapsed_ms: ms(),
            }
        }
        Err(e) => SnapshotRestore::Miss {
            warning: Some(format!(
                "remote SwiftPM checkouts snapshot restore failed (falling back): {e:#}"
            )),
            elapsed_ms: ms(),
        },
    }
}

#[cfg(test)]
#[path = "remote_spm_checkouts_tests.rs"]
mod tests;
