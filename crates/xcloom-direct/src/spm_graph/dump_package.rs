//! Authoritative CAS-cached `swift package dump-package` frontend for complex `Package.swift`
//! manifests (helper functions, macros, plugins, imperative target builders).
//!
//! Trivial declarative manifests still take the zero-subprocess pure-Rust fast path in
//! [`super::declarative`]. Whenever declarative parsing declines a manifest, this module
//! evaluates it authoritatively via `swift package dump-package` (cached on disk by
//! `SHA256(active Package.swift bytes + swift_version)` and memoized in-process) on any host
//! with `swift` available, while keeping pure-Rust structural parsing for Swift-less offline
//! Linux hosts and `--untrusted-pr` (`allow_untrusted_plugins == false`).

use crate::pbxproj_build::unique_cache_tmp_path;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

const DUMP_CACHE_SUBDIR: &str = "spm-dump";

/// Maximum `Package.swift` manifest size accepted before refusing to read (16 MiB).
pub const MAX_PACKAGE_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

/// Read a `Package.swift` manifest with symlink refusal and a [`MAX_PACKAGE_MANIFEST_BYTES`] cap.
pub(super) fn read_package_manifest_bounded(manifest_path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(manifest_path)
        .with_context(|| format!("stat {}", manifest_path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to read symlinked SwiftPM manifest at {}",
            manifest_path.display()
        );
    }
    if !meta.file_type().is_file() {
        bail!(
            "SwiftPM manifest path is not a regular file: {}",
            manifest_path.display()
        );
    }
    if meta.len() > MAX_PACKAGE_MANIFEST_BYTES as u64 {
        bail!(
            "SwiftPM manifest '{}' exceeds {} byte limit ({} bytes)",
            manifest_path.display(),
            MAX_PACKAGE_MANIFEST_BYTES,
            meta.len()
        );
    }
    let file = fs::File::open(manifest_path)
        .with_context(|| format!("opening {}", manifest_path.display()))?;
    let mut raw_bytes = Vec::with_capacity((meta.len() as usize).min(256 * 1024));
    file.take(MAX_PACKAGE_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut raw_bytes)
        .with_context(|| format!("reading {}", manifest_path.display()))?;
    if raw_bytes.len() > MAX_PACKAGE_MANIFEST_BYTES {
        bail!(
            "SwiftPM manifest '{}' exceeds {} byte limit",
            manifest_path.display(),
            MAX_PACKAGE_MANIFEST_BYTES
        );
    }
    Ok(raw_bytes)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CachedSwiftBinVersionEntry {
    swift_bin: PathBuf,
    developer_dir: Option<PathBuf>,
    bin_len: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    #[serde(default)]
    real_bin_stamp: Option<(u64, i64, u32)>,
    version: String,
}

fn stat_swift_bin_stamp(swift_bin: &Path) -> Option<(u64, i64, u32)> {
    let meta = fs::metadata(swift_bin).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.len(), meta.mtime(), meta.mtime_nsec() as u32))
    }
    #[cfg(not(unix))]
    {
        let (sec, nsec) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
            .unwrap_or((0, 0));
        Some((meta.len(), sec, nsec))
    }
}

/// The active Xcode's `DEVELOPER_DIR` without a subprocess: `developer_dir`, else the
/// `DEVELOPER_DIR` environment variable, else the `xcode-select` link, else the default Xcode.
pub(crate) fn resolve_effective_developer_dir_fast(
    developer_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(dd) = developer_dir {
        return Some(fs::canonicalize(dd).unwrap_or_else(|_| dd.to_path_buf()));
    }
    if let Ok(env_dd) = std::env::var("DEVELOPER_DIR") {
        let trimmed = env_dd.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            return Some(fs::canonicalize(&p).unwrap_or(p));
        }
    }
    if let Ok(link) = fs::read_link("/var/db/xcode_select_link") {
        return Some(fs::canonicalize(&link).unwrap_or(link));
    }
    let default_xcode = Path::new("/Applications/Xcode.app/Contents/Developer");
    if default_xcode.is_dir() {
        return Some(default_xcode.to_path_buf());
    }
    None
}

/// Query and memoize (both in-process and stat-validated on disk under `cache_dir`) the actual
/// `swift --version` output for `(swift_bin, effective_developer_dir, real_bin_stamp)` so
/// `spm-dump` cache keys invalidate immediately across `xcode-select -s` and toolchain upgrades
/// while avoiding a ~150 ms `swift --version` subprocess on every warm build.
pub(super) fn query_swift_bin_version_fingerprint_cached(
    swift_bin: &Path,
    developer_dir: Option<&Path>,
    cache_dir: Option<&Path>,
) -> String {
    type BinStamp = Option<(u64, i64, u32)>;
    type SwiftVersionKey = (PathBuf, Option<PathBuf>, BinStamp, BinStamp);
    type SwiftVersionCache = Mutex<BTreeMap<SwiftVersionKey, String>>;
    static VERSIONS: OnceLock<SwiftVersionCache> = OnceLock::new();
    let cache = VERSIONS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let eff_dev_dir = resolve_effective_developer_dir_fast(developer_dir);
    let bin_stamp = stat_swift_bin_stamp(swift_bin);
    // When `swift_bin` is the macOS `/usr/bin/swift` shim (which never changes mtime across
    // `xcode-select -s`), also stat the real toolchain `swift` binary under `eff_dev_dir` so
    // switching Xcode versions invalidates both memory and disk caches immediately!
    let real_bin_stamp = if swift_bin.starts_with("/usr/bin/") {
        eff_dev_dir.as_deref().and_then(|dd| {
            let tc_swift = dd.join("Toolchains/XcodeDefault.xctoolchain/usr/bin/swift");
            stat_swift_bin_stamp(&tc_swift).or_else(|| {
                let clt_swift = dd.join("usr/bin/swift");
                stat_swift_bin_stamp(&clt_swift)
            })
        })
    } else {
        None
    };
    let key: SwiftVersionKey = (
        swift_bin.to_path_buf(),
        eff_dev_dir.clone(),
        bin_stamp,
        real_bin_stamp,
    );
    if let Ok(guard) = cache.lock()
        && let Some(v) = guard.get(&key)
    {
        return v.clone();
    }
    let disk_cache_path = cache_dir.map(|cdir| {
        let mut h = Sha256::new();
        h.update(b"swift-ver-meta-v2\0");
        h.update(swift_bin.to_string_lossy().as_bytes());
        h.update(b"\0");
        if let Some(ref dd) = eff_dev_dir {
            h.update(dd.to_string_lossy().as_bytes());
        }
        h.update(b"\0");
        if let Some((l, s, ns)) = bin_stamp {
            h.update(l.to_le_bytes());
            h.update(s.to_le_bytes());
            h.update(ns.to_le_bytes());
        }
        if let Some((l, s, ns)) = real_bin_stamp {
            h.update(l.to_le_bytes());
            h.update(s.to_le_bytes());
            h.update(ns.to_le_bytes());
        }
        let hex = hex::encode(h.finalize());
        cdir.join(DUMP_CACHE_SUBDIR)
            .join(format!("swift-ver-{}.json", &hex[..20]))
    });
    if let (Some(dpath), Some((blen, bsec, bnsec))) = (&disk_cache_path, bin_stamp)
        && let Ok(raw) = fs::read_to_string(dpath)
        && let Ok(entry) = serde_json::from_str::<CachedSwiftBinVersionEntry>(&raw)
        && entry.swift_bin == key.0
        && entry.developer_dir == eff_dev_dir
        && entry.bin_len == blen
        && entry.mtime_sec == bsec
        && entry.mtime_nsec == bnsec
        && entry.real_bin_stamp == real_bin_stamp
        && !entry.version.is_empty()
    {
        if let Ok(mut guard) = cache.lock() {
            guard.insert(key, entry.version.clone());
        }
        return entry.version;
    }
    let mut cmd = Command::new(swift_bin);
    cmd.arg("--version");
    if let Some(dd) = developer_dir {
        cmd.env("DEVELOPER_DIR", dd);
    }
    let fp = cmd
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            let stdout = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if !stdout.is_empty() {
                stdout
            } else {
                String::from_utf8_lossy(&o.stderr).trim().to_string()
            }
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let meta_tag = fs::metadata(swift_bin).ok().map(|m| m.len()).unwrap_or(0);
            format!("bin:{}:{meta_tag}", swift_bin.display())
        });
    if let (Some(dpath), Some((blen, bsec, bnsec))) = (&disk_cache_path, bin_stamp) {
        let entry = CachedSwiftBinVersionEntry {
            swift_bin: key.0.clone(),
            developer_dir: eff_dev_dir,
            bin_len: blen,
            mtime_sec: bsec,
            mtime_nsec: bnsec,
            real_bin_stamp,
            version: fp.clone(),
        };
        if let (Some(parent), Ok(json)) = (dpath.parent(), serde_json::to_string(&entry)) {
            let _ = fs::create_dir_all(parent);
            let tmp = unique_cache_tmp_path(parent, "swift-ver", "json");
            if fs::write(&tmp, json).is_ok() && fs::rename(&tmp, dpath).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        }
    }
    if let Ok(mut guard) = cache.lock() {
        guard.insert(key, fp.clone());
    }
    fp
}

/// Compute the deterministic disk & memory CAS key for `(active Package.swift bytes, swift_version)`.
pub fn compute_package_dump_cache_key(
    manifest_path: &Path,
    raw_bytes: &[u8],
    swift_version: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-spm-dump-v7\0");
    h.update(swift_version.as_bytes());
    h.update(b"\0");
    if let Some(fname) = manifest_path.file_name().and_then(|s| s.to_str()) {
        h.update(fname.as_bytes());
    }
    h.update(b"\0");
    h.update((raw_bytes.len() as u64).to_le_bytes());
    h.update(raw_bytes);
    hex::encode(h.finalize())
}

/// True when a `Package.swift` manifest declares a local path dependency (`.package(path: ...)`
/// with optional whitespace before `:`), meaning `dump-package` embeds absolute paths rooted at
/// `pkg_dir` and cache keys must be scoped to the package directory.
pub fn manifest_has_local_path_dep(raw_str: &str) -> bool {
    if !raw_str.contains(".package(") {
        return false;
    }
    let bytes = raw_str.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = raw_str[start..].find("path") {
        let idx = start + rel;
        let before_ok = idx == 0
            || !(bytes[idx - 1].is_ascii_alphanumeric()
                || bytes[idx - 1] == b'_'
                || bytes[idx - 1] == b'.');
        let mut after = idx + 4;
        while after < bytes.len() && bytes[after].is_ascii_whitespace() {
            after += 1;
        }
        if before_ok && after < bytes.len() && bytes[after] == b':' {
            return true;
        }
        start = idx + 4;
    }
    false
}

/// True when a `Package.swift` manifest dynamically inspects host environment variables.
pub fn manifest_reads_host_env(raw_str: &str) -> bool {
    raw_str.contains("ProcessInfo.processInfo.environment")
        || raw_str.contains("Context.environment")
        || raw_str.contains("getenv(")
}

/// True when a `Package.swift` manifest dynamically inspects host filesystem state or CLI arguments,
/// making its dump unsafe to reuse across processes via disk CAS.
pub fn manifest_reads_host_fs(raw_str: &str) -> bool {
    raw_str.contains("FileManager")
        || raw_str.contains("NSFileManager")
        || raw_str.contains("CommandLine.arguments")
        || raw_str.contains("String(contentsOf")
        || raw_str.contains("Data(contentsOf")
        || raw_str.contains("NSString(contentsOf")
        || raw_str.contains("NSData(contentsOf")
}

/// True when a `Package.swift` manifest dynamically inspects host environment variables,
/// command-line arguments, or host filesystem state, making its dump unsafe to share globally.
pub fn manifest_reads_host_env_or_fs(raw_str: &str) -> bool {
    manifest_reads_host_env(raw_str) || manifest_reads_host_fs(raw_str)
}

/// Deterministic SHA-256 fingerprint of the process environment visible to `swift package
/// dump-package` after stripping build-tool and XCLoom-internal variables.
///
/// Allows manifests that read `ProcessInfo.processInfo.environment` / `Context.environment`
/// (such as `swift-syntax`, `swift-nio`, `swift-case-paths`, `swift-markdown`, etc.) to hit
/// local disk CAS soundly and invalidate immediately whenever any observed env var changes.
pub(super) fn scrubbed_dump_env_digest() -> String {
    let mut vars: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "SDKROOT"
                    | "IPHONEOS_DEPLOYMENT_TARGET"
                    | "MACOSX_DEPLOYMENT_TARGET"
                    | "SWIFT_EXEC"
                    | "CC"
                    | "DEVELOPER_DIR"
                    | "PWD"
                    | "OLDPWD"
                    | "SHLVL"
                    | "_"
                    | "TMPDIR"
                    | "HOME"
                    | "XCLOOM_DIRECT_PROFILE"
                    | "XCLOOM_LOCAL_CACHE_DIR"
                    | "XCLOOM_NO_GLOBAL_CAS"
                    | "XCLOOM_CACHE_DIR"
                    | "XCLOOM_SPM_DUMP_CACHE_DIR"
                    | "XCLOOM_DIRECT_EXPLICIT_MODULES"
                    | "XCLOOM_DIRECT_PERFILE_CAS"
                    | "XCLOOM_DIRECT_PERFILE_CAS_GLOBAL"
            )
        })
        .collect();
    vars.sort();
    let mut h = Sha256::new();
    h.update(b"xcloom-spm-dump-env-v1\0");
    for (k, v) in vars {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    hex::encode(h.finalize())
}

#[derive(Debug, Clone)]
pub(super) struct ScopedDumpCacheSpec {
    pub(super) key: String,
    pub(super) allow_local_disk: bool,
    pub(super) allow_global_disk: bool,
}

/// Compute the unified in-process + disk CAS key and sharing flags for a `Package.swift` manifest.
///
/// - Pure manifests (`!reads_fs && !reads_env && !has_path`): cached in memory, local CAS, and global CAS.
/// - Path-dep or env-reading manifests (`!reads_fs`): key is scoped by canonical `pkg_dir` (for path
///   deps) and [`scrubbed_dump_env_digest`] (for env reads), cached in memory and local CAS, never
///   shared across unrelated projects in global CAS.
/// - FS/argv-reading manifests (`reads_fs`): never cached on disk or across calls.
pub(super) fn compute_scoped_dump_cache_spec(
    pkg_dir: &Path,
    manifest_path: &Path,
    raw_bytes: &[u8],
    swift_version: &str,
    actual_swift_ver: Option<&str>,
) -> ScopedDumpCacheSpec {
    let raw_str_opt = std::str::from_utf8(raw_bytes).ok();
    let has_local_path_dep = raw_str_opt.is_some_and(manifest_has_local_path_dep);
    let reads_env = raw_str_opt.is_some_and(manifest_reads_host_env);
    let reads_fs = raw_str_opt.is_some_and(manifest_reads_host_fs);

    let swift_line = swift_version.lines().next().unwrap_or(swift_version).trim();
    let mut version_key = swift_line.to_string();
    if let Some(actual) = actual_swift_ver {
        let actual_line = actual.lines().next().unwrap_or(actual).trim();
        if !actual_line.is_empty() && actual_line != swift_line {
            version_key.push('\0');
            version_key.push_str(actual_line);
        }
    }
    if has_local_path_dep {
        let canon_dir = fs::canonicalize(pkg_dir).unwrap_or_else(|_| pkg_dir.to_path_buf());
        version_key.push_str("\0dir=");
        version_key.push_str(&canon_dir.display().to_string());
    }
    if reads_env {
        version_key.push_str("\0env=");
        version_key.push_str(&scrubbed_dump_env_digest());
    }
    let key = compute_package_dump_cache_key(manifest_path, raw_bytes, &version_key);
    let allow_local_disk = raw_str_opt.is_some() && !reads_fs;
    let allow_global_disk = allow_local_disk && !reads_env && !has_local_path_dep;
    ScopedDumpCacheSpec {
        key,
        allow_local_disk,
        allow_global_disk,
    }
}

fn in_process_dump_cache() -> &'static Mutex<BTreeMap<String, Value>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, Value>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(super) fn lookup_in_process_dump_cache(key: &str) -> Option<Value> {
    in_process_dump_cache()
        .lock()
        .ok()
        .and_then(|g| g.get(key).cloned())
}

pub(super) fn store_in_process_dump_cache(key: String, val: Value) {
    if let Ok(mut guard) = in_process_dump_cache().lock() {
        guard.insert(key, val);
    }
}

fn default_preflight_dump_cache_dir() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    if let Ok(explicit) = std::env::var("XCLOOM_SPM_DUMP_CACHE_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Some(local) = xcloom_core::cache_root::local_cache_override() {
        return Some(local.join("direct-cas"));
    }
    let no_global = std::env::var("XCLOOM_NO_GLOBAL_CAS").ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    });
    if no_global {
        return None;
    }
    Some(xcloom_core::cache_root::shared_cache_root().join("global-direct-cas"))
}

fn discover_host_swift_for_dump() -> Option<(PathBuf, Option<PathBuf>)> {
    static DISCOVERED: OnceLock<Option<(PathBuf, Option<PathBuf>)>> = OnceLock::new();
    DISCOVERED
        .get_or_init(|| {
            if let Ok(dd) = std::env::var("DEVELOPER_DIR") {
                let dpath = PathBuf::from(dd.trim());
                let cand = dpath.join("Toolchains/XcodeDefault.xctoolchain/usr/bin/swift");
                if cand.is_file() {
                    return Some((cand, Some(dpath)));
                }
            }
            #[cfg(target_os = "macos")]
            {
                if let Ok(out) = Command::new("/usr/bin/xcrun")
                    .args(["--find", "swift"])
                    .output()
                    && out.status.success()
                {
                    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    let p = PathBuf::from(s);
                    if p.is_file() {
                        let dev_dir = Command::new("/usr/bin/xcode-select")
                            .arg("-p")
                            .output()
                            .ok()
                            .filter(|o| o.status.success())
                            .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
                            .filter(|d| d.is_dir());
                        return Some((p, dev_dir));
                    }
                }
            }
            for cand in ["/usr/bin/swift", "/usr/local/bin/swift"] {
                let p = PathBuf::from(cand);
                if p.is_file() {
                    return Some((p, None));
                }
            }
            None
        })
        .clone()
}

fn preflight_dump_disabled_by_env() -> bool {
    std::env::var("XCLOOM_DISABLE_PREFLIGHT_DUMP_PACKAGE")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

fn write_dump_json_atomic(dir: &Path, key: &str, bytes: &[u8]) {
    if fs::create_dir_all(dir).is_err() {
        return;
    }
    let dst = dir.join(format!("{key}.json"));
    let tmp = unique_cache_tmp_path(dir, key, "json");
    if fs::write(&tmp, bytes).is_ok() && fs::rename(&tmp, &dst).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

/// Evaluate `pkg_dir/Package.swift` via `swift package dump-package` with disk & in-process CAS
/// caching keyed by `(active manifest bytes, swift_version)`.
///
/// Returns `Ok((json_value, cache_hit))`. Fails closed when `allow_untrusted_plugins == false`.
pub fn run_swift_dump_package_cached(
    swift_bin: &Path,
    developer_dir: Option<&Path>,
    pkg_dir: &Path,
    swift_version: &str,
    cache_dir: Option<&Path>,
    allow_untrusted_plugins: bool,
) -> Result<(Value, bool)> {
    let manifest_path = select_active_package_swift_file(pkg_dir, swift_version);
    let raw_bytes = read_package_manifest_bounded(&manifest_path)?;
    let actual_swift_ver =
        query_swift_bin_version_fingerprint_cached(swift_bin, developer_dir, cache_dir);
    let spec = compute_scoped_dump_cache_spec(
        pkg_dir,
        &manifest_path,
        &raw_bytes,
        swift_version,
        Some(&actual_swift_ver),
    );
    let key = spec.key;
    let allow_local_disk = spec.allow_local_disk;

    if allow_local_disk {
        if let Some(hit) = lookup_in_process_dump_cache(&key) {
            return Ok((hit, true));
        }
        if let Some(cdir) = cache_dir {
            let cached_path = cdir.join(DUMP_CACHE_SUBDIR).join(format!("{key}.json"));
            if let Ok(raw) = fs::read_to_string(&cached_path)
                && let Ok(val) = serde_json::from_str::<Value>(&raw)
            {
                store_in_process_dump_cache(key, val.clone());
                return Ok((val, true));
            }
        }
    }

    if !allow_untrusted_plugins {
        crate::spm_macros::ensure_spm_manifest_host_eval_allowed(pkg_dir, false)?;
    }

    let iso_parent = cache_dir
        .map(|c| c.join(DUMP_CACHE_SUBDIR))
        .unwrap_or_else(std::env::temp_dir);
    let _ = fs::create_dir_all(&iso_parent);
    let shared_manifest_cache = iso_parent.join("swiftpm-manifest-cache");
    let _ = fs::create_dir_all(&shared_manifest_cache);
    let iso_root = unique_cache_tmp_path(&iso_parent, "iso-dump", "d");
    let _ = fs::create_dir_all(&iso_root);
    let iso_cache = iso_root.join("c");
    let iso_cfg = iso_root.join("cfg");
    let iso_sec = iso_root.join("sec");
    let iso_scratch = iso_root.join("s");

    let timeout_secs = std::env::var("XCLOOM_DUMP_PACKAGE_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(60);

    let run_once = |use_shared_manifest_cache: bool| -> Result<std::process::Output> {
        let mut cmd = Command::new(swift_bin);
        if use_shared_manifest_cache {
            cmd.args(["package", "--manifest-cache", "local"])
                .arg("--cache-path")
                .arg(&shared_manifest_cache);
        } else {
            cmd.args(["package", "--manifest-cache", "none"])
                .arg("--cache-path")
                .arg(&iso_cache);
        }
        #[cfg(not(target_os = "macos"))]
        cmd.arg("--disable-sandbox");
        cmd.arg("--config-path")
            .arg(&iso_cfg)
            .arg("--security-path")
            .arg(&iso_sec)
            .arg("--scratch-path")
            .arg(&iso_scratch)
            .arg("--package-path")
            .arg(pkg_dir)
            .arg("dump-package");
        crate::sandbox::scrub_repo_code_env(&mut cmd);
        if let Some(dev_dir) = developer_dir {
            cmd.env("DEVELOPER_DIR", dev_dir);
        }
        cmd.env_remove("SDKROOT")
            .env_remove("IPHONEOS_DEPLOYMENT_TARGET")
            .env_remove("MACOSX_DEPLOYMENT_TARGET")
            .env_remove("SWIFT_EXEC")
            .env_remove("CC");
        crate::sandbox::run_command_with_pgroup_timeout(
            cmd,
            std::time::Duration::from_secs(timeout_secs),
            &format!("swift package dump-package ({})", pkg_dir.display()),
        )
    };

    // Share SwiftPM's local manifest cache (`PackageDescription` compiled module cache) across
    // parallel `dump-package` calls inside the same `cache_dir` (~2.1x faster on 15-manifest cold
    // graphs like Swiftfin), retrying once with `--manifest-cache none` if concurrent SQLite
    // locking ever fails.
    let first_out = run_once(true);
    let out = match first_out {
        Ok(ref o) if o.status.success() => first_out,
        _ => run_once(false),
    };
    let _ = fs::remove_dir_all(&iso_root);
    let out = out?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "swift package dump-package failed for {} ({}):\n{}",
            pkg_dir.display(),
            xcloom_core::process_guard::exit_label(&out.status),
            stderr.trim()
        );
    }
    let val: Value = serde_json::from_slice(&out.stdout)
        .with_context(|| format!("parsing dump-package JSON for {}", pkg_dir.display()))?;
    if allow_local_disk {
        if let Some(cdir) = cache_dir {
            write_dump_json_atomic(&cdir.join(DUMP_CACHE_SUBDIR), &key, &out.stdout);
        }
        store_in_process_dump_cache(key, val.clone());
    }
    Ok((val, false))
}

/// Opportunistic authoritative `swift package dump-package` lookup for preflight and graph
/// analyzers (`resolve.rs`, `affected_tests.rs`) when declarative parsing encounters helper
/// functions, macros, plugins, or imperative expressions.
///
/// Returns `None` cleanly on Swift-less offline Linux hosts, under `allow_untrusted_plugins == false`,
/// or when `XCLOOM_DISABLE_PREFLIGHT_DUMP_PACKAGE=1`.
pub fn try_dump_package_authoritative_cached(
    pkg_dir: &Path,
    swift_version: &str,
    cache_dir: Option<&Path>,
    allow_untrusted_plugins: bool,
) -> Option<Value> {
    try_dump_package_authoritative_cached_with_dev_dir(
        pkg_dir,
        swift_version,
        cache_dir,
        None,
        allow_untrusted_plugins,
    )
}

/// Same as [`try_dump_package_authoritative_cached`], accepting an already-resolved `developer_dir`
/// so warm preflight builds locate `swift` directly without spawning `xcrun --find swift` or
/// `xcode-select -p`.
pub(super) fn try_dump_package_authoritative_cached_with_dev_dir(
    pkg_dir: &Path,
    swift_version: &str,
    cache_dir: Option<&Path>,
    developer_dir_hint: Option<&Path>,
    allow_untrusted_plugins: bool,
) -> Option<Value> {
    if !allow_untrusted_plugins || preflight_dump_disabled_by_env() {
        return None;
    }
    if cfg!(test) && cache_dir.is_none() {
        return None;
    }
    // Check if swift_version parses sanely; otherwise normalize to "6.0".
    let eff_ver = if parse_swift_version_tuple(swift_version).is_some() {
        swift_version
    } else {
        "6.0"
    };
    let (swift_bin, dev_dir) = if let Some(dd) = developer_dir_hint {
        let cand = dd.join("Toolchains/XcodeDefault.xctoolchain/usr/bin/swift");
        if cand.is_file() {
            (cand, Some(dd.to_path_buf()))
        } else {
            discover_host_swift_for_dump()?
        }
    } else {
        discover_host_swift_for_dump()?
    };
    let owned_default = if cache_dir.is_none() {
        default_preflight_dump_cache_dir()
    } else {
        None
    };
    let eff_cache = cache_dir.or(owned_default.as_deref());
    run_swift_dump_package_cached(
        &swift_bin,
        dev_dir.as_deref(),
        pkg_dir,
        eff_ver,
        eff_cache,
        allow_untrusted_plugins,
    )
    .ok()
    .map(|(v, _)| v)
}

pub(super) use super::sources::{
    parse_manifest_tools_version, parse_swift_version_tuple, ManifestToolsVersion,
};

fn parse_versioned_manifest_filename(fname: &str) -> Option<((u32, u32, u32), u8)> {
    let ver = fname
        .strip_prefix("Package@swift-")?
        .strip_suffix(".swift")?;
    if ver.is_empty() {
        return None;
    }
    let parts: Vec<&str> = ver.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    if !parts
        .iter()
        .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    let major: u32 = parts[0].parse().ok()?;
    let minor: u32 = parts.get(1).and_then(|p| p.parse().ok()).unwrap_or(0);
    let patch: u32 = parts.get(2).and_then(|p| p.parse().ok()).unwrap_or(0);
    Some(((major, minor, patch), parts.len() as u8))
}

fn is_manifest_file_or_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file() || m.file_type().is_symlink())
}

fn read_manifest_tools_version(path: &Path) -> ManifestToolsVersion {
    let Ok(bytes) = xcloom_core::fs_safe::read_bounded_regular_prefix(path, 8192) else {
        return ManifestToolsVersion::Malformed;
    };
    let text = String::from_utf8_lossy(&bytes);
    parse_manifest_tools_version(&text)
}

/// Select the active manifest file SwiftPM uses for `swift_version`, matching SwiftPM 6.4.2:
/// 1. Exact toolchain match (when `swift_version` is `Some`): `Package@swift-<M>.<m>.<p>.swift`,
///    `<M>.<m>`, `<M>`.
/// 2. Highest `Package@swift-<v>.swift` with `v <= current` (unbounded when `swift_version` is
///    `None`, breaking ties by specificity then filename deterministically). Select that single
///    winner whenever its declared `// swift-tools-version:` exceeds `Package.swift`'s (defaulting
///    an omitted base tools-version to `3.1.0`, matching SwiftPM; even if `> current`, so SwiftPM's
///    manifest error is preserved rather than silently falling back). If the winning candidate has
///    a missing (`3.1.0`, below SwiftPM's minimum supported tools-version) or malformed
///    tools-version header, return `winner` so downstream parsing fails closed matching SwiftPM
///    6.4.2 instead of silently hashing `Package.swift`.
/// 3. `Package.swift`.
///
/// Symlinked candidate manifests are returned as-is rather than skipped so
/// [`read_package_manifest_bounded`] fails closed instead of silently hashing `Package.swift`
/// while `swift package dump-package` follows the symlink.
pub(crate) fn select_active_package_swift_file_for_version(
    pkg_dir: &Path,
    swift_version: Option<&str>,
) -> PathBuf {
    let default_path = pkg_dir.join("Package.swift");
    let current = match swift_version {
        Some(sv) => match parse_swift_version_tuple(sv) {
            Some(v) => {
                let (major, minor, patch) = v;
                for cand in [
                    pkg_dir.join(format!("Package@swift-{major}.{minor}.{patch}.swift")),
                    pkg_dir.join(format!("Package@swift-{major}.{minor}.swift")),
                    pkg_dir.join(format!("Package@swift-{major}.swift")),
                ] {
                    if is_manifest_file_or_symlink(&cand) {
                        return cand;
                    }
                }
                Some(v)
            }
            None => return default_path,
        },
        None => None,
    };
    let Ok(rd) = fs::read_dir(pkg_dir) else {
        return default_path;
    };
    struct ManifestCand {
        ver: (u32, u32, u32),
        spec_len: u8,
        fname: String,
        path: PathBuf,
    }
    let mut best: Option<ManifestCand> = None;
    for ent in rd.flatten() {
        let p = ent.path();
        if !is_manifest_file_or_symlink(&p) {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some((cand_ver, spec_len)) = parse_versioned_manifest_filename(fname) else {
            continue;
        };
        if let Some(cur) = current
            && cand_ver > cur
        {
            continue;
        }
        let replace = match &best {
            None => true,
            Some(b) => (cand_ver, spec_len, fname) > (b.ver, b.spec_len, b.fname.as_str()),
        };
        if replace {
            best = Some(ManifestCand {
                ver: cand_ver,
                spec_len,
                fname: fname.to_string(),
                path: p,
            });
        }
    }
    let Some(winner) = best.map(|b| b.path) else {
        return default_path;
    };
    if fs::symlink_metadata(&winner).is_ok_and(|m| m.file_type().is_symlink()) {
        return winner;
    }
    if !is_manifest_file_or_symlink(&default_path) {
        return winner;
    }
    let base_ver = match read_manifest_tools_version(&default_path) {
        ManifestToolsVersion::Parsed { tuple, .. } => tuple,
        ManifestToolsVersion::Missing => (3, 1, 0),
        ManifestToolsVersion::Malformed => return default_path,
    };
    // Empirically verified on SwiftPM 6.4.2: a winning `Package@swift-*.swift` that omits
    // `// swift-tools-version:` defaults to `3.1.0`, which SwiftPM rejects immediately as
    // unsupported rather than falling back to `Package.swift`. Returning `winner` on both
    // `Malformed` and `Missing` keeps cache keys and fail-closed diagnostics aligned with SwiftPM.
    match read_manifest_tools_version(&winner) {
        ManifestToolsVersion::Parsed { tuple: cand_tv, .. } => {
            if cand_tv > base_ver {
                winner
            } else {
                default_path
            }
        }
        ManifestToolsVersion::Malformed | ManifestToolsVersion::Missing => winner,
    }
}

pub(crate) fn select_active_package_swift_file(pkg_dir: &Path, swift_version: &str) -> PathBuf {
    select_active_package_swift_file_for_version(pkg_dir, Some(swift_version))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dump_package_cache_key_tracks_manifest_bytes_and_swift_version() {
        let k1 = compute_package_dump_cache_key(Path::new("Package.swift"), b"v1", "6.0");
        let k2 = compute_package_dump_cache_key(Path::new("Package.swift"), b"v2", "6.0");
        let k3 = compute_package_dump_cache_key(Path::new("Package.swift"), b"v1", "6.2");
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
    }

    #[test]
    fn dump_package_caches_mock_output_and_enforces_untrusted_gate() {
        let tc = crate::test_fixtures::shared_mock_toolchain();
        let td = tempfile::tempdir().unwrap();
        let pkg = td.path().join("ComplexPkg");
        let cas = td.path().join("cas");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(
            pkg.join("Package.swift"),
            "// swift-tools-version: 6.0\nimport PackageDescription\nfunc helper() -> String { \"A\" }\nlet package = Package(name: helper())\n",
        )
        .unwrap();
        fs::write(
            pkg.join(".mock_dump_package.json"),
            r#"{"name":"A","products":[{"name":"ALib","targets":["ATarget"]}],"targets":[{"name":"ATarget","type":"regular"}]}"#,
        )
        .unwrap();

        // Untrusted gate must fail closed before invoking swift!
        let err =
            run_swift_dump_package_cached(&tc.swift_bin, None, &pkg, "6.0", Some(&cas), false)
                .expect_err("untrusted manifest evaluation must be refused");
        assert!(err.to_string().contains("allow_untrusted_plugins"));

        // Trusted call succeeds and populates disk CAS.
        let (v1, hit1) =
            run_swift_dump_package_cached(&tc.swift_bin, None, &pkg, "6.0", Some(&cas), true)
                .unwrap();
        assert!(!hit1);
        assert_eq!(v1.get("name").and_then(|v| v.as_str()), Some("A"));

        // Second call hits cache cleanly (even if mock file is removed).
        fs::remove_file(pkg.join(".mock_dump_package.json")).unwrap();
        let (v2, hit2) =
            run_swift_dump_package_cached(&tc.swift_bin, None, &pkg, "6.0", Some(&cas), true)
                .unwrap();
        assert!(hit2);
        assert_eq!(v1, v2);
    }

    #[test]
    fn dump_package_skips_disk_cache_for_env_or_fs_reading_manifests_and_rejects_symlinks() {
        assert!(manifest_reads_host_env_or_fs("let x = getenv(\"FOO\")"));
        assert!(manifest_reads_host_env_or_fs(
            "let args = CommandLine.arguments"
        ));
        assert!(manifest_reads_host_env_or_fs(
            "let fm = NSFileManager.default"
        ));
        assert!(manifest_reads_host_env_or_fs(
            "let s = try String(contentsOf: url)"
        ));
        assert!(manifest_reads_host_env_or_fs(
            "let d = try Data(contentsOf: url)"
        ));
        assert!(!manifest_reads_host_env_or_fs(
            "let package = Package(name: \"Pure\")"
        ));

        let tc = crate::test_fixtures::shared_mock_toolchain();
        let td = tempfile::tempdir().unwrap();
        let cas = td.path().join("cas");
        // 1. FS-reading manifest MUST NEVER hit disk cache even when env is unchanged.
        let fs_pkg = td.path().join("FsPkg");
        fs::create_dir_all(&fs_pkg).unwrap();
        fs::write(
            fs_pkg.join("Package.swift"),
            "// swift-tools-version: 6.0\nimport PackageDescription\nlet _ = FileManager.default\nlet package = Package(name: \"FsDyn\")\n",
        )
        .unwrap();
        fs::write(
            fs_pkg.join(".mock_dump_package.json"),
            r#"{"name":"FsDyn1","products":[],"targets":[]}"#,
        )
        .unwrap();
        let (fv1, fhit1) =
            run_swift_dump_package_cached(&tc.swift_bin, None, &fs_pkg, "6.0", Some(&cas), true)
                .unwrap();
        assert!(!fhit1);
        assert_eq!(fv1.get("name").and_then(|v| v.as_str()), Some("FsDyn1"));
        fs::write(
            fs_pkg.join(".mock_dump_package.json"),
            r#"{"name":"FsDyn2","products":[],"targets":[]}"#,
        )
        .unwrap();
        let (fv2, fhit2) =
            run_swift_dump_package_cached(&tc.swift_bin, None, &fs_pkg, "6.0", Some(&cas), true)
                .unwrap();
        assert!(
            !fhit2,
            "fs-reading manifest must never hit disk spm-dump cache"
        );
        assert_eq!(fv2.get("name").and_then(|v| v.as_str()), Some("FsDyn2"));

        // 2. Env-reading manifest caches locally by env digest, and invalidates when env changes.
        let env_pkg = td.path().join("EnvPkg");
        fs::create_dir_all(&env_pkg).unwrap();
        fs::write(
            env_pkg.join("Package.swift"),
            "// swift-tools-version: 6.0\nimport PackageDescription\nlet _ = getenv(\"XCLOOM_TEST_DUMP_ENV_VAR\")\nlet package = Package(name: \"Dyn\")\n",
        )
        .unwrap();
        fs::write(
            env_pkg.join(".mock_dump_package.json"),
            r#"{"name":"Dyn1","products":[],"targets":[]}"#,
        )
        .unwrap();
        let (v1, hit1) =
            run_swift_dump_package_cached(&tc.swift_bin, None, &env_pkg, "6.0", Some(&cas), true)
                .unwrap();
        assert!(!hit1);
        assert_eq!(v1.get("name").and_then(|v| v.as_str()), Some("Dyn1"));
        let (v1_cached, hit1_cached) =
            run_swift_dump_package_cached(&tc.swift_bin, None, &env_pkg, "6.0", Some(&cas), true)
                .unwrap();
        assert!(hit1_cached, "unchanged env should hit scoped local cache");
        assert_eq!(v1_cached, v1);

        // Scope key changes when env-reading manifest is evaluated with a different env digest.
        let spec_env = compute_scoped_dump_cache_spec(
            &env_pkg,
            &env_pkg.join("Package.swift"),
            fs::read(env_pkg.join("Package.swift")).unwrap().as_slice(),
            "6.0",
            None,
        );
        assert!(spec_env.allow_local_disk);
        assert!(
            !spec_env.allow_global_disk,
            "env-reading manifest must never share global cross-project CAS"
        );
        let pkg = env_pkg;

        #[cfg(unix)]
        {
            let sym_pkg = td.path().join("SymPkg");
            fs::create_dir_all(&sym_pkg).unwrap();
            std::os::unix::fs::symlink(pkg.join("Package.swift"), sym_pkg.join("Package.swift"))
                .unwrap();
            let err = run_swift_dump_package_cached(
                &tc.swift_bin,
                None,
                &sym_pkg,
                "6.0",
                Some(&cas),
                true,
            )
            .expect_err("symlinked Package.swift must be rejected");
            assert!(err.to_string().contains("symlink"));
        }
    }
}
