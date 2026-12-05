//! Local Merkle manifest sync cache (`.xcloom/last-sync.json`), `< 512 KiB` inline delta
//! fast-path for `POST /v1/builds/manifest`, and structured `503 build_capacity_unavailable`
//! error handling.

use crate::args::BuildArgs;
use crate::build_flow::{
    build_remote_manifest_body, format_remote_http_error, inject_fallback_config_manifest_entry,
    put_single_blob_with_policy, upload_batch_or_fallback_with_policy, StreamOutput,
    MAX_UPLOAD_BATCH_BYTES, MAX_UPLOAD_BATCH_FILES,
};
use crate::client_phases::{ms_since, ClientPhases, SyncPath};
use crate::scanner::{
    is_valid_sha256_hex, scan_repo_manifest_with_sync_hints, ScannedRepoFile, ScannedRepoManifest,
    SyncStatHint,
};
use anyhow::{Context, Result};
use base64::Engine as _;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(crate) const LAST_SYNC_SCHEMA_VERSION: u32 = 1;
pub(crate) const MAX_INLINE_DELTA_ENTRIES: usize = 64;
pub(crate) const MAX_INLINE_DELTA_DELETED_PATHS: usize = 256;
pub(crate) const MAX_INLINE_DELTA_BYTES: u64 = 524_288;
const MAX_CACHED_SYNC_SCOPES: usize = 16;

static LAST_SYNC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct LastSyncStore {
    pub(crate) version: u32,
    #[serde(default)]
    pub(crate) scopes: BTreeMap<String, LastSyncState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct LastSyncState {
    pub(crate) server_url: String,
    pub(crate) repo_id: String,
    pub(crate) slot_fingerprint: String,
    pub(crate) base_manifest_id: String,
    pub(crate) saved_at: u64,
    #[serde(default)]
    pub(crate) files: BTreeMap<String, CachedSyncEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct CachedSyncEntry {
    pub(crate) mtime_ns: u128,
    pub(crate) size: u64,
    pub(crate) mode: u32,
    pub(crate) sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct InlineDeltaEntry {
    pub(crate) path: String,
    pub(crate) mode: u32,
    pub(crate) sha256: String,
    pub(crate) content_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct InlineSourceDelta {
    pub(crate) base_manifest_id: String,
    pub(crate) entries: Vec<InlineDeltaEntry>,
    pub(crate) deleted_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InlineDeltaPlan {
    Ready {
        delta: InlineSourceDelta,
        raw_bytes: u64,
        next_files: BTreeMap<String, CachedSyncEntry>,
    },
    Skip {
        reason: &'static str,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DegradedHostInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) host_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) health_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) degraded_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) consecutive_boot_failures: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BuildCapacityUnavailableError {
    pub(crate) lane: String,
    pub(crate) retry_after_secs: Option<u64>,
    pub(crate) degraded_hosts: Vec<DegradedHostInfo>,
    pub(crate) server_message: Option<String>,
}

impl BuildCapacityUnavailableError {
    pub(crate) fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain()
            .find_map(|cause| cause.downcast_ref::<BuildCapacityUnavailableError>())
    }

    fn format_hosts_summary(&self) -> Option<String> {
        if self.degraded_hosts.is_empty() {
            return None;
        }
        let mut parts = Vec::with_capacity(self.degraded_hosts.len());
        for host in &self.degraded_hosts {
            let state = host
                .health_state
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let reason = host
                .degraded_reason
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let mut detail_bits = Vec::new();
            if let Some(r) = reason {
                detail_bits.push(r.to_string());
            }
            if let Some(fails) = host.consecutive_boot_failures.filter(|&n| n > 0) {
                let noun = if fails == 1 {
                    "boot failure"
                } else {
                    "consecutive boot failures"
                };
                detail_bits.push(format!("{fails} {noun}"));
            }
            let body = match (state, detail_bits.is_empty()) {
                (Some(st), false) => format!("{st}: {}", detail_bits.join("; ")),
                (Some(st), true) => st.to_string(),
                (None, false) => detail_bits.join("; "),
                (None, true) => "degraded".to_string(),
            };
            if let Some(hid) = host
                .host_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                parts.push(format!("{hid} ({body})"));
            } else {
                parts.push(body);
            }
        }
        Some(parts.join(", "))
    }

    pub(crate) fn attach_json_fields(&self, err_obj: &mut serde_json::Map<String, Value>) {
        err_obj.insert("lane".to_string(), json!(self.lane));
        if let Some(secs) = self.retry_after_secs {
            err_obj.insert("retry_after_secs".to_string(), json!(secs));
        }
        err_obj.insert("degraded_hosts".to_string(), json!(self.degraded_hosts));
    }
}

impl fmt::Display for BuildCapacityUnavailableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "remote {} build capacity is currently unavailable",
            self.lane
        )?;
        if let Some(summary) = self.format_hosts_summary() {
            write!(f, " ({summary})")?;
        } else if let Some(msg) = self
            .server_message
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("build_capacity_unavailable"))
        {
            write!(f, " ({msg})")?;
        } else {
            write!(f, " (no healthy accepting hosts)")?;
        }
        match (
            self.retry_after_secs,
            self.lane.eq_ignore_ascii_case("macos"),
        ) {
            (Some(secs), true) => write!(
                f,
                ". Retry in {secs}s, or run a local build with `xcloom build --local`."
            ),
            (Some(secs), false) => write!(f, ". Retry in {secs}s or check `xcloom status`."),
            (None, true) => write!(
                f,
                ". Retry shortly, or run a local build with `xcloom build --local`."
            ),
            (None, false) => write!(f, ". Retry shortly or check `xcloom status`."),
        }
    }
}

impl std::error::Error for BuildCapacityUnavailableError {}

/// Parse a `503 Service Unavailable` response carrying `code == "build_capacity_unavailable"`.
pub(crate) fn parse_build_capacity_unavailable(
    status: StatusCode,
    body: &str,
) -> Option<BuildCapacityUnavailableError> {
    if status != StatusCode::SERVICE_UNAVAILABLE {
        return None;
    }
    let v: Value = serde_json::from_str(body).ok()?;
    let code = extract_json_error_code(&v)?;
    if code != "build_capacity_unavailable" {
        return None;
    }
    let lane = v
        .get("lane")
        .and_then(Value::as_str)
        .or_else(|| {
            v.get("error")
                .and_then(|e| e.get("lane"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("macos")
        .to_string();
    let retry_after_secs = v
        .get("retry_after_secs")
        .and_then(Value::as_u64)
        .or_else(|| {
            v.get("error")
                .and_then(|e| e.get("retry_after_secs"))
                .and_then(Value::as_u64)
        });
    let mut degraded_hosts = parse_degraded_hosts(&v);
    if degraded_hosts.is_empty()
        && let Some(reason) = v
            .get("degraded_reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        degraded_hosts.push(DegradedHostInfo {
            host_id: None,
            health_state: Some("degraded".to_string()),
            degraded_reason: Some(reason.to_string()),
            consecutive_boot_failures: None,
        });
    }
    let server_message = v
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| v.get("detail").and_then(Value::as_str))
        .or_else(|| {
            v.get("error")
                .and_then(|e| e.get("message").and_then(Value::as_str))
        })
        .or_else(|| v.get("error").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Some(BuildCapacityUnavailableError {
        lane,
        retry_after_secs,
        degraded_hosts,
        server_message,
    })
}

fn parse_degraded_hosts(v: &Value) -> Vec<DegradedHostInfo> {
    let raw_arr = v
        .get("degraded_hosts")
        .and_then(Value::as_array)
        .or_else(|| {
            v.get("error")
                .and_then(|e| e.get("degraded_hosts"))
                .and_then(Value::as_array)
        });
    let Some(arr) = raw_arr else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Ok(info) = serde_json::from_value::<DegradedHostInfo>(item.clone())
            && (info.host_id.is_some()
                || info.health_state.is_some()
                || info.degraded_reason.is_some()
                || info.consecutive_boot_failures.is_some())
        {
            out.push(info);
            continue;
        }
        if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            out.push(DegradedHostInfo {
                host_id: None,
                health_state: None,
                degraded_reason: Some(s.to_string()),
                consecutive_boot_failures: None,
            });
        }
    }
    out
}

pub(crate) fn extract_json_error_code(v: &Value) -> Option<&str> {
    v.get("code")
        .and_then(Value::as_str)
        .or_else(|| {
            v.get("error")
                .and_then(|e| e.get("code").and_then(Value::as_str))
        })
        .or_else(|| v.get("error").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Normalize a server URL for cache keying (trim, lowercase scheme + host, strip trailing `/`).
pub(crate) fn normalize_server_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Ok(mut parsed) = reqwest::Url::parse(trimmed) {
        parsed.set_fragment(None);
        return parsed.as_str().trim_end_matches('/').to_string();
    }
    trimmed.to_ascii_lowercase()
}

/// Compute a stable per-(server, repo, slot/token, untrusted_pr) cache key and slot fingerprint
/// without ever writing raw bearer tokens onto disk.
pub(crate) fn sync_scope_key(
    server_url: &str,
    ssh_host: &str,
    repo_id: &str,
    slot_hint: &str,
    token: &str,
    untrusted_pr: bool,
) -> (String, String) {
    let canonical_url = normalize_server_url(server_url);
    let mut slot_h = Sha256::new();
    slot_h.update(b"xcloom-slot-fp-v1\0");
    slot_h.update(slot_hint.trim().as_bytes());
    slot_h.update(b"\0");
    slot_h.update(token.trim().as_bytes());
    slot_h.update(b"\0");
    slot_h.update(if untrusted_pr { b"1" } else { b"0" });
    let slot_fingerprint = hex::encode(slot_h.finalize())[..16].to_string();

    let mut key_h = Sha256::new();
    key_h.update(b"xcloom-last-sync-v1\0");
    key_h.update(canonical_url.as_bytes());
    key_h.update(b"\0");
    key_h.update(ssh_host.trim().as_bytes());
    key_h.update(b"\0");
    key_h.update(repo_id.trim().as_bytes());
    key_h.update(b"\0");
    key_h.update(slot_fingerprint.as_bytes());
    let scope_key = hex::encode(key_h.finalize())[..32].to_string();
    (scope_key, slot_fingerprint)
}

fn last_sync_paths(repo_real: &Path) -> (PathBuf, PathBuf) {
    let dir = repo_real.join(".xcloom");
    let file = dir.join("last-sync.json");
    (dir, file)
}

fn is_safe_sync_dir_and_file(dir: &Path, file: &Path) -> bool {
    if let Ok(dmeta) = fs::symlink_metadata(dir)
        && (dmeta.file_type().is_symlink() || !dmeta.is_dir())
    {
        return false;
    }
    if let Ok(fmeta) = fs::symlink_metadata(file)
        && (fmeta.file_type().is_symlink() || !fmeta.is_file())
    {
        return false;
    }
    true
}

fn read_last_sync_store(repo_real: &Path) -> Option<LastSyncStore> {
    let (dir, file) = last_sync_paths(repo_real);
    if !is_safe_sync_dir_and_file(&dir, &file) {
        return None;
    }
    let raw = fs::read_to_string(&file).ok()?;
    let store: LastSyncStore = serde_json::from_str(&raw).ok()?;
    if store.version != LAST_SYNC_SCHEMA_VERSION {
        return None;
    }
    Some(store)
}

pub(crate) fn load_last_sync_state(repo_real: &Path, scope_key: &str) -> Option<LastSyncState> {
    let store = read_last_sync_store(repo_real)?;
    let state = store.scopes.get(scope_key)?.clone();
    if state.base_manifest_id.trim().is_empty() {
        return None;
    }
    Some(state)
}

fn write_last_sync_store_atomic(repo_real: &Path, store: &LastSyncStore) {
    let (dir, file) = last_sync_paths(repo_real);
    if !is_safe_sync_dir_and_file(&dir, &file) {
        return;
    }
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    // Re-check after create_dir_all against symlink races.
    if !is_safe_sync_dir_and_file(&dir, &file) {
        return;
    }
    let Ok(bytes) = serde_json::to_vec_pretty(store) else {
        return;
    };
    let seq = LAST_SYNC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce: u64 = rand::random();
    let tmp = dir.join(format!(
        ".last-sync.{}.{seq}.{nonce:08x}.tmp",
        std::process::id()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let write_ok = opts
        .open(&tmp)
        .and_then(|mut fh| {
            fh.write_all(&bytes)?;
            fh.flush()
        })
        .is_ok();
    if !write_ok {
        let _ = fs::remove_file(&tmp);
        return;
    }
    if fs::rename(&tmp, &file).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

pub(crate) fn save_last_sync_state(repo_real: &Path, scope_key: &str, state: LastSyncState) {
    let mut store = read_last_sync_store(repo_real).unwrap_or(LastSyncStore {
        version: LAST_SYNC_SCHEMA_VERSION,
        scopes: BTreeMap::new(),
    });
    store.version = LAST_SYNC_SCHEMA_VERSION;
    store.scopes.insert(scope_key.to_string(), state);
    while store.scopes.len() > MAX_CACHED_SYNC_SCOPES {
        if let Some(oldest_key) = store
            .scopes
            .iter()
            .min_by_key(|(_, s)| s.saved_at)
            .map(|(k, _)| k.clone())
        {
            store.scopes.remove(&oldest_key);
        } else {
            break;
        }
    }
    write_last_sync_store_atomic(repo_real, &store);
}

pub(crate) fn clear_last_sync_scope(repo_real: &Path, scope_key: &str) {
    let Some(mut store) = read_last_sync_store(repo_real) else {
        return;
    };
    if store.scopes.remove(scope_key).is_some() {
        write_last_sync_store_atomic(repo_real, &store);
    }
}

pub(crate) fn sync_hints_from_state(state: &LastSyncState) -> BTreeMap<String, SyncStatHint> {
    state
        .files
        .iter()
        .filter(|(_, e)| is_valid_sha256_hex(&e.sha256))
        .map(|(path, e)| {
            (
                path.clone(),
                SyncStatHint {
                    mtime_ns: e.mtime_ns,
                    size: e.size,
                    mode: e.mode,
                    sha256: e.sha256.clone(),
                },
            )
        })
        .collect()
}

pub(crate) fn cached_files_from_scanned(
    scanned: &ScannedRepoManifest,
) -> BTreeMap<String, CachedSyncEntry> {
    scanned
        .files
        .iter()
        .map(|(path, f)| {
            (
                path.clone(),
                CachedSyncEntry {
                    mtime_ns: f.mtime_ns,
                    size: f.entry.size,
                    mode: f.entry.mode,
                    sha256: f.entry.sha256.clone(),
                },
            )
        })
        .collect()
}

/// Keep `scanned.files` in exact lockstep with `scanned.manifest` after
/// `inject_fallback_config_manifest_entry` adds/replaces `.xcloom.json` or removes `.velox.json`.
pub(crate) fn reconcile_scanned_files_after_fallback(scanned: &mut ScannedRepoManifest) {
    let live_paths: std::collections::BTreeSet<&str> =
        scanned.manifest.iter().map(|m| m.path.as_str()).collect();
    scanned.files.retain(|k, _| live_paths.contains(k.as_str()));

    for entry in &scanned.manifest {
        let needs_update = match scanned.files.get(&entry.path) {
            Some(existing) => {
                existing.entry.sha256 != entry.sha256
                    || existing.entry.mode != entry.mode
                    || existing.entry.size != entry.size
            }
            None => true,
        };
        if needs_update && let Some(full_path) = scanned.sha_to_path.get(&entry.sha256).cloned() {
            let (mtime_ns, is_symlink) = fs::symlink_metadata(&full_path)
                .map(|sm| {
                    let sym = sm.file_type().is_symlink();
                    let meta = if sym {
                        fs::metadata(&full_path).unwrap_or(sm)
                    } else {
                        sm
                    };
                    let mt = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    (mt, sym)
                })
                .unwrap_or((0, false));
            scanned.files.insert(
                entry.path.clone(),
                ScannedRepoFile {
                    entry: entry.clone(),
                    full_path,
                    mtime_ns,
                    is_symlink,
                },
            );
        }
    }
}

/// Strict client-side path hygiene mirror of the server's `inline_delta` path validator.
pub(crate) fn is_safe_inline_delta_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains('\0') {
        return false;
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        if seg.eq_ignore_ascii_case(".git")
            || seg.eq_ignore_ascii_case(".xcloom")
            || seg.eq_ignore_ascii_case(".velox")
        {
            return false;
        }
    }
    true
}

/// Compute a validated `< 512 KiB` inline delta against `prev`, or explain why full sync is required.
pub(crate) fn build_inline_delta_plan(
    prev: &LastSyncState,
    scanned: &ScannedRepoManifest,
) -> InlineDeltaPlan {
    let base_manifest_id = prev.base_manifest_id.trim();
    if base_manifest_id.is_empty() {
        return InlineDeltaPlan::Skip {
            reason: "missing_base_manifest_id",
        };
    }

    let mut deleted_paths: Vec<String> = Vec::new();
    for old_path in prev.files.keys() {
        if !scanned.files.contains_key(old_path) {
            if !is_safe_inline_delta_path(old_path) {
                return InlineDeltaPlan::Skip {
                    reason: "unsafe_deleted_path",
                };
            }
            deleted_paths.push(old_path.clone());
            if deleted_paths.len() > MAX_INLINE_DELTA_DELETED_PATHS {
                return InlineDeltaPlan::Skip {
                    reason: "too_many_deleted_paths",
                };
            }
        }
    }

    let mut changed_files: Vec<&ScannedRepoFile> = Vec::new();
    let mut est_bytes = 0u64;
    for (path, cur) in &scanned.files {
        let unchanged = prev.files.get(path).is_some_and(|old| {
            old.sha256 == cur.entry.sha256 && old.mode == cur.entry.mode && !cur.is_symlink
        });
        if unchanged {
            continue;
        }
        if cur.is_symlink {
            return InlineDeltaPlan::Skip {
                reason: "symlink_in_delta",
            };
        }
        if !is_safe_inline_delta_path(path) {
            return InlineDeltaPlan::Skip {
                reason: "unsafe_changed_path",
            };
        }
        changed_files.push(cur);
        if changed_files.len() > MAX_INLINE_DELTA_ENTRIES {
            return InlineDeltaPlan::Skip {
                reason: "too_many_changed_files",
            };
        }
        est_bytes = est_bytes.saturating_add(cur.entry.size);
        if est_bytes > MAX_INLINE_DELTA_BYTES {
            return InlineDeltaPlan::Skip {
                reason: "delta_bytes_exceed_limit",
            };
        }
    }

    let mut next_files = cached_files_from_scanned(scanned);
    let mut entries = Vec::with_capacity(changed_files.len());
    let mut raw_bytes = 0u64;
    for cur in changed_files {
        // Re-check symlink_metadata right before reading to guard against TOCTOU symlink swaps.
        let Ok(smeta) = fs::symlink_metadata(&cur.full_path) else {
            return InlineDeltaPlan::Skip {
                reason: "changed_file_disappeared",
            };
        };
        if smeta.file_type().is_symlink() || !smeta.is_file() {
            return InlineDeltaPlan::Skip {
                reason: "symlink_in_delta",
            };
        }
        let Ok(bytes) = fs::read(&cur.full_path) else {
            return InlineDeltaPlan::Skip {
                reason: "changed_file_unreadable",
            };
        };
        raw_bytes = raw_bytes.saturating_add(bytes.len() as u64);
        if raw_bytes > MAX_INLINE_DELTA_BYTES {
            return InlineDeltaPlan::Skip {
                reason: "delta_bytes_exceed_limit",
            };
        }
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let mtime_ns = smeta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(cur.mtime_ns);
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            smeta.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode = cur.entry.mode;

        next_files.insert(
            cur.entry.path.clone(),
            CachedSyncEntry {
                mtime_ns,
                size: bytes.len() as u64,
                mode,
                sha256: sha256.clone(),
            },
        );
        entries.push(InlineDeltaEntry {
            path: cur.entry.path.clone(),
            mode,
            sha256,
            content_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
        });
    }

    InlineDeltaPlan::Ready {
        delta: InlineSourceDelta {
            base_manifest_id: base_manifest_id.to_string(),
            entries,
            deleted_paths,
        },
        raw_bytes,
        next_files,
    }
}

/// Build the `POST /v1/builds/manifest` JSON body for the inline-delta fast path.
/// Intentionally omits the `"manifest"` key so rolled-back servers that do not support
/// `inline_delta` fail closed with HTTP 422 rather than enqueueing an empty-manifest build.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_remote_inline_delta_body(
    repo_id: &str,
    mode: &str,
    effective_ref: &str,
    scheme: &str,
    team_id: &str,
    delta: &InlineSourceDelta,
    mut extra: Value,
    required_xcode: Option<&str>,
    args: &BuildArgs,
) -> Value {
    crate::build_flow::apply_remote_build_extra_fields(&mut extra, args);
    if mode == "build" && args.download_app.is_some() {
        extra["return_unsigned_app"] = json!(true);
    }
    let mut body = json!({
        "repo_id": repo_id,
        "mode": mode,
        "ref": effective_ref,
        "scheme": scheme,
        "team_id": team_id,
        "inline_delta": delta,
        "extra": extra,
    });
    if let Some(rx) = required_xcode {
        body["required_xcode"] = json!(rx);
    }
    body
}

/// Decide whether a failed inline-delta `POST /v1/builds/manifest` response should transparently
/// fall back to the full source-sync path instead of failing the build.
pub(crate) fn should_fallback_from_inline_delta(
    status: StatusCode,
    body: &str,
) -> Option<&'static str> {
    if status == StatusCode::SERVICE_UNAVAILABLE
        || status == StatusCode::UNAUTHORIZED
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
    {
        return None;
    }

    if let Ok(v) = serde_json::from_str::<Value>(body)
        && let Some(code) = extract_json_error_code(&v)
    {
        match code {
            "base_manifest_not_found"
                if matches!(
                    status,
                    StatusCode::NOT_FOUND | StatusCode::FORBIDDEN | StatusCode::BAD_REQUEST
                ) =>
            {
                return Some("base_manifest_not_found");
            }
            "inline_delta_too_large"
                if matches!(
                    status,
                    StatusCode::PAYLOAD_TOO_LARGE | StatusCode::BAD_REQUEST
                ) =>
            {
                return Some("inline_delta_too_large");
            }
            "invalid_inline_delta_path" if status == StatusCode::BAD_REQUEST => {
                return Some("invalid_inline_delta_path");
            }
            "inline_delta_checksum_mismatch" if status == StatusCode::BAD_REQUEST => {
                return Some("inline_delta_checksum_mismatch");
            }
            _ => {}
        }
    }

    if status == StatusCode::PAYLOAD_TOO_LARGE {
        return Some("inline_delta_too_large");
    }
    if status == StatusCode::UNPROCESSABLE_ENTITY {
        return Some("server_unsupported_inline_delta");
    }
    if status == StatusCode::BAD_REQUEST {
        let lower = body.to_ascii_lowercase();
        if lower.contains("inline_delta")
            || lower.contains("base_manifest")
            || (lower.contains("missing field") && lower.contains("manifest"))
        {
            return Some("server_rejected_inline_delta");
        }
    }
    None
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn extract_source_manifest_id(build: &Value) -> Option<String> {
    build
        .get("source_manifest_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub(crate) struct RemoteBuildSubmitInput<'a> {
    pub(crate) http: &'a Client,
    pub(crate) logical_url: &'a str,
    pub(crate) active_url: &'a str,
    pub(crate) ssh_host: &'a str,
    pub(crate) token: &'a str,
    pub(crate) slot_hint: &'a str,
    pub(crate) repo_dir: &'a Path,
    pub(crate) repo_id: &'a str,
    pub(crate) mode: &'a str,
    pub(crate) scheme: &'a str,
    pub(crate) team_id: &'a str,
    pub(crate) extra: Value,
    pub(crate) required_xcode: Option<&'a str>,
    pub(crate) args: &'a BuildArgs,
    pub(crate) stream_out: StreamOutput,
    /// Receives `sync_path`, `scan_ms`, `inline_delta_fallback_ms`, `upload_ms`, `create_ms`.
    pub(crate) phases: &'a mut ClientPhases,
}

/// Scan the repository with `.xcloom/last-sync.json` stat reuse, try the `< 512 KiB` inline-delta
/// fast path on `POST /v1/builds/manifest`, and fall back seamlessly to full blob+manifest sync
/// whenever needed.
pub(crate) async fn submit_remote_build_manifest(inp: RemoteBuildSubmitInput<'_>) -> Result<Value> {
    submit_remote_build_manifest_with_retry_policy(
        inp,
        crate::cloud_http::RetryPolicy::for_control_plane_restart(),
    )
    .await
}

pub(crate) async fn submit_remote_build_manifest_with_retry_policy(
    inp: RemoteBuildSubmitInput<'_>,
    retry_policy: crate::cloud_http::RetryPolicy,
) -> Result<Value> {
    let scan_start = Instant::now();
    let repo_real = fs::canonicalize(inp.repo_dir)
        .with_context(|| format!("resolving repo {}", inp.repo_dir.display()))?;
    let (scope_key, slot_fingerprint) = sync_scope_key(
        inp.logical_url,
        inp.ssh_host,
        inp.repo_id,
        inp.slot_hint,
        inp.token,
        inp.args.untrusted_pr,
    );
    let prev_state = load_last_sync_state(&repo_real, &scope_key);
    let sync_hints = prev_state.as_ref().map(sync_hints_from_state);

    let mut scanned = scan_repo_manifest_with_sync_hints(
        &repo_real,
        &inp.args.git_ref,
        inp.args.dirty,
        sync_hints.as_ref(),
    )?;
    inject_fallback_config_manifest_entry(
        &repo_real,
        inp.args.fallback_config.as_deref(),
        inp.args.untrusted_pr,
        &mut scanned.manifest,
        &mut scanned.sha_to_path,
    )?;
    reconcile_scanned_files_after_fallback(&mut scanned);
    inp.phases.scan_ms = Some(ms_since(scan_start));

    let canonical_server_url = normalize_server_url(inp.logical_url);
    if let Some(ref prev) = prev_state {
        let delta_start = Instant::now();
        if let InlineDeltaPlan::Ready {
            delta,
            raw_bytes,
            next_files,
        } = build_inline_delta_plan(prev, &scanned)
        {
            let changed_n = delta.entries.len();
            let deleted_n = delta.deleted_paths.len();
            inp.stream_out.emit_line(&format!(
                "xcloom: inline delta sync ({changed_n} changed, {deleted_n} deleted, {:.1} KB)...",
                raw_bytes as f64 / 1024.0
            ));
            let delta_body = build_remote_inline_delta_body(
                inp.repo_id,
                inp.mode,
                &scanned.effective_ref,
                inp.scheme,
                inp.team_id,
                &delta,
                inp.extra.clone(),
                inp.required_xcode,
                inp.args,
            );
            // Safe retry via `Idempotency-Key` requires control-plane `>= W1-B` deployed ahead of
            // CLI (standard server-first rollout; older servers ignore the header).
            let delta_idempotency_key = xcloom_core::generate_uuid_v4();
            let (status, text) = crate::cloud_http::send_with_retry(
                "POST /v1/builds/manifest",
                crate::cloud_http::Replay::Safe,
                retry_policy,
                || {
                    inp.http
                        .post(format!("{}/v1/builds/manifest", inp.active_url))
                        .bearer_auth(inp.token)
                        .header("Idempotency-Key", &delta_idempotency_key)
                        .json(&delta_body)
                },
            )
            .await?;

            if status.is_success() {
                let build = crate::cloud_http::json_body("POST /v1/builds/manifest", &text)?;
                if let Some(new_mid) = extract_source_manifest_id(&build) {
                    save_last_sync_state(
                        &repo_real,
                        &scope_key,
                        LastSyncState {
                            server_url: canonical_server_url,
                            repo_id: inp.repo_id.to_string(),
                            slot_fingerprint,
                            base_manifest_id: new_mid,
                            saved_at: now_unix_secs(),
                            files: next_files,
                        },
                    );
                } else if changed_n == 0 && deleted_n == 0 {
                    save_last_sync_state(
                        &repo_real,
                        &scope_key,
                        LastSyncState {
                            server_url: canonical_server_url,
                            repo_id: inp.repo_id.to_string(),
                            slot_fingerprint,
                            base_manifest_id: prev.base_manifest_id.clone(),
                            saved_at: now_unix_secs(),
                            files: next_files,
                        },
                    );
                } else {
                    clear_last_sync_scope(&repo_real, &scope_key);
                }
                inp.phases.sync_path = Some(SyncPath::InlineDelta);
                inp.phases.create_ms = Some(ms_since(delta_start));
                return Ok(build);
            }

            if let Some(fallback_reason) = should_fallback_from_inline_delta(status, &text) {
                inp.stream_out.emit_line(&format!(
                    "xcloom: inline delta unavailable ({fallback_reason}); falling back to full source sync..."
                ));
                clear_last_sync_scope(&repo_real, &scope_key);
                inp.phases.inline_delta_fallback_ms = Some(ms_since(delta_start));
            } else {
                return Err(format_remote_http_error(status, &text));
            }
        }
    }

    // Full source-sync path (cold run, ineligible delta, or transparent fallback).
    inp.phases.sync_path = Some(SyncPath::Full);
    let upload_start = Instant::now();
    let unique_hashes: Vec<String> = scanned.sha_to_path.keys().cloned().collect();
    let miss_body = json!({ "hashes": unique_hashes });
    let (miss_status, miss_text) = crate::cloud_http::send_with_retry(
        "POST /v1/blobs/missing",
        crate::cloud_http::Replay::Safe,
        retry_policy,
        || {
            inp.http
                .post(format!("{}/v1/blobs/missing", inp.active_url))
                .bearer_auth(inp.token)
                .json(&miss_body)
        },
    )
    .await?;
    if !miss_status.is_success() {
        return Err(format_remote_http_error(miss_status, &miss_text));
    }
    let miss_json = crate::cloud_http::json_body("POST /v1/blobs/missing", &miss_text)?;
    let missing_list: Vec<String> = miss_json["missing"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    if !missing_list.is_empty() {
        let mut total_bytes = 0u64;
        let mut small_batch: Vec<(String, Vec<u8>)> = Vec::new();
        let mut small_batch_bytes = 0usize;
        let mut large_hashes: Vec<String> = Vec::new();

        for h in &missing_list {
            if let Some(p) = scanned.sha_to_path.get(h) {
                let sz = p.metadata().map(|m| m.len()).unwrap_or(0);
                total_bytes += sz;
                if sz <= 8 * 1024 * 1024 {
                    small_batch.push((h.clone(), fs::read(p)?));
                } else {
                    large_hashes.push(h.clone());
                }
            }
        }
        let noun = if missing_list.len() == 1 {
            "file"
        } else {
            "files"
        };
        inp.stream_out.emit_line(&format!(
            "xcloom: uploading {} changed {noun} ({:.2} MB)...",
            missing_list.len(),
            total_bytes as f64 / 1e6
        ));

        let mut cur_chunk: Vec<(String, Vec<u8>)> = Vec::new();
        for (h, bytes) in small_batch {
            small_batch_bytes += bytes.len();
            cur_chunk.push((h, bytes));
            if cur_chunk.len() >= MAX_UPLOAD_BATCH_FILES
                || small_batch_bytes >= MAX_UPLOAD_BATCH_BYTES
            {
                upload_batch_or_fallback_with_policy(
                    inp.http,
                    inp.active_url,
                    inp.token,
                    &cur_chunk,
                    retry_policy,
                )
                .await?;
                cur_chunk.clear();
                small_batch_bytes = 0;
            }
        }
        if !cur_chunk.is_empty() {
            upload_batch_or_fallback_with_policy(
                inp.http,
                inp.active_url,
                inp.token,
                &cur_chunk,
                retry_policy,
            )
            .await?;
        }

        for h in large_hashes {
            if let Some(p) = scanned.sha_to_path.get(&h) {
                put_single_blob_with_policy(
                    inp.http,
                    inp.active_url,
                    inp.token,
                    &h,
                    p,
                    retry_policy,
                )
                .await?;
            }
        }
    } else {
        inp.stream_out.emit_line(&format!(
            "xcloom: source unchanged (0 files uploaded, {} tracked)",
            scanned.manifest.len()
        ));
    }

    inp.phases.upload_ms = Some(ms_since(upload_start));
    let create_start = Instant::now();
    let mf_body = build_remote_manifest_body(
        inp.repo_id,
        inp.mode,
        &scanned.effective_ref,
        inp.scheme,
        inp.team_id,
        &scanned.manifest,
        inp.extra,
        inp.required_xcode,
        inp.args,
    );
    // Always mint a fresh idempotency key for the full-manifest payload so an inline-delta
    // fallback never collides with `409 idempotency_key_payload_mismatch`.
    // Safe retry via `Idempotency-Key` requires control-plane `>= W1-B` deployed ahead of CLI
    // (standard server-first rollout; older servers ignore the header).
    let manifest_idempotency_key = xcloom_core::generate_uuid_v4();
    let (mf_status, mf_text) = crate::cloud_http::send_with_retry(
        "POST /v1/builds/manifest",
        crate::cloud_http::Replay::Safe,
        retry_policy,
        || {
            inp.http
                .post(format!("{}/v1/builds/manifest", inp.active_url))
                .bearer_auth(inp.token)
                .header("Idempotency-Key", &manifest_idempotency_key)
                .json(&mf_body)
        },
    )
    .await?;
    if !mf_status.is_success() {
        return Err(format_remote_http_error(mf_status, &mf_text));
    }
    let build = crate::cloud_http::json_body("POST /v1/builds/manifest", &mf_text)?;
    if let Some(new_mid) = extract_source_manifest_id(&build) {
        save_last_sync_state(
            &repo_real,
            &scope_key,
            LastSyncState {
                server_url: canonical_server_url,
                repo_id: inp.repo_id.to_string(),
                slot_fingerprint,
                base_manifest_id: new_mid,
                saved_at: now_unix_secs(),
                files: cached_files_from_scanned(&scanned),
            },
        );
    }
    inp.phases.create_ms = Some(ms_since(create_start));
    Ok(build)
}

#[cfg(test)]
#[path = "source_sync_tests.rs"]
mod tests;
