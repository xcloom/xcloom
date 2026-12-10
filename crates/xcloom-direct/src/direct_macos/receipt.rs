//! Sound, fail-closed top-level build receipt for `build_macos_direct`.
//!
//! On a no-op rebuild (`B`), validates all tracked input files, watched directories, optional git
//! HEAD/index state, cache epoch sentinel, and `.app` bundle / IPA / dSYM outputs in parallel
//! (`rayon`), returning the complete `MacosDirectBuildResult` (including exact cached compiler
//! `diagnostics` and `warnings`) in ~15–40 ms instead of walking hundreds of targets and scripts.
//!
//! Fail-closed guarantees:
//! - Any file modified within 2 seconds of `now` is verified by full SHA-256 content hash (catching
//!   same-second, same-size in-place overwrites).
//! - Any watched directory modified within 2 seconds of `now` has its sorted immediate child names
//!   & entry kinds hashed and compared (catching same-second file additions/removals/renames).
//! - Any target with a non-memoizable shell script phase (e.g. scripts calling `date`, `uuidgen`,
//!   `RANDOM`, `curl`, `xcodebuild`), hybrid-delegated targets, or watchOS companion apps disables
//!   receipt persistence cleanly.
//! - Clearing `cache_dir` (missing/changed `.receipt-epoch`), setting `XCLOOM_NO_CACHE=1` /
//!   `XCLOOM_DIRECT_NO_CACHE=1` / `XCLOOM_DIRECT_RECEIPT=0`, or mutating any build option,
//!   toolchain version, `extra_build_settings`, `script_env`, or `.app` output immediately
//!   invalidates the receipt.

use super::*;
use crate::pbxproj_build::{
    collect_cocoapods_cache_input_files, unique_cache_tmp_path, PbxProject, PbxResourceItem,
    ResolvedPbxTarget,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use xcloom_sign::SigningMaterial;

pub(super) mod hex32 {
    use serde::{Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s: String = serde::Deserialize::deserialize(d)?;
        let raw = hex::decode(&s).map_err(serde::de::Error::custom)?;
        raw.try_into()
            .map_err(|_| serde::de::Error::custom("expected 32-byte hex digest"))
    }
}

mod opt_hex32 {
    use serde::{Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        opt: &Option<[u8; 32]>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match opt {
            Some(bytes) => s.serialize_some(&hex::encode(bytes)),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        let opt: Option<String> = serde::Deserialize::deserialize(d)?;
        match opt {
            None => Ok(None),
            Some(s) => {
                let raw = hex::decode(&s).map_err(serde::de::Error::custom)?;
                let arr: [u8; 32] = raw
                    .try_into()
                    .map_err(|_| serde::de::Error::custom("expected 32-byte hex digest"))?;
                Ok(Some(arr))
            }
        }
    }
}

const DIRECT_BUILD_RECEIPT_SCHEMA: u32 = 3;
const RECEIPT_EPOCH_FILE: &str = ".receipt-epoch";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ReceiptFileStamp {
    len: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    ino: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReceiptFileEntry {
    path: PathBuf,
    len: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    ino: u64,
    #[serde(with = "hex32")]
    sha256: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReceiptWatchedDir {
    path: PathBuf,
    mtime_sec: i64,
    mtime_nsec: u32,
    ino: u64,
    #[serde(with = "hex32")]
    children_sha256: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReceiptGitCheck {
    repo_root: PathBuf,
    branch: String,
    head_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git_index_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git_index_stamp: Option<ReceiptFileStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dirty_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DirectBuildReceipt {
    schema_version: u32,
    request_digest: String,
    cache_epoch_path: PathBuf,
    cache_epoch_stamp: ReceiptFileStamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git_check: Option<ReceiptGitCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_hex32")]
    inherited_env_digest: Option<[u8; 32]>,
    watched_dirs: Vec<ReceiptWatchedDir>,
    absent_paths: Vec<PathBuf>,
    input_files: Vec<ReceiptFileEntry>,
    output_files: Vec<ReceiptFileEntry>,
    app_dir_stat: DirTreeStatSig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_swiftmodule_stat: Option<(PathBuf, DirTreeStatSig)>,
    result: MacosDirectBuildResult,
}

fn inherited_process_env_digest() -> [u8; 32] {
    let mut vars: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "XCLOOM_DIRECT_PROFILE"
                    | "XCLOOM_DIRECT_PROFILE_ALL"
                    | "XCLOOM_DIRECT_RECEIPT"
                    | "OLDPWD"
                    | "SHLVL"
                    | "_"
            )
        })
        .collect();
    vars.sort();
    let mut h = Sha256::new();
    h.update(b"xcloom-inherited-env-v1\0");
    for (k, v) in vars {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    h.finalize().into()
}

pub(super) fn direct_build_receipt_enabled() -> bool {
    if direct_no_cache_env_enabled() {
        return false;
    }
    if std::env::var("XCLOOM_NO_CACHE").as_deref() == Ok("1") {
        return false;
    }
    if std::env::var("XCLOOM_DIRECT_RECEIPT").as_deref() == Ok("0") {
        return false;
    }
    true
}

fn stat_file_stamp(path: &Path) -> Option<ReceiptFileStamp> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    let (mtime_sec, mtime_nsec, ino) = {
        use std::os::unix::fs::MetadataExt;
        (meta.mtime(), meta.mtime_nsec() as u32, meta.ino())
    };
    #[cfg(not(unix))]
    let (mtime_sec, mtime_nsec, ino) = {
        let (sec, nsec) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
            .unwrap_or((0, 0));
        (sec, nsec, 0u64)
    };
    Some(ReceiptFileStamp {
        len: meta.len(),
        mtime_sec,
        mtime_nsec,
        ino,
    })
}

fn stat_dir_meta(dir: &Path) -> Option<(i64, u32, u64)> {
    let meta = fs::metadata(dir).ok()?;
    if !meta.is_dir() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.mtime(), meta.mtime_nsec() as u32, meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let (sec, nsec) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
            .unwrap_or((0, 0));
        Some((sec, nsec, 0u64))
    }
}

fn hash_dir_immediate_children(dir: &Path) -> Option<[u8; 32]> {
    let rd = fs::read_dir(dir).ok()?;
    let mut items: Vec<(String, u8)> = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if name == ".DS_Store" {
            continue;
        }
        let kind = match ent.file_type() {
            Ok(ft) if ft.is_symlink() => b'L',
            Ok(ft) if ft.is_dir() => b'D',
            Ok(ft) if ft.is_file() => b'F',
            _ => b'?',
        };
        items.push((name, kind));
    }
    items.sort();
    let mut h = Sha256::new();
    h.update(b"xcloom-dir-children-v1\0");
    for (name, kind) in items {
        h.update([kind]);
        h.update(name.as_bytes());
        h.update(b"\0");
    }
    Some(h.finalize().into())
}

fn record_file_entry(path: &Path, stat_cache: Option<&StatHashCache>) -> Option<ReceiptFileEntry> {
    let st = stat_file_stamp(path)?;
    let sha256 = if let Some(sc) = stat_cache {
        sc.hash_file(path).ok()?.1
    } else {
        let bytes = fs::read(path).ok()?;
        Sha256::digest(&bytes).into()
    };
    Some(ReceiptFileEntry {
        path: path.to_path_buf(),
        len: st.len,
        mtime_sec: st.mtime_sec,
        mtime_nsec: st.mtime_nsec,
        ino: st.ino,
        sha256,
    })
}

fn validate_file_entry(entry: &ReceiptFileEntry, cutoff_sec: i64) -> bool {
    let Some(cur) = stat_file_stamp(&entry.path) else {
        return false;
    };
    if cur.len != entry.len {
        return false;
    }
    if cur.mtime_sec < cutoff_sec
        && cur.mtime_sec == entry.mtime_sec
        && cur.mtime_nsec == entry.mtime_nsec
        && cur.ino == entry.ino
    {
        return true;
    }
    // Same-second or touched file: verify exact content SHA-256 (fail closed).
    if cur.mtime_sec != entry.mtime_sec
        || cur.mtime_nsec != entry.mtime_nsec
        || cur.ino != entry.ino
    {
        return false;
    }
    let Ok(bytes) = fs::read(&entry.path) else {
        return false;
    };
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    digest == entry.sha256
}

fn validate_watched_dir(entry: &ReceiptWatchedDir, cutoff_sec: i64) -> bool {
    let Some((mtime_sec, mtime_nsec, ino)) = stat_dir_meta(&entry.path) else {
        return false;
    };
    if mtime_sec != entry.mtime_sec || mtime_nsec != entry.mtime_nsec || ino != entry.ino {
        return false;
    }
    if mtime_sec < cutoff_sec {
        return true;
    }
    hash_dir_immediate_children(&entry.path).is_some_and(|d| d == entry.children_sha256)
}

fn hash_signing_material(h: &mut Sha256, mat: &SigningMaterial) {
    match mat {
        SigningMaterial::AdHoc => h.update(b"adhoc\0"),
        SigningMaterial::Certificate { certs_der, .. } => {
            h.update(b"cert\0");
            h.update((certs_der.len() as u64).to_le_bytes());
            for c in certs_der {
                h.update((c.len() as u64).to_le_bytes());
                h.update(c);
            }
        }
    }
}

pub(super) fn compute_direct_build_request_digest(
    opts: &MacosDirectBuildOptions,
    tc: &MacosDirectToolchain,
) -> String {
    compute_direct_build_request_digest_with_env(opts, tc, std::env::vars())
}

fn compute_direct_build_request_digest_with_env(
    opts: &MacosDirectBuildOptions,
    tc: &MacosDirectToolchain,
    env_vars: impl IntoIterator<Item = (String, String)>,
) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-direct-receipt-req-v2\0");
    h.update(b"PKG:");
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    h.update(b"\0");
    if let Ok(exe) = std::env::current_exe() {
        let exe_canon = fs::canonicalize(&exe).unwrap_or(exe);
        h.update(b"EXE:");
        h.update(exe_canon.to_string_lossy().as_bytes());
        h.update(b"\0");
        if let Some(st) = stat_file_stamp(&exe_canon) {
            h.update(st.len.to_le_bytes());
            h.update(st.mtime_sec.to_le_bytes());
            h.update(st.mtime_nsec.to_le_bytes());
            h.update(st.ino.to_le_bytes());
        }
    }
    let proj_canon =
        fs::canonicalize(&opts.project_path).unwrap_or_else(|_| opts.project_path.clone());
    h.update(proj_canon.to_string_lossy().as_bytes());
    h.update(b"\0");
    h.update(format!("{:?}", opts.project_kind).as_bytes());
    h.update(b"\0");
    h.update(opts.platform.as_str().as_bytes());
    h.update(b"\0");
    h.update(opts.scheme_or_target.as_deref().unwrap_or("").as_bytes());
    h.update(b"\0");
    h.update(opts.configuration.as_bytes());
    h.update(b"\0");
    h.update([
        u8::from(opts.hot_ready),
        u8::from(opts.source_tags),
        opts.dev_layout.as_u8(),
        u8::from(opts.no_runtime),
        u8::from(opts.untrusted_pr),
    ]);
    let variant_id = opts.effective_variant().id();
    h.update(b"VAR:");
    h.update(variant_id.as_str().as_bytes());
    h.update(b"\0");
    // The scheme checks differ by use (an archive also checks the Archive action), so a receipt
    // saved by a build must not answer an archive.
    h.update(format!("SU:{:?}\0", opts.scheme_use).as_bytes());
    h.update(tc.developer_dir.to_string_lossy().as_bytes());
    h.update(b"\0");
    h.update(tc.xcode_product_build.as_bytes());
    h.update(b"\0");
    h.update(tc.swift_version.as_bytes());
    h.update(b"\0");
    h.update(tc.clang_version.as_bytes());
    h.update(b"\0");
    h.update(tc.sdk_path.to_string_lossy().as_bytes());
    h.update(b"\0");
    h.update(tc.sdk_version.as_bytes());
    h.update(b"\0");
    h.update(tc.sdk_build_version.as_bytes());
    h.update(b"\0");
    h.update(tc.host_os_build.as_bytes());
    h.update(b"\0");
    h.update(opts.work_dir.to_string_lossy().as_bytes());
    h.update(b"\0");
    h.update(opts.cache_dir.to_string_lossy().as_bytes());
    h.update(b"\0");
    if let Some(ref g) = opts.global_cache_dir {
        h.update(g.to_string_lossy().as_bytes());
    }
    h.update(b"\0");
    for sp in &opts.cloned_source_packages_dirs {
        h.update(sp.to_string_lossy().as_bytes());
        h.update(b"\0");
    }
    h.update([
        u8::from(opts.allow_untrusted_plugins),
        u8::from(opts.allow_run_scripts),
        u8::from(opts.code_sign),
        u8::from(opts.adhoc_inspect),
        u8::from(opts.generate_dsyms),
        u8::from(opts.emit_app_swiftmodule),
    ]);
    h.update(format!("{:?}", opts.sandbox_mode).as_bytes());
    h.update(b"\0");
    for u in &opts.allow_unsupported {
        h.update(u.as_bytes());
        h.update(b"\0");
    }
    h.update(opts.team_id.as_bytes());
    h.update(b"\0");
    hash_signing_material(&mut h, &opts.signing_material);
    for (k, v) in &opts.extra_build_settings {
        h.update(b"BS:");
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    for (k, v) in &opts.script_env {
        h.update(b"SE:");
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    if let Some(ref p) = opts.profile_path {
        h.update(b"PP:");
        h.update(p.to_string_lossy().as_bytes());
        h.update(b"\0");
    }
    for p in &opts.extension_profile_paths {
        h.update(b"EP:");
        h.update(p.to_string_lossy().as_bytes());
        h.update(b"\0");
    }
    for p in &opts.profile_search_dirs {
        h.update(b"PS:");
        h.update(p.to_string_lossy().as_bytes());
        h.update(b"\0");
    }
    let effective_pcache = if opts.provisioning_cache_dir.is_some()
        || opts.platform != xcloom_core::config::ApplePlatform::IosSimulator
    {
        xcloom_asc::resolve_provisioning_cache_dir(opts.provisioning_cache_dir.as_deref())
    } else {
        None
    };
    if let Some(ref p) = effective_pcache {
        h.update(b"PC:");
        h.update(p.to_string_lossy().as_bytes());
        h.update(b"\0");
    }
    if let Some(ref raw) = opts.provisioning_cache_dir
        && effective_pcache.as_ref() != Some(raw)
    {
        h.update(b"PCR:");
        h.update(raw.to_string_lossy().as_bytes());
        h.update(b"\0");
    }
    if let Some(ref p) = opts.output_ipa {
        h.update(b"IPA:");
        h.update(p.to_string_lossy().as_bytes());
        h.update(b"\0");
    }
    if let Some(ref p) = opts.workspace_confine_root {
        h.update(b"WC:");
        h.update(p.to_string_lossy().as_bytes());
        h.update(b"\0");
    }
    // Fold DEVELOPER_DIR and ALL `XCLOOM_*` env vars (excluding pure diagnostic/profile toggles)
    // so flipping any build-affecting feature flag immediately invalidates prior receipts.
    let mut env_filtered: Vec<(String, String)> = env_vars
        .into_iter()
        .filter(|(k, _)| {
            k == "DEVELOPER_DIR"
                || (k.starts_with("XCLOOM_")
                    && !matches!(
                        k.as_str(),
                        "XCLOOM_DIRECT_PROFILE"
                            | "XCLOOM_DIRECT_PROFILE_ALL"
                            | "XCLOOM_DIRECT_RECEIPT"
                    ))
        })
        .collect();
    env_filtered.sort();
    for (k, v) in env_filtered {
        h.update(b"ENV:");
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    hex::encode(h.finalize())
}

fn receipt_file_path(work_dir: &Path, request_digest: &str) -> PathBuf {
    work_dir.join(format!(
        "direct-build-receipt-v1-{}.json",
        &request_digest[..16]
    ))
}

fn ensure_cache_epoch_file(cache_dir: &Path) -> Option<(PathBuf, ReceiptFileStamp)> {
    let p = cache_dir.join(RECEIPT_EPOCH_FILE);
    if !p.is_file() {
        let _ = fs::create_dir_all(cache_dir);
        let _ = fs::write(&p, b"v1\n");
    }
    let st = stat_file_stamp(&p)?;
    Some((p, st))
}

fn resolve_git_index_path(repo_root: &Path) -> Option<PathBuf> {
    let dot_git = repo_root.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    let git_dir = if meta.is_dir() {
        dot_git
    } else if meta.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let rel = raw.trim().strip_prefix("gitdir:")?.trim();
        if Path::new(rel).is_absolute() {
            PathBuf::from(rel)
        } else {
            repo_root.join(rel)
        }
    } else {
        return None;
    };
    let idx = git_dir.join("index");
    idx.is_file().then_some(idx)
}

/// Fast-path validation of a persisted [`DirectBuildReceipt`]. Returns `Some(result)` ONLY when
/// every tracked input file, watched directory, absent-path guard, cache epoch sentinel, optional
/// git HEAD/index state, and output `.app` / IPA / dSYM artifact matches identically.
pub(super) fn try_validate_direct_build_receipt(
    work_dir: &Path,
    request_digest: &str,
    pre_receipt_plan_ms: u64,
    t_total: Instant,
) -> Option<MacosDirectBuildResult> {
    if !direct_build_receipt_enabled() {
        return None;
    }
    let t_chk = Instant::now();
    let path = receipt_file_path(work_dir, request_digest);
    let raw = fs::read_to_string(&path).ok()?;
    let receipt: DirectBuildReceipt = serde_json::from_str(&raw).ok()?;
    if receipt.schema_version != DIRECT_BUILD_RECEIPT_SCHEMA
        || receipt.request_digest != request_digest
    {
        return None;
    }
    // Verify cache_dir was not cleared since the receipt was written.
    let cur_epoch = stat_file_stamp(&receipt.cache_epoch_path)?;
    if cur_epoch != receipt.cache_epoch_stamp {
        return None;
    }
    // Verify inherited process environment when memoizable shell scripts exist.
    if let Some(exp_env) = receipt.inherited_env_digest
        && inherited_process_env_digest() != exp_env
    {
        return None;
    }
    // Verify fast git branch/HEAD + index stamps first (0.1 ms).
    if let Some(ref gc) = receipt.git_check {
        let (branch, head_sha) = read_git_branch_and_head_fast(&gc.repo_root)?;
        if branch != gc.branch || head_sha != gc.head_sha {
            return None;
        }
        if let (Some(idx_p), Some(exp_st)) = (&gc.git_index_path, &gc.git_index_stamp) {
            let cur_st = stat_file_stamp(idx_p)?;
            if cur_st != *exp_st {
                return None;
            }
        }
    }
    // Verify guarded absent paths still do not exist (using `symlink_metadata` so newly created
    // broken symlinks also invalidate the receipt!).
    if !receipt
        .absent_paths
        .iter()
        .all(|p| fs::symlink_metadata(p).is_err())
    {
        return None;
    }

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let cutoff_sec = now_sec.saturating_sub(2);

    // Run optional git dirty-worktree fingerprint check IN PARALLEL with filesystem validation so
    // repos with memoizable scripts pay max(git_status_ms, stat_check_ms) instead of the sum.
    let (fs_ok, git_dirty_ok) = rayon::join(
        || {
            let dirs_ok = receipt
                .watched_dirs
                .par_iter()
                .all(|d| validate_watched_dir(d, cutoff_sec));
            if !dirs_ok {
                if crate::direct_profile_enabled() {
                    eprintln!("[direct-profile] build_receipt miss reason=watched_dir");
                }
                return false;
            }
            let inputs_ok = receipt
                .input_files
                .par_iter()
                .all(|f| validate_file_entry(f, cutoff_sec));
            if !inputs_ok {
                if crate::direct_profile_enabled() {
                    eprintln!("[direct-profile] build_receipt miss reason=input_file");
                }
                return false;
            }
            let outputs_ok = receipt
                .output_files
                .par_iter()
                .all(|f| validate_file_entry(f, cutoff_sec));
            if !outputs_ok {
                if crate::direct_profile_enabled() {
                    eprintln!("[direct-profile] build_receipt miss reason=output_file");
                }
                return false;
            }
            if !receipt.result.app_path.is_dir()
                || dir_tree_stat_signature(&receipt.result.app_path) != receipt.app_dir_stat
            {
                if crate::direct_profile_enabled() {
                    eprintln!("[direct-profile] build_receipt miss reason=app_dir_stat");
                }
                return false;
            }
            if let Some((ref smdir, exp_sm_stat)) = receipt.app_swiftmodule_stat
                && (!smdir.is_dir() || dir_tree_stat_signature(smdir) != exp_sm_stat)
            {
                if crate::direct_profile_enabled() {
                    eprintln!("[direct-profile] build_receipt miss reason=app_swiftmodule_stat");
                }
                return false;
            }
            true
        },
        || {
            let Some(ref gc) = receipt.git_check else {
                return true;
            };
            let Some(ref exp_fp) = gc.dirty_fingerprint else {
                return true;
            };
            let ephemeral = StatHashCache::in_memory();
            let ok = git_worktree_fingerprint_only(&gc.repo_root, &ephemeral)
                .is_some_and(|cur_fp| cur_fp == *exp_fp);
            if !ok && crate::direct_profile_enabled() {
                eprintln!("[direct-profile] build_receipt miss reason=git_dirty_fp");
            }
            ok
        },
    );
    if !fs_ok || !git_dirty_ok {
        return None;
    }

    let mut res = receipt.result;
    let elapsed = t_total.elapsed();
    let elapsed_ms = elapsed.as_millis() as u64;
    let plan_ms = pre_receipt_plan_ms.min(elapsed_ms);
    let receipt_ms = elapsed_ms.saturating_sub(plan_ms);
    res.total_seconds = elapsed.as_secs_f64();
    res.phase_timings_ms = MacosDirectPhaseTimingsMs {
        plan_ms,
        receipt_ms,
        ..Default::default()
    };
    res.always_run_scripts.clear();
    res.receipt_skip_reason = None;
    res.receipt_skip_path = None;
    res.action_key_breakdowns.clear();
    res.action_breakdowns_truncated = 0;
    res.cas_hits = res.cas_hits.saturating_add(res.cas_misses);
    res.cas_misses = 0;
    res.cached_swift_targets = res
        .cached_swift_targets
        .saturating_add(res.compiled_swift_targets);
    res.compiled_swift_targets = 0;
    res.cached_spm_targets = res
        .cached_spm_targets
        .saturating_add(res.compiled_spm_targets);
    res.compiled_spm_targets = 0;
    res.cached_actool_catalogs = res
        .cached_actool_catalogs
        .saturating_add(res.compiled_actool_catalogs);
    res.compiled_actool_catalogs = 0;
    res.compiled_clang_units = 0;
    res.compiled_resources = 0;
    res.compiled_delegated_targets = 0;
    res.linked_targets = 0;
    res.signed_bundles = 0;
    res.cas_miss_examples.clear();
    res.abi_pruned_targets = 0;
    res.perfile_o_hits = 0;
    res.perfile_o_misses = 0;
    res.explicit_module_hits = 0;
    res.explicit_module_misses = 0;
    res.explicit_scan_cache_hits = 0;
    // The saved `perf_audit` describes the build that wrote the receipt (its `.pcm` seed outcome,
    // prewarm time and per-file `.o` counts). This build seeded, prewarmed and compiled nothing,
    // so it reports no section at all rather than the previous build's numbers.
    res.perf_audit = crate::perf_audit::PerfAudit::default();
    res.trace_spans = vec![xcloom_core::trace::BuildTraceSpan {
        id: "direct-001".to_string(),
        name: format!("Cached receipt {}", res.target_name),
        category: "other".to_string(),
        target: res.target_name.clone(),
        file: None,
        start_ms: 0.0,
        duration_ms: elapsed.as_secs_f64() * 1000.0,
        cached: true,
        lane: 0,
        max_rss_bytes: None,
        cpu_time_ms: None,
    }];
    if crate::direct_profile_enabled() {
        eprintln!(
            "[direct-profile] build_receipt hit=true inputs={} dirs={} outputs={} check_ms={} total_ms={}",
            receipt.input_files.len(),
            receipt.watched_dirs.len(),
            receipt.output_files.len(),
            t_chk.elapsed().as_millis(),
            elapsed_ms
        );
    }
    Some(res)
}

fn scripts_receipt_eligibility(
    build_order: &[&ResolvedPbxTarget],
    source_root: &Path,
    trusted_scripts: bool,
    is_archive: bool,
) -> (bool, bool, Vec<PathBuf>) {
    if !trusted_scripts {
        return (true, false, Vec::new());
    }
    let mut has_any_memoizable_script = false;
    let mut helper_scripts = Vec::new();
    for t in build_order {
        for ph in &t.shell_script_phases {
            if ph.run_only_for_deployment_postprocessing && !is_archive {
                continue;
            }
            // ALWAYS enforce `script_text_is_memoizable`, even when
            // `based_on_dependency_analysis && !output_paths.is_empty()`!
            if !script_text_is_memoizable(&ph.shell_script, source_root) {
                return (false, false, Vec::new());
            }
            if let Ok(helpers) = discover_invoked_repo_scripts(&ph.shell_script, source_root) {
                helper_scripts.extend(helpers);
            } else {
                return (false, false, Vec::new());
            }
            has_any_memoizable_script = true;
        }
    }
    (true, has_any_memoizable_script, helper_scripts)
}

pub(super) struct SaveDirectReceiptInput<'a> {
    pub(super) opts: &'a MacosDirectBuildOptions,
    pub(super) request_digest: &'a str,
    pub(super) build_start_time: SystemTime,
    pub(super) resolved_project_path: &'a Path,
    /// The `.xcscheme` the run's scheme resolved to; it can live in a workspace member project
    /// that the other project inputs do not cover.
    pub(super) scheme_file: Option<&'a Path>,
    /// The parsed `.xcworkspace` of a workspace build: where else the scheme name could resolve.
    pub(super) workspace: Option<&'a crate::xcworkspace::ParsedXcWorkspace>,
    pub(super) proj: &'a PbxProject,
    pub(super) build_order: &'a [&'a ResolvedPbxTarget],
    pub(super) trusted_scripts: bool,
    pub(super) has_delegated: bool,
    pub(super) has_watch_companions: bool,
    pub(super) has_scheme_build_actions: bool,
    pub(super) stat_cache: &'a StatHashCache,
    pub(super) result: &'a MacosDirectBuildResult,
}

fn collect_dir_tree_for_receipt(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    is_excluded: &dyn Fn(&Path) -> bool,
    watch_dirs: &mut BTreeSet<PathBuf>,
    explicit_files: &mut Vec<PathBuf>,
) {
    if depth > max_depth || is_excluded(dir) || !dir.is_dir() {
        return;
    }
    watch_dirs.insert(dir.to_path_buf());
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n == ".DS_Store")
        {
            continue;
        }
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_dir() {
            collect_dir_tree_for_receipt(
                &p,
                depth + 1,
                max_depth,
                is_excluded,
                watch_dirs,
                explicit_files,
            );
        } else if sm.file_type().is_file() || (sm.file_type().is_symlink() && p.is_file()) {
            explicit_files.push(p);
        }
    }
}

fn collect_spm_manifests_in_dir(
    pkg_dir: &Path,
    explicit_files: &mut Vec<PathBuf>,
    absent_paths: &mut BTreeSet<PathBuf>,
) {
    let pkg_swift = pkg_dir.join("Package.swift");
    if pkg_swift.is_file() {
        explicit_files.push(pkg_swift);
    } else {
        absent_paths.insert(pkg_swift);
    }
    if let Ok(rd) = fs::read_dir(pkg_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("Package@swift-") && n.ends_with(".swift"))
            {
                explicit_files.push(p);
            }
        }
    }
}

fn collect_provisioning_dir_for_receipt(
    dir: &Path,
    watch_dirs: &mut BTreeSet<PathBuf>,
    explicit_files: &mut Vec<PathBuf>,
    absent_paths: &mut BTreeSet<PathBuf>,
) {
    if !dir.is_dir() {
        absent_paths.insert(dir.to_path_buf());
        return;
    }
    watch_dirs.insert(dir.to_path_buf());
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() {
                let is_prov = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n == "manifest.json")
                    || p.extension().and_then(|s| s.to_str()).is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("mobileprovision")
                            || ext.eq_ignore_ascii_case("provisionprofile")
                    });
                if is_prov {
                    explicit_files.push(p);
                }
            }
        }
    }
}

macro_rules! define_receipt_skip_reasons {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $($variant:ident => $wire:literal),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        pub enum $name {
            $($variant),+
        }

        impl $name {
            pub const ALL: [Self; 0 $(+ { let _ = stringify!($variant); 1 })*] = [
                $(Self::$variant),+
            ];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }
        }
    };
}

define_receipt_skip_reasons! {
    /// Canonical reason why a top-level direct-build receipt was not persisted after a build.
    ///
    /// Single source of truth owned by `direct_macos::receipt`; serialized in `snake_case` matching
    /// `[direct-profile] build_receipt save_skip reason=<reason>`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum ReceiptSkipReason {
        ReceiptDisabled => "receipt_disabled",
        HasDelegated => "has_delegated",
        HasWatchCompanions => "has_watch_companions",
        HasSchemeBuildActions => "has_scheme_build_actions",
        MidBuildToctou => "mid_build_toctou",
        ScriptsNotMemoizable => "scripts_not_memoizable",
        GitHeadUnavailable => "git_head_unavailable",
        GitDirtyFpUnavailable => "git_dirty_fp_unavailable",
        CacheEpochUnavailable => "cache_epoch_unavailable",
        SchemeFileUnavailable => "scheme_file_unavailable",
        GuardedPathNonFile => "guarded_path_non_file",
        InputMissing => "input_missing",
        InputMtimeAfterBuildStart => "input_mtime_after_build_start",
        InputChangedSinceFirstTouch => "input_changed_since_first_touch",
        InputHashChanged => "input_hash_changed",
        InputReadError => "input_read_error",
        WatchedDirMissing => "watched_dir_missing",
        AppSwiftmoduleMissing => "app_swiftmodule_missing",
        OutputFileMissing => "output_file_missing",
        WriteFailed => "write_failed",
    }
}

impl std::fmt::Display for ReceiptSkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ReceiptSaveOutcome {
    Saved,
    Skipped {
        reason: ReceiptSkipReason,
        offending_path: Option<String>,
    },
}

impl ReceiptSaveOutcome {
    pub(super) fn skip_reason(&self) -> Option<ReceiptSkipReason> {
        match self {
            Self::Saved => None,
            Self::Skipped { reason, .. } => Some(*reason),
        }
    }

    pub(super) fn offending_path(&self) -> Option<&str> {
        match self {
            Self::Saved => None,
            Self::Skipped { offending_path, .. } => offending_path.as_deref(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputStampFailureKind {
    Missing,
    MtimeAfterBuildStart,
    ChangedSinceFirstTouch,
    HashChanged,
    ReadError,
}

impl InputStampFailureKind {
    const fn into_skip_reason(self) -> ReceiptSkipReason {
        match self {
            Self::Missing => ReceiptSkipReason::InputMissing,
            Self::MtimeAfterBuildStart => ReceiptSkipReason::InputMtimeAfterBuildStart,
            Self::ChangedSinceFirstTouch => ReceiptSkipReason::InputChangedSinceFirstTouch,
            Self::HashChanged => ReceiptSkipReason::InputHashChanged,
            Self::ReadError => ReceiptSkipReason::InputReadError,
        }
    }
}

fn normalize_lexical_path(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                _ => out.push(comp),
            },
            other => out.push(other),
        }
    }
    out
}

fn clean_relative_scrubbed(rel: &Path) -> Option<String> {
    if rel
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let s = rel.to_string_lossy();
    (!s.is_empty()).then(|| s.into_owned())
}

fn strip_prefix_or_canonical(p: &Path, root: &Path) -> Option<String> {
    let norm_p = normalize_lexical_path(p);
    let norm_root = normalize_lexical_path(root);
    if let Ok(rel) = norm_p.strip_prefix(&norm_root)
        && let Some(clean) = clean_relative_scrubbed(rel)
    {
        return Some(clean);
    }
    // Handle macOS `/var` <-> `/private/var` (or `/tmp` <-> `/private/tmp`) root symlink aliasing
    // without following a leaf symlink on `p` itself (also works when `p` was just deleted).
    let canon_root = fs::canonicalize(&norm_root).ok()?;
    let parent = norm_p.parent()?;
    let file_name = norm_p.file_name()?;
    let canon_parent = fs::canonicalize(parent).ok()?;
    let joined = canon_parent.join(file_name);
    let rel = joined.strip_prefix(&canon_root).ok()?;
    clean_relative_scrubbed(rel)
}

fn scrub_receipt_log_path(p: &Path, project_root: &Path, workspace_root: Option<&Path>) -> String {
    if let Some(rel) = strip_prefix_or_canonical(p, project_root) {
        return rel;
    }
    if let Some(ws) = workspace_root
        && let Some(rel) = strip_prefix_or_canonical(p, ws)
    {
        return rel;
    }
    let norm_p = normalize_lexical_path(p);
    match norm_p.file_name().and_then(|s| s.to_str()) {
        Some(name) if !name.is_empty() => format!("<external>/{name}"),
        _ => "<external>".to_string(),
    }
}

fn stamp_receipt_input_file(
    p: &Path,
    build_start_ns: u128,
    recent_cutoff_sec: i64,
    first_touched: &std::collections::HashMap<PathBuf, crate::spm_graph::TouchedFileRecord>,
    stat_cache: &StatHashCache,
) -> std::result::Result<ReceiptFileEntry, InputStampFailureKind> {
    stamp_receipt_input_file_with_reader(
        p,
        build_start_ns,
        recent_cutoff_sec,
        first_touched,
        stat_cache,
        |path| fs::read(path),
    )
}

fn stamp_receipt_input_file_with_reader<F>(
    p: &Path,
    build_start_ns: u128,
    recent_cutoff_sec: i64,
    first_touched: &std::collections::HashMap<PathBuf, crate::spm_graph::TouchedFileRecord>,
    stat_cache: &StatHashCache,
    read_bytes: F,
) -> std::result::Result<ReceiptFileEntry, InputStampFailureKind>
where
    F: Fn(&Path) -> std::io::Result<Vec<u8>>,
{
    let Some(cur) = stat_file_stamp(p) else {
        return Err(InputStampFailureKind::Missing);
    };
    if cur.mtime_sec >= 0 {
        let cur_ns = (cur.mtime_sec as u128) * 1_000_000_000 + (cur.mtime_nsec as u128);
        if cur_ns >= build_start_ns {
            return Err(InputStampFailureKind::MtimeAfterBuildStart);
        }
    }
    if let Some(first) = first_touched.get(p) {
        if cur.len != first.len
            || cur.mtime_sec != first.mtime_sec
            || cur.mtime_nsec != first.mtime_nsec
            || cur.ino != first.ino
        {
            return Err(InputStampFailureKind::ChangedSinceFirstTouch);
        }
        if cur.mtime_sec >= recent_cutoff_sec {
            let Ok(bytes) = read_bytes(p) else {
                return Err(InputStampFailureKind::ReadError);
            };
            let fresh: [u8; 32] = Sha256::digest(&bytes).into();
            if fresh != first.sha256 {
                return Err(InputStampFailureKind::HashChanged);
            }
        }
        return Ok(ReceiptFileEntry {
            path: p.to_path_buf(),
            len: cur.len,
            mtime_sec: cur.mtime_sec,
            mtime_nsec: cur.mtime_nsec,
            ino: cur.ino,
            sha256: first.sha256,
        });
    }
    match record_file_entry(p, Some(stat_cache)) {
        Some(entry) => Ok(entry),
        None => {
            if stat_file_stamp(p).is_none() {
                Err(InputStampFailureKind::Missing)
            } else {
                Err(InputStampFailureKind::ReadError)
            }
        }
    }
}

fn receipt_precheck_skip_reason(
    receipt_enabled: bool,
    has_delegated: bool,
    has_watch_companions: bool,
    has_scheme_build_actions: bool,
    saw_mid_build_toctou: bool,
) -> Option<ReceiptSkipReason> {
    if !receipt_enabled {
        Some(ReceiptSkipReason::ReceiptDisabled)
    } else if has_delegated {
        Some(ReceiptSkipReason::HasDelegated)
    } else if has_watch_companions {
        Some(ReceiptSkipReason::HasWatchCompanions)
    } else if has_scheme_build_actions {
        Some(ReceiptSkipReason::HasSchemeBuildActions)
    } else if saw_mid_build_toctou {
        Some(ReceiptSkipReason::MidBuildToctou)
    } else {
        None
    }
}

/// Persist a sound [`DirectBuildReceipt`] after a successful build when all scripts and target
/// types are receipt-eligible; otherwise remove any stale receipt file for this request.
pub(super) fn maybe_save_direct_build_receipt(
    inp: SaveDirectReceiptInput<'_>,
) -> ReceiptSaveOutcome {
    let saw_mid_build_toctou = inp.stat_cache.saw_mid_build_toctou();
    maybe_save_direct_build_receipt_inner(inp, direct_build_receipt_enabled(), saw_mid_build_toctou)
}

fn maybe_save_direct_build_receipt_inner(
    inp: SaveDirectReceiptInput<'_>,
    receipt_enabled: bool,
    saw_mid_build_toctou: bool,
) -> ReceiptSaveOutcome {
    let path = receipt_file_path(&inp.opts.work_dir, inp.request_digest);
    let log_skip_with_path =
        |reason: ReceiptSkipReason, offending_rel: Option<String>| -> ReceiptSaveOutcome {
            let _ = fs::remove_file(&path);
            if crate::direct_profile_enabled() {
                if let Some(ref rel) = offending_rel {
                    eprintln!(
                        "[direct-profile] build_receipt save_skip reason={} path={rel}",
                        reason.as_str()
                    );
                } else {
                    eprintln!(
                        "[direct-profile] build_receipt save_skip reason={}",
                        reason.as_str()
                    );
                }
            }
            ReceiptSaveOutcome::Skipped {
                reason,
                offending_path: offending_rel,
            }
        };
    let log_skip =
        |reason: ReceiptSkipReason| -> ReceiptSaveOutcome { log_skip_with_path(reason, None) };
    if let Some(skip_reason) = receipt_precheck_skip_reason(
        receipt_enabled,
        inp.has_delegated,
        inp.has_watch_companions,
        inp.has_scheme_build_actions,
        saw_mid_build_toctou,
    ) {
        return log_skip(skip_reason);
    }
    let (scripts_ok, needs_git_check, helper_scripts) = scripts_receipt_eligibility(
        inp.build_order,
        &inp.proj.source_root,
        inp.trusted_scripts,
        inp.opts.generate_dsyms,
    );
    if !scripts_ok {
        return log_skip(ReceiptSkipReason::ScriptsNotMemoizable);
    }
    let (git_check, inherited_env_digest) = if needs_git_check {
        let Some((branch, head_sha)) = read_git_branch_and_head_fast(&inp.proj.source_root) else {
            // Memoizable script inside a non-git or unusual repo: fail closed.
            return log_skip(ReceiptSkipReason::GitHeadUnavailable);
        };
        let Some(dirty_fp) = git_worktree_fingerprint_only(&inp.proj.source_root, inp.stat_cache)
        else {
            return log_skip(ReceiptSkipReason::GitDirtyFpUnavailable);
        };
        let git_index_path = resolve_git_index_path(&inp.proj.source_root);
        let git_index_stamp = git_index_path.as_deref().and_then(stat_file_stamp);
        (
            Some(ReceiptGitCheck {
                repo_root: inp.proj.source_root.clone(),
                branch,
                head_sha,
                git_index_path,
                git_index_stamp,
                dirty_fingerprint: Some(dirty_fp),
            }),
            Some(inherited_process_env_digest()),
        )
    } else {
        (None, None)
    };

    let Some((cache_epoch_path, cache_epoch_stamp)) = ensure_cache_epoch_file(&inp.opts.cache_dir)
    else {
        return log_skip(ReceiptSkipReason::CacheEpochUnavailable);
    };

    let mut input_paths: HashSet<PathBuf> = HashSet::new();
    let mut watch_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut absent_paths: BTreeSet<PathBuf> = BTreeSet::new();

    let work_dir = &inp.opts.work_dir;
    let cache_dir = &inp.opts.cache_dir;
    let global_cache_dir = inp.opts.global_cache_dir.as_deref();
    let is_ephemeral_or_sdk = |p: &Path| -> bool {
        p.starts_with(work_dir)
            || p.starts_with(cache_dir)
            || global_cache_dir.is_some_and(|g| p.starts_with(g))
            || p.starts_with("/Applications/")
            || p.starts_with("/Library/Developer/")
            || p.starts_with("/System/")
            || p.starts_with("/usr/bin/")
            || p.starts_with("/usr/lib/")
            || p.starts_with("/usr/include/")
            || p.starts_with("/usr/share/")
            || p.starts_with("/usr/libexec/")
    };

    // 1. Every file hashed via `stat_cache.hash_file` during this build (sources, headers, `.d`
    //    external headers, modulemaps, resources, Metal shaders + headers, SPM files, CocoaPods
    //    configs, xcframeworks), keeping first-observed `(stamp, sha256)` for TOCTOU checking.
    let touched_entries = inp.stat_cache.snapshot_touched_entries();
    let mut first_touched: std::collections::HashMap<PathBuf, crate::spm_graph::TouchedFileRecord> =
        std::collections::HashMap::with_capacity(touched_entries.len());
    for (p, rec) in touched_entries {
        if !is_ephemeral_or_sdk(&p) && p.is_file() {
            if let Some(par) = p.parent()
                && !is_ephemeral_or_sdk(par)
                && par.is_dir()
            {
                watch_dirs.insert(par.to_path_buf());
            }
            first_touched.insert(p.clone(), rec);
            input_paths.insert(p);
        }
    }

    // 2. Project files, configs, schemes, CocoaPods lockfiles, Package.swift/Package.resolved,
    //    discovered script helpers, explicit/auto-resolved provisioning profiles, and target inputs.
    let mut explicit_files: Vec<PathBuf> = vec![inp.proj.pbxproj_path.clone()];
    explicit_files.extend(helper_scripts);
    // The scheme guard ran on this file; a receipt hit skips the guard, so editing the scheme
    // (adding a pre-action) must invalidate the receipt. Its directory is watched below, which
    // also catches the file being removed or replaced.
    if let Some(scheme_file) = inp.scheme_file {
        if !fs::symlink_metadata(scheme_file).is_ok_and(|m| {
            m.file_type().is_file() && m.len() <= crate::xcscheme::MAX_SCHEME_FILE_BYTES
        }) {
            return log_skip(ReceiptSkipReason::SchemeFileUnavailable);
        }
        explicit_files.push(scheme_file.to_path_buf());
    }
    // A scheme file created later where the name could resolve (any container of a workspace,
    // including one looked up before the file used here) changes what the guard reads. When
    // `scheme_or_target` is unset and the scheme was auto-discovered from a member, derive the
    // scheme name from `scheme_file` so earlier shadowing containers stay guarded too.
    let effective_scheme_name = inp
        .opts
        .scheme_or_target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            inp.scheme_file
                .and_then(|p| p.file_stem())
                .and_then(|s| s.to_str())
        });
    if let Some(name) = effective_scheme_name {
        let candidates: Vec<PathBuf> = match inp.workspace {
            Some(ws) => crate::xcscheme::workspace_scheme_candidates(ws, name)
                .into_iter()
                .map(|(_, file)| file)
                .collect(),
            None => inp
                .proj
                .pbxproj_path
                .parent()
                .and_then(|xcodeproj| crate::xcscheme::shared_scheme_path(xcodeproj, name))
                .into_iter()
                .collect(),
        };
        absent_paths.extend(
            candidates
                .into_iter()
                .filter(|cand| fs::symlink_metadata(cand).is_err()),
        );
    }
    if inp.resolved_project_path.is_file() {
        explicit_files.push(inp.resolved_project_path.to_path_buf());
    } else if inp.resolved_project_path.is_dir() {
        let ws_data = inp.resolved_project_path.join("contents.xcworkspacedata");
        if ws_data.is_file() {
            explicit_files.push(ws_data);
        }
        let schemes_dir = inp.resolved_project_path.join("xcshareddata/xcschemes");
        if schemes_dir.is_dir() {
            watch_dirs.insert(schemes_dir.clone());
            if let Ok(rd) = fs::read_dir(&schemes_dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    let is_xcscheme = p.extension().and_then(|s| s.to_str()) == Some("xcscheme");
                    match fs::symlink_metadata(&p) {
                        Ok(m)
                            if m.file_type().is_file()
                                && (!is_xcscheme
                                    || m.len() <= crate::xcscheme::MAX_SCHEME_FILE_BYTES) =>
                        {
                            explicit_files.push(p);
                        }
                        _ if is_xcscheme => {
                            return log_skip(ReceiptSkipReason::SchemeFileUnavailable);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    let mut resolved_candidates: Vec<PathBuf> = vec![
        inp.proj.source_root.join(".xcloom.json"),
        inp.proj.source_root.join("project.yml"),
        inp.proj.source_root.join("Podfile.lock"),
        inp.proj.source_root.join("Pods/Manifest.lock"),
        inp.proj.source_root.join("Package.resolved"),
    ];
    if let Some(xcodeproj_dir) = inp.proj.pbxproj_path.parent() {
        resolved_candidates
            .push(xcodeproj_dir.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved"));
    }
    if inp
        .resolved_project_path
        .extension()
        .and_then(|s| s.to_str())
        == Some("xcworkspace")
    {
        resolved_candidates.push(
            inp.resolved_project_path
                .join("xcshareddata/swiftpm/Package.resolved"),
        );
    } else if inp
        .resolved_project_path
        .extension()
        .and_then(|s| s.to_str())
        == Some("xcodeproj")
    {
        resolved_candidates.push(
            inp.resolved_project_path
                .join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved"),
        );
    }
    resolved_candidates.sort();
    resolved_candidates.dedup();
    for cand_absent in resolved_candidates {
        if cand_absent.is_file() {
            explicit_files.push(cand_absent);
        } else if fs::symlink_metadata(&cand_absent).is_err() {
            absent_paths.insert(cand_absent);
        } else {
            // Broken symlink or unexpected non-file at guarded path -> fail closed.
            return log_skip(ReceiptSkipReason::GuardedPathNonFile);
        }
    }
    let mut pods_files = Vec::new();
    collect_cocoapods_cache_input_files(&inp.proj.source_root, &mut pods_files);
    explicit_files.extend(pods_files);
    if let Some(ref p) = inp.opts.profile_path
        && p.is_file()
    {
        explicit_files.push(p.clone());
    }
    for p in &inp.opts.extension_profile_paths {
        if p.is_file() {
            explicit_files.push(p.clone());
        }
    }
    for pdir in &inp.opts.profile_search_dirs {
        if !is_ephemeral_or_sdk(pdir) {
            collect_provisioning_dir_for_receipt(
                pdir,
                &mut watch_dirs,
                &mut explicit_files,
                &mut absent_paths,
            );
        }
    }
    let mut pcache_dirs = Vec::new();
    if inp.opts.provisioning_cache_dir.is_some()
        || inp.opts.platform != xcloom_core::config::ApplePlatform::IosSimulator
    {
        if let Some(resolved) =
            xcloom_asc::resolve_provisioning_cache_dir(inp.opts.provisioning_cache_dir.as_deref())
        {
            pcache_dirs.push(resolved);
        }
        if let Some(ref raw) = inp.opts.provisioning_cache_dir
            && !pcache_dirs.contains(raw)
        {
            pcache_dirs.push(raw.clone());
        }
    }
    for pcache in pcache_dirs {
        if !is_ephemeral_or_sdk(&pcache) {
            collect_provisioning_dir_for_receipt(
                &pcache,
                &mut watch_dirs,
                &mut explicit_files,
                &mut absent_paths,
            );
            if pcache.is_dir() {
                if !inp.opts.team_id.is_empty() {
                    let team_dir = pcache.join(&inp.opts.team_id);
                    collect_provisioning_dir_for_receipt(
                        &team_dir,
                        &mut watch_dirs,
                        &mut explicit_files,
                        &mut absent_paths,
                    );
                    let team_manifest = team_dir.join("manifest.json");
                    if !team_manifest.is_file() && fs::symlink_metadata(&team_manifest).is_err() {
                        absent_paths.insert(team_manifest);
                    }
                }
                if let Ok(rd) = fs::read_dir(&pcache) {
                    for ent in rd.flatten() {
                        let sub = ent.path();
                        if sub.is_dir() {
                            collect_provisioning_dir_for_receipt(
                                &sub,
                                &mut watch_dirs,
                                &mut explicit_files,
                                &mut absent_paths,
                            );
                        }
                    }
                }
            }
        }
    }

    let mut local_spm_dirs: BTreeSet<PathBuf> =
        inp.proj.local_spm_packages.iter().cloned().collect();
    for t in inp.build_order {
        for dep in &t.swift_package_products {
            if let Some(ref pdir) = dep.package_dir {
                local_spm_dirs.insert(pdir.clone());
            }
        }
        for sf in &t.sources {
            explicit_files.push(sf.path.clone());
        }
        explicit_files.extend(super::infoplist_preprocess::receipt_inputs(
            &t.build_settings,
            &inp.proj.source_root,
        ));
        // Symbol lists and the libraries `-l` finds in project search paths; a library added
        // to an earlier search directory changes which one is linked.
        let link_inputs = super::link_settings::link_setting_inputs(
            &t.build_settings,
            &super::link_settings::other_ldflags(&t.build_settings),
            &t.system_libraries,
            &inp.proj.source_root,
        );
        explicit_files.extend(link_inputs.files);
        explicit_files.extend(super::metal_settings::header_inputs(
            &t.build_settings,
            &t.metal_sources,
            &inp.proj.source_root,
        ));
        for d in link_inputs.search_dirs {
            if d.is_dir() && !is_ephemeral_or_sdk(&d) {
                watch_dirs.insert(d);
            }
        }
        for p in [
            t.infoplist_file.as_ref(),
            t.code_sign_entitlements.as_ref(),
            t.bridging_header.as_ref(),
            t.prefix_header.as_ref(),
            t.modulemap_file.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            explicit_files.push(p.clone());
        }
        for p in t
            .public_headers
            .iter()
            .chain(t.private_headers.iter())
            .chain(t.project_headers.iter())
            .chain(t.interface_builder_files.iter())
            .chain(t.metal_sources.iter())
            .chain(t.intent_definitions.iter())
            .chain(t.icon_bundles.iter())
            .chain(t.core_data_models.iter())
            .chain(t.core_data_mapping_models.iter())
            .chain(t.ml_models.iter())
            .chain(t.scn_assets.iter())
            .chain(t.sprite_atlases.iter())
            .chain(t.extra_build_rule_inputs.iter())
            .chain(t.copy_files.iter().map(|c| &c.src))
        {
            if p.is_file() {
                explicit_files.push(p.clone());
            } else if p.is_dir() && !is_ephemeral_or_sdk(p) {
                collect_dir_tree_for_receipt(
                    p,
                    0,
                    16,
                    &is_ephemeral_or_sdk,
                    &mut watch_dirs,
                    &mut explicit_files,
                );
            }
        }
        for hd in &t.header_search_dirs {
            if !is_ephemeral_or_sdk(hd) && hd.is_dir() {
                watch_dirs.insert(hd.clone());
            }
        }
        for r in &t.resources {
            let rp = match r {
                PbxResourceItem::XcStrings(p)
                | PbxResourceItem::XcAssets(p)
                | PbxResourceItem::BundleFile(p)
                | PbxResourceItem::LocalizedFile { path: p, .. } => p,
            };
            if rp.is_file() {
                explicit_files.push(rp.clone());
            } else if rp.is_dir() && !is_ephemeral_or_sdk(rp) {
                collect_dir_tree_for_receipt(
                    rp,
                    0,
                    16,
                    &is_ephemeral_or_sdk,
                    &mut watch_dirs,
                    &mut explicit_files,
                );
            }
        }
    }
    for pkg_dir in &local_spm_dirs {
        if pkg_dir.is_dir() && !is_ephemeral_or_sdk(pkg_dir) {
            collect_spm_manifests_in_dir(pkg_dir, &mut explicit_files, &mut absent_paths);
        }
    }
    for p in explicit_files {
        if p.is_file() && !is_ephemeral_or_sdk(&p) {
            if let Some(par) = p.parent()
                && !is_ephemeral_or_sdk(par)
                && par.is_dir()
            {
                watch_dirs.insert(par.to_path_buf());
            }
            input_paths.insert(p);
        }
    }

    // 3. Key directories whose child membership affects planning/resolution (including nested
    //    subdirectories under `sync_group_roots`, `recursive_header_roots`, `local_spm_dirs`, and
    //    `source_root` so files added inside previously empty subdirectories invalidate receipts).
    fn collect_watched_subdirs(
        dir: &Path,
        depth: usize,
        max_depth: usize,
        skip_heavy: bool,
        out: &mut BTreeSet<PathBuf>,
    ) {
        if depth > max_depth || !dir.is_dir() {
            return;
        }
        out.insert(dir.to_path_buf());
        if depth == max_depth {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.')
                || matches!(
                    name,
                    "Pods" | "DerivedData" | "SourcePackages" | "node_modules" | "target" | "build"
                )
            {
                continue;
            }
            if skip_heavy
                && (name.ends_with(".xcassets")
                    || name.ends_with(".xcodeproj")
                    || name.ends_with(".xcworkspace")
                    || name.ends_with(".framework")
                    || name.ends_with(".xcframework")
                    || name.ends_with(".lproj"))
            {
                continue;
            }
            if let Ok(sm) = fs::symlink_metadata(&p)
                && sm.file_type().is_dir()
            {
                collect_watched_subdirs(&p, depth + 1, max_depth, skip_heavy, out);
            }
        }
    }
    collect_watched_subdirs(&inp.proj.source_root, 0, 6, true, &mut watch_dirs);
    for d in &inp.proj.sync_group_roots {
        if d.is_dir() && !is_ephemeral_or_sdk(d) {
            collect_watched_subdirs(d, 0, 16, false, &mut watch_dirs);
        }
    }
    for d in &inp.proj.recursive_header_roots {
        if d.is_dir() && !is_ephemeral_or_sdk(d) {
            collect_watched_subdirs(d, 0, 8, true, &mut watch_dirs);
        }
    }
    for d in &local_spm_dirs {
        if d.is_dir() && !is_ephemeral_or_sdk(d) {
            collect_watched_subdirs(d, 0, 16, false, &mut watch_dirs);
        }
    }
    if let Some(ref confine) = inp.opts.workspace_confine_root
        && confine.is_dir()
        && !is_ephemeral_or_sdk(confine)
    {
        watch_dirs.insert(confine.clone());
    }
    for sp in &inp.opts.cloned_source_packages_dirs {
        let chk = sp.join("checkouts");
        if chk.is_dir() {
            watch_dirs.insert(chk);
        }
        let ws_state = sp.join("workspace-state.json");
        if ws_state.is_file() && !is_ephemeral_or_sdk(&ws_state) {
            input_paths.insert(ws_state);
        }
    }

    // Record file stamps + SHA-256 in parallel with build-time TOCTOU protection:
    // Refuse to write the receipt if ANY input file changed after first-hash during the build OR
    // has `mtime >= build_start_time` (preventing saving a NEW hash for an OLD `.app`!).
    let build_start_dur = inp
        .build_start_time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let build_start_sec = build_start_dur.as_secs() as i64;
    let build_start_ns = build_start_dur.as_nanos();
    let recent_cutoff_sec = build_start_sec.saturating_sub(2);
    let mut sorted_inputs: Vec<PathBuf> = input_paths.into_iter().collect();
    sorted_inputs.sort();
    let stamped: Vec<std::result::Result<ReceiptFileEntry, (InputStampFailureKind, PathBuf)>> =
        sorted_inputs
            .par_iter()
            .map(|p| {
                stamp_receipt_input_file(
                    p,
                    build_start_ns,
                    recent_cutoff_sec,
                    &first_touched,
                    inp.stat_cache,
                )
                .map_err(|kind| (kind, p.clone()))
            })
            .collect();
    let mut input_files: Vec<ReceiptFileEntry> = Vec::with_capacity(stamped.len());
    for item in stamped {
        match item {
            Ok(entry) => input_files.push(entry),
            Err((kind, bad_path)) => {
                let rel = scrub_receipt_log_path(
                    &bad_path,
                    &inp.proj.source_root,
                    inp.opts.workspace_confine_root.as_deref(),
                );
                return log_skip_with_path(kind.into_skip_reason(), Some(rel));
            }
        }
    }

    let sorted_dirs: Vec<PathBuf> = watch_dirs.into_iter().collect();
    let watched_dirs: Vec<ReceiptWatchedDir> = sorted_dirs
        .par_iter()
        .filter_map(|d| {
            let (mtime_sec, mtime_nsec, ino) = stat_dir_meta(d)?;
            let children_sha256 = hash_dir_immediate_children(d)?;
            Some(ReceiptWatchedDir {
                path: d.clone(),
                mtime_sec,
                mtime_nsec,
                ino,
                children_sha256,
            })
        })
        .collect();
    if watched_dirs.len() != sorted_dirs.len() {
        return log_skip(ReceiptSkipReason::WatchedDirMissing);
    }

    // 4. Output files to validate on subsequent no-op builds.
    let mut output_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let app_dir = &inp.result.app_path;
    for candidate in [
        app_dir.join("Info.plist"),
        app_dir.join("_CodeSignature/CodeResources"),
        app_dir.join("Assets.car"),
        app_dir.join("embedded.mobileprovision"),
    ] {
        if candidate.is_file() {
            output_paths.insert(candidate);
        }
    }
    if let Ok(rd) = fs::read_dir(app_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() {
                output_paths.insert(p);
            }
        }
    }
    if let Some(ref ipa) = inp.result.ipa_path {
        output_paths.insert(ipa.clone());
    }
    for dsym in &inp.result.dsym_paths {
        let info_plist = dsym.join("Contents/Info.plist");
        if info_plist.is_file() {
            output_paths.insert(info_plist);
        }
        let dwarf_dir = dsym.join("Contents/Resources/DWARF");
        if let Ok(rd) = fs::read_dir(&dwarf_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file() {
                    output_paths.insert(p);
                }
            }
        }
    }
    let app_swiftmodule_stat = if inp.opts.emit_app_swiftmodule {
        let Some(ref smdir) = inp.result.app_swiftmodule_dir else {
            return log_skip(ReceiptSkipReason::AppSwiftmoduleMissing);
        };
        if !smdir.is_dir() {
            return log_skip(ReceiptSkipReason::AppSwiftmoduleMissing);
        }
        if let Ok(rd) = fs::read_dir(smdir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file() {
                    output_paths.insert(p);
                }
            }
        }
        Some((smdir.clone(), dir_tree_stat_signature(smdir)))
    } else {
        None
    };
    let output_list: Vec<PathBuf> = output_paths.into_iter().collect();
    let output_stamped: Vec<std::result::Result<ReceiptFileEntry, PathBuf>> = output_list
        .par_iter()
        .map(|p| record_file_entry(p, Some(inp.stat_cache)).ok_or_else(|| p.clone()))
        .collect();
    let mut output_files = Vec::with_capacity(output_stamped.len());
    for item in output_stamped {
        match item {
            Ok(entry) => output_files.push(entry),
            Err(bad_path) => {
                let rel = scrub_receipt_log_path(
                    &bad_path,
                    &inp.proj.source_root,
                    inp.opts.workspace_confine_root.as_deref(),
                );
                return log_skip_with_path(ReceiptSkipReason::OutputFileMissing, Some(rel));
            }
        }
    }

    let app_dir_stat = dir_tree_stat_signature(app_dir);
    // Per-build `action_key_breakdowns` describe the build that wrote the receipt (including its
    // `Miss` outcomes). Never persist them in `direct-receipt.json` or replay them on a future
    // receipt hit.
    let mut saved_result = inp.result.clone();
    saved_result.action_key_breakdowns.clear();
    saved_result.action_breakdowns_truncated = 0;
    let receipt = DirectBuildReceipt {
        schema_version: DIRECT_BUILD_RECEIPT_SCHEMA,
        request_digest: inp.request_digest.to_string(),
        cache_epoch_path,
        cache_epoch_stamp,
        git_check,
        inherited_env_digest,
        watched_dirs,
        absent_paths: absent_paths.into_iter().collect(),
        input_files,
        output_files,
        app_dir_stat,
        app_swiftmodule_stat,
        result: saved_result,
    };
    let Ok(json) = serde_json::to_string(&receipt) else {
        return log_skip(ReceiptSkipReason::WriteFailed);
    };
    let tmp = unique_cache_tmp_path(&inp.opts.work_dir, "direct-receipt", "json");
    if fs::write(&tmp, json).is_err() || fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
        return log_skip(ReceiptSkipReason::WriteFailed);
    }
    ReceiptSaveOutcome::Saved
}

#[cfg(test)]
#[path = "receipt_tests.rs"]
mod tests;
