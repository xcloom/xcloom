//! Content-addressed bridging-header `.pch` caching and depfile verification for explicit
//! Swift module builds.

use super::cas_keys::{explicit_module_key_lock, ExplicitModuleToolchainKey};
use super::ExplicitModulePathNormalizer;
use crate::depcache::parse_make_depfile;
use crate::pbxproj_build::unique_cache_tmp_path;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) struct BridgingPchRequest<'a> {
    pub(super) bridging_header_path: &'a Path,
    pub(super) pch_args: &'a [String],
    pub(super) pch_out: &'a Path,
    pub(super) compile_cwd: &'a Path,
    pub(super) target_explicit_dir: &'a Path,
    pub(super) bridging_cache_dir: &'a Path,
    pub(super) tc_key: &'a ExplicitModuleToolchainKey,
    pub(super) normalizer: Option<&'a ExplicitModulePathNormalizer>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum BridgingPchOutcome {
    Hit(PathBuf),
    Miss(PathBuf),
    NoOutput,
}

pub(super) fn resolve_bridging_header_path(raw: &str, compile_cwd: &Path) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() || raw.is_empty() {
        p.to_path_buf()
    } else {
        compile_cwd.join(p)
    }
}

/// Derive a content-addressed SHA-256 hex cache key for a precompiled bridging-header `.pch`.
///
/// Includes toolchain/SDK versions, bridging-header content SHA-256, and normalized `pch_args`
/// (excluding `-o <path>` and `-emit-dependencies-path <path>`, and rewriting
/// `-fmodule-file=<m>=<path>` to `-fmodule-file=<m>=<pcm_filename>` so exact materialized Clang
/// PCM identities are bound into the key while staying independent of ephemeral directories).
pub(in crate::direct_macos) fn compute_bridging_pch_cache_key(
    tc_key: &ExplicitModuleToolchainKey,
    pch_args: &[String],
    bridging_header_sha256: &str,
    normalizer: Option<&ExplicitModulePathNormalizer>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-bridging-pch-v1\0");
    hasher.update(tc_key.xcode_product_build.as_bytes());
    hasher.update(b"\0");
    hasher.update(tc_key.sdk_build_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(tc_key.swift_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(tc_key.clang_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(bridging_header_sha256.as_bytes());
    hasher.update(b"\0");

    let mut i = 0usize;
    while i < pch_args.len() {
        let a = pch_args[i].as_str();
        if a == "-o" || a == "-emit-dependencies-path" {
            i += 2;
            continue;
        }
        if a.starts_with("-emit-dependencies-path=") {
            i += 1;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-fmodule-file=")
            && let Some((mname, p)) = rest.split_once('=')
        {
            let pcm_filename = Path::new(p)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(p);
            let tok = format!("-fmodule-file={mname}={pcm_filename}");
            hasher.update(tok.as_bytes());
            hasher.update(b"\0");
            i += 1;
            continue;
        }
        let tok = if let Some(norm) = normalizer {
            norm.normalize_str(a)
        } else {
            a.to_string()
        };
        hasher.update(tok.as_bytes());
        hasher.update(b"\0");
        i += 1;
    }

    hex::encode(hasher.finalize())
}

pub(super) fn sha256_file_hex(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

pub(super) fn atomic_copy_file(
    src: &Path,
    dst: &Path,
    tmp_dir: &Path,
    tmp_prefix: &str,
) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir_all(tmp_dir)?;
    let tmp = unique_cache_tmp_path(tmp_dir, tmp_prefix, "tmp");
    if let Err(e) = fs::copy(src, &tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(e)
            .with_context(|| format!("copying {} to staging {}", src.display(), tmp.display()));
    }
    if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e)
            .with_context(|| format!("committing {} -> {}", tmp.display(), dst.display()));
    }
    Ok(())
}

pub(super) fn atomic_write_bytes(
    dst: &Path,
    bytes: &[u8],
    tmp_dir: &Path,
    tmp_prefix: &str,
) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir_all(tmp_dir)?;
    let tmp = unique_cache_tmp_path(tmp_dir, tmp_prefix, "tmp");
    if let Err(e) = fs::write(&tmp, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing staging {}", tmp.display()));
    }
    if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e)
            .with_context(|| format!("committing {} -> {}", tmp.display(), dst.display()));
    }
    Ok(())
}

pub(super) fn existing_emit_dependencies_path(
    args: &[String],
    compile_cwd: &Path,
) -> Option<PathBuf> {
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-emit-dependencies-path" {
            if let Some(val) = args.get(i + 1) {
                let p = Path::new(val);
                return Some(if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    compile_cwd.join(p)
                });
            }
        } else if let Some(val) = a.strip_prefix("-emit-dependencies-path=") {
            let p = Path::new(val);
            return Some(if p.is_absolute() {
                p.to_path_buf()
            } else {
                compile_cwd.join(p)
            });
        }
        i += 1;
    }
    None
}

pub(super) fn verify_cached_bridging_pch_deps(deps_json_path: &Path) -> bool {
    let Ok(raw) = fs::read(deps_json_path) else {
        return false;
    };
    let Ok(deps) = serde_json::from_slice::<Vec<(String, String)>>(&raw) else {
        return false;
    };
    if deps.is_empty() {
        return false;
    }
    for (dep_path, expected_sha) in deps {
        let p = Path::new(&dep_path);
        let Ok(actual_sha) = sha256_file_hex(p) else {
            return false;
        };
        if actual_sha != expected_sha {
            return false;
        }
    }
    true
}

pub(super) fn collect_bridging_pch_deps(
    depfile_path: &Path,
    bridging_header_path: &Path,
    compile_cwd: &Path,
    target_explicit_dir: &Path,
) -> Option<Vec<(String, String)>> {
    let raw_d = fs::read_to_string(depfile_path).ok()?;
    let mut dep_paths = parse_make_depfile(&raw_d);
    dep_paths.push(bridging_header_path.to_path_buf());

    let target_dir_canon = fs::canonicalize(target_explicit_dir).ok();
    let mut deps_map: BTreeMap<String, String> = BTreeMap::new();
    for raw_p in dep_paths {
        let abs_p = if raw_p.is_absolute() {
            raw_p
        } else {
            compile_cwd.join(raw_p)
        };
        let canon = fs::canonicalize(&abs_p).unwrap_or(abs_p);
        // Ephemeral materialized Clang `.pcm` files in `target_explicit_dir` are already bound
        // by their content-addressed filename inside `cache_key`.
        if canon.extension().and_then(|e| e.to_str()) == Some("pcm") {
            let in_target_dir = canon.starts_with(target_explicit_dir)
                || target_dir_canon
                    .as_ref()
                    .is_some_and(|tdc| canon.starts_with(tdc));
            if in_target_dir {
                continue;
            }
        }
        // Fail closed if any recorded prerequisite cannot be read as a regular file.
        if !canon.is_file() {
            return None;
        }
        let sha = sha256_file_hex(&canon).ok()?;
        deps_map.insert(canon.display().to_string(), sha);
    }
    let vec: Vec<(String, String)> = deps_map.into_iter().collect();
    (!vec.is_empty()).then_some(vec)
}

struct TempFileGuard(Option<PathBuf>);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Content-addressed bridging-header `.pch` lookup/compile/populate helper.
///
/// On cache HIT (both `<key>.pch` and `<key>.deps.json` exist and EVERY recorded header matches
/// its exact SHA-256), atomically copies the cached `.pch` to `req.pch_out` without invoking
/// `runner`. On MISS, runs `runner` with `-emit-dependencies-path <tmp_d>` (unless already
/// present), parses the emitted Make `.d` depfile, hashes every prerequisite + the bridging header
/// itself, and atomically writes `<key>.pch` and `<key>.deps.json`.
pub(super) fn compile_or_restore_bridging_pch<F>(
    req: &BridgingPchRequest<'_>,
    mut runner: F,
) -> Result<BridgingPchOutcome>
where
    F: FnMut(&[String]) -> Result<()>,
{
    let Ok(bh_sha256) = sha256_file_hex(req.bridging_header_path) else {
        // Bridging header unreadable/missing: bypass cache so compiler reports exact diagnostic.
        runner(req.pch_args)?;
        return Ok(if req.pch_out.is_file() {
            BridgingPchOutcome::Miss(req.pch_out.to_path_buf())
        } else {
            BridgingPchOutcome::NoOutput
        });
    };

    let cache_key =
        compute_bridging_pch_cache_key(req.tc_key, req.pch_args, &bh_sha256, req.normalizer);
    let key_lock = explicit_module_key_lock(&format!("bridging-pch-{cache_key}"));
    let _guard = key_lock.lock().unwrap();

    let cached_pch = req.bridging_cache_dir.join(format!("{cache_key}.pch"));
    let cached_deps = req
        .bridging_cache_dir
        .join(format!("{cache_key}.deps.json"));
    let short_k = &cache_key[..16.min(cache_key.len())];

    if cached_pch.is_file()
        && cached_deps.is_file()
        && verify_cached_bridging_pch_deps(&cached_deps)
    {
        atomic_copy_file(
            &cached_pch,
            req.pch_out,
            req.target_explicit_dir,
            &format!("bridging-hit-{short_k}"),
        )?;
        return Ok(BridgingPchOutcome::Hit(req.pch_out.to_path_buf()));
    }

    fs::create_dir_all(req.target_explicit_dir)?;
    let (compile_args, depfile_path, _tmp_d_guard) =
        if let Some(existing_d) = existing_emit_dependencies_path(req.pch_args, req.compile_cwd) {
            (req.pch_args.to_vec(), existing_d, TempFileGuard(None))
        } else {
            let tmp_d = unique_cache_tmp_path(
                req.target_explicit_dir,
                &format!("bridging-deps-{short_k}"),
                "d",
            );
            let mut args = Vec::with_capacity(req.pch_args.len() + 2);
            args.extend_from_slice(req.pch_args);
            args.push("-emit-dependencies-path".to_string());
            args.push(tmp_d.display().to_string());
            (args, tmp_d.clone(), TempFileGuard(Some(tmp_d)))
        };

    runner(&compile_args)?;
    if !req.pch_out.is_file() {
        return Ok(BridgingPchOutcome::NoOutput);
    }

    if let Some(deps_vec) = collect_bridging_pch_deps(
        &depfile_path,
        req.bridging_header_path,
        req.compile_cwd,
        req.target_explicit_dir,
    ) {
        fs::create_dir_all(req.bridging_cache_dir)?;
        // Invalidate any stale companion deps before replacing `.pch` so a crash mid-write
        // can never pair old deps with a new `.pch` or vice versa.
        let _ = fs::remove_file(&cached_deps);
        atomic_copy_file(
            req.pch_out,
            &cached_pch,
            req.bridging_cache_dir,
            &format!("bridging-pch-{short_k}"),
        )?;
        let deps_bytes = serde_json::to_vec(&deps_vec)?;
        atomic_write_bytes(
            &cached_deps,
            &deps_bytes,
            req.bridging_cache_dir,
            &format!("bridging-deps-{short_k}"),
        )?;
    }

    Ok(BridgingPchOutcome::Miss(req.pch_out.to_path_buf()))
}
