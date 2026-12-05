use super::declarative::{
    prescan_package_swift_dep_refs, try_parse_declarative_package_swift_inner,
};
use super::*;
use crate::direct_profile_enabled;
use crate::pbxproj_build::{
    c99_ext_identifier, ensure_path_confined_to_source_root, unique_cache_tmp_path,
    PbxResourceItem, PbxSourceFile, SourceLanguage,
};
use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;

pub fn normalize_spm_identity(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let last = trimmed.rsplit('/').next().unwrap_or(trimmed);
    last.strip_suffix(".git")
        .unwrap_or(last)
        .to_ascii_lowercase()
}

/// Index pre-seeded checkout directories and binary `.xcframework` artifact directories.
pub fn discover_preseeded_source_packages(
    explicit_dirs: &[PathBuf],
    source_root: &Path,
) -> (
    BTreeMap<String, PathBuf>,
    BTreeMap<(String, String), PathBuf>,
) {
    let mut checkouts: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut artifacts: BTreeMap<(String, String), PathBuf> = BTreeMap::new();

    let mut roots: Vec<PathBuf> = Vec::new();
    for d in explicit_dirs {
        if d.is_dir() && !roots.contains(d) {
            roots.push(d.clone());
        }
    }
    if let Ok(env_dir) = std::env::var("XCLOOM_SPM_SOURCE_PACKAGES_DIR") {
        let p = PathBuf::from(env_dir.trim());
        if p.is_dir() && !roots.contains(&p) {
            roots.push(p);
        }
    }
    for cand in [
        source_root.join(".build"),
        source_root.join("SourcePackages"),
    ] {
        if cand.is_dir() && !roots.contains(&cand) {
            roots.push(cand);
        }
    }

    for root in roots {
        let chk_dir = if root.join("checkouts").is_dir() {
            root.join("checkouts")
        } else {
            root.clone()
        };
        if let Ok(rd) = fs::read_dir(&chk_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir()
                    && p.join("Package.swift").is_file()
                    && let Some(fname) = p.file_name().and_then(|s| s.to_str())
                {
                    let id = normalize_spm_identity(fname);
                    checkouts.entry(id).or_insert_with(|| p.clone());
                    // Also index without `.swift` suffix and with raw lowercase name
                    let low = fname.to_ascii_lowercase();
                    checkouts.entry(low).or_insert_with(|| p.clone());
                }
            }
        }
        let art_dir = root.join("artifacts");
        if art_dir.is_dir() {
            index_artifacts_recursive(&art_dir, &art_dir, &mut artifacts);
        }
    }

    (checkouts, artifacts)
}

fn index_artifacts_recursive(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<(String, String), PathBuf>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        if p.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xcframework"))
        {
            if let Ok(rel) = p.strip_prefix(root) {
                let comps: Vec<String> = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
                    .collect();
                let stem = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if let Some(pkg) = comps.first() {
                    out.entry((pkg.clone(), stem.clone()))
                        .or_insert_with(|| p.clone());
                    if comps.len() >= 2 {
                        out.entry((pkg.clone(), comps[1].clone()))
                            .or_insert_with(|| p.clone());
                    }
                }
                out.entry((String::new(), stem))
                    .or_insert_with(|| p.clone());
            }
        } else {
            index_artifacts_recursive(root, &p, out);
        }
    }
}

pub(super) fn parse_swift_version_tuple(raw: &str) -> Option<(u32, u32, u32)> {
    // Matches e.g. "Apple Swift version 6.4 (swiftlang-...)" or "6.2" or "5.9.1"
    let s = raw
        .find("version ")
        .map(|i| &raw[i + "version ".len()..])
        .unwrap_or(raw)
        .trim();
    let tok = s
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()
        .unwrap_or("");
    let mut parts = tok.split('.').filter(|p| !p.is_empty());
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let patch: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

/// Select the active manifest file SwiftPM uses for `swift_version`, matching SwiftPM's
/// `ManifestLoader` precedence:
/// 1. `Package@swift-<major>.<minor>.<patch>.swift`
/// 2. `Package@swift-<major>.<minor>.swift`
/// 3. `Package@swift-<major>.swift`
/// 4. `Package.swift`
///
/// Older minor-version manifests (e.g. `Package@swift-6.0.swift`) are NOT selected on newer Swift
/// toolchains (e.g. Swift 6.4.2): SwiftPM only matches exact `<M>.<m>.<p>`, `<M>.<m>`, or `<M>`
/// before falling back to `Package.swift`.
pub(super) fn select_active_package_swift_file(pkg_dir: &Path, swift_version: &str) -> PathBuf {
    let default_path = pkg_dir.join("Package.swift");
    let Some((major, minor, patch)) = parse_swift_version_tuple(swift_version) else {
        return default_path;
    };
    for cand in [
        pkg_dir.join(format!("Package@swift-{major}.{minor}.{patch}.swift")),
        pkg_dir.join(format!("Package@swift-{major}.{minor}.swift")),
        pkg_dir.join(format!("Package@swift-{major}.swift")),
    ] {
        if cand.is_file() {
            return cand;
        }
    }
    default_path
}

fn dump_package_timeout() -> std::time::Duration {
    let secs = std::env::var("XCLOOM_DUMP_PACKAGE_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(120);
    std::time::Duration::from_secs(secs)
}

fn write_spm_dump_cache_atomic(dump_dir: &Path, key: &str, bytes: &[u8]) {
    let _ = fs::create_dir_all(dump_dir);
    let dst = dump_dir.join(format!("{key}.json"));
    let tmp = unique_cache_tmp_path(dump_dir, key, "json");
    if fs::write(&tmp, bytes).is_ok() && fs::rename(&tmp, &dst).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

fn copy_spm_dump_cache_atomic(src: &Path, dst_dir: &Path, key: &str) {
    let _ = fs::create_dir_all(dst_dir);
    let dst = dst_dir.join(format!("{key}.json"));
    let tmp = unique_cache_tmp_path(dst_dir, key, "json");
    if clone_or_copy_entry(src, &tmp).is_ok() && fs::rename(&tmp, &dst).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

struct PreparedSpmDumpLookup {
    key: String,
    pkg_leaf: String,
    dump_dir: PathBuf,
    allow_local_disk: bool,
    allow_global_disk: bool,
    t_dump: std::time::Instant,
}

/// Shared zero-subprocess lookup for `spm-dump` (in-process cache, local CAS, optional global CAS
/// when the manifest is path/env-independent, or pure-Rust declarative parser).
fn lookup_package_dump_fast(
    pkg_dir: &Path,
    swift_version: &str,
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
) -> Result<(PreparedSpmDumpLookup, Option<Value>)> {
    let manifest_path = select_active_package_swift_file(pkg_dir, swift_version);
    let raw_bytes = super::dump_package::read_package_manifest_bounded(&manifest_path)?;
    let spec = super::dump_package::compute_scoped_dump_cache_spec(
        pkg_dir,
        &manifest_path,
        &raw_bytes,
        swift_version,
        None,
    );
    let key = spec.key;
    let allow_local_disk = spec.allow_local_disk;
    let allow_global_disk = spec.allow_global_disk;

    let t_dump = std::time::Instant::now();
    let pkg_leaf = pkg_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pkg")
        .to_string();
    let dump_dir = cache_dir.join("spm-dump");
    let cas_file = dump_dir.join(format!("{key}.json"));
    let prep = PreparedSpmDumpLookup {
        key: key.clone(),
        pkg_leaf: pkg_leaf.clone(),
        dump_dir: dump_dir.clone(),
        allow_local_disk,
        allow_global_disk,
        t_dump,
    };

    if allow_local_disk {
        if let Some(v) = super::dump_package::lookup_in_process_dump_cache(&key) {
            if direct_profile_enabled() {
                eprintln!(
                    "[direct-profile] spm_dump pkg={pkg_leaf} mode=mem-cas ms={}",
                    t_dump.elapsed().as_millis()
                );
            }
            return Ok((prep, Some(v)));
        }
        if let Ok(cached) = fs::read_to_string(&cas_file)
            && let Ok(v) = serde_json::from_str::<Value>(&cached)
        {
            super::dump_package::store_in_process_dump_cache(key, v.clone());
            if direct_profile_enabled() {
                eprintln!(
                    "[direct-profile] spm_dump pkg={pkg_leaf} mode=local-cas ms={}",
                    t_dump.elapsed().as_millis()
                );
            }
            return Ok((prep, Some(v)));
        }
    }
    if allow_global_disk && let Some(gdir) = global_cache_dir {
        let gfile = gdir.join("spm-dump").join(format!("{key}.json"));
        if let Ok(cached) = fs::read_to_string(&gfile)
            && let Ok(v) = serde_json::from_str::<Value>(&cached)
        {
            copy_spm_dump_cache_atomic(&gfile, &dump_dir, &key);
            super::dump_package::store_in_process_dump_cache(key, v.clone());
            if direct_profile_enabled() {
                eprintln!(
                    "[direct-profile] spm_dump pkg={pkg_leaf} mode=global-cas ms={}",
                    t_dump.elapsed().as_millis()
                );
            }
            return Ok((prep, Some(v)));
        }
    }
    // Fast path: pure-Rust declarative parser on the active (possibly versioned) manifest!
    if let Ok(raw_str) = std::str::from_utf8(&raw_bytes)
        && let Some(val) = try_parse_declarative_package_swift_inner(raw_str, pkg_dir, true)
    {
        if allow_local_disk {
            super::dump_package::store_in_process_dump_cache(key.clone(), val.clone());
            if let Ok(bytes) = serde_json::to_vec(&val) {
                write_spm_dump_cache_atomic(&dump_dir, &key, &bytes);
                if allow_global_disk && let Some(gdir) = global_cache_dir {
                    write_spm_dump_cache_atomic(&gdir.join("spm-dump"), &key, &bytes);
                }
            }
        }
        if direct_profile_enabled() {
            eprintln!(
                "[direct-profile] spm_dump pkg={pkg_leaf} mode=rust-parser ms={}",
                t_dump.elapsed().as_millis()
            );
        }
        return Ok((prep, Some(val)));
    }
    Ok((prep, None))
}

/// Zero-subprocess fast lookup for `dump_package_cached` (local CAS, global CAS, or pure-Rust
/// declarative manifest parser). Returns `None` only when `swift package dump-package` is required.
fn try_load_package_dump_fast(
    pkg_dir: &Path,
    swift_version: &str,
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
) -> Option<Value> {
    lookup_package_dump_fast(pkg_dir, swift_version, cache_dir, global_cache_dir)
        .ok()
        .and_then(|(_, val)| val)
}

/// Dump a `Package.swift` manifest via fast pure-Rust declarative parsing or `swift package
/// dump-package`, cached in local + optional global CAS by `(active manifest bytes, swift_version)`.
///
/// When `allow_untrusted_plugins` is `false`, any manifest that cannot be parsed declaratively or
/// loaded from cache fails closed via [`crate::spm_macros::ensure_spm_manifest_host_eval_allowed`]
/// before spawning `swift package dump-package`.
pub fn dump_package_cached(
    swift_bin: &Path,
    developer_dir: &Path,
    pkg_dir: &Path,
    swift_version: &str,
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    allow_untrusted_plugins: bool,
) -> Result<Value> {
    let (prep, fast) =
        lookup_package_dump_fast(pkg_dir, swift_version, cache_dir, global_cache_dir)?;
    if let Some(val) = fast {
        return Ok(val);
    }

    if !allow_untrusted_plugins {
        crate::spm_macros::ensure_spm_manifest_host_eval_allowed(pkg_dir, false)?;
    }

    fs::create_dir_all(&prep.dump_dir)?;
    let iso_root = unique_cache_tmp_path(&prep.dump_dir, "iso", "d");
    let _ = fs::create_dir_all(&iso_root);
    let iso_cache = iso_root.join("c");
    let iso_cfg = iso_root.join("cfg");
    let iso_sec = iso_root.join("sec");
    let iso_scratch = iso_root.join("s");
    let mut cmd = Command::new(swift_bin);
    cmd.args(["package", "--manifest-cache", "none"]);
    #[cfg(not(target_os = "macos"))]
    cmd.arg("--disable-sandbox");
    cmd.arg("--cache-path")
        .arg(&iso_cache)
        .arg("--config-path")
        .arg(&iso_cfg)
        .arg("--security-path")
        .arg(&iso_sec)
        .arg("--scratch-path")
        .arg(&iso_scratch)
        .arg("--package-path")
        .arg(pkg_dir)
        .arg("dump-package");
    crate::sandbox::scrub_repo_code_env(&mut cmd);
    cmd.env("DEVELOPER_DIR", developer_dir)
        .env_remove("SDKROOT")
        .env_remove("IPHONEOS_DEPLOYMENT_TARGET")
        .env_remove("MACOSX_DEPLOYMENT_TARGET")
        .env_remove("SWIFT_EXEC")
        .env_remove("CC");
    let out = crate::sandbox::run_command_with_pgroup_timeout(
        cmd,
        dump_package_timeout(),
        &format!("swift package dump-package ({})", pkg_dir.display()),
    );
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
    if prep.allow_local_disk {
        super::dump_package::store_in_process_dump_cache(prep.key.clone(), val.clone());
        write_spm_dump_cache_atomic(&prep.dump_dir, &prep.key, &out.stdout);
        if prep.allow_global_disk
            && let Some(gdir) = global_cache_dir
        {
            write_spm_dump_cache_atomic(&gdir.join("spm-dump"), &prep.key, &out.stdout);
        }
    }
    if direct_profile_enabled() {
        eprintln!(
            "[direct-profile] spm_dump pkg={} mode=dump-package ms={}",
            prep.pkg_leaf,
            prep.t_dump.elapsed().as_millis()
        );
    }
    Ok(val)
}

pub(super) fn platform_spm_name(platform: ApplePlatform) -> &'static str {
    match platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator => "ios",
        ApplePlatform::MacOs => "macos",
        ApplePlatform::WatchOs => "watchos",
        ApplePlatform::TvOs => "tvos",
        ApplePlatform::VisionOs => "visionos",
    }
}

pub(super) fn is_spm_condition_active(
    cond: Option<&Value>,
    platform: ApplePlatform,
    is_debug: bool,
    default_traits: &BTreeSet<String>,
) -> bool {
    let Some(c) = cond else {
        return true;
    };
    if c.is_null() {
        return true;
    }
    if let Some(plats) = c.get("platformNames").and_then(|v| v.as_array())
        && !plats.is_empty()
    {
        let active = platform_spm_name(platform);
        let matched = plats
            .iter()
            .filter_map(|p| p.as_str())
            .any(|p| p.eq_ignore_ascii_case(active));
        if !matched {
            return false;
        }
    }
    if let Some(cfg) = c.get("config").and_then(|v| v.as_str()) {
        let want = if is_debug { "debug" } else { "release" };
        if !cfg.eq_ignore_ascii_case(want) {
            return false;
        }
    }
    if let Some(traits) = c.get("traits").and_then(|v| v.as_array())
        && !traits.is_empty()
    {
        let all_enabled = traits
            .iter()
            .filter_map(|t| t.as_str())
            .all(|t| default_traits.contains(t));
        if !all_enabled {
            return false;
        }
    }
    true
}

pub(super) fn parse_default_traits(dump: &Value) -> BTreeSet<String> {
    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(traits) = dump.get("traits").and_then(|v| v.as_array()) {
        for tr in traits {
            let Some(name) = tr.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let enabled: Vec<String> = tr
                .get("enabledTraits")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|e| e.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            edges.entry(name.to_string()).or_default().extend(enabled);
        }
    }
    let mut out = BTreeSet::new();
    let mut queue: std::collections::VecDeque<String> = edges
        .get("default")
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .collect();
    while let Some(tr) = queue.pop_front() {
        if out.insert(tr.clone())
            && let Some(next) = edges.get(&tr)
        {
            for n in next {
                if !out.contains(n) {
                    queue.push_back(n.clone());
                }
            }
        }
    }
    out
}

pub(super) fn parse_package_default_swift_mode(dump: &Value) -> String {
    if let Some(vers) = dump.get("swiftLanguageVersions").and_then(|v| v.as_array())
        && let Some(last) = vers.iter().filter_map(|v| v.as_str()).next_back()
    {
        return normalize_swift_mode(last);
    }
    if let Some(tv) = dump
        .get("toolsVersion")
        .and_then(|t| t.get("_version"))
        .and_then(|v| v.as_str())
    {
        let major: u32 = tv
            .split('.')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(5);
        if major >= 6 {
            return "6".to_string();
        }
    }
    "5".to_string()
}

fn normalize_swift_mode(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('v').trim_start_matches('V');
    trimmed.strip_suffix(".0").unwrap_or(trimmed).to_string()
}

type PackageDepRefs = (Vec<(String, PathBuf)>, Vec<(String, String)>);

fn extract_package_dep_refs(dump: &Value, pkg_root: &Path) -> PackageDepRefs {
    let mut local_deps = Vec::new();
    let mut remote_deps = Vec::new();
    let Some(deps) = dump.get("dependencies").and_then(|v| v.as_array()) else {
        return (local_deps, remote_deps);
    };
    for dep in deps {
        if let Some(fs_arr) = dep.get("fileSystem").and_then(|v| v.as_array()) {
            for item in fs_arr {
                if let Some(path_str) = item.get("path").and_then(|v| v.as_str()) {
                    let resolved = if Path::new(path_str).is_absolute() {
                        PathBuf::from(path_str)
                    } else {
                        pkg_root.join(path_str)
                    };
                    let id = item
                        .get("identity")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_else(|| normalize_spm_identity(path_str));
                    local_deps.push((id, resolved));
                }
            }
        }
        if let Some(sc_arr) = dep.get("sourceControl").and_then(|v| v.as_array()) {
            for item in sc_arr {
                let id = item
                    .get("identity")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let url = item
                    .get("location")
                    .and_then(|l| l.get("remote"))
                    .and_then(|r| r.as_array())
                    .and_then(|a| a.first())
                    .and_then(|o| o.get("urlString"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                let eff_id = if !id.is_empty() {
                    id
                } else {
                    normalize_spm_identity(&url)
                };
                if !eff_id.is_empty() {
                    remote_deps.push((eff_id, url));
                }
            }
        }
    }
    (local_deps, remote_deps)
}

/// Extract external package dependencies referenced ONLY by the specified reachable targets of a
/// dumped `Package.swift` manifest (pruning unreachable cross-platform targets like macOS/ML targets
/// during an iOS build). Returns `(specific_product_refs, unscoped_by_name_products)` where
/// `specific_product_refs` is `(normalized_pkg_id, optional_product_name)`.
fn collect_reachable_target_pkg_refs(
    dump: &Value,
    wanted_products: Option<&BTreeSet<String>>,
    local_deps: &[(String, PathBuf)],
    remote_deps: &[(String, String)],
    platform: ApplePlatform,
    is_debug: bool,
    include_tests: bool,
) -> (Vec<(String, Option<String>)>, Vec<String>) {
    let targets = match dump.get("targets").and_then(|v| v.as_array()) {
        Some(a) => a,
        None => return (Vec::new(), Vec::new()),
    };
    let mut by_name: BTreeMap<String, &Value> = BTreeMap::new();
    for t in targets {
        if let Some(n) = t.get("name").and_then(|v| v.as_str()) {
            by_name.insert(n.to_string(), t);
        }
    }

    let mut stack: Vec<String> = Vec::new();
    if let Some(wanted) = wanted_products {
        if let Some(prods) = dump.get("products").and_then(|v| v.as_array()) {
            for p in prods {
                if let Some(pname) = p.get("name").and_then(|v| v.as_str())
                    && wanted.contains(pname)
                    && let Some(tarr) = p.get("targets").and_then(|v| v.as_array())
                {
                    for tn in tarr.iter().filter_map(|x| x.as_str()) {
                        stack.push(tn.to_string());
                    }
                }
            }
        }
        // Also allow matching a target name directly (e.g. `byName` / same-name product)
        for w in wanted {
            if by_name.contains_key(w) {
                stack.push(w.clone());
            }
        }
    } else {
        for t in targets {
            let ttype = t.get("type").and_then(|v| v.as_str()).unwrap_or("regular");
            if (include_tests || ttype != "test")
                && let Some(n) = t.get("name").and_then(|v| v.as_str())
            {
                stack.push(n.to_string());
            }
        }
    }

    let mut dep_ids: BTreeSet<String> = BTreeSet::new();
    for (id, _) in local_deps {
        dep_ids.insert(id.clone());
    }
    for (id, url) in remote_deps {
        dep_ids.insert(id.clone());
        dep_ids.insert(normalize_spm_identity(url));
    }

    let active_traits = parse_default_traits(dump);
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut refs: Vec<(String, Option<String>)> = Vec::new();
    let mut unscoped_by_name: Vec<String> = Vec::new();

    while let Some(tname) = stack.pop() {
        if !visited.insert(tname.clone()) {
            continue;
        }
        let Some(tval) = by_name.get(&tname) else {
            continue;
        };
        if let Some(deps) = tval.get("dependencies").and_then(|v| v.as_array()) {
            for dep in deps {
                if let Some(arr) = dep.get("target").and_then(|v| v.as_array()) {
                    if is_spm_condition_active(arr.get(1), platform, is_debug, &active_traits)
                        && let Some(dn) = arr.first().and_then(|v| v.as_str())
                    {
                        stack.push(dn.to_string());
                    }
                } else if let Some(arr) = dep.get("byName").and_then(|v| v.as_array()) {
                    if is_spm_condition_active(arr.get(1), platform, is_debug, &active_traits)
                        && let Some(dn) = arr.first().and_then(|v| v.as_str())
                    {
                        if by_name.contains_key(dn) {
                            stack.push(dn.to_string());
                        } else {
                            let norm = normalize_spm_identity(dn);
                            if dep_ids.contains(&norm) {
                                refs.push((norm, Some(dn.to_string())));
                            } else {
                                unscoped_by_name.push(dn.to_string());
                            }
                        }
                    }
                } else if let Some(arr) = dep.get("product").and_then(|v| v.as_array())
                    && is_spm_condition_active(arr.get(3), platform, is_debug, &active_traits)
                {
                    let pn = arr.first().and_then(|v| v.as_str()).map(String::from);
                    let pkg_ref = arr
                        .get(1)
                        .and_then(|v| v.as_str())
                        .map(normalize_spm_identity)
                        .unwrap_or_default();
                    if !pkg_ref.is_empty() {
                        refs.push((pkg_ref, pn));
                    } else if let Some(p) = pn {
                        unscoped_by_name.push(p);
                    }
                }
            }
        }
        if let Some(plugins) = tval.get("pluginUsages").and_then(|v| v.as_array()) {
            for pu in plugins {
                if let Some(arr) = pu.get("plugin").and_then(|v| v.as_array()) {
                    let pname = arr.first().and_then(|v| v.as_str()).map(String::from);
                    let pkg_ref = arr
                        .get(1)
                        .and_then(|v| v.as_str())
                        .map(normalize_spm_identity)
                        .unwrap_or_default();
                    if !pkg_ref.is_empty() {
                        refs.push((pkg_ref, pname));
                    } else if let Some(ref pn) = pname
                        && by_name.contains_key(pn)
                    {
                        stack.push(pn.clone());
                    }
                }
            }
        }
    }
    (refs, unscoped_by_name)
}

/// Load the full transitive local + remote SwiftPM graph in bounded parallel waves using isolated
/// disk-cached `swift package dump-package` JSON and target-filtered reachability (pruning
/// unreachable cross-platform packages such as macOS/ML dependencies during an iOS build).
#[allow(clippy::too_many_arguments)]
pub fn load_full_spm_graph(
    swift_bin: &Path,
    developer_dir: &Path,
    swift_version: &str,
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    source_root: &Path,
    seed_local_pkg_dirs: &[PathBuf],
    seed_remote_identities: &[String],
    seed_product_deps: &[(Option<String>, String)],
    preseeded_dirs: &[PathBuf],
    platform: ApplePlatform,
    is_debug: bool,
    allow_untrusted_plugins: bool,
) -> Result<FullSpmGraph> {
    load_full_spm_graph_inner(
        swift_bin,
        developer_dir,
        swift_version,
        cache_dir,
        global_cache_dir,
        source_root,
        seed_local_pkg_dirs,
        seed_remote_identities,
        seed_product_deps,
        preseeded_dirs,
        platform,
        is_debug,
        allow_untrusted_plugins,
        false,
    )
}

/// Like [`load_full_spm_graph`], but also retains `SpmTargetType::Test` targets declared by the
/// seeded root local package(s) so standalone `Package.swift` test targets can be compiled and
/// executed directly via `xctest` without pulling in transitive dependency test targets.
#[allow(clippy::too_many_arguments)]
pub fn load_full_spm_graph_with_root_tests(
    swift_bin: &Path,
    developer_dir: &Path,
    swift_version: &str,
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    source_root: &Path,
    seed_local_pkg_dirs: &[PathBuf],
    seed_remote_identities: &[String],
    seed_product_deps: &[(Option<String>, String)],
    preseeded_dirs: &[PathBuf],
    platform: ApplePlatform,
    is_debug: bool,
    allow_untrusted_plugins: bool,
) -> Result<FullSpmGraph> {
    load_full_spm_graph_inner(
        swift_bin,
        developer_dir,
        swift_version,
        cache_dir,
        global_cache_dir,
        source_root,
        seed_local_pkg_dirs,
        seed_remote_identities,
        seed_product_deps,
        preseeded_dirs,
        platform,
        is_debug,
        allow_untrusted_plugins,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn load_full_spm_graph_inner(
    swift_bin: &Path,
    developer_dir: &Path,
    swift_version: &str,
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    source_root: &Path,
    seed_local_pkg_dirs: &[PathBuf],
    seed_remote_identities: &[String],
    seed_product_deps: &[(Option<String>, String)],
    preseeded_dirs: &[PathBuf],
    platform: ApplePlatform,
    is_debug: bool,
    allow_untrusted_plugins: bool,
    include_root_tests: bool,
) -> Result<FullSpmGraph> {
    let root_canon_dirs: BTreeSet<PathBuf> = seed_local_pkg_dirs
        .iter()
        .map(|d| fs::canonicalize(d).unwrap_or_else(|_| d.clone()))
        .collect();
    let (checkouts, artifacts) = discover_preseeded_source_packages(preseeded_dirs, source_root);
    let mut graph = FullSpmGraph {
        checkouts_by_identity: checkouts.clone(),
        artifacts_by_key: artifacts,
        ..Default::default()
    };

    let mut seen_roots: BTreeSet<PathBuf> = BTreeSet::new();
    let mut pending_dirs: Vec<PathBuf> = Vec::new();
    let enqueue_dir = |p: PathBuf, seen: &mut BTreeSet<PathBuf>, pending: &mut Vec<PathBuf>| {
        let canon = fs::canonicalize(&p).unwrap_or(p);
        if canon.join("Package.swift").is_file() && seen.insert(canon.clone()) {
            pending.push(canon);
        }
    };

    let mut wanted_products_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut unfiltered_pkgs: BTreeSet<String> = BTreeSet::new();
    let has_product_filter = !seed_product_deps.is_empty();
    let mut unscoped_products: Vec<String> = Vec::new();
    for (pkg_hint, prod_name) in seed_product_deps {
        if let Some(ph) = pkg_hint {
            wanted_products_by_pkg
                .entry(normalize_spm_identity(ph))
                .or_default()
                .insert(prod_name.clone());
        } else {
            unscoped_products.push(prod_name.clone());
        }
    }

    for d in seed_local_pkg_dirs {
        let canon = fs::canonicalize(d).unwrap_or_else(|_| d.clone());
        if let Some(id) = canon
            .file_name()
            .and_then(|s| s.to_str())
            .map(normalize_spm_identity)
        {
            if !has_product_filter {
                unfiltered_pkgs.insert(id.clone());
            }
            for up in &unscoped_products {
                wanted_products_by_pkg
                    .entry(id.clone())
                    .or_default()
                    .insert(up.clone());
            }
        }
        enqueue_dir(canon, &mut seen_roots, &mut pending_dirs);
    }
    for rid in seed_remote_identities {
        let key = normalize_spm_identity(rid);
        if !has_product_filter {
            unfiltered_pkgs.insert(key.clone());
        }
        for up in &unscoped_products {
            wanted_products_by_pkg
                .entry(key.clone())
                .or_default()
                .insert(up.clone());
        }
        if let Some(chk) = checkouts.get(&key) {
            enqueue_dir(chk.clone(), &mut seen_roots, &mut pending_dirs);
        }
    }
    // Only fall back to pre-enqueuing all Package.resolved pins when no explicit seeds were given.
    if pending_dirs.is_empty() {
        for rid in extract_resolved_package_identities(source_root) {
            unfiltered_pkgs.insert(rid.clone());
            if let Some(chk) = checkouts.get(&rid) {
                enqueue_dir(chk.clone(), &mut seen_roots, &mut pending_dirs);
            }
        }
    }
    if !has_product_filter {
        let mut scan_idx = 0usize;
        while scan_idx < pending_dirs.len() {
            let pdir = pending_dirs[scan_idx].clone();
            scan_idx += 1;
            let (sub_locals, sub_remotes) = prescan_package_swift_dep_refs(&pdir);
            for sl in sub_locals {
                enqueue_dir(sl, &mut seen_roots, &mut pending_dirs);
            }
            for sr in sub_remotes {
                if let Some(chk) = checkouts.get(&sr) {
                    enqueue_dir(chk.clone(), &mut seen_roots, &mut pending_dirs);
                }
            }
        }
    }

    let mut dumped_pkgs: Vec<(PathBuf, String, Value)> = Vec::new();
    let mut dumped_by_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut identity_to_root: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut name_to_identity: BTreeMap<String, String> = BTreeMap::new();
    let mut reexpand_ids: Vec<String> = Vec::new();
    let mut expanded_sig_by_id: BTreeMap<String, (bool, usize)> = BTreeMap::new();

    // Fast pure-Rust-first + single-wave parallel dump-package loop:
    // Drain all 0ms declarative / CAS-cached manifests FIRST before launching `swift package
    // dump-package` subprocesses, so ALL imperative manifests run together in ONE parallel wave!
    let mut deferred_subprocess_dirs: Vec<PathBuf> = Vec::new();
    while !pending_dirs.is_empty()
        || !reexpand_ids.is_empty()
        || !deferred_subprocess_dirs.is_empty()
    {
        let mut newly_dumped_ids: Vec<String> = Vec::new();
        if !pending_dirs.is_empty() {
            let candidates = std::mem::take(&mut pending_dirs);
            let mut fast_dumps: Vec<(PathBuf, Value)> = Vec::new();
            for pdir in candidates {
                if let Some(val) =
                    try_load_package_dump_fast(&pdir, swift_version, cache_dir, global_cache_dir)
                {
                    fast_dumps.push((pdir, val));
                } else {
                    deferred_subprocess_dirs.push(pdir);
                }
            }
            for (pdir, dump) in fast_dumps {
                let identity = pdir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(normalize_spm_identity)
                    .unwrap_or_else(|| "package".to_string());
                let pkg_name = dump
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&identity)
                    .to_string();
                let pkg_name_lc = pkg_name.to_ascii_lowercase();
                identity_to_root.insert(identity.clone(), pdir.clone());
                name_to_identity.insert(pkg_name_lc.clone(), identity.clone());
                if pkg_name_lc != identity {
                    if let Some(extra) = wanted_products_by_pkg.remove(&pkg_name_lc) {
                        wanted_products_by_pkg
                            .entry(identity.clone())
                            .or_default()
                            .extend(extra);
                    }
                    if unfiltered_pkgs.contains(&pkg_name_lc) {
                        unfiltered_pkgs.insert(identity.clone());
                    }
                }
                let idx = dumped_pkgs.len();
                dumped_pkgs.push((pdir, identity.clone(), dump));
                dumped_by_id.insert(identity.clone(), idx);
                newly_dumped_ids.push(identity);
            }
        } else if reexpand_ids.is_empty() && !deferred_subprocess_dirs.is_empty() {
            let wave = std::mem::take(&mut deferred_subprocess_dirs);
            let next_i = std::sync::atomic::AtomicUsize::new(0);
            let worker_n = wave.len().min(12);
            let wave_out: std::sync::Mutex<Vec<Result<(PathBuf, Value)>>> =
                std::sync::Mutex::new(Vec::with_capacity(wave.len()));
            std::thread::scope(|s| {
                for _ in 0..worker_n {
                    let next_ref = &next_i;
                    let wave_ref = &wave;
                    let out_ref = &wave_out;
                    s.spawn(move || loop {
                        let idx = next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if idx >= wave_ref.len() {
                            return;
                        }
                        let pdir = &wave_ref[idx];
                        let r = dump_package_cached(
                            swift_bin,
                            developer_dir,
                            pdir,
                            swift_version,
                            cache_dir,
                            global_cache_dir,
                            allow_untrusted_plugins,
                        )
                        .map(|d| (pdir.clone(), d));
                        out_ref.lock().unwrap().push(r);
                    });
                }
            });
            let mut wave_dumps: Vec<(PathBuf, Value)> = Vec::with_capacity(wave.len());
            for r in wave_out.into_inner().unwrap() {
                wave_dumps.push(r?);
            }
            wave_dumps.sort_by(|a, b| a.0.cmp(&b.0));

            for (pdir, dump) in wave_dumps {
                let identity = pdir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(normalize_spm_identity)
                    .unwrap_or_else(|| "package".to_string());
                let pkg_name = dump
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&identity)
                    .to_string();
                let pkg_name_lc = pkg_name.to_ascii_lowercase();
                identity_to_root.insert(identity.clone(), pdir.clone());
                name_to_identity.insert(pkg_name_lc.clone(), identity.clone());
                if pkg_name_lc != identity {
                    if let Some(extra) = wanted_products_by_pkg.remove(&pkg_name_lc) {
                        wanted_products_by_pkg
                            .entry(identity.clone())
                            .or_default()
                            .extend(extra);
                    }
                    if unfiltered_pkgs.contains(&pkg_name_lc) {
                        unfiltered_pkgs.insert(identity.clone());
                    }
                }
                let idx = dumped_pkgs.len();
                dumped_pkgs.push((pdir, identity.clone(), dump));
                dumped_by_id.insert(identity.clone(), idx);
                newly_dumped_ids.push(identity);
            }
        }

        let mut to_expand = std::mem::take(&mut reexpand_ids);
        to_expand.extend(newly_dumped_ids);

        for identity in to_expand {
            let Some(&idx) = dumped_by_id.get(&identity) else {
                continue;
            };
            let is_unfiltered = !has_product_filter || unfiltered_pkgs.contains(&identity);
            let wanted_count = wanted_products_by_pkg
                .get(&identity)
                .map(|s| s.len())
                .unwrap_or(0);
            let sig = (is_unfiltered, wanted_count);
            if expanded_sig_by_id.get(&identity) == Some(&sig) {
                continue;
            }
            expanded_sig_by_id.insert(identity.clone(), sig);

            let (pdir, _, dump) = &dumped_pkgs[idx];
            let (local_deps, remote_deps) = extract_package_dep_refs(dump, pdir);
            let mut local_by_id: BTreeMap<String, PathBuf> = BTreeMap::new();
            for (dep_id, dep_dir) in &local_deps {
                let canon = fs::canonicalize(dep_dir).unwrap_or_else(|_| dep_dir.clone());
                if canon.join("Package.swift").is_file() {
                    local_by_id.insert(dep_id.clone(), canon.clone());
                    if let Some(fname) = canon
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(normalize_spm_identity)
                    {
                        local_by_id.entry(fname).or_insert(canon);
                    }
                }
            }
            let mut remote_by_id: BTreeMap<String, PathBuf> = BTreeMap::new();
            for (dep_id, dep_url) in &remote_deps {
                let url_id = normalize_spm_identity(dep_url);
                if let Some(chk) = checkouts.get(dep_id).or_else(|| checkouts.get(&url_id)) {
                    remote_by_id.insert(dep_id.clone(), chk.clone());
                    remote_by_id.insert(url_id, chk.clone());
                }
            }

            let wanted_opt = if is_unfiltered {
                None
            } else {
                wanted_products_by_pkg.get(&identity)
            };
            let (refs, unscoped_by_name) = collect_reachable_target_pkg_refs(
                dump,
                wanted_opt,
                &local_deps,
                &remote_deps,
                platform,
                is_debug,
                include_root_tests && root_canon_dirs.contains(pdir),
            );

            let mut mark_pkg_dep = |dep_id: &str, prod_opt: Option<&str>| {
                let target_dir = local_by_id
                    .get(dep_id)
                    .or_else(|| remote_by_id.get(dep_id))
                    .or_else(|| checkouts.get(dep_id))
                    .cloned();
                if let Some(dir) = target_dir {
                    let canon_id = dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(normalize_spm_identity)
                        .unwrap_or_else(|| dep_id.to_string());
                    identity_to_root.insert(dep_id.to_string(), dir.clone());
                    identity_to_root.insert(canon_id.clone(), dir.clone());
                    if let Some(pn) = prod_opt {
                        wanted_products_by_pkg
                            .entry(canon_id.clone())
                            .or_default()
                            .insert(pn.to_string());
                    } else {
                        unfiltered_pkgs.insert(canon_id.clone());
                    }
                    if dumped_by_id.contains_key(&canon_id) {
                        reexpand_ids.push(canon_id);
                    } else {
                        enqueue_dir(dir, &mut seen_roots, &mut pending_dirs);
                    }
                }
            };

            if is_unfiltered {
                for (dep_id, _) in &local_deps {
                    mark_pkg_dep(dep_id, None);
                }
                for (dep_id, dep_url) in &remote_deps {
                    let url_id = normalize_spm_identity(dep_url);
                    mark_pkg_dep(dep_id, None);
                    if url_id != *dep_id {
                        mark_pkg_dep(&url_id, None);
                    }
                }
            } else {
                for (dep_id, prod_opt) in refs {
                    mark_pkg_dep(&dep_id, prod_opt.as_deref());
                }
                for up in &unscoped_by_name {
                    for (dep_id, _) in &local_deps {
                        mark_pkg_dep(dep_id, Some(up));
                    }
                    for (dep_id, dep_url) in &remote_deps {
                        let url_id = normalize_spm_identity(dep_url);
                        mark_pkg_dep(dep_id, Some(up));
                        if url_id != *dep_id {
                            mark_pkg_dep(&url_id, Some(up));
                        }
                    }
                }
            }
        }
    }

    // Pass 1: Register packages & products
    for (pdir, identity, dump) in &dumped_pkgs {
        let pkg_name = dump
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(identity)
            .to_string();
        let default_loc = dump
            .get("defaultLocalization")
            .and_then(|v| v.as_str())
            .unwrap_or("en")
            .to_string();
        let mut products_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(prods) = dump.get("products").and_then(|v| v.as_array()) {
            for prod in prods {
                let Some(pname) = prod.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let tkeys: Vec<String> = prod
                    .get("targets")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|t| t.as_str())
                            .map(|tn| format!("{identity}::{tn}"))
                            .collect()
                    })
                    .unwrap_or_default();
                products_map.insert(pname.to_string(), tkeys.clone());
                graph
                    .scoped_products
                    .insert((identity.clone(), pname.to_string()), tkeys.clone());
                graph.scoped_products.insert(
                    (pkg_name.to_ascii_lowercase(), pname.to_string()),
                    tkeys.clone(),
                );
                graph
                    .products_by_name
                    .entry(pname.to_string())
                    .or_insert(tkeys);
            }
        }
        let target_keys: Vec<String> = dump
            .get("targets")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
                    .map(|tn| format!("{identity}::{tn}"))
                    .collect()
            })
            .unwrap_or_default();
        // Also allow resolving target directly by name inside products_by_name as fallback
        for tkey in &target_keys {
            if let Some((_, tn)) = tkey.split_once("::") {
                graph
                    .products_by_name
                    .entry(tn.to_string())
                    .or_insert_with(|| vec![tkey.clone()]);
            }
        }
        graph.packages.insert(
            identity.clone(),
            SpmPackageEntry {
                identity: identity.clone(),
                name: pkg_name,
                root_dir: pdir.clone(),
                default_localization: default_loc,
                products: products_map,
                targets: target_keys,
            },
        );
    }

    // Pass 2: Materialize every target's settings, sources, resources, headers, & resolved deps in parallel!
    let all_pkg_targets: Vec<Vec<(String, ResolvedSpmTarget)>> = dumped_pkgs
        .par_iter()
        .map(
            |(pdir, identity, dump)| -> Result<Vec<(String, ResolvedSpmTarget)>> {
                let mut out_targets: Vec<(String, ResolvedSpmTarget)> = Vec::new();
                let pkg_name = dump
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(identity)
                    .to_string();
                let default_traits = parse_default_traits(dump);
                let pkg_swift_mode = parse_package_default_swift_mode(dump);
                let pkg_deployment_target = dump
                    .get("platforms")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| {
                        let wanted = platform_spm_name(platform);
                        arr.iter().find_map(|p| {
                            let pname = p.get("platformName").and_then(|v| v.as_str())?;
                            if pname.eq_ignore_ascii_case(wanted) {
                                p.get("version")
                                    .and_then(|v| v.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(ToString::to_string)
                            } else {
                                None
                            }
                        })
                    });
                let pkg_c_std = dump
                    .get("cLanguageStandard")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);
                let pkg_cxx_std = dump
                    .get("cxxLanguageStandard")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);

                let local_target_names: BTreeSet<String> = dump
                    .get("targets")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|t| {
                                t.get("name")
                                    .and_then(|n| n.as_str())
                                    .map(ToString::to_string)
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                let (local_dep_refs, remote_dep_refs) = extract_package_dep_refs(dump, pdir);
                let mut dep_alias_to_identity: BTreeMap<String, String> = BTreeMap::new();
                for (id, dpath) in &local_dep_refs {
                    let canon = fs::canonicalize(dpath).unwrap_or_else(|_| dpath.clone());
                    if let Some(dir_name) = canon.file_name().and_then(|s| s.to_str()) {
                        let real_id = normalize_spm_identity(dir_name);
                        dep_alias_to_identity.insert(id.clone(), real_id.clone());
                        dep_alias_to_identity.insert(real_id.clone(), real_id);
                    }
                }
                for (id, url) in &remote_dep_refs {
                    let url_id = normalize_spm_identity(url);
                    if let Some(chk) = checkouts.get(id).or_else(|| checkouts.get(&url_id))
                        && let Some(dir_name) = chk.file_name().and_then(|s| s.to_str())
                    {
                        let real_id = normalize_spm_identity(dir_name);
                        dep_alias_to_identity.insert(id.clone(), real_id.clone());
                        dep_alias_to_identity.insert(url_id, real_id);
                    }
                }
                // Map Swift 5.2-5.5 deprecated `.package(name: ..., path:/url:)` aliases so
                // `.product(name: ..., package: "<name>")` resolves to the package's real identity.
                if let Some(deps_arr) = dump.get("dependencies").and_then(|v| v.as_array()) {
                    for dep in deps_arr {
                        for kind_key in ["fileSystem", "sourceControl"] {
                            if let Some(arr) = dep.get(kind_key).and_then(|v| v.as_array()) {
                                for item in arr {
                                    if let (Some(alias), Some(id)) = (
                                        item.get("nameForTargetDependencyResolutionOnly")
                                            .and_then(|v| v.as_str()),
                                        item.get("identity").and_then(|v| v.as_str()),
                                    ) {
                                        let id_low = id.to_ascii_lowercase();
                                        let real_id = dep_alias_to_identity
                                            .get(&id_low)
                                            .cloned()
                                            .unwrap_or(id_low);
                                        dep_alias_to_identity
                                            .insert(alias.to_ascii_lowercase(), real_id);
                                    }
                                }
                            }
                        }
                    }
                }

                let Some(targets_arr) = dump.get("targets").and_then(|v| v.as_array()) else {
                    return Ok(out_targets);
                };
                let keep_tests = include_root_tests && root_canon_dirs.contains(pdir);
                let non_test_count = targets_arr
                    .iter()
                    .filter(|t| t.get("type").and_then(|v| v.as_str()) != Some("test"))
                    .count();
                let test_count = targets_arr
                    .iter()
                    .filter(|t| t.get("type").and_then(|v| v.as_str()) == Some("test"))
                    .count();

                for tobj in targets_arr {
                    let Some(tname) = tobj.get("name").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let ttype = match tobj
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("regular")
                    {
                        "regular" => SpmTargetType::Regular,
                        "executable" => SpmTargetType::Executable,
                        "system" => SpmTargetType::System,
                        "binary" => SpmTargetType::Binary,
                        "macro" => SpmTargetType::Macro,
                        "plugin" => SpmTargetType::Plugin,
                        "test" => SpmTargetType::Test,
                        _ => SpmTargetType::Regular,
                    };
                    if ttype == SpmTargetType::Test && !keep_tests {
                        continue;
                    }
                    let key = format!("{identity}::{tname}");

                    let explicit_target_path = tobj.get("path").and_then(|v| v.as_str());
                    let target_dir = if let Some(cp) = explicit_target_path {
                        pdir.join(cp)
                    } else if ttype == SpmTargetType::Plugin {
                        let p1 = pdir.join("Plugins").join(tname);
                        if p1.is_dir() {
                            p1
                        } else {
                            pdir.join("Plugins")
                        }
                    } else if ttype == SpmTargetType::Test {
                        let std_dir = pdir.join("Tests").join(tname);
                        if std_dir.is_dir() || test_count > 1 {
                            std_dir
                        } else {
                            let flat = pdir.join("Tests");
                            if flat.is_dir() {
                                flat
                            } else {
                                std_dir
                            }
                        }
                    } else {
                        let std_dir = pdir.join("Sources").join(tname);
                        if std_dir.is_dir() || non_test_count > 1 {
                            std_dir
                        } else {
                            let flat = pdir.join("Sources");
                            if flat.is_dir() {
                                flat
                            } else {
                                std_dir
                            }
                        }
                    };
                    if explicit_target_path.is_some() || target_dir.symlink_metadata().is_ok() {
                        ensure_path_confined_to_source_root(
                            &target_dir,
                            pdir,
                            &format!("SwiftPM target '{tname}' path"),
                        )?;
                    }

                    let binary_xcframework_path = if ttype == SpmTargetType::Binary {
                        let local_bin = if let Some(rel) = explicit_target_path {
                            let cand = pdir.join(rel);
                            ensure_path_confined_to_source_root(
                                &cand,
                                pdir,
                                &format!("SwiftPM binary target '{tname}' path"),
                            )?;
                            cand.is_dir().then_some(cand)
                        } else {
                            None
                        };
                        local_bin.or_else(|| {
                            graph
                                .artifacts_by_key
                                .get(&(identity.clone(), tname.to_ascii_lowercase()))
                                .or_else(|| {
                                    graph
                                        .artifacts_by_key
                                        .get(&(String::new(), tname.to_ascii_lowercase()))
                                })
                                .cloned()
                        })
                    } else {
                        None
                    };

                    let system_modulemap_path = if ttype == SpmTargetType::System {
                        let mm = target_dir.join("module.modulemap");
                        if mm.symlink_metadata().is_ok() {
                            ensure_path_confined_to_source_root(
                                &mm,
                                pdir,
                                &format!("SwiftPM system target '{tname}' modulemap"),
                            )?;
                        }
                        mm.is_file().then_some(mm)
                    } else {
                        None
                    };

                    let pub_hdr_rel = tobj
                        .get("publicHeadersPath")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty());
                    let public_headers_dir =
                        if matches!(ttype, SpmTargetType::Regular | SpmTargetType::Executable) {
                            let cand = match pub_hdr_rel {
                                Some(rel) => target_dir.join(rel),
                                None => target_dir.join("include"),
                            };
                            if pub_hdr_rel.is_some() || cand.symlink_metadata().is_ok() {
                                ensure_path_confined_to_source_root(
                                    &cand,
                                    pdir,
                                    &format!("SwiftPM target '{tname}' publicHeadersPath"),
                                )?;
                            }
                            cand.is_dir().then_some(cand)
                        } else {
                            None
                        };

                    // Parse dependencies (evaluating platform/config/trait conditions!)
                    let mut dep_keys: Vec<String> = Vec::new();
                    if let Some(deps) = tobj.get("dependencies").and_then(|v| v.as_array()) {
                        for d in deps {
                            if let Some(arr) = d.get("target").and_then(|v| v.as_array()) {
                                let cond = arr.get(1);
                                if !is_spm_condition_active(
                                    cond,
                                    platform,
                                    is_debug,
                                    &default_traits,
                                ) {
                                    continue;
                                }
                                if let Some(tn) = arr.first().and_then(|v| v.as_str()) {
                                    let dk = format!("{identity}::{tn}");
                                    if !dep_keys.contains(&dk) {
                                        dep_keys.push(dk);
                                    }
                                }
                            } else if let Some(arr) = d.get("product").and_then(|v| v.as_array()) {
                                let cond = arr.get(3);
                                if !is_spm_condition_active(
                                    cond,
                                    platform,
                                    is_debug,
                                    &default_traits,
                                ) {
                                    continue;
                                }
                                let prod_name = arr.first().and_then(|v| v.as_str()).unwrap_or("");
                                let pkg_ref = arr.get(1).and_then(|v| v.as_str()).unwrap_or("");
                                let pkg_low = pkg_ref.to_ascii_lowercase();
                                let resolved_pkg = dep_alias_to_identity
                                    .get(&pkg_low)
                                    .or_else(|| name_to_identity.get(&pkg_low))
                                    .map(String::as_str)
                                    .unwrap_or(&pkg_low);
                                if let Some(mapped) =
                                    graph.resolve_product_targets(prod_name, Some(resolved_pkg))
                                {
                                    for mk in mapped {
                                        if !dep_keys.contains(mk) {
                                            dep_keys.push(mk.clone());
                                        }
                                    }
                                }
                            } else if let Some(arr) = d.get("byName").and_then(|v| v.as_array()) {
                                let cond = arr.get(1);
                                if !is_spm_condition_active(
                                    cond,
                                    platform,
                                    is_debug,
                                    &default_traits,
                                ) {
                                    continue;
                                }
                                if let Some(bn) = arr.first().and_then(|v| v.as_str()) {
                                    if local_target_names.contains(bn) {
                                        let dk = format!("{identity}::{bn}");
                                        if !dep_keys.contains(&dk) {
                                            dep_keys.push(dk);
                                        }
                                    } else if let Some(mapped) =
                                        graph.resolve_product_targets(bn, None)
                                    {
                                        for mk in mapped {
                                            if !dep_keys.contains(mk) {
                                                dep_keys.push(mk.clone());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Parse plugin usages
                    let mut plugin_usages = Vec::new();
                    if let Some(pus) = tobj.get("pluginUsages").and_then(|v| v.as_array()) {
                        for pu in pus {
                            if let Some(arr) = pu.get("plugin").and_then(|v| v.as_array())
                                && let Some(pname) = arr.first().and_then(|v| v.as_str())
                            {
                                let pkg_opt = arr
                                    .get(1)
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_ascii_lowercase());
                                plugin_usages.push((pname.to_string(), pkg_opt));
                            }
                        }
                    }

                    // Parse target settings (swift/c/cxx/linker) with conditions!
                    let mut swift_language_mode = pkg_swift_mode.clone();
                    let mut swift_flags = Vec::new();
                    // SwiftPM SE-0450: every active package trait defines `-D<TraitName>` for Swift targets.
                    for tr in &default_traits {
                        if tr != "default" && !tr.is_empty() {
                            let flag = format!("-D{tr}");
                            if !swift_flags.contains(&flag) {
                                swift_flags.push(flag);
                            }
                        }
                    }
                    let mut c_flags = Vec::new();
                    let mut cxx_flags = Vec::new();
                    let mut linker_frameworks = Vec::new();
                    let mut linker_libraries = Vec::new();
                    let mut header_search_dirs: Vec<PathBuf> = Vec::new();
                    if let Some(ref ph) = public_headers_dir {
                        header_search_dirs.push(ph.clone());
                    }

                    if let Some(settings) = tobj.get("settings").and_then(|v| v.as_array()) {
                        for s in settings {
                            if !is_spm_condition_active(
                                s.get("condition"),
                                platform,
                                is_debug,
                                &default_traits,
                            ) {
                                continue;
                            }
                            let tool = s.get("tool").and_then(|v| v.as_str()).unwrap_or("");
                            let Some(kind) = s.get("kind").and_then(|v| v.as_object()) else {
                                continue;
                            };
                            match tool {
                                "swift" => {
                                    if let Some(v) = kind
                                        .get("swiftLanguageMode")
                                        .and_then(|o| o.get("_0"))
                                        .and_then(|v| v.as_str())
                                    {
                                        swift_language_mode = normalize_swift_mode(v);
                                    } else if let Some(v) = kind
                                        .get("enableUpcomingFeature")
                                        .and_then(|o| o.get("_0"))
                                        .and_then(|v| v.as_str())
                                    {
                                        swift_flags.push("-enable-upcoming-feature".into());
                                        swift_flags.push(v.to_string());
                                    } else if let Some(v) = kind
                                        .get("enableExperimentalFeature")
                                        .and_then(|o| o.get("_0"))
                                        .and_then(|v| v.as_str())
                                    {
                                        swift_flags.push("-enable-experimental-feature".into());
                                        swift_flags.push(v.to_string());
                                    } else if let Some(v) = kind
                                        .get("defaultIsolation")
                                        .and_then(|o| o.get("_0"))
                                        .and_then(|v| v.as_str())
                                    {
                                        if !v.eq_ignore_ascii_case("nonisolated") {
                                            swift_flags.push("-default-isolation".into());
                                            swift_flags.push(v.to_string());
                                        }
                                    } else if let Some(v) = kind
                                        .get("define")
                                        .and_then(|o| o.get("_0"))
                                        .and_then(|v| v.as_str())
                                    {
                                        swift_flags.push(format!("-D{v}"));
                                    } else if let Some(v) = kind
                                        .get("interoperabilityMode")
                                        .and_then(|o| o.get("_0"))
                                        .and_then(|v| v.as_str())
                                    {
                                        if v.eq_ignore_ascii_case("Cxx") {
                                            swift_flags
                                                .push("-cxx-interoperability-mode=default".into());
                                        }
                                    } else if kind.contains_key("strictMemorySafety") {
                                        swift_flags.push("-strict-memory-safety".into());
                                    } else if let Some(arr) = kind
                                        .get("unsafeFlags")
                                        .and_then(|o| o.get("_0"))
                                        .and_then(|v| v.as_array())
                                        && allow_untrusted_plugins
                                    {
                                        for tok in arr.iter().filter_map(|v| v.as_str()) {
                                            swift_flags.push(tok.to_string());
                                        }
                                    }
                                }
                                "c" | "cxx" => {
                                    let dest = if tool == "c" {
                                        &mut c_flags
                                    } else {
                                        &mut cxx_flags
                                    };
                                    if let Some(def_obj) = kind.get("define") {
                                        if let Some(dname) =
                                            def_obj.get("_0").and_then(|v| v.as_str())
                                        {
                                            if let Some(dval) =
                                                def_obj.get("_1").and_then(|v| v.as_str())
                                            {
                                                dest.push(format!("-D{dname}={dval}"));
                                            } else {
                                                dest.push(format!("-D{dname}"));
                                            }
                                        }
                                    } else if let Some(rel) = kind
                                        .get("headerSearchPath")
                                        .and_then(|o| o.get("_0"))
                                        .and_then(|v| v.as_str())
                                    {
                                        let p = target_dir.join(rel);
                                        ensure_path_confined_to_source_root(
                                            &p,
                                            pdir,
                                            &format!("SwiftPM target '{tname}' headerSearchPath"),
                                        )?;
                                        if !header_search_dirs.contains(&p) {
                                            header_search_dirs.push(p.clone());
                                        }
                                        dest.push("-I".into());
                                        dest.push(p.display().to_string());
                                    } else if let Some(arr) = kind
                                        .get("unsafeFlags")
                                        .and_then(|o| o.get("_0"))
                                        .and_then(|v| v.as_array())
                                        && allow_untrusted_plugins
                                    {
                                        for tok in arr.iter().filter_map(|v| v.as_str()) {
                                            dest.push(tok.to_string());
                                        }
                                    }
                                }
                                "linker" => {
                                    if let Some(fw) = kind
                                        .get("linkedFramework")
                                        .and_then(|o| o.get("_0"))
                                        .and_then(|v| v.as_str())
                                    {
                                        if !linker_frameworks.iter().any(|x| x == fw) {
                                            linker_frameworks.push(fw.to_string());
                                        }
                                    } else if let Some(lib) = kind
                                        .get("linkedLibrary")
                                        .and_then(|o| o.get("_0"))
                                        .and_then(|v| v.as_str())
                                        && !linker_libraries.iter().any(|x| x == lib)
                                    {
                                        linker_libraries.push(lib.to_string());
                                    }
                                }
                                _ => {}
                            }
                        }
                    }

                    // Collect excluded paths, explicit sources, and resource rules
                    let exclude_paths: Vec<PathBuf> = tobj
                        .get("exclude")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str())
                                .map(|rel| target_dir.join(rel))
                                .collect()
                        })
                        .unwrap_or_default();

                    let mut explicit_resource_paths: Vec<PathBuf> = Vec::new();
                    let mut resources: Vec<PbxResourceItem> = Vec::new();
                    let mut copy_resources: Vec<PathBuf> = Vec::new();
                    let mut core_data_models: Vec<PathBuf> = Vec::new();
                    let mut core_data_mapping_models: Vec<PathBuf> = Vec::new();

                    if let Some(res_arr) = tobj.get("resources").and_then(|v| v.as_array()) {
                        for r in res_arr {
                            let Some(rel) = r.get("path").and_then(|v| v.as_str()) else {
                                continue;
                            };
                            let rpath = target_dir.join(rel);
                            ensure_path_confined_to_source_root(
                                &rpath,
                                pdir,
                                &format!("SwiftPM target '{tname}' resource"),
                            )?;
                            explicit_resource_paths.push(rpath.clone());
                            let is_copy = r.get("rule").and_then(|o| o.get("copy")).is_some();
                            if is_copy {
                                if rpath.exists() {
                                    copy_resources.push(rpath);
                                }
                            } else if rpath.exists() {
                                collect_processed_spm_resources(
                                    &rpath,
                                    &mut resources,
                                    &mut core_data_models,
                                    &mut core_data_mapping_models,
                                )?;
                            }
                        }
                    }

                    let explicit_sources: Vec<String> = tobj
                        .get("sources")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(ToString::to_string))
                                .collect()
                        })
                        .unwrap_or_default();

                    let mut sources: Vec<PbxSourceFile> = Vec::new();
                    let mut header_dirs_set: BTreeSet<PathBuf> =
                        header_search_dirs.iter().cloned().collect();
                    if matches!(
                        ttype,
                        SpmTargetType::Regular
                            | SpmTargetType::Executable
                            | SpmTargetType::Macro
                            | SpmTargetType::Plugin
                            | SpmTargetType::Test
                    ) && target_dir.is_dir()
                    {
                        if !explicit_sources.is_empty() {
                            for srel in &explicit_sources {
                                let sp = target_dir.join(srel);
                                ensure_path_confined_to_source_root(
                                    &sp,
                                    pdir,
                                    &format!("SwiftPM target '{tname}' source"),
                                )?;
                                if sp.is_file() {
                                    if let Some(lang) = SourceLanguage::from_path_with_assembly(&sp)
                                    {
                                        sources.push(PbxSourceFile {
                                            path: sp,
                                            language: lang,
                                            compiler_flags: Vec::new(),
                                        });
                                    }
                                } else if sp.is_dir() {
                                    collect_spm_target_sources_recursive(
                                        &sp,
                                        &exclude_paths,
                                        &explicit_resource_paths,
                                        &mut sources,
                                        &mut resources,
                                        &mut core_data_models,
                                        &mut core_data_mapping_models,
                                        &mut header_dirs_set,
                                        false,
                                    )?;
                                }
                            }
                        } else {
                            collect_spm_target_sources_recursive(
                                &target_dir,
                                &exclude_paths,
                                &explicit_resource_paths,
                                &mut sources,
                                &mut resources,
                                &mut core_data_models,
                                &mut core_data_mapping_models,
                                &mut header_dirs_set,
                                true,
                            )?;
                        }
                    }

                    // Also include target_dir itself in header search dirs for C/C++ targets (many C packages
                    // `#include "foo.h"` relative to target root!).
                    let is_c_target = !sources.is_empty()
                        && sources.iter().all(|s| s.language != SourceLanguage::Swift);
                    if is_c_target && target_dir.is_dir() {
                        header_dirs_set.insert(target_dir.clone());
                    }

                    // Sort deterministically
                    sources.sort_by(|a, b| a.path.cmp(&b.path));
                    core_data_models.sort();
                    core_data_models.dedup();
                    core_data_mapping_models.sort();
                    core_data_mapping_models.dedup();

                    let target_package_access = tobj
                        .get("packageAccess")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    out_targets.push((
                        key.clone(),
                        ResolvedSpmTarget {
                            key,
                            package_identity: identity.clone(),
                            package_name: pkg_name.clone(),
                            package_root: pdir.clone(),
                            name: tname.to_string(),
                            module_name: c99_ext_identifier(tname),
                            target_type: ttype,
                            target_dir,
                            public_headers_dir,
                            sources,
                            resources,
                            copy_resources,
                            core_data_models,
                            core_data_mapping_models,
                            dependency_keys: dep_keys,
                            plugin_usages,
                            swift_language_mode,
                            deployment_target: pkg_deployment_target.clone(),
                            package_access: target_package_access,
                            swift_flags,
                            c_flags,
                            cxx_flags,
                            c_language_standard: pkg_c_std.clone(),
                            cxx_language_standard: pkg_cxx_std.clone(),
                            linker_frameworks,
                            linker_libraries,
                            binary_xcframework_path,
                            system_modulemap_path,
                            header_search_dirs: header_dirs_set.into_iter().collect(),
                        },
                    ));
                }
                Ok(out_targets)
            },
        )
        .collect::<Result<Vec<_>>>()?;

    for pkg_targets in all_pkg_targets {
        for (k, t) in pkg_targets {
            graph.targets.insert(k, t);
        }
    }

    Ok(graph)
}

pub(super) fn extract_resolved_package_identities(source_root: &Path) -> Vec<String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let root_pr = source_root.join("Package.resolved");
    if root_pr.is_file() {
        paths.push(root_pr);
    }
    if let Ok(rd) = fs::read_dir(source_root) {
        for e in rd.flatten() {
            let p = e.path();
            let ext = p.extension().and_then(|s| s.to_str());
            if ext == Some("xcodeproj") {
                let pr = p.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
                if pr.is_file() {
                    paths.push(pr);
                }
            } else if ext == Some("xcworkspace") {
                let pr = p.join("xcshareddata/swiftpm/Package.resolved");
                if pr.is_file() {
                    paths.push(pr);
                }
            } else if p.is_dir()
                && !p.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
                    n.starts_with('.')
                        || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(n)
                })
                && let Ok(sub_rd) = fs::read_dir(&p)
            {
                for sub in sub_rd.flatten() {
                    let sp = sub.path();
                    if sp.extension().and_then(|s| s.to_str()) == Some("xcodeproj") {
                        let pr =
                            sp.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
                        if pr.is_file() {
                            paths.push(pr);
                        }
                    }
                }
            }
        }
    }
    let mut ids = BTreeSet::new();
    for p in paths {
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        // v2/v3: {"pins": [{"identity": "...", "location": "..."}]}
        if let Some(pins) = v.get("pins").and_then(|x| x.as_array()) {
            for pin in pins {
                if let Some(id) = pin.get("identity").and_then(|x| x.as_str()) {
                    ids.insert(normalize_spm_identity(id));
                }
                if let Some(loc) = pin.get("location").and_then(|x| x.as_str()) {
                    ids.insert(normalize_spm_identity(loc));
                }
            }
        }
        // v1: {"object": {"pins": [{"package": "...", "repositoryURL": "..."}]}}
        if let Some(pins) = v
            .get("object")
            .and_then(|o| o.get("pins"))
            .and_then(|x| x.as_array())
        {
            for pin in pins {
                if let Some(pkg) = pin.get("package").and_then(|x| x.as_str()) {
                    ids.insert(normalize_spm_identity(pkg));
                }
                if let Some(url) = pin.get("repositoryURL").and_then(|x| x.as_str()) {
                    ids.insert(normalize_spm_identity(url));
                }
            }
        }
    }
    ids.into_iter().collect()
}

fn is_excluded(path: &Path, excludes: &[PathBuf]) -> bool {
    excludes.iter().any(|ex| path == ex || path.starts_with(ex))
}

fn collect_processed_spm_resources(
    path: &Path,
    out: &mut Vec<PbxResourceItem>,
    core_data_models: &mut Vec<PathBuf>,
    core_data_mapping_models: &mut Vec<PathBuf>,
) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "xcdatamodeld" || ext == "xcdatamodel" {
        let pb = path.to_path_buf();
        if !core_data_models.contains(&pb) {
            core_data_models.push(pb);
        }
        return Ok(());
    }
    if ext == "xcmappingmodel" {
        let pb = path.to_path_buf();
        if !core_data_mapping_models.contains(&pb) {
            core_data_mapping_models.push(pb);
        }
        return Ok(());
    }
    if path.is_dir() {
        if ext == "xcassets" {
            out.push(PbxResourceItem::XcAssets(path.to_path_buf()));
            return Ok(());
        }
        if let Some(fname) = path.file_name().and_then(|s| s.to_str())
            && let Some(lang) = fname.strip_suffix(".lproj")
        {
            let mut children: Vec<PathBuf> =
                fs::read_dir(path)?.flatten().map(|e| e.path()).collect();
            children.sort();
            for child in children {
                if child.is_file() {
                    out.push(PbxResourceItem::LocalizedFile {
                        lang: lang.to_string(),
                        path: child,
                    });
                }
            }
            return Ok(());
        }
        let mut children: Vec<PathBuf> = fs::read_dir(path)?.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            let name = child.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.starts_with('.')
                || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(name)
            {
                continue;
            }
            collect_processed_spm_resources(
                &child,
                out,
                core_data_models,
                core_data_mapping_models,
            )?;
        }
        return Ok(());
    }
    if ext == "xcstrings" {
        out.push(PbxResourceItem::XcStrings(path.to_path_buf()));
    } else if path.is_file() {
        out.push(PbxResourceItem::BundleFile(path.to_path_buf()));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_spm_target_sources_recursive(
    dir: &Path,
    excludes: &[PathBuf],
    explicit_resources: &[PathBuf],
    sources: &mut Vec<PbxSourceFile>,
    auto_resources: &mut Vec<PbxResourceItem>,
    core_data_models: &mut Vec<PathBuf>,
    core_data_mapping_models: &mut Vec<PathBuf>,
    header_dirs: &mut BTreeSet<PathBuf>,
    collect_implicit_resources: bool,
) -> Result<()> {
    if !dir.is_dir() || is_excluded(dir, excludes) {
        return Ok(());
    }
    let mut children: Vec<PathBuf> = fs::read_dir(dir)?.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let name = child.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name.starts_with('.')
            || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(name)
            || is_excluded(&child, excludes)
        {
            continue;
        }
        if explicit_resources
            .iter()
            .any(|r| child == *r || child.starts_with(r))
        {
            continue;
        }
        let ext = child
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "xcdatamodeld" || ext == "xcdatamodel" {
            if collect_implicit_resources && !core_data_models.contains(&child) {
                core_data_models.push(child);
            }
            continue;
        }
        if ext == "xcmappingmodel" {
            if collect_implicit_resources && !core_data_mapping_models.contains(&child) {
                core_data_mapping_models.push(child);
            }
            continue;
        }
        if child.is_dir() {
            if matches!(
                ext.as_str(),
                "docc" | "playground" | "xcodeproj" | "xcworkspace"
            ) {
                continue;
            }
            if ext == "xcassets" {
                if collect_implicit_resources {
                    auto_resources.push(PbxResourceItem::XcAssets(child));
                }
                continue;
            }
            if let Some(lang) = name.strip_suffix(".lproj") {
                if collect_implicit_resources {
                    let mut lchildren: Vec<PathBuf> =
                        fs::read_dir(&child)?.flatten().map(|e| e.path()).collect();
                    lchildren.sort();
                    for lc in lchildren {
                        if lc.is_file() {
                            auto_resources.push(PbxResourceItem::LocalizedFile {
                                lang: lang.to_string(),
                                path: lc,
                            });
                        }
                    }
                }
                continue;
            }
            collect_spm_target_sources_recursive(
                &child,
                excludes,
                explicit_resources,
                sources,
                auto_resources,
                core_data_models,
                core_data_mapping_models,
                header_dirs,
                collect_implicit_resources,
            )?;
        } else if child.is_file() {
            if let Some(lang) = SourceLanguage::from_path_with_assembly(&child) {
                sources.push(PbxSourceFile {
                    path: child,
                    language: lang,
                    compiler_flags: Vec::new(),
                });
            } else if matches!(ext.as_str(), "h" | "hpp" | "hxx") {
                if let Some(parent) = child.parent() {
                    header_dirs.insert(parent.to_path_buf());
                }
            } else if ext == "xcstrings" && collect_implicit_resources {
                auto_resources.push(PbxResourceItem::XcStrings(child));
            }
        }
    }
    Ok(())
}
