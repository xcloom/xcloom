//! Persistent disk cache for `swift-frontend -frontend -scan-dependencies` JSON graphs (P1).
//!
//! Stores normalized scan graphs under `<cache_dir>/explicit-scans/<sha256>.json`, keyed by:
//! - compiler & SDK versions (`xcode_product_build`, `sdk_version`, `sdk_build_version`,
//!   `swift_version`, `clang_version`)
//! - normalized `swift-frontend` flags (target triple, `-D` defines, search paths, language mode)
//! - modulemap file digests, bridging header digest, and local non-SDK search-dir header /
//!   modulemap / `.swiftmodule` digests
//! - exact sorted Swift `import` set extracted via `xcloom_core::swift_syntax::extract_swift_imports`
//!   plus `#if`/`#elseif`/`#else`/`#endif` conditional lines around imports
//!
//! Body-only edits that do not change imports, headers, or flags hit the scan cache in < 5ms
//! and completely skip spawning `swift-frontend -scan-dependencies`!

use super::explicit_modules::{
    parse_scan_dependencies_json, ExplicitModuleDetails, ExplicitModuleGraph,
    ExplicitModulePathNormalizer, ExplicitModulesRequest,
};
use super::*;
use crate::pbxproj_build::unique_cache_tmp_path;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::swift_syntax::extract_swift_conditional_imports_strict;

const EXPLICIT_SCAN_CACHE_SUBDIR: &str = "explicit-scans";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedScanGraphEntry {
    schema_version: u32,
    normalized_json: String,
}

const CACHED_SCAN_SCHEMA_VERSION: u32 = 2;

pub(super) type FileConditionalImports = Vec<(String, Vec<(Vec<String>, String)>)>;

/// Extract per-file ordered `(cond_stack, import_or_canImport)` tuples from `swift_inputs`.
///
/// Fails closed (`None`) if any Swift file cannot be read, exceeds `MAX_SWIFT_CST_BYTES`, or
/// contains a CST syntax error / unbalanced conditional compilation directives.
pub(super) fn extract_target_swift_import_signature(
    swift_inputs: &[String],
    compile_cwd: &Path,
    virtual_source_map: Option<&BTreeMap<PathBuf, PathBuf>>,
) -> Option<FileConditionalImports> {
    let mut per_file = Vec::with_capacity(swift_inputs.len());
    for raw in swift_inputs {
        let p = Path::new(raw);
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else {
            compile_cwd.join(p)
        };
        let effective = virtual_source_map
            .and_then(|m| {
                m.get(&resolved)
                    .or_else(|| fs::canonicalize(&resolved).ok().and_then(|c| m.get(&c)))
            })
            .map(PathBuf::as_path)
            .unwrap_or(resolved.as_path());
        let text = SwiftSourceReader::read_utf8(effective).ok()?;
        let entries = extract_swift_conditional_imports_strict(&text)?;
        per_file.push((raw.clone(), entries));
    }
    Some(per_file)
}

fn collect_flag_paths_from_fe_args(
    fe_common_args: &[String],
    compile_cwd: &Path,
    bridging_headers: &mut Vec<PathBuf>,
    modulemaps: &mut Vec<PathBuf>,
    search_dirs: &mut Vec<PathBuf>,
) {
    let resolve = |raw: &str| -> PathBuf {
        let p = Path::new(raw);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            compile_cwd.join(p)
        }
    };
    fn strip_attached_search_dir(arg: &str) -> Option<&str> {
        arg.strip_prefix("-iframework")
            .or_else(|| arg.strip_prefix("-isystem"))
            .or_else(|| arg.strip_prefix("-iquote"))
            .or_else(|| arg.strip_prefix("-Fsystem"))
            .or_else(|| arg.strip_prefix("-I"))
            .or_else(|| arg.strip_prefix("-F"))
            .filter(|s| !s.is_empty())
    }
    let mut i = 0usize;
    while i < fe_common_args.len() {
        let a = fe_common_args[i].as_str();
        if a == "-import-objc-header" {
            if let Some(next) = fe_common_args.get(i + 1) {
                bridging_headers.push(resolve(next));
                i += 2;
                continue;
            }
        } else if let Some(mm) = a.strip_prefix("-fmodule-map-file=") {
            modulemaps.push(resolve(mm));
        } else if matches!(
            a,
            "-I" | "-F" | "-Fsystem" | "-iframework" | "-isystem" | "-iquote"
        ) {
            if let Some(next) = fe_common_args.get(i + 1) {
                search_dirs.push(resolve(next));
                i += 2;
                continue;
            }
        } else if let Some(rest) = strip_attached_search_dir(a) {
            search_dirs.push(resolve(rest));
        } else if a == "-Xcc"
            && let Some(next) = fe_common_args.get(i + 1)
        {
            if let Some(mm) = next.strip_prefix("-fmodule-map-file=") {
                modulemaps.push(resolve(mm));
                i += 2;
                continue;
            } else if next == "-fmodule-map-file"
                && fe_common_args.get(i + 2).map(String::as_str) == Some("-Xcc")
            {
                if let Some(mm) = fe_common_args.get(i + 3) {
                    modulemaps.push(resolve(mm));
                    i += 4;
                    continue;
                }
            } else if matches!(
                next.as_str(),
                "-I" | "-F" | "-Fsystem" | "-iframework" | "-isystem" | "-iquote"
            ) && fe_common_args.get(i + 2).map(String::as_str) == Some("-Xcc")
            {
                if let Some(dir) = fe_common_args.get(i + 3) {
                    search_dirs.push(resolve(dir));
                    i += 4;
                    continue;
                }
            } else if let Some(rest) = strip_attached_search_dir(next) {
                search_dirs.push(resolve(rest));
                i += 2;
                continue;
            }
        }
        i += 1;
    }
}

fn hash_tree_recursive(
    path: &Path,
    rel_prefix: &str,
    depth: usize,
    ctx: &DirectBuildCtx<'_>,
    hasher: &mut Sha256,
) {
    if depth > 16 {
        return;
    }
    if path.is_file() {
        hasher.update(b"F:");
        hasher.update(rel_prefix.as_bytes());
        hasher.update(b"\0");
        if let Ok((len, dig)) = ctx.stat_cache.hash_file(path) {
            hasher.update(len.to_le_bytes());
            hasher.update(dig);
        }
        return;
    }
    if !path.is_dir() {
        return;
    }
    hasher.update(b"D:");
    hasher.update(rel_prefix.as_bytes());
    hasher.update(b"\0");
    if let Ok(rd) = fs::read_dir(path) {
        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let sub_rel = if rel_prefix.is_empty() {
                name.to_string()
            } else {
                format!("{rel_prefix}/{name}")
            };
            hash_tree_recursive(&child, &sub_rel, depth + 1, ctx, hasher);
        }
    }
}

/// Fingerprint non-SDK `.swiftmodule` / `.framework` / `.modulemap` / `.h` entries in search dirs
/// so upstream module or header changes always invalidate the cached scan graph.
fn hash_non_sdk_search_dir_entries(
    dir: &Path,
    normalizer: &ExplicitModulePathNormalizer,
    ctx: &DirectBuildCtx<'_>,
    hasher: &mut Sha256,
) {
    let dir_str = dir.to_string_lossy();
    if normalizer.is_immutable_sdk_path(&dir_str) || !dir.is_dir() {
        return;
    }
    hasher.update(normalizer.normalize_str(&dir_str).as_bytes());
    hasher.update(b"\0");

    // Hash headers & modulemaps via cached directory header digest.
    let hdr_dig = {
        let mut guard = ctx.hdr_dir_cache.lock().unwrap();
        if let Some(d) = guard.get(dir) {
            *d
        } else {
            let d = ctx.stat_cache.hash_dir_headers(dir);
            guard.insert(dir.to_path_buf(), d);
            d
        }
    };
    hasher.update(hdr_dig);

    // Also hash direct child `.swiftmodule` and `.framework` layout entries (including
    // `.framework/Modules/*.swiftmodule/**` and modulemaps).
    if let Ok(rd) = fs::read_dir(dir) {
        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            let Some(fname) = child.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if fname.ends_with(".swiftmodule") {
                hasher.update(b"SM:");
                hash_tree_recursive(&child, fname, 0, ctx, hasher);
            } else if fname.ends_with(".framework") && child.is_dir() {
                hasher.update(b"FW:");
                hasher.update(fname.as_bytes());
                hasher.update(b"\0");
                let modules_dir = child.join("Modules");
                if modules_dir.is_dir()
                    && let Ok(mrd) = fs::read_dir(&modules_dir)
                {
                    let mut mchildren: Vec<PathBuf> = mrd.flatten().map(|e| e.path()).collect();
                    mchildren.sort();
                    for mchild in mchildren {
                        let Some(mname) = mchild.file_name().and_then(|s| s.to_str()) else {
                            continue;
                        };
                        if mname.ends_with(".modulemap") || mname.ends_with(".swiftmodule") {
                            hash_tree_recursive(&mchild, mname, 0, ctx, hasher);
                        }
                    }
                }
            }
        }
    }
}

/// Compute the content-addressed scan-graph cache key for `req`.
/// Returns `None` if any Swift input cannot be parsed cleanly (falling back safely to live scan).
pub(super) fn compute_explicit_scan_cache_key(
    req: &ExplicitModulesRequest<'_>,
    scan_flag_args: &[String],
    normalizer: &ExplicitModulePathNormalizer,
    ctx: &DirectBuildCtx<'_>,
) -> Option<String> {
    let per_file_imports = extract_target_swift_import_signature(
        req.swift_inputs,
        req.compile_cwd,
        req.virtual_source_map,
    )?;

    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-explicit-scan-graph-v2\0");
    hasher.update(req.module_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(ctx.tc.xcode_product_build.as_bytes());
    hasher.update(b"\0");
    hasher.update(ctx.tc.sdk_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(ctx.tc.sdk_build_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(ctx.tc.swift_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(ctx.tc.clang_version.as_bytes());
    hasher.update(b"\0");

    // Normalized scan flags (skipping `-module-cache-path <ephemeral>` and XCLoom-managed `-vfsoverlay`).
    let stripped_scan_flags = strip_xcloom_vfsoverlay_argv(scan_flag_args);
    let mut i = 0usize;
    while i < stripped_scan_flags.len() {
        if stripped_scan_flags[i] == "-module-cache-path" {
            i += 2;
            continue;
        }
        hasher.update(normalizer.normalize_str(&stripped_scan_flags[i]).as_bytes());
        hasher.update(b"\0");
        i += 1;
    }

    hasher.update(b"FILE_IMPORTS\0");
    for (file_raw, entries) in &per_file_imports {
        hasher.update(b"F:");
        hasher.update(normalizer.normalize_str(file_raw).as_bytes());
        hasher.update(b"\0");
        hasher.update((entries.len() as u64).to_le_bytes());
        for (conds, imp) in entries {
            hasher.update((conds.len() as u64).to_le_bytes());
            for c in conds {
                hasher.update(c.as_bytes());
                hasher.update(b"\0");
            }
            hasher.update(imp.as_bytes());
            hasher.update(b"\0");
        }
    }

    let mut bridging_headers = Vec::new();
    let mut modulemaps = Vec::new();
    let mut search_dirs = Vec::new();
    collect_flag_paths_from_fe_args(
        req.fe_common_args,
        req.compile_cwd,
        &mut bridging_headers,
        &mut modulemaps,
        &mut search_dirs,
    );
    // Include each bridging header's parent directory in `search_dirs` so sibling headers
    // resolved via quote-include (`#import "Helper.h"`) invalidate the scan cache.
    for bh in &bridging_headers {
        if let Some(parent) = bh.parent()
            && parent.is_dir()
        {
            search_dirs.push(parent.to_path_buf());
        }
    }
    bridging_headers.sort();
    bridging_headers.dedup();
    modulemaps.sort();
    modulemaps.dedup();
    search_dirs.sort();
    search_dirs.dedup();

    hasher.update(b"BRIDGING\0");
    for bh in &bridging_headers {
        hasher.update(normalizer.normalize_str(&bh.to_string_lossy()).as_bytes());
        hasher.update(b"\0");
        if bh.is_file() {
            let (len, dig) = ctx.stat_cache.hash_file(bh).ok()?;
            hasher.update(len.to_le_bytes());
            hasher.update(dig);
        }
    }
    hasher.update(b"MMAPS\0");
    for mm in &modulemaps {
        hasher.update(normalizer.normalize_str(&mm.to_string_lossy()).as_bytes());
        hasher.update(b"\0");
        if mm.is_file() {
            let (len, dig) = ctx.stat_cache.hash_file(mm).ok()?;
            hasher.update(len.to_le_bytes());
            hasher.update(dig);
        }
    }
    hasher.update(b"SEARCH\0");
    for sd in &search_dirs {
        hash_non_sdk_search_dir_entries(sd, normalizer, ctx, &mut hasher);
    }

    Some(hex::encode(hasher.finalize()))
}

fn scan_rehydration_pairs<'a>(
    ctx: &'a DirectBuildCtx<'_>,
    req: &'a ExplicitModulesRequest<'_>,
    scan_mc_dir: &'a Path,
) -> Vec<(&'static str, PathBuf)> {
    let mut pairs = vec![
        ("@sdk", ctx.tc.sdk_path.clone()),
        ("@tc", ctx.tc.toolchain_usr_dir.clone()),
        ("@dev", ctx.tc.developer_dir.clone()),
        ("@scan-mc", scan_mc_dir.to_path_buf()),
        ("@src", req.source_root.to_path_buf()),
        ("@cas", ctx.cache_dir.to_path_buf()),
    ];
    if let Some(wr) = req.work_root {
        pairs.push(("@work", wr.to_path_buf()));
    }
    if let Some(rr) = req.repo_root {
        pairs.push(("@repo", rr.to_path_buf()));
    }
    if let Some(gc) = ctx.global_cache_dir {
        pairs.push(("@gcas", gc.to_path_buf()));
    }
    pairs
}

/// Normalize every string value inside a parsed scan-dependencies JSON document using `normalizer`
/// so cached scan graphs stay relocatable across worktrees and ephemeral scan module-cache dirs.
fn normalize_json_strings(val: &mut serde_json::Value, normalizer: &ExplicitModulePathNormalizer) {
    match val {
        serde_json::Value::String(s) => {
            *s = normalizer.normalize_str(s);
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                normalize_json_strings(item, normalizer);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                normalize_json_strings(v, normalizer);
            }
        }
        _ => {}
    }
}

fn rehydrate_token_str(s: &str, pairs: &[(&'static str, PathBuf)]) -> String {
    let mut out = s.to_string();
    // Replace longest tokens first (`@scan-mc` before `@src`, `@gcas` before `@cas`).
    let mut sorted: Vec<(&'static str, String)> = pairs
        .iter()
        .map(|(tok, p)| (*tok, p.to_string_lossy().trim_end_matches('/').to_string()))
        .collect();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    for (tok, real) in sorted {
        if out.contains(tok) {
            out = out.replace(tok, &real);
        }
    }
    out
}

fn rehydrate_json_strings(val: &mut serde_json::Value, pairs: &[(&'static str, PathBuf)]) {
    match val {
        serde_json::Value::String(s) => {
            *s = rehydrate_token_str(s, pairs);
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                rehydrate_json_strings(item, pairs);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                rehydrate_json_strings(v, pairs);
            }
        }
        _ => {}
    }
}

/// Verify that every prebuilt `.swiftmodule`, modulemap, and non-SDK source file referenced by a
/// rehydrated cached scan graph still exists on disk before accepting the cache hit.
fn cached_graph_inputs_exist(
    graph: &ExplicitModuleGraph,
    normalizer: &ExplicitModulePathNormalizer,
) -> bool {
    if let Some(ref bh) = graph.main_bridging_header
        && !Path::new(&bh.path).is_file()
    {
        return false;
    }
    for id in &graph.topo_order {
        let Some(node) = graph.nodes.get(id) else {
            return false;
        };
        match &node.details {
            ExplicitModuleDetails::SwiftPrebuiltExternal {
                compiled_module_path,
                ..
            } => {
                if !Path::new(compiled_module_path).is_file() {
                    return false;
                }
            }
            ExplicitModuleDetails::Clang {
                module_map_path, ..
            } => {
                if let Some(mm) = module_map_path
                    && !normalizer.is_immutable_sdk_path(mm)
                    && !Path::new(mm).is_file()
                {
                    return false;
                }
                for sf in &node.source_files {
                    if !normalizer.is_immutable_sdk_path(sf) && !Path::new(sf).is_file() {
                        return false;
                    }
                }
            }
            ExplicitModuleDetails::Swift {
                module_interface_path,
                ..
            } => {
                if let Some(iface) = module_interface_path
                    && !normalizer.is_immutable_sdk_path(iface)
                    && !Path::new(iface).is_file()
                {
                    return false;
                }
            }
        }
    }
    true
}

/// Attempt to load and rehydrate a cached `-scan-dependencies` graph from
/// `<cache_dir>/explicit-scans/<scan_key>.json`.
pub(super) fn try_load_cached_scan_graph(
    scan_key: &str,
    req: &ExplicitModulesRequest<'_>,
    scan_mc_dir: &Path,
    normalizer: &ExplicitModulePathNormalizer,
    ctx: &DirectBuildCtx<'_>,
) -> Option<ExplicitModuleGraph> {
    let path = ctx
        .cache_dir
        .join(EXPLICIT_SCAN_CACHE_SUBDIR)
        .join(format!("{scan_key}.json"));
    let raw = fs::read_to_string(&path).ok()?;
    let entry: CachedScanGraphEntry = serde_json::from_str(&raw).ok()?;
    if entry.schema_version != CACHED_SCAN_SCHEMA_VERSION {
        return None;
    }
    let mut json_val: serde_json::Value = serde_json::from_str(&entry.normalized_json).ok()?;
    let pairs = scan_rehydration_pairs(ctx, req, scan_mc_dir);
    rehydrate_json_strings(&mut json_val, &pairs);
    let rehydrated_str = serde_json::to_string(&json_val).ok()?;
    let graph = parse_scan_dependencies_json(&rehydrated_str).ok()?;
    if !cached_graph_inputs_exist(&graph, normalizer) {
        return None;
    }
    Some(graph)
}

/// Atomically persist a normalized `-scan-dependencies` JSON document under
/// `<cache_dir>/explicit-scans/<scan_key>.json`.
pub(super) fn store_cached_scan_graph(
    scan_key: &str,
    raw_scan_json: &str,
    normalizer: &ExplicitModulePathNormalizer,
    cache_dir: &Path,
) {
    let Ok(mut json_val) = serde_json::from_str::<serde_json::Value>(raw_scan_json) else {
        return;
    };
    normalize_json_strings(&mut json_val, normalizer);
    // Avoid persisting unnormalized ephemeral markers that could not be rehydrated cleanly.
    let Ok(normalized_json) = serde_json::to_string(&json_val) else {
        return;
    };
    if normalized_json.contains("/@direct-build/")
        || normalized_json.contains("/@spm-checkouts/")
        || normalized_json.contains("/@spm-artifacts/")
    {
        return;
    }
    let dir = cache_dir.join(EXPLICIT_SCAN_CACHE_SUBDIR);
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let entry = CachedScanGraphEntry {
        schema_version: CACHED_SCAN_SCHEMA_VERSION,
        normalized_json,
    };
    let Ok(bytes) = serde_json::to_vec(&entry) else {
        return;
    };
    let dst = dir.join(format!("{scan_key}.json"));
    let tmp = unique_cache_tmp_path(&dir, scan_key, "json");
    if fs::write(&tmp, &bytes).is_ok() && fs::rename(&tmp, &dst).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swift_import_signature_ignores_body_edits_and_tracks_conditional_swaps() {
        let td = tempfile::tempdir().unwrap();
        let f = td.path().join("A.swift");
        fs::write(&f, "import Foundation\nfunc hi() -> Int { return 1 }\n").unwrap();
        let sig1 = extract_target_swift_import_signature(&["A.swift".to_string()], td.path(), None)
            .unwrap();
        assert_eq!(sig1.len(), 1);
        assert_eq!(sig1[0].1.len(), 1);

        // Body-only edit MUST yield identical import signature!
        fs::write(&f, "import Foundation\nfunc hi() -> Int { return 999 }\n").unwrap();
        let sig2 = extract_target_swift_import_signature(&["A.swift".to_string()], td.path(), None)
            .unwrap();
        assert_eq!(sig1, sig2);

        // Adding a new import MUST change the import signature!
        fs::write(
            &f,
            "import Foundation\nimport Dispatch\nfunc hi() -> Int { return 999 }\n",
        )
        .unwrap();
        let sig3 = extract_target_swift_import_signature(&["A.swift".to_string()], td.path(), None)
            .unwrap();
        assert_ne!(sig1, sig3);

        // Swapping imports between `#if` and `#else` MUST change the signature even though the
        // flat import set and directive lines are identical!
        fs::write(
            &f,
            "#if\tDEBUG // debug\nimport Foo\n#else // release\nimport Bar\n#endif // end\n",
        )
        .unwrap();
        let sig_if_else_1 =
            extract_target_swift_import_signature(&["A.swift".to_string()], td.path(), None)
                .unwrap();
        fs::write(&f, "#if DEBUG\nimport Bar\n#else\nimport Foo\n#endif\n").unwrap();
        let sig_if_else_2 =
            extract_target_swift_import_signature(&["A.swift".to_string()], td.path(), None)
                .unwrap();
        assert_ne!(
            sig_if_else_1, sig_if_else_2,
            "swapping imports across #if/#else MUST invalidate explicit scan cache"
        );

        // CST syntax error MUST fail closed (`None`) instead of returning partial imports!
        fs::write(
            &f,
            "import Foundation\nstruct Broken { func bad( -> Int {\n",
        )
        .unwrap();
        assert!(
            extract_target_swift_import_signature(&["A.swift".to_string()], td.path(), None)
                .is_none()
        );
    }

    #[test]
    fn explicit_scan_cache_key_invalidates_on_framework_swiftmodule_and_bridging_sibling_edits() {
        let td = tempfile::tempdir().unwrap();
        let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
        let src_root = td.path().join("src");
        let cas_dir = td.path().join("cas");
        let mc_dir = td.path().join("mc");
        let exp_dir = td.path().join("explicit");
        let fw_dir = td.path().join("fws");
        let sm_dir = fw_dir.join("LocalKit.framework/Modules/LocalKit.swiftmodule");
        let bh_dir = src_root.join("BridgeDir");
        fs::create_dir_all(&sm_dir).unwrap();
        fs::create_dir_all(&bh_dir).unwrap();
        fs::create_dir_all(&cas_dir).unwrap();
        fs::create_dir_all(&mc_dir).unwrap();
        fs::create_dir_all(&exp_dir).unwrap();

        let swift_file = src_root.join("App.swift");
        fs::write(&swift_file, "import LocalKit\npublic func run() {}\n").unwrap();
        let swiftiface = sm_dir.join("arm64-apple-ios-simulator.swiftinterface");
        fs::write(&swiftiface, "import Foundation\npublic func v1()\n").unwrap();
        let bh_file = bh_dir.join("App-Bridging-Header.h");
        let sibling_hdr = bh_dir.join("Helper.h");
        fs::write(&bh_file, "#import \"Helper.h\"\n").unwrap();
        fs::write(&sibling_hdr, "int helper_v1(void);\n").unwrap();

        let fe_args = vec![
            "-import-objc-header".to_string(),
            bh_file.display().to_string(),
            "-iframework".to_string(),
            fw_dir.display().to_string(),
        ];
        let swift_inputs = vec!["App.swift".to_string()];
        let req = ExplicitModulesRequest {
            module_name: "App",
            fe_common_args: &fe_args,
            swift_inputs: &swift_inputs,
            compile_cwd: &src_root,
            source_root: &src_root,
            repo_root: None,
            work_root: None,
            target_explicit_dir: &exp_dir,
            virtual_source_map: None,
        };
        let norm = ExplicitModulePathNormalizer::new(
            &tc.sdk_path,
            &tc.toolchain_usr_dir,
            &tc.developer_dir,
            &src_root,
            None,
            &cas_dir,
            None,
            &mc_dir,
        );

        let compute_key = || {
            let stat_cache = StatHashCache::load(&cas_dir);
            let hdr_cache = Mutex::new(BTreeMap::new());
            let counters = CasCounters::default();
            let ctx = DirectBuildCtx {
                tc: &tc,
                tc_domain: None,
                cache_dir: &cas_dir,
                global_cache_dir: None,
                shared_module_cache: &mc_dir,
                session_file: None,
                sandbox: None,
                flag_policy: None,
                stat_cache: &stat_cache,
                hdr_dir_cache: &hdr_cache,
                budget: None,
                pcm_gate: None,
                counters: &counters,
                cocoapods_state_digest: None,
                source_packages_dirs: &[],
                index_store_path: None,
                mat_dir: None,
            };
            compute_explicit_scan_cache_key(&req, &fe_args, &norm, &ctx).unwrap()
        };

        let k1 = compute_key();

        // Editing `.framework/Modules/LocalKit.swiftmodule/*.swiftinterface` MUST change key!
        fs::write(
            &swiftiface,
            "import Foundation\nimport UIKit\npublic func v2()\n",
        )
        .unwrap();
        let k2 = compute_key();
        assert_ne!(
            k1, k2,
            "editing .framework/Modules/*.swiftmodule must invalidate scan cache key"
        );

        // Editing sibling header next to bridging header MUST change key even without `-I BridgeDir`!
        fs::write(&sibling_hdr, "@import NewMod;\nint helper_v2(void);\n").unwrap();
        let k3 = compute_key();
        assert_ne!(
            k2, k3,
            "editing sibling header in bridging header parent dir must invalidate scan cache key"
        );
    }

    #[test]
    fn collect_flag_paths_parses_iframework_attached_and_split_xcc_forms() {
        let cwd = Path::new("/tmp/cwd");
        let args: Vec<String> = [
            "-iframework",
            "FwA",
            "-Xcc",
            "-iframework",
            "-Xcc",
            "FwB",
            "-Xcc",
            "-isystemSysInc",
            "-Xcc",
            "-iquoteQuoteInc",
            "-Xcc",
            "-fmodule-map-file",
            "-Xcc",
            "Mods/module.modulemap",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut bh = Vec::new();
        let mut mms = Vec::new();
        let mut sds = Vec::new();
        collect_flag_paths_from_fe_args(&args, cwd, &mut bh, &mut mms, &mut sds);
        assert!(sds.contains(&cwd.join("FwA")));
        assert!(sds.contains(&cwd.join("FwB")));
        assert!(sds.contains(&cwd.join("SysInc")));
        assert!(sds.contains(&cwd.join("QuoteInc")));
        assert!(mms.contains(&cwd.join("Mods/module.modulemap")));
    }
}
