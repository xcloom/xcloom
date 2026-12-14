//! Worktree-independent path normalization, content-addressed CAS key hashing, topological
//! wave partitioning, and Clang/Swift command rewriting for explicit module builds.

use super::super::variant::strip_xcloom_vfsoverlay_argv;
use super::{
    ExplicitModuleDetails, ExplicitModuleGraph, ExplicitModuleId, ExplicitModuleNode,
    ExplicitSwiftModuleMapEntry,
};
use crate::spm_graph::StatHashCache;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// Path normalizer for stripping ephemeral worktree/temp/module-cache prefixes when computing
/// content-addressed explicit module CAS keys.
pub struct ExplicitModulePathNormalizer {
    /// Ordered `(prefix_str, replacement_token)` pairs (longest first).
    replacements: Vec<(String, &'static str)>,
    immutable_sdk_prefixes: Vec<String>,
}

/// Directory roots used by [`ExplicitModulePathNormalizer`] to strip ephemeral host paths.
pub(in crate::direct_macos) struct ExplicitModulePathRoots<'a> {
    pub(in crate::direct_macos) sdk_path: &'a Path,
    pub(in crate::direct_macos) toolchain_usr_dir: &'a Path,
    pub(in crate::direct_macos) developer_dir: &'a Path,
    pub(in crate::direct_macos) source_root: &'a Path,
    pub(in crate::direct_macos) repo_root: Option<&'a Path>,
    pub(in crate::direct_macos) work_root: Option<&'a Path>,
    pub(in crate::direct_macos) cache_dir: &'a Path,
    pub(in crate::direct_macos) global_cache_dir: Option<&'a Path>,
    pub(in crate::direct_macos) scan_mc_dir: &'a Path,
}

impl ExplicitModulePathNormalizer {
    pub(in crate::direct_macos) fn from_roots(roots: &ExplicitModulePathRoots<'_>) -> Self {
        let mut replacements: Vec<(String, &'static str)> = Vec::new();
        let mut immutable_sdk_prefixes: Vec<String> = Vec::new();

        let mut add_root = |p: &Path, tok: &'static str, is_sdk: bool| {
            let mut spellings: Vec<String> = Vec::new();
            let raw = p.to_string_lossy().trim_end_matches('/').to_string();
            if raw.len() > 1 {
                spellings.push(raw.clone());
            }
            if let Ok(canon) = fs::canonicalize(p) {
                let c = canon.to_string_lossy().trim_end_matches('/').to_string();
                if c.len() > 1 && !spellings.contains(&c) {
                    spellings.push(c);
                }
            }
            for s in spellings.clone() {
                for top in ["/var", "/tmp"] {
                    let priv_top = format!("/private{top}");
                    if s.starts_with(&priv_top) {
                        let stripped = s["/private".len()..].to_string();
                        if !spellings.contains(&stripped) {
                            spellings.push(stripped);
                        }
                    } else if s.starts_with(top) {
                        let prefixed = format!("/private{s}");
                        if !spellings.contains(&prefixed) {
                            spellings.push(prefixed);
                        }
                    }
                }
            }
            for s in spellings {
                replacements.push((s.clone(), tok));
                if is_sdk && !immutable_sdk_prefixes.contains(&s) {
                    immutable_sdk_prefixes.push(s);
                }
            }
        };

        add_root(roots.sdk_path, "@sdk", true);
        add_root(roots.toolchain_usr_dir, "@tc", true);
        add_root(roots.developer_dir, "@dev", true);
        add_root(roots.scan_mc_dir, "@scan-mc", false);
        if let Some(wr) = roots.work_root {
            add_root(wr, "@work", false);
        }
        add_root(roots.source_root, "@src", false);
        if let Some(rr) = roots.repo_root {
            add_root(rr, "@repo", false);
        }
        add_root(roots.cache_dir, "@cas", false);
        if let Some(gc) = roots.global_cache_dir {
            add_root(gc, "@gcas", false);
        }

        // Longest prefixes first so specific roots (`@sdk`, `@tc`, `@work`, `@src`) win over parents (`@repo`).
        replacements.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        replacements.dedup_by(|a, b| a.0 == b.0);
        immutable_sdk_prefixes.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

        Self {
            replacements,
            immutable_sdk_prefixes,
        }
    }

    pub fn is_immutable_sdk_path(&self, raw_path: &str) -> bool {
        self.immutable_sdk_prefixes
            .iter()
            .any(|pfx| raw_path == pfx || raw_path.starts_with(&format!("{pfx}/")))
    }

    /// Normalize any absolute path or flag containing an absolute path into a worktree-stable token,
    /// requiring path/flag boundaries so sibling prefixes (`/work/app-kit`) are never mangled.
    pub fn normalize_str(&self, input: &str) -> String {
        let mut s = input.to_string();
        for (pfx, tok) in &self.replacements {
            if !pfx.is_empty() && s.contains(pfx.as_str()) {
                s = replace_path_prefix_bounded(&s, pfx, tok);
            }
        }
        // Normalize residual `/SourcePackages/checkouts/...` or `/direct-build/...` markers.
        for (marker, repl) in [
            ("/direct-build/", "/@direct-build/"),
            ("/SourcePackages/checkouts/", "/@spm-checkouts/"),
            ("/SourcePackages/artifacts/", "/@spm-artifacts/"),
        ] {
            if let Some(pos) = s.find(marker) {
                let prefix_end = s[..pos].rfind(['=', ' ']).map(|idx| idx + 1).unwrap_or(0);
                // Keep short flag prefix like `-I` or `-F` if present right before `/`
                let mut lead = &s[..prefix_end];
                let candidate_abs = &s[prefix_end..pos];
                for short_flag in ["-I", "-F", "-isystem", "-iquote"] {
                    if let Some(rest) = candidate_abs.strip_prefix(short_flag)
                        && rest.starts_with('/')
                    {
                        lead = &s[..prefix_end + short_flag.len()];
                        break;
                    }
                }
                s = format!("{lead}{repl}{}", &s[pos + marker.len()..]);
            }
        }
        s
    }
}

pub(super) fn replace_path_prefix_bounded(input: &str, pfx: &str, tok: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = input[cursor..].find(pfx) {
        let start = cursor + rel;
        let end = start + pfx.len();
        let before_ok = if start == 0 {
            true
        } else {
            let prev = bytes[start - 1];
            if matches!(
                prev,
                b'=' | b' ' | b'\t' | b':' | b'"' | b'\'' | b',' | b'('
            ) {
                true
            } else {
                let before = &input[..start];
                [
                    "-I",
                    "-F",
                    "-L",
                    "-isystem",
                    "-iquote",
                    "-iframework",
                    "-isysroot",
                ]
                .iter()
                .any(|flag| {
                    before.strip_suffix(flag).is_some_and(|rest| {
                        rest.is_empty()
                            || matches!(
                                rest.as_bytes().last(),
                                Some(b' ' | b'\t' | b'=' | b'"' | b'\'')
                            )
                    })
                })
            }
        };
        let after_ok = end == bytes.len()
            || matches!(
                bytes[end],
                b'/' | b' ' | b'\t' | b':' | b'"' | b'\'' | b',' | b')' | b']'
            );
        if before_ok && after_ok {
            out.push_str(&input[cursor..start]);
            out.push_str(tok);
            cursor = end;
        } else {
            out.push_str(&input[cursor..start + 1]);
            cursor = start + 1;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

/// Toolchain version metadata hashed into every explicit module CAS key.
#[derive(Debug, Clone)]
pub struct ExplicitModuleToolchainKey {
    pub xcode_product_build: String,
    pub sdk_build_version: String,
    pub swift_version: String,
    pub clang_version: String,
}

/// Content-addressed CAS keys (hex SHA-256) and immutable/user classification for every dependency
/// node in [`ExplicitModuleGraph`].
#[derive(Debug, Clone)]
pub struct ExplicitModuleCasKeys {
    /// Node ID -> 64-char hex SHA-256 CAS key (for `Clang` and `Swift` nodes; binary digest for
    /// `SwiftPrebuiltExternal`).
    pub keys: BTreeMap<ExplicitModuleId, String>,
    /// True when EVERY input file of the node lives under immutable SDK/toolchain roots (safe to
    /// share across projects via `global_cache_dir`).
    pub is_sdk_only: BTreeMap<ExplicitModuleId, bool>,
}

/// Normalize a single `commandLine` token for CAS key hashing, rewriting upstream `-fmodule-file=`
/// and `-swift-module-file=` paths to their upstream content-addressed CAS keys and stripping `-o`.
pub(super) fn normalize_node_command_line_for_key(
    cmd: &[String],
    orig_path_to_key: &BTreeMap<String, String>,
    normalizer: &ExplicitModulePathNormalizer,
) -> Vec<String> {
    let stripped_cmd = strip_xcloom_vfsoverlay_argv(cmd);
    let mut out = Vec::with_capacity(stripped_cmd.len());
    let mut i = 0usize;
    while i < stripped_cmd.len() {
        let a = stripped_cmd[i].as_str();
        if a == "-o" {
            i += 2;
            continue;
        }
        if a == "-explicit-swift-module-map-file" || a == "-module-cache-path" {
            i += 2;
            continue;
        }
        if a == "-Xcc"
            && let Some(next) = stripped_cmd.get(i + 1)
        {
            if next == "-working-directory" {
                i += 4;
                continue;
            }
            if next.starts_with("-fdebug-compilation-dir=")
                || next.starts_with("-fcoverage-compilation-dir=")
            {
                i += 2;
                continue;
            }
            if let Some(rest) = next.strip_prefix("-fmodule-file=")
                && let Some((mname, orig_p)) = rest.split_once('=')
            {
                out.push("-Xcc".to_string());
                if let Some(dep_k) = orig_path_to_key.get(orig_p) {
                    out.push(format!("-fmodule-file={mname}=@dep:{dep_k}"));
                } else {
                    out.push(format!(
                        "-fmodule-file={mname}={}",
                        normalizer.normalize_str(orig_p)
                    ));
                }
                i += 2;
                continue;
            }
        }
        if let Some(rest) = a.strip_prefix("-swift-module-file=")
            && let Some((mname, orig_p)) = rest.split_once('=')
        {
            if let Some(dep_k) = orig_path_to_key.get(orig_p) {
                out.push(format!("-swift-module-file={mname}=@dep:{dep_k}"));
            } else {
                out.push(format!(
                    "-swift-module-file={mname}={}",
                    normalizer.normalize_str(orig_p)
                ));
            }
            i += 1;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-fmodule-file=")
            && let Some((mname, orig_p)) = rest.split_once('=')
        {
            if let Some(dep_k) = orig_path_to_key.get(orig_p) {
                out.push(format!("-fmodule-file={mname}=@dep:{dep_k}"));
            } else {
                out.push(format!(
                    "-fmodule-file={mname}={}",
                    normalizer.normalize_str(orig_p)
                ));
            }
            i += 1;
            continue;
        }
        out.push(normalizer.normalize_str(a));
        i += 1;
    }
    out
}

/// Compute worktree-independent content-addressed CAS keys for every dependency node in `graph`
/// in topological order.
pub fn compute_explicit_module_cas_keys(
    graph: &ExplicitModuleGraph,
    tc_key: &ExplicitModuleToolchainKey,
    normalizer: &ExplicitModulePathNormalizer,
    stat_cache: Option<&StatHashCache>,
) -> Result<ExplicitModuleCasKeys> {
    let mut keys: BTreeMap<ExplicitModuleId, String> = BTreeMap::new();
    let mut is_sdk_only: BTreeMap<ExplicitModuleId, bool> = BTreeMap::new();
    let mut orig_path_to_key: BTreeMap<String, String> = BTreeMap::new();

    let hash_file_bytes = |p: &Path| -> Result<(u64, [u8; 32])> {
        if let Some(sc) = stat_cache {
            sc.hash_file(p)
        } else {
            let bytes = fs::read(p).with_context(|| format!("reading {}", p.display()))?;
            Ok((bytes.len() as u64, Sha256::digest(&bytes).into()))
        }
    };

    for id in &graph.topo_order {
        let node = &graph.nodes[id];
        let mut hasher = Sha256::new();
        let mut node_sdk_only = true;

        match &node.details {
            ExplicitModuleDetails::SwiftPrebuiltExternal {
                compiled_module_path,
                is_framework,
            } => {
                hasher.update(b"xcloom-explicit-prebuilt-v1\0");
                hasher.update(node.id.name().as_bytes());
                hasher.update(b"\0");
                hasher.update([u8::from(*is_framework)]);
                let p = Path::new(compiled_module_path);
                if p.is_file() {
                    let (len, dig) = hash_file_bytes(p)?;
                    hasher.update(len.to_le_bytes());
                    hasher.update(dig);
                } else {
                    hasher.update(normalizer.normalize_str(compiled_module_path).as_bytes());
                }
                node_sdk_only = normalizer.is_immutable_sdk_path(compiled_module_path);
            }
            ExplicitModuleDetails::Clang {
                module_map_path,
                command_line,
                ..
            }
            | ExplicitModuleDetails::Swift {
                module_interface_path: module_map_path,
                command_line,
                ..
            } => {
                let (domain, kind_label, is_fw_opt, extra_deps): (
                    &[u8],
                    &str,
                    Option<bool>,
                    &[ExplicitModuleId],
                ) = match &node.details {
                    ExplicitModuleDetails::Clang { .. } => {
                        (b"xcloom-explicit-clang-pcm-v1\0", "Clang", None, &[])
                    }
                    ExplicitModuleDetails::Swift {
                        is_framework,
                        swift_overlay_dependencies,
                        ..
                    } => (
                        b"xcloom-explicit-swift-mod-v1\0",
                        "Swift",
                        Some(*is_framework),
                        swift_overlay_dependencies.as_slice(),
                    ),
                    ExplicitModuleDetails::SwiftPrebuiltExternal { .. } => unreachable!(),
                };
                hasher.update(domain);
                for part in [
                    tc_key.xcode_product_build.as_str(),
                    tc_key.sdk_build_version.as_str(),
                    tc_key.swift_version.as_str(),
                    tc_key.clang_version.as_str(),
                    node.id.name(),
                ] {
                    hasher.update(part.as_bytes());
                    hasher.update(b"\0");
                }
                if let Some(is_framework) = is_fw_opt {
                    hasher.update([u8::from(is_framework)]);
                }

                let norm_cmd = normalize_node_command_line_for_key(
                    command_line,
                    &orig_path_to_key,
                    normalizer,
                );
                hasher.update((norm_cmd.len() as u64).to_le_bytes());
                for tok in &norm_cmd {
                    hasher.update(tok.as_bytes());
                    hasher.update(b"\0");
                }

                let mut dep_ids: Vec<&ExplicitModuleId> = node
                    .direct_dependencies
                    .iter()
                    .chain(extra_deps.iter())
                    .collect();
                dep_ids.sort();
                dep_ids.dedup();
                hasher.update(b"DEPS\0");
                hasher.update((dep_ids.len() as u64).to_le_bytes());
                for did in dep_ids {
                    hasher.update(did.kind_tag().as_bytes());
                    hasher.update(b":");
                    hasher.update(did.name().as_bytes());
                    hasher.update(b"=");
                    if let Some(dk) = keys.get(did) {
                        hasher.update(dk.as_bytes());
                    }
                    if !is_sdk_only.get(did).copied().unwrap_or(false) {
                        node_sdk_only = false;
                    }
                    hasher.update(b"\0");
                }

                // Hash modulemap/interface + all declared sourceFiles (SDK files by normalized
                // rel path, non-SDK files by normalized rel path + exact SHA-256 content bytes).
                let mut input_files: BTreeMap<String, String> = BTreeMap::new();
                if let Some(primary) = module_map_path {
                    input_files.insert(normalizer.normalize_str(primary), primary.clone());
                }
                for sf in &node.source_files {
                    input_files.insert(normalizer.normalize_str(sf), sf.clone());
                }
                hasher.update(b"FILES\0");
                hasher.update((input_files.len() as u64).to_le_bytes());
                for (norm_lbl, raw_p) in input_files {
                    hasher.update(norm_lbl.as_bytes());
                    hasher.update(b"\0");
                    if normalizer.is_immutable_sdk_path(&raw_p) {
                        hasher.update(b"SDK\0");
                    } else {
                        node_sdk_only = false;
                        let p = Path::new(&raw_p);
                        let (len, dig) = hash_file_bytes(p).with_context(|| {
                            format!(
                                "hashing {kind_label} module '{}' dependency '{raw_p}'",
                                node.id.name()
                            )
                        })?;
                        hasher.update(b"USR\0");
                        hasher.update(len.to_le_bytes());
                        hasher.update(dig);
                    }
                }
            }
        }

        let key_hex = hex::encode(hasher.finalize());
        if !node.module_path.is_empty() {
            orig_path_to_key.insert(node.module_path.clone(), key_hex.clone());
        }
        keys.insert(id.clone(), key_hex);
        is_sdk_only.insert(id.clone(), node_sdk_only);
    }

    Ok(ExplicitModuleCasKeys { keys, is_sdk_only })
}

fn collect_swift_module_map_entries<'a>(
    ids: impl IntoIterator<Item = &'a ExplicitModuleId>,
    graph: &ExplicitModuleGraph,
    materialized_paths: &BTreeMap<ExplicitModuleId, PathBuf>,
) -> Vec<ExplicitSwiftModuleMapEntry> {
    let mut entries = Vec::new();
    for id in ids {
        let Some(node) = graph.nodes.get(id) else {
            continue;
        };
        let is_framework = match &node.details {
            ExplicitModuleDetails::Swift { is_framework, .. }
            | ExplicitModuleDetails::SwiftPrebuiltExternal { is_framework, .. } => *is_framework,
            ExplicitModuleDetails::Clang { .. } => continue,
        };
        if let Some(p) = materialized_paths.get(id) {
            entries.push(ExplicitSwiftModuleMapEntry {
                module_name: id.name().to_string(),
                module_path: p.display().to_string(),
                is_framework,
            });
        }
    }
    entries
}

/// Build the `-explicit-swift-module-map-file` JSON entries for all Swift modules in `graph`
/// (both compiled `.swiftinterface` modules and `swiftPrebuiltExternal` binary modules).
pub fn build_explicit_swift_module_map_entries(
    graph: &ExplicitModuleGraph,
    materialized_paths: &BTreeMap<ExplicitModuleId, PathBuf>,
) -> Vec<ExplicitSwiftModuleMapEntry> {
    collect_swift_module_map_entries(&graph.topo_order, graph, materialized_paths)
}

fn rewrite_clang_module_file_arg<'a>(
    arg: &'a str,
    orig_to_mat: &BTreeMap<String, PathBuf>,
    mat_by_id: &BTreeMap<ExplicitModuleId, PathBuf>,
) -> Option<(&'a str, String)> {
    let (mname, orig_p) = arg.strip_prefix("-fmodule-file=")?.split_once('=')?;
    let rewritten = orig_to_mat
        .get(orig_p)
        .or_else(|| mat_by_id.get(&ExplicitModuleId::Clang(mname.to_string())))
        .map(|mat| format!("-fmodule-file={mname}={}", mat.display()))
        .unwrap_or_else(|| arg.to_string());
    Some((mname, rewritten))
}

/// Per-CAS-key mutex table preventing duplicate concurrent compilations of the same explicit
/// module key across parallel target threads in one build process.
pub(super) fn explicit_module_key_lock(lock_key: &str) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<BTreeMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
    let table = LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = table.lock().unwrap();
    Arc::clone(
        guard
            .entry(lock_key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

/// Rewrite a Clang `-emit-pcm` node's `commandLine` so `-o` writes to `stage_out` and all
/// upstream `-fmodule-file=<dep>=<orig>` paths point to our materialized CAS `.pcm`s.
pub(super) fn rewrite_clang_pcm_command_line(
    node: &ExplicitModuleNode,
    raw_cmd: &[String],
    stage_out: &Path,
    orig_to_mat: &BTreeMap<String, PathBuf>,
    mat_by_id: &BTreeMap<ExplicitModuleId, PathBuf>,
) -> Vec<String> {
    let mut args = Vec::with_capacity(raw_cmd.len() + 4);
    let mut saw_o = false;
    let mut seen_clang_deps: BTreeSet<String> = BTreeSet::new();
    let mut i = 0usize;
    while i < raw_cmd.len() {
        let a = &raw_cmd[i];
        if a == "-o" && i + 1 < raw_cmd.len() {
            args.push("-o".to_string());
            args.push(stage_out.display().to_string());
            saw_o = true;
            i += 2;
            continue;
        }
        if let Some((mname, rewritten)) = rewrite_clang_module_file_arg(a, orig_to_mat, mat_by_id) {
            seen_clang_deps.insert(mname.to_string());
            args.push(rewritten);
            i += 1;
            continue;
        }
        args.push(a.clone());
        i += 1;
    }
    if !saw_o {
        args.push("-o".to_string());
        args.push(stage_out.display().to_string());
    }
    // Ensure every direct Clang dependency has an explicit `-Xcc -fmodule-file=<dep>=<pcm>`.
    for dep in &node.direct_dependencies {
        if let ExplicitModuleId::Clang(dep_name) = dep
            && seen_clang_deps.insert(dep_name.clone())
            && let Some(mat) = mat_by_id.get(dep)
        {
            args.push("-Xcc".to_string());
            args.push(format!("-fmodule-file={dep_name}={}", mat.display()));
        }
    }
    args
}

/// Rewrite a Swift `-compile-module-from-interface` node's `commandLine` so `-o` writes to
/// `stage_out`, Clang `-fmodule-file=` paths point to materialized `.pcm`s, and Swift deps are
/// provided via `-disable-implicit-swift-modules -explicit-swift-module-map-file <node_smap>`.
pub(super) fn rewrite_swift_interface_command_line(
    raw_cmd: &[String],
    stage_out: &Path,
    node_smap_path: Option<&Path>,
    orig_to_mat: &BTreeMap<String, PathBuf>,
    mat_by_id: &BTreeMap<ExplicitModuleId, PathBuf>,
) -> Vec<String> {
    let mut args = Vec::with_capacity(raw_cmd.len() + 6);
    let mut saw_o = false;
    let mut saw_disable_implicit = false;
    let mut i = 0usize;
    while i < raw_cmd.len() {
        let a = &raw_cmd[i];
        if a == "-o" && i + 1 < raw_cmd.len() {
            args.push("-o".to_string());
            args.push(stage_out.display().to_string());
            saw_o = true;
            i += 2;
            continue;
        }
        if a == "-disable-implicit-swift-modules" {
            saw_disable_implicit = true;
            args.push(a.clone());
            i += 1;
            continue;
        }
        if a == "-explicit-swift-module-map-file" && i + 1 < raw_cmd.len() {
            i += 2;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-swift-module-file=") {
            // Replaced cleanly by `-explicit-swift-module-map-file` below when present.
            if node_smap_path.is_some() {
                i += 1;
                continue;
            }
            if let Some((mname, orig_p)) = rest.split_once('=') {
                if let Some(mat) = orig_to_mat
                    .get(orig_p)
                    .or_else(|| mat_by_id.get(&ExplicitModuleId::Swift(mname.to_string())))
                    .or_else(|| {
                        mat_by_id.get(&ExplicitModuleId::SwiftPrebuiltExternal(mname.to_string()))
                    })
                {
                    args.push(format!("-swift-module-file={mname}={}", mat.display()));
                } else {
                    args.push(a.clone());
                }
                i += 1;
                continue;
            }
        }
        if let Some((_, rewritten)) = rewrite_clang_module_file_arg(a, orig_to_mat, mat_by_id) {
            args.push(rewritten);
            i += 1;
            continue;
        }
        args.push(a.clone());
        i += 1;
    }
    if !saw_disable_implicit {
        args.push("-disable-implicit-swift-modules".to_string());
    }
    if let Some(smap) = node_smap_path {
        args.push("-explicit-swift-module-map-file".to_string());
        args.push(smap.display().to_string());
    }
    if !saw_o {
        args.push("-o".to_string());
        args.push(stage_out.display().to_string());
    }
    args
}

/// Group `graph.topo_order` into parallel topological waves (every dependency of every node in
/// wave `k` appears in a wave `< k`).
pub(super) fn partition_topo_waves(graph: &ExplicitModuleGraph) -> Vec<Vec<ExplicitModuleId>> {
    let mut depth_by_id: BTreeMap<ExplicitModuleId, usize> = BTreeMap::new();
    let mut max_depth = 0usize;
    for id in &graph.topo_order {
        let node = &graph.nodes[id];
        let d = collect_node_direct_and_overlay_deps(node)
            .iter()
            .filter_map(|dep| depth_by_id.get(dep).map(|&dd| dd + 1))
            .max()
            .unwrap_or(0);
        max_depth = max_depth.max(d);
        depth_by_id.insert(id.clone(), d);
    }
    let mut waves = vec![
        Vec::new();
        if graph.topo_order.is_empty() {
            0
        } else {
            max_depth + 1
        }
    ];
    for id in &graph.topo_order {
        let d = depth_by_id[id];
        waves[d].push(id.clone());
    }
    waves
}

pub(super) fn collect_node_direct_and_overlay_deps(
    node: &ExplicitModuleNode,
) -> Vec<ExplicitModuleId> {
    let mut deps = node.direct_dependencies.clone();
    if let ExplicitModuleDetails::Swift {
        swift_overlay_dependencies,
        ..
    } = &node.details
    {
        deps.extend(swift_overlay_dependencies.iter().cloned());
    }
    deps
}

/// Collect transitive Swift (`Swift` + `SwiftPrebuiltExternal`) dependencies of `root_id` to
/// populate `-explicit-swift-module-map-file` for a single `-compile-module-from-interface` node.
pub(super) fn collect_transitive_swift_map_for_node(
    root_id: &ExplicitModuleId,
    graph: &ExplicitModuleGraph,
    mat_by_id: &BTreeMap<ExplicitModuleId, PathBuf>,
) -> Vec<ExplicitSwiftModuleMapEntry> {
    let mut visited: BTreeSet<ExplicitModuleId> = BTreeSet::new();
    let mut stack: Vec<ExplicitModuleId> = graph
        .nodes
        .get(root_id)
        .map(collect_node_direct_and_overlay_deps)
        .unwrap_or_default();
    while let Some(cur) = stack.pop() {
        if cur == *root_id || !visited.insert(cur.clone()) {
            continue;
        }
        if let Some(node) = graph.nodes.get(&cur) {
            stack.extend(collect_node_direct_and_overlay_deps(node));
        }
    }
    collect_swift_module_map_entries(&visited, graph, mat_by_id)
}
