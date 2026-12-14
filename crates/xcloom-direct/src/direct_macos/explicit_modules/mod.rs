//! Content-addressed Explicit Module Builds via `swift-frontend -scan-dependencies`.
//!
//! Splits `-scan-dependencies` JSON parsing (`scan_json`), path normalization & CAS key/command
//! rewriting (`cas_keys`), and bridging-header PCH caching (`bridging_pch`) from orchestration.

mod bridging_pch;
mod cas_keys;
mod scan_json;

use bridging_pch::{
    compile_or_restore_bridging_pch, resolve_bridging_header_path, BridgingPchOutcome,
    BridgingPchRequest,
};
#[cfg(test)]
use bridging_pch::{compute_bridging_pch_cache_key, sha256_file_hex};
pub(in crate::direct_macos) use cas_keys::ExplicitModulePathRoots;
pub use cas_keys::{
    build_explicit_swift_module_map_entries, compute_explicit_module_cas_keys,
    ExplicitModulePathNormalizer, ExplicitModuleToolchainKey,
};
use cas_keys::{
    collect_transitive_swift_map_for_node, explicit_module_key_lock, partition_topo_waves,
    rewrite_clang_pcm_command_line, rewrite_swift_interface_command_line,
};
pub use scan_json::parse_scan_dependencies_json;

use super::keys::{atomic_commit_file_to_cas, cas_hit_file, replicate_file_to_cas, CasCounters};
use super::toolchain::direct_command_with_sandbox;
use super::variant::strip_xcloom_vfsoverlay_argv;
use super::DirectBuildCtx;
use crate::pbxproj_build::{finish_checked_output, unique_cache_tmp_path};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::fs_clone::clone_or_copy_entry;

/// Returns `true` only when `XCLOOM_DIRECT_EXPLICIT_MODULES` is explicitly enabled
/// (`1`/`true`/`yes`/`on`).
///
/// Opt-in by default: shared implicit module-cache + async PCM prewarming avoids cold
/// `-scan-dependencies` and per-module `-emit-pcm` subprocess overhead on large multi-target
/// projects and sidesteps Xcode 26/27 SDK `os_object` explicit-PCM regressions.
pub(in crate::direct_macos) fn explicit_modules_enabled() -> bool {
    match env::var("XCLOOM_DIRECT_EXPLICIT_MODULES") {
        Ok(val) => matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => false,
    }
}

/// Unique identifier for a module node in Apple's `-scan-dependencies` graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExplicitModuleId {
    Swift(String),
    SwiftPrebuiltExternal(String),
    Clang(String),
}

impl ExplicitModuleId {
    pub fn name(&self) -> &str {
        match self {
            Self::Swift(n) | Self::SwiftPrebuiltExternal(n) | Self::Clang(n) => n.as_str(),
        }
    }

    pub fn kind_tag(&self) -> &'static str {
        match self {
            Self::Swift(_) => "swift",
            Self::SwiftPrebuiltExternal(_) => "swiftPrebuiltExternal",
            Self::Clang(_) => "clang",
        }
    }
}

/// Parsed bridging header precompilation entry emitted inside the main module's `details.swift`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplicitBridgingHeader {
    pub path: String,
    pub source_files: Vec<String>,
    pub module_dependencies: Vec<String>,
    pub command_line: Vec<String>,
}

/// Kind-specific metadata for an [`ExplicitModuleNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplicitModuleDetails {
    Swift {
        module_interface_path: Option<String>,
        compiled_module_candidates: Vec<String>,
        command_line: Vec<String>,
        context_hash: String,
        is_framework: bool,
        bridging_header: Option<ExplicitBridgingHeader>,
        swift_overlay_dependencies: Vec<ExplicitModuleId>,
    },
    SwiftPrebuiltExternal {
        compiled_module_path: String,
        is_framework: bool,
    },
    Clang {
        module_map_path: Option<String>,
        context_hash: String,
        command_line: Vec<String>,
    },
}

/// One node in the scanned Swift/Clang module dependency graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplicitModuleNode {
    pub id: ExplicitModuleId,
    pub module_path: String,
    pub source_files: Vec<String>,
    pub direct_dependencies: Vec<ExplicitModuleId>,
    pub details: ExplicitModuleDetails,
}

/// Deterministic, cycle-checked topological dependency graph produced by
/// `swift-frontend -scan-dependencies`.
#[derive(Debug, Clone)]
pub struct ExplicitModuleGraph {
    #[allow(dead_code)]
    pub main_module_name: String,
    pub main_command_line: Vec<String>,
    pub main_bridging_header: Option<ExplicitBridgingHeader>,
    pub nodes: BTreeMap<ExplicitModuleId, ExplicitModuleNode>,
    /// Topological order of ALL dependency nodes reachable from the main module (dependencies
    /// strictly before dependents; the main module itself is excluded).
    pub topo_order: Vec<ExplicitModuleId>,
}

/// Entry serialized to `-explicit-swift-module-map-file <path>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplicitSwiftModuleMapEntry {
    #[serde(rename = "moduleName")]
    pub module_name: String,
    #[serde(rename = "modulePath")]
    pub module_path: String,
    #[serde(rename = "isFramework")]
    pub is_framework: bool,
}

/// Ready-to-use explicit module arguments and materialized files for one target compilation.
#[derive(Debug, Clone)]
pub(in crate::direct_macos) struct PreparedExplicitModules {
    /// Arguments for direct `swift-frontend` invocations (`-disable-implicit-swift-modules`,
    /// `-explicit-swift-module-map-file`, `-Xcc -fno-implicit-modules`, `-Xcc -fmodule-file=...`).
    pub(in crate::direct_macos) frontend_args: Vec<String>,
    /// Optional compiled bridging-header `.pch` path when the target uses `-import-objc-header`.
    pub(in crate::direct_macos) bridging_pch_path: Option<PathBuf>,
}

impl PreparedExplicitModules {
    /// Convert [`Self::frontend_args`] into `swiftc` driver arguments by wrapping frontend-only
    /// flags with `-Xfrontend` while preserving `-Xcc <arg>` pairs intact.
    pub(in crate::direct_macos) fn driver_args(&self) -> Vec<String> {
        frontend_explicit_args_to_driver_args(&self.frontend_args)
    }
}

/// Wrap explicit-module frontend flags for `swiftc` driver invocations (`-Xfrontend ...`),
/// leaving `-Xcc <val>` pairs untouched.
pub fn frontend_explicit_args_to_driver_args(frontend_args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(frontend_args.len() * 2);
    let mut i = 0usize;
    while i < frontend_args.len() {
        let a = &frontend_args[i];
        if a == "-Xcc"
            && let Some(next) = frontend_args.get(i + 1)
        {
            out.push("-Xcc".to_string());
            out.push(next.clone());
            i += 2;
            continue;
        }
        out.push("-Xfrontend".to_string());
        out.push(a.clone());
        i += 1;
    }
    out
}

/// Strip implicit module-cache flags (`-module-cache-path <dir>`, `-validate-clang-modules-once`,
/// `-clang-build-session-file <path>`) and optionally rewrite `-import-objc-header <h>` to a
/// precompiled bridging `.pch` when explicit modules are active.
pub fn apply_explicit_modules_to_frontend_args(
    base_fe_args: &[String],
    explicit_fe_args: &[String],
    bridging_pch: Option<&Path>,
) -> Vec<String> {
    let mut out = Vec::with_capacity(base_fe_args.len() + explicit_fe_args.len() + 2);
    let mut i = 0usize;
    while i < base_fe_args.len() {
        let a = base_fe_args[i].as_str();
        if a == "-module-cache-path" || a == "-clang-build-session-file" {
            i += 2;
            continue;
        }
        if a == "-validate-clang-modules-once" {
            i += 1;
            continue;
        }
        if a == "-Xcc"
            && let Some(next) = base_fe_args.get(i + 1)
            && next.starts_with("-fmodules-prune-")
        {
            i += 2;
            continue;
        }
        if a == "-import-objc-header"
            && let Some(pch) = bridging_pch
        {
            out.push("-import-objc-header".to_string());
            out.push(pch.display().to_string());
            i += 2;
            continue;
        }
        out.push(base_fe_args[i].clone());
        i += 1;
    }
    out.extend(explicit_fe_args.iter().cloned());
    out
}

/// Strip implicit module-cache flags from `swiftc` driver args and append driver-wrapped explicit
/// module arguments.
pub fn apply_explicit_modules_to_driver_args(
    base_driver_args: &[String],
    explicit_driver_args: &[String],
    bridging_pch: Option<&Path>,
) -> Vec<String> {
    let mut out = Vec::with_capacity(base_driver_args.len() + explicit_driver_args.len() + 2);
    let mut i = 0usize;
    while i < base_driver_args.len() {
        let a = base_driver_args[i].as_str();
        if a == "-module-cache-path" {
            i += 2;
            continue;
        }
        if a == "-Xfrontend"
            && let Some(next) = base_driver_args.get(i + 1)
        {
            if next == "-validate-clang-modules-once" {
                i += 2;
                continue;
            }
            if next == "-clang-build-session-file" {
                // `-Xfrontend -clang-build-session-file -Xfrontend <path>`
                i += 4;
                continue;
            }
        }
        if a == "-import-objc-header"
            && let Some(pch) = bridging_pch
        {
            out.push("-import-objc-header".to_string());
            out.push(pch.display().to_string());
            i += 2;
            continue;
        }
        out.push(base_driver_args[i].clone());
        i += 1;
    }
    out.extend(explicit_driver_args.iter().cloned());
    out
}

/// Inputs required to run `swift-frontend -scan-dependencies` and materialize explicit modules
/// for one Swift compilation target.
pub(in crate::direct_macos) struct ExplicitModulesRequest<'a> {
    pub(in crate::direct_macos) module_name: &'a str,
    pub(in crate::direct_macos) source_root: &'a Path,
    pub(in crate::direct_macos) repo_root: Option<&'a Path>,
    pub(in crate::direct_macos) work_root: Option<&'a Path>,
    /// Per-target working directory outside `inc_dir`/`out_dir` where CAS nodes are restored via
    /// `clonefile(2)` and `explicit-swift-module-map.json` is written.
    pub(in crate::direct_macos) target_explicit_dir: &'a Path,
    /// `swift-frontend` common arguments (excluding `-frontend`, `-c`/`-emit-module`, `-o`, and
    /// source file paths).
    pub(in crate::direct_macos) fe_common_args: &'a [String],
    /// Source file paths passed to `swift-frontend` (relative to `compile_cwd` or absolute).
    pub(in crate::direct_macos) swift_inputs: &'a [String],
    pub(in crate::direct_macos) compile_cwd: &'a Path,
    /// Optional map from compiler-visible Swift source path to its materialized virtual shadow
    /// path (Rule 1: scan-cache import extraction reads transformed bytes when present).
    pub(in crate::direct_macos) virtual_source_map: Option<&'a BTreeMap<PathBuf, PathBuf>>,
}

/// Strip frontend flags that are invalid or redundant for `-scan-dependencies` (output flags,
/// debug-info flags, incremental flags, `-vfsoverlay`) while keeping target, SDK, language
/// version, search paths, modulemaps, defines, plugins, and bridging header intact.
fn build_scan_dependencies_args(
    fe_common_args: &[String],
    swift_inputs: &[String],
    scan_mc_dir: &Path,
) -> Vec<String> {
    // Source-tag overlays only rewrite files that already import SwiftUI (which transitively
    // imports UIKit/Foundation/CoreFoundation for the EOF footer), so stripping XCLoom's own
    // `-vfsoverlay` keeps explicit-module dependency graphs shared across variants.
    let cleaned_fe = strip_xcloom_vfsoverlay_argv(fe_common_args);
    let mut args = vec!["-frontend".to_string(), "-scan-dependencies".to_string()];
    let mut i = 0usize;
    while i < cleaned_fe.len() {
        let a = cleaned_fe[i].as_str();
        if matches!(
            a,
            "-o" | "-emit-module-path"
                | "-emit-abi-descriptor-path"
                | "-emit-objc-header-path"
                | "-emit-dependencies-path"
                | "-emit-reference-dependencies-path"
                | "-emit-const-values-path"
                | "-const-gather-protocols-file"
                | "-module-cache-path"
                | "-clang-build-session-file"
        ) {
            i += 2;
            continue;
        }
        if matches!(
            a,
            "-validate-clang-modules-once"
                | "-experimental-skip-non-inlinable-function-bodies-without-types"
                | "-emit-objc-header"
                | "-emit-module"
                | "-c"
        ) {
            i += 1;
            continue;
        }
        args.push(cleaned_fe[i].clone());
        i += 1;
    }
    args.push("-module-cache-path".to_string());
    args.push(scan_mc_dir.display().to_string());
    args.extend(swift_inputs.iter().cloned());
    args
}

/// Run `swift-frontend -scan-dependencies`, compile any missing Clang `.pcm` and Swift
/// `.swiftmodule` nodes into `<cas>/explicit-modules/<hash>.{pcm,swiftmodule}`, restore all nodes
/// via `clonefile(2)` into `req.target_explicit_dir`, and emit the explicit Swift module map JSON
/// plus Clang `-Xcc -fmodule-file=...` flags.
///
/// Callers should treat any `Err` as a structured fallback signal to the implicit module cache
/// path and set `ctx.counters.explicit_module_fallback`.
struct ExplicitWaveNodeEnv<'a> {
    req: &'a ExplicitModulesRequest<'a>,
    ctx: &'a DirectBuildCtx<'a>,
    sf_bin: &'a Path,
    graph: &'a ExplicitModuleGraph,
    cas_explicit_dir: &'a Path,
    global_explicit_dir: Option<&'a Path>,
    orig_snap: &'a BTreeMap<String, PathBuf>,
    mat_snap: &'a BTreeMap<ExplicitModuleId, PathBuf>,
}

fn materialize_or_compile_explicit_module_node(
    id: ExplicitModuleId,
    node: &ExplicitModuleNode,
    key: &str,
    sdk_only: bool,
    env: &ExplicitWaveNodeEnv<'_>,
) -> Result<(ExplicitModuleId, String, PathBuf)> {
    let (ext, tmp_prefix, tool_action, command_line, is_swift) = match &node.details {
        ExplicitModuleDetails::SwiftPrebuiltExternal {
            compiled_module_path,
            ..
        } => {
            let p = PathBuf::from(compiled_module_path);
            if !p.is_file() {
                bail!(
                    "prebuilt Swift module '{}' missing at {}",
                    id.name(),
                    p.display()
                );
            }
            return Ok((id, node.module_path.clone(), p));
        }
        ExplicitModuleDetails::Clang { command_line, .. } => (
            "pcm",
            "pcm",
            "swift-frontend -emit-pcm",
            command_line,
            false,
        ),
        ExplicitModuleDetails::Swift { command_line, .. } => (
            "swiftmodule",
            "smod",
            "swift-frontend -compile-module-from-interface",
            command_line,
            true,
        ),
    };
    let cas_file_name = format!("{key}.{ext}");
    let cas_local = env.cas_explicit_dir.join(&cas_file_name);
    let cas_global = env.global_explicit_dir.map(|g| g.join(&cas_file_name));
    let short_k = &key[..16.min(key.len())];
    let mat_dst = env
        .req
        .target_explicit_dir
        .join(format!("{}-{short_k}.{ext}", id.name()));

    let key_lock = explicit_module_key_lock(&cas_file_name);
    let _guard = key_lock.lock().unwrap();

    if cas_hit_file(&cas_local) {
        clone_or_copy_entry(&cas_local, &mat_dst)?;
        env.ctx
            .counters
            .explicit_module_hits
            .fetch_add(1, Ordering::Relaxed);
        return Ok((id, node.module_path.clone(), mat_dst));
    }
    if let Some(ref cg) = cas_global
        && cg.is_file()
    {
        let _ = replicate_file_to_cas(cg, &cas_local);
        let src = if cas_hit_file(&cas_local) {
            &cas_local
        } else {
            cg
        };
        clone_or_copy_entry(src, &mat_dst)?;
        env.ctx
            .counters
            .explicit_module_hits
            .fetch_add(1, Ordering::Relaxed);
        env.ctx
            .counters
            .record_global_use("explicit-modules", &cas_file_name);
        return Ok((id, node.module_path.clone(), mat_dst));
    }

    let _permit = env.ctx.budget.map(|b| b.acquire_tier(1, 1));
    let stage_tmp = unique_cache_tmp_path(
        env.cas_explicit_dir,
        &format!("{tmp_prefix}-{short_k}"),
        ext,
    );
    let (node_smap_path, compile_args) = if is_swift {
        let entries = collect_transitive_swift_map_for_node(&id, env.graph, env.mat_snap);
        let smap_path = if !entries.is_empty() {
            let p = env
                .req
                .target_explicit_dir
                .join(format!("{}-{short_k}.smap.json", id.name()));
            fs::write(&p, serde_json::to_vec(&entries)?)?;
            Some(p)
        } else {
            None
        };
        let args = rewrite_swift_interface_command_line(
            command_line,
            &stage_tmp,
            smap_path.as_deref(),
            env.orig_snap,
            env.mat_snap,
        );
        (smap_path, args)
    } else {
        (
            None,
            rewrite_clang_pcm_command_line(
                node,
                command_line,
                &stage_tmp,
                env.orig_snap,
                env.mat_snap,
            ),
        )
    };
    let cmd = direct_command_with_sandbox(
        env.sf_bin,
        &compile_args,
        Some(env.req.compile_cwd),
        env.ctx.tc,
        env.ctx.sandbox,
    );
    let t_produce = std::time::Instant::now();
    let res = finish_checked_output(cmd, env.sf_bin, &format!("{tool_action} ({})", id.name()));
    if let Some(ref smap_p) = node_smap_path {
        let _ = fs::remove_file(smap_p);
    }
    if let Err(e) = res {
        let _ = fs::remove_file(&stage_tmp);
        return Err(e);
    }
    if !stage_tmp.is_file() {
        bail!("{tool_action} produced no output for '{}'", id.name());
    }
    atomic_commit_file_to_cas(
        &stage_tmp,
        &cas_local,
        PublishMeta::measured(t_produce.elapsed().as_millis() as u64, 1),
    )?;
    if sdk_only && let Some(ref cg) = cas_global {
        let _ = replicate_file_to_cas(&cas_local, cg);
    }
    let _ = fs::remove_file(&stage_tmp);
    clone_or_copy_entry(&cas_local, &mat_dst)?;
    env.ctx
        .counters
        .explicit_module_misses
        .fetch_add(1, Ordering::Relaxed);
    Ok((id, node.module_path.clone(), mat_dst))
}

fn prepare_explicit_bridging_pch(
    bh: &ExplicitBridgingHeader,
    env: &ExplicitWaveNodeEnv<'_>,
    tc_key: &ExplicitModuleToolchainKey,
    normalizer: &ExplicitModulePathNormalizer,
) -> Result<Option<PathBuf>> {
    if bh.command_line.is_empty() {
        return Ok(None);
    }
    let pch_out = env.req.target_explicit_dir.join("bridging.pch");
    let mut pch_args = Vec::with_capacity(bh.command_line.len() + 4);
    let mut i = 0usize;
    let mut saw_o = false;
    while i < bh.command_line.len() {
        let a = &bh.command_line[i];
        if a == "-o" && i + 1 < bh.command_line.len() {
            pch_args.push("-o".to_string());
            pch_args.push(pch_out.display().to_string());
            saw_o = true;
            i += 2;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-fmodule-file=")
            && let Some((mname, orig_p)) = rest.split_once('=')
            && let Some(mat) = env.orig_snap.get(orig_p).or_else(|| {
                env.mat_snap
                    .get(&ExplicitModuleId::Clang(mname.to_string()))
            })
        {
            pch_args.push(format!("-fmodule-file={mname}={}", mat.display()));
            i += 1;
            continue;
        }
        pch_args.push(a.clone());
        i += 1;
    }
    if !saw_o {
        pch_args.push("-o".to_string());
        pch_args.push(pch_out.display().to_string());
    }
    let bridging_cache_dir = env.cas_explicit_dir.join("bridging-pch");
    let bh_path = resolve_bridging_header_path(&bh.path, env.req.compile_cwd);
    let outcome = compile_or_restore_bridging_pch(
        &BridgingPchRequest {
            bridging_header_path: &bh_path,
            pch_args: &pch_args,
            pch_out: &pch_out,
            compile_cwd: env.req.compile_cwd,
            target_explicit_dir: env.req.target_explicit_dir,
            bridging_cache_dir: &bridging_cache_dir,
            tc_key,
            normalizer: Some(normalizer),
        },
        |args| {
            let cmd = direct_command_with_sandbox(
                env.sf_bin,
                args,
                Some(env.req.compile_cwd),
                env.ctx.tc,
                env.ctx.sandbox,
            );
            finish_checked_output(
                cmd,
                env.sf_bin,
                &format!(
                    "swift-frontend -emit-pch bridging ({})",
                    env.req.module_name
                ),
            )
        },
    )?;
    Ok(match outcome {
        BridgingPchOutcome::Hit(p) => {
            env.ctx
                .counters
                .explicit_module_hits
                .fetch_add(1, Ordering::Relaxed);
            Some(p)
        }
        BridgingPchOutcome::Miss(p) => {
            env.ctx
                .counters
                .explicit_module_misses
                .fetch_add(1, Ordering::Relaxed);
            Some(p)
        }
        BridgingPchOutcome::NoOutput => None,
    })
}

pub(in crate::direct_macos) fn prepare_explicit_modules(
    req: &ExplicitModulesRequest<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<PreparedExplicitModules> {
    let Some(ref sf_bin) = ctx.tc.swift_frontend_bin else {
        bail!("swift-frontend binary unavailable");
    };
    if req.swift_inputs.is_empty() {
        bail!("no Swift source inputs for -scan-dependencies");
    }

    fs::create_dir_all(req.target_explicit_dir)?;
    let cas_explicit_dir = ctx.cache_dir.join("explicit-modules");
    fs::create_dir_all(&cas_explicit_dir)?;
    let global_explicit_dir = ctx.global_cache_dir.map(|g| g.join("explicit-modules"));
    if let Some(ref gdir) = global_explicit_dir {
        let _ = fs::create_dir_all(gdir);
    }

    // Ephemeral scratch dir for `-scan-dependencies`'s own module cache path (deleted on drop).
    let scan_tmp = tempfile::Builder::new()
        .prefix("xcloom-scan-mc-")
        .tempdir_in(req.target_explicit_dir)?;
    let scan_mc_dir = scan_tmp.path().to_path_buf();

    let normalizer = ExplicitModulePathNormalizer::from_roots(&ExplicitModulePathRoots {
        sdk_path: &ctx.tc.sdk_path,
        toolchain_usr_dir: &ctx.tc.toolchain_usr_dir,
        developer_dir: &ctx.tc.developer_dir,
        source_root: req.source_root,
        repo_root: req.repo_root,
        work_root: req.work_root,
        cache_dir: ctx.cache_dir,
        global_cache_dir: ctx.global_cache_dir,
        scan_mc_dir: &scan_mc_dir,
    });

    let scan_args =
        build_scan_dependencies_args(req.fe_common_args, req.swift_inputs, &scan_mc_dir);
    let scan_flag_args = &scan_args[..scan_args.len().saturating_sub(req.swift_inputs.len())];
    let scan_cache_key = super::explicit_scan_cache::compute_explicit_scan_cache_key(
        req,
        scan_flag_args,
        &normalizer,
        ctx,
    );
    let cached_graph = scan_cache_key.as_deref().and_then(|k| {
        super::explicit_scan_cache::try_load_cached_scan_graph(
            k,
            req,
            &scan_mc_dir,
            &normalizer,
            ctx,
        )
    });

    let graph = if let Some(hit_graph) = cached_graph {
        ctx.counters
            .explicit_scan_cache_hits
            .fetch_add(1, Ordering::Relaxed);
        hit_graph
    } else {
        let mut scan_cmd = direct_command_with_sandbox(
            sf_bin,
            &scan_args,
            Some(req.compile_cwd),
            ctx.tc,
            ctx.sandbox,
        );
        let scan_out = scan_cmd.output().with_context(|| {
            format!(
                "running swift-frontend -scan-dependencies for '{}'",
                req.module_name
            )
        })?;
        if !scan_out.status.success() {
            let stderr = String::from_utf8_lossy(&scan_out.stderr);
            let first_err = stderr
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("unknown scanner error");
            bail!(
                "swift-frontend -scan-dependencies failed for '{}' ({}): {first_err}",
                req.module_name,
                xcloom_core::process_guard::exit_label(&scan_out.status)
            );
        }
        let scan_stdout = String::from_utf8(scan_out.stdout)
            .context("swift-frontend -scan-dependencies stdout is not UTF-8")?;
        let parsed = parse_scan_dependencies_json(&scan_stdout)?;
        if let Some(ref k) = scan_cache_key {
            super::explicit_scan_cache::store_cached_scan_graph(
                k,
                &scan_stdout,
                &normalizer,
                ctx.cache_dir,
            );
        }
        parsed
    };
    let tc_key = ExplicitModuleToolchainKey {
        xcode_product_build: ctx.tc.xcode_product_build.clone(),
        sdk_build_version: ctx.tc.sdk_build_version.clone(),
        swift_version: ctx.tc.swift_version.clone(),
        clang_version: ctx.tc.clang_version.clone(),
    };
    let cas_keys =
        compute_explicit_module_cas_keys(&graph, &tc_key, &normalizer, Some(ctx.stat_cache))?;

    let waves = partition_topo_waves(&graph);
    let mut mat_by_id: BTreeMap<ExplicitModuleId, PathBuf> = BTreeMap::new();
    let mut orig_to_mat: BTreeMap<String, PathBuf> = BTreeMap::new();

    for wave in &waves {
        let wave_mat_snapshot = mat_by_id.clone();
        let wave_orig_snapshot = orig_to_mat.clone();
        let wave_env = ExplicitWaveNodeEnv {
            req,
            ctx,
            sf_bin,
            graph: &graph,
            cas_explicit_dir: &cas_explicit_dir,
            global_explicit_dir: global_explicit_dir.as_deref(),
            orig_snap: &wave_orig_snapshot,
            mat_snap: &wave_mat_snapshot,
        };
        let results: Vec<Result<(ExplicitModuleId, String, PathBuf)>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(wave.len());
            for id in wave {
                let id = id.clone();
                let node = &graph.nodes[&id];
                let key = cas_keys.keys[&id].as_str();
                let sdk_only = cas_keys.is_sdk_only.get(&id).copied().unwrap_or(false);
                let env_ref = &wave_env;
                handles.push(s.spawn(move || {
                    materialize_or_compile_explicit_module_node(id, node, key, sdk_only, env_ref)
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err(anyhow!("explicit module compile worker panicked")))
                })
                .collect()
        });

        for item in results {
            let (id, orig_path, mat_path) = item?;
            if !orig_path.is_empty() {
                orig_to_mat.insert(orig_path, mat_path.clone());
            }
            mat_by_id.insert(id, mat_path);
        }
    }

    // Optional bridging header precompilation (when the target uses `-import-objc-header`).
    let bridging_pch_path = match graph.main_bridging_header.as_ref() {
        Some(bh) => {
            let bh_env = ExplicitWaveNodeEnv {
                req,
                ctx,
                sf_bin,
                graph: &graph,
                cas_explicit_dir: &cas_explicit_dir,
                global_explicit_dir: global_explicit_dir.as_deref(),
                orig_snap: &orig_to_mat,
                mat_snap: &mat_by_id,
            };
            prepare_explicit_bridging_pch(bh, &bh_env, &tc_key, &normalizer)?
        }
        None => None,
    };

    // Emit explicit Swift module map JSON for the target.
    let smap_entries = build_explicit_swift_module_map_entries(&graph, &mat_by_id);
    let smap_path = req
        .target_explicit_dir
        .join("explicit-swift-module-map.json");
    fs::write(&smap_path, serde_json::to_vec_pretty(&smap_entries)?)?;

    // Assemble target frontend args: disable implicit Swift & Clang modules, pass explicit Swift
    // module map and every Clang PCM + modulemap explicitly.
    let mut frontend_args = vec![
        "-disable-implicit-swift-modules".to_string(),
        "-explicit-swift-module-map-file".to_string(),
        smap_path.display().to_string(),
        "-Xcc".to_string(),
        "-fno-implicit-modules".to_string(),
        "-Xcc".to_string(),
        "-fno-implicit-module-maps".to_string(),
    ];
    for extra in &graph.main_command_line {
        if extra == "-disable-cross-import-overlay-search" {
            frontend_args.push(extra.clone());
        }
    }
    let mut seen_modulemaps: BTreeSet<String> = BTreeSet::new();
    for id in &graph.topo_order {
        if let ExplicitModuleId::Clang(cname) = id {
            if let Some(mat_pcm) = mat_by_id.get(id) {
                frontend_args.push("-Xcc".to_string());
                frontend_args.push(format!("-fmodule-file={cname}={}", mat_pcm.display()));
            }
            if let ExplicitModuleDetails::Clang {
                module_map_path: Some(mm),
                ..
            } = &graph.nodes[id].details
                && seen_modulemaps.insert(mm.clone())
            {
                frontend_args.push("-Xcc".to_string());
                frontend_args.push(format!("-fmodule-map-file={mm}"));
            }
        }
    }

    Ok(PreparedExplicitModules {
        frontend_args,
        bridging_pch_path,
    })
}

/// Record a structured explicit-module fallback for `target_name` (the target's name, which the
/// build report shows, not its Swift module name) and mark `explicit_module_fallback = true`.
pub(in crate::direct_macos) fn record_explicit_module_fallback(
    target_name: &str,
    err: &anyhow::Error,
    counters: &CasCounters,
) {
    counters
        .explicit_module_fallback
        .store(true, Ordering::Relaxed);
    counters.record_fallback(
        target_name,
        crate::perf_audit::DirectFallbackCategory::ExplicitModules,
        format!(
            "explicit module planning failed, compiled with the implicit module cache: {err:#}"
        ),
    );
    if crate::direct_profile_enabled() {
        eprintln!(
            "[direct-explicit-modules] fallback target={} reason={:#}",
            target_name, err
        );
    }
}

#[cfg(test)]
#[path = "../explicit_modules_tests.rs"]
mod tests;
