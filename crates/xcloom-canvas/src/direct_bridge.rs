//! Unified bridge connecting `xcloom-canvas` variant worktrees and live hot-patching to the
//! native macOS Direct Build Engine (`xcloom_linux::direct_macos`).
//!
//! - Full variant builds call [`run_direct_macos_build`] (`build_macos_direct`) with a shared
//!   cross-worktree CAS under `<canvas_dir>/direct-cas` so APFS CoW / `git worktree` variants
//!   reuse compiled targets and asset catalogs automatically.
//! - Single-file Swift edits on eligible `.xcodeproj` / `project.yml` repositories call
//!   `build_direct_hot_dylib` against `<node_dir>/direct-build/hot-index.json` for sub-second
//!   multi-module-aware signed `.dylib` patches.
//! - Bare single-file `.swift` snippet repositories (with no valid `.xcodeproj`/`project.yml`)
//!   return [`CanvasDirectEligibility::Ineligible`] and keep the fast standalone `swiftc` path.

use crate::hot_reload::{
    deliver_hot_patch_to_control_port, HotPatchCompileRequest, HotPatchCompileResult,
    StoredLayoutCheck,
};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_core::config::ApplePlatform;
#[cfg(target_os = "macos")]
use xcloom_core::config::XCLoomRepoConfig;
use xcloom_core::diagnostics::{parse_xcode_diagnostics, CompilerDiagnostic};
use xcloom_direct::{
    build_direct_hot_dylib, DirectHotIndex, DirectHotPatchOptions, LinuxProjectKind,
    MacosDirectBuildResult, MacosDirectPhaseTimingsMs,
};
#[cfg(target_os = "macos")]
use xcloom_direct::{
    build_macos_direct, default_global_direct_cas_dir, preflight_direct_macos_eligibility,
    DirectAutoPreflight, MacosDirectBuildOptions,
};
use xcloom_sign::SigningMaterial;

/// Persisted summary of the most recent direct-engine variant build on a `FrameNode`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanvasNodeBuildSummary {
    pub engine: String,
    pub target_name: String,
    pub bundle_id: String,
    pub platform: String,
    pub app_path: PathBuf,
    pub total_seconds: f64,
    pub cas_hits: usize,
    pub cas_misses: usize,
    pub compiled_swift_targets: usize,
    pub cached_swift_targets: usize,
    pub built_at: String,
}

impl CanvasNodeBuildSummary {
    pub fn from_direct_result(res: &MacosDirectBuildResult) -> Self {
        Self {
            engine: res.engine.clone(),
            target_name: res.target_name.clone(),
            bundle_id: res.bundle_id.clone(),
            platform: res.platform.clone(),
            app_path: res.app_path.clone(),
            total_seconds: res.total_seconds,
            cas_hits: res.cas_hits,
            cas_misses: res.cas_misses,
            compiled_swift_targets: res.compiled_swift_targets,
            cached_swift_targets: res.cached_swift_targets,
            built_at: Utc::now().to_rfc3339(),
        }
    }
}

/// Request payload for `POST /api/canvas/nodes/:id/build` (and `/api/nodes/:id/build`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CanvasNodeDirectBuildRequest {
    #[serde(default)]
    pub scheme: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub configuration: Option<String>,
    #[serde(default)]
    pub developer_dir: Option<PathBuf>,
    #[serde(default)]
    pub cloned_source_packages_dirs: Vec<PathBuf>,
}

/// Structured result returned by `POST /api/canvas/nodes/:id/build`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanvasNodeDirectBuildOutcome {
    pub summary: CanvasNodeBuildSummary,
    pub phase_timings_ms: MacosDirectPhaseTimingsMs,
    pub warnings: Vec<String>,
    pub hot_index_path: PathBuf,
}

/// Eligibility verdict for routing a Canvas worktree through `xcloom-linux::direct_macos`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanvasDirectEligibility {
    Eligible {
        project_kind: Option<LinuxProjectKind>,
        hot_index_work_dir: Option<PathBuf>,
        scheme: Option<String>,
        platform: ApplePlatform,
    },
    Ineligible {
        reason: String,
    },
}

/// Shared cross-worktree content-addressed action cache directory inside `.xcloom/canvas/`.
pub fn canvas_direct_cas_dir(canvas_dir: &Path) -> PathBuf {
    canvas_dir.join("direct-cas")
}

/// Per-node direct-build working directory (holds `hot-index.json`, incremental Swift state, and `.app`).
pub fn canvas_node_direct_work_dir(node_artifacts_dir: &Path) -> PathBuf {
    node_artifacts_dir.join("direct-build")
}

/// Parse an optional platform slug (`"ios-simulator"`, `"macos"`, `"ios"`, etc.) into [`ApplePlatform`].
pub fn parse_canvas_build_platform(raw: Option<&str>) -> Result<ApplePlatform> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(ApplePlatform::IosSimulator);
    };
    match s.to_ascii_lowercase().as_str() {
        "ios-simulator" | "iphonesimulator" | "simulator" | "sim" => {
            Ok(ApplePlatform::IosSimulator)
        }
        "ios" | "iphoneos" | "device" => Ok(ApplePlatform::Ios),
        "macos" | "macosx" | "mac" => Ok(ApplePlatform::MacOs),
        "watchos" | "watch" => Ok(ApplePlatform::WatchOs),
        "tvos" | "tv" => Ok(ApplePlatform::TvOs),
        "visionos" | "xros" => Ok(ApplePlatform::VisionOs),
        other => bail!("unsupported canvas build platform '{other}'"),
    }
}

/// Staged direct-engine variant build unit prepared under a brief `CanvasWorkspace` lock so
/// compilation executes outside the workspace lock.
#[derive(Debug, Clone)]
pub struct PreparedDirectNodeBuild {
    pub node_id: String,
    pub worktree_dir: PathBuf,
    pub direct_work_dir: PathBuf,
    pub direct_cas_dir: PathBuf,
    pub scheme: Option<String>,
    pub platform: ApplePlatform,
    pub configuration: String,
    pub developer_dir: Option<PathBuf>,
    pub cloned_source_packages_dirs: Vec<PathBuf>,
}

impl PreparedDirectNodeBuild {
    pub fn execute(&self) -> Result<CanvasNodeDirectBuildOutcome> {
        let res = run_direct_macos_build(
            &self.worktree_dir,
            &self.direct_work_dir,
            &self.direct_cas_dir,
            self.scheme.as_deref(),
            self.platform,
            &self.configuration,
            self.developer_dir.as_deref(),
            &self.cloned_source_packages_dirs,
        )?;
        Ok(CanvasNodeDirectBuildOutcome {
            summary: CanvasNodeBuildSummary::from_direct_result(&res),
            phase_timings_ms: res.phase_timings_ms,
            warnings: res.warnings,
            hot_index_path: self.direct_work_dir.join("hot-index.json"),
        })
    }
}

/// Run the native macOS Direct Build Engine (`xcloom_linux::build_macos_direct`) for a Canvas
/// variant worktree, sharing `direct_cas_dir` across all forked worktrees in the DAG.
#[allow(clippy::too_many_arguments)]
pub fn run_direct_macos_build(
    worktree_dir: &Path,
    direct_work_dir: &Path,
    direct_cas_dir: &Path,
    scheme: Option<&str>,
    platform: ApplePlatform,
    configuration: &str,
    developer_dir: Option<&Path>,
    cloned_source_packages_dirs: &[PathBuf],
) -> Result<MacosDirectBuildResult> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (
            worktree_dir,
            direct_work_dir,
            direct_cas_dir,
            scheme,
            platform,
            configuration,
            developer_dir,
            cloned_source_packages_dirs,
        );
        bail!("native macOS direct build engine requires a macOS host");
    }

    #[cfg(target_os = "macos")]
    {
        if platform == ApplePlatform::Ios {
            bail!(
                "XCLOOM-DIRECT-SIGNING: canvas direct build for physical iphoneos requires explicit device signing credentials via `xcloom build --local --engine direct --platform ios`"
            );
        }
        let repo_cfg = XCLoomRepoConfig::load_optional(worktree_dir).ok().flatten();
        let project_path = repo_cfg
            .as_ref()
            .map(|c| c.project.trim())
            .filter(|p| !p.is_empty())
            .map(|p| worktree_dir.join(p))
            .unwrap_or_else(|| worktree_dir.to_path_buf());
        let effective_scheme = scheme
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                repo_cfg
                    .as_ref()
                    .map(|c| c.scheme.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        let mut opts = MacosDirectBuildOptions::new(project_path, direct_work_dir, direct_cas_dir);
        opts.platform = platform;
        opts.scheme_or_target = effective_scheme;
        opts.configuration = if configuration.trim().is_empty() {
            "Debug".to_string()
        } else {
            configuration.trim().to_string()
        };
        opts.developer_dir = developer_dir.map(Path::to_path_buf);
        opts.global_cache_dir = default_global_direct_cas_dir();
        opts.cloned_source_packages_dirs = cloned_source_packages_dirs.to_vec();
        opts.allow_untrusted_plugins = true;
        opts.allow_run_scripts = true;
        opts.code_sign = true;
        opts.signing_material = SigningMaterial::AdHoc;
        // Canvas builds exist to be edited live: a Debug build carries the `_TX` slots hot
        // patches bind to (the same settings `xcloom dev` and `xcloom hot` build with).
        if opts.configuration.eq_ignore_ascii_case("debug") {
            opts.hot_ready = true;
            for (key, value) in crate::hot_reload::hot_ready_build_settings() {
                opts.extra_build_settings
                    .insert(key.to_string(), value.to_string());
            }
        }

        build_macos_direct(&opts)
    }
}

/// Inspect a candidate `direct-build` directory for a valid `hot-index.json` matching `worktree_dir`.
fn read_matching_hot_index(work_dir: &Path, worktree_dir: &Path) -> Option<DirectHotIndex> {
    let idx_path = work_dir.join("hot-index.json");
    if !idx_path.is_file() {
        return None;
    }
    let idx = xcloom_direct::read_hot_index_json(&idx_path).ok()?;
    let canon_wt = fs::canonicalize(worktree_dir).unwrap_or_else(|_| worktree_dir.to_path_buf());
    let canon_src = fs::canonicalize(&idx.source_root).unwrap_or_else(|_| idx.source_root.clone());
    if canon_src == canon_wt {
        Some(idx)
    } else {
        None
    }
}

/// Locate an existing prior `direct-build` work directory (with `hot-index.json`) for a Canvas node,
/// filtering by `requested_platform` first so a physical-device `ios` `preview --live` index never
/// shadows an `ios-simulator` build for the same repo.
#[cfg(target_os = "macos")]
fn find_existing_hot_index_work_dir_in_dd_roots(
    worktree_dir: &Path,
    node_direct_work_dir: &Path,
    dd_roots: &[PathBuf],
    requested_platform: ApplePlatform,
) -> Option<(PathBuf, DirectHotIndex)> {
    let want_plat = requested_platform.as_str();
    let mut fallback: Option<(PathBuf, DirectHotIndex)> = None;

    if let Some(idx) = read_matching_hot_index(node_direct_work_dir, worktree_dir) {
        if xcloom_direct::hot_index_matches_platform(&idx, want_plat) {
            return Some((node_direct_work_dir.to_path_buf(), idx));
        }
        fallback = Some((node_direct_work_dir.to_path_buf(), idx));
    }

    let canon_wt = fs::canonicalize(worktree_dir).unwrap_or_else(|_| worktree_dir.to_path_buf());
    for dd in dd_roots {
        for dir in xcloom_direct::candidate_direct_work_dirs(dd, true) {
            if let Some(idx) = read_matching_hot_index(&dir, &canon_wt) {
                if xcloom_direct::hot_index_matches_platform(&idx, want_plat) {
                    return Some((dir, idx));
                }
                if fallback.is_none() {
                    fallback = Some((dir, idx));
                }
            }
        }
    }
    fallback
}

/// Locate an existing prior `direct-build` work directory (with `hot-index.json`) for a Canvas node.
/// Checks `<node_dir>/direct-build` first, then explicit `XCLOOM_LOCAL_DERIVED_DATA_DIR` /
/// `XCLOOM_LOCAL_CACHE_DIR` (never touching real `$HOME` under `#[cfg(test)]`).
#[cfg(target_os = "macos")]
fn find_existing_hot_index_work_dir(
    worktree_dir: &Path,
    node_direct_work_dir: &Path,
    requested_platform: ApplePlatform,
) -> Option<(PathBuf, DirectHotIndex)> {
    let canon_wt = fs::canonicalize(worktree_dir).unwrap_or_else(|_| worktree_dir.to_path_buf());
    let repo_id = xcloom_core::config::repo_id_for_dir(&canon_wt);

    let mut dd_roots = Vec::new();
    if let Ok(dd) = std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR") {
        let trimmed = dd.trim();
        if !trimmed.is_empty() {
            dd_roots.push(PathBuf::from(trimmed));
        }
    }
    if let Some(cache) = xcloom_core::cache_root::cache_root_override() {
        dd_roots.push(cache.join("derived-data").join(&repo_id));
    } else if !cfg!(test) {
        dd_roots.push(
            xcloom_core::config::home_dir()
                .join(".cache")
                .join("xcloom")
                .join("derived-data")
                .join(&repo_id),
        );
    }

    find_existing_hot_index_work_dir_in_dd_roots(
        worktree_dir,
        node_direct_work_dir,
        &dd_roots,
        requested_platform,
    )
}

/// Fast, subprocess-free check deciding whether a Canvas node worktree should build and hot-patch
/// through `xcloom-linux::direct_macos` instead of the bare standalone `swiftc` path.
pub fn detect_direct_macos_eligibility(
    worktree_dir: &Path,
    node_direct_work_dir: &Path,
    repo_root: &Path,
    requested_scheme: Option<&str>,
    requested_platform: Option<ApplePlatform>,
) -> CanvasDirectEligibility {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (
            worktree_dir,
            node_direct_work_dir,
            repo_root,
            requested_scheme,
            requested_platform,
        );
        CanvasDirectEligibility::Ineligible {
            reason: "native macOS direct engine is only available on macOS".to_string(),
        }
    }

    #[cfg(target_os = "macos")]
    {
        let repo_cfg = XCLoomRepoConfig::load_optional(worktree_dir)
            .ok()
            .flatten()
            .or_else(|| XCLoomRepoConfig::load_optional(repo_root).ok().flatten());
        let scheme = requested_scheme
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                repo_cfg
                    .as_ref()
                    .map(|c| c.scheme.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
        let platform = requested_platform
            .or_else(|| {
                repo_cfg
                    .as_ref()
                    .and_then(|c| parse_canvas_build_platform(Some(c.platform.as_str())).ok())
            })
            .unwrap_or(ApplePlatform::IosSimulator);

        let existing_index =
            find_existing_hot_index_work_dir(worktree_dir, node_direct_work_dir, platform);
        let preflight = preflight_direct_macos_eligibility(
            worktree_dir,
            repo_cfg.as_ref(),
            scheme.as_deref().unwrap_or(""),
            platform,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        );

        match (existing_index, preflight) {
            (Some((hot_dir, _)), DirectAutoPreflight::Eligible { project_kind }) => {
                CanvasDirectEligibility::Eligible {
                    project_kind: Some(project_kind),
                    hot_index_work_dir: Some(hot_dir),
                    scheme,
                    platform,
                }
            }
            (
                Some((hot_dir, _)),
                DirectAutoPreflight::Fallback { .. }
                | DirectAutoPreflight::NeedsRemoteSpmResolve { .. },
            ) => CanvasDirectEligibility::Eligible {
                project_kind: None,
                hot_index_work_dir: Some(hot_dir),
                scheme,
                platform,
            },
            (_, DirectAutoPreflight::InvalidInput { reason, .. }) => {
                CanvasDirectEligibility::Ineligible { reason }
            }
            (None, DirectAutoPreflight::Eligible { project_kind }) => {
                CanvasDirectEligibility::Eligible {
                    project_kind: Some(project_kind),
                    hot_index_work_dir: None,
                    scheme,
                    platform,
                }
            }
            (None, other) => CanvasDirectEligibility::Ineligible {
                reason: other.fallback_reason().unwrap_or_default(),
            },
        }
    }
}

fn hot_index_contains_file(index: &DirectHotIndex, edited_abs: &Path) -> bool {
    let canon_src =
        fs::canonicalize(&index.source_root).unwrap_or_else(|_| index.source_root.clone());
    let canon_edited = fs::canonicalize(edited_abs).unwrap_or_else(|_| edited_abs.to_path_buf());
    index.targets.iter().any(|entry| {
        entry.swift_files_rel.iter().any(|rel| {
            let p = canon_src.join(rel);
            fs::canonicalize(&p).unwrap_or(p) == canon_edited
        })
    })
}

fn hot_index_has_macos_target(index: &DirectHotIndex) -> bool {
    index
        .targets
        .iter()
        .any(|t| t.platform.eq_ignore_ascii_case("macos"))
}

fn parse_direct_compile_diagnostics(
    err_text: &str,
    swift_file: &Path,
    worktree_dir: &Path,
) -> Vec<CompilerDiagnostic> {
    let mut diagnostics = parse_xcode_diagnostics(err_text, Some(worktree_dir), 30);
    if diagnostics.is_empty() {
        diagnostics.push(CompilerDiagnostic {
            severity: "error".to_string(),
            file: Some(swift_file.to_string_lossy().into_owned()),
            line: None,
            column: None,
            message: err_text
                .trim()
                .lines()
                .next()
                .unwrap_or("direct hot-patch compilation failed")
                .to_string(),
            snippet: None,
        });
    }
    diagnostics
}

/// Attempt to compile a Canvas hot-patch through `xcloom-linux::direct_macos`:
/// - Returns `Ok(None)` when the repository is not direct-engine eligible (bare `.swift` snippet
///   repos like `UxDemo`, custom `extra_swift_flags`, or a macOS `NSHostingView` preview host
///   targeting an iOS Simulator project), allowing the caller to use the standalone `swiftc` path.
/// - Returns `Ok(Some(HotPatchCompileResult))` when handled by `direct_macos` (`build_direct_hot_dylib`
///   and, if needed, an initial `run_direct_macos_build`). Compilation errors are returned
///   non-destructively as `succeeded: false` with structured `CompilerDiagnostic` entries.
#[allow(clippy::too_many_arguments)]
pub fn try_compile_canvas_hot_patch_via_direct(
    req: &HotPatchCompileRequest,
    worktree_dir: &Path,
    repo_root: &Path,
    node_direct_work_dir: &Path,
    direct_cas_dir: &Path,
    layout_check: &StoredLayoutCheck,
    has_macos_preview_host: bool,
) -> Result<Option<HotPatchCompileResult>> {
    if !req.extra_swift_flags.is_empty() {
        return Ok(None);
    }

    let eligibility =
        detect_direct_macos_eligibility(worktree_dir, node_direct_work_dir, repo_root, None, None);

    let (existing_hot_dir, scheme, platform) = match eligibility {
        CanvasDirectEligibility::Eligible {
            hot_index_work_dir,
            scheme,
            platform,
            ..
        } => (hot_index_work_dir, scheme, platform),
        CanvasDirectEligibility::Ineligible { .. } => return Ok(None),
    };

    // Never emit an iphonesimulator .dylib for an active macOS NSHostingView preview host.
    if has_macos_preview_host {
        let macos_ok = platform == ApplePlatform::MacOs
            || existing_hot_dir
                .as_deref()
                .and_then(|d| read_matching_hot_index(d, worktree_dir))
                .is_some_and(|idx| hot_index_has_macos_target(&idx));
        if !macos_ok {
            return Ok(None);
        }
    }

    fs::create_dir_all(&req.output_dir)?;
    let out_dylib = req
        .output_dir
        .join(format!("xcloom_patch_v{}.dylib", req.patch_gen.max(1)));
    let t0 = Instant::now();

    let mut active_work_dir = existing_hot_dir;
    let mut has_covering_index = false;
    if let Some(ref dir) = active_work_dir
        && let Some(idx) = read_matching_hot_index(dir, worktree_dir)
        && hot_index_contains_file(&idx, &req.swift_file)
    {
        has_covering_index = true;
    }

    let rebuild = |reason: &str, effective_layout: &StoredLayoutCheck| -> HotPatchCompileResult {
        let built = run_direct_macos_build(
            worktree_dir,
            node_direct_work_dir,
            direct_cas_dir,
            scheme.as_deref(),
            platform,
            "Debug",
            None,
            &[],
        );
        rebuilt_result(
            built,
            reason,
            req,
            worktree_dir,
            &out_dylib,
            t0,
            effective_layout,
        )
    };

    // Only consult the pre-compile CST fallback when no Direct hot index covers this file yet.
    // When a Direct hot index covers the file, run `build_direct_hot_dylib` first so the real
    // compiler + Mach-O reflection metadata verifier decides `requires_full_rebuild`.
    if !has_covering_index {
        if layout_check.requires_full_rebuild {
            let reason = layout_check
                .reason
                .as_deref()
                .unwrap_or("stored property layout changed");
            return Ok(Some(rebuild(reason, layout_check)));
        }
        let first = rebuild("no hot index for this file yet", layout_check);
        if !first.succeeded {
            return Ok(Some(first));
        }
        active_work_dir = Some(node_direct_work_dir.to_path_buf());
    }

    let work_dir = active_work_dir.context("missing direct-build work_dir after direct build")?;
    let Some(idx) = read_matching_hot_index(&work_dir, worktree_dir) else {
        return Ok(None);
    };
    if !hot_index_contains_file(&idx, &req.swift_file) {
        // File is outside any compiled target in the Xcode project: let standalone swiftc handle it.
        return Ok(None);
    }

    let hot_opts = DirectHotPatchOptions {
        run: Default::default(),
        work_dir,
        file_path: req.swift_file.clone(),
        scheme_or_target: scheme.clone(),
        platform: None,
        out_dylib: Some(out_dylib.clone()),
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    };

    match build_direct_hot_dylib(&hot_opts) {
        // The direct engine's binary ABI verifier (or untestable target guard) says the edit
        // cannot be patched: surface its authoritative verdict in `layout_check` and rebuild.
        Ok(hot_res) if hot_res.requires_full_rebuild => {
            let reason = hot_res
                .rebuild_reason
                .unwrap_or_else(|| "structural Swift change requires full rebuild".to_string());
            let binary_layout_check = StoredLayoutCheck {
                requires_full_rebuild: true,
                reason: Some(reason.clone()),
                ..StoredLayoutCheck::default()
            };
            Ok(Some(rebuild(&reason, &binary_layout_check)))
        }
        Ok(hot_res) => {
            let compile_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let mut diagnostics = Vec::new();
            let delivery = deliver_hot_patch_to_control_port(
                req.control_port,
                &hot_res.dylib_path,
                &req.swift_file,
                &hot_res.module_name,
                &mut diagnostics,
            );
            Ok(Some(HotPatchCompileResult {
                dylib_path: hot_res.dylib_path,
                compile_ms,
                reload_ms: delivery.reload_ms,
                reloaded: delivery.reloaded,
                remote_status: delivery.remote_status,
                succeeded: true,
                diagnostics,
                rebound_symbols: delivery.rebound_symbols,
                rebound_swift: delivery.rebound_swift,
                rebound_objc: delivery.rebound_objc,
                // Authoritative compiler + Mach-O binary ABI check passed: never let a
                // conservative pre-compile CST warning mark an accepted Direct patch as rebuild.
                layout_check: Some(StoredLayoutCheck::default()),
                compile_engine: Some("direct_hot".to_string()),
            }))
        }
        Err(err) => {
            let err_text = format!("{err:#}");
            let diagnostics =
                parse_direct_compile_diagnostics(&err_text, &req.swift_file, worktree_dir);
            Ok(Some(HotPatchCompileResult {
                dylib_path: out_dylib,
                compile_ms: t0.elapsed().as_secs_f64() * 1000.0,
                reload_ms: None,
                reloaded: false,
                remote_status: None,
                succeeded: false,
                diagnostics,
                rebound_symbols: 0,
                rebound_swift: 0,
                rebound_objc: 0,
                layout_check: Some(layout_check.clone()),
                compile_engine: Some("direct_hot".to_string()),
            }))
        }
    }
}

/// The outcome of a hot-ready rebuild a patch could not replace. The new build is not pushed
/// into the running host, which still has the old layout: `reloaded` stays false and
/// `remote_status.relaunch_required` asks the caller to relaunch it from `app_path`.
fn rebuilt_result(
    built: Result<MacosDirectBuildResult>,
    reason: &str,
    req: &HotPatchCompileRequest,
    worktree_dir: &Path,
    out_dylib: &Path,
    t0: Instant,
    layout_check: &StoredLayoutCheck,
) -> HotPatchCompileResult {
    let (succeeded, diagnostics, remote_status) = match built {
        Ok(res) => (
            true,
            vec![CompilerDiagnostic {
                severity: "warning".into(),
                file: Some(req.swift_file.display().to_string()),
                line: None,
                column: None,
                message: format!(
                    "rebuilt instead of hot-patching ({reason}); relaunch the preview host from {} to load it",
                    res.app_path.display()
                ),
                snippet: None,
            }],
            Some(serde_json::json!({
                "relaunch_required": true,
                "app_path": res.app_path,
                "reason": reason,
            })),
        ),
        Err(err) => (
            false,
            parse_direct_compile_diagnostics(&format!("{err:#}"), &req.swift_file, worktree_dir),
            None,
        ),
    };
    // No patch was built: the dylib path stays empty rather than naming a file that does not exist.
    let _ = out_dylib;
    HotPatchCompileResult {
        dylib_path: PathBuf::new(),
        compile_ms: t0.elapsed().as_secs_f64() * 1000.0,
        reload_ms: None,
        reloaded: false,
        remote_status,
        succeeded,
        diagnostics,
        rebound_symbols: 0,
        rebound_swift: 0,
        rebound_objc: 0,
        layout_check: Some(layout_check.clone()),
        compile_engine: Some("direct_build".to_string()),
    }
}

#[cfg(test)]
mod rebuilt_result_tests {
    use super::*;

    fn request() -> HotPatchCompileRequest {
        HotPatchCompileRequest {
            swift_file: PathBuf::from("/wt/App/Card.swift"),
            module_name: "App".into(),
            output_dir: PathBuf::from("/wt/patches"),
            patch_gen: 3,
            sdk_path: None,
            target_triple: None,
            extra_swift_flags: Vec::new(),
            control_port: Some(8790),
        }
    }

    #[test]
    fn a_failed_rebuild_reports_errors_and_names_no_dylib() {
        let res = rebuilt_result(
            Err(anyhow::anyhow!(
                "/wt/App/Card.swift:3:5: error: cannot find 'Txt' in scope"
            )),
            "stored property layout changed",
            &request(),
            Path::new("/wt"),
            Path::new("/wt/patches/xcloom_patch_v3.dylib"),
            Instant::now(),
            &StoredLayoutCheck::default(),
        );
        assert!(!res.succeeded && !res.reloaded && !res.relaunch_required());
        assert!(
            res.dylib_path.as_os_str().is_empty(),
            "no patch file was built"
        );
        assert!(!res.diagnostics.is_empty());
    }

    #[test]
    fn relaunch_required_is_read_from_the_remote_status() {
        let mut res = rebuilt_result(
            Err(anyhow::anyhow!("x")),
            "r",
            &request(),
            Path::new("/wt"),
            Path::new("/wt/p.dylib"),
            Instant::now(),
            &StoredLayoutCheck::default(),
        );
        res.remote_status =
            Some(serde_json::json!({"relaunch_required": true, "app_path": "/b/App.app"}));
        assert!(res.relaunch_required());
        res.remote_status = Some(serde_json::json!({"relaunch_required": false}));
        assert!(!res.relaunch_required());
        res.remote_status = None;
        assert!(!res.relaunch_required());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn canvas_hot_index_discovery_prefers_matching_platform_over_tagged_ios_variant() {
        let td = tempfile::tempdir().unwrap();
        let wt = td.path().join("repo");
        let node_dir = td.path().join("node/direct-build");
        let dd = td.path().join("dd");
        fs::create_dir_all(&wt).unwrap();
        let canon_wt = fs::canonicalize(&wt).unwrap();

        let hot_v = xcloom_direct::BuildVariant::hot_ready_only();
        let tagged_v = xcloom_direct::BuildVariant::preview(true, true);
        let hot_dir = xcloom_direct::direct_build_work_dir(&dd, &hot_v);
        let tagged_dir = xcloom_direct::direct_build_work_dir(&dd, &tagged_v);
        fs::create_dir_all(&hot_dir).unwrap();
        fs::create_dir_all(&tagged_dir).unwrap();

        let write_idx = |dir: &Path, platform: &str, variant: xcloom_direct::BuildVariant| {
            let idx = DirectHotIndex {
                version: 1,
                source_root: canon_wt.clone(),
                default_platform: platform.to_string(),
                variant,
                targets: vec![xcloom_direct::DirectHotTargetEntry {
                    target_name: "Demo".into(),
                    module_name: "Demo".into(),
                    platform: platform.to_string(),
                    hot_ready: variant.hot_ready,
                    ..xcloom_direct::DirectHotTargetEntry::default()
                }],
                ..DirectHotIndex::default()
            };
            fs::write(
                dir.join("hot-index.json"),
                serde_json::to_vec(&idx).unwrap(),
            )
            .unwrap();
        };

        write_idx(&tagged_dir, "ios", tagged_v);
        write_idx(&hot_dir, "ios-simulator", hot_v);

        let (picked_sim, _) = find_existing_hot_index_work_dir_in_dd_roots(
            &wt,
            &node_dir,
            std::slice::from_ref(&dd),
            ApplePlatform::IosSimulator,
        )
        .expect("matching ios-simulator index");
        assert_eq!(picked_sim, hot_dir);

        let (picked_ios, _) = find_existing_hot_index_work_dir_in_dd_roots(
            &wt,
            &node_dir,
            std::slice::from_ref(&dd),
            ApplePlatform::Ios,
        )
        .expect("matching ios index");
        assert_eq!(picked_ios, tagged_dir);
    }
}
