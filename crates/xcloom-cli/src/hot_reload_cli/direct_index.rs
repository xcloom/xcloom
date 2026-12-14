//! Direct Engine `hot-index.json` discovery, Mach-O baseline UUID matching, single-file
//! hot-patch compilation, and `xcloom dev` loopback patch delivery.

use super::loopback::{resolve_loopback_token, send_loopback_reload_with_token};
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_core::config::repo_id_for_dir;
use xcloom_core::diagnostics::{parse_xcode_diagnostics, CompilerDiagnostic};
use xcloom_direct::{build_direct_hot_dylib, DirectHotPatchOptions, DirectHotPatchResult};
use xcloom_sign::SigningMaterial;

/// Extra build settings that make Direct Engine (`extra_settings_enable_hot_ready`) and
/// `xcodebuild` emit `_TX` dynamic replacement slots and `-Wl,-interposable` for both the host
/// target and local SwiftPM packages.
pub(crate) fn hot_ready_extra_xcode_args() -> Vec<String> {
    xcloom_canvas::hot_reload::hot_ready_build_settings()
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect()
}

fn resolve_direct_derived_data_dir(repo_real: &Path) -> PathBuf {
    let repo_id = repo_id_for_dir(repo_real);
    let cache_base = xcloom_core::cache_root::cache_root();
    std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| cache_base.join("derived-data").join(&repo_id))
}

/// Canonical Direct Engine build work directory (`<derived-data>/<repo_id>/direct-build`) for
/// the plain variant. Matches `build_flow::run_cli_hot` and `xcloom_worker::local_pipeline::direct`.
pub(crate) fn resolve_direct_hot_work_dir(repo_real: &Path) -> PathBuf {
    resolve_direct_hot_work_dir_for_variant(repo_real, &xcloom_direct::BuildVariant::plain())
}

/// Variant-scoped Direct Engine build work directory holding `hot-index.json`.
pub(crate) fn resolve_direct_hot_work_dir_for_variant(
    repo_real: &Path,
    variant: &xcloom_direct::BuildVariant,
) -> PathBuf {
    xcloom_direct::direct_build_work_dir(&resolve_direct_derived_data_dir(repo_real), variant)
}

/// Pure `dd_dir`-parameterized hot work directory discovery using canonical variant priority order,
/// optionally preferring an explicit session/caller `BuildVariant` and filtering by target
/// platform so cross-platform variants (e.g. physical-device `ios` `preview --live` vs
/// `ios-simulator` `dev`/`hot`) never shadow each other.
pub(crate) fn resolve_active_direct_hot_work_dir_in_dd_for_platform(
    dd_dir: &Path,
    preferred_variant: Option<&xcloom_direct::BuildVariant>,
    requested_platform: Option<&str>,
) -> PathBuf {
    xcloom_direct::discover_direct_hot_work_dir_for_platform(
        dd_dir,
        preferred_variant,
        requested_platform,
    )
}

/// Pure `dd_dir`-parameterized hot work directory discovery without variant/platform filters.
#[cfg(test)]
pub(crate) fn resolve_active_direct_hot_work_dir_in_dd(dd_dir: &Path) -> PathBuf {
    resolve_active_direct_hot_work_dir_in_dd_for_platform(dd_dir, None, None)
}

/// Deterministic Direct Engine hot work directory lookup for `xcloom dev`, `xcloom hot`, and
/// `xcloom hot --reload`, respecting any explicit caller/session `BuildVariant` and requested
/// platform before falling back across canonical variant order.
pub(crate) fn resolve_active_direct_hot_work_dir_for_platform(
    repo_real: &Path,
    preferred_variant: Option<&xcloom_direct::BuildVariant>,
    requested_platform: Option<&str>,
) -> PathBuf {
    resolve_active_direct_hot_work_dir_in_dd_for_platform(
        &resolve_direct_derived_data_dir(repo_real),
        preferred_variant,
        requested_platform,
    )
}

/// Canonical `LC_UUID` of an `.app` bundle directory or standalone Mach-O executable.
pub(crate) fn resolve_app_or_exec_uuid(
    path: &Path,
) -> Option<xcloom_core::edge_tunnel::patch_chain::BaselineUuid> {
    let identity = if path.is_dir() {
        xcloom_core::macho::resolve_app_code_uuid(path).ok()?
    } else {
        xcloom_core::macho::resolve_executable_code_uuid(path).ok()?
    };
    identity.baseline_uuid().ok()
}

/// Canonical `LC_UUID` of the primary app target in `index` for `platform` (if supplied).
pub(crate) fn hot_index_baseline_uuid_for_platform(
    index: &xcloom_direct::DirectHotIndex,
    platform: Option<&str>,
) -> Option<xcloom_core::edge_tunnel::patch_chain::BaselineUuid> {
    let target = index
        .targets
        .iter()
        .filter(|t| {
            platform
                .is_none_or(|p| t.platform.is_empty() || t.platform.eq_ignore_ascii_case(p.trim()))
        })
        .find(|t| {
            !t.is_appex
                && !t.is_local_spm
                && (!t.app_bundle_path.as_os_str().is_empty()
                    || !t.executable_path.as_os_str().is_empty())
        })?;
    let identity = if !target.app_bundle_path.as_os_str().is_empty() {
        match xcloom_core::macho::resolve_app_code_uuid(&target.app_bundle_path) {
            Ok(id) => id,
            Err(err)
                if matches!(
                    err.downcast_ref::<xcloom_core::macho::CodeIdentityError>(),
                    Some(xcloom_core::macho::CodeIdentityError::MissingInfoPlist(_))
                ) && !target.executable_path.as_os_str().is_empty() =>
            {
                xcloom_core::macho::resolve_executable_code_uuid(&target.executable_path).ok()?
            }
            Err(_) => return None,
        }
    } else if !target.executable_path.as_os_str().is_empty() {
        xcloom_core::macho::resolve_executable_code_uuid(&target.executable_path).ok()?
    } else {
        return None;
    };
    identity.baseline_uuid().ok()
}

/// Returns `true` when `swift_file` is either directly indexed in a platform-matching target of
/// `index` or is a newly created `.swift` file under one of that target's source directories.
pub(crate) fn hot_index_covers_swift_file(
    index: &xcloom_direct::DirectHotIndex,
    swift_file: &Path,
    platform: Option<&str>,
) -> bool {
    let canon_src =
        fs::canonicalize(&index.source_root).unwrap_or_else(|_| index.source_root.clone());
    let canon_edited = fs::canonicalize(swift_file).unwrap_or_else(|_| swift_file.to_path_buf());
    let edited_parent = canon_edited.parent();
    index
        .targets
        .iter()
        .filter(|entry| {
            platform.is_none_or(|p| {
                entry.platform.is_empty() || entry.platform.eq_ignore_ascii_case(p.trim())
            })
        })
        .any(|entry| {
            let direct_hit = entry.swift_files_rel.iter().any(|rel| {
                let p = canon_src.join(rel);
                fs::canonicalize(&p).unwrap_or(p) == canon_edited
            });
            if direct_hit {
                return true;
            }
            if !canon_edited.starts_with(&canon_src) {
                return false;
            }
            let Some(parent) = edited_parent else {
                return false;
            };
            entry.target_source_dirs.iter().any(|dir| {
                let abs_dir = if dir.is_absolute() {
                    dir.clone()
                } else {
                    canon_src.join(dir)
                };
                let canon_dir = fs::canonicalize(&abs_dir).unwrap_or(abs_dir);
                parent.starts_with(&canon_dir)
            }) || entry.swift_files_rel.iter().any(|rel| {
                let p = canon_src.join(rel);
                let cp = fs::canonicalize(&p).unwrap_or(p);
                cp.parent() == Some(parent)
            })
        })
}

/// Inputs for [`try_compile_via_direct_hot_index`].
pub(crate) struct DirectHotIndexCompileRequest<'a> {
    pub(crate) repo_real: &'a Path,
    pub(crate) swift_file: &'a Path,
    pub(crate) scheme: &'a str,
    pub(crate) platform: &'a str,
    pub(crate) team_id: &'a str,
    pub(crate) signing_material: SigningMaterial,
    pub(crate) preferred_variant: Option<&'a xcloom_direct::BuildVariant>,
    /// Confirmed `LC_UUID` of the currently running host binary, when known. When supplied and
    /// different from the `hot-index.json` baseline app UUID, Direct binary-first compilation is
    /// skipped (`None`) so a patch compiled against a different build cannot be pushed into a
    /// stale host process.
    pub(crate) expected_host_uuid: Option<&'a xcloom_core::edge_tunnel::patch_chain::BaselineUuid>,
}

/// Compile a changed Swift file via Direct Engine's `hot-index.json` when present, covering
/// `swift_file`, and matching `expected_host_uuid` (when supplied).
/// Returns `None` when `hot-index.json` is absent, does not cover `swift_file`, or does not
/// match the running host's baseline `LC_UUID`, so callers fall back cleanly to CST routing.
pub(crate) fn try_compile_via_direct_hot_index(
    req: DirectHotIndexCompileRequest<'_>,
) -> Option<Result<DirectHotPatchResult>> {
    let req_plat = (!req.platform.trim().is_empty()).then(|| req.platform.trim());
    let work_dir = resolve_active_direct_hot_work_dir_for_platform(
        req.repo_real,
        req.preferred_variant,
        req_plat,
    );
    try_compile_via_direct_hot_index_in_work_dir(&work_dir, req)
}

pub(crate) fn try_compile_via_direct_hot_index_in_work_dir(
    work_dir: &Path,
    req: DirectHotIndexCompileRequest<'_>,
) -> Option<Result<DirectHotPatchResult>> {
    let req_plat = (!req.platform.trim().is_empty()).then(|| req.platform.trim());
    let index_path = work_dir.join("hot-index.json");
    if !index_path.is_file() {
        return None;
    }
    let index = xcloom_direct::read_hot_index_json(&index_path).ok()?;
    if !hot_index_covers_swift_file(&index, req.swift_file, req_plat) {
        return None;
    }
    if let Some(expected_uuid) = req.expected_host_uuid {
        let index_uuid = hot_index_baseline_uuid_for_platform(&index, req_plat);
        if index_uuid.as_ref() != Some(expected_uuid) {
            return None;
        }
    }
    let res = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.to_path_buf(),
        file_path: req.swift_file.to_path_buf(),
        scheme_or_target: (!req.scheme.trim().is_empty()).then(|| req.scheme.trim().to_string()),
        platform: req_plat.map(str::to_string),
        out_dylib: None,
        developer_dir: None,
        team_id: req.team_id.to_string(),
        signing_material: req.signing_material,
    });
    Some(res)
}

/// Result of one `xcloom dev` single-file hot-patch via Direct Engine `hot-index.json`.
#[derive(Default)]
pub(crate) struct DevDirectHotPatchOutcome {
    pub(crate) succeeded: bool,
    pub(crate) compile_ms: f64,
    pub(crate) reloaded: bool,
    pub(crate) rebound_swift: usize,
    pub(crate) rebound_objc: usize,
    pub(crate) dylib_path: Option<PathBuf>,
    pub(crate) diagnostics: Vec<CompilerDiagnostic>,
}

fn error_diag(file: Option<&Path>, message: String) -> CompilerDiagnostic {
    CompilerDiagnostic {
        severity: "error".into(),
        file: file.map(|p| p.display().to_string()),
        line: None,
        column: None,
        message,
        snippet: None,
    }
}

/// Deliver a patch compiled by [`try_compile_via_direct_hot_index`] to `libXCLoomHotAgent.dylib`
/// on `hot_port`. `xcloom dev` routes a `requires_full_rebuild` result to its rebuild before
/// calling this; one that still arrives is reported as not applied.
pub(crate) fn deliver_dev_direct_hot_patch(
    repo_real: &Path,
    swift_file: &Path,
    new_src: &str,
    hot_port: u16,
    direct_res: Result<DirectHotPatchResult>,
    t0: Instant,
) -> DevDirectHotPatchOutcome {
    match direct_res {
        Ok(dr) if !dr.requires_full_rebuild => {
            let mut diags = Vec::new();
            let tok = resolve_loopback_token(hot_port, Some(repo_real), None);
            match send_loopback_reload_with_token(hot_port, &dr.dylib_path, tok.as_deref()) {
                Ok(rec) if rec.ok => {
                    if let Some(w) = xcloom_canvas::check_zero_rebound_warning(
                        Some(swift_file),
                        new_src,
                        &dr.module_name,
                        rec.rebound_symbols,
                    ) {
                        diags.push(w);
                    }
                    DevDirectHotPatchOutcome {
                        succeeded: true,
                        compile_ms: dr.total_ms as f64,
                        reloaded: true,
                        rebound_swift: rec.rebound_swift,
                        rebound_objc: rec.rebound_objc,
                        dylib_path: Some(dr.dylib_path),
                        diagnostics: diags,
                    }
                }
                Ok(rec) => {
                    diags.push(error_diag(
                        Some(swift_file),
                        rec.error
                            .unwrap_or_else(|| "hot agent rejected reload".to_string()),
                    ));
                    DevDirectHotPatchOutcome {
                        compile_ms: dr.total_ms as f64,
                        dylib_path: Some(dr.dylib_path),
                        diagnostics: diags,
                        ..Default::default()
                    }
                }
                Err(err) => unconfirmed_reload_outcome(
                    swift_file,
                    hot_port,
                    &err,
                    dr.total_ms as f64,
                    dr.dylib_path,
                    diags,
                ),
            }
        }
        Ok(dr) => DevDirectHotPatchOutcome {
            compile_ms: dr.total_ms as f64,
            diagnostics: vec![error_diag(
                Some(swift_file),
                dr.rebuild_reason
                    .unwrap_or_else(|| "structural Swift change requires full rebuild".to_string()),
            )],
            ..Default::default()
        },
        Err(err) => {
            let err_str = format!("{err:#}");
            let mut diags = parse_xcode_diagnostics(&err_str, Some(repo_real), 25);
            if diags.is_empty() {
                diags.push(error_diag(Some(swift_file), err_str));
            }
            DevDirectHotPatchOutcome {
                compile_ms: t0.elapsed().as_secs_f64() * 1000.0,
                diagnostics: diags,
                ..Default::default()
            }
        }
    }
}

/// A patch that compiled but whose reload the agent never confirmed is a failure: the running
/// app still has the old code.
pub(crate) fn unconfirmed_reload_outcome(
    swift_file: &Path,
    hot_port: u16,
    err: &anyhow::Error,
    compile_ms: f64,
    dylib_path: PathBuf,
    mut diags: Vec<CompilerDiagnostic>,
) -> DevDirectHotPatchOutcome {
    diags.push(error_diag(
        Some(swift_file),
        format!(
            "hot-patch compiled, but XCLoomHotAgent on 127.0.0.1:{hot_port} did not confirm reload: {err:#}"
        ),
    ));
    DevDirectHotPatchOutcome {
        compile_ms,
        dylib_path: Some(dylib_path),
        diagnostics: diags,
        ..Default::default()
    }
}
