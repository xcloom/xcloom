//! Native execution of trusted `.xcscheme` `BuildAction` `<PreActions>` and `<PostActions>`
//! (`ShellScriptAction`).
//!
//! Matches Xcode 27.2 behavior:
//! - Only executes on trusted builds (`allow_untrusted_plugins && allow_run_scripts &&
//!   !untrusted_pr && !is_untrusted_pr_env()`). Untrusted builds fail closed before any script runs.
//! - Runs `BuildAction` `<PreActions>` before target planning/compilation (so generated Swift
//!   files, downloaded `.xcframework`s, and local SwiftPM packages exist on disk) and
//!   `<PostActions>` after app bundle assembly & signing (so `$TARGET_BUILD_DIR/$WRAPPER_NAME`
//!   already exists).
//! - Populates Xcode's `<EnvironmentBuildable>` environment variables (`SRCROOT`, `PROJECT_DIR`,
//!   `PROJECT_FILE_PATH`, `WORKSPACE_PATH`, `BUILD_DIR`, `BUILT_PRODUCTS_DIR`, `TARGET_BUILD_DIR`,
//!   `CONFIGURATION`, `ACTION`, `PLATFORM_NAME`, `EFFECTIVE_PLATFORM_NAME`, `SDKROOT`,
//!   `DEVELOPER_DIR`, `TARGET_NAME`, `PRODUCT_NAME`, `EXECUTABLE_NAME`, `WRAPPER_NAME`, etc.).
//! - Runs each script with bounded wall-clock timeout via `process_guard::output_within` and fails
//!   closed on any non-zero exit status.

use super::script_phases::{
    populate_common_xcode_script_env, split_shell_path, CommonXcodeScriptEnvInput,
};
use super::{
    probe_macos_direct_toolchain_with_cache, MacosDirectBuildOptions, MacosDirectToolchain,
};
use crate::pbxproj_build::{display_rel, PbxProject, ResolvedPbxTarget};
use crate::xcscheme::{
    discover_shared_schemes_in_container, parse_xcscheme_xml, read_scheme_file,
    resolve_workspace_scheme, xcodeproj_scheme_file, SchemeExecutionAction,
};
use crate::xcworkspace::parse_xcworkspace_confined;
use crate::{detect_project_kind, LinuxProjectKind};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use xcloom_core::config::ApplePlatform;

const SCHEME_ACTION_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Default)]
pub(in crate::direct_macos) struct BuildSchemeActions {
    pub(in crate::direct_macos) scheme_name: String,
    pub(in crate::direct_macos) pre_actions: Vec<SchemeExecutionAction>,
    pub(in crate::direct_macos) post_actions: Vec<SchemeExecutionAction>,
}

impl BuildSchemeActions {
    pub(in crate::direct_macos) fn is_empty(&self) -> bool {
        self.pre_actions.is_empty() && self.post_actions.is_empty()
    }
}

/// Load `BuildAction` `ShellScriptAction` `<PreActions>` and `<PostActions>` from `scheme_file`.
/// Returns `None` when no scheme file exists, when parsing failed (handled fail-closed by the
/// scheme guard), or when there are no `BuildAction` shell script actions.
pub(in crate::direct_macos) fn load_build_scheme_actions(
    scheme_file: Option<&Path>,
    confine_root: Option<&Path>,
) -> Option<BuildSchemeActions> {
    let file = scheme_file?;
    let raw = read_scheme_file(file, confine_root).ok()?;
    let parsed = parse_xcscheme_xml(&raw);
    if parsed.parse_error.is_some() {
        return None;
    }
    let scheme_name = file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("scheme")
        .to_string();
    let mut pre_actions = Vec::new();
    let mut post_actions = Vec::new();
    for action in parsed.execution_actions {
        if action.owner == "BuildAction"
            && action.action_type == SchemeExecutionAction::SHELL_SCRIPT
            && !action.script_text.trim().is_empty()
        {
            if action.post {
                post_actions.push(action);
            } else {
                pre_actions.push(action);
            }
        }
    }
    let out = BuildSchemeActions {
        scheme_name,
        pre_actions,
        post_actions,
    };
    (!out.is_empty()).then_some(out)
}

/// Fast pre-receipt check: returns `true` when the requested (or workspace auto-discovered)
/// scheme declares `BuildAction` `<PreActions>` or `<PostActions>` (or when the workspace/scheme
/// file exists and cannot be read cleanly), ensuring the top-level direct build receipt fast path
/// never skips side-effecting scheme hooks.
pub(in crate::direct_macos) fn quick_resolve_scheme_has_build_actions(
    opts: &MacosDirectBuildOptions,
) -> bool {
    if opts.scheme_use.is_none() {
        return false;
    }
    let explicit_scheme = opts
        .scheme_or_target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Ok((kind, resolved)) = detect_project_kind(&opts.project_path, opts.project_kind) else {
        return false;
    };
    let (scheme_file, confine_root): (Option<PathBuf>, Option<PathBuf>) = match kind {
        LinuxProjectKind::XcodeProj => {
            let Some(scheme) = explicit_scheme else {
                return false;
            };
            let xp = if resolved.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                resolved.parent().unwrap_or(&resolved).to_path_buf()
            } else {
                resolved
            };
            (
                xcodeproj_scheme_file(&xp, scheme),
                opts.workspace_confine_root.clone(),
            )
        }
        LinuxProjectKind::XcWorkspace => {
            let confine = opts
                .workspace_confine_root
                .clone()
                .or_else(|| {
                    super::super::preflight::resolve_workspace_confine_root(
                        &opts.project_path,
                        &resolved,
                    )
                })
                .unwrap_or_else(|| {
                    resolved
                        .parent()
                        .unwrap_or(&opts.project_path)
                        .to_path_buf()
                });
            let ws_real = fs::canonicalize(&resolved).unwrap_or(resolved);
            let confine_canon = fs::canonicalize(&confine).unwrap_or(confine);
            let Ok(ws) = parse_xcworkspace_confined(&ws_real, &confine_canon) else {
                return true;
            };
            let sf = match explicit_scheme {
                Some(scheme) => resolve_workspace_scheme(&ws, scheme).map(|r| r.scheme_file),
                None => {
                    let ws_rel = display_rel(&ws.workspace_dir, &ws.workspace_root);
                    discover_shared_schemes_in_container(
                        &ws.workspace_root,
                        &["-workspace".to_string(), ws_rel],
                    )
                    .into_iter()
                    .find(|s| {
                        let low = s.to_ascii_lowercase();
                        !low.contains("test")
                            && !low.contains("widget")
                            && !low.contains("watch")
                            && low != "pods"
                            && !low.starts_with("pods-")
                    })
                    .and_then(|s| resolve_workspace_scheme(&ws, &s))
                    .map(|r| r.scheme_file)
                }
            };
            (sf, Some(confine_canon))
        }
        _ => (None, opts.workspace_confine_root.clone()),
    };
    let Some(sf) = scheme_file else {
        return false;
    };
    let confine = confine_root
        .as_deref()
        .or_else(|| sf.parent().and_then(Path::parent).and_then(Path::parent));
    match read_scheme_file(&sf, confine) {
        Ok(raw) => {
            let parsed = parse_xcscheme_xml(&raw);
            parsed.parse_error.is_some()
                || parsed
                    .execution_actions
                    .iter()
                    .any(|a| a.owner == "BuildAction")
        }
        Err(_) => true,
    }
}

pub(in crate::direct_macos) struct SchemeBuildActionEnv<'a> {
    pub(in crate::direct_macos) scheme_name: &'a str,
    pub(in crate::direct_macos) phase_label: &'a str,
    pub(in crate::direct_macos) proj: &'a PbxProject,
    pub(in crate::direct_macos) app_target: &'a ResolvedPbxTarget,
    pub(in crate::direct_macos) resolved_project_path: &'a Path,
    pub(in crate::direct_macos) products_dir: &'a Path,
    pub(in crate::direct_macos) work_dir: &'a Path,
    pub(in crate::direct_macos) configuration: &'a str,
    pub(in crate::direct_macos) is_archive: bool,
    pub(in crate::direct_macos) tc: &'a MacosDirectToolchain,
    pub(in crate::direct_macos) script_env: &'a BTreeMap<String, String>,
    pub(in crate::direct_macos) source_packages_dirs: &'a [PathBuf],
    pub(in crate::direct_macos) trusted: bool,
}

fn wrapper_name_for_target(target: &ResolvedPbxTarget) -> String {
    match target.product_type.as_str() {
        "com.apple.product-type.application"
        | "com.apple.product-type.application.on-demand-install-capable"
        | "com.apple.product-type.application.messages"
        | "com.apple.product-type.application.watchapp2" => format!("{}.app", target.product_name),
        "com.apple.product-type.framework" => format!("{}.framework", target.product_name),
        "com.apple.product-type.bundle" => format!("{}.bundle", target.product_name),
        "com.apple.product-type.bundle.unit-test" | "com.apple.product-type.bundle.ui-testing" => {
            format!("{}.xctest", target.product_name)
        }
        pt if target.is_app_extension() || pt.contains("app-extension") => {
            format!("{}.appex", target.product_name)
        }
        _ => target.product_name.clone(),
    }
}

/// Resolve the target and `(src_root, project_file_path)` for an `<ExecutionAction>`'s optional
/// `<EnvironmentBuildable>`, matching Xcode's "Provide build settings from" selection.
pub(super) fn resolve_action_env_target<'a>(
    action: &SchemeExecutionAction,
    proj: &'a PbxProject,
    app_target: &'a ResolvedPbxTarget,
    resolved_project_path: &Path,
) -> (&'a ResolvedPbxTarget, PathBuf, PathBuf) {
    let matched_target = action
        .environment_buildable
        .as_ref()
        .and_then(|eb| {
            proj.targets
                .iter()
                .find(|t| !eb.blueprint_identifier.is_empty() && t.id == eb.blueprint_identifier)
                .or_else(|| {
                    proj.targets
                        .iter()
                        .find(|t| !eb.blueprint_name.is_empty() && t.name == eb.blueprint_name)
                })
        })
        .unwrap_or(app_target);

    let default_proj_file = proj
        .pbxproj_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolved_project_path.to_path_buf());
    let default_src_root = matched_target
        .build_settings
        .get("SRCROOT")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| proj.source_root.clone());

    if let Some(ref eb) = action.environment_buildable
        && let Some(rel_container) = eb.referenced_container.strip_prefix("container:")
    {
        let rel_trimmed = rel_container.trim();
        if !rel_trimmed.is_empty() {
            let bases = [
                resolved_project_path.parent(),
                Some(proj.source_root.as_path()),
            ];
            for base in bases.into_iter().flatten() {
                let cand = base.join(rel_trimmed);
                if cand.is_dir() {
                    let src = cand
                        .parent()
                        .filter(|p| p.is_dir())
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| default_src_root.clone());
                    return (matched_target, src, cand);
                }
            }
        }
    }

    (matched_target, default_src_root, default_proj_file)
}

/// Build the exact Xcode 27.2 environment map for a single `BuildAction` `<PreActions>` or
/// `<PostActions>` `ShellScriptAction`.
pub(super) fn build_scheme_action_env_map(
    action: &SchemeExecutionAction,
    env: &SchemeBuildActionEnv<'_>,
) -> (BTreeMap<String, String>, PathBuf) {
    let (env_target, env_src_root, env_proj_file) =
        resolve_action_env_target(action, env.proj, env.app_target, env.resolved_project_path);

    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &env_target.build_settings {
        if !k.contains('[') && !k.contains(' ') {
            vars.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in env.script_env {
        if !k.contains('[') && !k.contains(' ') {
            vars.insert(k.clone(), v.clone());
        }
    }
    let wrapper_name = wrapper_name_for_target(env_target);
    let bundle_dir = env.products_dir.join(&wrapper_name);
    let action_val = if env.is_archive { "install" } else { "build" };
    populate_common_xcode_script_env(
        &mut vars,
        &CommonXcodeScriptEnvInput {
            target: env_target,
            target_src_root: &env_src_root,
            project_path: Some(env.resolved_project_path),
            project_file_path: Some(&env_proj_file),
            products_dir: env.products_dir,
            bundle_dir: &bundle_dir,
            bundle_rel_name: &wrapper_name,
            bundle_id: &env_target.bundle_id,
            configuration: env.configuration,
            action_val,
            tc: env.tc,
            source_packages_dirs: env.source_packages_dirs,
            trusted_host_home: env.trusted,
        },
    );
    if !vars.contains_key("PATH") {
        let host_path = std::env::var("PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".to_string()
            });
        vars.insert("PATH".into(), host_path);
    }
    (vars, env_src_root)
}

/// Execute all `BuildAction` `<PreActions>` or `<PostActions>` `ShellScriptAction`s in document
/// order. Fails closed on untrusted builds or any non-zero exit status.
pub(in crate::direct_macos) fn run_trusted_scheme_build_actions(
    actions: &[SchemeExecutionAction],
    env: &SchemeBuildActionEnv<'_>,
) -> Result<usize> {
    if actions.is_empty() {
        return Ok(0);
    }
    if !env.trusted || xcloom_core::config::is_untrusted_pr_env() {
        bail!(
            "refusing to execute scheme '{}' BuildAction {} in untrusted mode",
            env.scheme_name,
            env.phase_label
        );
    }
    let script_dir = env.work_dir.join("scheme-actions");
    fs::create_dir_all(&script_dir)
        .with_context(|| format!("creating {}", script_dir.display()))?;
    fs::create_dir_all(env.products_dir)
        .with_context(|| format!("creating {}", env.products_dir.display()))?;

    let mut executed = 0usize;
    for (idx, action) in actions.iter().enumerate() {
        if action.action_type != SchemeExecutionAction::SHELL_SCRIPT {
            bail!(
                "unsupported scheme '{}' BuildAction {} action type '{}'",
                env.scheme_name,
                env.phase_label,
                action.action_type
            );
        }
        if action.script_text.trim().is_empty() {
            continue;
        }
        let (exported_env, cwd) = build_scheme_action_env_map(action, env);
        let shell = if action.shell_to_invoke.trim().is_empty() {
            "/bin/sh"
        } else {
            action.shell_to_invoke.trim()
        };
        let (shell_prog, shell_extra_args) = split_shell_path(shell, &cwd);
        let title = if action.title.trim().is_empty() {
            "Run Script"
        } else {
            action.title.trim()
        };
        let script_file = script_dir.join(format!(
            "{}-{}-{}.sh",
            env.phase_label.to_ascii_lowercase(),
            idx,
            std::process::id()
        ));
        let _ = fs::remove_file(&script_file);
        xcloom_core::fs_safe::create_new_file_nofollow(
            &script_file,
            action.script_text.as_bytes(),
            0o700,
        )?;

        let mut cmd = Command::new(&shell_prog);
        cmd.args(&shell_extra_args)
            .arg(&script_file)
            .current_dir(&cwd);
        for (k, v) in &exported_env {
            cmd.env(k, v);
        }
        let label = format!(
            "scheme '{}' BuildAction {} '{}' ({})",
            env.scheme_name, env.phase_label, title, shell_prog
        );
        let output_res =
            xcloom_core::process_guard::output_within(cmd, SCHEME_ACTION_TIMEOUT, true, &label);
        let _ = fs::remove_file(&script_file);
        let out = output_res.with_context(|| format!("running {label}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            bail!(
                "{label} failed ({}):\n{}",
                xcloom_core::process_guard::exit_label(&out.status),
                detail
            );
        }
        executed += 1;
    }
    Ok(executed)
}

/// Inputs for [`run_trusted_scheme_pre_actions_for_spm_resolve`].
pub struct SchemePreActionsResolveRequest<'a> {
    pub project_path: &'a Path,
    pub scheme: &'a str,
    pub configuration: &'a str,
    pub platform: ApplePlatform,
    pub developer_dir: Option<&'a Path>,
    pub work_dir: &'a Path,
    pub cache_dir: &'a Path,
    pub extra_build_settings: &'a BTreeMap<String, String>,
    pub script_env: &'a BTreeMap<String, String>,
    pub source_packages_dirs: &'a [PathBuf],
    pub workspace_confine_root: Option<&'a Path>,
    pub trusted: bool,
}

/// Execute trusted `BuildAction` `<PreActions>` `ShellScriptAction`s for `req.scheme` BEFORE
/// `xcodebuild -resolvePackageDependencies` runs so schemes whose `<PreActions>` download or
/// generate local SwiftPM packages referenced by `project.pbxproj` succeed cleanly.
///
/// Always returns `Ok(0)` without running any script when `req.trusted == false`, under
/// `--untrusted-pr`, or when the scheme declares no `BuildAction` `<PreActions>`.
pub fn run_trusted_scheme_pre_actions_for_spm_resolve(
    req: &SchemePreActionsResolveRequest<'_>,
) -> Result<usize> {
    if !req.trusted || xcloom_core::config::is_untrusted_pr_env() {
        return Ok(0);
    }
    let trimmed_scheme = req.scheme.trim();
    if trimmed_scheme.is_empty() {
        return Ok(0);
    }
    let Ok((kind, resolved)) = detect_project_kind(req.project_path, LinuxProjectKind::Auto) else {
        return Ok(0);
    };
    let (scheme_file, confine_root) = match kind {
        LinuxProjectKind::XcodeProj => {
            let xp = if resolved.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                resolved.parent().unwrap_or(&resolved).to_path_buf()
            } else {
                resolved.clone()
            };
            let confine = req
                .workspace_confine_root
                .map(Path::to_path_buf)
                .unwrap_or_else(|| xp.parent().unwrap_or(&xp).to_path_buf());
            (xcodeproj_scheme_file(&xp, trimmed_scheme), confine)
        }
        LinuxProjectKind::XcWorkspace => {
            let confine = req
                .workspace_confine_root
                .map(Path::to_path_buf)
                .or_else(|| {
                    super::super::preflight::resolve_workspace_confine_root(
                        req.project_path,
                        &resolved,
                    )
                })
                .unwrap_or_else(|| resolved.parent().unwrap_or(req.project_path).to_path_buf());
            let ws_real = fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
            let confine_canon = fs::canonicalize(&confine).unwrap_or_else(|_| confine.clone());
            let sf = parse_xcworkspace_confined(&ws_real, &confine_canon)
                .ok()
                .and_then(|ws| resolve_workspace_scheme(&ws, trimmed_scheme))
                .map(|r| r.scheme_file);
            (sf, confine_canon)
        }
        _ => return Ok(0),
    };
    let Some(sa) = load_build_scheme_actions(scheme_file.as_deref(), Some(&confine_root)) else {
        return Ok(0);
    };
    if sa.pre_actions.is_empty() {
        return Ok(0);
    }
    // Enforce the scheme guard fail-closed before executing any pre-action.
    let guard_issues = crate::xcscheme::scheme_file_unsupported_inputs_for_build(
        scheme_file.as_deref(),
        Some(&confine_root),
        crate::xcscheme::SchemeUse::Build,
        true,
    );
    if let Some(first) = guard_issues.first() {
        bail!(
            "scheme '{}' rejected before PreActions: [{}] {}",
            sa.scheme_name,
            first.category,
            first.item
        );
    }
    let tc = probe_macos_direct_toolchain_with_cache(
        req.platform,
        req.developer_dir,
        Some(req.cache_dir),
    )?;
    let parse_proj = |xp_dir: &Path, mc: &Path| {
        PbxProject::parse_xcodeproj_for_platform_confined(
            xp_dir,
            req.configuration,
            req.platform,
            Some(&tc.sdk_version),
            req.extra_build_settings,
            mc,
        )
    };
    let (proj, target_hint) = match kind {
        LinuxProjectKind::XcodeProj => {
            let xp = if resolved.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                resolved.parent().unwrap_or(&resolved).to_path_buf()
            } else {
                resolved.clone()
            };
            let p = crate::pbxproj_build::parse_xcodeproj_with_subprojects_graph(
                &resolved,
                Some(&confine_root),
                &parse_proj,
            )?;
            let hint = crate::xcscheme::resolve_scheme_blueprint_name(
                &xp,
                trimmed_scheme,
                Some(&confine_root),
            )
            .unwrap_or_else(|| trimmed_scheme.to_string());
            (p, Some(hint))
        }
        LinuxProjectKind::XcWorkspace => {
            let ws_real = fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
            let confine_canon =
                fs::canonicalize(&confine_root).unwrap_or_else(|_| confine_root.clone());
            let ws = crate::pbxproj_build::parse_xcworkspace_project_graph(
                &ws_real,
                Some(&confine_canon),
                Some(trimmed_scheme),
                &parse_proj,
            )?;
            (ws.merged_project, ws.effective_target_hint)
        }
        _ => return Ok(0),
    };
    let app_target = proj
        .select_application_target(target_hint.as_deref())
        .or_else(|_| {
            proj.targets
                .first()
                .ok_or_else(|| anyhow::anyhow!("project contains no targets"))
        })?;
    let config_scope = req.platform.products_dir_name(req.configuration);
    let products_dir = req.work_dir.join("Products").join(&config_scope);
    run_trusted_scheme_build_actions(
        &sa.pre_actions,
        &SchemeBuildActionEnv {
            scheme_name: &sa.scheme_name,
            phase_label: "PreActions",
            proj: &proj,
            app_target,
            resolved_project_path: &resolved,
            products_dir: &products_dir,
            work_dir: req.work_dir,
            configuration: req.configuration,
            is_archive: false,
            tc: &tc,
            script_env: req.script_env,
            source_packages_dirs: req.source_packages_dirs,
            trusted: true,
        },
    )
}

#[cfg(test)]
#[path = "scheme_actions_tests.rs"]
mod tests;
