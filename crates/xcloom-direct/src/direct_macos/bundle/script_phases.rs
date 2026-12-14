//! Execution of trusted `PBXShellScriptBuildPhase` entries with stamp and memo reuse.

use super::{
    build_script_memo_root_delta, dir_tree_content_digest_excluding, discover_invoked_repo_scripts,
    ensure_script_xcrun_shim, execute_native_cocoapods_script_phase,
    git_worktree_state_and_fingerprint, hash_path_for_script_stamp,
    is_standard_cocoapods_script_phase, read_xcfilelist_paths, replay_script_memo_root_delta,
    resolve_script_path, script_memo_enabled, script_text_is_memoizable, snapshot_dir_tree,
    write_resolved_xcfilelist, CachedScriptStamp, DirectAlwaysRunScriptPhase, DirectBuildCtx,
    MacosDirectToolchain, ScriptMemoEntry, ScriptMemoRootDelta, ScriptPhaseEnv, ScriptRunSummary,
};
use crate::direct_profile_enabled;
use crate::pbxproj_build::{
    finish_checked_output, substitute_build_variables, PbxScriptStage, PbxShellScriptPhase,
    ResolvedPbxTarget,
};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use xcloom_core::config::ApplePlatform;

static SOURCE_PACKAGES_LINK_SEQ: AtomicU64 = AtomicU64::new(0);

fn is_macos_contents_bundle(
    platform: ApplePlatform,
    bundle_rel_name: &str,
    product_type: &str,
) -> bool {
    platform == ApplePlatform::MacOs
        && !bundle_rel_name.is_empty()
        && matches!(
            product_type,
            "com.apple.product-type.application"
                | "com.apple.product-type.application.on-demand-install-capable"
                | "com.apple.product-type.application.messages"
                | "com.apple.product-type.app-extension"
                | "com.apple.product-type.app-extension.messages-sticker-pack"
                | "com.apple.product-type.extensionkit-extension"
                | "com.apple.product-type.xpc-service"
                | "com.apple.product-type.bundle"
                | "com.apple.product-type.bundle.unit-test"
                | "com.apple.product-type.bundle.ui-testing"
        )
}

/// Inputs for populating the shared Xcode script environment variables common to both
/// `PBXShellScriptBuildPhase` and scheme `BuildAction` `<PreActions>`/`<PostActions>`.
pub(super) struct CommonXcodeScriptEnvInput<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) target_src_root: &'a Path,
    pub(super) project_path: Option<&'a Path>,
    pub(super) project_file_path: Option<&'a Path>,
    pub(super) products_dir: &'a Path,
    pub(super) bundle_dir: &'a Path,
    pub(super) bundle_rel_name: &'a str,
    pub(super) bundle_id: &'a str,
    pub(super) configuration: &'a str,
    pub(super) action_val: &'a str,
    pub(super) tc: &'a MacosDirectToolchain,
    pub(super) source_packages_dirs: &'a [PathBuf],
    pub(super) trusted_host_home: bool,
}

/// Populate the canonical Xcode build-environment variables shared by `PBXShellScriptBuildPhase`
/// and scheme `BuildAction` `<PreActions>`/`<PostActions>` (`SRCROOT`, `PROJECT_DIR`,
/// `WORKSPACE_PATH`/`WORKSPACE_DIR`, DerivedData-compatible `BUILD_DIR`, `BUILT_PRODUCTS_DIR`,
/// `DWARF_DSYM_*`, bundle folder paths, `SDKROOT`, `DEVELOPER_DIR`, and target identifiers).
pub(super) fn populate_common_xcode_script_env(
    vars: &mut BTreeMap<String, String>,
    inp: &CommonXcodeScriptEnvInput<'_>,
) {
    let target = inp.target;
    let tc = inp.tc;
    let bundle_rel_name = inp.bundle_rel_name;
    let plat_name = tc.sdk_target().sdk_platform_name();
    let effective_plat_name = if tc.platform == ApplePlatform::MacOs {
        String::new()
    } else {
        format!("-{plat_name}")
    };
    let exec_base_name = target
        .build_settings
        .get("EXECUTABLE_NAME")
        .map(|v| substitute_build_variables(v, &target.build_settings))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| match target.product_type.as_str() {
            "com.apple.product-type.library.static" => format!("lib{}.a", target.product_name),
            "com.apple.product-type.library.dynamic" => format!("lib{}.dylib", target.product_name),
            _ => target.product_name.clone(),
        });
    let is_macos_bundle =
        is_macos_contents_bundle(tc.platform, bundle_rel_name, &target.product_type);
    let (
        contents_folder_path,
        executable_folder_path,
        executable_path,
        unlocalized_resources_path,
        infoplist_path,
        frameworks_folder_path,
        shared_frameworks_folder_path,
        plugins_folder_path,
        extensions_folder_path,
        public_headers_folder_path,
        private_headers_folder_path,
    ) = if bundle_rel_name.is_empty() {
        (
            String::new(),
            String::new(),
            exec_base_name.clone(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        )
    } else if is_macos_bundle {
        (
            format!("{bundle_rel_name}/Contents"),
            format!("{bundle_rel_name}/Contents/MacOS"),
            format!("{bundle_rel_name}/Contents/MacOS/{exec_base_name}"),
            format!("{bundle_rel_name}/Contents/Resources"),
            format!("{bundle_rel_name}/Contents/Info.plist"),
            format!("{bundle_rel_name}/Contents/Frameworks"),
            format!("{bundle_rel_name}/Contents/SharedFrameworks"),
            format!("{bundle_rel_name}/Contents/PlugIns"),
            format!("{bundle_rel_name}/Contents/Extensions"),
            format!("{bundle_rel_name}/Contents/Headers"),
            format!("{bundle_rel_name}/Contents/PrivateHeaders"),
        )
    } else {
        (
            bundle_rel_name.to_string(),
            bundle_rel_name.to_string(),
            format!("{bundle_rel_name}/{exec_base_name}"),
            bundle_rel_name.to_string(),
            format!("{bundle_rel_name}/Info.plist"),
            format!("{bundle_rel_name}/Frameworks"),
            format!("{bundle_rel_name}/SharedFrameworks"),
            format!("{bundle_rel_name}/PlugIns"),
            format!("{bundle_rel_name}/Extensions"),
            format!("{bundle_rel_name}/Headers"),
            format!("{bundle_rel_name}/PrivateHeaders"),
        )
    };

    inject_trusted_host_home(
        vars,
        inp.trusted_host_home,
        std::env::var("HOME").ok().as_deref(),
    );
    vars.insert("SRCROOT".into(), inp.target_src_root.display().to_string());
    vars.insert(
        "SOURCE_ROOT".into(),
        inp.target_src_root.display().to_string(),
    );
    vars.insert(
        "PROJECT_DIR".into(),
        inp.target_src_root.display().to_string(),
    );
    if let Some(pfp) = inp.project_file_path {
        vars.insert("PROJECT_FILE_PATH".into(), pfp.display().to_string());
    }
    if !vars.contains_key("WORKSPACE_PATH") || !vars.contains_key("WORKSPACE_DIR") {
        let pfp_str = inp
            .project_file_path
            .map(|p| p.display().to_string())
            .or_else(|| vars.get("PROJECT_FILE_PATH").cloned());
        let (ws_path, ws_dir) = derive_workspace_env(
            inp.project_path,
            vars.get("WORKSPACE_PATH").map(String::as_str),
            pfp_str.as_deref(),
        );
        if let Some(ws) = ws_path {
            vars.entry("WORKSPACE_PATH".into())
                .or_insert_with(|| ws.display().to_string());
        }
        if let Some(wd) = ws_dir {
            vars.entry("WORKSPACE_DIR".into())
                .or_insert_with(|| wd.display().to_string());
        }
    }
    let build_dir = ensure_xcode_derived_build_dir(inp.products_dir, inp.source_packages_dirs);
    vars.insert("BUILD_DIR".into(), build_dir.display().to_string());
    let dsym_file_name = if !bundle_rel_name.is_empty() {
        format!("{bundle_rel_name}.dSYM")
    } else {
        format!("{exec_base_name}.dSYM")
    };
    vars.insert(
        "DWARF_DSYM_FOLDER_PATH".into(),
        inp.products_dir.display().to_string(),
    );
    vars.insert("DWARF_DSYM_FILE_NAME".into(), dsym_file_name);
    vars.insert(
        "BUILT_PRODUCTS_DIR".into(),
        inp.products_dir.display().to_string(),
    );
    vars.insert(
        "TARGET_BUILD_DIR".into(),
        inp.products_dir.display().to_string(),
    );
    vars.insert(
        "CONFIGURATION_BUILD_DIR".into(),
        inp.products_dir.display().to_string(),
    );
    vars.insert(
        "CODESIGNING_FOLDER_PATH".into(),
        inp.bundle_dir.display().to_string(),
    );
    vars.insert("CONTENTS_FOLDER_PATH".into(), contents_folder_path);
    vars.insert("WRAPPER_NAME".into(), bundle_rel_name.to_string());
    vars.insert(
        "FULL_PRODUCT_NAME".into(),
        if bundle_rel_name.is_empty() {
            exec_base_name.clone()
        } else {
            bundle_rel_name.to_string()
        },
    );
    vars.insert("EXECUTABLE_NAME".into(), exec_base_name);
    vars.insert("EXECUTABLE_FOLDER_PATH".into(), executable_folder_path);
    vars.insert("EXECUTABLE_PATH".into(), executable_path);
    vars.insert(
        "UNLOCALIZED_RESOURCES_FOLDER_PATH".into(),
        unlocalized_resources_path,
    );
    vars.insert("INFOPLIST_PATH".into(), infoplist_path);
    vars.insert("FRAMEWORKS_FOLDER_PATH".into(), frameworks_folder_path);
    vars.insert(
        "SHARED_FRAMEWORKS_FOLDER_PATH".into(),
        shared_frameworks_folder_path,
    );
    vars.insert("PLUGINS_FOLDER_PATH".into(), plugins_folder_path);
    vars.insert("EXTENSIONS_FOLDER_PATH".into(), extensions_folder_path);
    vars.insert(
        "PUBLIC_HEADERS_FOLDER_PATH".into(),
        public_headers_folder_path,
    );
    vars.insert(
        "PRIVATE_HEADERS_FOLDER_PATH".into(),
        private_headers_folder_path,
    );
    vars.insert("CONFIGURATION".into(), inp.configuration.to_string());
    vars.insert("PLATFORM_NAME".into(), plat_name.to_string());
    vars.insert("EFFECTIVE_PLATFORM_NAME".into(), effective_plat_name);
    vars.insert("SDKROOT".into(), tc.sdk_path.display().to_string());
    vars.insert("TARGET_NAME".into(), target.name.clone());
    vars.insert("TARGETNAME".into(), target.name.clone());
    vars.insert("PRODUCT_NAME".into(), target.product_name.clone());
    vars.insert("PRODUCT_MODULE_NAME".into(), target.module_name.clone());
    vars.insert(
        "PRODUCT_BUNDLE_IDENTIFIER".into(),
        inp.bundle_id.to_string(),
    );
    vars.insert("ACTION".into(), inp.action_val.to_string());
    vars.insert(
        "DEVELOPER_DIR".into(),
        tc.developer_dir.display().to_string(),
    );
}

/// Split a `PBXShellScriptBuildPhase` `shellPath` into `(program, extra_args)`.
///
/// Xcode allows shell paths that carry flags (for example `"/bin/sh -e"`). When `shell` is an
/// existing absolute file path, or a relative path containing `'/'` that exists under `cwd`
/// (matching the subprocess working directory), it is invoked verbatim so paths containing spaces
/// are preserved while bare names such as `"sh"`/`"bash"` keep `PATH` lookup; otherwise
/// shell-word splitting separates the executable from its leading flags.
pub(super) fn split_shell_path(shell: &str, cwd: &Path) -> (String, Vec<String>) {
    let trimmed = shell.trim();
    if trimmed.is_empty() {
        return ("/bin/sh".to_string(), Vec::new());
    }
    let raw_path = Path::new(trimmed);
    if raw_path.is_absolute() {
        if raw_path.is_file() {
            return (trimmed.to_string(), Vec::new());
        }
    } else if trimmed.contains('/') {
        let joined = cwd.join(raw_path);
        if joined.is_file() {
            return (joined.display().to_string(), Vec::new());
        }
    }
    let mut parts = crate::pbxproj_build::split_shell_words(trimmed);
    if parts.is_empty() {
        ("/bin/sh".to_string(), Vec::new())
    } else {
        let prog = parts.remove(0);
        (prog, parts)
    }
}

fn normalize_container_path(p: &Path) -> &Path {
    if p.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj")
        && let Some(parent) = p.parent()
        && parent.extension().and_then(|s| s.to_str()) == Some("xcodeproj")
    {
        return parent;
    }
    if p.file_name().and_then(|s| s.to_str()) == Some("contents.xcworkspacedata")
        && let Some(parent) = p.parent()
        && parent.extension().and_then(|s| s.to_str()) == Some("xcworkspace")
    {
        return parent;
    }
    p
}

/// Derive Xcode's `WORKSPACE_PATH` and `WORKSPACE_DIR` defaults when absent from `build_settings`.
///
/// Uses only resolved build-container paths (never directory-scanning `source_root`) and
/// unwraps `.../Demo.xcodeproj/project.pbxproj` / `.../Demo.xcworkspace/contents.xcworkspacedata`
/// to their enclosing bundle paths:
/// 1. If `WORKSPACE_PATH` is already set, derives `WORKSPACE_DIR` from its parent directory.
/// 2. If `project_or_workspace_path` is a `.xcworkspace`, yields `(<ws>, <ws.parent>)`.
/// 3. If `project_or_workspace_path` is a `.xcodeproj` (or falls back to `PROJECT_FILE_PATH`),
///    yields `(<proj>/project.xcworkspace, <proj>)`, matching `xcodebuild`.
pub(super) fn derive_workspace_env(
    project_or_workspace_path: Option<&Path>,
    existing_workspace_path: Option<&str>,
    project_file_path: Option<&str>,
) -> (Option<PathBuf>, Option<PathBuf>) {
    if let Some(wp) = existing_workspace_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let ws = normalize_container_path(Path::new(wp)).to_path_buf();
        let dir = ws
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf);
        return (Some(ws), dir);
    }
    if let Some(p) = project_or_workspace_path.map(normalize_container_path) {
        let ext = p.extension().and_then(|s| s.to_str());
        if ext == Some("xcworkspace") {
            let dir = p
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map(Path::to_path_buf);
            return (Some(p.to_path_buf()), dir);
        }
        if ext == Some("xcodeproj") {
            return (Some(p.join("project.xcworkspace")), Some(p.to_path_buf()));
        }
    }
    if let Some(pfp) = project_file_path.map(str::trim).filter(|s| !s.is_empty()) {
        let xp = normalize_container_path(Path::new(pfp)).to_path_buf();
        return (Some(xp.join("project.xcworkspace")), Some(xp));
    }
    (None, None)
}

/// Inject host `HOME` into `base_vars` only for trusted, unsandboxed script phase execution
/// (and only when neither project build settings nor `script_env` already set `HOME`). Under
/// untrusted or sandboxed builds this stays fail-closed so `${HOME}` is never populated from
/// the host environment.
pub(super) fn inject_trusted_host_home(
    base_vars: &mut BTreeMap<String, String>,
    trusted: bool,
    host_home: Option<&str>,
) {
    if !trusted || base_vars.contains_key("HOME") {
        return;
    }
    if let Some(home) = host_home.map(str::trim).filter(|s| s.starts_with('/')) {
        base_vars.insert("HOME".into(), home.to_string());
    }
}

/// Materialize an Xcode DerivedData-compatible `<work_root>/Build/Products` symlink pointing at
/// `<work_root>/Products` (and `<work_root>/SourcePackages` pointing at the active SwiftPM
/// `SourcePackages` directory when available), returning `BUILD_DIR`.
///
/// This satisfies both `$(BUILD_DIR)/...` output paths and Firebase/SPM run-script idioms such as
/// `${BUILD_DIR%/Build/*}/SourcePackages/checkouts/...` that strip the trailing `/Build/*` suffix
/// to locate sibling `SourcePackages`.
pub(super) fn ensure_xcode_derived_build_dir(
    products_dir: &Path,
    source_packages_dirs: &[PathBuf],
) -> PathBuf {
    let products_parent = products_dir.parent().unwrap_or(products_dir);
    let Some(work_root) = products_parent.parent() else {
        return products_parent.to_path_buf();
    };
    if products_parent.file_name().and_then(|s| s.to_str()) != Some("Products")
        || work_root.file_name().and_then(|s| s.to_str()) == Some("Build")
    {
        return products_parent.to_path_buf();
    }
    #[cfg(unix)]
    {
        let _ = fs::create_dir_all(products_parent);
        let build_dir_parent = work_root.join("Build");
        let build_products = build_dir_parent.join("Products");
        if fs::create_dir_all(&build_dir_parent).is_ok() {
            if fs::symlink_metadata(&build_products).is_err() {
                let _ = std::os::unix::fs::symlink(Path::new("../Products"), &build_products);
            }
            if let Some(sp_dir) = source_packages_dirs
                .iter()
                .find(|d| d.join("checkouts").is_dir() || d.join("artifacts").is_dir())
                .or_else(|| source_packages_dirs.iter().find(|d| d.is_dir()))
            {
                let link_path = work_root.join("SourcePackages");
                let needs_link = match fs::symlink_metadata(&link_path) {
                    Err(_) => true,
                    Ok(meta) if meta.file_type().is_symlink() => {
                        fs::read_link(&link_path).ok().as_deref() != Some(sp_dir.as_path())
                    }
                    Ok(_) => false,
                };
                if needs_link {
                    let seq = SOURCE_PACKAGES_LINK_SEQ.fetch_add(1, Ordering::Relaxed);
                    let tmp_link = work_root.join(format!(
                        ".SourcePackages.tmp.{}.{}",
                        std::process::id(),
                        seq
                    ));
                    let _ = fs::remove_file(&tmp_link);
                    if std::os::unix::fs::symlink(sp_dir, &tmp_link).is_ok()
                        && fs::rename(&tmp_link, &link_path).is_err()
                    {
                        let _ = fs::remove_file(&tmp_link);
                    }
                }
            }
            if build_products.is_dir() {
                return build_products;
            }
        }
    }
    products_parent.to_path_buf()
}

pub(in crate::direct_macos) fn run_trusted_shell_script_phases(
    phases: &[PbxShellScriptPhase],
    stage_filter: PbxScriptStage,
    env: &ScriptPhaseEnv<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<ScriptRunSummary> {
    let ScriptPhaseEnv {
        target,
        source_root,
        project_path,
        target_work_dir,
        products_dir,
        bundle_dir,
        bundle_rel_name,
        bundle_id,
        configuration,
        is_archive,
        tc,
        script_env,
    } = *env;
    let mut summary = ScriptRunSummary::default();
    if !phases.iter().any(|p| p.stage == stage_filter) {
        return Ok(summary);
    }

    let derived_file_dir = target_work_dir.join("derived");
    let target_temp_dir = target_work_dir.join("tmp");
    let object_file_dir = target_work_dir.join("objs");
    let script_cache_dir = target_work_dir.join("script-cache");
    fs::create_dir_all(&derived_file_dir)?;
    fs::create_dir_all(&target_temp_dir)?;
    fs::create_dir_all(&object_file_dir)?;
    fs::create_dir_all(&script_cache_dir)?;

    let plat_name = tc.sdk_target().sdk_platform_name();
    let action_val = target
        .build_settings
        .get("ACTION")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(if is_archive { "install" } else { "build" });

    let is_macos_bundle =
        is_macos_contents_bundle(tc.platform, bundle_rel_name, &target.product_type);

    let target_src_root = target
        .build_settings
        .get("SRCROOT")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| source_root.to_path_buf());
    let mut base_vars = target.build_settings.clone();
    // Merge resolved framework env and `.xcloom.json` `build_env` before computed Xcode phase
    // variables so tool paths (`NODE_BINARY`, `FLUTTER_ROOT`, `PATH`, etc.) override static
    // project defaults while never clobbering `SRCROOT`, `BUILT_PRODUCTS_DIR`, or `DEVELOPER_DIR`.
    for (k, v) in script_env {
        if !k.contains('[') && !k.contains(' ') {
            base_vars.insert(k.clone(), v.clone());
        }
    }
    let host_home_trusted = !xcloom_core::config::is_untrusted_pr_env()
        && ctx.sandbox.as_ref().is_none_or(|s| !s.is_active());
    populate_common_xcode_script_env(
        &mut base_vars,
        &CommonXcodeScriptEnvInput {
            target,
            target_src_root: &target_src_root,
            project_path,
            project_file_path: None,
            products_dir,
            bundle_dir,
            bundle_rel_name,
            bundle_id,
            configuration,
            action_val,
            tc,
            source_packages_dirs: ctx.source_packages_dirs,
            trusted_host_home: host_home_trusted,
        },
    );
    base_vars.insert(
        "DERIVED_FILE_DIR".into(),
        derived_file_dir.display().to_string(),
    );
    base_vars.insert(
        "DERIVED_FILES_DIR".into(),
        derived_file_dir.display().to_string(),
    );
    base_vars.insert(
        "DERIVED_SOURCES_DIR".into(),
        derived_file_dir.display().to_string(),
    );
    base_vars.insert(
        "TARGET_TEMP_DIR".into(),
        target_temp_dir.display().to_string(),
    );
    base_vars.insert("TEMP_DIR".into(), target_temp_dir.display().to_string());
    base_vars.insert(
        "CONFIGURATION_TEMP_DIR".into(),
        target_temp_dir.display().to_string(),
    );
    base_vars.insert(
        "OBJECT_FILE_DIR".into(),
        object_file_dir.display().to_string(),
    );
    if source_root.join("Pods").is_dir() {
        let pods_root_dir = source_root.join("Pods");
        base_vars
            .entry("PODS_ROOT".into())
            .or_insert_with(|| pods_root_dir.display().to_string());
        base_vars
            .entry("PODS_PODFILE_DIR_PATH".into())
            .or_insert_with(|| source_root.display().to_string());
        base_vars
            .entry("PODS_CONFIGURATION_BUILD_DIR".into())
            .or_insert_with(|| products_dir.display().to_string());
        base_vars
            .entry("PODS_XCFRAMEWORKS_BUILD_DIR".into())
            .or_insert_with(|| {
                products_dir
                    .join("XCFrameworkIntermediates")
                    .display()
                    .to_string()
            });
    }

    for (phase_idx, phase) in phases.iter().enumerate() {
        if phase.stage != stage_filter {
            continue;
        }
        if phase.run_only_for_deployment_postprocessing && !is_archive {
            continue;
        }
        if phase.shell_script.trim().is_empty() {
            continue;
        }

        let expanded_inputs: Vec<PathBuf> = phase
            .input_paths
            .iter()
            .map(|raw| substitute_build_variables(raw, &base_vars))
            .filter(|s| !s.trim().is_empty())
            .map(|s| resolve_script_path(&target_src_root, &s))
            .collect();
        let expanded_input_lists: Vec<PathBuf> = phase
            .input_file_list_paths
            .iter()
            .map(|raw| substitute_build_variables(raw, &base_vars))
            .filter(|s| !s.trim().is_empty())
            .map(|s| resolve_script_path(&target_src_root, &s))
            .collect();
        let expanded_outputs: Vec<PathBuf> = phase
            .output_paths
            .iter()
            .map(|raw| substitute_build_variables(raw, &base_vars))
            .filter(|s| !s.trim().is_empty())
            .map(|s| resolve_script_path(&target_src_root, &s))
            .collect();
        let expanded_output_lists: Vec<PathBuf> = phase
            .output_file_list_paths
            .iter()
            .map(|raw| substitute_build_variables(raw, &base_vars))
            .filter(|s| !s.trim().is_empty())
            .map(|s| resolve_script_path(&target_src_root, &s))
            .collect();

        let mut all_dep_inputs = expanded_inputs.clone();
        let mut input_list_entries: Vec<Vec<PathBuf>> =
            Vec::with_capacity(expanded_input_lists.len());
        for lpath in &expanded_input_lists {
            all_dep_inputs.push(lpath.clone());
            let entries = read_xcfilelist_paths(lpath, &target_src_root, &base_vars)?;
            all_dep_inputs.extend(entries.iter().cloned());
            input_list_entries.push(entries);
        }
        let mut all_dep_outputs = expanded_outputs.clone();
        let mut output_list_entries: Vec<Vec<PathBuf>> =
            Vec::with_capacity(expanded_output_lists.len());
        for lpath in &expanded_output_lists {
            let entries = read_xcfilelist_paths(lpath, &target_src_root, &base_vars)?;
            all_dep_outputs.extend(entries.iter().cloned());
            output_list_entries.push(entries);
        }

        if is_standard_cocoapods_script_phase(&phase.name) {
            let executed = execute_native_cocoapods_script_phase(
                phase,
                target,
                &base_vars,
                &all_dep_outputs,
                source_root,
                bundle_dir,
                is_macos_bundle,
                ctx,
            )?;
            if !all_dep_outputs.is_empty() {
                ctx.stat_cache.invalidate_paths(&all_dep_outputs);
            }
            if executed {
                summary.any_executed = true;
                ctx.stat_cache.clear_build_memos();
            }
            continue;
        }

        let shell = if phase.shell_path.trim().is_empty() {
            "/bin/sh"
        } else {
            phase.shell_path.trim()
        };

        let mut exported_env: BTreeMap<String, String> = BTreeMap::new();
        for (k, v) in &base_vars {
            if !k.contains('[') && !k.contains(' ') {
                exported_env.insert(k.clone(), v.clone());
            }
        }
        // Preserve explicit `script_env` entries even if a static `.xcconfig` setting had another
        // value, while keeping computed Xcode path/toolchain/script-IO variables authoritative.
        for (k, v) in script_env {
            if !k.contains('[')
                && !k.contains(' ')
                && !matches!(
                    k.as_str(),
                    "SRCROOT"
                        | "SOURCE_ROOT"
                        | "PROJECT_DIR"
                        | "DERIVED_FILE_DIR"
                        | "DERIVED_FILES_DIR"
                        | "DERIVED_SOURCES_DIR"
                        | "TARGET_TEMP_DIR"
                        | "TEMP_DIR"
                        | "CONFIGURATION_TEMP_DIR"
                        | "OBJECT_FILE_DIR"
                        | "BUILD_DIR"
                        | "DWARF_DSYM_FOLDER_PATH"
                        | "DWARF_DSYM_FILE_NAME"
                        | "BUILT_PRODUCTS_DIR"
                        | "TARGET_BUILD_DIR"
                        | "CONFIGURATION_BUILD_DIR"
                        | "CODESIGNING_FOLDER_PATH"
                        | "CONTENTS_FOLDER_PATH"
                        | "WRAPPER_NAME"
                        | "FULL_PRODUCT_NAME"
                        | "EXECUTABLE_NAME"
                        | "EXECUTABLE_FOLDER_PATH"
                        | "EXECUTABLE_PATH"
                        | "UNLOCALIZED_RESOURCES_FOLDER_PATH"
                        | "INFOPLIST_PATH"
                        | "FRAMEWORKS_FOLDER_PATH"
                        | "SHARED_FRAMEWORKS_FOLDER_PATH"
                        | "PLUGINS_FOLDER_PATH"
                        | "EXTENSIONS_FOLDER_PATH"
                        | "PUBLIC_HEADERS_FOLDER_PATH"
                        | "PRIVATE_HEADERS_FOLDER_PATH"
                        | "CONFIGURATION"
                        | "PLATFORM_NAME"
                        | "EFFECTIVE_PLATFORM_NAME"
                        | "SDKROOT"
                        | "TARGET_NAME"
                        | "TARGETNAME"
                        | "PRODUCT_NAME"
                        | "PRODUCT_MODULE_NAME"
                        | "PRODUCT_BUNDLE_IDENTIFIER"
                        | "ACTION"
                        | "DEVELOPER_DIR"
                )
                && !k.starts_with("SCRIPT_")
            {
                exported_env.insert(k.clone(), v.clone());
            }
        }
        exported_env.insert("DEPLOYMENT_LOCATION".into(), "NO".into());
        exported_env.insert("INSTALL_DIR".into(), "/Applications".into());
        exported_env.insert("CODE_SIGNING_ALLOWED".into(), "NO".into());
        exported_env.insert("EXPANDED_CODE_SIGN_IDENTITY".into(), String::new());
        exported_env.insert(
            "SCRIPT_INPUT_FILE_COUNT".into(),
            expanded_inputs.len().to_string(),
        );
        for (i, p) in expanded_inputs.iter().enumerate() {
            exported_env.insert(format!("SCRIPT_INPUT_FILE_{i}"), p.display().to_string());
        }
        // Match Xcode's build system: materialize resolved `.xcfilelistResolved` files (build
        // settings expanded, comments stripped, `..` lexically collapsed) under `TARGET_TEMP_DIR`
        // and point `SCRIPT_{INPUT,OUTPUT}_FILE_LIST_<i>` at those resolved files.
        let xcfilelist_dir = target_temp_dir.join("xcfilelists");
        let mut resolved_input_lists: Vec<PathBuf> = Vec::with_capacity(input_list_entries.len());
        for (i, entries) in input_list_entries.iter().enumerate() {
            resolved_input_lists.push(write_resolved_xcfilelist(
                &xcfilelist_dir,
                &format!("InputFileList-{phase_idx:03}-{i}.xcfilelistResolved"),
                entries,
            )?);
        }
        let mut resolved_output_lists: Vec<PathBuf> = Vec::with_capacity(output_list_entries.len());
        for (i, entries) in output_list_entries.iter().enumerate() {
            resolved_output_lists.push(write_resolved_xcfilelist(
                &xcfilelist_dir,
                &format!("OutputFileList-{phase_idx:03}-{i}.xcfilelistResolved"),
                entries,
            )?);
        }

        exported_env.insert(
            "SCRIPT_INPUT_FILE_LIST_COUNT".into(),
            resolved_input_lists.len().to_string(),
        );
        for (i, p) in resolved_input_lists.iter().enumerate() {
            exported_env.insert(
                format!("SCRIPT_INPUT_FILE_LIST_{i}"),
                p.display().to_string(),
            );
        }
        exported_env.insert(
            "SCRIPT_OUTPUT_FILE_COUNT".into(),
            expanded_outputs.len().to_string(),
        );
        for (i, p) in expanded_outputs.iter().enumerate() {
            exported_env.insert(format!("SCRIPT_OUTPUT_FILE_{i}"), p.display().to_string());
        }
        exported_env.insert(
            "SCRIPT_OUTPUT_FILE_LIST_COUNT".into(),
            resolved_output_lists.len().to_string(),
        );
        for (i, p) in resolved_output_lists.iter().enumerate() {
            exported_env.insert(
                format!("SCRIPT_OUTPUT_FILE_LIST_{i}"),
                p.display().to_string(),
            );
        }

        // Cache ONLY when `based_on_dependency_analysis` is enabled AND `output_paths` (or
        // `output_file_list_paths`) are declared; scripts with empty outputs ALWAYS re-run!
        let can_cache = phase.based_on_dependency_analysis && !all_dep_outputs.is_empty();
        let t_always_run = (!can_cache).then(Instant::now);
        let mut sig_hasher = Sha256::new();
        sig_hasher.update(b"xcloom-script-phase-v2\0");
        sig_hasher.update((phase_idx as u64).to_le_bytes());
        sig_hasher.update(phase.name.as_bytes());
        sig_hasher.update(b"\0");
        sig_hasher.update(shell.as_bytes());
        sig_hasher.update(b"\0");
        sig_hasher.update(phase.shell_script.as_bytes());
        sig_hasher.update(b"\0");
        sig_hasher.update(configuration.as_bytes());
        sig_hasher.update(b"\0");
        sig_hasher.update(plat_name.as_bytes());
        sig_hasher.update(b"\0");
        sig_hasher.update([u8::from(is_archive)]);
        sig_hasher.update((exported_env.len() as u64).to_le_bytes());
        for (k, v) in &exported_env {
            sig_hasher.update((k.len() as u64).to_le_bytes());
            sig_hasher.update(k.as_bytes());
            sig_hasher.update(b"=");
            sig_hasher.update((v.len() as u64).to_le_bytes());
            sig_hasher.update(v.as_bytes());
            sig_hasher.update(b"\0");
        }
        let sig_hex = hex::encode(sig_hasher.finalize());
        let stamp_path = script_cache_dir.join(format!("phase_{phase_idx:03}.json"));

        let mut cur_input_digests = BTreeMap::new();
        let mut all_inputs_present = true;
        if can_cache {
            for inp in &all_dep_inputs {
                if let Some(d) = hash_path_for_script_stamp(inp, ctx.stat_cache) {
                    cur_input_digests.insert(inp.display().to_string(), d);
                } else {
                    all_inputs_present = false;
                    break;
                }
            }
        }

        let mut cache_hit = false;
        if can_cache
            && all_inputs_present
            && let Ok(raw_stamp) = fs::read_to_string(&stamp_path)
            && let Ok(stamp) = serde_json::from_str::<CachedScriptStamp>(&raw_stamp)
            && stamp.signature_sha256 == sig_hex
            && stamp.input_digests == cur_input_digests
            && !stamp.output_digests.is_empty()
        {
            let outputs_ok = all_dep_outputs.iter().all(|op| {
                let key = op.display().to_string();
                stamp.output_digests.get(&key).is_some_and(|exp| {
                    hash_path_for_script_stamp(op, ctx.stat_cache).as_deref() == Some(exp.as_str())
                })
            });
            if outputs_ok {
                cache_hit = true;
            }
        }

        // General content-addressed cross-worktree script memoization for deterministic
        // `PBXShellScriptBuildPhase` entries that lack declared dependency-analysis outputs.
        let products_bundle_dir = (!bundle_rel_name.is_empty())
            .then(|| products_dir.join(bundle_rel_name))
            .filter(|p| p != bundle_dir);
        let memo_blob_dirs: Vec<PathBuf> = [Some(ctx.cache_dir), ctx.global_cache_dir]
            .into_iter()
            .flatten()
            .map(|c| c.join("script-memo/blobs"))
            .collect();
        let memo_entry_dirs: Vec<PathBuf> = [Some(ctx.cache_dir), ctx.global_cache_dir]
            .into_iter()
            .flatten()
            .map(|c| c.join("script-memo/entries"))
            .collect();
        let memo_ctx = if !cache_hit
            && !can_cache
            && stage_filter == PbxScriptStage::PreCompile
            && script_memo_enabled()
            && script_text_is_memoizable(&phase.shell_script, &target_src_root)
        {
            git_worktree_state_and_fingerprint(&target_src_root, ctx.stat_cache).map(
                |(git_fp, git_dirty_before)| {
                    let src_s = target_src_root.display().to_string();
                    let repo_s = source_root.display().to_string();
                    let bdir_s = bundle_dir.display().to_string();
                    let pdir_s = products_dir.display().to_string();
                    let ddir_s = derived_file_dir.display().to_string();
                    let tdir_s = target_temp_dir.display().to_string();
                    let odir_s = object_file_dir.display().to_string();
                    let wdir_s = target_work_dir.display().to_string();
                    let norm_val = |v: &str| -> String {
                        v.replace(&bdir_s, "<BUNDLE_DIR>")
                            .replace(&ddir_s, "<DERIVED_DIR>")
                            .replace(&tdir_s, "<TEMP_DIR>")
                            .replace(&odir_s, "<OBJ_DIR>")
                            .replace(&wdir_s, "<WORK_DIR>")
                            .replace(&pdir_s, "<PRODUCTS_DIR>")
                            .replace(&src_s, "<SRCROOT>")
                            .replace(&repo_s, "<REPO_ROOT>")
                    };
                    const BUNDLE_MUTATING_TOKENS: &[&str] = &[
                        "TARGET_BUILD_DIR",
                        "BUILT_PRODUCTS_DIR",
                        "CONFIGURATION_BUILD_DIR",
                        "CODESIGNING_FOLDER_PATH",
                        "WRAPPER_NAME",
                        "UNLOCALIZED_RESOURCES_FOLDER_PATH",
                        "CONTENTS_FOLDER_PATH",
                        "EXECUTABLE_FOLDER_PATH",
                        "INFOPLIST_PATH",
                        "FULL_PRODUCT_NAME",
                        "BUILD_DIR",
                        "SYMROOT",
                    ];
                    let pre_compile_bundle_independent = stage_filter == PbxScriptStage::PreCompile
                        && !BUNDLE_MUTATING_TOKENS
                            .iter()
                            .any(|tok| phase.shell_script.contains(tok))
                        && discover_invoked_repo_scripts(&phase.shell_script, &target_src_root)
                            .is_ok_and(|helpers| {
                                helpers.iter().all(|h| {
                                    fs::read_to_string(h).is_ok_and(|content| {
                                        !BUNDLE_MUTATING_TOKENS
                                            .iter()
                                            .any(|tok| content.contains(tok))
                                    })
                                })
                            });
                    let pre_bundle_dig = if pre_compile_bundle_independent {
                        String::new()
                    } else {
                        dir_tree_content_digest_excluding(
                            bundle_dir,
                            &["_CodeSignature"],
                            ctx.stat_cache,
                        )
                    };
                    let pre_pbundle_dig = if pre_compile_bundle_independent {
                        String::new()
                    } else {
                        products_bundle_dir
                            .as_deref()
                            .map(|p| {
                                dir_tree_content_digest_excluding(
                                    p,
                                    &["_CodeSignature"],
                                    ctx.stat_cache,
                                )
                            })
                            .unwrap_or_default()
                    };
                    let pre_derived_dig =
                        dir_tree_content_digest_excluding(&derived_file_dir, &[], ctx.stat_cache);
                    let mut mh = Sha256::new();
                    mh.update(b"xcloom-script-memo-v1\0");
                    mh.update((phase_idx as u64).to_le_bytes());
                    mh.update(phase.name.as_bytes());
                    mh.update(b"\0");
                    mh.update(shell.as_bytes());
                    mh.update(b"\0");
                    mh.update(phase.shell_script.as_bytes());
                    mh.update(b"\0");
                    mh.update(configuration.as_bytes());
                    mh.update(b"\0");
                    mh.update(plat_name.as_bytes());
                    mh.update(b"\0");
                    mh.update([u8::from(is_archive)]);
                    mh.update(tc.xcode_product_build.as_bytes());
                    mh.update(b"\0");
                    mh.update(git_fp.as_bytes());
                    mh.update(b"\0");
                    mh.update(pre_bundle_dig.as_bytes());
                    mh.update(b"\0");
                    mh.update(pre_pbundle_dig.as_bytes());
                    mh.update(b"\0");
                    mh.update(pre_derived_dig.as_bytes());
                    mh.update(b"\0");
                    for inp in &all_dep_inputs {
                        mh.update(norm_val(&inp.display().to_string()).as_bytes());
                        mh.update(b"=");
                        if let Some(d) = hash_path_for_script_stamp(inp, ctx.stat_cache) {
                            mh.update(d.as_bytes());
                        }
                        mh.update(b"\0");
                    }
                    for (k, v) in &exported_env {
                        mh.update(k.as_bytes());
                        mh.update(b"=");
                        mh.update(norm_val(v).as_bytes());
                        mh.update(b"\0");
                    }
                    let memo_key = hex::encode(mh.finalize());
                    (memo_key, git_dirty_before, pre_compile_bundle_independent)
                },
            )
        } else {
            None
        };

        let mut memo_hit = false;
        if let Some((ref memo_key, _, _)) = memo_ctx {
            let t_memo = Instant::now();
            for edir in &memo_entry_dirs {
                let entry_path = edir.join(format!("{memo_key}.json"));
                let Ok(raw) = fs::read_to_string(&entry_path) else {
                    continue;
                };
                let Ok(entry) = serde_json::from_str::<ScriptMemoEntry>(&raw) else {
                    continue;
                };
                if entry.version != 1 {
                    continue;
                }
                let r_bundle = replay_script_memo_root_delta(
                    bundle_dir,
                    &entry.bundle_delta,
                    &memo_blob_dirs,
                    ctx.stat_cache,
                );
                let r_pbundle = match (&products_bundle_dir, r_bundle) {
                    (Some(pb), Some(_)) => replay_script_memo_root_delta(
                        pb,
                        &entry.products_bundle_delta,
                        &memo_blob_dirs,
                        ctx.stat_cache,
                    ),
                    (None, Some(_)) => Some(false),
                    _ => None,
                };
                let r_derived = r_pbundle.and_then(|_| {
                    replay_script_memo_root_delta(
                        &derived_file_dir,
                        &entry.derived_delta,
                        &memo_blob_dirs,
                        ctx.stat_cache,
                    )
                });
                let r_srcroot = r_derived.and_then(|_| {
                    replay_script_memo_root_delta(
                        &target_src_root,
                        &entry.srcroot_delta,
                        &memo_blob_dirs,
                        ctx.stat_cache,
                    )
                });
                if let (Some(c1), Some(c2), Some(c3), Some(c4)) =
                    (r_bundle, r_pbundle, r_derived, r_srcroot)
                {
                    let replayed_any = c1 || c2 || c3 || c4;
                    if replayed_any {
                        summary.any_executed = true;
                        ctx.stat_cache.invalidate_paths(&all_dep_outputs);
                        ctx.stat_cache.clear_build_memos();
                    }
                    memo_hit = true;
                    if direct_profile_enabled() {
                        eprintln!(
                            "[direct-profile] script_memo target={} phase='{}' hit=true replayed_changes={} ms={}",
                            target.name,
                            phase.name,
                            replayed_any,
                            t_memo.elapsed().as_millis()
                        );
                    }
                    break;
                }
            }
        }

        if !cache_hit && !memo_hit {
            let t_phase = Instant::now();
            let pre_snaps = memo_ctx.as_ref().map(|(_, _, bundle_independent)| {
                let (b_snap, pb_snap) = if *bundle_independent {
                    (BTreeMap::new(), BTreeMap::new())
                } else {
                    (
                        snapshot_dir_tree(bundle_dir, &["_CodeSignature"], ctx.stat_cache),
                        products_bundle_dir
                            .as_deref()
                            .map(|p| snapshot_dir_tree(p, &["_CodeSignature"], ctx.stat_cache))
                            .unwrap_or_default(),
                    )
                };
                let d_snap = snapshot_dir_tree(&derived_file_dir, &[], ctx.stat_cache);
                (b_snap, pb_snap, d_snap)
            });

            for op in &all_dep_outputs {
                if let Some(parent) = op.parent() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            let (shell_prog, shell_extra_args) = split_shell_path(shell, &target_src_root);
            // Write the phase body to a private temp script file under `TARGET_TEMP_DIR` and pass
            // it as the script path argument, matching Xcode's `Script-XXXX.sh` execution model so
            // POSIX shells (`/bin/sh`, `/bin/sh -e`, `/bin/bash -eo pipefail`) AND non-POSIX
            // interpreters (`/usr/bin/ruby`, `/usr/bin/perl`, `/usr/bin/python3`, `/usr/bin/env`)
            // all work cleanly without `ARG_MAX` limits.
            fs::create_dir_all(&target_temp_dir)?;
            let script_file_path =
                target_temp_dir.join(format!("Script-{phase_idx}-{}.sh", &sig_hex[..16]));
            let _ = fs::remove_file(&script_file_path);
            xcloom_core::fs_safe::create_new_file_nofollow(
                &script_file_path,
                phase.shell_script.as_bytes(),
                0o700,
            )?;
            let mut cmd = Command::new(&shell_prog);
            cmd.args(&shell_extra_args)
                .arg(&script_file_path)
                .current_dir(&target_src_root);
            for (k, v) in &exported_env {
                cmd.env(k, v);
            }
            if let Some(shim_dir) = ensure_script_xcrun_shim(ctx.cache_dir) {
                let cur_path = exported_env
                    .get("PATH")
                    .cloned()
                    .or_else(|| std::env::var("PATH").ok())
                    .unwrap_or_else(|| "/usr/bin:/bin:/usr/sbin:/sbin".to_string());
                cmd.env("PATH", format!("{}:{cur_path}", shim_dir.display()));
                cmd.env(
                    "XCLOOM_SCRIPT_TOOL_CAS",
                    ctx.cache_dir.join("script-tool-cas"),
                );
                cmd.env("XCLOOM_REAL_XCRUN", "/usr/bin/xcrun");
                cmd.env("XCLOOM_TOOLCHAIN_BUILD", &tc.xcode_product_build);
            }
            let exec_res = finish_checked_output(
                cmd,
                Path::new(&shell_prog),
                &format!(
                    "PBXShellScriptBuildPhase '{}' ({})",
                    phase.name, target.name
                ),
            );
            let _ = fs::remove_file(&script_file_path);
            exec_res?;
            summary.any_executed = true;
            ctx.stat_cache.invalidate_paths(&all_dep_outputs);
            ctx.stat_cache.clear_build_memos();
            if direct_profile_enabled() {
                let elapsed = t_phase.elapsed().as_millis();
                if elapsed >= 50 {
                    eprintln!(
                        "[direct-profile] script_phase target={} phase='{}' stage={:?} ms={}",
                        target.name, phase.name, stage_filter, elapsed
                    );
                }
            }

            if let (
                Some((memo_key, git_dirty_before, bundle_independent)),
                Some((b_pre, pb_pre, d_pre)),
            ) = (&memo_ctx, pre_snaps)
            {
                let (b_post, pb_post) = if *bundle_independent {
                    (BTreeMap::new(), BTreeMap::new())
                } else {
                    (
                        snapshot_dir_tree(bundle_dir, &["_CodeSignature"], ctx.stat_cache),
                        products_bundle_dir
                            .as_deref()
                            .map(|p| snapshot_dir_tree(p, &["_CodeSignature"], ctx.stat_cache))
                            .unwrap_or_default(),
                    )
                };
                let d_post = snapshot_dir_tree(&derived_file_dir, &[], ctx.stat_cache);
                if let Some((_, git_dirty_after)) =
                    git_worktree_state_and_fingerprint(&target_src_root, ctx.stat_cache)
                {
                    let mut src_before = BTreeMap::new();
                    for (k, v) in git_dirty_before {
                        if let Some(e) = v {
                            src_before.insert(k.clone(), e.clone());
                        }
                    }
                    let mut src_after = BTreeMap::new();
                    for (k, v) in &git_dirty_after {
                        if let Some(e) = v {
                            src_after.insert(k.clone(), e.clone());
                        }
                    }
                    // Also record tracked files that were clean before and deleted by the script.
                    let mut src_extra_deletes: Vec<String> = Vec::new();
                    for (k, v) in &git_dirty_after {
                        if v.is_none() && !git_dirty_before.contains_key(k) {
                            src_extra_deletes.push(k.clone());
                        }
                    }
                    let mut total_bytes = 0u64;
                    if let (Some(bd), Some(pbd), Some(dd), Some(mut sd)) = (
                        build_script_memo_root_delta(
                            bundle_dir,
                            &b_pre,
                            &b_post,
                            &memo_blob_dirs,
                            &mut total_bytes,
                        ),
                        products_bundle_dir
                            .as_deref()
                            .map(|p| {
                                build_script_memo_root_delta(
                                    p,
                                    &pb_pre,
                                    &pb_post,
                                    &memo_blob_dirs,
                                    &mut total_bytes,
                                )
                            })
                            .unwrap_or_else(|| Some(ScriptMemoRootDelta::default())),
                        build_script_memo_root_delta(
                            &derived_file_dir,
                            &d_pre,
                            &d_post,
                            &memo_blob_dirs,
                            &mut total_bytes,
                        ),
                        build_script_memo_root_delta(
                            &target_src_root,
                            &src_before,
                            &src_after,
                            &memo_blob_dirs,
                            &mut total_bytes,
                        ),
                    ) {
                        for d in src_extra_deletes {
                            if !sd.deletes.contains(&d) {
                                sd.deletes.push(d);
                            }
                        }
                        let entry = ScriptMemoEntry {
                            version: 1,
                            bundle_delta: bd,
                            products_bundle_delta: pbd,
                            derived_delta: dd,
                            srcroot_delta: sd,
                        };
                        if let Ok(json_bytes) = serde_json::to_vec(&entry) {
                            for edir in &memo_entry_dirs {
                                let _ = fs::create_dir_all(edir);
                                let dst = edir.join(format!("{memo_key}.json"));
                                let tmp =
                                    edir.join(format!("{memo_key}.tmp.{}", std::process::id()));
                                if fs::write(&tmp, &json_bytes).is_ok() {
                                    let _ = fs::rename(&tmp, &dst);
                                }
                            }
                        }
                    }
                }
            }

            if can_cache && all_inputs_present {
                let mut out_digests = BTreeMap::new();
                let mut all_outputs_present = true;
                for op in &all_dep_outputs {
                    if let Some(d) = hash_path_for_script_stamp(op, ctx.stat_cache) {
                        out_digests.insert(op.display().to_string(), d);
                    } else {
                        all_outputs_present = false;
                        break;
                    }
                }
                if all_outputs_present {
                    let stamp = CachedScriptStamp {
                        signature_sha256: sig_hex,
                        input_digests: cur_input_digests,
                        output_digests: out_digests,
                    };
                    let _ = fs::write(&stamp_path, serde_json::to_string(&stamp)?);
                }
            }
        }

        if let Some(t_ar) = t_always_run {
            let phase_name = if phase.name.trim().is_empty() {
                "Run Script".to_string()
            } else {
                phase.name.clone()
            };
            ctx.counters
                .record_always_run_script(DirectAlwaysRunScriptPhase {
                    target: target.name.clone(),
                    name: phase_name,
                    stage: stage_filter,
                    duration_ms: t_ar.elapsed().as_millis() as u64,
                    memo_hit,
                });
        }

        for op in &all_dep_outputs {
            if op
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
                && op.is_file()
                && !summary.output_swift_files.contains(op)
            {
                summary.output_swift_files.push(op.clone());
            }
        }
    }
    Ok(summary)
}
