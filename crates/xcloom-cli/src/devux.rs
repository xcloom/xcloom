use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_canvas::{ensure_hot_agent_dylib, hot_agent_injection_env};
use xcloom_core::config::ApplePlatform;
use xcloom_sign::SigningMaterial;

#[cfg(test)]
pub use crate::mcp_server::run_mcp_install;
pub use crate::mcp_server::{McpServeArgs, McpSub};
pub use xcloom_pack::preflight::*;

fn is_non_symlink_dir(p: &Path) -> bool {
    fs::symlink_metadata(p)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false)
}

pub(crate) fn ensure_no_symlink_file_target(
    base_dir: &Path,
    rel_segments: &[&str],
) -> Result<PathBuf> {
    if rel_segments.is_empty() {
        bail!("empty target relative path");
    }
    if let Ok(bm) = fs::symlink_metadata(base_dir)
        && bm.file_type().is_symlink()
    {
        bail!("refusing symlink base directory '{}'", base_dir.display());
    }
    let mut cur = base_dir.to_path_buf();
    for (idx, seg) in rel_segments.iter().enumerate() {
        cur.push(seg);
        let is_last = idx + 1 == rel_segments.len();
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                bail!("refusing symlink path component '{}'", cur.display());
            }
            if is_last && !meta.is_file() {
                bail!("refusing non-regular config target '{}'", cur.display());
            }
            if !is_last && !meta.is_dir() {
                bail!("expected directory at '{}'", cur.display());
            }
        }
    }
    Ok(cur)
}

pub(crate) fn read_regular_file_no_symlinks(
    base_dir: &Path,
    rel_segments: &[&str],
) -> Result<Option<String>> {
    let target = ensure_no_symlink_file_target(base_dir, rel_segments)?;
    if !target.exists() {
        return Ok(None);
    }
    Ok(Some(fs::read_to_string(&target)?))
}

pub(crate) fn write_regular_file_no_symlinks(
    base_dir: &Path,
    rel_segments: &[&str],
    body: &str,
) -> Result<PathBuf> {
    let target = ensure_no_symlink_file_target(base_dir, rel_segments)?;
    let mut cur = base_dir.to_path_buf();
    for seg in &rel_segments[..rel_segments.len().saturating_sub(1)] {
        cur.push(seg);
        if !cur.exists() {
            fs::create_dir(&cur)?;
        }
        let meta = fs::symlink_metadata(&cur)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!("refusing symlinked parent directory '{}'", cur.display());
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        bail!("refusing symlinked target file '{}'", target.display());
    }
    fs::write(&target, body)?;
    Ok(target)
}

pub fn has_explicit_xcode_container(repo_real: &Path) -> bool {
    fs::read_dir(repo_real)
        .ok()
        .map(|it| {
            it.flatten().any(|e| {
                matches!(
                    e.path().extension().and_then(|s| s.to_str()),
                    Some("xcodeproj" | "xcworkspace")
                )
            })
        })
        .unwrap_or(false)
}

struct ChildKillGuard {
    child: std::process::Child,
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(crate) fn prepare_dev_hot_agent_env(
    platform: ApplePlatform,
    sdk_path: Option<&Path>,
    hot_port: u16,
) -> Result<Vec<(String, String)>> {
    let arch = if std::env::consts::ARCH == "aarch64" {
        "arm64"
    } else {
        "x86_64"
    };
    let is_sim = platform == ApplePlatform::IosSimulator;
    if std::env::consts::OS == "macos" {
        let dylib_path = ensure_hot_agent_dylib(platform, arch, sdk_path).with_context(|| {
            format!(
                "compiling libXCLoomHotAgent.dylib for {} ({arch}); refusing to launch without hot-reload injection",
                platform.as_str()
            )
        })?;
        return Ok(hot_agent_injection_env(&dylib_path, hot_port, is_sim));
    }
    let port_str = hot_port.to_string();
    Ok(if is_sim {
        vec![
            ("SIMCTL_CHILD_XCLOOM_HOT_PORT".into(), port_str.clone()),
            ("SIMCTL_CHILD_XCLOOM_NODE_PORT".into(), port_str),
        ]
    } else {
        vec![
            ("XCLOOM_HOT_PORT".into(), port_str.clone()),
            ("XCLOOM_NODE_PORT".into(), port_str),
        ]
    })
}

/// Team ID for device signing: the signing certificate's Team ID (subject `OU`) wins; an explicit
/// `--team-id` that disagrees with it is an error. Repo config / `ASC_TEAM_ID` only fill in when the
/// certificate carries no Team ID. There is no placeholder fallback.
fn resolve_dev_team_id(
    explicit: &str,
    configured: &str,
    env_team: Option<String>,
    material: &SigningMaterial,
) -> Result<String> {
    let resolved = material.resolve_team_id(explicit)?;
    if !resolved.is_empty() {
        return Ok(resolved);
    }
    let fallback = if !configured.trim().is_empty() {
        configured.trim().to_string()
    } else {
        env_team.map(|s| s.trim().to_string()).unwrap_or_default()
    };
    if fallback.is_empty() {
        bail!(
            "cannot determine the Team ID: the signing certificate has no Team ID (subject OU); pass `--team-id <TEAMID>` or set `team_id` in .xcloom.json"
        );
    }
    Ok(fallback)
}

fn physical_device_selector<'a>(
    is_tunnel_device: bool,
    dev_lower: &str,
    raw_device: &'a str,
) -> &'a str {
    if is_tunnel_device || matches!(dev_lower, "physical" | "device" | "iphone" | "ios") {
        ""
    } else {
        raw_device.trim()
    }
}

#[cfg(test)]
fn replay_actions_to_hot_agent_port<T: serde::Serialize>(actions: &[T], hot_port: u16) -> usize {
    let tok = crate::hot_reload_cli::resolve_loopback_token(hot_port, None, None);
    dev_replay::replay_actions_to_hot_agent_port_with_token(actions, hot_port, tok.as_deref())
}

mod run_app;
mod run_bin;
pub use run_app::{run_app_cmd, RunArgs};
mod dev_loop;
pub(crate) mod sim_delta_install;
pub use dev_loop::{run_dev_cmd, DevArgs, DevOptions};
mod test_cmd;
pub use test_cmd::{
    execute_test_suite, parse_test_output, run_test_cmd, StructuredTestReport, TestArgs,
    TestFailureEntry,
};
pub(crate) use test_cmd::{execute_test_suite_single_pass, test_source_packages_dirs};

mod clean;
#[cfg(test)]
use clean::remove_dir_except;
pub use clean::run_clean_cmd;

mod lsp;
#[cfg(test)]
pub(crate) use lsp::generate_lsp_configs_with_options;
pub use lsp::{generate_lsp_configs, resolve_sdk_and_triple_for_target, run_lsp_cmd};

mod dev_replay;
#[cfg(test)]
pub(crate) use dev_replay::DevResourceWatchState;
mod dev_tunnel;
use dev_tunnel::{
    derived_products_subdir, finalize_layout_rebuild_report, prepare_dev_tunnel,
    push_dev_patch_over_tunnel, DevTunnel,
};
#[cfg(test)]
use dev_tunnel::{prepare_dev_tunnel_at, push_dev_patch_over_tunnel_at};

pub(crate) mod keychain_sign;
pub(crate) mod physical_logs;
pub(crate) mod run_helpers;
use run_helpers::{
    attach_run_log_capture_errors, check_run_logs_exit_status, collect_macos_recent_logs,
    collect_run_logs_and_crashes,
};
mod test_crashes;
pub(crate) mod test_direct_helpers;
pub(crate) mod test_reporting;

pub(crate) mod test_sim;
#[cfg(test)]
use test_sim::acquire_sim_for_direct_test_with;
use test_sim::lease_sim_for_direct_test;
use test_sim::lease_sim_for_run_with_plan;
pub use test_sim::TestSimulatorReport;

mod test_xcodebuild;

mod watch_helpers;
pub use watch_helpers::infer_swift_module_name;
pub(crate) use watch_helpers::is_watchable_resource_path;
#[allow(unused_imports)]
use watch_helpers::{
    all_search_safe, collect_repo_xcassets, discover_swift_search_flags, snapshot_source_digests,
    snapshot_xcstrings_bytes,
};

#[cfg(test)]
pub(crate) mod tests;
