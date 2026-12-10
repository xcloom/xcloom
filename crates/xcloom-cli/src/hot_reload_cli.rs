//! Unified single-call hot-reload engine shared by `xcloom hot --reload` / `--hook`,
//! `xcloom dev`, and MCP `xcloom_hot`.
//!
//! Compiles changed or newly added `.swift` files via Direct Engine's `hot-index.json` (which
//! links `hot_rebind.c` and handles local SwiftPM `Packages/`), delivers the signed `.dylib` to
//! the running `libXCLoomHotAgent.dylib` loopback control port, automatically falls back to a
//! Direct Engine incremental rebuild on structural / stored-property layout changes, and captures
//! optional simulator screenshot + accessibility `visible_text`.

use crate::args::{HotCmdArgs, SigningInputs};
use crate::devux;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use xcloom_core::config::{repo_id_for_dir, ApplePlatform, XCLoomRepoConfig};
use xcloom_core::diagnostics::{parse_xcode_diagnostics, CompilerDiagnostic};
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_direct::{build_direct_hot_dylib, DirectHotPatchOptions, DirectHotPatchResult};
use xcloom_sign::SigningMaterial;
use xcloom_worker::{resolve_local_build_engine, LocalBuildOptions};

pub(crate) const DEFAULT_HOT_AGENT_PORT: u16 = 8790;
const HOT_SCREENSHOT_REL_PATH: &str = ".xcloom/hot-reload-latest.png";

#[path = "hot_session.rs"]
mod hot_session;
pub(crate) use hot_session::*;

/// Extra build settings that make Direct Engine (`extra_settings_enable_hot_ready`) and
/// `xcodebuild` emit `_TX` dynamic replacement slots and `-Wl,-interposable` for both the host
/// target and local SwiftPM packages.
pub(crate) fn hot_ready_extra_xcode_args() -> Vec<String> {
    xcloom_canvas::hot_reload::hot_ready_build_settings()
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect()
}

/// `simctl launch` environment that inserts `libXCLoomHotAgent.dylib` (compiled and cached for
/// the simulator SDK) into a simulator app, listening on `hot_port`.
pub(crate) fn simulator_hot_agent_env(hot_port: u16) -> Result<Vec<(String, String)>> {
    let (sdk_p, _) = devux::resolve_sdk_and_triple_for_target(false);
    let sdk_ref = (!sdk_p.is_empty()).then(|| Path::new(sdk_p.as_str()));
    devux::prepare_dev_hot_agent_env(ApplePlatform::IosSimulator, sdk_ref, hot_port)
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

/// What `xcloom hot` without `--reload` prints: the patch, with home paths as `~`, and how to get
/// it into a running app (nothing loads it otherwise).
pub(crate) fn format_hot_patch_text(
    res: &xcloom_direct::DirectHotPatchResult,
    home: Option<&std::path::Path>,
) -> String {
    if res.requires_full_rebuild {
        return format!(
            "xcloom hot (direct): requires_full_rebuild=true ({})\nnext: xcloom run",
            res.rebuild_reason
                .as_deref()
                .unwrap_or("structural Swift change requires full rebuild")
        );
    }
    let files = res.compiled_files.len().max(1);
    format!(
        "xcloom hot (direct): {} -> {} ({} bytes, {} {}, {:.3}s: compile {}ms, link {}ms, sign {}ms)\n{HOT_NEXT_STEP}",
        res.module_name,
        crate::term_style::tilde_path(&res.dylib_path.to_string_lossy(), home),
        res.dylib_bytes,
        files,
        if files == 1 { "file" } else { "files" },
        res.total_seconds,
        res.compile_ms,
        res.link_ms,
        res.sign_ms
    )
}

pub(crate) fn format_non_hot_ready_message(res: &DirectHotPatchResult) -> String {
    let targets: Vec<&str> = if res.non_hot_ready_targets.is_empty() {
        vec![res.target_name.as_str()]
    } else {
        res.non_hot_ready_targets
            .iter()
            .map(String::as_str)
            .collect()
    };
    if targets.len() == 1 {
        format!(
            "target '{}' was not built with hot-reload dynamic dispatch flags (`-enable-implicit-dynamic` / `-Wl,-interposable`); rebuild via `xcloom dev` or enable `fallback_rebuild`",
            targets[0]
        )
    } else {
        let listed = targets
            .iter()
            .map(|t| format!("'{t}'"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "targets {listed} were not built with hot-reload dynamic dispatch flags (`-enable-implicit-dynamic` / `-Wl,-interposable`); rebuild via `xcloom dev` or enable `fallback_rebuild`"
        )
    }
}

/// Last line of `xcloom hot` without `--reload`.
pub(crate) const HOT_NEXT_STEP: &str =
    "next: xcloom run, then edit and run xcloom hot --reload (or xcloom dev, which watches for edits)";

/// The stdout line `xcloom hot --reload` prints for `resp`, and its result. A failure prints
/// nothing here: it is reported once, by the returned error. With no running app the code is
/// `no_booted_simulator` and the next command `xcloom run`; any other failure is `build_failed`.
pub(crate) fn hot_reload_outcome(resp: &HotReloadResponse) -> (Option<String>, Result<()>) {
    if !resp.ok {
        let msg = resp
            .reason
            .clone()
            .or_else(|| resp.diagnostics.first().map(|d| d.message.clone()))
            .unwrap_or_else(|| "hot reload failed".to_string());
        let err = if msg.starts_with(NO_RUNNING_APP) {
            let facts = crate::error_guidance::ErrorFacts {
                next_command: Some("xcloom run".to_string()),
                likely_cause: Some(
                    "Hot reload patches a running app, and no app started by `xcloom run` is running on a booted simulator.".to_string(),
                ),
                ..Default::default()
            };
            crate::output::CliError::with_facts("no_booted_simulator", msg, facts)
        } else {
            crate::output::CliError::err("build_failed", msg)
        };
        return (None, Err(err));
    }
    let line = if resp.skipped {
        format!(
            "xcloom hot --reload: skipped ({})",
            resp.reason.as_deref().unwrap_or("nothing to reload")
        )
    } else {
        format!(
            "xcloom hot --reload: ok in {:.1}ms (reloaded={}, fallback_rebuilt={})",
            resp.ms,
            resp.reloaded.unwrap_or(false),
            resp.fallback_rebuilt
        )
    };
    (Some(line), Ok(()))
}

/// Next step printed when `xcloom hot --reload` finds no app to reload.
pub(crate) const NO_RUNNING_APP_NEXT_STEP: &str = "start the app first: xcloom run";
/// How [`pick_reload_simulator`]'s reason starts; [`hot_reload_outcome`] reports it as
/// `no_booted_simulator`.
const NO_RUNNING_APP: &str = "no running app to reload: ";

/// The simulator a fallback rebuild installs into: `requested` (`--udid` or the session `xcloom
/// run` saved) when it is booted, else the only booted simulator. `Err` is the reason there is no
/// running app to reload, ending with the next step.
pub(crate) fn pick_reload_simulator(
    requested: Option<&str>,
    booted: &[String],
) -> std::result::Result<String, String> {
    let why = match requested.map(str::trim).filter(|u| !u.is_empty()) {
        Some(u) if booted.iter().any(|b| b.eq_ignore_ascii_case(u)) => return Ok(u.to_string()),
        Some(u) => format!("simulator {u} is not booted"),
        None => match booted {
            [only] => return Ok(only.clone()),
            [] => "no simulator is booted".to_string(),
            many => format!(
                "{} simulators are booted and none was started by `xcloom run` here",
                many.len()
            ),
        },
    };
    Err(format!(
        "{NO_RUNNING_APP}{why}\n  {NO_RUNNING_APP_NEXT_STEP}"
    ))
}

fn booted_simulator_udids() -> Vec<String> {
    xcloom_sim::boot::list_simulators(false)
        .map(|devs| {
            devs.into_iter()
                .filter(|d| d.is_available && d.state.eq_ignore_ascii_case("Booted"))
                .map(|d| d.udid)
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn resolve_loopback_token(
    port: u16,
    repo_real: Option<&Path>,
    udid: Option<&str>,
) -> Option<String> {
    // An agent this process started has the token it registered: that one is current even when
    // the session file still names the previous launch's.
    if let Some(tok) = xcloom_canvas::lookup_hot_agent_token(port) {
        return Some(tok);
    }
    if let Some(tok) = repo_real.and_then(load_hot_session_token) {
        return Some(tok);
    }
    if let Some(tok) = xcloom_canvas::resolve_hot_agent_token(port) {
        return Some(tok);
    }
    if let Some(sim_udid) = udid.map(str::trim).filter(|s| !s.is_empty())
        && let Ok((_, Some(tok))) =
            xcloom_sim::view_inspector::discover_hot_agent_endpoint(sim_udid, None)
        && !tok.trim().is_empty()
    {
        return Some(tok);
    }
    None
}

/// Parsed receipt returned by `libXCLoomHotAgent.dylib` on `POST /reload`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct LoopbackReloadReceipt {
    pub(crate) ok: bool,
    pub(crate) reload_ms: f64,
    pub(crate) rebound_swift: usize,
    pub(crate) rebound_objc: usize,
    pub(crate) rebound_symbols: usize,
    pub(crate) invalidated_hosting_views: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

/// Deliver a compiled hot-patch `.dylib` to a running `libXCLoomHotAgent.dylib` loopback HTTP server.
#[allow(dead_code)]
pub(crate) fn send_loopback_reload(port: u16, dylib_path: &Path) -> Result<LoopbackReloadReceipt> {
    let tok = resolve_loopback_token(port, None, None);
    send_loopback_reload_with_token(port, dylib_path, tok.as_deref())
}

pub(crate) fn send_loopback_reload_with_token(
    port: u16,
    dylib_path: &Path,
    runner_token: Option<&str>,
) -> Result<LoopbackReloadReceipt> {
    let t0 = Instant::now();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .with_context(|| format!("connecting to XCLoomHotAgent at 127.0.0.1:{port}"))?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;

    let body = serde_json::to_vec(&json!({
        "dylib": dylib_path.to_string_lossy()
    }))?;
    let mut req_head = format!(
        "POST /reload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(tok) = runner_token.map(str::trim).filter(|s| !s.is_empty()) {
        req_head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req_head.push_str("Connection: close\r\n\r\n");
    let mut packet = Vec::with_capacity(req_head.len() + body.len());
    packet.extend_from_slice(req_head.as_bytes());
    packet.extend_from_slice(&body);
    stream.write_all(&packet)?;
    stream.flush()?;

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp)?;
    let val = parse_http_json_body(&resp, "POST /reload")?;
    let ok = val
        .get("ok")
        .and_then(Value::as_bool)
        .ok_or_else(|| anyhow::anyhow!("POST /reload reply missing boolean `ok`: {val}"))?;
    let rebound_swift = val
        .get("rebound_swift")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let rebound_objc = val.get("rebound_objc").and_then(Value::as_u64).unwrap_or(0) as usize;
    let rebound_symbols = val
        .get("rebound_symbols")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(rebound_swift + rebound_objc);
    let invalidated_hosting_views = val
        .get("invalidated_hosting_views")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let error = val.get("error").and_then(Value::as_str).map(String::from);
    Ok(LoopbackReloadReceipt {
        ok,
        reload_ms: val
            .get("reload_ms")
            .and_then(Value::as_f64)
            .unwrap_or_else(|| t0.elapsed().as_secs_f64() * 1000.0),
        rebound_swift,
        rebound_objc,
        rebound_symbols,
        invalidated_hosting_views,
        error,
    })
}

fn parse_http_json_body(resp: &[u8], label: &str) -> Result<Value> {
    let text = String::from_utf8_lossy(resp);
    let Some((_, body)) = text.split_once("\r\n\r\n") else {
        bail!(
            "host reply to {label} has no HTTP body ({} bytes received)",
            resp.len()
        );
    };
    serde_json::from_str(body.trim()).map_err(|e| {
        let snippet: String = body.chars().take(120).collect();
        anyhow::anyhow!("host reply to {label} is not JSON ({e}): {snippet:?}")
    })
}

fn fetch_hot_agent_get_with_token(
    port: u16,
    path: &str,
    runner_token: Option<&str>,
) -> Option<Vec<u8>> {
    if port == 0 {
        return None;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(600)).ok()?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    if let Some(tok) = runner_token.map(str::trim).filter(|s| !s.is_empty()) {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    stream.flush().ok()?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).ok()?;
    let sep = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&resp[..sep]).ok()?;
    if !head.lines().next().unwrap_or("").contains(" 200") {
        return None;
    }
    Some(resp[sep + 4..].to_vec())
}

fn extract_visible_text_from_value(val: &Value, out: &mut Vec<String>) {
    if out.len() >= 120 {
        return;
    }
    match val {
        Value::Object(map) => {
            for key in [
                "label", "title", "text", "value", "AXLabel", "AXTitle", "AXValue",
            ] {
                if let Some(s) = map.get(key).and_then(Value::as_str) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty()
                        && trimmed.len() <= 240
                        && !out.iter().any(|existing| existing == trimmed)
                    {
                        out.push(trimmed.to_string());
                        if out.len() >= 120 {
                            return;
                        }
                    }
                }
            }
            for child_key in ["children", "subviews", "elements", "nodes"] {
                if let Some(child) = map.get(child_key) {
                    extract_visible_text_from_value(child, out);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                extract_visible_text_from_value(item, out);
                if out.len() >= 120 {
                    return;
                }
            }
        }
        _ => {}
    }
}

/// Fetch visible UI text from the running `libXCLoomHotAgent.dylib` (`GET /tree`).
#[allow(dead_code)]
pub(crate) fn fetch_hot_agent_visible_text(port: u16) -> Option<Vec<String>> {
    let tok = resolve_loopback_token(port, None, None);
    fetch_hot_agent_visible_text_with_token(port, tok.as_deref())
}

fn fetch_hot_agent_visible_text_with_token(
    port: u16,
    runner_token: Option<&str>,
) -> Option<Vec<String>> {
    let body = fetch_hot_agent_get_with_token(port, "/tree", runner_token)?;
    let val: Value = serde_json::from_slice(&body).ok()?;
    let mut texts = Vec::new();
    extract_visible_text_from_value(&val, &mut texts);
    Some(texts)
}

fn resolve_single_booted_sim_udid() -> Option<String> {
    if std::env::consts::OS != "macos" {
        return None;
    }
    let devs = xcloom_sim::boot::list_simulators(false).ok()?;
    let booted: Vec<String> = devs
        .into_iter()
        .filter(|d| d.is_available && d.state.eq_ignore_ascii_case("Booted"))
        .map(|d| d.udid)
        .collect();
    (booted.len() == 1).then(|| booted[0].clone())
}

/// `simulator`: the app runs on a simulator. Otherwise (a local macOS app) only its agent is
/// asked, and no simulator is looked up or captured.
pub(crate) fn capture_screenshot_and_visible_text(
    repo_real: &Path,
    udid: Option<&str>,
    simulator: bool,
    hot_port: u16,
    want_screenshot: bool,
) -> (Option<PathBuf>, Vec<String>) {
    let tok = resolve_loopback_token(hot_port, Some(repo_real), udid);
    let mut visible_text =
        fetch_hot_agent_visible_text_with_token(hot_port, tok.as_deref()).unwrap_or_default();
    let effective_udid = capture_simulator_udid(simulator, udid, resolve_single_booted_sim_udid);

    let mut screenshot_path = None;
    if want_screenshot {
        let out_path = repo_real.join(HOT_SCREENSHOT_REL_PATH);
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Some(ref sim_udid) = effective_udid
            && std::env::consts::OS == "macos"
        {
            let ok = xcloom_core::simctl_runner::SimctlCommand::io_screenshot(sim_udid, &out_path)
                .output()
                .is_ok_and(|o| o.status.success() && out_path.is_file());
            if ok {
                screenshot_path = Some(out_path.clone());
            }
        }
        if screenshot_path.is_none()
            && let Some(png_bytes) =
                fetch_hot_agent_get_with_token(hot_port, "/frame", tok.as_deref())
            && png_bytes.starts_with(b"\x89PNG")
            && fs::write(&out_path, png_bytes).is_ok()
        {
            screenshot_path = Some(out_path);
        }
    }

    if visible_text.is_empty()
        && let Some(ref sim_udid) = effective_udid
        && let Ok(nodes) = xcloom_sim::capture_ui_tree(sim_udid)
        && let Ok(val) = serde_json::to_value(&nodes)
    {
        extract_visible_text_from_value(&val, &mut visible_text);
    }

    (screenshot_path, visible_text)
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
    let index = match xcloom_direct::read_hot_index_json(&index_path) {
        Ok(idx) => idx,
        Err(_) => return None,
    };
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
pub(crate) struct DevDirectHotPatchOutcome {
    pub(crate) succeeded: bool,
    pub(crate) compile_ms: f64,
    pub(crate) reloaded: bool,
    pub(crate) rebound_swift: usize,
    pub(crate) rebound_objc: usize,
    pub(crate) dylib_path: Option<PathBuf>,
    pub(crate) diagnostics: Vec<CompilerDiagnostic>,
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
                    diags.push(CompilerDiagnostic {
                        severity: "error".into(),
                        file: Some(swift_file.display().to_string()),
                        line: None,
                        column: None,
                        message: rec
                            .error
                            .unwrap_or_else(|| "hot agent rejected reload".to_string()),
                        snippet: None,
                    });
                    DevDirectHotPatchOutcome {
                        succeeded: false,
                        compile_ms: dr.total_ms as f64,
                        reloaded: false,
                        rebound_swift: 0,
                        rebound_objc: 0,
                        dylib_path: Some(dr.dylib_path),
                        diagnostics: diags,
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
            succeeded: false,
            compile_ms: dr.total_ms as f64,
            reloaded: false,
            rebound_swift: 0,
            rebound_objc: 0,
            dylib_path: None,
            diagnostics: vec![CompilerDiagnostic {
                severity: "error".into(),
                file: Some(swift_file.display().to_string()),
                line: None,
                column: None,
                message: dr
                    .rebuild_reason
                    .unwrap_or_else(|| "structural Swift change requires full rebuild".to_string()),
                snippet: None,
            }],
        },
        Err(err) => {
            let err_str = format!("{err:#}");
            let mut diags = parse_xcode_diagnostics(&err_str, Some(repo_real), 25);
            if diags.is_empty() {
                diags.push(CompilerDiagnostic {
                    severity: "error".into(),
                    file: Some(swift_file.display().to_string()),
                    line: None,
                    column: None,
                    message: err_str,
                    snippet: None,
                });
            }
            DevDirectHotPatchOutcome {
                succeeded: false,
                compile_ms: t0.elapsed().as_secs_f64() * 1000.0,
                reloaded: false,
                rebound_swift: 0,
                rebound_objc: 0,
                dylib_path: None,
                diagnostics: diags,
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
    diags.push(CompilerDiagnostic {
        severity: "error".into(),
        file: Some(swift_file.display().to_string()),
        line: None,
        column: None,
        message: format!(
            "hot-patch compiled, but XCLoomHotAgent on 127.0.0.1:{hot_port} did not confirm reload: {err:#}"
        ),
        snippet: None,
    });
    DevDirectHotPatchOutcome {
        succeeded: false,
        compile_ms,
        reloaded: false,
        rebound_swift: 0,
        rebound_objc: 0,
        dylib_path: Some(dylib_path),
        diagnostics: diags,
    }
}

/// `(ok, reason)` for a fallback rebuild: it only counts once the new build was installed and
/// relaunched, which `xcloom hot` does on a booted simulator or local macOS `.app`.
pub(crate) fn fallback_rebuild_outcome(
    build_plat: &str,
    relaunched: bool,
) -> (bool, Option<String>) {
    if relaunched {
        return (true, None);
    }
    let reason = if build_plat.eq_ignore_ascii_case("ios-simulator") {
        "rebuilt, but no booted simulator to install and relaunch it on; the running app still has the old code".to_string()
    } else if build_plat.eq_ignore_ascii_case("macos") {
        "rebuilt for macos, but no `.app` bundle was relaunched; the running app still has the old code".to_string()
    } else {
        format!(
            "XCLOOM-HOT-NOT-INSTALLED: rebuilt for {build_plat}, but the app could not be installed and relaunched on the device; connect it over USB (devicectl) or run `xcloom dev --device tunnel --cloudflare`"
        )
    };
    (false, Some(reason))
}

fn is_device_platform(plat: &str) -> bool {
    plat.eq_ignore_ascii_case("ios") || plat.eq_ignore_ascii_case("iphoneos")
}

/// The simulator a capture reads: the given one, else the only booted one, and none at all when
/// the app does not run on a simulator.
pub(crate) fn capture_simulator_udid(
    simulator: bool,
    udid: Option<&str>,
    single_booted: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if !simulator {
        return None;
    }
    udid.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(single_booted)
}

/// The simulator a fallback rebuild installs on and captures: the requested one, else the only
/// booted one, and only when the build is for the simulator.
pub(crate) fn fallback_simulator_udid(
    build_plat: &str,
    requested: Option<&str>,
    single_booted: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if !build_plat.eq_ignore_ascii_case("ios-simulator") {
        return None;
    }
    requested
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(single_booted)
}

/// Install `app_p` on the physical device (`udid`, else the one connected device) with
/// `devicectl` and launch it; returns the device's identifier.
fn install_and_relaunch_on_device(
    udid: Option<&str>,
    app_p: &Path,
    bundle_id: &str,
) -> Result<String> {
    let selector = udid
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .unwrap_or("auto");
    let device = xcloom_sim::resolve_physical_device_id(selector)?;
    xcloom_sim::device_install_app(&device, app_p)?;
    xcloom_sim::device_launch_app_with_env(&device, bundle_id, &[], &[])?;
    Ok(device)
}

/// Terminate any running instance of the macOS `.app` bundle at `app_p` (strictly scoped to its
/// own `Contents/MacOS/` executable path) and relaunch it in the background (`open -g`) with the
/// `libXCLoomHotAgent.dylib` injection environment.
pub(crate) fn relaunch_macos_hot_app(app_p: &Path, hot_port: u16) -> Result<()> {
    let (sdk_p, _) = devux::resolve_sdk_and_triple_for_target(true);
    let sdk_ref = (!sdk_p.is_empty()).then(|| Path::new(sdk_p.as_str()));
    let agent_env = devux::prepare_dev_hot_agent_env(ApplePlatform::MacOs, sdk_ref, hot_port)?;
    let canon_app = fs::canonicalize(app_p).unwrap_or_else(|_| app_p.to_path_buf());
    let macos_bin_dir = canon_app.join("Contents").join("MacOS");
    let pattern = format!("{}/", macos_bin_dir.to_string_lossy());
    if macos_bin_dir.is_dir() && Path::new("/usr/bin/pkill").is_file() {
        let stopped = Command::new("/usr/bin/pkill")
            .args(["-f", &pattern])
            .status()
            .is_ok_and(|s| s.success());
        if stopped {
            std::thread::sleep(Duration::from_millis(120));
        }
    }
    let mut open_cmd = Command::new("/usr/bin/open");
    open_cmd.arg("-g");
    for (k, v) in &agent_env {
        open_cmd.args(["--env", &format!("{k}={v}")]);
    }
    let st = open_cmd
        .arg(&canon_app)
        .status()
        .context("relaunching macOS host .app with libXCLoomHotAgent.dylib")?;
    if !st.success() {
        bail!(
            "/usr/bin/open failed relaunching macOS app {} (exit {st})",
            canon_app.display()
        );
    }
    Ok(())
}

/// Input request for 1-call `xcloom hot --reload` / `--hook` and MCP `xcloom_hot`.
#[derive(Debug, Clone)]
pub(crate) struct HotReloadRequest {
    pub(crate) repo: PathBuf,
    pub(crate) file: Option<PathBuf>,
    pub(crate) scheme: Option<String>,
    pub(crate) platform: Option<String>,
    pub(crate) udid: Option<String>,
    pub(crate) hot_port: Option<u16>,
    pub(crate) screenshot: bool,
    pub(crate) fallback_rebuild: bool,
    pub(crate) hook: bool,
    pub(crate) quiet: bool,
    pub(crate) developer_dir: Option<PathBuf>,
    pub(crate) cloned_source_packages_dir: Option<PathBuf>,
    pub(crate) out_dylib: Option<PathBuf>,
    pub(crate) engine: Option<String>,
    pub(crate) team_id: String,
    pub(crate) signing: SigningInputs,
    pub(crate) adhoc_inspect: bool,
    /// How a patch for a physical iOS device is delivered (through a tunnel room).
    pub(crate) device_tunnel: HotDeviceTunnel,
}

/// Delivery settings for `platform=ios` (a physical device): the Mac's loopback hot agent port
/// cannot reach a phone, so patches go through an E2EE tunnel room created on this host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HotDeviceTunnel {
    /// Room to push through; default: the room saved in the hot session by `xcloom dev`.
    pub(crate) room_id: Option<String>,
    /// Approve the paired device with this fingerprint when the room has no approval yet.
    pub(crate) accept_device: Option<String>,
    /// A person is at this terminal and may be asked to approve the device.
    pub(crate) interactive: bool,
}

impl HotReloadRequest {
    pub(crate) fn from_hot_cmd_args(args: &HotCmdArgs) -> Self {
        // `--local` is accepted for CLI compatibility with `xcloom build --local`; `xcloom hot`
        // always runs locally against the host workspace.
        let _ = args.local;
        Self {
            repo: args.target.repo.clone(),
            file: args.file.clone(),
            scheme: (!args.target.scheme.trim().is_empty())
                .then(|| args.target.scheme.trim().to_string()),
            platform: (!args.platform.trim().is_empty()).then(|| args.platform.trim().to_string()),
            udid: args
                .udid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
            hot_port: args.hot_port,
            screenshot: args.screenshot,
            fallback_rebuild: args.fallback_rebuild.unwrap_or(!args.hook),
            hook: args.hook,
            quiet: args.quiet || args.hook,
            developer_dir: args.developer_dir.clone(),
            cloned_source_packages_dir: args.cloned_source_packages_dir.clone(),
            out_dylib: args.out.clone(),
            engine: args
                .engine
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
            team_id: args.team_id.clone(),
            signing: args.signing.clone(),
            adhoc_inspect: args.adhoc_inspect,
            device_tunnel: HotDeviceTunnel {
                room_id: args
                    .room_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                accept_device: args
                    .accept_device
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                interactive: !args.hook,
            },
        }
    }
}

/// Structured response returned by `xcloom hot --reload` / `--hook` and MCP `xcloom_hot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HotReloadResponse {
    pub(crate) ok: bool,
    pub(crate) ms: f64,
    pub(crate) screenshot_path: Option<PathBuf>,
    pub(crate) visible_text: Vec<String>,
    pub(crate) diagnostics: Vec<CompilerDiagnostic>,
    pub(crate) fallback_rebuilt: bool,
    /// The edit cannot be hot-patched (stored-property layout change, deleted file) and no
    /// fallback rebuild ran: the running app keeps the old code until a rebuild.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) requires_full_rebuild: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reloaded: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rebound_swift: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rebound_objc: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rebound_symbols: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dylib_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) module_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) compiled_files: Vec<PathBuf>,
    /// How a fallback rebuild reached a simulator: `"delta"` (changed files only) or `"full"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) install_mode: Option<String>,
}

fn round_ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1000.0 * 10.0).round() / 10.0
}

fn is_no_modified_files_error(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("no modified swift")
        || low.contains("no changed swift")
        || low.contains("no modified `.swift`")
        || low.contains("no modified .swift")
        || low.contains("no swift source files changed")
}

fn is_structural_or_index_fallback_error(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("requires_full_rebuild")
        || low.contains("stored property")
        || low.contains("layout")
        || low.contains("hot-index.json")
        || low.contains("not found in direct hot index")
        || low.contains("multiple targets")
        || low.contains("dlopen")
}

fn resolve_hot_signing_material(
    req: &HotReloadRequest,
    is_ios_device: bool,
) -> Result<(SigningMaterial, String)> {
    let (mat, store_team) = if let Some(ref p12_p) = req.signing.p12 {
        let pw = std::env::var(&req.signing.p12_password_env).unwrap_or_default();
        (
            SigningMaterial::from_p12_file(p12_p, &pw, req.signing.chain.as_deref())?,
            None,
        )
    } else if let (Some(cert_p), Some(key_p)) = (&req.signing.cert, &req.signing.key) {
        (
            SigningMaterial::from_files(cert_p, key_p, req.signing.chain.as_deref())?,
            None,
        )
    } else if req.signing.cert.is_some() || req.signing.key.is_some() {
        bail!("XCLOOM-DIRECT-SIGNING: `--cert` and `--key` must both be provided together");
    } else if is_ios_device && !req.adhoc_inspect {
        let prov_root = xcloom_asc::default_provisioning_cache_dir();
        let team_opt = (!req.team_id.trim().is_empty()).then(|| req.team_id.trim().to_string());
        match xcloom_asc::resolve_local_signing_bundle(&xcloom_asc::LocalSigningResolveRequest {
            cache_root: prov_root.clone(),
            team_id: team_opt.clone(),
            channel: xcloom_sign::ProfileChannel::Development,
            bundle_ids: Vec::new(),
            required_device_udid: None,
            entitlements_by_bundle_id: std::collections::BTreeMap::new(),
            require_refresh_margin: false,
            certificate_type: None,
            now_unix: None,
        }) {
            Ok(bundle) => (bundle.load_signing_material(None)?, Some(bundle.team_id)),
            Err(_) => {
                bail!(
                    "XCLOOM-DIRECT-SIGNING: `xcloom hot --platform ios` requires cached development credentials (`xcloom sign import-keychain --team-id <TEAM_ID>`) or `--p12`/`--cert`+`--key`"
                );
            }
        }
    } else {
        (SigningMaterial::AdHoc, None)
    };
    let eff_team = if !req.team_id.trim().is_empty() {
        req.team_id.trim().to_string()
    } else if let Some(t) = store_team {
        t
    } else {
        mat.certificate_team_id().unwrap_or_default()
    };
    Ok((mat, eff_team))
}

pub(crate) fn build_fallback_local_build_options(
    req: &HotReloadRequest,
    repo_real: &Path,
    scheme: &str,
    build_plat: &str,
    team_id: &str,
) -> Result<LocalBuildOptions> {
    let engine = resolve_local_build_engine(req.engine.as_deref())?;
    let mut extra_xcode_args = hot_ready_extra_xcode_args();
    if let Some(ref dev_dir) = req.developer_dir
        && !dev_dir.as_os_str().is_empty()
    {
        extra_xcode_args.push(format!("DEVELOPER_DIR={}", dev_dir.display()));
    }
    let p12_password = if req.signing.p12.is_some() {
        std::env::var(&req.signing.p12_password_env).unwrap_or_default()
    } else {
        String::new()
    };
    Ok(LocalBuildOptions {
        repo_dir: repo_real.to_path_buf(),
        mode: "build".to_string(),
        scheme: scheme.to_string(),
        platform: build_plat.to_string(),
        team_id: team_id.to_string(),
        p12_path: req.signing.p12.clone(),
        p12_password,
        cert_path: req.signing.cert.clone(),
        key_path: req.signing.key.clone(),
        cert_chain_path: req.signing.chain.clone(),
        adhoc_inspect: req.adhoc_inspect,
        cloned_source_packages_dir: req.cloned_source_packages_dir.clone(),
        extra_xcode_args,
        quiet: true,
        engine,
        hot_ready: true,
        ..Default::default()
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_fallback_incremental_rebuild(
    req: &HotReloadRequest,
    repo_real: &Path,
    scheme: &str,
    platform: &str,
    udid: Option<&str>,
    hot_port: u16,
    team_id: &str,
    started: Instant,
    mut diagnostics: Vec<CompilerDiagnostic>,
) -> Result<HotReloadResponse> {
    let build_plat = if platform.trim().is_empty() {
        "ios-simulator"
    } else {
        platform.trim()
    };
    // Find the simulator to relaunch on before rebuilding: with no running app there is nothing
    // to reload, so say so at once rather than after a rebuild nobody can see.
    let picked_udid;
    let udid = if build_plat.eq_ignore_ascii_case("ios-simulator") {
        match pick_reload_simulator(udid, &booted_simulator_udids()) {
            Ok(u) => {
                picked_udid = u;
                Some(picked_udid.as_str())
            }
            Err(reason) => {
                return Ok(HotReloadResponse {
                    requires_full_rebuild: false,
                    ok: false,
                    ms: round_ms(started.elapsed()),
                    screenshot_path: None,
                    visible_text: Vec::new(),
                    diagnostics,
                    fallback_rebuilt: false,
                    skipped: false,
                    reason: Some(reason),
                    reloaded: Some(false),
                    rebound_swift: None,
                    rebound_objc: None,
                    rebound_symbols: None,
                    dylib_path: None,
                    module_name: None,
                    compiled_files: Vec::new(),
                    install_mode: None,
                });
            }
        }
    } else {
        udid
    };
    let build_opts =
        build_fallback_local_build_options(req, repo_real, scheme, build_plat, team_id)?;
    let fallback_variant = build_opts.effective_build_variant();
    let res = xcloom_worker::run_local_pipeline(build_opts).await?;

    let succeeded = res["status"].as_str() == Some("succeeded");
    if let Ok(build_diags) =
        serde_json::from_value::<Vec<CompilerDiagnostic>>(res["diagnostics"].clone())
    {
        diagnostics.extend(build_diags);
    }
    if !succeeded {
        if diagnostics.is_empty() {
            diagnostics.push(CompilerDiagnostic {
                severity: "error".into(),
                file: None,
                line: None,
                column: None,
                message: res["error"]
                    .as_str()
                    .or_else(|| res["error"]["message"].as_str())
                    .unwrap_or("fallback incremental build failed")
                    .to_string(),
                snippet: None,
            });
        }
        return Ok(HotReloadResponse {
            requires_full_rebuild: false,
            ok: false,
            ms: round_ms(started.elapsed()),
            screenshot_path: None,
            visible_text: Vec::new(),
            diagnostics,
            fallback_rebuilt: true,
            skipped: false,
            reason: Some("fallback incremental rebuild failed".to_string()),
            reloaded: Some(false),
            rebound_swift: None,
            rebound_objc: None,
            rebound_symbols: None,
            dylib_path: None,
            module_name: None,
            compiled_files: Vec::new(),
            install_mode: None,
        });
    }

    let app_path = res["app_path"].as_str().map(PathBuf::from);
    let mut bundle_id = String::new();
    let mut relaunched = false;
    let mut install_mode: Option<String> = None;
    let mut install_error: Option<String> = None;
    // A booted simulator is the target only of a simulator build: never a phone's or the Mac's.
    let effective_udid = fallback_simulator_udid(build_plat, udid, resolve_single_booted_sim_udid);
    let mut device_id: Option<String> = None;

    let existing_session = load_hot_session_state(repo_real);
    let had_resource_overlays = existing_session
        .as_ref()
        .is_some_and(|s| !s.session_modified_resources.is_empty() || s.needs_cumulative_repush);
    let mut overlay_reset_ok = false;
    let mut post_reset_warning: Option<String> = None;

    if let Some(ref app_p) = app_path {
        let reset_target = crate::hot_resource_reload::HotFallbackResetTarget {
            req,
            repo_real,
            platform: build_plat,
            udid: effective_udid.as_deref(),
            hot_port,
            session: existing_session.as_ref(),
        };
        // Clear persisted A2 resource overlays before reinstall while the old process is live so
        // resource-only fallback rebuilds with unchanged Mach-O LC_UUID never replay stale layers.
        let pre_reset_ok = crate::hot_resource_reload::reset_hot_resources_for_fallback(
            &reset_target,
            Duration::from_secs(2),
            1,
        )
        .await
        .is_ok();
        overlay_reset_ok = pre_reset_ok;
        let info_p = if app_p.join("Info.plist").is_file() {
            app_p.join("Info.plist")
        } else {
            app_p.join("Contents").join("Info.plist")
        };
        bundle_id = read_plist_preserving_format(&info_p)
            .ok()
            .and_then(|(pl, _)| {
                pl.get("CFBundleIdentifier")
                    .and_then(|v| v.as_string())
                    .map(String::from)
            })
            .unwrap_or_default();

        if build_plat.eq_ignore_ascii_case("ios-simulator") {
            if let (Some(sim_udid), false) = (&effective_udid, bundle_id.is_empty()) {
                let report =
                    devux::sim_delta_install::install_on_simulator(sim_udid, &bundle_id, app_p)?;
                install_mode = Some(report.install_mode.as_str().to_string());
                let agent_env = simulator_hot_agent_env(hot_port)?;
                let st = xcloom_core::simctl_runner::SimctlCommand::launch_terminating(
                    sim_udid, &bundle_id,
                )
                .envs(agent_env)
                .status()
                .context("relaunching simulator app after fallback rebuild")?;
                if !st.success() {
                    bail!("simctl launch failed for {bundle_id} on {sim_udid} after rebuild");
                }
                relaunched = true;
            }
        } else if build_plat.eq_ignore_ascii_case("macos") {
            relaunch_macos_hot_app(app_p, hot_port)?;
            relaunched = true;
        } else if is_device_platform(build_plat) && !bundle_id.is_empty() {
            // A structural edit for a phone: install the rebuilt app over USB (devicectl) and
            // relaunch it; a tunnel app re-pairs with its saved device key.
            match install_and_relaunch_on_device(udid, app_p, &bundle_id) {
                Ok(device) => {
                    device_id = Some(device);
                    relaunched = true;
                }
                Err(err) => install_error = Some(format!("{err:#}")),
            }
        }
        if relaunched && !pre_reset_ok && had_resource_overlays {
            match crate::hot_resource_reload::reset_hot_resources_for_fallback(
                &reset_target,
                Duration::from_secs(3),
                3,
            )
            .await
            {
                Ok(()) => overlay_reset_ok = true,
                Err(err) => {
                    post_reset_warning = Some(format!(
                        "rebuilt and relaunched, but clearing persisted resource overlay failed ({err:#})"
                    ));
                }
            }
        }
    }

    let reset_confirmed = !had_resource_overlays || (relaunched && overlay_reset_ok);
    let mut next_state = build_fallback_hot_session_state(
        existing_session.as_ref(),
        reset_confirmed,
        FallbackHotSessionMeta {
            scheme,
            build_plat,
            bundle_id,
            app_path,
            udid: effective_udid.clone().or(device_id),
            hot_port,
        },
    );
    next_state.build_variant = Some(fallback_variant);
    save_hot_session_state(repo_real, &next_state);

    // A phone's screen is not reachable from here, and nothing relaunched has nothing to show.
    let simulator = build_plat.eq_ignore_ascii_case("ios-simulator");
    let (screenshot_path, visible_text) = if relaunched && !is_device_platform(build_plat) {
        capture_screenshot_and_visible_text(
            repo_real,
            effective_udid.as_deref(),
            simulator,
            hot_port,
            req.screenshot,
        )
    } else {
        (None, Vec::new())
    };

    let (mut ok, mut reason) = fallback_rebuild_outcome(build_plat, relaunched);
    if let (Some(r), Some(err)) = (reason.as_mut(), install_error) {
        r.push_str(&format!(" ({err})"));
    }
    if let Some(warn) = post_reset_warning {
        ok = false;
        match reason.as_mut() {
            Some(r) => r.push_str(&format!("; {warn}")),
            None => reason = Some(warn),
        }
    }
    Ok(HotReloadResponse {
        requires_full_rebuild: false,
        ok,
        ms: round_ms(started.elapsed()),
        screenshot_path,
        visible_text,
        diagnostics,
        fallback_rebuilt: true,
        skipped: false,
        reason,
        reloaded: Some(relaunched),
        rebound_swift: None,
        rebound_objc: None,
        rebound_symbols: None,
        dylib_path: None,
        module_name: None,
        compiled_files: Vec::new(),
        install_mode,
    })
}

/// Deliver a compiled patch to a physical iOS device through a tunnel room created on this host.
/// `ok` is true only with the device's encrypted load receipt; without a room the result is an
/// explicit "unsupported", never a loopback delivery to the Mac.
async fn deliver_ios_device_patch(
    req: &HotReloadRequest,
    room: Option<&str>,
    res: DirectHotPatchResult,
    diagnostics: Vec<CompilerDiagnostic>,
    started: Instant,
) -> HotReloadResponse {
    deliver_ios_device_patch_at(
        req,
        room,
        res,
        diagnostics,
        started,
        &crate::tunnel_cli::TunnelStatePaths::home(),
        xcloom_sim::tunnel_client::DEFAULT_DEVICE_ACK_TIMEOUT,
    )
    .await
}

pub(crate) async fn deliver_ios_device_patch_at(
    req: &HotReloadRequest,
    room: Option<&str>,
    res: DirectHotPatchResult,
    mut diagnostics: Vec<CompilerDiagnostic>,
    started: Instant,
    paths: &crate::tunnel_cli::TunnelStatePaths,
    ack_timeout: Duration,
) -> HotReloadResponse {
    let mut out = HotReloadResponse {
        requires_full_rebuild: false,
        ok: false,
        ms: 0.0,
        screenshot_path: None,
        visible_text: Vec::new(),
        diagnostics: Vec::new(),
        fallback_rebuilt: false,
        skipped: false,
        reason: None,
        reloaded: Some(false),
        rebound_swift: None,
        rebound_objc: None,
        rebound_symbols: None,
        dylib_path: Some(res.dylib_path.clone()),
        module_name: Some(res.module_name.clone()),
        compiled_files: res.compiled_files.clone(),
        install_mode: None,
    };
    let outcome: Result<Value> = async {
        let Some(room) = room.map(str::trim).filter(|r| !r.is_empty()) else {
            bail!(
                "XCLOOM-HOT-DEVICE-UNSUPPORTED: platform=ios reaches a physical device only through an E2EE tunnel room, and this repo has none: the Mac's loopback hot agent port cannot reach a phone. Run `xcloom dev --device tunnel --cloudflare` (it pairs the app and saves the room for `xcloom hot`), or pass `--room-id` (MCP `room_id`) of a room from `xcloom tunnel start`"
            );
        };
        if let Some(url) = crate::tunnel_cli::saved_room_device_relay_url(paths, room) {
            crate::tunnel_cli::ensure_device_reachable_relay(&url, "`xcloom hot --platform ios`")?;
        }
        let opts = crate::tunnel_cli::TunnelPushOptions {
            dylib_path: res.dylib_path.clone(),
            room_id: Some(room.to_string()),
            accept_device: req.device_tunnel.accept_device.clone(),
            ..Default::default()
        };
        let no_prompt = |_: &str, _: &str| None;
        let confirm: &dyn Fn(&str, &str) -> Option<bool> = if req.device_tunnel.interactive {
            &crate::tunnel_cli::pairing::tty_confirm_device
        } else {
            &no_prompt
        };
        crate::tunnel_cli::push_dylib_with(&opts, paths, Some(ack_timeout), confirm).await
    }
    .await;
    match outcome {
        Ok(v) if v["confirmed"].as_bool() == Some(true) => {
            let swift = v["rebound_swift"].as_u64().unwrap_or(0) as usize;
            let objc = v["rebound_objc"].as_u64().unwrap_or(0) as usize;
            let total_rebound = swift + objc;
            if total_rebound == 0 && !res.compiled_files.is_empty() {
                let src_txt = fs::read_to_string(&res.source_file).unwrap_or_default();
                let mut diag = xcloom_canvas::check_zero_rebound_warning(
                    Some(&res.source_file),
                    &src_txt,
                    &res.module_name,
                    0,
                )
                .unwrap_or_else(|| CompilerDiagnostic {
                    severity: "error".into(),
                    file: Some(res.source_file.display().to_string()),
                    line: None,
                    column: None,
                    message: format!(
                        "hot-patch loaded into running app on device, but 0 symbols were rebound for module '{}'; rebuild with `xcloom dev` (`-enable-implicit-dynamic` / `-Wl,-interposable`)",
                        res.module_name
                    ),
                    snippet: None,
                });
                if !req.hook {
                    diag.severity = "error".into();
                }
                let msg = diag.message.clone();
                diagnostics.push(diag);
                out.ok = req.hook;
                out.reloaded = Some(false);
                out.rebound_swift = Some(0);
                out.rebound_objc = Some(0);
                out.rebound_symbols = Some(0);
                out.reason = Some(msg);
            } else {
                out.ok = true;
                out.reloaded = Some(true);
                out.rebound_swift = Some(swift);
                out.rebound_objc = Some(objc);
                out.rebound_symbols = Some(total_rebound);
                if req.screenshot {
                    let active_room = v["room_id"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| room.map(str::trim).filter(|s| !s.is_empty()));
                    if let Some(rid) = active_room {
                        let repo_base = crate::project_detect::rebase_to_native_ios_subdir(
                            fs::canonicalize(&req.repo).unwrap_or_else(|_| req.repo.clone()),
                        );
                        let out_path = repo_base.join(HOT_SCREENSHOT_REL_PATH);
                        let tun_opts = crate::device_cli::tunnel_ctl::TunnelDeviceOptions {
                            room_id: rid.to_string(),
                            accept_device: req.device_tunnel.accept_device.clone(),
                            ack_timeout,
                        };
                        let no_prompt = |_: &str, _: &str| None;
                        let confirm: &dyn Fn(&str, &str) -> Option<bool> =
                            if req.device_tunnel.interactive {
                                &crate::tunnel_cli::pairing::tty_confirm_device
                            } else {
                                &no_prompt
                            };
                        match crate::device_cli::tunnel_ctl::execute_tunnel_screenshot_at(
                            &tun_opts, &out_path, paths, confirm,
                        )
                        .await
                        {
                            Ok(_) if out_path.is_file() => {
                                out.screenshot_path = Some(out_path);
                            }
                            Ok(_) => {
                                diagnostics.push(CompilerDiagnostic {
                                    severity: "warning".into(),
                                    file: None,
                                    line: None,
                                    column: None,
                                    message: "device tunnel screenshot command succeeded without writing a PNG file".to_string(),
                                    snippet: None,
                                });
                            }
                            Err(err) => {
                                diagnostics.push(CompilerDiagnostic {
                                    severity: "warning".into(),
                                    file: None,
                                    line: None,
                                    column: None,
                                    message: format!("capturing post-reload screenshot over tunnel failed: {err:#}"),
                                    snippet: None,
                                });
                            }
                        }
                        if let Ok(tree_val) = crate::device_cli::tunnel_ctl::execute_tunnel_tree_at(
                            &tun_opts, paths, confirm,
                        )
                        .await
                        {
                            extract_visible_text_from_value(&tree_val, &mut out.visible_text);
                        }
                    }
                }
            }
        }
        Ok(_) => {
            out.ok = req.hook;
            out.reason = Some("the device did not confirm loading the patch".to_string());
        }
        Err(e) => {
            let msg = format!("{e:#}");
            diagnostics.push(CompilerDiagnostic {
                severity: "error".into(),
                file: Some(res.source_file.display().to_string()),
                line: None,
                column: None,
                message: msg.clone(),
                snippet: None,
            });
            out.ok = req.hook;
            out.reason = Some(msg);
        }
    }
    out.diagnostics = diagnostics;
    out.ms = round_ms(started.elapsed());
    out
}

const MAX_HOOK_STDIN_BYTES: usize = 64 * 1024;

pub(crate) fn is_swift_file_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
}

pub(crate) fn parse_claude_hook_file_path(raw: &[u8]) -> Option<PathBuf> {
    if raw.is_empty() {
        return None;
    }
    let slice = &raw[..raw.len().min(MAX_HOOK_STDIN_BYTES)];
    let val: Value = serde_json::from_slice(slice).ok()?;
    let path_str = val
        .get("tool_input")
        .and_then(|ti| {
            ti.get("file_path")
                .or_else(|| ti.get("path"))
                .and_then(Value::as_str)
        })
        .or_else(|| val.get("file_path").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(PathBuf::from(path_str))
}

pub(crate) fn read_hook_stdin_bounded() -> Option<Vec<u8>> {
    if std::io::stdin().is_terminal() {
        return None;
    }
    #[cfg(unix)]
    {
        let mut pfd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        // Wait at most 10ms for Claude Code's piped PostToolUse JSON; never stall on an idle pipe.
        let ready = unsafe { libc::poll(&mut pfd, 1, 10) };
        if ready <= 0 || (pfd.revents & libc::POLLIN) == 0 {
            return None;
        }
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        while out.len() < MAX_HOOK_STDIN_BYTES {
            let max_read = (MAX_HOOK_STDIN_BYTES - out.len()).min(chunk.len());
            let n = unsafe { libc::read(0, chunk.as_mut_ptr().cast(), max_read) };
            if n <= 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n as usize]);
            let mut next_pfd = libc::pollfd {
                fd: 0,
                events: libc::POLLIN,
                revents: 0,
            };
            let more = unsafe { libc::poll(&mut next_pfd, 1, 0) };
            if more <= 0 || (next_pfd.revents & libc::POLLIN) == 0 {
                break;
            }
        }
        (!out.is_empty()).then_some(out)
    }
    #[cfg(not(unix))]
    {
        let mut out = Vec::new();
        let _ = std::io::stdin()
            .take(MAX_HOOK_STDIN_BYTES as u64)
            .read_to_end(&mut out);
        (!out.is_empty()).then_some(out)
    }
}

fn skipped_hot_response(started: Instant, reason: impl Into<String>) -> HotReloadResponse {
    HotReloadResponse {
        requires_full_rebuild: false,
        ok: true,
        ms: round_ms(started.elapsed()),
        screenshot_path: None,
        visible_text: Vec::new(),
        diagnostics: Vec::new(),
        fallback_rebuilt: false,
        skipped: true,
        reason: Some(reason.into()),
        reloaded: None,
        rebound_swift: None,
        rebound_objc: None,
        rebound_symbols: None,
        dylib_path: None,
        module_name: None,
        compiled_files: Vec::new(),
        install_mode: None,
    }
}

/// Execute one complete hot-reload cycle: compile via Direct Engine `hot-index.json`, deliver to
/// the running `XCLoomHotAgent` loopback server, fall back to incremental Direct Engine rebuild
/// when structural changes require it, and capture optional screenshot + `visible_text`.
pub(crate) async fn execute_hot_reload_once(req: &HotReloadRequest) -> Result<HotReloadResponse> {
    let hook_stdin = if req.hook && req.file.is_none() {
        read_hook_stdin_bounded()
    } else {
        None
    };
    execute_hot_reload_once_with_hook_stdin(req, hook_stdin.as_deref()).await
}

pub(crate) async fn execute_hot_reload_once_with_hook_stdin(
    req: &HotReloadRequest,
    hook_stdin: Option<&[u8]>,
) -> Result<HotReloadResponse> {
    let started = Instant::now();

    // PostToolUse `--hook` fast-exit #1: parse bounded stdin JSON and immediately skip non-Swift
    // edits in < 5 ms with ZERO disk scans, ZERO `hot-index.json` reads, and ZERO simulator calls.
    let hook_file_opt = if req.hook {
        let candidate = req
            .file
            .clone()
            .or_else(|| hook_stdin.and_then(parse_claude_hook_file_path));
        if let Some(ref p) = candidate
            && !is_swift_file_path(p)
            && !devux::is_watchable_resource_path(p)
        {
            return Ok(skipped_hot_response(started, "non-swift file"));
        }
        candidate
    } else {
        None
    };

    // Validate explicit `--engine` up front so typos fail immediately instead of being ignored.
    let _ = resolve_local_build_engine(req.engine.as_deref())?;

    let repo_given = crate::project_detect::resolve_repo_dir(&req.repo)?;
    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(repo_given.clone());
    let session = load_hot_session_state(&repo_real);

    // PostToolUse `--hook` fast-exit #2: if no active hot-reload session is running, exit 0
    // immediately regardless of whether a stale `hot-index.json` exists on disk.
    if req.hook && session.is_none() {
        return Ok(skipped_hot_response(
            started,
            "no active hot-reload session",
        ));
    }
    if let Some(ref s) = session {
        renew_kept_run_simulator(s);
    }

    let allow_fallback = req.fallback_rebuild && !req.hook;

    let vcfg = XCLoomRepoConfig::load_optional(&repo_real)
        .ok()
        .flatten()
        .unwrap_or_default();
    let effective_scheme = req
        .scheme
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            session
                .as_ref()
                .map(|s| s.scheme.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| (!vcfg.scheme.trim().is_empty()).then(|| vcfg.scheme.clone()))
        .unwrap_or_default();
    let effective_platform = req
        .platform
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            session
                .as_ref()
                .map(|s| s.platform.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| (!vcfg.platform.trim().is_empty()).then(|| vcfg.platform.clone()))
        .unwrap_or_else(|| "ios-simulator".to_string());
    let work_dir = resolve_active_direct_hot_work_dir_for_platform(
        &repo_real,
        session.as_ref().and_then(|s| s.build_variant.as_ref()),
        Some(&effective_platform),
    );
    let hot_index_path = work_dir.join("hot-index.json");
    let effective_udid = req
        .udid
        .clone()
        .or_else(|| session.as_ref().and_then(|s| s.udid.clone()));
    let effective_hot_port = req
        .hot_port
        .or_else(|| session.as_ref().map(|s| s.hot_port).filter(|&p| p > 0))
        .or_else(|| {
            std::env::var("XCLOOM_HOT_PORT")
                .ok()
                .and_then(|s| s.trim().parse::<u16>().ok())
                .filter(|&p| p > 0)
        })
        .unwrap_or(DEFAULT_HOT_AGENT_PORT);

    if !hot_index_path.is_file() {
        if allow_fallback && std::env::consts::OS == "macos" {
            return run_fallback_incremental_rebuild(
                req,
                &repo_real,
                &effective_scheme,
                &effective_platform,
                effective_udid.as_deref(),
                effective_hot_port,
                &req.team_id,
                started,
                Vec::new(),
            )
            .await;
        }
        return Ok(HotReloadResponse {
            requires_full_rebuild: false,
            ok: req.hook,
            ms: round_ms(started.elapsed()),
            screenshot_path: None,
            visible_text: Vec::new(),
            diagnostics: vec![CompilerDiagnostic {
                severity: "error".into(),
                file: None,
                line: None,
                column: None,
                message: format!(
                    "no Direct Engine hot-index.json found at {}; run `xcloom dev` or `xcloom build` first (or pass fallback_rebuild: true)",
                    hot_index_path.display()
                ),
                snippet: None,
            }],
            fallback_rebuilt: false,
            skipped: false,
            reason: Some("missing hot-index.json".to_string()),
            reloaded: Some(false),
            rebound_swift: None,
            rebound_objc: None,
            rebound_symbols: None,
            dylib_path: None,
            module_name: None,
            compiled_files: Vec::new(),
            install_mode: None,
        });
    }

    let effective_file_req = req.file.as_ref().or(hook_file_opt.as_ref());
    let file_path = match effective_file_req {
        Some(f) if f.is_absolute() => f.clone(),
        Some(f) => repo_given.join(f),
        None => PathBuf::new(),
    };
    if !file_path.as_os_str().is_empty() && devux::is_watchable_resource_path(&file_path) {
        match crate::hot_resource_reload::execute_hot_resource_reload(
            crate::hot_resource_reload::HotResourceReloadCtx {
                req,
                repo_real: &repo_real,
                work_dir: &work_dir,
                file_path: &file_path,
                effective_platform: &effective_platform,
                effective_udid: effective_udid.as_deref(),
                effective_hot_port,
                session: session.as_ref(),
                allow_fallback,
                started,
            },
        )
        .await?
        {
            crate::hot_resource_reload::HotResourceReloadStep::Respond(resp) => return Ok(*resp),
            crate::hot_resource_reload::HotResourceReloadStep::FallbackRebuild(diags) => {
                return run_fallback_incremental_rebuild(
                    req,
                    &repo_real,
                    &effective_scheme,
                    &effective_platform,
                    effective_udid.as_deref(),
                    effective_hot_port,
                    &req.team_id,
                    started,
                    diags,
                )
                .await;
            }
        }
    }
    let is_ios_device = effective_platform.eq_ignore_ascii_case("ios")
        || effective_platform.eq_ignore_ascii_case("iphoneos");
    let (signing_material, eff_team) = resolve_hot_signing_material(req, is_ios_device)?;

    let hot_opts = DirectHotPatchOptions {
        run: Default::default(),
        work_dir,
        file_path: file_path.clone(),
        scheme_or_target: (!effective_scheme.is_empty()).then(|| effective_scheme.clone()),
        platform: Some(effective_platform.clone()),
        out_dylib: req.out_dylib.clone(),
        developer_dir: req.developer_dir.clone(),
        team_id: eff_team.clone(),
        signing_material,
    };

    let patch_res = tokio::task::spawn_blocking(move || build_direct_hot_dylib(&hot_opts))
        .await
        .context("joining direct hot-patch compile task")?;

    match patch_res {
        Ok(res) if !res.requires_full_rebuild => {
            let mut diagnostics = Vec::new();
            if !res.hot_ready {
                let msg = format_non_hot_ready_message(&res);
                diagnostics.push(CompilerDiagnostic {
                    severity: "error".into(),
                    file: Some(res.source_file.display().to_string()),
                    line: None,
                    column: None,
                    message: msg.clone(),
                    snippet: None,
                });
                if allow_fallback && std::env::consts::OS == "macos" {
                    return run_fallback_incremental_rebuild(
                        req,
                        &repo_real,
                        &effective_scheme,
                        &effective_platform,
                        effective_udid.as_deref(),
                        effective_hot_port,
                        &eff_team,
                        started,
                        diagnostics,
                    )
                    .await;
                }
                return Ok(HotReloadResponse {
                    requires_full_rebuild: false,
                    ok: req.hook,
                    ms: round_ms(started.elapsed()),
                    screenshot_path: None,
                    visible_text: Vec::new(),
                    diagnostics,
                    fallback_rebuilt: false,
                    skipped: false,
                    reason: Some(msg),
                    reloaded: Some(false),
                    rebound_swift: None,
                    rebound_objc: None,
                    rebound_symbols: None,
                    dylib_path: Some(res.dylib_path),
                    module_name: Some(res.module_name),
                    compiled_files: res.compiled_files,
                    install_mode: None,
                });
            }

            if is_ios_device {
                let room = req
                    .device_tunnel
                    .room_id
                    .clone()
                    .or_else(|| session.as_ref().and_then(|s| s.room_id.clone()));
                return Ok(deliver_ios_device_patch(
                    req,
                    room.as_deref(),
                    res,
                    diagnostics,
                    started,
                )
                .await);
            }
            let tok = resolve_loopback_token(
                effective_hot_port,
                Some(&repo_real),
                effective_udid.as_deref(),
            );
            let delivery = send_loopback_reload_with_token(
                effective_hot_port,
                &res.dylib_path,
                tok.as_deref(),
            );
            let (
                reloaded,
                rebound_swift,
                rebound_objc,
                rebound_symbols,
                reload_failed,
                fail_reason,
            ) = match delivery {
                Ok(rec) if rec.ok => {
                    if rec.rebound_symbols == 0 && !res.compiled_files.is_empty() {
                        let src_txt = fs::read_to_string(&res.source_file).unwrap_or_default();
                        let mut diag = xcloom_canvas::check_zero_rebound_warning(
                                Some(&res.source_file),
                                &src_txt,
                                &res.module_name,
                                0,
                            )
                            .unwrap_or_else(|| CompilerDiagnostic {
                                severity: "error".into(),
                                file: Some(res.source_file.display().to_string()),
                                line: None,
                                column: None,
                                message: format!(
                                    "hot-patch loaded into running app, but 0 symbols were rebound for module '{}'; rebuild with `xcloom dev` (`-enable-implicit-dynamic` / `-Wl,-interposable`)",
                                    res.module_name
                                ),
                                snippet: None,
                            });
                        if !req.hook {
                            diag.severity = "error".into();
                        }
                        let msg = diag.message.clone();
                        diagnostics.push(diag);
                        (Some(false), Some(0), Some(0), Some(0), true, Some(msg))
                    } else {
                        (
                            Some(true),
                            Some(rec.rebound_swift),
                            Some(rec.rebound_objc),
                            Some(rec.rebound_symbols),
                            false,
                            None,
                        )
                    }
                }
                Ok(rec) => {
                    let msg = rec
                        .error
                        .unwrap_or_else(|| "host agent rejected hot-patch dlopen".to_string());
                    diagnostics.push(CompilerDiagnostic {
                        severity: "error".into(),
                        file: Some(res.source_file.display().to_string()),
                        line: None,
                        column: None,
                        message: msg.clone(),
                        snippet: None,
                    });
                    (Some(false), Some(0), Some(0), Some(0), true, Some(msg))
                }
                Err(err) => {
                    let msg = format!(
                            "hot-patch compiled, but XCLoomHotAgent on 127.0.0.1:{effective_hot_port} did not confirm reload: {err:#}"
                        );
                    diagnostics.push(CompilerDiagnostic {
                        severity: if req.hook {
                            "warning".into()
                        } else {
                            "error".into()
                        },
                        file: Some(res.source_file.display().to_string()),
                        line: None,
                        column: None,
                        message: msg.clone(),
                        snippet: None,
                    });
                    (Some(false), None, None, None, true, Some(msg))
                }
            };

            if reload_failed && allow_fallback && std::env::consts::OS == "macos" {
                return run_fallback_incremental_rebuild(
                    req,
                    &repo_real,
                    &effective_scheme,
                    &effective_platform,
                    effective_udid.as_deref(),
                    effective_hot_port,
                    &eff_team,
                    started,
                    diagnostics,
                )
                .await;
            }

            // Hook mode reports one line and drops visible text, so it skips the capture (an
            // agent round trip plus `simctl list`, ~0.3-0.5 s) unless a screenshot was asked for.
            let capture = req.screenshot || !req.hook;
            let (screenshot_path, visible_text) = if reloaded == Some(true) && capture {
                capture_screenshot_and_visible_text(
                    &repo_real,
                    effective_udid.as_deref(),
                    effective_platform.eq_ignore_ascii_case("ios-simulator"),
                    effective_hot_port,
                    req.screenshot,
                )
            } else {
                (None, Vec::new())
            };

            Ok(HotReloadResponse {
                requires_full_rebuild: false,
                ok: if reload_failed { req.hook } else { true },
                ms: round_ms(started.elapsed()),
                screenshot_path,
                visible_text,
                diagnostics,
                fallback_rebuilt: false,
                skipped: false,
                reason: fail_reason,
                reloaded,
                rebound_swift,
                rebound_objc,
                rebound_symbols,
                dylib_path: Some(res.dylib_path),
                module_name: Some(res.module_name),
                compiled_files: res.compiled_files,
                install_mode: None,
            })
        }
        Ok(res) => {
            let reason = res
                .rebuild_reason
                .unwrap_or_else(|| "structural Swift change requires full rebuild".to_string());
            let diag = CompilerDiagnostic {
                severity: if allow_fallback {
                    "warning".into()
                } else {
                    "error".into()
                },
                file: Some(res.source_file.display().to_string()),
                line: None,
                column: None,
                message: reason.clone(),
                snippet: None,
            };
            if allow_fallback && std::env::consts::OS == "macos" {
                return run_fallback_incremental_rebuild(
                    req,
                    &repo_real,
                    &effective_scheme,
                    &effective_platform,
                    effective_udid.as_deref(),
                    effective_hot_port,
                    &eff_team,
                    started,
                    vec![diag],
                )
                .await;
            }
            Ok(HotReloadResponse {
                requires_full_rebuild: true,
                ok: req.hook,
                ms: round_ms(started.elapsed()),
                screenshot_path: None,
                visible_text: Vec::new(),
                diagnostics: vec![diag],
                fallback_rebuilt: false,
                skipped: false,
                reason: Some(reason),
                reloaded: Some(false),
                rebound_swift: None,
                rebound_objc: None,
                rebound_symbols: None,
                dylib_path: None,
                module_name: Some(res.module_name),
                compiled_files: res.compiled_files,
                install_mode: None,
            })
        }
        Err(err) => {
            let err_str = format!("{err:#}");
            if is_no_modified_files_error(&err_str) {
                return Ok(skipped_hot_response(
                    started,
                    "no modified Swift files since last build",
                ));
            }
            let mut diagnostics = parse_xcode_diagnostics(&err_str, Some(&repo_real), 25);
            if diagnostics.is_empty() {
                diagnostics.push(CompilerDiagnostic {
                    severity: "error".into(),
                    file: (!file_path.as_os_str().is_empty())
                        .then(|| file_path.display().to_string()),
                    line: None,
                    column: None,
                    message: err_str.clone(),
                    snippet: None,
                });
            }
            if allow_fallback
                && is_structural_or_index_fallback_error(&err_str)
                && std::env::consts::OS == "macos"
            {
                return run_fallback_incremental_rebuild(
                    req,
                    &repo_real,
                    &effective_scheme,
                    &effective_platform,
                    effective_udid.as_deref(),
                    effective_hot_port,
                    &eff_team,
                    started,
                    diagnostics,
                )
                .await;
            }
            Ok(HotReloadResponse {
                requires_full_rebuild: false,
                ok: req.hook,
                ms: round_ms(started.elapsed()),
                screenshot_path: None,
                visible_text: Vec::new(),
                diagnostics,
                fallback_rebuilt: false,
                skipped: false,
                reason: Some(err_str),
                reloaded: Some(false),
                rebound_swift: None,
                rebound_objc: None,
                rebound_symbols: None,
                dylib_path: None,
                module_name: None,
                compiled_files: Vec::new(),
                install_mode: None,
            })
        }
    }
}

/// MCP `xcloom_hot` arguments. Same meaning as the `xcloom hot --reload` flags; `room_id` and
/// `accept_device` select and approve the tunnel room for `platform: "ios"`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct HotMcpOptions {
    #[serde(alias = "repo")]
    pub(crate) repo_dir: Option<PathBuf>,
    pub(crate) file: Option<PathBuf>,
    pub(crate) scheme: Option<String>,
    pub(crate) platform: Option<String>,
    pub(crate) udid: Option<String>,
    pub(crate) hot_port: Option<std::num::NonZeroU16>,
    pub(crate) screenshot: bool,
    pub(crate) fallback_rebuild: Option<bool>,
    pub(crate) room_id: Option<String>,
    pub(crate) accept_device: Option<String>,
}

fn non_blank(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

impl From<HotMcpOptions> for HotReloadRequest {
    fn from(o: HotMcpOptions) -> Self {
        Self {
            repo: o
                .repo_dir
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| PathBuf::from(".")),
            file: o.file.filter(|p| !p.as_os_str().is_empty()),
            scheme: non_blank(o.scheme),
            platform: non_blank(o.platform),
            udid: non_blank(o.udid),
            hot_port: o.hot_port.map(std::num::NonZeroU16::get),
            screenshot: o.screenshot,
            fallback_rebuild: o.fallback_rebuild.unwrap_or(true),
            hook: false,
            quiet: true,
            developer_dir: None,
            cloned_source_packages_dir: None,
            out_dylib: None,
            engine: None,
            team_id: String::new(),
            signing: SigningInputs::default(),
            adhoc_inspect: false,
            device_tunnel: HotDeviceTunnel {
                room_id: non_blank(o.room_id),
                accept_device: non_blank(o.accept_device),
                interactive: false,
            },
        }
    }
}

/// Build [`HotReloadRequest`] from MCP `xcloom_hot` arguments (typed: wrong JSON types and
/// ports outside 1..=65535 are errors).
pub(crate) fn hot_reload_request_from_mcp(args_obj: &Value) -> Result<HotReloadRequest> {
    let opts: HotMcpOptions =
        serde_json::from_value(args_obj.clone()).map_err(|e| anyhow::anyhow!("xcloom_hot: {e}"))?;
    Ok(opts.into())
}

/// MCP `xcloom_hot` tool handler.
pub(crate) async fn run_mcp_hot(args_obj: &Value) -> Result<String> {
    if let Some(action) = args_obj
        .get("action")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "reload")
    {
        return crate::hot_session_cli::run_mcp_hot_session(action, args_obj).await;
    }
    let req = hot_reload_request_from_mcp(args_obj)?;
    let resp = execute_hot_reload_once(&req).await?;
    Ok(serde_json::to_string_pretty(&mcp_hot_document(&resp)?)?)
}

/// The MCP `xcloom_hot` result for `resp`: the response, and on failure the `error` object
/// `xcloom hot --reload --json` gives for it ([`hot_reload_outcome`]), so no running app is
/// `no_booted_simulator` with `next_command: xcloom run` in both.
pub(crate) fn mcp_hot_document(resp: &HotReloadResponse) -> Result<Value> {
    let mut doc = serde_json::to_value(resp)?;
    if let (_, Err(err)) = hot_reload_outcome(resp) {
        let rendered =
            crate::output::render_cli_error_json(&err, crate::output::error_exit_code(&err));
        doc["error"] = rendered["error"].clone();
    }
    Ok(doc)
}

#[cfg(test)]
#[path = "hot_reload_cli_tests.rs"]
mod hot_reload_cli_tests;

#[cfg(test)]
#[path = "hot_reload_device_tests.rs"]
mod device_tests;
