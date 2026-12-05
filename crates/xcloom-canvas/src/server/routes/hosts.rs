//! Preview host lifecycle routes: list, boot, stop, and shutdown warm offscreen hosts.

#[cfg(target_os = "macos")]
use super::super::http_util::{infer_swift_module_name, ApiError};
use super::super::http_util::{
    is_regular_non_symlink, json_error, map_anyhow_error, parse_optional_json,
    write_artifact_if_safe, ApiResult,
};
use super::super::state::CanvasServerState;
use super::frames::fetch_agent_png;
use crate::dag::{validate_node_id, DiscoveredAppScreen, MACOS_PREVIEW_HOST_KIND};
use crate::host_pool::{
    extract_preview_body, node_host_env_vars, synthesize_preview_harness_swift_with_body,
};
#[cfg(not(target_os = "macos"))]
use crate::EvictedHostSummary;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::time::Duration;

pub(crate) fn router() -> Router<CanvasServerState> {
    Router::new()
        .route("/hosts", get(handle_get_hosts))
        .route("/hosts/shutdown", post(handle_post_shutdown_hosts))
        .route("/nodes/{id}/host/boot", post(handle_post_boot_node_host))
        .route("/nodes/{id}/host/stop", post(handle_post_stop_node_host))
}

pub(crate) async fn handle_get_hosts(State(state): State<CanvasServerState>) -> Json<Value> {
    let pool = state.host_pool.lock().await;
    Json(json!({
        "ok": true,
        "max_warm_hosts": pool.max_warm_hosts(),
        "active_count": pool.active_count(),
        "active_node_ids": pool.active_node_ids(),
        "lru_node_id": pool.lru_node_id(),
    }))
}

pub(crate) async fn handle_post_shutdown_hosts(
    State(state): State<CanvasServerState>,
) -> ApiResult<Json<Value>> {
    let evicted = state
        .shutdown_all_hosts(true)
        .await
        .map_err(map_anyhow_error)?;
    Ok(Json(json!({
        "ok": true,
        "evicted": evicted,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct BootNodeHostRequest {
    pub screen_name: Option<String>,
    pub rel_path: Option<String>,
    pub kind: Option<String>,
    #[serde(default)]
    pub spawn: bool,
}

#[cfg(target_os = "macos")]
pub(crate) struct ChildBootGuard(pub(crate) Option<std::process::Child>);

#[cfg(target_os = "macos")]
impl ChildBootGuard {
    fn take(&mut self) -> Option<std::process::Child> {
        self.0.take()
    }
}

#[cfg(target_os = "macos")]
impl Drop for ChildBootGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) async fn await_hot_agent_ready_port(
    ready_listener: tokio::net::TcpListener,
    child: &mut std::process::Child,
    timeout_dur: Duration,
) -> std::result::Result<u16, ApiError> {
    use tokio::io::AsyncReadExt;

    let handshake = async {
        let mut crash_poll = tokio::time::interval(Duration::from_millis(25));
        crash_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut stream = loop {
            tokio::select! {
                acc = ready_listener.accept() => {
                    let (s, _) = acc.map_err(|e| {
                        json_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("failed accepting XCLoomHotAgent ready handshake: {e}"),
                        )
                    })?;
                    break s;
                }
                _ = crash_poll.tick() => {
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            return Err(json_error(
                                StatusCode::UNPROCESSABLE_ENTITY,
                                format!("preview host exited prematurely ({status}) before XCLoomHotAgent ready handshake"),
                            ));
                        }
                        Ok(None) => {}
                        Err(e) => {
                            return Err(json_error(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!("failed polling preview host child status: {e}"),
                            ));
                        }
                    }
                }
            }
        };

        let mut buf = [0u8; 64];
        let mut total = 0usize;
        while total < buf.len() {
            let n = stream.read(&mut buf[total..]).await.map_err(|e| {
                json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed reading XCLoomHotAgent READY line: {e}"),
                )
            })?;
            if n == 0 {
                break;
            }
            total += n;
            if buf[..total].contains(&b'\n') {
                break;
            }
        }
        let line = std::str::from_utf8(&buf[..total]).unwrap_or("").trim();
        let port = line
            .strip_prefix("READY ")
            .and_then(|s| s.trim().parse::<u16>().ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| {
                json_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("malformed XCLoomHotAgent ready payload: '{line}'"),
                )
            })?;

        if let Ok(Some(status)) = child.try_wait() {
            return Err(json_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!(
                    "preview host exited immediately ({status}) after XCLoomHotAgent ready handshake"
                ),
            ));
        }
        Ok(port)
    };

    tokio::time::timeout(timeout_dur, handshake)
        .await
        .map_err(|_| {
            json_error(
                StatusCode::GATEWAY_TIMEOUT,
                "timed out waiting for XCLoomHotAgent READY <port> handshake",
            )
        })?
}

pub(crate) async fn handle_post_boot_node_host(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let req: BootNodeHostRequest = parse_optional_json(&body)?;

    let (node, target_screen, candidate_sources, preview_body) = {
        let ws = state.workspace.lock().await;
        let node = ws
            .get_node(&id)
            .cloned()
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        // Discover screens in the node's own worktree (its sources may differ from the root).
        let discovered = crate::dag::discover_app_screens(&node.worktree_dir).unwrap_or_default();
        let swift_files = ws.list_node_swift_files(&id).unwrap_or_default();

        let matched = if let Some(ref want_name) = req.screen_name {
            discovered.iter().find(|s| s.name == *want_name).cloned()
        } else if let Some(ref want_rel) = req.rel_path {
            discovered.iter().find(|s| s.rel_path == *want_rel).cloned()
        } else {
            discovered
                .iter()
                .find(|s| s.name == node.label || node.label.contains(&s.name))
                .cloned()
                .or_else(|| discovered.into_iter().next())
        };

        let screen = matched.unwrap_or_else(|| DiscoveredAppScreen {
            name: req
                .screen_name
                .clone()
                .unwrap_or_else(|| node.label.clone()),
            rel_path: req
                .rel_path
                .clone()
                .or_else(|| swift_files.first().cloned())
                .unwrap_or_else(|| "Sources/ContentView.swift".to_string()),
            // An explicit, undiscovered screen name is treated as a SwiftUI view type name.
            kind: req.kind.clone().unwrap_or_else(|| {
                if req.screen_name.is_some() {
                    "view".to_string()
                } else {
                    "preview".to_string()
                }
            }),
            line: 1,
            deep_link_url: node.env.deep_link_url.clone(),
        });

        // `#Preview` screens mount the macro's closure body, never the preview's display name.
        let body = (screen.kind == "preview")
            .then(|| ws.read_node_file(&id, &screen.rel_path).ok())
            .flatten()
            .and_then(|src| extract_preview_body(&src, screen.line));

        let mut sources = Vec::new();
        if req.spawn {
            for rel in &swift_files {
                if let Ok(src_txt) = ws.read_node_file(&id, rel)
                    && !src_txt.contains("@main")
                {
                    let abs = node.worktree_dir.join(rel);
                    if is_regular_non_symlink(&abs) {
                        sources.push(abs);
                    }
                }
            }
        }
        (node, screen, sources, body)
    };

    // Synthesize an isolated macOS `NSHostingView` harness (`@main`) mounting the screen.
    let harness_swift =
        synthesize_preview_harness_swift_with_body(&target_screen, preview_body.as_deref());
    let node_dir = node
        .frame_png_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| node.worktree_dir.clone());
    let harness_path = node_dir.join("PreviewHarnessMain.swift");
    write_artifact_if_safe(&harness_path, harness_swift.as_bytes());

    let host_env_pairs = node_host_env_vars(&node.env);
    let host_env_map: std::collections::BTreeMap<String, String> =
        host_env_pairs.iter().cloned().collect();

    #[cfg(target_os = "macos")]
    let (spawned, control_port, pid, evicted) = if req.spawn {
        use crate::agent_dylib::{ensure_hot_agent_dylib, hot_agent_injection_env_with_token};
        use crate::hot_reload::{hot_reload_host_flags, register_hot_agent_token};
        use std::process::Command;
        use xcloom_core::config::ApplePlatform;

        let harness_for_compile = harness_path.clone();
        let host_bin = node_dir.join("preview_host_bin");
        let host_bin_for_compile = host_bin.clone();
        let mod_name = infer_swift_module_name(&target_screen.rel_path);

        let agent_dylib =
            tokio::task::spawn_blocking(move || -> std::result::Result<PathBuf, ApiError> {
                let dylib =
                    ensure_hot_agent_dylib(ApplePlatform::MacOs, std::env::consts::ARCH, None)
                        .map_err(map_anyhow_error)?;

                let mut build = Command::new("/usr/bin/xcrun");
                build.args(["swiftc", "-parse-as-library", "-module-name", &mod_name]);
                for flag in hot_reload_host_flags() {
                    build.arg(flag);
                }
                for src in &candidate_sources {
                    build.arg(src);
                }
                build
                    .arg(&harness_for_compile)
                    .arg("-o")
                    .arg(&host_bin_for_compile);

                let out = build
                    .output()
                    .map_err(|e| map_anyhow_error(anyhow::Error::from(e)))?;
                if !out.status.success() {
                    return Err(json_error(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!(
                            "swiftc preview harness compile failed: {}",
                            String::from_utf8_lossy(&out.stderr)
                        ),
                    ));
                }
                Ok(dylib)
            })
            .await
            .map_err(|e| {
                map_anyhow_error(anyhow::anyhow!("preview host compile task failed: {e}"))
            })??;

        let ready_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| map_anyhow_error(anyhow::Error::from(e)))?;
        let ready_port = ready_listener
            .local_addr()
            .map_err(|e| map_anyhow_error(anyhow::Error::from(e)))?
            .port();

        let runner_token = xcloom_sim::runtime_launch::generate_runner_token();
        let runner_token_for_spawn = runner_token.clone();
        let env_pairs_for_spawn = host_env_pairs.clone();
        let child = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(&host_bin);
            cmd.envs(hot_agent_injection_env_with_token(
                &agent_dylib,
                0,
                false,
                &runner_token_for_spawn,
            ))
            .env("XCLOOM_HOT_PORT", "0")
            .env("XCLOOM_NODE_PORT", "0")
            .env("XCLOOM_HOT_READY_PORT", ready_port.to_string())
            .envs(
                env_pairs_for_spawn
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str())),
            );
            cmd.spawn()
        })
        .await
        .map_err(|e| map_anyhow_error(anyhow::anyhow!("preview host spawn task failed: {e}")))?
        .map_err(|e| map_anyhow_error(anyhow::Error::from(e)))?;

        let child_pid = child.id();
        let mut boot_guard = ChildBootGuard(Some(child));
        let bound_port = await_hot_agent_ready_port(
            ready_listener,
            boot_guard.0.as_mut().expect("child present"),
            Duration::from_secs(5),
        )
        .await?;
        register_hot_agent_token(bound_port, &runner_token);
        let live_child = boot_guard.take().expect("child present");

        let evicted_out = state
            .register_child_host(&id, live_child, bound_port)
            .await
            .map_err(map_anyhow_error)?;
        (true, Some(bound_port), Some(child_pid), evicted_out)
    } else {
        (false, None, None, Vec::new())
    };
    #[cfg(not(target_os = "macos"))]
    let (spawned, control_port, pid, evicted): (
        bool,
        Option<u16>,
        Option<u32>,
        Vec<EvictedHostSummary>,
    ) = {
        let _ = (&req.spawn, &candidate_sources);
        (false, None, None, Vec::new())
    };

    if spawned {
        // Capture the first real frame so the card shows what the host actually rendered.
        if let Some(port) = control_port
            && let Some(png) = fetch_agent_png(&state.http_client, port).await
        {
            state.record_live_frame(&id, &png).await;
        }
    }

    Ok(Json(json!({
        "ok": true,
        "node_id": id,
        "screen": target_screen,
        "harness_path": harness_path,
        "harness_swift": harness_swift,
        "host_env": host_env_map,
        "spawned": spawned,
        "control_port": control_port,
        "pid": pid,
        "evicted": evicted,
        "host_kind": MACOS_PREVIEW_HOST_KIND,
        "note": "Preview host renders the SwiftUI view in a macOS NSHostingView process on this Mac. It is not an iOS Simulator: UIKit-only APIs, iOS safe areas, and device metrics are not reproduced.",
    })))
}

pub(crate) async fn handle_post_stop_node_host(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let summary = state
        .stop_node_host(&id, true)
        .await
        .map_err(map_anyhow_error)?;
    Ok(Json(json!({
        "ok": true,
        "node_id": id,
        "stopped": summary.is_some(),
        "evicted": summary,
    })))
}

// ---------------------------------------------------------------------------
// Canvas Tier 3: Single-Focused-Node Live Stream, Continuous Gestures & Multi-Surface
// ---------------------------------------------------------------------------
