//! Thin CLI and MCP wrappers for Canvas `matrix-act` (4-cell 1x composite trait/viewport sweep)
//! and `broadcast` ("Ghost-Hand" multi-branch synchronized gesture broadcast).
//!
//! Dispatches directly through `xcloom-canvas`'s HTTP routes (`/api/canvas/nodes/:id/matrix-act`
//! and `/api/canvas/gestures/broadcast`), either against a running `--server-url` or against an
//! ephemeral in-process `xcloom_canvas::build_canvas_router` instance so zero business logic is
//! duplicated in `xcloom-cli`.

use anyhow::{bail, Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use xcloom_canvas::server::SESSION_TOKEN_HEADER;
use xcloom_canvas::{build_canvas_router, CanvasServerState, MatrixActionSpec};
use xcloom_sim::SettleMode;

fn default_repo() -> PathBuf {
    PathBuf::from(".")
}
fn default_node() -> String {
    "root".to_string()
}

/// Shared clap-free options for `xcloom canvas matrix-act` and MCP `xcloom_canvas` (`action: "matrix_act"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CanvasMatrixActOptions {
    #[serde(alias = "repo_dir")]
    pub repo: PathBuf,
    #[serde(alias = "node_id")]
    pub node: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_accessibility_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settle: Option<SettleMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_socket: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_png: Option<PathBuf>,
    pub json: bool,
}

impl Default for CanvasMatrixActOptions {
    fn default() -> Self {
        Self {
            repo: default_repo(),
            node: default_node(),
            op: None,
            target: None,
            target_accessibility_id: None,
            text: None,
            x: None,
            y: None,
            settle: None,
            udid: None,
            bundle_id: None,
            probe_port: None,
            probe_socket: None,
            server_url: None,
            session_token: None,
            out_png: None,
            json: false,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct CanvasMatrixActArgs {
    /// Repository root that holds the `.xcloom/canvas` workspace
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Canvas node ID to capture the 4-cell matrix on
    #[arg(long, default_value = "root")]
    pub node: String,
    /// Optional UI action executed before the 4-cell sweep (`tap`, `type`, `swipe`, or `none`)
    #[arg(long)]
    pub op: Option<String>,
    /// Element selector targeted by `--op` (e.g. `@e2` or `label:Continue`)
    #[arg(long)]
    pub target: Option<String>,
    /// Accessibility identifier targeted by `--op`
    #[arg(long = "target-accessibility-id")]
    pub target_accessibility_id: Option<String>,
    /// Text input when `--op type` is used
    #[arg(long)]
    pub text: Option<String>,
    /// Normalized or point X coordinate for `--op`
    #[arg(long)]
    pub x: Option<f64>,
    /// Normalized or point Y coordinate for `--op`
    #[arg(long)]
    pub y: Option<f64>,
    /// Explicit booted iOS Simulator UUID running the matrix probe
    #[arg(long)]
    pub udid: Option<String>,
    /// Installed app bundle identifier on `--udid`
    #[arg(long = "bundle-id")]
    pub bundle_id: Option<String>,
    /// Explicit loopback TCP port of the running `MatrixProbeClient` endpoint
    #[arg(long = "probe-port")]
    pub probe_port: Option<u16>,
    /// Explicit Unix domain socket path of the running `MatrixProbeClient` endpoint
    #[arg(long = "probe-socket")]
    pub probe_socket: Option<PathBuf>,
    /// Optional running `xcloom canvas serve` base URL (`http://127.0.0.1:7878/?token=...`)
    #[arg(long = "server-url")]
    pub server_url: Option<String>,
    /// Optional path to also copy the stitched 2x2 composite PNG to
    #[arg(long = "out-png")]
    pub out_png: Option<PathBuf>,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
}

impl From<&CanvasMatrixActArgs> for CanvasMatrixActOptions {
    fn from(a: &CanvasMatrixActArgs) -> Self {
        Self {
            repo: a.repo.clone(),
            node: a.node.clone(),
            op: a.op.clone(),
            target: a.target.clone(),
            target_accessibility_id: a.target_accessibility_id.clone(),
            text: a.text.clone(),
            x: a.x,
            y: a.y,
            settle: None,
            udid: a.udid.clone(),
            bundle_id: a.bundle_id.clone(),
            probe_port: a.probe_port,
            probe_socket: a.probe_socket.clone(),
            server_url: a.server_url.clone(),
            session_token: None,
            out_png: a.out_png.clone(),
            json: a.json,
        }
    }
}

/// Shared clap-free options for `xcloom canvas broadcast` and MCP `xcloom_canvas` (`action: "broadcast"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CanvasBroadcastOptions {
    #[serde(alias = "repo_dir")]
    pub repo: PathBuf,
    #[serde(alias = "nodes")]
    pub node_ids: Vec<String>,
    pub kind: String,
    pub x: f64,
    pub y: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_x: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_y: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_accessibility_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub align_delay_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settle: Option<SettleMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gesture: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_png: Option<PathBuf>,
    pub json: bool,
}

impl Default for CanvasBroadcastOptions {
    fn default() -> Self {
        Self {
            repo: default_repo(),
            node_ids: Vec::new(),
            kind: "tap".to_string(),
            x: 0.5,
            y: 0.5,
            end_x: None,
            end_y: None,
            text: None,
            target_accessibility_id: None,
            align_delay_ms: None,
            settle: None,
            gesture: None,
            server_url: None,
            session_token: None,
            out_png: None,
            json: false,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct CanvasBroadcastArgs {
    /// Repository root that holds the `.xcloom/canvas` workspace
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Target Canvas node IDs (comma-separated or repeatable `--node`, 1..=8 nodes)
    #[arg(
        long = "node",
        visible_alias = "nodes",
        value_delimiter = ',',
        required = true
    )]
    pub node_ids: Vec<String>,
    /// Gesture kind to broadcast (`tap`, `double_tap`, `long_press`, `drag`, `scroll`, or `type_text`)
    #[arg(long, default_value = "tap")]
    pub kind: String,
    /// Normalized X coordinate in `0.0..=1.0` (fallback when `--target-accessibility-id` is absent)
    #[arg(long, default_value_t = 0.5)]
    pub x: f64,
    /// Normalized Y coordinate in `0.0..=1.0` (fallback when `--target-accessibility-id` is absent)
    #[arg(long, default_value_t = 0.5)]
    pub y: f64,
    /// Normalized drag end X coordinate in `0.0..=1.0` (for `--kind drag`)
    #[arg(long = "end-x")]
    pub end_x: Option<f64>,
    /// Normalized drag end Y coordinate in `0.0..=1.0` (for `--kind drag`)
    #[arg(long = "end-y")]
    pub end_y: Option<f64>,
    /// Text payload when `--kind type_text` is used
    #[arg(long)]
    pub text: Option<String>,
    /// Accessibility identifier or label resolved per node before falling back to `(x, y)`
    #[arg(long = "target-accessibility-id", visible_alias = "target")]
    pub target_accessibility_id: Option<String>,
    /// Common-start barrier delay in milliseconds across all target nodes (default: 25)
    #[arg(long = "align-delay-ms")]
    pub align_delay_ms: Option<u64>,
    /// Optional running `xcloom canvas serve` base URL (`http://127.0.0.1:7878/?token=...`)
    #[arg(long = "server-url")]
    pub server_url: Option<String>,
    /// Optional path to also copy the horizontal comparison strip PNG to
    #[arg(long = "out-png")]
    pub out_png: Option<PathBuf>,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
}

impl From<&CanvasBroadcastArgs> for CanvasBroadcastOptions {
    fn from(a: &CanvasBroadcastArgs) -> Self {
        Self {
            repo: a.repo.clone(),
            node_ids: a.node_ids.clone(),
            kind: a.kind.clone(),
            x: a.x,
            y: a.y,
            end_x: a.end_x,
            end_y: a.end_y,
            text: a.text.clone(),
            target_accessibility_id: a.target_accessibility_id.clone(),
            align_delay_ms: a.align_delay_ms,
            settle: None,
            gesture: None,
            server_url: a.server_url.clone(),
            session_token: None,
            out_png: a.out_png.clone(),
            json: a.json,
        }
    }
}

fn split_server_url_and_token(
    raw_url: &str,
    explicit_tok: Option<&str>,
) -> (String, Option<String>) {
    let trimmed = raw_url.trim().trim_end_matches('/');
    if let Some((base, query)) = trimmed.split_once('?') {
        let mut extracted = explicit_tok.map(str::to_string);
        if extracted.is_none() {
            for kv in query.split('&') {
                if let Some((k, v)) = kv.split_once('=')
                    && k == "token"
                    && !v.is_empty()
                {
                    extracted = Some(v.to_string());
                    break;
                }
            }
        }
        (base.trim_end_matches('/').to_string(), extracted)
    } else {
        (trimmed.to_string(), explicit_tok.map(str::to_string))
    }
}

async fn post_canvas_api_json(
    repo: &Path,
    server_url: Option<&str>,
    session_token: Option<&str>,
    api_path: &str,
    payload: &Value,
) -> Result<Value> {
    let client = xcloom_core::http_client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(60))
        .build()
        .context("building Canvas loopback HTTP client")?;

    if let Some(raw_srv) = server_url.map(str::trim).filter(|s| !s.is_empty()) {
        let (base, tok) = split_server_url_and_token(raw_srv, session_token);
        let mut req = client.post(format!("{base}{api_path}")).json(payload);
        if let Some(t) = tok {
            req = req.header(SESSION_TOKEN_HEADER, t);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("POST {base}{api_path}"))?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !status.is_success() {
            let msg = body["error"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| body.to_string());
            bail!("canvas endpoint {api_path} failed ({status}): {msg}");
        }
        return Ok(body);
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("binding ephemeral loopback listener for canvas command")?;
    let addr = listener.local_addr()?;
    let state = CanvasServerState::from_repo(repo, None)?.with_bind_addr(addr);
    let token = state.session_token().to_string();
    let app = build_canvas_router(state);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await;
    });

    let url = format!("http://{addr}{api_path}");
    let resp_res = client
        .post(&url)
        .header(SESSION_TOKEN_HEADER, token)
        .json(payload)
        .send()
        .await;
    let _ = stop_tx.send(());
    let _ = srv.await;

    let resp = resp_res.with_context(|| format!("POST {url}"))?;
    let status = resp.status();
    let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() {
        let msg = body["error"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| body.to_string());
        bail!("canvas {api_path} failed ({status}): {msg}");
    }
    Ok(body)
}

pub async fn execute_canvas_matrix_act(opts: &CanvasMatrixActOptions) -> Result<Value> {
    let action_spec = opts.op.as_ref().map(|op_name| MatrixActionSpec {
        op: op_name.clone(),
        target: opts.target.clone(),
        target_accessibility_id: opts.target_accessibility_id.clone(),
        x: opts.x,
        y: opts.y,
        x_pt: None,
        y_pt: None,
        end_x: None,
        end_y: None,
        end_x_pt: None,
        end_y_pt: None,
        waypoints_pt: None,
        delta_x: None,
        delta_y: None,
        text: opts.text.clone(),
        duration_ms: None,
    });
    let payload = json!({
        "action": action_spec,
        "settle": opts.settle,
        "udid": opts.udid,
        "bundle_id": opts.bundle_id,
        "probe_port": opts.probe_port,
        "probe_socket": opts.probe_socket,
    });
    let api_path = format!("/api/canvas/nodes/{}/matrix-act", opts.node.trim());
    let val = post_canvas_api_json(
        &opts.repo,
        opts.server_url.as_deref(),
        opts.session_token.as_deref(),
        &api_path,
        &payload,
    )
    .await?;

    if let Some(ref out_p) = opts.out_png
        && let Some(comp_s) = val["composite_png_path"].as_str()
    {
        if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(comp_s, out_p)
            .with_context(|| format!("copying composite PNG to {}", out_p.display()))?;
    }
    Ok(val)
}

pub async fn execute_canvas_broadcast(opts: &CanvasBroadcastOptions) -> Result<Value> {
    let gesture_val = match opts.gesture {
        Some(ref g) => g.clone(),
        None => json!({
            "kind": opts.kind,
            "x": opts.x,
            "y": opts.y,
            "end_x": opts.end_x,
            "end_y": opts.end_y,
            "text": opts.text,
        }),
    };
    let payload = json!({
        "node_ids": opts.node_ids,
        "gesture": gesture_val,
        "target_accessibility_id": opts.target_accessibility_id,
        "settle": opts.settle,
        "align_delay_ms": opts.align_delay_ms,
    });
    let val = post_canvas_api_json(
        &opts.repo,
        opts.server_url.as_deref(),
        opts.session_token.as_deref(),
        "/api/canvas/gestures/broadcast",
        &payload,
    )
    .await?;

    if let Some(ref out_p) = opts.out_png
        && let Some(strip_s) = val["strip_png_path"].as_str()
    {
        if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(strip_s, out_p)
            .with_context(|| format!("copying broadcast strip PNG to {}", out_p.display()))?;
    }
    Ok(val)
}
