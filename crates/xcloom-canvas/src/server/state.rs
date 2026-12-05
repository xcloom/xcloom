//! Shared Axum state, session tokens, and preview host pool coordination for Canvas Studio.

use crate::dag::{validate_node_id, CanvasEvent, CanvasWorkspace, MACOS_PREVIEW_HOST_KIND};
use crate::host_pool::{EvictedHostSummary, HostPoolManager, ManagedHostHandle};
use crate::live_stream::LiveStreamCoordinator;
use anyhow::Result;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, Mutex};

/// HTTP header carrying the per-launch Canvas session token.
pub const SESSION_TOKEN_HEADER: &str = "x-xcloom-token";

/// Shared Axum state for the Infinite Branching Canvas server.
#[derive(Clone)]
pub struct CanvasServerState {
    pub(crate) workspace: Arc<Mutex<CanvasWorkspace>>,
    pub(crate) host_pool: Arc<Mutex<HostPoolManager>>,
    pub(crate) live_stream: Arc<LiveStreamCoordinator>,
    pub(crate) sim_sessions: Arc<xcloom_sim::SimSessionManager>,
    pub(crate) matrix_hashes: Arc<Mutex<HashMap<String, BTreeMap<String, String>>>>,
    pub(crate) events_tx: broadcast::Sender<CanvasEvent>,
    pub(crate) http_client: reqwest::Client,
    pub(crate) default_agent_cmd: Option<Arc<String>>,
    pub(crate) session_token: Arc<String>,
    pub(crate) bind_addr: Option<SocketAddr>,
}

/// Random 256-bit hex token minted once per server launch (OS RNG via UUID v4).
fn mint_session_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

pub(super) fn shared_canvas_http_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            // Every request goes to a loopback agent over plain HTTP.
            xcloom_core::http_client::loopback_builder()
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap_or_else(|_| xcloom_core::http_client::loopback_client())
        })
        .clone()
}

impl CanvasServerState {
    pub fn new(workspace: CanvasWorkspace) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        let http_client = shared_canvas_http_client();
        let env_agent_cmd = xcloom_core::config::env_var_compat(
            "XCLOOM_CANVAS_AGENT_CMD",
            "VELOX_CANVAS_AGENT_CMD",
        )
        .map(|s| Arc::new(s.trim().to_string()))
        .filter(|s| !s.is_empty());
        Self {
            workspace: Arc::new(Mutex::new(workspace)),
            host_pool: Arc::new(Mutex::new(HostPoolManager::default())),
            live_stream: Arc::new(LiveStreamCoordinator::new()),
            sim_sessions: Arc::new(xcloom_sim::SimSessionManager::default()),
            matrix_hashes: Arc::new(Mutex::new(HashMap::new())),
            events_tx,
            http_client,
            default_agent_cmd: env_agent_cmd,
            session_token: Arc::new(mint_session_token()),
            bind_addr: None,
        }
    }

    /// Coordinator enforcing single-focused-node exclusive live streaming (`max_concurrent_streams == 1`).
    pub fn live_stream(&self) -> &Arc<LiveStreamCoordinator> {
        &self.live_stream
    }

    /// Persistent per-UDID simulator session pool (`SimSessionManager`).
    pub fn sim_sessions(&self) -> &Arc<xcloom_sim::SimSessionManager> {
        &self.sim_sessions
    }

    /// Per-launch session token required on every state-changing `/api/canvas/*` request
    /// (`X-XCLoom-Token` header or `?token=`), and on every request when bound beyond loopback.
    pub fn session_token(&self) -> &str {
        &self.session_token
    }

    /// Record the address the server is bound to (non-loopback binds require the token on reads too).
    pub fn with_bind_addr(mut self, addr: SocketAddr) -> Self {
        self.bind_addr = Some(addr);
        self
    }

    /// `true` when the server listens beyond loopback, so reads also require the session token.
    pub fn reads_require_token(&self) -> bool {
        self.bind_addr.is_some_and(|a| !a.ip().is_loopback())
    }

    /// Start URL including the session token, as printed by `xcloom canvas serve`.
    pub fn launch_url(&self, addr: SocketAddr) -> String {
        format!("http://{addr}/?token={}", self.session_token)
    }

    /// Merge graph changes written by other processes (CLI, MCP) into the served view and
    /// broadcast a `graph_reset` when anything changed. Returns `true` on change.
    pub async fn sync_external_changes(&self) -> Result<bool> {
        let graph = {
            let mut ws = self.workspace.lock().await;
            if !ws.reload_from_disk()? {
                return Ok(false);
            }
            ws.graph().clone()
        };
        self.emit(CanvasEvent::GraphReset { graph });
        Ok(true)
    }

    /// Store a frame fetched from a live host and broadcast the node's new preview state.
    pub(super) async fn record_live_frame(&self, node_id: &str, png: &[u8]) {
        let preview = {
            let ws = self.workspace.lock().await;
            if ws
                .store_captured_frame(node_id, png, "live_host", MACOS_PREVIEW_HOST_KIND)
                .is_err()
            {
                return;
            }
            ws.node_preview_state(node_id)
        };
        if let Some(preview) = preview {
            self.emit(CanvasEvent::PreviewUpdated {
                node_id: node_id.to_string(),
                preview,
            });
        }
    }

    pub fn from_repo(repo_root: impl AsRef<Path>, label: Option<&str>) -> Result<Self> {
        let ws = CanvasWorkspace::init_or_load(repo_root, label)?;
        Ok(Self::new(ws))
    }

    /// Configure a trusted server-side agent command template (`{worktree}`, `{prompt}`, `{node_id}`).
    pub fn with_agent_cmd(mut self, cmd_template: impl Into<String>) -> Self {
        let trimmed = cmd_template.into().trim().to_string();
        self.default_agent_cmd = if trimmed.is_empty() {
            None
        } else {
            Some(Arc::new(trimmed))
        };
        self
    }

    /// Configure the maximum number of warm offscreen/Simulator hosts retained in [`HostPoolManager`].
    pub fn with_max_warm_hosts(mut self, max_warm_hosts: usize) -> Self {
        self.host_pool = Arc::new(Mutex::new(HostPoolManager::new(max_warm_hosts)));
        self
    }

    pub fn workspace(&self) -> &Arc<Mutex<CanvasWorkspace>> {
        &self.workspace
    }

    pub fn host_pool(&self) -> &Arc<Mutex<HostPoolManager>> {
        &self.host_pool
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<CanvasEvent> {
        self.events_tx.subscribe()
    }

    pub fn emit(&self, event: CanvasEvent) {
        let _ = self.events_tx.send(event);
    }

    /// Touch a node in [`HostPoolManager`] to mark it most-recently-used and return its warm `control_port`.
    pub async fn touch_node_host(&self, node_id: &str) -> Option<u16> {
        let mut pool = self.host_pool.lock().await;
        if pool.touch(node_id) {
            pool.get(node_id).map(|h| h.control_port)
        } else {
            None
        }
    }

    /// Register a [`ManagedHostHandle`] in [`HostPoolManager`], evicting & snapshotting any LRU host
    /// if capacity is exceeded and synchronizing `control_port` / `pid` / `status` in `CanvasWorkspace`.
    pub async fn register_host_handle(
        &self,
        handle: ManagedHostHandle,
    ) -> Result<Vec<EvictedHostSummary>> {
        let node_id = handle.node_id.clone();
        let pid = handle.pid;
        let port = handle.control_port;
        let victims = {
            let mut pool = self.host_pool.lock().await;
            pool.insert_handle_taking_victims(handle)?
        };
        let evicted = if victims.is_empty() {
            Vec::new()
        } else {
            tokio::task::spawn_blocking(move || {
                victims
                    .into_iter()
                    .map(|v| HostPoolManager::finish_evicting_handle(v, true))
                    .collect::<Vec<_>>()
            })
            .await
            .map_err(|e| anyhow::anyhow!("host eviction task failed: {e}"))?
        };

        let mut updated_events = Vec::new();
        {
            let mut ws = self.workspace.lock().await;
            for ev in &evicted {
                if let Some(enode) = ws.get_node_mut(&ev.node_id) {
                    enode.control_port = None;
                    enode.pid = None;
                    enode.status = "frozen".to_string();
                    updated_events.push(enode.clone());
                }
            }
            if let Some(n_mut) = ws.get_node_mut(&node_id) {
                n_mut.control_port = (port > 0).then_some(port);
                n_mut.pid = (pid > 0).then_some(pid);
                n_mut.status = "live".to_string();
                updated_events.push(n_mut.clone());
            }
            ws.save()?;
        }

        for node in updated_events {
            self.emit(CanvasEvent::NodeUpdated { node });
        }
        Ok(evicted)
    }

    /// Register a spawned `Child` process for `node_id` in [`HostPoolManager`].
    pub async fn register_child_host(
        &self,
        node_id: &str,
        child: std::process::Child,
        control_port: u16,
    ) -> Result<Vec<EvictedHostSummary>> {
        validate_node_id(node_id)?;
        let node_dir = {
            let ws = self.workspace.lock().await;
            let node = ws
                .get_node(node_id)
                .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
            node.frame_png_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| node.worktree_dir.clone())
        };
        let handle = ManagedHostHandle::from_child(node_id, child, control_port, node_dir);
        self.register_host_handle(handle).await
    }

    /// Stop and reap a single node's warm host handle, optionally snapshotting `/frame` + `/tree`.
    pub async fn stop_node_host(
        &self,
        node_id: &str,
        snapshot_before_stop: bool,
    ) -> Result<Option<EvictedHostSummary>> {
        let maybe_handle = {
            let mut pool = self.host_pool.lock().await;
            pool.remove_handle(node_id)
        };
        let summary = match maybe_handle {
            Some(handle) => Some(
                tokio::task::spawn_blocking(move || {
                    HostPoolManager::finish_evicting_handle(handle, snapshot_before_stop)
                })
                .await
                .map_err(|e| anyhow::anyhow!("host stop task failed: {e}"))?,
            ),
            None => None,
        };
        if summary.is_some() {
            let mut maybe_node = None;
            {
                let mut ws = self.workspace.lock().await;
                if let Some(n_mut) = ws.get_node_mut(node_id) {
                    n_mut.control_port = None;
                    n_mut.pid = None;
                    if n_mut.status == "live" {
                        n_mut.status = "frozen".to_string();
                    }
                    maybe_node = Some(n_mut.clone());
                    ws.save()?;
                }
            }
            if let Some(node) = maybe_node {
                self.emit(CanvasEvent::NodeUpdated { node });
            }
        }
        Ok(summary)
    }

    /// Snapshot and stop all warm hosts managed by [`HostPoolManager`].
    pub async fn shutdown_all_hosts(
        &self,
        snapshot_before_stop: bool,
    ) -> Result<Vec<EvictedHostSummary>> {
        let drained = {
            let mut pool = self.host_pool.lock().await;
            pool.drain_handles()
        };
        let evicted = if drained.is_empty() {
            Vec::new()
        } else {
            tokio::task::spawn_blocking(move || {
                drained
                    .into_iter()
                    .map(|h| HostPoolManager::finish_evicting_handle(h, snapshot_before_stop))
                    .collect::<Vec<_>>()
            })
            .await
            .map_err(|e| anyhow::anyhow!("shutdown_all_hosts task failed: {e}"))?
        };
        if !evicted.is_empty() {
            let mut updated_nodes = Vec::new();
            {
                let mut ws = self.workspace.lock().await;
                for ev in &evicted {
                    if let Some(n_mut) = ws.get_node_mut(&ev.node_id) {
                        n_mut.control_port = None;
                        n_mut.pid = None;
                        if n_mut.status == "live" {
                            n_mut.status = "frozen".to_string();
                        }
                        updated_nodes.push(n_mut.clone());
                    }
                }
                ws.save()?;
            }
            for node in updated_nodes {
                self.emit(CanvasEvent::NodeUpdated { node });
            }
        }
        self.sim_sessions.shutdown_all().await;
        Ok(evicted)
    }
}
