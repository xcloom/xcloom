//! Infinite Branching Canvas Studio HTTP/SSE server.

pub(crate) mod http_util;
pub(crate) mod routes;
pub(crate) mod security;
pub(crate) mod state;

#[cfg(test)]
mod tests;

pub(crate) use http_util::{json_error, ApiError, ApiResult};
pub use routes::branching::{
    FanoutNodeRequest, FoldToggleRequest, ForkNodeRequest, SpawnVariantsRequest,
};
pub use routes::frames::NodeActRequest;
pub use routes::graph::{CompareNodesQuery, GraphResponse, InitCanvasRequest, PopulateRequest};
pub use routes::hosts::BootNodeHostRequest;
pub use routes::review::{
    AddPinCommentRequest, PatchNodeMetaRequest, PromoteNodeRequest, ResolvePinCommentRequest,
    RestoreNodeVersionRequest,
};
pub use routes::source::{
    InspectModifiersQuery, NodePatchRequest, NodePatchResponse, ReadNodeFileQuery,
    RewriteNodeModifierHttpRequest,
};
pub use state::{CanvasServerState, SESSION_TOKEN_HEADER};

use anyhow::Result;
use axum::middleware;
use axum::routing::get;
use axum::Router;
use security::{csrf_and_rebind_guard, host_rebind_guard, session_token_guard};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

/// Default local loopback port for the XCLoom Canvas Studio server.
pub const DEFAULT_CANVAS_PORT: u16 = 7878;

/// Return a strict loopback `127.0.0.1:<port>` bind address (never `0.0.0.0` by default).
pub fn default_canvas_bind_addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// Build the complete Axum router for the Infinite Branching Canvas Studio + REST/SSE API.
pub fn build_canvas_router(state: CanvasServerState) -> Router {
    let api_router = routes::api_canvas_routes()
        .layer(middleware::from_fn_with_state(
            state.clone(),
            session_token_guard,
        ))
        .layer(middleware::from_fn(csrf_and_rebind_guard));

    let engines_router = crate::engine_routes::build_engines_router()
        .layer(middleware::from_fn_with_state(
            state.clone(),
            session_token_guard,
        ))
        .layer(middleware::from_fn(csrf_and_rebind_guard));

    let node_tier3_alias_router = routes::tier3_alias_routes()
        .layer(middleware::from_fn_with_state(
            state.clone(),
            session_token_guard,
        ))
        .layer(middleware::from_fn(csrf_and_rebind_guard));

    let preview_router = Router::new()
        .route("/preview/{id}", get(routes::graph::handle_preview_html))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            session_token_guard,
        ));

    Router::new()
        .route("/", get(routes::graph::handle_index_html))
        .merge(preview_router)
        .nest("/api/canvas", api_router)
        .nest("/api/engines", engines_router)
        .nest("/api", node_tier3_alias_router)
        .layer(middleware::from_fn(host_rebind_guard))
        .with_state(state)
}

/// Initialize or load `<repo_root>/.xcloom/canvas/` and serve the Canvas Studio on `addr`.
pub async fn serve_canvas(repo_root: impl AsRef<Path>, addr: SocketAddr) -> Result<()> {
    let state = CanvasServerState::from_repo(repo_root, None)?;
    serve_canvas_with_state(state, addr).await
}

/// Resolve when the process receives `SIGINT`, `SIGTERM`, or `SIGHUP`, returning the signal name.
///
/// The OS signal handlers are installed synchronously by this call (before the future is first
/// polled), so a signal arriving right afterwards is never lost to the default action.
pub fn os_shutdown_signal() -> std::io::Result<impl std::future::Future<Output = &'static str>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate())?;
        let mut hup = signal(SignalKind::hangup())?;
        let mut int = signal(SignalKind::interrupt())?;
        Ok(async move {
            tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = hup.recv() => "SIGHUP",
                _ = int.recv() => "SIGINT",
            }
        })
    }
    #[cfg(not(unix))]
    {
        Ok(async move {
            let _ = tokio::signal::ctrl_c().await;
            "Ctrl-C"
        })
    }
}

/// Serve an existing `CanvasServerState` on `addr` until `SIGINT`/`SIGTERM`/`SIGHUP`, then
/// stop and reap every preview host process by PID.
pub async fn serve_canvas_with_state(state: CanvasServerState, addr: SocketAddr) -> Result<()> {
    let shutdown = os_shutdown_signal()?;
    serve_canvas_until(state, addr, shutdown).await
}

/// Serve until `shutdown` resolves (or the listener fails), then reap all preview hosts.
///
/// Long-lived SSE connections would block a graceful drain, so the server future is dropped
/// as soon as `shutdown` fires; host children are always killed and waited by PID first.
pub async fn serve_canvas_until<S>(
    state: CanvasServerState,
    addr: SocketAddr,
    shutdown: impl std::future::Future<Output = S>,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    serve_canvas_on_listener(state, listener, shutdown).await
}

/// Like [`serve_canvas_until`] on an already-bound listener.
pub async fn serve_canvas_on_listener<S>(
    state: CanvasServerState,
    listener: tokio::net::TcpListener,
    shutdown: impl std::future::Future<Output = S>,
) -> Result<()> {
    let bound = listener.local_addr()?;
    let state = if state.bind_addr.is_none() {
        state.with_bind_addr(bound)
    } else {
        state
    };

    // Watch for graph changes made by other processes (CLI / MCP) and push them to Studio.
    let watcher_state = state.clone();
    let watcher = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(750));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let _ = watcher_state.sync_external_changes().await;
        }
    });

    let server = axum::serve(listener, build_canvas_router(state.clone()));
    let res = tokio::select! {
        r = server => r.map_err(anyhow::Error::from),
        _ = shutdown => Ok(()),
    };
    watcher.abort();
    let _ = state.shutdown_all_hosts(true).await;
    res
}
