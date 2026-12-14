//! Axum router assembly and local loopback listener helpers for `/v1/edge/...`.

use axum::extract::{DefaultBodyLimit, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::json;
use std::sync::Arc;

use crate::handlers;
use crate::hub::{random_hex, EdgeRelayConfig, EdgeRelayHub, MAX_HUB_BYTES, MAX_ROOMS};
use crate::protocol;

/// Build an Axum router serving `/v1/edge/...` backed by a caller-supplied `Arc<EdgeRelayHub>`.
pub fn build_edge_relay_router_with_hub(hub: Arc<EdgeRelayHub>) -> Router {
    let max_layer_limit = hub
        .config
        .max_chunk_ciphertext_bytes
        .max(protocol::MAX_MISSING_CHUNKS_BODY_BYTES)
        .saturating_add(64 * 1024);

    Router::new()
        .route(
            "/v1/edge/health",
            get(|State(h): State<Arc<EdgeRelayHub>>| async move {
                Json(json!({
                    "status": "ok",
                    "service": "xcloom-edge-relay",
                    "active_rooms": h.room_count(),
                    "used_hub_bytes": h.total_used_bytes(),
                    "max_rooms": h.config().max_rooms,
                    "max_rooms_per_owner": h.config().max_rooms_per_owner,
                    "max_room_bytes": h.config().max_room_bytes,
                    "max_owner_bytes": h.config().max_owner_bytes,
                    "max_hub_bytes": h.config().max_hub_bytes,
                }))
            }),
        )
        .route("/v1/edge/rooms", post(handlers::create_room))
        .route(
            "/v1/edge/pair-codes",
            post(handlers::create_pair_code).fallback(handlers::method_not_allowed),
        )
        .route(
            "/v1/edge/pair-codes/{claim_id}/exchange",
            post(handlers::exchange_pair_code).fallback(handlers::method_not_allowed),
        )
        .route("/v1/edge/rooms/{room}/pair", post(handlers::pair_room))
        .route(
            "/v1/edge/rooms/{room}/chunks/missing",
            post(handlers::missing_chunks),
        )
        .route(
            "/v1/edge/rooms/{room}/chunks/{chunk_id}",
            put(handlers::put_chunk).get(handlers::get_chunk),
        )
        .route(
            "/v1/edge/rooms/{room}/host-to-device",
            post(handlers::push_host_to_device),
        )
        .route(
            "/v1/edge/rooms/{room}/device-poll",
            get(handlers::device_poll),
        )
        .route(
            "/v1/edge/rooms/{room}/device-to-host",
            post(handlers::push_device_to_host),
        )
        .route("/v1/edge/rooms/{room}/host-poll", get(handlers::host_poll))
        .layer(DefaultBodyLimit::max(max_layer_limit))
        .with_state(hub)
}

/// Build a standalone `/v1/edge/...` relay router with default bounded capacity (`256` rooms,
/// `64 MiB`/room). Room creation requires `XCLOOM_EDGE_CREATE_TOKEN` (fails closed with `503` otherwise).
pub fn build_edge_relay_router() -> Router {
    build_edge_relay_router_with_hub(Arc::new(EdgeRelayHub::default()))
}

/// Generate a fresh random room-create token for a process-local relay hub.
pub fn generate_edge_create_token() -> String {
    format!("ect_{}", random_hex(32))
}

/// Build a process-local `/v1/edge/...` router whose room creation is gated by a freshly generated
/// random create token (returned alongside the router). Use for hubs that may be exposed through a
/// `cloudflared` quick tunnel: only this process knows the token, so strangers cannot create rooms.
/// The hub has a single owner, so its per-owner limits equal the hub limits.
pub fn build_local_edge_relay_router() -> (Router, String) {
    let token = generate_edge_create_token();
    let hub = EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: Some(token.clone()),
        max_rooms_per_owner: MAX_ROOMS,
        max_owner_bytes: MAX_HUB_BYTES,
        ..EdgeRelayConfig::default()
    });
    (build_edge_relay_router_with_hub(Arc::new(hub)), token)
}

/// Bind and serve the standalone `/v1/edge/...` relay hub on `host:port`.
pub async fn run_edge_relay_server(host: &str, port: u16) -> anyhow::Result<()> {
    let app = build_edge_relay_router();
    let addr: std::net::SocketAddr = format!("{host}:{port}").parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

/// Bind an ephemeral `127.0.0.1:0` process-local `/v1/edge/...` relay hub and spawn it on Tokio,
/// returning `(local_port, create_room_token, join_handle)`. Room creation is gated by the random
/// `create_room_token` (pass it to `EdgeTunnelHostClient::with_create_room_token`).
pub async fn spawn_local_edge_relay() -> anyhow::Result<(u16, String, tokio::task::JoinHandle<()>)>
{
    let (app, token) = build_local_edge_relay_router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((port, token, handle))
}
