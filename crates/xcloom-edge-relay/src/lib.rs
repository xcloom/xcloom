#![allow(clippy::result_large_err)]

//! `/v1/edge/...` E2EE relay: rooms pair one host with one device and carry opaque AES-GCM
//! envelopes and chunks between them.
//!
//! Owns the in-memory room hub, byte/room quotas, pairing-code book, and Axum router
//! matching the Cloudflare Worker in `deploy/cloudflare-relay`.
//! Does not own build pipelines, simulator lifecycle, or TLS termination.
//! Depends on `xcloom-core`.

mod handlers;
mod hub;
pub mod pair_code;
pub mod protocol;
mod room;
mod router;

#[cfg(test)]
use axum::http::HeaderMap;
#[cfg(test)]
use std::net::IpAddr;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;

pub(crate) use hub::{budget_exceeded, json_err, random_hex, room_gone, RoomMap};
pub use hub::{
    EdgeRelayConfig, EdgeRelayHub, RoomCreateAuthValidator, CREATE_TOKEN_OWNER, DEFAULT_ROOM_TTL,
    MAX_HUB_BYTES, MAX_OWNER_BYTES, MAX_ROOMS, MAX_ROOMS_PER_OWNER, MAX_ROOM_LIFETIME,
};
pub use protocol::{
    MAX_CHUNK_CIPHERTEXT_BYTES, MAX_LONG_POLL_WAIT_MS, MAX_QUEUE_ENVELOPES_PER_DIR, MAX_ROOM_BYTES,
};
pub use router::{
    build_edge_relay_router, build_edge_relay_router_with_hub, build_local_edge_relay_router,
    generate_edge_create_token, run_edge_relay_server, spawn_local_edge_relay,
};

#[cfg(test)]
mod tests;
