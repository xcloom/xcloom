#![allow(clippy::result_large_err)]

//! `/v1/edge/...` E2EE relay: rooms pair one host with one device and carry opaque AES-GCM
//! envelopes and chunks between them. The Cloudflare Worker in `deploy/cloudflare-relay` speaks
//! the same protocol; shared limits live in [`protocol`] and `protocol/relay-protocol.json`.
//! Six-digit pairing codes (`/v1/edge/pair-codes`) let a device fetch its pairing link with the
//! code shown in the terminal; the rules are in [`pair_code`] and match the Worker.

mod handlers;
pub mod pair_code;
pub mod protocol;
mod room;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use rand::TryRng;
use serde_json::json;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use xcloom_core::config::env_var_compat;

use pair_code::PairCodeBook;
use protocol::{
    DEFAULT_ROOM_IDLE_TTL_SECS, MAX_ROOM_LIFETIME_SECS, ROOM_BUDGET_EXCEEDED_CODE, ROOM_GONE_CODE,
};
pub use protocol::{
    MAX_CHUNK_CIPHERTEXT_BYTES, MAX_LONG_POLL_WAIT_MS, MAX_QUEUE_ENVELOPES_PER_DIR, MAX_ROOM_BYTES,
};
use room::EdgeRoom;

/// Most rooms an `EdgeRelayHub` holds at once.
pub const MAX_ROOMS: usize = 256;
/// Most rooms one owner (slot or create token) holds at once. Creating one more evicts that
/// owner's least recently used room, never another owner's.
pub const MAX_ROOMS_PER_OWNER: usize = 32;
/// Byte budget across all rooms of one owner (`128 MiB`).
pub const MAX_OWNER_BYTES: usize = 128 * 1024 * 1024;
/// Byte budget across all rooms in an `EdgeRelayHub` (`512 MiB`).
pub const MAX_HUB_BYTES: usize = 512 * 1024 * 1024;
/// Idle TTL: a room with no authenticated request for this long is deleted (`1 hour`).
pub const DEFAULT_ROOM_TTL: Duration = Duration::from_secs(DEFAULT_ROOM_IDLE_TTL_SECS);
/// Absolute room lifetime from creation (`24 hours`).
pub const MAX_ROOM_LIFETIME: Duration = Duration::from_secs(MAX_ROOM_LIFETIME_SECS);

/// Owner recorded for rooms created with the hub's static create token.
pub const CREATE_TOKEN_OWNER: &str = "create-token";

/// Decides whether a request may create a room. Returns the owner id the room is billed to
/// (for example `slot:<id>`), or `None` to refuse.
pub type RoomCreateAuthValidator =
    Arc<dyn Fn(&HeaderMap, Option<IpAddr>) -> Option<String> + Send + Sync + 'static>;

#[derive(Clone)]
pub struct EdgeRelayConfig {
    pub max_rooms: usize,
    pub max_rooms_per_owner: usize,
    pub max_room_bytes: usize,
    pub max_owner_bytes: usize,
    pub max_hub_bytes: usize,
    pub max_chunk_ciphertext_bytes: usize,
    /// Idle TTL.
    pub room_ttl: Duration,
    /// Absolute lifetime from creation.
    pub max_room_lifetime: Duration,
    /// Static create token. Room creation is allowed when this matches OR `custom_create_auth`
    /// accepts the request.
    pub create_room_token: Option<String>,
    pub custom_create_auth: Option<RoomCreateAuthValidator>,
}

impl fmt::Debug for EdgeRelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeRelayConfig")
            .field("max_rooms", &self.max_rooms)
            .field("max_rooms_per_owner", &self.max_rooms_per_owner)
            .field("max_room_bytes", &self.max_room_bytes)
            .field("max_owner_bytes", &self.max_owner_bytes)
            .field("max_hub_bytes", &self.max_hub_bytes)
            .field(
                "max_chunk_ciphertext_bytes",
                &self.max_chunk_ciphertext_bytes,
            )
            .field("room_ttl", &self.room_ttl)
            .field("max_room_lifetime", &self.max_room_lifetime)
            .field("has_create_room_token", &self.create_room_token.is_some())
            .field("has_custom_create_auth", &self.custom_create_auth.is_some())
            .finish()
    }
}

impl Default for EdgeRelayConfig {
    fn default() -> Self {
        Self {
            max_rooms: MAX_ROOMS,
            max_rooms_per_owner: MAX_ROOMS_PER_OWNER,
            max_room_bytes: MAX_ROOM_BYTES,
            max_owner_bytes: MAX_OWNER_BYTES,
            max_hub_bytes: MAX_HUB_BYTES,
            max_chunk_ciphertext_bytes: MAX_CHUNK_CIPHERTEXT_BYTES,
            room_ttl: DEFAULT_ROOM_TTL,
            max_room_lifetime: MAX_ROOM_LIFETIME,
            create_room_token: env_var_compat(
                "XCLOOM_EDGE_CREATE_TOKEN",
                "VELOX_EDGE_CREATE_TOKEN",
            ),
            custom_create_auth: None,
        }
    }
}

type RoomMap = HashMap<String, EdgeRoom>;
type RoomScope<'a> = &'a dyn Fn(&str, &EdgeRoom) -> bool;

pub struct EdgeRelayHub {
    config: EdgeRelayConfig,
    rooms: Mutex<RoomMap>,
    /// One lock for every pair-code check and the attempt count it updates.
    pair_codes: Mutex<PairCodeBook>,
    tick_seq: AtomicU64,
    virtual_clock_offset_ms: AtomicU64,
    active_poll_waiters: AtomicUsize,
}

impl Default for EdgeRelayHub {
    fn default() -> Self {
        Self::new(EdgeRelayConfig::default())
    }
}

impl EdgeRelayHub {
    pub fn new(config: EdgeRelayConfig) -> Self {
        Self {
            config,
            rooms: Mutex::new(HashMap::new()),
            pair_codes: Mutex::new(PairCodeBook::default()),
            tick_seq: AtomicU64::new(1),
            virtual_clock_offset_ms: AtomicU64::new(0),
            active_poll_waiters: AtomicUsize::new(0),
        }
    }

    pub fn active_poll_waiters(&self) -> usize {
        self.active_poll_waiters.load(Ordering::SeqCst)
    }

    pub fn config(&self) -> &EdgeRelayConfig {
        &self.config
    }

    pub fn room_count(&self) -> usize {
        let now = self.now();
        let mut guard = self.rooms.lock().unwrap();
        self.evict_expired_locked(&mut guard, now);
        guard.len()
    }

    /// Rooms currently held for `owner`.
    pub fn owner_room_count(&self, owner: &str) -> usize {
        let now = self.now();
        let mut guard = self.rooms.lock().unwrap();
        self.evict_expired_locked(&mut guard, now);
        guard.values().filter(|r| r.owner == owner).count()
    }

    pub fn total_used_bytes(&self) -> usize {
        let now = self.now();
        let mut guard = self.rooms.lock().unwrap();
        self.evict_expired_locked(&mut guard, now);
        guard.values().map(|r| r.used_bytes).sum()
    }

    /// Advance virtual clock for deterministic zero-sleep TTL eviction tests.
    pub fn advance_virtual_time(&self, delta: Duration) {
        let ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX / 2);
        self.virtual_clock_offset_ms.fetch_add(ms, Ordering::SeqCst);
    }

    /// Unix time in milliseconds, moved by the same virtual offset as [`Self::now`].
    fn wall_now_ms(&self) -> u64 {
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        wall.saturating_add(self.virtual_clock_offset_ms.load(Ordering::SeqCst))
    }

    fn now(&self) -> Instant {
        let extra = self.virtual_clock_offset_ms.load(Ordering::SeqCst);
        Instant::now() + Duration::from_millis(extra)
    }

    fn next_tick(&self) -> u64 {
        self.tick_seq.fetch_add(1, Ordering::Relaxed)
    }

    fn is_expired(&self, room: &EdgeRoom, now: Instant) -> bool {
        now.saturating_duration_since(room.last_active) >= self.config.room_ttl
            || now.saturating_duration_since(room.created_at) >= self.config.max_room_lifetime
    }

    /// `(idle TTL, lifetime remaining)` in milliseconds, reported to clients so a host can create
    /// a replacement room before this one goes away.
    fn room_timing_ms(&self, room: &EdgeRoom, now: Instant) -> (u64, u64) {
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let age = now.saturating_duration_since(room.created_at);
        (
            ms(self.config.room_ttl),
            ms(self.config.max_room_lifetime.saturating_sub(age)),
        )
    }

    fn evict_expired_locked(&self, map: &mut RoomMap, now: Instant) {
        let expired: Vec<String> = map
            .iter()
            .filter(|(_, r)| self.is_expired(r, now))
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            if let Some(room) = map.remove(&k) {
                room.wake_all();
            }
        }
    }

    /// Make room in the map for one more room of `owner`. Only `owner`'s own least recently used
    /// rooms are evicted; when the hub is full of other owners' rooms the request is refused.
    fn admit_room_locked(&self, map: &mut RoomMap, owner: &str) -> Result<(), Response> {
        let per_owner = self.config.max_rooms_per_owner.max(1);
        let global = self.config.max_rooms.max(1);
        loop {
            let owned = map.values().filter(|r| r.owner == owner).count();
            if owned < per_owner && map.len() < global {
                return Ok(());
            }
            let victim = map
                .iter()
                .filter(|(_, r)| r.owner == owner)
                .min_by_key(|(_, r)| r.lru_tick)
                .map(|(k, _)| k.clone());
            let Some(k) = victim else {
                return Err(json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "edge relay is at room capacity; try again later",
                ));
            };
            if let Some(room) = map.remove(&k) {
                room.wake_all();
            }
        }
    }

    /// Fit `incoming` more bytes into `room_id` under the room, owner and hub budgets. Evicts only
    /// unpinned chunks, and only from rooms of the same owner. `exclude_chunk` (the chunk being
    /// overwritten) is never evicted. Returns the name of the budget that could not fit.
    fn fit_bytes_locked(
        &self,
        map: &mut RoomMap,
        room_id: &str,
        incoming: usize,
        exclude_chunk: Option<&str>,
    ) -> Result<(), &'static str> {
        let Some(owner) = map.get(room_id).map(|r| r.owner.clone()) else {
            return Err("room memory budget");
        };
        let in_room = |id: &str, _: &EdgeRoom| id == room_id;
        let in_owner = |_: &str, r: &EdgeRoom| r.owner == owner;
        let anywhere = |_: &str, _: &EdgeRoom| true;
        let budgets: [(RoomScope, RoomScope, usize, &'static str); 3] = [
            (
                &in_room,
                &in_room,
                self.config.max_room_bytes,
                "room memory budget",
            ),
            (
                &in_owner,
                &in_owner,
                self.config.max_owner_bytes,
                "per-owner relay budget",
            ),
            (
                &anywhere,
                &in_owner,
                self.config.max_hub_bytes,
                "global relay hub memory budget",
            ),
        ];
        for (used_scope, evict_scope, cap, label) in budgets {
            if incoming > cap {
                return Err(label);
            }
            loop {
                let used: usize = map
                    .iter()
                    .filter(|(id, r)| used_scope(id, r))
                    .map(|(_, r)| r.used_bytes)
                    .sum();
                if used.saturating_add(incoming) <= cap {
                    break;
                }
                if !evict_oldest_unpinned_chunk(map, evict_scope, room_id, exclude_chunk) {
                    return Err(label);
                }
            }
        }
        Ok(())
    }
}

/// Evict the least recently used unpinned chunk among rooms in `scope`.
fn evict_oldest_unpinned_chunk(
    map: &mut RoomMap,
    scope: RoomScope,
    exclude_room: &str,
    exclude_chunk: Option<&str>,
) -> bool {
    let mut best: Option<(String, String, u64)> = None;
    for (rid, r) in map.iter().filter(|(id, r)| scope(id, r)) {
        let skip = if rid == exclude_room {
            exclude_chunk
        } else {
            None
        };
        if let Some((cid, tick)) = r.oldest_unpinned_chunk(skip)
            && best.as_ref().is_none_or(|(_, _, t)| tick < *t)
        {
            best = Some((rid.clone(), cid, tick));
        }
    }
    let Some((rid, cid, _)) = best else {
        return false;
    };
    if let Some(r) = map.get_mut(&rid) {
        r.remove_chunk(&cid);
    }
    true
}

fn json_err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "detail": msg.into() }))).into_response()
}

fn room_gone() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "detail": "edge room not found or expired; create a new room and pair again",
            "code": ROOM_GONE_CODE,
        })),
    )
        .into_response()
}

fn budget_exceeded(what: &str, budget: &str) -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        Json(json!({
            "detail": format!("{what} exceeds {budget}"),
            "code": ROOM_BUDGET_EXCEEDED_CODE,
        })),
    )
        .into_response()
}

fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rngs::SysRng
        .try_fill_bytes(&mut buf)
        .expect("OS CSPRNG failed");
    hex::encode(buf)
}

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

#[cfg(test)]
mod tests;
