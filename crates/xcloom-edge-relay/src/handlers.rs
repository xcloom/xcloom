//! HTTP handlers for `/v1/edge/...`.

use axum::body::Body;
use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use bytes::Bytes;
use futures_util::StreamExt;
use rand::TryRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use xcloom_core::edge_tunnel::{
    constant_time_eq_bytes, is_valid_sha256_hex, verify_pair_hmac, verify_relay_pair_gate,
    CreateEdgeRoomRequest, CreateEdgeRoomResponse, EdgePollItem, EdgePollResponse,
    MissingChunksRequest, MissingChunksResponse, PairEdgeRoomRequest, PairEdgeRoomResponse,
    TunnelKeyPair, AES_GCM_TAG_LEN, ROOM_TOKEN_HEADER,
};

use crate::pair_code::{self, PairCodeReply, MAX_PAIR_CODE_BODY_BYTES};
use crate::protocol::{
    latest_assigned_seq, select_poll_page, MAX_CHUNKS_PER_MANIFEST, MAX_CONTROL_JSON_BYTES,
    MAX_LONG_POLL_WAIT_MS, MAX_MISSING_CHUNKS_BODY_BYTES, MAX_QUEUE_ENVELOPES_PER_DIR,
    MIN_ENVELOPE_ACCOUNTING_BYTES,
};
use crate::room::{Dir, EdgeRoom, NewRoom, StageHint};
use crate::{
    budget_exceeded, json_err, random_hex, room_gone, EdgeRelayHub, RoomMap, CREATE_TOKEN_OWNER,
};

const DIRECTION_HEADER: &str = "x-xcloom-direction";
/// Longest owner id kept on a room.
const MAX_OWNER_ID_LEN: usize = 128;

fn extract_room_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(ROOM_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_create_auth_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return Some(tok);
    }
    extract_room_token(headers)
}

fn sanitize_pair_secret_hmac(raw: Option<&str>) -> Result<Option<String>, Response> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.len() > 128 || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(json_err(
            StatusCode::BAD_REQUEST,
            "invalid pair_secret_hmac format",
        ));
    }
    Ok(Some(trimmed.to_string()))
}

pub(crate) fn is_valid_room_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

async fn read_bounded_body(body: Body, max_bytes: usize, label: &str) -> Result<Bytes, Response> {
    let mut out = Vec::new();
    let mut stream = body.into_data_stream();
    while let Some(item) = stream.next().await {
        let chunk =
            item.map_err(|e| json_err(StatusCode::BAD_REQUEST, format!("body read error: {e}")))?;
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("{label} exceeds maximum size of {max_bytes} bytes"),
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(out))
}

fn parse_json<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T, Response> {
    serde_json::from_slice(raw)
        .map_err(|e| json_err(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")))
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct PollQuery {
    #[serde(default)]
    after_seq: u64,
    #[serde(default)]
    wait_ms: u64,
    #[serde(default, alias = "wait_for_pair")]
    until_paired: bool,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ChunkPutQuery {
    #[serde(default)]
    direction: Option<String>,
}

struct PollWaiterGuard<'a>(&'a AtomicUsize);

impl<'a> PollWaiterGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for PollWaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Create-room response: the shared DTO plus the room's timing so a host knows when to rotate.
#[derive(Serialize)]
struct CreateRoomReply {
    #[serde(flatten)]
    base: CreateEdgeRoomResponse,
    room_idle_ttl_ms: u64,
    room_lifetime_remaining_ms: u64,
}

/// Poll response: the shared DTO plus the page cursor and room timing.
#[derive(Serialize)]
struct PollReply {
    #[serde(flatten)]
    base: EdgePollResponse,
    /// More envelopes are pending after this page; poll again with `after_seq = next_after_seq`.
    has_more: bool,
    next_after_seq: u64,
    room_idle_ttl_ms: u64,
    room_lifetime_remaining_ms: u64,
}

fn verify_and_touch_room<'a>(
    hub: &EdgeRelayHub,
    map: &'a mut RoomMap,
    room_id: &str,
    headers: &HeaderMap,
    now: Instant,
) -> Result<&'a mut EdgeRoom, Response> {
    if !is_valid_room_id(room_id) {
        return Err(json_err(StatusCode::BAD_REQUEST, "invalid room identifier"));
    }
    let Some(token) = extract_room_token(headers) else {
        return Err(json_err(
            StatusCode::UNAUTHORIZED,
            "missing X-XCLoom-Room-Token header",
        ));
    };
    hub.evict_expired_locked(map, now);
    let Some(room) = map.get_mut(room_id) else {
        // Same SHA-256 work as a wrong token, so a missing room and a bad token take equal time.
        let _ = constant_time_eq_bytes(token.as_bytes(), b"rtk_00000000000000000000000000000000");
        return Err(room_gone());
    };
    if !constant_time_eq_bytes(token.as_bytes(), room.room_token.as_bytes()) {
        return Err(json_err(StatusCode::UNAUTHORIZED, "invalid room token"));
    }
    room.last_active = now;
    room.lru_tick = hub.next_tick();
    Ok(room)
}

fn envelope_matches_expected_direction(val: &Value, dir: Dir) -> bool {
    let inner = val.get("envelope").unwrap_or(val);
    match inner.get("direction") {
        None => true,
        Some(Value::String(s)) => s == dir.wire_name(),
        Some(Value::Number(n)) => n.as_u64() == Some(dir.wire_number()),
        _ => false,
    }
}

/// Room creation passes when the static create token matches OR the custom validator accepts the
/// request. Returns the owner id the room is billed to.
fn authorize_room_create(
    hub: &EdgeRelayHub,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> Result<String, Response> {
    let static_token = hub
        .config
        .create_room_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let validator = hub.config.custom_create_auth.as_ref();
    if static_token.is_none() && validator.is_none() {
        // Fail closed (same as the Cloudflare Worker relay): a relay without a create token or
        // validator never hands out rooms to anonymous callers.
        return Err(json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "edge room creation is disabled: configure XCLOOM_EDGE_CREATE_TOKEN on this relay",
        ));
    }
    if let (Some(expected), Some(provided)) = (static_token, extract_create_auth_token(headers))
        && constant_time_eq_bytes(provided.as_bytes(), expected.as_bytes())
    {
        return Ok(CREATE_TOKEN_OWNER.to_string());
    }
    if let Some(validate) = validator
        && let Some(owner) = validate(headers, peer.map(|p| p.ip()))
    {
        let owner = owner.trim();
        if !owner.is_empty() {
            return Ok(owner.chars().take(MAX_OWNER_ID_LEN).collect());
        }
    }
    let detail = match (static_token.is_some(), extract_create_auth_token(headers)) {
        (_, None) => "missing Authorization: Bearer <token> header for room creation",
        (true, Some(_)) => "invalid edge room create token",
        (false, Some(_)) => "bearer slot or admin token required to create an edge room",
    };
    Err(json_err(StatusCode::UNAUTHORIZED, detail))
}

pub(crate) async fn create_room(
    State(hub): State<Arc<EdgeRelayHub>>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    body: Body,
) -> Response {
    let owner = match authorize_room_create(
        &hub,
        &headers,
        peer.map(|Extension(ConnectInfo(addr))| addr),
    ) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    let raw = match read_bounded_body(body, MAX_CONTROL_JSON_BYTES, "create-room body").await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: CreateEdgeRoomRequest = match parse_json(&raw) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (host_pub, _) =
        match TunnelKeyPair::parse_peer_public_key_x963_b64(&req.host_pubkey_x963_b64) {
            Ok(v) => v,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        };
    let device_pair_verifier = match req
        .device_pair_verifier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(v) if is_valid_sha256_hex(v) => Some(v.to_ascii_lowercase()),
        Some(_) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "device_pair_verifier must be a 64-char hex SHA-256 digest",
            )
        }
    };

    let room_id = format!("rm_{}", random_hex(12));
    let room_token = format!("rtk_{}", random_hex(32));
    let host_b64 = req.host_pubkey_x963_b64.trim().to_string();
    let now = hub.now();
    let lru_tick = hub.next_tick();

    let (idle_ms, lifetime_ms) = {
        let mut map = hub.rooms.lock().unwrap();
        hub.evict_expired_locked(&mut map, now);
        if let Err(resp) = hub.admit_room_locked(&mut map, &owner) {
            return resp;
        }
        let room = EdgeRoom::new(NewRoom {
            room_id: room_id.clone(),
            room_token: room_token.clone(),
            owner,
            host_pubkey_x963: host_pub,
            host_pubkey_x963_b64: host_b64.clone(),
            device_pair_verifier,
            now,
            lru_tick,
        });
        let timing = hub.room_timing_ms(&room, now);
        map.insert(room_id.clone(), room);
        timing
    };

    Json(CreateRoomReply {
        base: CreateEdgeRoomResponse {
            room_id,
            room_token,
            host_pubkey_x963_b64: host_b64,
        },
        room_idle_ttl_ms: idle_ms,
        room_lifetime_remaining_ms: lifetime_ms,
    })
    .into_response()
}

/// `jsonResponse` in the Worker: JSON, never cached.
fn worker_json(status: StatusCode, body: Value) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body.to_string(),
    )
        .into_response()
}

/// `pairCodeResponse` in the Worker: nothing cached, nothing a browser may render.
fn pair_code_response(reply: PairCodeReply) -> Response {
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        reply.to_json(),
    )
        .into_response()
}

pub(crate) async fn method_not_allowed() -> Response {
    worker_json(
        StatusCode::METHOD_NOT_ALLOWED,
        json!({ "detail": "method not allowed" }),
    )
}

/// `readBoundedBytes` + `readPairCodeJson`: 413 over 4096 bytes, else the JSON object.
async fn read_pair_code_body(body: Body) -> Result<serde_json::Map<String, Value>, Response> {
    let raw = match read_bounded_body(body, MAX_PAIR_CODE_BODY_BYTES, "pair-code body").await {
        Ok(raw) => raw,
        Err(resp) if resp.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return Err(worker_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({ "detail": format!("payload exceeds maximum {MAX_PAIR_CODE_BODY_BYTES} bytes") }),
            ));
        }
        Err(resp) => return Err(resp),
    };
    pair_code::read_pair_code_json(&raw).map_err(pair_code_response)
}

/// `POST /v1/edge/pair-codes`, in the Worker's order: 503 when room creation is not configured,
/// 401 without a token, then the body checks (413, 400), then the token itself (401), then the
/// host slot signature of a `pclh_` claim (403).
pub(crate) async fn create_pair_code(
    State(hub): State<Arc<EdgeRelayHub>>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    body: Body,
) -> Response {
    let mut denied = authorize_room_create(
        &hub,
        &headers,
        peer.map(|Extension(ConnectInfo(addr))| addr),
    )
    .err();
    let early = denied.as_ref().is_some_and(|resp| {
        resp.status() == StatusCode::SERVICE_UNAVAILABLE
            || extract_create_auth_token(&headers).is_none()
    });
    if early && let Some(resp) = denied.take() {
        return resp;
    }
    let json_body = match read_pair_code_body(body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req = match pair_code::parse_create(&json_body, true) {
        Ok(req) => req,
        Err(reply) => return pair_code_response(reply),
    };
    if let Some(resp) = denied {
        return resp;
    }
    let req = match pair_code::authorize_host_pair_slot(req) {
        Ok(req) => req,
        Err(reply) => return pair_code_response(reply),
    };
    let mut salt = [0u8; 16];
    rand::rngs::SysRng
        .try_fill_bytes(&mut salt)
        .expect("OS CSPRNG failed");
    let (now, wall_now_ms) = (hub.now(), hub.wall_now_ms());
    let reply = {
        let mut book = hub.pair_codes.lock().unwrap();
        book.fire_alarms(now);
        book.create(req, salt, now, wall_now_ms)
    };
    pair_code_response(reply)
}

/// `POST /v1/edge/pair-codes/{claim_id}/exchange`: no credential; the code is the secret. The
/// claim id is read from the raw path, as the Worker does, so a percent-encoded id is not found.
pub(crate) async fn exchange_pair_code(
    State(hub): State<Arc<EdgeRelayHub>>,
    uri: Uri,
    body: Body,
) -> Response {
    let claim_id = uri
        .path()
        .strip_prefix("/v1/edge/pair-codes/")
        .and_then(|rest| rest.strip_suffix("/exchange"))
        .unwrap_or("");
    if !pair_code::is_valid_claim_id(claim_id) {
        return pair_code_response(PairCodeReply::error_detail(
            410,
            "pair_code_not_found",
            pair_code::DETAIL_PAIR_CODE_NOT_FOUND,
        ));
    }
    let json_body = match read_pair_code_body(body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let digits = match pair_code::parse_exchange_code(&json_body) {
        Ok(d) => d,
        Err(reply) => return pair_code_response(reply),
    };
    let now = hub.now();
    let reply = {
        let mut book = hub.pair_codes.lock().unwrap();
        book.fire_alarms(now);
        book.exchange(claim_id, &digits, now)
    };
    pair_code_response(reply)
}

pub(crate) async fn pair_room(
    State(hub): State<Arc<EdgeRelayHub>>,
    headers: HeaderMap,
    AxumPath(room_id): AxumPath<String>,
    body: Body,
) -> Response {
    let raw = match read_bounded_body(body, MAX_CONTROL_JSON_BYTES, "pair-room body").await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: PairEdgeRoomRequest = match parse_json(&raw) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let clean_secret_hmac = match sanitize_pair_secret_hmac(req.pair_secret_hmac.as_deref()) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (dev_pub, _) =
        match TunnelKeyPair::parse_peer_public_key_x963_b64(&req.device_pubkey_x963_b64) {
            Ok(v) => v,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        };

    let now = hub.now();
    let (notify, resp) = {
        let mut map = hub.rooms.lock().unwrap();
        let room = match verify_and_touch_room(&hub, &mut map, &room_id, &headers, now) {
            Ok(r) => r,
            Err(err_resp) => return err_resp,
        };

        let mac_ok = match verify_pair_hmac(
            &room.room_token,
            &room.room_id,
            &room.host_pubkey_x963,
            &dev_pub,
            &req.pair_hmac,
        ) {
            Ok(ok) => ok,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        };
        if !mac_ok {
            return json_err(StatusCode::UNAUTHORIZED, "invalid pairing HMAC");
        }
        // The room token alone must not be enough to pair (or to lock the room to a rogue key):
        // when the host registered a verifier, the device must prove knowledge of the pair secret.
        if let Some(ref verifier) = room.device_pair_verifier {
            let gate_ok = req
                .pair_gate
                .as_deref()
                .is_some_and(|g| verify_relay_pair_gate(verifier, g));
            if !gate_ok {
                return json_err(
                    StatusCode::UNAUTHORIZED,
                    "invalid or missing pair_gate (device does not hold this room's pair secret)",
                );
            }
        }

        if let Some(existing_dev) = &room.device_pubkey_x963 {
            if !constant_time_eq_bytes(existing_dev, &dev_pub) {
                return json_err(
                    StatusCode::CONFLICT,
                    "edge room is already paired with a different device public key",
                );
            }
            let same_secret_mac = match (&room.pair_secret_hmac, &clean_secret_hmac) {
                (None, None) => true,
                (Some(a), Some(b)) => constant_time_eq_bytes(a.as_bytes(), b.as_bytes()),
                _ => false,
            };
            if !same_secret_mac {
                return json_err(
                    StatusCode::UNAUTHORIZED,
                    "pair_secret_hmac mismatch on already-paired room",
                );
            }
        } else {
            room.device_pubkey_x963 = Some(dev_pub);
            room.device_pubkey_x963_b64 = Some(req.device_pubkey_x963_b64.trim().to_string());
            room.pair_secret_hmac = clean_secret_hmac;
        }

        let out = PairEdgeRoomResponse {
            paired: true,
            room_id: room.room_id.clone(),
            host_pubkey_x963_b64: room.host_pubkey_x963_b64.clone(),
            device_pubkey_x963_b64: room.device_pubkey_x963_b64.clone().unwrap_or_default(),
            pair_secret_hmac: room.pair_secret_hmac.clone(),
        };
        // The host polls the device-to-host direction.
        (room.d2h.notify.clone(), out)
    };

    notify.notify_waiters();
    Json(resp).into_response()
}

pub(crate) async fn missing_chunks(
    State(hub): State<Arc<EdgeRelayHub>>,
    headers: HeaderMap,
    AxumPath(room_id): AxumPath<String>,
    body: Body,
) -> Response {
    let raw =
        match read_bounded_body(body, MAX_MISSING_CHUNKS_BODY_BYTES, "missing-chunks body").await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
    let req: MissingChunksRequest = match parse_json(&raw) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.chunk_ids.len() > MAX_CHUNKS_PER_MANIFEST {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("chunk_ids exceeds maximum count of {MAX_CHUNKS_PER_MANIFEST}"),
        );
    }

    let mut normalized = Vec::with_capacity(req.chunk_ids.len());
    for cid in &req.chunk_ids {
        let lower = cid.trim().to_ascii_lowercase();
        if !is_valid_sha256_hex(&lower) {
            return json_err(StatusCode::BAD_REQUEST, format!("invalid chunk_id '{cid}'"));
        }
        normalized.push(lower);
    }

    let now = hub.now();
    let mut missing = Vec::new();
    let mut seen = HashSet::new();
    {
        let mut map = hub.rooms.lock().unwrap();
        let room = match verify_and_touch_room(&hub, &mut map, &room_id, &headers, now) {
            Ok(r) => r,
            Err(err_resp) => return err_resp,
        };
        for cid in normalized {
            if !seen.insert(cid.clone()) {
                continue;
            }
            if let Some(entry) = room.chunks.get_mut(&cid) {
                entry.lru_tick = hub.next_tick();
            } else {
                missing.push(cid);
            }
        }
    }

    Json(MissingChunksResponse { missing }).into_response()
}

pub(crate) async fn put_chunk(
    State(hub): State<Arc<EdgeRelayHub>>,
    headers: HeaderMap,
    AxumPath((room_id, chunk_id_raw)): AxumPath<(String, String)>,
    Query(q): Query<ChunkPutQuery>,
    body: Body,
) -> Response {
    let chunk_id = chunk_id_raw.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&chunk_id) {
        return json_err(StatusCode::BAD_REQUEST, "invalid sha256 chunk_id");
    }
    let hint = StageHint::parse(
        q.direction
            .as_deref()
            .or_else(|| headers.get(DIRECTION_HEADER).and_then(|v| v.to_str().ok())),
    );

    // Check room and token before reading the payload so unauthenticated uploads fail fast.
    {
        let mut map = hub.rooms.lock().unwrap();
        if let Err(err_resp) = verify_and_touch_room(&hub, &mut map, &room_id, &headers, hub.now())
        {
            return err_resp;
        }
    }

    let data = match read_bounded_body(
        body,
        hub.config.max_chunk_ciphertext_bytes,
        "chunk ciphertext",
    )
    .await
    {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    if data.len() < AES_GCM_TAG_LEN {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("chunk ciphertext shorter than {AES_GCM_TAG_LEN}-byte AEAD tag"),
        );
    }

    let len = data.len();
    let tick = hub.next_tick();
    {
        let mut map = hub.rooms.lock().unwrap();
        let delta = {
            let room = match verify_and_touch_room(&hub, &mut map, &room_id, &headers, hub.now()) {
                Ok(r) => r,
                Err(err_resp) => return err_resp,
            };
            len.saturating_sub(room.chunks.get(&chunk_id).map_or(0, |c| c.data.len()))
        };
        if let Err(budget) = hub.fit_bytes_locked(&mut map, &room_id, delta, Some(&chunk_id)) {
            return budget_exceeded("chunk", budget);
        }
        let Some(room) = map.get_mut(&room_id) else {
            return room_gone();
        };
        room.insert_chunk(chunk_id.clone(), data, tick, hint);
    }

    Json(json!({
        "ok": true,
        "chunk_id": chunk_id,
        "bytes": len,
    }))
    .into_response()
}

pub(crate) async fn get_chunk(
    State(hub): State<Arc<EdgeRelayHub>>,
    headers: HeaderMap,
    AxumPath((room_id, chunk_id_raw)): AxumPath<(String, String)>,
) -> Response {
    let chunk_id = chunk_id_raw.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&chunk_id) {
        return json_err(StatusCode::BAD_REQUEST, "invalid sha256 chunk_id");
    }

    let now = hub.now();
    let tick = hub.next_tick();
    let found = {
        let mut map = hub.rooms.lock().unwrap();
        let room = match verify_and_touch_room(&hub, &mut map, &room_id, &headers, now) {
            Ok(r) => r,
            Err(err_resp) => return err_resp,
        };
        room.chunks.get_mut(&chunk_id).map(|c| {
            c.lru_tick = tick;
            c.data.clone()
        })
    };

    match found {
        Some(bytes) => (
            StatusCode::OK,
            [("content-type", "application/octet-stream")],
            bytes,
        )
            .into_response(),
        None => json_err(StatusCode::NOT_FOUND, "chunk not found in room"),
    }
}

pub(crate) async fn push_host_to_device(
    State(hub): State<Arc<EdgeRelayHub>>,
    headers: HeaderMap,
    AxumPath(room_id): AxumPath<String>,
    body: Body,
) -> Response {
    push_envelope(hub, headers, room_id, body, Dir::HostToDevice).await
}

pub(crate) async fn push_device_to_host(
    State(hub): State<Arc<EdgeRelayHub>>,
    headers: HeaderMap,
    AxumPath(room_id): AxumPath<String>,
    body: Body,
) -> Response {
    push_envelope(hub, headers, room_id, body, Dir::DeviceToHost).await
}

async fn push_envelope(
    hub: Arc<EdgeRelayHub>,
    headers: HeaderMap,
    room_id: String,
    body: Body,
    dir: Dir,
) -> Response {
    {
        let mut map = hub.rooms.lock().unwrap();
        if let Err(err_resp) = verify_and_touch_room(&hub, &mut map, &room_id, &headers, hub.now())
        {
            return err_resp;
        }
    }

    let raw = match read_bounded_body(
        body,
        hub.config.max_chunk_ciphertext_bytes,
        "relay envelope",
    )
    .await
    {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let val: Value = match serde_json::from_slice::<Value>(&raw) {
        Ok(v) if v.is_object() => v,
        _ => return json_err(StatusCode::BAD_REQUEST, "envelope must be a JSON object"),
    };
    if !envelope_matches_expected_direction(&val, dir) {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("envelope direction mismatch for {} route", dir.wire_name()),
        );
    }
    let payload = match val.get("envelope") {
        Some(inner) if inner.is_object() => inner.clone(),
        _ => val,
    };
    let approx_bytes = raw.len().max(MIN_ENVELOPE_ACCOUNTING_BYTES);

    let (seq, notify) = {
        let mut map = hub.rooms.lock().unwrap();
        {
            let room = match verify_and_touch_room(&hub, &mut map, &room_id, &headers, hub.now()) {
                Ok(r) => r,
                Err(err_resp) => return err_resp,
            };
            if room.dir(dir).queue.len() >= MAX_QUEUE_ENVELOPES_PER_DIR {
                room.drop_oldest_envelope(dir);
            }
        }
        if let Err(budget) = hub.fit_bytes_locked(&mut map, &room_id, approx_bytes, None) {
            return budget_exceeded("envelope", budget);
        }
        let Some(room) = map.get_mut(&room_id) else {
            return room_gone();
        };
        let seq = room.push_envelope(dir, payload, approx_bytes);
        (seq, room.dir(dir).notify.clone())
    };

    notify.notify_waiters();
    Json(json!({ "ok": true, "seq": seq })).into_response()
}

fn snapshot_poll(
    hub: &EdgeRelayHub,
    room: &mut EdgeRoom,
    dir: Dir,
    after_seq: u64,
    now: Instant,
) -> PollReply {
    room.ack(dir, after_seq);
    if dir == Dir::HostToDevice {
        room.device_last_poll = Some(now);
    }
    let d = room.dir(dir);
    let page = select_poll_page(d.queue.iter().map(|q| (q.seq, q.approx_bytes)), after_seq);
    let items = d
        .queue
        .iter()
        .skip(page.skip)
        .take(page.take)
        .map(|q| EdgePollItem {
            seq: q.seq,
            envelope: q.envelope.clone(),
        })
        .collect();
    let (idle_ms, lifetime_ms) = hub.room_timing_ms(room, now);
    PollReply {
        base: EdgePollResponse {
            room_id: room.room_id.clone(),
            paired: room.device_pubkey_x963.is_some(),
            host_pubkey_x963_b64: room.host_pubkey_x963_b64.clone(),
            device_pubkey_x963_b64: room.device_pubkey_x963_b64.clone(),
            pair_secret_hmac: room.pair_secret_hmac.clone(),
            latest_seq: latest_assigned_seq(d.next_seq),
            items,
            // Kept for older readers of the shared DTO; envelopes are sent once, in `items`.
            envelopes: Vec::new(),
            device_cursor_seq: Some(room.h2d.acked_seq),
            device_last_poll_age_ms: room.device_last_poll.map(|t| {
                u64::try_from(now.saturating_duration_since(t).as_millis()).unwrap_or(u64::MAX)
            }),
        },
        has_more: page.has_more,
        next_after_seq: page.next_after_seq,
        room_idle_ttl_ms: idle_ms,
        room_lifetime_remaining_ms: lifetime_ms,
    }
}

pub(crate) async fn device_poll(
    State(hub): State<Arc<EdgeRelayHub>>,
    headers: HeaderMap,
    AxumPath(room_id): AxumPath<String>,
    Query(q): Query<PollQuery>,
) -> Response {
    poll_envelopes(hub, headers, room_id, q, Dir::HostToDevice).await
}

pub(crate) async fn host_poll(
    State(hub): State<Arc<EdgeRelayHub>>,
    headers: HeaderMap,
    AxumPath(room_id): AxumPath<String>,
    Query(q): Query<PollQuery>,
) -> Response {
    poll_envelopes(hub, headers, room_id, q, Dir::DeviceToHost).await
}

async fn poll_envelopes(
    hub: Arc<EdgeRelayHub>,
    headers: HeaderMap,
    room_id: String,
    q: PollQuery,
    dir: Dir,
) -> Response {
    let clamped_wait_ms = q.wait_ms.min(MAX_LONG_POLL_WAIT_MS);
    let deadline = tokio::time::Instant::now() + Duration::from_millis(clamped_wait_ms);
    let for_host = dir == Dir::DeviceToHost;

    let (notify, initial_paired) = {
        let mut map = hub.rooms.lock().unwrap();
        let room = match verify_and_touch_room(&hub, &mut map, &room_id, &headers, hub.now()) {
            Ok(r) => r,
            Err(err_resp) => return err_resp,
        };
        (
            room.dir(dir).notify.clone(),
            room.device_pubkey_x963.is_some(),
        )
    };

    loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        // Register the waiter before inspecting state so no wakeup is missed.
        notified.as_mut().enable();

        let (reply, ready) = {
            let now = hub.now();
            let mut map = hub.rooms.lock().unwrap();
            let room = match verify_and_touch_room(&hub, &mut map, &room_id, &headers, now) {
                Ok(r) => r,
                Err(err_resp) => return err_resp,
            };
            let reply = snapshot_poll(&hub, room, dir, q.after_seq, now);
            let paired = reply.base.paired;
            let newly_paired =
                for_host && ((!initial_paired && paired) || (q.until_paired && paired));
            let ready = !reply.base.items.is_empty() || newly_paired || clamped_wait_ms == 0;
            (reply, ready)
        };

        if ready {
            return Json(reply).into_response();
        }
        let now_tokio = tokio::time::Instant::now();
        if now_tokio >= deadline {
            return Json(reply).into_response();
        }
        let rem = deadline - now_tokio;
        let timed_out = {
            let _guard = PollWaiterGuard::enter(&hub.active_poll_waiters);
            tokio::time::timeout(rem, notified).await.is_err()
        };
        if timed_out {
            let now = hub.now();
            let mut map = hub.rooms.lock().unwrap();
            let room = match verify_and_touch_room(&hub, &mut map, &room_id, &headers, now) {
                Ok(r) => r,
                Err(err_resp) => return err_resp,
            };
            return Json(snapshot_poll(&hub, room, dir, q.after_seq, now)).into_response();
        }
    }
}
