use crate::physical_device::{compile_and_sign_device_hot_patch, DeviceHotPatchOptions};
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use futures_util::stream::{self, StreamExt};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::borrow::Borrow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use xcloom_core::config::env_var_compat;
use xcloom_core::edge_tunnel::{
    compute_relay_pair_verifier_hex, constant_time_eq_bytes, generate_pair_secret,
    validate_pair_secret, verify_pair_hmac, zeroize_bytes, ChunkedPayloadManifest,
    CloudflaredTunnelHandle, CreateEdgeRoomRequest, CreateEdgeRoomResponse, EdgePollItem,
    EdgePollResponse, MissingChunksRequest, MissingChunksResponse, OpenedTunnelEnvelope,
    PayloadEncoding, PreparedTunnelPush, TunnelEnvelope, TunnelFrameKind, TunnelKeyPair,
    TunnelRole, TunnelSessionCrypto, TunnelSessionStateSnapshot, CHUNK_PLAINTEXT_BYTES, MAX_CHUNKS,
    MAX_CHUNK_CIPHERTEXT_BYTES, MAX_RAW_PAYLOAD_BYTES, PARALLEL_HTTP2_STREAMS, ROOM_TOKEN_HEADER,
};

#[path = "tunnel_relay_poll.rs"]
mod relay_poll;
use relay_poll::{relay_failure, RelayPollReply};
pub use relay_poll::{EdgeRoomGone, ROOM_GONE_CODE};

const MAX_POLL_WAIT_MS: u64 = 25_000;
const MAX_HOST_CHUNK_CACHE_ENTRIES: usize = 256;
const MAX_TRACKED_RELAY_SEQS: usize = 64;
pub const MAX_POLL_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_BUFFERED_D2H_PAYLOADS: usize = 256;
const MAX_CHUNK_FETCH_ATTEMPTS: u32 = 3;
pub const ROOM_ROTATE_MARGIN: Duration = Duration::from_secs(15 * 60);
pub const ROOM_ROTATE_PAIR_TIMEOUT: Duration = Duration::from_secs(30);
const ROOM_ROTATE_RETRY: Duration = Duration::from_secs(60);
pub const ROTATE_ROOM_CMD: &str = "rotate_room";
pub const ACK_KIND_ROOM_ROTATED: &str = "room_rotated";
pub const CHUNK_DIRECTION_HEADER: &str = "x-xcloom-direction";
pub const CHUNK_DIRECTION_H2D: &str = "h2d";
pub const CHUNK_DIRECTION_D2H: &str = "d2h";

/// Completed room rotation to persist in place of `old_room_id`.
#[derive(Clone)]
pub struct RoomRotation {
    pub old_room_id: String,
    pub pair_payload: EdgeTunnelPairPayload,
    pub host_secret_scalar: [u8; 32],
}

/// Pre-created successor room persisted before transmitting `rotate_room`.
pub struct PreparedRoomRotation {
    next_client: EdgeTunnelHostClient,
    pub pair_payload: EdgeTunnelPairPayload,
    pub host_secret_scalar: [u8; 32],
}

/// Host keypair together with its private scalar for persistence.
pub fn generate_recoverable_host_keypair() -> ([u8; 32], TunnelKeyPair) {
    use rand::TryRng;
    loop {
        let mut scalar = [0u8; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut scalar)
            .expect("OS CSPRNG failed");
        if let Ok(kp) = TunnelKeyPair::from_secret_scalar_bytes(&scalar) {
            return (scalar, kp);
        }
    }
}

impl fmt::Debug for RoomRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomRotation")
            .field("old_room_id", &self.old_room_id)
            .field("new_room_id", &self.pair_payload.room_id)
            .finish_non_exhaustive()
    }
}

pub const DEFAULT_DEVICE_ACK_TIMEOUT: Duration = Duration::from_secs(20);
pub const ACK_KIND_DYLIB_RELOADED: &str = "dylib_reloaded";
pub const ACK_KIND_RESOURCES_RELOADED: &str = "resources_reloaded";
pub use xcloom_core::edge_tunnel::is_resource_patch_bytes as looks_like_resource_patch_bundle;

/// True when `bytes` starts with a Mach-O (thin 32/64-bit, either endianness) or fat header.
pub fn looks_like_macho_image(bytes: &[u8]) -> bool {
    bytes.len() >= 32
        && matches!(
            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            0xfeed_facf | 0xcffa_edfe | 0xfeed_face | 0xcefa_edfe | 0xcafe_babe | 0xbeba_feca
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelPayloadKind {
    HotDylib,
    ResourcePatch,
    ControlJson,
    RawBytes,
}

impl TunnelPayloadKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HotDylib => "hot_dylib",
            Self::ResourcePatch => "resource_patch",
            Self::ControlJson => "control_json",
            Self::RawBytes => "raw_bytes",
        }
    }
}

impl fmt::Display for TunnelPayloadKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<TunnelFrameKind> for TunnelPayloadKind {
    fn from(_: TunnelFrameKind) -> Self {
        Self::RawBytes
    }
}

impl From<&str> for TunnelPayloadKind {
    fn from(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "dylib" | "hot_dylib" | "hot-dylib" | "patch" => Self::HotDylib,
            "resource" | "resources" | "resource_patch" | "resource-patch" => Self::ResourcePatch,
            "json" | "control" | "control_json" | "cmd" => Self::ControlJson,
            _ => Self::RawBytes,
        }
    }
}

impl From<String> for TunnelPayloadKind {
    fn from(s: String) -> Self {
        Self::from(s.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeTunnelPairPayload {
    pub relay_url: String,
    pub room_id: String,
    pub room_token: String,
    pub host_pubkey_x963_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_secret: Option<String>,
    pub pair_url: String,
}

impl EdgeTunnelPairPayload {
    /// Build the pairing payload (env vars + `xcloom://edge-pair?...` deep link / QR content).
    /// `pair_secret` is mandatory: it is the out-of-band secret that authenticates the device.
    pub fn new(
        relay_url: &str,
        room_id: &str,
        room_token: &str,
        host_pubkey_x963_b64: &str,
        pair_secret: &str,
    ) -> Self {
        let pair_url = format!(
            "xcloom://edge-pair?relay={}&room={}&token={}&host_pub={}&secret={}",
            percent_encode_query_component(relay_url),
            percent_encode_query_component(room_id),
            percent_encode_query_component(room_token),
            percent_encode_query_component(host_pubkey_x963_b64),
            percent_encode_query_component(pair_secret),
        );
        Self {
            relay_url: relay_url.to_string(),
            room_id: room_id.to_string(),
            room_token: room_token.to_string(),
            host_pubkey_x963_b64: host_pubkey_x963_b64.to_string(),
            pair_secret: Some(pair_secret.to_string()),
            pair_url,
        }
    }

    /// Environment variables consumed by `XCLoomDeviceAppHotAgent.swift` for zero-`NWListener`
    /// pure-outbound HTTPS/2 E2EE pairing.
    pub fn device_env_vars(&self, disable_lan: bool) -> Vec<(String, String)> {
        let mut vars = vec![
            ("XCLOOM_TUNNEL_URL".to_string(), self.relay_url.clone()),
            ("XCLOOM_ROOM_ID".to_string(), self.room_id.clone()),
            ("XCLOOM_ROOM_TOKEN".to_string(), self.room_token.clone()),
            (
                "XCLOOM_HOST_PUBKEY".to_string(),
                self.host_pubkey_x963_b64.clone(),
            ),
        ];
        if let Some(ref sec) = self.pair_secret
            && !sec.is_empty()
        {
            vars.push(("XCLOOM_PAIR_SECRET".to_string(), sec.clone()));
        }
        if disable_lan {
            vars.push(("XCLOOM_LAN_DISABLE".to_string(), "1".to_string()));
        }
        vars
    }
}

impl fmt::Display for EdgeTunnelPairPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.pair_url)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TunnelDeviceAck {
    pub ok: bool,
    #[serde(default)]
    pub ack_seq: u64,
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlopen_ms: Option<f64>,
    /// Device-measured fetch+decrypt time in ms (absent from older runtimes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_fetch_ms: Option<f64>,
    /// Device-measured `dlopen` + rebind time in ms (absent from older runtimes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebind_ms: Option<f64>,
    #[serde(default)]
    pub rebound_swift: usize,
    #[serde(default)]
    pub rebound_objc: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persisted_clear: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelPushMetrics {
    pub seq: u64,
    pub payload_kind: TunnelPayloadKind,
    pub wire_frame_kind: TunnelFrameKind,
    pub encoding: PayloadEncoding,
    pub raw_bytes: usize,
    pub compressed_bytes: usize,
    pub bytes_sent: usize,
    pub total_chunks: usize,
    pub chunks_uploaded: usize,
    pub chunks_skipped: usize,
    pub dedup_hit_ratio: f64,
    pub elapsed_ms: f64,
    pub effective_mbps: f64,
    pub wire_mbps: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_ack: Option<TunnelDeviceAck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelHotReloadReceipt {
    pub generation: u64,
    pub dylib_path: PathBuf,
    pub dylib_size_bytes: usize,
    pub compile_ms: f64,
    pub sign_ms: f64,
    pub push_metrics: TunnelPushMetrics,
    pub total_ms: f64,
    pub loaded_device_path: String,
    pub rebound_swift: usize,
    pub rebound_objc: usize,
}

/// RFC 3986 unreserved characters stay literal; every other byte is `%XX` encoded.
const QUERY_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn percent_encode_query_component(input: &str) -> String {
    utf8_percent_encode(input, QUERY_COMPONENT).to_string()
}

fn is_loopback_http_host(authority: &str) -> bool {
    let host_only = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(
        host_only.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    )
}

fn normalize_relay_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        bail!("relay_url must not be empty");
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("relay_url contains invalid whitespace or control characters");
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            bail!("relay_url must include a host (got '{trimmed}')");
        }
        return Ok(trimmed.to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        if !authority.is_empty() && is_loopback_http_host(authority) {
            return Ok(trimmed.to_string());
        }
        bail!(
            "relay_url must use https:// (plaintext http:// is only allowed for loopback 127.0.0.1/localhost dev relays; got '{trimmed}')"
        );
    }
    bail!(
        "relay_url must start with https:// (or http:// for loopback dev relays; got '{trimmed}')"
    );
}

/// High-throughput E2EE host controller wrapping `TunnelSessionCrypto` and HTTP/2 `reqwest::Client`.
pub struct EdgeTunnelHostClient {
    http: Client,
    cloudflared: Option<CloudflaredTunnelHandle>,
    relay_url: String,
    room_id: String,
    room_token: String,
    create_room_token: Option<String>,
    pair_secret: Option<String>,
    host_keypair: Option<TunnelKeyPair>,
    persistent_host_scalar: Option<[u8; 32]>,
    device_pubkey_x963_b64: Option<String>,
    session: Option<TunnelSessionCrypto>,
    pending_restored_state: Option<TunnelSessionStateSnapshot>,
    after_d2h_seq: u64,
    observed_device_cursor_seq: u64,
    observed_d2h_latest_seq: u64,
    ack_timeout: Option<Duration>,
    h2d_relay_seqs: VecDeque<(u64, u64)>,
    rx_chunk_cache: HashMap<String, Vec<u8>>,
    rx_chunk_order: VecDeque<String>,
    buffered_d2h_payloads: VecDeque<(u64, Vec<u8>)>,
    pending_d2h_manifest: Option<PendingDeviceManifest>,
    d2h_rejected: usize,
    last_d2h_rejection: Option<String>,
    d2h_dropped_unread: usize,
    room_deadline: Option<Instant>,
    auto_rotate: bool,
    device_relay_url: Option<String>,
    last_rotation_attempt: Option<Instant>,
    last_rotation_error: Option<String>,
    completed_rotation: Option<RoomRotation>,
}

struct PendingDeviceManifest {
    relay_seq: u64,
    env_seq: u64,
    manifest: ChunkedPayloadManifest,
    attempts: u32,
}

enum DeviceItem {
    Opened(u64, Vec<u8>),
    Rejected(String),
}

pub const MAX_RELAY_REPLY_BYTES: usize = 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;

/// A relay JSON reply, read with at most `max` bytes.
async fn read_json_limited<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
    max: usize,
    what: &str,
) -> Result<T> {
    let body = read_limited_body(resp, max, what).await?;
    serde_json::from_slice(&body).with_context(|| format!("decoding {what}"))
}

/// The start of an error body for a message; never more than [`MAX_ERROR_BODY_BYTES`] are read.
async fn read_error_text(resp: reqwest::Response) -> String {
    let mut out = Vec::new();
    let mut body = resp.bytes_stream();
    while let Some(Ok(piece)) = body.next().await {
        let room = MAX_ERROR_BODY_BYTES.saturating_sub(out.len());
        out.extend_from_slice(&piece[..piece.len().min(room)]);
        if out.len() >= MAX_ERROR_BODY_BYTES {
            break;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn read_limited_body(resp: reqwest::Response, max: usize, what: &str) -> Result<Vec<u8>> {
    if let Some(cl) = resp.content_length()
        && cl > max as u64
    {
        bail!("{what} Content-Length {cl} exceeds the {max}-byte limit");
    }
    let cap = resp
        .content_length()
        .map_or(64 * 1024, |n| n as usize)
        .min(max);
    let mut out = Vec::with_capacity(cap);
    let mut body = resp.bytes_stream();
    while let Some(piece) = body.next().await {
        let piece = piece.with_context(|| format!("reading {what}"))?;
        if out.len().saturating_add(piece.len()) > max {
            bail!("{what} exceeded the {max}-byte limit");
        }
        out.extend_from_slice(&piece);
    }
    Ok(out)
}

/// The chunks of an authenticated manifest must add up to its `compressed_len`, within limits.
fn check_manifest_totals(m: &ChunkedPayloadManifest) -> Result<()> {
    if m.chunks.is_empty() || m.chunks.len() > MAX_CHUNKS {
        bail!(
            "manifest has {} chunks (1..={MAX_CHUNKS} allowed)",
            m.chunks.len()
        );
    }
    if m.raw_len > MAX_RAW_PAYLOAD_BYTES || m.compressed_len > MAX_CHUNKS * CHUNK_PLAINTEXT_BYTES {
        bail!(
            "manifest raw_len {} / compressed_len {} exceed the payload limits",
            m.raw_len,
            m.compressed_len
        );
    }
    let total = m
        .chunks
        .iter()
        .try_fold(0usize, |acc, c| acc.checked_add(c.plain_len));
    if total != Some(m.compressed_len) {
        bail!(
            "manifest chunks add up to {} bytes but compressed_len is {}",
            total.map_or_else(|| "an overflowing number of".to_string(), |t| t.to_string()),
            m.compressed_len
        );
    }
    Ok(())
}

fn shared_tunnel_http_client() -> Result<Client> {
    static CLIENT: std::sync::OnceLock<std::result::Result<Client, String>> =
        std::sync::OnceLock::new();
    let res = CLIENT.get_or_init(|| {
        xcloom_core::http_client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .tcp_nodelay(true)
            .pool_max_idle_per_host(32)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| e.to_string())
    });
    match res {
        Ok(client) => Ok(client.clone()),
        Err(msg) => bail!("building EdgeTunnelHostClient HTTP/2 reqwest client: {msg}"),
    }
}

impl EdgeTunnelHostClient {
    pub fn new() -> Result<Self> {
        let http = shared_tunnel_http_client()?;
        Ok(Self {
            http,
            cloudflared: None,
            relay_url: String::new(),
            room_id: String::new(),
            room_token: String::new(),
            create_room_token: env_var_compat("XCLOOM_EDGE_CREATE_TOKEN", "EDGE_ROOM_CREATE_TOKEN"),
            pair_secret: None,
            host_keypair: None,
            persistent_host_scalar: None,
            device_pubkey_x963_b64: None,
            session: None,
            pending_restored_state: None,
            after_d2h_seq: 0,
            observed_device_cursor_seq: 0,
            observed_d2h_latest_seq: 0,
            ack_timeout: Some(DEFAULT_DEVICE_ACK_TIMEOUT),
            h2d_relay_seqs: VecDeque::new(),
            rx_chunk_cache: HashMap::new(),
            rx_chunk_order: VecDeque::new(),
            buffered_d2h_payloads: VecDeque::new(),
            pending_d2h_manifest: None,
            d2h_rejected: 0,
            last_d2h_rejection: None,
            d2h_dropped_unread: 0,
            room_deadline: None,
            auto_rotate: true,
            device_relay_url: None,
            last_rotation_attempt: None,
            last_rotation_error: None,
            completed_rotation: None,
        })
    }

    /// Spawn a user-space `cloudflared tunnel --url http://127.0.0.1:<local_port> --protocol http2 --no-autoupdate`
    /// child handle and bind it to this `EdgeTunnelHostClient` (cleaned up automatically on `Drop`).
    pub fn spawn_quick_tunnel(local_port: u16, timeout: Duration) -> Result<Self> {
        let handle = CloudflaredTunnelHandle::spawn(local_port, timeout)?;
        Ok(Self::new()?.with_cloudflared(handle))
    }

    /// Async Tokio wrapper spawning `CloudflaredTunnelHandle::spawn` on `spawn_blocking` so the
    /// stderr URL wait never blocks Tokio worker threads.
    pub async fn spawn_quick_tunnel_async(local_port: u16, timeout: Duration) -> Result<Self> {
        let handle = tokio::task::spawn_blocking(move || {
            CloudflaredTunnelHandle::spawn(local_port, timeout)
        })
        .await
        .context("joining cloudflared spawn_blocking task")??;
        Ok(Self::new()?.with_cloudflared(handle))
    }

    pub fn with_cloudflared(mut self, handle: CloudflaredTunnelHandle) -> Self {
        self.relay_url = handle.public_url.trim_end_matches('/').to_string();
        self.cloudflared = Some(handle);
        self
    }

    pub fn with_create_room_token(mut self, token: Option<String>) -> Self {
        self.create_room_token = token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    /// Set how long pushes wait for the device receipt. `None` disables waiting entirely
    /// (the caller then owns confirming delivery); the default is [`DEFAULT_DEVICE_ACK_TIMEOUT`].
    pub fn with_ack_timeout(mut self, ack_timeout: Option<Duration>) -> Self {
        self.ack_timeout = ack_timeout;
        self
    }

    /// Defer device-receipt awaiting to the caller so the caller can persist updated chunk/sequence
    /// state right after upload and then explicitly call [`Self::wait_for_device_ack`].
    pub fn defer_device_ack_to_caller(mut self) -> Self {
        self.ack_timeout = None;
        self
    }

    pub fn ack_timeout(&self) -> Option<Duration> {
        self.ack_timeout
    }

    pub fn set_ack_timeout(&mut self, ack_timeout: Option<Duration>) {
        self.ack_timeout = ack_timeout;
    }

    pub fn requeue_d2h_payload(&mut self, seq: u64, payload: Vec<u8>) {
        if self.buffered_d2h_payloads.len() >= MAX_BUFFERED_D2H_PAYLOADS {
            self.buffered_d2h_payloads.pop_front();
            self.d2h_dropped_unread = self.d2h_dropped_unread.saturating_add(1);
        }
        self.buffered_d2h_payloads.push_back((seq, payload));
    }

    /// The pairing secret the device must prove (always present for rooms created by this client).
    pub fn pair_secret(&self) -> Option<&str> {
        self.pair_secret.as_deref()
    }

    /// Attach an already-created relay room (`xcloom tunnel start` -> `xcloom tunnel push-dylib`)
    /// so `wait_for_pair` + `with_restored_state` can resume an existing room safely.
    pub fn attach_existing_room(
        &mut self,
        relay_url: &str,
        room_id: &str,
        room_token: &str,
        host_keypair: TunnelKeyPair,
        pair_secret: Option<&str>,
    ) -> Result<()> {
        let base = normalize_relay_base_url(relay_url)?;
        if room_id.trim().is_empty() || room_token.trim().is_empty() {
            bail!("room_id and room_token must not be empty");
        }
        let secret = pair_secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow!(
                    "room {} has no pair secret: the host cannot authenticate the device with the room token alone; re-create the room with `xcloom tunnel start`",
                    room_id.trim()
                )
            })?;
        validate_pair_secret(secret)?;
        self.relay_url = base;
        self.room_id = room_id.trim().to_string();
        self.room_token = room_token.trim().to_string();
        self.pair_secret = Some(secret.to_string());
        self.host_keypair = Some(host_keypair);
        self.device_pubkey_x963_b64 = None;
        self.session = None;
        Ok(())
    }

    pub fn next_tx_seq(&self) -> u64 {
        if let Some(ref sess) = self.session {
            sess.next_tx_seq()
        } else if let Some(ref pending) = self.pending_restored_state {
            pending.next_tx_seq.max(1)
        } else {
            1
        }
    }

    /// Highest `device_cursor_seq` (device's acknowledged H2D relay seq) seen on `host-poll`.
    pub fn observed_device_cursor_seq(&self) -> u64 {
        self.observed_device_cursor_seq
    }

    /// Highest `latest_seq` (D2H relay seq) seen on `host-poll`.
    pub fn observed_d2h_latest_seq(&self) -> u64 {
        self.observed_d2h_latest_seq
    }

    pub fn export_state(&self) -> TunnelSessionStateSnapshot {
        let mut snap = if let Some(ref sess) = self.session {
            sess.export_state()
        } else if let Some(ref pending) = self.pending_restored_state {
            pending.clone()
        } else {
            TunnelSessionStateSnapshot::default()
        };
        snap.after_d2h_relay_seq = snap.after_d2h_relay_seq.max(self.after_d2h_seq);
        snap
    }

    pub fn restore_state(&mut self, state: &TunnelSessionStateSnapshot) -> Result<()> {
        if state.next_tx_seq == 0 {
            bail!("restored tunnel next_tx_seq must be >= 1");
        }
        if let Some(ref mut sess) = self.session {
            sess.restore_state(state)?;
        }
        if state.after_d2h_relay_seq > self.after_d2h_seq {
            self.after_d2h_seq = state.after_d2h_relay_seq;
        }
        let mut merged = self
            .pending_restored_state
            .clone()
            .unwrap_or_else(|| state.clone());
        merged.next_tx_seq = merged.next_tx_seq.max(state.next_tx_seq);
        merged.after_d2h_relay_seq = merged
            .after_d2h_relay_seq
            .max(state.after_d2h_relay_seq)
            .max(self.after_d2h_seq);
        let (rx_hi, rx_bm) = xcloom_core::edge_tunnel::ReplayWindow::merge_parts_pair(
            merged.rx_highest_seq,
            merged.rx_bitmap,
            state.rx_highest_seq,
            state.rx_bitmap,
        );
        merged.rx_highest_seq = rx_hi;
        merged.rx_bitmap = rx_bm;
        for (cid, binding) in &state.uploaded_chunks {
            merged.uploaded_chunks.insert(cid.clone(), *binding);
        }
        self.pending_restored_state = Some(merged);
        Ok(())
    }

    pub fn with_restored_state(
        mut self,
        state: impl Borrow<TunnelSessionStateSnapshot>,
    ) -> Result<Self> {
        self.restore_state(state.borrow())?;
        Ok(self)
    }

    pub fn relay_url(&self) -> &str {
        &self.relay_url
    }

    pub fn room_id(&self) -> &str {
        &self.room_id
    }

    pub fn room_token(&self) -> &str {
        &self.room_token
    }

    pub fn device_pubkey_x963_b64(&self) -> Option<&str> {
        self.device_pubkey_x963_b64.as_deref()
    }

    pub fn is_paired(&self) -> bool {
        self.session.is_some()
    }

    pub fn has_buffered_d2h_payloads(&self) -> bool {
        !self.buffered_d2h_payloads.is_empty()
    }

    /// Drain already-opened `device_to_host` payloads buffered in memory (e.g. from `wait_for_pair`).
    pub fn take_buffered_d2h_payloads(&mut self) -> Vec<(u64, Vec<u8>)> {
        self.buffered_d2h_payloads.drain(..).collect()
    }

    pub fn session(&self) -> Option<&TunnelSessionCrypto> {
        self.session.as_ref()
    }

    pub fn session_mut(&mut self) -> Option<&mut TunnelSessionCrypto> {
        self.session.as_mut()
    }

    pub fn cloudflared_mut(&mut self) -> Option<&mut CloudflaredTunnelHandle> {
        self.cloudflared.as_mut()
    }

    fn require_room_configured(&self) -> Result<()> {
        if self.relay_url.is_empty() || self.room_id.is_empty() || self.room_token.is_empty() {
            bail!("EdgeTunnelHostClient has no active room; call create_room(...) first");
        }
        Ok(())
    }

    /// Create an ephemeral E2EE relay room (`POST /v1/edge/rooms`) with a freshly generated P-256
    /// ECDH keypair, returning `(room_id, room_token, host_kp, pair_url_payload)`.
    ///
    /// `pair_secret = None` generates a fresh 256-bit secret; an explicit secret must carry at
    /// least 128 bits ([`validate_pair_secret`]). The secret is what authenticates the device to
    /// the host: it never crosses the relay (only a one-way verifier and per-pairing HMACs do).
    pub async fn create_room(
        &mut self,
        relay_url: &str,
        pair_secret: Option<&str>,
    ) -> Result<(String, String, TunnelKeyPair, EdgeTunnelPairPayload)> {
        let host_kp = match self.persistent_host_scalar {
            Some(ref scalar) => TunnelKeyPair::from_secret_scalar_bytes(scalar)?,
            None => TunnelKeyPair::generate(),
        };
        self.create_room_with_keypair(relay_url, pair_secret, host_kp)
            .await
    }

    /// [`Self::create_room`] with a caller-supplied host keypair (so the caller can persist the
    /// private scalar and re-attach to the room later, e.g. `xcloom tunnel start`).
    pub async fn create_room_with_keypair(
        &mut self,
        relay_url: &str,
        pair_secret: Option<&str>,
        host_kp: TunnelKeyPair,
    ) -> Result<(String, String, TunnelKeyPair, EdgeTunnelPairPayload)> {
        let base = normalize_relay_base_url(relay_url)?;
        let clean_secret = match pair_secret.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => {
                validate_pair_secret(explicit)?;
                explicit.to_string()
            }
            None => generate_pair_secret(),
        };
        let host_pub_b64 = host_kp.public_key_x963_b64();

        let mut req_builder =
            self.http
                .post(format!("{base}/v1/edge/rooms"))
                .json(&CreateEdgeRoomRequest {
                    host_pubkey_x963_b64: host_pub_b64.clone(),
                    device_pair_verifier: Some(compute_relay_pair_verifier_hex(&clean_secret)?),
                });
        if let Some(ref create_tok) = self.create_room_token {
            req_builder = req_builder.bearer_auth(create_tok);
        }
        let resp = req_builder
            .send()
            .await
            .with_context(|| format!("POST {base}/v1/edge/rooms"))?;

        let status = resp.status();
        if !status.is_success() {
            let err_body = read_error_text(resp).await;
            return Err(xcloom_core::edge_tunnel::RelayHttpStatus {
                action: format!("creating edge relay room at {base}"),
                status: status.as_u16(),
                body: err_body.trim().to_string(),
            }
            .into());
        }

        let created_json: serde_json::Value =
            read_json_limited(resp, MAX_RELAY_REPLY_BYTES, "CreateEdgeRoomResponse JSON").await?;
        let lifetime_ms = created_json
            .get("room_lifetime_remaining_ms")
            .and_then(|v| v.as_u64());
        let created: CreateEdgeRoomResponse =
            serde_json::from_value(created_json).context("decoding CreateEdgeRoomResponse JSON")?;

        if !constant_time_eq_bytes(
            created.host_pubkey_x963_b64.trim().as_bytes(),
            host_pub_b64.as_bytes(),
        ) {
            bail!("relay MITM detected: create-room echoed a different host public key");
        }

        let payload = EdgeTunnelPairPayload::new(
            &base,
            &created.room_id,
            &created.room_token,
            &host_pub_b64,
            &clean_secret,
        );

        self.relay_url = base;
        self.room_id = created.room_id.clone();
        self.room_token = created.room_token.clone();
        self.pair_secret = Some(clean_secret);
        self.host_keypair = Some(host_kp.clone());
        self.device_pubkey_x963_b64 = None;
        self.session = None;
        self.pending_restored_state = None;
        self.after_d2h_seq = 0;
        self.observed_device_cursor_seq = 0;
        self.observed_d2h_latest_seq = 0;
        self.h2d_relay_seqs.clear();
        self.rx_chunk_cache.clear();
        self.rx_chunk_order.clear();
        self.buffered_d2h_payloads.clear();
        self.pending_d2h_manifest = None;
        self.d2h_rejected = 0;
        self.last_d2h_rejection = None;
        self.d2h_dropped_unread = 0;
        self.note_room_lifetime(lifetime_ms);

        Ok((created.room_id, created.room_token, host_kp, payload))
    }

    async fn complete_pair_from_reply(
        &mut self,
        host_kp: &TunnelKeyPair,
        snap: &mut RelayPollReply,
    ) -> Result<String> {
        let (echoed_host_x963, _) =
            TunnelKeyPair::parse_peer_public_key_x963_b64(&snap.host_pubkey_x963_b64)
                .context("relay host-poll returned invalid host_pubkey_x963_b64")?;
        if !constant_time_eq_bytes(&echoed_host_x963, &host_kp.public_key_x963()) {
            bail!("relay MITM detected: host-poll echoed mismatched host public key");
        }

        let dev_b64 = snap
            .device_pubkey_x963_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("relay reported paired=true without device_pubkey_x963_b64"))?;
        let (dev_x963, _) = TunnelKeyPair::parse_peer_public_key_x963_b64(dev_b64)?;

        let sec = self.pair_secret.as_deref().ok_or_else(|| {
            anyhow!("no pair secret configured: refusing to trust a device authenticated only by the relay-issued room token")
        })?;
        let provided_sec_mac = snap
            .pair_secret_hmac
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow!("MITM or unauthenticated device rejected: room requires pair_secret_hmac")
            })?;
        let sec_ok = verify_pair_hmac(
            sec,
            &self.room_id,
            &host_kp.public_key_x963(),
            &dev_x963,
            provided_sec_mac,
        )?;
        if !sec_ok {
            bail!(
                "MITM or mismatched pair_secret rejected: invalid pair_secret_hmac on room {}",
                self.room_id
            );
        }

        let mut session = host_kp.derive_session_with_secret(
            TunnelRole::Host,
            &dev_x963,
            &self.room_id,
            self.pair_secret.as_deref(),
        )?;
        if let Some(ref restored) = self.pending_restored_state {
            session.restore_state(restored)?;
        }
        self.device_pubkey_x963_b64 = Some(dev_b64.to_string());
        self.session = Some(session);

        // If the device already queued initial envelopes in the same wakeup, open & buffer them now!
        let dev_b64 = dev_b64.to_string();
        self.ingest_poll_pages(snap).await?;
        Ok(dev_b64)
    }

    /// Non-blocking single `host-poll` (`wait_ms=0`) that completes authenticated E2EE pairing if
    /// the device has joined the room, returning `Ok(Some(device_pubkey_x963_b64))` when paired.
    pub async fn try_pair_once(&mut self) -> Result<Option<String>> {
        self.require_room_configured()?;
        if let Some(ref existing) = self.device_pubkey_x963_b64
            && self.session.is_some()
        {
            return Ok(Some(existing.clone()));
        }
        let host_kp = self
            .host_keypair
            .clone()
            .ok_or_else(|| anyhow!("missing host ECDH keypair on EdgeTunnelHostClient"))?;
        let mut snap = self
            .fetch_host_poll(0, false)
            .await
            .context("polling device pairing status")?;
        if !snap.paired {
            return Ok(None);
        }
        let dev_b64 = self.complete_pair_from_reply(&host_kp, &mut snap).await?;
        Ok(Some(dev_b64))
    }

    /// Long-poll `GET /v1/edge/rooms/:room/host-poll?until_paired=true` until the device completes
    /// authenticated P-256 ECDH pairing, deriving and activating `TunnelSessionCrypto` (`TunnelRole::Host`).
    pub async fn wait_for_pair(&mut self, timeout: Duration) -> Result<String> {
        self.require_room_configured()?;
        if let Some(ref existing) = self.device_pubkey_x963_b64
            && self.session.is_some()
        {
            return Ok(existing.clone());
        }
        let host_kp = self
            .host_keypair
            .clone()
            .ok_or_else(|| anyhow!("missing host ECDH keypair on EdgeTunnelHostClient"))?;

        let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
        loop {
            let now = Instant::now();
            let rem = deadline.saturating_duration_since(now);
            let wait_ms = (rem.as_millis() as u64).min(MAX_POLL_WAIT_MS);
            let mut snap = self
                .fetch_host_poll(wait_ms, true)
                .await
                .context("waiting for the device to pair")?;

            if snap.paired {
                return self.complete_pair_from_reply(&host_kp, &mut snap).await;
            }

            if Instant::now() >= deadline {
                bail!(
                    "timed out after {:?} waiting for device to pair in room {}",
                    timeout,
                    self.room_id
                );
            }
        }
    }

    /// Compress, seal, deduplicate (`/chunks/missing`), upload missing `512 KiB` encrypted chunks
    /// across `16` concurrent HTTP/2 streams, post the authenticated `TunnelEnvelope` to
    /// `POST /v1/edge/rooms/:room/host-to-device`, and optionally await an encrypted device `ack`.
    ///
    /// When the relay reports that the room ends within [`ROOM_ROTATE_MARGIN`], the room is
    /// rotated first ([`Self::rotate_room`]; collect the result with
    /// [`Self::take_room_rotation`]). A failed rotation keeps the old room while it lasts and is
    /// retried at most once a minute.
    pub async fn push_payload_bytes(
        &mut self,
        frame_kind: impl Into<TunnelPayloadKind>,
        payload_bytes: &[u8],
    ) -> Result<TunnelPushMetrics> {
        self.require_room_configured()?;
        if self.auto_rotate
            && self.room_rotation_due()
            && self
                .last_rotation_attempt
                .is_none_or(|t| t.elapsed() >= ROOM_ROTATE_RETRY)
        {
            self.last_rotation_attempt = Some(Instant::now());
            let seq_before = self.next_tx_seq();
            match self.rotate_room(ROOM_ROTATE_PAIR_TIMEOUT).await {
                Ok(_) => self.last_rotation_error = None,
                Err(e) if e.downcast_ref::<EdgeRoomGone>().is_some() => return Err(e),
                // The `rotate_room` command already used a sequence number on this room. A caller
                // that reserved one number on disk for this push must not see a second one used
                // here, or a crash before it saves the state would reuse an AES-GCM nonce. So the
                // payload is not sent; the next push (after the caller saved `export_state`) goes to
                // the old room, which stays in use while it lasts.
                Err(e) if self.next_tx_seq() != seq_before => {
                    self.last_rotation_error = Some(format!("{e:#}"));
                    return Err(e.context(format!(
                        "moving the device to a new room failed after the rotate_room command used sequence {seq_before} on room {}; the payload was not sent, save the client state and push again",
                        self.room_id
                    )));
                }
                Err(e) => self.last_rotation_error = Some(format!("{e:#}")),
            }
        }
        self.push_payload_in_room(frame_kind.into(), payload_bytes)
            .await
    }

    async fn push_payload_in_room(
        &mut self,
        payload_kind: TunnelPayloadKind,
        payload_bytes: &[u8],
    ) -> Result<TunnelPushMetrics> {
        if let Some(reason) = match payload_kind {
            TunnelPayloadKind::HotDylib if !looks_like_macho_image(payload_bytes) => {
                Some("hot-patch dylib: payload is not a Mach-O image")
            }
            TunnelPayloadKind::ResourcePatch
                if !looks_like_resource_patch_bundle(payload_bytes) =>
            {
                Some("resource patch: payload does not start with XCLRP1 magic")
            }
            _ => None,
        } {
            bail!(
                "refusing to push {} bytes as a {reason}",
                payload_bytes.len()
            );
        }
        let t0 = Instant::now();

        let prepared = {
            let sess = self.session.as_mut().ok_or_else(|| {
                anyhow!("EdgeTunnelHostClient is not paired yet; call wait_for_pair(...) first")
            })?;
            sess.prepare_push(payload_bytes)?
        };

        let (
            envelope,
            meta,
            total_chunks,
            chunks_uploaded,
            chunks_skipped,
            chunk_wire_bytes,
            manifest_chunk_ids,
        ) = match prepared {
            PreparedTunnelPush::Inline { envelope, meta } => {
                (envelope, meta, 0usize, 0usize, 0usize, 0usize, Vec::new())
            }
            PreparedTunnelPush::MultiChunk(plan) => {
                let unique_ids = plan.unique_chunk_ids();
                let missing_url = format!(
                    "{}/v1/edge/rooms/{}/chunks/missing",
                    self.relay_url, self.room_id
                );
                let miss_resp = self
                    .http
                    .post(&missing_url)
                    .header(ROOM_TOKEN_HEADER, &self.room_token)
                    .json(&MissingChunksRequest {
                        chunk_ids: unique_ids.clone(),
                    })
                    .send()
                    .await
                    .with_context(|| format!("POST {missing_url}"))?;
                let miss_status = miss_resp.status();
                if !miss_status.is_success() {
                    let txt = read_error_text(miss_resp).await;
                    return Err(relay_failure(
                        &self.room_id,
                        "querying /chunks/missing",
                        miss_status.as_u16(),
                        &txt,
                    ));
                }
                let miss_dto: MissingChunksResponse =
                    read_json_limited(miss_resp, MAX_RELAY_REPLY_BYTES, "MissingChunksResponse")
                        .await?;
                let missing_set: HashSet<String> = miss_dto
                    .missing
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();

                let sealed = {
                    let sess = self.session.as_mut().expect("session verified above");
                    sess.finalize_multichunk_push(plan, Some(&missing_set))?
                };

                let uploaded_count = sealed.uploads.len();
                let skipped_count = sealed.deduplicated_chunks;
                let total_count = sealed.total_chunks;
                let upload_bytes_sum: usize =
                    sealed.uploads.iter().map(|u| u.ciphertext.len()).sum();
                let sealed_seq = sealed.envelope.seq;

                if !sealed.uploads.is_empty() {
                    let http = self.http.clone();
                    let base = self.relay_url.clone();
                    let room_id = self.room_id.clone();
                    let room_token = self.room_token.clone();

                    let mut upload_stream = stream::iter(sealed.uploads)
                        .map(|item| {
                            let http = http.clone();
                            let chunk_id = item.chunk_id;
                            let part_idx = item.part_idx;
                            let ciphertext_len = item.ciphertext.len();
                            let url = format!("{base}/v1/edge/rooms/{room_id}/chunks/{chunk_id}");
                            let tok = room_token.clone();
                            let room_id = room_id.clone();
                            let body = Bytes::from(item.ciphertext);
                            async move {
                                let resp = http
                                    .put(&url)
                                    .header(ROOM_TOKEN_HEADER, tok)
                                    .header(CHUNK_DIRECTION_HEADER, CHUNK_DIRECTION_H2D)
                                    .header("content-type", "application/octet-stream")
                                    .body(body)
                                    .send()
                                    .await
                                    .with_context(|| format!("PUT {url}"))?;
                                let st = resp.status();
                                if !st.is_success() {
                                    let err = read_error_text(resp).await;
                                    return Err(relay_failure(
                                        &room_id,
                                        &format!("chunk upload {chunk_id}"),
                                        st.as_u16(),
                                        &err,
                                    ));
                                }
                                Ok::<
                                    (String, xcloom_core::edge_tunnel::PersistedChunkBinding),
                                    anyhow::Error,
                                >((
                                    chunk_id,
                                    xcloom_core::edge_tunnel::PersistedChunkBinding {
                                        sealed_seq,
                                        sealed_part_idx: part_idx,
                                        ciphertext_len,
                                    },
                                ))
                            }
                        })
                        .buffer_unordered(PARALLEL_HTTP2_STREAMS);

                    let mut first_err: Option<anyhow::Error> = None;
                    while let Some(res) = upload_stream.next().await {
                        match res {
                            Ok((cid, binding)) => {
                                if let Some(sess) = self.session.as_mut() {
                                    sess.mark_chunk_uploaded(cid, binding);
                                }
                            }
                            Err(err) => {
                                if first_err.is_none() {
                                    first_err = Some(err);
                                }
                            }
                        }
                    }
                    if let Some(err) = first_err {
                        return Err(err);
                    }
                }

                (
                    sealed.envelope,
                    sealed.meta,
                    total_count,
                    uploaded_count,
                    skipped_count,
                    upload_bytes_sum,
                    unique_ids,
                )
            }
        };

        let seq = envelope.seq;
        let wire_frame_kind = envelope.frame_kind;
        let encoding = meta.encoding;
        let raw_bytes = meta.raw_len;
        let compressed_bytes = meta.compressed_len;
        let envelope_json = if manifest_chunk_ids.is_empty() {
            serde_json::to_vec(&envelope)?
        } else {
            let mut val = serde_json::to_value(&envelope)?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("chunk_ids".into(), serde_json::json!(manifest_chunk_ids));
            }
            serde_json::to_vec(&val)?
        };
        let bytes_sent = chunk_wire_bytes + envelope_json.len();

        let h2d_url = format!(
            "{}/v1/edge/rooms/{}/host-to-device",
            self.relay_url, self.room_id
        );
        let env_resp = self
            .http
            .post(&h2d_url)
            .header(ROOM_TOKEN_HEADER, &self.room_token)
            .header("content-type", "application/json")
            .body(envelope_json)
            .send()
            .await
            .with_context(|| format!("POST {h2d_url}"))?;
        let env_status = env_resp.status();
        if !env_status.is_success() {
            let txt = read_error_text(env_resp).await;
            return Err(relay_failure(
                &self.room_id,
                "posting envelope to /host-to-device",
                env_status.as_u16(),
                &txt,
            ));
        }
        if let Ok(posted) = read_json_limited::<serde_json::Value>(
            env_resp,
            MAX_RELAY_REPLY_BYTES,
            "envelope receipt",
        )
        .await
            && let Some(relay_seq) = posted.get("seq").and_then(|v| v.as_u64())
        {
            if self.h2d_relay_seqs.len() >= MAX_TRACKED_RELAY_SEQS {
                self.h2d_relay_seqs.pop_front();
            }
            self.h2d_relay_seqs.push_back((seq, relay_seq));
        }

        let device_ack = if let Some(ack_dur) = self.ack_timeout {
            let ack = self.wait_for_device_ack(seq, ack_dur).await?;
            ensure_ack_matches_payload_kind(payload_kind, seq, &ack)?;
            Some(ack)
        } else {
            None
        };

        let elapsed = t0.elapsed();
        let elapsed_secs = elapsed.as_secs_f64().max(1e-6);
        let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
        let dedup_hit_ratio = if total_chunks > 0 {
            chunks_skipped as f64 / total_chunks as f64
        } else {
            0.0
        };
        let effective_mbps = (raw_bytes as f64 / 1_000_000.0) / elapsed_secs;
        let wire_mbps = (bytes_sent as f64 / 1_000_000.0) / elapsed_secs;

        Ok(TunnelPushMetrics {
            seq,
            payload_kind,
            wire_frame_kind,
            encoding,
            raw_bytes,
            compressed_bytes,
            bytes_sent,
            total_chunks,
            chunks_uploaded,
            chunks_skipped,
            dedup_hit_ratio,
            elapsed_ms,
            effective_mbps,
            wire_mbps,
            device_ack,
        })
    }

    fn note_room_lifetime(&mut self, remaining_ms: Option<u64>) {
        if let Some(ms) = remaining_ms {
            self.room_deadline = Some(Instant::now() + Duration::from_millis(ms));
        }
    }

    pub fn room_lifetime_remaining(&self) -> Option<Duration> {
        self.room_deadline
            .map(|d| d.saturating_duration_since(Instant::now()))
    }

    pub fn room_rotation_due(&self) -> bool {
        self.room_lifetime_remaining()
            .is_some_and(|rem| rem < ROOM_ROTATE_MARGIN)
    }

    pub fn with_auto_rotate(mut self, on: bool) -> Self {
        self.auto_rotate = on;
        self
    }

    pub fn create_room_token(&self) -> Option<&str> {
        self.create_room_token.as_deref()
    }

    pub fn with_device_relay_url(mut self, url: Option<String>) -> Self {
        self.device_relay_url = url.filter(|u| !u.trim().is_empty());
        self
    }

    pub fn with_persistent_host_scalar(mut self, scalar: Option<[u8; 32]>) -> Self {
        if let Some(ref mut old) = self.persistent_host_scalar {
            zeroize_bytes(old);
        }
        self.persistent_host_scalar = scalar;
        self
    }

    pub async fn poll_room_status_once(&mut self) -> Result<EdgePollResponse> {
        self.peek_host_poll_wait(0).await
    }

    pub async fn peek_host_poll_wait(&mut self, wait_ms: u64) -> Result<EdgePollResponse> {
        self.require_room_configured()?;
        Ok(self.fetch_host_poll(wait_ms, false).await?.into_snapshot())
    }

    fn for_device(&self, payload: EdgeTunnelPairPayload) -> EdgeTunnelPairPayload {
        match (&self.device_relay_url, &payload.pair_secret) {
            (Some(url), Some(secret)) => EdgeTunnelPairPayload::new(
                url,
                &payload.room_id,
                &payload.room_token,
                &payload.host_pubkey_x963_b64,
                secret,
            ),
            _ => payload,
        }
    }

    pub fn take_room_rotation(&mut self) -> Option<RoomRotation> {
        self.completed_rotation.take()
    }

    pub fn last_rotation_error(&self) -> Option<&str> {
        self.last_rotation_error.as_deref()
    }

    pub async fn prepare_room_rotation(&self) -> Result<PreparedRoomRotation> {
        self.require_room_configured()?;
        if self.session.is_none() {
            bail!(
                "room {} has no paired device to hand a new room to",
                self.room_id
            );
        }
        let mut next = EdgeTunnelHostClient::new()?
            .with_create_room_token(self.create_room_token.clone())
            .with_ack_timeout(self.ack_timeout);
        next.auto_rotate = self.auto_rotate;
        next.device_relay_url = self.device_relay_url.clone();
        next.persistent_host_scalar = self.persistent_host_scalar;
        let (host_secret_scalar, host_kp) = match self.persistent_host_scalar {
            Some(scalar) => (scalar, TunnelKeyPair::from_secret_scalar_bytes(&scalar)?),
            None => generate_recoverable_host_keypair(),
        };
        let (_, _, _, payload) = next
            .create_room_with_keypair(&self.relay_url, None, host_kp)
            .await
            .context("creating the next room")?;
        Ok(PreparedRoomRotation {
            next_client: next,
            pair_payload: self.for_device(payload),
            host_secret_scalar,
        })
    }

    pub async fn complete_room_rotation(
        &mut self,
        mut prepared: PreparedRoomRotation,
        pair_timeout: Duration,
    ) -> Result<RoomRotation> {
        let cmd = serde_json::json!({
            "cmd": ROTATE_ROOM_CMD,
            "relay_url": prepared.pair_payload.relay_url,
            "room_id": prepared.pair_payload.room_id,
            "room_token": prepared.pair_payload.room_token,
            "pair_secret": prepared.pair_payload.pair_secret,
            "host_pubkey_x963_b64": prepared.pair_payload.host_pubkey_x963_b64,
        });
        let wait = self.ack_timeout.unwrap_or(DEFAULT_DEVICE_ACK_TIMEOUT);
        let prev_ack = self.ack_timeout;
        self.ack_timeout = None;
        let push_res = self
            .push_payload_in_room(TunnelPayloadKind::ControlJson, &serde_json::to_vec(&cmd)?)
            .await;
        self.ack_timeout = prev_ack;
        let metrics = push_res?;
        let next_wait = wait.max(pair_timeout);
        let paired_via_next = tokio::select! {
            ack_res = self.wait_for_device_ack(metrics.seq, wait) => match ack_res {
                Ok(ack) if ack.kind == ACK_KIND_ROOM_ROTATED => false,
                Ok(ack) => bail!("device answered rotate_room with '{}' instead of '{ACK_KIND_ROOM_ROTATED}'", ack.kind),
                Err(ack_err) if format!("{ack_err:#}").contains("device rejected payload seq") => return Err(ack_err),
                Err(ack_err) => if prepared.next_client.try_pair_once().await.ok().flatten().is_some() { true } else { return Err(ack_err) },
            },
            pair_res = prepared.next_client.wait_for_pair(next_wait) => match pair_res {
                Ok(_) => true,
                Err(_) => {
                    let ack = self.wait_for_device_ack(metrics.seq, wait).await?;
                    if ack.kind != ACK_KIND_ROOM_ROTATED {
                        bail!("device answered rotate_room with '{}' instead of '{ACK_KIND_ROOM_ROTATED}'", ack.kind);
                    }
                    false
                }
            }
        };
        if !paired_via_next {
            prepared
                .next_client
                .wait_for_pair(pair_timeout)
                .await
                .with_context(|| {
                    format!(
                        "the device accepted room {} but did not pair it",
                        prepared.pair_payload.room_id
                    )
                })?;
        }
        prepared.next_client.cloudflared = self.cloudflared.take();
        prepared.next_client.buffered_d2h_payloads =
            std::mem::take(&mut self.buffered_d2h_payloads);
        let rotation = RoomRotation {
            old_room_id: self.room_id.clone(),
            pair_payload: prepared.pair_payload,
            host_secret_scalar: prepared.host_secret_scalar,
        };
        *self = prepared.next_client;
        self.completed_rotation = Some(rotation.clone());
        Ok(rotation)
    }

    pub async fn rotate_room(&mut self, pair_timeout: Duration) -> Result<RoomRotation> {
        let prepared = self.prepare_room_rotation().await?;
        self.complete_room_rotation(prepared, pair_timeout).await
    }

    /// After [`EdgeRoomGone`]: create a fresh room on the same relay and return its pairing
    /// payload with the new host private key. The device has to pair again with that payload
    /// (link / launch environment); nothing reaches it before.
    pub async fn rebuild_room(&mut self) -> Result<(EdgeTunnelPairPayload, [u8; 32])> {
        let relay = self.relay_url.clone();
        if relay.is_empty() {
            bail!("no relay to rebuild the room on");
        }
        let (scalar, kp) = match self.persistent_host_scalar {
            Some(s) => (s, TunnelKeyPair::from_secret_scalar_bytes(&s)?),
            None => generate_recoverable_host_keypair(),
        };
        let (_, _, _, payload) = self.create_room_with_keypair(&relay, None, kp).await?;
        Ok((self.for_device(payload), scalar))
    }

    /// Push `payload_bytes` and explicitly await the encrypted `TunnelDeviceAck` matching `metrics.seq`.
    pub async fn push_payload_and_wait_ack(
        &mut self,
        frame_kind: impl Into<TunnelPayloadKind>,
        payload_bytes: &[u8],
        ack_timeout: Duration,
    ) -> Result<(TunnelPushMetrics, TunnelDeviceAck)> {
        let payload_kind: TunnelPayloadKind = frame_kind.into();
        let mut metrics = self.push_payload_bytes(payload_kind, payload_bytes).await?;
        let ack = match metrics.device_ack.clone() {
            Some(a) => a,
            None => {
                let a = self.wait_for_device_ack(metrics.seq, ack_timeout).await?;
                ensure_ack_matches_payload_kind(payload_kind, metrics.seq, &a)?;
                metrics.device_ack = Some(a.clone());
                a
            }
        };
        Ok((metrics, ack))
    }

    fn cache_rx_chunk(&mut self, chunk_id: String, ciphertext: Vec<u8>) {
        if let std::collections::hash_map::Entry::Occupied(mut e) =
            self.rx_chunk_cache.entry(chunk_id.clone())
        {
            e.insert(ciphertext);
            return;
        }
        while self.rx_chunk_order.len() >= MAX_HOST_CHUNK_CACHE_ENTRIES {
            if let Some(old) = self.rx_chunk_order.pop_front() {
                self.rx_chunk_cache.remove(&old);
            }
        }
        self.rx_chunk_order.push_back(chunk_id.clone());
        self.rx_chunk_cache.insert(chunk_id, ciphertext);
    }

    /// Open polled device-to-host items in relay order. The cursor moves past an item once it is
    /// opened or rejected for good (not authentic, replayed, malformed); a transient failure (its
    /// chunks could not be fetched) leaves the cursor on it so the next poll retries it.
    async fn ingest_polled_items(&mut self, items: Vec<EdgePollItem>) -> Result<()> {
        for item in items {
            let relay_seq = item.seq;
            if relay_seq <= self.after_d2h_seq {
                continue;
            }
            match self.open_polled_item(relay_seq, item.envelope).await? {
                DeviceItem::Opened(env_seq, plain) => self.buffer_d2h_payload(env_seq, plain),
                DeviceItem::Rejected(reason) => {
                    self.d2h_rejected += 1;
                    self.last_d2h_rejection = Some(reason);
                }
            }
            self.after_d2h_seq = relay_seq;
        }
        Ok(())
    }

    fn buffer_d2h_payload(&mut self, env_seq: u64, plain: Vec<u8>) {
        if self.buffered_d2h_payloads.len() >= MAX_BUFFERED_D2H_PAYLOADS {
            self.buffered_d2h_payloads.pop_front();
            self.d2h_dropped_unread += 1;
        }
        self.buffered_d2h_payloads.push_back((env_seq, plain));
    }

    async fn open_polled_item(
        &mut self,
        relay_seq: u64,
        envelope: serde_json::Value,
    ) -> Result<DeviceItem> {
        let (env_seq, manifest, attempts) = match self.pending_d2h_manifest.take() {
            Some(p) if p.relay_seq == relay_seq => (p.env_seq, p.manifest, p.attempts),
            _ => {
                let env: TunnelEnvelope = match serde_json::from_value(envelope) {
                    Ok(env) => env,
                    Err(e) => {
                        return Ok(DeviceItem::Rejected(format!(
                            "relay seq {relay_seq}: malformed device envelope: {e}"
                        )))
                    }
                };
                let sess = self.session.as_mut().ok_or_else(|| {
                    anyhow!("cannot open device-to-host envelope without active session")
                })?;
                match sess.open_envelope(&env) {
                    Err(e) => {
                        return Ok(DeviceItem::Rejected(format!(
                            "relay seq {relay_seq}: {e:#}"
                        )))
                    }
                    Ok(OpenedTunnelEnvelope::Inline(raw)) => {
                        return Ok(DeviceItem::Opened(env.seq, raw))
                    }
                    Ok(OpenedTunnelEnvelope::Chunked(manifest)) => {
                        if let Err(e) = check_manifest_totals(&manifest) {
                            return Ok(DeviceItem::Rejected(format!(
                                "relay seq {relay_seq}: {e:#}"
                            )));
                        }
                        (env.seq, manifest, 0)
                    }
                }
            }
        };

        if let Err(e) = self.fetch_device_chunks(&manifest).await {
            let attempts = attempts + 1;
            if attempts >= MAX_CHUNK_FETCH_ATTEMPTS {
                return Ok(DeviceItem::Rejected(format!(
                    "relay seq {relay_seq}: chunks unavailable after {attempts} attempts: {e:#}"
                )));
            }
            self.pending_d2h_manifest = Some(PendingDeviceManifest {
                relay_seq,
                env_seq,
                manifest,
                attempts,
            });
            return Err(e.context(format!(
                "fetching chunks of device payload seq {env_seq} (will retry)"
            )));
        }
        let sess = self
            .session
            .as_ref()
            .ok_or_else(|| anyhow!("cannot open device-to-host envelope without active session"))?;
        match sess.open_and_reassemble_chunks(&manifest, &self.rx_chunk_cache) {
            Ok(plain) => Ok(DeviceItem::Opened(env_seq, plain)),
            Err(e) => {
                for cid in manifest.unique_chunk_ids() {
                    self.rx_chunk_cache.remove(&cid);
                }
                Ok(DeviceItem::Rejected(format!(
                    "relay seq {relay_seq}: {e:#}"
                )))
            }
        }
    }

    /// Download (16 streams) the manifest chunks that are not cached yet, each body bounded.
    async fn fetch_device_chunks(&mut self, manifest: &ChunkedPayloadManifest) -> Result<()> {
        let needed: Vec<String> = manifest
            .unique_chunk_ids()
            .into_iter()
            .filter(|cid| !self.rx_chunk_cache.contains_key(cid))
            .collect();
        if needed.is_empty() {
            return Ok(());
        }
        let http = self.http.clone();
        let base = self.relay_url.clone();
        let room_id = self.room_id.clone();
        let room_token = self.room_token.clone();
        let mut dl_stream = stream::iter(needed)
            .map(|cid| {
                let http = http.clone();
                let url = format!("{base}/v1/edge/rooms/{room_id}/chunks/{cid}");
                let tok = room_token.clone();
                let room_id = room_id.clone();
                async move {
                    let resp = http
                        .get(&url)
                        .header(ROOM_TOKEN_HEADER, tok)
                        .send()
                        .await
                        .with_context(|| format!("GET {url}"))?;
                    let st = resp.status();
                    if !st.is_success() {
                        let err = read_error_text(resp).await;
                        return Err(relay_failure(
                            &room_id,
                            &format!("downloading device chunk {cid}"),
                            st.as_u16(),
                            &err,
                        ));
                    }
                    let bytes = read_limited_body(
                        resp,
                        MAX_CHUNK_CIPHERTEXT_BYTES,
                        &format!("device chunk {cid}"),
                    )
                    .await?;
                    Ok::<(String, Vec<u8>), anyhow::Error>((cid, bytes))
                }
            })
            .buffer_unordered(PARALLEL_HTTP2_STREAMS);
        while let Some(res) = dl_stream.next().await {
            let (cid, ct) = res?;
            self.cache_rx_chunk(cid, ct);
        }
        Ok(())
    }

    /// Ingest `page` and every following page while the relay reports `has_more`, moving the
    /// cursor to `next_after_seq` after each one. `page` ends up holding the last page.
    async fn ingest_poll_pages(&mut self, page: &mut RelayPollReply) -> Result<()> {
        loop {
            let start = self.after_d2h_seq;
            let items = page.take_items(start);
            self.ingest_polled_items(items).await?;
            self.after_d2h_seq = page.cursor_after_page(self.after_d2h_seq);
            // A relay that reports more without moving the cursor would loop forever.
            if !page.wants_next_page() || self.after_d2h_seq <= start {
                return Ok(());
            }
            *page = self.fetch_host_poll(0, false).await?;
        }
    }

    /// One `GET host-poll` round trip with a bounded response body.
    async fn fetch_host_poll(
        &mut self,
        wait_ms: u64,
        until_paired: bool,
    ) -> Result<RelayPollReply> {
        let url = format!(
            "{}/v1/edge/rooms/{}/host-poll?after_seq={}&wait_ms={}{}",
            self.relay_url,
            self.room_id,
            self.after_d2h_seq,
            wait_ms.min(MAX_POLL_WAIT_MS),
            if until_paired {
                "&until_paired=true"
            } else {
                ""
            }
        );
        let resp = self
            .http
            .get(&url)
            .header(ROOM_TOKEN_HEADER, &self.room_token)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        let st = resp.status();
        if !st.is_success() {
            let err = read_error_text(resp).await;
            return Err(relay_failure(&self.room_id, "host-poll", st.as_u16(), &err));
        }
        let body = read_limited_body(resp, MAX_POLL_RESPONSE_BYTES, "host-poll response").await?;
        let reply: RelayPollReply =
            serde_json::from_slice(&body).context("decoding host-poll response")?;
        if let Some(cursor) = reply.device_cursor_seq {
            self.observed_device_cursor_seq = self.observed_device_cursor_seq.max(cursor);
        }
        self.observed_d2h_latest_seq = self.observed_d2h_latest_seq.max(reply.latest_seq);
        self.note_room_lifetime(reply.room_lifetime_remaining_ms);
        Ok(reply)
    }

    /// Poll `GET /v1/edge/rooms/:room/host-poll` once (`wait_ms`), opening and verifying any
    /// newly arrived `device_to_host` envelopes (including 16-stream parallel chunk downloads).
    pub async fn poll_and_open_device_payloads(
        &mut self,
        wait_ms: u64,
    ) -> Result<Vec<(u64, Vec<u8>)>> {
        self.require_room_configured()?;
        if self.buffered_d2h_payloads.is_empty() {
            let mut page = self.fetch_host_poll(wait_ms, false).await?;
            self.ingest_poll_pages(&mut page).await?;
        }
        Ok(self.buffered_d2h_payloads.drain(..).collect())
    }

    /// Wait up to `timeout` for the next authenticated `device_to_host` plaintext payload.
    pub async fn poll_next_device_payload(&mut self, timeout: Duration) -> Result<(u64, Vec<u8>)> {
        self.require_room_configured()?;
        let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
        loop {
            if let Some(item) = self.buffered_d2h_payloads.pop_front() {
                return Ok(item);
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            let mut page = self
                .fetch_host_poll(
                    u64::try_from(rem.as_millis()).unwrap_or(MAX_POLL_WAIT_MS),
                    false,
                )
                .await?;
            self.ingest_poll_pages(&mut page).await?;
            if self.buffered_d2h_payloads.is_empty() && Instant::now() >= deadline {
                bail!(
                    "timed out after {:?} waiting for device-to-host payload in room {}",
                    timeout,
                    self.room_id
                );
            }
        }
    }

    /// One `host-poll` round trip: ingests (opens + buffers) any device payloads and returns the
    /// relay's room snapshot (pairing, device delivery cursor, last device poll).
    async fn host_poll_snapshot(&mut self, wait_ms: u64) -> Result<EdgePollResponse> {
        let mut page = self.fetch_host_poll(wait_ms, false).await?;
        self.ingest_poll_pages(&mut page).await?;
        Ok(page.into_snapshot())
    }

    /// Take the receipt for `expected_seq` out of the buffered device payloads. Other payloads
    /// stay queued in order for `poll_*` readers (`unrelated` counts them). `ok: false` receipts
    /// become errors.
    fn take_buffered_ack(
        &mut self,
        expected_seq: u64,
        unrelated: &mut usize,
    ) -> Result<Option<TunnelDeviceAck>> {
        let found = self.buffered_d2h_payloads.iter().position(|(_, plain)| {
            serde_json::from_slice::<TunnelDeviceAck>(plain)
                .is_ok_and(|ack| ack.ack_seq == expected_seq)
        });
        *unrelated = self.buffered_d2h_payloads.len() - usize::from(found.is_some());
        let Some(pos) = found else {
            return Ok(None);
        };
        let (_, plain) = self
            .buffered_d2h_payloads
            .remove(pos)
            .expect("position is in range");
        let ack: TunnelDeviceAck =
            serde_json::from_slice(&plain).context("decoding device receipt")?;
        if !ack.ok {
            let detail = ack
                .error
                .as_deref()
                .unwrap_or("device reported hot-reload failure");
            bail!(
                "device rejected payload seq {expected_seq} (kind={}): {detail}",
                if ack.kind.is_empty() {
                    "?"
                } else {
                    ack.kind.as_str()
                }
            );
        }
        Ok(Some(ack))
    }

    /// Device messages that were not authentic, replayed or malformed and were skipped.
    pub fn rejected_device_messages(&self) -> (usize, Option<&str>) {
        (self.d2h_rejected, self.last_d2h_rejection.as_deref())
    }

    pub fn relay_seq_for_tx_seq(&self, tx_seq: u64) -> Option<u64> {
        self.h2d_relay_seqs
            .iter()
            .rev()
            .find(|(s, _)| *s == tx_seq)
            .map(|(_, r)| *r)
    }

    /// Await the encrypted JSON `TunnelDeviceAck` whose `ack_seq` equals `expected_seq`.
    ///
    /// Fails when the device reports `ok: false`, or when no matching receipt arrives within
    /// `timeout`; the timeout error explains what the relay knows about the device (never polled,
    /// has not fetched the payload yet, or fetched it but never answered).
    pub async fn wait_for_device_ack(
        &mut self,
        expected_seq: u64,
        timeout: Duration,
    ) -> Result<TunnelDeviceAck> {
        self.require_room_configured()?;
        let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
        let mut unrelated = 0usize;
        loop {
            if let Some(ack) = self.take_buffered_ack(expected_seq, &mut unrelated)? {
                return Ok(ack);
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let wait_ms = u64::try_from(rem.as_millis())
                .unwrap_or(MAX_POLL_WAIT_MS)
                .max(1);
            self.host_poll_snapshot(wait_ms).await?;
        }

        let relay_seq = self.relay_seq_for_tx_seq(expected_seq);
        let state = match self.host_poll_snapshot(0).await {
            Ok(snap) => describe_device_delivery_state(&snap, relay_seq),
            Err(e) => format!("relay status unavailable: {e:#}"),
        };
        // A receipt may have arrived with that final status poll.
        if let Some(ack) = self.take_buffered_ack(expected_seq, &mut unrelated)? {
            return Ok(ack);
        }
        let mut notes = String::new();
        if unrelated > 0 {
            notes.push_str(&format!(
                " ({unrelated} unrelated device message(s) left queued)"
            ));
        }
        if self.d2h_rejected > 0 {
            notes.push_str(&format!(
                " ({} device message(s) rejected; last: {})",
                self.d2h_rejected,
                self.last_d2h_rejection.as_deref().unwrap_or("?")
            ));
        }
        if self.d2h_dropped_unread > 0 {
            notes.push_str(&format!(
                " ({} unread device message(s) dropped from the full queue)",
                self.d2h_dropped_unread
            ));
        }
        bail!(
            "no device receipt for seq {expected_seq} within {:.1}s: {state}{notes}",
            timeout.as_secs_f64()
        )
    }
}

impl Drop for EdgeTunnelHostClient {
    fn drop(&mut self) {
        if let Some(ref mut scalar) = self.persistent_host_scalar {
            zeroize_bytes(scalar);
        }
    }
}

/// Human-readable account of what the relay knows about the device's progress on a payload.
pub fn describe_device_delivery_state(snap: &EdgePollResponse, relay_seq: Option<u64>) -> String {
    if !snap.paired {
        return format!("device is not paired with room {}", snap.room_id);
    }
    let last_poll = match snap.device_last_poll_age_ms {
        None => {
            return "the device never polled the relay (app not running, agent not started, or offline)"
                .to_string()
        }
        Some(ms) => format!("last device poll {:.1}s ago", ms as f64 / 1000.0),
    };
    match (snap.device_cursor_seq, relay_seq) {
        (Some(cursor), Some(rs)) if cursor < rs => format!(
            "the device has not fetched the payload yet (device cursor {cursor} < relay seq {rs}; {last_poll})"
        ),
        (Some(_), Some(rs)) => format!(
            "the device fetched the payload (relay seq {rs}) but sent no receipt (the app may have crashed while loading it, or runs an agent without receipts; {last_poll})"
        ),
        _ => format!("delivery state unknown ({last_poll})"),
    }
}

/// Verify a successful receipt actually confirms the requested operation (a dylib push must be
/// acknowledged as `dylib_reloaded`, not merely as a received opaque payload).
pub fn ensure_ack_matches_payload_kind(
    kind: TunnelPayloadKind,
    seq: u64,
    ack: &TunnelDeviceAck,
) -> Result<()> {
    if !ack.ok {
        bail!(
            "device rejected payload seq {seq}: {}",
            ack.error.as_deref().unwrap_or("unknown error")
        );
    }
    let expected = match kind {
        TunnelPayloadKind::HotDylib => (ACK_KIND_DYLIB_RELOADED, "load the dylib"),
        TunnelPayloadKind::ResourcePatch => {
            (ACK_KIND_RESOURCES_RELOADED, "apply the resource patch")
        }
        _ => return Ok(()),
    };
    if ack.kind != expected.0 {
        bail!(
            "device did not {} for seq {seq}: receipt kind '{}' (expected '{}')",
            expected.1,
            ack.kind,
            expected.0
        );
    }
    Ok(())
}

/// Compile, CMS-sign, and push `patch_<gen>.dylib` over `EdgeTunnelHostClient`, optionally
/// awaiting the encrypted device `dlopen` receipt.
pub async fn tunnel_hot_reload_dylib(
    tunnel: &mut EdgeTunnelHostClient,
    opts: &DeviceHotPatchOptions,
    signing_material: &xcloom_sign::SigningMaterial,
    ack_timeout: Option<Duration>,
) -> Result<TunnelHotReloadReceipt> {
    let t_total = Instant::now();
    let opts_owned = opts.clone();
    let mat_owned = signing_material.clone();
    let signed = tokio::task::spawn_blocking(move || {
        compile_and_sign_device_hot_patch(&opts_owned, &mat_owned)
    })
    .await
    .context("joining device hot-patch compile/sign task")??;

    let mut push_metrics = tunnel
        .push_payload_bytes(TunnelPayloadKind::HotDylib, &signed.dylib_bytes)
        .await?;

    // `None` means use client receipt policy (default: wait).
    if let Some(wait_dur) = ack_timeout.or(tunnel.ack_timeout())
        && push_metrics.device_ack.is_none()
    {
        let ack = tunnel
            .wait_for_device_ack(push_metrics.seq, wait_dur)
            .await?;
        ensure_ack_matches_payload_kind(TunnelPayloadKind::HotDylib, push_metrics.seq, &ack)?;
        push_metrics.device_ack = Some(ack);
    }

    let (loaded_device_path, rebound_swift, rebound_objc) = match push_metrics.device_ack {
        Some(ref ack) => (
            ack.loaded_path.clone().unwrap_or_default(),
            ack.rebound_swift,
            ack.rebound_objc,
        ),
        None => (String::new(), 0, 0),
    };

    Ok(TunnelHotReloadReceipt {
        generation: signed.generation,
        dylib_path: signed.dylib_path,
        dylib_size_bytes: signed.dylib_bytes.len(),
        compile_ms: signed.compile_ms,
        sign_ms: signed.sign_ms,
        push_metrics,
        total_ms: t_total.elapsed().as_secs_f64() * 1000.0,
        loaded_device_path,
        rebound_swift,
        rebound_objc,
    })
}

#[cfg(test)]
#[path = "tunnel_client_tests.rs"]
mod tests;
