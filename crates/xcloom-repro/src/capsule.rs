use crate::scrubber::{KeychainShadowManifest, ScrubContext};
use crate::sqlite_slicer::{
    verify_sliced_sqlite_bytes, SqliteWalPageHeaderSnapshot, SqliteWalSnapshotRingBuffer,
    DEFAULT_SQLITE_MAX_PAGE_HEADERS, DEFAULT_SQLITE_MAX_WAL_FRAMES,
    DEFAULT_SQLITE_WAL_MAX_SNAPSHOTS,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use rand::rngs::SysRng;
use rand::TryRng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::io::Read;

pub const XCLR_MAGIC: &[u8; 4] = b"XCLR";
pub const XCLR_VERSION: u8 = 1;
pub const XCLR_NONCE_LEN: usize = 12;
pub const XCLR_HEADER_LEN: usize = XCLR_MAGIC.len() + 1;
pub const XCLR_GCM_TAG_LEN: usize = 16;
pub const XCLR_MIN_LEN: usize = XCLR_HEADER_LEN + XCLR_NONCE_LEN + XCLR_GCM_TAG_LEN;
pub const MAX_DECOMPRESSED_CAPSULE_BYTES: u64 = 64 * 1024 * 1024;

pub const DEFAULT_BREADCRUMB_WINDOW_MS: i64 = 15_000;
pub const DEFAULT_BREADCRUMB_MAX_EVENTS: usize = 30;
pub const DEFAULT_HTTP_TRACE_WINDOW_MS: i64 = 15_000;
pub const DEFAULT_HTTP_TRACE_MAX_EXCHANGES: usize = 64;
pub const DEFAULT_HTTP_TRACE_MAX_BODY_BYTES: usize = 256 * 1024;

mod base64_bytes {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64_STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        BASE64_STANDARD.decode(s).map_err(serde::de::Error::custom)
    }
}

mod opt_base64_bytes {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => serializer.serialize_some(&BASE64_STANDARD.encode(b)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        opt.map(|s| BASE64_STANDARD.decode(s).map_err(serde::de::Error::custom))
            .transpose()
    }
}

mod base64_bytes_map {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<String, Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let encoded: BTreeMap<&String, String> = map
            .iter()
            .map(|(k, v)| (k, BASE64_STANDARD.encode(v)))
            .collect();
        encoded.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<String, Vec<u8>>, D::Error> {
        let raw = BTreeMap::<String, String>::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (k, v) in raw {
            let decoded = BASE64_STANDARD
                .decode(v)
                .map_err(serde::de::Error::custom)?;
            out.insert(k, decoded);
        }
        Ok(out)
    }
}

/// Deterministic wall-clock, timezone, and locale specification recorded at capture time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualClockSpec {
    pub anchor_unix_ms: i64,
    pub timezone_iana: String,
    pub locale_id: String,
}

/// A single recorded Server-Sent Event frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseFrame {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub data: String,
    #[serde(default)]
    pub delay_ms: u64,
}

impl SseFrame {
    pub fn scrubbed(&self) -> Self {
        self.scrubbed_with(&ScrubContext::new_random())
    }

    pub fn scrubbed_with(&self, ctx: &ScrubContext) -> Self {
        Self {
            event: self.event.clone(),
            id: self.id.clone(),
            data: ctx.scrub_json_str_if_valid(&self.data),
            delay_ms: self.delay_ms,
        }
    }

    /// Encode this frame using standard WHATWG `text/event-stream` wire framing.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = String::new();
        if let Some(ev) = &self.event {
            out.push_str("event: ");
            out.push_str(ev);
            out.push('\n');
        }
        if let Some(id) = &self.id {
            out.push_str("id: ");
            out.push_str(id);
            out.push('\n');
        }
        for line in self.data.split('\n') {
            out.push_str("data: ");
            out.push_str(line);
            out.push('\n');
        }
        out.push('\n');
        out.into_bytes()
    }
}

/// A single recorded WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WsFrame {
    Text {
        payload: String,
        #[serde(default)]
        delay_ms: u64,
    },
    Binary {
        #[serde(with = "base64_bytes")]
        payload: Vec<u8>,
        #[serde(default)]
        delay_ms: u64,
    },
}

impl WsFrame {
    pub fn scrubbed(&self) -> Self {
        self.scrubbed_with(&ScrubContext::new_random())
    }

    pub fn scrubbed_with(&self, ctx: &ScrubContext) -> Self {
        match self {
            Self::Text { payload, delay_ms } => Self::Text {
                payload: ctx.scrub_json_str_if_valid(payload),
                delay_ms: *delay_ms,
            },
            Self::Binary { payload, delay_ms } => Self::Binary {
                payload: ctx.scrub_body_bytes(None, payload),
                delay_ms: *delay_ms,
            },
        }
    }
}

/// Recorded HTTP response body, SSE event stream, or WebSocket frame stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExchangeBody {
    Bytes {
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
    },
    Sse {
        frames: Vec<SseFrame>,
    },
    WebSocket {
        frames: Vec<WsFrame>,
    },
}

/// A single recorded network exchange captured during the 15-second window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkExchange {
    pub method: String,
    pub path_and_query: String,
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    #[serde(default, with = "opt_base64_bytes")]
    pub request_body: Option<Vec<u8>>,
    pub status: u16,
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    pub body: ExchangeBody,
    #[serde(default)]
    pub recorded_at_unix_ms: i64,
}

fn find_header_ci<'a>(headers: &'a BTreeMap<String, String>, target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

impl NetworkExchange {
    /// Return a scrubbed copy with all credential headers, query params, and bodies redacted.
    pub fn scrubbed(&self) -> Self {
        self.scrubbed_with(&ScrubContext::new_random())
    }

    /// Return a scrubbed copy using a shared per-capsule `ScrubContext`.
    pub fn scrubbed_with(&self, ctx: &ScrubContext) -> Self {
        let req_ct = find_header_ci(&self.request_headers, "content-type");
        let resp_ct = find_header_ci(&self.response_headers, "content-type");
        let scrubbed_req_body = self
            .request_body
            .as_ref()
            .map(|b| ctx.scrub_body_bytes(req_ct, b));
        let scrubbed_body = match &self.body {
            ExchangeBody::Bytes { data } => ExchangeBody::Bytes {
                data: ctx.scrub_body_bytes(resp_ct, data),
            },
            ExchangeBody::Sse { frames } => ExchangeBody::Sse {
                frames: frames.iter().map(|f| f.scrubbed_with(ctx)).collect(),
            },
            ExchangeBody::WebSocket { frames } => ExchangeBody::WebSocket {
                frames: frames.iter().map(|f| f.scrubbed_with(ctx)).collect(),
            },
        };
        Self {
            method: self.method.to_ascii_uppercase(),
            path_and_query: ctx.scrub_path_and_query(&self.path_and_query),
            request_headers: ctx.scrub_headers(&self.request_headers),
            request_body: scrubbed_req_body,
            status: self.status,
            response_headers: ctx.scrub_headers(&self.response_headers),
            body: scrubbed_body,
            recorded_at_unix_ms: self.recorded_at_unix_ms,
        }
    }
}

/// A single UI interaction or lifecycle breadcrumb recorded in the 15-second ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiBreadcrumb {
    pub timestamp_unix_ms: i64,
    pub kind: String,
    pub target: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl UiBreadcrumb {
    pub fn scrubbed(&self) -> Self {
        self.scrubbed_with(&ScrubContext::new_random())
    }

    pub fn scrubbed_with(&self, ctx: &ScrubContext) -> Self {
        Self {
            timestamp_unix_ms: self.timestamp_unix_ms,
            kind: ctx.scrub_string_or_url_value(&self.kind),
            target: ctx.scrub_string_or_url_value(&self.target),
            metadata: ctx.scrub_metadata_map(&self.metadata),
        }
    }
}

/// Bounded sliding-window ring buffer retaining at most `max_events` (default 30) UI breadcrumbs
/// within the trailing `window_ms` (default 15,000 ms).
#[derive(Debug, Clone)]
pub struct BreadcrumbRingBuffer {
    events: VecDeque<UiBreadcrumb>,
    window_ms: i64,
    max_events: usize,
    latest_unix_ms: Option<i64>,
}

impl Default for BreadcrumbRingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_BREADCRUMB_WINDOW_MS, DEFAULT_BREADCRUMB_MAX_EVENTS)
    }
}

impl BreadcrumbRingBuffer {
    pub fn new(window_ms: i64, max_events: usize) -> Self {
        Self {
            events: VecDeque::with_capacity(max_events.min(64)),
            window_ms: window_ms.max(0),
            max_events,
            latest_unix_ms: None,
        }
    }

    pub fn push(&mut self, event: UiBreadcrumb) {
        if self.max_events == 0 {
            return;
        }
        let scrubbed = event.scrubbed();
        let latest = self
            .latest_unix_ms
            .map_or(scrubbed.timestamp_unix_ms, |prev| {
                prev.max(scrubbed.timestamp_unix_ms)
            });
        self.latest_unix_ms = Some(latest);
        let cutoff = latest.saturating_sub(self.window_ms);

        if scrubbed.timestamp_unix_ms < cutoff {
            return;
        }

        if self
            .events
            .back()
            .is_none_or(|last| scrubbed.timestamp_unix_ms >= last.timestamp_unix_ms)
        {
            self.events.push_back(scrubbed);
        } else {
            let insert_idx = self
                .events
                .iter()
                .position(|existing| existing.timestamp_unix_ms > scrubbed.timestamp_unix_ms)
                .unwrap_or(self.events.len());
            self.events.insert(insert_idx, scrubbed);
        }

        self.evict_with_cutoff(cutoff);
    }

    /// Evict breadcrumbs older than `anchor_unix_ms - window_ms`.
    pub fn evict_before(&mut self, anchor_unix_ms: i64) {
        let latest = self
            .latest_unix_ms
            .map_or(anchor_unix_ms, |prev| prev.max(anchor_unix_ms));
        self.latest_unix_ms = Some(latest);
        let cutoff = latest.saturating_sub(self.window_ms);
        self.evict_with_cutoff(cutoff);
    }

    fn evict_with_cutoff(&mut self, cutoff: i64) {
        while let Some(front) = self.events.front() {
            if front.timestamp_unix_ms < cutoff {
                self.events.pop_front();
            } else {
                break;
            }
        }
        while self.events.len() > self.max_events {
            self.events.pop_front();
        }
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn snapshot(&self) -> Vec<UiBreadcrumb> {
        self.events.iter().cloned().collect()
    }

    pub fn snapshot_at(&mut self, anchor_unix_ms: i64) -> Vec<UiBreadcrumb> {
        self.evict_before(anchor_unix_ms);
        self.snapshot()
    }
}

/// Bounded sliding-window HTTP trace ring buffer that immediately redacts credential headers
/// (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, Bearer tokens, query params, and secret
/// JSON fields) on ingestion so raw secrets never enter the buffer, and bounds both exchange count
/// and per-body byte size.
#[derive(Debug, Clone)]
pub struct HttpTraceRingBuffer {
    exchanges: VecDeque<NetworkExchange>,
    scrub_ctx: ScrubContext,
    window_ms: i64,
    max_exchanges: usize,
    max_body_bytes: usize,
    latest_unix_ms: Option<i64>,
    dropped_count: u64,
    truncated_body_count: u64,
}

impl Default for HttpTraceRingBuffer {
    fn default() -> Self {
        Self::new(
            DEFAULT_HTTP_TRACE_WINDOW_MS,
            DEFAULT_HTTP_TRACE_MAX_EXCHANGES,
            DEFAULT_HTTP_TRACE_MAX_BODY_BYTES,
        )
    }
}

fn truncate_bytes_capped(bytes: Vec<u8>, max_bytes: usize) -> (Vec<u8>, bool) {
    if bytes.len() <= max_bytes {
        return (bytes, false);
    }
    if std::str::from_utf8(&bytes).is_ok() {
        let mut end = max_bytes;
        while end > 0 && !std::str::from_utf8(&bytes[..end]).is_ok() {
            end -= 1;
        }
        (bytes[..end].to_vec(), true)
    } else {
        (bytes[..max_bytes].to_vec(), true)
    }
}

impl HttpTraceRingBuffer {
    pub fn new(window_ms: i64, max_exchanges: usize, max_body_bytes: usize) -> Self {
        Self::with_scrub_context(
            window_ms,
            max_exchanges,
            max_body_bytes,
            ScrubContext::new_random(),
        )
    }

    pub fn with_scrub_context(
        window_ms: i64,
        max_exchanges: usize,
        max_body_bytes: usize,
        scrub_ctx: ScrubContext,
    ) -> Self {
        Self {
            exchanges: VecDeque::with_capacity(max_exchanges.min(64)),
            scrub_ctx,
            window_ms: window_ms.max(0),
            max_exchanges,
            max_body_bytes,
            latest_unix_ms: None,
            dropped_count: 0,
            truncated_body_count: 0,
        }
    }

    /// Scrub and append a recorded HTTP exchange into the sliding-window ring buffer.
    pub fn push(&mut self, exchange: NetworkExchange) {
        if self.max_exchanges == 0 {
            self.dropped_count = self.dropped_count.saturating_add(1);
            return;
        }
        let mut scrubbed = exchange.scrubbed_with(&self.scrub_ctx);
        if let Some(req_body) = scrubbed.request_body.take() {
            let (capped, truncated) = truncate_bytes_capped(req_body, self.max_body_bytes);
            if truncated {
                self.truncated_body_count = self.truncated_body_count.saturating_add(1);
            }
            scrubbed.request_body = Some(capped);
        }
        if let ExchangeBody::Bytes { data } = scrubbed.body {
            let (capped, truncated) = truncate_bytes_capped(data, self.max_body_bytes);
            if truncated {
                self.truncated_body_count = self.truncated_body_count.saturating_add(1);
            }
            scrubbed.body = ExchangeBody::Bytes { data: capped };
        }

        let latest = self
            .latest_unix_ms
            .map_or(scrubbed.recorded_at_unix_ms, |prev| {
                prev.max(scrubbed.recorded_at_unix_ms)
            });
        self.latest_unix_ms = Some(latest);
        let cutoff = latest.saturating_sub(self.window_ms);

        if scrubbed.recorded_at_unix_ms < cutoff {
            self.dropped_count = self.dropped_count.saturating_add(1);
            return;
        }

        if self
            .exchanges
            .back()
            .is_none_or(|last| scrubbed.recorded_at_unix_ms >= last.recorded_at_unix_ms)
        {
            self.exchanges.push_back(scrubbed);
        } else {
            let insert_idx = self
                .exchanges
                .iter()
                .position(|existing| existing.recorded_at_unix_ms > scrubbed.recorded_at_unix_ms)
                .unwrap_or(self.exchanges.len());
            self.exchanges.insert(insert_idx, scrubbed);
        }

        self.evict_with_cutoff(cutoff);
    }

    pub fn evict_before(&mut self, anchor_unix_ms: i64) {
        let latest = self
            .latest_unix_ms
            .map_or(anchor_unix_ms, |prev| prev.max(anchor_unix_ms));
        self.latest_unix_ms = Some(latest);
        let cutoff = latest.saturating_sub(self.window_ms);
        self.evict_with_cutoff(cutoff);
    }

    fn evict_with_cutoff(&mut self, cutoff: i64) {
        while let Some(front) = self.exchanges.front() {
            if front.recorded_at_unix_ms < cutoff {
                self.exchanges.pop_front();
                self.dropped_count = self.dropped_count.saturating_add(1);
            } else {
                break;
            }
        }
        while self.exchanges.len() > self.max_exchanges {
            self.exchanges.pop_front();
            self.dropped_count = self.dropped_count.saturating_add(1);
        }
    }

    pub fn len(&self) -> usize {
        self.exchanges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.exchanges.is_empty()
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    pub fn truncated_body_count(&self) -> u64 {
        self.truncated_body_count
    }

    pub fn snapshot(&self) -> Vec<NetworkExchange> {
        self.exchanges.iter().cloned().collect()
    }

    pub fn snapshot_at(&mut self, anchor_unix_ms: i64) -> Vec<NetworkExchange> {
        self.evict_before(anchor_unix_ms);
        self.snapshot()
    }
}

/// Complete payload packed inside an `XCLR` Zero-Knowledge Repro Capsule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReproCapsulePayload {
    pub virtual_clock: VirtualClockSpec,
    pub keychain_shadow: KeychainShadowManifest,
    pub user_defaults_json: serde_json::Value,
    #[serde(with = "base64_bytes_map")]
    pub sqlite_slices: BTreeMap<String, Vec<u8>>,
    pub network_exchanges: Vec<NetworkExchange>,
    pub ui_breadcrumbs: Vec<UiBreadcrumb>,
}

/// Extended `XCLR` v1 capsule envelope combining `ReproCapsulePayload` with bounded SQLite
/// WAL/page-header ring-buffer snapshots.
///
/// Uses `#[serde(flatten)]` so envelopes remain wire-compatible with `unseal_capsule` and legacy
/// capsules sealed via `seal_capsule` deserialize cleanly via `unseal_capsule_envelope`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReproCapsuleEnvelope {
    #[serde(flatten)]
    pub payload: ReproCapsulePayload,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sqlite_wal_snapshots: Vec<SqliteWalPageHeaderSnapshot>,
}

impl ReproCapsuleEnvelope {
    pub fn from_payload(payload: ReproCapsulePayload) -> Self {
        Self {
            payload,
            sqlite_wal_snapshots: Vec::new(),
        }
    }

    pub fn scrubbed(&self) -> Self {
        let ctx = ScrubContext::new_random();
        self.scrubbed_with(&ctx)
    }

    pub fn scrubbed_with(&self, ctx: &ScrubContext) -> Self {
        Self {
            payload: self.payload.scrubbed_with(ctx),
            sqlite_wal_snapshots: self
                .sqlite_wal_snapshots
                .iter()
                .map(|snap| {
                    let mut cloned = snap.clone();
                    cloned.database_label = ctx.scrub_string_or_url_value(&cloned.database_label);
                    cloned
                })
                .collect(),
        }
    }
}

/// Unified 15-second black-box flight recorder combining bounded UI breadcrumbs, redacted HTTP
/// trace exchanges, and read-only SQLite WAL/page-header snapshots.
#[derive(Debug, Clone, Default)]
pub struct ReproFlightRecorder {
    pub breadcrumbs: BreadcrumbRingBuffer,
    pub http_traces: HttpTraceRingBuffer,
    pub sqlite_wal_snapshots: SqliteWalSnapshotRingBuffer,
}

impl ReproFlightRecorder {
    pub fn new(window_ms: i64) -> Self {
        Self {
            breadcrumbs: BreadcrumbRingBuffer::new(window_ms, DEFAULT_BREADCRUMB_MAX_EVENTS),
            http_traces: HttpTraceRingBuffer::new(
                window_ms,
                DEFAULT_HTTP_TRACE_MAX_EXCHANGES,
                DEFAULT_HTTP_TRACE_MAX_BODY_BYTES,
            ),
            sqlite_wal_snapshots: SqliteWalSnapshotRingBuffer::new(
                window_ms,
                DEFAULT_SQLITE_WAL_MAX_SNAPSHOTS,
                DEFAULT_SQLITE_MAX_PAGE_HEADERS,
                DEFAULT_SQLITE_MAX_WAL_FRAMES,
            ),
        }
    }

    pub fn record_breadcrumb(&mut self, event: UiBreadcrumb) {
        self.breadcrumbs.push(event);
    }

    pub fn record_http_exchange(&mut self, exchange: NetworkExchange) {
        self.http_traces.push(exchange);
    }

    pub fn record_sqlite_wal_snapshot(&mut self, snapshot: SqliteWalPageHeaderSnapshot) {
        self.sqlite_wal_snapshots.push(snapshot);
    }

    pub fn capture_sqlite_wal_snapshot(
        &mut self,
        db_path: &std::path::Path,
        database_label: impl Into<String>,
        captured_at_unix_ms: i64,
    ) -> Result<SqliteWalPageHeaderSnapshot> {
        self.sqlite_wal_snapshots
            .capture_and_push(db_path, database_label, captured_at_unix_ms)
    }

    /// Snapshot all bounded ring buffers at `virtual_clock.anchor_unix_ms` into an envelope ready
    /// for `seal_capsule_envelope`.
    pub fn build_envelope(
        &mut self,
        virtual_clock: VirtualClockSpec,
        keychain_shadow: KeychainShadowManifest,
        user_defaults_json: serde_json::Value,
        sqlite_slices: BTreeMap<String, Vec<u8>>,
    ) -> ReproCapsuleEnvelope {
        let anchor = virtual_clock.anchor_unix_ms;
        ReproCapsuleEnvelope {
            payload: ReproCapsulePayload {
                virtual_clock,
                keychain_shadow,
                user_defaults_json,
                sqlite_slices,
                network_exchanges: self.http_traces.snapshot_at(anchor),
                ui_breadcrumbs: self.breadcrumbs.snapshot_at(anchor),
            },
            sqlite_wal_snapshots: self.sqlite_wal_snapshots.snapshot_at(anchor),
        }
    }
}

impl ReproCapsulePayload {
    /// Return a scrubbed clone using a fresh per-capsule random CSPRNG salt so every credential
    /// field, header, query parameter, body, and breadcrumb metadata entry is HMAC-redacted.
    pub fn scrubbed(&self) -> Self {
        let ctx = ScrubContext::new_random();
        self.scrubbed_with(&ctx)
    }

    /// Return a scrubbed clone using an explicit `ScrubContext`.
    pub fn scrubbed_with(&self, ctx: &ScrubContext) -> Self {
        let mut defaults = self.user_defaults_json.clone();
        ctx.scrub_json_value(&mut defaults);
        Self {
            virtual_clock: self.virtual_clock.clone(),
            keychain_shadow: self.keychain_shadow.scrubbed_with(ctx),
            user_defaults_json: defaults,
            sqlite_slices: self.sqlite_slices.clone(),
            network_exchanges: self
                .network_exchanges
                .iter()
                .map(|ex| ex.scrubbed_with(ctx))
                .collect(),
            ui_breadcrumbs: self
                .ui_breadcrumbs
                .iter()
                .map(|b| b.scrubbed_with(ctx))
                .collect(),
        }
    }
}

/// Serialize a capsule payload to scrubbed JSON bytes prior to Zstd compression and sealing.
///
/// Verifies that every entry in `payload.sqlite_slices` is a scrubbed slice produced by
/// `slice_sqlite_database` (`xcloom repro slice-sqlite`), refusing raw unsliced databases.
pub fn serialize_scrubbed_plaintext(payload: &ReproCapsulePayload) -> Result<Vec<u8>> {
    for (name, bytes) in &payload.sqlite_slices {
        verify_sliced_sqlite_bytes(name, bytes)?;
    }
    let sanitized = payload.scrubbed();
    serde_json::to_vec(&sanitized).context("serialize scrubbed ReproCapsulePayload JSON")
}

/// Serialize a `ReproCapsuleEnvelope` (including bounded SQLite WAL/page-header snapshots) to
/// scrubbed JSON bytes prior to Zstd compression and sealing.
pub fn serialize_scrubbed_envelope_plaintext(envelope: &ReproCapsuleEnvelope) -> Result<Vec<u8>> {
    for (name, bytes) in &envelope.payload.sqlite_slices {
        verify_sliced_sqlite_bytes(name, bytes)?;
    }
    let sanitized = envelope.scrubbed();
    serde_json::to_vec(&sanitized).context("serialize scrubbed ReproCapsuleEnvelope JSON")
}

fn seal_plaintext_bytes(plaintext: &[u8], org_key: &[u8; 32]) -> Result<Vec<u8>> {
    let compressed = zstd::bulk::compress(plaintext, 3).context("zstd-compress capsule payload")?;

    let mut header = [0u8; XCLR_HEADER_LEN];
    header[..4].copy_from_slice(XCLR_MAGIC);
    header[4] = XCLR_VERSION;

    let mut nonce_bytes = [0u8; XCLR_NONCE_LEN];
    SysRng
        .try_fill_bytes(&mut nonce_bytes)
        .expect("OS CSPRNG failed");

    let cipher = Aes256Gcm::new_from_slice(org_key)
        .map_err(|_| anyhow!("invalid 32-byte AES-256-GCM org key"))?;
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: &compressed,
                aad: &header,
            },
        )
        .map_err(|_| anyhow!("AES-256-GCM capsule encryption failed"))?;

    let mut out = Vec::with_capacity(XCLR_HEADER_LEN + XCLR_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn unseal_plaintext_bytes(bytes: &[u8], org_key: &[u8; 32]) -> Result<Vec<u8>> {
    if bytes.len() < XCLR_MIN_LEN {
        bail!(
            "XCLR capsule truncated: {} bytes (minimum {})",
            bytes.len(),
            XCLR_MIN_LEN
        );
    }
    if &bytes[..4] != XCLR_MAGIC {
        bail!("invalid XCLR capsule magic");
    }
    let version = bytes[4];
    if version != XCLR_VERSION {
        bail!("unsupported XCLR capsule version {version}");
    }

    let header = &bytes[..XCLR_HEADER_LEN];
    let nonce_bytes = &bytes[XCLR_HEADER_LEN..XCLR_HEADER_LEN + XCLR_NONCE_LEN];
    let ciphertext = &bytes[XCLR_HEADER_LEN + XCLR_NONCE_LEN..];

    let cipher = Aes256Gcm::new_from_slice(org_key)
        .map_err(|_| anyhow!("invalid 32-byte AES-256-GCM org key"))?;
    let mut nonce_arr = [0u8; XCLR_NONCE_LEN];
    nonce_arr.copy_from_slice(nonce_bytes);
    let compressed = cipher
        .decrypt(
            &Nonce::from(nonce_arr),
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| {
            anyhow!("XCLR capsule authentication failed (wrong org key or tampered bytes)")
        })?;

    let decoder = zstd::stream::read::Decoder::new(compressed.as_slice())
        .context("initialize zstd decoder for XCLR capsule")?;
    let mut plaintext = Vec::new();
    decoder
        .take(MAX_DECOMPRESSED_CAPSULE_BYTES + 1)
        .read_to_end(&mut plaintext)
        .context("decompress XCLR capsule payload")?;
    if plaintext.len() as u64 > MAX_DECOMPRESSED_CAPSULE_BYTES {
        bail!("XCLR capsule exceeded maximum decompressed size limit");
    }
    Ok(plaintext)
}

/// Seal a `ReproCapsulePayload` into the binary `XCLR` format:
/// `b"XCLR" (4) || version (1) || nonce (12) || AES-256-GCM(key, nonce, aad=header, zstd(json))`.
///
/// The payload is scrubbed before serialization so raw credentials cannot enter the capsule.
pub fn seal_capsule(payload: &ReproCapsulePayload, org_key: &[u8; 32]) -> Result<Vec<u8>> {
    let plaintext = serialize_scrubbed_plaintext(payload)?;
    seal_plaintext_bytes(&plaintext, org_key)
}

/// Seal a `ReproCapsuleEnvelope` (payload + bounded SQLite WAL/page-header snapshots) into the
/// encrypted `XCLR` v1 container.
pub fn seal_capsule_envelope(
    envelope: &ReproCapsuleEnvelope,
    org_key: &[u8; 32],
) -> Result<Vec<u8>> {
    let plaintext = serialize_scrubbed_envelope_plaintext(envelope)?;
    seal_plaintext_bytes(&plaintext, org_key)
}

/// Decrypt, verify integrity, decompress, and deserialize a binary `XCLR` capsule.
pub fn unseal_capsule(bytes: &[u8], org_key: &[u8; 32]) -> Result<ReproCapsulePayload> {
    let plaintext = unseal_plaintext_bytes(bytes, org_key)?;
    serde_json::from_slice(&plaintext).context("parse ReproCapsulePayload JSON")
}

/// Decrypt, verify integrity, decompress, and deserialize a binary `XCLR` capsule envelope,
/// including any attached bounded SQLite WAL/page-header snapshots.
pub fn unseal_capsule_envelope(bytes: &[u8], org_key: &[u8; 32]) -> Result<ReproCapsuleEnvelope> {
    let plaintext = unseal_plaintext_bytes(bytes, org_key)?;
    serde_json::from_slice(&plaintext).context("parse ReproCapsuleEnvelope JSON")
}

#[cfg(test)]
#[path = "capsule_tests.rs"]
mod tests;
