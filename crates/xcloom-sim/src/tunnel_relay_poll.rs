//! Relay poll replies as the host reads them: paging (`has_more`, `next_after_seq`), the
//! `items` / legacy `envelopes` rule, room timing (`room_lifetime_remaining_ms`), and the
//! `edge_room_gone` 404.

use serde::Deserialize;
use std::fmt;
use xcloom_core::edge_tunnel::{EdgePollItem, EdgePollResponse};

/// `code` of the relay's 404 for a room that expired, was evicted, or never existed.
pub const ROOM_GONE_CODE: &str = "edge_room_gone";

/// A relay poll reply. Every field is optional so that older relays (no paging fields) and newer
/// ones (`envelopes` always `[]`) both parse.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct RelayPollReply {
    #[serde(default)]
    pub room_id: String,
    #[serde(default)]
    pub paired: bool,
    #[serde(default)]
    pub host_pubkey_x963_b64: String,
    #[serde(default)]
    pub device_pubkey_x963_b64: Option<String>,
    #[serde(default)]
    pub pair_secret_hmac: Option<String>,
    #[serde(default)]
    pub latest_seq: u64,
    #[serde(default)]
    pub items: Option<Vec<EdgePollItem>>,
    #[serde(default)]
    pub envelopes: Vec<serde_json::Value>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub next_after_seq: Option<u64>,
    #[serde(default)]
    pub device_cursor_seq: Option<u64>,
    #[serde(default)]
    pub device_last_poll_age_ms: Option<u64>,
    /// Time until the relay deletes the room however active it is (relays that report it).
    #[serde(default)]
    pub room_lifetime_remaining_ms: Option<u64>,
}

impl RelayPollReply {
    /// The messages of this page. `items` is the source; `envelopes` is read only when `items`
    /// is missing or empty and `envelopes` is not, for relays that send no `items`. Those
    /// envelopes carry no relay seq, so they are numbered up to `latest_seq` (the relay returned
    /// everything after `after_seq`).
    pub fn take_items(&mut self, after_seq: u64) -> Vec<EdgePollItem> {
        let items = self.items.take().unwrap_or_default();
        if !items.is_empty() || self.envelopes.is_empty() {
            return items;
        }
        let n = self.envelopes.len() as u64;
        let first = if self.latest_seq >= after_seq.saturating_add(n) {
            self.latest_seq + 1 - n
        } else {
            after_seq + 1
        };
        std::mem::take(&mut self.envelopes)
            .into_iter()
            .zip(first..)
            .map(|(envelope, seq)| EdgePollItem { seq, envelope })
            .collect()
    }

    /// Cursor once every item of this page was consumed (ingesting moved it to each item's seq):
    /// the relay's `next_after_seq` when it is further.
    pub fn cursor_after_page(&self, cursor: u64) -> u64 {
        cursor.max(self.next_after_seq.unwrap_or(0))
    }

    /// Poll again right away with `after_seq = next_after_seq`.
    pub fn wants_next_page(&self) -> bool {
        self.has_more && self.next_after_seq.is_some()
    }

    pub fn into_snapshot(self) -> EdgePollResponse {
        EdgePollResponse {
            room_id: self.room_id,
            paired: self.paired,
            host_pubkey_x963_b64: self.host_pubkey_x963_b64,
            device_pubkey_x963_b64: self.device_pubkey_x963_b64,
            pair_secret_hmac: self.pair_secret_hmac,
            latest_seq: self.latest_seq,
            items: self.items.unwrap_or_default(),
            envelopes: self.envelopes,
            device_cursor_seq: self.device_cursor_seq,
            device_last_poll_age_ms: self.device_last_poll_age_ms,
        }
    }
}

/// The relay no longer has the room (404 `edge_room_gone`): it expired or was evicted. The old
/// channel is gone with it, so the device has to pair again with a new room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeRoomGone {
    pub room_id: String,
}

impl fmt::Display for EdgeRoomGone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "relay room {} is gone (edge_room_gone: expired or evicted); the device has to pair again with a new room",
            self.room_id
        )
    }
}

impl std::error::Error for EdgeRoomGone {}

/// True when a relay error is the room-gone 404.
pub(crate) fn is_room_gone(status: u16, body: &str) -> bool {
    status == 404
        && serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v.get("code").and_then(|c| c.as_str()).map(str::to_owned))
            .is_some_and(|c| c == ROOM_GONE_CODE)
}

/// The error for a failed relay call: `EdgeRoomGone` for the room-gone 404, else `what` with the
/// status and body.
pub(crate) fn relay_failure(room_id: &str, what: &str, status: u16, body: &str) -> anyhow::Error {
    if is_room_gone(status, body) {
        anyhow::Error::new(EdgeRoomGone {
            room_id: room_id.to_string(),
        })
    } else {
        anyhow::anyhow!("{what} failed (HTTP {status}): {}", body.trim())
    }
}
