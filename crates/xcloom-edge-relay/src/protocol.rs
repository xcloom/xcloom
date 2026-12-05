//! Wire limits and pure paging rules shared with the Cloudflare Worker relay
//! (`deploy/cloudflare-relay/src/worker.ts`).
//!
//! The same values live in `protocol/relay-protocol.json`. The Rust tests and the Worker tests
//! both compare their constants and their paging results against that file, so a change on one
//! side that is not made on the other fails CI.

use xcloom_core::edge_tunnel::{MAX_CHUNKS, MAX_CHUNK_CIPHERTEXT_BYTES as CORE_MAX_CHUNK_BYTES};

/// Per-room ciphertext + envelope budget (`64 MiB`).
pub const MAX_ROOM_BYTES: usize = 64 * 1024 * 1024;
/// Largest chunk or envelope body accepted (`600 KiB`).
pub const MAX_CHUNK_CIPHERTEXT_BYTES: usize = CORE_MAX_CHUNK_BYTES;
/// Most chunk ids one manifest or one staging set may hold.
pub const MAX_CHUNKS_PER_MANIFEST: usize = MAX_CHUNKS;
/// Buffered envelopes per direction; the oldest is dropped when a push would exceed it.
pub const MAX_QUEUE_ENVELOPES_PER_DIR: usize = 512;
/// Longest long-poll wait a request may ask for.
pub const MAX_LONG_POLL_WAIT_MS: u64 = 30_000;
/// A room with no authenticated request for this long is deleted.
pub const DEFAULT_ROOM_IDLE_TTL_SECS: u64 = 3_600;
/// A room is deleted this long after creation, however active it is.
pub const MAX_ROOM_LIFETIME_SECS: u64 = 86_400;
/// Body cap for room create and pair requests.
pub const MAX_CONTROL_JSON_BYTES: usize = 64 * 1024;
/// Body cap for `/chunks/missing` (4096 hex ids fit in about 320 KiB of JSON).
pub const MAX_MISSING_CHUNKS_BODY_BYTES: usize = 512 * 1024;
/// Most envelopes returned by one poll response.
pub const POLL_PAGE_MAX_ITEMS: usize = 64;
/// Most envelope bytes returned by one poll response. The first pending envelope is always
/// returned, so a page never stalls; one envelope is at most `MAX_CHUNK_CIPHERTEXT_BYTES`.
pub const POLL_PAGE_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Envelopes are accounted as at least this many bytes.
pub const MIN_ENVELOPE_ACCOUNTING_BYTES: usize = 64;
/// `code` field of a 404 for a room that expired, was evicted, or never existed.
pub const ROOM_GONE_CODE: &str = "edge_room_gone";
/// `code` field of a 413 when a room, owner, or hub byte budget cannot fit the upload.
pub const ROOM_BUDGET_EXCEEDED_CODE: &str = "edge_room_budget_exceeded";

/// Which part of a direction's queue one poll response returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollPage {
    /// Entries at the front of the queue with `seq <= after_seq`, skipped.
    pub skip: usize,
    /// Entries returned after the skipped ones.
    pub take: usize,
    /// More entries with `seq > after_seq` remain after this page.
    pub has_more: bool,
    /// Cursor to send as `after_seq` on the next poll: the last returned seq, or the request's
    /// `after_seq` when nothing was returned.
    pub next_after_seq: u64,
}

/// Select the page for `entries` (`(seq, accounted_bytes)` in ascending seq order).
pub fn select_poll_page<I>(entries: I, after_seq: u64) -> PollPage
where
    I: IntoIterator<Item = (u64, usize)>,
{
    let mut page = PollPage {
        skip: 0,
        take: 0,
        has_more: false,
        next_after_seq: after_seq,
    };
    let mut bytes = 0usize;
    for (seq, size) in entries {
        if seq <= after_seq {
            if page.take == 0 {
                page.skip += 1;
            }
            continue;
        }
        let full = page.take >= POLL_PAGE_MAX_ITEMS
            || (page.take > 0 && bytes.saturating_add(size) > POLL_PAGE_MAX_BYTES);
        if full {
            page.has_more = true;
            break;
        }
        page.take += 1;
        bytes = bytes.saturating_add(size);
        page.next_after_seq = seq;
    }
    page
}

/// `latest_seq` reported by a poll: the last seq assigned in that direction, also once the queue
/// has drained (`0` before the first envelope).
pub fn latest_assigned_seq(next_seq: u64) -> u64 {
    next_seq.saturating_sub(1)
}
