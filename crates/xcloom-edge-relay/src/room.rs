//! In-memory room state: queues, chunk cache, pinning and byte accounting.

use bytes::Bytes;
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Notify;
use xcloom_core::edge_tunnel::X963_UNCOMPRESSED_LEN;

use crate::protocol::MAX_CHUNKS_PER_MANIFEST;

#[derive(Clone)]
pub(crate) struct CachedChunk {
    pub(crate) data: Bytes,
    pub(crate) lru_tick: u64,
}

#[derive(Clone)]
pub(crate) struct QueuedEnvelope {
    pub(crate) seq: u64,
    pub(crate) approx_bytes: usize,
    pub(crate) envelope: Value,
    pub(crate) referenced_chunks: HashSet<String>,
}

/// Queue direction. The device polls `HostToDevice`; the host polls `DeviceToHost`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Dir {
    HostToDevice,
    DeviceToHost,
}

impl Dir {
    pub(crate) fn wire_name(self) -> &'static str {
        match self {
            Dir::HostToDevice => "host_to_device",
            Dir::DeviceToHost => "device_to_host",
        }
    }

    pub(crate) fn wire_number(self) -> u64 {
        match self {
            Dir::HostToDevice => 1,
            Dir::DeviceToHost => 2,
        }
    }
}

/// Which staging sets an uploaded chunk joins, from the optional `direction` query parameter or
/// `X-XCLoom-Direction` header. Without a hint the chunk is staged for both directions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct StageHint {
    pub(crate) h2d: bool,
    pub(crate) d2h: bool,
}

impl StageHint {
    pub(crate) fn parse(raw: Option<&str>) -> Self {
        let hint = raw.unwrap_or("").trim().to_ascii_lowercase();
        Self {
            h2d: hint != "d2h" && hint != "device_to_host",
            d2h: hint != "h2d" && hint != "host_to_device",
        }
    }
}

pub(crate) struct DirState {
    pub(crate) next_seq: u64,
    pub(crate) acked_seq: u64,
    pub(crate) queue: VecDeque<QueuedEnvelope>,
    /// Chunks uploaded since the last envelope in this direction. They belong to a manifest that
    /// has not been posted yet, so they are pinned.
    pub(crate) staging: HashSet<String>,
    /// Woken when an envelope arrives for the side that polls this direction.
    pub(crate) notify: Arc<Notify>,
}

impl DirState {
    fn new() -> Self {
        Self {
            next_seq: 1,
            acked_seq: 0,
            queue: VecDeque::new(),
            staging: HashSet::new(),
            notify: Arc::new(Notify::new()),
        }
    }
}

pub(crate) struct EdgeRoom {
    pub(crate) room_id: String,
    pub(crate) room_token: String,
    /// Who created the room (slot id, `create-token`, `local`). Budgets and LRU eviction never
    /// cross owners.
    pub(crate) owner: String,
    pub(crate) host_pubkey_x963: [u8; X963_UNCOMPRESSED_LEN],
    pub(crate) host_pubkey_x963_b64: String,
    pub(crate) device_pubkey_x963: Option<[u8; X963_UNCOMPRESSED_LEN]>,
    pub(crate) device_pubkey_x963_b64: Option<String>,
    pub(crate) pair_secret_hmac: Option<String>,
    pub(crate) device_pair_verifier: Option<String>,
    pub(crate) device_last_poll: Option<Instant>,
    pub(crate) created_at: Instant,
    pub(crate) last_active: Instant,
    pub(crate) lru_tick: u64,
    pub(crate) used_bytes: usize,
    pub(crate) chunks: HashMap<String, CachedChunk>,
    pub(crate) h2d: DirState,
    pub(crate) d2h: DirState,
}

pub(crate) struct NewRoom {
    pub(crate) room_id: String,
    pub(crate) room_token: String,
    pub(crate) owner: String,
    pub(crate) host_pubkey_x963: [u8; X963_UNCOMPRESSED_LEN],
    pub(crate) host_pubkey_x963_b64: String,
    pub(crate) device_pair_verifier: Option<String>,
    pub(crate) now: Instant,
    pub(crate) lru_tick: u64,
}

impl EdgeRoom {
    pub(crate) fn new(n: NewRoom) -> Self {
        Self {
            room_id: n.room_id,
            room_token: n.room_token,
            owner: n.owner,
            host_pubkey_x963: n.host_pubkey_x963,
            host_pubkey_x963_b64: n.host_pubkey_x963_b64,
            device_pubkey_x963: None,
            device_pubkey_x963_b64: None,
            pair_secret_hmac: None,
            device_pair_verifier: n.device_pair_verifier,
            device_last_poll: None,
            created_at: n.now,
            last_active: n.now,
            lru_tick: n.lru_tick,
            used_bytes: 0,
            chunks: HashMap::new(),
            h2d: DirState::new(),
            d2h: DirState::new(),
        }
    }

    pub(crate) fn dir(&self, dir: Dir) -> &DirState {
        match dir {
            Dir::HostToDevice => &self.h2d,
            Dir::DeviceToHost => &self.d2h,
        }
    }

    pub(crate) fn dir_mut(&mut self, dir: Dir) -> &mut DirState {
        match dir {
            Dir::HostToDevice => &mut self.h2d,
            Dir::DeviceToHost => &mut self.d2h,
        }
    }

    pub(crate) fn wake_all(&self) {
        self.h2d.notify.notify_waiters();
        self.d2h.notify.notify_waiters();
    }

    /// Chunks that must not be evicted: those referenced by an unacknowledged envelope and those
    /// staged for a manifest that has not been posted yet.
    pub(crate) fn pinned_chunk_ids(&self) -> HashSet<&str> {
        let mut pinned = HashSet::new();
        for d in [&self.h2d, &self.d2h] {
            for q in d.queue.iter().filter(|q| q.seq > d.acked_seq) {
                pinned.extend(q.referenced_chunks.iter().map(String::as_str));
            }
            pinned.extend(d.staging.iter().map(String::as_str));
        }
        pinned
    }

    /// Oldest chunk that is neither pinned nor `exclude`, with its LRU tick.
    pub(crate) fn oldest_unpinned_chunk(&self, exclude: Option<&str>) -> Option<(String, u64)> {
        let pinned = self.pinned_chunk_ids();
        self.chunks
            .iter()
            .filter(|(cid, _)| !pinned.contains(cid.as_str()) && Some(cid.as_str()) != exclude)
            .min_by_key(|(_, c)| c.lru_tick)
            .map(|(cid, c)| (cid.clone(), c.lru_tick))
    }

    pub(crate) fn remove_chunk(&mut self, chunk_id: &str) {
        if let Some(removed) = self.chunks.remove(chunk_id) {
            self.used_bytes = self.used_bytes.saturating_sub(removed.data.len());
        }
        self.h2d.staging.remove(chunk_id);
        self.d2h.staging.remove(chunk_id);
    }

    /// Store `data` under `chunk_id`, replacing any previous copy, and stage it per `hint`.
    pub(crate) fn insert_chunk(
        &mut self,
        chunk_id: String,
        data: Bytes,
        tick: u64,
        hint: StageHint,
    ) {
        if let Some(prev) = self.chunks.remove(&chunk_id) {
            self.used_bytes = self.used_bytes.saturating_sub(prev.data.len());
        }
        self.used_bytes += data.len();
        for (wanted, d) in [(hint.h2d, &mut self.h2d), (hint.d2h, &mut self.d2h)] {
            if wanted && d.staging.len() < MAX_CHUNKS_PER_MANIFEST {
                d.staging.insert(chunk_id.clone());
            }
        }
        self.chunks.insert(
            chunk_id,
            CachedChunk {
                data,
                lru_tick: tick,
            },
        );
    }

    /// Record `after_seq` as acknowledged for `dir` and drop the acknowledged envelopes.
    pub(crate) fn ack(&mut self, dir: Dir, after_seq: u64) {
        let d = self.dir_mut(dir);
        d.acked_seq = d.acked_seq.max(after_seq);
        let acked = d.acked_seq;
        let mut freed = 0usize;
        while d.queue.front().is_some_and(|q| q.seq <= acked) {
            if let Some(q) = d.queue.pop_front() {
                freed += q.approx_bytes;
            }
        }
        self.used_bytes = self.used_bytes.saturating_sub(freed);
    }

    /// Drop the oldest queued envelope of `dir` (used when the queue is at its count cap).
    pub(crate) fn drop_oldest_envelope(&mut self, dir: Dir) {
        if let Some(old) = self.dir_mut(dir).queue.pop_front() {
            self.used_bytes = self.used_bytes.saturating_sub(old.approx_bytes);
        }
    }

    /// Append an envelope to `dir`. Inline frames never steal or clear staged chunks; chunked
    /// envelopes with explicit `chunk_ids` pin and unstage only those IDs, while legacy chunked
    /// envelopes without `chunk_ids` claim the full direction staging set. Returns the assigned seq.
    pub(crate) fn push_envelope(&mut self, dir: Dir, envelope: Value, approx_bytes: usize) -> u64 {
        let is_inline = envelope
            .get("frame_kind")
            .is_some_and(|fk| fk.as_str() == Some("inline") || fk.as_u64() == Some(1));
        let mut referenced = HashSet::new();
        if let Some(arr) = envelope.get("chunk_ids").and_then(Value::as_array) {
            for cid in arr
                .iter()
                .take(MAX_CHUNKS_PER_MANIFEST)
                .filter_map(Value::as_str)
            {
                let lower = cid.trim().to_ascii_lowercase();
                if self.chunks.contains_key(&lower) {
                    referenced.insert(lower);
                }
            }
            if !is_inline {
                let staging = &mut self.dir_mut(dir).staging;
                for cid in &referenced {
                    staging.remove(cid);
                }
            }
        } else if !is_inline {
            referenced = std::mem::take(&mut self.dir_mut(dir).staging);
        }
        self.used_bytes += approx_bytes;
        let d = self.dir_mut(dir);
        let seq = d.next_seq;
        d.next_seq = d.next_seq.saturating_add(1);
        d.queue.push_back(QueuedEnvelope {
            seq,
            approx_bytes,
            envelope,
            referenced_chunks: referenced,
        });
        seq
    }
}
