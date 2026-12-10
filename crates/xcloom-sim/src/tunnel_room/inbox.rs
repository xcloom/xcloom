//! Shared per-room device-to-host (`d2h`) inbox, sequence-number synchronization, and receipt
//! waiting under [`super::lock::RoomStateFileLock`].
//!
//! Coordinates concurrent host processes (`preview --live`, `tunnel push-dylib`, `branches switch`,
//! `device ctl`) sharing one encrypted relay room: buffered `d2h` payloads are persisted to
//! `<safe_rid>.inbox.jsonl` before advancing `after_d2h_relay_seq`, unmatched `ack_seq` replies
//! stay parked for sibling callers, and `RoomStateFileLock` is never held across long-polls.

use super::lock::RoomStateFileLock;
use super::state::{
    load_saved_tunnel_room_from_paths, persist_tunnel_room_state, sanitize_room_file_stem,
    SavedTunnelRoomState, TunnelStatePaths,
};
use crate::tunnel_client::describe_device_delivery_state;
use crate::{EdgeTunnelHostClient, TunnelDeviceAck};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use xcloom_core::edge_tunnel::ReplayWindow;
use xcloom_core::fs_safe::{
    read_bounded_regular_bytes, write_private_bytes_atomic, BoundedReadError,
};

const MAX_SHARED_INBOX_ENTRIES: usize = 256;
/// Shared byte cap enforced by BOTH reader and writer (64 MiB: well above a single 16 MiB raw
/// artifact envelope base64-encoded to ~21.3 MiB, plus companion acks and crash reports).
const MAX_SHARED_INBOX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SHARED_INBOX_READ_ATTEMPTS: usize = 3;

/// Optional host-side callback invoked outside the room lock to persist flushed device artifact
/// payloads (`voice_pin`, `voice_pin_batch`, `repro_blackbox_xclr`).
pub type ArtifactIngestHook<'a> = &'a dyn Fn(&Path, &Path, &str, Vec<(u64, Vec<u8>)>);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SharedD2hInboxEntry {
    pub(crate) entry_kind: String,
    pub(crate) env_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ack_seq: Option<u64>,
    pub(crate) payload_b64: String,
    #[serde(default)]
    pub(crate) received_at_unix: u64,
}

/// The device sent no receipt for a payload in time.
#[derive(Debug)]
pub struct AckTimeout(pub String);

impl std::fmt::Display for AckTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AckTimeout {}

/// Whether `err` is (or wraps) an [`AckTimeout`].
pub fn is_ack_timeout(err: &anyhow::Error) -> bool {
    err.downcast_ref::<AckTimeout>().is_some()
}

pub(crate) fn shared_inbox_file_path(rooms_dir: &Path, room_id: &str) -> PathBuf {
    let safe = sanitize_room_file_stem(room_id);
    rooms_dir.join(format!("{safe}.inbox.jsonl"))
}

pub(crate) fn load_shared_inbox_entries(path: &Path) -> Result<Vec<SharedD2hInboxEntry>> {
    load_shared_inbox_entries_with_limit(path, MAX_SHARED_INBOX_BYTES)
}

fn load_shared_inbox_entries_with_limit(
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<SharedD2hInboxEntry>> {
    for attempt in 0..MAX_SHARED_INBOX_READ_ATTEMPTS {
        match read_bounded_regular_bytes(path, max_bytes, None) {
            Ok(raw) => {
                let text = std::str::from_utf8(&raw).with_context(|| {
                    format!(
                        "corrupt shared tunnel inbox '{}' (invalid UTF-8)",
                        path.display()
                    )
                })?;
                let mut entries = Vec::new();
                for (idx, line) in text.lines().enumerate() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let entry =
                        serde_json::from_str::<SharedD2hInboxEntry>(line).with_context(|| {
                            format!(
                                "corrupt shared tunnel inbox '{}' at line {}",
                                path.display(),
                                idx + 1
                            )
                        })?;
                    entries.push(entry);
                }
                return Ok(entries);
            }
            Err(BoundedReadError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Vec::new());
            }
            Err(BoundedReadError::ChangedDuringRead)
                if attempt + 1 < MAX_SHARED_INBOX_READ_ATTEMPTS =>
            {
                continue;
            }
            Err(err) => return Err(err.into_anyhow("shared tunnel inbox", path, None, None)),
        }
    }
    unreachable!("loop always returns on the final attempt")
}

fn serialize_shared_inbox_within_budget(
    entries: &[SharedD2hInboxEntry],
    max_entries: usize,
    max_bytes: usize,
) -> Result<String> {
    let start = entries.len().saturating_sub(max_entries);
    let mut lines: Vec<(&SharedD2hInboxEntry, String)> = Vec::with_capacity(entries.len() - start);
    let mut total_bytes: usize = 0;
    for e in &entries[start..] {
        let mut line = serde_json::to_string(e)?;
        line.push('\n');
        if line.len() > max_bytes {
            // Skip a single entry larger than the entire inbox budget so the writer never produces
            // an unreadable inbox file that exceeds `MAX_SHARED_INBOX_BYTES`.
            continue;
        }
        total_bytes += line.len();
        lines.push((e, line));
    }
    if total_bytes > max_bytes {
        // Only pay base64 decode + JSON inspection when actually evicting over-budget entries.
        let mut items: Vec<(bool, String)> = lines
            .into_iter()
            .map(|(e, line)| {
                let is_crash = e.entry_kind == "artifact"
                    && BASE64_STD
                        .decode(&e.payload_b64)
                        .is_ok_and(|raw| is_crash_report_payload(&raw));
                (is_crash, line)
            })
            .collect();
        while total_bytes > max_bytes {
            // Evict oldest non-crash entry first so crash reports survive pressure; fall back to FIFO.
            let evict_idx = items
                .iter()
                .position(|(is_crash, _)| !*is_crash)
                .unwrap_or(0);
            let (_, removed) = items.remove(evict_idx);
            total_bytes = total_bytes.saturating_sub(removed.len());
        }
        let mut buf = String::with_capacity(total_bytes);
        for (_, line) in items {
            buf.push_str(&line);
        }
        return Ok(buf);
    }
    let mut buf = String::with_capacity(total_bytes);
    for (_, line) in lines {
        buf.push_str(&line);
    }
    Ok(buf)
}

pub(crate) fn save_shared_inbox_entries(
    path: &Path,
    entries: &[SharedD2hInboxEntry],
) -> Result<()> {
    let buf = serialize_shared_inbox_within_budget(
        entries,
        MAX_SHARED_INBOX_ENTRIES,
        MAX_SHARED_INBOX_BYTES as usize,
    )?;
    write_private_bytes_atomic(path, buf.as_bytes(), "shared tunnel inbox")
}

pub fn classify_d2h_payload(raw: &[u8]) -> (&'static str, Option<u64>) {
    let Ok(val) = serde_json::from_slice::<Value>(raw) else {
        return ("other", None);
    };
    let Some(obj) = val.as_object() else {
        return ("other", None);
    };
    match obj.get("kind").and_then(Value::as_str).unwrap_or("") {
        "voice_pin" | "voice_pin_batch" | "repro_blackbox_xclr" | "crash_report" => {
            ("artifact", None)
        }
        _ => match obj.get("ack_seq").and_then(Value::as_u64) {
            // A state report the app sends on its own (hello, heartbeat) answers no payload:
            // it goes to the live session, not to a waiter.
            Some(0) | None if obj.get("device_state").is_some_and(Value::is_object) => {
                ("other", None)
            }
            Some(seq) => ("ack", Some(seq)),
            None => ("other", None),
        },
    }
}

pub fn is_crash_report_payload(raw: &[u8]) -> bool {
    serde_json::from_slice::<Value>(raw)
        .ok()
        .and_then(|v| {
            v.get("kind")
                .and_then(|k| k.as_str())
                .map(|s| s == "crash_report")
        })
        .unwrap_or(false)
}

pub(crate) fn push_inbox_dedup(
    entries: &mut Vec<SharedD2hInboxEntry>,
    entry_kind: &str,
    env_seq: u64,
    ack_seq: Option<u64>,
    raw: &[u8],
) {
    let dup = entries.iter().any(|e| {
        e.entry_kind == entry_kind
            && e.env_seq == env_seq
            && (ack_seq.is_none() || e.ack_seq == ack_seq)
    });
    if dup {
        return;
    }
    let received_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    entries.push(SharedD2hInboxEntry {
        entry_kind: entry_kind.to_string(),
        env_seq,
        ack_seq,
        payload_b64: BASE64_STD.encode(raw),
        received_at_unix,
    });
}

pub(crate) fn merge_client_state_into_saved(
    saved: &mut SavedTunnelRoomState,
    client: &EdgeTunnelHostClient,
) {
    let mut exported = client.export_state();
    exported.next_tx_seq = exported.next_tx_seq.max(saved.session_state.next_tx_seq);
    exported.after_d2h_relay_seq = exported
        .after_d2h_relay_seq
        .max(saved.session_state.after_d2h_relay_seq);
    let (rx_hi, rx_bm) = ReplayWindow::merge_parts_pair(
        exported.rx_highest_seq,
        exported.rx_bitmap,
        saved.session_state.rx_highest_seq,
        saved.session_state.rx_bitmap,
    );
    exported.rx_highest_seq = rx_hi;
    exported.rx_bitmap = rx_bm;
    for (cid, binding) in &saved.session_state.uploaded_chunks {
        exported
            .uploaded_chunks
            .entry(cid.clone())
            .or_insert(*binding);
    }
    saved.session_state = exported;
}

/// Flush any in-memory buffered `d2h` payloads (e.g. captured during `wait_for_pair` ->
/// `ingest_poll_pages`) into `<safe_rid>.inbox.jsonl` BEFORE advancing/persisting
/// `after_d2h_relay_seq`, returning fresh artifact payloads to ingest outside the room lock.
///
/// `_lock` proves the caller holds a [`RoomStateFileLock`] (for `room_id`, or for `old_room_id`
/// while promoting a pending successor under the SM4-P0-2 single-lock invariant).
pub(crate) fn flush_buffered_d2h_to_shared_inbox_locked(
    _lock: &RoomStateFileLock,
    rooms_dir: &Path,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
) -> Result<Vec<(u64, Vec<u8>)>> {
    if !client.has_buffered_d2h_payloads() {
        return Ok(Vec::new());
    }
    let inbox_path = shared_inbox_file_path(rooms_dir, room_id);
    let mut entries = load_shared_inbox_entries(&inbox_path)?;
    let buffered = client.take_buffered_d2h_payloads();
    let mut fresh_artifacts = Vec::new();
    for (env_seq, raw) in buffered {
        let (kind, ack_seq) = classify_d2h_payload(&raw);
        if kind == "artifact" {
            push_inbox_dedup(&mut entries, "artifact", env_seq, None, &raw);
            fresh_artifacts.push((env_seq, raw));
        } else {
            push_inbox_dedup(&mut entries, kind, env_seq, ack_seq, &raw);
        }
    }
    save_shared_inbox_entries(&inbox_path, &entries)?;
    Ok(fresh_artifacts)
}

/// Synchronize a host client's sequence state with the saved room and live relay cursor under lock.
pub async fn sync_room_tx_state_at(
    rooms_dir: &Path,
    active_file: &Path,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
    reserve_tx: bool,
    reserve_generation: bool,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Result<Option<u64>> {
    let (reserved_generation, flushed_artifacts) = {
        let lock = RoomStateFileLock::for_room(rooms_dir, room_id).await?;
        let Some(mut saved) =
            load_saved_tunnel_room_from_paths(rooms_dir, active_file, Some(room_id))
                .filter(|s| s.room_id == room_id)
        else {
            bail!("saved state for room '{room_id}' disappeared");
        };
        let flushed = flush_buffered_d2h_to_shared_inbox_locked(&lock, rooms_dir, room_id, client)?;
        let live_floor = client.observed_device_cursor_seq().saturating_add(1).max(1);
        let effective_next = saved
            .session_state
            .next_tx_seq
            .max(client.next_tx_seq())
            .max(live_floor);
        let mut merged = saved.session_state.clone();
        merged.next_tx_seq = effective_next;
        client.restore_state(&merged)?;

        let mut exported = client.export_state();
        exported.next_tx_seq = exported.next_tx_seq.max(effective_next);
        exported.after_d2h_relay_seq = exported
            .after_d2h_relay_seq
            .max(saved.session_state.after_d2h_relay_seq);
        (exported.rx_highest_seq, exported.rx_bitmap) = ReplayWindow::merge_parts_pair(
            exported.rx_highest_seq,
            exported.rx_bitmap,
            saved.session_state.rx_highest_seq,
            saved.session_state.rx_bitmap,
        );
        let mut reserved_generation = None;
        if reserve_tx {
            exported.next_tx_seq = effective_next
                .checked_add(1)
                .ok_or_else(|| anyhow!("tunnel tx_seq counter exhausted"))?;
            if reserve_generation {
                let g = saved
                    .last_generation
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("tunnel patch generation exhausted"))?;
                saved.last_generation = g;
                reserved_generation = Some(g);
            }
        }
        saved.session_state = exported;
        persist_tunnel_room_state(rooms_dir, active_file, &saved)?;
        (reserved_generation, flushed)
    };
    if let Some(ingest) = on_artifacts
        && !flushed_artifacts.is_empty()
    {
        ingest(rooms_dir, active_file, room_id, flushed_artifacts);
    }
    Ok(reserved_generation)
}

pub async fn sync_attached_tunnel_room_state_at(
    rooms_dir: &Path,
    active_file: &Path,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
    reserve_next: bool,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Result<Option<u64>> {
    sync_room_tx_state_at(
        rooms_dir,
        active_file,
        room_id,
        client,
        reserve_next,
        reserve_next,
        on_artifacts,
    )
    .await
}

/// Record where `xcloom preview --live` saves this room's device artifacts, so
/// `xcloom tunnel wait --for pin|trace` finds `events.jsonl` from the room id alone.
pub async fn record_room_artifacts_dir(
    paths: &TunnelStatePaths,
    room_id: &str,
    artifacts_dir: &Path,
) -> Result<()> {
    let abs = std::path::absolute(artifacts_dir)
        .with_context(|| format!("resolving {}", artifacts_dir.display()))?;
    let _lock = RoomStateFileLock::for_room(&paths.rooms_dir, room_id).await?;
    let mut saved =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(room_id))
            .filter(|s| s.room_id == room_id)
            .ok_or_else(|| anyhow!("no saved state for room '{room_id}'"))?;
    if saved.artifacts_dir.as_deref() == Some(abs.as_path()) {
        return Ok(());
    }
    saved.artifacts_dir = Some(abs);
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &saved)
}

/// Acquire [`RoomStateFileLock`] for `room_id`, drain queued inbox artifacts plus a non-blocking
/// (`wait_ms=0`) relay poll, park any unmatched `ack_seq` replies into `<safe_rid>.inbox.jsonl`,
/// persist `after_d2h_relay_seq` + OR-merged `rx_bitmap`, and return the drained payloads.
pub async fn drain_room_artifact_payloads_via_shared_inbox(
    paths: &TunnelStatePaths,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
) -> Result<Vec<(u64, Vec<u8>)>> {
    let mut to_ingest: Vec<(u64, Vec<u8>)> = Vec::new();
    let _lock = RoomStateFileLock::for_room(&paths.rooms_dir, room_id).await?;
    let Some(mut saved) =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(room_id))
            .filter(|s| s.room_id == room_id)
    else {
        bail!("saved state for room '{room_id}' disappeared");
    };
    let _ = client.restore_state(&saved.session_state);

    let inbox_path = shared_inbox_file_path(&paths.rooms_dir, room_id);
    let mut entries = load_shared_inbox_entries(&inbox_path)?;
    let mut inbox_dirty = false;

    let mut kept = Vec::with_capacity(entries.len());
    for entry in entries.drain(..) {
        if entry.entry_kind == "artifact" || entry.entry_kind == "other" {
            inbox_dirty = true;
            if let Ok(bytes) = BASE64_STD.decode(&entry.payload_b64) {
                to_ingest.push((entry.env_seq, bytes));
            }
        } else {
            kept.push(entry);
        }
    }
    entries = kept;

    let mut drained = client.take_buffered_d2h_payloads();
    if let Ok(polled) = client.poll_and_open_device_payloads(0).await {
        drained.extend(polled);
    }
    let drained_any = !drained.is_empty();
    for (env_seq, raw) in drained {
        let (kind, ack_seq) = classify_d2h_payload(&raw);
        if kind == "ack" {
            push_inbox_dedup(&mut entries, "ack", env_seq, ack_seq, &raw);
            inbox_dirty = true;
        } else if !to_ingest.iter().any(|(s, _)| *s == env_seq) {
            to_ingest.push((env_seq, raw));
        }
    }

    if inbox_dirty {
        save_shared_inbox_entries(&inbox_path, &entries)?;
    }
    if drained_any || inbox_dirty {
        merge_client_state_into_saved(&mut saved, client);
        persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &saved)?;
    }
    Ok(to_ingest)
}

/// Wait for a `d2h` payload whose JSON `ack_seq == expected_ack_seq` using the shared per-room
/// inbox under [`RoomStateFileLock`]. Never holds the room lock across `wait_ms > 0` long-polls;
/// preserves sibling `ack_seq` replies in `<safe_rid>.inbox.jsonl` and hands fresh non-crash
/// artifact payloads to `on_fresh_artifact` outside the lock.
pub async fn wait_for_shared_inbox_ack_payload_raw(
    paths: &TunnelStatePaths,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
    expected_ack_seq: u64,
    timeout: Duration,
    mut on_fresh_artifact: impl FnMut(u64, Vec<u8>),
) -> Result<(u64, Vec<u8>)> {
    let deadline = Instant::now() + timeout.max(Duration::from_millis(50));

    loop {
        let mut matched: Option<(u64, Vec<u8>)> = None;
        let mut fresh_artifacts: Vec<(u64, Vec<u8>)> = Vec::new();
        {
            let _lock = RoomStateFileLock::for_room(&paths.rooms_dir, room_id).await?;
            let Some(mut saved) = load_saved_tunnel_room_from_paths(
                &paths.rooms_dir,
                &paths.active_file,
                Some(room_id),
            )
            .filter(|s| s.room_id == room_id) else {
                bail!("saved state for room '{room_id}' disappeared");
            };
            let _ = client.restore_state(&saved.session_state);

            let inbox_path = shared_inbox_file_path(&paths.rooms_dir, room_id);
            let mut entries = load_shared_inbox_entries(&inbox_path)?;
            let mut inbox_dirty = false;

            if let Some(pos) = entries
                .iter()
                .position(|e| e.ack_seq == Some(expected_ack_seq))
            {
                let taken = entries.remove(pos);
                inbox_dirty = true;
                if let Ok(bytes) = BASE64_STD.decode(&taken.payload_b64) {
                    matched = Some((taken.env_seq, bytes));
                }
            }

            // Unconditionally drain any `d2h` payloads already buffered in RAM (e.g. from
            // `wait_for_pair`) into the shared inbox BEFORE returning or persisting
            // `after_d2h_relay_seq`, even when `matched` was already found in `entries` (SM4-P1-2).
            let mut drained = client.take_buffered_d2h_payloads();
            if matched.is_none() {
                let polled = client.poll_and_open_device_payloads(0).await?;
                drained.extend(polled);
            }
            let drained_any = !drained.is_empty();
            for (env_seq, raw) in drained {
                let (kind, ack_seq) = classify_d2h_payload(&raw);
                if ack_seq == Some(expected_ack_seq) && matched.is_none() {
                    matched = Some((env_seq, raw));
                } else if kind == "artifact" {
                    push_inbox_dedup(&mut entries, "artifact", env_seq, None, &raw);
                    inbox_dirty = true;
                    fresh_artifacts.push((env_seq, raw));
                } else {
                    push_inbox_dedup(&mut entries, kind, env_seq, ack_seq, &raw);
                    inbox_dirty = true;
                }
            }

            if inbox_dirty {
                save_shared_inbox_entries(&inbox_path, &entries)?;
            }
            if drained_any || inbox_dirty {
                merge_client_state_into_saved(&mut saved, client);
                persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &saved)?;
            }
        }

        for (seq, bytes) in fresh_artifacts {
            // Crash reports stay parked in `<safe_rid>.inbox.jsonl` for the live session's
            // `drain_inbox()` so they are ingested once with full `CrashContext`.
            if is_crash_report_payload(&bytes) {
                continue;
            }
            on_fresh_artifact(seq, bytes);
        }
        if let Some(found) = matched {
            return Ok(found);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            let relay_seq = client.relay_seq_for_tx_seq(expected_ack_seq);
            let state = match client.poll_room_status_once().await {
                Ok(snap) => describe_device_delivery_state(&snap, relay_seq),
                Err(e) => format!("relay status unavailable: {e:#}"),
            };
            return Err(anyhow::Error::new(AckTimeout(format!(
                "no device receipt (ack_seq={expected_ack_seq}) within {:.1}s in room {room_id}: {state}",
                timeout.as_secs_f64()
            ))));
        }
        let peek_ms = u64::try_from(rem.as_millis()).unwrap_or(150).clamp(1, 150);
        let peek_t0 = Instant::now();
        let snap = client.peek_host_poll_wait(peek_ms).await?;
        // Avoid CPU spin if a relay ignores wait_ms while returning empty items.
        if snap.items.is_empty() && peek_t0.elapsed() < Duration::from_millis(5) {
            let backoff = rem.min(Duration::from_millis(10));
            tokio::time::sleep(backoff).await;
        }
    }
}

pub async fn wait_for_shared_inbox_device_ack(
    paths: &TunnelStatePaths,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
    expected_seq: u64,
    timeout: Duration,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Result<TunnelDeviceAck> {
    let (_, plain) = wait_for_shared_inbox_ack_payload_raw(
        paths,
        room_id,
        client,
        expected_seq,
        timeout,
        |seq, bytes| {
            if let Some(ingest) = on_artifacts {
                ingest(
                    &paths.rooms_dir,
                    &paths.active_file,
                    room_id,
                    vec![(seq, bytes)],
                );
            }
        },
    )
    .await?;
    let ack: TunnelDeviceAck = serde_json::from_slice(&plain).context("decoding device receipt")?;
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
    Ok(ack)
}

pub async fn wait_for_shared_inbox_json_reply(
    paths: &TunnelStatePaths,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
    expected_seq: u64,
    expected_kind: &str,
    timeout: Duration,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Result<Value> {
    let (_, plain) = wait_for_shared_inbox_ack_payload_raw(
        paths,
        room_id,
        client,
        expected_seq,
        timeout,
        |seq, bytes| {
            if let Some(ingest) = on_artifacts {
                ingest(
                    &paths.rooms_dir,
                    &paths.active_file,
                    room_id,
                    vec![(seq, bytes)],
                );
            }
        },
    )
    .await?;
    let val: Value = serde_json::from_slice(&plain).context("decoding device JSON reply")?;
    if val.get("ok").and_then(Value::as_bool) != Some(true) {
        let err_code = val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("device_command_failed");
        let detail = val
            .get("detail")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match detail {
            Some(d) => {
                bail!("device rejected '{expected_kind}' (seq={expected_seq}): {err_code}: {d}")
            }
            None => bail!("device rejected '{expected_kind}' (seq={expected_seq}): {err_code}"),
        }
    }
    if let Some(kind) = val
        .get("kind")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && kind != expected_kind
    {
        bail!(
            "device replied to '{expected_kind}' (seq={expected_seq}) with unexpected kind '{kind}'"
        );
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_entry(kind: &str, env_seq: u64, payload: &[u8]) -> SharedD2hInboxEntry {
        SharedD2hInboxEntry {
            entry_kind: kind.to_string(),
            env_seq,
            ack_seq: (kind == "ack").then_some(env_seq),
            payload_b64: BASE64_STD.encode(payload),
            received_at_unix: 1_700_000_000 + env_seq,
        }
    }

    #[test]
    fn shared_inbox_byte_budget_evicts_oldest_non_crash_first_and_never_exceeds_cap() {
        let crash_payload = br#"{"kind":"crash_report","id":"c1"}"#;
        let big_pin_a = vec![b'A'; 400];
        let big_pin_b = vec![b'B'; 400];
        let ack_c = br#"{"ack_seq":3,"ok":true}"#;

        let entries = vec![
            mk_entry("artifact", 1, &big_pin_a),
            mk_entry("artifact", 2, crash_payload),
            mk_entry("artifact", 3, &big_pin_b),
            mk_entry("ack", 4, ack_c),
        ];

        // Budget fits only crash_report (seq 2) + ack_c (seq 4): both non-crash pins (seq 1 and
        // seq 3) must be evicted while crash_report survives. Plain FIFO would evict seq 2 as well
        // and leave only `[4]`.
        let crash_len = serde_json::to_string(&entries[1]).unwrap().len() + 1;
        let ack_len = serde_json::to_string(&entries[3]).unwrap().len() + 1;
        let budget = crash_len + ack_len;

        let serialized = serialize_shared_inbox_within_budget(&entries, 256, budget).unwrap();
        assert!(
            serialized.len() <= budget,
            "len={} budget={budget}",
            serialized.len()
        );
        let parsed: Vec<SharedD2hInboxEntry> = serialized
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let seqs: Vec<u64> = parsed.iter().map(|e| e.env_seq).collect();
        assert_eq!(
            seqs,
            vec![2, 4],
            "non-crash entries (seq 1, 3) must be evicted ahead of crash report (seq 2)"
        );

        // When every entry is a crash report, fall back to FIFO eviction of the oldest crash.
        let crashes = vec![
            mk_entry("artifact", 10, br#"{"kind":"crash_report","id":"c1"}"#),
            mk_entry("artifact", 11, br#"{"kind":"crash_report","id":"c2"}"#),
            mk_entry("artifact", 12, br#"{"kind":"crash_report","id":"c3"}"#),
        ];
        let crash_budget = serde_json::to_string(&crashes[1]).unwrap().len()
            + 1
            + serde_json::to_string(&crashes[2]).unwrap().len()
            + 1;
        let crash_serialized =
            serialize_shared_inbox_within_budget(&crashes, 256, crash_budget).unwrap();
        assert!(crash_serialized.len() <= crash_budget);
        let crash_seqs: Vec<u64> = crash_serialized
            .lines()
            .map(|l| {
                serde_json::from_str::<SharedD2hInboxEntry>(l)
                    .unwrap()
                    .env_seq
            })
            .collect();
        assert_eq!(
            crash_seqs,
            vec![11, 12],
            "all-crash inbox must fall back to FIFO eviction"
        );
    }

    #[test]
    fn load_shared_inbox_propagates_oversized_and_symlink_errors_instead_of_returning_empty() {
        let td = tempfile::tempdir().unwrap();
        let missing = td.path().join("missing.inbox.jsonl");
        assert!(load_shared_inbox_entries(&missing).unwrap().is_empty());

        let oversized = td.path().join("oversized.inbox.jsonl");
        let e = mk_entry("artifact", 1, &vec![b'X'; 512]);
        save_shared_inbox_entries(&oversized, &[e]).unwrap();
        // Reading with a tighter limit must return Err (never Ok(vec![]) that would trigger silent overwrite).
        let err = load_shared_inbox_entries_with_limit(&oversized, 128).unwrap_err();
        assert!(
            format!("{err:#}").contains("oversized"),
            "expected size-limit error, got: {err:#}"
        );

        // Corrupt JSON / non-UTF-8 inbox files must also return Err instead of silently wiping.
        let corrupt = td.path().join("corrupt.inbox.jsonl");
        std::fs::write(&corrupt, b"{not valid json\n").unwrap();
        let corrupt_err = load_shared_inbox_entries(&corrupt).unwrap_err();
        assert!(
            format!("{corrupt_err:#}").contains("corrupt shared tunnel inbox"),
            "expected corrupt error, got: {corrupt_err:#}"
        );

        let bad_utf8 = td.path().join("bad-utf8.inbox.jsonl");
        std::fs::write(&bad_utf8, [0xff, 0xfe, 0xfd]).unwrap();
        let utf8_err = load_shared_inbox_entries(&bad_utf8).unwrap_err();
        assert!(
            format!("{utf8_err:#}").contains("invalid UTF-8"),
            "expected utf8 error, got: {utf8_err:#}"
        );

        #[cfg(unix)]
        {
            let link = td.path().join("link.inbox.jsonl");
            std::os::unix::fs::symlink(&oversized, &link).unwrap();
            let err = load_shared_inbox_entries(&link).unwrap_err();
            assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        }
    }
}
