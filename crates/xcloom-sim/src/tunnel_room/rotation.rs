//! Room rotation and room loss on the host (R-5).
//!
//! A relay room has a lifetime (the Cloudflare Worker ends every room after a fixed time). Before
//! a host push seals anything, [`rotate_room_if_due`] moves the paired device to a new room over
//! the current authenticated channel when the relay reports that the room ends soon, and saves
//! the new room in place of the old one, so the next `xcloom` process attaches to the new room
//! with its sequence state. Clients built from saved rooms turn the client's own automatic
//! rotation off ([`saved_room_client`]): a rotation inside a push would happen after the sequence
//! and generation were reserved for the old room. Once the relay answers `edge_room_gone`, the
//! saved room is useless; [`on_room_gone`] removes it and says how to pair again.

use super::inbox::{flush_buffered_d2h_to_shared_inbox_locked, ArtifactIngestHook};
use super::lock::RoomStateFileLock;
use super::pairing::persistent_scalar_for_host_pubkey;
use super::relay_auth::resolve_relay_edge_create_token;
use super::state::{
    find_latest_saved_room_for_relay, forget_stopped_local_room, host_keypair_from_hex,
    load_saved_tunnel_room_from_paths, persist_tunnel_room_state, read_saved_room_file,
    write_private_json_atomic_fsync, SavedTunnelRoomState, TunnelStatePaths,
};
use crate::tunnel_client::{
    EdgeRoomGone, PreparedRoomRotation, RoomRotation, DEFAULT_DEVICE_ACK_TIMEOUT,
    ROOM_ROTATE_PAIR_TIMEOUT,
};
use crate::{EdgeTunnelHostClient, EdgeTunnelPairPayload};
use anyhow::{anyhow, Result};
use std::time::Duration;
use xcloom_core::edge_tunnel::{
    constant_time_eq_bytes, fingerprints_match, tunnel_key_fingerprint, ReplayWindow,
    TrustedDeviceLookup, TrustedDeviceRegistry, TunnelSessionStateSnapshot,
};

/// Error code of a push to a room the relay no longer has.
pub const ROOM_GONE_ERROR_CODE: &str = "XCLOOM-TUNNEL-ROOM-GONE";
/// Maximum device poll age (ms) considered actively connected for automatic R-5 room continuity.
const CONTINUITY_ACTIVE_POLL_MAX_AGE_MS: u64 = 60_000;
/// Short timeout waiting for an actively connected device to acknowledge R-5 room continuity.
const CONTINUITY_ROTATE_TIMEOUT: Duration = Duration::from_secs(5);

/// Inputs for attempting R-5 room continuity on a fixed `--relay-url`.
pub(crate) struct ContinuityRelayRequest<'a> {
    pub(crate) paths: &'a TunnelStatePaths,
    pub(crate) device_relay_url: &'a str,
    pub(crate) host_api_base: &'a str,
    pub(crate) create_room_token: Option<&'a str>,
    pub(crate) host_scalar: &'a [u8; 32],
    pub(crate) host_pubkey_b64: &'a str,
}

/// A host client for a saved room: rotation only through [`rotate_room_if_due`], and new rooms
/// handed to the device on the device's relay URL.
/// `create_room_token` is the saved local hub token; without one the client keeps the
/// `XCLOOM_EDGE_CREATE_TOKEN` environment default.
pub fn saved_room_client(
    device_relay_url: &str,
    create_room_token: Option<&str>,
) -> Result<EdgeTunnelHostClient> {
    let client = EdgeTunnelHostClient::new()?
        .with_auto_rotate(false)
        .with_device_relay_url(Some(device_relay_url.to_string()));
    let resolved_token = resolve_relay_edge_create_token(create_room_token, device_relay_url);
    Ok(match resolved_token {
        Some(token) => client.with_create_room_token(Some(token)),
        None => client,
    })
}

/// Merge disk + client + live relay `device_cursor_seq + 1` under the room lock, advance `client`
/// to `effective_next`, persist `<rm_new>.json` + `pending_successor_room_id` if provided, and
/// atomically persist `effective_next + 1` BEFORE sealing `rotate_room`.
fn reserve_tx_seq_before_rotate_locked(
    lock: &RoomStateFileLock,
    paths: &TunnelStatePaths,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
    pending_successor: Option<&PreparedRoomRotation>,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Result<u64> {
    lock.assert_room(room_id);
    let mut saved =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(room_id))
            .filter(|s| s.room_id == room_id)
            .ok_or_else(|| {
                anyhow!("saved state for room '{room_id}' disappeared before rotation")
            })?;
    if let Some(prep) = pending_successor {
        let p = &prep.pair_payload;
        let pending_next = SavedTunnelRoomState {
            relay_url: p.relay_url.clone(),
            host_relay_url: saved.host_relay_url.clone(),
            room_id: p.room_id.clone(),
            room_token: p.room_token.clone(),
            host_pubkey_x963_b64: p.host_pubkey_x963_b64.clone(),
            host_secret_hex: hex::encode(prep.host_secret_scalar),
            pair_secret: p.pair_secret.clone(),
            approved_device_fingerprint: saved.approved_device_fingerprint.clone(),
            last_generation: saved.last_generation,
            local_hub: saved.local_hub,
            create_room_token: saved.create_room_token.clone(),
            pending_successor_room_id: None,
            rotated_from_room_id: Some(room_id.to_string()),
            session_state: TunnelSessionStateSnapshot::default(),
            artifacts_dir: saved.artifacts_dir.clone(),
            baseline_uuid: saved.baseline_uuid.clone(),
            bundle_id: saved.bundle_id.clone(),
            device_udid: saved.device_udid.clone(),
        };
        persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &pending_next)?;
        saved.pending_successor_room_id = Some(p.room_id.clone());
    }
    let live_floor = client.observed_device_cursor_seq().saturating_add(1).max(1);
    let effective_next = saved
        .session_state
        .next_tx_seq
        .max(client.next_tx_seq())
        .max(live_floor);
    let mut merged = saved.session_state.clone();
    merged.next_tx_seq = effective_next;
    client.restore_state(&merged)?;

    let flushed_artifacts =
        flush_buffered_d2h_to_shared_inbox_locked(lock, &paths.rooms_dir, room_id, client)?;
    let reserved = effective_next
        .checked_add(1)
        .ok_or_else(|| anyhow!("tunnel tx_seq counter exhausted"))?;
    let mut exported = client.export_state();
    exported.next_tx_seq = reserved;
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
    saved.session_state = exported;
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &saved)?;
    if let Some(ingest) = on_artifacts
        && !flushed_artifacts.is_empty()
    {
        ingest(
            &paths.rooms_dir,
            &paths.active_file,
            room_id,
            flushed_artifacts,
        );
    }
    Ok(reserved)
}

fn persist_failed_rotate_reservation_locked(
    lock: &RoomStateFileLock,
    paths: &TunnelStatePaths,
    room_id: &str,
    client: &EdgeTunnelHostClient,
    reserved: u64,
    clear_pending_successor: bool,
) {
    lock.assert_room(room_id);
    if let Some(mut saved) =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(room_id))
            .filter(|s| s.room_id == room_id)
    {
        let mut exported = client.export_state();
        exported.next_tx_seq = exported.next_tx_seq.max(reserved);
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
        saved.session_state = exported;
        if clear_pending_successor && let Some(stale_succ) = saved.pending_successor_room_id.take()
        {
            forget_stopped_local_room(paths, &stale_succ);
        }
        let _ = persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &saved);
    }
}

/// If `old_room_id` recorded a `pending_successor_room_id` before an earlier rotation attempt,
/// probe the relay once (`wait_ms=0`): if the device already paired that successor (and is not
/// revoked), adopt it immediately and return `Ok(Some(rotation))` so split-brain never happens.
async fn try_recover_pending_successor_locked(
    lock: &RoomStateFileLock,
    paths: &TunnelStatePaths,
    old_room_id: &str,
    client: &mut EdgeTunnelHostClient,
) -> Result<Option<RoomRotation>> {
    lock.assert_room(old_room_id);
    let Some(mut old_saved) =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(old_room_id))
            .filter(|s| s.room_id == old_room_id)
    else {
        return Ok(None);
    };
    let Some(succ_id) = old_saved.pending_successor_room_id.clone() else {
        return Ok(None);
    };
    let Some(succ_saved) =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&succ_id))
            .filter(|s| s.room_id == succ_id)
    else {
        old_saved.pending_successor_room_id = None;
        let _ = persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &old_saved);
        return Ok(None);
    };
    let Some(succ_secret) = succ_saved
        .pair_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let Ok(scalar_vec) = hex::decode(succ_saved.host_secret_hex.trim()) else {
        return Ok(None);
    };
    let Ok(host_secret_scalar): std::result::Result<[u8; 32], _> = scalar_vec.try_into() else {
        return Ok(None);
    };
    let Ok(host_kp) = host_keypair_from_hex(&succ_saved.host_secret_hex) else {
        return Ok(None);
    };
    let persistent_scalar =
        persistent_scalar_for_host_pubkey(paths, &succ_saved.host_pubkey_x963_b64);
    let mut candidate = saved_room_client(
        &succ_saved.relay_url,
        succ_saved.create_room_token.as_deref(),
    )?
    .with_persistent_host_scalar(persistent_scalar)
    .with_ack_timeout(client.ack_timeout())
    .with_restored_state(&succ_saved.session_state)?;
    candidate.attach_existing_room(
        succ_saved.host_relay(),
        &succ_saved.room_id,
        &succ_saved.room_token,
        host_kp,
        Some(succ_secret),
    )?;
    match candidate.try_pair_once().await {
        Ok(Some(dev_pub)) => {
            if let Ok(reg) = TrustedDeviceRegistry::load_or_default(&paths.trusted_devices_file())
                && reg.is_pubkey_revoked(&dev_pub).unwrap_or(false)
            {
                return Ok(None);
            }
            if let Some(expected_dev) = client.device_pubkey_x963_b64()
                && !constant_time_eq_bytes(
                    expected_dev.trim().as_bytes(),
                    dev_pub.trim().as_bytes(),
                )
            {
                return Ok(None);
            }
            let pair_payload = EdgeTunnelPairPayload::new(
                &succ_saved.relay_url,
                &succ_saved.room_id,
                &succ_saved.room_token,
                &succ_saved.host_pubkey_x963_b64,
                succ_secret,
            );
            let rotation = RoomRotation {
                old_room_id: old_room_id.to_string(),
                pair_payload,
                host_secret_scalar,
            };
            *client = candidate;
            save_rotated_room(paths, old_room_id, &rotation, client)?;
            Ok(Some(rotation))
        }
        Ok(None) => Ok(None),
        Err(err) if err.downcast_ref::<EdgeRoomGone>().is_some() => {
            old_saved.pending_successor_room_id = None;
            let _ = persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &old_saved);
            forget_stopped_local_room(paths, &succ_id);
            Ok(None)
        }
        Err(_) => Ok(None),
    }
}

/// Before sealing anything for `room_id`: recover any already-paired pending successor room, or
/// when the room ends within the rotation margin, acquire the room's advisory lock, persist the
/// successor before sending `rotate_room`, and save it in place of the old one.
pub async fn rotate_room_if_due(
    paths: &TunnelStatePaths,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Result<Option<RoomRotation>> {
    let has_pending =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(room_id))
            .filter(|s| s.room_id == room_id)
            .is_some_and(|s| s.pending_successor_room_id.is_some());
    if !client.room_rotation_due() && !has_pending {
        return Ok(None);
    }
    let lock = RoomStateFileLock::for_room(&paths.rooms_dir, room_id).await?;
    rotate_room_if_due_locked(&lock, paths, room_id, client, on_artifacts).await
}

/// [`rotate_room_if_due`] when the caller already holds [`RoomStateFileLock`] for `room_id`.
pub(crate) async fn rotate_room_if_due_locked(
    lock: &RoomStateFileLock,
    paths: &TunnelStatePaths,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Result<Option<RoomRotation>> {
    lock.assert_room(room_id);
    if let Some(recovered) =
        try_recover_pending_successor_locked(lock, paths, room_id, client).await?
    {
        return Ok(Some(recovered));
    }
    if !client.room_rotation_due() {
        return Ok(None);
    }
    if let Some(dev_pub) = client.device_pubkey_x963_b64()
        && let Ok(reg) = TrustedDeviceRegistry::load_or_default(&paths.trusted_devices_file())
        && reg.is_pubkey_revoked(dev_pub).unwrap_or(false)
    {
        return Ok(None);
    }
    let prepared = match client.prepare_room_rotation().await {
        Ok(p) => p,
        Err(err) if err.downcast_ref::<EdgeRoomGone>().is_some() => {
            return Err(on_room_gone(paths, err))
        }
        Err(err) => {
            eprintln!(
                "xcloom: warning: relay room {room_id} ends soon and could not prepare successor room ({err:#}); using it while it lasts"
            );
            return Ok(None);
        }
    };
    let reserved = reserve_tx_seq_before_rotate_locked(
        lock,
        paths,
        room_id,
        client,
        Some(&prepared),
        on_artifacts,
    )?;
    match client
        .complete_room_rotation(prepared, ROOM_ROTATE_PAIR_TIMEOUT)
        .await
    {
        Ok(rotation) => {
            save_rotated_room(paths, room_id, &rotation, client)?;
            Ok(Some(rotation))
        }
        Err(err) => {
            if let Some(recovered) =
                try_recover_pending_successor_locked(lock, paths, room_id, client).await?
            {
                return Ok(Some(recovered));
            }
            if err.downcast_ref::<EdgeRoomGone>().is_some() {
                return Err(on_room_gone(paths, err));
            }
            let msg = format!("{err:#}");
            let explicitly_rejected = msg.contains("device rejected payload seq")
                || msg.contains("answered rotate_room with");
            persist_failed_rotate_reservation_locked(
                lock,
                paths,
                room_id,
                client,
                reserved,
                explicitly_rejected,
            );
            eprintln!(
                "xcloom: warning: relay room {room_id} ends soon and could not be moved to a new room ({err:#}); using it while it lasts"
            );
            Ok(None)
        }
    }
}

/// Save the room `client` now works on after a rotation away from `old_room_id`, and forget the
/// old room. Never unlinks `active-tunnel.json` before atomically overwriting it, and never
/// re-inserts a revoked device fingerprint into `trusted-devices.json`.
pub fn save_rotated_room(
    paths: &TunnelStatePaths,
    old_room_id: &str,
    rotation: &RoomRotation,
    client: &EdgeTunnelHostClient,
) -> Result<()> {
    let old =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(old_room_id))
            .filter(|s| s.room_id == old_room_id)
            .ok_or_else(|| {
                anyhow!("saved state for room '{old_room_id}' disappeared during rotation")
            })?;
    let payload = &rotation.pair_payload;
    let reg = TrustedDeviceRegistry::load_or_default(&paths.trusted_devices_file()).ok();
    let approved = client
        .device_pubkey_x963_b64()
        .map(tunnel_key_fingerprint)
        .transpose()?
        .filter(|fp| !reg.as_ref().is_some_and(|r| r.is_revoked(fp)));
    let next = SavedTunnelRoomState {
        relay_url: payload.relay_url.clone(),
        host_relay_url: old.host_relay_url.clone(),
        room_id: payload.room_id.clone(),
        room_token: payload.room_token.clone(),
        host_pubkey_x963_b64: payload.host_pubkey_x963_b64.clone(),
        host_secret_hex: hex::encode(rotation.host_secret_scalar),
        pair_secret: payload.pair_secret.clone(),
        approved_device_fingerprint: approved.clone(),
        last_generation: old.last_generation,
        local_hub: old.local_hub,
        create_room_token: old.create_room_token.clone(),
        pending_successor_room_id: None,
        rotated_from_room_id: Some(old_room_id.to_string()),
        session_state: client.export_state(),
        artifacts_dir: old.artifacts_dir.clone(),
        baseline_uuid: old.baseline_uuid.clone(),
        bundle_id: old.bundle_id.clone(),
        device_udid: old.device_udid.clone(),
    };
    let was_active =
        read_saved_room_file(&paths.active_file).is_some_and(|a| a.room_id == old_room_id);
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &next)?;
    if let (Some(fp), Some(dev_pub)) = (&approved, client.device_pubkey_x963_b64()) {
        let host_fp = tunnel_key_fingerprint(&payload.host_pubkey_x963_b64).ok();
        let _ = TrustedDeviceRegistry::record_approved_if_not_revoked_at(
            &paths.trusted_devices_file(),
            fp,
            Some(dev_pub),
            host_fp.as_deref(),
        );
    }
    // Atomically overwrite active-tunnel.json BEFORE forgetting old_room_id so active-tunnel.json
    // is never unlinked (SM4-P0-2).
    if was_active {
        write_private_json_atomic_fsync(&paths.active_file, &next)?;
    }
    forget_stopped_local_room(paths, old_room_id);
    Ok(())
}

/// Active room transferred seamlessly via R-5 `rotate_room` on a fixed `--relay-url` so a
/// previously paired Mac+iPhone pair stays connected without scanning a new pairing link.
pub struct ContinuedRelayRoom {
    pub old_room_id: String,
    pub room_id: String,
    pub room_token: String,
    pub pair_secret: String,
    pub host_pubkey_x963_b64: String,
    pub device_fingerprint: String,
    pub client: EdgeTunnelHostClient,
}

/// Recover an already-paired `pending_successor_room_id` for fixed-relay continuity BEFORE
/// bailing on `rm_old`'s `EdgeRoomGone` or stale `device_last_poll_age_ms` (SM4-P1-4).
/// Verifies the device on `rm_new` is actively polling, NOT revoked, and approved/trusted.
/// Caller MUST hold [`RoomStateFileLock`] for `old_saved.room_id`.
async fn try_recover_pending_successor_for_continuity_locked(
    lock: &RoomStateFileLock,
    req: &ContinuityRelayRequest<'_>,
    old_saved: &SavedTunnelRoomState,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Option<ContinuedRelayRoom> {
    lock.assert_room(&old_saved.room_id);
    let paths = req.paths;
    let succ_id = old_saved.pending_successor_room_id.as_deref()?;
    let succ_saved =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(succ_id))
            .filter(|s| s.room_id == succ_id);
    let Some(succ_saved) = succ_saved else {
        let mut cleared = old_saved.clone();
        cleared.pending_successor_room_id = None;
        let _ = persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &cleared);
        return None;
    };
    let succ_secret = succ_saved
        .pair_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let scalar_vec = hex::decode(succ_saved.host_secret_hex.trim()).ok()?;
    let host_secret_scalar: [u8; 32] = scalar_vec.try_into().ok()?;
    let host_kp = host_keypair_from_hex(&succ_saved.host_secret_hex).ok()?;
    let mut candidate = saved_room_client(req.device_relay_url, req.create_room_token)
        .ok()?
        .with_persistent_host_scalar(Some(*req.host_scalar))
        .with_ack_timeout(Some(CONTINUITY_ROTATE_TIMEOUT))
        .with_restored_state(&succ_saved.session_state)
        .ok()?;
    let candidate_host_api = succ_saved
        .host_relay_url
        .as_deref()
        .unwrap_or(req.host_api_base);
    candidate
        .attach_existing_room(
            candidate_host_api,
            &succ_saved.room_id,
            &succ_saved.room_token,
            host_kp,
            Some(succ_secret),
        )
        .ok()?;
    let succ_snap = match candidate.poll_room_status_once().await {
        Ok(s) => s,
        Err(err) => {
            if err.downcast_ref::<EdgeRoomGone>().is_some() {
                let mut cleared = old_saved.clone();
                cleared.pending_successor_room_id = None;
                let _ = persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &cleared);
                forget_stopped_local_room(paths, succ_id);
            }
            return None;
        }
    };
    if !succ_snap.paired {
        return None;
    }
    if succ_snap
        .device_last_poll_age_ms
        .is_none_or(|age| age > CONTINUITY_ACTIVE_POLL_MAX_AGE_MS)
    {
        return None;
    }
    let dev_pub = candidate.try_pair_once().await.ok().flatten()?;
    let device_fp = tunnel_key_fingerprint(&dev_pub).ok()?;
    let host_fp = tunnel_key_fingerprint(req.host_pubkey_b64).ok();
    let reg = TrustedDeviceRegistry::load_or_default(&paths.trusted_devices_file()).ok();
    if reg.as_ref().is_some_and(|r| r.is_revoked(&device_fp)) {
        return None;
    }
    let is_approved_on_room = old_saved
        .approved_device_fingerprint
        .as_deref()
        .or(succ_saved.approved_device_fingerprint.as_deref())
        .is_some_and(|a| fingerprints_match(a, &device_fp));
    let is_trusted = reg
        .as_ref()
        .and_then(|r| r.lookup_device(&dev_pub, host_fp.as_deref()).ok())
        .is_some_and(|m| matches!(m, TrustedDeviceLookup::Trusted { .. }));
    if !is_approved_on_room && !is_trusted {
        return None;
    }
    let pair_payload = EdgeTunnelPairPayload::new(
        &succ_saved.relay_url,
        &succ_saved.room_id,
        &succ_saved.room_token,
        &succ_saved.host_pubkey_x963_b64,
        succ_secret,
    );
    let rotation = RoomRotation {
        old_room_id: old_saved.room_id.clone(),
        pair_payload,
        host_secret_scalar,
    };
    let flushed_artifacts = flush_buffered_d2h_to_shared_inbox_locked(
        lock,
        &paths.rooms_dir,
        &succ_saved.room_id,
        &mut candidate,
    )
    .unwrap_or_default();
    if save_rotated_room(paths, &old_saved.room_id, &rotation, &candidate).is_err() {
        return None;
    }
    if let Some(ingest) = on_artifacts
        && !flushed_artifacts.is_empty()
    {
        ingest(
            &paths.rooms_dir,
            &paths.active_file,
            &succ_saved.room_id,
            flushed_artifacts,
        );
    }
    if let Some(new_saved) = load_saved_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        Some(&rotation.pair_payload.room_id),
    ) {
        let _ = write_private_json_atomic_fsync(&paths.active_file, &new_saved);
    }
    let next_secret = rotation.pair_payload.pair_secret.clone()?;
    let client = candidate.with_ack_timeout(Some(DEFAULT_DEVICE_ACK_TIMEOUT));
    Some(ContinuedRelayRoom {
        old_room_id: old_saved.room_id.clone(),
        room_id: rotation.pair_payload.room_id,
        room_token: rotation.pair_payload.room_token,
        pair_secret: next_secret,
        host_pubkey_x963_b64: rotation.pair_payload.host_pubkey_x963_b64,
        device_fingerprint: device_fp,
        client,
    })
}

/// Attempt to continue a previously paired, approved/trusted room on a fixed `--relay-url`
/// (such as `https://relay.xcloom.dev`) by handing the device a fresh room over the existing
/// authenticated E2EE channel via R-5 `rotate_room`.
pub(crate) async fn try_continue_relay_room_via_rotation(
    req: &ContinuityRelayRequest<'_>,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Option<ContinuedRelayRoom> {
    let paths = req.paths;
    let candidate =
        find_latest_saved_room_for_relay(paths, req.device_relay_url, req.host_pubkey_b64)?;
    let old_room_id = candidate.room_id.clone();
    let lock = RoomStateFileLock::for_room(&paths.rooms_dir, &old_room_id)
        .await
        .ok()?;
    let saved =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&old_room_id))
            .filter(|s| s.room_id == old_room_id)?;
    // If a prior rotation already persisted a pending successor and the device moved there,
    // adopt it BEFORE polling `rm_old` (which may have gone 410 or have a stale poll age).
    if saved.pending_successor_room_id.is_some()
        && let Some(recovered) =
            try_recover_pending_successor_for_continuity_locked(&lock, req, &saved, on_artifacts)
                .await
    {
        return Some(recovered);
    }
    let pair_secret = saved
        .pair_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let host_kp = host_keypair_from_hex(&saved.host_secret_hex).ok()?;

    let mut client = saved_room_client(req.device_relay_url, req.create_room_token)
        .ok()?
        .with_persistent_host_scalar(Some(*req.host_scalar))
        .with_ack_timeout(Some(CONTINUITY_ROTATE_TIMEOUT))
        .with_restored_state(&saved.session_state)
        .ok()?;
    client
        .attach_existing_room(
            req.host_api_base,
            &old_room_id,
            &saved.room_token,
            host_kp,
            Some(&pair_secret),
        )
        .ok()?;

    let snap = match client.poll_room_status_once().await {
        Ok(s) => s,
        Err(err) => {
            let _ = on_room_gone(paths, err);
            return None;
        }
    };
    if !snap.paired {
        return None;
    }
    if snap
        .device_last_poll_age_ms
        .is_none_or(|age| age > CONTINUITY_ACTIVE_POLL_MAX_AGE_MS)
    {
        return None;
    }
    let device_pub = snap
        .device_pubkey_x963_b64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let device_fp = tunnel_key_fingerprint(device_pub).ok()?;
    let host_fp = tunnel_key_fingerprint(req.host_pubkey_b64).ok();
    let reg = TrustedDeviceRegistry::load_or_default(&paths.trusted_devices_file()).ok();
    if reg.as_ref().is_some_and(|r| r.is_revoked(&device_fp)) {
        return None;
    }
    let is_approved_on_room = saved
        .approved_device_fingerprint
        .as_deref()
        .is_some_and(|a| fingerprints_match(a, &device_fp));
    let is_trusted = reg
        .as_ref()
        .and_then(|r| r.lookup_device(device_pub, host_fp.as_deref()).ok())
        .is_some_and(|m| matches!(m, TrustedDeviceLookup::Trusted { .. }));
    if !is_approved_on_room && !is_trusted {
        return None;
    }

    // Complete authenticated ECDH + pair_secret_hmac verification on the existing room.
    client.wait_for_pair(Duration::from_secs(2)).await.ok()?;

    // If a prior rotation already paired a pending successor, adopt it without creating a 3rd room.
    if let Ok(Some(recovered)) =
        try_recover_pending_successor_locked(&lock, paths, &old_room_id, &mut client).await
    {
        if let Some(new_saved) = load_saved_tunnel_room_from_paths(
            &paths.rooms_dir,
            &paths.active_file,
            Some(&recovered.pair_payload.room_id),
        ) {
            let _ = write_private_json_atomic_fsync(&paths.active_file, &new_saved);
        }
        let next_secret = recovered.pair_payload.pair_secret.clone()?;
        let client = client.with_ack_timeout(Some(DEFAULT_DEVICE_ACK_TIMEOUT));
        return Some(ContinuedRelayRoom {
            old_room_id,
            room_id: recovered.pair_payload.room_id.clone(),
            room_token: recovered.pair_payload.room_token.clone(),
            pair_secret: next_secret,
            host_pubkey_x963_b64: recovered.pair_payload.host_pubkey_x963_b64.clone(),
            device_fingerprint: device_fp,
            client,
        });
    }

    let prepared = client.prepare_room_rotation().await.ok()?;
    // Persist `<rm_new>.json` + `pending_successor_room_id` + reserved `next_tx_seq` BEFORE sealing.
    let reserved = reserve_tx_seq_before_rotate_locked(
        &lock,
        paths,
        &old_room_id,
        &mut client,
        Some(&prepared),
        on_artifacts,
    )
    .ok()?;

    let rotated = match client
        .complete_room_rotation(prepared, CONTINUITY_ROTATE_TIMEOUT)
        .await
    {
        Ok(rotation) => {
            if save_rotated_room(paths, &old_room_id, &rotation, &client).is_err() {
                return None;
            }
            Some(rotation)
        }
        Err(err) => {
            if let Ok(Some(recovered)) =
                try_recover_pending_successor_locked(&lock, paths, &old_room_id, &mut client).await
            {
                Some(recovered)
            } else {
                if err.downcast_ref::<EdgeRoomGone>().is_some() {
                    let _ = on_room_gone(paths, err);
                } else {
                    let msg = format!("{err:#}");
                    let rejected = msg.contains("device rejected payload seq")
                        || msg.contains("answered rotate_room with");
                    persist_failed_rotate_reservation_locked(
                        &lock,
                        paths,
                        &old_room_id,
                        &client,
                        reserved,
                        rejected,
                    );
                }
                None
            }
        }
    }?;
    if let Some(new_saved) = load_saved_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        Some(&rotated.pair_payload.room_id),
    ) {
        let _ = write_private_json_atomic_fsync(&paths.active_file, &new_saved);
    }
    let next_secret = rotated.pair_payload.pair_secret.clone()?;
    let client = client.with_ack_timeout(Some(DEFAULT_DEVICE_ACK_TIMEOUT));
    Some(ContinuedRelayRoom {
        old_room_id,
        room_id: rotated.pair_payload.room_id.clone(),
        room_token: rotated.pair_payload.room_token.clone(),
        pair_secret: next_secret,
        host_pubkey_x963_b64: rotated.pair_payload.host_pubkey_x963_b64.clone(),
        device_fingerprint: device_fp,
        client,
    })
}

/// For an `edge_room_gone` error: forget the saved room (it can never carry traffic again) and
/// explain how to pair again. Other errors pass through.
pub fn on_room_gone(paths: &TunnelStatePaths, err: anyhow::Error) -> anyhow::Error {
    let Some(gone) = err.downcast_ref::<EdgeRoomGone>().cloned() else {
        return err;
    };
    forget_stopped_local_room(paths, &gone.room_id);
    err.context(format!(
        "{ROOM_GONE_ERROR_CODE}: relay room {} expired or was evicted, and its saved state on this host was removed. Run `xcloom tunnel start` (or restart `xcloom dev`) and pair the app again with the new link",
        gone.room_id
    ))
}

#[cfg(test)]
#[path = "rotation_tests.rs"]
pub(crate) mod tests;
