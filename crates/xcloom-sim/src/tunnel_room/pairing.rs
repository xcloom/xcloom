//! Out-of-band pairing handout and explicit approval of the first paired device.
//!
//! The pairing link (`xcloom://edge-pair?...`) carries the room token and pair secret, so it is
//! shown only on this host's terminal (text and QR) and written to private `0600` files next to
//! the room state. JSON and MCP results name those files instead of carrying the secrets.
//!
//! A device that pairs with a room is only sent code after its public key fingerprint has been
//! approved: on a TTY prompt, with `--accept-device <fingerprint>` (`accept_device` over MCP), or
//! with `xcloom tunnel approve`. The approved key is saved with the room, and a different key
//! paired with the same room later is refused.

use super::lock::RoomStateFileLock;
use super::state::{
    load_saved_tunnel_room_from_paths, persist_tunnel_room_state, read_saved_room_file,
    sanitize_room_file_stem, write_private_json_atomic_fsync, TunnelStatePaths,
};
use crate::tunnel_client::generate_recoverable_host_keypair;
use crate::EdgeTunnelPairPayload;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use xcloom_core::edge_tunnel::{
    constant_time_eq_bytes, fingerprints_match, tunnel_key_fingerprint, zeroize_bytes,
    HostTunnelIdentity, TrustedDeviceLookup, TrustedDeviceRegistry, TunnelKeyPair,
};
use xcloom_core::fs_safe::write_private_bytes_atomic;

/// Launch environment keys that carry secrets and are never printed in JSON output.
pub const SECRET_ENV_KEYS: [&str; 2] = ["XCLOOM_ROOM_TOKEN", "XCLOOM_PAIR_SECRET"];

/// Private files holding the pairing material for one room.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PairingHandout {
    /// The `xcloom://edge-pair?...` link (one line).
    pub pair_link_file: PathBuf,
    /// The same link as a QR code (SVG).
    pub pair_qr_svg_file: PathBuf,
    /// The same link as a crisp high-contrast PNG QR code.
    pub pair_qr_png_file: PathBuf,
    /// `KEY=VALUE` lines of the full launch environment, including the secrets.
    pub device_env_file: PathBuf,
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    write_private_bytes_atomic(path, bytes, "pairing handout file")
}

pub(crate) fn handout_paths(rooms_dir: &Path, safe_room_stem: &str) -> PairingHandout {
    PairingHandout {
        pair_link_file: rooms_dir.join(format!("{safe_room_stem}.pair")),
        pair_qr_svg_file: rooms_dir.join(format!("{safe_room_stem}.pair.svg")),
        pair_qr_png_file: rooms_dir.join(format!("{safe_room_stem}.pair.png")),
        device_env_file: rooms_dir.join(format!("{safe_room_stem}.pair.env")),
    }
}

/// Write the pairing link, its QR codes (SVG + PNG), and the launch environment to private files.
pub fn write_pairing_handout(
    rooms_dir: &Path,
    safe_room_stem: &str,
    pair: &EdgeTunnelPairPayload,
) -> Result<PairingHandout> {
    let paths = handout_paths(rooms_dir, safe_room_stem);
    write_private_file(
        &paths.pair_link_file,
        format!("{}\n", pair.pair_url).as_bytes(),
    )?;
    let qr =
        xcloom_core::qr::encode_qr_matrix(pair.pair_url.as_bytes(), xcloom_core::qr::QrEcLevel::M)?;
    write_private_file(
        &paths.pair_qr_svg_file,
        xcloom_core::qr::render_qr_svg(&qr, 4).as_bytes(),
    )?;
    let qr_png = xcloom_core::qr::render_qr_png(&qr, 4, 8)?;
    write_private_file(&paths.pair_qr_png_file, &qr_png)?;
    let mut env = String::new();
    for (k, v) in pair.device_env_vars(true) {
        env.push_str(&format!("{k}={v}\n"));
    }
    write_private_file(&paths.device_env_file, env.as_bytes())?;
    Ok(paths)
}

/// Remove a room's handout files (the room is gone).
pub(crate) fn remove_pairing_handout(rooms_dir: &Path, safe_room_stem: &str) {
    let p = handout_paths(rooms_dir, safe_room_stem);
    for f in [
        p.pair_link_file,
        p.pair_qr_svg_file,
        p.pair_qr_png_file,
        p.device_env_file,
    ] {
        let _ = std::fs::remove_file(f);
    }
}

/// Launch environment without the secret values (safe for JSON output and logs).
pub fn public_device_env(pair: &EdgeTunnelPairPayload) -> BTreeMap<String, String> {
    pair.device_env_vars(true)
        .into_iter()
        .filter(|(k, _)| !SECRET_ENV_KEYS.contains(&k.as_str()))
        .collect()
}

/// How a paired device was approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceApproval {
    /// The room already holds this device's key from an earlier approval.
    Saved,
    /// `--accept-device` / `accept_device` matched the device fingerprint.
    Flag,
    /// This Mac's trusted paired-device registry matched the device for this host key.
    Trusted,
    /// A person confirmed the fingerprint on this host's terminal.
    Prompt,
}

/// Whether a line typed at an approval prompt approves the device (`y` or `yes`, any case).
pub fn is_yes_answer(line: &str) -> bool {
    let t = line.trim();
    t.eq_ignore_ascii_case("y") || t.eq_ignore_ascii_case("yes")
}

/// What the live session does after a device approval check or a typed answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalPromptStep {
    /// Nothing to print or do.
    Silent,
    /// First sighting of an unapproved device: print the `xcloom tunnel approve` hint, and the
    /// `[y/N]` question when `ask` is true.
    Announce { fingerprint: String, ask: bool },
    /// The person typed `y` for the announced device.
    Approve { fingerprint: String },
    /// The person typed anything else for the announced device.
    Decline { fingerprint: String },
}

/// Pure state of the live-session device approval prompt. One device is asked about at a time;
/// an answer applies only to the device that was announced, so a stray line typed before any
/// device paired approves nothing, and a declined device is not asked about again.
#[derive(Debug, Default)]
pub struct PendingApprovalPrompt {
    announced: Option<String>,
    decision: Option<(String, bool)>,
    declined: std::collections::BTreeSet<String>,
}

impl PendingApprovalPrompt {
    /// The approval check needs a person's confirmation for `fingerprint`.
    pub fn device_unapproved(
        &mut self,
        fingerprint: &str,
        interactive: bool,
    ) -> ApprovalPromptStep {
        if self.declined.contains(fingerprint) || self.announced.as_deref() == Some(fingerprint) {
            return ApprovalPromptStep::Silent;
        }
        self.announced = Some(fingerprint.to_string());
        self.decision = None;
        ApprovalPromptStep::Announce {
            fingerprint: fingerprint.to_string(),
            ask: interactive,
        }
    }

    /// The device was approved (here or by `xcloom tunnel approve`); any open question is moot.
    pub fn device_approved(&mut self) {
        self.announced = None;
        self.decision = None;
    }

    /// A line typed on the terminal.
    pub fn answer(&mut self, line: &str) -> ApprovalPromptStep {
        let Some(fingerprint) = self.announced.take() else {
            return ApprovalPromptStep::Silent;
        };
        if is_yes_answer(line) {
            self.decision = Some((fingerprint.clone(), true));
            ApprovalPromptStep::Approve { fingerprint }
        } else {
            self.declined.insert(fingerprint.clone());
            self.decision = Some((fingerprint.clone(), false));
            ApprovalPromptStep::Decline { fingerprint }
        }
    }

    /// The person's decision for `fingerprint`, in the shape the approval function's `confirm`
    /// callback returns: `None` while nobody has answered for this device.
    pub fn confirm(&self, fingerprint: &str) -> Option<bool> {
        match &self.decision {
            Some((fp, approved)) if fingerprints_match(fp, fingerprint) => Some(*approved),
            _ => None,
        }
    }

    /// Whether a question is open (announced to an interactive terminal, not answered yet).
    pub fn awaiting_answer(&self) -> bool {
        self.announced.is_some()
    }
}

/// Normalize a user-supplied device fingerprint to the canonical `AB12 CD34 EF56 7890` form.
pub fn normalize_fingerprint(raw: &str) -> Result<String> {
    let hex: String = raw
        .chars()
        .filter(|c| !matches!(c, ' ' | ':' | '-'))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex.len() != 16 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("device fingerprint must be 16 hex digits (for example `AB12 CD34 EF56 7890`), got '{raw}'");
    }
    Ok(hex
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" "))
}

/// Decide whether code may be sent to `device_pub_b64`, consulting revocation tombstones FIRST,
/// then per-room saved approval, explicit `--accept-device`, this Mac's `trusted-devices.json`,
/// and TTY prompt.
pub(crate) fn approve_paired_device_with_trust(
    room_id: &str,
    device_pub_b64: &str,
    saved_fingerprint: Option<&str>,
    accept: Option<&str>,
    is_trusted: bool,
    is_revoked: bool,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<(DeviceApproval, String)> {
    let fp = tunnel_key_fingerprint(device_pub_b64)
        .context("relay returned an invalid device public key")?;
    if is_revoked {
        if let Some(given) = accept.map(str::trim).filter(|s| !s.is_empty()) {
            if fingerprints_match(&fp, given) {
                return Ok((DeviceApproval::Flag, fp));
            }
            bail!(
                "XCLOOM-TUNNEL-DEVICE-MISMATCH: the device paired with room {room_id} has fingerprint {fp}, not {given}; refusing to send code"
            );
        }
        bail!(
            "XCLOOM-TUNNEL-DEVICE-UNCONFIRMED: device {fp} was revoked on this host; refusing to send code to room {room_id}. Pass `--accept-device '{fp}'` or run `xcloom tunnel approve --room-id {room_id} --device '{fp}'` to explicitly re-approve it"
        );
    }
    if let Some(saved) = saved_fingerprint.map(str::trim).filter(|s| !s.is_empty()) {
        if fingerprints_match(saved, &fp) {
            return Ok((DeviceApproval::Saved, fp));
        }
        bail!(
            "XCLOOM-TUNNEL-DEVICE-CHANGED: room {room_id} is now paired with device {fp}, but device {saved} was approved for it; refusing to send code. Start a new room (`xcloom tunnel start`) to pair another device"
        );
    }
    if let Some(given) = accept.map(str::trim).filter(|s| !s.is_empty()) {
        if fingerprints_match(&fp, given) {
            return Ok((DeviceApproval::Flag, fp));
        }
        bail!(
            "XCLOOM-TUNNEL-DEVICE-MISMATCH: the device paired with room {room_id} has fingerprint {fp}, not {given}; refusing to send code"
        );
    }
    if is_trusted {
        return Ok((DeviceApproval::Trusted, fp));
    }
    match confirm(room_id, &fp) {
        Some(true) => Ok((DeviceApproval::Prompt, fp)),
        Some(false) => bail!("device {fp} was not approved for room {room_id}; nothing was sent"),
        None => bail!(
            "XCLOOM-TUNNEL-DEVICE-UNCONFIRMED: device {fp} paired with room {room_id} but has not been approved. Compare it with the fingerprint shown in the app, then pass `--accept-device '{fp}'` (MCP: `accept_device`) or run `xcloom tunnel approve --room-id {room_id} --device '{fp}'`"
        ),
    }
}

/// Resolved host keypair for a tunnel room (either this Mac's persistent identity or a one-off
/// ephemeral keypair). The raw scalar is zeroized on drop.
pub struct ResolvedHostKey {
    scalar: [u8; 32],
    pub keypair: TunnelKeyPair,
    pub is_persistent: bool,
}

impl ResolvedHostKey {
    pub fn scalar_bytes(&self) -> &[u8; 32] {
        &self.scalar
    }

    pub fn persistent_scalar(&self) -> Option<[u8; 32]> {
        self.is_persistent.then_some(self.scalar)
    }
}

impl fmt::Debug for ResolvedHostKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedHostKey")
            .field("scalar", &"[REDACTED]")
            .field("pubkey_x963_b64", &self.keypair.public_key_x963_b64())
            .field("is_persistent", &self.is_persistent)
            .finish()
    }
}

impl Drop for ResolvedHostKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scalar);
    }
}

/// Load this Mac's persistent P-256 host identity (creating it with `0600` perms on first run),
/// or generate a fresh one-off keypair when `ephemeral == true`.
pub fn resolve_host_keypair(paths: &TunnelStatePaths, ephemeral: bool) -> Result<ResolvedHostKey> {
    if ephemeral {
        let (scalar, keypair) = generate_recoverable_host_keypair();
        return Ok(ResolvedHostKey {
            scalar,
            keypair,
            is_persistent: false,
        });
    }
    let identity = HostTunnelIdentity::load_or_create_at(&paths.host_identity_file())?;
    Ok(ResolvedHostKey {
        scalar: *identity.scalar_bytes(),
        keypair: identity.keypair(),
        is_persistent: true,
    })
}

/// Return this Mac's persistent host scalar if `room_host_pubkey_b64` matches the persisted host
/// identity, so R-5 room rotation preserves the Mac's stable identity fingerprint.
pub fn persistent_scalar_for_host_pubkey(
    paths: &TunnelStatePaths,
    room_host_pubkey_b64: &str,
) -> Option<[u8; 32]> {
    let identity = HostTunnelIdentity::load_existing_at(&paths.host_identity_file())
        .ok()
        .flatten()?;
    if constant_time_eq_bytes(
        identity.pubkey_x963_b64().as_bytes(),
        room_host_pubkey_b64.trim().as_bytes(),
    ) {
        Some(*identity.scalar_bytes())
    } else {
        None
    }
}

/// Check room approval, `--accept-device`, this Mac's `trusted-devices.json`, and TTY prompt,
/// persisting newly approved devices into `trusted-devices.json` (`0600`).
pub(crate) fn approve_device_with_registry(
    paths: &TunnelStatePaths,
    room_id: &str,
    room_host_pubkey_b64: &str,
    device_pub_b64: &str,
    saved_fingerprint: Option<&str>,
    accept: Option<&str>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<(DeviceApproval, String)> {
    let host_fp = tunnel_key_fingerprint(room_host_pubkey_b64).ok();
    let trusted_path = paths.trusted_devices_file();
    let registry = TrustedDeviceRegistry::load_or_default(&trusted_path)?;
    let is_revoked = registry.is_pubkey_revoked(device_pub_b64)?;
    let (is_trusted, needs_pubkey_pin) =
        match registry.lookup_device(device_pub_b64, host_fp.as_deref())? {
            TrustedDeviceLookup::Trusted {
                needs_pubkey_pin, ..
            } => (true, needs_pubkey_pin),
            TrustedDeviceLookup::NotTrusted => (false, false),
        };
    let (approval, fp) = approve_paired_device_with_trust(
        room_id,
        device_pub_b64,
        saved_fingerprint,
        accept,
        is_trusted,
        is_revoked,
        confirm,
    )?;
    match approval {
        DeviceApproval::Trusted => {
            eprintln!("xcloom: auto-approved trusted device {fp}");
            if needs_pubkey_pin {
                let _ = TrustedDeviceRegistry::record_approved_at(
                    &trusted_path,
                    &fp,
                    Some(device_pub_b64),
                    host_fp.as_deref(),
                );
            }
        }
        DeviceApproval::Flag | DeviceApproval::Prompt => {
            TrustedDeviceRegistry::record_approved_at(
                &trusted_path,
                &fp,
                Some(device_pub_b64),
                host_fp.as_deref(),
            )?;
        }
        DeviceApproval::Saved => {}
    }
    Ok((approval, fp))
}

/// Approve `device_pub_b64` for `room_id` under [`RoomStateFileLock`] and persist the approved
/// device fingerprint to the room state when newly approved.
pub async fn approve_room_device(
    paths: &TunnelStatePaths,
    room_id: &str,
    device_pub_b64: &str,
    accept: Option<&str>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<String> {
    let _lock = RoomStateFileLock::for_room(&paths.rooms_dir, room_id).await?;
    let Some(mut saved) =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(room_id))
            .filter(|s| s.room_id == room_id)
    else {
        bail!("saved state for room '{room_id}' disappeared");
    };
    let (approval, fp) = approve_device_with_registry(
        paths,
        room_id,
        &saved.host_pubkey_x963_b64,
        device_pub_b64,
        saved.approved_device_fingerprint.as_deref(),
        accept,
        confirm,
    )?;
    if approval != DeviceApproval::Saved {
        saved.approved_device_fingerprint = Some(fp.clone());
        persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &saved)?;
    }
    Ok(fp)
}

/// Clear `approved_device_fingerprint` matching `canonical_fp` across every saved room file (in
/// sorted `room_id` order, acquiring and dropping ONE `RoomStateFileLock` at a time) and
/// `active-tunnel.json`.
fn clear_revoked_device_from_saved_rooms(
    paths: &TunnelStatePaths,
    canonical_fp: &str,
) -> Result<usize> {
    let mut room_ids = std::collections::BTreeSet::<String>::new();
    if let Ok(entries) = std::fs::read_dir(&paths.rooms_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Some(st) = read_saved_room_file(&p)
                && !st.room_id.trim().is_empty()
            {
                room_ids.insert(st.room_id);
            }
        }
    }
    if let Some(st) = read_saved_room_file(&paths.active_file)
        && !st.room_id.trim().is_empty()
    {
        room_ids.insert(st.room_id);
    }

    let mut cleared = 0usize;
    for room_id in room_ids {
        let _lock = RoomStateFileLock::for_room_blocking(&paths.rooms_dir, &room_id)?;
        let safe = sanitize_room_file_stem(&room_id);
        let room_file = paths.rooms_dir.join(format!("{safe}.json"));
        let mut updated_room = false;
        if let Some(mut st) = read_saved_room_file(&room_file)
            && st
                .approved_device_fingerprint
                .as_deref()
                .is_some_and(|a| fingerprints_match(a, canonical_fp))
        {
            st.approved_device_fingerprint = None;
            persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &st)?;
            cleared += 1;
            updated_room = true;
        }
        if !updated_room
            && let Some(mut active) = read_saved_room_file(&paths.active_file)
            && active.room_id == room_id
            && active
                .approved_device_fingerprint
                .as_deref()
                .is_some_and(|a| fingerprints_match(a, canonical_fp))
        {
            active.approved_device_fingerprint = None;
            write_private_json_atomic_fsync(&paths.active_file, &active)?;
            cleared += 1;
        }
    }
    Ok(cleared)
}

/// List or revoke devices stored in this Mac's `trusted-devices.json`.
pub fn execute_tunnel_devices(revoke: Option<&str>, paths: &TunnelStatePaths) -> Result<Value> {
    let trusted_path = paths.trusted_devices_file();
    let host_fp = HostTunnelIdentity::load_existing_at(&paths.host_identity_file())
        .ok()
        .flatten()
        .map(|id| id.fingerprint().to_string());
    if let Some(raw_fp) = revoke.map(str::trim).filter(|s| !s.is_empty()) {
        let canonical = normalize_fingerprint(raw_fp)?;
        let removed_count = TrustedDeviceRegistry::revoke_at(&trusted_path, &canonical)?;
        let cleared_rooms = clear_revoked_device_from_saved_rooms(paths, &canonical)?;
        let reg = TrustedDeviceRegistry::load_or_default(&trusted_path)?;
        return Ok(json!({
            "ok": true,
            "revoked": canonical,
            "removed_count": removed_count,
            "cleared_rooms": cleared_rooms,
            "host_fingerprint": host_fp,
            "trusted_devices_file": trusted_path,
            "devices": reg.devices,
            "revoked_fingerprints": reg.revoked_fingerprints,
        }));
    }
    let reg = TrustedDeviceRegistry::load_or_default(&trusted_path)?;
    Ok(json!({
        "ok": true,
        "host_fingerprint": host_fp,
        "trusted_devices_file": trusted_path,
        "devices": reg.devices,
        "revoked_fingerprints": reg.revoked_fingerprints,
    }))
}

#[cfg(test)]
#[path = "pairing_prompt_tests.rs"]
mod prompt_tests;
