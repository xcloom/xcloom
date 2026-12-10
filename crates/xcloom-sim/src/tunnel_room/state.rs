//! Persistent tunnel room state, atomic `0600` fsync storage, option structs, and RAII cleanup
//! guards for ephemeral local-hub rooms.

use super::pairing::remove_pairing_handout;
use super::wait::{StatusWaitPolling, DEFAULT_STATUS_WAIT_TIMEOUT_SECS};
use crate::tunnel_client::DEFAULT_DEVICE_ACK_TIMEOUT;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use xcloom_core::config::env_var_compat;
use xcloom_core::edge_tunnel::{
    normalize_relay_base_url, resolve_default_host_identity_path,
    resolve_default_trusted_devices_path, TunnelKeyPair, TunnelSessionStateSnapshot,
};
use xcloom_core::fs_safe::{
    read_bounded_regular_bytes, write_private_json_atomic_fsync as core_write_private_json,
    BoundedReadError,
};

/// Maximum size read for one saved tunnel room JSON file (4 MiB).
const MAX_SAVED_ROOM_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Attempts for reading a saved room file when a concurrent atomic rename races mid-read.
const MAX_SAVED_ROOM_READ_ATTEMPTS: usize = 3;

fn redacted_opt(opt: &Option<String>) -> Option<&'static str> {
    opt.as_ref().map(|_| "[REDACTED]")
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelStartOptions {
    pub relay_url: Option<String>,
    pub cloudflare: bool,
    pub port: u16,
    pub pair_secret: Option<String>,
    pub once: bool,
    pub ephemeral_host_key: bool,
}

impl fmt::Debug for TunnelStartOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelStartOptions")
            .field("relay_url", &self.relay_url)
            .field("cloudflare", &self.cloudflare)
            .field("port", &self.port)
            .field("pair_secret", &redacted_opt(&self.pair_secret))
            .field("once", &self.once)
            .field("ephemeral_host_key", &self.ephemeral_host_key)
            .finish()
    }
}

fn default_status_wait_timeout_secs() -> u64 {
    DEFAULT_STATUS_WAIT_TIMEOUT_SECS
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelStatusOptions {
    pub relay_url: Option<String>,
    pub room_id: Option<String>,
    pub room_token: Option<String>,
    #[serde(alias = "wait_pair")]
    pub wait: bool,
    #[serde(default = "default_status_wait_timeout_secs", alias = "timeout")]
    pub timeout_secs: u64,
    pub wait_seq: Option<u64>,
    /// Not a CLI flag or MCP field: always the default outside tests.
    #[serde(skip)]
    pub poll: StatusWaitPolling,
}

impl fmt::Debug for TunnelStatusOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelStatusOptions")
            .field("relay_url", &self.relay_url)
            .field("room_id", &self.room_id)
            .field("room_token", &redacted_opt(&self.room_token))
            .field("wait", &self.wait)
            .field("timeout_secs", &self.timeout_secs)
            .field("wait_seq", &self.wait_seq)
            .field("poll", &self.poll)
            .finish()
    }
}

impl Default for TunnelStatusOptions {
    fn default() -> Self {
        Self {
            relay_url: None,
            room_id: None,
            room_token: None,
            wait: false,
            timeout_secs: default_status_wait_timeout_secs(),
            wait_seq: None,
            poll: StatusWaitPolling::default(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelPushOptions {
    #[serde(alias = "dylib")]
    pub dylib_path: PathBuf,
    pub relay_url: Option<String>,
    pub room_id: Option<String>,
    pub room_token: Option<String>,
    pub pair_secret: Option<String>,
    pub host_secret_hex: Option<String>,
    pub generation: Option<u64>,
    pub accept_device: Option<String>,
    pub dry_run: bool,
    pub no_wait_ack: bool,
    pub ack_timeout_secs: u64,
}

impl fmt::Debug for TunnelPushOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelPushOptions")
            .field("dylib_path", &self.dylib_path)
            .field("relay_url", &self.relay_url)
            .field("room_id", &self.room_id)
            .field("room_token", &redacted_opt(&self.room_token))
            .field("pair_secret", &redacted_opt(&self.pair_secret))
            .field("host_secret_hex", &redacted_opt(&self.host_secret_hex))
            .field("generation", &self.generation)
            .field("accept_device", &self.accept_device)
            .field("dry_run", &self.dry_run)
            .field("no_wait_ack", &self.no_wait_ack)
            .field("ack_timeout_secs", &self.ack_timeout_secs)
            .finish()
    }
}

impl Default for TunnelPushOptions {
    fn default() -> Self {
        Self {
            dylib_path: PathBuf::new(),
            relay_url: None,
            room_id: None,
            room_token: None,
            pair_secret: None,
            host_secret_hex: None,
            generation: None,
            accept_device: None,
            dry_run: false,
            no_wait_ack: false,
            ack_timeout_secs: DEFAULT_DEVICE_ACK_TIMEOUT.as_secs(),
        }
    }
}

impl TunnelPushOptions {
    pub fn ack_timeout(&self) -> Option<Duration> {
        (!self.no_wait_ack).then(|| Duration::from_secs(self.ack_timeout_secs.max(1)))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelApproveOptions {
    pub room_id: Option<String>,
    #[serde(alias = "fingerprint", alias = "accept_device")]
    pub device: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelStopOptions {
    pub room_id: Option<String>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelStatePaths {
    pub rooms_dir: PathBuf,
    pub active_file: PathBuf,
}

impl TunnelStatePaths {
    pub fn home() -> Self {
        Self {
            rooms_dir: tunnel_state_dir(),
            active_file: active_tunnel_state_path(),
        }
    }

    pub fn under(base: &Path) -> Self {
        Self {
            rooms_dir: base.join("rooms"),
            active_file: base.join("active-room.json"),
        }
    }

    fn resolve_home_or_under(
        &self,
        local_name: &str,
        home_resolver: fn(Option<&str>, Option<&str>, &Path) -> PathBuf,
    ) -> PathBuf {
        if self.active_file == active_tunnel_state_path() {
            let cfg_dir = std::env::var("XCLOOM_CONFIG_DIR").ok();
            let local_dir = xcloom_core::cache_root::local_cache_override()
                .map(|p| p.to_string_lossy().into_owned());
            return home_resolver(
                cfg_dir.as_deref(),
                local_dir.as_deref(),
                &xcloom_core::cache_root::home_state_dir(),
            );
        }
        self.active_file
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.rooms_dir.clone())
            .join(local_name)
    }

    pub fn host_identity_file(&self) -> PathBuf {
        self.resolve_home_or_under(
            "tunnel-host-identity.json",
            resolve_default_host_identity_path,
        )
    }

    pub fn trusted_devices_file(&self) -> PathBuf {
        self.resolve_home_or_under("trusted-devices.json", resolve_default_trusted_devices_path)
    }
}

pub fn opt_trim(v: Option<&str>) -> Option<String> {
    v.map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

pub(crate) fn env_trim(primary: &str, legacy: &str) -> Option<String> {
    env_var_compat(primary, legacy).and_then(|s| opt_trim(Some(&s)))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SavedTunnelRoomState {
    pub relay_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_relay_url: Option<String>,
    pub room_id: String,
    pub room_token: String,
    pub host_pubkey_x963_b64: String,
    pub host_secret_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_device_fingerprint: Option<String>,
    #[serde(default)]
    pub last_generation: u64,
    #[serde(default)]
    pub local_hub: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_room_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_successor_room_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_from_room_id: Option<String>,
    #[serde(default)]
    pub session_state: TunnelSessionStateSnapshot,
    /// Where `xcloom preview --live` persists device artifacts and `events.jsonl` for this room.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts_dir: Option<PathBuf>,
    /// `LC_UUID` of the build a `preview --live` room serves (`room_reuse`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_uuid: Option<String>,
    /// `.dev` bundle ID of the build a `preview --live` room serves; `None` in rooms saved
    /// before it was recorded, which are never reused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    /// `--device-udid` the `preview --live` room was recorded for, when one was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_udid: Option<String>,
}

impl fmt::Debug for SavedTunnelRoomState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SavedTunnelRoomState")
            .field("relay_url", &self.relay_url)
            .field("host_relay_url", &self.host_relay_url)
            .field("room_id", &self.room_id)
            .field("room_token", &"[REDACTED]")
            .field("host_pubkey_x963_b64", &self.host_pubkey_x963_b64)
            .field("host_secret_hex", &"[REDACTED]")
            .field("pair_secret", &redacted_opt(&self.pair_secret))
            .field(
                "approved_device_fingerprint",
                &self.approved_device_fingerprint,
            )
            .field("last_generation", &self.last_generation)
            .field("local_hub", &self.local_hub)
            .field("create_room_token", &redacted_opt(&self.create_room_token))
            .field("pending_successor_room_id", &self.pending_successor_room_id)
            .field("rotated_from_room_id", &self.rotated_from_room_id)
            .field("session_state", &self.session_state)
            .field("artifacts_dir", &self.artifacts_dir)
            .field("baseline_uuid", &self.baseline_uuid)
            .field("bundle_id", &self.bundle_id)
            .field("device_udid", &self.device_udid)
            .finish()
    }
}

impl SavedTunnelRoomState {
    pub fn host_relay(&self) -> &str {
        self.host_relay_url.as_deref().unwrap_or(&self.relay_url)
    }
}

pub(crate) fn tunnel_state_dir() -> PathBuf {
    xcloom_core::cache_root::home_state_dir().join("tunnel-rooms")
}

pub(crate) fn active_tunnel_state_path() -> PathBuf {
    xcloom_core::cache_root::home_state_dir().join("active-tunnel.json")
}

pub fn sanitize_room_file_stem(room_id: &str) -> String {
    room_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect()
}

pub(crate) fn read_saved_room_file(path: &Path) -> Option<SavedTunnelRoomState> {
    for attempt in 0..MAX_SAVED_ROOM_READ_ATTEMPTS {
        match read_bounded_regular_bytes(path, MAX_SAVED_ROOM_FILE_BYTES, None) {
            Ok(raw) => return serde_json::from_slice::<SavedTunnelRoomState>(&raw).ok(),
            Err(BoundedReadError::ChangedDuringRead)
                if attempt + 1 < MAX_SAVED_ROOM_READ_ATTEMPTS =>
            {
                continue;
            }
            Err(_) => return None,
        }
    }
    None
}

pub(crate) fn write_private_json_atomic_fsync(path: &Path, val: &impl Serialize) -> Result<()> {
    core_write_private_json(path, val, "tunnel state file")
}

pub fn load_saved_tunnel_room_from_paths(
    rooms_dir: &Path,
    active_file: &Path,
    room_id_opt: Option<&str>,
) -> Option<SavedTunnelRoomState> {
    if let Some(rid) = room_id_opt.filter(|s| !s.trim().is_empty()) {
        let safe_id = sanitize_room_file_stem(rid);
        if !safe_id.is_empty() {
            let p = rooms_dir.join(format!("{safe_id}.json"));
            if let Some(mut st) = read_saved_room_file(&p) {
                st.session_state.next_tx_seq = st.session_state.next_tx_seq.max(1);
                return Some(st);
            }
        }
    }
    if let Some(mut st) = read_saved_room_file(active_file)
        && room_id_opt.is_none_or(|r| r.trim().is_empty() || r.trim() == st.room_id)
    {
        st.session_state.next_tx_seq = st.session_state.next_tx_seq.max(1);
        return Some(st);
    }
    None
}

pub fn persist_tunnel_room_state(
    rooms_dir: &Path,
    active_file: &Path,
    state: &SavedTunnelRoomState,
) -> Result<()> {
    let safe_id = sanitize_room_file_stem(&state.room_id);
    if safe_id.is_empty() {
        bail!("invalid room_id '{}' for state persistence", state.room_id);
    }
    let room_file = rooms_dir.join(format!("{safe_id}.json"));
    write_private_json_atomic_fsync(&room_file, state)?;
    if let Some(cur_active) = read_saved_room_file(active_file)
        && cur_active.room_id == state.room_id
    {
        write_private_json_atomic_fsync(active_file, state)?;
    }
    Ok(())
}

/// Forget a room whose hub has stopped: its state, pairing files, inbox, and the active-room
/// pointer when it names this room. NEVER unlinks `<safe>.lock` (SM4-P0-2).
pub fn forget_stopped_local_room(paths: &TunnelStatePaths, room_id: &str) {
    let safe = sanitize_room_file_stem(room_id);
    if safe.is_empty() {
        return;
    }
    let _ = fs::remove_file(paths.rooms_dir.join(format!("{safe}.json")));
    let _ = fs::remove_file(paths.rooms_dir.join(format!("{safe}.inbox.jsonl")));
    remove_pairing_handout(&paths.rooms_dir, &safe);
    if read_saved_room_file(&paths.active_file).is_some_and(|s| s.room_id == room_id) {
        let _ = fs::remove_file(&paths.active_file);
    }
}

/// Persist a room created by `xcloom preview` and also update `active_file` so later fixed-relay
/// invocations can discover and continue the room via R-5 `rotate_room`.
pub fn save_host_created_tunnel_room_as_active_at(
    paths: &TunnelStatePaths,
    room: &NewTunnelRoom<'_>,
) -> Result<PathBuf> {
    let saved = room.to_saved()?;
    let safe_id = sanitize_room_file_stem(room.room_id);
    if safe_id.is_empty() {
        bail!("invalid room_id '{}'", room.room_id);
    }
    let room_file = paths.rooms_dir.join(format!("{safe_id}.json"));
    write_private_json_atomic_fsync(&room_file, &saved)?;
    write_private_json_atomic_fsync(&paths.active_file, &saved)?;
    Ok(room_file)
}

/// Find the most recent non-local saved room for `device_relay_url` matching `host_pubkey_b64`.
pub(crate) fn find_latest_saved_room_for_relay(
    paths: &TunnelStatePaths,
    device_relay_url: &str,
    host_pubkey_b64: &str,
) -> Option<SavedTunnelRoomState> {
    let want_relay = normalize_relay_base_url(device_relay_url).ok()?;
    let matches = |s: &SavedTunnelRoomState| -> bool {
        !s.local_hub
            && s.pair_secret
                .as_deref()
                .is_some_and(|sec| !sec.trim().is_empty())
            && normalize_relay_base_url(&s.relay_url).ok().as_deref() == Some(want_relay.as_str())
            && xcloom_core::edge_tunnel::constant_time_eq_bytes(
                s.host_pubkey_x963_b64.trim().as_bytes(),
                host_pubkey_b64.trim().as_bytes(),
            )
    };
    if let Some(mut st) = read_saved_room_file(&paths.active_file)
        && matches(&st)
    {
        st.session_state.next_tx_seq = st.session_state.next_tx_seq.max(1);
        return Some(st);
    }
    let entries = fs::read_dir(&paths.rooms_dir).ok()?;
    let mut candidates: Vec<(SystemTime, SavedTunnelRoomState)> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(mut st) = read_saved_room_file(&p) else {
            continue;
        };
        if matches(&st) {
            st.session_state.next_tx_seq = st.session_state.next_tx_seq.max(1);
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            candidates.push((mtime, st));
        }
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    candidates.into_iter().next().map(|(_, st)| st)
}

/// Saved host-side room material sufficient to re-attach to a room created on this host
/// (`xcloom tunnel start` or `xcloom dev --device tunnel`).
pub struct AttachableTunnelRoom {
    /// URL handed to the device.
    pub relay_url: String,
    /// URL this host uses for the relay (loopback when the hub is local).
    pub host_relay_url: String,
    pub room_id: String,
    pub room_token: String,
    pub host_kp: TunnelKeyPair,
    pub pair_secret: String,
    pub session_state: TunnelSessionStateSnapshot,
    /// Room-create token of a local hub (see `SavedTunnelRoomState::create_room_token`).
    pub create_room_token: Option<String>,
}

/// Load a room previously created on this host so `xcloom dev --device tunnel --room-id <id>` can
/// reuse it (and the app already paired with it). Fails when the host key or pair secret is unknown.
pub fn load_attachable_tunnel_room(room_id: &str) -> Result<AttachableTunnelRoom> {
    load_attachable_tunnel_room_from_paths(
        &tunnel_state_dir(),
        &active_tunnel_state_path(),
        room_id,
    )
}

pub fn load_attachable_tunnel_room_from_paths(
    rooms_dir: &Path,
    active_file: &Path,
    room_id: &str,
) -> Result<AttachableTunnelRoom> {
    let rid = room_id.trim();
    let saved = load_saved_tunnel_room_from_paths(rooms_dir, active_file, Some(rid))
        .filter(|s| s.room_id == rid)
        .ok_or_else(|| {
            anyhow!(
                "room '{rid}' was not created on this host (no saved host key): run `xcloom tunnel start` here first, or omit --room-id to create a new room"
            )
        })?;
    let host_kp =
        host_keypair_from_hex(&saved.host_secret_hex).context("invalid saved host key")?;
    let pair_secret = saved
        .pair_secret
        .clone()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            anyhow!(
                "room '{rid}' has no pair secret (created by an older xcloom): create a new room"
            )
        })?;
    Ok(AttachableTunnelRoom {
        host_relay_url: saved.host_relay().to_string(),
        relay_url: saved.relay_url,
        room_id: saved.room_id,
        room_token: saved.room_token,
        host_kp,
        pair_secret,
        session_state: saved.session_state,
        create_room_token: saved.create_room_token,
    })
}

pub fn host_keypair_from_hex(hex_str: &str) -> Result<TunnelKeyPair> {
    let scalar_vec = hex::decode(hex_str.trim()).context("host key must be hex")?;
    let scalar: [u8; 32] = scalar_vec
        .try_into()
        .map_err(|_| anyhow!("host key must be 32 bytes"))?;
    TunnelKeyPair::from_secret_scalar_bytes(&scalar)
}

/// A room created on this host, to be saved for later re-attach.
pub struct NewTunnelRoom<'a> {
    pub relay_url: &'a str,
    pub host_relay_url: Option<&'a str>,
    pub room_id: &'a str,
    pub room_token: &'a str,
    pub host_scalar: &'a [u8; 32],
    pub pair_secret: &'a str,
    pub local_hub: bool,
    /// Room-create token of the local hub (saved only when `local_hub`).
    pub create_room_token: Option<&'a str>,
}

impl NewTunnelRoom<'_> {
    pub(crate) fn to_saved(&self) -> Result<SavedTunnelRoomState> {
        let host_kp = TunnelKeyPair::from_secret_scalar_bytes(self.host_scalar)?;
        Ok(SavedTunnelRoomState {
            relay_url: self.relay_url.to_string(),
            host_relay_url: self
                .host_relay_url
                .filter(|h| *h != self.relay_url)
                .map(String::from),
            room_id: self.room_id.to_string(),
            room_token: self.room_token.to_string(),
            host_pubkey_x963_b64: host_kp.public_key_x963_b64(),
            host_secret_hex: hex::encode(self.host_scalar),
            pair_secret: Some(self.pair_secret.to_string()),
            approved_device_fingerprint: None,
            last_generation: 0,
            local_hub: self.local_hub,
            create_room_token: self
                .create_room_token
                .filter(|_| self.local_hub)
                .map(String::from),
            pending_successor_room_id: None,
            rotated_from_room_id: None,
            session_state: TunnelSessionStateSnapshot::default(),
            artifacts_dir: None,
            baseline_uuid: None,
            bundle_id: None,
            device_udid: None,
        })
    }
}

/// Persist a room created by `xcloom dev --device tunnel` so a later `--room-id` run can re-attach.
pub fn save_host_created_tunnel_room(room: &NewTunnelRoom<'_>) -> Result<()> {
    save_host_created_tunnel_room_at(&tunnel_state_dir(), room)
}

pub fn save_host_created_tunnel_room_at(rooms_dir: &Path, room: &NewTunnelRoom<'_>) -> Result<()> {
    let saved = room.to_saved()?;
    let safe_id = sanitize_room_file_stem(room.room_id);
    if safe_id.is_empty() {
        bail!("invalid room_id '{}'", room.room_id);
    }
    write_private_json_atomic_fsync(&rooms_dir.join(format!("{safe_id}.json")), &saved)
}

pub fn saved_room_device_relay_url(paths: &TunnelStatePaths, room_id: &str) -> Option<String> {
    load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(room_id))
        .filter(|s| s.room_id == room_id)
        .map(|s| s.relay_url)
}

/// RAII cleanup guard for an ephemeral local-hub or uncommitted relay room: when the session
/// stops without calling [`Self::keep`], remove both the initial and any R-5-rotated room from
/// every tracked [`TunnelStatePaths`] so subsequent commands never target a dead room.
pub struct LocalRoomCleanupGuard {
    paths: Vec<TunnelStatePaths>,
    initial_room_id: String,
    active_room_id: Arc<Mutex<String>>,
}

impl LocalRoomCleanupGuard {
    pub fn new(
        paths: Vec<TunnelStatePaths>,
        initial_room_id: String,
    ) -> (Self, Arc<Mutex<String>>) {
        let active_room_id = Arc::new(Mutex::new(initial_room_id.clone()));
        (
            Self {
                paths,
                initial_room_id,
                active_room_id: active_room_id.clone(),
            },
            active_room_id,
        )
    }

    /// Keep the room's state after all: nothing is forgotten on drop.
    pub fn keep(&mut self) {
        self.initial_room_id.clear();
        if let Ok(mut id) = self.active_room_id.lock() {
            id.clear();
        }
    }
}

impl Drop for LocalRoomCleanupGuard {
    fn drop(&mut self) {
        let current = self
            .active_room_id
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default();
        for p in &self.paths {
            if !current.is_empty() {
                forget_stopped_local_room(p, &current);
            }
            if !self.initial_room_id.is_empty() && self.initial_room_id != current {
                forget_stopped_local_room(p, &self.initial_room_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bearing_tunnel_structs_redact_secrets_in_debug() {
        let start = TunnelStartOptions {
            relay_url: Some("https://relay.example".into()),
            pair_secret: Some("super_secret_pair_1".into()),
            ..Default::default()
        };
        let status = TunnelStatusOptions {
            room_id: Some("rm_dbg".into()),
            room_token: Some("rtk_super_secret_2".into()),
            ..Default::default()
        };
        let push = TunnelPushOptions {
            room_token: Some("rtk_push_secret_3".into()),
            pair_secret: Some("pair_push_secret_4".into()),
            host_secret_hex: Some("deadbeef_host_secret_5".into()),
            ..Default::default()
        };
        let saved = SavedTunnelRoomState {
            relay_url: "https://relay.example".into(),
            host_relay_url: None,
            room_id: "rm_dbg".into(),
            room_token: "rtk_saved_secret_6".into(),
            host_pubkey_x963_b64: "BPublicKey".into(),
            host_secret_hex: "00112233_saved_host_secret_7".into(),
            pair_secret: Some("saved_pair_secret_8".into()),
            approved_device_fingerprint: Some("AB12 CD34 EF56 7890".into()),
            last_generation: 3,
            local_hub: false,
            create_room_token: Some("create_tok_secret_9".into()),
            pending_successor_room_id: None,
            rotated_from_room_id: None,
            session_state: TunnelSessionStateSnapshot::default(),
            artifacts_dir: None,
            baseline_uuid: None,
            bundle_id: None,
            device_udid: None,
        };
        let all_dbg = format!("{start:?}\n{status:?}\n{push:?}\n{saved:?}");
        for secret in [
            "super_secret_pair_1",
            "rtk_super_secret_2",
            "rtk_push_secret_3",
            "pair_push_secret_4",
            "deadbeef_host_secret_5",
            "rtk_saved_secret_6",
            "00112233_saved_host_secret_7",
            "saved_pair_secret_8",
            "create_tok_secret_9",
        ] {
            assert!(
                !all_dbg.contains(secret),
                "Debug leaked {secret}: {all_dbg}"
            );
        }
        assert!(all_dbg.contains("[REDACTED]"));
        assert!(all_dbg.contains("rm_dbg"));
    }

    #[test]
    fn read_saved_room_file_survives_concurrent_atomic_persist_updates() {
        let td = tempfile::tempdir().unwrap();
        let paths = TunnelStatePaths::under(td.path());
        let (scalar, _) = crate::tunnel_client::generate_recoverable_host_keypair();
        let mut saved = NewTunnelRoom {
            relay_url: "https://relay.example",
            host_relay_url: None,
            room_id: "rm_race",
            room_token: "rtk_race",
            host_scalar: &scalar,
            pair_secret: "pair_race",
            local_hub: false,
            create_room_token: None,
        }
        .to_saved()
        .unwrap();
        save_host_created_tunnel_room_as_active_at(
            &paths,
            &NewTunnelRoom {
                relay_url: "https://relay.example",
                host_relay_url: None,
                room_id: "rm_race",
                room_token: "rtk_race",
                host_scalar: &scalar,
                pair_secret: "pair_race",
                local_hub: false,
                create_room_token: None,
            },
        )
        .unwrap();

        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer_done = std::sync::Arc::clone(&done);
        let writer_paths = paths.clone();
        let writer = std::thread::spawn(move || {
            for gen_num in 1..=80u64 {
                saved.last_generation = gen_num;
                persist_tunnel_room_state(
                    &writer_paths.rooms_dir,
                    &writer_paths.active_file,
                    &saved,
                )
                .unwrap();
            }
            writer_done.store(true, std::sync::atomic::Ordering::Release);
        });

        let mut reads = 0usize;
        while !done.load(std::sync::atomic::Ordering::Acquire) || reads < 20 {
            let loaded = read_saved_room_file(&paths.active_file)
                .expect("atomic persist must never yield None on concurrent read");
            assert_eq!(loaded.room_id, "rm_race");
            reads += 1;
        }
        writer.join().unwrap();
    }
}
