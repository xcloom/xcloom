//! End-to-end encrypted relay tunnel room lifecycle, state persistence, and hot-patch push.
//!
//! CLI subcommands and the MCP `xcloom_tunnel` tool deserialize into the same option structs
//! ([`TunnelStartOptions`], [`TunnelStatusOptions`], [`TunnelPushOptions`],
//! [`TunnelApproveOptions`], [`TunnelStopOptions`]). Room tokens and pair secrets never appear in
//! JSON results: they stay in the private room state and pairing handout files.

use crate::ota_cli::{
    no_redirect_http_client, read_error_text_capped, read_json_capped, register_mcp_active_service,
    stop_mcp_active_services, McpActiveService, MCP_SERVICE_IDLE_TTL,
};
use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use xcloom_core::config::env_var_compat;
use xcloom_core::edge_tunnel::{
    compress_tunnel_payload, normalize_relay_base_url, relay_url_is_loopback,
    resolve_default_host_identity_path, resolve_default_trusted_devices_path,
    tunnel_key_fingerprint, CloudflaredTunnelHandle, EdgePollResponse, ReplayWindow,
    TrustedDeviceLookup, TrustedDeviceRegistry, TunnelKeyPair, TunnelRole,
    TunnelSessionStateSnapshot, ROOM_TOKEN_HEADER,
};
use xcloom_edge_relay::build_local_edge_relay_router;
use xcloom_sim::tunnel_client::{ensure_ack_matches_payload_kind, DEFAULT_DEVICE_ACK_TIMEOUT};
use xcloom_sim::{EdgeTunnelHostClient, EdgeTunnelPairPayload, TunnelPayloadKind};

#[path = "tunnel_pairing.rs"]
pub(crate) mod pairing;
#[path = "tunnel_rotation.rs"]
pub(crate) mod rotation;
#[path = "tunnel_cli_wait.rs"]
pub(crate) mod status_wait;
pub(crate) use pairing::{
    approve_device_with_registry, execute_tunnel_devices, persistent_scalar_for_host_pubkey,
    resolve_host_keypair,
};
use pairing::{
    normalize_fingerprint, print_pairing_for_terminal, public_device_env, remove_pairing_handout,
    tty_confirm_device, write_pairing_handout, DeviceApproval, SECRET_ENV_KEYS,
};

/// Largest relay poll / health response body the host reads (matches the device's poll cap).
pub(crate) const MAX_RELAY_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Largest part of a relay error body kept for the error message.
pub(crate) const MAX_RELAY_ERROR_BODY_BYTES: usize = 16 * 1024;
/// How often a running `cloudflared` child is checked while a session depends on it.
pub(crate) const CLOUDFLARED_LIVENESS_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Subcommand, Clone)]
pub enum TunnelSub {
    /// Start an end-to-end encrypted relay for pushing hot-reload patches to a device, and print the pairing info
    Start {
        #[arg(
            long = "relay-url",
            help = "Use an external `/v1/edge` relay instead of starting a local hub"
        )]
        relay_url: Option<String>,
        #[arg(
            long,
            help = "Expose the local `/v1/edge` hub via user-space `cloudflared tunnel --protocol http2`"
        )]
        cloudflare: bool,
        #[arg(
            long,
            default_value_t = 0,
            help = "Local `/v1/edge` hub port when `--relay-url` is omitted"
        )]
        port: u16,
        #[arg(
            long = "pair-secret",
            help = "Pairing secret the device must prove (>= 128 bits); default: a generated 256-bit secret"
        )]
        pair_secret: Option<String>,
        #[arg(
            long,
            help = "Create the room on an external `--relay-url`, print the pairing payload, and exit (a local hub cannot outlive the process)"
        )]
        once: bool,
        #[arg(
            long = "ephemeral-host-key",
            help = "Generate a fresh one-off host keypair instead of reusing this Mac's persistent host identity"
        )]
        ephemeral_host_key: bool,
        #[arg(
            long,
            help = "Print the room summary as JSON (secrets stay in the pairing files)"
        )]
        json: bool,
    },
    /// Check that a tunnel relay is reachable and whether a device has paired with the room
    Status {
        #[command(flatten)]
        room: crate::args::RelayRoom,
        #[arg(
            long,
            visible_alias = "wait-pair",
            help = "Block until a device pairs with the room (and reaches --wait-seq when given), then print status and exit 0"
        )]
        wait: bool,
        #[arg(
            long,
            default_value_t = status_wait::DEFAULT_STATUS_WAIT_TIMEOUT_SECS,
            value_name = "SECS",
            help = "Maximum seconds to wait with --wait or --wait-seq (0 waits indefinitely)"
        )]
        timeout: u64,
        #[arg(
            long = "wait-seq",
            value_name = "N",
            help = "Block until room.device_cursor_seq >= N (implies --wait)"
        )]
        wait_seq: Option<u64>,
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
    /// Block until a device pairs, acknowledges a push, or sends feedback (Circle & Pin, 15 s trace), then print the event and exit 0
    Wait(status_wait::TunnelWaitArgs),
    /// Compress, encrypt and send a hot-reload `.dylib` patch to a paired device through the tunnel
    PushDylib {
        #[arg(value_name = "DYLIB_PATH", help = "Positional path to `.dylib` patch")]
        dylib_pos: Option<PathBuf>,
        #[arg(long = "dylib", help = "Path to `.dylib` patch")]
        dylib: Option<PathBuf>,
        #[command(flatten)]
        room: crate::args::RelayRoom,
        #[arg(
            long = "pair-secret",
            help = "Extra pairing secret, if the room was started with --pair-secret"
        )]
        pair_secret: Option<String>,
        #[arg(
            long = "host-secret-hex",
            hide = true,
            help = "Host key for the room as 64 hex characters (must match the key saved by `tunnel start`)"
        )]
        host_secret_hex: Option<String>,
        #[arg(
            long,
            help = "Patch generation number, sealed into the encrypted metadata (default: one more than the last push to this room)"
        )]
        generation: Option<u64>,
        #[arg(
            long = "accept-device",
            value_name = "FINGERPRINT",
            help = "Approve the paired device with this key fingerprint (as printed on pairing) without a prompt"
        )]
        accept_device: Option<String>,
        #[arg(
            long = "dry-run",
            help = "Compress & E2EE-seal in memory without requiring a live paired room"
        )]
        dry_run: bool,
        #[arg(
            long = "no-wait-ack",
            help = "Do not wait for the device's load receipt (the result then only proves relay delivery)"
        )]
        no_wait_ack: bool,
        #[arg(
            long = "ack-timeout-secs",
            default_value_t = 20,
            help = "Seconds to wait for the device's encrypted load receipt before failing"
        )]
        ack_timeout_secs: u64,
        #[arg(long, help = "Print the transfer summary as JSON")]
        json: bool,
    },
    /// Approve the device with this key fingerprint for a room, so later pushes do not prompt
    Approve {
        #[arg(
            long = "room-id",
            visible_alias = "room",
            help = "Room to approve the device for (default: the active room)"
        )]
        room_id: Option<String>,
        #[arg(
            long,
            value_name = "FINGERPRINT",
            help = "Device key fingerprint, for example `AB12 CD34 EF56 7890`"
        )]
        device: String,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    /// List or revoke trusted paired devices saved on this Mac
    Devices {
        #[arg(
            long,
            value_name = "FINGERPRINT",
            help = "Revoke trust for the device with this key fingerprint (`AB12 CD34 EF56 7890`)"
        )]
        revoke: Option<String>,
        #[arg(long, help = "Print the trusted device list as JSON")]
        json: bool,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelStartOptions {
    pub relay_url: Option<String>,
    pub cloudflare: bool,
    pub port: u16,
    pub pair_secret: Option<String>,
    pub once: bool,
    pub ephemeral_host_key: bool,
}

fn default_status_wait_timeout_secs() -> u64 {
    status_wait::DEFAULT_STATUS_WAIT_TIMEOUT_SECS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    pub poll: status_wait::StatusWaitPolling,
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
            poll: status_wait::StatusWaitPolling::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelAction {
    Start,
    Stop,
    #[default]
    Status,
    #[serde(alias = "push-dylib")]
    PushDylib,
    Approve,
    Wait,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TunnelMcpRequest {
    pub action: TunnelAction,
    pub state_dir: Option<PathBuf>,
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

fn opt_trim(v: Option<&str>) -> Option<String> {
    v.map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

fn env_trim(primary: &str, legacy: &str) -> Option<String> {
    env_var_compat(primary, legacy).and_then(|s| opt_trim(Some(&s)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SavedTunnelRoomState {
    pub(crate) relay_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) host_relay_url: Option<String>,
    pub(crate) room_id: String,
    pub(crate) room_token: String,
    pub(crate) host_pubkey_x963_b64: String,
    pub(crate) host_secret_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pair_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) approved_device_fingerprint: Option<String>,
    #[serde(default)]
    pub(crate) last_generation: u64,
    #[serde(default)]
    pub(crate) local_hub: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) create_room_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending_successor_room_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rotated_from_room_id: Option<String>,
    #[serde(default)]
    pub(crate) session_state: TunnelSessionStateSnapshot,
    /// Where `xcloom preview --live` persists device artifacts and `events.jsonl` for this room.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) artifacts_dir: Option<PathBuf>,
}

impl SavedTunnelRoomState {
    pub(crate) fn host_relay(&self) -> &str {
        self.host_relay_url.as_deref().unwrap_or(&self.relay_url)
    }
}

fn tunnel_state_dir() -> PathBuf {
    xcloom_core::cache_root::home_state_dir().join("tunnel-rooms")
}

fn active_tunnel_state_path() -> PathBuf {
    xcloom_core::cache_root::home_state_dir().join("active-tunnel.json")
}

pub(crate) fn sanitize_room_file_stem(room_id: &str) -> String {
    room_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect()
}

pub(crate) struct RoomStateFileLock {
    #[cfg(unix)]
    file: fs::File,
}

impl RoomStateFileLock {
    fn acquire_blocking(lock_path: &Path) -> Result<Self> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(sm) = fs::symlink_metadata(lock_path)
            && sm.file_type().is_symlink()
        {
            bail!(
                "refusing symlinked tunnel lockfile '{}'",
                lock_path.display()
            );
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(lock_path)
            .with_context(|| format!("opening tunnel lockfile '{}'", lock_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("acquiring flock on '{}'", lock_path.display()));
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Ok(Self {})
        }
    }

    pub(crate) fn for_room_blocking(rooms_dir: &Path, room_id: &str) -> Result<Self> {
        let safe = sanitize_room_file_stem(room_id);
        if safe.is_empty() {
            bail!("invalid room_id '{room_id}'");
        }
        Self::acquire_blocking(&rooms_dir.join(format!("{safe}.lock")))
    }

    pub(crate) async fn for_room(rooms_dir: &Path, room_id: &str) -> Result<Self> {
        let safe = sanitize_room_file_stem(room_id);
        if safe.is_empty() {
            bail!("invalid room_id '{room_id}'");
        }
        let lock_path = rooms_dir.join(format!("{safe}.lock"));
        tokio::task::spawn_blocking(move || Self::acquire_blocking(&lock_path))
            .await
            .context("joining tunnel room lock task")?
    }
}

impl Drop for RoomStateFileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

/// Write `bytes` to `path` with mode `0600` via a temp file, `fsync`, and rename.
pub(crate) fn write_private_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(sm) = fs::symlink_metadata(path)
        && sm.file_type().is_symlink()
    {
        bail!(
            "refusing to overwrite symlinked tunnel state file '{}'",
            path.display()
        );
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("tunnel.json");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{}.{nonce}", std::process::id()));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("creating temp tunnel state '{}'", tmp.display()))?;
    f.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    crate::durable::sync_to_disk(&f)
        .with_context(|| format!("fsyncing tunnel state '{}'", tmp.display()))?;
    drop(f);

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("renaming tunnel state to '{}'", path.display()));
    }
    if let Some(parent) = path.parent()
        && let Ok(df) = fs::File::open(parent)
    {
        let _ = crate::durable::sync_to_disk(&df);
    }
    Ok(())
}

pub(crate) fn write_private_json_atomic_fsync(path: &Path, val: &impl Serialize) -> Result<()> {
    let mut body = serde_json::to_vec_pretty(val)?;
    body.push(b'\n');
    write_private_bytes_atomic(path, &body)
}

pub(crate) fn load_saved_tunnel_room_from_paths(
    rooms_dir: &Path,
    active_file: &Path,
    room_id_opt: Option<&str>,
) -> Option<SavedTunnelRoomState> {
    if let Some(rid) = room_id_opt.filter(|s| !s.trim().is_empty()) {
        let safe_id = sanitize_room_file_stem(rid);
        if !safe_id.is_empty() {
            let p = rooms_dir.join(format!("{safe_id}.json"));
            if let Ok(raw) = fs::read_to_string(p)
                && let Ok(mut st) = serde_json::from_str::<SavedTunnelRoomState>(&raw)
            {
                st.session_state.next_tx_seq = st.session_state.next_tx_seq.max(1);
                return Some(st);
            }
        }
    }
    if let Ok(raw) = fs::read_to_string(active_file)
        && let Ok(mut st) = serde_json::from_str::<SavedTunnelRoomState>(&raw)
        && room_id_opt.is_none_or(|r| r.trim().is_empty() || r.trim() == st.room_id)
    {
        st.session_state.next_tx_seq = st.session_state.next_tx_seq.max(1);
        return Some(st);
    }
    None
}

pub(crate) fn persist_tunnel_room_state(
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
    if let Ok(raw_active) = fs::read_to_string(active_file)
        && let Ok(cur_active) = serde_json::from_str::<SavedTunnelRoomState>(&raw_active)
        && cur_active.room_id == state.room_id
    {
        write_private_json_atomic_fsync(active_file, state)?;
    }
    Ok(())
}

/// Forget a room whose hub has stopped: its state, pairing files, inbox, and the active-room
/// pointer when it names this room. NEVER unlinks `<safe>.lock` (SM4-P0-2).
pub(crate) fn forget_stopped_local_room(paths: &TunnelStatePaths, room_id: &str) {
    let safe = sanitize_room_file_stem(room_id);
    if safe.is_empty() {
        return;
    }
    let _ = fs::remove_file(paths.rooms_dir.join(format!("{safe}.json")));
    let _ = fs::remove_file(paths.rooms_dir.join(format!("{safe}.inbox.jsonl")));
    remove_pairing_handout(&paths.rooms_dir, &safe);
    if let Ok(raw) = fs::read_to_string(&paths.active_file)
        && serde_json::from_str::<SavedTunnelRoomState>(&raw).is_ok_and(|s| s.room_id == room_id)
    {
        let _ = fs::remove_file(&paths.active_file);
    }
}

pub(crate) use xcloom_sim::tunnel_client::generate_recoverable_host_keypair;

/// Persist a room created by `xcloom preview` and also update `active_file` so later fixed-relay
/// invocations can discover and continue the room via R-5 `rotate_room`.
pub(crate) fn save_host_created_tunnel_room_as_active_at(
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
    if let Ok(raw) = fs::read_to_string(&paths.active_file)
        && let Ok(mut st) = serde_json::from_str::<SavedTunnelRoomState>(&raw)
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
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(mut st) = serde_json::from_str::<SavedTunnelRoomState>(&raw) else {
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

/// Resolve when the process is asked to stop: Ctrl-C (SIGINT), SIGTERM, or SIGHUP. Long-running
/// tunnel commands await this so that `Drop` reaps the local hub and the `cloudflared` child on
/// every ordinary termination path, not only on Ctrl-C.
pub(crate) async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).ok();
        let mut hup = signal(SignalKind::hangup()).ok();
        let term_fut = async {
            match term.as_mut() {
                Some(s) => {
                    s.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let hup_fut = async {
            match hup.as_mut() {
                Some(s) => {
                    s.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term_fut => {}
            _ = hup_fut => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Resolve with the exit report once the `cloudflared` child dies; never resolves for `None`.
pub(crate) async fn wait_for_cloudflared_exit(cf: &mut Option<CloudflaredTunnelHandle>) -> String {
    let Some(handle) = cf.as_mut() else {
        return std::future::pending::<String>().await;
    };
    let mut every = tokio::time::interval(CLOUDFLARED_LIVENESS_INTERVAL);
    loop {
        every.tick().await;
        if let Some(report) = handle.exit_report() {
            return report;
        }
    }
}

/// A physical device resolves loopback addresses to itself, so it can never reach a relay on
/// this Mac through `127.0.0.1` / `localhost` / `::1`. Fail before anything is installed.
pub(crate) fn ensure_device_reachable_relay(relay_url: &str, context: &str) -> Result<()> {
    if relay_url_is_loopback(relay_url) {
        bail!(
            "XCLOOM-TUNNEL-LOOPBACK-RELAY: {context} targets a physical device, but the relay URL {relay_url} is this Mac's loopback address, which the device cannot reach. Use `--cloudflare` (a user-space cloudflared quick tunnel) or `--relay-url https://<relay>`"
        );
    }
    Ok(())
}

/// Saved host-side room material sufficient to re-attach to a room created on this host
/// (`xcloom tunnel start` or `xcloom dev --device tunnel`).
pub(crate) struct AttachableTunnelRoom {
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
pub(crate) fn load_attachable_tunnel_room(room_id: &str) -> Result<AttachableTunnelRoom> {
    load_attachable_tunnel_room_from_paths(
        &tunnel_state_dir(),
        &active_tunnel_state_path(),
        room_id,
    )
}

pub(crate) fn load_attachable_tunnel_room_from_paths(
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

pub(crate) fn host_keypair_from_hex(hex_str: &str) -> Result<TunnelKeyPair> {
    let scalar_vec = hex::decode(hex_str.trim()).context("host key must be hex")?;
    let scalar: [u8; 32] = scalar_vec
        .try_into()
        .map_err(|_| anyhow!("host key must be 32 bytes"))?;
    TunnelKeyPair::from_secret_scalar_bytes(&scalar)
}

/// A room created on this host, to be saved for later re-attach.
pub(crate) struct NewTunnelRoom<'a> {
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
    fn to_saved(&self) -> Result<SavedTunnelRoomState> {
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
        })
    }
}

/// Persist a room created by `xcloom dev --device tunnel` so a later `--room-id` run can re-attach.
pub(crate) fn save_host_created_tunnel_room(room: &NewTunnelRoom<'_>) -> Result<()> {
    save_host_created_tunnel_room_at(&tunnel_state_dir(), room)
}

pub(crate) fn save_host_created_tunnel_room_at(
    rooms_dir: &Path,
    room: &NewTunnelRoom<'_>,
) -> Result<()> {
    let saved = room.to_saved()?;
    let safe_id = sanitize_room_file_stem(room.room_id);
    if safe_id.is_empty() {
        bail!("invalid room_id '{}'", room.room_id);
    }
    write_private_json_atomic_fsync(&rooms_dir.join(format!("{safe_id}.json")), &saved)
}

/// Synchronize a host client's sequence state with the saved room and live relay cursor under lock.
pub(crate) async fn sync_room_tx_state_at(
    rooms_dir: &Path,
    active_file: &Path,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
    reserve_tx: bool,
    reserve_generation: bool,
) -> Result<Option<u64>> {
    let (reserved_generation, flushed_artifacts) = {
        let _lock = RoomStateFileLock::for_room(rooms_dir, room_id).await?;
        let Some(mut saved) =
            load_saved_tunnel_room_from_paths(rooms_dir, active_file, Some(room_id))
                .filter(|s| s.room_id == room_id)
        else {
            bail!("saved state for room '{room_id}' disappeared");
        };
        let flushed = crate::preview_live::artifacts::flush_buffered_d2h_to_shared_inbox_locked(
            rooms_dir, room_id, client,
        )?;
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
    crate::preview_live::artifacts::ingest_buffered_artifacts_for_room(
        rooms_dir,
        active_file,
        room_id,
        flushed_artifacts,
    );
    Ok(reserved_generation)
}

pub(crate) async fn sync_attached_tunnel_room_state_at(
    rooms_dir: &Path,
    active_file: &Path,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
    reserve_next: bool,
) -> Result<Option<u64>> {
    sync_room_tx_state_at(
        rooms_dir,
        active_file,
        room_id,
        client,
        reserve_next,
        reserve_next,
    )
    .await
}

pub(crate) fn saved_room_device_relay_url(
    paths: &TunnelStatePaths,
    room_id: &str,
) -> Option<String> {
    load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(room_id))
        .filter(|s| s.room_id == room_id)
        .map(|s| s.relay_url)
}

pub(crate) async fn approve_room_device(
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

/// Rooms created by `xcloom dev --device tunnel` approve their first device: the pair secret of
/// such a room only reaches the app through this host's launch environment or terminal, never
/// through the relay. A different device paired later is still refused.
pub(crate) fn trust_first_dev_device(_room: &str, _fingerprint: &str) -> Option<bool> {
    Some(true)
}

// ---------------------------------------------------------------------------
// CLI dispatch
// ---------------------------------------------------------------------------

pub async fn run_tunnel_sub(sub: TunnelSub, out: crate::output::Output) -> Result<()> {
    let paths = TunnelStatePaths::home();
    match sub {
        TunnelSub::Start {
            relay_url,
            cloudflare,
            port,
            pair_secret,
            once,
            ephemeral_host_key,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let opts = TunnelStartOptions {
                relay_url,
                cloudflare,
                port,
                pair_secret,
                once,
                ephemeral_host_key,
            };
            // Returns after the shutdown signal (or right away for `--once`); dropping its guards
            // reaps the local hub and the cloudflared child.
            let _ = execute_tunnel_start_with_paths(
                &opts,
                &paths,
                TunnelStartMode::Foreground {
                    print: true,
                    json: as_json,
                },
                None,
            )
            .await?;
        }
        TunnelSub::Status {
            room:
                crate::args::RelayRoom {
                    relay_url,
                    room_id,
                    room_token,
                },
            wait,
            timeout,
            wait_seq,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let opts = TunnelStatusOptions {
                relay_url,
                room_id,
                room_token,
                wait: wait || wait_seq.is_some(),
                timeout_secs: timeout,
                wait_seq,
                poll: status_wait::StatusWaitPolling::default(),
            };
            let val = execute_tunnel_status(&opts, &paths).await?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&val)?);
            } else {
                println!(
                    "xcloom tunnel status: relay={} health={} paired={}",
                    val["relay_url"].as_str().unwrap_or(""),
                    val["health"]["status"].as_str().unwrap_or("unknown"),
                    val["paired"].as_bool().unwrap_or(false)
                );
                if let Some(fp) = val["device_fingerprint"].as_str() {
                    let state_label = if val["device_approved"].as_bool() == Some(true) {
                        "approved"
                    } else if val["device_trusted"].as_bool() == Some(true) {
                        "trusted (will auto-approve)"
                    } else {
                        "not approved yet"
                    };
                    println!("  device {fp} ({state_label})");
                }
            }
        }
        TunnelSub::Wait(args) => status_wait::run_tunnel_wait_cli(args, &paths, out).await?,
        TunnelSub::PushDylib {
            dylib_pos,
            dylib,
            room,
            pair_secret,
            host_secret_hex,
            generation,
            accept_device,
            dry_run,
            no_wait_ack,
            ack_timeout_secs,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let dylib_path = dylib.or(dylib_pos).ok_or_else(|| {
                anyhow!("specify `.dylib` path via `--dylib <path>` or positional `<path>`")
            })?;
            let opts = TunnelPushOptions {
                dylib_path,
                relay_url: room.relay_url,
                room_id: room.room_id,
                room_token: room.room_token,
                pair_secret,
                host_secret_hex,
                generation,
                accept_device,
                dry_run,
                no_wait_ack,
                ack_timeout_secs,
            };
            let val = execute_tunnel_push_dylib(&opts, &paths).await?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&val)?);
            } else {
                print_push_summary(&val, dry_run);
            }
        }
        TunnelSub::Approve {
            room_id,
            device,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let val =
                execute_tunnel_approve(&TunnelApproveOptions { room_id, device }, &paths).await?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&val)?);
            } else {
                println!(
                    "xcloom tunnel approve: device {} approved for room {}",
                    val["device_fingerprint"].as_str().unwrap_or(""),
                    val["room_id"].as_str().unwrap_or("")
                );
            }
        }
        TunnelSub::Devices {
            revoke,
            json: as_json,
        } => {
            let val = execute_tunnel_devices(revoke.as_deref(), &paths)?;
            pairing::print_tunnel_devices(&val, out.json_with(as_json))?;
        }
    }
    Ok(())
}

fn print_push_summary(val: &Value, dry_run: bool) {
    println!(
        "xcloom tunnel push-dylib (gen={}, dry_run={dry_run}): {} B -> {} B ({}, chunks={})",
        val["generation"],
        val["raw_bytes"].as_u64().unwrap_or(0),
        val["compressed_bytes"].as_u64().unwrap_or(0),
        val["encoding"].as_str().unwrap_or(""),
        val["total_chunks"].as_u64().unwrap_or(0)
    );
    if dry_run {
        return;
    }
    if val["confirmed"].as_bool() == Some(true) {
        println!(
            "  device loaded {} (rebound swift={}, objc={})",
            val["loaded_device_path"].as_str().unwrap_or("?"),
            val["rebound_swift"].as_u64().unwrap_or(0),
            val["rebound_objc"].as_u64().unwrap_or(0)
        );
    } else {
        println!("  delivered to the relay; device receipt not awaited (--no-wait-ack)");
    }
}

// ---------------------------------------------------------------------------
// start
// ---------------------------------------------------------------------------

/// Whether `tunnel start` serves in the foreground (CLI) or hands its hub to the MCP registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelStartMode {
    Foreground { print: bool, json: bool },
    McpBackground,
}

fn tunnel_start_report(
    saved: &SavedTunnelRoomState,
    pair: &EdgeTunnelPairPayload,
    handout: &pairing::PairingHandout,
    local_port: Option<u16>,
    once: bool,
    persistent_host_key: bool,
) -> Value {
    let device_reachable = !relay_url_is_loopback(&saved.relay_url);
    json!({
        "relay_url": saved.relay_url,
        "local_port": local_port,
        "room_id": saved.room_id,
        "host_pubkey_x963_b64": saved.host_pubkey_x963_b64,
        "host_fingerprint": tunnel_key_fingerprint(&saved.host_pubkey_x963_b64).ok(),
        "persistent_host_key": persistent_host_key,
        "device_reachable": device_reachable,
        "reachable_from": if device_reachable { "any device" } else { "this Mac only (simulators and Mac apps)" },
        "pair_link_file": handout.pair_link_file,
        "pair_qr_svg_file": handout.pair_qr_svg_file,
        "pair_qr_png_file": handout.pair_qr_png_file,
        "device_env_file": handout.device_env_file,
        "device_env": public_device_env(pair),
        "secret_env_keys": SECRET_ENV_KEYS,
        "once": once,
    })
}

pub(crate) async fn execute_tunnel_start_with_paths(
    opts: &TunnelStartOptions,
    paths: &TunnelStatePaths,
    mode: TunnelStartMode,
    create_token_override: Option<&str>,
) -> Result<Value> {
    let external_relay = opt_trim(opts.relay_url.as_deref());
    if opts.once && external_relay.is_none() {
        bail!(
            "`--once` needs an external `--relay-url`: a local hub (and any `--cloudflare` tunnel in front of it) only lives as long as this process, so the printed pairing URL would be dead on arrival"
        );
    }
    let mut local_port_opt: Option<u16> = None;
    let mut local_srv_stop_tx: Option<tokio::sync::oneshot::Sender<()>> = None;
    let mut local_srv_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut cf_guard: Option<CloudflaredTunnelHandle> = None;
    let mut create_token: Option<String> = create_token_override.map(str::to_string);

    // `device_url` is handed to the device; `host_url` is what this host talks to. Behind
    // cloudflared the host stays on loopback instead of looping out through the public URL.
    let (device_url, host_url) = if let Some(explicit) = external_relay {
        let u = normalize_relay_base_url(&explicit)?;
        if create_token.is_none() {
            create_token =
                crate::preview_cli::relay_auth::resolve_relay_edge_create_token(None, &u);
        }
        (u.clone(), u)
    } else {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", opts.port))
            .await
            .with_context(|| format!("binding local edge relay on 127.0.0.1:{}", opts.port))?;
        let lport = listener.local_addr()?.port();
        local_port_opt = Some(lport);
        // Room creation on the local hub is gated by a random per-process token (fail closed even
        // when the hub is published through a cloudflared quick tunnel).
        let (router, local_create_token) = build_local_edge_relay_router();
        create_token = Some(local_create_token);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        local_srv_stop_tx = Some(stop_tx);
        local_srv_task = Some(tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = stop_rx.await;
                })
                .await;
        }));
        let loopback = format!("http://127.0.0.1:{lport}");
        if opts.cloudflare {
            let cf = tokio::task::spawn_blocking(move || {
                CloudflaredTunnelHandle::spawn(lport, Duration::from_secs(20))
            })
            .await
            .context("joining cloudflared spawn task")??;
            let pub_u = cf.public_url.trim_end_matches('/').to_string();
            cf_guard = Some(cf);
            (pub_u, loopback)
        } else {
            (loopback.clone(), loopback)
        }
    };

    let resolved_host = resolve_host_keypair(paths, opts.ephemeral_host_key)?;
    let host_kp = resolved_host.keypair.clone();
    let host_pub_b64 = host_kp.public_key_x963_b64();
    // The host client generates (or validates) the >= 128-bit pair secret and registers the relay
    // pair-gate verifier, so the room token alone can neither pair nor lock the room.
    let mut creator =
        EdgeTunnelHostClient::new()?.with_persistent_host_scalar(resolved_host.persistent_scalar());
    if create_token.is_some() {
        creator = creator.with_create_room_token(create_token.clone());
    }
    let (room_id, room_token, _, created) = creator
        .create_room_with_keypair(&host_url, opts.pair_secret.as_deref(), host_kp)
        .await?;
    let created_secret = created
        .pair_secret
        .clone()
        .ok_or_else(|| anyhow!("host client returned no pair secret"))?;
    let pair = EdgeTunnelPairPayload::new(
        &device_url,
        &room_id,
        &room_token,
        &host_pub_b64,
        &created_secret,
    );
    let saved = NewTunnelRoom {
        relay_url: &device_url,
        host_relay_url: Some(&host_url),
        room_id: &room_id,
        room_token: &room_token,
        host_scalar: resolved_host.scalar_bytes(),
        pair_secret: &created_secret,
        local_hub: local_srv_task.is_some(),
        create_room_token: create_token.as_deref(),
    }
    .to_saved()?;
    let safe_id = sanitize_room_file_stem(&room_id);
    if safe_id.is_empty() {
        bail!("relay returned an invalid room id '{room_id}'");
    }
    let handout = {
        let _lock = RoomStateFileLock::for_room(&paths.rooms_dir, &room_id).await?;
        write_private_json_atomic_fsync(&paths.rooms_dir.join(format!("{safe_id}.json")), &saved)?;
        write_private_json_atomic_fsync(&paths.active_file, &saved)?;
        write_pairing_handout(&paths.rooms_dir, &safe_id, &pair)?
    };
    let out = tunnel_start_report(
        &saved,
        &pair,
        &handout,
        local_port_opt,
        opts.once,
        resolved_host.is_persistent,
    );

    if let TunnelStartMode::Foreground { print: true, json } = mode {
        if json {
            crate::emit_json_line(serde_json::to_string_pretty(&out)?);
        } else {
            println!("xcloom tunnel start: room={room_id} relay={device_url}");
            if relay_url_is_loopback(&device_url) {
                println!("  This relay is reachable from this Mac only (simulators, Mac apps). For an iPhone, use --cloudflare or --relay-url https://...");
            }
            print_pairing_for_terminal(&pair);
            println!("  Pairing QR PNG : {}", handout.pair_qr_png_file.display());
            println!("  Or launch the Debug app with these environment variables:");
            for (k, v) in pair.device_env_vars(true) {
                println!("    {k}={v}");
            }
            if local_srv_task.is_some() {
                println!("  Serving until Ctrl-C / SIGTERM / SIGHUP...");
            }
        }
        let _ = std::io::stdout().flush();
    }

    let Some(srv) = local_srv_task else {
        return Ok(out);
    };

    if mode == TunnelStartMode::McpBackground {
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let sup_paths = paths.clone();
        let sup_room = room_id.clone();
        let sup_task = tokio::spawn(async move {
            let mut cf = cf_guard;
            tokio::select! {
                _ = stop_rx => {}
                _ = tokio::time::sleep(MCP_SERVICE_IDLE_TTL) => {}
                _ = wait_for_cloudflared_exit(&mut cf) => {}
            }
            stop_hub(local_srv_stop_tx);
            let _ = srv.await;
            drop(cf);
            forget_stopped_local_room(&sup_paths, &sup_room);
        });
        register_mcp_active_service(McpActiveService {
            kind: "tunnel",
            id: room_id,
            local_port: local_port_opt.unwrap_or(0),
            stop_tx: Some(stop_tx),
            task: sup_task,
        });
        return Ok(out);
    }

    let mut cf = cf_guard;
    let cf_death = tokio::select! {
        _ = wait_for_shutdown_signal() => None,
        report = wait_for_cloudflared_exit(&mut cf) => Some(report),
    };
    stop_hub(local_srv_stop_tx);
    let _ = srv.await;
    drop(cf);
    forget_stopped_local_room(paths, &room_id);
    if let Some(report) = cf_death {
        bail!("XCLOOM-TUNNEL-CLOUDFLARED-EXITED: {report}; the device can no longer reach room {room_id}");
    }
    Ok(out)
}

fn stop_hub(tx: Option<tokio::sync::oneshot::Sender<()>>) {
    if let Some(tx) = tx {
        let _ = tx.send(());
    }
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

fn room_summary(snap: &EdgePollResponse) -> Value {
    json!({
        "room_id": snap.room_id,
        "paired": snap.paired,
        "latest_seq": snap.latest_seq,
        "pending_items": snap.items.len(),
        "device_pubkey_x963_b64": snap.device_pubkey_x963_b64,
        "device_cursor_seq": snap.device_cursor_seq,
        "device_last_poll_age_ms": snap.device_last_poll_age_ms,
    })
}

pub async fn execute_tunnel_status(
    opts: &TunnelStatusOptions,
    paths: &TunnelStatePaths,
) -> Result<Value> {
    if opts.wait || opts.wait_seq.is_some() {
        return status_wait::wait_for_tunnel_status_with_shutdown(
            opts,
            || execute_tunnel_status_once(opts, paths, true),
            wait_for_shutdown_signal(),
        )
        .await;
    }
    execute_tunnel_status_once(opts, paths, false).await
}

async fn execute_tunnel_status_once(
    opts: &TunnelStatusOptions,
    paths: &TunnelStatePaths,
    require_room: bool,
) -> Result<Value> {
    let saved = load_saved_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        opts.room_id.as_deref(),
    );
    let explicit_relay = opt_trim(opts.relay_url.as_deref())
        .or_else(|| env_trim("XCLOOM_TUNNEL_URL", "VELOX_TUNNEL_URL"));
    let relay_raw = explicit_relay
        .clone()
        .or_else(|| saved.as_ref().map(|s| s.relay_url.clone()))
        .ok_or_else(|| anyhow!("missing `--relay-url` (no active tunnel found in cache)"))?;
    // Validate before any token is sent: https anywhere, plain http only to loopback.
    let relay_url = normalize_relay_base_url(&relay_raw)?;
    let host_url = match (&explicit_relay, &saved) {
        (None, Some(s)) => normalize_relay_base_url(s.host_relay())?,
        _ => relay_url.clone(),
    };

    let room_id = opt_trim(opts.room_id.as_deref())
        .or_else(|| env_trim("XCLOOM_ROOM_ID", "VELOX_ROOM_ID"))
        .or_else(|| saved.as_ref().map(|s| s.room_id.clone()));
    let room_token = opt_trim(opts.room_token.as_deref())
        .or_else(|| env_trim("XCLOOM_ROOM_TOKEN", "VELOX_ROOM_TOKEN"))
        .or_else(|| saved.as_ref().map(|s| s.room_token.clone()));
    if require_room && (room_id.is_none() || room_token.is_none()) {
        bail!(
            "`--wait` / `--wait-seq` requires a tunnel room (--room-id and --room-token, or an active room from `xcloom tunnel start` / `xcloom preview --live`)"
        );
    }

    let http = no_redirect_http_client(Duration::from_secs(15))?;
    let health_resp = http
        .get(format!("{relay_url}/v1/edge/health"))
        .send()
        .await
        .map_err(|e| {
            status_wait::RelayRequestFailed::no_answer(format!("GET {relay_url}/v1/edge/health"), e)
        })?;
    if !health_resp.status().is_success() {
        let st = health_resp.status();
        return Err(status_wait::RelayRequestFailed::err(
            Some(st.as_u16()),
            format!("relay health check failed: HTTP {st}"),
        ));
    }
    let health: Value = read_json_capped(health_resp, 64 * 1024, "relay health").await?;

    let mut room_snap: Option<EdgePollResponse> = None;
    if let (Some(rid), Some(rtok)) = (&room_id, room_token) {
        // `after_seq=0` never acknowledges (removes) queued envelopes.
        let poll_resp = http
            .get(format!(
                "{host_url}/v1/edge/rooms/{rid}/host-poll?after_seq=0&wait_ms=0"
            ))
            .header(ROOM_TOKEN_HEADER, rtok)
            .send()
            .await
            .map_err(|e| {
                status_wait::RelayRequestFailed::no_answer(
                    format!("polling room {rid} on {host_url}"),
                    e,
                )
            })?;
        if !poll_resp.status().is_success() {
            let st = poll_resp.status();
            let txt = read_error_text_capped(poll_resp, MAX_RELAY_ERROR_BODY_BYTES).await;
            let msg = format!("room status poll failed (HTTP {st}): {}", txt.trim());
            return Err(status_wait::RelayRequestFailed::err(Some(st.as_u16()), msg));
        }
        room_snap =
            Some(read_json_capped(poll_resp, MAX_RELAY_RESPONSE_BYTES, "relay room poll").await?);
    }

    let paired = room_snap.as_ref().is_some_and(|r| r.paired);
    let device_fp = room_snap
        .as_ref()
        .and_then(|r| r.device_pubkey_x963_b64.as_deref())
        .and_then(|k| tunnel_key_fingerprint(k).ok());
    let saved_for_room = saved
        .as_ref()
        .filter(|s| room_id.as_deref() == Some(s.room_id.as_str()));
    let reg = TrustedDeviceRegistry::load_or_default(&paths.trusted_devices_file()).ok();
    let device_approved = match (&device_fp, saved_for_room) {
        (Some(fp), Some(s)) if !reg.as_ref().is_some_and(|r| r.is_revoked(fp)) => s
            .approved_device_fingerprint
            .as_deref()
            .is_some_and(|a| xcloom_core::edge_tunnel::fingerprints_match(a, fp)),
        _ => false,
    };
    let device_trusted = match (
        room_snap
            .as_ref()
            .and_then(|r| r.device_pubkey_x963_b64.as_deref()),
        saved_for_room,
    ) {
        (Some(dev_pub), Some(s)) => {
            let host_fp = tunnel_key_fingerprint(&s.host_pubkey_x963_b64).ok();
            reg.as_ref()
                .and_then(|r| r.lookup_device(dev_pub, host_fp.as_deref()).ok())
                .is_some_and(|m| matches!(m, TrustedDeviceLookup::Trusted { .. }))
        }
        _ => false,
    };
    Ok(json!({
        "ok": true,
        "relay_url": relay_url,
        "health": health,
        "paired": paired,
        "device_fingerprint": device_fp,
        "device_approved": device_approved,
        "device_trusted": device_trusted,
        "next_tx_seq": saved_for_room.map(|s| s.session_state.next_tx_seq),
        "last_generation": saved_for_room.map(|s| s.last_generation),
        "room": room_snap.as_ref().map(room_summary),
    }))
}

// ---------------------------------------------------------------------------
// push-dylib
// ---------------------------------------------------------------------------

/// Merge a device receipt (or its absence under `--no-wait-ack`) into a push-dylib JSON result.
fn attach_receipt_fields(v: &mut Value, ack: Option<&xcloom_sim::TunnelDeviceAck>) {
    let Some(obj) = v.as_object_mut() else {
        return;
    };
    match ack {
        Some(a) => {
            obj.insert("confirmed".into(), json!(true));
            obj.insert("device_ack".into(), json!(a));
            obj.insert("loaded_device_path".into(), json!(a.loaded_path));
            obj.insert("rebound_swift".into(), json!(a.rebound_swift));
            obj.insert("rebound_objc".into(), json!(a.rebound_objc));
        }
        None => {
            obj.insert("confirmed".into(), json!(false));
            obj.insert("receipt".into(), json!("not_awaited"));
        }
    }
}

fn dry_run_push(opts: &TunnelPushOptions, raw_bytes: &[u8]) -> Result<Value> {
    let t0 = Instant::now();
    let compressed = compress_tunnel_payload(raw_bytes)?;
    let host_kp = TunnelKeyPair::generate();
    let dev_kp = TunnelKeyPair::generate();
    let mut sess =
        host_kp.derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), "rm_dryrun")?;
    sess.set_tx_payload_generation(Some(opts.generation.unwrap_or(1)));
    let sealed = sess.seal_payload(raw_bytes)?;
    let chunk_wire: usize = sealed.uploads.iter().map(|u| u.ciphertext.len()).sum();
    let env_wire = serde_json::to_vec(&sealed.envelope)?.len();
    Ok(json!({
        "ok": true,
        "dry_run": true,
        "generation": opts.generation.unwrap_or(1),
        "dylib_path": opts.dylib_path,
        "seq": sealed.envelope.seq,
        "wire_frame_kind": sealed.envelope.frame_kind,
        "encoding": compressed.encoding,
        "raw_bytes": compressed.raw_len,
        "compressed_bytes": compressed.compressed_len,
        "bytes_sent": chunk_wire + env_wire,
        "total_chunks": sealed.total_chunks,
        "chunks_uploaded": sealed.uploads.len(),
        "chunks_skipped": sealed.deduplicated_chunks,
        "elapsed_ms": t0.elapsed().as_secs_f64() * 1000.0,
    }))
}

/// Push a hot-patch dylib to the device paired with a room created on this host. Refuses rooms
/// without local sequence state (restarting at seq 1 would reuse AES-GCM nonces), unapproved
/// devices, and generations that are not newer than the last push.
pub async fn execute_tunnel_push_dylib(
    opts: &TunnelPushOptions,
    paths: &TunnelStatePaths,
) -> Result<Value> {
    push_dylib_with(opts, paths, opts.ack_timeout(), &tty_confirm_device).await
}

/// [`execute_tunnel_push_dylib`] with an explicit receipt timeout and device confirmation hook.
pub(crate) async fn push_dylib_with(
    opts: &TunnelPushOptions,
    paths: &TunnelStatePaths,
    ack_timeout: Option<Duration>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<Value> {
    push_dylib_to_saved_room(opts, paths, ack_timeout, confirm)
        .await
        .map_err(|err| rotation::on_room_gone(paths, err))
}

async fn push_dylib_to_saved_room(
    opts: &TunnelPushOptions,
    paths: &TunnelStatePaths,
    ack_timeout: Option<Duration>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<Value> {
    let dylib_path = &opts.dylib_path;
    if dylib_path.as_os_str().is_empty() {
        bail!("tunnel push-dylib requires a `.dylib` path (`--dylib <path>`; MCP `dylib_path`)");
    }
    let raw_bytes = fs::read(dylib_path)
        .with_context(|| format!("reading .dylib file {}", dylib_path.display()))?;
    if !opts.dry_run && !xcloom_sim::tunnel_client::looks_like_macho_image(&raw_bytes) {
        bail!(
            "{} is not a Mach-O dylib ({} bytes); refusing to push it as a hot patch",
            dylib_path.display(),
            raw_bytes.len()
        );
    }
    if opts.dry_run {
        return dry_run_push(opts, &raw_bytes);
    }

    let initial_saved = load_saved_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        opts.room_id.as_deref(),
    );
    let rid = opt_trim(opts.room_id.as_deref())
        .or_else(|| env_trim("XCLOOM_ROOM_ID", "VELOX_ROOM_ID"))
        .or_else(|| initial_saved.as_ref().map(|s| s.room_id.clone()))
        .ok_or_else(|| {
            anyhow!(
                "no tunnel room to push to: run `xcloom tunnel start` (or `xcloom dev --device tunnel`) on this host first, then pair the app with the printed link"
            )
        })?;

    // Exclusive advisory lock BEFORE reading or advancing `next_tx_seq`.
    let mut _room_lock = Some(RoomStateFileLock::for_room(&paths.rooms_dir, &rid).await?);
    let mut saved = load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&rid))
        .filter(|s| s.room_id == rid)
        .ok_or_else(|| {
            anyhow!(
                "XCLOOM-TUNNEL-NO-LOCAL-STATE: room '{rid}' has no saved sequence state on this host. Pushing without it would restart at seq 1 and reuse AES-GCM nonces under the same key, so nothing was sent. Push from the host that created the room, or create a new room with `xcloom tunnel start`"
            )
        })?;

    let explicit_relay = opt_trim(opts.relay_url.as_deref())
        .or_else(|| env_trim("XCLOOM_TUNNEL_URL", "VELOX_TUNNEL_URL"));
    let host_url = normalize_relay_base_url(
        explicit_relay
            .as_deref()
            .unwrap_or_else(|| saved.host_relay()),
    )?;
    let rtok = opt_trim(opts.room_token.as_deref())
        .or_else(|| env_trim("XCLOOM_ROOM_TOKEN", "VELOX_ROOM_TOKEN"))
        .unwrap_or_else(|| saved.room_token.clone());
    if let Some(given) = opt_trim(opts.host_secret_hex.as_deref())
        && !given.eq_ignore_ascii_case(saved.host_secret_hex.trim())
    {
        bail!(
                "XCLOOM-TUNNEL-NO-LOCAL-STATE: --host-secret-hex does not match the host key saved for room '{rid}'; its sequence state on this host belongs to another key, so pushing would risk nonce reuse"
            );
    }
    let host_kp = host_keypair_from_hex(&saved.host_secret_hex)
        .with_context(|| format!("saved host key for room '{rid}'"))?;
    let effective_pair_secret = opt_trim(opts.pair_secret.as_deref())
        .or_else(|| env_trim("XCLOOM_PAIR_SECRET", "VELOX_PAIR_SECRET"))
        .or_else(|| opt_trim(saved.pair_secret.as_deref()));

    let persistent_scalar = persistent_scalar_for_host_pubkey(paths, &saved.host_pubkey_x963_b64);
    let mut client =
        rotation::saved_room_client(&saved.relay_url, saved.create_room_token.as_deref())?
            .with_persistent_host_scalar(persistent_scalar)
            .defer_device_ack_to_caller()
            .with_restored_state(&saved.session_state)?;
    client.attach_existing_room(
        &host_url,
        &rid,
        &rtok,
        host_kp,
        effective_pair_secret.as_deref(),
    )?;
    client.wait_for_pair(Duration::from_secs(5)).await?;
    let device_pub = client
        .device_pubkey_x963_b64()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("relay reported a pairing without a device key"))?;
    let (approval, device_fp) = approve_device_with_registry(
        paths,
        &rid,
        &saved.host_pubkey_x963_b64,
        &device_pub,
        saved.approved_device_fingerprint.as_deref(),
        opts.accept_device.as_deref(),
        confirm,
    )?;
    // Single-lock invariant (SM4-P0-2): drop `rid_old`'s lock BEFORE locking `rid_new` after rotation.
    let mut rid = rid;
    let rotation_was_due = client.room_rotation_due() || saved.pending_successor_room_id.is_some();
    if let Some(rotated) = rotation::rotate_room_if_due_locked(paths, &rid, &mut client).await? {
        drop(_room_lock.take());
        rid = rotated.pair_payload.room_id.clone();
        _room_lock = Some(RoomStateFileLock::for_room(&paths.rooms_dir, &rid).await?);
        saved = load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&rid))
            .filter(|s| s.room_id == rid)
            .ok_or_else(|| anyhow!("saved state for rotated room '{rid}' is missing"))?;
    } else if rotation_was_due
        && let Some(refreshed) =
            load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&rid))
                .filter(|s| s.room_id == rid)
    {
        saved = refreshed;
    }
    saved.approved_device_fingerprint = Some(device_fp.clone());
    let generation = match opts.generation {
        Some(g) if g <= saved.last_generation => bail!(
            "--generation {g} is not newer than the last generation pushed to room '{rid}' ({}); the device would treat it as a replay",
            saved.last_generation
        ),
        Some(g) => g,
        None => saved
            .last_generation
            .checked_add(1)
            .ok_or_else(|| anyhow!("tunnel patch generation exhausted"))?,
    };

    // Reserve and fsync `next_tx_seq + 1` and generation BEFORE releasing lock and sealing.
    let live_floor = client.observed_device_cursor_seq().saturating_add(1).max(1);
    let effective_next = saved
        .session_state
        .next_tx_seq
        .max(client.next_tx_seq())
        .max(live_floor);
    if effective_next > client.next_tx_seq() {
        let mut ahead = client.export_state();
        ahead.next_tx_seq = effective_next;
        client.restore_state(&ahead)?;
    }
    let next_reserved = effective_next
        .checked_add(1)
        .ok_or_else(|| anyhow!("tunnel tx_seq counter exhausted"))?;
    let flushed_artifacts =
        crate::preview_live::artifacts::flush_buffered_d2h_to_shared_inbox_locked(
            &paths.rooms_dir,
            &rid,
            &mut client,
        )?;
    let exported = client.export_state();
    saved.session_state.after_d2h_relay_seq = saved
        .session_state
        .after_d2h_relay_seq
        .max(exported.after_d2h_relay_seq);
    (
        saved.session_state.rx_highest_seq,
        saved.session_state.rx_bitmap,
    ) = ReplayWindow::merge_parts_pair(
        saved.session_state.rx_highest_seq,
        saved.session_state.rx_bitmap,
        exported.rx_highest_seq,
        exported.rx_bitmap,
    );
    saved.session_state.next_tx_seq = next_reserved;
    saved.last_generation = generation;
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &saved)?;
    // Release advisory lock before network upload & receipt wait (SM4-P0-2).
    drop(_room_lock.take());
    crate::preview_live::artifacts::ingest_buffered_artifacts_for_room(
        &paths.rooms_dir,
        &paths.active_file,
        &rid,
        flushed_artifacts,
    );
    if let Some(sess) = client.session_mut() {
        sess.set_tx_payload_generation(Some(generation));
    }

    let metrics = client
        .push_payload_bytes(TunnelPayloadKind::HotDylib, &raw_bytes)
        .await?;
    let _ = sync_room_tx_state_at(
        &paths.rooms_dir,
        &paths.active_file,
        &rid,
        &mut client,
        false,
        false,
    )
    .await;

    let ack = match ack_timeout {
        Some(timeout) => {
            let waited = crate::preview_live::artifacts::wait_for_shared_inbox_device_ack(
                paths,
                &rid,
                &mut client,
                metrics.seq,
                timeout,
            )
            .await
            .and_then(|a| {
                ensure_ack_matches_payload_kind(TunnelPayloadKind::HotDylib, metrics.seq, &a)?;
                Ok(a)
            });
            Some(waited.with_context(|| {
                format!("hot patch was delivered to room {rid} but the device did not confirm loading it")
            })?)
        }
        None => None,
    };

    let mut out = json!({
        "ok": true,
        "dry_run": false,
        "generation": generation,
        "dylib_path": dylib_path,
        "room_id": rid,
        "device_fingerprint": device_fp,
        "device_approval": approval,
        "seq": metrics.seq,
        "wire_frame_kind": metrics.wire_frame_kind,
        "encoding": metrics.encoding,
        "raw_bytes": metrics.raw_bytes,
        "compressed_bytes": metrics.compressed_bytes,
        "bytes_sent": metrics.bytes_sent,
        "total_chunks": metrics.total_chunks,
        "chunks_uploaded": metrics.chunks_uploaded,
        "chunks_skipped": metrics.chunks_skipped,
        "dedup_hit_ratio": metrics.dedup_hit_ratio,
        "elapsed_ms": metrics.elapsed_ms,
        "effective_mbps": metrics.effective_mbps,
        "wire_mbps": metrics.wire_mbps,
    });
    attach_receipt_fields(&mut out, ack.as_ref());
    Ok(out)
}

// ---------------------------------------------------------------------------
// approve
// ---------------------------------------------------------------------------

/// Save `opts.device` as the approved device fingerprint of a room created on this host.
pub async fn execute_tunnel_approve(
    opts: &TunnelApproveOptions,
    paths: &TunnelStatePaths,
) -> Result<Value> {
    let fp = normalize_fingerprint(&opts.device)?;
    let initial = load_saved_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        opts.room_id.as_deref(),
    );
    let rid = opt_trim(opts.room_id.as_deref())
        .or_else(|| initial.as_ref().map(|s| s.room_id.clone()))
        .ok_or_else(|| anyhow!("no tunnel room to approve a device for: pass --room-id"))?;
    let _lock = RoomStateFileLock::for_room(&paths.rooms_dir, &rid).await?;
    let mut saved =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&rid))
            .filter(|s| s.room_id == rid)
            .ok_or_else(|| anyhow!("room '{rid}' was not created on this host"))?;
    if let Some(prev) = saved.approved_device_fingerprint.as_deref()
        && !xcloom_core::edge_tunnel::fingerprints_match(prev, &fp)
    {
        bail!(
                "XCLOOM-TUNNEL-DEVICE-CHANGED: room {rid} already approved device {prev}; start a new room to pair another device"
            );
    }
    saved.approved_device_fingerprint = Some(fp.clone());
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &saved)?;
    let host_fp = tunnel_key_fingerprint(&saved.host_pubkey_x963_b64).ok();
    let trusted_path = paths.trusted_devices_file();
    let _ =
        TrustedDeviceRegistry::record_approved_at(&trusted_path, &fp, None, host_fp.as_deref())?;
    Ok(json!({
        "ok": true,
        "room_id": rid,
        "device_fingerprint": fp,
        "trusted_devices_file": trusted_path,
    }))
}

// ---------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------

fn mcp_options<T: serde::de::DeserializeOwned>(args_obj: &Value) -> Result<T> {
    serde_json::from_value(args_obj.clone()).map_err(|e| anyhow!("xcloom_tunnel: {e}"))
}

pub async fn run_mcp_tunnel(args_obj: &Value) -> Result<String> {
    let req: TunnelMcpRequest = mcp_options(args_obj)?;
    let paths = match req
        .state_dir
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        Some(base) => TunnelStatePaths::under(base),
        None => TunnelStatePaths::home(),
    };
    let val = match req.action {
        TunnelAction::Start => {
            let opts: TunnelStartOptions = mcp_options(args_obj)?;
            execute_tunnel_start_with_paths(&opts, &paths, TunnelStartMode::McpBackground, None)
                .await?
        }
        TunnelAction::Stop => {
            let opts: TunnelStopOptions = mcp_options(args_obj)?;
            let (stopped, stopped_rooms) = stop_mcp_active_services(
                "tunnel",
                opt_trim(opts.room_id.as_deref()).as_deref(),
                opts.port.filter(|&p| p > 0),
            )
            .await;
            json!({ "ok": true, "stopped": stopped, "stopped_rooms": stopped_rooms })
        }
        TunnelAction::Status => {
            let opts: TunnelStatusOptions = mcp_options(args_obj)?;
            execute_tunnel_status(&opts, &paths).await?
        }
        TunnelAction::PushDylib => {
            let opts: TunnelPushOptions = mcp_options(args_obj)?;
            // No terminal behind MCP: approval comes from `accept_device` or saved state.
            push_dylib_with(&opts, &paths, opts.ack_timeout(), &|_, _| None).await?
        }
        TunnelAction::Approve => {
            let opts: TunnelApproveOptions = mcp_options(args_obj)?;
            execute_tunnel_approve(&opts, &paths).await?
        }
        TunnelAction::Wait => {
            let opts: status_wait::TunnelWaitOptions = mcp_options(args_obj)?;
            status_wait::execute_tunnel_wait(&opts, &paths, wait_for_shutdown_signal()).await?
        }
    };
    Ok(serde_json::to_string_pretty(&val)?)
}

#[cfg(test)]
#[path = "tunnel_cli_tests.rs"]
mod tests;
