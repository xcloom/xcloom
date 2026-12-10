//! Canonical cross-restart relay room reuse decision state machine and 3-stage room acquisition
//! imperative shell (Reuse -> R-5 rotation continuity -> fresh room creation).
//!
//! A restarted `xcloom preview --live` reuses its previous relay room when the newest saved room
//! for the relay was created for the same `.dev` build (baseline `LC_UUID`, bundle ID, optional
//! `--device-udid`) by the same host key, its approved device is the one the relay has paired with
//! it, and it was active within the relay's idle TTL.
//!
//! Concurrency contract: locked read -> unlocked relay check -> fresh locked re-read
//! (`RoomStateFileLock` is never held across network I/O).

use super::inbox::ArtifactIngestHook;
use super::lock::RoomStateFileLock;
use super::pairing::{resolve_host_keypair, ResolvedHostKey};
use super::rotation::{
    saved_room_client, try_continue_relay_room_via_rotation, ContinuedRelayRoom,
    ContinuityRelayRequest,
};
use super::state::{
    find_latest_saved_room_for_relay, forget_stopped_local_room, host_keypair_from_hex,
    load_saved_tunnel_room_from_paths, persist_tunnel_room_state, read_saved_room_file,
    sanitize_room_file_stem, write_private_json_atomic_fsync, SavedTunnelRoomState,
    TunnelStatePaths,
};
use crate::tunnel_client::{EdgeRoomGone, DEFAULT_DEVICE_ACK_TIMEOUT};
use crate::EdgeTunnelHostClient;
use anyhow::{anyhow, Context, Result};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use xcloom_core::edge_tunnel::patch_chain::BaselineUuid;
use xcloom_core::edge_tunnel::{
    constant_time_eq_bytes, fingerprints_match, tunnel_key_fingerprint, EdgePollResponse,
    TrustedDeviceRegistry,
};

// ---------------------------------------------------------------------------
// Pure zero-I/O room-reuse decision state machine
// ---------------------------------------------------------------------------

/// The build a relay room serves. A restart reuses the room only for the same build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomBuild {
    /// `LC_UUID` of the `.dev` app's main executable.
    pub baseline_uuid: BaselineUuid,
    /// Bundle ID the `.dev` app is signed with.
    pub bundle_id: String,
    /// `--device-udid` the session targets, when one was given.
    pub device_udid: Option<String>,
}

impl RoomBuild {
    /// Trims both IDs; an empty `device_udid` means none was given.
    pub fn new(baseline_uuid: BaselineUuid, bundle_id: &str, device_udid: Option<&str>) -> Self {
        Self {
            baseline_uuid,
            bundle_id: bundle_id.trim().to_string(),
            device_udid: device_udid
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .map(str::to_string),
        }
    }
}

/// The device a saved room approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavedDevice<'a> {
    NotApproved,
    /// Key fingerprint of the approved device.
    Approved(&'a str),
    /// The approved device was revoked on this Mac since (`xcloom tunnel devices --revoke`).
    Revoked,
}

/// What is known about a saved room, read under its lock.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SavedRoomFacts<'a> {
    pub host_pubkey_b64: &'a str,
    /// Public key the saved host secret derives; `None` when the secret does not parse.
    pub host_secret_pubkey_b64: Option<&'a str>,
    pub pair_secret: Option<&'a str>,
    /// An R-5 rotation away from this room has not finished (`pending_successor_room_id`).
    pub pending_successor_room_id: Option<&'a str>,
    /// Build the room serves; `None` for rooms saved before it was recorded.
    pub baseline_uuid: Option<&'a str>,
    pub bundle_id: Option<&'a str>,
    pub device_udid: Option<&'a str>,
    pub device: SavedDevice<'a>,
    /// Last change to the room's own saved state ([`room_last_active_unix_secs`]).
    pub last_active_unix_secs: u64,
}

impl fmt::Debug for SavedRoomFacts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SavedRoomFacts")
            .field("host_pubkey_b64", &self.host_pubkey_b64)
            .field("host_secret_pubkey_b64", &self.host_secret_pubkey_b64)
            .field("pair_secret", &self.pair_secret.map(|_| "[REDACTED]"))
            .field("pending_successor_room_id", &self.pending_successor_room_id)
            .field("baseline_uuid", &self.baseline_uuid)
            .field("bundle_id", &self.bundle_id)
            .field("device_udid", &self.device_udid)
            .field("device", &self.device)
            .field("last_active_unix_secs", &self.last_active_unix_secs)
            .finish()
    }
}

/// The device the relay has paired with the room. The relay refuses a second device key once a
/// room is paired, so a room paired with its approved device cannot change devices later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayDevice<'a> {
    NotPaired,
    /// Key fingerprint of the paired device.
    Paired(&'a str),
    /// The paired device is revoked on this Mac.
    Revoked,
    /// The relay reports a pairing without a valid device key.
    InvalidKey,
}

/// What the relay answered about the room (`poll_room_status_once`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayRoomFacts<'a> {
    /// `edge_room_gone`: expired or evicted; it can never carry traffic again.
    Gone,
    Live(RelayDevice<'a>),
}

/// What this session needs the saved room to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoomReuseWant<'a> {
    pub build: &'a RoomBuild,
    pub host_pubkey_b64: &'a str,
    pub now_unix_secs: u64,
    pub idle_ttl_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoomReuseInput<'a> {
    pub saved: Option<SavedRoomFacts<'a>>,
    pub want: RoomReuseWant<'a>,
    /// `None` before the relay was asked.
    pub relay: Option<RelayRoomFacts<'a>>,
}

/// Why a new room is created instead of reusing the saved one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshRoomReason {
    NoSavedRoom,
    PendingSuccessor,
    RoomGone,
    HostKeyChanged,
    HostSecretMismatch,
    NoPairSecret,
    BaselineUnknown,
    BaselineChanged,
    BundleUnknown,
    BundleChanged,
    DeviceChanged,
    NoApprovedDevice,
    DeviceRevoked,
    IdleExpired,
    NotPairedOnRelay,
    PairedDeviceMismatch,
}

impl fmt::Display for FreshRoomReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use FreshRoomReason as R;
        f.write_str(match self {
            R::NoSavedRoom => "no saved room for this relay and host key",
            R::PendingSuccessor => "an R-5 room rotation away from it has not finished",
            R::RoomGone => "the relay no longer has it",
            R::HostKeyChanged => "it was created with another host key",
            R::HostSecretMismatch => {
                "its saved host secret is unreadable or belongs to another key"
            }
            R::NoPairSecret => "it has no saved pair secret",
            R::BaselineUnknown => "it was saved before rooms recorded their build",
            R::BaselineChanged => "it serves another build of the app",
            R::BundleUnknown => "it was saved before rooms recorded their bundle ID",
            R::BundleChanged => "it serves another bundle ID",
            R::DeviceChanged => "it was created for another --device-udid",
            R::NoApprovedDevice => "no device was approved on it",
            R::DeviceRevoked => "its device was revoked on this Mac",
            R::IdleExpired => "it was idle longer than the relay keeps a room",
            R::NotPairedOnRelay => "no device is paired with it on the relay",
            R::PairedDeviceMismatch => "the relay has another device paired with it",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomReuseDecision {
    /// Without the relay's answer: the saved state allows reuse, ask the relay. With it: reuse.
    Reuse,
    Fresh(FreshRoomReason),
}

/// Reuse the saved room only when no R-5 rotation away from it is in flight, the relay still has
/// it, it was created by this host key (and its saved secret derives that key), it serves this
/// build (baseline, bundle ID, and the `--device-udid` when one is given), its approved device is
/// not revoked, it was active within the relay's idle TTL (`now - last_active < idle_ttl_secs`),
/// and the relay has exactly that device paired with it. Baseline UUIDs and UDIDs compare
/// case-insensitively; host keys in constant time. Total and pure.
pub fn decide_room_reuse(input: &RoomReuseInput<'_>) -> RoomReuseDecision {
    use FreshRoomReason as R;
    use RoomReuseDecision::Fresh;
    let want = &input.want;
    let Some(saved) = input.saved.as_ref() else {
        return Fresh(R::NoSavedRoom);
    };
    if saved.pending_successor_room_id.is_some() {
        return Fresh(R::PendingSuccessor);
    }
    let relay_device = match input.relay {
        None => None,
        Some(RelayRoomFacts::Gone) => return Fresh(R::RoomGone),
        Some(RelayRoomFacts::Live(device)) => Some(device),
    };
    let is_host_key = |key: &str| {
        constant_time_eq_bytes(
            key.trim().as_bytes(),
            want.host_pubkey_b64.trim().as_bytes(),
        )
    };
    if !is_host_key(saved.host_pubkey_b64) {
        return Fresh(R::HostKeyChanged);
    }
    if !saved.host_secret_pubkey_b64.is_some_and(is_host_key) {
        return Fresh(R::HostSecretMismatch);
    }
    if saved.pair_secret.is_none_or(|s| s.trim().is_empty()) {
        return Fresh(R::NoPairSecret);
    }
    let Some(baseline) = saved.baseline_uuid else {
        return Fresh(R::BaselineUnknown);
    };
    if !baseline
        .trim()
        .eq_ignore_ascii_case(want.build.baseline_uuid.as_str())
    {
        return Fresh(R::BaselineChanged);
    }
    let Some(bundle_id) = saved.bundle_id else {
        return Fresh(R::BundleUnknown);
    };
    if bundle_id.trim() != want.build.bundle_id.trim() {
        return Fresh(R::BundleChanged);
    }
    if let Some(udid) = want.build.device_udid.as_deref()
        && !saved
            .device_udid
            .is_some_and(|s| s.trim().eq_ignore_ascii_case(udid.trim()))
    {
        return Fresh(R::DeviceChanged);
    }
    let approved = match saved.device {
        SavedDevice::NotApproved => return Fresh(R::NoApprovedDevice),
        SavedDevice::Revoked => return Fresh(R::DeviceRevoked),
        SavedDevice::Approved(fp) => fp,
    };
    if want
        .now_unix_secs
        .saturating_sub(saved.last_active_unix_secs)
        >= want.idle_ttl_secs
    {
        return Fresh(R::IdleExpired);
    }
    match relay_device {
        None => RoomReuseDecision::Reuse,
        Some(RelayDevice::NotPaired) => Fresh(R::NotPairedOnRelay),
        Some(RelayDevice::Revoked) => Fresh(R::DeviceRevoked),
        Some(RelayDevice::InvalidKey) => Fresh(R::PairedDeviceMismatch),
        Some(RelayDevice::Paired(fp)) if fingerprints_match(approved, fp) => {
            RoomReuseDecision::Reuse
        }
        Some(RelayDevice::Paired(_)) => Fresh(R::PairedDeviceMismatch),
    }
}

/// When a room was last active: its own state file's mtime, or the active-room copy's mtime when
/// that copy is this room's. Another room's activity never counts. Pure.
pub(crate) fn room_last_active_unix_secs(
    room_id: &str,
    room_file_mtime: Option<u64>,
    active_copy: Option<(&str, u64)>,
) -> u64 {
    let active = active_copy
        .filter(|(id, _)| *id == room_id)
        .map(|(_, mtime)| mtime);
    room_file_mtime.into_iter().chain(active).max().unwrap_or(0)
}

/// Baseline of a `.dev` build of `app`: the canonical code image `LC_UUID` (`SingleBinary`,
/// `<Exec>.debug.dylib`, or `XcloomTwoLayer`), which re-signing and load-command injection keep.
/// `None` when the bundle has no readable code image.
pub fn app_baseline_uuid(app: &Path) -> Option<BaselineUuid> {
    xcloom_core::macho::resolve_app_code_uuid(app)
        .ok()
        .and_then(|id| id.baseline_uuid().ok())
}

// ---------------------------------------------------------------------------
// Imperative shell for room reuse & 3-stage relay room acquisition
// ---------------------------------------------------------------------------

/// The relay's idle TTL (`relay-protocol.json` `default_room_idle_ttl_secs`).
pub(crate) fn relay_idle_ttl_secs() -> u64 {
    xcloom_edge_relay::DEFAULT_ROOM_TTL.as_secs()
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn file_mtime_unix_secs(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .map(unix_secs)
}

pub(crate) fn saved_room_last_active_unix_secs(paths: &TunnelStatePaths, room_id: &str) -> u64 {
    let room_file = paths
        .rooms_dir
        .join(format!("{}.json", sanitize_room_file_stem(room_id)));
    let active_room_id = read_saved_room_file(&paths.active_file).map(|s| s.room_id);
    room_last_active_unix_secs(
        room_id,
        file_mtime_unix_secs(&room_file),
        active_room_id
            .as_deref()
            .zip(file_mtime_unix_secs(&paths.active_file)),
    )
}

/// A saved room read under its lock, with the derived facts [`decide_room_reuse`] needs.
struct LockedRoomRead {
    saved: SavedTunnelRoomState,
    host_secret_pubkey_b64: Option<String>,
    approved_fingerprint: Option<String>,
    registry: TrustedDeviceRegistry,
    last_active_unix_secs: u64,
}

impl LockedRoomRead {
    /// Call with the room's [`RoomStateFileLock`] held.
    fn load(
        lock: &RoomStateFileLock,
        paths: &TunnelStatePaths,
        room_id: &str,
    ) -> Result<Option<Self>> {
        lock.assert_room(room_id);
        let Some(saved) =
            load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(room_id))
                .filter(|s| s.room_id == room_id)
        else {
            return Ok(None);
        };
        let registry = TrustedDeviceRegistry::load_or_default(&paths.trusted_devices_file())
            .context("reading this Mac's trusted devices")?;
        Ok(Some(Self {
            host_secret_pubkey_b64: host_keypair_from_hex(&saved.host_secret_hex)
                .ok()
                .map(|kp| kp.public_key_x963_b64()),
            approved_fingerprint: saved
                .approved_device_fingerprint
                .as_deref()
                .map(str::trim)
                .filter(|fp| !fp.is_empty())
                .map(str::to_string),
            last_active_unix_secs: saved_room_last_active_unix_secs(paths, room_id),
            registry,
            saved,
        }))
    }

    fn facts(&self) -> SavedRoomFacts<'_> {
        let s = &self.saved;
        SavedRoomFacts {
            host_pubkey_b64: &s.host_pubkey_x963_b64,
            host_secret_pubkey_b64: self.host_secret_pubkey_b64.as_deref(),
            pair_secret: s.pair_secret.as_deref(),
            pending_successor_room_id: s.pending_successor_room_id.as_deref(),
            baseline_uuid: s.baseline_uuid.as_deref(),
            bundle_id: s.bundle_id.as_deref(),
            device_udid: s.device_udid.as_deref(),
            device: match self.approved_fingerprint.as_deref() {
                None => SavedDevice::NotApproved,
                Some(fp) if self.registry.is_revoked(fp) => SavedDevice::Revoked,
                Some(fp) => SavedDevice::Approved(fp),
            },
            last_active_unix_secs: self.last_active_unix_secs,
        }
    }
}

/// The relay's answer about the room, before revocation is looked up.
enum RelayAnswer {
    Gone,
    Live(PairedKey),
}

impl RelayAnswer {
    fn facts<'a>(&'a self, registry: &TrustedDeviceRegistry) -> RelayRoomFacts<'a> {
        match self {
            Self::Gone => RelayRoomFacts::Gone,
            Self::Live(key) => RelayRoomFacts::Live(key.facts(registry)),
        }
    }
}

/// The paired device as the relay reports it.
enum PairedKey {
    None,
    Fingerprint(String),
    Invalid,
}

impl PairedKey {
    fn of(snap: &EdgePollResponse) -> Self {
        let key = snap
            .device_pubkey_x963_b64
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty());
        match (snap.paired, key) {
            (false, None) => Self::None,
            (_, Some(key)) => tunnel_key_fingerprint(key).map_or(Self::Invalid, Self::Fingerprint),
            (true, None) => Self::Invalid,
        }
    }

    fn facts<'a>(&'a self, registry: &TrustedDeviceRegistry) -> RelayDevice<'a> {
        match self {
            Self::None => RelayDevice::NotPaired,
            Self::Invalid => RelayDevice::InvalidKey,
            Self::Fingerprint(fp) if registry.is_revoked(fp) => RelayDevice::Revoked,
            Self::Fingerprint(fp) => RelayDevice::Paired(fp),
        }
    }
}

/// A saved room reattached for this session.
pub struct ReusedRelayRoom {
    pub room_id: String,
    pub room_token: String,
    pub pair_secret: String,
    pub host_pubkey_x963_b64: String,
    pub saved_key_path: PathBuf,
    pub client: EdgeTunnelHostClient,
}

pub(crate) enum RoomReuseOutcome {
    Reused(Box<ReusedRelayRoom>),
    Fresh(FreshRoomReason),
}

/// The session asking to reattach to its saved relay room.
pub(crate) struct RoomReuseRequest<'a> {
    pub(crate) paths: &'a TunnelStatePaths,
    pub(crate) device_relay_url: &'a str,
    pub(crate) host_api_base: &'a str,
    pub(crate) create_room_token: Option<&'a str>,
    pub(crate) host_scalar: &'a [u8; 32],
    pub(crate) host_pubkey_b64: &'a str,
    pub(crate) build: &'a RoomBuild,
}

impl RoomReuseRequest<'_> {
    fn decide(
        &self,
        room: Option<&LockedRoomRead>,
        relay: Option<RelayRoomFacts<'_>>,
    ) -> RoomReuseDecision {
        decide_room_reuse(&RoomReuseInput {
            saved: room.map(LockedRoomRead::facts),
            want: RoomReuseWant {
                build: self.build,
                host_pubkey_b64: self.host_pubkey_b64,
                now_unix_secs: unix_secs(SystemTime::now()),
                idle_ttl_secs: relay_idle_ttl_secs(),
            },
            relay,
        })
    }
}

/// Reattach to the saved room when [`decide_room_reuse`] allows it. The room lock is held while
/// the saved state is read and while the outcome is committed, never across the relay call. A
/// room the relay reports gone is forgotten; a reused room becomes the active room. `Err` means
/// the saved room or the relay could not be read (the caller reports it and creates a new room).
pub(crate) async fn try_reuse_relay_room(req: &RoomReuseRequest<'_>) -> Result<RoomReuseOutcome> {
    use RoomReuseOutcome::Fresh;
    let paths = req.paths;
    let Some(candidate) =
        find_latest_saved_room_for_relay(paths, req.device_relay_url, req.host_pubkey_b64)
    else {
        return Ok(Fresh(FreshRoomReason::NoSavedRoom));
    };
    let room_id = candidate.room_id;

    let room = {
        let lock = RoomStateFileLock::for_room(&paths.rooms_dir, &room_id).await?;
        let read = LockedRoomRead::load(&lock, paths, &room_id)?;
        match (req.decide(read.as_ref(), None), read) {
            (RoomReuseDecision::Reuse, Some(room)) => room,
            (RoomReuseDecision::Fresh(reason), _) => return Ok(Fresh(reason)),
            (RoomReuseDecision::Reuse, None) => return Ok(Fresh(FreshRoomReason::NoSavedRoom)),
        }
    };
    let mut client = saved_room_client(req.device_relay_url, req.create_room_token)?
        .with_persistent_host_scalar(Some(*req.host_scalar));
    attach_saved_room(&mut client, req.host_api_base, &room.saved)?;
    let answer = match client.poll_room_status_once().await {
        Ok(snap) => RelayAnswer::Live(PairedKey::of(&snap)),
        Err(err) if err.downcast_ref::<EdgeRoomGone>().is_some() => RelayAnswer::Gone,
        Err(err) => {
            return Err(err.context(format!("asking the relay about saved room {room_id}")));
        }
    };

    let lock = RoomStateFileLock::for_room(&paths.rooms_dir, &room_id).await?;
    let Some(room) = LockedRoomRead::load(&lock, paths, &room_id)? else {
        return Ok(Fresh(FreshRoomReason::NoSavedRoom));
    };
    match req.decide(Some(&room), Some(answer.facts(&room.registry))) {
        RoomReuseDecision::Fresh(FreshRoomReason::RoomGone) => {
            forget_stopped_local_room(paths, &room_id);
            Ok(Fresh(FreshRoomReason::RoomGone))
        }
        RoomReuseDecision::Fresh(reason) => Ok(Fresh(reason)),
        RoomReuseDecision::Reuse => {
            // The room file may have changed while the relay was asked (another process saved
            // its sequence numbers or a new pair secret): hand on what it holds now.
            let pair_secret = attach_saved_room(&mut client, req.host_api_base, &room.saved)?;
            write_private_json_atomic_fsync(&paths.active_file, &room.saved)
                .context("making the reused relay room the active room")?;
            let saved = room.saved;
            Ok(RoomReuseOutcome::Reused(Box::new(ReusedRelayRoom {
                saved_key_path: paths
                    .rooms_dir
                    .join(format!("{}.json", sanitize_room_file_stem(&room_id))),
                room_id,
                room_token: saved.room_token,
                pair_secret,
                host_pubkey_x963_b64: saved.host_pubkey_x963_b64,
                client: client.with_ack_timeout(Some(DEFAULT_DEVICE_ACK_TIMEOUT)),
            })))
        }
    }
}

/// Point `client` at the room `saved` describes: its token, host key and pair secret, and its
/// saved sequence numbers (merged, never moved back). Returns the trimmed pair secret.
fn attach_saved_room(
    client: &mut EdgeTunnelHostClient,
    host_api_base: &str,
    saved: &SavedTunnelRoomState,
) -> Result<String> {
    let pair_secret = saved
        .pair_secret
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    client.restore_state(&saved.session_state)?;
    client.attach_existing_room(
        host_api_base,
        &saved.room_id,
        &saved.room_token,
        host_keypair_from_hex(&saved.host_secret_hex)?,
        Some(&pair_secret),
    )?;
    Ok(pair_secret)
}

/// Record that `room_id` serves `build` (baseline, bundle ID, `--device-udid`), so the next
/// restart for the same build can reuse it.
pub async fn record_room_baseline(
    paths: &TunnelStatePaths,
    room_id: &str,
    build: &RoomBuild,
) -> Result<()> {
    let _lock = RoomStateFileLock::for_room(&paths.rooms_dir, room_id).await?;
    let mut saved: SavedTunnelRoomState =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(room_id))
            .filter(|s| s.room_id == room_id)
            .with_context(|| format!("no saved state for room '{room_id}'"))?;
    let baseline_uuid = Some(build.baseline_uuid.as_str().to_string());
    let bundle_id = Some(build.bundle_id.trim())
        .filter(|b| !b.is_empty())
        .map(str::to_string);
    if saved.baseline_uuid == baseline_uuid
        && saved.bundle_id == bundle_id
        && saved.device_udid == build.device_udid
    {
        return Ok(());
    }
    saved.baseline_uuid = baseline_uuid;
    saved.bundle_id = bundle_id;
    saved.device_udid = build.device_udid.clone();
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &saved)
}

// ---------------------------------------------------------------------------
// High-level relay room acquisition state machine (Reuse -> R-5 Rotate -> Create Fresh)
// ---------------------------------------------------------------------------

/// A freshly created room on an external relay, before caller-specific local persistence.
pub struct CreatedRelayRoom {
    pub room_id: String,
    pub room_token: String,
    pub pair_secret: String,
    pub host_pubkey_x963_b64: String,
    pub host_key: ResolvedHostKey,
    pub client: EdgeTunnelHostClient,
}

/// Non-fatal explanation when a saved relay room was present but could not be reused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReuseNotice {
    Refused(FreshRoomReason),
    ProbeFailed(String),
}

impl fmt::Display for ReuseNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(reason) => write!(f, "{reason}"),
            Self::ProbeFailed(detail) => f.write_str(detail),
        }
    }
}

/// Outcome of [`acquire_relay_room_for_session`]: reattached an identical-build room, rotated an
/// actively connected device via R-5 continuity, or allocated a brand-new room on the relay.
pub enum AcquiredRelayRoom {
    Reused(Box<ReusedRelayRoom>),
    Continued(Box<ContinuedRelayRoom>),
    Created(Box<CreatedRelayRoom>),
}

/// Structured result returned by [`acquire_relay_room_for_session`] so CLI adapters handle
/// terminal messaging without library-level stderr I/O.
pub struct AcquireRelayRoomResult {
    pub room: AcquiredRelayRoom,
    pub reuse_notice: Option<ReuseNotice>,
}

/// Inputs to the 3-stage relay room acquisition state machine used by `xcloom preview`.
pub struct AcquireRelayRoomRequest<'a> {
    pub paths: &'a TunnelStatePaths,
    pub device_relay_url: &'a str,
    pub host_api_base: &'a str,
    pub auth_token: &'a str,
    pub ephemeral_host_key: bool,
    pub live: bool,
    pub live_room_build: Option<&'a RoomBuild>,
}

/// Acquire an E2EE relay room in priority order:
/// 1. Reuse the newest saved room for the same `.dev` build and persistent host key (`decide_room_reuse`).
/// 2. Continue an actively polling paired device via R-5 `rotate_room`.
/// 3. Allocate a new room on the relay.
pub async fn acquire_relay_room_for_session(
    req: &AcquireRelayRoomRequest<'_>,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Result<AcquireRelayRoomResult> {
    let resolved_host = resolve_host_keypair(req.paths, req.ephemeral_host_key)?;
    let pub_b64 = resolved_host.keypair.public_key_x963_b64();
    let mut reuse_notice = None;
    if let Some(build) = req.live_room_build.filter(|_| resolved_host.is_persistent) {
        match try_reuse_relay_room(&RoomReuseRequest {
            paths: req.paths,
            device_relay_url: req.device_relay_url,
            host_api_base: req.host_api_base,
            create_room_token: Some(req.auth_token),
            host_scalar: resolved_host.scalar_bytes(),
            host_pubkey_b64: &pub_b64,
            build,
        })
        .await
        {
            Ok(RoomReuseOutcome::Reused(r)) => {
                return Ok(AcquireRelayRoomResult {
                    room: AcquiredRelayRoom::Reused(r),
                    reuse_notice: None,
                });
            }
            Ok(RoomReuseOutcome::Fresh(FreshRoomReason::NoSavedRoom)) => {}
            Ok(RoomReuseOutcome::Fresh(reason)) => {
                reuse_notice = Some(ReuseNotice::Refused(reason));
            }
            Err(err) => {
                reuse_notice = Some(ReuseNotice::ProbeFailed(format!("{err:#}")));
            }
        }
    }
    if req.live
        && resolved_host.is_persistent
        && let Some(cont) = try_continue_relay_room_via_rotation(
            &ContinuityRelayRequest {
                paths: req.paths,
                device_relay_url: req.device_relay_url,
                host_api_base: req.host_api_base,
                create_room_token: Some(req.auth_token),
                host_scalar: resolved_host.scalar_bytes(),
                host_pubkey_b64: &pub_b64,
            },
            on_artifacts,
        )
        .await
    {
        return Ok(AcquireRelayRoomResult {
            room: AcquiredRelayRoom::Continued(Box::new(cont)),
            reuse_notice,
        });
    }
    let mut creator = EdgeTunnelHostClient::new()?
        .with_create_room_token(Some(req.auth_token.to_string()))
        .with_auto_rotate(false)
        .with_persistent_host_scalar(resolved_host.persistent_scalar())
        .with_device_relay_url(Some(req.device_relay_url.to_string()));
    let (room_id, room_token, _, pair_payload) = creator
        .create_room_with_keypair(req.host_api_base, None, resolved_host.keypair.clone())
        .await
        .with_context(|| {
            format!(
                "XCLOOM-PREVIEW-RELAY-UNAVAILABLE: failed to create E2EE preview room on relay '{}'",
                req.device_relay_url
            )
        })?;
    let pair_secret = pair_payload.pair_secret.ok_or_else(|| {
        anyhow!("XCLOOM-PREVIEW-RELAY-UNAVAILABLE: relay room creation returned no pair_secret")
    })?;
    Ok(AcquireRelayRoomResult {
        room: AcquiredRelayRoom::Created(Box::new(CreatedRelayRoom {
            room_id,
            room_token,
            pair_secret,
            host_pubkey_x963_b64: pub_b64,
            host_key: resolved_host,
            client: creator,
        })),
        reuse_notice,
    })
}

#[cfg(test)]
#[path = "reuse_tests.rs"]
mod tests;
