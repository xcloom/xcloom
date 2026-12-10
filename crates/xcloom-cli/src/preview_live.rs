//! Live device preview & hot-reload session wiring for `xcloom preview --live`.
//!
//! Connects `xcloom_pack::live_preview::LivePreviewSession` (scheduling, the patch chain, the
//! device reconciler and the event stream) to `xcloom_direct::build_direct_hot_dylib` and
//! `xcloom_sim::EdgeTunnelHostClient` over E2EE HTTPS/2 relay rooms.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use xcloom_core::edge_tunnel::patch_chain::{BaselineUuid, DeviceState, PatchChainMeta};
use xcloom_core::process_guard::{CancelToken, Canceled};
use xcloom_direct::{
    build_direct_hot_dylib, commit_hot_index_additions, DirectHotPatchOptions,
    DirectResourceChangeFile, HotIndexAddition, HotRunControl,
};
use xcloom_pack::live_preview::full_ota::OtaFailPhase;
use xcloom_pack::live_preview::session_ipc::LiveSessionPaths;
use xcloom_pack::live_preview::{
    render_live_preview_banner, ChainPatch, ChangedFilesBatch, DeliveryReport, ErrorPhase,
    FileChangeKind, FsNotifyLiveWatcher, FullRebuildOutcome, LinkAck, LinkRejection,
    LiveCompileOutcome, LiveEvent, LiveEventKind, LivePreviewConfig, LivePreviewSession,
    LivePreviewStats, LiveReloadBackend, PatchSegments,
};
use xcloom_sign::SigningMaterial;
use xcloom_sim::tunnel_client::DEFAULT_DEVICE_ACK_TIMEOUT;
use xcloom_sim::{EdgeTunnelHostClient, TunnelDeviceAck, TunnelPayloadKind};

#[path = "preview_live_artifacts.rs"]
pub(crate) mod artifacts;
#[path = "preview_live_feedback_command.rs"]
pub(crate) mod feedback_command;
#[path = "preview_live_output.rs"]
mod output;
pub(crate) use output::LiveOutput;
use output::{render_artifacts, render_events, LoopRecord, Rendered};
#[path = "preview_live_feedback_inbox.rs"]
pub(crate) mod feedback_inbox;
use crate::tunnel_cli::status_wait;
#[path = "preview_live_resources.rs"]
mod resources;
use resources::{refresh_xcstrings_snapshots, snapshot_repo_xcstrings};
#[path = "preview_live_symbols.rs"]
pub(crate) mod symbols;
#[path = "preview_live_upgrade.rs"]
pub(crate) mod upgrade;

/// File-watcher backend for `xcloom preview --live`.
/// Production runs use [`Self::NATIVE`] (`poll_interval: None`, native OS watcher); tests may
/// supply `poll_interval: Some(interval)` so the session still constructs its watcher lazily
/// against the canonicalized, rebased `cfg.repo_root` and `cfg.watch_extensions` without
/// triggering macOS `fseventsd` teardown stalls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LiveWatcherSpec {
    pub(crate) poll_interval: Option<Duration>,
}

impl LiveWatcherSpec {
    pub(crate) const NATIVE: Self = Self {
        poll_interval: None,
    };
}

/// Parameters passed from `xcloom preview` into the `--live` watch-and-hot-reload loop.
pub(crate) struct LivePreviewSessionParams {
    pub(crate) repo_dir: PathBuf,
    pub(crate) scheme: Option<String>,
    pub(crate) bundle_id: String,
    pub(crate) device_label: String,
    pub(crate) tunnel_url: String,
    pub(crate) team_id: String,
    pub(crate) signing_material: SigningMaterial,
    pub(crate) keychain_identity_sha1: Option<String>,
    pub(crate) tunnel_client: EdgeTunnelHostClient,
    /// Which device may receive patches (approval by fingerprint).
    pub(crate) device_gate: LiveDeviceGate,
    /// The quick tunnel the device reaches the room through; the session stops if it exits.
    pub(crate) cloudflared: Option<xcloom_core::edge_tunnel::CloudflaredTunnelHandle>,
    /// Optional startup warning (for example when a prebuilt `--target` lacks Swift `TX` slots).
    pub(crate) startup_warning: Option<String>,
    /// Directory where incoming device artifacts (`voice_pin`, `repro_blackbox_xclr`) are stored.
    pub(crate) artifacts_dir: Option<PathBuf>,
    /// Build variant whose Direct Engine `hot-index.json` backs live hot-patches (isolated per
    /// 3D `variant_id`, zero repo mirroring).
    pub(crate) build_variant: xcloom_direct::BuildVariant,
    /// Optional local preview hub `/v1/preview/needs-full-ota` wiring for structural edits.
    pub(crate) full_ota_upgrade: Option<upgrade::LiveFullOtaUpgradeConfig>,
    pub(crate) debounce_ms: u64,
    pub(crate) max_consecutive_failures: usize,
    pub(crate) once: bool,
    /// `--manual-apply`: compile only when `xcloom hot apply` asks.
    pub(crate) manual_apply: bool,
    /// Where status lines and NDJSON events go.
    pub(crate) output: LiveOutput,
    /// Stops the session like Ctrl-C (an MCP `xcloom_ota` `stop`).
    pub(crate) stop_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    /// The session directory's lock, when the caller took it already (an MCP session checks
    /// for a running one before it answers).
    pub(crate) session_lock: Option<xcloom_pack::live_preview::session_ipc::SessionLock>,
    /// `--on-feedback <CMD>`: run for each new `events.jsonl` line, the line on stdin.
    pub(crate) on_feedback: Option<String>,
    /// `--device-udid`: the device whose system crash reports are matched to a `.dev` crash.
    pub(crate) device_udid: Option<String>,
    /// Watcher backend constructed lazily once `cfg.repo_root` is canonicalized and rebased.
    pub(crate) watcher_spec: LiveWatcherSpec,
}

/// Approval gate for the device paired with the preview room: a patch is pushed only after the
/// device's key fingerprint matches the room's saved approval, `accept_device`, or a TTY prompt.
#[derive(Debug, Clone)]
pub(crate) struct LiveDeviceGate {
    pub(crate) room_id: String,
    pub(crate) accept_device: Option<String>,
    pub(crate) state_paths: crate::tunnel_cli::TunnelStatePaths,
    /// Shared tracker updated whenever R-5 rotation moves a local-hub preview to a new `room_id`,
    /// so the local-hub shutdown guard always cleans up the latest active room.
    pub(crate) active_room_id: Option<std::sync::Arc<std::sync::Mutex<String>>>,
}

/// The direct-engine work dir (holding `hot-index.json`) for a repository.
pub(crate) fn resolve_direct_hot_work_dir(repo_real: &Path) -> PathBuf {
    crate::hot_reload_cli::resolve_direct_hot_work_dir(repo_real)
}

/// The live session directory (`state.json`, `events.ndjson`, `apply.trigger`, the patch chain)
/// for a repository, as `xcloom hot apply|wait|status` find it.
pub(crate) fn live_session_paths_for_repo(repo_real: &Path) -> LiveSessionPaths {
    LiveSessionPaths::for_work_dir(&resolve_direct_hot_work_dir(repo_real))
}

/// The session directory `run_live_preview_loop(params)` owns: always keyed off the watched
/// repository root so `xcloom hot apply|wait|status` (and concurrent session locks) resolve to
/// one canonical path regardless of `--source-tags` or `--no-overlay`.
pub(crate) fn live_session_paths_for(
    params: &LivePreviewSessionParams,
) -> Result<LiveSessionPaths> {
    let repo = fs::canonicalize(&params.repo_dir)
        .with_context(|| format!("resolving repo {}", params.repo_dir.display()))?;
    Ok(live_session_paths_for_repo(
        &crate::project_detect::rebase_to_native_ios_subdir(repo),
    ))
}

/// `(app_bundle_path, executable_path)` for the iOS app target a direct build recorded in
/// `<work_dir>/hot-index.json`.
fn hot_index_app_target(work_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let index_path = work_dir.join("hot-index.json");
    let index = xcloom_direct::read_hot_index_json(&index_path)?;
    index
        .targets
        .iter()
        .filter(|t| t.platform.eq_ignore_ascii_case("ios"))
        .find(|t| !t.is_appex && !t.is_local_spm && !t.app_bundle_path.as_os_str().is_empty())
        .map(|t| (t.app_bundle_path.clone(), t.executable_path.clone()))
        .with_context(|| {
            format!(
                "{} lists no iOS app target; run `xcloom preview --live` to build one",
                index_path.display()
            )
        })
}

/// Resolve the iOS app target in `<work_dir>/hot-index.json` via `from_app`, falling back to
/// `from_exe` only when the bundle directory has no `Info.plist` (minimal fixture bundles).
fn with_hot_index_app_or_exe<T>(
    work_dir: &Path,
    from_app: impl FnOnce(&Path) -> Result<T>,
    from_exe: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    let (app_bundle, exe) = hot_index_app_target(work_dir)?;
    match from_app(&app_bundle) {
        Ok(value) => Ok(value),
        Err(err)
            if matches!(
                err.downcast_ref::<xcloom_core::macho::CodeIdentityError>(),
                Some(xcloom_core::macho::CodeIdentityError::MissingInfoPlist(_))
            ) =>
        {
            from_exe(&exe)
        }
        Err(err) => Err(err),
    }
}

/// Distinct Mach-O binaries (launch executable and active code image) for the iOS app target
/// recorded in `<work_dir>/hot-index.json`.
pub(crate) fn hot_index_app_binaries(work_dir: &Path) -> Result<Vec<PathBuf>> {
    let observed = with_hot_index_app_or_exe(
        work_dir,
        xcloom_core::macho::observe_app_layout,
        xcloom_core::macho::observe_executable_code_image,
    )?;
    Ok(observed
        .all_macho_binaries()
        .into_iter()
        .map(Path::to_path_buf)
        .collect())
}

/// Canonical `LC_UUID` of the active code image for the iOS app a direct build recorded in
/// `<work_dir>/hot-index.json`: the baseline hot patches are compiled against.
pub(crate) fn hot_index_baseline_uuid(work_dir: &Path) -> Result<BaselineUuid> {
    with_hot_index_app_or_exe(
        work_dir,
        xcloom_core::macho::resolve_app_code_uuid,
        xcloom_core::macho::resolve_executable_code_uuid,
    )?
    .baseline_uuid()
}

/// Classified plan for one scheduled [`ChangedFilesBatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LiveReloadBatchPlan {
    /// One or more `.swift` files were deleted; pass the deleted path through to
    /// `build_direct_hot_dylib` so its index-aware `requires_full_rebuild` path handles it, while
    /// still classifying any co-occurring resource edits (fail closed if any resource blocks).
    DeletedSwift {
        primary_abs_path: PathBuf,
        rel_paths: Vec<String>,
        resource_files: Vec<DirectResourceChangeFile>,
    },
    /// Compile modified/created Swift files (single explicit path or auto-detected multi-file set).
    CompileSwift { target_file: PathBuf },
    /// Build and push an incremental C-1 resource patch (`XCLRP1`) without touching the code chain.
    ResourcePatch {
        resource_files: Vec<DirectResourceChangeFile>,
    },
    /// Batch contains both modified Swift files and C-1 resource candidates: validate and package
    /// the resources first (fail closed to full rebuild if blocked), compile Swift, and deliver both.
    MixedSwiftAndResources {
        target_file: PathBuf,
        resource_files: Vec<DirectResourceChangeFile>,
    },
}

pub(crate) fn classify_live_reload_batch(batch: &ChangedFilesBatch) -> LiveReloadBatchPlan {
    let mut deleted_swift: Vec<(PathBuf, String)> = Vec::new();
    let mut active_swift = Vec::new();
    let mut resource_files: Vec<DirectResourceChangeFile> = Vec::new();
    for entry in &batch.files {
        if entry.is_hot_swift() {
            if entry.kind == FileChangeKind::Deleted {
                deleted_swift.push((entry.abs_path.clone(), entry.rel_path.clone()));
            } else {
                active_swift.push(entry.abs_path.clone());
            }
        } else if entry.is_hot_resource_candidate() {
            let abs = if entry.abs_path.as_os_str().is_empty() {
                PathBuf::from(&entry.rel_path)
            } else {
                entry.abs_path.clone()
            };
            resource_files.push(DirectResourceChangeFile {
                path: abs,
                is_deletion: entry.kind == FileChangeKind::Deleted,
                previous_xcstrings_json: None,
            });
        }
    }

    if let Some((primary_abs_path, _)) = deleted_swift.first().cloned() {
        let rel_paths = deleted_swift.into_iter().map(|(_, rel)| rel).collect();
        return LiveReloadBatchPlan::DeletedSwift {
            primary_abs_path,
            rel_paths,
            resource_files,
        };
    }

    if active_swift.is_empty() && !resource_files.is_empty() {
        return LiveReloadBatchPlan::ResourcePatch { resource_files };
    }

    // When a single Swift file changed, pass it explicitly; otherwise let `build_direct_hot_dylib`
    // auto-detect all modified Swift files since the last direct build.
    let target_file = if active_swift.len() == 1 {
        active_swift[0].clone()
    } else {
        PathBuf::new()
    };
    if !resource_files.is_empty() {
        return LiveReloadBatchPlan::MixedSwiftAndResources {
            target_file,
            resource_files,
        };
    }
    LiveReloadBatchPlan::CompileSwift { target_file }
}

/// The device's answer to one hot-patch envelope, read from the decrypted receipt: the
/// [`TunnelDeviceAck`] fields, the state the device reports, and, on a refusal, the stage that
/// refused (`dlopen` or `rebind`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DeviceAnswer {
    pub(crate) ack: TunnelDeviceAck,
    pub(crate) device: Option<DeviceState>,
    pub(crate) phase: Option<ErrorPhase>,
}

/// Parse a decrypted device receipt. A `device_state` that is present but malformed fails the
/// answer (fail closed); one that is absent means the `.dev` app predates the patch chain.
pub(crate) fn parse_device_answer(plain: &[u8]) -> Result<DeviceAnswer> {
    let value: serde_json::Value =
        serde_json::from_slice(plain).context("decoding device receipt")?;
    let ack: TunnelDeviceAck =
        serde_json::from_value(value.clone()).context("decoding device receipt")?;
    let device = match value.get("device_state") {
        Some(v) if !v.is_null() => Some(DeviceState::from_json(v)?),
        _ => None,
    };
    let phase = match value.get("phase").and_then(|p| p.as_str()) {
        Some("rebind") => Some(ErrorPhase::Rebind),
        Some("dlopen") => Some(ErrorPhase::Dlopen),
        Some("timeout") => Some(ErrorPhase::Timeout),
        Some("delivery") => Some(ErrorPhase::Delivery),
        _ if !ack.ok => Some(ErrorPhase::Dlopen),
        _ => None,
    };
    Ok(DeviceAnswer { ack, device, phase })
}

/// A device-reported duration in whole milliseconds; a negative or non-finite value (a broken
/// device clock) counts as 0.
fn device_ms(ms: f64) -> u64 {
    if ms.is_finite() && ms > 0.0 {
        ms.round() as u64
    } else {
        0
    }
}

/// A device state the `.dev` app sent on its own (a `hello`, `heartbeat` or `state_sync`
/// message: a `device_state` object and no `ack_seq`, or `ack_seq` 0), or `None` for any other
/// payload.
pub(crate) fn parse_device_state_payload(plain: &[u8]) -> Option<Result<DeviceState>> {
    let value: serde_json::Value = serde_json::from_slice(plain).ok()?;
    let state = value.get("device_state").filter(|v| v.is_object())?;
    if value.get("ack_seq").and_then(|s| s.as_u64()).unwrap_or(0) != 0 {
        return None;
    }
    Some(DeviceState::from_json(state).map_err(anyhow::Error::from))
}

/// Production [`LiveReloadBackend`] compiling modified Swift files via `xcloom-direct` and
/// delivering signed `.dylib` chain links over an authenticated E2EE `EdgeTunnelHostClient`.
pub(crate) struct PreviewHotTunnelBackend {
    repo_real: PathBuf,
    work_dir: PathBuf,
    artifacts_dir: PathBuf,
    full_ota_upgrade: Option<upgrade::LiveFullOtaUpgradeConfig>,
    scheme: Option<String>,
    team_id: String,
    signing_material: SigningMaterial,
    keychain_identity_sha1: Option<String>,
    tunnel_client: EdgeTunnelHostClient,
    device_gate: LiveDeviceGate,
    rt_handle: tokio::runtime::Handle,
    cancel_rx: tokio::sync::watch::Receiver<bool>,
    pair_timeout: Duration,
    ack_timeout: Duration,
    last_full_ota: Option<upgrade::FullOtaUpgradeReceipt>,
    last_inbox_poll: Option<Instant>,
    device_approved_for_inbox: bool,
    /// Device states and artifacts read from the inbox, until the session and the loop take them.
    polled_states: Vec<DeviceState>,
    polled_artifacts: Vec<artifacts::DevicePayloadDisposition>,
    /// Asks about a newly paired, unapproved device on this terminal without blocking the loop.
    approval_prompt: crate::tunnel_cli::pairing::DeviceApprovalPrompter,
    /// `--on-feedback`: handed each new `events.jsonl` line.
    feedback_command: Option<feedback_command::FeedbackCommand>,
    /// Where crash reports find the device's system crash reports.
    device_udid: Option<String>,
    bundle_id: Option<String>,
    /// A full OTA published to the relay room, recorded on the room once the device installs it
    /// so a restart reuses the room (`preview_cli::room_reuse`).
    room_build_published: Option<crate::preview_cli::room_reuse::RoomBuild>,
    /// Last applied `.xcstrings` bytes keyed by absolute file path, used by C-1 source-language
    /// edit detection (`xcstrings_edit_touches_source_language`).
    xcstrings_snapshots: BTreeMap<PathBuf, Vec<u8>>,
    /// Session-wide applied resource paths (`path -> is_deletion`) so `resource_stack_full`
    /// recovery can reset and push one cumulative patch.
    session_modified_resources: BTreeMap<PathBuf, bool>,
    /// Set whenever a reset was attempted without a succeeding cumulative push or full rebuild;
    /// forces subsequent resource deliveries to include the full cumulative session union.
    needs_cumulative_repush: bool,
    /// Unapplied resource files from transient mixed-batch delivery failures or rejected Swift
    /// links; cloned (never dropped) at compile entry and removed per-path only after delivery succeeds.
    unapplied_resource_files: BTreeMap<PathBuf, DirectResourceChangeFile>,
    /// Files belonging to the pure-resource patch currently staged for delivery (recorded into
    /// `session_modified_resources` and removed from `unapplied_resource_files` only once delivery succeeds).
    staged_resource_batch: Option<(u64, Vec<DirectResourceChangeFile>)>,
    /// Stashed C-1 resource bundle built alongside a mixed Swift + resource batch, delivered right
    /// after the matching Swift code generation link succeeds (retained on transient delivery error
    /// up to `MAX_RESOURCE_DELIVERY_RETRIES`).
    pending_mixed_resource: Option<PendingMixedResource>,
}

pub(super) struct PendingMixedResource {
    pub(super) generation: u64,
    pub(super) bytes: Vec<u8>,
    pub(super) files: Vec<DirectResourceChangeFile>,
    pub(super) retries: u32,
}

const DEVICE_INBOX_POLL_INTERVAL: Duration = Duration::from_millis(300);

impl PreviewHotTunnelBackend {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        repo_real: &Path,
        scheme: Option<String>,
        team_id: String,
        signing_material: SigningMaterial,
        keychain_identity_sha1: Option<String>,
        tunnel_client: EdgeTunnelHostClient,
        device_gate: LiveDeviceGate,
        rt_handle: tokio::runtime::Handle,
        cancel_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Self {
        Self {
            repo_real: repo_real.to_path_buf(),
            work_dir: resolve_direct_hot_work_dir(repo_real),
            artifacts_dir: preview_artifacts_dir_for_repo(repo_real),
            full_ota_upgrade: None,
            scheme,
            team_id,
            signing_material,
            keychain_identity_sha1,
            tunnel_client: tunnel_client.defer_device_ack_to_caller(),
            device_gate,
            rt_handle,
            cancel_rx,
            pair_timeout: Duration::from_secs(60),
            ack_timeout: DEFAULT_DEVICE_ACK_TIMEOUT,
            last_full_ota: None,
            last_inbox_poll: None,
            device_approved_for_inbox: false,
            polled_states: Vec::new(),
            polled_artifacts: Vec::new(),
            approval_prompt: crate::tunnel_cli::pairing::DeviceApprovalPrompter::for_terminal(),
            feedback_command: None,
            device_udid: None,
            bundle_id: None,
            room_build_published: None,
            xcstrings_snapshots: snapshot_repo_xcstrings(repo_real),
            session_modified_resources: BTreeMap::new(),
            needs_cumulative_repush: false,
            unapplied_resource_files: BTreeMap::new(),
            staged_resource_batch: None,
            pending_mixed_resource: None,
        }
    }

    /// The device and app a crash report's system crash report is looked up for.
    pub(crate) fn with_crash_device(
        mut self,
        device_udid: Option<String>,
        bundle_id: Option<String>,
    ) -> Self {
        self.device_udid = device_udid.filter(|u| !u.trim().is_empty());
        self.bundle_id = bundle_id.filter(|b| !b.trim().is_empty());
        self
    }

    /// What a `crash_report` payload is symbolicated and matched with.
    fn crash_context(&self) -> artifacts::CrashContext {
        artifacts::CrashContext {
            work_dir: Some(self.work_dir.clone()),
            chain_dir: Some(live_session_paths_for_repo(&self.repo_real).chain_dir),
            device_udid: self.device_udid.clone(),
            bundle_id: self.bundle_id.clone(),
            make_dsyms: true,
            kill_ledger: xcloom_core::device_kill_ledger::default_path_if_enabled(),
        }
    }

    pub(crate) fn with_artifacts_dir(mut self, dir: PathBuf) -> Self {
        self.artifacts_dir = dir;
        self
    }

    /// Run `cmd` for each `events.jsonl` line written from now on (`--on-feedback`). Call after
    /// [`Self::with_artifacts_dir`].
    pub(crate) fn with_feedback_command(mut self, cmd: Option<String>) -> Self {
        self.feedback_command = cmd
            .filter(|c| !c.trim().is_empty())
            .map(|c| feedback_command::FeedbackCommand::new(c, &self.artifacts_dir));
        self
    }

    pub(crate) fn with_build_variant(mut self, variant: xcloom_direct::BuildVariant) -> Self {
        self.work_dir = crate::hot_reload_cli::resolve_direct_hot_work_dir_for_variant(
            &self.repo_real,
            &variant,
        );
        self
    }

    pub(crate) fn with_full_ota_upgrade(
        mut self,
        cfg: Option<upgrade::LiveFullOtaUpgradeConfig>,
    ) -> Self {
        self.full_ota_upgrade = cfg;
        self
    }

    /// Compile in `dir` instead of the repository's cache work dir (tests).
    #[cfg(test)]
    pub(crate) fn with_work_dir(mut self, dir: PathBuf) -> Self {
        self.work_dir = dir;
        self
    }

    /// The receipt of the last published full `.dev` rebuild (install link and QR code).
    pub(crate) fn take_last_full_ota_upgrade(&mut self) -> Option<upgrade::FullOtaUpgradeReceipt> {
        self.last_full_ota.take()
    }

    /// Device artifacts (voice pins, repro capsules) read since the last call.
    pub(crate) fn take_device_artifacts(&mut self) -> Vec<artifacts::DevicePayloadDisposition> {
        std::mem::take(&mut self.polled_artifacts)
    }

    /// The published full OTA build once `ota` reports it installed, with the room (followed
    /// through R-5 rotations) to record it on. Returns it once.
    fn take_installed_room_build(
        &mut self,
        ota: &xcloom_pack::live_preview::full_ota::FullOtaState,
    ) -> Option<(
        crate::tunnel_cli::TunnelStatePaths,
        String,
        crate::preview_cli::room_reuse::RoomBuild,
    )> {
        crate::preview_cli::room_reuse::installed_room_build(
            self.room_build_published.as_ref(),
            ota,
        )?;
        let build = self.room_build_published.take()?;
        Some((
            self.device_gate.state_paths.clone(),
            self.device_gate.room_id.clone(),
            build,
        ))
    }

    fn record_active_room_id(&mut self, new_room_id: String) {
        if let Some(ref tracker) = self.device_gate.active_room_id
            && let Ok(mut g) = tracker.lock()
        {
            *g = new_room_id.clone();
        }
        self.device_gate.room_id = new_room_id;
    }

    /// Follow a room rotation performed by a sibling CLI process (`device`, `branch switch-device`,
    /// `tunnel push-dylib`) when our room's saved file disappeared and `active-tunnel.json` names
    /// its successor on the same relay.
    async fn try_follow_sibling_rotation(&mut self) -> bool {
        let cur_room_id = self.device_gate.room_id.clone();
        let paths = &self.device_gate.state_paths;
        if crate::tunnel_cli::load_saved_tunnel_room_from_paths(
            &paths.rooms_dir,
            &paths.active_file,
            Some(&cur_room_id),
        )
        .is_some_and(|s| s.room_id == cur_room_id)
        {
            return false;
        }
        let Ok(raw_active) = fs::read_to_string(&paths.active_file) else {
            return false;
        };
        let Ok(active) =
            serde_json::from_str::<crate::tunnel_cli::SavedTunnelRoomState>(&raw_active)
        else {
            return false;
        };
        if active.room_id == cur_room_id {
            return false;
        }
        let same_relay = xcloom_core::edge_tunnel::normalize_relay_base_url(active.host_relay())
            .ok()
            .zip(
                xcloom_core::edge_tunnel::normalize_relay_base_url(self.tunnel_client.relay_url())
                    .ok(),
            )
            .is_some_and(|(a, b)| a == b);
        let direct_successor = active.rotated_from_room_id.as_deref() == Some(cur_room_id.as_str());
        let same_persistent_host = crate::tunnel_cli::persistent_scalar_for_host_pubkey(
            paths,
            &active.host_pubkey_x963_b64,
        )
        .is_some();
        if !same_relay || (!direct_successor && !same_persistent_host) {
            return false;
        }
        let Some(pair_secret) = active
            .pair_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        let Ok(host_kp) = crate::tunnel_cli::host_keypair_from_hex(&active.host_secret_hex) else {
            return false;
        };
        let persistent_scalar = crate::tunnel_cli::persistent_scalar_for_host_pubkey(
            paths,
            &active.host_pubkey_x963_b64,
        );
        let Ok(mut next_client) = crate::tunnel_cli::rotation::saved_room_client(
            &active.relay_url,
            active.create_room_token.as_deref(),
        ) else {
            return false;
        };
        next_client = next_client
            .with_persistent_host_scalar(persistent_scalar)
            .defer_device_ack_to_caller();
        if next_client.restore_state(&active.session_state).is_err() {
            return false;
        }
        if next_client
            .attach_existing_room(
                active.host_relay(),
                &active.room_id,
                &active.room_token,
                host_kp,
                Some(pair_secret),
            )
            .is_err()
        {
            return false;
        }
        let _ = next_client.try_pair_once().await;
        self.tunnel_client = next_client;
        self.record_active_room_id(active.room_id);
        self.device_approved_for_inbox = false;
        true
    }

    /// Rebuild, publish, and offer the new `.dev` to the device. Published counts only as
    /// published: the session marks the reinstall done when the device reports the new build.
    fn rebuild_and_publish(&mut self, reason: String) -> FullRebuildOutcome {
        self.last_full_ota = None;
        self.room_build_published = None;
        let Some(cfg) = self.full_ota_upgrade.clone() else {
            return FullRebuildOutcome::Failed {
                phase: OtaFailPhase::Build,
                reason: format!("{reason}; run `xcloom preview` to rebuild and reinstall"),
            };
        };
        let ack_timeout = self.ack_timeout;
        let mut cancel_rx = self.cancel_rx.clone();
        let rt_handle = self.rt_handle.clone();
        let res = rt_handle.block_on(async {
            let fut = async {
                let mut ota = upgrade::rebuild_and_trigger_full_ota(&cfg, &reason).await?;
                upgrade::notify_paired_device_full_ota(
                    &mut self.tunnel_client,
                    &mut self.device_gate,
                    &mut ota,
                    ack_timeout,
                )
                .await;
                Ok::<_, anyhow::Error>(ota)
            };
            tokio::select! {
                r = fut => r,
                _ = wait_for_cancel(&mut cancel_rx) => {
                    Err(anyhow::anyhow!("full .dev rebuild canceled by shutdown"))
                }
            }
        });
        match res {
            Err(err) => FullRebuildOutcome::Failed {
                phase: upgrade::failed_phase(&err),
                reason: format!("full .dev rebuild failed ({reason}): {err:#}"),
            },
            Ok(ota) => {
                let Some(new_baseline) = ota
                    .target_host_uuid
                    .as_deref()
                    .and_then(|u| BaselineUuid::parse(u).ok())
                else {
                    return FullRebuildOutcome::Failed {
                        phase: OtaFailPhase::Publish,
                        reason: "the rebuilt app has no readable LC_UUID, so its install cannot be confirmed".into(),
                    };
                };
                let prompt = if ota.device_notified {
                    Ok(())
                } else {
                    Err(ota
                        .device_notify_error
                        .clone()
                        .unwrap_or_else(|| "the device was not reachable".into()))
                };
                let manifest_url = ota.manifest_url.clone();
                let new_bundle_build_id = ota.target_bundle_build_id.clone();
                // Only relay rooms are reused across restarts.
                let relay_room = matches!(cfg.target, upgrade::FullOtaTarget::Relay(_));
                self.room_build_published = relay_room.then(|| {
                    crate::preview_cli::room_reuse::RoomBuild::new(
                        new_baseline.clone(),
                        &ota.bundle_id,
                        self.device_udid.as_deref(),
                    )
                });
                self.last_full_ota = Some(ota);
                FullRebuildOutcome::Published {
                    new_baseline_uuid: new_baseline,
                    new_bundle_build_id,
                    manifest_url,
                    prompt,
                }
            }
        }
    }

    /// Read the room's device-to-host inbox (at most every 300 ms unless payloads are buffered):
    /// device states go to the session, artifacts are saved and kept for the loop to print.
    fn drain_inbox(&mut self) {
        let now = Instant::now();
        let has_buffered = self.tunnel_client.has_buffered_d2h_payloads();
        if !has_buffered
            && let Some(last) = self.last_inbox_poll
            && now.saturating_duration_since(last) < DEVICE_INBOX_POLL_INTERVAL
        {
            return;
        }
        self.last_inbox_poll = Some(now);

        let mut cancel_rx = self.cancel_rx.clone();
        let rt_handle = self.rt_handle.clone();
        let raw_payloads = rt_handle.block_on(async {
            let fut = async {
                self.try_follow_sibling_rotation().await;
                if !self.tunnel_client.is_paired()
                    && self
                        .tunnel_client
                        .try_pair_once()
                        .await
                        .ok()
                        .flatten()
                        .is_none()
                {
                    return Vec::new();
                }
                let Some(device_pub) = self
                    .tunnel_client
                    .device_pubkey_x963_b64()
                    .map(str::to_string)
                else {
                    return Vec::new();
                };
                // Always re-check revocation tombstones against trusted-devices.json so a
                // mid-session `xcloom tunnel devices --revoke` takes effect immediately (SM4-P0-3).
                let is_revoked = xcloom_core::edge_tunnel::TrustedDeviceRegistry::load_or_default(
                    &self.device_gate.state_paths.trusted_devices_file(),
                )
                .ok()
                .and_then(|reg| reg.is_pubkey_revoked(&device_pub).ok())
                .unwrap_or(false);
                if is_revoked {
                    self.device_approved_for_inbox = false;
                    return Vec::new();
                }
                if !self.device_approved_for_inbox {
                    // Never block background polling: accept a device approved in room state, the
                    // device registry, `--accept-device`, or by a `y` already typed at the
                    // prompt; otherwise announce it once (and ask on a TTY) and poll again.
                    let approved = self
                        .approval_prompt
                        .check(
                            &self.device_gate.state_paths,
                            &self.device_gate.room_id,
                            &device_pub,
                            self.device_gate.accept_device.as_deref(),
                        )
                        .await
                        .is_ok();
                    if !approved {
                        return Vec::new();
                    }
                    self.device_approved_for_inbox = true;
                }
                artifacts::drain_room_artifact_payloads_via_shared_inbox(
                    &self.device_gate.state_paths,
                    &self.device_gate.room_id,
                    &mut self.tunnel_client,
                )
                .await
                .unwrap_or_default()
            };
            tokio::select! {
                res = fut => res,
                _ = wait_for_cancel(&mut cancel_rx) => Vec::new(),
            }
        });
        let mut persisted = false;
        let crash_ctx = self.crash_context();
        for (seq, bytes) in raw_payloads {
            match parse_device_state_payload(&bytes) {
                Some(Ok(state)) => {
                    self.polled_states.push(state);
                    continue;
                }
                Some(Err(err)) => {
                    self.polled_artifacts
                        .push(artifacts::DevicePayloadDisposition::Rejected {
                            seq,
                            kind: "device_state".into(),
                            error: format!("{err:#}"),
                        });
                    continue;
                }
                None => {}
            }
            let disp =
                artifacts::ingest_device_payload(&self.artifacts_dir, seq, &bytes, &crash_ctx);
            persisted |= matches!(disp, artifacts::DevicePayloadDisposition::Persisted(_));
            if !matches!(disp, artifacts::DevicePayloadDisposition::IgnoredAck) {
                self.polled_artifacts.push(disp);
            }
        }
        if persisted && let Some(bridge) = self.feedback_command.as_mut() {
            // The worker runs the commands; the loop only queues them.
            bridge.deliver_new(&self.artifacts_dir);
        }
    }

    /// Device artifacts read now (tests and `xcloom tunnel wait` rigs drive the inbox directly).
    #[cfg(test)]
    pub(crate) fn poll_device_artifacts(&mut self) -> Vec<artifacts::DevicePayloadDisposition> {
        self.last_inbox_poll = None;
        self.drain_inbox();
        self.take_device_artifacts()
    }

    /// Push one encrypted tunnel payload (`HotDylib` or `ResourcePatch`) and wait for the device's
    /// answer to it.
    async fn push_tunnel_payload(
        &mut self,
        kind: TunnelPayloadKind,
        meta: Option<&PatchChainMeta>,
        bytes: &[u8],
    ) -> Result<(DeviceAnswer, PatchSegments)> {
        self.try_follow_sibling_rotation().await;
        if !self.tunnel_client.is_paired() {
            self.tunnel_client
                .wait_for_pair(self.pair_timeout)
                .await
                .context("waiting for the device to pair")?;
        } else {
            // Refresh the live relay `device_cursor_seq` and room lifetime before rotation/sync
            // so a push catches up if another host or process pushed in between.
            let _ = self.tunnel_client.poll_room_status_once().await;
        }
        let device_pub = self
            .tunnel_client
            .device_pubkey_x963_b64()
            .map(str::to_string)
            .context("relay reported a pairing without a device key")?;
        let cur_room_id = self.device_gate.room_id.clone();
        // Ask on the terminal and wait for the answer (next to the shutdown signal) instead of
        // failing the push while a question is open.
        loop {
            match self
                .approval_prompt
                .check(
                    &self.device_gate.state_paths,
                    &cur_room_id,
                    &device_pub,
                    self.device_gate.accept_device.as_deref(),
                )
                .await
            {
                Ok(_) => break,
                Err(err) => {
                    if self.approval_prompt.wait_for_answer().await {
                        continue;
                    }
                    self.device_approved_for_inbox = false;
                    return Err(err);
                }
            }
        }
        self.device_approved_for_inbox = true;
        // A room about to end moves the device to its successor before sealing; update
        // `device_gate.room_id` at once so a later transient failure never leaves it pointing
        // at the old room (SM4-P1-5).
        if let Some(rotated) = crate::tunnel_cli::rotation::rotate_room_if_due(
            &self.device_gate.state_paths,
            &cur_room_id,
            &mut self.tunnel_client,
        )
        .await?
        {
            self.record_active_room_id(rotated.pair_payload.room_id);
        }
        let active_room_id = self.device_gate.room_id.clone();
        // Synchronize with disk and the live relay cursor under the per-room advisory lock and
        // reserve `(next_tx_seq, generation)` BEFORE sealing, so concurrent CLI processes never
        // collide on a sequence number.
        let generation = crate::tunnel_cli::sync_attached_tunnel_room_state_at(
            &self.device_gate.state_paths.rooms_dir,
            &self.device_gate.state_paths.active_file,
            &active_room_id,
            &mut self.tunnel_client,
            true,
        )
        .await?
        .ok_or_else(|| anyhow::anyhow!("no generation reserved for room {active_room_id}"))?;
        if let Some(sess) = self.tunnel_client.session_mut() {
            sess.set_tx_payload_generation(Some(generation));
            sess.set_tx_patch_chain(meta.cloned());
        }
        let upload_started = Instant::now();
        let pushed = self.tunnel_client.push_payload_bytes(kind, bytes).await;
        let upload_ms = upload_started.elapsed().as_millis() as u64;
        if let Some(sess) = self.tunnel_client.session_mut() {
            sess.set_tx_patch_chain(None);
        }
        let metrics = pushed?;
        let receipt_started = Instant::now();
        let _ = crate::tunnel_cli::sync_attached_tunnel_room_state_at(
            &self.device_gate.state_paths.rooms_dir,
            &self.device_gate.state_paths.active_file,
            &active_room_id,
            &mut self.tunnel_client,
            false,
        )
        .await;
        let ((_, plain), _) = artifacts::wait_for_shared_inbox_ack_payload(
            &self.device_gate.state_paths,
            &active_room_id,
            &mut self.tunnel_client,
            metrics.seq,
            self.ack_timeout,
            Some(&self.artifacts_dir),
        )
        .await?;
        let answer = parse_device_answer(&plain)?;
        let segments = PatchSegments::for_delivery(
            upload_ms,
            receipt_started.elapsed().as_millis() as u64,
            answer.ack.device_fetch_ms.map(device_ms),
            answer.ack.rebind_ms.map(device_ms),
        );
        Ok((answer, segments))
    }

    /// Push one chain link and wait for the device's answer to it.
    async fn push_link(
        &mut self,
        meta: &PatchChainMeta,
        bytes: &[u8],
    ) -> Result<(DeviceAnswer, PatchSegments)> {
        self.push_tunnel_payload(TunnelPayloadKind::HotDylib, Some(meta), bytes)
            .await
    }

    /// Deliver `links` in order; stop at the first that does not load or does not arrive.
    async fn deliver_links(&mut self, links: &[(PatchChainMeta, Vec<u8>)]) -> DeliveryReport {
        let t0 = Instant::now();
        let mut report = DeliveryReport::default();
        for (meta, bytes) in links {
            match self.push_link(meta, bytes).await {
                Err(err) => {
                    let msg = format!("{err:#}");
                    let err = crate::tunnel_cli::rotation::on_room_gone(
                        &self.device_gate.state_paths,
                        err,
                    );
                    let phase = if artifacts::is_ack_timeout(&err) {
                        ErrorPhase::Timeout
                    } else {
                        ErrorPhase::Delivery
                    };
                    report.failure = Some((phase, msg));
                    break;
                }
                Ok((answer, segments)) => {
                    if answer.device.is_some() {
                        report.device = answer.device.clone();
                    } else {
                        report.failure = Some((
                            ErrorPhase::Delivery,
                            "the .dev app on the device predates the patch chain (its receipt carries no device_state); reinstall it with `xcloom preview`".into(),
                        ));
                        break;
                    }
                    if !answer.ack.ok {
                        report.rejected = Some(LinkRejection {
                            generation: meta.generation,
                            phase: answer.phase.unwrap_or(ErrorPhase::Dlopen),
                            error: answer
                                .ack
                                .error
                                .clone()
                                .filter(|e| !e.trim().is_empty())
                                .unwrap_or_else(|| "the device refused the patch".into()),
                        });
                        break;
                    }
                    let loaded = report
                        .device
                        .as_ref()
                        .is_some_and(|d| d.applied_gen >= meta.generation);
                    if !loaded {
                        // Not applicable to what the device runs (another build, a gap): the
                        // reported state tells the session what to send instead.
                        break;
                    }
                    report.acks.push(LinkAck {
                        generation: meta.generation,
                        rebound_swift: answer.ack.rebound_swift,
                        rebound_objc: answer.ack.rebound_objc,
                        segments,
                    });
                }
            }
        }
        if let Some(ref rej) = report.rejected
            && self
                .pending_mixed_resource
                .as_ref()
                .is_some_and(|p| p.generation >= rej.generation)
        {
            // Keep pending on timeout rejections (DesiredChain keeps the link for retry); on
            // non-timeout rejections (`DesiredChain::drop_from` drops `rej.generation` and every
            // subsequent link), move pending files into `unapplied_resource_files` and request a
            // resource-only requeue so valid resource edits are never dropped.
            if rej.phase != ErrorPhase::Timeout
                && let Some(pending) = self.pending_mixed_resource.take()
            {
                for ch in pending.files {
                    self.unapplied_resource_files.insert(ch.path.clone(), ch);
                }
                report.retry_mixed_resources = true;
                report.retry_resource_files =
                    self.unapplied_resource_files.keys().cloned().collect();
            }
        }
        if report.failure.is_none()
            && report.rejected.is_none()
            && self
                .pending_mixed_resource
                .as_ref()
                .is_some_and(|p| report.acks.iter().any(|a| a.generation == p.generation))
            && let Some(mut pending) = self.pending_mixed_resource.take()
        {
            let res_rep = self
                .deliver_resource_bundle(pending.generation, &pending.bytes, &pending.files)
                .await;
            if let Some((phase, msg)) = res_rep.resource_failure.or(res_rep.failure) {
                // Keep resource failures strictly isolated from `report.rejected` so a failed
                // resource push NEVER evicts an already-loaded Swift code link from `DesiredChain`.
                report.resource_failure = Some((phase, msg.clone()));
                report.resource_needs_full_rebuild = res_rep.resource_needs_full_rebuild;
                let next_retries = pending.retries.saturating_add(1);
                if next_retries < xcloom_pack::live_preview::MAX_RESOURCE_DELIVERY_RETRIES
                    && xcloom_pack::live_preview::is_transient_resource_delivery_error(
                        phase,
                        &msg,
                        report.resource_needs_full_rebuild.is_some(),
                    )
                {
                    for ch in &pending.files {
                        self.unapplied_resource_files
                            .insert(ch.path.clone(), ch.clone());
                    }
                    pending.retries = next_retries;
                    self.pending_mixed_resource = Some(pending);
                    report.retry_mixed_resources = true;
                    report.retry_resource_files =
                        self.unapplied_resource_files.keys().cloned().collect();
                }
            } else {
                let touched: Vec<PathBuf> = pending.files.iter().map(|c| c.path.clone()).collect();
                refresh_xcstrings_snapshots(
                    &self.repo_real,
                    &mut self.xcstrings_snapshots,
                    &touched,
                );
            }
        }
        report.roundtrip_ms = t0.elapsed().as_millis() as u64;
        report
    }
}

async fn wait_for_cancel(rx: &mut tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// A signed hot-patch dylib (or a C-1 `XCLRP1` resource wire bundle), the Swift files it adds to
/// `hot-index.json` once loaded, and the objects it was linked from.
pub(crate) struct ReadyHotPatch {
    dylib_bytes: Vec<u8>,
    index_additions: Vec<HotIndexAddition>,
    objects: PatchObjectFiles,
    is_resource_patch: bool,
    touched_xcstrings: Vec<PathBuf>,
}

impl ChainPatch for ReadyHotPatch {
    fn bytes(&self) -> &[u8] {
        &self.dylib_bytes
    }

    fn is_resource_patch(&self) -> bool {
        self.is_resource_patch
    }

    /// The session writes the sidecar only when the patch joins the chain; from then on the
    /// chain store owns the objects it lists and deletes them when it prunes the generation.
    fn sidecar(&self) -> serde_json::Value {
        self.objects
            .handed_over
            .store(true, std::sync::atomic::Ordering::SeqCst);
        serde_json::to_value(PatchSidecar {
            index_additions: self.index_additions.clone(),
            owned_files: self.objects.paths.clone(),
            touched_xcstrings: self.touched_xcstrings.clone(),
        })
        .unwrap_or(serde_json::Value::Null)
    }
}

/// The `.o` files a hot patch was linked from. Its debug map points at them, so `dsymutil` needs
/// them to give a crash in the patch line numbers. Deleted when dropped, unless the patch's
/// sidecar was written (a patch dropped before it joined the chain leaves nothing behind).
struct PatchObjectFiles {
    paths: Vec<PathBuf>,
    handed_over: std::sync::atomic::AtomicBool,
}

impl PatchObjectFiles {
    fn new(paths: Vec<PathBuf>) -> Self {
        Self {
            paths,
            handed_over: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl Drop for PatchObjectFiles {
    fn drop(&mut self) {
        if self.handed_over.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        for p in &self.paths {
            let _ = fs::remove_file(p);
        }
    }
}

/// What a link's sidecar asks for once the device has loaded it, and the files it owns.
#[derive(Debug, Default, Serialize, Deserialize)]
struct PatchSidecar {
    #[serde(default)]
    index_additions: Vec<HotIndexAddition>,
    /// Deleted with the generation ([`xcloom_pack::live_preview::chain_store::ChainStore::prune`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    owned_files: Vec<PathBuf>,
    /// `.xcstrings` files touched by a C-1 resource patch so `on_applied` refreshes snapshots.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    touched_xcstrings: Vec<PathBuf>,
}

/// Scheduling priority increment for live hot-patch compiler children, so a save loop yields to
/// builds and tests already running on the host.
const LIVE_COMPILE_NICE: i32 = 5;

fn compile_failed(
    compile_ms: u64,
    phase: ErrorPhase,
    error: String,
    repo: &Path,
) -> LiveCompileOutcome<ReadyHotPatch> {
    let diagnostics = xcloom_core::diagnostics::parse_xcode_diagnostics(&error, Some(repo), 25);
    LiveCompileOutcome::Failed {
        compile_ms,
        phase,
        error,
        diagnostics,
    }
}

fn compile_resource_failed(
    compile_ms: u64,
    phase: ErrorPhase,
    error: String,
    repo: &Path,
) -> LiveCompileOutcome<ReadyHotPatch> {
    let diagnostics = xcloom_core::diagnostics::parse_xcode_diagnostics(&error, Some(repo), 25);
    LiveCompileOutcome::ResourceFailed {
        compile_ms,
        phase,
        error,
        diagnostics,
    }
}

impl PreviewHotTunnelBackend {
    fn clear_pending_mixed_resource_for_gen(&mut self, generation: u64) {
        if self
            .pending_mixed_resource
            .as_ref()
            .is_some_and(|p| p.generation == generation)
            && let Some(pending) = self.pending_mixed_resource.take()
        {
            for ch in pending.files {
                self.unapplied_resource_files.insert(ch.path.clone(), ch);
            }
        }
    }
}

impl LiveReloadBackend for PreviewHotTunnelBackend {
    type Patch = ReadyHotPatch;

    fn baseline(&mut self) -> Result<BaselineUuid> {
        hot_index_baseline_uuid(&self.work_dir)
    }

    fn supports_resource_hot_routing(&self) -> bool {
        true
    }

    fn compile(
        &mut self,
        generation: u64,
        batch: &ChangedFilesBatch,
        cancel: &CancelToken,
    ) -> LiveCompileOutcome<ReadyHotPatch> {
        let compile_t0 = Instant::now();
        let repo = self.repo_real.clone();
        let (target_file, deleted_rel_paths) = match classify_live_reload_batch(batch) {
            LiveReloadBatchPlan::DeletedSwift {
                primary_abs_path,
                rel_paths,
                resource_files,
            } => {
                if let Some(outcome) =
                    self.stage_mixed_resource_batch(generation, resource_files, compile_t0)
                {
                    return outcome;
                }
                (primary_abs_path, Some(rel_paths))
            }
            LiveReloadBatchPlan::CompileSwift { target_file } => (target_file, None),
            LiveReloadBatchPlan::ResourcePatch { resource_files } => {
                return self.compile_resource_only_batch(
                    generation,
                    resource_files,
                    cancel,
                    compile_t0,
                );
            }
            LiveReloadBatchPlan::MixedSwiftAndResources {
                target_file,
                resource_files,
            } => {
                if let Some(outcome) =
                    self.stage_mixed_resource_batch(generation, resource_files, compile_t0)
                {
                    return outcome;
                }
                (target_file, None)
            }
        };

        let outcome = self.compile_swift_after_resource_stage(
            target_file,
            deleted_rel_paths,
            cancel,
            compile_t0,
            &repo,
        );
        if !matches!(outcome, LiveCompileOutcome::Ready { .. }) {
            self.clear_pending_mixed_resource_for_gen(generation);
        }
        outcome
    }

    fn deliver(&mut self, links: &[(PatchChainMeta, Vec<u8>)]) -> DeliveryReport {
        let mut cancel_rx = self.cancel_rx.clone();
        let rt_handle = self.rt_handle.clone();
        rt_handle.block_on(async {
            tokio::select! {
                report = self.deliver_links(links) => report,
                _ = wait_for_cancel(&mut cancel_rx) => DeliveryReport {
                    failure: Some((ErrorPhase::Delivery, "delivery stopped by shutdown".into())),
                    ..DeliveryReport::default()
                },
            }
        })
    }

    fn deliver_resource_patch(&mut self, generation: u64, bytes: &[u8]) -> DeliveryReport {
        let mut cancel_rx = self.cancel_rx.clone();
        let rt_handle = self.rt_handle.clone();
        let staged_files = self
            .staged_resource_batch
            .take()
            .filter(|(g, _)| *g == generation)
            .map(|(_, files)| files)
            .unwrap_or_default();
        rt_handle.block_on(async {
            tokio::select! {
                report = self.deliver_resource_bundle(generation, bytes, &staged_files) => report,
                _ = wait_for_cancel(&mut cancel_rx) => DeliveryReport {
                    failure: Some((ErrorPhase::Delivery, "delivery stopped by shutdown".into())),
                    ..DeliveryReport::default()
                },
            }
        })
    }

    fn on_applied(&mut self, _generation: u64, sidecar: &serde_json::Value) -> Result<()> {
        // Only a patch the device loaded makes its new files part of the baseline; otherwise the
        // next patch compiles them again.
        let sidecar: PatchSidecar =
            serde_json::from_value(sidecar.clone()).context("reading the patch sidecar")?;
        if !sidecar.touched_xcstrings.is_empty() {
            refresh_xcstrings_snapshots(
                &self.repo_real,
                &mut self.xcstrings_snapshots,
                &sidecar.touched_xcstrings,
            );
        }
        commit_hot_index_additions(&self.work_dir, &sidecar.index_additions)
    }

    fn supports_full_rebuild(&self) -> bool {
        self.full_ota_upgrade.is_some()
    }

    fn full_rebuild(&mut self, reasons: &[String]) -> FullRebuildOutcome {
        let outcome =
            self.rebuild_and_publish(format!("full .dev rebuild for: {}", reasons.join(", ")));
        if matches!(outcome, FullRebuildOutcome::Published { .. }) {
            self.xcstrings_snapshots = snapshot_repo_xcstrings(&self.repo_real);
            self.staged_resource_batch = None;
            self.pending_mixed_resource = None;
            self.unapplied_resource_files.clear();
            self.session_modified_resources.clear();
            self.needs_cumulative_repush = false;
        }
        outcome
    }

    fn poll_device(&mut self) -> Vec<DeviceState> {
        self.drain_inbox();
        std::mem::take(&mut self.polled_states)
    }
}

impl PreviewHotTunnelBackend {
    fn compile_swift_after_resource_stage(
        &mut self,
        target_file: PathBuf,
        deleted_rel_paths: Option<Vec<String>>,
        cancel: &CancelToken,
        compile_t0: Instant,
        repo: &Path,
    ) -> LiveCompileOutcome<ReadyHotPatch> {
        let compiled = match build_direct_hot_dylib(&DirectHotPatchOptions {
            run: HotRunControl {
                cancel: Some(cancel.clone()),
                nice: LIVE_COMPILE_NICE,
                // New files are recorded only once the device has loaded the patch.
                defer_index_additions: true,
                // A crash in the patch gets line numbers from them.
                keep_objects: true,
            },
            work_dir: self.work_dir.clone(),
            file_path: target_file,
            scheme_or_target: self.scheme.clone(),
            platform: Some("ios".to_string()),
            out_dylib: None,
            developer_dir: None,
            team_id: self.team_id.clone(),
            signing_material: self.signing_material.clone(),
        }) {
            Ok(res) => res,
            Err(err) => {
                if Canceled::find(&err).is_some() {
                    return LiveCompileOutcome::Canceled;
                }
                let msg = format!("{err:#}");
                let elapsed_ms = compile_t0.elapsed().as_millis() as u64;
                if let Some(deleted_rels) = deleted_rel_paths {
                    return LiveCompileOutcome::NeedsFullRebuild {
                        compile_ms: elapsed_ms,
                        reason: format!(
                            "deleted Swift file needs a full .dev rebuild: {} ({msg})",
                            deleted_rels.join(", ")
                        ),
                    };
                }
                let phase = match err
                    .chain()
                    .find_map(|e| e.downcast_ref::<xcloom_direct::HotPatchStage>())
                {
                    Some(xcloom_direct::HotPatchStage::Sign) => ErrorPhase::Sign,
                    Some(
                        xcloom_direct::HotPatchStage::Compile | xcloom_direct::HotPatchStage::Link,
                    )
                    | None => ErrorPhase::Compile,
                };
                return compile_failed(elapsed_ms, phase, msg, repo);
            }
        };
        let compile_ms = compile_t0.elapsed().as_millis() as u64;
        // Deleted on every return below that drops the patch.
        let objects = PatchObjectFiles::new(compiled.object_paths.clone());

        if compiled.requires_full_rebuild {
            return LiveCompileOutcome::NeedsFullRebuild {
                compile_ms,
                reason: compiled.rebuild_reason.unwrap_or_else(|| {
                    "structural Swift type layout change needs a full .dev rebuild".to_string()
                }),
            };
        }

        if let Some(ref sha1) = self.keychain_identity_sha1 {
            #[cfg(target_os = "macos")]
            {
                // Same cancel and process-group handling as the compiler children: a locked
                // Keychain can hold codesign until a newer edit or shutdown cancels it.
                let mut codesign = std::process::Command::new("/usr/bin/codesign");
                codesign
                    .args(["--force", "--sign", sha1, "--timestamp=none"])
                    .arg(&compiled.dylib_path);
                let out = xcloom_core::process_guard::output_limited(
                    codesign,
                    &xcloom_core::process_guard::WaitLimits {
                        cancel: Some(cancel.clone()),
                        own_process_group: true,
                        ..Default::default()
                    },
                    "codesign hot-patch dylib",
                );
                match out {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => {
                        return compile_failed(
                            compile_ms,
                            ErrorPhase::Sign,
                            format!(
                                "codesign failed re-signing the hot patch with Keychain identity {sha1}: {}; unlock login.keychain or run `xcloom sign import-keychain`",
                                String::from_utf8_lossy(&o.stderr).trim()
                            ),
                            repo,
                        );
                    }
                    Err(err) if Canceled::find(&err).is_some() => {
                        return LiveCompileOutcome::Canceled;
                    }
                    Err(err) => {
                        return compile_failed(
                            compile_ms,
                            ErrorPhase::Sign,
                            format!("running /usr/bin/codesign failed: {err:#}"),
                            repo,
                        );
                    }
                }
            }
            #[cfg(not(target_os = "macos"))]
            let _ = sha1;
        }

        let dylib_bytes = match fs::read(&compiled.dylib_path) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                return compile_failed(
                    compile_ms,
                    ErrorPhase::Compile,
                    format!(
                        "compiled hot patch '{}' is empty",
                        compiled.dylib_path.display()
                    ),
                    repo,
                );
            }
            Err(err) => {
                return compile_failed(
                    compile_ms,
                    ErrorPhase::Compile,
                    format!(
                        "reading compiled hot patch '{}' failed: {err}",
                        compiled.dylib_path.display()
                    ),
                    repo,
                );
            }
        };

        // Cancellation point before delivery: once the scheduler starts one it runs to the end.
        if cancel.is_canceled() {
            return LiveCompileOutcome::Canceled;
        }
        LiveCompileOutcome::Ready {
            compile_ms,
            patch: ReadyHotPatch {
                dylib_bytes,
                index_additions: compiled.pending_index_additions,
                objects,
                is_resource_patch: false,
                touched_xcstrings: Vec::new(),
            },
        }
    }
}

/// Build the [`LivePreviewConfig`] for `xcloom preview --live`.
pub(crate) fn build_live_preview_config(params: &LivePreviewSessionParams) -> LivePreviewConfig {
    let mut cfg = LivePreviewConfig::new(
        &params.repo_dir,
        &params.device_label,
        &params.tunnel_url,
        &params.bundle_id,
    );
    cfg.debounce_ms = params.debounce_ms;
    cfg.max_consecutive_failures = params.max_consecutive_failures.max(1);
    cfg.manual_apply = params.manual_apply;
    cfg
}

/// What `run_live_preview_loop` returns when it ends (Ctrl-C, failure limit, or `--once`).
pub(crate) struct LivePreviewLoopSummary {
    pub(crate) stats: LivePreviewStats,
    /// Every event that settled a hot-reload attempt or a full reinstall, in order.
    pub(crate) outcomes: Vec<LiveEvent>,
    pub(crate) full_ota_upgrades: Vec<upgrade::FullOtaUpgradeReceipt>,
    pub(crate) received_artifacts: Vec<artifacts::ReceivedDeviceArtifactEvent>,
    pub(crate) interrupted: bool,
}

/// How long a stopping session waits for a canceled compile to be killed and reaped.
const LIVE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Events and device artifacts gathered by one session pump.
struct PumpBatch {
    events: Result<Vec<LiveEvent>>,
    artifacts: Vec<artifacts::DevicePayloadDisposition>,
    full_ota: Option<upgrade::FullOtaUpgradeReceipt>,
}

fn pump_session(
    session: &mut LivePreviewSession<PreviewHotTunnelBackend>,
    wait: Duration,
) -> PumpBatch {
    let events = session.pump(wait).map(|p| p.events);
    let (artifacts, full_ota) = session
        .backend_mut()
        .map(|b| (b.take_device_artifacts(), b.take_last_full_ota_upgrade()))
        .unwrap_or_default();
    PumpBatch {
        events,
        artifacts,
        full_ota,
    }
}

/// Once the device installs a full OTA rebuild published to the relay, record the new build on
/// the room so a restart of `preview --live` reuses it. A failure only costs that reuse: it is
/// reported (in text output) and the session goes on.
async fn record_installed_room_build(
    session: &mut LivePreviewSession<PreviewHotTunnelBackend>,
    output: &LiveOutput,
) {
    if !matches!(
        session.ota_state(),
        xcloom_pack::live_preview::full_ota::FullOtaState::Installed { .. }
    ) {
        return;
    }
    let ota = session.ota_state().clone();
    let Some((paths, room_id, build)) = session
        .backend_mut()
        .and_then(|b| b.take_installed_room_build(&ota))
    else {
        return;
    };
    crate::preview_cli::room_reuse::record_for_live_preview(
        &paths,
        Some(&room_id),
        Some(&build),
        *output != LiveOutput::Text,
    )
    .await;
}

/// Run one live preview watch loop until `shutdown` resolves, `--once` has its answer, or the
/// failure limit is reached.
///
/// Each tick pumps the session on a blocking thread for at most 200 ms; compiles and deliveries
/// run on the session's own worker thread, so a shutdown is noticed within one pump. On shutdown
/// the loop signals `cancel_tx` (which stops a delivery or full rebuild in flight), then stops
/// the session, which cancels a running compile and reaps its process group. Events produced on
/// the way out are still printed, and the closing `summary` event is the last line.
pub(crate) async fn run_live_session_loop<F>(
    mut session: LivePreviewSession<PreviewHotTunnelBackend>,
    once: bool,
    output: LiveOutput,
    tick_interval: Duration,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    shutdown: F,
) -> Result<LivePreviewLoopSummary>
where
    F: std::future::Future<Output = ()>,
{
    let mut tick = tokio::time::interval(tick_interval);
    let mut record = LoopRecord::default();
    tokio::pin!(shutdown);

    // `Ok(interrupted)` ends the loop normally; `Err` still stops the session first.
    let ended: Result<bool> = 'session: loop {
        tokio::select! {
            _ = &mut shutdown => break 'session Ok(true),
            _ = tick.tick() => {}
        }
        let wait_slice = Duration::from_millis(200);
        let mut join = tokio::task::spawn_blocking(move || {
            let batch = pump_session(&mut session, wait_slice);
            (session, batch)
        });
        let (returned, batch, stop) = tokio::select! {
            joined = &mut join => {
                let (s, b) = joined.context("joining live preview pump")?;
                (s, b, false)
            }
            _ = &mut shutdown => {
                let _ = cancel_tx.send(true);
                let (s, b) = join.await.context("joining live preview pump")?;
                (s, b, true)
            }
        };
        session = returned;
        record_installed_room_build(&mut session, &output).await;
        let step = render_artifacts(&mut session, batch.artifacts, &output, &mut record)
            .and(batch.events)
            .and_then(|events| {
                render_events(&session, events, batch.full_ota, once, &output, &mut record)
            });
        match step {
            Err(err) => break 'session Err(err),
            Ok(_) if stop => break 'session Ok(true),
            Ok(Rendered { done: true }) => break 'session Ok(false),
            Ok(_) => {}
        }
    };

    let _ = cancel_tx.send(true);
    let (mut session, last) = tokio::task::spawn_blocking(move || {
        let events = session.shutdown(LIVE_SHUTDOWN_TIMEOUT).map(|p| p.events);
        (session, events)
    })
    .await
    .context("joining live preview shutdown")?;
    let error = match (&ended, &last) {
        (Err(e), _) | (_, Err(e)) => Some(format!("{e:#}")),
        _ => None,
    };
    if let Ok(events) = last {
        render_events(&session, events, None, false, &output, &mut record)?;
    }
    let summary = session.finish(*ended.as_ref().unwrap_or(&false), error)?;
    output.emit_event(&summary)?;
    let interrupted = ended?;
    Ok(LivePreviewLoopSummary {
        stats: session.stats().clone(),
        outcomes: record.outcomes,
        full_ota_upgrades: record.full_ota_upgrades,
        received_artifacts: record.received_artifacts,
        interrupted,
    })
}

/// Whose device artifacts a directory holds.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ArtifactsOwner<'a> {
    /// A project, by `xcloom_core::config::repo_id_for_dir`.
    Repo(&'a str),
    /// A relay room, by its sanitized id.
    Room(&'a str),
}

/// `<root>/preview-artifacts/repos/<repo_id>` or `<root>/preview-artifacts/rooms/<room>`, with
/// `root` the cache root or a custom tunnel state folder. Projects and rooms have separate
/// namespaces, so a project's directory and a room's never coincide whatever the ids look like.
/// Pure.
pub(crate) fn artifacts_dir_under(root: &Path, owner: ArtifactsOwner<'_>) -> PathBuf {
    let (namespace, id) = match owner {
        ArtifactsOwner::Repo(id) => ("repos", id),
        ArtifactsOwner::Room(id) => ("rooms", id),
    };
    root.join("preview-artifacts").join(namespace).join(id)
}

/// `<cache_root>/preview-artifacts/repos/<repo_id>` for the project at `repo_real` (already
/// rebased to its native `ios/` folder): the only place a live session keeps device artifacts
/// and `events.jsonl` unless a caller passes its own directory. Outside the repository, so a
/// preview leaves `git status` clean. Pure.
pub(crate) fn preview_artifacts_dir_in(cache_root: &Path, repo_real: &Path) -> PathBuf {
    artifacts_dir_under(
        cache_root,
        ArtifactsOwner::Repo(&xcloom_core::config::repo_id_for_dir(repo_real)),
    )
}

/// [`preview_artifacts_dir_in`] under this user's cache root.
pub(crate) fn preview_artifacts_dir_for_repo(repo_real: &Path) -> PathBuf {
    preview_artifacts_dir_in(&xcloom_core::cache_root::cache_root(), repo_real)
}

/// Where a live session for `repo_dir` saves device artifacts and `events.jsonl` by default
/// ([`preview_artifacts_dir_for_repo`] of the repo, or of its native `ios/` folder).
pub(crate) fn default_artifacts_dir(repo_dir: &Path) -> Result<PathBuf> {
    let repo = fs::canonicalize(repo_dir)
        .with_context(|| format!("resolving repo {}", repo_dir.display()))?;
    Ok(preview_artifacts_dir_for_repo(
        &crate::project_detect::rebase_to_native_ios_subdir(repo),
    ))
}

/// Append a closing `summary` event for a session that ended on `err` to `events.ndjson`. A
/// session that never started because another one owns the directory writes nothing there: the
/// log belongs to the running one.
pub(crate) fn append_failed_summary(paths: &LiveSessionPaths, err: &anyhow::Error) {
    if err
        .downcast_ref::<xcloom_pack::live_preview::session_ipc::SessionBusy>()
        .is_some()
    {
        return;
    }
    let event = LiveEvent::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64),
        LiveEventKind::Summary(xcloom_pack::live_preview::LiveSummary {
            error: Some(format!("{err:#}")),
            ..Default::default()
        }),
    );
    let written = paths
        .create()
        .and_then(|()| xcloom_pack::live_preview::session_ipc::EventLog::open(paths))
        .and_then(|mut log| log.append(&event));
    if let Err(e) = written {
        eprintln!(
            "xcloom preview --live: cannot record the session's end in {}: {e:#}",
            paths.events.display()
        );
    }
}

/// Run the live source-watching and E2EE hot-reload loop until Ctrl-C, failure-limit degradation,
/// or the first answer with `--once`.
pub(crate) async fn run_live_preview_loop(
    params: LivePreviewSessionParams,
) -> Result<LivePreviewLoopSummary> {
    let repo_given = fs::canonicalize(&params.repo_dir)
        .with_context(|| format!("resolving repo {}", params.repo_dir.display()))?;
    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(repo_given);
    let mut cfg = build_live_preview_config(&params);
    cfg.repo_root = repo_real.clone();
    let LivePreviewSessionParams {
        scheme,
        team_id,
        signing_material,
        keychain_identity_sha1,
        tunnel_client,
        device_gate,
        cloudflared,
        startup_warning,
        artifacts_dir,
        build_variant,
        full_ota_upgrade,
        once,
        manual_apply,
        output,
        stop_rx,
        on_feedback,
        session_lock,
        device_udid,
        bundle_id,
        watcher_spec,
        ..
    } = params;

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let artifacts_dir = artifacts_dir.unwrap_or_else(|| preview_artifacts_dir_for_repo(&repo_real));
    artifacts::record_room_artifacts_dir_or_warn(&device_gate, &artifacts_dir).await;
    let room_id = device_gate.room_id.clone();
    let backend = PreviewHotTunnelBackend::new(
        &repo_real,
        scheme,
        team_id,
        signing_material,
        keychain_identity_sha1,
        tunnel_client,
        device_gate,
        tokio::runtime::Handle::current(),
        cancel_rx,
    )
    .with_artifacts_dir(artifacts_dir)
    .with_feedback_command(on_feedback)
    .with_build_variant(build_variant)
    .with_full_ota_upgrade(full_ota_upgrade)
    .with_crash_device(device_udid, Some(bundle_id));
    let ipc = live_session_paths_for_repo(&repo_real);
    let session = match watcher_spec.poll_interval {
        None => match session_lock {
            Some(lock) => LivePreviewSession::with_fs_notify_holding(cfg, backend, ipc, lock)?,
            None => LivePreviewSession::with_fs_notify(cfg, backend, ipc)?,
        },
        Some(interval) => {
            let watcher = FsNotifyLiveWatcher::with_poll_watcher_with_extensions(
                &cfg.repo_root,
                &cfg.watch_extensions,
                interval,
            )?;
            match session_lock {
                Some(lock) => LivePreviewSession::with_fs_notify_watcher_holding(
                    cfg, watcher, backend, ipc, lock,
                )?,
                None => LivePreviewSession::with_fs_notify_watcher(cfg, watcher, backend, ipc)?,
            }
        }
    };
    if output == LiveOutput::Text {
        print!("{}", render_live_preview_banner(session.config()));
        print!("{}", status_wait::render_live_room_lines(&room_id));
        if manual_apply {
            println!("manual apply: edits wait for `xcloom hot apply`");
        }
        if let Some(ref warning) = startup_warning {
            eprintln!("xcloom preview --live: warning: {warning}");
        }
    }

    let mut cloudflared = cloudflared;
    let cf_death: std::sync::Arc<std::sync::Mutex<Option<String>>> = Default::default();
    let cf_death_w = cf_death.clone();
    let shutdown = async move {
        let stopped = async move {
            match stop_rx {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = stopped => {}
            _ = crate::tunnel_cli::wait_for_shutdown_signal() => {}
            reason = crate::tunnel_cli::wait_for_cloudflared_exit(&mut cloudflared) => {
                if let Ok(mut g) = cf_death_w.lock() {
                    *g = Some(reason);
                }
            }
        }
    };
    let summary = run_live_session_loop(
        session,
        once,
        output,
        Duration::from_millis(25),
        cancel_tx,
        shutdown,
    )
    .await?;
    if let Some(reason) = cf_death.lock().ok().and_then(|g| g.clone()) {
        anyhow::bail!(
            "XCLOOM-TUNNEL-CLOUDFLARED-EXITED: {reason}; the device can no longer reach the live preview"
        );
    }
    Ok(summary)
}

#[cfg(test)]
#[path = "preview_live_unit_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "preview_live_tests.rs"]
mod integration_tests;
#[cfg(test)]
#[path = "preview_live_wait_e2e_tests.rs"]
mod wait_e2e_tests;

#[cfg(all(test, target_os = "macos", feature = "oracle-tests"))]
#[path = "preview_live_oracle_tests.rs"]
mod oracle_tests;
