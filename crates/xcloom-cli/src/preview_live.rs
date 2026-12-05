//! Live device preview & hot-reload session wiring for `xcloom preview --live`.
//!
//! Connects `xcloom_pack::live_preview::{LivePreviewSession, LivePreviewConfig, SourceTreeWatcher}`
//! to `xcloom_direct::build_direct_hot_dylib` and `xcloom_sim::EdgeTunnelHostClient` over E2EE
//! HTTPS/2 relay rooms.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use xcloom_core::process_guard::{CancelToken, Canceled};
use xcloom_direct::{
    build_direct_hot_dylib, commit_hot_index_additions, DirectHotPatchOptions, HotIndexAddition,
    HotRunControl,
};
use xcloom_pack::live_preview::{
    render_live_notice_line, render_live_notice_ndjson, render_live_preview_banner,
    render_live_receipt_ndjson, render_live_status_line, ChangedFilesBatch, FileChangeKind,
    LiveCompileOutcome, LivePreviewConfig, LivePreviewSession, LivePreviewStats, LivePump,
    LiveReloadBackend, LiveReloadError, LiveReloadErrorPhase, LiveReloadReceipt,
    LiveReloadStepOutcome, LiveReloadStepSuccess,
};
use xcloom_sign::SigningMaterial;
use xcloom_sim::tunnel_client::{ensure_ack_matches_payload_kind, DEFAULT_DEVICE_ACK_TIMEOUT};
use xcloom_sim::{EdgeTunnelHostClient, TunnelDeviceAck, TunnelPayloadKind};

#[path = "preview_live_artifacts.rs"]
pub(crate) mod artifacts;
use crate::tunnel_cli::status_wait;
#[path = "preview_live_symbols.rs"]
pub(crate) mod symbols;
#[path = "preview_live_upgrade.rs"]
pub(crate) mod upgrade;

/// Exact symbol rebind counts reported by the iPhone runtime in [`TunnelDeviceAck`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveRebindStats {
    pub(crate) rebound_swift: usize,
    pub(crate) rebound_objc: usize,
    pub(crate) zero_rebind: bool,
}

/// Optional per-reload telemetry, full-OTA upgrade receipt, and device-to-host artifact inbox
/// read from a [`LiveReloadBackend`] inside `run_live_session_loop`.
pub(crate) trait RebindTelemetrySource {
    fn take_last_rebind_stats(&mut self) -> Option<LiveRebindStats> {
        None
    }

    fn take_last_full_ota_upgrade(&mut self) -> Option<upgrade::FullOtaUpgradeReceipt> {
        None
    }

    fn poll_device_artifacts(&mut self) -> Vec<artifacts::DevicePayloadDisposition> {
        Vec::new()
    }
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
    /// Shadow staged repo when `--source-tags` is enabled; watched edits in `repo_dir` are
    /// re-staged into this tree before hot compilation so user sources are never mutated.
    pub(crate) source_tags_staged_repo: Option<PathBuf>,
    /// Optional local preview hub `/v1/preview/needs-full-ota` wiring for structural edits.
    pub(crate) full_ota_upgrade: Option<upgrade::LiveFullOtaUpgradeConfig>,
    pub(crate) debounce_ms: u64,
    pub(crate) max_consecutive_failures: usize,
    pub(crate) once: bool,
    pub(crate) as_json: bool,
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

fn resolve_direct_hot_work_dir(repo_real: &Path) -> PathBuf {
    let repo_id = xcloom_core::config::repo_id_for_dir(repo_real);
    let cache_base = xcloom_core::cache_root::cache_root();
    let dd_dir = std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| cache_base.join("derived-data").join(&repo_id));
    dd_dir.join("direct-build")
}

/// Classified plan for one scheduled [`ChangedFilesBatch`]. The scheduler only hands Swift files
/// to the backend; non-Swift edits become a pending full rebuild there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LiveReloadBatchPlan {
    /// One or more `.swift` files were deleted; pass the deleted path through to
    /// `build_direct_hot_dylib` so its index-aware `requires_full_rebuild` path handles it.
    DeletedSwift {
        primary_abs_path: PathBuf,
        rel_paths: Vec<String>,
    },
    /// Compile modified/created Swift files (single explicit path or auto-detected multi-file set).
    CompileSwift { target_file: PathBuf },
}

pub(crate) fn classify_live_reload_batch(batch: &ChangedFilesBatch) -> LiveReloadBatchPlan {
    let mut deleted_swift: Vec<(PathBuf, String)> = Vec::new();
    let mut active_swift = Vec::new();
    for entry in batch.files.iter().filter(|e| e.is_swift()) {
        if entry.kind == FileChangeKind::Deleted {
            deleted_swift.push((entry.abs_path.clone(), entry.rel_path.clone()));
        } else {
            active_swift.push(entry.abs_path.clone());
        }
    }

    if let Some((primary_abs_path, _)) = deleted_swift.first().cloned() {
        let rel_paths = deleted_swift.into_iter().map(|(_, rel)| rel).collect();
        return LiveReloadBatchPlan::DeletedSwift {
            primary_abs_path,
            rel_paths,
        };
    }

    // When a single Swift file changed, pass it explicitly; otherwise let `build_direct_hot_dylib`
    // auto-detect all modified Swift files since the last direct build.
    let target_file = if active_swift.len() == 1 {
        active_swift[0].clone()
    } else {
        PathBuf::new()
    };
    LiveReloadBatchPlan::CompileSwift { target_file }
}

/// Production [`LiveReloadBackend`] compiling modified Swift files via `xcloom-direct` and
/// pushing the signed `.dylib` over an authenticated E2EE `EdgeTunnelHostClient` session.
pub(crate) struct PreviewHotTunnelBackend {
    repo_real: PathBuf,
    source_tags_staged_repo: Option<PathBuf>,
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
    last_rebind: Option<LiveRebindStats>,
    last_full_ota: Option<upgrade::FullOtaUpgradeReceipt>,
    last_artifact_poll: Option<Instant>,
    device_approved_for_inbox: bool,
    /// Asks about a newly paired, unapproved device on this terminal without blocking the loop.
    approval_prompt: crate::tunnel_cli::pairing::DeviceApprovalPrompter,
}

const DEVICE_ARTIFACT_POLL_INTERVAL: Duration = Duration::from_millis(300);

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
            source_tags_staged_repo: None,
            work_dir: resolve_direct_hot_work_dir(repo_real),
            artifacts_dir: repo_real.join(".xcloom").join("preview-artifacts"),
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
            last_rebind: None,
            last_full_ota: None,
            last_artifact_poll: None,
            device_approved_for_inbox: false,
            approval_prompt: crate::tunnel_cli::pairing::DeviceApprovalPrompter::for_terminal(),
        }
    }

    pub(crate) fn with_artifacts_dir(mut self, dir: PathBuf) -> Self {
        self.artifacts_dir = dir;
        self
    }

    pub(crate) fn with_source_tags_staged_repo(mut self, staged: Option<PathBuf>) -> Self {
        if let Some(ref staged_dir) = staged {
            self.work_dir = resolve_direct_hot_work_dir(staged_dir);
        }
        self.source_tags_staged_repo = staged;
        self
    }

    pub(crate) fn with_full_ota_upgrade(
        mut self,
        cfg: Option<upgrade::LiveFullOtaUpgradeConfig>,
    ) -> Self {
        self.full_ota_upgrade = cfg;
        self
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

    fn trigger_full_ota_upgrade(
        &mut self,
        reason: String,
        fallback_hint: &str,
    ) -> LiveReloadStepOutcome {
        self.last_rebind = None;
        self.last_full_ota = None;
        let Some(cfg) = self.full_ota_upgrade.clone() else {
            return LiveReloadStepOutcome::Failed {
                compile_ms: 0,
                push_ms: 0,
                error: LiveReloadError {
                    phase: LiveReloadErrorPhase::Compile,
                    message: reason,
                    diagnostics_hint: Some(fallback_hint.to_string()),
                },
            };
        };

        let t0 = Instant::now();
        let ack_timeout = self.ack_timeout;
        let mut cancel_rx = self.cancel_rx.clone();
        let res = self.rt_handle.block_on(async {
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
                    Err(anyhow::anyhow!("full OTA rebuild canceled by shutdown signal"))
                }
            }
        });
        let total_upgrade_ms = t0.elapsed().as_millis() as u64;
        match res {
            Ok(ota) => {
                self.last_full_ota = Some(ota);
                LiveReloadStepOutcome::Applied(LiveReloadStepSuccess {
                    compile_ms: total_upgrade_ms,
                    push_ms: 0,
                    rebound_classes: Vec::new(),
                    patch_bytes: 0,
                    device_ack_ok: true,
                })
            }
            Err(err) => LiveReloadStepOutcome::Failed {
                compile_ms: total_upgrade_ms,
                push_ms: 0,
                error: LiveReloadError {
                    phase: LiveReloadErrorPhase::Compile,
                    message: format!("full .dev OTA upgrade failed ({reason}): {err:#}"),
                    diagnostics_hint: Some(fallback_hint.to_string()),
                },
            },
        }
    }
}

impl RebindTelemetrySource for PreviewHotTunnelBackend {
    fn take_last_rebind_stats(&mut self) -> Option<LiveRebindStats> {
        self.last_rebind.take()
    }

    fn take_last_full_ota_upgrade(&mut self) -> Option<upgrade::FullOtaUpgradeReceipt> {
        self.last_full_ota.take()
    }

    fn poll_device_artifacts(&mut self) -> Vec<artifacts::DevicePayloadDisposition> {
        let now = Instant::now();
        let has_buffered = self.tunnel_client.has_buffered_d2h_payloads();
        if !has_buffered
            && let Some(last) = self.last_artifact_poll
            && now.saturating_duration_since(last) < DEVICE_ARTIFACT_POLL_INTERVAL
        {
            return Vec::new();
        }
        self.last_artifact_poll = Some(now);

        let artifacts_dir = self.artifacts_dir.clone();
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
                    // Never block background artifact polling: accept a device approved in room
                    // state, the device registry, `--accept-device`, or by a `y` already typed at
                    // the prompt; otherwise announce it once (and ask on a TTY) and poll again.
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
        let mut dispositions = Vec::with_capacity(raw_payloads.len());
        for (seq, bytes) in raw_payloads {
            let disp = artifacts::ingest_device_payload(&artifacts_dir, seq, &bytes);
            if !matches!(disp, artifacts::DevicePayloadDisposition::IgnoredAck) {
                dispositions.push(disp);
            }
        }
        dispositions
    }
}

/// Convert a device `TunnelDeviceAck` into an honest [`LiveReloadStepOutcome`] and exact rebind
/// counts. When `ack.rebound_swift + ack.rebound_objc == 0`, NEVER claim `rebound N class(es)` or
/// return a green `Applied` outcome.
pub(crate) fn classify_device_ack_outcome(
    ack: &TunnelDeviceAck,
    compiled_files: &[PathBuf],
    module_name: &str,
    compile_ms: u64,
    push_ms: u64,
    patch_bytes: usize,
) -> (LiveReloadStepOutcome, LiveRebindStats) {
    let total_rebound = ack.rebound_swift.saturating_add(ack.rebound_objc);
    let stats = LiveRebindStats {
        rebound_swift: ack.rebound_swift,
        rebound_objc: ack.rebound_objc,
        zero_rebind: total_rebound == 0,
    };

    if !ack.ok {
        let msg = ack
            .error
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "device rejected hot-patch dylib".to_string());
        return (
            LiveReloadStepOutcome::Failed {
                compile_ms,
                push_ms,
                error: LiveReloadError {
                    phase: LiveReloadErrorPhase::DeviceAck,
                    message: msg,
                    diagnostics_hint: Some(
                        "verify the .dev app is in the foreground and signed with a matching team identity"
                            .to_string(),
                    ),
                },
            },
            stats,
        );
    }

    if total_rebound == 0 {
        return (
            LiveReloadStepOutcome::Failed {
                compile_ms,
                push_ms,
                error: LiveReloadError {
                    phase: LiveReloadErrorPhase::DeviceAck,
                    message: format!(
                        "0 symbols rebound on device (rebound_swift=0, rebound_objc=0) for module '{module_name}': host binary may have been built without -Xfrontend -enable-implicit-dynamic / -Wl,-interposable; rebuild with `xcloom preview --live --repo ...`"
                    ),
                    diagnostics_hint: Some(
                        "rebuild from source with `xcloom preview --live --repo <path>` (without a prebuilt `--target`) so Swift emits dynamic-replacement TX slots and `-Wl,-interposable`"
                            .to_string(),
                    ),
                },
            },
            stats,
        );
    }

    let mut rebound_classes: Vec<String> = compiled_files
        .iter()
        .filter_map(|p| p.file_stem().and_then(|s| s.to_str()).map(String::from))
        .collect();
    if rebound_classes.is_empty() && !module_name.trim().is_empty() {
        rebound_classes.push(module_name.to_string());
    }
    (
        LiveReloadStepOutcome::Applied(LiveReloadStepSuccess {
            compile_ms,
            push_ms,
            rebound_classes,
            patch_bytes,
            device_ack_ok: true,
        }),
        stats,
    )
}

/// Attach exact `rebound_swift`, `rebound_objc`, `zero_rebind`, and optional full-OTA upgrade
/// fields to a serialized [`LiveReloadReceipt`] JSON object.
pub(crate) fn enrich_live_receipt_json_with_ota(
    val: &mut serde_json::Value,
    rebind: Option<LiveRebindStats>,
    full_ota: Option<&upgrade::FullOtaUpgradeReceipt>,
) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    if let Some(r) = rebind {
        obj.insert(
            "rebound_swift".to_string(),
            serde_json::json!(r.rebound_swift),
        );
        obj.insert(
            "rebound_objc".to_string(),
            serde_json::json!(r.rebound_objc),
        );
        obj.insert("zero_rebind".to_string(), serde_json::json!(r.zero_rebind));
        if r.zero_rebind {
            obj.insert(
                "warning".to_string(),
                serde_json::json!(
                    "0 symbols rebound on device: host binary may lack -Xfrontend -enable-implicit-dynamic / -Wl,-interposable"
                ),
            );
        }
    }
    if let Some(ota) = full_ota {
        obj.insert(
            "action".to_string(),
            serde_json::json!("full_ota_repackaged"),
        );
        if let Ok(v) = serde_json::to_value(ota) {
            obj.insert("full_ota_upgrade".to_string(), v);
        }
    }
}

#[cfg(test)]
pub(crate) fn render_live_status_line_with_rebind(
    receipt: &LiveReloadReceipt,
    stats: &LivePreviewStats,
    rebind: Option<LiveRebindStats>,
) -> String {
    render_live_status_line_with_telemetry(receipt, stats, rebind, None)
}

pub(crate) fn render_live_status_line_with_telemetry(
    receipt: &LiveReloadReceipt,
    stats: &LivePreviewStats,
    rebind: Option<LiveRebindStats>,
    full_ota: Option<&upgrade::FullOtaUpgradeReceipt>,
) -> String {
    if receipt.ok
        && let Some(ota) = full_ota
    {
        let files = if receipt.changed_files.is_empty() {
            "(structural change)".to_string()
        } else {
            receipt.changed_files.join(", ")
        };
        let device_note = if ota.device_notified {
            "device notified (itms-services:// opened)".to_string()
        } else if let Some(ref err) = ota.device_notify_error {
            format!("scan QR to install (device notify: {err})")
        } else {
            "scan new QR or open install_url on device".to_string()
        };
        return format!(
            "[#{}] {} -> full .dev OTA repackaged in {}ms ({}) | install: {} | {}",
            receipt.seq, files, receipt.total_ms, ota.trigger_reason, ota.install_url, device_note
        );
    }
    let base = render_live_status_line(receipt, stats);
    if receipt.ok
        && let Some(r) = rebind
    {
        return format!(
            "{base} (swift={}, objc={})",
            r.rebound_swift, r.rebound_objc
        );
    }
    base
}

#[cfg(test)]
pub(crate) fn render_live_receipt_ndjson_with_rebind(
    receipt: &LiveReloadReceipt,
    rebind: Option<LiveRebindStats>,
) -> Result<String> {
    render_live_receipt_ndjson_with_telemetry(receipt, rebind, None)
}

pub(crate) fn render_live_receipt_ndjson_with_telemetry(
    receipt: &LiveReloadReceipt,
    rebind: Option<LiveRebindStats>,
    full_ota: Option<&upgrade::FullOtaUpgradeReceipt>,
) -> Result<String> {
    if rebind.is_none() && full_ota.is_none() {
        return render_live_receipt_ndjson(receipt);
    }
    let mut val = serde_json::to_value(receipt).context("serializing live reload receipt")?;
    enrich_live_receipt_json_with_ota(&mut val, rebind, full_ota);
    serde_json::to_string(&val).context("encoding enriched live reload receipt NDJSON")
}

async fn wait_for_cancel(rx: &mut tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// A signed hot-patch dylib waiting for the scheduler to push it.
pub(crate) struct ReadyHotPatch {
    dylib_bytes: Vec<u8>,
    compiled_files: Vec<PathBuf>,
    module_name: String,
    /// New Swift files to record in `hot-index.json` once the device has loaded this patch.
    index_additions: Vec<HotIndexAddition>,
}

/// Scheduling priority increment for live hot-patch compiler children, so a save loop yields to
/// builds and tests already running on the host.
const LIVE_COMPILE_NICE: i32 = 5;

impl LiveReloadBackend for PreviewHotTunnelBackend {
    type Patch = ReadyHotPatch;

    fn compile(
        &mut self,
        batch: &ChangedFilesBatch,
        cancel: &CancelToken,
    ) -> LiveCompileOutcome<ReadyHotPatch> {
        self.last_rebind = None;
        self.last_full_ota = None;
        let (mut target_file, deleted_rel_paths) = match classify_live_reload_batch(batch) {
            LiveReloadBatchPlan::DeletedSwift {
                primary_abs_path,
                rel_paths,
            } => (primary_abs_path, Some(rel_paths)),
            LiveReloadBatchPlan::CompileSwift { target_file } => (target_file, None),
        };

        if let Some(ref staged_root) = self.source_tags_staged_repo
            && deleted_rel_paths.is_none()
        {
            if !target_file.as_os_str().is_empty() {
                match upgrade::stage_single_swift_file_for_live(
                    &self.repo_real,
                    staged_root,
                    &target_file,
                ) {
                    Ok(staged_path) => target_file = staged_path,
                    Err(err) => {
                        return LiveCompileOutcome::Failed {
                            compile_ms: 0,
                            error: LiveReloadError {
                                phase: LiveReloadErrorPhase::Compile,
                                message: format!(
                                    "staging --source-tags Swift edit failed: {err:#}"
                                ),
                                diagnostics_hint: None,
                            },
                        };
                    }
                }
            } else {
                for entry in &batch.files {
                    if entry.kind != FileChangeKind::Deleted
                        && entry
                            .abs_path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
                        && let Err(err) = upgrade::stage_single_swift_file_for_live(
                            &self.repo_real,
                            staged_root,
                            &entry.abs_path,
                        )
                    {
                        return LiveCompileOutcome::Failed {
                            compile_ms: 0,
                            error: LiveReloadError {
                                phase: LiveReloadErrorPhase::Compile,
                                message: format!(
                                    "staging --source-tags Swift edit '{}' failed: {err:#}",
                                    entry.rel_path
                                ),
                                diagnostics_hint: None,
                            },
                        };
                    }
                }
            }
        }

        let compile_t0 = Instant::now();
        let compiled = match build_direct_hot_dylib(&DirectHotPatchOptions {
            run: HotRunControl {
                cancel: Some(cancel.clone()),
                nice: LIVE_COMPILE_NICE,
                // New files are recorded only once the device has loaded the patch (see push).
                defer_index_additions: true,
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
                let phase = if msg.to_ascii_lowercase().contains("sign") {
                    LiveReloadErrorPhase::Sign
                } else {
                    LiveReloadErrorPhase::Compile
                };
                return LiveCompileOutcome::Failed {
                    compile_ms: elapsed_ms,
                    error: LiveReloadError {
                        phase,
                        diagnostics_hint: crate::explain_cli::format_error_footer(&msg),
                        message: msg,
                    },
                };
            }
        };
        let compile_ms = compile_t0.elapsed().as_millis() as u64;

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
                        return LiveCompileOutcome::Failed {
                            compile_ms,
                            error: LiveReloadError {
                                phase: LiveReloadErrorPhase::Sign,
                                message: format!(
                                    "codesign failed re-signing hot-patch dylib with Keychain identity {sha1}: {}",
                                    String::from_utf8_lossy(&o.stderr).trim()
                                ),
                                diagnostics_hint: Some(
                                    "unlock login.keychain or run `xcloom sign import-keychain`"
                                        .to_string(),
                                ),
                            },
                        };
                    }
                    Err(err) if Canceled::find(&err).is_some() => {
                        return LiveCompileOutcome::Canceled;
                    }
                    Err(err) => {
                        return LiveCompileOutcome::Failed {
                            compile_ms,
                            error: LiveReloadError {
                                phase: LiveReloadErrorPhase::Sign,
                                message: format!("invoking /usr/bin/codesign failed: {err:#}"),
                                diagnostics_hint: None,
                            },
                        };
                    }
                }
            }
            #[cfg(not(target_os = "macos"))]
            let _ = sha1;
        }

        let dylib_bytes = match fs::read(&compiled.dylib_path) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                return LiveCompileOutcome::Failed {
                    compile_ms,
                    error: LiveReloadError {
                        phase: LiveReloadErrorPhase::Compile,
                        message: format!(
                            "compiled hot-patch dylib '{}' is empty",
                            compiled.dylib_path.display()
                        ),
                        diagnostics_hint: None,
                    },
                };
            }
            Err(err) => {
                return LiveCompileOutcome::Failed {
                    compile_ms,
                    error: LiveReloadError {
                        phase: LiveReloadErrorPhase::Compile,
                        message: format!(
                            "failed reading compiled hot-patch dylib '{}': {err}",
                            compiled.dylib_path.display()
                        ),
                        diagnostics_hint: None,
                    },
                };
            }
        };

        // Cancellation point before the push: once the scheduler starts a push it runs to the end.
        if cancel.is_canceled() {
            return LiveCompileOutcome::Canceled;
        }
        LiveCompileOutcome::Ready {
            compile_ms,
            patch: ReadyHotPatch {
                dylib_bytes,
                compiled_files: compiled.compiled_files,
                module_name: compiled.module_name,
                index_additions: compiled.pending_index_additions,
            },
        }
    }

    fn push(&mut self, patch: ReadyHotPatch) -> LiveReloadStepOutcome {
        let outcome = self.push_compiled_dylib_bytes(
            &patch.dylib_bytes,
            &patch.compiled_files,
            &patch.module_name,
            0,
        );
        // Only a patch the device loaded makes its new files part of the baseline; otherwise
        // the next patch compiles them again.
        if matches!(&outcome, LiveReloadStepOutcome::Applied(step) if step.device_ack_ok)
            && let Err(err) = commit_hot_index_additions(&self.work_dir, &patch.index_additions)
        {
            eprintln!(
                "xcloom preview --live: warning: recording new Swift files in hot-index.json failed ({err:#}); the next patch compiles them again"
            );
        }
        outcome
    }

    fn supports_full_rebuild(&self) -> bool {
        self.full_ota_upgrade.is_some()
    }

    fn full_rebuild(&mut self, reasons: &[String]) -> LiveReloadStepOutcome {
        self.trigger_full_ota_upgrade(
            format!("full .dev rebuild for: {}", reasons.join(", ")),
            "hot reload cannot apply these changes; run `xcloom preview` for a full .dev rebuild",
        )
    }
}

impl PreviewHotTunnelBackend {
    pub(crate) fn push_compiled_dylib_bytes(
        &mut self,
        dylib_bytes: &[u8],
        compiled_files: &[PathBuf],
        module_name: &str,
        compile_ms: u64,
    ) -> LiveReloadStepOutcome {
        let push_t0 = Instant::now();
        let pair_timeout = self.pair_timeout;
        let ack_timeout = self.ack_timeout;
        let state_paths = self.device_gate.state_paths.clone();
        let mut cancel_rx = self.cancel_rx.clone();
        let rt_handle = self.rt_handle.clone();
        let push_result = rt_handle.block_on(async {
            let push_fut = async {
                self.try_follow_sibling_rotation().await;
                if !self.tunnel_client.is_paired() {
                    self.tunnel_client
                        .wait_for_pair(pair_timeout)
                        .await
                        .context("waiting for physical device to complete E2EE pairing")?;
                } else {
                    // Refresh live relay `device_cursor_seq` and room lifetime before rotation/sync
                    // so reload #2+ catches up if another host or process pushed in between.
                    let _ = self.tunnel_client.poll_room_status_once().await;
                }
                let device_pub = self
                    .tunnel_client
                    .device_pubkey_x963_b64()
                    .map(str::to_string)
                    .context("relay reported a pairing without a device key")?;
                let cur_room_id = self.device_gate.room_id.clone();
                // Ask on the terminal and wait for the answer (next to the shutdown signal, see
                // the `select!` below) instead of failing the push while a question is open.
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
                // `self.device_gate.room_id` IMMEDIATELY upon rotation commit so a subsequent
                // transient push failure never leaves `device_gate` pointing at `rm_old` (SM4-P1-5).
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
                // Synchronize with disk + live relay cursor under the per-room advisory lock and
                // reserve `(next_tx_seq, generation)` BEFORE sealing so concurrent CLI processes
                // (`device --room-id`, `branch switch-device`, `tunnel push-dylib`) never collide.
                let generation = crate::tunnel_cli::sync_attached_tunnel_room_state_at(
                    &self.device_gate.state_paths.rooms_dir,
                    &self.device_gate.state_paths.active_file,
                    &active_room_id,
                    &mut self.tunnel_client,
                    true,
                )
                .await?
                .ok_or_else(|| {
                    anyhow::anyhow!("no generation reserved for live preview room {active_room_id}")
                })?;
                if let Some(sess) = self.tunnel_client.session_mut() {
                    sess.set_tx_payload_generation(Some(generation));
                }
                let metrics = self
                    .tunnel_client
                    .push_payload_bytes(TunnelPayloadKind::HotDylib, dylib_bytes)
                    .await?;
                let _ = crate::tunnel_cli::sync_attached_tunnel_room_state_at(
                    &self.device_gate.state_paths.rooms_dir,
                    &self.device_gate.state_paths.active_file,
                    &active_room_id,
                    &mut self.tunnel_client,
                    false,
                )
                .await;
                let ack = artifacts::wait_for_shared_inbox_device_ack(
                    &self.device_gate.state_paths,
                    &active_room_id,
                    &mut self.tunnel_client,
                    metrics.seq,
                    ack_timeout,
                )
                .await
                .and_then(|a| {
                    ensure_ack_matches_payload_kind(TunnelPayloadKind::HotDylib, metrics.seq, &a)?;
                    Ok(a)
                })?;
                Ok::<_, anyhow::Error>((metrics, ack))
            };
            tokio::select! {
                res = push_fut => res,
                _ = wait_for_cancel(&mut cancel_rx) => {
                    Err(anyhow::anyhow!("live preview push canceled by shutdown signal"))
                }
            }
        });
        let push_ms = push_t0.elapsed().as_millis() as u64;
        let push_result =
            push_result.map_err(|err| crate::tunnel_cli::rotation::on_room_gone(&state_paths, err));

        self.last_rebind = None;
        match push_result {
            Ok((_metrics, ack)) => {
                let (outcome, stats) = classify_device_ack_outcome(
                    &ack,
                    compiled_files,
                    module_name,
                    compile_ms,
                    push_ms,
                    dylib_bytes.len(),
                );
                self.last_rebind = Some(stats);
                outcome
            }
            Err(err) => {
                let msg = format!("{err:#}");
                let low = msg.to_ascii_lowercase();
                let phase = if low.contains("ack") || low.contains("dlopen") {
                    LiveReloadErrorPhase::DeviceAck
                } else {
                    LiveReloadErrorPhase::Push
                };
                LiveReloadStepOutcome::Failed {
                    compile_ms,
                    push_ms,
                    error: LiveReloadError {
                        phase,
                        message: msg,
                        diagnostics_hint: Some(
                            "keep the .dev app foregrounded on the paired device and verify tunnel connectivity"
                                .to_string(),
                        ),
                    },
                }
            }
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
    cfg
}

/// Summary returned when `run_live_preview_loop` terminates (Ctrl-C, failure limit, or `--once`).
pub(crate) struct LivePreviewLoopSummary {
    pub(crate) stats: LivePreviewStats,
    pub(crate) receipts: Vec<LiveReloadReceipt>,
    pub(crate) rebind_stats: Vec<Option<LiveRebindStats>>,
    pub(crate) full_ota_upgrades: Vec<Option<upgrade::FullOtaUpgradeReceipt>>,
    pub(crate) received_artifacts: Vec<artifacts::ReceivedDeviceArtifactEvent>,
    pub(crate) interrupted: bool,
}

/// How long a stopping session waits for a canceled compile to be killed and reaped.
const LIVE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Device artifacts and per-receipt telemetry gathered by one session pump.
struct PumpBatch {
    pump: Result<LivePump>,
    telemetry: Vec<(
        Option<LiveRebindStats>,
        Option<upgrade::FullOtaUpgradeReceipt>,
    )>,
    artifacts: Vec<artifacts::DevicePayloadDisposition>,
}

fn pump_session<B>(session: &mut LivePreviewSession<B>, wait: Duration) -> PumpBatch
where
    B: LiveReloadBackend + RebindTelemetrySource,
{
    let mut telemetry = Vec::new();
    let pump = session.pump(wait, &mut |_receipt, backend: &mut B| {
        telemetry.push((
            backend.take_last_rebind_stats(),
            backend.take_last_full_ota_upgrade(),
        ));
    });
    // The device inbox is read only while no worker holds the backend.
    let artifacts = session
        .backend_mut()
        .map(|b| b.poll_device_artifacts())
        .unwrap_or_default();
    PumpBatch {
        pump,
        telemetry,
        artifacts,
    }
}

fn render_artifacts(
    dispositions: Vec<artifacts::DevicePayloadDisposition>,
    as_json: bool,
    received: &mut Vec<artifacts::ReceivedDeviceArtifactEvent>,
) -> Result<()> {
    for disp in dispositions {
        match disp {
            artifacts::DevicePayloadDisposition::IgnoredAck => {}
            artifacts::DevicePayloadDisposition::Persisted(event) => {
                if as_json {
                    println!("{}", artifacts::render_device_artifact_ndjson(&event)?);
                } else {
                    println!("{}", artifacts::render_device_artifact_status_line(&event));
                }
                received.push(*event);
            }
            artifacts::DevicePayloadDisposition::Rejected { seq, kind, error } => {
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string(&serde_json::json!({
                            "event": "device_artifact_rejected",
                            "seq": seq,
                            "kind": kind,
                            "error": error,
                        }))?
                    );
                } else {
                    eprintln!("[device] rejected payload seq={seq} kind={kind}: {error}");
                }
            }
        }
    }
    Ok(())
}

/// Stop `session` on a blocking thread: cancel a compile in flight, kill and reap its children,
/// and get the backend back. A push or full rebuild that finished meanwhile is returned as a
/// pump result so its receipt is still shown.
async fn stop_session<B>(
    mut session: LivePreviewSession<B>,
) -> Result<(LivePreviewSession<B>, PumpBatch)>
where
    B: LiveReloadBackend + RebindTelemetrySource,
{
    let (session, batch) = tokio::task::spawn_blocking(move || {
        let mut telemetry = Vec::new();
        let pump = session.shutdown(LIVE_SHUTDOWN_TIMEOUT, &mut |_receipt, backend: &mut B| {
            telemetry.push((
                backend.take_last_rebind_stats(),
                backend.take_last_full_ota_upgrade(),
            ));
        });
        let batch = PumpBatch {
            pump,
            telemetry,
            artifacts: Vec::new(),
        };
        (session, batch)
    })
    .await
    .context("joining live preview shutdown")?;
    Ok((session, batch))
}

/// Receipts and telemetry collected for [`LivePreviewLoopSummary`].
#[derive(Default)]
struct LoopRecord {
    receipts: Vec<LiveReloadReceipt>,
    rebind_stats: Vec<Option<LiveRebindStats>>,
    full_ota_upgrades: Vec<Option<upgrade::FullOtaUpgradeReceipt>>,
    received_artifacts: Vec<artifacts::ReceivedDeviceArtifactEvent>,
}

/// What printing one pump's output asks the loop to do next.
struct Rendered {
    /// `--once` got its answer, or the failure limit was reached.
    done: bool,
}

/// Print one pump's notices and receipts and record them. `stats` is read after the pump.
fn render_pump<B>(
    session: &LivePreviewSession<B>,
    out: LivePump,
    telemetry: Vec<(
        Option<LiveRebindStats>,
        Option<upgrade::FullOtaUpgradeReceipt>,
    )>,
    once: bool,
    as_json: bool,
    record: &mut LoopRecord,
) -> Result<Rendered>
where
    B: LiveReloadBackend,
{
    let mut done = false;
    for notice in &out.notices {
        if as_json {
            println!("{}", render_live_notice_ndjson(notice)?);
        } else {
            println!("{}", render_live_notice_line(notice));
        }
    }
    let got_receipt = !out.receipts.is_empty();
    for (receipt, (rebind, full_ota)) in out.receipts.into_iter().zip(telemetry) {
        if as_json {
            println!(
                "{}",
                render_live_receipt_ndjson_with_telemetry(&receipt, rebind, full_ota.as_ref())?
            );
        } else {
            println!(
                "{}",
                render_live_status_line_with_telemetry(
                    &receipt,
                    session.stats(),
                    rebind,
                    full_ota.as_ref()
                )
            );
            if let Some(ref ota) = full_ota {
                if let Some(ref png) = ota.qr_png_path {
                    println!("  Install QR PNG : {}", png.display());
                }
                if !ota.qr_utf8.is_empty() {
                    println!("\n{}", ota.qr_utf8);
                }
            }
            if !receipt.ok
                && let Some(hint) = receipt
                    .error
                    .as_ref()
                    .and_then(|e| e.diagnostics_hint.as_deref())
            {
                eprintln!("  hint: {hint}");
            }
        }
        record.receipts.push(receipt);
        record.rebind_stats.push(rebind);
        record.full_ota_upgrades.push(full_ota);
    }
    if session.has_reached_failure_limit() && got_receipt {
        if !as_json {
            eprintln!(
                "xcloom preview --live: reached failure limit ({} consecutive failures); stopping degraded live session",
                session.stats().consecutive_failures
            );
        }
        done = true;
    }
    // `--once` ends at its first answer: a receipt, or a notice that only `xcloom preview` can act
    // on. It waits while a full rebuild it announced is still due to start.
    let answered = got_receipt || !out.notices.is_empty();
    done |= once && answered && !session.full_rebuild_will_start();
    Ok(Rendered { done })
}

/// Run one live preview watch loop over an arbitrary [`LiveReloadBackend`] and shutdown future.
///
/// Each tick pumps the session on a blocking thread for at most 200 ms; compiles and pushes run
/// on the session's own worker thread, so a shutdown is noticed within one pump. On shutdown the
/// loop signals `cancel_tx` (which stops a push or full rebuild in flight), then stops the
/// session, which cancels a running compile and reaps its process group. Receipts produced on
/// the way out are still printed.
pub(crate) async fn run_live_session_loop<B, F>(
    mut session: LivePreviewSession<B>,
    once: bool,
    as_json: bool,
    tick_interval: Duration,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    shutdown: F,
) -> Result<LivePreviewLoopSummary>
where
    B: LiveReloadBackend + RebindTelemetrySource,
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
        let step = render_artifacts(batch.artifacts, as_json, &mut record.received_artifacts)
            .and(batch.pump)
            .and_then(|out| {
                render_pump(&session, out, batch.telemetry, once, as_json, &mut record)
            });
        match step {
            Err(err) => break 'session Err(err),
            Ok(_) if stop => break 'session Ok(true),
            Ok(Rendered { done: true }) => break 'session Ok(false),
            Ok(_) => {}
        }
    };

    let _ = cancel_tx.send(true);
    let (session, last) = stop_session(session).await?;
    let interrupted = ended?;
    let out = last.pump?;
    render_pump(&session, out, last.telemetry, false, as_json, &mut record)?;
    Ok(LivePreviewLoopSummary {
        stats: session.stats().clone(),
        receipts: record.receipts,
        rebind_stats: record.rebind_stats,
        full_ota_upgrades: record.full_ota_upgrades,
        received_artifacts: record.received_artifacts,
        interrupted,
    })
}

/// Run the live source-watching and E2EE hot-reload loop until Ctrl-C, failure-limit degradation,
/// or 1 reload batch when `params.once == true`.
pub(crate) async fn run_live_preview_loop(
    params: LivePreviewSessionParams,
) -> Result<LivePreviewLoopSummary> {
    let repo_given = fs::canonicalize(&params.repo_dir)
        .with_context(|| format!("resolving repo {}", params.repo_dir.display()))?;
    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(repo_given);
    let mut cfg = build_live_preview_config(&params);
    cfg.repo_root = repo_real.clone();

    let rt_handle = tokio::runtime::Handle::current();
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let artifacts_dir = params
        .artifacts_dir
        .unwrap_or_else(|| repo_real.join(".xcloom").join("preview-artifacts"));
    artifacts::record_room_artifacts_dir_or_warn(&params.device_gate, &artifacts_dir).await;
    let backend = PreviewHotTunnelBackend::new(
        &repo_real,
        params.scheme.clone(),
        params.team_id.clone(),
        params.signing_material.clone(),
        params.keychain_identity_sha1.clone(),
        params.tunnel_client,
        params.device_gate.clone(),
        rt_handle,
        cancel_rx,
    )
    .with_artifacts_dir(artifacts_dir)
    .with_source_tags_staged_repo(params.source_tags_staged_repo)
    .with_full_ota_upgrade(params.full_ota_upgrade);

    let session = LivePreviewSession::with_fs_notify(cfg, backend)?;
    if !params.as_json {
        print!("{}", render_live_preview_banner(session.config()));
        print!(
            "{}",
            status_wait::render_live_room_lines(&params.device_gate.room_id)
        );
        if let Some(ref warning) = params.startup_warning {
            eprintln!("xcloom preview --live: warning: {warning}");
        }
    }

    let mut cloudflared = params.cloudflared;
    let cf_death: std::sync::Arc<std::sync::Mutex<Option<String>>> = Default::default();
    let cf_death_w = cf_death.clone();
    let shutdown = async move {
        tokio::select! {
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
        params.once,
        params.as_json,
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
mod tests {
    use super::*;
    use xcloom_pack::live_preview::{DEFAULT_LIVE_DEBOUNCE_MS, DEFAULT_MAX_CONSECUTIVE_FAILURES};

    struct RecordingBackend {
        calls: usize,
        fail_next: bool,
    }

    impl RebindTelemetrySource for RecordingBackend {}

    impl LiveReloadBackend for RecordingBackend {
        type Patch = Vec<String>;

        fn compile(
            &mut self,
            batch: &ChangedFilesBatch,
            _cancel: &CancelToken,
        ) -> LiveCompileOutcome<Vec<String>> {
            self.calls += 1;
            if self.fail_next {
                return LiveCompileOutcome::Failed {
                    compile_ms: 14,
                    error: LiveReloadError {
                        phase: LiveReloadErrorPhase::Compile,
                        message: "type error in ContentView.swift".to_string(),
                        diagnostics_hint: None,
                    },
                };
            }
            LiveCompileOutcome::Ready {
                compile_ms: 42,
                patch: batch.rel_paths(),
            }
        }

        fn push(&mut self, patch: Vec<String>) -> LiveReloadStepOutcome {
            LiveReloadStepOutcome::Applied(LiveReloadStepSuccess {
                compile_ms: 0,
                push_ms: 18,
                rebound_classes: patch,
                patch_bytes: 8192,
                device_ack_ok: true,
            })
        }
    }

    /// Pump `session` on the real clock until it produces a receipt; return it with the
    /// telemetry read from the backend at that moment.
    fn pump_until_receipt<B: LiveReloadBackend + RebindTelemetrySource>(
        session: &mut LivePreviewSession<B>,
    ) -> (LiveReloadReceipt, Option<LiveRebindStats>) {
        let give_up = Instant::now() + Duration::from_secs(10);
        while Instant::now() < give_up {
            let mut batch = pump_session(session, Duration::from_millis(50));
            if let Some(r) = batch.pump.unwrap().receipts.pop() {
                return (r, batch.telemetry.pop().and_then(|t| t.0));
            }
        }
        panic!("no receipt within 10 s");
    }

    #[test]
    fn live_preview_session_renders_banner_status_and_ndjson_with_last_good_preservation() {
        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("ContentView.swift");
        fs::write(&src, "struct ContentView {}\n").unwrap();

        let mut cfg = LivePreviewConfig::new(
            td.path(),
            "iPhone 17 Pro",
            "https://preview.example.com",
            "com.acme.demo.dev",
        );
        assert_eq!(cfg.debounce_ms, DEFAULT_LIVE_DEBOUNCE_MS);
        cfg.debounce_ms = 10;
        cfg.max_consecutive_failures = DEFAULT_MAX_CONSECUTIVE_FAILURES;

        let mut session = LivePreviewSession::new(
            cfg,
            RecordingBackend {
                calls: 0,
                fail_next: false,
            },
        )
        .unwrap();

        let banner = render_live_preview_banner(session.config());
        assert!(banner.contains("com.acme.demo.dev"));
        assert!(banner.contains("https://preview.example.com"));

        fs::write(&src, "struct ContentView { let title = \"Updated\" }\n").unwrap();
        let (ok_receipt, _) = pump_until_receipt(&mut session);
        assert!(ok_receipt.ok);
        assert_eq!(ok_receipt.seq, 1);
        assert_eq!(ok_receipt.last_good_seq, Some(1));
        let status = render_live_status_line(&ok_receipt, session.stats());
        assert!(status.contains("[#1] ContentView.swift"));
        let ndjson = render_live_receipt_ndjson(&ok_receipt).unwrap();
        assert!(!ndjson.contains('\n'));

        // Failure preserves last_good_seq = Some(1).
        session.backend_mut().unwrap().fail_next = true;
        fs::write(&src, "struct ContentView { invalid }\n").unwrap();
        let (fail_receipt, _) = pump_until_receipt(&mut session);
        assert!(!fail_receipt.ok);
        assert_eq!(fail_receipt.last_good_seq, Some(1));
    }

    #[test]
    fn classify_live_reload_batch_handles_deleted_and_modified_swift() {
        // Non-Swift entries never reach the backend; if one did, it is ignored.
        let non_swift = ChangedFilesBatch {
            flushed_at_ms: 100,
            files: vec![xcloom_pack::live_preview::ChangedFileEntry {
                rel_path: "App/Legacy.m".to_string(),
                abs_path: PathBuf::from("/repo/App/Legacy.m"),
                kind: FileChangeKind::Modified,
            }],
        };
        assert_eq!(
            classify_live_reload_batch(&non_swift),
            LiveReloadBatchPlan::CompileSwift {
                target_file: PathBuf::new()
            }
        );

        let deleted_swift = ChangedFilesBatch {
            flushed_at_ms: 120,
            files: vec![xcloom_pack::live_preview::ChangedFileEntry {
                rel_path: "App/OldView.swift".to_string(),
                abs_path: PathBuf::from("/repo/App/OldView.swift"),
                kind: FileChangeKind::Deleted,
            }],
        };
        assert_eq!(
            classify_live_reload_batch(&deleted_swift),
            LiveReloadBatchPlan::DeletedSwift {
                primary_abs_path: PathBuf::from("/repo/App/OldView.swift"),
                rel_paths: vec!["App/OldView.swift".to_string()],
            }
        );

        let single_swift = ChangedFilesBatch {
            flushed_at_ms: 140,
            files: vec![xcloom_pack::live_preview::ChangedFileEntry {
                rel_path: "App/Home.swift".to_string(),
                abs_path: PathBuf::from("/repo/App/Home.swift"),
                kind: FileChangeKind::Modified,
            }],
        };
        assert_eq!(
            classify_live_reload_batch(&single_swift),
            LiveReloadBatchPlan::CompileSwift {
                target_file: PathBuf::from("/repo/App/Home.swift"),
            }
        );
    }

    #[tokio::test]
    async fn live_session_loop_stops_when_failure_limit_reached() {
        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("View.swift");
        fs::write(&src, "struct View0 {}\n").unwrap();

        let mut cfg = LivePreviewConfig::new(
            td.path(),
            "iPhone",
            "https://preview.example.com",
            "com.acme.demo.dev",
        );
        cfg.debounce_ms = 0;
        cfg.max_consecutive_failures = 1;

        let session = LivePreviewSession::new(
            cfg,
            RecordingBackend {
                calls: 0,
                fail_next: true,
            },
        )
        .unwrap();

        // Trigger a change before starting the loop so the very first debounced batch fails and
        // hits max_consecutive_failures=1 immediately.
        fs::write(&src, "struct View1 { broken }\n").unwrap();

        let (cancel_tx, _cancel_rx) = tokio::sync::watch::channel(false);
        let summary = run_live_session_loop(
            session,
            false,
            true,
            Duration::from_millis(1),
            cancel_tx,
            std::future::pending(),
        )
        .await
        .unwrap();

        assert!(!summary.interrupted);
        assert!(summary.stats.degraded);
        assert_eq!(summary.stats.consecutive_failures, 1);
        assert_eq!(summary.receipts.len(), 1);
        assert!(!summary.receipts[0].ok);
    }

    #[tokio::test]
    async fn live_session_loop_cancels_promptly_while_backend_is_blocked() {
        use std::sync::{Arc, Condvar, Mutex};

        /// Compiles until canceled, like a real swift-frontend killed by the session.
        struct BlockingBackend {
            entered: Arc<(Mutex<bool>, Condvar)>,
        }
        impl RebindTelemetrySource for BlockingBackend {}
        impl LiveReloadBackend for BlockingBackend {
            type Patch = ();

            fn compile(
                &mut self,
                _batch: &ChangedFilesBatch,
                cancel: &CancelToken,
            ) -> LiveCompileOutcome<()> {
                {
                    let (lock, cv) = &*self.entered;
                    *lock.lock().unwrap() = true;
                    cv.notify_all();
                }
                while !cancel.is_canceled() {
                    std::thread::yield_now();
                }
                LiveCompileOutcome::Canceled
            }

            fn push(&mut self, _patch: ()) -> LiveReloadStepOutcome {
                unreachable!("a canceled compile is never pushed")
            }
        }

        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("View.swift");
        fs::write(&src, "struct A {}\n").unwrap();

        let mut cfg = LivePreviewConfig::new(
            td.path(),
            "iPhone",
            "https://preview.example.com",
            "com.acme.demo.dev",
        );
        cfg.debounce_ms = 0;
        cfg.max_consecutive_failures = 3;

        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let session = LivePreviewSession::new(
            cfg,
            BlockingBackend {
                entered: Arc::clone(&entered),
            },
        )
        .unwrap();

        fs::write(&src, "struct B {}\n").unwrap();

        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let (shut_tx, shut_rx) = tokio::sync::oneshot::channel::<()>();
        let loop_task = tokio::spawn(async move {
            run_live_session_loop(
                session,
                false,
                true,
                Duration::from_millis(1),
                cancel_tx,
                async move {
                    let _ = shut_rx.await;
                },
            )
            .await
        });

        // Wait deterministically until the blocking backend has entered `compile`.
        let entered_clone = Arc::clone(&entered);
        tokio::task::spawn_blocking(move || {
            let (lock, cv) = &*entered_clone;
            let mut g = lock.lock().unwrap();
            while !*g {
                g = cv.wait(g).unwrap();
            }
        })
        .await
        .unwrap();

        // Shut down while the compile runs: the loop cancels it, gets the backend back, and
        // returns without a receipt.
        let _ = shut_tx.send(());
        let summary = loop_task.await.unwrap().unwrap();
        assert!(summary.interrupted);
        assert!(summary.receipts.is_empty());
        assert!(
            *cancel_rx.borrow(),
            "cancel_rx must be signaled on shutdown"
        );
    }

    #[test]
    fn zero_rebind_ack_never_claims_rebound_class_and_surfaces_warning() {
        let ack = TunnelDeviceAck {
            ok: true,
            ack_seq: 1,
            kind: "dylib_reloaded".to_string(),
            rebound_swift: 0,
            rebound_objc: 0,
            ..TunnelDeviceAck::default()
        };
        let compiled_files = vec![PathBuf::from("/repo/ContentView.swift")];
        let (outcome, rebind) =
            classify_device_ack_outcome(&ack, &compiled_files, "XCLoomT3Demo", 45, 22, 16_384);

        assert_eq!(rebind.rebound_swift, 0);
        assert_eq!(rebind.rebound_objc, 0);
        assert!(rebind.zero_rebind);
        match &outcome {
            LiveReloadStepOutcome::Failed { error, .. } => {
                assert_eq!(error.phase, LiveReloadErrorPhase::DeviceAck);
                assert!(
                    error.message.contains("0 symbols rebound on device"),
                    "{}",
                    error.message
                );
                assert!(
                    error.message.contains("-enable-implicit-dynamic")
                        && error.message.contains("-Wl,-interposable"),
                    "{}",
                    error.message
                );
                assert!(error.diagnostics_hint.is_some());
            }
            LiveReloadStepOutcome::Applied(_) => {
                panic!("zero-rebind ACK must never produce a green Applied outcome")
            }
        }

        // Run through LivePreviewSession + human/NDJSON renderers to prove no fake green line.
        struct ZeroRebindBackend {
            last: Option<LiveRebindStats>,
        }
        impl RebindTelemetrySource for ZeroRebindBackend {
            fn take_last_rebind_stats(&mut self) -> Option<LiveRebindStats> {
                self.last.take()
            }
        }
        impl LiveReloadBackend for ZeroRebindBackend {
            type Patch = Vec<PathBuf>;

            fn compile(
                &mut self,
                batch: &ChangedFilesBatch,
                _cancel: &CancelToken,
            ) -> LiveCompileOutcome<Vec<PathBuf>> {
                LiveCompileOutcome::Ready {
                    compile_ms: 40,
                    patch: batch.files.iter().map(|f| f.abs_path.clone()).collect(),
                }
            }

            fn push(&mut self, files: Vec<PathBuf>) -> LiveReloadStepOutcome {
                let ack = TunnelDeviceAck {
                    ok: true,
                    ack_seq: 1,
                    kind: "dylib_reloaded".to_string(),
                    rebound_swift: 0,
                    rebound_objc: 0,
                    ..TunnelDeviceAck::default()
                };
                let (out, st) =
                    classify_device_ack_outcome(&ack, &files, "XCLoomT3Demo", 40, 15, 8192);
                self.last = Some(st);
                out
            }
        }

        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("ContentView.swift");
        fs::write(&src, "struct ContentView {}\n").unwrap();
        let mut cfg = LivePreviewConfig::new(
            td.path(),
            "iPhone 17 Pro Max",
            "https://preview.example.com",
            "dev.xcloom.t3demo.dev",
        );
        cfg.debounce_ms = 0;
        let mut session = LivePreviewSession::new(cfg, ZeroRebindBackend { last: None }).unwrap();
        fs::write(&src, "struct ContentView { let v = 2 }\n").unwrap();
        let (receipt, taken) = pump_until_receipt(&mut session);
        assert!(!receipt.ok, "zero-rebind receipt must not be ok=true");
        assert!(receipt.rebound_classes.is_empty());
        assert_eq!(session.stats().succeeded, 0);
        assert_eq!(session.stats().failed, 1);

        let status_line = render_live_status_line_with_rebind(&receipt, session.stats(), taken);
        assert!(
            !status_line.contains("rebound 1 class"),
            "must never claim rebound 1 class: {status_line}"
        );
        assert!(
            status_line.contains("0 symbols rebound on device"),
            "{status_line}"
        );

        let ndjson = render_live_receipt_ndjson_with_rebind(&receipt, taken).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&ndjson).unwrap();
        assert_eq!(parsed["ok"], serde_json::json!(false));
        assert_eq!(parsed["rebound_swift"], serde_json::json!(0));
        assert_eq!(parsed["rebound_objc"], serde_json::json!(0));
        assert_eq!(parsed["zero_rebind"], serde_json::json!(true));
        assert!(parsed["warning"]
            .as_str()
            .is_some_and(|w| w.contains("0 symbols rebound")));
    }

    #[test]
    fn nonzero_rebind_ack_records_exact_swift_and_objc_counts() {
        let ack = TunnelDeviceAck {
            ok: true,
            ack_seq: 2,
            kind: "dylib_reloaded".to_string(),
            rebound_swift: 3,
            rebound_objc: 1,
            ..TunnelDeviceAck::default()
        };
        let compiled_files = vec![PathBuf::from("/repo/ContentView.swift")];
        let (outcome, rebind) =
            classify_device_ack_outcome(&ack, &compiled_files, "XCLoomT3Demo", 31, 19, 12_000);
        assert_eq!(rebind.rebound_swift, 3);
        assert_eq!(rebind.rebound_objc, 1);
        assert!(!rebind.zero_rebind);
        let LiveReloadStepOutcome::Applied(step) = outcome else {
            panic!("expected Applied outcome");
        };
        assert_eq!(step.rebound_classes, vec!["ContentView"]);
        let receipt = LiveReloadReceipt {
            seq: 1,
            timestamp_ms: 50,
            changed_files: vec!["ContentView.swift".into()],
            ok: true,
            compile_ms: step.compile_ms,
            push_ms: step.push_ms,
            total_ms: step.compile_ms + step.push_ms,
            rebound_classes: step.rebound_classes,
            patch_bytes: step.patch_bytes,
            device_ack_ok: true,
            last_good_seq: Some(1),
            error: None,
            cancels: 0,
            deferrals: 0,
        };
        let status = render_live_status_line_with_rebind(
            &receipt,
            &LivePreviewStats::default(),
            Some(rebind),
        );
        assert!(
            status.contains("rebound 1 class") && status.contains("(swift=3, objc=1)"),
            "{status}"
        );
        let ndjson = render_live_receipt_ndjson_with_rebind(&receipt, Some(rebind)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&ndjson).unwrap();
        assert_eq!(parsed["rebound_swift"], serde_json::json!(3));
        assert_eq!(parsed["rebound_objc"], serde_json::json!(1));
        assert_eq!(parsed["zero_rebind"], serde_json::json!(false));
    }
}

#[cfg(test)]
#[path = "preview_live_tests.rs"]
mod integration_tests;
#[cfg(test)]
#[path = "preview_live_wait_e2e_tests.rs"]
mod wait_e2e_tests;

#[cfg(all(test, target_os = "macos", feature = "oracle-tests"))]
#[path = "preview_live_oracle_tests.rs"]
mod oracle_tests;
