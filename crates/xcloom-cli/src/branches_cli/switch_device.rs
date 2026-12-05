//! `xcloom branch switch-device`: switch the app on a paired device to a branch over the E2EE
//! tunnel room created by `xcloom tunnel start` (or `xcloom dev --device tunnel`).
//!
//! The command and receipt formats are defined in `xcloom_branches::device_switch`.

use super::execute_classify_request;
use super::ClassifyRequest;
use crate::edge_cli::TunnelStatePaths;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use xcloom_branches::{
    build_switch_branch_command, find_switch_branch_ack, SwitchBranchAck, SwitchBranchOutcome,
    SwitchBranchSpec, SwitchGear, BASELINE_BRANCH_ID,
};
use xcloom_sim::{EdgeTunnelHostClient, TunnelPayloadKind};

const DEFAULT_ACK_TIMEOUT_SECS: u64 = 30;

/// Gear chosen explicitly instead of classifying `base` against `target`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum GearChoice {
    /// Load the branch dylib into the running app
    #[value(name = "in-process-dylib", alias = "in_process_dylib")]
    InProcessDylib,
    /// Rebuild, install over OTA and relaunch
    #[value(name = "incremental-ota", alias = "incremental_ota")]
    IncrementalOta,
}

fn default_ack_timeout_secs() -> u64 {
    DEFAULT_ACK_TIMEOUT_SECS
}

/// Options shared by the CLI (`xcloom branch switch-device`) and MCP (`action: switch_device`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SwitchDeviceRequest {
    /// Tunnel room created on this host; the device app must be paired with it.
    pub room_id: String,
    /// Target branch id; `baseline` without a dylib returns to the installed binary.
    pub branch: String,
    /// Signed device (`iphoneos`) branch dylib for the in-process gear.
    #[serde(default)]
    pub patch_dylib: Option<PathBuf>,
    /// Explicit gear; exclusive with `base` + `target`.
    #[serde(default)]
    pub gear: Option<GearChoice>,
    /// Classify the gear from this baseline file or directory (needs `target`).
    #[serde(default)]
    pub base: Option<PathBuf>,
    /// Classify the gear against this branch file or directory (needs `base`).
    #[serde(default)]
    pub target: Option<PathBuf>,
    /// https base URL the branch's API requests are rewritten onto.
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Allowed origin host patterns (`api.example.com`, `*.example.com`) rewritten onto `api_base_url`.
    #[serde(default)]
    pub api_rewrite_hosts: Vec<String>,
    /// https `itms-services` manifest URL the device opens for the cold gear.
    #[serde(default)]
    pub ota_manifest_url: Option<String>,
    #[serde(default)]
    pub agent_session_id: Option<String>,
    /// Approve the paired device with this key fingerprint without a terminal prompt (the same
    /// approval `xcloom tunnel approve` saves for the room).
    #[serde(default)]
    pub accept_device: Option<String>,
    /// `LC_UUID` of the binary the OTA installs; required when the gear is `incremental_ota`.
    #[serde(default)]
    pub target_host_uuid: Option<String>,
    /// Seconds to wait for the device's encrypted receipt.
    #[serde(default = "default_ack_timeout_secs")]
    pub ack_timeout_secs: u64,
}

fn resolve_gear(req: &SwitchDeviceRequest) -> Result<(SwitchGear, Option<Value>)> {
    match (req.gear, &req.base, &req.target) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            bail!("pass either --gear or --base/--target, not both")
        }
        (None, Some(base), Some(target)) => {
            let report = execute_classify_request(&ClassifyRequest {
                base: base.clone(),
                target: target.clone(),
            })?;
            let gear: SwitchGear = serde_json::from_value(report["switch_gear"].clone())
                .context("reading the classified switch gear")?;
            Ok((gear, Some(report)))
        }
        (None, Some(_), None) | (None, None, Some(_)) => {
            bail!("--base and --target must be given together")
        }
        (Some(GearChoice::InProcessDylib), None, None) => Ok((SwitchGear::InProcessDylib, None)),
        (Some(GearChoice::IncrementalOta), None, None) => Ok((
            SwitchGear::IncrementalOta {
                reasons: vec!["requested with --gear incremental-ota".to_string()],
                changed_types: Vec::new(),
            },
            None,
        )),
        (None, None, None) if req.branch == BASELINE_BRANCH_ID && req.patch_dylib.is_none() => {
            Ok((SwitchGear::InProcessDylib, None))
        }
        (None, None, None) => bail!(
            "choose the switch gear: run with --base <dir> --target <dir> to classify the change, or pass --gear in-process-dylib|incremental-ota"
        ),
    }
}

/// Validate the request and build the command spec (reads the dylib, classifies if asked).
pub(super) fn build_switch_device_spec(
    req: &SwitchDeviceRequest,
) -> Result<(SwitchBranchSpec, Option<Value>)> {
    let (gear, classify_report) = resolve_gear(req)?;
    let dylib = match (&req.patch_dylib, &gear) {
        (Some(path), SwitchGear::InProcessDylib) => {
            let bytes = fs::read(path)
                .with_context(|| format!("reading branch dylib {}", path.display()))?;
            if !xcloom_sim::tunnel_client::looks_like_macho_image(&bytes) {
                bail!("{} is not a Mach-O dylib", path.display());
            }
            Some(bytes)
        }
        (Some(_), SwitchGear::IncrementalOta { reasons, .. }) => bail!(
            "the change needs the cold gear (incremental_ota), so the branch dylib cannot be loaded in process: {}",
            reasons.join("; ")
        ),
        (None, _) => None,
    };
    let spec = SwitchBranchSpec {
        branch_id: req.branch.trim().to_string(),
        gear,
        dylib,
        api_base_url: req.api_base_url.clone().filter(|s| !s.trim().is_empty()),
        api_rewrite_hosts: req.api_rewrite_hosts.clone(),
        ota_manifest_url: req
            .ota_manifest_url
            .clone()
            .filter(|s| !s.trim().is_empty()),
        agent_session_id: req.agent_session_id.clone(),
        // Reserved from the room's persisted counter right before sealing.
        generation: None,
        target_host_uuid: req
            .target_host_uuid
            .clone()
            .filter(|s| !s.trim().is_empty()),
    };
    // Validates branch id, gear/dylib pairing and URLs before anything is sent.
    build_switch_branch_command(&spec)?;
    Ok((spec, classify_report))
}

/// Save the client's advanced sequence state for the room (no reservation).
async fn persist_room_state(
    paths: &TunnelStatePaths,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
) -> Result<()> {
    crate::edge_cli::sync_attached_tunnel_room_state_at(
        &paths.rooms_dir,
        &paths.active_file,
        room_id,
        client,
        false,
    )
    .await
    .map(|_| ())
}

async fn wait_for_switch_ack(
    paths: &TunnelStatePaths,
    client: &mut EdgeTunnelHostClient,
    room_id: &str,
    seq: u64,
    timeout: Duration,
) -> Result<(
    SwitchBranchAck,
    Vec<crate::preview_live::artifacts::ReceivedDeviceArtifactEvent>,
)> {
    let ((_, payload), persisted_artifacts) =
        crate::preview_live::artifacts::wait_for_shared_inbox_ack_payload(
            paths,
            room_id,
            client,
            seq,
            timeout,
            None,
        )
        .await
        .with_context(|| {
            format!(
                "no switch_branch receipt for seq {seq} within {:.1}s (is the app running with the XCLoom agent and paired with this room?)",
                timeout.as_secs_f64()
            )
        })?;
    let ack = find_switch_branch_ack(&payload, seq).ok_or_else(|| {
        anyhow!("device answered switch_branch seq {seq} with unrecognized receipt payload")
    })?;
    Ok((ack, persisted_artifacts))
}

pub async fn execute_switch_device(req: &SwitchDeviceRequest) -> Result<Value> {
    execute_switch_device_with(
        req,
        &TunnelStatePaths::home(),
        &crate::tunnel_cli::pairing::tty_confirm_device,
    )
    .await
}

/// [`execute_switch_device`] with explicit state paths and device confirmation hook.
pub(super) async fn execute_switch_device_with(
    req: &SwitchDeviceRequest,
    paths: &TunnelStatePaths,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<Value> {
    switch_saved_room_device(req, paths, confirm)
        .await
        .map_err(|err| crate::tunnel_cli::rotation::on_room_gone(paths, err))
}

async fn switch_saved_room_device(
    req: &SwitchDeviceRequest,
    paths: &TunnelStatePaths,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<Value> {
    let rid = req.room_id.trim();
    if rid.is_empty() {
        bail!("--room-id is required: the tunnel room the device app is paired with");
    }
    let (mut spec, classify_report) = build_switch_device_spec(req)?;

    let room = crate::edge_cli::load_attachable_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        rid,
    )?;
    let persistent_scalar = crate::tunnel_cli::persistent_scalar_for_host_pubkey(
        paths,
        &room.host_kp.public_key_x963_b64(),
    );
    let mut client = crate::tunnel_cli::rotation::saved_room_client(
        &room.relay_url,
        room.create_room_token.as_deref(),
    )?
    .with_persistent_host_scalar(persistent_scalar)
    .defer_device_ack_to_caller()
    .with_restored_state(&room.session_state)?;
    client.attach_existing_room(
        &room.host_relay_url,
        &room.room_id,
        &room.room_token,
        room.host_kp.clone(),
        Some(&room.pair_secret),
    )?;
    client
        .wait_for_pair(Duration::from_secs(5))
        .await
        .with_context(|| format!("the device app is not paired with room {rid}"))?;
    // Code goes only to the device this host approved for the room (R-2).
    let device_pub = client
        .device_pubkey_x963_b64()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("relay reported a pairing without a device key"))?;
    let device_fingerprint = crate::edge_cli::approve_room_device(
        paths,
        rid,
        &device_pub,
        req.accept_device.as_deref(),
        confirm,
    )
    .await?;
    // A room about to end moves the device to its successor before anything is sealed.
    let rotated = crate::tunnel_cli::rotation::rotate_room_if_due(paths, rid, &mut client).await?;
    let rid = rotated
        .as_ref()
        .map_or(rid, |r| r.pair_payload.room_id.as_str());

    // Reserve the next tunnel sequence and the room's next generation on disk before sealing, so
    // no AES-GCM nonce is reused and the agent never sees a generation twice (`stale_generation`).
    // Hot patches (`tunnel push-dylib`) draw from the same per-room counter.
    let generation = crate::edge_cli::sync_attached_tunnel_room_state_at(
        &paths.rooms_dir,
        &paths.active_file,
        rid,
        &mut client,
        true,
    )
    .await?
    .ok_or_else(|| anyhow!("no generation was reserved for room {rid}"))?;
    spec.generation = Some(generation);
    if let Some(sess) = client.session_mut() {
        sess.set_tx_payload_generation(Some(generation));
    }
    let command = build_switch_branch_command(&spec)?;
    let payload = serde_json::to_vec(&command)?;
    let metrics = client
        .push_payload_bytes(TunnelPayloadKind::ControlJson, &payload)
        .await?;
    persist_room_state(paths, rid, &mut client).await?;
    let (ack, received_artifacts) = wait_for_switch_ack(
        paths,
        &mut client,
        rid,
        metrics.seq,
        Duration::from_secs(req.ack_timeout_secs.max(1)),
    )
    .await?;

    let outcome = ack.outcome(&spec);
    let mut report = json!({
        "ok": outcome == SwitchBranchOutcome::Switched,
        "outcome": outcome,
        "room_id": rid,
        "branch_id": spec.branch_id,
        "switch_gear": spec.gear,
        "api_base_url": command.api_base_url,
        "api_rewrite_hosts": command.api_rewrite_hosts,
        "seq": metrics.seq,
        "generation": command.generation,
        "bytes_sent": metrics.bytes_sent,
        "dylib_sha256": command.dylib_sha256,
        "device_fingerprint": device_fingerprint,
        "rotated_from_room_id": rotated.as_ref().map(|r| r.old_room_id.clone()),
        "device_ack": ack,
        "received_artifacts": received_artifacts,
    });
    if let Some(cls) = classify_report {
        report["classify"] = cls;
    }
    if outcome == SwitchBranchOutcome::Failed {
        report["error"] = json!(ack.failure_detail(&spec));
    }
    Ok(report)
}

/// Turn a report into the CLI exit status: only a live switch is success.
pub(super) fn switch_device_result(report: &Value) -> Result<()> {
    match report["outcome"].as_str() {
        Some("switched") => Ok(()),
        Some("needs_full_ota") => Err(anyhow!(
            "branch '{}' needs a rebuilt app (incremental_ota); the device was asked to open the OTA manifest: {}",
            report["branch_id"].as_str().unwrap_or(""),
            report["device_ack"]["fallback_reasons"]
        )),
        _ => Err(anyhow!(
            "device did not switch to branch '{}': {}",
            report["branch_id"].as_str().unwrap_or(""),
            report["error"].as_str().unwrap_or("unknown error")
        )),
    }
}

#[cfg(test)]
#[path = "switch_device/tests.rs"]
mod tests;
