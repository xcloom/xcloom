//! Adapter translating `xcloom preview` CLI options and resolved signing/transport outputs into
//! `crate::preview_live::LivePreviewSessionParams` and MCP background live-session handoff.
//!
//! Keeps `preview_live.rs` completely independent of `preview_cli::PreviewOptions` and removes
//! duplicated rebuild-spec and session-param construction across relay and local-hub preview
//! paths.

use super::{create_private_dir_0700, PreviewOptions};
use crate::ota_cli::{register_mcp_active_service, McpActiveService};
use crate::preview_live::upgrade::{LiveFullOtaUpgradeConfig, PreviewRebuildSpec};
use crate::preview_live::{LiveDeviceGate, LiveOutput, LivePreviewSessionParams, LiveWatcherSpec};
use anyhow::Result;
use serde_json::{json, Value};
use std::path::PathBuf;
use xcloom_core::edge_tunnel::CloudflaredTunnelHandle;
use xcloom_pack::live_preview::session_ipc::SessionLock;
use xcloom_sign::SigningMaterial;
use xcloom_sim::EdgeTunnelHostClient;

/// The folder the live loop watches. A preview that built its app already said which folder it
/// uses, so the loop gets that folder and stays quiet; with `--target` the loop says it.
pub(super) fn live_watch_dir(opts: &PreviewOptions) -> PathBuf {
    if opts.target.is_some() {
        opts.repo.clone()
    } else {
        super::source_app::preview_project_dir(&opts.repo)
    }
}

/// Build the full-OTA rebuild specification when preview built from source (`opts.target.is_none()`).
pub(super) fn build_preview_rebuild_spec(
    opts: &PreviewOptions,
    build_variant: xcloom_direct::BuildVariant,
    team_id: &str,
    adhoc_inspect: bool,
) -> Option<PreviewRebuildSpec> {
    opts.target.is_none().then(|| PreviewRebuildSpec {
        repo_dir: super::source_app::preview_project_dir(&opts.repo),
        source_tags: build_variant.source_tags,
        dev_layout: build_variant.dev_layout,
        scheme: opts.scheme.clone(),
        team_id: team_id.to_string(),
        adhoc_inspect,
        quiet: opts.json,
    })
}

/// Per-run context handed from `preview_cli::session` into `preview_live::run_live_preview_loop`.
pub(super) struct LiveHandoffInputs {
    pub(super) bundle_id: String,
    pub(super) tunnel_url: String,
    pub(super) team_id: String,
    pub(super) signing_material: SigningMaterial,
    pub(super) keychain_identity_sha1: Option<String>,
    pub(super) tunnel_client: EdgeTunnelHostClient,
    pub(super) device_gate: LiveDeviceGate,
    pub(super) cloudflared: Option<CloudflaredTunnelHandle>,
    pub(super) startup_warning: Option<String>,
    pub(super) full_ota_upgrade: Option<LiveFullOtaUpgradeConfig>,
}

/// Assemble [`LivePreviewSessionParams`] from CLI [`PreviewOptions`] plus per-run handoff inputs.
pub(super) fn build_live_session_params(
    opts: &PreviewOptions,
    build_variant: xcloom_direct::BuildVariant,
    session_lock: Option<SessionLock>,
    watcher_spec: LiveWatcherSpec,
    inputs: LiveHandoffInputs,
) -> LivePreviewSessionParams {
    LivePreviewSessionParams {
        repo_dir: live_watch_dir(opts),
        scheme: opts.scheme.clone(),
        bundle_id: inputs.bundle_id,
        device_label: opts
            .device_udid
            .clone()
            .unwrap_or_else(|| "paired iOS device".to_string()),
        tunnel_url: inputs.tunnel_url,
        team_id: inputs.team_id,
        signing_material: inputs.signing_material,
        keychain_identity_sha1: inputs.keychain_identity_sha1,
        tunnel_client: inputs.tunnel_client,
        device_gate: inputs.device_gate,
        cloudflared: inputs.cloudflared,
        startup_warning: inputs.startup_warning,
        artifacts_dir: None,
        build_variant,
        full_ota_upgrade: inputs.full_ota_upgrade,
        debounce_ms: opts.debounce_ms,
        max_consecutive_failures: opts.max_failures,
        once: opts.once,
        manual_apply: opts.manual_apply,
        output: LiveOutput::for_json(opts.json),
        stop_rx: None,
        session_lock,
        on_feedback: opts.on_feedback.clone(),
        device_udid: opts.device_udid.clone(),
        watcher_spec,
    }
}

/// Start an MCP `preview --live` session in the background and describe it in `report`.
///
/// The live loop runs on its own thread (`Handle::block_on`) until `xcloom_ota` `stop` (it is
/// registered under `service_id`) or until the MCP server exits. It writes its NDJSON receipts to
/// `<artifacts>/live.ndjson`, never to stdout (the MCP channel), indexes device feedback in
/// `<artifacts>/events.jsonl` as the CLI does, and keeps `keep` (staging folder, tunnel and room
/// guards) alive while it runs. `hub` is the local preview hub's stop sender and task, stopped
/// after the loop.
pub(super) fn spawn_mcp_live_session(
    mut params: LivePreviewSessionParams,
    service_id: String,
    local_port: u16,
    keep: Box<dyn std::any::Any + Send>,
    hub: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    )>,
    report: &mut Value,
) -> Result<()> {
    let artifacts_dir = match params.artifacts_dir.clone() {
        Some(dir) => dir,
        None => crate::preview_live::default_artifacts_dir(&params.repo_dir)?,
    };
    create_private_dir_0700(&artifacts_dir)?;
    let session_paths = crate::preview_live::live_session_paths_for(&params)?;
    // Refuse now, in the caller's answer, rather than in the background: two sessions on one
    // project would share its hot index and patch chain.
    if params.session_lock.is_none() {
        session_paths.create()?;
        params.session_lock = Some(SessionLock::acquire(&session_paths)?);
    }
    let live_log = session_paths.events.clone();
    let live_session_dir = session_paths.dir.clone();
    params.artifacts_dir = Some(artifacts_dir.clone());
    params.output = LiveOutput::Quiet;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    params.stop_rx = Some(stop_rx);
    let room_id = params.device_gate.room_id.clone();
    let handle = tokio::runtime::Handle::current();
    let task = tokio::task::spawn_blocking(move || {
        let _keep = keep;
        // A session that ran wrote its own closing `summary` line; one that failed to start or
        // stopped on an error gets one here, so readers of `events.ndjson` always see the end.
        if let Err(err) = handle.block_on(crate::preview_live::run_live_preview_loop(params)) {
            crate::preview_live::append_failed_summary(&session_paths, &err);
        }
        if let Some((tx, srv)) = hub {
            let _ = tx.send(());
            let _ = handle.block_on(srv);
        }
    });
    register_mcp_active_service(McpActiveService {
        kind: "ota",
        id: service_id.clone(),
        local_port,
        stop_tx: Some(stop_tx),
        task,
    });
    let events_file =
        artifacts_dir.join(crate::preview_live::artifacts::events::ARTIFACT_EVENTS_FILE);
    if let Some(obj) = report.as_object_mut() {
        obj.insert("live_running".into(), json!(true));
        obj.insert("room_id".into(), json!(room_id));
        obj.insert("artifacts_dir".into(), json!(artifacts_dir));
        obj.insert("events_file".into(), json!(events_file));
        obj.insert("live_log".into(), json!(live_log));
        obj.insert("live_session_dir".into(), json!(live_session_dir));
        obj.insert(
            "feedback_wait_command".into(),
            json!(crate::preview_live::feedback_inbox::feedback_wait_command(
                &artifacts_dir,
                crate::preview_live::feedback_inbox::read_seen(&artifacts_dir)
            )),
        );
        obj.insert(
            "stop".into(),
            json!({"tool": "xcloom_ota", "action": "stop", "token": service_id}),
        );
    }
    Ok(())
}
